package ai

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
)

type repositoryCaptureLLM struct {
	mu      sync.Mutex
	prompts []string
}

func (l *repositoryCaptureLLM) Name() string { return "repository-evidence-test" }
func (l *repositoryCaptureLLM) Chat(_ context.Context, messages []Message) (string, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, m := range messages {
		if m.Role == "user" {
			l.prompts = append(l.prompts, m.Content)
		}
	}
	return `{"verification_status":"rejected","verification_reason":"对应查询使用绑定参数，防护有效","external_controllability":"proven","variable_connectivity":"proven","dangerous_call":"disproven","defense_effectiveness":"effective"}`, nil
}
func (l *repositoryCaptureLLM) ChatStream(ctx context.Context, messages []Message, onChunk func(string)) error {
	s, e := l.Chat(ctx, messages)
	if e == nil && onChunk != nil {
		onChunk(s)
	}
	return e
}

func TestRepositoryEvidenceReachesAnalyzerAndConfirmerWithLegacyTemplates(t *testing.T) {
	for _, role := range []string{"analyzer", "confirmer"} {
		t.Run(role, func(t *testing.T) {
			llm := &repositoryCaptureLLM{}
			adapter := NewBudgetedAdapter(llm, RuntimeConfig{ContextWindow: 32768, MaxTokens: 8192})
			var agent Agent = &AnalyzerAgent{llm: adapter}
			if role == "confirmer" {
				agent = &ConfirmerAgent{llm: adapter}
			}
			prepared := 0
			finding := FindingInput{CandidateID: "streamed-new", FilePath: "Dao.java", LineNumber: 5, Severity: "high", CWE: "CWE-89", Category: "SQL注入", Title: "SQL注入", Scanner: "ai_llm", CodeSnippet: "return jdbc.query(sql);", Source: "request.name", Sink: "jdbc.query", VerificationStatus: "confirmed", Status: "confirmed", ExternalControllability: "proven", VariableConnectivity: "proven", DangerousCall: "proven", DefenseEffectiveness: "absent"}
			input := AgentInput{Findings: []FindingInput{finding}, Context: map[string]string{"prompt." + role: "旧版自定义模板：请检查漏洞。"}, PrepareFindingEvidence: func(_ context.Context, findings []FindingInput) []FindingInput {
				prepared++
				findings[0].RepositoryEvidence = &RepositoryEvidence{Version: "local-index", Complete: true, References: []RepositorySourceReference{{Kind: "method_source", Symbol: "Controller#search", FilePath: "Controller.java", Line: 9, EndLine: 9, Code: "return service.search(request.name);"}}}
				return findings
			}}
			out, err := agent.Execute(context.Background(), input)
			if err != nil {
				t.Fatal(err)
			}
			if prepared != 1 || len(llm.prompts) == 0 {
				t.Fatalf("evidence not prepared/sent: prepares=%d prompts=%d", prepared, len(llm.prompts))
			}
			for _, want := range []string{"repository_evidence", "Controller.java", "return service.search(request.name);", "Repository evidence contract", "Injection:"} {
				if !strings.Contains(llm.prompts[0], want) {
					t.Errorf("%s prompt missing %s", role, want)
				}
			}
			if input.Findings[0].RepositoryEvidence != nil {
				t.Fatal("shared caller input mutated")
			}
			if len(out.Findings) != 1 || out.Findings[0].RepositoryEvidence == nil {
				t.Fatal("source evidence lost in model update")
			}
		})
	}
}

func TestRepositoryEvidenceBudgetIsImmutableAndHonest(t *testing.T) {
	evidence := &RepositoryEvidence{Version: "local", Complete: true, References: []RepositorySourceReference{{Kind: "method_source", FilePath: "Long.java", Line: 10, EndLine: 1009, Code: strings.Repeat("safeCall();\n", 1000)}}, Calls: []RepositoryCallBinding{{Caller: "one", Callee: "two"}}, Transfers: []RepositoryValueTransfer{{Target: "sql", Inputs: []string{"name"}, Expression: strings.Repeat("name+", 200)}}}
	before, _ := json.Marshal(evidence)
	short := compactRepositoryEvidence(evidence, 300)
	if short.Complete || len(short.Gaps) == 0 {
		t.Fatal("budget truncation was hidden")
	}
	for _, ref := range short.References {
		if ref.EndLine != ref.Line+strings.Count(ref.Code, "\n") || !ref.Truncated {
			t.Fatal("truncated source line span is inaccurate")
		}
	}
	copy := compactRepositoryEvidence(evidence, 30000)
	copy.Transfers[0].Inputs[0] = "mutated"
	after, _ := json.Marshal(evidence)
	if string(before) != string(after) {
		t.Fatal("shared evidence mutated by compaction")
	}
	if EstimateTextTokens(mustRepositoryJSON(short)) > 300 {
		t.Fatal("compactor exceeded budget")
	}
}

func TestRepositoryEvidenceTruncationKeepsSinkNotHeader(t *testing.T) {
	evidence := &RepositoryEvidence{Version: "local", Complete: true, References: []RepositorySourceReference{{FilePath: "Long.java", Line: 1, EndLine: 402, FocusLine: 401, Code: strings.Repeat("// unrelated preparation\n", 400) + "jdbc.execute(userControlledSQL);\n}"}}}
	short := compactRepositoryEvidence(evidence, 600)
	if len(short.References) != 1 || !strings.Contains(short.References[0].Code, "jdbc.execute(userControlledSQL);") {
		t.Fatal("budget retained file header instead of finding site")
	}
	ref := short.References[0]
	if ref.Line <= 1 || ref.Line > 401 || ref.EndLine < 401 || ref.EndLine != ref.Line+strings.Count(ref.Code, "\n") {
		t.Fatalf("wrong focused excerpt lines: %#v", ref)
	}
	if evidence.References[0].Line != 1 || evidence.References[0].Truncated {
		t.Fatal("source evidence was changed")
	}
}

func mustRepositoryJSON(v interface{}) string { raw, _ := json.Marshal(v); return string(raw) }

func TestRepositoryCategoryChecksAndPromptEvidenceOnce(t *testing.T) {
	for _, tc := range []struct{ cwe, word string }{{"CWE-89", "Injection:"}, {"CWE-79", "XSS/template:"}, {"CWE-918", "URL/path/upload:"}, {"CWE-639", "Authorization/mass assignment:"}, {"CWE-841", "Business state:"}, {"CWE-327", "Intrinsic weaknesses:"}, {"CVE-2026-1", "Dependency findings:"}} {
		input := AgentInput{Findings: []FindingInput{{CWE: tc.cwe}}}
		if !strings.Contains(repositoryReviewInstruction(input), tc.word) {
			t.Errorf("missing category %s", tc.cwe)
		}
		value := `{"repository_evidence":{"version":"once-only"}}`
		for _, key := range []string{"prompt.analyzer", "prompt.confirmer"} {
			for _, template := range []string{"custom without placeholders", "{{finding_json}}"} {
				input.Context = map[string]string{key: template}
				prompt := renderAgentPrompt(input, key, value, map[string]string{"finding_json": value})
				if strings.Count(prompt, value) != 1 {
					t.Fatalf("lost/duplicated evidence: %s", prompt)
				}
			}
		}
	}
}
