package ai

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type sequenceLLM struct {
	responses []string
	calls     int
	messages  [][]Message
}

func (s *sequenceLLM) Chat(_ context.Context, messages []Message) (string, error) {
	s.messages = append(s.messages, append([]Message(nil), messages...))
	response := s.responses[s.calls]
	s.calls++
	return response, nil
}

func TestReconAgentUsesPathsWithoutSendingCodeBlocks(t *testing.T) {
	llm := &sequenceLLM{responses: []string{`{"technologies":["Go"],"frameworks":[],"entry_points":[],"trust_boundaries":[],"high_risk_files":["src/app.go"],"security_controls":[],"priority_checks":[],"knowledge_pack_hints":[],"potential_false_positives":[]}`}}
	agent := ReconAgent{llm: llm}
	_, err := agent.Execute(context.Background(), AgentInput{
		ProjectPath: "/workspace",
		FilePaths:   []string{"src/app.go"},
		Files:       []string{"File: src/app.go\n```go\nSECRET_CODE_MUST_NOT_REACH_RECON\n```"},
		Context:     map[string]string{},
	})
	if err != nil {
		t.Fatal(err)
	}
	raw := llm.messages[0][1].Content
	if strings.Contains(raw, "SECRET_CODE_MUST_NOT_REACH_RECON") {
		t.Fatal("recon prompt leaked source code")
	}
	if !strings.Contains(raw, "src/app.go") {
		t.Fatal("recon prompt lost the file path")
	}
}

func TestReconAgentCoversMoreThanFiveHundredPathsAcrossBatches(t *testing.T) {
	const fileCount = 700
	response := `{"technologies":["Java"],"frameworks":[],"entry_points":[],"trust_boundaries":[],"high_risk_files":[],"security_controls":[],"priority_checks":["authorization"],"knowledge_pack_hints":[],"potential_false_positives":[]}`
	responses := make([]string, 64)
	for index := range responses {
		responses[index] = response
	}
	paths := make([]string, 0, fileCount)
	for index := 0; index < fileCount; index++ {
		paths = append(paths, fmt.Sprintf("module-%02d/src/main/java/example/Controller%04d.java", index%7, index))
	}
	llm := &sequenceLLM{responses: responses}
	output, err := (&ReconAgent{llm: llm}).Execute(context.Background(), AgentInput{ProjectPath: ".", FilePaths: paths, Context: map[string]string{}})
	if err != nil {
		t.Fatal(err)
	}
	var plan ReconPlan
	if err := json.Unmarshal([]byte(output.Summary), &plan); err != nil {
		t.Fatal(err)
	}
	if plan.RepositoryFiles != fileCount || !plan.PathCoverageComplete {
		t.Fatalf("recon path coverage is incomplete: %#v", plan)
	}
	allPrompts := make([]string, 0, len(llm.messages))
	for _, messages := range llm.messages {
		for _, message := range messages {
			allPrompts = append(allPrompts, message.Content)
		}
	}
	joined := strings.Join(allPrompts, "\n")
	for _, filePath := range paths {
		if !strings.Contains(joined, filePath) {
			t.Fatalf("recon omitted path %q", filePath)
		}
	}
}

func TestMissingEvidenceLoadsConfigurationOutsideInitialAgentInputs(t *testing.T) {
	root := t.TempDir()
	configPath := filepath.Join(root, "security", "SecurityConfig.java")
	if err := os.MkdirAll(filepath.Dir(configPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath, []byte("class SecurityConfig {\n  void configure(HttpSecurity http) {\n    http.authorizeHttpRequests().anyRequest().authenticated();\n  }\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	input := AgentInput{
		WorkspacePath: root,
		FilePaths:     []string{"api/OrderController.java", "security/SecurityConfig.java"},
		Files:         []string{"File: api/OrderController.java\n```java\nLine 1 | class OrderController {}\n```"},
	}
	finding := FindingInput{FilePath: "api/OrderController.java", FunctionName: "updateOrder", ClassName: "OrderController"}
	evidence := targetedMissingEvidenceInputs(input, finding, []string{"global_auth_config"}, 4000)
	joined := strings.Join(evidence, "\n")
	if !strings.Contains(joined, "File: security/SecurityConfig.java") || !strings.Contains(joined, "Line 3 |") {
		t.Fatalf("repository evidence lookup did not load the missing security configuration: %s", joined)
	}
}

func TestReconAgentProvidesSourceDerivedPlanToDownstreamAgents(t *testing.T) {
	input := AgentInput{
		ProjectPath: "/workspace",
		FilePaths:   []string{"api/auth_handler.go", "internal/user_service.go"},
		Context:     map[string]string{},
	}
	first := ReconAgent{llm: &sequenceLLM{responses: []string{`{"technologies":["invented-a"],"frameworks":[],"entry_points":[],"trust_boundaries":[],"high_risk_files":[],"security_controls":[],"priority_checks":["random-a"],"knowledge_pack_hints":[],"potential_false_positives":[]}`}}}
	second := ReconAgent{llm: &sequenceLLM{responses: []string{`{"technologies":["invented-b"],"frameworks":[],"entry_points":[],"trust_boundaries":[],"high_risk_files":[],"security_controls":[],"priority_checks":["random-b"],"knowledge_pack_hints":[],"potential_false_positives":[]}`}}}
	firstOutput, err := first.Execute(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	secondOutput, err := second.Execute(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	firstPlan := downstreamReconPlan(firstOutput)
	secondPlan := downstreamReconPlan(secondOutput)
	if firstPlan == "" || firstPlan != secondPlan {
		t.Fatalf("downstream recon plan drifted with model wording:\nfirst=%s\nsecond=%s", firstPlan, secondPlan)
	}
	if strings.Contains(firstPlan, "invented-a") || strings.Contains(firstPlan, "invented-b") {
		t.Fatalf("model-only recon content leaked into downstream plan: %s", firstPlan)
	}
}

func (s *sequenceLLM) ChatStream(context.Context, []Message, func(string)) error { return nil }
func (s *sequenceLLM) Name() string                                              { return "sequence" }

func TestBuiltinAuditKnowledgePacksMeetAdmissionAndBenchmarkContract(t *testing.T) {
	packs := BuiltinAuditKnowledgePacks()
	if len(packs) != 8 {
		t.Fatalf("expected 8 admitted knowledge packs, got %d", len(packs))
	}
	for _, pack := range packs {
		if err := ValidateAuditKnowledgePack(pack); err != nil {
			t.Fatalf("pack %s failed validation: %v", pack.ID, err)
		}
		kinds := map[string]bool{}
		for _, item := range pack.Benchmarks {
			kinds[item.Kind] = true
		}
		for _, kind := range []string{"positive", "negative", "framework_defense"} {
			if !kinds[kind] {
				t.Fatalf("pack %s missing %s benchmark", pack.ID, kind)
			}
		}
	}
}

func TestJavaProjectDoesNotLoadFrontendKnowledgeForIncidentalScript(t *testing.T) {
	selected := SelectAuditKnowledgePacks(AuditKnowledgeSelection{
		Languages:  []string{"java"},
		Frameworks: []string{"spring"},
		Dimensions: []string{"security", "bug"},
		Files:      []string{"pom.xml", "src/main/java/App.java", "src/main/webapp/validation.js"},
	})
	ids := map[string]bool{}
	for _, pack := range selected {
		ids[pack.ID] = true
	}
	if !ids["java-spring-security"] {
		t.Fatalf("Java/Spring knowledge pack was not selected: %#v", ids)
	}
	if ids["react-review"] || ids["typescript-core-review"] {
		t.Fatalf("incidental validation.js activated frontend knowledge packs: %#v", ids)
	}
}

func TestPendingAuditKnowledgePackCannotEnterProductionSelection(t *testing.T) {
	pack := BuiltinAuditKnowledgePacks()[0]
	pack.Admission.Status = KnowledgeAdmissionPending
	if err := ValidateAuditKnowledgePack(pack); err == nil {
		t.Fatal("pending pack unexpectedly passed production admission")
	}
}

func TestAuditKnowledgeSelectionUsesLanguageFrameworkAndDimension(t *testing.T) {
	selected := SelectAuditKnowledgePacks(AuditKnowledgeSelection{
		Dimensions: []string{"security", "bug"},
		Files:      []string{"frontend/src/Profile.tsx"},
		Frameworks: []string{"react"},
	})
	ids := map[string]bool{}
	for _, pack := range selected {
		ids[pack.ID] = true
	}
	if !ids["react-review"] || !ids["typescript-core-review"] || !ids["error-handling"] {
		t.Fatalf("expected React, TypeScript and cross-cutting error packs, got %#v", ids)
	}
	if ids["go-core-review"] || ids["n-plus-one"] {
		t.Fatalf("unrelated pack selected: %#v", ids)
	}
}

func TestAuditKnowledgeRenderingKeepsEvidenceAndFalsePositiveContracts(t *testing.T) {
	selected := SelectAuditKnowledgePacks(AuditKnowledgeSelection{Dimensions: []string{"security"}, Files: []string{"Profile.tsx"}, Frameworks: []string{"react"}})
	context := RenderAuditKnowledgeContext(selected)
	for _, expected := range []string{"react-review@1.0.0", "Evidence:", "False-positive guard:", "React escapes JSX text by default"} {
		if !strings.Contains(context, expected) {
			t.Fatalf("rendered context missing %q: %s", expected, context)
		}
	}
}

func TestParseReconPlanExtractsFencedJSONObject(t *testing.T) {
	response := "```json\n{\"technologies\":[\"Go\"],\"frameworks\":[\"Gin\"],\"entry_points\":[\"GET /users\"],\"trust_boundaries\":[\"HTTP to service\"],\"high_risk_files\":[\"handlers/users.go\"],\"security_controls\":[\"auth middleware\"],\"priority_checks\":[\"object authorization\"],\"knowledge_pack_hints\":[\"go-core-review\"],\"potential_false_positives\":[\"GORM placeholders\"]}\n```"
	plan, ok := parseReconPlan(response)
	if !ok || len(plan.EntryPoints) != 1 || plan.KnowledgePackHints[0] != "go-core-review" {
		t.Fatalf("unexpected recon plan: ok=%v plan=%#v", ok, plan)
	}
}

func TestParseReconPlanToleratesScalarAndObjectLists(t *testing.T) {
	response := `Plan: {"technologies":"Go, TypeScript","frameworks":[{"name":"Gin"}],"entry_points":"GET /users","trust_boundaries":null,"high_risk_files":["handlers/users.go"],"security_controls":[],"priority_checks":"authorization; SQL injection","knowledge_pack_hints":[],"potential_false_positives":[]} trailing example {"ignored":true}`
	plan, ok := parseReconPlan(response)
	if !ok || len(plan.Technologies) != 2 || len(plan.Frameworks) != 1 || len(plan.PriorityChecks) != 2 {
		t.Fatalf("flexible recon plan was rejected: ok=%v plan=%#v", ok, plan)
	}
}

func TestReconAgentRepairsInvalidStructuredPlanOnce(t *testing.T) {
	llm := &sequenceLLM{responses: []string{
		"not json",
		`{"technologies":["Go"],"frameworks":["Gin"],"entry_points":["GET /users"],"trust_boundaries":[],"high_risk_files":["users.go"],"security_controls":[],"priority_checks":["authorization"],"knowledge_pack_hints":["go-core-review"],"potential_false_positives":[]}`,
	}}
	agent := ReconAgent{llm: llm}
	output, err := agent.Execute(context.Background(), AgentInput{ProjectPath: "/workspace", Context: map[string]string{}})
	if err != nil {
		t.Fatal(err)
	}
	if llm.calls != 2 || !strings.Contains(output.Summary, `"entry_points"`) {
		t.Fatalf("recon repair did not complete: calls=%d output=%#v", llm.calls, output)
	}
}

func TestReconAgentFallsBackAfterInvalidRepair(t *testing.T) {
	llm := &sequenceLLM{responses: []string{"not json", `{"technologies":42}`}}
	agent := ReconAgent{llm: llm}
	output, err := agent.Execute(context.Background(), AgentInput{ProjectPath: "/workspace", FilePaths: []string{"api/auth_handler.go"}, Context: map[string]string{}})
	if err != nil {
		t.Fatal(err)
	}
	if fallback, _ := output.Metadata["fallback"].(bool); !fallback {
		t.Fatalf("fallback metadata missing: %#v", output.Metadata)
	}
	plan, ok := parseReconPlan(output.Summary)
	if !ok || len(plan.HighRiskFiles) == 0 || len(plan.PriorityChecks) == 0 {
		t.Fatalf("fallback plan is not usable: ok=%v plan=%#v", ok, plan)
	}
}

func TestAgentContextCompositionSurvivesCustomPromptReplacement(t *testing.T) {
	input := AgentInput{Context: map[string]string{
		"audit_info":          "known false positive",
		"framework_profile":   "react auto escaping",
		"recon_plan":          "structured plan",
		"knowledge_context":   "approved pack",
		"rag_context":         "retrieved project relationship",
		"change_risk_profile": "no_test_changes",
	}}
	prompt := appendAgentAuditInfo("custom prompt without placeholders", input)
	for _, expected := range []string{"known false positive", "react auto escaping", "structured plan", "approved pack", "retrieved project relationship", "no_test_changes"} {
		if !strings.Contains(prompt, expected) {
			t.Fatalf("context %q was lost: %s", expected, prompt)
		}
	}
}

func TestReporterReceivesScopeWithoutFullKnowledgePayload(t *testing.T) {
	input := AgentInput{Context: map[string]string{"recon_plan": "structured plan", "change_risk_profile": "auth change", "knowledge_context": "large knowledge payload"}}
	prompt := appendAgentReportContext("report", input)
	if !strings.Contains(prompt, "structured plan") || !strings.Contains(prompt, "auth change") {
		t.Fatalf("report scope missing: %s", prompt)
	}
	if strings.Contains(prompt, "large knowledge payload") {
		t.Fatalf("reporter received unnecessary knowledge payload: %s", prompt)
	}
}

func TestBuiltinSecurityKnowledgeRequiresKeywordMatch(t *testing.T) {
	context := BuiltinSecurityContext("unrelated typography layout", 6)
	if strings.Contains(context, "SQL injection") || strings.Contains(context, "Cross-site scripting") {
		t.Fatalf("unmatched security knowledge leaked into context: %s", context)
	}
}
