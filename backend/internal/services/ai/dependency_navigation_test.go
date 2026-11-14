package ai

import (
	"context"
	"strings"
	"testing"
)

func TestDependencyNavigationPreservesUnknownAndManifestScope(t *testing.T) {
	fact := RepositoryDependencyFact{Manifest: "api/composer.json", Scope: "api", Package: "laravel/framework", Version: "^11", VersionKind: "declared_constraint"}
	input := AgentInput{Findings: []FindingInput{{FilePath: "api/app/Foo.php", RepositoryEvidence: &RepositoryEvidence{DependencyFacts: []RepositoryDependencyFact{fact}}}}}
	prompt := repositoryReviewInstruction(input)
	chain := businessChainMessages(BusinessChainJob{ID: "job"}, BusinessChainPacket{DependencyFacts: []RepositoryDependencyFact{fact}}, nil, nil, nil, 100000)[1].Content
	for _, text := range []string{prompt, chain} {
		if !strings.Contains(text, "api/composer.json") || !strings.Contains(text, "declared_constraint") || !strings.Contains(text, "never not_applicable") {
			t.Fatal("independent prompt lost manifest scope or uncertainty boundary")
		}
	}
	other := RepositoryDependencyFact{Manifest: "node/package.json", Scope: "node", Package: "express", Version: "^4", VersionKind: "declared_constraint"}
	scoped := inputWithBatchDependencies(AgentInput{DependencyFacts: []RepositoryDependencyFact{fact, other}}, []string{"api/app/Foo.php"})
	if len(scoped.DependencyFacts) != 1 || scoped.DependencyFacts[0] != fact {
		t.Fatal("scanner batch inherited another module's stack")
	}
}

func TestDependencyNavigationReachesCustomAnalyzerTemplates(t *testing.T) {
	fact := RepositoryDependencyFact{Manifest: "api/composer.json", Scope: "api", Package: "laravel/framework", Version: "^11", VersionKind: "declared_constraint"}
	for _, count := range []int{1, 2} {
		findings := []FindingInput{}
		for i := 0; i < count; i++ {
			f := recoveryCandidate()
			f.CandidateID = string(rune('a' + i))
			f.FilePath = "api/app/Foo.php"
			findings = append(findings, f)
		}
		llm := &chainContractLLM{reply: func(_ context.Context, messages []Message, _ int) string {
			text := messages[len(messages)-1].Content
			if !strings.Contains(text, "api/composer.json") || !strings.Contains(text, "never not_applicable") {
				t.Fatal("custom analyzer template bypassed scoped host facts")
			}
			if strings.Contains(text, "AICR BATCH OUTPUT CONTRACT") {
				return `[{"finding_id":"a","verification_status":"needs_review","verification_reason":"deployment fact unknown"},{"finding_id":"b","verification_status":"needs_review","verification_reason":"deployment fact unknown"}]`
			}
			return `{"verification_status":"needs_review","verification_reason":"deployment fact unknown"}`
		}}
		a := &AnalyzerAgent{llm: llm}
		_, err := a.Execute(context.Background(), AgentInput{Findings: findings, DependencyFacts: []RepositoryDependencyFact{fact}, Context: map[string]string{"prompt.analyzer": "Custom template {{findings_json}} {{finding_json}}"}})
		if err != nil || llm.calls == 0 {
			t.Fatalf("analyzer not exercised: calls=%d err=%v", llm.calls, err)
		}
	}
}
