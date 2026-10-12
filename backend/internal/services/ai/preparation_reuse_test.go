package ai

import (
	"context"
	"reflect"
	"testing"
)

func TestPrepareRepositoryEvidenceSkipsOnlyDeterministicTools(t *testing.T) {
	findings := []FindingInput{
		{CandidateID: "dependency", Scanner: "osv-scanner", Title: "dependency"},
		{CandidateID: "semgrep", Scanner: "semgrep"},
		{CandidateID: "bandit", Scanner: "bandit"},
		{CandidateID: "gosec", Scanner: "gosec"},
		{CandidateID: "mixed", Scanner: "trivy", ToolFindingType: "dependency", EvidenceScanners: []string{"semgrep"}},
		{CandidateID: "logic", Scanner: "logic_semantic"},
	}
	var seen []string
	input := AgentInput{Findings: findings, PrepareFindingEvidence: func(_ context.Context, fs []FindingInput) []FindingInput {
		for i := range fs {
			seen = append(seen, fs[i].CandidateID)
			fs[i].RepositoryEvidence = &RepositoryEvidence{Version: "test"}
		}
		return fs
	}}
	got := prepareRepositoryFindingEvidence(context.Background(), input)
	if !reflect.DeepEqual(seen, []string{"semgrep", "bandit", "gosec", "mixed", "logic"}) {
		t.Fatalf("unexpected preparation: %v", seen)
	}
	if len(got.Findings) != len(findings) || !reflect.DeepEqual(got.Findings[0], findings[0]) {
		t.Fatal("deterministic finding lost or modified")
	}
	if input.Findings[1].RepositoryEvidence != nil {
		t.Fatal("modified caller slice")
	}
	review, bypass := partitionLLMChainAnalysisFindings([]FindingInput{findings[4]})
	if len(review) != 1 || len(bypass) != 0 {
		t.Fatal("mixed heuristic evidence bypassed LLM")
	}
	if isDeterministicDependencyFinding(findings[4]) {
		t.Fatal("confirmer can still bypass mixed provenance")
	}
}

func TestPrepareRepositoryEvidenceRejectsMalformedCallback(t *testing.T) {
	f := FindingInput{CandidateID: "keep", Scanner: "semgrep"}
	got := prepareRepositoryFindingEvidence(context.Background(), AgentInput{Findings: []FindingInput{f}, PrepareFindingEvidence: func(context.Context, []FindingInput) []FindingInput { return nil }})
	if len(got.Findings) != 1 || got.Findings[0].CandidateID != "keep" {
		t.Fatal("callback dropped candidate")
	}
}
