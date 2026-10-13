package ai

// Regression cases recorded on 2026-09-16 (formerly scan_0916_regression_test.go).

import (
	"context"
	"strings"
	"testing"
)

func TestAllSeverityIncompleteConfirmationsEnterRecovery(t *testing.T) {
	for _, severity := range []string{"critical", "high", "medium", "low", "info"} {
		f := recoveryCandidate()
		f.Severity = severity
		if !evidenceRecoveryNeeded(f, findingVerificationDecision{VerificationStatus: "confirmed"}) {
			t.Fatalf("%s confirmation bypassed field validation", severity)
		}
		if evidenceRecoveryNeeded(f, findingVerificationDecision{VerificationStatus: "confirmed", ExternalControllability: "proven", VariableConnectivity: "proven", DangerousCall: "proven", DefenseEffectiveness: "absent"}) {
			t.Fatal("complete confirmation should not incur another request")
		}
	}
}

func TestMediumConfirmationRepairsFieldsWithoutFreshSource(t *testing.T) {
	f := recoveryCandidate()
	f.Severity = "medium"
	f.RepositoryEvidence = &RepositoryEvidence{Complete: true, References: []RepositorySourceReference{recoveryRef("Service")}}
	llm := &recoveryLLM{replies: []string{`{"verification_status":"rejected","verification_reason":"原始服务仅返回参数，未执行查询","dangerous_call":"disproven","defense_effectiveness":"effective","chain_nodes":[{"role":"sink","name":"Service","file_path":"Service.java","line":5,"evidence":"String Service(String x) { return x; }"}]}`}}
	input := AgentInput{EvidenceRecoveryBudget: NewCandidateEvidenceRecoveryBudget(6), ResolveFindingEvidence: func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult {
		return EvidenceLookupResult{Complete: true, References: f.RepositoryEvidence.References}
	}}
	got, d, _, err := recoverVerificationEvidence(context.Background(), recoveryAdapter(llm), input, f, findingVerificationDecision{VerificationStatus: "confirmed"}, AgentConfirmer, f)
	if err != nil || len(llm.prompts) != 1 || d.VerificationStatus != "rejected" || got.EvidenceRecovery.Blocked {
		t.Fatalf("same-source field repair failed: calls=%d decision=%+v trace=%+v err=%v", len(llm.prompts), d, got.EvidenceRecovery, err)
	}
	if !strings.Contains(llm.prompts[0], "Service.java") {
		t.Fatal("repair lost retained source")
	}
}

func TestRepeatedIncompleteFieldsNeverBecomeRejection(t *testing.T) {
	f := recoveryCandidate()
	f.Severity = "medium"
	llm := &recoveryLLM{replies: []string{`{"verification_status":"confirmed","verification_reason":"仍然漏字段"}`}}
	input := AgentInput{Context: map[string]string{"verification_source_complete": "true"}, ResolveFindingEvidence: func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult {
		return EvidenceLookupResult{Complete: true}
	}}
	f, d, validation, err := recoverVerificationEvidence(context.Background(), recoveryAdapter(llm), input, f, findingVerificationDecision{VerificationStatus: "confirmed"}, AgentAnalyzer)
	d, _ = tightenVerificationDecisionForCoverage(f, d, validation)
	if err != nil || d.VerificationStatus != "needs_review" || !f.EvidenceRecovery.Blocked || f.EvidenceRecovery.StopReason != "incomplete_verification_fields" {
		t.Fatalf("missing output turned into a verdict: %+v %+v %v", f.EvidenceRecovery, d, err)
	}
}
