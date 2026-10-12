package ai

import "testing"

func TestLogicBlockedRecoveryCannotBecomeRejection(t *testing.T) {
	f := FindingInput{Scanner: "logic_semantic", Title: "删除接口的令牌写权限校验遗漏", CWE: "CWE-863", EvidenceRecovery: &EvidenceRecoveryTrace{Blocked: true, StopReason: "round_limit"}}
	d := findingVerificationDecision{VerificationStatus: "needs_review", MissingEvidence: []string{"global_auth_config"}}
	out, _ := tightenVerificationDecisionForCoverage(f, d, AgentInput{Context: map[string]string{"verification_source_complete": "true"}})
	if out.VerificationStatus != "needs_review" || len(out.MissingEvidence) == 0 {
		t.Fatalf("blocked lookup became negative proof: %+v", out)
	}
}

func TestIncompleteRepositorySliceIsNotCompleteCoverage(t *testing.T) {
	f := FindingInput{RepositoryEvidence: &RepositoryEvidence{Complete: false}}
	if verificationSourceCoverageCompleteForFinding(AgentInput{Context: map[string]string{"verification_source_complete": "true"}}, f) {
		t.Fatal("file coverage hid missing graph evidence")
	}
}
