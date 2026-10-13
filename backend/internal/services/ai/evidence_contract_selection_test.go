package ai

// Regression cases recorded on 2026-09-11 (formerly evidence_type_regression_20260911_test.go).

import "testing"

func TestRedirectUsesTaintContractRegardlessOfCandidateScanner(t *testing.T) {
	f := FindingInput{CWE: "CWE-601", Scanner: "logic_semantic", Tags: []string{"logic:redirect_origin_validation"}}
	if findingUsesLogicEvidence(f) {
		t.Fatal("CWE-601 inherited business-logic contract")
	}
	f.CWE = "CWE-863"
	if !findingUsesLogicEvidence(f) {
		t.Fatal("authorization lost its contract")
	}
}

func TestQuotaRecoverySchedulesConsumptionBeforeBroadRequests(t *testing.T) {
	f := FindingInput{Tags: []string{"logic:upload_quota_integrity"}}
	out := recoveryRequests(f, findingVerificationDecision{EvidenceRequests: []EvidenceRequest{{Kind: "database_constraint"}}})
	if len(out) != 2 || out[0].Kind != "quota_usage_point" {
		t.Fatalf("quota consumption request missing: %+v", out)
	}
}
