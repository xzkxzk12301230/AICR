package scan

// Regression cases recorded on 2026-10-13 (formerly confidence_tier_1013_test.go).

import (
	"testing"

	"github.com/aicr/platform/internal/models"
)

func TestConfidenceTierSeparatesProofFromModelAgreement(t *testing.T) {
	cases := []struct {
		name    string
		finding models.Finding
		want    string
	}{
		{"model only", models.Finding{VerificationStatus: "confirmed", Status: "confirmed"}, ConfidenceTierLikely},
		{"chain verified", models.Finding{VerificationStatus: "confirmed", Status: "confirmed", FindingMetadata: `{"deterministic_proof":{"status":"verified"}}`}, ConfidenceTierConfirmed},
		{"chain broken stays model", models.Finding{VerificationStatus: "confirmed", FindingMetadata: `{"deterministic_proof":{"status":"broken"}}`}, ConfidenceTierLikely},
		{"executable validation", models.Finding{VerificationStatus: "confirmed", EvidenceJSON: `{"executable_validation":{"verdict":"confirmed"}}`}, ConfidenceTierConfirmed},
		{"human", models.Finding{VerificationStatus: "confirmed", Status: "confirmed", VerificationMethod: HumanReviewVerificationMethod}, ConfidenceTierConfirmed},
		{"pending", models.Finding{VerificationStatus: "needs_review"}, ConfidenceTierNeedsReview},
		{"rejected", models.Finding{VerificationStatus: "rejected", Status: "false_positive"}, ConfidenceTierRejected},
		{"ignored", models.Finding{VerificationStatus: "confirmed", Status: "ignored"}, ConfidenceTierRejected},
		{"dev dependency", models.Finding{VerificationStatus: "confirmed", FindingMetadata: `{"dependency_reachability":{"status":"dev_only"}}`}, ConfidenceTierInformational},
	}
	for _, tc := range cases {
		if got := computeFindingConfidenceTier(tc.finding); got != tc.want {
			t.Fatalf("%s: got %s want %s", tc.name, got, tc.want)
		}
	}
	stored := models.Finding{VerificationStatus: "confirmed", ConfidenceTier: "CONFIRMED"}
	if FindingConfidenceTier(stored) != ConfidenceTierConfirmed {
		t.Fatal("a stored tier is authoritative")
	}
	if !confidenceTierReportable(models.Finding{VerificationStatus: "confirmed", Severity: "high"}) || confidenceTierReportable(models.Finding{VerificationStatus: "confirmed", Severity: "medium"}) {
		t.Fatal("report view: deterministic confirmations plus Critical/High model confirmations")
	}
}
