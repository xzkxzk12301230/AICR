package scan

import (
	"testing"

	"github.com/aicr/platform/internal/models"
)

// 2026-10-14 idurar forgetPassword.js:46: the confirmed finding absorbed a
// duplicate still at needs_review and kept its automated_verification_incomplete.
func TestMergedMissingEvidenceFollowsTheWinningVerification(t *testing.T) {
	confirmed := models.Finding{VerificationStatus: "confirmed", MissingEvidence: "[]"}
	pending := models.Finding{VerificationStatus: "needs_review", MissingEvidence: `["automated_verification_incomplete"]`}
	for name, merged := range map[string]models.Finding{
		"confirmed base":     mergeFindingVerification(confirmed, pending),
		"confirmed incoming": mergeFindingVerification(pending, confirmed),
	} {
		if merged.VerificationStatus != "confirmed" || merged.MissingEvidence != "[]" {
			t.Fatalf("%s: a confirmed merge kept a duplicate's incomplete marker: %q %q", name, merged.VerificationStatus, merged.MissingEvidence)
		}
	}
	// Undecided merges still carry the newest gaps.
	other := models.Finding{VerificationStatus: "needs_review", MissingEvidence: `["source_not_in_scan:a.js"]`}
	if merged := mergeFindingVerification(other, pending); merged.MissingEvidence != pending.MissingEvidence {
		t.Fatalf("an undecided merge lost the incoming gaps: %q", merged.MissingEvidence)
	}
}
