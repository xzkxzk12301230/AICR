package ai

import (
	"strings"
	"testing"
)

func TestMergeFindingInputKeepsHigherPriorityVerdict(t *testing.T) {
	cases := []struct {
		name             string
		base, incoming   string
		wantVerification string
		wantStatus       string
	}{
		{"confirmed not overwritten by later needs_review", "confirmed", "needs_review", "confirmed", "confirmed"},
		{"needs_review not overwritten by later rejected", "needs_review", "rejected", "needs_review", "open"},
		{"later confirmed upgrades needs_review", "needs_review", "confirmed", "confirmed", "confirmed"},
		{"later rejected upgrades unverified", "unverified", "rejected", "rejected", "false_positive"},
		{"confirmed vs rejected conflict needs review", "confirmed", "rejected", "needs_review", "open"},
		{"rejected vs confirmed conflict needs review", "rejected", "confirmed", "needs_review", "open"},
	}
	statusFor := map[string]string{"confirmed": "confirmed", "needs_review": "open", "rejected": "false_positive", "unverified": "open"}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			base := FindingInput{CandidateID: "aicr-first", FilePath: "a.go", LineNumber: 3, VerificationStatus: tc.base, Status: statusFor[tc.base], VerificationReason: "base reason"}
			incoming := FindingInput{CandidateID: "aicr-second", FilePath: "a.go", LineNumber: 3, VerificationStatus: tc.incoming, Status: statusFor[tc.incoming], VerificationReason: "incoming reason"}
			merged := mergeFindingInput(base, incoming)
			if merged.VerificationStatus != tc.wantVerification || merged.Status != tc.wantStatus {
				t.Fatalf("got verification=%q status=%q, want %q/%q", merged.VerificationStatus, merged.Status, tc.wantVerification, tc.wantStatus)
			}
			if merged.CandidateID != "aicr-first" {
				t.Fatalf("candidate ID of the first finding must be kept, got %q", merged.CandidateID)
			}
		})
	}
}

func TestMergeFindingInputConflictKeepsBothReasons(t *testing.T) {
	merged := mergeFindingInput(
		FindingInput{VerificationStatus: "confirmed", Status: "confirmed", VerificationReason: "sink reachable"},
		FindingInput{VerificationStatus: "rejected", Status: "false_positive", VerificationReason: "input sanitized"},
	)
	if !strings.Contains(merged.VerificationReason, "sink reachable") || !strings.Contains(merged.VerificationReason, "input sanitized") {
		t.Fatalf("conflict reason should retain both verdict reasons: %q", merged.VerificationReason)
	}
}

func TestMergeVerificationUpdateStillSupersedesVerdict(t *testing.T) {
	base := FindingInput{CandidateID: "aicr-x", FilePath: "a.go", LineNumber: 1, VerificationStatus: "confirmed", Status: "confirmed", VerificationReason: "old"}
	merged := mergeVerificationUpdate(base, FindingInput{VerificationStatus: "rejected", VerificationReason: "verifier rejected"})
	if merged.VerificationStatus != "rejected" || merged.Status != "false_positive" || merged.VerificationReason != "verifier rejected" {
		t.Fatalf("explicit verification update must supersede: %+v", merged)
	}
}

func TestEnsureFindingCandidateIDsNeverCollidesWithSuffixedInputs(t *testing.T) {
	findings := []FindingInput{
		{CandidateID: "aicr-abc"},
		{CandidateID: "aicr-abc-2"},
		{CandidateID: "aicr-abc"},
		{CandidateID: "aicr-abc"},
		{CandidateID: "aicr-abc-3"},
	}
	result := ensureFindingCandidateIDs(findings)
	seen := map[string]bool{}
	for _, finding := range result {
		if seen[finding.CandidateID] {
			t.Fatalf("duplicate candidate ID %q in %+v", finding.CandidateID, result)
		}
		seen[finding.CandidateID] = true
	}
	if result[0].CandidateID != "aicr-abc" || result[1].CandidateID != "aicr-abc-2" {
		t.Fatalf("unique input IDs must be kept: %q %q", result[0].CandidateID, result[1].CandidateID)
	}
}
