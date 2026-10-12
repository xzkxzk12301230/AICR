package handlers

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/models"
)

func TestFormalReportsExcludeReviewCandidates(t *testing.T) {
	findings := []models.Finding{
		{Title: "verified", Status: "confirmed", VerificationStatus: "confirmed"},
		{Title: "legacy verified", Status: "open", IsVerified: true},
		{Title: "fixed", Status: "fixed"},
		{Title: "stable dependency", Status: "open", VerificationStatus: "not_required", Scanner: "trivy", FilePath: "pom.xml", CVE: "CVE-2026-1000", EvidenceJSON: `{"tool":"trivy","finding_type":"dependency","rule_id":"CVE-2026-1000"}`},
		{Title: "conflicting", Status: "confirmed", VerificationStatus: "needs_review"},
		{Title: "review", Status: "open", VerificationStatus: "needs_review"},
		{Title: "unverified", Status: "open", VerificationStatus: "unverified"},
		{Title: "rejected", Status: "open", VerificationStatus: "rejected"},
		{Title: "false positive", Status: "false_positive", VerificationStatus: "confirmed"},
	}

	formal := benchmarkReportableFindings(findings)
	if len(formal) != 4 {
		t.Fatalf("formal findings = %#v, want 4 confirmed/fixed/deterministic findings", formal)
	}
	review := reviewCandidateFindings(findings)
	if len(review) != 3 {
		t.Fatalf("review candidates = %#v, want 3 non-final candidates", review)
	}
}

func TestGeneratedReportSeparatesFormalAndReviewCounts(t *testing.T) {
	task := &models.ScanTask{Findings2: []models.Finding{
		{Title: "formal finding", Status: "confirmed", VerificationStatus: "confirmed"},
		{Title: "candidate finding", Status: "open", VerificationStatus: "needs_review"},
	}}

	var payload struct {
		Summary struct {
			Total            int `json:"total"`
			FormalFindings   int `json:"formal_findings"`
			ReviewCandidates int `json:"review_candidates"`
		} `json:"summary"`
		Findings []models.Finding `json:"findings"`
	}
	if err := json.Unmarshal([]byte(generateJSONReport(task)), &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Summary.Total != 1 || payload.Summary.FormalFindings != 1 || payload.Summary.ReviewCandidates != 1 {
		t.Fatalf("unexpected report summary: %#v", payload.Summary)
	}
	if len(payload.Findings) != 1 || payload.Findings[0].Title != "formal finding" {
		t.Fatalf("review candidate leaked into formal JSON report: %#v", payload.Findings)
	}

	markdown := buildScanMarkdownReport(task)
	if !strings.Contains(markdown, "**正式漏洞**: 1") || !strings.Contains(markdown, "**待复核候选**: 1") {
		t.Fatalf("markdown does not distinguish formal and review counts: %q", markdown)
	}
	if strings.Contains(markdown, "candidate finding") {
		t.Fatalf("review candidate leaked into formal Markdown report: %q", markdown)
	}
}
