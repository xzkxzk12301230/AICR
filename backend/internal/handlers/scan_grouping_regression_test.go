package handlers

import (
	"testing"

	"github.com/aicr/platform/internal/models"
)

func TestResponseGroupingKeepsDistinctCodeLocations(t *testing.T) {
	findings := []models.Finding{
		{FilePath: "src/app.go", LineNumber: 10, EndLine: 10, CWE: "CWE-89", Category: "SQL injection", Title: "first", Severity: "high"},
		{FilePath: "src/app.go", LineNumber: 30, EndLine: 30, CWE: "CWE-89", Category: "SQL injection", Title: "second", Severity: "high"},
	}
	groups := groupFindingsForResponse(findings)
	if len(groups) != 2 {
		t.Fatalf("API grouping merged distinct code locations: %#v", groups)
	}
}

func TestResponseGroupingExposesEvidenceScanners(t *testing.T) {
	findings := []models.Finding{{
		FilePath: "src/app.go", LineNumber: 10, EndLine: 10, CWE: "CWE-89",
		Category: "SQL injection", Title: "merged", Scanner: "verified_merged", Severity: "high",
		EvidenceJSON: `{"evidence_scanners":["ai_llm","semgrep"]}`,
	}}
	groups := groupFindingsForResponse(findings)
	if len(groups) != 1 || groups[0].Scanner != "verified_merged" || len(groups[0].EvidenceScanners) != 2 {
		t.Fatalf("evidence scanners missing from response: %#v", groups)
	}
}

func TestResponseGroupingPreservesDistinctTrivyTitles(t *testing.T) {
	findings := []models.Finding{
		{
			FilePath: "pom.xml", LineNumber: 1, EndLine: 1, CWE: "CWE-552", Category: "trivy",
			Title: "First original Trivy title", Scanner: "trivy", Description: "first original description", Suggestion: "Fixed version: 2.0.0", Severity: "medium",
			EvidenceJSON: `{"tool":"trivy","rule_id":"CVE-2026-1001","original":{"title":"First original Trivy title","description":"first original description","suggestion":"Fixed version: 2.0.0"}}`,
		},
		{
			FilePath: "pom.xml", LineNumber: 1, EndLine: 1, CWE: "CWE-552", Category: "trivy",
			Title: "Second original Trivy title", Scanner: "trivy", Description: "second original description", Suggestion: "Fixed version: 3.0.0", Severity: "medium",
			EvidenceJSON: `{"tool":"trivy","rule_id":"CVE-2026-1002","original":{"title":"Second original Trivy title","description":"second original description","suggestion":"Fixed version: 3.0.0"}}`,
		},
	}
	groups := groupFindingsForResponse(findings)
	if len(groups) != 2 {
		t.Fatalf("API grouping merged distinct Trivy rules by CWE: %#v", groups)
	}
	for _, group := range groups {
		if group.Scanner != "trivy" || group.Title == "CWE-552" || group.Title == "安全漏洞" {
			t.Fatalf("Trivy presentation was replaced in response: %#v", group)
		}
	}
}
