package findingtrack

import (
	"testing"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/scan"
)

func TestFingerprintIgnoresLinesIndentationAndGutters(t *testing.T) {
	original := models.Finding{FilePath: "./src/dao/user.go", LineNumber: 88, CodeSnippet: "\tdb.Query(sql + name)\n"}
	shifted := models.Finding{FilePath: "src/dao/user.go", LineNumber: 95, CodeSnippet: "    db.Query(sql  +  name)"}
	numbered := models.Finding{FilePath: "src\\dao\\user.go", LineNumber: 101, CodeSnippet: "101: db.Query(sql + name)"}
	base := BaseFingerprint("prj", "sqli-001", original.FilePath, SnippetHash(original))
	for name, finding := range map[string]models.Finding{"shifted": shifted, "numbered": numbered} {
		if got := BaseFingerprint("prj", "sqli-001", finding.FilePath, SnippetHash(finding)); got != base {
			t.Fatalf("%s: fingerprint changed: %s != %s", name, got, base)
		}
	}
	if BaseFingerprint("other", "sqli-001", original.FilePath, SnippetHash(original)) == base {
		t.Fatal("project must be part of the fingerprint")
	}
	if BaseFingerprint("prj", "xss-001", original.FilePath, SnippetHash(original)) == base {
		t.Fatal("rule must be part of the fingerprint")
	}
	if BaseFingerprint("prj", "sqli-001", "src/dao/order.go", SnippetHash(original)) == base {
		t.Fatal("path must be part of the fingerprint")
	}
}

func TestNormalizeSnippetKeepsSingleNumericLabel(t *testing.T) {
	// One line starting with a number is real code, not a gutter.
	if got := NormalizeSnippet("1: return x\nfoo()"); got != "1: return x\nfoo()" {
		t.Fatalf("mixed snippet altered: %q", got)
	}
}

func TestOccurrenceFingerprintSeparatesDuplicates(t *testing.T) {
	rows := []models.Finding{{Base: models.Base{ID: "b"}, LineNumber: 40}, {Base: models.Base{ID: "a"}, LineNumber: 10}, {Base: models.Base{ID: "c"}, LineNumber: 20}}
	bases := []string{"x", "x", "y"}
	ordinals := assignOrdinals(rows, bases)
	if ordinals[1] != 0 || ordinals[0] != 1 || ordinals[2] != 0 {
		t.Fatalf("ordinals by line: %v", ordinals)
	}
	if OccurrenceFingerprint("x", 0) != "x" || OccurrenceFingerprint("x", 1) == "x" {
		t.Fatal("first occurrence keeps the base fingerprint, later ones differ")
	}
}

func TestRuleIDPrefersToolRuleThenPrimaryCWE(t *testing.T) {
	if got := RuleID(models.Finding{MatchedRuleCode: "sqli-001", CWE: "CWE-89"}); got != "sqli-001" {
		t.Fatalf("tool rule: %s", got)
	}
	if got := RuleID(models.Finding{CWE: "CWE-089, CWE-20"}); got != "aicr.cwe-89" {
		t.Fatalf("cwe rule: %s", got)
	}
	if got := RuleID(models.Finding{VulnerabilityType: "SQL 注入"}); got != "aicr.sql_注入" {
		t.Fatalf("type rule: %s", got)
	}
}

func TestCWEList(t *testing.T) {
	got := CWEList("CWE-20, cwe_417; CWE-20 CWE 502")
	want := []string{"CWE-20", "CWE-417", "CWE-502"}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v", got)
		}
	}
	if list := CWEList(""); list == nil || len(list) != 0 {
		t.Fatalf("empty CWE must give an empty list, got %#v", list)
	}
}

func TestObserveMapsAICRStatuses(t *testing.T) {
	human := scan.HumanReviewVerificationMethod
	cases := []struct {
		name    string
		finding models.Finding
		status  string
		create  bool
	}{
		{"formal", models.Finding{Scanner: "semgrep", Status: "open", VerificationStatus: "confirmed"}, StatusConfirmed, true},
		{"candidate", models.Finding{Scanner: "ai_agent", Status: "open", VerificationStatus: "needs_review"}, StatusCandidate, true},
		{"analyst false positive", models.Finding{Status: "false_positive", VerificationStatus: "rejected", VerificationMethod: human}, StatusFalsePositive, true},
		{"ignored counts as false positive", models.Finding{Status: "ignored", VerificationMethod: human}, StatusFalsePositive, true},
		{"automated rejection never creates", models.Finding{Scanner: "ai_agent", Status: "open", VerificationStatus: "rejected"}, StatusFalsePositive, false},
		{"fixed is resolved", models.Finding{Status: "fixed", VerificationMethod: human}, StatusResolved, true},
		{"manual finding", models.Finding{Scanner: "manual", Status: "open", VerificationStatus: "needs_review"}, StatusCandidate, true},
	}
	for _, tc := range cases {
		got := Observe(tc.finding)
		if got.Status != tc.status || got.Create != tc.create {
			t.Fatalf("%s: got %+v", tc.name, got)
		}
	}
}

func TestRepoNameStripsCredentials(t *testing.T) {
	cases := map[string]string{
		"https://user:secret@git.example.com/team/app.git?x=1": "https://git.example.com/team/app.git",
		"git@git.example.com:team/app.git":                     "git.example.com:team/app.git",
	}
	for raw, want := range cases {
		if got := RepoName(&models.Project{RepoURL: raw}); got != want {
			t.Fatalf("%s -> %s, want %s", raw, got, want)
		}
	}
	if got := RepoName(&models.Project{Name: "upload-only"}); got != "upload-only" {
		t.Fatalf("upload project: %s", got)
	}
}

func TestNormalizeBranch(t *testing.T) {
	if NormalizeBranch("refs/heads/main") != "main" || NormalizeBranch(" ") != DefaultBranch {
		t.Fatal("branch normalization")
	}
}
