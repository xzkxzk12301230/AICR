package scan

// Regression cases recorded on 2026-10-13 (formerly security_model_feedback_1013_test.go).

import (
	"strings"
	"testing"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
)

func TestFeedbackBecomesPendingReusableDefense(t *testing.T) {
	xss := models.Finding{Base: models.Base{ID: "f1"}, ProjectID: "p1", FilePath: "src/web/View.java", LineNumber: 9, CWE: "CWE-79", Title: "反射型 XSS"}
	entry, err := SecurityModelEntryFromFeedback(xss, FalsePositiveFeedback{Reason: FeedbackEffectiveSanitizer, Detail: "SafeHtml.clean"})
	if err != nil || entry == nil || entry.Kind != "sanitizer" || entry.Status != "pending" || entry.Origin != "triage_feedback" {
		t.Fatalf("sanitizer feedback must become a pending sanitizer entry: %+v %v", entry, err)
	}
	if !strings.Contains(entry.EntryJSON, `"categories":["xss"]`) || !strings.Contains(entry.EntryJSON, `SafeHtml\\.clean`) {
		t.Fatalf("entry must be scoped to the category and escape the name: %s", entry.EntryJSON)
	}
	if _, err := SecurityModelEntryFromFeedback(xss, FalsePositiveFeedback{Reason: FeedbackEffectiveSanitizer, Detail: "clean(x); drop table"}); err == nil {
		t.Fatal("free text is not a function name")
	}
	pathEntry, err := SecurityModelEntryFromFeedback(xss, FalsePositiveFeedback{Reason: FeedbackNotProduction})
	if err != nil || pathEntry.Kind != "path_rule" || !strings.Contains(pathEntry.EntryJSON, `"src/web/**"`) {
		t.Fatalf("not-production feedback defaults to the finding directory: %+v %v", pathEntry, err)
	}
	if _, err := SecurityModelEntryFromFeedback(xss, FalsePositiveFeedback{Reason: FeedbackNotProduction, Paths: []string{"../etc"}}); err == nil {
		t.Fatal("path traversal in a path rule must be refused")
	}
	if entry, err := SecurityModelEntryFromFeedback(xss, FalsePositiveFeedback{Reason: FeedbackIntendedBehavior}); err != nil || entry != nil {
		t.Fatal("intent is not a reusable defense")
	}
	if err := ValidateProjectSecurityModelEntry("sink", `{"id":"x","category":"sql_injection","pattern":"("}`); err == nil {
		t.Fatal("invalid patterns must be refused before approval")
	}
}

func TestApprovedPathRulesAndSanitizersApplyInLaterScans(t *testing.T) {
	library := builtinSecurityModelLibrary().clone()
	for _, entry := range []models.ProjectSecurityModel{
		{Base: models.Base{ID: "a"}, Kind: "path_rule", EntryJSON: `{"id":"demo","kind":"not_production","paths":["demo/**"],"reason":"演示模块"}`},
		{Base: models.Base{ID: "b"}, Kind: "path_rule", EntryJSON: `{"id":"legacy","kind":"unreachable","paths":["src/legacy/Old.java"]}`},
		{Base: models.Base{ID: "c"}, Kind: "sanitizer", EntryJSON: `{"id":"companyclean","categories":["sql_injection"],"pattern":"\\bCompanySql\\.clean\\s*\\("}`},
	} {
		if err := library.mergeProjectEntry(entry); err != nil {
			t.Fatal(err)
		}
	}
	library.finish()
	findings := []models.Finding{
		{FilePath: "demo/web/Login.java", CWE: "CWE-89", Title: "SQL 注入", VerificationStatus: "confirmed"},
		{FilePath: "src/legacy/Old.java", CWE: "CWE-89", Title: "SQL 注入", VerificationStatus: "confirmed"},
		{FilePath: "demo/web/Other.java", CWE: "CWE-89", Title: "SQL 注入", VerificationStatus: "confirmed", Status: "confirmed", VerificationMethod: HumanReviewVerificationMethod},
	}
	findings, counts := applyAnalystPathRules(findings, library)
	if findings[0].VerificationStatus != "rejected" || findings[0].VerificationMethod != "analyst_path_rule" {
		t.Fatalf("approved not-production path must be rejected with the reason: %+v", findings[0])
	}
	if computeFindingConfidenceTier(findings[1]) != ConfidenceTierInformational {
		t.Fatal("approved unreachable path must be informational")
	}
	if findings[2].VerificationStatus != "confirmed" || counts["not_production"] != 1 {
		t.Fatal("individual analyst verdicts win over path rules")
	}

	root := t.TempDir()
	writeTree(t, root, map[string]string{"src/Dao.java": "class Dao {\n  void run(HttpServletRequest request) throws Exception {\n    String raw = request.getParameter(\"q\");\n    String safe = CompanySql.clean(raw);\n    stmt.executeQuery(\"select * from t where n = '\" + safe + \"'\");\n  }\n}\n"})
	finding := chainFinding("src/Dao.java", 5, []ai.FindingChainNode{
		chainNode("source", "raw", "src/Dao.java", 3, `String raw = request.getParameter("q");`),
		chainNode("sink", "executeQuery", "src/Dao.java", 5, `stmt.executeQuery("select * from t where n = '" + safe + "'");`),
	})
	if result := newChainProofChecker(root, library).verify(finding); result.Status != proofStatusBroken || result.Break.Kind != "sanitized" {
		t.Fatalf("an approved learned sanitizer must stop taint in later scans: %+v", result)
	}
	if result := newChainProofChecker(root, builtinSecurityModelLibrary()).verify(finding); result.Status == proofStatusBroken {
		t.Fatalf("without the approved entry the custom sanitizer is unknown: %+v", result)
	}
	profile := buildDefenseProfile(root, nil, library)
	found := false
	for _, fact := range profile.Facts {
		if fact.Kind == "analyst_sanitizer" {
			found = true
		}
	}
	if !found {
		t.Fatal("approved sanitizers are surfaced to the model as defense facts")
	}
}
