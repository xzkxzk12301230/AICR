package scan

import (
	"context"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
)

// 2026-10-13 java scan: the csrf module's Java sources were not in the upload
// (only its JSP, web.xml and pom.xml), so the CSRF candidate could never be
// closed by a rerun but was reported as unfinished retrieval.
func TestResolverMarksModulesWithoutThatLanguageAsNotInScan(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"app/csrf/pom.xml":                         "<project/>",
		"app/csrf/src/main/webapp/index.jsp":       "<form method=\"post\" action=\"OrderServlet\"></form>",
		"app/csrf/src/main/webapp/WEB-INF/web.xml": "<web-app/>",
		"app/other/src/main/java/a/Other.java":     "class Other { void run() {} }",
	})
	r := newRepositoryEvidenceResolver(root, files, index)
	absent := "app/csrf/src/main/java/x/OrderServlet.java"
	out := r.resolve(context.Background(), ai.FindingInput{FilePath: "app/csrf/src/main/webapp/index.jsp", LineNumber: 1}, []ai.EvidenceRequest{{Kind: "source", FilePath: absent, Symbol: "OrderServlet", Line: 1}})
	if !containsTestString(out.Missing, "source_not_in_scan:"+absent) || !containsTestString(out.Missing, "outside_scan_selection:"+absent) {
		t.Fatalf("absent module source not identified: %+v", out.Missing)
	}
	for _, invented := range []string{"app/other/src/main/java/a/Missing.java", "elsewhere/Foo.java", "app/csrf/src/main/webapp/missing.jsp"} {
		if r.sourceTreeAbsent(invented) {
			t.Fatalf("%s is an invented name in a tree that has its language, not absent source", invented)
		}
	}
}

func sourceNotInScanFinding(withTrace bool) models.Finding {
	f := models.Finding{
		FilePath: "app/csrf/src/main/webapp/index.jsp", LineNumber: 13, CWE: "CWE-352", Title: "状态变更表单缺少 CSRF 令牌", Category: "CSRF",
		Scanner: "ai_llm", CodeSnippet: "<form method=\"post\" action=\"OrderServlet\">", VerificationStatus: "needs_review",
		MissingEvidence: `["source_not_in_scan:app/csrf/src/main/java/x/OrderServlet.java"]`,
	}
	if withTrace {
		f.FindingMetadata = recoveryTraceMetadata("", &ai.EvidenceRecoveryTrace{
			Stage: "analyzer", StopReason: ai.EvidenceStopSourceNotInScan,
			Steps: []ai.EvidenceRecoveryStep{{Round: 1, Missing: []string{"outside_scan_selection:app/csrf/src/main/java/x/OrderServlet.java", "source_not_in_scan:app/csrf/src/main/java/x/OrderServlet.java"}}},
		})
	}
	return f
}

func TestSourceNotInScanStaysReviewNotFailureOrFalsePositive(t *testing.T) {
	policy := findingEvidencePolicy{AutoRejectUnproven: true, SourceScopeComplete: true}
	f := sourceNotInScanFinding(true)
	if findingHasAutomatedVerificationFailure(f) || policy.autoRejectUnprovenForFinding(f) {
		t.Fatal("absent source counted as an unfinished stage or became auto-rejectable")
	}
	out := applyFindingEvidenceContractWithPolicy([]models.Finding{f}, policy)[0]
	if out.Status == "false_positive" || normalizeAgentVerificationStatus(out.VerificationStatus) != "needs_review" || !strings.Contains(out.VerificationReason, "app/csrf/src/main/java/x/OrderServlet.java") {
		t.Fatalf("absent source was closed or left unexplained: status=%s verification=%s reason=%s", out.Status, out.VerificationStatus, out.VerificationReason)
	}
	if got := ClassifyManualReviewCandidate(out); got.Category != "coverage_required" {
		t.Fatalf("absent source not routed to coverage: %+v", got)
	}
	// A model-written label without the host trace earns nothing.
	if len(findingSourceNotInScanFiles(sourceNotInScanFinding(false))) != 0 || !policy.autoRejectUnprovenForFinding(sourceNotInScanFinding(false)) {
		t.Fatal("an unverified source_not_in_scan label escaped the evidence gate")
	}
}
