package ai

// Regression cases recorded on 2026-09-21 (formerly evidence_scope_0921_test.go).

import "testing"

func TestRecoveryFallbackDoesNotInventFrameworkObligations(t *testing.T) {
	for _, f := range []FindingInput{{Title: "DOM XSS", FilePath: "translate.js", LineNumber: 5484}, {Title: "对象级越权", FilePath: "controller.js", LineNumber: 8}} {
		q := recoveryRequests(f, findingVerificationDecision{VerificationStatus: "needs_review"})
		if len(q) != 1 || q[0].Kind != "source" || q[0].Line != f.LineNumber {
			t.Fatalf("invented obligations: %+v", q)
		}
	}
	// Explicit model requests still matter; removing generic defaults must not
	// erase a real unresolved database condition.
	q := recoveryRequests(FindingInput{}, findingVerificationDecision{VerificationStatus: "needs_review", EvidenceRequests: []EvidenceRequest{{Kind: "database_constraint", Symbol: "orders"}}})
	if len(q) != 1 || q[0].Symbol != "orders" {
		t.Fatalf("explicit gap hidden: %+v", q)
	}
}

func TestConfirmerDoesNotDeferAlreadyAdmittedReviewCandidates(t *testing.T) {
	var findings []FindingInput
	for i := 0; i < 200; i++ {
		findings = append(findings, FindingInput{Title: "SQL注入", Severity: "high", CWE: "CWE-89", VerificationStatus: "needs_review", Scanner: "semgrep", FilePath: "Query.java", LineNumber: 3, Source: "input", Sink: "query", CodeSnippet: "query(input)"})
	}
	if got := confirmationReviewLimit(findings); got != len(findings) {
		t.Fatalf("hidden review cutoff: %d", got)
	}
}
