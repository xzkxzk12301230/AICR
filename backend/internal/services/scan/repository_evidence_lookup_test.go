package scan

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
)

func TestEvidenceLookupFindsLateSourceInAlreadyIncludedFile(t *testing.T) {
	code := "class Service {\n" + strings.Repeat("// many unrelated lines\n", 180) + "String realQuery(String input) { return input; }\n}"
	root, files, index := semanticFixture(t, map[string]string{"Service.java": code})
	resolver := newRepositoryEvidenceResolver(root, files, index)
	got := resolver.resolve(context.Background(), ai.FindingInput{FilePath: "Service.java", LineNumber: 2}, []ai.EvidenceRequest{{Kind: "service_callee", Symbol: "realQuery"}})
	if len(got.References) != 1 || got.References[0].Line != 182 || !strings.Contains(got.References[0].Code, "realQuery") {
		t.Fatalf("missed source outside initial shard: %#v", got)
	}
}
func TestEvidenceLookupRefusesUnknownPathsAndReportsUnresolved(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{"Service.java": "class Service { String query(String s) { return s; } }"})
	resolver := newRepositoryEvidenceResolver(root, files, index)
	for _, request := range []ai.EvidenceRequest{{Kind: "source", FilePath: "../outside.java", Line: 1}, {Kind: "source", FilePath: "F:/private.java", Line: 1}, {Kind: "service_callee", Symbol: "MissingService"}, {Kind: "shell", Symbol: "whoami"}} {
		result := resolver.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{request})
		if result.Complete || len(result.References) != 0 || len(result.Missing) == 0 {
			t.Fatalf("unresolved or unsafe lookup hidden: %#v", result)
		}
	}
}

func TestEvidenceLookupResolvesReceiverNameWithinExactImplementationFile(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"PortalService.java": "class PortalService {\n  void delByAlias(String alias) { delete(alias); }\n}",
	})
	resolver := newRepositoryEvidenceResolver(root, files, index)
	got := resolver.resolve(context.Background(), ai.FindingInput{FilePath: "PortalService.java", LineNumber: 2}, []ai.EvidenceRequest{{Kind: "service_callee", Symbol: "portalService.delByAlias", FilePath: "PortalService.java", Line: 2}})
	if !got.Complete || len(got.References) == 0 || !strings.Contains(got.References[0].Code, "delByAlias") {
		t.Fatalf("receiver-qualified method in its implementation file was unresolved: %#v", got)
	}
}

func TestEvidenceLookupSourceLineDoesNotRequireVariableDeclaration(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"caller.js": "function call(obj) {\n  eval(obj.callback);\n}\n",
	})
	resolver := newRepositoryEvidenceResolver(root, files, index)
	got := resolver.resolve(context.Background(), ai.FindingInput{FilePath: "caller.js", LineNumber: 2}, []ai.EvidenceRequest{{Kind: "source", Symbol: "obj.callback", FilePath: "caller.js", Line: 2}})
	if !got.Complete || len(got.References) == 0 || !strings.Contains(got.References[0].Code, "obj.callback") {
		t.Fatalf("source location was mistaken for a missing declaration: %#v", got)
	}
}

func TestEvidenceLookupExplainsUnaddressableGenericServiceRequest(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{"Service.java": "class Service { void run() {} }"})
	resolver := newRepositoryEvidenceResolver(root, files, index)
	got := resolver.resolve(context.Background(), ai.FindingInput{FilePath: "Service.java", LineNumber: 1}, []ai.EvidenceRequest{{Kind: "service_callee"}})
	if got.Complete || len(got.Feedback) == 0 || !strings.Contains(strings.Join(got.Feedback, " "), "准确 receiver.method") {
		t.Fatalf("generic request did not obtain an actionable correction: %#v", got)
	}
}

func TestRecordedSourceTargetsWithMisleadingLineHints(t *testing.T) {
	pad := strings.Repeat("\n", 250)
	root, files, index := semanticFixture(t, map[string]string{
		"common.php":   "<?php\n" + pad + "function put_image($item) {\n return $item;\n}\n",
		"form.vue":     "<template><p>const formContent = example</p></template>\n<script setup>\n" + pad + "const formContent = {};\n</script>",
		"route.php":    "<?php\n" + pad + "// first line of requested interval\n// last line of requested interval\n",
		"Example.java": "class Example {\n" + pad + "  static final int MAX_ITEMS = 12;\n}",
		"parser.js":    "class Lexer {}\n" + pad + "Lexer.prototype.next = function () {\n  return 42;\n};",
		"carousel.vue": "<template>\n" + pad + "<swiper :items='items'/>\n</template>\n<script setup>\nconst items = []\n</script>",
	})
	r := newRepositoryEvidenceResolver(root, files, index)
	for _, tc := range []struct {
		q        ai.EvidenceRequest
		expected string
	}{
		{ai.EvidenceRequest{Kind: "source", FilePath: "common.php", Symbol: "put_image", Line: 1}, "return $item;"},
		{ai.EvidenceRequest{Kind: "source", FilePath: "form.vue", Symbol: "formContent", Line: 1}, "const formContent = {};"},
		{ai.EvidenceRequest{Kind: "source", FilePath: "Example.java", Symbol: "MAX_ITEMS", Line: 3}, "static final int MAX_ITEMS"},
		{ai.EvidenceRequest{Kind: "source", FilePath: "parser.js", Symbol: "Lexer.prototype.next", Line: 3}, "return 42;"},
		{ai.EvidenceRequest{Kind: "source", FilePath: "carousel.vue", Symbol: "swiper", Line: 1}, "<swiper"},
		{ai.EvidenceRequest{Kind: "thinkphp_route", FilePath: "route.php", Symbol: "optional_label", Line: 252, EndLine: 253}, "last line of requested interval"},
	} {
		got := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{tc.q})
		found := false
		for _, ref := range got.References {
			found = found || ref.FilePath == tc.q.FilePath && strings.Contains(ref.Code, tc.expected)
		}
		if !found {
			t.Fatalf("%+v did not deliver %q: %v", tc.q, tc.expected, got.Missing)
		}
	}
}
func TestCappedCallerStillDeliversIndexedCallSite(t *testing.T) {
	code := "class Jobs {\n void run() {\n" + strings.Repeat("// padding\n", 270) + "  refresh();\n }\n void refresh() {}\n}"
	root, files, index := semanticFixture(t, map[string]string{"Jobs.java": code})
	r := newRepositoryEvidenceResolver(root, files, index)
	f := ai.FindingInput{CandidateID: "job-a", FilePath: "Jobs.java"}
	r.pageLedger(f, "Jobs.java").capped = true
	requests := []ai.EvidenceRequest{{Kind: "callers", FilePath: "Jobs.java", Symbol: "Jobs#refresh"}}
	got := r.resolve(context.Background(), f, requests)
	if got.Complete || !referencesCoverLine(got.References, "Jobs.java", 273) || len(r.lookupViolations(f, requests, got)) != 0 {
		t.Fatalf("capped caller lost its indexed call site or claimed completion: %+v", got.RequestStatuses)
	}
}

func TestPHPRouteAndDocumentedMethodLookupsKeepTheirOriginalTargets(t *testing.T) {
	filesByPath := map[string]string{
		"app/demo/route/routes.php":       "<?php\nuse think\\facade\\Route;\n" + strings.Repeat("\n", 120) + "Route::get('list', 'Catalog/items');\n",
		"app/demo/controller/Catalog.php": "<?php\nnamespace app\\demo\\controller;\nclass Catalog { public function items() {} }",
		"Service.php":                     "<?php\n" + strings.Repeat("\n", 90) + "/** @method findItem($id) */\nclass Service { public function unrelated() {} }",
	}
	root, files, index := semanticFixture(t, filesByPath)
	r := newRepositoryEvidenceResolver(root, files, index)
	for _, q := range []ai.EvidenceRequest{
		{Kind: "thinkphp_route", FilePath: "app/demo/route/routes.php", Symbol: "Catalog#items", Line: 1},
		{Kind: "source", FilePath: "Service.php", Symbol: "Service#findItem", Line: 1},
	} {
		got := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{q})
		line := 123
		if q.FilePath == "Service.php" {
			line = 92
			if got.Complete || len(got.Missing) == 0 {
				t.Fatal("a PHPDoc annotation was treated as an implementation")
			}
		}
		if !referencesCoverLine(got.References, q.FilePath, line) {
			t.Fatalf("original target missing for %+v: %+v", q, got.RequestStatuses)
		}
	}
}

func TestEvidenceRecoveryPersistsAndBlocksFalsePositiveFinalization(t *testing.T) {
	trace := &ai.EvidenceRecoveryTrace{Version: "v1", Blocked: true, StopReason: "request_budget_exhausted"}
	original := `{"repository_semantics":{"version":"p1"},"other":true}`
	metadata := recoveryTraceMetadata(original, trace)
	if recoveryTraceFromMetadata(metadata) == nil || !strings.Contains(metadata, "repository_semantics") {
		t.Fatal("trace metadata lost")
	}
	missing, _ := json.Marshal([]string{"evidence_closure_incomplete:request_budget_exhausted"})
	f := models.Finding{FilePath: "Controller.java", LineNumber: 3, Title: "SQL注入", Category: "SQL注入", CWE: "CWE-89", Scanner: "ai_llm", Status: "open", VerificationStatus: "needs_review", FindingMetadata: metadata, MissingEvidence: string(missing), CodeSnippet: "db.query(sql);"}
	out := applyFindingEvidenceContractWithPolicy([]models.Finding{f}, findingEvidencePolicy{AutoRejectUnproven: true, SourceScopeComplete: true})
	if out[0].VerificationStatus == "rejected" || out[0].Status == "false_positive" {
		t.Fatal("incomplete closure became false positive")
	}
	classification := ClassifyManualReviewCandidate(out[0])
	if classification.Eligible || classification.Category != "rerun_required" {
		t.Fatalf("failure sent to human review: %#v", classification)
	}
}
