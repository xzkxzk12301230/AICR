package scan

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/services/ai"
)

func TestScan1102SymbolBeatsGuessedLineButNotExplicitInterval(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{"app/Query.php": "<?php\nnamespace App;\nclass Query {\n public function previous() { return 'wrong'; }\n\n public function buildQuery() { return 'correct'; }\n}\n"})
	r := newRepositoryEvidenceResolver(root, files, index)
	q := ai.EvidenceRequest{Kind: "source", FilePath: "app/Query.php", Symbol: "buildQuery", Line: 4}
	out := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{q})
	if !referencesCoverLine(out.References, q.FilePath, 6) {
		t.Fatal("guessed line selected neighbour", out)
	}
	if issues := r.lookupViolations(ai.FindingInput{}, []ai.EvidenceRequest{q}, out); len(issues) > 0 {
		t.Fatal(issues)
	}
	q.EndLine = 4
	out = r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{q})
	if !referencesCoverLine(out.References, q.FilePath, 4) {
		t.Fatal("explicit interval lost", out)
	}
}

func TestScan1102InheritedHealthChecksActualDeclaration(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"app/Base.php":  "<?php\nnamespace App;\nclass Base {\n public function validateRules() { return true; }\n}",
		"app/Child.php": "<?php\nnamespace App;\nclass Child extends Base {\n public function run() { return $this->validateRules(); }\n}",
	})
	r := newRepositoryEvidenceResolver(root, files, index)
	q := ai.EvidenceRequest{Kind: "source", FilePath: "app/Child.php", Symbol: "validateRules", Line: 4}
	out := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{q})
	if !referencesCoverLine(out.References, "app/Base.php", 4) {
		t.Fatal("inherited symbol dropped", out)
	}
	if issues := r.lookupViolations(ai.FindingInput{}, []ai.EvidenceRequest{q}, out); len(issues) > 0 {
		t.Fatal("parent delivery falsely flagged", issues)
	}
	out.References = nil
	out.RequestedReferences = nil
	out.Feedback = []string{"not found"}
	out.RequestStatuses = []ai.EvidenceRequestStatus{{Request: q, Status: "not_found", Missing: []string{"local_lookup_unresolved"}}}
	if len(r.lookupViolations(ai.FindingInput{}, []ai.EvidenceRequest{q}, out)) == 0 {
		t.Fatal("negative status hid real undelivered declaration")
	}
}

func TestScan1102VueTemplateIsNotFunctionButSinkRemains(t *testing.T) {
	code := "<template>\n {{ $t('Hello') }}\n <div v-html=\"policy\"/>\n</template>\n<script>\nfunction save() {\n return fetch('/save');\n}\n</script>"
	funcs := extractLogicFunctions(logicSourceSnapshot{path: "app/Index.vue", content: code}, "deep")
	if len(funcs) != 1 || funcs[0].name != "save" || funcs[0].startLine != 6 {
		t.Fatalf("wrong declarations: %+v", funcs)
	}
	executable := sourceExecutionRegions("app/Index.vue", code)
	if !strings.Contains(executable, "v-html") || !strings.Contains(executable, "policy") {
		t.Fatal("template sink coverage erased")
	}
	if strings.Count(sourceDeclarationRegions("app/Index.vue", code), "\n") != strings.Count(code, "\n") {
		t.Fatal("source coordinates changed")
	}
}

func TestScan1102PHPGlobalCallsAndClosuresRemainExplicitGaps(t *testing.T) {
	_, _, index := semanticFixture(t, map[string]string{"app/Service.php": "<?php\nnamespace App;\nclass Service {\n function a($items) {\n foreach ($items as $item) { collect($item); }\n if ($items) {} elseif (true) { trans('message'); }\n }\n function b() { return array_map(function($v) { return $v; }, []); }\n function c() { return $this->a([]); }\n}"})
	var first *semanticMethod
	for _, m := range index.methodsByFile["app/Service.php"] {
		if m.name == "a" {
			first = m
		}
	}
	if first == nil {
		t.Fatal("method missing")
	}
	globals := 0
	for _, c := range first.calls {
		if c.name == "foreach" || c.name == "elseif" {
			t.Fatal("keyword became call", c.name)
		}
		if c.name == "collect" || c.name == "trans" {
			globals++
			if c.receiverType != "" || !strings.HasPrefix(c.resolution, "global_function_unresolved:") {
				t.Fatal("global helper incorrectly bound to current class", c.resolution, c.receiverType)
			}
		}
	}
	if globals != 2 {
		t.Fatal("global calls silently removed", globals)
	}
	evidence := index.evidenceForUncached(ai.FindingInput{FilePath: "app/Service.php", LineNumber: 5})
	for _, gap := range evidence.Gaps {
		if strings.Contains(gap, "nested_execution_scope_not_resolved") {
			t.Fatal("unrelated closure poisoned this method", gap)
		}
	}
	if evidence.Complete {
		t.Fatal("unresolved global treated as proven implementation")
	}
}

func TestScan1102RequestFanoutPrioritizesSourceAndRetainsRemainder(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{"app/A.java": "class A { void run() {} }"})
	r := newRepositoryEvidenceResolver(root, files, index)
	var qs []ai.EvidenceRequest
	for i := 0; i < 108; i++ {
		qs = append(qs, ai.EvidenceRequest{Kind: "source", FilePath: fmt.Sprintf("guessed/%d.java", i)})
	}
	source := ai.EvidenceRequest{Kind: "source", FilePath: "app/A.java", Line: 1, EndLine: 1}
	qs = append(qs, source)
	out := r.resolve(context.Background(), ai.FindingInput{}, qs)
	if out.Complete || !referencesCoverLine(out.References, source.FilePath, 1) || len(out.RequestStatuses) != 24 || len(out.Continuations) != 85 {
		t.Fatal("fanout not bounded/preserved", len(out.RequestStatuses), len(out.Continuations), out.Complete)
	}
	accounted := map[ai.EvidenceRequest]bool{}
	for _, s := range out.RequestStatuses {
		accounted[s.Request] = true
	}
	for _, q := range out.Continuations {
		accounted[q] = true
	}
	if len(accounted) != len(qs) {
		t.Fatal("requests lost", len(accounted))
	}
	if len(r.lookupViolations(ai.FindingInput{}, qs, out)) != 0 {
		t.Fatal("deferred request treated as delivery defect")
	}
}

func TestScan1102DocumentNavigationRequiresManifestAndSelection(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"app/composer.json":                        `{"require":{"laravel/jetstream":"^5.0"}}`,
		"app/resources/js/Pages/PrivacyPolicy.vue": "<template><div v-html=\"policy\"/></template>",
		"app/resources/markdown/policy.md":         "# Actual policy",
		"other/resources/markdown/policy.md":       "UNRELATED",
	})
	r := newRepositoryEvidenceResolver(root, files, index)
	f := ai.FindingInput{FilePath: "app/resources/js/Pages/PrivacyPolicy.vue"}
	out := r.prepareDependencyFacts(context.Background(), []ai.FindingInput{f})[0]
	if out.RepositoryEvidence == nil || len(out.RepositoryEvidence.References) != 1 || out.RepositoryEvidence.References[0].Code != "# Actual policy" {
		t.Fatal("selected local content not supplied", out.RepositoryEvidence)
	}
	delete(r.allowed, "app/resources/markdown/policy.md")
	if len(r.applicationDocumentEvidence(f, r.dependencyFacts(f.FilePath))) != 0 {
		t.Fatal("selection expanded")
	}
	if len(r.applicationDocumentEvidence(f, nil)) != 0 {
		t.Fatal("framework guessed without manifest")
	}
}

func TestScan1102HealthGroupsPreserveFullDetails(t *testing.T) {
	gaps := []ScanHealthCount{{Key: "reference_not_found:one/Long.java#run", Count: 2, Previous: 1}, {Key: "reference_not_found:two/Other.java#run", Count: 3}, {Key: "chain_token_budget", Count: 1}}
	groups := groupedHealthGaps(gaps)
	if len(groups) != 2 || groups[0].Key != "reference_not_found" || groups[0].Count != 5 || groups[0].Previous != 1 {
		t.Fatal(groups)
	}
	report := ScanHealthReport{Chains: ScanHealthChains{Gaps: gaps, GapGroups: groups}}
	text := renderScanHealthMarkdown(report)
	if strings.Contains(text, "one/Long.java") || !strings.Contains(text, "reference_not_found") || len(report.Chains.Gaps) != 3 {
		t.Fatal("summary noisy or original details lost", text)
	}
}

func TestScan1102CWEFamiliesDoNotChangeExactVerdicts(t *testing.T) {
	rows := []ScanHealthVerdicts{{Class: "CWE-639", Confirmed: 1}, {Class: "CWE-862", Review: 2}, {Class: "CWE-89", Rejected: 1}}
	families := healthVerdictFamilies(rows)
	if len(families) != 2 || len(rows) != 3 || rows[0].Class != "CWE-639" || rows[1].Class != "CWE-862" {
		t.Fatal("exact class identity changed", rows, families)
	}
	found := false
	for _, f := range families {
		if f.Class == "访问控制" {
			found = f.Confirmed == 1 && f.Review == 2
		}
	}
	if !found {
		t.Fatal("presentation family not aggregated", families)
	}
}
