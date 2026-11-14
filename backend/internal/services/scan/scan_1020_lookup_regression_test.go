package scan

import (
	"context"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/services/ai"
)

func TestScan1020ControllerSourceCannotBecomeSameNamedServiceMethod(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"erp/src/DepotController.java": "class DepotController {\n void update() { requireOwner(); service.updateDepot(); }\n}",
		"erp/src/DepotService.java":    "class DepotService {\n void updateDepot() { mapper.update(); }\n}",
	})
	r := newRepositoryEvidenceResolver(root, files, index)
	q := ai.EvidenceRequest{Kind: "source", FilePath: "erp/src/DepotController.java", Symbol: "updateDepot"}
	out := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{q})
	if out.Complete || len(out.References) == 0 || out.RequestStatuses[0].Status != "not_found" || !strings.Contains(strings.Join(out.Feedback, " "), "update") {
		t.Fatalf("wrong controller method did not return actual inventory: %+v", out)
	}
	for _, ref := range out.References {
		if ref.FilePath != q.FilePath {
			t.Fatalf("service silently substituted for controller: %+v", ref)
		}
	}
	// An explicit callee request still permits unique declaration correction.
	q.Kind = "service_callee"
	out = r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{q})
	if !out.Complete || len(out.References) != 1 || out.References[0].FilePath != "erp/src/DepotService.java" {
		t.Fatalf("callee navigation regressed: %+v", out)
	}
}

func TestScan1020LookupStatusesFollowRequestProvenance(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"backend/src/adminController/index.js": "module.exports = {read: true};",
		"backend/src/Item.java":                "class Item {\n void save() { persist(); }\n void read() { load(); }\n}",
	})
	r := newRepositoryEvidenceResolver(root, files, index)
	requests := []ai.EvidenceRequest{
		{Kind: "source", FilePath: "backend/src/adminController/index.js", Symbol: "adminController", Line: 1, EndLine: 1},
		{Kind: "source", FilePath: "backend/src/adminController/read.js"},
		{Kind: "source", FilePath: "backend/src/Item.java", Symbol: "save"},
		{Kind: "source", FilePath: "backend/src/Item.java", Symbol: "missing"},
		{Kind: "source", FilePath: "backend/src/Item.java", Symbol: "save"},
	}
	out := r.resolve(context.Background(), ai.FindingInput{}, requests)
	for i, want := range []string{"supplied", "not_found", "supplied", "not_found", "supplied"} {
		s := out.RequestStatuses[i]
		if s.Request != requests[i] || s.Status != want {
			t.Fatalf("request %d was contaminated: %+v", i, out.RequestStatuses)
		}
		if want == "supplied" && len(s.Missing) > 0 {
			t.Fatalf("unrelated diagnostic assigned: %+v", s)
		}
	}
	if len(out.RequestStatuses[2].Targets) != 1 || out.RequestStatuses[2].Targets[0].Line != 2 {
		t.Fatalf("different intervals in the same file became targets: %+v", out.RequestStatuses[2])
	}
}

func TestScan1020CorrectedTargetsRemainAssociatedInMixedBatch(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"erp/src/RoleService.java": "class RoleService {\n int roleFor(int id) { return 1; }\n}",
		"erp/src/Other.java":       "class Other {\n void execute() {}\n}",
	})
	r := newRepositoryEvidenceResolver(root, files, index)
	qs := []ai.EvidenceRequest{
		{Kind: "service_callee", FilePath: "erp/src/Other.java", Symbol: "roleFor"},
		{Kind: "source", FilePath: "erp/src/missing.java"},
	}
	out := r.resolve(context.Background(), ai.FindingInput{}, qs)
	if out.Complete || out.RequestStatuses[0].Status != "supplied" || len(out.RequestStatuses[0].Targets) != 1 || out.RequestStatuses[0].Targets[0].FilePath != "erp/src/RoleService.java" || out.RequestStatuses[1].Status != "not_found" {
		t.Fatalf("correction identity lost in failed batch: %+v", out)
	}
	f := ai.FindingInput{EvidenceRecovery: &ai.EvidenceRecoveryTrace{}}
	for _, ref := range out.References {
		f.EvidenceRecovery.Seen = append(f.EvidenceRecovery.Seen, ai.EvidenceReferenceFingerprint(ref))
	}
	again := r.resolve(context.Background(), f, qs)
	if again.RequestStatuses[0].Status != "already_supplied" || again.RequestStatuses[1].Status != "not_found" {
		t.Fatalf("historical corrected source lost: %+v", again.RequestStatuses)
	}
}

func TestScan1020LookupWindowDoesNotMarkEarlierRequestPartial(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"Small.java": "class Small { void run() {} }",
		"Large.java": "class Large {\n" + strings.Repeat("// source line\n", 1800) + "}",
	})
	r := newRepositoryEvidenceResolver(root, files, index)
	qs := []ai.EvidenceRequest{
		{Kind: "source", FilePath: "Small.java", Line: 1, EndLine: 1},
		{Kind: "source", FilePath: "Large.java", Line: 1, EndLine: 1802},
	}
	out := r.resolve(context.Background(), ai.FindingInput{}, qs)
	if out.Complete || out.RequestStatuses[0].Status != "supplied" || out.RequestStatuses[1].Status != "partial" || len(out.Continuations) == 0 {
		t.Fatalf("window status leaked across requests: %+v", out.RequestStatuses)
	}
	for _, target := range out.RequestStatuses[1].Targets {
		if target.FilePath != "Large.java" {
			t.Fatalf("unrelated continuation: %+v", target)
		}
	}
}

func TestScan1020ExpandedSymbolListKeepsOriginalRequestIdentity(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"Item.java": "class Item {\n void save() {}\n void read() {}\n}",
	})
	r := newRepositoryEvidenceResolver(root, files, index)
	q := ai.EvidenceRequest{Kind: "source", FilePath: "Item.java", Symbol: "save(), read()"}
	out := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{q})
	if len(out.RequestStatuses) != 1 || out.RequestStatuses[0].Request != q || out.RequestStatuses[0].Status != "supplied" || len(out.RequestStatuses[0].Targets) != 2 {
		t.Fatalf("expanded symbols lost origin: %+v", out)
	}
}

func TestScan1020VueContinuationDoesNotReexpandProducerGraph(t *testing.T) {
	page := "site/resources/js/Pages/Vault/Files/Index.vue"
	root, files, index := semanticFixture(t, map[string]string{
		page: "<template>\n<a :href=\"data.url\">Files</a>\n</template>",
		"site/app/Http/Controllers/FilesController.php": `<?php
use Inertia\Inertia;
class FilesController {
 public function index() { return Inertia::render('Vault/Files/Index', ['data' => 'source']); }
}`,
	})
	r := newRepositoryEvidenceResolver(root, files, index)
	initial := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{{Kind: "source", FilePath: page, Line: 1}})
	producer := false
	for _, ref := range initial.References {
		producer = producer || ref.Kind == "inertia_page_producer"
	}
	if !producer {
		t.Fatal("fixture must expose the real producer on the initial query")
	}
	continued := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{{Kind: "source", FilePath: page, Line: 2, EndLine: 2}})
	if !continued.Complete || len(continued.References) != 1 || continued.References[0].FilePath != page || continued.References[0].Line != 2 || continued.References[0].EndLine != 2 {
		t.Fatalf("exact continuation reopened producer graph: %+v", continued)
	}
}
