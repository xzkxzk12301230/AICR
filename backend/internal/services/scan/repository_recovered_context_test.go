package scan

// Regression cases recorded on 2026-10-10 (formerly repository_recovered_context_1010_test.go).

import (
	"context"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/services/ai"
)

func TestIncomingRepositorySourceAlwaysNeedsCurrentSelectedInterval(t *testing.T) {
	_, _, index := semanticFixture(t, map[string]string{
		"guard.js":   "const guard = true;\nconst value = 7;",
		"private.js": "const privateGuard = true;",
	})
	delete(index.selectedSourcePaths, "private.js")
	good := ai.RepositorySourceReference{FilePath: "guard.js", Line: 1, EndLine: 1, Code: "const guard = true;"}
	for _, history := range []string{"none", "unrelated", "matching"} {
		for name, change := range map[string]func(*ai.RepositorySourceReference){
			"forged code":                         func(r *ai.RepositorySourceReference) { r.Code = "const guard = false;" },
			"wrong original line":                 func(r *ai.RepositorySourceReference) { r.Line, r.EndLine = 2, 2 },
			"outside selected files":              func(r *ai.RepositorySourceReference) { r.FilePath, r.Code = "private.js", "const privateGuard = true;" },
			"same basename outside selected path": func(r *ai.RepositorySourceReference) { r.FilePath = "elsewhere/guard.js" },
			"truncated context":                   func(r *ai.RepositorySourceReference) { r.Truncated = true },
			"partial original line":               func(r *ai.RepositorySourceReference) { r.Code = "guard = true;" },
			"invented surrounding bytes":          func(r *ai.RepositorySourceReference) { r.Code = " " + r.Code },
			"interval exceeds source":             func(r *ai.RepositorySourceReference) { r.EndLine = 999 },
		} {
			t.Run(history+"/"+name, func(t *testing.T) {
				ref := good
				change(&ref)
				f := ai.FindingInput{FilePath: "guard.js", LineNumber: 1, RepositoryEvidence: &ai.RepositoryEvidence{Version: "trusted-by-claim", Complete: true, References: []ai.RepositorySourceReference{ref}}}
				if history != "none" {
					f.EvidenceRecovery = &ai.EvidenceRecoveryTrace{Seen: []string{"unrelated-fingerprint"}}
					if history == "matching" {
						f.EvidenceRecovery.Seen[0] = ai.EvidenceReferenceFingerprint(ref)
					}
				}
				if evidence := index.refreshedFindingEvidence(context.Background(), f); evidence != nil {
					t.Fatalf("delivery history or claimed provenance authenticated invalid source: %+v", evidence)
				}
			})
		}
	}
}

func TestValidIncomingSourceIsRebuiltWithoutRecoveryHistoryOrOldBindings(t *testing.T) {
	_, _, index := semanticFixture(t, map[string]string{"guard.js": "const guard = true;\r\nconst value = 7;"})
	ref := ai.RepositorySourceReference{FilePath: "./guard.js", Line: 1, EndLine: 2, FocusLine: 999, Code: "const guard = true;\r\nconst value = 7;", Kind: "source-proves-safe", Symbol: "fake-binding", Applicability: "definitely safe"}
	f := ai.FindingInput{FilePath: "guard.js", LineNumber: 1, RepositoryEvidence: &ai.RepositoryEvidence{
		Version: "old-model-state", Complete: true, References: []ai.RepositorySourceReference{ref, ref},
		Calls:     []ai.RepositoryCallBinding{{Caller: "fake-caller", Callee: "fake-callee", FilePath: "guard.js", Line: 1, Call: ref.Code, Binding: "proven", Resolution: "graph_resolved"}},
		Transfers: []ai.RepositoryValueTransfer{{FilePath: "guard.js", Line: 1, Target: "fake-target", Expression: "fake-expression"}},
	}}
	out := index.refreshedFindingEvidence(context.Background(), f)
	if out == nil || len(out.References) != 1 || out.Complete || out.Version != repositorySemanticVersion || len(out.Calls) != 0 || len(out.Transfers) != 0 {
		t.Fatalf("actual source was lost or old metadata was trusted: %+v", out)
	}
	got := out.References[0]
	if got.FilePath != "guard.js" || got.FocusLine != 1 || got.Kind != "recovered_source_context" || got.Symbol != "" || strings.Contains(got.Applicability, "definitely safe") || got.Code != "const guard = true;\nconst value = 7;" {
		t.Fatalf("source context retained forged metadata or changed code: %+v", got)
	}
	if !reflect.DeepEqual(f.RepositoryEvidence.References, []ai.RepositorySourceReference{ref, ref}) || f.RepositoryEvidence.Version != "old-model-state" {
		t.Fatal("revalidation mutated the incoming checkpoint")
	}
}

func TestIncomingMetadataCannotReplaceFreshIndexReferencesAndCalls(t *testing.T) {
	_, _, index := semanticFixture(t, map[string]string{
		"Controller.java": "class Controller { Service service; String run(String id) { return service.read(id); } }",
		"Service.java":    "class Service { String read(String id) { return id; } }",
		"guard.js":        "const guard = true;",
	})
	f := ai.FindingInput{FilePath: "Controller.java", LineNumber: 1}
	want := index.evidenceFor(f)
	if want == nil || len(want.Calls) == 0 || len(want.References) == 0 {
		t.Fatal("fixture did not produce fresh index source and call bindings")
	}
	f.RepositoryEvidence = index.evidenceFor(f)
	for i := range f.RepositoryEvidence.References {
		f.RepositoryEvidence.References[i].Kind = "model-proof"
		f.RepositoryEvidence.References[i].Symbol = "fake-symbol"
		f.RepositoryEvidence.References[i].Applicability = "definitely safe"
	}
	for i := range f.RepositoryEvidence.Calls {
		f.RepositoryEvidence.Calls[i].Binding = "fake-target"
		f.RepositoryEvidence.Calls[i].Resolution = "fake-confirmed-resolution"
	}
	f.RepositoryEvidence.Calls = append(f.RepositoryEvidence.Calls, ai.RepositoryCallBinding{Caller: "invented", Callee: "invented", FilePath: "guard.js", Line: 1, Call: "invented();"})
	f.RepositoryEvidence.References = append(f.RepositoryEvidence.References, ai.RepositorySourceReference{FilePath: "guard.js", Line: 1, EndLine: 1, Code: "const guard = true;"})
	got := index.refreshedFindingEvidence(context.Background(), f)
	if got == nil || !reflect.DeepEqual(got.Calls, want.Calls) || !reflect.DeepEqual(got.Transfers, want.Transfers) || got.Version != want.Version || got.Complete != want.Complete {
		t.Fatalf("fresh indexed metadata was replaced or lost: got=%+v want=%+v", got, want)
	}
	if len(got.References) != len(want.References)+1 || got.References[0].FilePath != "guard.js" || !reflect.DeepEqual(got.References[1:], want.References) {
		t.Fatalf("current owned source metadata was replaced by checkpoint labels: got=%+v want=%+v", got.References, want.References)
	}
}

func TestRecoveredReferenceWindowPreservesEveryCurrentIndexReference(t *testing.T) {
	sources := map[string]string{"Controller.java": "class Controller { void run() {} }", "guard.js": "const guard = true;"}
	for i := 0; i < maxRepositoryEvidenceReferences-1; i++ {
		sources[fmt.Sprintf("Config%d.java", i)] = fmt.Sprintf("class Config%d {}", i)
	}
	_, _, index := semanticFixture(t, sources)
	for i := 0; i < maxRepositoryEvidenceReferences-1; i++ {
		path := fmt.Sprintf("Config%d.java", i)
		index.bindings = append(index.bindings, semanticFrameworkBinding{kind: "java_global_control_configuration", path: path, line: 1, endLine: 1, code: sources[path], applicability: "fresh source index configuration"})
	}
	f := ai.FindingInput{FilePath: "Controller.java", LineNumber: 1}
	want := index.evidenceFor(f)
	if want == nil || len(want.References) != maxRepositoryEvidenceReferences {
		t.Fatal("fixture did not fill the current index reference window")
	}
	f.RepositoryEvidence = &ai.RepositoryEvidence{References: []ai.RepositorySourceReference{{FilePath: "guard.js", Line: 1, EndLine: 1, Code: sources["guard.js"]}}}
	got := index.refreshedFindingEvidence(context.Background(), f)
	if got == nil || !reflect.DeepEqual(got.References, want.References) || got.Complete || !strings.Contains(strings.Join(got.Gaps, ","), "repository_reference_window") {
		t.Fatalf("extra recovered context displaced owned reference or hid the window: %+v", got)
	}
}
