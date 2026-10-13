package scan

// Regression cases recorded on 2026-10-10 (formerly scan_1010_window_regression_test.go).

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/services/ai"
)

func TestModelDirectoryWindowAdvancesAcrossSeenReferences(t *testing.T) {
	fixture := map[string]string{
		"backend/package.json":            `{}`,
		"backend/src/controllers/list.js": `const Model = mongoose.model(model);`,
	}
	want := map[string]bool{}
	for i := 0; i < 26; i++ {
		file := fmt.Sprintf("backend/src/models/appModels/Model%02d.js", i)
		fixture[file] = fmt.Sprintf("const schema = new mongoose.Schema({owner:String}); module.exports=mongoose.model('Model%02d',schema);", i)
		want[file] = true
	}
	root, files, idx := semanticFixture(t, fixture)
	r := newRepositoryEvidenceResolver(root, files, idx)
	f := ai.FindingInput{FilePath: "backend/src/controllers/list.js", EvidenceRecovery: &ai.EvidenceRecoveryTrace{}}
	requests := []ai.EvidenceRequest{{Kind: "model_scope", FilePath: "src/models", Symbol: "Model"}}
	collected := map[string]bool{}
	for round := 0; round < 8; round++ {
		out := r.resolve(context.Background(), f, requests)
		for _, ref := range out.References {
			if !want[ref.FilePath] {
				t.Fatalf("model query returned unrelated source: %+v", ref)
			}
			collected[ref.FilePath] = true
			f.EvidenceRecovery.Seen = append(f.EvidenceRecovery.Seen, ai.EvidenceReferenceFingerprint(ref))
		}
		if out.Complete {
			if len(collected) != len(want) {
				t.Fatalf("model lookup declared complete after %d/%d schemas in round %d: %+v", len(collected), len(want), round+1, out)
			}
			return
		}
		if len(out.References) == 0 {
			t.Fatalf("model window stopped progressing after %d/%d schemas: %+v", len(collected), len(want), out)
		}
	}
	t.Fatalf("model lookup never completed after retrieving %d/%d schemas", len(collected), len(want))
}

func TestCallerWindowReservesDeclarationAndAdvancesAcrossSeenReferences(t *testing.T) {
	const target = "backend/src/z-upload.js"
	fixture := map[string]string{
		"backend/package.json": `{}`,
		target:                 "const upload = (options) => {\nreturn buildStorage(options.entity);\n};\nmodule.exports = upload;",
	}
	want := map[string]bool{}
	for i := 0; i < 26; i++ {
		file := fmt.Sprintf("backend/src/a-caller-%02d.js", i)
		fixture[file] = fmt.Sprintf("const upload = require('./z-upload'); router.patch('/profile', upload({entity:'entity-%02d'}));", i)
		want[file] = true
	}
	root, files, idx := semanticFixture(t, fixture)
	r := newRepositoryEvidenceResolver(root, files, idx)
	f := ai.FindingInput{FilePath: target, EvidenceRecovery: &ai.EvidenceRecoveryTrace{}}
	requests := []ai.EvidenceRequest{{Kind: "source", FilePath: target, Symbol: "upload"}}
	collected := map[string]bool{}
	for round := 0; round < 8; round++ {
		out := r.resolve(context.Background(), f, requests)
		declaration := false
		for _, ref := range out.References {
			if ref.FilePath == target && strings.Contains(ref.Code, "buildStorage(options.entity)") {
				declaration = true
			} else if want[ref.FilePath] {
				collected[ref.FilePath] = true
			} else {
				t.Fatalf("caller lookup returned unrelated source: %+v", ref)
			}
			f.EvidenceRecovery.Seen = append(f.EvidenceRecovery.Seen, ai.EvidenceReferenceFingerprint(ref))
		}
		if round == 0 && !declaration {
			t.Fatalf("callers displaced the exact requested declaration: %+v", out)
		}
		if out.Complete {
			if len(collected) != len(want) {
				t.Fatalf("caller lookup declared complete after %d/%d callers in round %d: %+v", len(collected), len(want), round+1, out)
			}
			return
		}
		if len(out.References) == 0 {
			t.Fatalf("caller window stopped progressing after %d/%d callers: %+v", len(collected), len(want), out)
		}
	}
	t.Fatalf("caller lookup never completed after retrieving %d/%d callers", len(collected), len(want))
}

func TestCallerContextDoesNotDisplaceOtherRequestedSource(t *testing.T) {
	const first = "backend/src/a-upload.js"
	const second = "backend/src/z-second.js"
	fixture := map[string]string{
		"backend/package.json": `{}`,
		first:                  "const upload = (options) => {\nreturn buildStorage(options.entity);\n};\nmodule.exports = upload;",
		second:                 "const second = () => {\nreturn verifyExactSecondSource();\n};\nmodule.exports = second;",
	}
	for i := 0; i < 26; i++ {
		fixture[fmt.Sprintf("backend/src/b-caller-%02d.js", i)] = "const upload = require('./a-upload'); upload({entity:'admin'});"
	}
	root, files, idx := semanticFixture(t, fixture)
	r := newRepositoryEvidenceResolver(root, files, idx)
	out := r.resolve(context.Background(), ai.FindingInput{FilePath: first}, []ai.EvidenceRequest{
		{Kind: "source", FilePath: first, Symbol: "upload"},
		{Kind: "source", FilePath: second, Symbol: "second"},
	})
	got := map[string]bool{}
	for _, ref := range out.References {
		got[ref.FilePath] = true
	}
	if !got[first] || !got[second] {
		t.Fatalf("caller context displaced one of the two exact source requests: %+v", out)
	}
}
