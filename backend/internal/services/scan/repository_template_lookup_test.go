package scan

import (
	"context"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/services/ai"
)

func TestTemplateRequestLocatesOnlyUniqueSelectedTemplateAndKeepsActualSource(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"backend/src/helpers.js":                "const pug = require('pug'); module.exports = value => pug.renderFile(value);",
		"backend/src/pdf/templates/invoice.pug": "html\n  body\n    img(src=icon)",
		"other/src/pdf/templates/invoice.pug":   "html\n  body\n    p unrelated",
	})
	r := newRepositoryEvidenceResolver(root, files, index)
	f := ai.FindingInput{FilePath: "backend/src/helpers.js"}
	out := r.resolve(context.Background(), f, []ai.EvidenceRequest{{Kind: "source", FilePath: "backend/src/pdf/invoice.pug", Symbol: "icon", Line: 1}})
	if !out.Complete || len(out.References) != 1 || out.References[0].FilePath != "backend/src/pdf/templates/invoice.pug" || out.References[0].Code != "html\n  body\n    img(src=icon)" {
		t.Fatalf("unique selected template not supplied faithfully: %+v", out)
	}
	if !strings.Contains(strings.Join(out.Feedback, " "), "不证明") {
		t.Fatal("location lookup claimed runtime applicability")
	}
}

func TestTemplateRequestNeverReincludesExcludedOrAmbiguousTemplate(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"backend/src/helpers.js":        "module.exports = value => value;",
		"backend/src/pdf/a/invoice.pug": "p one",
		"backend/src/pdf/b/invoice.pug": "p two",
	})
	f := ai.FindingInput{FilePath: "backend/src/helpers.js"}
	q := ai.EvidenceRequest{Kind: "source", FilePath: "backend/src/pdf/invoice.pug", Line: 1}
	r := newRepositoryEvidenceResolver(root, files, index)
	if _, corrected := r.correctSelectedTemplateRequest(f, q); corrected {
		t.Fatal("ambiguous template arbitrarily picked")
	}
	out := r.resolve(context.Background(), f, []ai.EvidenceRequest{q})
	if out.Complete || !strings.Contains(strings.Join(out.Missing, " "), "inventory_not_found:backend/src/pdf/invoice.pug") {
		t.Fatal("ambiguous missing path treated as resolved", out)
	}
	filtered := filterSelectedFiles(root, files, `{"exclude_patterns":["**/pdf/**"]}`)
	r = newRepositoryEvidenceResolver(root, filtered, index)
	out = r.resolve(context.Background(), f, []ai.EvidenceRequest{q})
	if out.Complete {
		t.Fatal("excluded template treated as complete")
	}
	for _, ref := range out.References {
		if selectedTemplateFile(ref.FilePath) {
			t.Fatal("excluded source read", ref.FilePath)
		}
	}
	if !strings.Contains(strings.Join(out.Feedback, " "), "扫描清单中没有可提供的模板") {
		t.Fatal("missing uploaded/selected source was not distinguished", out)
	}
}
