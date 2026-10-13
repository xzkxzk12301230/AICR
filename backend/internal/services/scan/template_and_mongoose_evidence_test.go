package scan

// Regression cases recorded on 2026-10-11 (formerly scan_1011_evidence_regression_test.go).

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/services/ai"
)

func TestPugTemplatesRemainSelectedAndAvailableToEvidenceRecovery(t *testing.T) {
	root, _, index := semanticFixture(t, map[string]string{
		"backend/src/helpers.js":      "const pug = require('pug'); module.exports = value => pug.renderFile('invoice.pug', value);",
		"backend/src/pdf/invoice.pug": "html\n  body\n    p= invoice.client.name",
		"backend/src/pdf/offer.pug":   "html\n  body\n    p= offer.client.name",
		"backend/src/pdf/quote.pug":   "html\n  body\n    p= quote.client.name",
		"backend/src/pdf/payment.pug": "html\n  body\n    p= payment.client.name",
	})
	files, err := collectFiles(root, "multi")
	if err != nil || len(files) != 5 {
		t.Fatalf("PDF templates were excluded from scan selection: files=%v err=%v", files, err)
	}
	r := newRepositoryEvidenceResolver(root, files, index)
	for _, name := range []string{"invoice", "offer", "quote", "payment"} {
		path := "backend/src/pdf/" + name + ".pug"
		out := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{{Kind: "source", FilePath: path, Line: 0}})
		original, readErr := os.ReadFile(filepath.Join(root, filepath.FromSlash(path)))
		if readErr != nil || !out.Complete || len(out.References) != 1 || out.References[0].Code != string(original) {
			t.Fatalf("selected PDF template unavailable: %s %+v err=%v", path, out, readErr)
		}
	}
	filtered := filterSelectedFiles(root, files, `{"exclude_patterns":["**/pdf/**"]}`)
	if len(filtered) != 1 {
		t.Fatalf("explicit template exclusions were ignored: %v", filtered)
	}
}

func TestEvidenceEOFNormalizationDoesNotAcceptInvalidStartOrInvertedRange(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{"backend/source.js": "const value = 1;\nmodule.exports = value;"})
	r := newRepositoryEvidenceResolver(root, files, index)
	for _, request := range []ai.EvidenceRequest{
		{Kind: "source", FilePath: "backend/source.js", Line: 3, EndLine: 80},
		{Kind: "source", FilePath: "backend/source.js", Line: 2, EndLine: 1},
		{Kind: "source", FilePath: "backend/source.js", Line: 0, EndLine: 80},
	} {
		out := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{request})
		if out.Complete || len(out.References) != 0 || !strings.Contains(strings.Join(out.Missing, " "), "line_out_of_range") {
			t.Fatalf("invalid interval was accepted: request=%+v result=%+v", request, out)
		}
	}
	out := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{{Kind: "source", FilePath: "backend/source.js", Line: 2, EndLine: 80}})
	if !out.Complete || len(out.References) != 1 || out.References[0].Line != 2 || out.References[0].EndLine != 2 || out.References[0].Code != "module.exports = value;" {
		t.Fatalf("EOF normalization expanded the requested start: %+v", out)
	}
}

func TestMongooseMapperQueryUsesActualRegistrationAndPreservesSourceContinuation(t *testing.T) {
	var lines []string
	for i := 0; i < 300; i++ {
		lines = append(lines, fmt.Sprintf("const field%d = %d;", i, i))
	}
	lines = append(lines, "module.exports = mongoose.model('Invoice', invoiceSchema);")
	code := strings.Join(lines, "\n")
	root, files, index := semanticFixture(t, map[string]string{
		"backend/src/models/appModels/Invoice.js": code,
		"backend/src/models/notes/Invoice.js":     "// mongoose.model('Invoice', schema);",
		"other/src/models/Invoice.js":             "module.exports = mongoose.model('Invoice', anotherSchema);",
	})
	r := newRepositoryEvidenceResolver(root, files, index)
	q := ai.EvidenceRequest{Kind: "mapper_query", FilePath: "backend/src/models/Invoice.js", Symbol: "Invoice", Line: 1, EndLine: 80}
	corrected, ok := r.correctModelDeclaration(context.Background(), q)
	if !ok || corrected.FilePath != "backend/src/models/appModels/Invoice.js" || corrected.Symbol != "" {
		t.Fatalf("actual model registration did not resolve mapper query: %+v", corrected)
	}
	q = ai.EvidenceRequest{Kind: "source", FilePath: corrected.FilePath, Symbol: "Invoice", Line: 241, EndLine: 301}
	unchanged, correctedAgain := r.correctModelDeclaration(context.Background(), q)
	if correctedAgain || unchanged.Line != 241 || unchanged.EndLine != 301 {
		t.Fatalf("exact continuation restarted at model file head: %+v", unchanged)
	}
	out := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{q})
	if !out.Complete || len(out.References) == 0 {
		t.Fatalf("model continuation failed: %+v", out)
	}
	for _, ref := range out.References {
		if ref.FilePath != corrected.FilePath || ref.Line < 241 || ref.EndLine > 301 {
			t.Fatalf("model continuation escaped requested interval: %+v", ref)
		}
	}
}

func TestMongooseRegistrationDoesNotUseRegexDataAsSource(t *testing.T) {
	for _, code := range []string{
		`const documentation = /mongoose.model('Invoice', schema)/;`,
		`function example() { return /mongoose.model('Invoice', schema)/; }`,
		`const choices = [/mongoose.model('Invoice', schema)/];`,
		`if (enabled) /mongoose.model('Invoice', schema)/.test(value);`,
		`const documentation = /[mongoose.model('Invoice', schema)/]/;`,
		`void /mongoose.model('Invoice', schema)/;`,
		`const type = typeof /mongoose.model('Invoice', schema)/;`,
	} {
		root, files, index := semanticFixture(t, map[string]string{"backend/src/models/notes/Invoice.js": code})
		r := newRepositoryEvidenceResolver(root, files, index)
		q := ai.EvidenceRequest{Kind: "mapper_query", FilePath: "backend/src/models/Invoice.js", Symbol: "Invoice"}
		if got, ok := r.correctModelDeclaration(context.Background(), q); ok || got != q {
			t.Fatalf("regex documentation became a real model declaration: %s %+v", code, got)
		}
	}
	// Division is an executable expression; a slash before an actual call must
	// not remove the registration. Strings containing slashes are data too.
	code := `const ratio = count / mongoose.model('Invoice', schema) / other; const url = '/sample/';`
	root, files, index := semanticFixture(t, map[string]string{"backend/src/models/appModels/Invoice.js": code})
	r := newRepositoryEvidenceResolver(root, files, index)
	if _, ok := r.correctModelDeclaration(context.Background(), ai.EvidenceRequest{Kind: "mapper_query", FilePath: "backend/src/models/Invoice.js", Symbol: "Invoice"}); !ok {
		t.Fatal("division removed an executable model registration")
	}
}
