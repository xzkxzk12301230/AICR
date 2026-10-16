package scan

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/services/ai"
)

func violationKinds(v []LookupViolation) []string {
	var kinds []string
	for _, x := range v {
		kinds = append(kinds, x.Kind)
	}
	return kinds
}

func longQuoteTemplate() string {
	var quote strings.Builder
	quote.WriteString("html\n  head\n    style.\n      .logo { background-image: url(logo.png); }\n")
	for i := 0; i < 200; i++ {
		fmt.Fprintf(&quote, "      .col-%d { width: 25%%; }\n", i)
	}
	quote.WriteString("  body\n    img(src=helpers.image(settings.logo))\n")
	return quote.String()
}

// The answers found by hand in earlier exports are flagged; today's resolver
// answer to the same request is not.
func TestLookupInvariantsFlagHistoricalAnswers(t *testing.T) {
	r := referenceFixture(t, map[string]string{
		webSecurityConfigPath:                  webSecurityConfigSource,
		"app/backend/src/helpers.js":           "exports.image = (name) => fs.readFileSync(`./public/images/photos/${name}.jpg`);\n",
		"app/backend/src/pdf/Quote.pug":        longQuoteTemplate(),
		"app/frontend/src/pages/Order.jsx":     "import OrderForm from '@/forms/OrderForm';\n",
		"app/frontend/src/forms/OrderForm.jsx": "export default function OrderForm() { return null; }\n",
	})
	lines := strings.Split(webSecurityConfigSource, "\n")
	cases := []struct {
		name      string
		f         ai.FindingInput
		request   ai.EvidenceRequest
		old       ai.EvidenceLookupResult
		want      string
		guardOnly bool // no export so far had a case today's resolver misses
	}{
		{name: "1014 java class header", f: ai.FindingInput{FilePath: webSecurityConfigPath, LineNumber: 15},
			request: ai.EvidenceRequest{Kind: "global_auth_config", Symbol: "demo.WebSecurityConfig", FilePath: webSecurityConfigPath, Line: 1, EndLine: 8},
			old: ai.EvidenceLookupResult{References: []ai.RepositorySourceReference{
				{FilePath: webSecurityConfigPath, Line: 9, EndLine: 12, Code: strings.Join(lines[8:12], "\n")},
				{FilePath: webSecurityConfigPath, Line: 14, EndLine: 17, Code: strings.Join(lines[13:17], "\n")}}},
			want: LookupLinesNotDelivered},
		{name: "1015 template styles for helpers.image", f: ai.FindingInput{FilePath: "app/backend/src/helpers.js", LineNumber: 1},
			request: ai.EvidenceRequest{Kind: "source", Symbol: "image", FilePath: "app/backend/src/pdf/Quote.pug", Line: 102},
			old: ai.EvidenceLookupResult{References: []ai.RepositorySourceReference{{FilePath: "app/backend/src/pdf/Quote.pug", Line: 1, EndLine: 202,
				Code: strings.Join(strings.Split(longQuoteTemplate(), "\n")[:202], "\n")}}},
			want: LookupSymbolNotDelivered},
		{name: "root-less path", f: ai.FindingInput{FilePath: "app/frontend/src/pages/Order.jsx", LineNumber: 1},
			request: ai.EvidenceRequest{Kind: "source", FilePath: "frontend/src/forms/OrderForm.jsx"},
			old:     ai.EvidenceLookupResult{Missing: []string{"outside_scan_selection:frontend/src/forms/OrderForm.jsx"}, Feedback: []string{"所请求路径未在扫描清单中找到"}},
			want:    LookupPathNotResolved},
		{name: "silent empty", f: ai.FindingInput{FilePath: "app/backend/src/helpers.js", LineNumber: 1},
			request: ai.EvidenceRequest{Kind: "service_callee", Symbol: "Missing"},
			want:    LookupSilentEmpty, guardOnly: true},
	}
	for _, c := range cases {
		got := r.lookupViolations(c.f, []ai.EvidenceRequest{c.request}, c.old)
		if len(got) != 1 || got[0].Kind != c.want {
			t.Errorf("%s: the historical answer was not flagged as %s: %+v", c.name, c.want, got)
		}
		if c.guardOnly {
			continue
		}
		now := r.resolve(context.Background(), c.f, []ai.EvidenceRequest{c.request})
		if v := r.lookupViolations(c.f, []ai.EvidenceRequest{c.request}, now); len(v) != 0 {
			t.Errorf("%s: today's answer violates %v: %+v", c.name, violationKinds(v), v)
		}
	}
}

// On 2026-10-16 the first version of these checks flagged 20 answers that
// did serve their request: line intervals that arrived whole, symbols used
// as labels of a location, and import bindings whose declaration is in
// another file.
func TestLookupInvariantsAcceptAnswersThatServeTheRequest(t *testing.T) {
	r := referenceFixture(t, map[string]string{webSecurityConfigPath: webSecurityConfigSource})
	lines := strings.Split(webSecurityConfigSource, "\n")
	ref := func(path string, first, last int, code []string) ai.RepositorySourceReference {
		return ai.RepositorySourceReference{FilePath: path, Line: first, EndLine: last, Code: strings.Join(code[first-1:last], "\n")}
	}
	create := "app/backend/src/controllers/appControllers/invoiceController/create.js"
	createLines := strings.Split("const increaseBySettingKey = require('@/middlewares/settings/increaseBySettingKey');\n\nconst create = async (req, res) => {\n  // increaseBySettingKey is called after save\n  await increaseBySettingKey({ settingKey: 'last_invoice_number' });\n};\nmodule.exports = create;\n", "\n")
	f := ai.FindingInput{FilePath: create, LineNumber: 5}
	cases := []struct {
		name    string
		request ai.EvidenceRequest
		answer  ai.EvidenceLookupResult
	}{
		{"interval delivered whole", ai.EvidenceRequest{Kind: "source", Symbol: "configureGlobal", FilePath: webSecurityConfigPath, Line: 9, EndLine: 12},
			ai.EvidenceLookupResult{References: []ai.RepositorySourceReference{ref(webSecurityConfigPath, 9, 12, lines)}}},
		{"interval past the end of the file", ai.EvidenceRequest{Kind: "source", FilePath: webSecurityConfigPath, Line: 14, EndLine: 400},
			ai.EvidenceLookupResult{References: []ai.RepositorySourceReference{ref(webSecurityConfigPath, 14, len(lines), lines)}}},
		{"symbol labels a delivered location", ai.EvidenceRequest{Kind: "source", Symbol: "create", FilePath: create, Line: 1, EndLine: 2},
			ai.EvidenceLookupResult{RequestedReferences: []ai.RepositorySourceReference{ref(create, 1, 2, createLines)}}},
		{"import binding with its use delivered", ai.EvidenceRequest{Kind: "source", Symbol: "increaseBySettingKey", FilePath: create},
			ai.EvidenceLookupResult{References: []ai.RepositorySourceReference{ref(create, 3, 6, createLines)}}},
	}
	for _, c := range cases {
		if v := r.lookupViolations(f, []ai.EvidenceRequest{c.request}, c.answer); len(v) != 0 {
			t.Errorf("%s: flagged %v: %+v", c.name, violationKinds(v), v)
		}
	}
}

func TestLookupInvariantsIgnoreModelGuessesAndPagedFiles(t *testing.T) {
	r := referenceFixture(t, nil)
	f := ai.FindingInput{FilePath: "app/frontend/src/forms/OrderForm.jsx", LineNumber: 1}
	// A label the file does not contain is the model's guess, not a host defect.
	guess := ai.EvidenceRequest{Kind: "source", Symbol: "orderSubmitHandler", FilePath: "app/frontend/src/forms/OrderForm.jsx"}
	answer := ai.EvidenceLookupResult{References: []ai.RepositorySourceReference{{FilePath: "app/frontend/src/forms/OrderForm.jsx", Line: 1, EndLine: 3, Code: "export default function OrderForm({ subTotal }) {"}}}
	if v := r.lookupViolations(f, []ai.EvidenceRequest{guess}, answer); len(v) != 0 {
		t.Fatalf("a guessed label was reported as a host defect: %+v", v)
	}
	// A file still being paged is not judged before its last page.
	page := ai.EvidenceRequest{Kind: "source", Symbol: "OrderForm", FilePath: "app/frontend/src/forms/OrderForm.jsx"}
	paged := ai.EvidenceLookupResult{References: []ai.RepositorySourceReference{{FilePath: "app/frontend/src/forms/OrderForm.jsx", Line: 2, EndLine: 3, Code: "  return <Form.Item name=\"price\" />;\n}"}},
		Continuations: []ai.EvidenceRequest{{Kind: "source", FilePath: "app/frontend/src/forms/OrderForm.jsx", Line: 1, EndLine: 1}}}
	if v := r.lookupViolations(f, []ai.EvidenceRequest{page}, paged); len(v) != 0 {
		t.Fatalf("a file with a pending continuation was judged: %+v", v)
	}
}

func TestLookupAuditRecordsBoundedExamplesWithoutChangingAnswers(t *testing.T) {
	r := referenceFixture(t, nil)
	var recorded []LookupViolation
	audit := newLookupAudit(r, func(v LookupViolation) { recorded = append(recorded, v) })
	f := ai.FindingInput{FilePath: "app/frontend/src/forms/OrderForm.jsx", LineNumber: 1}
	request := []ai.EvidenceRequest{{Kind: "source", FilePath: "app/frontend/src/forms/OrderForm.jsx"}}
	if got, want := audit.resolve(context.Background(), f, request), r.resolve(context.Background(), f, request); len(got.References) != len(want.References) {
		t.Fatal("the audit changed a lookup answer")
	}
	for i := 0; i < lookupAuditExamples+5; i++ {
		audit.counts[LookupSilentEmpty]++
	}
	if audit.totals()[LookupSilentEmpty] != lookupAuditExamples+5 {
		t.Fatal("totals lost counts")
	}
}
