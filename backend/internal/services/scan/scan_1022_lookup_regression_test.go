package scan

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/services/ai"
)

// scan 1022 candidate a30fc81a repeatedly searched for SendInvoice even though
// its exports.SendInvoice implementation was present in SendEmailTemplate.js.
func TestScan1022DiscoveryFindsCommonJSExportDeclarations(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"app/backend/src/emailTemplate/SendEmailTemplate.js":   "exports.SendInvoice = ({ name }) => {\n return `<p>${name}</p>`;\n};\n",
		"app/backend/src/example.js":                           "// exports.SendInvoice = () => {};\nconst example = 'exports.SendInvoice = value';\nconst matcher = /exports.SendInvoice = value/;\n",
		"other/backend/src/emailTemplate/SendEmailTemplate.js": "exports.SendInvoice = () => {};\n",
	})
	r := newRepositoryEvidenceResolver(root, files, index)
	out := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{{Kind: "search_declarations", FilePath: "app/backend/src", Symbol: "SendInvoice"}})
	if len(out.RequestStatuses) != 1 || out.RequestStatuses[0].Status != "inventoried" || len(out.RequestStatuses[0].Targets) != 1 {
		t.Fatalf("export declaration did not become navigable: %+v", out)
	}
	q := out.RequestStatuses[0].Targets[0]
	if q.FilePath != "app/backend/src/emailTemplate/SendEmailTemplate.js" || q.Line != 1 {
		t.Fatalf("wrong export scope: %+v", q)
	}
	source := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{q})
	if !source.Complete || len(source.References) == 0 || !strings.Contains(source.References[0].Code, "exports.SendInvoice") {
		t.Fatalf("discovered export could not be retrieved: %+v", source)
	}
}

func TestScan1022DiscoveryDoesNotDropQualifiedTargetIdentity(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{"app/backend/helper.js": "function SendInvoice() {}\n"})
	r := newRepositoryEvidenceResolver(root, files, index)
	out := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{{Kind: "search_declarations", FilePath: "app/backend", Symbol: "Mailer.SendInvoice"}})
	if len(out.RequestStatuses[0].Targets) != 0 || out.RequestStatuses[0].Status != "not_found" {
		t.Fatalf("qualified name silently matched an unrelated bare declaration: %+v", out)
	}
}

func TestScan1022DiscoveryMissOffersFilesInsideRequestedDirectory(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"app/backend/src/routes/appApi.js": "router.post('/payment', payment.update);\n",
		"app/backend/src/app.js":           "app.use('/api', router);\n",
		"other/routes/payment.js":          "router.post('/payment', handler);\n",
	})
	r := newRepositoryEvidenceResolver(root, files, index)
	out := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{{Kind: "search_files", FilePath: "app/backend/src/routes", Symbol: "payment"}})
	s := out.RequestStatuses[0]
	if out.Complete || len(out.References) != 0 || s.Status != "not_found" || len(s.Targets) != 0 || len(s.Alternatives) != 1 || s.Alternatives[0].FilePath != "app/backend/src/routes/appApi.js" {
		t.Fatalf("miss lost real navigation or silently substituted a source: %+v", out)
	}
}

func TestScan1022DiscoveryReportsAbsentScannedSourceScope(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"JavaSecurity-main/csrf/src/main/webapp/index.jsp":      "<form action='order'></form>",
		"JavaSecurity-main/xss/src/main/java/OrderServlet.java": "class OrderServlet {}",
	})
	r := newRepositoryEvidenceResolver(root, files, index)
	q := ai.EvidenceRequest{Kind: "search_files", FilePath: "JavaSecurity-main/csrf/src/main/java", Symbol: "OrderServlet"}
	out := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{q})
	if out.Complete || !strings.Contains(strings.Join(out.Missing, " "), "source_not_in_scan:"+q.FilePath) || out.RequestStatuses[0].Status != "not_found" {
		t.Fatalf("missing uploaded scope became a generic repeatable name miss: %+v", out)
	}
	for _, alt := range out.RequestStatuses[0].Alternatives {
		if !strings.HasPrefix(alt.FilePath, "JavaSecurity-main/csrf/") {
			t.Fatalf("source miss escaped the nearest module: %+v", alt)
		}
	}
}

func TestScan1022RepeatedExactSourceDoesNotExpandUnrelatedHandlers(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"app/backend/src/payment/update.js": "const update = async (req, res) => {\n return Payment.update(req.body);\n};\nmodule.exports = update;\n",
		"app/backend/src/invoice/update.js": "const update = async (req, res) => {\n return Invoice.update(req.body);\n};\nmodule.exports = update;\n",
		"app/frontend/src/translate.js":     "export const labels = { update: 'Update' };\n",
	})
	r := newRepositoryEvidenceResolver(root, files, index)
	q := ai.EvidenceRequest{Kind: "source", FilePath: "app/backend/src/payment/update.js", Symbol: "update", Line: 1}
	f := ai.FindingInput{FilePath: q.FilePath, LineNumber: 2}
	first := r.resolve(context.Background(), f, []ai.EvidenceRequest{q})
	if len(first.References) == 0 {
		t.Fatal("fixture did not deliver requested source")
	}
	f.EvidenceRecovery = &ai.EvidenceRecoveryTrace{}
	for _, ref := range first.References {
		f.EvidenceRecovery.Seen = append(f.EvidenceRecovery.Seen, ai.EvidenceReferenceFingerprint(ref))
	}
	again := r.resolve(context.Background(), f, []ai.EvidenceRequest{q})
	if len(again.References) != 0 || len(again.RequestedReferences) == 0 || again.RequestStatuses[0].Status != "already_supplied" {
		t.Fatalf("a repeated exact handler injected unrelated same-name references: %+v", again)
	}
}

func TestScan1022CallerMissHasExplicitIncompleteStatus(t *testing.T) {
	r := referenceFixture(t, nil)
	out := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{{Kind: "callers", Symbol: "LocalSingleStorage", FilePath: "app/backend/src/middlewares/uploadMiddleware/LocalSingleStorage.js"}})
	if out.Complete || len(out.Missing) == 0 || out.RequestStatuses[0].Status != "not_found" || len(out.References) != 0 {
		t.Fatalf("empty caller search was incorrectly complete/unclassified: %+v", out)
	}
}

func TestScan1022UnavailableSourceIsRetrievalFailure(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{"app/config/security.yaml": "security:\n  enabled: true\n"})
	r := newRepositoryEvidenceResolver(root, files, index)
	if err := os.Remove(filepath.Join(root, "app/config/security.yaml")); err != nil {
		t.Fatal(err)
	}
	out := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{{Kind: "source", FilePath: "app/config/security.yaml"}})
	if out.Complete || len(out.RequestStatuses) != 1 || out.RequestStatuses[0].Status != "failed" || out.RequestStatuses[0].NextAction != "retry_retrieval" {
		t.Fatalf("source IO error was mistaken for a missing declaration: %+v", out)
	}
}
