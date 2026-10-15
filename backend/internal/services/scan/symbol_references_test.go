package scan

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
)

func referenceFixture(t *testing.T, extra map[string]string) *repositoryEvidenceResolver {
	t.Helper()
	files := map[string]string{
		"app/backend/src/middlewares/settings/increaseBySettingKey.js":           "const increaseBySettingKey = async ({ settingKey }) => {\n  return Setting.findOneAndUpdate({ settingKey }, { $inc: { settingValue: 1 } });\n};\nmodule.exports = increaseBySettingKey;\n",
		"app/backend/src/controllers/appControllers/invoiceController/create.js": "const increaseBySettingKey = require('@/middlewares/settings/increaseBySettingKey');\n\nconst create = async (req, res) => {\n  // increaseBySettingKey is called after save\n  await increaseBySettingKey({ settingKey: 'last_invoice_number' });\n};\nmodule.exports = create;\n",
		"app/frontend/src/forms/OrderForm.jsx":                                   "export default function OrderForm({ subTotal }) {\n  return <Form.Item name=\"price\" />;\n}\n",
		"app/frontend/src/pages/Order/index.jsx":                                 "import OrderForm from '@/forms/OrderForm';\n\nexport default function Order() {\n  return <OrderForm subTotal={0} />;\n}\n",
		"app/backend/src/middlewares/uploadMiddleware/LocalSingleStorage.js":     "const LocalSingleStorage = ({ entity }) => multer({ storage });\nmodule.exports = LocalSingleStorage;\n",
	}
	for path, code := range extra {
		files[path] = code
	}
	root, selected, index := semanticFixture(t, files)
	return newRepositoryEvidenceResolver(root, selected, index)
}

// increaseBySettingKey callers: the declaring file was all the lookup could
// return; the invoice controller that calls it was never delivered.
func TestCallerRequestDeliversReferenceSites(t *testing.T) {
	r := referenceFixture(t, nil)
	out := r.resolve(context.Background(), ai.FindingInput{FilePath: "app/backend/src/middlewares/settings/increaseBySettingKey.js", LineNumber: 1},
		[]ai.EvidenceRequest{{Kind: "source", Symbol: "increaseBySettingKey callers / caller argument binding", FilePath: "app/backend/src/middlewares/settings/increaseBySettingKey.js"}})
	if len(out.References) != 1 || out.References[0].Kind != "symbol_reference_source" || out.References[0].FilePath != "app/backend/src/controllers/appControllers/invoiceController/create.js" || !strings.Contains(out.References[0].Code, "settingKey: 'last_invoice_number'") {
		t.Fatalf("the calling controller was not delivered: %+v", out.References)
	}
	if joined := strings.Join(out.Feedback, "\n"); !strings.Contains(joined, "invoiceController/create.js:1") || strings.Contains(joined, ":4") {
		t.Fatalf("feedback must list real use sites and skip comment lines: %s", joined)
	}
	for _, missing := range out.Missing {
		if strings.HasPrefix(missing, "local_lookup_unresolved") {
			t.Fatalf("an answered caller request still reported as unresolved: %v", out.Missing)
		}
	}
}

func TestChineseCallerRequestFindsJSXUse(t *testing.T) {
	r := referenceFixture(t, nil)
	out := r.resolve(context.Background(), ai.FindingInput{FilePath: "app/frontend/src/forms/OrderForm.jsx", LineNumber: 1},
		[]ai.EvidenceRequest{{Kind: "source", Symbol: "OrderForm 的调用方（渲染该表单并提交到后端订单接口的模块/提交处理函数）", FilePath: "app/frontend/src/forms/OrderForm.jsx"}})
	if len(out.References) != 1 || out.References[0].FilePath != "app/frontend/src/pages/Order/index.jsx" || !strings.Contains(out.References[0].Code, "<OrderForm subTotal={0} />") {
		t.Fatalf("the rendering page was not delivered: %+v", out.References)
	}
}

// LocalSingleStorage was requested again and again in files that do not use
// it; the answer is that nothing else references it.
func TestStalledDeclarationRequestStatesThatNothingUsesIt(t *testing.T) {
	r := referenceFixture(t, nil)
	f := ai.FindingInput{FilePath: "app/backend/src/middlewares/uploadMiddleware/LocalSingleStorage.js", LineNumber: 1}
	request := []ai.EvidenceRequest{{Kind: "source", Symbol: "LocalSingleStorage", FilePath: "app/backend/src/middlewares/uploadMiddleware/LocalSingleStorage.js"}}
	first := r.resolve(context.Background(), f, request)
	if len(first.References) == 0 {
		t.Fatal("fixture: the declaration was not delivered")
	}
	f.EvidenceRecovery = &ai.EvidenceRecoveryTrace{}
	for _, ref := range first.References {
		f.EvidenceRecovery.Seen = append(f.EvidenceRecovery.Seen, ai.EvidenceReferenceFingerprint(ref))
	}
	again := r.resolve(context.Background(), f, request)
	if joined := strings.Join(again.Feedback, "\n"); !strings.Contains(joined, "没有任何文件引用 LocalSingleStorage") {
		t.Fatalf("a stalled request did not learn that nothing uses the declaration: %s", joined)
	}
	// The first, productive lookup is unchanged.
	if strings.Contains(strings.Join(first.Feedback, "\n"), "逐字检索") {
		t.Fatalf("a lookup that delivered new source also ran a reference search: %v", first.Feedback)
	}
}

func TestGenericNamesAreNotDeliveredAsReferences(t *testing.T) {
	var uses strings.Builder
	for i := 0; i < symbolReferenceMaxSites+5; i++ {
		fmt.Fprintf(&uses, "request.get('/item/%d');\n", i)
	}
	r := referenceFixture(t, map[string]string{
		"app/frontend/src/request/index.js": "const request = { get: (url) => axios.get(url) };\nexport default request;\n",
		"app/frontend/src/pages/Many.jsx":   uses.String(),
	})
	out := r.resolve(context.Background(), ai.FindingInput{FilePath: "app/frontend/src/request/index.js", LineNumber: 1},
		[]ai.EvidenceRequest{{Kind: "source", Symbol: "request callers", FilePath: "app/frontend/src/request/index.js"}})
	if len(out.References) != 0 || !strings.Contains(strings.Join(out.Feedback, "\n"), "过于通用") {
		t.Fatalf("a generic name flooded the evidence window: %d refs, %v", len(out.References), out.Feedback)
	}
}

// 2026-10-14 idurar: every uploaded file was scanned, yet a missing
// quoteController was reported as "may not exist or may be excluded".
func TestMissingPathFeedbackSaysWhetherTheUploadHasIt(t *testing.T) {
	r := referenceFixture(t, nil)
	excluded := "app/backend/src/controllers/appControllers/quoteController/index.js"
	if err := os.MkdirAll(filepath.Join(r.root, filepath.Dir(excluded)), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(r.root, excluded), []byte("module.exports = {};\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	absent := "app/backend/src/controllers/appControllers/paymentModeController/index.js"
	out := r.resolve(context.Background(), ai.FindingInput{FilePath: "app/frontend/src/forms/OrderForm.jsx", LineNumber: 1},
		[]ai.EvidenceRequest{{Kind: "source", FilePath: absent}, {Kind: "source", FilePath: excluded}})
	joined := strings.Join(out.Feedback, "\n")
	if !strings.Contains(joined, "上传的源码中不存在该文件（已检查上传目录，并非被扫描范围排除）："+absent) {
		t.Fatalf("an absent file was not stated as absent: %s", joined)
	}
	if !strings.Contains(joined, "该文件存在于上传源码中，但不在本次扫描范围内（被扫描筛选排除）："+excluded) {
		t.Fatalf("an excluded file was not stated as excluded: %s", joined)
	}
	if r.uploadedPathState("../outside.js") != "" || r.uploadedPathState("/etc/passwd") != "" {
		t.Fatal("paths outside the upload must not be probed")
	}
}

// 2026-10-14 idurar forgetPassword.js:46: a logic-scanner CWE-330 reset token
// (shortid) was held to the business-chain contract like CWE-338 is not.
func TestWeakRandomnessIsNotHeldToTheLogicContract(t *testing.T) {
	token := models.Finding{CWE: "CWE-330", Scanner: "logic_semantic", Tags: `["business_logic","logic:weak_recovery_token"]`}
	if findingRequiresLogicEvidence("", token) {
		t.Fatal("weak randomness required a business entry/object/effect chain")
	}
	idor := models.Finding{CWE: "CWE-639", Scanner: "logic_semantic", Tags: `["business_logic"]`}
	if !findingRequiresLogicEvidence("", idor) {
		t.Fatal("an object-authorization logic finding lost its contract")
	}
}

// 2026-10-14: helpers `image` "uses" were mostly MIME strings in upload filters.
func TestReferenceSearchIgnoresStringLiterals(t *testing.T) {
	r := referenceFixture(t, map[string]string{
		"app/backend/src/pdf/helpers.js":                   "exports.image = (name) => fs.readFileSync(path.join(__dirname, name));\n",
		"app/backend/src/middlewares/upload/fileFilter.js": "const allowed = ['image/png', \"image/jpeg\", `image/gif`];\n",
		"app/backend/src/pdf/Invoice.pug":                  "img(src=helpers.image(settings.logo))\n",
	})
	out := r.resolve(context.Background(), ai.FindingInput{FilePath: "app/backend/src/pdf/helpers.js", LineNumber: 1},
		[]ai.EvidenceRequest{{Kind: "source", Symbol: "image 的实际调用点", FilePath: "app/backend/src/pdf/helpers.js"}})
	if len(out.References) != 1 || out.References[0].FilePath != "app/backend/src/pdf/Invoice.pug" {
		t.Fatalf("string literals were reported as references: %+v", out.References)
	}
	if !insideStringLiteral(`f('a\'b', image)`, 4) || insideStringLiteral(`f('a\'b', image)`, 10) {
		t.Fatal("escaped quotes must not end a literal early")
	}
}
