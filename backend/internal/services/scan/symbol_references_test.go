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

// 2026-10-14 idurar helpers.js:24: "icon" and "image" recur as antd props
// and MIME types, so their reference search was dropped as too generic. The
// audit then asked for "icon" in four templates that never use it, received
// each template whole, and ran out of requests.
func TestGenericFunctionNamesFallBackToCallSites(t *testing.T) {
	var props strings.Builder
	for i := 0; i < symbolReferenceMaxSites+5; i++ {
		fmt.Fprintf(&props, "const item%d = { label: 'x', icon: <EditOutlined />, image: logo };\n", i)
	}
	r := referenceFixture(t, map[string]string{
		"app/backend/src/helpers.js":      "exports.icon = (name) => fs.readFileSync(`./public/images/icons/${name}.svg`);\n\nexports.image = (name) => fs.readFileSync(`./public/images/photos/${name}.jpg`);\n",
		"app/frontend/src/menu/items.jsx": props.String(),
		"app/backend/src/pdf/Invoice.pug": "html\n  body\n    p= invoice.number\n",
		"app/backend/src/pdf/Quote.pug":   "html\n  body\n    img(src=helpers.image(settings.logo))\n",
	})
	f := ai.FindingInput{FilePath: "app/backend/src/helpers.js", LineNumber: 3}
	first := r.resolve(context.Background(), f, []ai.EvidenceRequest{{Kind: "source", Symbol: "image", FilePath: "app/backend/src/helpers.js", Line: 3}})
	f.EvidenceRecovery = &ai.EvidenceRecoveryTrace{}
	for _, ref := range first.References {
		f.EvidenceRecovery.Seen = append(f.EvidenceRecovery.Seen, ai.EvidenceReferenceFingerprint(ref))
	}

	again := r.resolve(context.Background(), f, []ai.EvidenceRequest{{Kind: "source", Symbol: "image", FilePath: "app/backend/src/helpers.js", Line: 3}, {Kind: "source", Symbol: "icon", FilePath: "app/backend/src/helpers.js", Line: 1}})
	joined := strings.Join(again.Feedback, "\n")
	if len(again.References) != 1 || again.References[0].FilePath != "app/backend/src/pdf/Quote.pug" || !strings.Contains(joined, "按调用形式 icon(") || !strings.Contains(joined, "没有任何文件调用它") {
		t.Fatalf("generic function names were not answered by their call sites: %+v\n%s", again.References, joined)
	}

	template := r.resolve(context.Background(), f, []ai.EvidenceRequest{{Kind: "source", Symbol: "icon", FilePath: "app/backend/src/pdf/Invoice.pug", Line: 1}})
	for _, ref := range template.References {
		if ref.FilePath == "app/backend/src/pdf/Invoice.pug" {
			t.Fatalf("a template without the requested name was delivered whole: %+v", template.References)
		}
	}
	if joined := strings.Join(template.Feedback, "\n"); !strings.Contains(joined, "其中没有 icon") || !strings.Contains(joined, "没有任何文件调用它") {
		t.Fatalf("the template answer did not say the name is absent and where it is used: %s", joined)
	}
}

// 2026-10-15 idurar helpers.js:24: "image" requested in Quote.pug matched CSS
// background-image, and lines 1-202 of styles were delivered instead of the
// helpers.image() call further down.
func TestTemplateFunctionRequestDeliversCallSitesNotStyles(t *testing.T) {
	var quote strings.Builder
	quote.WriteString("html\n  head\n    style.\n      .logo { background-image: url(logo.png); }\n")
	for i := 0; i < 200; i++ {
		fmt.Fprintf(&quote, "      .col-%d { width: 25%%; }\n", i)
	}
	quote.WriteString("  body\n    img(src=helpers.image(settings.logo))\n")
	r := referenceFixture(t, map[string]string{
		"app/backend/src/helpers.js":      "exports.image = (name) => fs.readFileSync(`./public/images/photos/${name}.jpg`);\n",
		"app/backend/src/pdf/Quote.pug":   quote.String(),
		"app/backend/src/pdf/Payment.pug": "html\n  head\n    style.\n      .logo { background-image: url(logo.png); }\n  body\n    p= payment.number\n",
	})
	f := ai.FindingInput{FilePath: "app/backend/src/helpers.js", LineNumber: 1}
	out := r.resolve(context.Background(), f, []ai.EvidenceRequest{{Kind: "source", Symbol: "image", FilePath: "app/backend/src/pdf/Quote.pug", Line: 102}})
	callLine := 206
	if len(out.References) != 1 || out.References[0].FocusLine != callLine || !strings.Contains(out.References[0].Code, "helpers.image(settings.logo)") || strings.Contains(out.References[0].Code, "background-image") {
		t.Fatalf("the template call site was not delivered on its own: %+v", out.References)
	}
	if joined := strings.Join(out.Feedback, "\n"); !strings.Contains(joined, "image(") || !strings.Contains(joined, fmt.Sprintf("Quote.pug:%d", callLine)) {
		t.Fatalf("feedback did not name the call site: %s", joined)
	}

	none := r.resolve(context.Background(), f, []ai.EvidenceRequest{{Kind: "source", Symbol: "image", FilePath: "app/backend/src/pdf/Payment.pug", Line: 1}})
	for _, ref := range none.References {
		if ref.FilePath == "app/backend/src/pdf/Payment.pug" {
			t.Fatalf("a template with only CSS background-image was delivered: %+v", none.References)
		}
	}
	if !strings.Contains(strings.Join(none.Feedback, "\n"), "其中没有 image(") {
		t.Fatalf("the template without calls was not stated: %v", none.Feedback)
	}
}

// 2026-10-15 JavaSecurity csrf: only index.jsp and pom.xml were scanned. After
// CSRFTokenHandler.java was reported absent, the request for the module's
// source directory ended blocked as "no new evidence".
func TestDirectoryUnderAbsentModuleSourceIsNotInScan(t *testing.T) {
	r := referenceFixture(t, map[string]string{
		"JavaSecurity-main/csrf/src/main/webapp/index.jsp": "<input type=\"hidden\" value=\"<%= CSRFTokenHandler.getToken(request.getSession(false)) %>\"/>\n",
		"JavaSecurity-main/csrf/pom.xml":                   "<project></project>\n",
	})
	f := ai.FindingInput{FilePath: "JavaSecurity-main/csrf/src/main/webapp/index.jsp", LineNumber: 1}
	out := r.resolve(context.Background(), f, []ai.EvidenceRequest{{Kind: "source", Symbol: "CSRFTokenHandler.getToken", FilePath: "JavaSecurity-main/csrf/src/main/java"}})
	if !strings.Contains(strings.Join(out.Missing, " "), "source_not_in_scan:JavaSecurity-main/csrf/src/main/java") || !strings.Contains(strings.Join(out.Feedback, " "), "所请求目录下没有任何扫描源码") {
		t.Fatalf("an unscanned module directory was not reported as not in scan: %v %v", out.Missing, out.Feedback)
	}
	invented := r.resolve(context.Background(), f, []ai.EvidenceRequest{{Kind: "source", FilePath: "nowhere/src/main/java"}})
	if strings.Contains(strings.Join(invented.Missing, " "), "source_not_in_scan") {
		t.Fatalf("an invented root was reported as unscanned source: %v", invented.Missing)
	}
}
