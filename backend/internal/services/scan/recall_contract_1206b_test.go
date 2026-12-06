package scan

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
)

func Test1206bArrowFunctionForgetPasswordSeedHydration(t *testing.T) {
	dir := t.TempDir()
	forgetRel := "controllers/coreControllers/adminAuth/forgetPassword.js"
	forgetAbs := filepath.Join(dir, filepath.FromSlash(forgetRel))
	if err := os.MkdirAll(filepath.Dir(forgetAbs), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	// Exact idurar-style forgetPassword.js layout:
	// - Line 10: arrow function with destructured object param `{ userModel }`
	// - Line 35: `const user = await User.findOne(...)`
	// - Line 36: unguarded `user._id` BEFORE `if (!user)` at line 42 -> CWE-476
	// - Line 46: `const resetToken = shortid.generate();` -> CWE-338
	lines := []string{
		"const Joi = require('joi');",
		"const mongoose = require('mongoose');",
		"const shortid = require('shortid');",
		"const checkAndCorrectURL = require('./checkAndCorrectURL');",
		"const sendMail = require('./sendMail');",
		"const useAppSettings = require('@/settings/useAppSettings');",
		"",
		"// Arrow-function controller with destructured third parameter",
		"",
		"const forgetPassword = async (req, res, { userModel }) => {",
		"  const UserPassword = mongoose.model(userModel + 'Password');",
		"  const User = mongoose.model(userModel);",
		"  const { email } = req.body;",
		"",
		"  const objectSchema = Joi.object({",
		"    email: Joi.string().email({ tlds: { allow: true } }).required(),",
		"  });",
		"  const { error } = objectSchema.validate({ email });",
		"  if (error) {",
		"    return res.status(409).json({",
		"      success: false,",
		"      result: null,",
		"      error: error,",
		"      message: 'Invalid email.',",
		"    });",
		"  }",
		"",
		"  // Lookup user by email",
		"  // Note: findOne returns null when email is unregistered",
		"  //",
		"  //",
		"  //",
		"  //",
		"  //",
		"  const user = await User.findOne({ email: email, removed: false });",
		"  const databasePassword = await UserPassword.findOne({ user: user._id, removed: false });",
		"",
		"  if (!user.enabled) {",
		"    return res.status(409).json({ success: false, message: 'Your account is disabled' });",
		"  }",
		"",
		"  if (!user) {",
		"    return res.status(404).json({ success: false, message: 'No account with this email has been registered.' });",
		"  }",
		"",
		"  const resetToken = shortid.generate();",
		"  await UserPassword.findOneAndUpdate(",
		"    { user: user._id },",
		"    { resetToken, emailToken: null },",
		"    { new: true }",
		"  ).exec();",
		"",
		"  return res.status(200).json({ success: true, result: null, message: 'Check your email inbox' });",
		"};",
		"",
		"module.exports = forgetPassword;",
	}
	if len(lines) < 46 || !strings.Contains(lines[35], "user._id") || !strings.Contains(lines[45], "shortid.generate()") {
		t.Fatalf("unexpected fixture line alignment: line36=%q line46=%q", lines[35], lines[45])
	}
	if err := os.WriteFile(forgetAbs, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatalf("write forgetPassword.js: %v", err)
	}

	multilineRel := "controllers/coreControllers/adminAuth/exportArrow.js"
	multilineAbs := filepath.Join(dir, filepath.FromSlash(multilineRel))
	multilineSrc := strings.Join([]string{
		"const shortid = require('shortid');",
		"export const issueVerifyToken = async (",
		"  req,",
		"  res,",
		"  { userModel }",
		") => {",
		"  const resetToken = shortid.generate();",
		"  return res.json({ ok: Boolean(resetToken), model: userModel });",
		"};",
	}, "\n")
	if err := os.WriteFile(multilineAbs, []byte(multilineSrc+"\n"), 0o644); err != nil {
		t.Fatalf("write exportArrow.js: %v", err)
	}
	extractedExportFns := extractLogicFunctions(logicSourceSnapshot{path: multilineRel, content: multilineSrc}, "standard")
	if len(extractedExportFns) != 1 || extractedExportFns[0].name != "issueVerifyToken" || len(extractedExportFns[0].lines) < 8 {
		t.Fatalf("expected extractLogicFunctions to capture full multi-line export const arrow body, got %+v", extractedExportFns)
	}

	task := &models.ScanTask{ProjectID: "proj-1206b", Config: `{"dimensions":["security"]}`}
	task.ID = "task-1206b-arrow"
	findings, _, _ := discoverBusinessLogicCandidates(dir, []string{forgetAbs, multilineAbs}, task)

	var foundCWE338 *models.Finding
	var foundCWE476 *models.Finding
	var foundExportArrow *models.Finding
	for i := range findings {
		f := &findings[i]
		if f.FilePath == forgetRel && f.CWE == "CWE-338" && f.LineNumber == 46 {
			foundCWE338 = f
		}
		if f.FilePath == forgetRel && f.CWE == "CWE-476" && f.LineNumber == 36 {
			foundCWE476 = f
		}
		if f.FilePath == multilineRel && f.CWE == "CWE-338" {
			foundExportArrow = f
		}
	}

	if foundCWE338 == nil {
		t.Fatalf("expected CWE-338 seed at %s:46, got findings=%+v", forgetRel, findings)
	}
	if foundCWE338.FunctionName != "forgetPassword" {
		t.Fatalf("expected FunctionName='forgetPassword', got %q", foundCWE338.FunctionName)
	}
	if !strings.Contains(foundCWE338.CodeSnippet, "shortid.generate()") {
		t.Fatalf("expected non-empty CodeSnippet containing shortid.generate(), got %q", foundCWE338.CodeSnippet)
	}
	if !strings.Contains(foundCWE338.FunctionCode, "const forgetPassword = async (req, res, { userModel }) => {") ||
		!strings.Contains(foundCWE338.FunctionCode, "const resetToken = shortid.generate();") ||
		!strings.Contains(foundCWE338.FunctionCode, "return res.status(200).json") {
		t.Fatalf("expected full brace-matched FunctionCode for arrow controller, got %q", foundCWE338.FunctionCode)
	}

	if foundCWE476 == nil {
		t.Fatalf("expected CWE-476 seed at %s:36 before late if (!user) guard, got findings=%+v", forgetRel, findings)
	}
	if !strings.Contains(foundCWE476.CodeSnippet, "user._id") {
		t.Fatalf("expected CWE-476 CodeSnippet to contain user._id, got %q", foundCWE476.CodeSnippet)
	}

	if foundExportArrow == nil {
		t.Fatalf("expected multi-line export const arrow CWE-338 seed in %s", multilineRel)
	}
	if foundExportArrow.FunctionName != "issueVerifyToken" || !strings.Contains(foundExportArrow.FunctionCode, "return res.json") {
		t.Fatalf("expected full body on multi-line export const arrow function, got name=%q code=%q",
			foundExportArrow.FunctionName, foundExportArrow.FunctionCode)
	}
}

func Test1206bPaymentCreateCWE20LogicChainPassesWithZeroContractOverride(t *testing.T) {
	fnCode := strings.Join([]string{
		"const create = async (req, res) => {",
		"  if (req.body.amount === 0) {",
		"    return res.status(202).json({ success: false, message: 'The Minimum Amount could not be 0' });",
		"  }",
		"  const currentInvoice = await Invoice.findOne({ _id: req.body.invoice, removed: false });",
		"  const { total, discount, credit } = currentInvoice;",
		"  const maxAmount = total - discount - credit;",
		"  if (req.body.amount > maxAmount) {",
		"    return res.status(202).json({ success: false, message: 'The Max Amount you can add is ' + maxAmount });",
		"  }",
		"  const result = await Payment.create(req.body);",
		"  await Invoice.findOneAndUpdate({ _id: req.body.invoice }, { $inc: { credit: req.body.amount } });",
		"  return res.status(200).json({ success: true, result });",
		"};",
	}, "\n")

	nodes := []ai.FindingChainNode{
		{Role: "entry", Name: "create", FilePath: "controllers/appControllers/paymentController/create.js", Line: 11, Evidence: "const create = async (req, res) => {"},
		{Role: "state_check", Name: "req.body.amount === 0", FilePath: "controllers/appControllers/paymentController/create.js", Line: 12, Evidence: "if (req.body.amount === 0) {"},
		{Role: "state_check", Name: "req.body.amount > maxAmount", FilePath: "controllers/appControllers/paymentController/create.js", Line: 18, Evidence: "if (req.body.amount > maxAmount) {"},
		{Role: "effect", Name: "Payment.create", FilePath: "controllers/appControllers/paymentController/create.js", Line: 21, Evidence: "const result = await Payment.create(req.body);"},
		{Role: "commit", Name: "Invoice.findOneAndUpdate", FilePath: "controllers/appControllers/paymentController/create.js", Line: 22, Evidence: "await Invoice.findOneAndUpdate({ _id: req.body.invoice }, { $inc: { credit: req.body.amount } });"},
	}
	nodesJSON, _ := json.Marshal(nodes)

	finding := models.Finding{
		FilePath:           "controllers/appControllers/paymentController/create.js",
		LineNumber:         11,
		EndLine:            12,
		Severity:           "high",
		Dimension:          "security",
		Category:           "输入验证不当",
		VulnerabilityType:  "输入验证不当",
		Title:              "支付创建接口仅拦截等于 0 的金额而未拒绝负数金额",
		Description:        "仅检查 req.body.amount === 0 与 > maxAmount，负数金额可通过校验并减少已付额度。",
		CodeSnippet:        "if (req.body.amount === 0) {",
		FunctionCode:       fnCode,
		CWE:                "CWE-20",
		Scanner:            "logic_semantic",
		Status:             "confirmed",
		VerificationStatus: "confirmed",
		VerificationMethod: "independent_blind_review",
		VerificationReason: "已检查路由 middleware、Joi schema 与 Mongoose 模型约束，amount 仅定义为 Number 且无 min(0) 校验。",
		ChainNodes:         string(nodesJSON),
		DataFlowPath:       string(nodesJSON),
	}

	key, _ := findingTaxonomy(finding)
	if key != "class:input_validation" {
		t.Fatalf("expected taxonomy class:input_validation, got %q", key)
	}
	if !findingRequiresLogicEvidence(key, finding) {
		t.Fatalf("expected logic_semantic CWE-20 finding to evaluate under logic evidence contract")
	}
	if !findingHasVerifiedLogicChain(finding, key) {
		t.Fatalf("expected findingHasVerifiedLogicChain to accept entry + state_check + effect + commit for class:input_validation")
	}

	decision := evaluateFindingEvidenceContractWithPolicy(finding, findingEvidencePolicy{AutoRejectUnproven: true})
	if decision.Action != "pass" || decision.ContractOverride {
		t.Fatalf("expected Action=pass and ContractOverride=false, got %+v", decision)
	}

	idorWithoutObject := finding
	idorWithoutObject.CWE = "CWE-639"
	idorWithoutObject.Title = "对象级授权缺失（IDOR/BOLA）"
	idorWithoutObject.Category = "对象级授权缺失（IDOR/BOLA）"
	idorKey, _ := findingTaxonomy(idorWithoutObject)
	if findingHasVerifiedLogicChain(idorWithoutObject, idorKey) {
		t.Fatalf("expected CWE-639 (%s) without object role to still fail findingHasVerifiedLogicChain", idorKey)
	}
}

func Test1206bDeterministicRecallSeedsForFiveVanished1205Findings(t *testing.T) {
	dir := t.TempDir()
	writeFile := func(rel string, lines []string) string {
		abs := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", rel, err)
		}
		if err := os.WriteFile(abs, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
		return abs
	}

	// 1. summary.js:10 -> NoSQL query injection via Mongoose .where(req.query.filter).equals(req.query.equal)
	summaryLines := []string{
		"const mongoose = require('mongoose');",
		"",
		"const summary = async (Model, req, res) => {",
		"  let defaultType = 'month';",
		"  const { type } = req.query;",
		"  if (type) {",
		"    defaultType = type;",
		"  }",
		"",
		"  const results = await Model.find({ removed: false })",
		"    .where(req.query.filter)",
		"    .equals(req.query.equal)",
		"    .exec();",
		"",
		"  return res.status(200).json({ success: true, result: results });",
		"};",
		"module.exports = summary;",
	}

	// 2. resetPassword.js:13 -> NoSQL query injection via destructured userId from req.body into findOne({ user: userId })
	resetPasswordLines := []string{
		"const Joi = require('joi');",
		"const mongoose = require('mongoose');",
		"const bcrypt = require('bcryptjs');",
		"const shortid = require('shortid');",
		"",
		"const resetPassword = async (req, res, { userModel }) => {",
		"  const User = mongoose.model(userModel);",
		"  const UserPassword = mongoose.model(userModel + 'Password');",
		"  const { password, userId, resetToken } = req.body;",
		"",
		"  // Query runs before Joi schema validation below",
		"  //",
		"  const databasePassword = await UserPassword.findOne({ user: userId, removed: false });",
		"  const user = await User.findOne({ _id: userId, removed: false }).exec();",
		"  if (!user || !databasePassword) {",
		"    return res.status(404).json({ success: false, message: 'Invalid reset request.' });",
		"  }",
		"  if (resetToken !== databasePassword.resetToken) {",
		"    return res.status(403).json({ success: false, message: 'Invalid token.' });",
		"  }",
		"  return res.status(200).json({ success: true });",
		"};",
		"module.exports = resetPassword;",
	}

	// 3. updateProfilePassword.js:42 -> CWE-620 authenticated password update without oldPassword/bcrypt.compare
	updateProfilePasswordLines := make([]string, 0, 50)
	updateProfilePasswordLines = append(updateProfilePasswordLines,
		"const Joi = require('joi');",
		"const mongoose = require('mongoose');",
		"const bcrypt = require('bcryptjs');",
		"const { generate: uniqueId } = require('shortid');",
		"",
		"const updateProfilePassword = async (req, res, { userModel }) => {",
		"  const UserPassword = mongoose.model(userModel + 'Password');",
		"  const reqUserName = userModel.toLowerCase();",
		"  const userProfile = req[reqUserName];",
		"  let { password, passwordCheck } = req.body;",
	)
	for len(updateProfilePasswordLines) < 35 {
		updateProfilePasswordLines = append(updateProfilePasswordLines, "  // input format checks")
	}
	updateProfilePasswordLines = append(updateProfilePasswordLines,
		"  const salt = uniqueId();",
		"  const passwordHash = bcrypt.hashSync(salt + password);",
		"  const UserPasswordData = {",
		"    password: passwordHash,",
		"    salt: salt,",
		"  };",
		"  const resultPassword = await UserPassword.findOneAndUpdate(",
		"    { user: userProfile._id, removed: false },",
		"    { $set: UserPasswordData },",
		"    { new: true }",
		"  ).exec();",
		"  return res.status(200).json({ success: true, result: resultPassword });",
		"};",
		"module.exports = updateProfilePassword;",
	)
	if !strings.Contains(updateProfilePasswordLines[41], "findOneAndUpdate") {
		t.Fatalf("expected line 42 to be findOneAndUpdate, got %q", updateProfilePasswordLines[41])
	}

	// 4. login.js:34 (+ authUser.js) -> CWE-204 observable response discrepancy (404 "No account..." vs 403 "Invalid credentials")
	loginLines := make([]string, 0, 50)
	loginLines = append(loginLines,
		"const Joi = require('joi');",
		"const mongoose = require('mongoose');",
		"const authUser = require('./authUser');",
		"",
		"const login = async (req, res, { userModel }) => {",
		"  const UserPasswordModel = mongoose.model(userModel + 'Password');",
		"  const UserModel = mongoose.model(userModel);",
		"  const { email, password } = req.body;",
	)
	for len(loginLines) < 31 {
		loginLines = append(loginLines, "  // schema validation")
	}
	loginLines = append(loginLines,
		"  const user = await UserModel.findOne({ email: email, removed: false });",
		"  if (!user)",
		"    return res.status(404).json({",
		"      success: false,",
		"      result: null,",
		"      message: 'No account with this email has been registered.',",
		"    });",
		"  const databasePassword = await UserPasswordModel.findOne({ user: user._id, removed: false });",
		"  if (!databasePassword)",
		"    return res.status(404).json({ success: false, message: 'No account with this email has been registered.' });",
		"  return authUser(req, res, { user, databasePassword, password, UserPasswordModel });",
		"};",
		"module.exports = login;",
	)
	if !strings.Contains(loginLines[33], "res.status(404)") {
		t.Fatalf("expected line 34 to be res.status(404), got %q", loginLines[33])
	}

	authUserLines := []string{
		"const bcrypt = require('bcryptjs');",
		"const authUser = async (req, res, { user, databasePassword, password }) => {",
		"  const isMatch = await bcrypt.compare(databasePassword.salt + password, databasePassword.password);",
		"  if (!isMatch)",
		"    return res.status(403).json({",
		"      success: false,",
		"      result: null,",
		"      message: 'Invalid credentials.',",
		"    });",
		"  return res.status(200).json({ success: true });",
		"};",
		"module.exports = authUser;",
	}

	// 5. paymentController/update.js:23 -> CWE-476 unchecked nullable findOne result dereference
	paymentUpdateLines := make([]string, 0, 35)
	paymentUpdateLines = append(paymentUpdateLines,
		"const mongoose = require('mongoose');",
		"const Model = mongoose.model('Payment');",
		"",
		"const update = async (req, res) => {",
		"  if (req.body.amount === 0) {",
		"    return res.status(202).json({ success: false, message: 'Minimum amount cannot be 0' });",
		"  }",
	)
	for len(paymentUpdateLines) < 17 {
		paymentUpdateLines = append(paymentUpdateLines, "  // pre-update setup")
	}
	paymentUpdateLines = append(paymentUpdateLines,
		"  const previousPayment = await Model.findOne({",
		"    _id: req.params.id,",
		"    removed: false,",
		"  });",
		"",
		"  const { amount: previousAmount } = previousPayment;",
		"  const { id: invoiceId, total, discount, credit: previousCredit } = previousPayment.invoice;",
		"  return res.status(200).json({ success: true, previousAmount, invoiceId, total, discount, previousCredit });",
		"};",
		"module.exports = update;",
	)
	if !strings.Contains(paymentUpdateLines[22], "= previousPayment;") {
		t.Fatalf("expected line 23 to destructure previousPayment, got %q", paymentUpdateLines[22])
	}

	// Negative precision controls (MUST NOT produce false positives):
	// - scalar req.params.id in read/remove/update
	// - guarded findOne before property access
	// - password change that verifies current password with bcrypt.compare
	safeCRUDLines := []string{
		"const bcrypt = require('bcryptjs');",
		"const read = async (Model, req, res) => {",
		"  const result = await Model.findOne({ _id: req.params.id, removed: false });",
		"  if (!result) {",
		"    return res.status(404).json({ success: false, message: 'No document found' });",
		"  }",
		"  return res.status(200).json({ success: true, name: result.name });",
		"};",
		"const editDoc = async (Model, req, res) => {",
		"  const { id } = req.params;",
		"  const { name, notes } = req.body;",
		"  const updated = await Model.findOneAndUpdate({ _id: id, removed: false }, { $set: { name: name, notes: notes } }, { new: true });",
		"  if (!updated) return res.status(404).json({ success: false });",
		"  return res.status(200).json({ success: true, id: updated._id });",
		"};",
		"const changePassword = async (UserPassword, req, res) => {",
		"  const { oldPassword, password } = req.body;",
		"  const current = await UserPassword.findOne({ user: req.user._id });",
		"  if (!current) return res.status(404).json({ success: false });",
		"  const ok = await bcrypt.compare(oldPassword, current.password);",
		"  if (!ok) return res.status(403).json({ success: false });",
		"  await UserPassword.findOneAndUpdate({ user: req.user._id }, { password });",
		"  return res.status(200).json({ success: true });",
		"};",
	}

	files := []string{
		writeFile("controllers/middlewaresControllers/createCRUDController/summary.js", summaryLines),
		writeFile("controllers/coreControllers/adminAuth/resetPassword.js", resetPasswordLines),
		writeFile("controllers/coreControllers/profileController/updateProfilePassword.js", updateProfilePasswordLines),
		writeFile("controllers/coreControllers/adminAuth/login.js", loginLines),
		writeFile("controllers/coreControllers/adminAuth/authUser.js", authUserLines),
		writeFile("controllers/appControllers/paymentController/update.js", paymentUpdateLines),
		writeFile("controllers/middlewaresControllers/createCRUDController/safeCrud.js", safeCRUDLines),
	}

	task := &models.ScanTask{ProjectID: "proj-1206b", Config: `{"dimensions":["security"]}`}
	task.ID = "task-1206b-recall"
	sinkFindings, _ := discoverSinkCandidatesWithReport(context.Background(), task, dir, files)
	logicFindings, _, _ := discoverBusinessLogicCandidates(dir, files, task)

	findSink := func(rel string, line int, cwe string) *models.Finding {
		for i := range sinkFindings {
			f := &sinkFindings[i]
			if f.FilePath == rel && f.LineNumber == line && f.CWE == cwe {
				return f
			}
		}
		return nil
	}
	findLogic := func(rel string, line int, cwe string) *models.Finding {
		for i := range logicFindings {
			f := &logicFindings[i]
			if f.FilePath == rel && f.LineNumber == line && f.CWE == cwe {
				return f
			}
		}
		return nil
	}

	summarySeed := findSink("controllers/middlewaresControllers/createCRUDController/summary.js", 10, "CWE-943")
	if summarySeed == nil {
		t.Fatalf("missing CWE-943 seed at summary.js:10; sinkFindings=%+v", sinkFindings)
	}
	if !findingHasFlowEvidence(*summarySeed) {
		t.Fatalf("expected summary.js:10 CWE-943 seed to satisfy findingHasFlowEvidence, chain=%s", summarySeed.ChainNodes)
	}

	resetSeed := findSink("controllers/coreControllers/adminAuth/resetPassword.js", 13, "CWE-943")
	if resetSeed == nil {
		t.Fatalf("missing CWE-943 seed at resetPassword.js:13; sinkFindings=%+v", sinkFindings)
	}
	if !findingHasFlowEvidence(*resetSeed) {
		t.Fatalf("expected resetPassword.js:13 CWE-943 seed to satisfy findingHasFlowEvidence, chain=%s", resetSeed.ChainNodes)
	}

	pwdSeed := findLogic("controllers/coreControllers/profileController/updateProfilePassword.js", 42, "CWE-620")
	if pwdSeed == nil {
		t.Fatalf("missing CWE-620 seed at updateProfilePassword.js:42; logicFindings=%+v", logicFindings)
	}
	if strings.TrimSpace(pwdSeed.CodeSnippet) == "" || !strings.Contains(pwdSeed.FunctionCode, "updateProfilePassword") {
		t.Fatalf("expected hydrated CodeSnippet & FunctionCode on updateProfilePassword.js:42, got snippet=%q", pwdSeed.CodeSnippet)
	}

	loginSeed := findLogic("controllers/coreControllers/adminAuth/login.js", 34, "CWE-204")
	if loginSeed == nil {
		t.Fatalf("missing CWE-204 seed at login.js:34; logicFindings=%+v", logicFindings)
	}
	if !strings.Contains(loginSeed.CodeSnippet, "res.status(404)") {
		t.Fatalf("expected login.js:34 CodeSnippet to contain res.status(404), got %q", loginSeed.CodeSnippet)
	}

	updateNullSeed := findLogic("controllers/appControllers/paymentController/update.js", 23, "CWE-476")
	if updateNullSeed == nil {
		t.Fatalf("missing CWE-476 seed at paymentController/update.js:23; logicFindings=%+v", logicFindings)
	}
	if !strings.Contains(updateNullSeed.CodeSnippet, "previousPayment") {
		t.Fatalf("expected paymentController/update.js:23 CodeSnippet to contain previousPayment, got %q", updateNullSeed.CodeSnippet)
	}
	nullConfirmed := *updateNullSeed
	nullConfirmed.Status = "confirmed"
	nullConfirmed.VerificationStatus = "confirmed"
	if dec := evaluateFindingEvidenceContractWithPolicy(nullConfirmed, findingEvidencePolicy{AutoRejectUnproven: true}); dec.Action != "pass" {
		t.Fatalf("expected confirmed CWE-476 seed to pass post-scan evidence contract, got %+v", dec)
	}

	for _, f := range sinkFindings {
		if strings.HasSuffix(f.FilePath, "safeCrud.js") && f.CWE == "CWE-943" {
			t.Fatalf("unexpected false-positive CWE-943 NoSQL seed on scalar req.params.id / $set update in safeCrud.js:%d (%s)", f.LineNumber, f.CodeSnippet)
		}
		if f.FilePath == "controllers/appControllers/paymentController/update.js" && f.CWE == "CWE-943" {
			t.Fatalf("unexpected false-positive CWE-943 NoSQL seed on req.params.id in paymentController/update.js:%d", f.LineNumber)
		}
	}
	for _, f := range logicFindings {
		if strings.HasSuffix(f.FilePath, "safeCrud.js") && (f.CWE == "CWE-620" || f.CWE == "CWE-476" || f.CWE == "CWE-204") {
			t.Fatalf("unexpected false-positive logic seed (%s) in safeCrud.js:%d", f.CWE, f.LineNumber)
		}
	}
}
