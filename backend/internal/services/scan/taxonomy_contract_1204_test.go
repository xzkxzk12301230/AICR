package scan

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
)

func Test1204DeterministicCWETaxonomyAndNonSecretContractIsolation(t *testing.T) {
	cases := []struct {
		cwe       string
		wantKey   string
		wantLabel string
	}{
		{"CWE-840", "class:business_logic", "业务逻辑与金额完整性校验缺陷"},
		{"CWE-204", "class:user_enumeration", "可观测响应差异导致账户枚举"},
		{"CWE-203", "class:user_enumeration", "可观测响应差异导致账户枚举"},
		{"CWE-613", "class:credential_lifecycle", "会话与凭证生命周期控制不当"},
		{"CWE-620", "class:credential_lifecycle", "会话与凭证生命周期控制不当"},
		{"CWE-640", "class:credential_lifecycle", "会话与凭证生命周期控制不当"},
		{"CWE-829", "class:supply_chain_untrusted_inclusion", "不可信外部组件或工作流引用风险"},
		{"CWE-494", "class:supply_chain_untrusted_inclusion", "不可信外部组件或工作流引用风险"},
		{"CWE-200", "class:information_exposure", "未授权敏感配置或信息暴露"},
		{"CWE-359", "class:information_exposure", "未授权敏感配置或信息暴露"},
		{"CWE-662", "class:concurrency_sync", "并发同步与事务边界控制不当"},
		{"CWE-799", "class:interaction_frequency", "业务操作频率与幂等控制不当"},
		{"CWE-476", "class:improper_exception_handling", "异常清理或空值解引用处理不当"},
		{"CWE-460", "class:improper_exception_handling", "异常清理或空值解引用处理不当"},
		{"CWE-754", "class:improper_exception_handling", "异常清理或空值解引用处理不当"},
		{"CWE-755", "class:improper_exception_handling", "异常清理或空值解引用处理不当"},
		{"CWE-1104", "class:vulnerable_dependency", "第三方依赖组件安全风险"},
		{"CWE-1395", "class:vulnerable_dependency", "第三方依赖组件安全风险"},
		{"CWE-472", "class:client_controlled_parameter", "客户端可控安全关键参数"},
		{"CWE-602", "class:client_controlled_parameter", "客户端可控安全关键参数"},
	}

	for _, tc := range cases {
		t.Run(tc.cwe, func(t *testing.T) {
			f := models.Finding{
				FilePath:           "backend/src/controllers/authController.js",
				LineNumber:         24,
				Scanner:            "ai_llm",
				CWE:                tc.cwe,
				Title:              "Security token and password handling",
				Category:           "敏感信息泄露",
				Description:        "Handler processes password, token, samesite cookie, and xss text without hard-coded secret.",
				EvidenceJSON:       `{"note":"password token secret xss samesite"}`,
				CodeSnippet:        `const token = jwt.sign({ id: user._id }, process.env.JWT_SECRET);`,
				FunctionCode:       "async function handle(req, res) {\n  const token = jwt.sign({ id: user._id }, process.env.JWT_SECRET);\n  return res.json({ ok: true });\n}",
				Status:             "confirmed",
				VerificationStatus: "confirmed",
				Confidence:         0.9,
			}

			key, label := findingTaxonomy(f)
			if key != tc.wantKey || label != tc.wantLabel {
				t.Fatalf("%s: findingTaxonomy() = (%q, %q), want (%q, %q)", tc.cwe, key, label, tc.wantKey, tc.wantLabel)
			}

			canonical, ok := canonicalizeAIFindingIdentity(f)
			if !ok || !ai.IsSpecificFindingIdentity(canonical.Category) || !containsHan(canonical.Category) {
				t.Fatalf("%s: canonicalizeAIFindingIdentity failed: ok=%v category=%q title=%q", tc.cwe, ok, canonical.Category, canonical.Title)
			}

			decision := evaluateFindingEvidenceContractWithPolicy(canonical, findingEvidencePolicy{AutoRejectUnproven: true})
			if strings.Contains(decision.Reason, "仅发现运行时敏感键名读取") {
				t.Fatalf("%s entered hardcoded-secret exposure gate: %+v", tc.cwe, decision)
			}
			if findingEligibleForHardcodedSecretGate(f) {
				t.Fatalf("%s must never be eligible for hardcoded-secret gate", tc.cwe)
			}
		})
	}

	// Preserve price_tampering when title/category explicitly names price/amount tampering on CWE-840.
	priceFinding := models.Finding{
		CWE:   "CWE-840",
		Title: "客户端可控金额或价格篡改",
	}
	if key, _ := findingTaxonomy(priceFinding); key != "class:price_tampering" {
		t.Fatalf("CWE-840 with explicit price tampering title got %q, want class:price_tampering", key)
	}

	// Explicit valid CWE not in findingExactCWETaxonomy must not be overridden by prose keywords.
	unmappedCWE := models.Finding{
		CWE:          "CWE-462",
		Title:        "Duplicate key in map",
		Description:  "Associative map token password samesite xss collision.",
		EvidenceJSON: `{"raw":"password token secret xss"}`,
	}
	if key, label := findingTaxonomy(unmappedCWE); key != "cwe:cwe-462" || label != "关联列表重复键风险" {
		t.Fatalf("explicit unmapped CWE was overridden by prose keywords: key=%q label=%q", key, label)
	}

	// EvidenceJSON alone must not trigger keyword guessing when CWE is empty.
	evidenceOnly := models.Finding{
		Title:        "自定义状态异常",
		Category:     "自定义状态异常",
		Description:  "返回结构不一致",
		EvidenceJSON: `{"snippet":"const password = token; samesite xss"}`,
	}
	if key, _ := findingTaxonomy(evidenceOnly); strings.HasPrefix(key, "class:") {
		t.Fatalf("EvidenceJSON leaked into fallback keyword taxonomy: got %q", key)
	}
}

func Test1204LifecycleEnumerationSupplyChainDirectSnippetContract(t *testing.T) {
	for _, tc := range []struct {
		cwe  string
		file string
		code string
	}{
		{"CWE-613", "src/controllers/login.js", `const token = jwt.sign({ id: user._id }, process.env.JWT_SECRET);`},
		{"CWE-620", "src/controllers/password.js", `await UserPassword.findOneAndUpdate({ user: req.params.id }, { password: hash });`},
		{"CWE-204", "src/controllers/forgetPassword.js", `return res.status(404).json({ success: false, message: 'No account with this email has been registered.' });`},
		{"CWE-829", ".github/workflows/ci.yml", `uses: third-party/untrusted-action@main`},
	} {
		f := models.Finding{
			FilePath:           tc.file,
			LineNumber:         15,
			Scanner:            "ai_llm",
			CWE:                tc.cwe,
			Title:              "Security issue",
			Description:        "Confirmed intrinsic/lifecycle security flaw.",
			CodeSnippet:        tc.code,
			FunctionCode:       tc.code,
			Status:             "confirmed",
			VerificationStatus: "confirmed",
			Confidence:         0.88,
		}
		f, ok := canonicalizeAIFindingIdentity(f)
		if !ok {
			t.Fatalf("%s failed canonicalizeAIFindingIdentity", tc.cwe)
		}
		decision := evaluateFindingEvidenceContractWithPolicy(f, findingEvidencePolicy{AutoRejectUnproven: true})
		if decision.Action != "pass" {
			t.Fatalf("%s with file+line+snippet+confirmed should pass without 3-stage taint flow, got %+v", tc.cwe, decision)
		}

		noSnippet := f
		noSnippet.CodeSnippet = ""
		noSnippet.FunctionCode = ""
		if d := evaluateFindingEvidenceContract(noSnippet); d.Action != "review" {
			t.Fatalf("%s missing snippet should require review, got %+v", tc.cwe, d)
		}
	}
}

func Test1204MongooseNoSQLSinksComputedPropertyAndReqParamsScalarDefense(t *testing.T) {
	// 1. All expanded Mongoose query/mutation methods & Multer file upload methods match sinks.
	nosqlSnippets := []string{
		`await Model.findOne({ email: input });`,
		`await Model.findById(input);`,
		`await Model.findOneAndUpdate({ _id: id }, payload);`,
		`await Model.findOneAndDelete({ code: input });`,
		`await Model.findOneAndRemove({ code: input });`,
		`await Model.countDocuments(query);`,
		`await Model.estimatedDocumentCount(query);`,
		`await Model.updateOne(filter, update);`,
		`await Model.updateMany(filter, update);`,
		`await Model.replaceOne(filter, replacement);`,
		`await Model.deleteOne(filter);`,
		`await Model.deleteMany(filter);`,
		`await Model.bulkWrite(ops);`,
		`Model.find().where(filter).equals(equal);`,
	}
	for _, snippet := range nosqlSnippets {
		if !taintSinkEvidenceMatches("class:nosql_injection", snippet, "src/controller.js") {
			t.Errorf("expected Mongoose sink match for: %s", snippet)
		}
	}

	uploadSnippets := []string{
		`const upload = multer({ storage });`,
		`const storage = multer.diskStorage({ destination: '/tmp' });`,
		`const mem = multer.memoryStorage();`,
		`router.post('/avatar', upload.single('file'), handler);`,
		`router.post('/docs', upload.array('files', 5), handler);`,
		`router.post('/mixed', upload.fields([{ name: 'avatar' }]), handler);`,
		`await req.files.avatar.mv(targetPath);`,
		`fs.createWriteStream(targetPath);`,
	}
	for _, snippet := range uploadSnippets {
		if !taintSinkEvidenceMatches("class:file_upload", snippet, "src/upload.js") {
			t.Errorf("expected file_upload sink match for: %s", snippet)
		}
	}

	// 2. JS computed property { [filter]: equal } forms a verified connected taint flow.
	computedCode := "async function filterRecords(req, res) {\n  const { filter, equal } = req.query;\n  const query = { removed: false, [filter]: equal };\n  const result = await Model.findOne(query);\n  return res.json(result);\n}"
	computedFinding := models.Finding{
		FilePath:           "src/controllers/filter.js",
		LineNumber:         4,
		Scanner:            "ai_llm",
		CWE:                "CWE-943",
		Title:              "NoSQL 注入",
		Category:           "NoSQL 注入",
		Description:        "req.query.filter and req.query.equal reach Model.findOne via computed property.",
		FunctionCode:       computedCode,
		CodeSnippet:        "const result = await Model.findOne(query);",
		Status:             "confirmed",
		VerificationStatus: "confirmed",
		Confidence:         0.92,
		ChainNodes: agentChainNodesJSON([]ai.FindingChainNode{
			{Role: "source", Name: "req.query", FilePath: "src/controllers/filter.js", Line: 2, Evidence: "const { filter, equal } = req.query;", FunctionCode: computedCode},
			{Role: "propagation", Name: "query", FilePath: "src/controllers/filter.js", Line: 3, Evidence: "const query = { removed: false, [filter]: equal };", FunctionCode: computedCode},
			{Role: "sink", Name: "Model.findOne", FilePath: "src/controllers/filter.js", Line: 4, Evidence: "const result = await Model.findOne(query);", FunctionCode: computedCode},
		}),
	}
	if d := evaluateFindingEvidenceContractWithPolicy(computedFinding, findingEvidencePolicy{AutoRejectUnproven: true}); d.Action != "pass" {
		t.Fatalf("computed property NoSQL flow was not accepted: %+v", d)
	}

	// 3. Chained .where(filter).equals(equal) forms a verified connected taint flow.
	chainedCode := "async function list(req, res) {\n  const { filter, equal } = req.query;\n  const docs = await Model.find({ removed: false })\n    .where(filter)\n    .equals(equal);\n  return res.json(docs);\n}"
	chainedFinding := models.Finding{
		FilePath:           "src/controllers/paginatedList.js",
		LineNumber:         3,
		Scanner:            "ai_llm",
		CWE:                "CWE-943",
		Title:              "NoSQL 注入",
		Category:           "NoSQL 注入",
		Description:        "Chained .where(filter).equals(equal) accepts unvalidated query operator objects.",
		FunctionCode:       chainedCode,
		CodeSnippet:        "const docs = await Model.find({ removed: false })",
		Status:             "confirmed",
		VerificationStatus: "confirmed",
		Confidence:         0.91,
		ChainNodes: agentChainNodesJSON([]ai.FindingChainNode{
			{Role: "source", Name: "req.query", FilePath: "src/controllers/paginatedList.js", Line: 2, Evidence: "const { filter, equal } = req.query;", FunctionCode: chainedCode},
			{Role: "sink", Name: "Model.find", FilePath: "src/controllers/paginatedList.js", Line: 3, Evidence: "const docs = await Model.find({ removed: false })", FunctionCode: chainedCode},
		}),
	}
	if d := evaluateFindingEvidenceContractWithPolicy(chainedFinding, findingEvidencePolicy{AutoRejectUnproven: true}); d.Action != "pass" {
		t.Fatalf("chained .where().equals() NoSQL flow was not accepted: %+v", d)
	}

	// 4. Express req.params.<ident> scalar counterproof deterministically rejects operator-injection claims.
	scalarCode := "async function readById(req, res) {\n  const { id } = req.params;\n  const doc = await Model.findOne({ _id: id, removed: false });\n  return res.json(doc);\n}"
	scalarFinding := models.Finding{
		FilePath:           "src/controllers/read.js",
		LineNumber:         3,
		Scanner:            "ai_llm",
		CWE:                "CWE-943",
		Title:              "NoSQL 注入",
		Category:           "NoSQL 注入",
		Description:        "req.params.id passed to Model.findOne",
		FunctionCode:       scalarCode,
		CodeSnippet:        "const doc = await Model.findOne({ _id: id, removed: false });",
		Status:             "confirmed",
		VerificationStatus: "confirmed",
		Confidence:         0.90,
		ChainNodes: agentChainNodesJSON([]ai.FindingChainNode{
			{Role: "source", Name: "req.params.id", FilePath: "src/controllers/read.js", Line: 2, Evidence: "const { id } = req.params;", FunctionCode: scalarCode},
			{Role: "sink", Name: "Model.findOne", FilePath: "src/controllers/read.js", Line: 3, Evidence: "const doc = await Model.findOne({ _id: id, removed: false });", FunctionCode: scalarCode},
		}),
	}
	scalarDecision := evaluateFindingEvidenceContractWithPolicy(scalarFinding, findingEvidencePolicy{AutoRejectUnproven: true})
	if scalarDecision.Action != "false_positive" || !strings.Contains(scalarDecision.Reason, "Express req.params 路由路径参数恒为标量字符串") {
		t.Fatalf("expected deterministic req.params scalar counterproof false_positive, got %+v", scalarDecision)
	}

	// Negative control: req.params into $regex / new RegExp must NOT be auto-defended as scalar-safe.
	regexCode := "async function byPattern(req, res) {\n  const pat = req.params.pat;\n  const docs = await Model.findOne({ name: { $regex: new RegExp(pat, 'i') } });\n  return res.json(docs);\n}"
	regexFinding := models.Finding{
		FilePath:           "src/controllers/byPattern.js",
		LineNumber:         3,
		Scanner:            "ai_llm",
		CWE:                "CWE-943",
		Title:              "NoSQL 注入",
		Category:           "NoSQL 注入",
		Description:        "req.params.pat compiled into RegExp for $regex.",
		FunctionCode:       regexCode,
		CodeSnippet:        "const docs = await Model.findOne({ name: { $regex: new RegExp(pat, 'i') } });",
		Status:             "confirmed",
		VerificationStatus: "confirmed",
		Confidence:         0.88,
		ChainNodes: agentChainNodesJSON([]ai.FindingChainNode{
			{Role: "source", Name: "pat", FilePath: "src/controllers/byPattern.js", Line: 2, Evidence: "const pat = req.params.pat;", FunctionCode: regexCode},
			{Role: "sink", Name: "Model.findOne", FilePath: "src/controllers/byPattern.js", Line: 3, Evidence: "const docs = await Model.findOne({ name: { $regex: new RegExp(pat, 'i') } });", FunctionCode: regexCode},
		}),
	}
	if d := evaluateFindingEvidenceContractWithPolicy(regexFinding, findingEvidencePolicy{AutoRejectUnproven: true}); d.Action == "false_positive" {
		t.Fatalf("req.params feeding $regex/new RegExp must not be dismissed by scalar defense: %+v", d)
	}
}

func Test1204ConfirmedVerdictGuardCapsAtNeedsReviewWithContractOverride(t *testing.T) {
	// Taint contract: confirmed with >= 2 source-verified chain nodes, static connector missing intermediate bridge, no counterproof.
	taintCode := "async function search(req, res) {\n  const rawFilter = extractCustomFilter(req);\n  const rows = await Model.findOne(builtQuery);\n  return res.json(rows);\n}"
	taintConfirmed := models.Finding{
		FilePath:           "src/controllers/customSearch.js",
		LineNumber:         3,
		Scanner:            "ai_llm",
		CWE:                "CWE-943",
		Title:              "NoSQL 注入",
		Category:           "NoSQL 注入",
		Description:        "Confirmed NoSQL injection across helper.",
		FunctionCode:       taintCode,
		CodeSnippet:        "const rows = await Model.findOne(builtQuery);",
		Status:             "confirmed",
		VerificationStatus: "confirmed",
		Confidence:         0.93,
		ChainNodes: agentChainNodesJSON([]ai.FindingChainNode{
			{Role: "source", Name: "rawFilter", FilePath: "src/controllers/customSearch.js", Line: 2, Evidence: "const rawFilter = extractCustomFilter(req);", FunctionCode: taintCode},
			{Role: "sink", Name: "Model.findOne", FilePath: "src/controllers/customSearch.js", Line: 3, Evidence: "const rows = await Model.findOne(builtQuery);", FunctionCode: taintCode},
		}),
	}
	outTaint := applyFindingEvidenceContractWithPolicy([]models.Finding{taintConfirmed}, findingEvidencePolicy{AutoRejectUnproven: true})[0]
	if outTaint.VerificationStatus != "needs_review" || outTaint.Status == "false_positive" {
		t.Fatalf("confirmed taint finding with 2 source-verified nodes was flipped to false_positive: %+v", outTaint)
	}
	if outTaint.Confidence > 0.65 {
		t.Fatalf("expected confidence capped at 0.65, got %v", outTaint.Confidence)
	}
	taintMeta := parseFindingObject(outTaint.FindingMetadata)
	if taintMeta["contract_override"] != true {
		t.Fatalf("expected contract_override=true in FindingMetadata, got %+v", taintMeta)
	}

	// Logic contract: confirmed with >= 2 source-verified chain nodes but missing object role.
	logicCode := "async function approveOrder(req, res) {\n  const orderId = req.body.orderId;\n  await Order.updateOne({ _id: orderId }, { approved: true });\n}"
	logicConfirmed := models.Finding{
		FilePath:           "src/controllers/orderApprove.js",
		LineNumber:         3,
		Scanner:            "ai_llm",
		CWE:                "CWE-840",
		Title:              "业务逻辑与金额完整性校验缺陷",
		Category:           "业务逻辑与金额完整性校验缺陷",
		Description:        "Confirmed logic bypass.",
		FunctionCode:       logicCode,
		CodeSnippet:        "await Order.updateOne({ _id: orderId }, { approved: true });",
		Status:             "confirmed",
		VerificationStatus: "confirmed",
		Confidence:         0.90,
		ChainNodes: agentChainNodesJSON([]ai.FindingChainNode{
			{Role: "entry", Name: "orderId", FilePath: "src/controllers/orderApprove.js", Line: 2, Evidence: "const orderId = req.body.orderId;", FunctionCode: logicCode},
			{Role: "effect", Name: "Order.updateOne", FilePath: "src/controllers/orderApprove.js", Line: 3, Evidence: "await Order.updateOne({ _id: orderId }, { approved: true });", FunctionCode: logicCode},
		}),
	}
	outLogic := applyFindingEvidenceContractWithPolicy([]models.Finding{logicConfirmed}, findingEvidencePolicy{AutoRejectUnproven: true})[0]
	if outLogic.VerificationStatus != "needs_review" || outLogic.Status == "false_positive" {
		t.Fatalf("confirmed logic finding with 2 source-verified nodes was flipped to false_positive: %+v", outLogic)
	}
	if outLogic.Confidence > 0.65 || parseFindingObject(outLogic.FindingMetadata)["contract_override"] != true {
		t.Fatalf("expected confidence <= 0.65 and contract_override=true on logic finding: conf=%v meta=%s", outLogic.Confidence, outLogic.FindingMetadata)
	}
}

func Test1204FingerprintAntiCollisionFor17LockfileCVEsAndSameLineCWEs(t *testing.T) {
	seen := make(map[string]string, 17)
	for i := 1; i <= 17; i++ {
		cve := fmt.Sprintf("CVE-2025-%04d", 1000+i)
		pkg := fmt.Sprintf("pkg-%d", i)
		f := models.Finding{
			FilePath:          "frontend/package-lock.json",
			LineNumber:        16,
			VulnerabilityType: "第三方依赖已知漏洞",
			Category:          "第三方依赖已知漏洞",
			Title:             "第三方依赖已知漏洞",
			Scanner:           "trivy",
			CWE:               "CWE-1395",
			CVE:               cve,
			CodeSnippet:       `"lockfileVersion": 2,`,
			EvidenceJSON:      fmt.Sprintf(`{"tool":"trivy","finding_type":"dependency","rule_id":%q,"package_name":%q,"installed_version":"1.0.0"}`, cve, pkg),
		}
		fp := findingFingerprint(f)
		if prev, dup := seen[fp]; dup {
			t.Fatalf("fingerprint collision on package-lock.json:16 between %s and %s: %s", prev, cve, fp)
		}
		seen[fp] = cve
	}
	if len(seen) != 17 {
		t.Fatalf("expected 17 distinct fingerprints, got %d", len(seen))
	}

	cweA := models.Finding{
		FilePath: "src/payment.js", LineNumber: 29, FunctionName: "remove",
		VulnerabilityType: "安全缺陷", CWE: "CWE-662", CodeSnippet: "await Invoice.findOneAndUpdate(...)",
	}
	cweB := cweA
	cweB.CWE = "CWE-840"
	if findingFingerprint(cweA) == findingFingerprint(cweB) {
		t.Fatal("different CWEs on the same line produced identical fingerprints")
	}
}

func Test1204SameFunctionRootCauseClusteringPaymentRemoveAndInvoiceCreate(t *testing.T) {
	removeFnCode := `const remove = async (req, res) => {
  const previousPayment = await Payment.findOne({ _id: req.params.id, removed: false });
  await Invoice.findOneAndUpdate({ _id: previousPayment.invoice }, { $inc: { credit: -previousPayment.amount } });
  const updates = { removed: true };
  const result = await Payment.findOneAndUpdate({ _id: req.params.id, removed: false }, { $set: updates });
  return res.status(200).json({ success: true, result });
};`

	paymentFindings := []models.Finding{
		{
			FilePath:           "backend/src/controllers/appControllers/paymentController/remove.js",
			LineNumber:         29,
			EndLine:            32,
			FunctionName:       "remove",
			FunctionStartLine:  1,
			FunctionEndLine:    55,
			FunctionCode:       removeFnCode,
			CodeSnippet:        `await Invoice.findOneAndUpdate({ _id: previousPayment.invoice }, { $inc: { credit: -previousPayment.amount } });`,
			Scanner:            "ai_llm",
			Severity:           "high",
			CWE:                "CWE-662",
			Title:              "并发同步与事务边界控制不当",
			Category:           "并发同步与事务边界控制不当",
			Description:        "删除收款记录时先非原子扣减发票 credit 再标记收款删除，并发请求可导致重复回退。",
			Status:             "confirmed",
			VerificationStatus: "confirmed",
			VerificationMethod: "independent_blind_review",
			VerificationReason: "Confirmed non-atomic two-step update without transaction or conditional guard.",
			Confidence:         0.92,
		},
		{
			FilePath:           "backend/src/controllers/appControllers/paymentController/remove.js",
			LineNumber:         45,
			EndLine:            47,
			FunctionName:       "remove",
			FunctionStartLine:  1,
			FunctionEndLine:    55,
			FunctionCode:       removeFnCode,
			CodeSnippet:        `const result = await Payment.findOneAndUpdate({ _id: req.params.id, removed: false }, { $set: updates });`,
			Scanner:            "ai_llm",
			Severity:           "medium",
			CWE:                "CWE-362",
			Title:              "竞态条件",
			Category:           "竞态条件",
			Description:        "收款软删除与账单额度更新缺少事务包裹。",
			Status:             "open",
			VerificationStatus: "needs_review",
			Confidence:         0.65,
		},
		{
			FilePath:           "backend/src/controllers/appControllers/paymentController/remove.js",
			LineNumber:         51,
			EndLine:            52,
			FunctionName:       "remove",
			FunctionStartLine:  1,
			FunctionEndLine:    55,
			FunctionCode:       removeFnCode,
			CodeSnippet:        `return res.status(200).json({ success: true, result });`,
			Scanner:            "ai_llm",
			Severity:           "medium",
			CWE:                "CWE-367",
			Title:              "竞态条件",
			Category:           "竞态条件",
			Description:        "返回语句本身不构成独立竞态。",
			Status:             "false_positive",
			VerificationStatus: "rejected",
			Confidence:         0.35,
		},
	}

	clusteredPayment := mergeScanFindings(paymentFindings)
	if len(clusteredPayment) != 1 {
		t.Fatalf("expected paymentController/remove.js :29/:45/:51 variants to merge into 1 finding, got %d: %+v", len(clusteredPayment), clusteredPayment)
	}
	if clusteredPayment[0].VerificationStatus != "confirmed" || clusteredPayment[0].Status != "confirmed" {
		t.Fatalf("expected Tier>=2 confirmed verdict to win in concurrency_atomicity cluster, got status=%q verification=%q", clusteredPayment[0].Status, clusteredPayment[0].VerificationStatus)
	}
	payMeta := parseFindingObject(clusteredPayment[0].FindingMetadata)
	if clusterID, _ := payMeta["root_cause_cluster_id"].(string); !strings.Contains(clusterID, "concurrency_atomicity") {
		t.Fatalf("expected concurrency_atomicity root_cause_cluster_id, got %q", clusterID)
	}
	if locs := findingMetadataLocations(payMeta); len(locs) != 3 {
		t.Fatalf("expected all 3 merged locations (:29, :45, :51) preserved, got %d: %+v", len(locs), locs)
	}

	// (b) invoiceController/create.js business_rule_review clustering
	createFnCode := `const create = async (req, res) => {
  const { items = [], taxRate = 0, discount = 0 } = req.body;
  let subTotal = calculate.subTotal(items);
  const result = await new Model(body).save();
  return res.status(200).json({ success: true, result });
};`
	invoiceFindings := []models.Finding{
		{
			FilePath:           "backend/src/controllers/appControllers/invoiceController/create.js",
			LineNumber:         51,
			FunctionName:       "create",
			FunctionStartLine:  1,
			FunctionEndLine:    80,
			FunctionCode:       createFnCode,
			CodeSnippet:        `const { items = [], taxRate = 0, discount = 0 } = req.body;`,
			Scanner:            "ai_llm",
			Severity:           "medium",
			CWE:                "CWE-840",
			Title:              "业务逻辑与金额完整性校验缺陷",
			Category:           "业务逻辑与金额完整性校验缺陷",
			Description:        "需确认折扣大于小计时业务是否允许负金额发票。",
			Status:             "open",
			VerificationStatus: "needs_review",
			MissingEvidence:    `["business_rule:invoice_allow_negative_or_zero_total"]`,
			Confidence:         0.62,
		},
		{
			FilePath:           "backend/src/controllers/appControllers/invoiceController/create.js",
			LineNumber:         62,
			FunctionName:       "create",
			FunctionStartLine:  1,
			FunctionEndLine:    80,
			FunctionCode:       createFnCode,
			CodeSnippet:        `const result = await new Model(body).save();`,
			Scanner:            "ai_llm",
			Severity:           "medium",
			CWE:                "CWE-799",
			Title:              "业务操作频率与幂等控制不当",
			Category:           "业务操作频率与幂等控制不当",
			Description:        "需确认发票创建接口是否要求客户端幂等键。",
			Status:             "open",
			VerificationStatus: "needs_review",
			MissingEvidence:    `["business_rule:invoice_create_idempotency_requirement"]`,
			Confidence:         0.60,
		},
	}

	clusteredInvoice := mergeScanFindings(invoiceFindings)
	if len(clusteredInvoice) != 1 {
		t.Fatalf("expected invoiceController/create.js :51/:62 business_rule needs_review items to merge into 1, got %d", len(clusteredInvoice))
	}
	if clusteredInvoice[0].VerificationStatus != "needs_review" || clusteredInvoice[0].Status != "open" {
		t.Fatalf("expected merged business_rule item to stay open/needs_review, got %+v", clusteredInvoice[0])
	}
	combinedMissing := parseFindingStringList(clusteredInvoice[0].MissingEvidence)
	if len(combinedMissing) != 2 {
		t.Fatalf("expected both unique business_rule MissingEvidence entries preserved, got %v", combinedMissing)
	}
	invMeta := parseFindingObject(clusteredInvoice[0].FindingMetadata)
	if clusterID, _ := invMeta["root_cause_cluster_id"].(string); !strings.Contains(clusterID, "business_rule_review") {
		t.Fatalf("expected business_rule_review root_cause_cluster_id, got %q", clusterID)
	}
	var rawCWEs []interface{}
	if b, err := json.Marshal(invMeta["merged_cwes"]); err == nil {
		_ = json.Unmarshal(b, &rawCWEs)
	}
	if len(rawCWEs) != 2 {
		t.Fatalf("expected 2 merged CWEs recorded in metadata, got %+v", invMeta["merged_cwes"])
	}
}

func Test1204SafeFourTupleCrossScanVerdictInheritance(t *testing.T) {
	t.Setenv(VerdictCacheScopeEnv, "") // unset -> defaults to 4-tuple function scope

	baseFn := "async function remove(req, res) {\n  await Payment.deleteOne({ _id: req.params.id });\n}"
	helperFn := "function verifyAdmin(req) { return req.admin && req.admin.role === 'owner'; }"

	taskCommitA := &models.ScanTask{
		ProjectID:    "proj-1",
		Config:       `{"business_invariants":["single_company_shared_admin_ledger"]}`,
		SnapshotJSON: `{"source":{"fingerprint":"` + strings.Repeat("a", 64) + `"},"defense_profile_digest":"def-v1"}`,
	}
	taskCommitB := &models.ScanTask{
		ProjectID:    "proj-1",
		Config:       `{"business_invariants":["single_company_shared_admin_ledger"]}`,
		SnapshotJSON: `{"source":{"fingerprint":"` + strings.Repeat("b", 64) + `"},"defense_profile_digest":"def-v1"}`,
	}

	finding := models.Finding{
		FilePath:             "src/payment/remove.js",
		LineNumber:           20,
		CWE:                  "CWE-840",
		Title:                "业务逻辑与金额完整性校验缺陷",
		Scanner:              "ai_llm",
		FunctionSourceStatus: "complete",
		FunctionCode:         baseFn,
		ChainNodes: agentChainNodesJSON([]ai.FindingChainNode{
			{Role: "guard", Name: "verifyAdmin", FilePath: "src/middleware/auth.js", Line: 5, Evidence: "return req.admin && req.admin.role === 'owner';", FunctionCode: helperFn},
		}),
	}

	srcA, candA, ruleA, okA := exactAutomatedVerdictIdentity(taskCommitA, finding)
	srcB, candB, ruleB, okB := exactAutomatedVerdictIdentity(taskCommitB, finding)
	if !okA || !okB || srcA != srcB || candA != candB || ruleA != ruleB {
		t.Fatalf("unchanged 4-tuple across commits should match: A=(%s,%s,%s) B=(%s,%s,%s)", srcA, candA, ruleA, srcB, candB, ruleB)
	}

	// Changing ChainNode FunctionCode must invalidate the 4-tuple key.
	changedChain := finding
	changedChain.ChainNodes = agentChainNodesJSON([]ai.FindingChainNode{
		{Role: "guard", Name: "verifyAdmin", FilePath: "src/middleware/auth.js", Line: 5, Evidence: "return true;", FunctionCode: "function verifyAdmin() { return true; }"},
	})
	if srcChain, _, _, _ := exactAutomatedVerdictIdentity(taskCommitB, changedChain); srcChain == srcA {
		t.Fatal("changing ChainNodes FunctionCode did not invalidate 4-tuple fingerprint")
	}

	// Changing ProjectDefenseProfile digest must invalidate the 4-tuple key.
	taskChangedDefense := &models.ScanTask{
		ProjectID:    "proj-1",
		Config:       taskCommitB.Config,
		SnapshotJSON: `{"source":{"fingerprint":"` + strings.Repeat("b", 64) + `"},"defense_profile_digest":"def-v2-no-jwt"}`,
	}
	if srcDef, _, ruleDef, _ := exactAutomatedVerdictIdentity(taskChangedDefense, finding); srcDef == srcA || ruleDef == ruleA {
		t.Fatal("changing ProjectDefenseProfile digest did not invalidate 4-tuple cache key")
	}

	// Changing BusinessInvariants must invalidate the 4-tuple key.
	taskChangedInvariants := &models.ScanTask{
		ProjectID:    "proj-1",
		Config:       `{"business_invariants":["strict_creator_isolation_required"]}`,
		SnapshotJSON: taskCommitB.SnapshotJSON,
	}
	if srcInv, _, ruleInv, _ := exactAutomatedVerdictIdentity(taskChangedInvariants, finding); srcInv == srcA || ruleInv == ruleA {
		t.Fatal("changing BusinessInvariants did not invalidate 4-tuple cache key")
	}

	// Explicit AICR_VERDICT_CACHE_SCOPE=source still uses exact commit fingerprint.
	t.Setenv(VerdictCacheScopeEnv, "source")
	srcExplicitCommit, _, _, okExplicit := exactAutomatedVerdictIdentity(taskCommitB, finding)
	if !okExplicit || srcExplicitCommit != strings.Repeat("b", 64) {
		t.Fatalf("explicit AICR_VERDICT_CACHE_SCOPE=source did not return commit fingerprint: %q", srcExplicitCommit)
	}
}
