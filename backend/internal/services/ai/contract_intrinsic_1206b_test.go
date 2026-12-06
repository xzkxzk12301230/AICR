package ai

import (
	"context"
	"strings"
	"testing"
)

type stubAnalyzer1206bLLM struct {
	response string
}

func (s *stubAnalyzer1206bLLM) Chat(_ context.Context, _ []Message) (string, error) {
	return s.response, nil
}

func (s *stubAnalyzer1206bLLM) ChatStream(_ context.Context, _ []Message, onChunk func(string)) error {
	if onChunk != nil && s.response != "" {
		onChunk(s.response)
	}
	return nil
}

func (s *stubAnalyzer1206bLLM) Name() string {
	return "stub-1206b"
}

func Test1206bForgetPasswordCWE338IntrinsicValidationAndAnalyzerConfirmation(t *testing.T) {
	filePath := "controllers/coreControllers/adminAuth/forgetPassword.js"
	seed := FindingInput{
		CandidateID:        "cand-forget-338",
		FilePath:           filePath,
		LineNumber:         46,
		EndLine:            46,
		Severity:           "high",
		Dimension:          "security",
		Category:           "账户验证令牌使用非密码学安全随机标识",
		VulnerabilityType:  "账户验证令牌使用非密码学安全随机标识",
		Title:              "账户验证令牌使用非密码学安全随机标识",
		Description:        "重置令牌使用 shortid.generate() 生成，熵值与不可预测性不足。",
		DataFlow:           "effect: const resetToken = shortid.generate(); in forgetPassword (line 46)",
		FunctionName:       "forgetPassword",
		CodeSnippet:        "",
		FunctionCode:       "",
		CodeContext:        "CROSS-LAYER COUNTEREXAMPLE SLICE:\nEXACT HYPOTHESIS EVIDENCE controllers/coreControllers/adminAuth/forgetPassword.js:46 (effect):\nconst resetToken = shortid.generate();\n",
		CWE:                "CWE-338",
		Scanner:            "logic_semantic",
		Status:             "open",
		VerificationStatus: "needs_review",
		Confidence:         0.75,
		ChainNodes: []FindingChainNode{
			{
				Role:     "effect",
				Name:     "shortid.generate",
				FilePath: filePath,
				Line:     46,
				Evidence: "const resetToken = shortid.generate();",
			},
		},
	}

	t.Run("validateFindingInputs accepts executable ChainNodes or CodeContext for intrinsic CWE-338", func(t *testing.T) {
		confirmedWithoutSnippet := seed
		confirmedWithoutSnippet.VerificationStatus = "confirmed"
		confirmedWithoutSnippet.Status = "confirmed"
		normalized, errs := validateFindingInputs([]FindingInput{confirmedWithoutSnippet}, AgentInput{})
		if len(errs) > 0 {
			t.Fatalf("expected 0 validation errors when ChainNodes/CodeContext provide statement proof, got %v", errs)
		}
		if len(normalized) != 1 || normalized[0].VerificationStatus != "confirmed" {
			t.Fatalf("expected confirmed finding, got %+v", normalized)
		}

		emptyProof := confirmedWithoutSnippet
		emptyProof.CodeContext = ""
		emptyProof.ChainNodes = []FindingChainNode{{Role: "effect", Name: "shortid.generate", FilePath: filePath, Line: 46, Evidence: "// comment only"}}
		_, emptyErrs := validateFindingInputs([]FindingInput{emptyProof}, AgentInput{})
		if len(emptyErrs) == 0 {
			t.Fatalf("expected validation error when intrinsic finding has no snippet, function_code, code_context, or executable chain_node evidence")
		}
	})

	t.Run("Analyzer confirms arrow-function CWE-338 seed without downgrading to automated_verification_incomplete", func(t *testing.T) {
		llm := &stubAnalyzer1206bLLM{
			response: `{
				"verification_status": "confirmed",
				"verification_reason": "forgetPassword.js 第 46 行调用 shortid.generate() 生成密码重置令牌并写入 UserPassword，后续在 resetPassword 中直接作为凭据核对，缺少密码学安全随机源。",
				"missing_evidence": [],
				"external_controllability": "proven",
				"variable_connectivity": "proven",
				"dangerous_call": "proven",
				"defense_effectiveness": "absent",
				"data_flow": "Entry: forgetPassword (line 10) -> Unsafe PRNG: const resetToken = shortid.generate(); (line 46) -> Persist: UserPassword.findOneAndUpdate({ resetToken }) (line 47)",
				"suggestion": "使用 crypto.randomBytes(32).toString('hex') 替代 shortid.generate()。",
				"confidence": 0.93,
				"chain_nodes": [
					{"role": "effect", "name": "shortid.generate", "file_path": "controllers/coreControllers/adminAuth/forgetPassword.js", "line": 46, "evidence": "const resetToken = shortid.generate();"}
				]
			}`,
		}
		analyzer := &AnalyzerAgent{llm: llm}
		out, err := analyzer.Execute(context.Background(), AgentInput{
			Findings: []FindingInput{seed},
		})
		if err != nil {
			t.Fatalf("Analyzer.Execute returned unexpected error: %v", err)
		}
		if out == nil || len(out.Findings) != 1 {
			t.Fatalf("expected 1 finding from Analyzer, got %+v", out)
		}
		got := out.Findings[0]
		if got.VerificationStatus != "confirmed" || got.Status != "confirmed" {
			t.Fatalf("expected confirmed CWE-338 verdict without downgrade, got verification_status=%q status=%q reason=%q missing=%v",
				got.VerificationStatus, got.Status, got.VerificationReason, got.MissingEvidence)
		}
		for _, gap := range got.MissingEvidence {
			if strings.EqualFold(gap, "automated_verification_incomplete") {
				t.Fatalf("unexpected automated_verification_incomplete marker on confirmed CWE-338 finding: %v", got.MissingEvidence)
			}
		}
		if !strings.Contains(got.CodeSnippet, "shortid.generate()") {
			t.Fatalf("expected CodeSnippet to be hydrated with anchor statement, got %q", got.CodeSnippet)
		}
		if out.Metadata["decision_downgraded"] == true {
			t.Fatalf("expected decision_downgraded to be absent/false, got metadata=%v", out.Metadata)
		}
	})
}

func Test1206bSharedLogicSubjectMatterContractAlignment(t *testing.T) {
	paymentCreate := FindingInput{
		FilePath:           "controllers/appControllers/paymentController/create.js",
		LineNumber:         11,
		Severity:           "high",
		Dimension:          "security",
		Category:           "客户端可控金额或价格篡改",
		VulnerabilityType:  "客户端可控金额或价格篡改",
		Title:              "支付录入未校验负数或零金额导致应收余额篡改",
		Description:        "req.body.amount 未校验正数范围即直接累加至 creditPayed。",
		DataFlow:           "entry: create (line 11) -> state_check: if (req.body.amount === 0) (line 13) -> effect: Payment.create(req.body) (line 45)",
		CodeSnippet:        "if (req.body.amount === 0) {",
		FunctionCode:       "const create = async (req, res) => {\n  if (req.body.amount === 0) {\n    return res.status(202).json({});\n  }\n  const result = await Model.create(req.body);\n};",
		CWE:                "CWE-20",
		Scanner:            "logic_semantic",
		Status:             "confirmed",
		VerificationStatus: "confirmed",
		ChainNodes: []FindingChainNode{
			{Role: "entry", Name: "create", FilePath: "controllers/appControllers/paymentController/create.js", Line: 11, Evidence: "const create = async (req, res) => {"},
			{Role: "state_check", Name: "req.body.amount", FilePath: "controllers/appControllers/paymentController/create.js", Line: 12, Evidence: "if (req.body.amount === 0) {"},
			{Role: "effect", Name: "Model.create", FilePath: "controllers/appControllers/paymentController/create.js", Line: 15, Evidence: "const result = await Model.create(req.body);"},
			{Role: "commit", Name: "Model.create", FilePath: "controllers/appControllers/paymentController/create.js", Line: 15, Evidence: "const result = await Model.create(req.body);"},
		},
	}

	rolesStateOnly := map[string]bool{
		"entry":       true,
		"state_check": true,
		"effect":      true,
		"commit":      true,
	}
	if LogicClassRequiresObjectRoleOnly("class:input_validation", paymentCreate) {
		t.Fatalf("expected class:input_validation not to require object role exclusively")
	}
	if !LogicRolesSatisfySubjectMatter("class:input_validation", paymentCreate, rolesStateOnly) {
		t.Fatalf("expected class:input_validation to accept state_check as subject-matter role")
	}
	if !LogicRolesSatisfyChain("class:input_validation", paymentCreate, rolesStateOnly) {
		t.Fatalf("expected class:input_validation to satisfy full logic chain with entry + state_check + effect + commit")
	}
	normalized, errs := validateFindingInputs([]FindingInput{paymentCreate}, AgentInput{})
	if len(errs) > 0 || len(normalized) != 1 {
		t.Fatalf("expected validateFindingInputs to accept CWE-20 logic_semantic finding with state_check, got normalized=%d errs=%v", len(normalized), errs)
	}

	for _, authCase := range []struct {
		classKey string
		cwe      string
		title    string
	}{
		{classKey: "class:authorization", cwe: "CWE-862", title: "关键功能缺少权限校验"},
		{classKey: "class:object_authorization", cwe: "CWE-639", title: "对象级授权缺失（IDOR/BOLA）"},
		{classKey: "class:function_authorization", cwe: "CWE-862", title: "跨层敏感功能缺少明确权限校验"},
		{classKey: "class:role_escalation", cwe: "CWE-863", title: "角色或权限字段越权修改"},
		{classKey: "class:mass_assignment", cwe: "CWE-915", title: "受保护字段批量赋值"},
	} {
		f := FindingInput{
			FilePath: "controllers/userController.js",
			CWE:      authCase.cwe,
			Title:    authCase.title,
			Category: authCase.title,
			Scanner:  "logic_semantic",
		}
		if !LogicClassRequiresObjectRoleOnly(authCase.classKey, f) {
			t.Fatalf("expected %s (%s) to require object role", authCase.classKey, authCase.cwe)
		}
		if LogicRolesSatisfyChain(authCase.classKey, f, rolesStateOnly) {
			t.Fatalf("expected %s (%s) to reject state_check-only chain without object role", authCase.classKey, authCase.cwe)
		}
		if LogicRolesSatisfySubjectMatter("", f, rolesStateOnly) {
			t.Fatalf("expected empty-classKey fallback for %s (%s) to reject state_check-only chain", authCase.classKey, authCase.cwe)
		}
		withObject := map[string]bool{"entry": true, "object": true, "effect": true}
		if !LogicRolesSatisfyChain(authCase.classKey, f, withObject) {
			t.Fatalf("expected %s (%s) to accept entry + object + effect", authCase.classKey, authCase.cwe)
		}
	}

	nullDeref := FindingInput{
		FilePath: "controllers/appControllers/paymentController/update.js",
		CWE:      "CWE-476",
		Title:    "数据库单条查询结果未判空直接解引用",
		Category: "数据库单条查询结果未判空直接解引用",
		Scanner:  "logic_semantic",
	}
	if got := findingEvidenceContract(nullDeref); got != "intrinsic" {
		t.Fatalf("expected CWE-476 to use intrinsic evidence contract, got %q", got)
	}
}
