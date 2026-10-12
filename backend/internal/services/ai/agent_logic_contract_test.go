package ai

import "testing"

func TestValidateFindingInputsAcceptsBusinessLogicChainRoles(t *testing.T) {
	code := "func updateOrder(c *Context) {\n" +
		"id := c.Param(\"id\")\n" +
		"order := repo.GetById(id)\n" +
		"repo.Save(order)\n" +
		"}"
	finding := FindingInput{
		FilePath: "api.go", LineNumber: 2, Severity: "high", Dimension: "security",
		Category: "对象级授权缺失（IDOR/BOLA）", Title: "对象级授权缺失（IDOR/BOLA）",
		VulnerabilityType: "对象级授权缺失（IDOR/BOLA）", Description: "对象 ID 进入资源更新路径，需要验证 owner/tenant 约束。",
		DataFlow: "entry -> object -> effect", FunctionCode: code, Suggestion: "按当前用户和对象 ID 联合查询。",
		CWE: "CWE-639", Scanner: "logic_semantic", Status: "confirmed", VerificationStatus: "confirmed", Confidence: 0.8,
		ChainNodes: []FindingChainNode{
			{Role: "entry", Name: "id", FilePath: "api.go", Line: 2, Evidence: "id := c.Param(\"id\")"},
			{Role: "object", Name: "order", FilePath: "api.go", Line: 3, Evidence: "order := repo.GetById(id)"},
			{Role: "effect", Name: "Save", FilePath: "api.go", Line: 4, Evidence: "repo.Save(order)"},
		},
	}
	input := AgentInput{
		Files:   []string{"File: api.go\nLine 1 | func updateOrder(c *Context) {\nLine 2 | id := c.Param(\"id\")\nLine 3 | order := repo.GetById(id)\nLine 4 | repo.Save(order)\nLine 5 | }"},
		Context: map[string]string{"output_language": "zh-CN"},
	}
	got, errors := validateFindingInputs([]FindingInput{finding}, input)
	if len(errors) != 0 || len(got) != 1 {
		t.Fatalf("logic contract rejected valid chain: errors=%#v findings=%#v", errors, got)
	}
	roles := map[string]bool{}
	for _, node := range got[0].ChainNodes {
		roles[node.Role] = true
	}
	for _, role := range []string{"entry", "object", "effect"} {
		if !roles[role] {
			t.Fatalf("logic role %q was normalized away: %#v", role, got[0].ChainNodes)
		}
	}
}

func TestBusinessLogicContractRequiresObjectOrState(t *testing.T) {
	finding := FindingInput{
		FilePath: "api.go", LineNumber: 1, Severity: "high", Category: "业务流程状态跳转校验缺失",
		Title: "业务流程状态跳转校验缺失", Description: "状态跳转缺少前置条件。", DataFlow: "entry -> effect",
		CWE: "CWE-841", Scanner: "logic_semantic", Status: "confirmed", VerificationStatus: "confirmed", Confidence: 0.8,
		ChainNodes: []FindingChainNode{
			{Role: "entry", Name: "approve", FilePath: "api.go", Line: 1, Evidence: "func approve() {"},
			{Role: "effect", Name: "Save", FilePath: "api.go", Line: 2, Evidence: "repo.Save(order)"},
		},
	}
	input := AgentInput{Files: []string{"File: api.go\nLine 1 | func approve() {\nLine 2 | repo.Save(order)\nLine 3 | }"}}
	_, errors := validateFindingInputs([]FindingInput{finding}, input)
	if len(errors) == 0 {
		t.Fatal("logic finding without object/state evidence was accepted")
	}
}

func TestIntrinsicWeakCryptoContractDoesNotRequireInventedSourceSink(t *testing.T) {
	code := `private static final String ALGORITHM = "MD5";
byte[] calculateHash(String password) {
    return MessageDigest.getInstance(ALGORITHM).digest(password.getBytes());
}`
	finding := FindingInput{
		FilePath: "MD5.java", LineNumber: 1, Severity: "high", Dimension: "security",
		Category: "使用不安全的加密算法", Title: "使用 MD5 弱哈希算法",
		VulnerabilityType: "弱加密/密码学风险", Description: "ALGORITHM 固定为 MD5 并传入 MessageDigest.getInstance。",
		DataFlow: code, CodeSnippet: `private static final String ALGORITHM = "MD5";`, FunctionCode: code,
		CWE: "CWE-327", Scanner: "ai_llm", Status: "confirmed", VerificationStatus: "confirmed", Confidence: 0.9,
	}
	input := AgentInput{Files: []string{"File: MD5.java\nLine 1 | private static final String ALGORITHM = \"MD5\";\nLine 2 | byte[] calculateHash(String password) {\nLine 3 | return MessageDigest.getInstance(ALGORITHM).digest(password.getBytes());\nLine 4 | }"}}
	got, errors := validateFindingInputs([]FindingInput{finding}, input)
	if len(errors) != 0 || len(got) != 1 || got[0].VerificationStatus != "confirmed" {
		t.Fatalf("intrinsic weakness was forced to invent source/sink nodes: errors=%#v findings=%#v", errors, got)
	}
}
