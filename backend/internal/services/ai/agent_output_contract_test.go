package ai

import (
	"strings"
	"testing"
)

func TestRenderAgentPromptAppendsAICROutputContract(t *testing.T) {
	input := AgentInput{Context: map[string]string{"output_language": "zh-CN", "prompt.scanner": "custom scanner prompt"}}
	prompt := renderAgentPrompt(input, "prompt.scanner", "fallback", nil)
	for _, expected := range []string{"custom scanner prompt", "漏洞名称", "standardized Simplified Chinese weakness name", "chain_nodes", "source", "discovery", "leave fix_code, poc", "analyzer and confirmer"} {
		if !strings.Contains(strings.ToLower(prompt), strings.ToLower(expected)) {
			t.Fatalf("prompt does not contain %q:\n%s", expected, prompt)
		}
	}
}

func TestValidateFindingInputsDropsUntypedPlaceholderWithoutRepair(t *testing.T) {
	input := AgentInput{
		Files:   []string{"File: src/app.go\nLine 1 | package main"},
		Context: map[string]string{"output_language": "zh-CN"},
	}
	findings, validationErrors := validateFindingInputs([]FindingInput{{
		FilePath: "src/app.go", LineNumber: 1, Dimension: "security", Title: "none", Category: "none", Description: "none",
		DataFlow: "", POC: "验证方式：使用恶意输入与正常输入进行对照并检查执行结果。", Confidence: 0.8,
	}}, input)
	if len(findings) != 0 || len(validationErrors) != 0 {
		t.Fatalf("untyped candidate was treated as a repairable vulnerability: findings=%#v errors=%#v", findings, validationErrors)
	}
}

func TestValidateFindingInputsDropsGenericSecurityVulnerabilityWithoutRepair(t *testing.T) {
	input := AgentInput{
		Files:   []string{"File: src/app.go\nLine 1 | package main"},
		Context: map[string]string{"output_language": "zh-CN"},
	}
	findings, validationErrors := validateFindingInputs([]FindingInput{{
		FilePath: "src/app.go", LineNumber: 1, Dimension: "security",
		Title: "安全漏洞", Category: "安全漏洞",
		Description: "在 src/app.go:1 检测到安全风险，请结合源码证据、数据流和验证方式确认影响。",
	}}, input)
	if len(findings) != 0 || len(validationErrors) != 0 {
		t.Fatalf("generic location-only candidate was treated as repairable: findings=%#v errors=%#v", findings, validationErrors)
	}
}

func TestValidateFindingInputsInfersConcreteIdentityFromCWE(t *testing.T) {
	input := AgentInput{
		Files:   []string{"File: src/app.go\nLine 1 | package main"},
		Context: map[string]string{"output_language": "zh-CN"},
	}
	findings, validationErrors := validateFindingInputs([]FindingInput{{
		FilePath: "src/app.go", LineNumber: 1, Dimension: "security",
		Title: "安全漏洞", Category: "安全风险", CWE: "CWE-89",
		Description: "用户输入未经参数化处理便拼接到 SQL 查询中。",
		Suggestion:  "使用预编译参数绑定，不要拼接用户输入。",
	}}, input)
	if len(findings) != 1 || len(validationErrors) != 0 {
		t.Fatalf("CWE-backed candidate was not normalized: findings=%#v errors=%#v", findings, validationErrors)
	}
	if findings[0].Title != "SQL 注入" || findings[0].Category != "SQL 注入" {
		t.Fatalf("concrete identity was not inferred: %#v", findings[0])
	}
}

func TestValidateFindingInputsReplacesSecurityWithLocalizedCWEName(t *testing.T) {
	input := AgentInput{
		Files:   []string{"File: src/RoleService.java\nLine 89 | public int allocMenu(Long roleId, List<Long> menuIds) {"},
		Context: map[string]string{"output_language": "zh-CN"},
	}
	findings, validationErrors := validateFindingInputs([]FindingInput{{
		FilePath: "src/RoleService.java", LineNumber: 89, Dimension: "security",
		Title: "Security", Category: "Security", VulnerabilityType: "Security", CWE: "CWE-462",
		Description: "menuIds 中的重复值可能产生重复的角色菜单关联记录。",
		Source:      "Security", Sink: "Security", SourceVariable: "Security",
	}}, input)
	if len(findings) != 1 || len(validationErrors) != 0 {
		t.Fatalf("CWE-462 candidate was not normalized: findings=%#v errors=%#v", findings, validationErrors)
	}
	got := findings[0]
	if got.Title != "关联列表重复键风险" || got.Category != got.Title || got.VulnerabilityType != got.Title {
		t.Fatalf("generic identity was not replaced: %#v", got)
	}
	if got.Source != "" || got.Sink != "" || got.SourceVariable != "" {
		t.Fatalf("generic flow endpoints were retained: %#v", got)
	}
}

func TestValidateFindingInputsDropsUnknownBareCWEIdentityWithoutRepair(t *testing.T) {
	input := AgentInput{
		Files:   []string{"File: src/app.go\nLine 1 | package main"},
		Context: map[string]string{"output_language": "zh-CN"},
	}
	findings, validationErrors := validateFindingInputs([]FindingInput{{
		FilePath: "src/app.go", LineNumber: 1, Dimension: "security",
		Title: "Security", Category: "Security", CWE: "CWE-99999",
		Description: "仅返回了编号，没有说明具体代码缺陷。",
	}}, input)
	if len(findings) != 0 || len(validationErrors) != 0 {
		t.Fatalf("unknown bare-CWE candidate was treated as repairable: findings=%#v errors=%#v", findings, validationErrors)
	}
}

func TestValidateFindingInputsDropsExplicitNoVulnerabilityVerdict(t *testing.T) {
	input := AgentInput{
		Files:   []string{"File: packageFx/pages/myusers/index.js\nLine 23 | this.setData({"},
		Context: map[string]string{"output_language": "zh-CN"},
	}
	findings, validationErrors := validateFindingInputs([]FindingInput{{
		FilePath: "packageFx/pages/myusers/index.js", LineNumber: 23, Dimension: "security",
		Title: "无漏洞", Category: "敏感信息泄露",
		Description: "代码没有输出或硬编码敏感信息。",
	}}, input)
	if len(findings) != 0 || len(validationErrors) != 0 {
		t.Fatalf("negative verdict was treated as a repairable finding: findings=%#v errors=%#v", findings, validationErrors)
	}
}

func TestValidateFindingInputsDropsGeneralPlaceholderWithoutCWE(t *testing.T) {
	input := AgentInput{
		Files:   []string{"File: miniprogram_npm/@vant/weapp/skeleton/index.json\nLine 3 | {}"},
		Context: map[string]string{"output_language": "zh-CN"},
	}
	findings, validationErrors := validateFindingInputs([]FindingInput{{
		FilePath: "miniprogram_npm/@vant/weapp/skeleton/index.json", LineNumber: 3, Dimension: "security",
		Title: "general", Category: "general", CWE: "N/A",
		Description: "unsupported or generic issue type",
	}}, input)
	if len(findings) != 0 || len(validationErrors) != 0 {
		t.Fatalf("generic placeholder was treated as a repairable finding: findings=%#v errors=%#v", findings, validationErrors)
	}
}

func TestGenericFindingIdentityRejectsContextLabelsButKeepsConcreteWeaknesses(t *testing.T) {
	for _, label := range []string{
		"template", "template issue", "JSON vulnerability", "configuration risk", "Java",
		"frontend security issue", "function", "component finding", "authorization", "cryptography",
		"semgrep", "high", "unknown vulnerability", "fix authorization", "add validation",
		"模板", "模板安全漏洞", "文件类型", "前端问题", "组件风险", "函数", "鉴权", "高危", "修复授权", "添加校验",
	} {
		if !IsGenericFindingIdentity(label) {
			t.Errorf("context-only label %q was treated as a vulnerability name", label)
		}
	}
	for _, label := range []string{
		"Server-side template injection", "SQL injection", "Cross-site scripting (XSS)",
		"Path traversal", "模板注入", "配置文件中的硬编码凭据", "缺少授权检查", "使用不安全的加密算法",
	} {
		if !IsSpecificFindingIdentity(label) {
			t.Errorf("concrete vulnerability name %q was rejected", label)
		}
	}
}

func TestValidateFindingInputsDropsTemplateContextPlaceholder(t *testing.T) {
	input := AgentInput{
		Files:   []string{"File: pages/huodong/index.json\nLine 1 | {"},
		Context: map[string]string{"output_language": "zh-CN"},
	}
	findings, validationErrors := validateFindingInputs([]FindingInput{{
		FilePath: "pages/huodong/index.json", LineNumber: 1, Dimension: "security",
		Title: "template", Category: "template", VulnerabilityType: "template",
		Description: "文件占位信息不可见。", CodeSnippet: `1 | {`, Confidence: 0.60,
	}}, input)
	if len(findings) != 0 || len(validationErrors) != 0 {
		t.Fatalf("template context placeholder became a finding: findings=%#v errors=%#v", findings, validationErrors)
	}
}

func TestCleanFindingFlowEndpointDropsBareCWE(t *testing.T) {
	if got := cleanFindingFlowEndpoint("CWE-434"); got != "" {
		t.Fatalf("bare CWE must not be presented as a flow endpoint: %q", got)
	}
}
