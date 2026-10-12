package ai

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
)

type lifecycleFailingLLM struct{}

func (lifecycleFailingLLM) Chat(context.Context, []Message) (string, error) {
	return "", errors.New("provider unavailable")
}
func (lifecycleFailingLLM) ChatStream(context.Context, []Message, func(string)) error {
	return errors.New("provider unavailable")
}
func (lifecycleFailingLLM) Name() string { return "failing" }

type scannerTruncationTestLLM struct {
	calls         int
	truncateCalls int
	response      string
}

func (l *scannerTruncationTestLLM) Chat(ctx context.Context, _ []Message) (string, error) {
	l.calls++
	if l.calls <= l.truncateCalls {
		markCompletionTruncated(ctx)
		return l.response, nil
	}
	return "[]", nil
}

func (l *scannerTruncationTestLLM) ChatStream(context.Context, []Message, func(string)) error {
	return nil
}

func (l *scannerTruncationTestLLM) Name() string { return "scanner-truncation-test" }

type scannerDeferredRetryTestLLM struct {
	calls int
}

func (l *scannerDeferredRetryTestLLM) Chat(context.Context, []Message) (string, error) {
	l.calls++
	if l.calls == 1 {
		return "", errors.New("LLM request failed: dial tcp: lookup provider.invalid: i/o timeout")
	}
	return "[]", nil
}

func (l *scannerDeferredRetryTestLLM) ChatStream(context.Context, []Message, func(string)) error {
	return nil
}

func (l *scannerDeferredRetryTestLLM) Name() string { return "scanner-deferred-retry-test" }

type scannerProviderTimeoutSplitTestLLM struct {
	calls int
}

func (l *scannerProviderTimeoutSplitTestLLM) Chat(context.Context, []Message) (string, error) {
	l.calls++
	if l.calls == 1 {
		return "", errors.New("Post provider: context deadline exceeded (Client.Timeout exceeded while awaiting headers)")
	}
	return "[]", nil
}

func (l *scannerProviderTimeoutSplitTestLLM) ChatStream(context.Context, []Message, func(string)) error {
	return nil
}

func (l *scannerProviderTimeoutSplitTestLLM) Name() string {
	return "scanner-provider-timeout-split-test"
}

func TestReconcileVerificationFindingsCannotAddOrRelocateCandidates(t *testing.T) {
	base := []FindingInput{
		{FilePath: "src/app.go", LineNumber: 10, Severity: "high", Category: "SQL injection", Title: "SQL injection", CWE: "CWE-89", Status: "open", VerificationStatus: "unverified"},
		{FilePath: "src/app.go", LineNumber: 20, Severity: "high", Category: "Command injection", Title: "Command injection", CWE: "CWE-78", Status: "open", VerificationStatus: "unverified"},
	}
	incoming := []FindingInput{
		{FilePath: "src/app.go", LineNumber: 10, Severity: "critical", Category: "Changed", Title: "Changed", CWE: "CWE-999", VerificationStatus: "confirmed", VerificationReason: "source reaches sink"},
		{FilePath: "src/new.go", LineNumber: 30, Severity: "critical", Category: "Invented", Title: "Invented", CWE: "CWE-999", VerificationStatus: "confirmed"},
	}

	got := reconcileVerificationFindings(base, incoming)
	if len(got) != len(base) {
		t.Fatalf("analyzer changed candidate cardinality: got=%d want=%d", len(got), len(base))
	}
	if got[0].FilePath != base[0].FilePath || got[0].LineNumber != base[0].LineNumber || got[0].Severity != "high" || got[0].CWE != "CWE-89" || got[0].Title != base[0].Title {
		t.Fatalf("analyzer changed immutable candidate identity: %#v", got[0])
	}
	if got[0].VerificationStatus != "confirmed" || got[0].Status != "confirmed" {
		t.Fatalf("valid verification update was not applied: %#v", got[0])
	}
	if got[1].VerificationStatus != "needs_review" || got[1].Status != "open" {
		t.Fatalf("omitted candidate was not made non-reportable: %#v", got[1])
	}
}

func TestFindingCandidateIDsAreStableAndRuleSpecific(t *testing.T) {
	findings := []FindingInput{
		{FilePath: "src/app.go", LineNumber: 10, Category: "命令注入", Scanner: "semgrep", ToolRuleID: "rule-a"},
		{FilePath: "src/app.go", LineNumber: 10, Category: "命令注入", Scanner: "semgrep", ToolRuleID: "rule-b"},
	}
	first := ensureFindingCandidateIDs(findings)
	second := ensureFindingCandidateIDs(findings)
	if first[0].CandidateID == "" || first[0].CandidateID != second[0].CandidateID {
		t.Fatalf("candidate ID is not deterministic: first=%q second=%q", first[0].CandidateID, second[0].CandidateID)
	}
	if first[0].CandidateID == first[1].CandidateID {
		t.Fatalf("different tool rules received the same candidate ID: %#v", first)
	}
}

func TestReconcileVerificationFindingsUsesCandidateIDAtSharedLocation(t *testing.T) {
	base := ensureFindingCandidateIDs([]FindingInput{
		{FilePath: "src/app.go", LineNumber: 10, Category: "命令注入", Title: "命令注入", Scanner: "semgrep", ToolRuleID: "rule-a"},
		{FilePath: "src/app.go", LineNumber: 10, Category: "命令注入", Title: "命令注入", Scanner: "semgrep", ToolRuleID: "rule-b"},
	})
	incoming := []FindingInput{
		{CandidateID: base[1].CandidateID, VerificationStatus: "rejected", VerificationReason: "规则 B 已被白名单防护阻断。"},
		{CandidateID: base[0].CandidateID, VerificationStatus: "confirmed", VerificationReason: "规则 A 的外部输入可达危险调用。"},
	}
	got := reconcileVerificationFindings(base, incoming)
	if got[0].VerificationStatus != "confirmed" || got[1].VerificationStatus != "rejected" {
		t.Fatalf("shared-location candidates were matched incorrectly: %#v", got)
	}
}

func TestTrivyVerificationCannotRewriteToolPresentation(t *testing.T) {
	base := []FindingInput{{
		FilePath: "pom.xml", LineNumber: 1, Severity: "medium", Category: "trivy",
		Title: "Original Trivy title", Description: "Original Trivy description", Suggestion: "Fixed version: 2.0.0",
		CWE: "CWE-552", Scanner: "trivy", ToolRuleID: "CVE-2026-1234", VerificationStatus: "needs_review",
	}}
	incoming := []FindingInput{{
		FilePath: "pom.xml", LineNumber: 1, Category: "安全漏洞", Title: "CWE-552",
		Description: "AI rewritten generic description", Suggestion: "AI rewritten suggestion",
		CWE: "CWE-552", Scanner: "ai_llm", VerificationStatus: "needs_review", VerificationReason: "evidence incomplete",
	}}
	got := reconcileVerificationFindings(base, incoming)
	if len(got) != 1 {
		t.Fatalf("unexpected finding count: %#v", got)
	}
	finding := got[0]
	if finding.Scanner != "trivy" || finding.ToolRuleID != "CVE-2026-1234" || finding.Title != base[0].Title || finding.Description != base[0].Description || finding.Suggestion != base[0].Suggestion {
		t.Fatalf("Trivy presentation was modified during AI verification: %#v", finding)
	}
}

func TestExternalToolVerificationCannotRewriteLocalizedPresentation(t *testing.T) {
	base := []FindingInput{{
		FilePath: "cmd/app.go", LineNumber: 42, Severity: "high", Category: "semgrep",
		Title:       "存在命令注入漏洞（dangerous-exec）",
		Description: "Semgrep 在 cmd/app.go 第 42 行检测到命令注入漏洞。",
		Suggestion:  "请避免通过 Shell 拼接并执行外部输入。",
		Scanner:     "semgrep", ToolRuleID: "dangerous-exec", VerificationStatus: "needs_review",
	}}
	incoming := []FindingInput{{
		FilePath: "cmd/app.go", LineNumber: 42, Category: "Command injection",
		Title: "English rewritten title", Description: "English rewritten description",
		Suggestion: "English rewritten suggestion", Scanner: "ai_llm",
		Status: "false_positive", VerificationStatus: "rejected", VerificationReason: "No attacker-controlled input reaches the command.",
	}}
	got := reconcileVerificationFindings(base, incoming)
	if len(got) != 1 {
		t.Fatalf("unexpected finding count: %#v", got)
	}
	if got[0].Title != base[0].Title || got[0].Description != base[0].Description || got[0].Suggestion != base[0].Suggestion || got[0].Scanner != "semgrep" {
		t.Fatalf("localized external-tool presentation was rewritten: %#v", got[0])
	}
	if got[0].VerificationStatus != "rejected" || got[0].Status != "false_positive" {
		t.Fatalf("LLM false-positive verdict was not applied: %#v", got[0])
	}
}

func TestStaticToolFindingsReceiveOneLLMAnalyzerVerdict(t *testing.T) {
	for _, scanner := range []string{"semgrep", "bandit", "gosec"} {
		t.Run(scanner, func(t *testing.T) {
			llm := &budgetTestLLM{response: `[{
				"file_path":"cmd/app.go",
				"line_number":42,
				"severity":"high",
				"dimension":"security",
				"category":"Command injection",
				"title":"Command injection",
				"description":"The command argument is a fixed internal value.",
				"status":"false_positive",
				"verification_status":"rejected",
				"verification_reason":"No attacker-controlled input reaches the command.",
				"confidence":0.95
			}]`}
			input := AgentInput{
				Files:   []string{"File: cmd/app.go\nLine 42 | exec.Command(\"fixed\")"},
				Context: map[string]string{"output_language": "zh-CN"},
				Findings: []FindingInput{{
					FilePath: "cmd/app.go", LineNumber: 42, Severity: "high", Dimension: "security",
					Category: "命令注入", Title: "存在命令注入漏洞", Description: "静态工具命中危险命令调用。",
					Suggestion: "请确认输入来源。", FunctionCode: `exec.Command("fixed")`,
					Scanner: scanner, ToolRuleID: "dangerous-exec", Status: "open", VerificationStatus: "needs_review",
				}},
			}
			output, err := (&AnalyzerAgent{llm: llm}).Execute(context.Background(), input)
			if err != nil {
				t.Fatalf("analyzer failed: %v", err)
			}
			if llm.calls != 1 {
				t.Fatalf("%s finding received %d LLM analyzer calls, want exactly 1", scanner, llm.calls)
			}
			if len(output.Findings) != 1 || output.Findings[0].VerificationStatus != "rejected" || output.Findings[0].Status != "false_positive" {
				t.Fatalf("%s false-positive verdict was not retained: %#v", scanner, output)
			}
		})
	}
}

func TestIndependentConfirmationRequiresAllSeverityConfirmations(t *testing.T) {
	tests := []struct {
		name    string
		finding FindingInput
		want    bool
	}{
		{"confirmed high", FindingInput{Severity: "high", Status: "confirmed", VerificationStatus: "confirmed"}, true},
		{"needs review high", FindingInput{Severity: "high", Status: "open", VerificationStatus: "needs_review"}, false},
		{"evidence-backed review high", FindingInput{
			FilePath: "src/app.go", LineNumber: 10, Severity: "high", Status: "open", VerificationStatus: "needs_review",
			CodeSnippet: `db.Query("SELECT " + input)`,
			ChainNodes: []FindingChainNode{
				{Role: "source", Evidence: "input := request.Query(\"id\")"},
				{Role: "sink", Evidence: "db.Query(query)"},
			},
		}, true},
		{"rejected critical", FindingInput{Severity: "critical", Status: "false_positive", VerificationStatus: "rejected"}, false},
		{"confirmed medium", FindingInput{Severity: "medium", Status: "confirmed", VerificationStatus: "confirmed"}, true},
		{"confirmed low", FindingInput{Severity: "low", Status: "confirmed", VerificationStatus: "confirmed"}, true},
		{"confirmed info", FindingInput{Severity: "info", Status: "confirmed", VerificationStatus: "confirmed"}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := needsIndependentConfirmation(tt.finding); got != tt.want {
				t.Fatalf("needsIndependentConfirmation()=%t want=%t", got, tt.want)
			}
		})
	}
}

func TestConfirmerReviewsNormalSizedEvidenceBackedCandidateSet(t *testing.T) {
	findings := make([]FindingInput, maxIndependentConfirmationFindings+1)
	for i := range findings {
		findings[i] = FindingInput{
			FilePath: "src/app.go", LineNumber: i + 1, Severity: "high", Status: "open", VerificationStatus: "needs_review",
			CodeSnippet: "dangerous(input)",
			ChainNodes: []FindingChainNode{
				{Role: "source", Evidence: "input"},
				{Role: "sink", Evidence: "dangerous(input)"},
			},
		}
	}
	output, err := (&ConfirmerAgent{llm: lifecycleFailingLLM{}}).Execute(context.Background(), AgentInput{Findings: findings})
	if err != nil {
		t.Fatal(err)
	}
	if output.Metadata["reviewed"] != len(findings) || output.Metadata["deferred"] != 0 {
		t.Fatalf("normal-sized confirmation set was unexpectedly deferred: %#v", output.Metadata)
	}
	if len(output.Findings) != len(findings) || output.Findings[len(output.Findings)-1].VerificationStatus != "needs_review" {
		t.Fatalf("failed independent review dropped or promoted a candidate: %#v", output.Findings)
	}
}

func TestParallelConfirmerProgressCountsOnlyIndependentModelReviews(t *testing.T) {
	llm := &budgetTestLLM{response: `{"verification_status":"rejected","verification_reason":"source is not externally controllable","missing_evidence":[],"external_controllability":"disproven","variable_connectivity":"unknown","dangerous_call":"proven","defense_effectiveness":"unknown","chain_nodes":[]}`}
	findings := []FindingInput{{
		FilePath: "src/app.go", LineNumber: 10, Severity: "high", Category: "SQL injection", Title: "SQL injection",
		Status: "confirmed", VerificationStatus: "confirmed", CodeSnippet: `db.Query("SELECT 1")`,
		ChainNodes: []FindingChainNode{{Role: "source", Evidence: "input"}, {Role: "sink", Evidence: `db.Query("SELECT 1")`}},
	}}
	for i := 0; i < 10; i++ {
		findings = append(findings, FindingInput{
			FilePath: "src/safe.go", LineNumber: i + 1, Severity: "low", Category: "safe",
			Title: "safe", Status: "false_positive", VerificationStatus: "rejected",
		})
	}
	var progress []AgentProgress
	output, err := (&ConfirmerAgent{llm: llm}).Execute(context.Background(), AgentInput{
		Findings: findings, WorkerLimit: 4,
		Progress: func(item AgentProgress) { progress = append(progress, item) },
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(output.Findings) != len(findings) || llm.calls != 1 {
		t.Fatalf("parallel confirmer reviewed passthrough findings: findings=%d calls=%d", len(output.Findings), llm.calls)
	}
	if len(progress) == 0 {
		t.Fatal("parallel confirmer emitted no progress")
	}
	for _, item := range progress {
		if item.PlannedInputs != 1 || item.UnitTotal != 1 || item.UnitIndex != 1 {
			t.Fatalf("confirmer progress includes passthrough findings: %#v", item)
		}
	}
}

func TestConfirmerExpandsBudgetAndPrioritizesLogicCategories(t *testing.T) {
	findings := make([]FindingInput, 0, 18)
	for i := 0; i < 13; i++ {
		findings = append(findings, FindingInput{
			FilePath: "generated/Mapper.xml", LineNumber: i + 1, Severity: "high", Category: "SQL injection", Title: "SQL injection", CWE: "CWE-89",
			Status: "confirmed", VerificationStatus: "confirmed", Scanner: "ai_llm",
			ChainNodes: []FindingChainNode{{Role: "source", Evidence: "input"}, {Role: "sink", Evidence: "query(input)"}},
		})
	}
	logicTitles := []string{"支付状态绕过", "账号恢复改密校验不足", "对象级授权缺失", "跨层文件上传校验不完整", "库存功能级授权缺失"}
	for index, title := range logicTitles {
		findings = append(findings, FindingInput{
			FilePath: fmt.Sprintf("src/Logic%d.java", index), LineNumber: 10, Severity: "critical", Category: title, Title: title,
			Status: "confirmed", VerificationStatus: "confirmed", Scanner: "logic_semantic", Tags: []string{"business_logic"},
			FunctionName: fmt.Sprintf("logic%d", index),
			ChainNodes:   []FindingChainNode{{Role: "entry", Evidence: "request(input)"}, {Role: "object", Evidence: "objectId"}, {Role: "effect", Evidence: "save(object)"}},
		})
	}
	ordered := prioritizeConfirmationFindings(findings)
	for index := 0; index < len(logicTitles); index++ {
		if !findingUsesLogicEvidence(ordered[index]) {
			t.Fatalf("logic category did not receive a leading confirmation slot: index=%d finding=%#v", index, ordered[index])
		}
	}
	if limit := confirmationReviewLimit(ordered); limit <= maxIndependentConfirmationFindings {
		t.Fatalf("logic candidates did not expand confirmer budget: %d", limit)
	}
}

func TestIntrinsicCWEOutranksConflictingLogicNarrative(t *testing.T) {
	finding := FindingInput{
		Scanner: "ai_llm", CWE: "CWE-798", Title: "访问控制缺陷", Category: "访问控制",
		VulnerabilityType: "硬编码数据库凭据", FunctionCode: "password: sa",
	}
	if findingUsesLogicEvidence(finding) {
		t.Fatal("CWE-798 intrinsic credential was routed through the business-logic evidence contract")
	}
	if !findingUsesIntrinsicEvidence(finding) {
		t.Fatal("CWE-798 credential was not recognized as an intrinsic weakness")
	}
}

func TestCryptoImplementationNamesUseIntrinsicEvidence(t *testing.T) {
	for _, title := range []string{
		"AES 初始化向量未随密文保存导致解密不可靠",
		"PBKDF2 迭代次数过低",
		"RSA 加密未使用 OAEP 安全填充",
	} {
		if !findingUsesIntrinsicEvidence(FindingInput{Title: title, Category: "加密实现缺陷"}) {
			t.Errorf("cryptographic implementation weakness required external taint evidence: %s", title)
		}
	}
}

func TestH2PermitAllConfigurationUsesIntrinsicEvidence(t *testing.T) {
	finding := FindingInput{
		CWE: "CWE-284", Title: "H2 数据库控制台未授权访问", Category: "访问控制缺陷",
		FunctionCode: `.antMatchers("/*", "/h2-console/**").permitAll()`,
	}
	if !findingUsesIntrinsicEvidence(finding) || findingUsesLogicEvidence(finding) {
		t.Fatalf("direct H2 permitAll configuration was not routed to intrinsic verification: %#v", finding)
	}
}

func TestAnalyzerClosesStructuredMissingEvidenceWithTargetedSecondPass(t *testing.T) {
	llm := &sequenceLLM{responses: []string{
		`{"verification_status":"needs_review","verification_reason":"service callee is missing","missing_evidence":["service_callee"]}`,
		`{"verification_status":"confirmed","verification_reason":"Controller 参数到 Service 写操作的链路完整；已检查所给安全配置，未发现签名、金额和状态校验。","missing_evidence":[],"chain_nodes":[{"role":"entry","name":"paySuccess","file_path":"PayController.java","line":10,"evidence":"return payService.paySuccess(orderId);"},{"role":"effect","name":"update","file_path":"PayServiceImpl.java","line":30,"evidence":"orderMapper.updateById(order);"}]}`,
	}}
	finding := FindingInput{
		FilePath: "PayController.java", LineNumber: 10, Severity: "critical", Category: "支付状态绕过", Title: "支付状态绕过", CWE: "CWE-841",
		Status: "open", VerificationStatus: "needs_review", Scanner: "logic_semantic", FunctionName: "paySuccess", Tags: []string{"business_logic"},
		Description: "外部订单 ID 可触发支付成功写操作。", FunctionCode: "return payService.paySuccess(orderId);",
		ChainNodes: []FindingChainNode{{Role: "entry", Name: "paySuccess", FilePath: "PayController.java", Line: 10, Evidence: "return payService.paySuccess(orderId);"}, {Role: "effect", Name: "update", FilePath: "PayServiceImpl.java", Line: 30, Evidence: "orderMapper.updateById(order);"}},
	}
	input := AgentInput{
		FilePaths: []string{"PayController.java", "PayServiceImpl.java", "SecurityConfig.java"},
		Files: []string{
			"File: PayController.java\n```java\nLine 10 | return payService.paySuccess(orderId);\n```",
			"File: PayServiceImpl.java\n```java\nLine 29 | order.setStatus(PAID);\nLine 30 | orderMapper.updateById(order);\n```",
			"File: SecurityConfig.java\n```java\nLine 8 | http.authorizeHttpRequests(auth -> auth.anyRequest().authenticated());\n```",
		},
		Context: map[string]string{"output_language": "zh-CN"}, Findings: []FindingInput{finding},
	}
	output, err := (&AnalyzerAgent{llm: llm}).Execute(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	if llm.calls != 2 {
		t.Fatalf("missing evidence did not trigger exactly one targeted second pass: calls=%d", llm.calls)
	}
	secondPrompt := llm.messages[1][1].Content
	if !strings.Contains(secondPrompt, "PayServiceImpl.java") || !strings.Contains(secondPrompt, "orderMapper.updateById(order)") {
		t.Fatalf("targeted second pass omitted requested service evidence: %s", secondPrompt)
	}
	if len(output.Findings) != 1 || len(output.Findings[0].MissingEvidence) != 0 {
		t.Fatalf("resolved evidence gap was not cleared: %#v", output.Findings)
	}
	if output.Metadata["evidence_closure_attempted"] != true {
		t.Fatalf("evidence closure metadata missing: %#v", output.Metadata)
	}
}

func TestAnalyzerInfersLocalLogicEvidenceGapsBeforeManualReview(t *testing.T) {
	llm := &sequenceLLM{responses: []string{
		`{"verification_status":"needs_review","verification_reason":"还需要检查服务层和全局防护。"}`,
		`{"verification_status":"rejected","verification_reason":"服务层按当前用户和订单所有者查询，越权路径不可达。","missing_evidence":[],"chain_nodes":[{"role":"guard","name":"findOwnedOrder","file_path":"OrderService.java","line":20,"evidence":"repo.findByIdAndUserId(orderId, currentUserId)"}]}`,
	}}
	finding := FindingInput{
		FilePath: "OrderController.java", LineNumber: 10, Severity: "high", Category: "对象级授权缺失（IDOR/BOLA）", Title: "对象级授权缺失（IDOR/BOLA）", CWE: "CWE-639",
		Status: "open", VerificationStatus: "needs_review", Scanner: "logic_semantic", FunctionName: "updateOrder", Tags: []string{"business_logic"},
		Description: "订单 ID 进入更新接口，需要核对所有者约束。", FunctionCode: "return orderService.updateOrder(orderId, body);",
	}
	output, err := (&AnalyzerAgent{llm: llm}).Execute(context.Background(), AgentInput{
		FilePaths: []string{"OrderController.java", "OrderService.java"},
		Files: []string{
			"File: OrderController.java\nLine 10 | return orderService.updateOrder(orderId, body);",
			"File: OrderService.java\nLine 20 | repo.findByIdAndUserId(orderId, currentUserId)",
		},
		Context: map[string]string{"output_language": "zh-CN", "verification_source_complete": "true"}, Findings: []FindingInput{finding},
	})
	if err != nil {
		t.Fatal(err)
	}
	if llm.calls != 2 || len(output.Findings) != 1 || output.Findings[0].VerificationStatus != "rejected" {
		t.Fatalf("implicit logic gap was not closed automatically: calls=%d output=%#v", llm.calls, output)
	}
	secondPrompt := llm.messages[1][1].Content
	if !strings.Contains(secondPrompt, "global_auth_config") || !strings.Contains(secondPrompt, "OrderService.java") {
		t.Fatalf("implicit logic evidence plan was not used for the second pass: %s", secondPrompt)
	}
}

func TestConfirmerFailureDowngradesConfirmedFinding(t *testing.T) {
	agent := ConfirmerAgent{llm: lifecycleFailingLLM{}}
	output, err := agent.Execute(context.Background(), AgentInput{
		Context: map[string]string{"output_language": "en-US"},
		Findings: []FindingInput{{
			FilePath: "src/app.go", LineNumber: 10, Severity: "high", Status: "confirmed", VerificationStatus: "confirmed",
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(output.Findings) != 1 || output.Findings[0].VerificationStatus != "needs_review" || output.Findings[0].Status != "open" {
		t.Fatalf("confirmation failure remained reportable: %#v", output.Findings)
	}
	if partial, failed := agentOutputPartial(output); !partial || failed != 1 {
		t.Fatalf("confirmation failure was not exposed as a partial result: metadata=%#v", output.Metadata)
	}
}

func TestExtractJSONKeepsObjectContainingNestedChainArray(t *testing.T) {
	raw := `prefix {"file_path":"src/app.go","line_number":10,"verification_status":"confirmed","verification_reason":"证据完整","chain_nodes":[{"role":"sink","name":"Exec","line":10,"evidence":"Exec(input)"}]} suffix`
	extracted := extractJSON(raw)
	if !strings.HasPrefix(extracted, "{") || !strings.Contains(extracted, `"file_path":"src/app.go"`) {
		t.Fatalf("nested chain array replaced the JSON root: %q", extracted)
	}
	finding, ok := parseSingleFinding(raw)
	if !ok || finding.FilePath != "src/app.go" || len(finding.ChainNodes) != 1 {
		t.Fatalf("single finding object with chain_nodes was not parsed: ok=%t finding=%#v", ok, finding)
	}
}

func TestVerificationDecisionToleratesLegacySafeOutputs(t *testing.T) {
	tests := []struct {
		name   string
		raw    string
		status string
	}{
		{
			name:   "Chinese false-positive verdict",
			raw:    `{"verification_status":"误报","verification_reason":"调用参数来自固定白名单"}`,
			status: "rejected",
		},
		{
			name:   "legacy full finding object",
			raw:    `{"file_path":"src/app.go","status":"false_positive","description":"The value is checked by an allowlist."}`,
			status: "rejected",
		},
		{
			name:   "missing evidence is safely downgraded",
			raw:    `{"verification_status":"confirmed"}`,
			status: "needs_review",
		},
		{
			name:   "generic vulnerable flag",
			raw:    `{"vulnerable":false,"reason":"The dangerous branch is unreachable."}`,
			status: "rejected",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			decision, ok := parseFindingVerificationDecision(test.raw)
			if !ok {
				t.Fatalf("safe legacy decision was rejected: %s", test.raw)
			}
			if decision.VerificationStatus != test.status {
				t.Fatalf("status=%q, want %q: %#v", decision.VerificationStatus, test.status, decision)
			}
			if strings.TrimSpace(decision.VerificationReason) == "" {
				t.Fatalf("decision did not retain or add a review reason: %#v", decision)
			}
		})
	}

}

func TestVerificationDecisionSkipsEarlierUnrelatedJSONAndReadsNestedVerdict(t *testing.T) {
	raw := `analysis metadata {"debug":"not the decision"} final {"output":{"verificationStatus":"误报","reason":"固定白名单阻断了危险调用"}}`
	decision, ok := parseFindingVerificationDecision(raw)
	if !ok {
		t.Fatalf("nested decision after unrelated JSON was not parsed: %q", raw)
	}
	if decision.VerificationStatus != "rejected" || !strings.Contains(decision.VerificationReason, "白名单") {
		t.Fatalf("unexpected nested decision: %#v", decision)
	}
}

func TestSingleRecoveryDecisionAcceptsCommonOneItemWrappers(t *testing.T) {
	for _, raw := range []string{
		`{"decisions":[{"verification_status":"rejected","verification_reason":"调用链受白名单保护"}]}`,
		`{"result":{"verification_status":"needs_review","verification_reason":"仍需调用方源码"}}`,
	} {
		decision, ok := parseFindingVerificationDecision(raw)
		if !ok || decision.VerificationStatus == "" {
			t.Fatalf("single structured decision wrapper was lost: %s %#v", raw, decision)
		}
	}
}

func TestVerificationPromptsKeepLocalEvidenceRequestsInOutputContract(t *testing.T) {
	for _, key := range []string{"prompt.analyzer", "prompt.confirmer"} {
		prompt := appendAgentOutputContract("custom instructions", key, AgentInput{})
		if !strings.Contains(prompt, "evidence_requests") || !strings.Contains(prompt, "LOCAL source/configuration") {
			t.Fatalf("%s lost the local evidence-retrieval contract", key)
		}
		if strings.Contains(prompt, "needs_review is allowed only for a precise gap outside") {
			t.Fatalf("%s still instructs the model to disguise local gaps as external", key)
		}
	}
}

func TestScannerSplitsSingleSourceChunkAfterTruncation(t *testing.T) {
	var source strings.Builder
	source.WriteString("File: src/app.go\n```go\n")
	for line := 1; line <= 64; line++ {
		fmt.Fprintf(&source, "Line %d | value%d := input\n", line, line)
	}
	source.WriteString("```")
	llm := &scannerTruncationTestLLM{
		truncateCalls: 1,
		response:      `[{"file_path":"src/app.go","line_number":1,"severity":"high","dimension":"security","category":"命令注入","title":"命令注入","description":"truncated prefix"}]`,
	}
	output, err := (&ScannerAgent{llm: llm}).Execute(context.Background(), AgentInput{
		Files:   []string{source.String()},
		Context: map[string]string{"output_language": "zh-CN"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if llm.calls != 3 {
		t.Fatalf("single source chunk was not retried as two halves: calls=%d", llm.calls)
	}
	if len(output.Findings) != 0 {
		t.Fatalf("truncated prefix was accepted as findings: %#v", output.Findings)
	}
	if partial, failed := agentOutputPartial(output); partial || failed != 0 {
		t.Fatalf("successfully split scanner chunk remained partial: %#v", output.Metadata)
	}
	if output.Metadata["coverage_complete"] != true || output.Metadata["planned_inputs"] != 2 || output.Metadata["completed_inputs"] != 2 {
		t.Fatalf("split scanner coverage metadata is incomplete: %#v", output.Metadata)
	}
}

func TestScannerResumesCompletedInputsWithoutRepeatingLLMRequest(t *testing.T) {
	fileInput := "File: src/app.go\n```go\nLine 1 | dangerous(input)\n```"
	llm := &scannerTruncationTestLLM{response: "[]"}
	resumeFinding := FindingInput{FilePath: "src/app.go", LineNumber: 1, Severity: "high", Category: "命令注入", Title: "命令注入"}
	output, err := (&ScannerAgent{llm: llm}).Execute(context.Background(), AgentInput{
		Files:                  []string{fileInput},
		ScannerCompletedInputs: map[string]bool{scannerInputFingerprint(fileInput): true},
		ScannerResumeFindings:  []FindingInput{resumeFinding},
	})
	if err != nil {
		t.Fatal(err)
	}
	if llm.calls != 0 {
		t.Fatalf("completed scanner input was sent to LLM again: calls=%d", llm.calls)
	}
	if len(output.Findings) != 1 || output.Findings[0].FilePath != resumeFinding.FilePath {
		t.Fatalf("resumed batch findings were not restored: %#v", output.Findings)
	}
	if output.Metadata["coverage_complete"] != true || output.Metadata["completed_inputs"] != 1 {
		t.Fatalf("resumed scanner coverage was not complete: %#v", output.Metadata)
	}
}

func TestScannerUsesAuditableSourceScopeInsteadOfRepositoryPathCount(t *testing.T) {
	llm := &scannerTruncationTestLLM{response: "[]"}
	output, err := (&ScannerAgent{llm: llm}).Execute(context.Background(), AgentInput{
		FilePaths: []string{"src/app.go", "package-lock.json", "assets/logo.png"},
		Files:     []string{"File: src/app.go\n```go\nLine 1 | package app\n```"},
		Context: map[string]string{
			"agent_source_scope_complete":  "true",
			"agent_source_scope_percent":   "100.00",
			"agent_source_files_selected":  "1",
			"agent_source_files_total":     "1",
			"agent_source_chunks_selected": "1",
			"agent_source_chunks_total":    "1",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if output.Metadata["coverage_complete"] != true || output.Metadata["source_scope_complete"] != true {
		t.Fatalf("complete auditable source scope was marked partial: %#v", output.Metadata)
	}
	if output.Metadata["repository_files"] != 3 || output.Metadata["source_files_total"] != 1 {
		t.Fatalf("repository and auditable source counts were conflated: %#v", output.Metadata)
	}
}

func TestScannerEmitsCompletedBatchCheckpointProgress(t *testing.T) {
	fileInput := "File: src/app.go\n```go\nLine 1 | safe()\n```"
	llm := &scannerTruncationTestLLM{response: "[]"}
	var progress []AgentProgress
	_, err := (&ScannerAgent{llm: llm}).Execute(context.Background(), AgentInput{
		Files: []string{fileInput},
		Progress: func(item AgentProgress) {
			progress = append(progress, item)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	foundCompleted := false
	for _, item := range progress {
		if item.Status == "completed" && len(item.InputFingerprints) == 1 {
			foundCompleted = true
			if item.PlannedInputs != 1 || item.CompletedInputs != 1 || item.UnitIndex != 1 || item.UnitTotal != 1 {
				t.Fatalf("scanner progress did not expose real counters: %#v", item)
			}
		}
	}
	if !foundCompleted {
		t.Fatalf("scanner batch did not emit persistent completion progress: %#v", progress)
	}
}

func TestScannerRetriesTruncatedSmallestChunkWithoutAcceptingPrefix(t *testing.T) {
	var source strings.Builder
	source.WriteString("File: src/app.go\n```go\n")
	for line := 1; line <= 8; line++ {
		fmt.Fprintf(&source, "Line %d | value%d := input\n", line, line)
	}
	source.WriteString("```")
	llm := &scannerTruncationTestLLM{
		truncateCalls: 1,
		response:      `[{"file_path":"src/app.go","line_number":1,"severity":"high","dimension":"security","category":"命令注入","title":"命令注入","description":"truncated prefix"}]`,
	}
	output, err := (&ScannerAgent{llm: llm}).Execute(context.Background(), AgentInput{
		Files:   []string{source.String()},
		Context: map[string]string{"output_language": "zh-CN"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(output.Findings) != 0 {
		t.Fatalf("truncated smallest-chunk prefix was accepted: %#v", output.Findings)
	}
	if llm.calls != 2 {
		t.Fatalf("truncated smallest chunk was not retried at the end: calls=%d", llm.calls)
	}
	if partial, failed := agentOutputPartial(output); partial || failed != 0 {
		t.Fatalf("recovered smallest chunk remained partial: %#v", output.Metadata)
	}
	if recovered, _ := output.Metadata["recovered_batches"].(int); recovered != 1 {
		t.Fatalf("deferred recovery was not exposed in metadata: %#v", output.Metadata)
	}
}

func TestScannerMarksPartialWhenDeferredTruncationStillFails(t *testing.T) {
	llm := &scannerTruncationTestLLM{truncateCalls: 2, response: `[{"title":"untrusted prefix"}]`}
	output, err := (&ScannerAgent{llm: llm}).Execute(context.Background(), AgentInput{
		Files:   []string{"File: src/app.go\n```go\nLine 1 | value := input\n```"},
		Context: map[string]string{"output_language": "zh-CN"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(output.Findings) != 0 {
		t.Fatalf("truncated prefix was accepted after deferred retry: %#v", output.Findings)
	}
	if partial, failed := agentOutputPartial(output); !partial || failed != 1 {
		t.Fatalf("repeated truncation was not exposed as partial: %#v", output.Metadata)
	}
}

func TestScannerDefersAndRecoversExhaustedTransientBatch(t *testing.T) {
	original := llmTransientRetryDelays
	llmTransientRetryDelays = nil
	defer func() { llmTransientRetryDelays = original }()

	llm := &scannerDeferredRetryTestLLM{}
	output, err := (&ScannerAgent{llm: llm}).Execute(context.Background(), AgentInput{
		Files:   []string{"File: src/app.go\n```go\nLine 1 | package app\n```"},
		Context: map[string]string{"output_language": "zh-CN"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if llm.calls != 2 {
		t.Fatalf("transient batch was not retried after the primary pass: calls=%d", llm.calls)
	}
	if partial, failed := agentOutputPartial(output); partial || failed != 0 {
		t.Fatalf("recovered transient batch remained partial: %#v", output.Metadata)
	}
	if recovered, _ := output.Metadata["recovered_batches"].(int); recovered != 1 {
		t.Fatalf("transient recovery metadata=%#v", output.Metadata)
	}
}

func TestScannerShrinksProviderTimeoutBatchWithoutLosingCoverage(t *testing.T) {
	llm := &scannerProviderTimeoutSplitTestLLM{}
	files := make([]string, 0, 5)
	for i := 1; i <= 5; i++ {
		files = append(files, fmt.Sprintf("File: src/app%d.go\n```go\nLine 1 | package app\n```", i))
	}
	output, err := (&ScannerAgent{llm: llm}).Execute(context.Background(), AgentInput{
		Files: files, Context: map[string]string{"output_language": "zh-CN"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if llm.calls != 3 {
		t.Fatalf("timed-out five-file batch was not retried as smaller batches: calls=%d", llm.calls)
	}
	if partial, failed := agentOutputPartial(output); partial || failed != 0 {
		t.Fatalf("recovered provider timeout still lost source coverage: %#v", output.Metadata)
	}
	if output.Metadata["planned_inputs"] != 5 || output.Metadata["completed_inputs"] != 5 {
		t.Fatalf("scanner coverage accounting changed after batch split: %#v", output.Metadata)
	}
}

func TestAnalyzerSingleFindingUsesConciseDecisionContract(t *testing.T) {
	llm := &sequenceLLM{responses: []string{`{
		"verification_status":"confirmed",
		"verification_reason":"请求参数直接进入命令执行函数，未见白名单校验。",
		"external_controllability":"proven",
		"variable_connectivity":"proven",
		"dangerous_call":"proven",
		"defense_effectiveness":"absent",
		"data_flow":"Source: req.Query(\"cmd\") (line 10) → Sink: exec.Command(cmd) (line 11)",
		"suggestion":"使用固定命令和参数白名单。",
		"fix_code":"func run(cmd string) { exec.Command(\"safe\", cmd).Run() }",
		"confidence":0.91,
		"chain_nodes":[
			{"role":"source","name":"cmd","file_path":"src/app.go","line":10,"evidence":"cmd := req.Query(\"cmd\")"},
			{"role":"sink","name":"exec.Command","file_path":"src/app.go","line":11,"evidence":"exec.Command(cmd)"}
		]
	}`}}
	base := FindingInput{
		FilePath: "src/app.go", LineNumber: 11, Severity: "high", Dimension: "security",
		Category: "命令注入", Title: "命令注入", Description: "外部输入被用于构造系统命令。",
		FunctionCode: `func run(cmd string) { exec.Command(cmd).Run() }`,
		Scanner:      "semgrep", ToolRuleID: "go.lang.security.audit.dangerous-exec-command",
		Status: "open", VerificationStatus: "needs_review",
	}
	output, err := (&AnalyzerAgent{llm: llm}).Execute(context.Background(), AgentInput{
		Files:    []string{"File: src/app.go\nLine 10 | cmd := req.Query(\"cmd\")\nLine 11 | exec.Command(cmd)"},
		Context:  map[string]string{"output_language": "zh-CN"},
		Findings: []FindingInput{base},
	})
	if err != nil {
		t.Fatal(err)
	}
	if llm.calls != 1 || len(output.Findings) != 1 || output.Findings[0].VerificationStatus != "confirmed" {
		t.Fatalf("single-finding decision failed: calls=%d output=%#v", llm.calls, output)
	}
	if output.Findings[0].FilePath != base.FilePath || output.Findings[0].LineNumber != base.LineNumber || output.Findings[0].Title != base.Title {
		t.Fatalf("decision changed immutable candidate identity: %#v", output.Findings[0])
	}
	if len(output.Findings[0].ChainNodes) != 2 || !strings.Contains(output.Findings[0].FixCode, "safe") {
		t.Fatalf("decision enrichment was not merged: %#v", output.Findings[0])
	}
	if prompt := llm.messages[0][1].Content; !strings.Contains(prompt, "Do not repeat file_path") {
		t.Fatalf("single-finding prompt did not use the concise contract: %q", prompt)
	}
	if prompt := llm.messages[0][1].Content; !strings.Contains(prompt, "Do not return fix_code, poc") {
		t.Fatalf("single-finding prompt still requested large remediation output: %q", prompt)
	}
	if prompt := llm.messages[0][1].Content; !strings.Contains(prompt, "Code-SAG data is a candidate graph slice") ||
		!strings.Contains(prompt, "external_controllability") || !strings.Contains(prompt, "variable_connectivity") ||
		!strings.Contains(prompt, "dangerous_call") || !strings.Contains(prompt, "defense_effectiveness") {
		t.Fatalf("single-finding prompt is missing the P2 verification contract: %q", prompt)
	}
}

func TestAnalyzerRetriesBatchOmissionByStableCandidateID(t *testing.T) {
	base := ensureFindingCandidateIDs([]FindingInput{
		{
			FilePath: "src/first.go", LineNumber: 10, Severity: "high", Category: "命令注入", Title: "命令注入",
			Description: "外部命令参数进入系统命令执行。", Status: "open", VerificationStatus: "needs_review",
		},
		{
			FilePath: "src/second.go", LineNumber: 20, Severity: "high", Category: "SQL 注入", Title: "SQL 注入",
			Description: "查询参数可能进入 SQL 语句。", Status: "open", VerificationStatus: "needs_review",
		},
	})
	llm := &sequenceLLM{responses: []string{
		fmt.Sprintf(`[{"finding_id":%q,"verification_status":"confirmed","verification_reason":"外部参数直接到达命令执行且未见有效防护。","external_controllability":"proven","variable_connectivity":"proven","dangerous_call":"proven","defense_effectiveness":"absent"}]`, base[0].CandidateID),
		`{"verification_status":"rejected","verification_reason":"查询使用参数绑定，外部值不会改变 SQL 结构。","external_controllability":"proven","variable_connectivity":"proven","dangerous_call":"disproven","defense_effectiveness":"effective"}`,
	}}
	output, err := (&AnalyzerAgent{llm: llm}).Execute(context.Background(), AgentInput{
		Files: []string{
			"File: src/first.go\nLine 10 | exec.Command(req.Query(\"cmd\"))",
			"File: src/second.go\nLine 20 | db.Query(\"select * from user where id = ?\", id)",
		},
		Context: map[string]string{"output_language": "zh-CN"}, Findings: base,
	})
	if err != nil {
		t.Fatal(err)
	}
	if llm.calls != 2 {
		t.Fatalf("omitted candidate was not retried exactly once: calls=%d", llm.calls)
	}
	if len(output.Findings) != 2 || output.Findings[0].VerificationStatus != "confirmed" || output.Findings[1].VerificationStatus != "rejected" {
		t.Fatalf("batch omission recovery returned wrong verdicts: %#v", output.Findings)
	}
	if output.Metadata["batch_contract_missing"] != 1 || output.Metadata["batch_retry_attempted"] != 1 || output.Metadata["batch_retry_recovered"] != 1 {
		t.Fatalf("batch recovery metadata is incomplete: %#v", output.Metadata)
	}
	firstPrompt := llm.messages[0][1].Content
	if !strings.Contains(firstPrompt, base[0].CandidateID) || !strings.Contains(firstPrompt, base[1].CandidateID) || !strings.Contains(firstPrompt, "return exactly 2 JSON array items") {
		t.Fatalf("batch prompt is missing the stable-ID cardinality contract: %s", firstPrompt)
	}
}

func TestAnalyzerValidatesImmutableCandidateOutsideCappedFileBatch(t *testing.T) {
	llm := &sequenceLLM{responses: []string{`{
		"verification_status":"confirmed",
		"verification_reason":"候选函数中的请求参数直接进入命令执行。",
		"external_controllability":"proven",
		"variable_connectivity":"proven",
		"dangerous_call":"proven",
		"defense_effectiveness":"absent",
		"data_flow":"Source: req.Query(\"cmd\") (line 40) → Sink: exec.Command(cmd) (line 41)",
		"confidence":0.92,
		"chain_nodes":[
			{"role":"source","name":"cmd","file_path":"legacy/command.go","line":40,"evidence":"cmd := req.Query(\"cmd\")"},
			{"role":"sink","name":"exec.Command","file_path":"legacy/command.go","line":41,"evidence":"exec.Command(cmd)"}
		]
	}`}}
	base := FindingInput{
		FilePath: "legacy/command.go", LineNumber: 41, Severity: "high", Dimension: "security",
		Category: "命令注入", Title: "命令注入", Description: "外部输入被用于构造系统命令。",
		FunctionCode: "Line 40 | cmd := req.Query(\"cmd\")\nLine 41 | exec.Command(cmd)",
		Status:       "open", VerificationStatus: "needs_review",
	}
	output, err := (&AnalyzerAgent{llm: llm}).Execute(context.Background(), AgentInput{
		// Simulate scanner.go's capped agent source selection: the immutable
		// candidate is valid, but this batch contains a different source file.
		Files:    []string{"File: src/current.go\nLine 1 | package current"},
		Context:  map[string]string{"output_language": "zh-CN"},
		Findings: []FindingInput{base},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(output.Findings) != 1 || output.Findings[0].VerificationStatus != "confirmed" {
		t.Fatalf("immutable candidate path was rejected outside capped batch: %#v", output)
	}
	if partial, failed := agentOutputPartial(output); partial || failed != 0 {
		t.Fatalf("valid immutable candidate created a partial warning: %#v", output.Metadata)
	}
}

func TestAnalyzerDowngradesIncompleteEvidenceWithoutPartialFailure(t *testing.T) {
	llm := &sequenceLLM{responses: []string{`{
		"verification_status":"confirmed",
		"verification_reason":"The request value reaches the execution path.",
		"data_flow":"request value reaches exec.Command",
		"chain_nodes":[
			{"role":"propagation","name":"cmd","file_path":"src/app.go","line":10,"evidence":"cmd := req.Query(\"cmd\")"}
		]
	}`}}
	base := FindingInput{
		FilePath: "src/app.go", LineNumber: 11, Severity: "high", Dimension: "security",
		Category: "Command injection", Title: "Command injection",
		Description:  "External input is passed to command execution.",
		FunctionCode: `func run(cmd string) { exec.Command(cmd).Run() }`,
		Status:       "open", VerificationStatus: "needs_review",
	}
	output, err := (&AnalyzerAgent{llm: llm}).Execute(context.Background(), AgentInput{
		Files:    []string{"File: src/app.go\nLine 10 | cmd := req.Query(\"cmd\")\nLine 11 | exec.Command(cmd)"},
		Context:  map[string]string{"output_language": "en-US"},
		Findings: []FindingInput{base},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(output.Findings) != 1 || output.Findings[0].VerificationStatus != "needs_review" {
		t.Fatalf("incomplete evidence was not safely downgraded: %#v", output)
	}
	if partial, failed := agentOutputPartial(output); partial || failed != 0 {
		t.Fatalf("schema omission was incorrectly reported as an infrastructure failure: %#v", output.Metadata)
	}
	if downgraded, _ := output.Metadata["decision_downgraded"].(bool); !downgraded {
		t.Fatalf("downgrade was not exposed in metadata: %#v", output.Metadata)
	}
}

func TestAnalyzerRepairsInvalidDecisionFormat(t *testing.T) {
	llm := &sequenceLLM{responses: []string{
		`The requested decision could not be serialized.`,
		`{"verification_status":"needs_review","verification_reason":"The original output had no explicit verdict."}`,
	}}
	base := FindingInput{
		FilePath: "src/app.go", LineNumber: 11, Severity: "high", Dimension: "security",
		Category: "Command injection", Title: "Command injection",
		Description: "External input may reach command execution.",
		Status:      "open", VerificationStatus: "needs_review",
	}
	output, err := (&AnalyzerAgent{llm: llm}).Execute(context.Background(), AgentInput{
		Files:    []string{"File: src/app.go\nLine 11 | exec.Command(cmd)"},
		Context:  map[string]string{"output_language": "en-US"},
		Findings: []FindingInput{base},
	})
	if err != nil {
		t.Fatal(err)
	}
	if llm.calls != 2 || len(output.Findings) != 1 || output.Findings[0].VerificationStatus != "needs_review" {
		t.Fatalf("invalid decision was not repaired safely: calls=%d output=%#v", llm.calls, output)
	}
	if partial, failed := agentOutputPartial(output); partial || failed != 0 {
		t.Fatalf("successful decision-format repair remained partial: %#v", output.Metadata)
	}
	if repaired, _ := output.Metadata["decision_format_repaired"].(bool); !repaired {
		t.Fatalf("format repair was not exposed in metadata: %#v", output.Metadata)
	}
}

func TestAnalyzerKeepsInvalidRepairIncomplete(t *testing.T) {
	llm := &sequenceLLM{responses: []string{
		`The requested decision could not be serialized.`,
		`{}`,
	}}
	base := FindingInput{
		FilePath: "src/app.go", LineNumber: 11, Severity: "high", Dimension: "security",
		Category: "Command injection", Title: "Command injection",
		Description: "External input may reach command execution.",
		Status:      "open", VerificationStatus: "needs_review",
	}
	output, err := (&AnalyzerAgent{llm: llm}).Execute(context.Background(), AgentInput{
		Files:    []string{"File: src/app.go\nLine 11 | exec.Command(cmd)"},
		Context:  map[string]string{"output_language": "zh-CN"},
		Findings: []FindingInput{base},
	})
	if err != nil {
		t.Fatal(err)
	}
	if llm.calls != 2 || len(output.Findings) != 1 || output.Findings[0].VerificationStatus != "needs_review" {
		t.Fatalf("invalid repair was not downgraded safely: calls=%d output=%#v", llm.calls, output)
	}
	if partial, failed := agentOutputPartial(output); !partial || failed != 1 {
		t.Fatalf("invalid verification was incorrectly treated as completed: %#v", output.Metadata)
	}
	if !strings.Contains(output.Findings[0].VerificationReason, "输出无效") {
		t.Fatalf("failure reason was not retained: %#v", output.Findings[0])
	}
}

func TestAnalyzerDoesNotClaimRecoveryForRepeatedTruncatedDecision(t *testing.T) {
	llm := &scannerTruncationTestLLM{truncateCalls: 2, response: `unfinished output`}
	base := FindingInput{
		FilePath: "src/app.go", LineNumber: 11, Severity: "high", Dimension: "security",
		Category: "Command injection", Title: "Command injection",
		Description: "External input may reach command execution.",
		Status:      "open", VerificationStatus: "needs_review",
	}
	output, err := (&AnalyzerAgent{llm: llm}).Execute(context.Background(), AgentInput{
		Files:    []string{"File: src/app.go\nLine 11 | exec.Command(cmd)"},
		Context:  map[string]string{"output_language": "zh-CN"},
		Findings: []FindingInput{base},
	})
	if err != nil {
		t.Fatal(err)
	}
	if llm.calls != 2 || len(output.Findings) != 1 || output.Findings[0].VerificationStatus != "needs_review" {
		t.Fatalf("truncated decision was not recovered safely: calls=%d output=%#v", llm.calls, output)
	}
	if partial, failed := agentOutputPartial(output); !partial || failed != 1 {
		t.Fatalf("repeated truncation was not reported incomplete: %#v", output.Metadata)
	}
	if recovered, _ := output.Metadata["decision_truncation_recovered"].(bool); recovered {
		t.Fatalf("invalid output was mislabeled recovered: %#v", output.Metadata)
	}
}

func TestConfirmerRepairsInvalidDecisionFormat(t *testing.T) {
	llm := &sequenceLLM{responses: []string{
		`Unable to emit the requested object.`,
		`{"verification_status":"rejected","verification_reason":"The supplied guard rejects values outside the allowlist.","chain_nodes":[{"role":"defense","name":"allowed","file_path":"src/app.go","line":10,"evidence":"if !allowed(cmd) { return }"}]}`,
	}}
	base := FindingInput{
		FilePath: "src/app.go", LineNumber: 11, Severity: "high", Dimension: "security",
		Category: "Command injection", Title: "Command injection",
		Description: "External input may reach command execution.",
		Status:      "confirmed", VerificationStatus: "confirmed",
	}
	output, err := (&ConfirmerAgent{llm: llm}).Execute(context.Background(), AgentInput{
		Files:    []string{"File: src/app.go\nLine 10 | if !allowed(cmd) { return }\nLine 11 | exec.Command(cmd)"},
		Context:  map[string]string{"output_language": "en-US"},
		Findings: []FindingInput{base},
	})
	if err != nil {
		t.Fatal(err)
	}
	if llm.calls != 2 || len(output.Findings) != 1 || output.Findings[0].VerificationStatus != "rejected" {
		t.Fatalf("confirmer decision was not repaired: calls=%d output=%#v", llm.calls, output)
	}
	if partial, failed := agentOutputPartial(output); partial || failed != 0 {
		t.Fatalf("successful confirmer repair remained partial: %#v", output.Metadata)
	}
	if repaired, _ := output.Metadata["format_repaired"].(int); repaired != 1 {
		t.Fatalf("confirmer repair count missing: %#v", output.Metadata)
	}
}

func TestConfirmerKeepsInvalidRepairIncomplete(t *testing.T) {
	llm := &sequenceLLM{responses: []string{
		`Unable to emit the requested object.`,
		`{}`,
	}}
	base := FindingInput{
		FilePath: "src/app.go", LineNumber: 11, Severity: "high", Dimension: "security",
		Category: "Command injection", Title: "Command injection",
		Description: "External input may reach command execution.",
		Status:      "confirmed", VerificationStatus: "confirmed",
	}
	output, err := (&ConfirmerAgent{llm: llm}).Execute(context.Background(), AgentInput{
		Files:    []string{"File: src/app.go\nLine 11 | exec.Command(cmd)"},
		Context:  map[string]string{"output_language": "zh-CN"},
		Findings: []FindingInput{base},
	})
	if err != nil {
		t.Fatal(err)
	}
	if llm.calls != 2 || len(output.Findings) != 1 || output.Findings[0].VerificationStatus != "needs_review" {
		t.Fatalf("invalid confirmer repair was not downgraded safely: calls=%d output=%#v", llm.calls, output)
	}
	if partial, failed := agentOutputPartial(output); !partial || failed != 1 {
		t.Fatalf("invalid confirmer verification was hidden: %#v", output.Metadata)
	}
	if !strings.Contains(output.Findings[0].VerificationReason, "输出无效") {
		t.Fatalf("confirmer failure reason was not retained: %#v", output.Findings[0])
	}
}

func TestConfirmerAcceptsMinimalDecisionAndPreservesFinding(t *testing.T) {
	llm := &sequenceLLM{responses: []string{`{"verification_status":"rejected","verification_reason":"调用前已使用固定白名单拒绝非预期命令。","chain_nodes":[{"role":"defense","name":"allowed","file_path":"src/app.go","line":9,"evidence":"if !allowed(cmd) { return }"}]}`}}
	base := FindingInput{
		FilePath: "src/app.go", LineNumber: 11, Severity: "high", Dimension: "security",
		Category: "命令注入", Title: "命令注入", Description: "外部输入被用于构造系统命令。",
		FunctionCode: `func run(cmd string) { if !allowed(cmd) { return }; exec.Command(cmd).Run() }`,
		FixCode:      `func run(cmd string) { exec.Command("safe", cmd).Run() }`,
		Status:       "confirmed", VerificationStatus: "confirmed",
		ExternalControllability: "proven", VariableConnectivity: "proven",
		DangerousCall: "proven", DefenseEffectiveness: "absent",
	}
	output, err := (&ConfirmerAgent{llm: llm}).Execute(context.Background(), AgentInput{
		Files:    []string{"File: src/app.go\nLine 9 | if !allowed(cmd) { return }\nLine 11 | exec.Command(cmd)"},
		Context:  map[string]string{"output_language": "zh-CN"},
		Findings: []FindingInput{base},
	})
	if err != nil {
		t.Fatal(err)
	}
	if llm.calls != 1 || len(output.Findings) != 1 {
		t.Fatalf("unexpected confirmer execution: calls=%d output=%#v", llm.calls, output)
	}
	got := output.Findings[0]
	if got.VerificationStatus != "rejected" || got.Status != "false_positive" {
		t.Fatalf("minimal confirmation decision was not applied: %#v", got)
	}
	if got.FilePath != base.FilePath || got.LineNumber != base.LineNumber || got.FixCode != base.FixCode {
		t.Fatalf("confirmer overwrote immutable or analyzer-owned fields: %#v", got)
	}
	if partial, failed := agentOutputPartial(output); partial || failed != 0 {
		t.Fatalf("valid minimal decision was marked partial: %#v", output.Metadata)
	}
	if prompt := llm.messages[0][1].Content; strings.Contains(prompt, "same finding fields") || !strings.Contains(prompt, "containing only") {
		t.Fatalf("confirmer prompt still requests a full finding echo: %q", prompt)
	}
	if prompt := llm.messages[0][1].Content; !strings.Contains(prompt, "missing_evidence") ||
		!strings.Contains(prompt, "Code-SAG data is a candidate graph slice") {
		t.Fatalf("confirmer prompt is missing the P2 verification contract: %q", prompt)
	}
}

func TestReporterSkipsLLMWhenNothingIsConfirmed(t *testing.T) {
	llm := &sequenceLLM{}
	agent := ReporterAgent{llm: llm}
	output, err := agent.Execute(context.Background(), AgentInput{Findings: []FindingInput{
		{FilePath: "src/app.go", LineNumber: 10, Severity: "critical", Status: "open", VerificationStatus: "needs_review"},
		{FilePath: "src/app.go", LineNumber: 20, Severity: "high", Status: "false_positive", VerificationStatus: "rejected"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if llm.calls != 0 {
		t.Fatalf("reporter called the LLM for non-reportable candidates: calls=%d", llm.calls)
	}
	if !strings.Contains(output.Summary, "1 个候选") || !strings.Contains(output.Summary, "待复核") {
		t.Fatalf("review-candidate summary is misleading: %q", output.Summary)
	}
}

func TestReporterLabelsPreEvidenceGateSummaryAsProvisional(t *testing.T) {
	llm := &sequenceLLM{responses: []string{"invented credential leak"}}
	agent := ReporterAgent{llm: llm}
	output, err := agent.Execute(context.Background(), AgentInput{Findings: []FindingInput{
		{FilePath: "src/app.go", LineNumber: 10, Severity: "medium", Title: "SQL injection", Status: "confirmed", VerificationStatus: "confirmed"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if llm.calls != 0 {
		t.Fatalf("pre-gate reporter called the LLM and could hallucinate: calls=%d", llm.calls)
	}
	if !strings.Contains(output.Summary, "AI 初步报告") || !strings.Contains(output.Summary, "不代表正式漏洞") {
		t.Fatalf("pre-evidence-gate report was presented as final: %q", output.Summary)
	}
	if !strings.Contains(output.Summary, "SQL injection") || !strings.Contains(output.Summary, "src/app.go:10") || strings.Contains(output.Summary, "invented credential") {
		t.Fatalf("pre-gate report was not evidence-only: %q", output.Summary)
	}
}

func TestConfirmedFindingDoesNotRequireGeneratedRemediationArtifacts(t *testing.T) {
	input := AgentInput{
		Files:   []string{"File: src/app.go\nLine 1 | package main"},
		Context: map[string]string{"output_language": "en-US"},
	}
	findings, validationErrors := validateFindingInputs([]FindingInput{{
		FilePath: "src/app.go", LineNumber: 1, Severity: "high", Dimension: "security",
		Category: "SQL injection", Title: "SQL injection", Description: "User input reaches a dynamically constructed SQL query.",
		FunctionCode: "func query(input string) { db.Query(input) }",
		Status:       "confirmed", VerificationStatus: "confirmed", VerificationReason: "The supplied source shows the vulnerable call.",
	}}, input)
	if len(findings) != 1 || len(validationErrors) != 0 {
		t.Fatalf("evidence-backed finding was rejected for missing generated remediation: findings=%#v errors=%#v", findings, validationErrors)
	}
	if findings[0].VerificationStatus != "confirmed" {
		t.Fatalf("confirmation was downgraded: %#v", findings[0])
	}
}

func TestInvalidBatchItemDoesNotDowngradeValidConfirmation(t *testing.T) {
	input := AgentInput{
		Files:   []string{"File: src/app.go\nLine 1 | package main"},
		Context: map[string]string{"output_language": "en-US"},
	}
	raw := `[
		{"file_path":"src/app.go","line_number":1,"severity":"high","dimension":"security","category":"SQL injection","title":"SQL injection","description":"User input reaches a dynamically constructed SQL query.","status":"confirmed","verification_status":"confirmed","verification_reason":"The supplied source shows the vulnerable call."},
		{"file_path":"invented.go","line_number":2,"severity":"high","dimension":"security","category":"Command injection","title":"Command injection","description":"Invented path.","status":"confirmed","verification_status":"confirmed"}
	]`
	llm := &sequenceLLM{responses: []string{"[]"}}
	findings := parseValidatedFindings(context.Background(), llm, []Message{{Role: "user", Content: "analyze"}}, raw, input)
	if llm.calls != 0 {
		t.Fatalf("mixed batch triggered an unnecessary whole-batch repair: calls=%d", llm.calls)
	}
	if len(findings) != 1 {
		t.Fatalf("unexpected validated finding count: %#v", findings)
	}
	if findings[0].VerificationStatus != "confirmed" || findings[0].Status != "confirmed" {
		t.Fatalf("valid confirmation was downgraded by another batch item: %#v", findings[0])
	}
}

func TestAnalyzerBypassesDeterministicDependencyChainReview(t *testing.T) {
	llm := &budgetTestLLM{response: "[]"}
	dependency := FindingInput{
		FilePath: "pom.xml", LineNumber: 6, Severity: "high", Category: "trivy",
		VulnerabilityType: "第三方依赖已知漏洞",
		Title:             "io.minio/minio：XML 标签值替换漏洞",
		Description:       "受影响版本包含已公开漏洞。",
		Scanner:           "trivy", ToolRuleID: "CVE-2025-0001",
		Status: "open", VerificationStatus: "needs_review",
	}
	output, err := (&AnalyzerAgent{llm: llm}).Execute(context.Background(), AgentInput{Findings: []FindingInput{dependency}})
	if err != nil {
		t.Fatalf("dependency bypass failed: %v", err)
	}
	if llm.calls != 0 {
		t.Fatalf("deterministic dependency finding was sent to the LLM: calls=%d", llm.calls)
	}
	if len(output.Findings) != 1 || output.Findings[0].ToolRuleID != dependency.ToolRuleID {
		t.Fatalf("dependency evidence was not preserved: %#v", output)
	}
	if output.Findings[0].VerificationStatus != "not_required" {
		t.Fatalf("deterministic dependency was left as manual review: %#v", output.Findings[0])
	}
	if output.Findings[0].VerificationReason == "" || output.Metadata["dependency_findings_bypassed"] != 1 {
		t.Fatalf("dependency bypass was not explained: %#v", output)
	}
	confirmation, err := (&ConfirmerAgent{llm: llm}).Execute(context.Background(), AgentInput{Findings: output.Findings})
	if err != nil || llm.calls != 0 || len(confirmation.Findings) != 1 || confirmation.Findings[0].VerificationStatus != "not_required" {
		t.Fatalf("deterministic dependency finding entered independent confirmation: output=%#v calls=%d err=%v", confirmation, llm.calls, err)
	}
}

func TestDependencyBypassDoesNotHideTrivyMisconfiguration(t *testing.T) {
	misconfiguration := FindingInput{
		FilePath: "Dockerfile", LineNumber: 4, Scanner: "trivy",
		ToolRuleID: "DS002", Category: "trivy", Title: "Root user",
	}
	if isDeterministicDependencyFinding(misconfiguration) {
		t.Fatalf("Trivy misconfiguration was incorrectly classified as a dependency advisory")
	}
	if !isDeterministicTrivyConfigurationFinding(FindingInput{
		FilePath: "Dockerfile", LineNumber: 10, Scanner: "trivy", Category: "trivy",
		VulnerabilityType: "配置基线问题", ToolRuleID: "DS-0022", Title: "Dockerfile 使用已弃用的 MAINTAINER 指令",
	}) {
		t.Fatalf("Trivy configuration was not recognized as a deterministic non-taint finding")
	}
}

func TestChainNodeBudgetPreservesSourceAndSinkEndpoints(t *testing.T) {
	nodes := []FindingChainNode{{Role: "source", Name: "input"}}
	for index := 0; index < 20; index++ {
		nodes = append(nodes, FindingChainNode{Role: "propagation", Name: fmt.Sprintf("call%d", index)})
	}
	nodes = append(nodes, FindingChainNode{Role: "sink", Name: "jdbcTemplate.queryForList"})
	limited := limitFindingChainNodesPreservingEndpoints(nodes, 12)
	if len(limited) != 12 {
		t.Fatalf("unexpected chain-node limit: %d", len(limited))
	}
	hasSource, hasSink := false, false
	for _, node := range limited {
		hasSource = hasSource || node.Role == "source"
		hasSink = hasSink || node.Role == "sink"
	}
	if !hasSource || !hasSink {
		t.Fatalf("endpoint was removed by prompt compaction: %#v", limited)
	}
}

func TestAnalyzerBypassesTrivyConfigurationTaintReview(t *testing.T) {
	llm := &budgetTestLLM{response: "[]"}
	configuration := FindingInput{
		FilePath: "Dockerfile", LineNumber: 10, Severity: "high", Category: "trivy",
		VulnerabilityType: "配置基线问题", Title: "Dockerfile 使用已弃用的 MAINTAINER 指令（DS-0022）",
		Scanner: "trivy", ToolRuleID: "DS-0022", Status: "open", VerificationStatus: "needs_review",
		CodeSnippet: "10 | MAINTAINER macro",
	}
	output, err := (&AnalyzerAgent{llm: llm}).Execute(context.Background(), AgentInput{Findings: []FindingInput{configuration}})
	if err != nil {
		t.Fatal(err)
	}
	if llm.calls != 0 || len(output.Findings) != 1 || output.Findings[0].VerificationStatus != "not_required" {
		t.Fatalf("Trivy configuration entered an inapplicable LLM taint review: output=%#v calls=%d", output, llm.calls)
	}
	confirmation, err := (&ConfirmerAgent{llm: llm}).Execute(context.Background(), AgentInput{Findings: output.Findings})
	if err != nil || llm.calls != 0 || len(confirmation.Findings) != 1 || confirmation.Findings[0].VerificationStatus != "not_required" {
		t.Fatalf("Trivy configuration entered independent confirmation: output=%#v calls=%d err=%v", confirmation, llm.calls, err)
	}
}

func TestAnalyzerBypassesTrivyLicenseReview(t *testing.T) {
	llm := &budgetTestLLM{response: "[]"}
	license := FindingInput{
		FilePath: "package-lock.json", LineNumber: 3, Severity: "medium", Category: "trivy",
		VulnerabilityType: "许可证合规风险", Title: "MIT 许可证合规风险",
		Scanner: "trivy", ToolRuleID: "MIT", ToolFindingType: "license", Status: "open", VerificationStatus: "needs_review",
	}
	output, err := (&AnalyzerAgent{llm: llm}).Execute(context.Background(), AgentInput{Findings: []FindingInput{license}})
	if err != nil {
		t.Fatal(err)
	}
	if llm.calls != 0 || len(output.Findings) != 1 || output.Findings[0].VerificationStatus != "not_required" {
		t.Fatalf("deterministic Trivy license result entered LLM review: output=%#v calls=%d", output, llm.calls)
	}
	confirmation, err := (&ConfirmerAgent{llm: llm}).Execute(context.Background(), AgentInput{Findings: output.Findings})
	if err != nil || llm.calls != 0 || len(confirmation.Findings) != 1 || confirmation.Findings[0].VerificationStatus != "not_required" {
		t.Fatalf("Trivy license result entered independent confirmation: output=%#v calls=%d err=%v", confirmation, llm.calls, err)
	}
}

func TestFindingRepairDoesNotReplayOriginalFullPrompt(t *testing.T) {
	llm := &budgetTestLLM{response: `[{"file_path":"src/app.go","line_number":1,"severity":"high","dimension":"security","category":"SQL injection","title":"SQL injection","description":"Untrusted input reaches a SQL query.","confidence":0.8}]`}
	input := AgentInput{
		Files:   []string{"File: src/app.go\nLine 1 | db.Query(input)"},
		Context: map[string]string{"output_language": "en-US"},
	}
	originalMarker := strings.Repeat("ORIGINAL_FULL_PROMPT_MARKER ", 5000)
	repaired := repairFindingInputs(
		context.Background(),
		llm,
		[]Message{{Role: "user", Content: originalMarker}},
		`{"broken":true}`,
		input,
		[]string{"response JSON did not match the expected findings array schema"},
	)
	if len(repaired) != 1 || llm.calls != 1 {
		t.Fatalf("compact repair failed: findings=%#v calls=%d", repaired, llm.calls)
	}
	for _, message := range llm.messages {
		if strings.Contains(message.Content, "ORIGINAL_FULL_PROMPT_MARKER") {
			t.Fatalf("repair replayed the original full prompt")
		}
	}
}

func TestValidateRejectedCandidateDoesNotRequireInventedArtifacts(t *testing.T) {
	input := AgentInput{
		Files:   []string{"File: src/app.go\nLine 1 | package main"},
		Context: map[string]string{"output_language": "en-US"},
	}
	findings, validationErrors := validateFindingInputs([]FindingInput{{
		FilePath: "src/app.go", LineNumber: 1, Severity: "high", Dimension: "security",
		Category: "SQL injection", Title: "Rejected candidate", Description: "The path is not attacker controlled.",
		FunctionCode: "func query() {}", Status: "false_positive", VerificationStatus: "rejected",
	}}, input)
	if len(findings) != 1 || len(validationErrors) != 0 {
		t.Fatalf("rejected candidate requested hallucinated remediation artifacts: findings=%#v errors=%#v", findings, validationErrors)
	}
}

func TestCompactFindingForBudgetDoesNotLeakInternalMarkers(t *testing.T) {
	finding := FindingInput{
		FunctionCode: strings.Repeat("func vulnerable() { execute(input) }\n", 300),
		FixCode:      strings.Repeat("func fixed() { safe(input) }\n", 200),
		POC:          strings.Repeat("verification step ", 200),
	}
	compact := compactFindingForBudget(finding, 256)
	combined := compact.FunctionCode + compact.FixCode + compact.POC
	if strings.Contains(combined, "[truncated to token budget]") || strings.Contains(combined, "[context compacted automatically]") {
		t.Fatalf("internal token marker leaked into finding content: %q", combined)
	}
}

func TestCompactFindingForBudgetCapsEveryVerboseField(t *testing.T) {
	huge := strings.Repeat("attackerControlledValue := dangerousCall(input)\n", 8000)
	finding := FindingInput{
		FilePath:           "src/security/Handler.java",
		LineNumber:         87,
		EndLine:            104,
		Severity:           "critical",
		Category:           "command injection",
		VulnerabilityType:  "CWE-78",
		Title:              "Untrusted command execution",
		Description:        huge,
		DataFlow:           huge,
		Source:             huge,
		Sink:               huge,
		CodeSnippet:        huge,
		CodeContext:        huge,
		FunctionCode:       huge,
		Suggestion:         huge,
		FixCode:            huge,
		FixDescription:     huge,
		POC:                huge,
		POCCode:            huge,
		POCDescription:     huge,
		POCSteps:           []string{huge, huge, huge},
		CWE:                "CWE-78",
		Scanner:            "semgrep",
		ToolRuleID:         "java.lang.security.audit.command-injection",
		Status:             "confirmed",
		VerificationStatus: "confirmed",
		VerificationReason: huge,
		VerificationMethod: huge,
		AIExplanation:      huge,
		References:         []string{huge, huge, huge},
		Tags:               []string{huge, huge, huge},
	}
	for i := 0; i < 30; i++ {
		finding.ChainNodes = append(finding.ChainNodes, FindingChainNode{
			Role:         "propagation",
			Name:         huge,
			FilePath:     "src/security/Handler.java",
			Line:         88 + i,
			Evidence:     huge,
			FunctionCode: huge,
		})
	}

	const budget = 1200
	compact := compactFindingForBudget(finding, budget)
	if tokens := findingInputTokens(compact); tokens > budget {
		t.Fatalf("compacted finding exceeds budget: got %d, want <= %d", tokens, budget)
	}
	if compact.FilePath != finding.FilePath || compact.LineNumber != finding.LineNumber || compact.Title != finding.Title {
		t.Fatalf("finding identity/location changed during compaction: %#v", compact)
	}
	if compact.CodeContext != "" || compact.POCCode != "" || compact.References != nil {
		t.Fatalf("redundant large fields survived hard compaction: %#v", compact)
	}
}

func TestCompactFindingForBudgetHonorsMinimumBudgetWithHugeIdentity(t *testing.T) {
	huge := strings.Repeat("超长字段", 10000)
	compact := compactFindingForBudget(FindingInput{
		FilePath:     huge,
		Severity:     huge,
		Category:     huge,
		Title:        huge,
		Description:  huge,
		Suggestion:   huge,
		FunctionCode: huge,
	}, 1)
	if compact.FilePath != huge {
		t.Fatal("file path identity was truncated to satisfy an impossible prompt budget")
	}
	if compact.FunctionCode != "" {
		t.Fatal("expendable source payload survived last-resort compaction")
	}
}

func TestCompactFindingForBudgetPreservesLongFindingAndChainPaths(t *testing.T) {
	longPath := "mall4cloud-product/src/main/java/com/mall4j/cloud/product/controller/admin/sku/VeryLongProductSkuController.java"
	chainPath := "mall4cloud-product/src/main/java/com/mall4j/cloud/product/service/impl/VeryLongProductSkuServiceImpl.java"
	finding := FindingInput{
		FilePath: longPath, LineNumber: 42, Severity: "high", Category: "访问控制缺陷", Title: "访问控制缺陷",
		FunctionCode: strings.Repeat("authorizeAndUpdateProductSku(input);\n", 400),
		ChainNodes:   []FindingChainNode{{Role: "sink", Name: "update", FilePath: chainPath, Line: 88, Evidence: "repository.update(entity);"}},
	}
	compact := compactFindingForBudget(finding, 4000)
	if compact.FilePath != longPath {
		t.Fatalf("finding path changed during compaction: got %q want %q", compact.FilePath, longPath)
	}
	if len(compact.ChainNodes) != 1 || compact.ChainNodes[0].FilePath != chainPath {
		t.Fatalf("chain-node path changed during compaction: %#v", compact.ChainNodes)
	}
}

func TestReconAndScannerAbortImmediatelyOnProviderAuthFailure(t *testing.T) {
	reconLLM := &budgetTestLLM{err: errors.New(`LLM error 401: {"error":{"message":"authorization failed"}}`)}
	_, err := (&ReconAgent{llm: reconLLM}).Execute(context.Background(), AgentInput{Context: map[string]string{}, FilePaths: []string{"src/a.go", "src/b.go"}})
	if !IsFatalLLMProviderError(err) || reconLLM.calls != 1 {
		t.Fatalf("recon did not fail fast: calls=%d err=%v", reconLLM.calls, err)
	}

	scannerLLM := &budgetTestLLM{err: errors.New("LLM error 401: invalid API key")}
	_, err = (&ScannerAgent{llm: scannerLLM}).Execute(context.Background(), AgentInput{Context: map[string]string{}, Files: []string{
		"File: src/a.go\n```go\nLine 1 | package a\n```",
		"File: src/b.go\n```go\nLine 1 | package b\n```",
	}})
	if !IsFatalLLMProviderError(err) || scannerLLM.calls != 1 {
		t.Fatalf("scanner did not fail fast: calls=%d err=%v", scannerLLM.calls, err)
	}
}

func TestPlannerFallsBackToAllowedTransitionWithoutError(t *testing.T) {
	llm := &sequenceLLM{responses: []string{`{"next_agent":"security_controls","reason":"misread recon JSON"}`}}
	o := NewOrchestrator(llm)
	next, reason, err := o.planNextAgent(context.Background(), AgentAnalyzer, AgentConfirmer, nil, "summary", map[AgentType]int{})
	if err != nil {
		t.Fatal(err)
	}
	if next != AgentConfirmer || !strings.Contains(reason, "disallowed") {
		t.Fatalf("unsafe planner fallback: next=%q reason=%q", next, reason)
	}
}

func TestPlannerIgnoresBracketedProseBeforeDecisionObject(t *testing.T) {
	llm := &sequenceLLM{responses: []string{`Allowed [confirmer, reporter]. Decision: {"next_agent":"reporter","reason":"evidence is complete"}`}}
	next, reason, err := NewOrchestrator(llm).planNextAgent(context.Background(), AgentAnalyzer, AgentConfirmer, nil, "summary", map[AgentType]int{})
	if err != nil {
		t.Fatal(err)
	}
	if next != AgentReporter || reason != "evidence is complete" {
		t.Fatalf("planner decision was not extracted: next=%q reason=%q", next, reason)
	}
}

func TestPlannerCannotSkipIndependentConfirmationForConfirmedHighRisk(t *testing.T) {
	llm := &sequenceLLM{responses: []string{`{"next_agent":"reporter","reason":"finish"}`}}
	next, reason, err := NewOrchestrator(llm).planNextAgent(
		context.Background(),
		AgentAnalyzer,
		AgentConfirmer,
		[]FindingInput{{Severity: "critical", Status: "confirmed", VerificationStatus: "confirmed"}},
		"analysis complete",
		map[AgentType]int{},
	)
	if err != nil {
		t.Fatal(err)
	}
	if next != AgentConfirmer || !strings.Contains(reason, "independent confirmation") {
		t.Fatalf("confirmed high-risk finding skipped confirmer: next=%q reason=%q", next, reason)
	}
	if llm.calls != 0 {
		t.Fatalf("planner LLM was called before mandatory confirmation: calls=%d", llm.calls)
	}
}

func TestPlannerAcceptsSingleElementDecisionArray(t *testing.T) {
	llm := &sequenceLLM{responses: []string{`[{"next_agent":"reporter","reason":"finish"}]`}}
	next, reason, err := NewOrchestrator(llm).planNextAgent(context.Background(), AgentConfirmer, AgentReporter, nil, "summary", map[AgentType]int{})
	if err != nil {
		t.Fatal(err)
	}
	if next != AgentReporter || !strings.Contains(reason, "only allowed transition") {
		t.Fatalf("single allowed transition was not selected deterministically: next=%q reason=%q", next, reason)
	}
	if llm.calls != 0 {
		t.Fatalf("planner called the LLM for a single allowed transition: calls=%d", llm.calls)
	}
}

func TestPlannerCannotSendWorkflowBackToExpensiveAgents(t *testing.T) {
	tests := []struct {
		name      string
		current   AgentType
		suggested AgentType
		decision  AgentType
		want      AgentType
	}{
		{name: "scanner cannot return to recon", current: AgentScanner, suggested: AgentAnalyzer, decision: AgentRecon, want: AgentAnalyzer},
		{name: "analyzer cannot rerun scanner", current: AgentAnalyzer, suggested: AgentConfirmer, decision: AgentScanner, want: AgentConfirmer},
		{name: "confirmer must finish through reporter", current: AgentConfirmer, suggested: AgentReporter, decision: AgentAnalyzer, want: AgentReporter},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			llm := &sequenceLLM{responses: []string{`{"next_agent":"` + string(test.decision) + `","reason":"retry"}`}}
			next, _, err := NewOrchestrator(llm).planNextAgent(context.Background(), test.current, test.suggested, nil, "partial evidence", map[AgentType]int{})
			if err != nil {
				t.Fatal(err)
			}
			if next != test.want {
				t.Fatalf("next agent = %q, want %q", next, test.want)
			}
		})
	}
}

func TestP2TightensTraditionalTaintVerdictsByCoverage(t *testing.T) {
	base := FindingInput{
		FilePath: "src/app.go", LineNumber: 11, Severity: "high", Dimension: "security",
		Category: "命令注入", Title: "命令注入", Scanner: "semgrep",
	}
	complete := AgentInput{Context: map[string]string{"verification_source_complete": "true"}}
	incomplete := AgentInput{Context: map[string]string{"verification_source_complete": "false"}}
	positive := findingVerificationDecision{
		VerificationStatus:      "needs_review",
		VerificationReason:      "四项证据已由源码语句建立。",
		ExternalControllability: "proven",
		VariableConnectivity:    "proven",
		DangerousCall:           "proven",
		DefenseEffectiveness:    "absent",
	}

	tests := []struct {
		name        string
		input       AgentInput
		decision    findingVerificationDecision
		wantStatus  string
		wantOutcome string
	}{
		{
			name:  "complete local source rejects unproven local gap",
			input: complete,
			decision: findingVerificationDecision{
				VerificationStatus: "needs_review", VerificationReason: "未找到本地 service 调用链。",
				MissingEvidence: []string{"service_callee"},
			},
			wantStatus: "rejected", wantOutcome: "local_unproven_rejected",
		},
		{
			name:  "free form external wording cannot bypass the gate",
			input: complete,
			decision: findingVerificationDecision{
				VerificationStatus: "needs_review", VerificationReason: "需要检查 external service，但没有结构化缺口。",
			},
			wantStatus: "rejected", wantOutcome: "local_unproven_rejected",
		},
		{
			name:  "precise external service gap remains reviewable",
			input: complete,
			decision: findingVerificationDecision{
				VerificationStatus: "needs_review", VerificationReason: "billing-api 由独立仓库部署，当前仓库不包含其请求校验。",
				MissingEvidence: []string{"external_service:billing-api"},
			},
			wantStatus: "needs_review", wantOutcome: "external_review_preserved",
		},
		{
			name:  "four positive facets promote a local review",
			input: complete, decision: positive,
			wantStatus: "confirmed", wantOutcome: "local_review_confirmed",
		},
		{
			name:  "unstructured confirmation requires completion even with complete source",
			input: complete,
			decision: findingVerificationDecision{
				VerificationStatus: "confirmed", VerificationReason: "似乎存在命令执行。",
			},
			wantStatus: "needs_review", wantOutcome: "incomplete_confirmation_downgraded",
		},
		{
			name:  "unstructured confirmation is downgraded with incomplete source",
			input: incomplete,
			decision: findingVerificationDecision{
				VerificationStatus: "confirmed", VerificationReason: "似乎存在命令执行。",
			},
			wantStatus: "needs_review", wantOutcome: "incomplete_confirmation_downgraded",
		},
		{
			name:  "explicit effective defense always rejects confirmation",
			input: incomplete,
			decision: findingVerificationDecision{
				VerificationStatus: "confirmed", VerificationReason: "调用前存在有效白名单。",
				ExternalControllability: "proven", VariableConnectivity: "proven", DangerousCall: "proven", DefenseEffectiveness: "effective",
			},
			wantStatus: "rejected", wantOutcome: "contradictory_confirmation_rejected",
		},
		{
			name:  "incomplete source preserves an unresolved local candidate",
			input: incomplete,
			decision: findingVerificationDecision{
				VerificationStatus: "needs_review", VerificationReason: "扫描源码范围不完整。",
			},
			wantStatus: "needs_review", wantOutcome: "incomplete_coverage_preserved",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, outcome := tightenVerificationDecisionForCoverage(base, test.decision, test.input)
			if got.VerificationStatus != test.wantStatus || outcome != test.wantOutcome {
				t.Fatalf("status/outcome = %q/%q, want %q/%q; decision=%#v", got.VerificationStatus, outcome, test.wantStatus, test.wantOutcome, got)
			}
		})
	}

	logicDecision := findingVerificationDecision{
		VerificationStatus: "needs_review", VerificationReason: "需要核对全局租户拦截器。",
		MissingEvidence: []string{"tenant_plugin"},
	}
	logicBase := base
	logicBase.Scanner = "logic_semantic"
	got, outcome := tightenVerificationDecisionForCoverage(logicBase, logicDecision, complete)
	if got.VerificationStatus != "needs_review" || outcome != "logic_local_invariant_unresolved" {
		t.Fatalf("source coverage was mistaken for logic counterevidence: status/outcome=%q/%q", got.VerificationStatus, outcome)
	}
	logicDecision.MissingEvidence = []string{"external_service:payment_provider"}
	got, outcome = tightenVerificationDecisionForCoverage(logicBase, logicDecision, complete)
	if got.VerificationStatus != "needs_review" || outcome != "logic_external_review_preserved" {
		t.Fatalf("real external logic gap was not preserved: status/outcome=%q/%q", got.VerificationStatus, outcome)
	}
}

func TestP2PropagatesOnlyCompleteScannerCoverage(t *testing.T) {
	contextValues := map[string]string{}
	propagateVerificationCoverageContext(contextValues, map[string]interface{}{
		"coverage_complete": true, "source_scope_complete": true, "source_scope_percent": 100.0,
	})
	if contextValues["verification_source_complete"] != "true" || contextValues["source_scope_percent"] != "100" {
		t.Fatalf("complete scanner coverage was not propagated: %#v", contextValues)
	}

	propagateVerificationCoverageContext(contextValues, map[string]interface{}{
		"coverage_complete": true, "source_scope_complete": false, "source_scope_percent": 92.5,
		"source_uncovered_files": `["src/Unreadable.java"]`,
	})
	if contextValues["verification_source_complete"] != "false" || contextValues["verification_source_uncovered_files"] != `["src/Unreadable.java"]` {
		t.Fatalf("partial source coverage was marked complete: %#v", contextValues)
	}
}

func TestP2UsesCandidateScopedCoverageForUnrelatedSourceGap(t *testing.T) {
	decision := findingVerificationDecision{
		VerificationStatus: "needs_review", VerificationReason: "未建立连续传播链。",
	}
	input := AgentInput{Context: map[string]string{
		"scanner_coverage_complete":             "true",
		"source_scope_complete":                 "false",
		"verification_source_complete":          "false",
		"verification_source_uncovered_files":   `["src/Unrelated.java"]`,
		"verification_source_uncovered_reasons": `{"src/unrelated.java":"read_error"}`,
	}}
	covered := FindingInput{FilePath: "src/Service.java", LineNumber: 12, Scanner: "semgrep", Title: "SQL 注入", Category: "SQL 注入"}
	got, outcome := tightenVerificationDecisionForCoverage(covered, decision, input)
	if got.VerificationStatus != "rejected" || outcome != "local_unproven_rejected" {
		t.Fatalf("unrelated source gap blocked covered finding convergence: status/outcome=%q/%q", got.VerificationStatus, outcome)
	}

	uncovered := covered
	uncovered.FilePath = "src/Unrelated.java"
	got, outcome = tightenVerificationDecisionForCoverage(uncovered, decision, input)
	if got.VerificationStatus != "needs_review" || outcome != "incomplete_coverage_preserved" {
		t.Fatalf("candidate in uncovered source was not protected: status/outcome=%q/%q", got.VerificationStatus, outcome)
	}
}

func TestIntrinsicWeaknessDoesNotRequireSyntheticExternalTaintFacets(t *testing.T) {
	input := AgentInput{Context: map[string]string{
		"scanner_coverage_complete":    "true",
		"source_scope_complete":        "true",
		"verification_source_complete": "true",
	}}
	weakCrypto := FindingInput{
		FilePath: "crypto/MD5.java", LineNumber: 31, Scanner: "ai_llm",
		Title: "使用 MD5 弱哈希算法", Category: "弱加密/密码学风险", CWE: "CWE-327",
	}
	confirmed := findingVerificationDecision{
		VerificationStatus: "confirmed", VerificationReason: `MessageDigest.getInstance(ALGORITHM) 使用了 ALGORITHM="MD5"。`,
		DangerousCall: "proven", DefenseEffectiveness: "absent",
	}
	got, outcome := tightenVerificationDecisionForCoverage(weakCrypto, confirmed, input)
	if got.VerificationStatus != "confirmed" || outcome != "intrinsic_confirmation_preserved" {
		t.Fatalf("intrinsic weak crypto was forced through an external taint contract: status/outcome=%q/%q", got.VerificationStatus, outcome)
	}

	review := confirmed
	review.VerificationStatus = "needs_review"
	got, outcome = tightenVerificationDecisionForCoverage(weakCrypto, review, input)
	if got.VerificationStatus != "confirmed" || outcome != "intrinsic_review_confirmed" {
		t.Fatalf("fully proven intrinsic review did not converge: status/outcome=%q/%q", got.VerificationStatus, outcome)
	}

	sql := weakCrypto
	sql.FilePath, sql.Title, sql.Category, sql.CWE = "CustomerService.java", "SQL 注入", "SQL 注入", "CWE-89"
	got, outcome = tightenVerificationDecisionForCoverage(sql, findingVerificationDecision{
		VerificationStatus: "confirmed", VerificationReason: "只给出了查询语句。", DangerousCall: "proven", DefenseEffectiveness: "absent",
	}, input)
	if got.VerificationStatus != "needs_review" || outcome != "incomplete_confirmation_downgraded" {
		t.Fatalf("traditional SQL taint candidate bypassed the four-facet contract: status/outcome=%q/%q", got.VerificationStatus, outcome)
	}
}

func TestAgentOutputPartialCountsFailedBatches(t *testing.T) {
	output := &AgentOutput{Metadata: map[string]interface{}{
		"partial":         true,
		"failed_batches":  2,
		"partial_reasons": []string{"first provider failure", "second provider failure"},
	}}
	partial, failed := agentOutputPartial(output)
	if !partial {
		t.Fatal("output with failed batches should be partial")
	}
	if failed != 2 {
		t.Fatalf("failed batch count = %d, want 2", failed)
	}

	merged := mergedAgentPartialMetadata(
		output,
		&AgentOutput{Summary: "third provider failure", Metadata: map[string]interface{}{"partial": true}},
		&AgentOutput{},
	)
	if merged["partial"] != true || merged["failed_batches"] != 3 {
		t.Fatalf("merged partial metadata = %#v, want 3 failed batches", merged)
	}
	reasons, ok := merged["partial_reasons"].([]string)
	if !ok || len(reasons) != 3 || reasons[0] != "first provider failure" || reasons[2] == "" {
		t.Fatalf("merged partial reasons = %#v, want all nested failure reasons", merged["partial_reasons"])
	}
	summary := agentPartialSummary("analysis split completed", "analyzer", merged)
	if !strings.Contains(summary, "first provider failure") || !strings.Contains(summary, "second provider failure") {
		t.Fatalf("partial summary hid nested provider failures: %q", summary)
	}
}

func TestAnalyzerBypassesDedicatedSecretScannerEvidence(t *testing.T) {
	finding := FindingInput{
		FilePath: "config/application.yml", LineNumber: 12, Severity: "high",
		Scanner: "gitleaks", ToolFindingType: "secret", ToolRuleID: "generic-api-key",
		CodeSnippet: `apiKey: "test-secret-value"`, VerificationStatus: "needs_review",
	}
	reviewable, bypassed := partitionLLMChainAnalysisFindings([]FindingInput{finding})
	if len(reviewable) != 0 || len(bypassed) != 1 {
		t.Fatalf("dedicated secret evidence was sent to LLM review: reviewable=%#v bypassed=%#v", reviewable, bypassed)
	}
	if bypassed[0].VerificationStatus != "not_required" || bypassed[0].Status != "open" {
		t.Fatalf("dedicated secret evidence did not receive deterministic verdict: %#v", bypassed[0])
	}
}
