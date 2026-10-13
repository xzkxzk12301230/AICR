package ai

// Regression cases recorded on 2026-10-12 (formerly scan_1012_fix_regression_test.go).

import (
	"strings"
	"testing"
)

func TestBusinessChainDecisionWithExplanatorySnippetsAndFences(t *testing.T) {
	good := chainFixtureReply("test-chain", "no_issue_observed", nil)

	// Case 1: Markdown-wrapped decision with trailing explanation containing snippets
	mixedSnippet := "```json\n" + good + "\n```\n\n### 审计说明\n在审计过程中，检查了查询对象 `{ role: \"admin\" }` 以及数组 `[1, 2]`，确认未发现越权问题。"
	d, ok := decodeBusinessChainDecision(mixedSnippet, "test-chain")
	if !ok {
		t.Fatalf("business chain decision with markdown snippets was rejected: %+v", d)
	}
	if d.JobID != "test-chain" || len(d.Checks) == 0 {
		t.Fatalf("business chain decision fields lost: %+v", d)
	}

	// Case 2: Trailing JavaScript code snippet with computed keys (invalid JSON)
	jsSnippet := good + "\n\n// 相关代码实现:\nconst filter = { [field]: { $regex: new RegExp(q, 'i') } };"
	d2, ok := decodeBusinessChainDecision(jsSnippet, "test-chain")
	if !ok {
		t.Fatalf("business chain decision with JS code snippet was rejected: %+v", d2)
	}
	if d2.JobID != "test-chain" {
		t.Fatalf("business chain decision job_id mismatch: %+v", d2)
	}

	// Case 3: Multiple valid decisions for the same job should still be rejected as ambiguous
	if _, ok := decodeBusinessChainDecision(good+"\n"+good, "test-chain"); ok {
		t.Fatal("multiple competing decisions were accepted")
	}

	// Case 4: Another snippet with conflicting job ID should be rejected
	wrongJobSnippet := good + "\n{\"job_id\": \"other-chain\", \"note\": \"other\"}"
	if _, ok := decodeBusinessChainDecision(wrongJobSnippet, "test-chain"); ok {
		t.Fatal("conflicting job ID in supplementary root was accepted")
	}
}

func TestFindingVerificationDecisionWithDecisionKeyAndArrayFields(t *testing.T) {
	// Case 1: Model returns "decision": "rejected" instead of "verification_status"
	rawDecisionKey := `{
		"finding_id": "vuln-001",
		"decision": "rejected",
		"verification_reason": "参数已通过预编译绑定，不存在 SQL 注入",
		"dangerous_call": true,
		"defense_effectiveness": true
	}`
	d, ok := parseFindingVerificationDecision(rawDecisionKey)
	if !ok {
		t.Fatalf("decision with 'decision' key was rejected: %+v", d)
	}
	if d.VerificationStatus != "rejected" {
		t.Fatalf("expected status 'rejected', got '%s'", d.VerificationStatus)
	}
	if d.DangerousCall != "proven" {
		t.Fatalf("expected dangerous_call 'proven', got '%s'", d.DangerousCall)
	}
	if d.DefenseEffectiveness != "effective" {
		t.Fatalf("expected defense_effectiveness 'effective', got '%s'", d.DefenseEffectiveness)
	}

	// Case 2: Chinese keys ("结论": "误报")
	rawChinese := `{
		"finding_id": "vuln-002",
		"结论": "误报",
		"reason": "常量输入未受外部控制",
		"external_controllability": false
	}`
	d2, ok := parseFindingVerificationDecision(rawChinese)
	if !ok {
		t.Fatalf("decision with Chinese status key was rejected: %+v", d2)
	}
	if d2.VerificationStatus != "rejected" {
		t.Fatalf("expected status 'rejected', got '%s'", d2.VerificationStatus)
	}
	if d2.ExternalControllability != "disproven" {
		t.Fatalf("expected external_controllability 'disproven', got '%s'", d2.ExternalControllability)
	}

	// Case 3: data_flow, suggestion, fix_code as arrays/objects
	rawArrays := `{
		"finding_id": "vuln-003",
		"verification_status": "confirmed",
		"verification_reason": "外部输入直通 sink",
		"data_flow": [
			"Source(污点): req.query.q (search.js:18)",
			"Sink(执行点): Model.find() (search.js:22)"
		],
		"suggestion": [
			"使用 mongoose 参数化查询",
			"增加输入白名单过滤"
		],
		"dangerous_call": "proven",
		"defense_effectiveness": "absent"
	}`
	d3, ok := parseFindingVerificationDecision(rawArrays)
	if !ok {
		t.Fatalf("decision with array data_flow and suggestion was rejected: %+v", d3)
	}
	if d3.VerificationStatus != "confirmed" {
		t.Fatalf("expected status 'confirmed', got '%s'", d3.VerificationStatus)
	}
	if !strings.Contains(d3.DataFlow, "search.js:18") || !strings.Contains(d3.DataFlow, "search.js:22") {
		t.Fatalf("data_flow was not properly stringified: %s", d3.DataFlow)
	}
	if !strings.Contains(d3.Suggestion, "mongoose") {
		t.Fatalf("suggestion was not properly stringified: %s", d3.Suggestion)
	}

	// Case 4: Decision with trailing JavaScript code snippet (such as search.js:18 regex code)
	rawWithJSSnippet := "```json\n" + rawArrays + "\n```\n\n相关源码片段: `fields.$or.push({ [field]: { $regex: new RegExp(req.query.q, 'i') } });`"
	d4, ok := parseFindingVerificationDecision(rawWithJSSnippet)
	if !ok {
		t.Fatalf("decision with markdown JS snippet was rejected: %+v", d4)
	}
	if d4.VerificationStatus != "confirmed" {
		t.Fatalf("expected status 'confirmed', got '%s'", d4.VerificationStatus)
	}
}

func TestSourceLinesMatchToleratesPresentationDifferences(t *testing.T) {
	// Trailing semicolon/comma differences
	src := "fields.$or.push({ [field]: { $regex: new RegExp(req.query.q, 'i') } });"
	quoteNoSemi := "fields.$or.push({ [field]: { $regex: new RegExp(req.query.q, 'i') } })"
	if !sourceLinesMatch(src, quoteNoSemi) {
		t.Fatal("sourceLinesMatch failed on trailing semicolon difference")
	}

	// Inline comment differences
	srcWithComment := "const token = req.cookies.token; // extract cookie token"
	quoteWithoutComment := "const token = req.cookies.token;"
	if !sourceLinesMatch(srcWithComment, quoteWithoutComment) {
		t.Fatal("sourceLinesMatch failed on inline comment difference")
	}

	// Python/Shell comment difference
	srcPy := "user_id = request.args.get('id') # untrusted user input"
	quotePy := "user_id = request.args.get('id')"
	if !sourceLinesMatch(srcPy, quotePy) {
		t.Fatal("sourceLinesMatch failed on python comment difference")
	}

	// Verify cleanChainSourceQuote canonicalizes to reference line
	refs := []RepositorySourceReference{
		{
			FilePath: "src/search.js",
			Line:     18,
			EndLine:  18,
			Code:     "fields.$or.push({ [field]: { $regex: new RegExp(req.query.q, 'i') } });",
		},
	}
	cleaned := cleanChainSourceQuote("src/search.js", 18, quoteNoSemi, refs)
	if cleaned != src {
		t.Fatalf("expected cleaned quote to resolve to canonical source line, got: %s", cleaned)
	}

	// chainSourceQuote returns true
	if !chainSourceQuote("src/search.js", 18, quoteNoSemi, refs) {
		t.Fatal("chainSourceQuote rejected line with missing semicolon")
	}
}
