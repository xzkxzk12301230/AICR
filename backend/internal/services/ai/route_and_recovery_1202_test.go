package ai

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

func isolateRouteCapabilitiesForTest(t *testing.T) {
	t.Helper()
	isolateCompletionRouteLimits(t)
	reset := func() {
		routeCapabilityCache.Lock()
		clear(routeCapabilityCache.entries)
		routeCapabilityCache.Unlock()
	}
	reset()
	t.Cleanup(reset)
}

func TestRouteCapabilityOpenAIJsonObjectAndThreeDialectRejectionFallback(t *testing.T) {
	isolateRouteCapabilitiesForTest(t)

	t.Run("json_object_rejection_cached_across_adapter_instances_and_dialects_negotiate", func(t *testing.T) {
		var mu sync.Mutex
		var bodies []map[string]interface{}
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var body map[string]interface{}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Error(err)
			}
			mu.Lock()
			bodies = append(bodies, body)
			mu.Unlock()

			if _, hasJSON := body["response_format"]; hasJSON {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":{"message":"response_format is not supported on this route"}}`))
				return
			}
			if _, d1 := body["chat_template_kwargs"]; d1 {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":{"message":"unknown parameter: chat_template_kwargs"}}`))
				return
			}
			if _, d2 := body["thinking"]; d2 {
				w.WriteHeader(http.StatusUnprocessableEntity)
				_, _ = w.Write([]byte(`{"detail":[{"type":"extra_forbidden","loc":["body","thinking"],"msg":"Extra inputs are not permitted"}]}`))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"ok\":true}","reasoning_content":"short"},"finish_reason":"stop"}]}`))
		}))
		defer server.Close()

		a1 := &OpenAIAdapter{
			provider: "openai",
			baseURL:  server.URL,
			apiKey:   "test-key",
			model:    "deepseek-v4.1-flash",
			params:   llmParams{MaxTokens: 4096, TopP: 1},
			timeout:  2 * time.Second,
		}
		ctx := withThinkingDisabled(withVerificationJSON(context.Background()))
		got, err := a1.Chat(ctx, []Message{{Role: "user", Content: "Return JSON"}})
		if err != nil || got != `{"ok":true}` {
			t.Fatalf("first negotiated call failed: got=%q err=%v", got, err)
		}
		// 1: response_format rejected -> 2: chat_template_kwargs rejected -> 3: thinking rejected -> 4: reasoning_effort="low" succeeded.
		if len(bodies) != 4 || bodies[3]["reasoning_effort"] != "low" || bodies[3]["response_format"] != nil {
			t.Fatalf("unexpected negotiation sequence (%d calls): %+v", len(bodies), bodies)
		}

		// A brand-new OpenAIAdapter on the same route remembers both json_object unsupported and Dialect 3!
		bodies = nil
		a2 := &OpenAIAdapter{
			baseURL: server.URL, // empty provider defaults to "openai", same as NewOpenAIAdapter()
			apiKey:  "test-key",
			model:   "deepseek-v4.1-flash",
			params:  llmParams{MaxTokens: 4096, TopP: 1},
			timeout: 2 * time.Second,
		}
		got2, err2 := a2.Chat(ctx, []Message{{Role: "user", Content: "Return JSON again"}})
		if err2 != nil || got2 != `{"ok":true}` || len(bodies) != 1 {
			t.Fatalf("new adapter instance did not reuse route capability cache: got=%q err=%v calls=%d", got2, err2, len(bodies))
		}
		if bodies[0]["response_format"] != nil || bodies[0]["reasoning_effort"] != "low" || bodies[0]["chat_template_kwargs"] != nil || bodies[0]["thinking"] != nil {
			t.Fatalf("cached route capabilities not applied cleanly: %+v", bodies[0])
		}
	})

	t.Run("all_three_thinking_dialects_rejected_strips_and_completes_cleanly", func(t *testing.T) {
		calls := 0
		var lastBody map[string]interface{}
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls++
			var body map[string]interface{}
			_ = json.NewDecoder(r.Body).Decode(&body)
			lastBody = body
			for _, field := range []string{"chat_template_kwargs", "thinking", "reasoning_effort"} {
				if _, exists := body[field]; exists {
					w.WriteHeader(http.StatusBadRequest)
					_, _ = fmt.Fprintf(w, `{"error":{"message":"unrecognized field %s"}}`, field)
					return
				}
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"ok\":true}"},"finish_reason":"stop"}]}`))
		}))
		defer server.Close()

		a := &OpenAIAdapter{
			provider: "openai",
			baseURL:  server.URL,
			apiKey:   "test-key",
			model:    "strict-gateway-model",
			params:   llmParams{MaxTokens: 4096, TopP: 1},
			timeout:  2 * time.Second,
		}
		got, err := a.Chat(withThinkingDisabled(context.Background()), []Message{{Role: "user", Content: "JSON"}})
		if err != nil || got != `{"ok":true}` || calls != 4 {
			t.Fatalf("expected 3 dialect rejections + 1 clean completion (4 calls), got=%q err=%v calls=%d", got, err, calls)
		}
		snap, ok := GetRouteCapabilitySnapshot("openai", server.URL, "strict-gateway-model")
		if !ok || !snap.ThinkingSwitchUnusable {
			t.Fatalf("expected route ThinkingSwitchUnusable=true, got ok=%v snap=%+v", ok, snap)
		}

		// Subsequent thinking-disabled request sends 0 dialect fields and succeeds in 1 call.
		calls = 0
		got2, err2 := a.Chat(withThinkingDisabled(context.Background()), []Message{{Role: "user", Content: "JSON"}})
		if err2 != nil || got2 != `{"ok":true}` || calls != 1 {
			t.Fatalf("expected 1 direct call after unusable switch cached, got=%q err=%v calls=%d", got2, err2, calls)
		}
		for _, field := range []string{"chat_template_kwargs", "thinking", "reasoning_effort"} {
			if _, exists := lastBody[field]; exists {
				t.Fatalf("unexpected dialect field %s sent after unusable mark: %+v", field, lastBody)
			}
		}
	})
}

func TestCompletionRecoveryOpenAIEscalates16KTo32KAndNegotiatesIgnoredThinkingDialects(t *testing.T) {
	isolateRouteCapabilitiesForTest(t)

	var limits []int
	var dialects []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		limits = append(limits, int(body["max_tokens"].(float64)))
		dialect := "default"
		if _, ok := body["chat_template_kwargs"]; ok {
			dialect = "chat_template_kwargs"
		} else if _, ok := body["thinking"]; ok {
			dialect = "thinking.disabled"
		} else if _, ok := body["reasoning_effort"]; ok {
			dialect = "reasoning_effort.low"
		}
		dialects = append(dialects, dialect)

		w.Header().Set("Content-Type", "application/json")
		// Honor only Dialect 2 (thinking: {"type": "disabled"}); ignore Dialect 1!
		if dialect == "thinking.disabled" {
			_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"verification_status\":\"confirmed\",\"verification_reason\":\"direct answer\"}"},"finish_reason":"stop"}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"","reasoning_content":"long chain of thought..."},"finish_reason":"length"}]}`))
	}))
	defer server.Close()

	base := &OpenAIAdapter{
		provider: "openai",
		baseURL:  server.URL,
		apiKey:   "test-key",
		model:    "deepseek-reasoner",
		params:   llmParams{MaxTokens: 16384, TopP: 1},
		timeout:  2 * time.Second,
	}
	adapter := &budgetedAdapter{base: base, budget: NewPromptBudget(131072, 16384)}
	unitCtx := stageBudgetContext(t.Name(), "analyzer", 1)

	got, err, truncated := chatWithTransientRetryObserved(unitCtx, adapter, []Message{{Role: "user", Content: "audit unit"}})
	if err != nil || truncated || !strings.Contains(got, `"confirmed"`) {
		t.Fatalf("openai 16K->32K + multi-dialect ignore recovery failed: got=%q err=%v truncated=%t", got, err, truncated)
	}
	// 16384 (default) -> 32768 (default) -> 32768 (Dialect 1 ignored) -> 32768 (Dialect 2 honored)
	wantLimits := []int{16384, 32768, 32768, 32768}
	wantDialects := []string{"default", "default", "chat_template_kwargs", "thinking.disabled"}
	if !reflect.DeepEqual(limits, wantLimits) || !reflect.DeepEqual(dialects, wantDialects) {
		t.Fatalf("unexpected recovery sequence: limits=%v dialects=%v", limits, dialects)
	}

	// Next call on same unit reuses directJSON at 32768 with Dialect 2 in 1 request!
	limits, dialects = nil, nil
	got2, err2, trunc2 := chatWithTransientRetryObserved(unitCtx, adapter, []Message{{Role: "user", Content: "audit unit followup"}})
	if err2 != nil || trunc2 || !reflect.DeepEqual(limits, []int{32768}) || !reflect.DeepEqual(dialects, []string{"thinking.disabled"}) {
		t.Fatalf("directJSON reuse did not use learned Dialect 2: got=%q err=%v trunc=%t limits=%v dialects=%v", got2, err2, trunc2, limits, dialects)
	}

	// Stage budget learning also works on "openai": after enough exhausted 16K first attempts, new units start at 32768!
	for u := 2; u <= completionStageMinSamples+2; u++ {
		_, _, _ = chatWithTransientRetryObserved(stageBudgetContext(t.Name(), "analyzer", u), adapter, []Message{{Role: "user", Content: "audit"}})
	}
	limits, dialects = nil, nil
	_, _, _ = chatWithTransientRetryObserved(stageBudgetContext(t.Name(), "analyzer", 999), adapter, []Message{{Role: "user", Content: "audit new unit"}})
	if len(limits) == 0 || limits[0] != 32768 {
		t.Fatalf("openai stage budget did not learn 32768 start: limits=%v", limits)
	}
}

func TestCompletionRecoveryOpenAICapsAt16KWhen32KMaxTokensRejected(t *testing.T) {
	isolateRouteCapabilitiesForTest(t)

	var limits []int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]interface{}
		_ = json.NewDecoder(r.Body).Decode(&body)
		maxTok := int(body["max_tokens"].(float64))
		limits = append(limits, maxTok)
		if maxTok > 16384 {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":{"message":"max_tokens: 32768 exceeds model limit 16384"}}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"partial\":"},"finish_reason":"length"}]}`))
	}))
	defer server.Close()

	base := &OpenAIAdapter{
		provider: "openai",
		baseURL:  server.URL,
		apiKey:   "test-key",
		model:    "capped-16k-model",
		params:   llmParams{MaxTokens: 16384, TopP: 1},
		timeout:  2 * time.Second,
	}
	adapter := &budgetedAdapter{base: base, budget: NewPromptBudget(131072, 16384)}

	got, err, truncated := chatWithTransientRetryObserved(stageBudgetContext(t.Name(), "business_chain_audit", 1), adapter, []Message{{Role: "user", Content: "audit"}})
	if err != nil || !truncated || got != `{"partial":` || !reflect.DeepEqual(limits, []int{16384, 32768}) {
		t.Fatalf("unit 1 did not preserve 16K partial reply on 32K rejection: got=%q err=%v trunc=%t limits=%v", got, err, truncated, limits)
	}

	// Unit 2 on the same route remembers the 16384 ceiling and does NOT ask for 32768 again!
	limits = nil
	_, err2, truncated2 := chatWithTransientRetryObserved(stageBudgetContext(t.Name(), "business_chain_audit", 2), adapter, []Message{{Role: "user", Content: "audit 2"}})
	if err2 != nil || !truncated2 || !reflect.DeepEqual(limits, []int{16384}) {
		t.Fatalf("unit 2 repeated rejected 32768 request: err=%v trunc=%t limits=%v", err2, truncated2, limits)
	}
}

func TestPerspectiveUnitRecoversFromTruncationViaThinkingDisabledFallback(t *testing.T) {
	isolateRouteCapabilitiesForTest(t)

	perspectiveCalls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			MaxTokens          int                    `json:"max_tokens"`
			Messages           []Message              `json:"messages"`
			ResponseFormat     map[string]interface{} `json:"response_format"`
			ChatTemplateKwargs map[string]bool        `json:"chat_template_kwargs"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		prompt := body.Messages[len(body.Messages)-1].Content
		w.Header().Set("Content-Type", "application/json")
		if !strings.Contains(prompt, "视角）") {
			// Primary scanner pass returns empty array.
			_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"[]"},"finish_reason":"stop"}]}`))
			return
		}
		perspectiveCalls++
		if body.ResponseFormat["type"] != "json_object" {
			t.Errorf("perspective call %d missing json_object response_format: %+v", perspectiveCalls, body.ResponseFormat)
		}
		// Simulate partial truncated response when thinking is enabled (even at 32K),
		// and clean JSON object {"findings":[...]} when thinking is disabled!
		if len(body.ChatTemplateKwargs) > 0 && !body.ChatTemplateKwargs["enable_thinking"] {
			_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"findings\":[{\"file_path\":\"src/FileCtrl.java\",\"line_number\":4,\"severity\":\"high\",\"dimension\":\"security\",\"category\":\"路径遍历\",\"title\":\"任意文件读取\",\"description\":\"未规范化路径直通 Files.readAllBytes\",\"data_flow\":\"Source: req.getParameter(\\\"p\\\") in read (line 3) → Propagation: path = p (line 3) → Sink: Files.readAllBytes(Paths.get(path)) (line 4)\",\"function_code\":\"Files.readAllBytes(Paths.get(path))\",\"suggestion\":\"规范化路径并校验根目录\",\"cwe\":\"CWE-22\",\"confidence\":0.85}]}"},"finish_reason":"stop"}]}`))
			return
		}
		// No reasoning_content -> escalates 16K -> 32K and returns truncated partial array, triggering runPerspectiveUnit's bounded fallback!
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"[{\"file_path\":\"src/FileCtrl.java\""},"finish_reason":"length"}]}`))
	}))
	defer server.Close()

	base := &OpenAIAdapter{
		provider: "openai",
		baseURL:  server.URL,
		apiKey:   "test-key",
		model:    "deepseek-v4.1-flash",
		params:   llmParams{MaxTokens: 16384, TopP: 1},
		timeout:  2 * time.Second,
	}
	adapter := &budgetedAdapter{base: base, budget: NewPromptBudget(131072, 16384)}

	fileInput := "File: src/FileCtrl.java\n```java\nLine 1 | class FileCtrl {\nLine 2 | byte[] read(HttpServletRequest req) throws Exception {\nLine 3 | String path = req.getParameter(\"p\");\nLine 4 | return java.nio.file.Files.readAllBytes(java.nio.file.Paths.get(path));\nLine 5 | }\nLine 6 | }\n```"
	plan, _ := json.Marshal(ScannerPerspectivePlan{
		Samples: 1, Temperature: 0.4, MaxRequests: 5,
		Inputs: []ScannerPerspectiveInput{{Fingerprint: scannerInputFingerprint(fileInput), Categories: []string{"path_traversal"}, Reason: "sink_model"}},
	})
	input := AgentInput{
		Files:   []string{fileInput},
		Context: map[string]string{ScannerPerspectivePlanContextKey: string(plan)},
	}
	ctx := WithLLMTaskID(context.Background(), t.Name())
	out, err := (&ScannerAgent{llm: adapter}).Execute(ctx, input)
	if err != nil {
		t.Fatalf("scanner perspective execution failed: %v", err)
	}
	if partial, failed := agentOutputPartial(out); partial || failed != 0 {
		t.Fatalf("expected truncated perspective unit to recover via thinking-disabled fallback, got partial=%v failed=%d meta=%+v", partial, failed, out.Metadata)
	}
	if len(out.Findings) != 1 || out.Findings[0].LineNumber != 4 {
		t.Fatalf("expected recovered CWE-22 finding at line 4, got: %+v", out.Findings)
	}
}

func TestLexicalRepairWiredIntoFindingsAndVerificationDecisions(t *testing.T) {
	// 1. parseFindings with unescaped inner quotes and raw newline inside JSON string
	malformedFindings := "```json\n[\n  {\"file_path\":\"src/coreApi.js\",\"line_number\":30,\"severity\":\"high\",\"dimension\":\"security\",\"category\":\"越权\",\"title\":\"调用 catchErrors(\\\"update\\\", \"strict\") 缺少归属校验\",\"description\":\"第一行说明\n第二行正则 /^\\d+$/ 未转义\",\"cwe\":\"CWE-639\"}\n]\n```"
	findings := parseFindings(malformedFindings)
	if len(findings) != 1 || findings[0].FilePath != "src/coreApi.js" || findings[0].LineNumber != 30 {
		t.Fatalf("parseFindings did not lexically repair malformed string quotes/newlines: %+v", findings)
	}

	// 2. parseFindingVerificationDecision with unescaped JS quotes + invalid backslash escape
	malformedDecision := "{\"verification_status\":\"rejected\",\"verification_reason\":\"源码存在 if (req.role == \"super_admin\") 守卫且校验 /^\\d+\\$id/,\n因此不可越权\",\"dangerous_call\":\"disproven\",\"defense_effectiveness\":\"effective\"}"
	decision, ok := parseFindingVerificationDecision(malformedDecision)
	if !ok || decision.VerificationStatus != "rejected" || decision.DefenseEffectiveness != "effective" {
		t.Fatalf("parseFindingVerificationDecision did not lexically repair malformed JSON: ok=%v decision=%+v", ok, decision)
	}

	// 3. parseBatchFindingVerificationDecisions with unescaped inner quotes
	malformedBatch := `[{"finding_id":"cand-1","verification_status":"confirmed","verification_reason":"参数传入 query("SELECT * FROM t", "raw") 未绑定","external_controllability":"proven","variable_connectivity":"proven","dangerous_call":"proven","defense_effectiveness":"absent"}]`
	batch := parseBatchFindingVerificationDecisions(malformedBatch)
	if len(batch) != 1 || batch[0].CandidateID != "cand-1" || batch[0].VerificationStatus != "confirmed" {
		t.Fatalf("parseBatchFindingVerificationDecisions did not lexically repair malformed JSON: %+v", batch)
	}

	// 4. Truncated incomplete JSON must still be strictly rejected!
	truncatedDecision := `{"verification_status":"confirmed","verification_reason":"cut off mid string`
	if _, ok := parseFindingVerificationDecision(truncatedDecision); ok {
		t.Fatal("truncated incomplete verification decision was falsely accepted")
	}
}

func TestVerificationSingleFindingAnalyzerBoundedThinkingDisabledFallback(t *testing.T) {
	isolateRouteCapabilitiesForTest(t)

	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		var body struct {
			ChatTemplateKwargs map[string]bool `json:"chat_template_kwargs"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		w.Header().Set("Content-Type", "application/json")
		if len(body.ChatTemplateKwargs) > 0 && !body.ChatTemplateKwargs["enable_thinking"] {
			_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"verification_status\":\"rejected\",\"verification_reason\":\"参数已绑定预编译占位符，无注入风险\",\"external_controllability\":\"proven\",\"variable_connectivity\":\"proven\",\"dangerous_call\":\"disproven\",\"defense_effectiveness\":\"effective\",\"chain_nodes\":[{\"role\":\"defense\",\"name\":\"stmt\",\"file_path\":\"src/Dao.java\",\"line\":2,\"evidence\":\"jdbc.query(\\\"select * from t where id = ?\\\", id);\"}]}"},"finish_reason":"stop"}]}`))
			return
		}
		// Truncate partial non-empty text (without reasoning_content so normal thinkingFirst does not fire, exercising Analyzer's bounded single-finding fallback).
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"verification_status\":"},"finish_reason":"length"}]}`))
	}))
	defer server.Close()

	base := &OpenAIAdapter{
		provider: "openai",
		baseURL:  server.URL,
		apiKey:   "test-key",
		model:    "deepseek-v4.1-flash",
		params:   llmParams{MaxTokens: 32768, TopP: 1},
		timeout:  2 * time.Second,
	}
	adapter := &budgetedAdapter{base: base, budget: NewPromptBudget(131072, 32768)}
	candidate := FindingInput{
		CandidateID:        "cand-single-1",
		FilePath:           "src/Dao.java",
		LineNumber:         2,
		Severity:           "high",
		Dimension:          "security",
		Category:           "SQL注入",
		Title:              "SQL 注入",
		Description:        "疑似 SQL 拼接",
		Scanner:            "semgrep",
		ToolRuleID:         "java-sqli",
		CWE:                "CWE-89",
		Status:             "open",
		VerificationStatus: "needs_review",
	}
	input := AgentInput{
		Files:    []string{"File: src/Dao.java\nLine 1 | class Dao {\nLine 2 | void q(String id) { jdbc.query(\"select * from t where id = ?\", id); }\nLine 3 | }"},
		Context:  map[string]string{"output_language": "zh-CN"},
		Findings: []FindingInput{candidate},
	}
	out, err := (&AnalyzerAgent{llm: adapter}).Execute(WithLLMTaskID(context.Background(), t.Name()), input)
	if err != nil {
		t.Fatalf("single finding analysis failed: %v", err)
	}
	if partial, _ := agentOutputPartial(out); partial {
		t.Fatalf("expected single finding truncation to recover cleanly via thinking-disabled fallback: %+v", out.Metadata)
	}
	if len(out.Findings) != 1 || out.Findings[0].VerificationStatus != "rejected" {
		t.Fatalf("expected rejected verdict after fallback, got: %+v", out.Findings)
	}
	if out.Metadata["decision_truncation_recovered"] != true {
		t.Fatalf("expected decision_truncation_recovered=true in metadata, got: %+v", out.Metadata)
	}
}

func TestRouteProbeRecordsCapabilitiesAndScanSummary(t *testing.T) {
	isolateRouteCapabilitiesForTest(t)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]interface{}
		_ = json.NewDecoder(r.Body).Decode(&body)
		w.Header().Set("Content-Type", "application/json")

		// Dialect 2 (thinking.disabled) suppresses reasoning_content; Dialect 1 is ignored!
		if thinkingCfg, ok := body["thinking"].(map[string]interface{}); ok && thinkingCfg["type"] == "disabled" {
			_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"ok\":true}"},"finish_reason":"stop"}]}`))
			return
		}
		if _, ok := body["chat_template_kwargs"]; ok {
			_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"ok\":true}","reasoning_content":"still thinking"},"finish_reason":"stop"}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"findings\":[{\"title\":\"SQL Injection\",\"evidence\":\"stmt.executeQuery concatenation\"}]}","reasoning_content":"analyzing synthetic SQLi..."},"finish_reason":"stop"}]}`))
	}))
	defer server.Close()

	res := TestOpenAICompatibleScanConnection(context.Background(), "deepseek", server.URL, "probe-key", "deepseek-v4.1-flash", false, 30, 131072)
	if !res.Success {
		t.Fatalf("TestOpenAICompatibleScanConnection failed: %+v", res)
	}
	snap, ok := GetRouteCapabilitySnapshot("deepseek", server.URL, "deepseek-v4.1-flash")
	if !ok || !snap.Probed || !snap.EmitsReasoning || !snap.JSONObjectSupported || snap.MaxAcceptedOutputTokens != 32768 || snap.ThinkingDialect != ThinkingDialectThinkingDisabled || !snap.ThinkingDialectVerified {
		t.Fatalf("unexpected probed capability snapshot: ok=%v snap=%+v", ok, snap)
	}
	for _, expected := range []string{"思考输出:已检测", "json_object:支持", "32768", "thinking.disabled"} {
		if !strings.Contains(res.Message, expected) {
			t.Fatalf("scan connection message %q missing capability fragment %q", res.Message, expected)
		}
	}
}
