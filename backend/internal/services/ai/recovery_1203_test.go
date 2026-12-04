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

func TestThinkingSwitchIgnoredAdvancesDialectWithoutPoisoningRoute(t *testing.T) {
	isolateRouteCapabilitiesForTest(t)

	var mu sync.Mutex
	var dialects []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		dialect := "default"
		if _, ok := body["chat_template_kwargs"]; ok {
			dialect = "chat_template_kwargs"
		} else if _, ok := body["thinking"]; ok {
			dialect = "thinking.disabled"
		} else if _, ok := body["reasoning_effort"]; ok {
			dialect = "reasoning_effort.low"
		}
		mu.Lock()
		dialects = append(dialects, dialect)
		mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		switch dialect {
		case "default":
			// Exhaust 32K on reasoning alone so thinkingFirstPending triggers.
			_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"","reasoning_content":"runaway thinking..."},"finish_reason":"length"}]}`))
		case "chat_template_kwargs":
			// Dialect 1 is ignored (still emits reasoning_content), BUT finishes cleanly without truncation!
			_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"verification_status\":\"rejected\",\"verification_reason\":\"dialect1 answered despite reasoning\"}","reasoning_content":"ignored chat_template_kwargs"},"finish_reason":"stop"}]}`))
		case "thinking.disabled":
			// Dialect 2 suppresses thinking completely!
			_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"verification_status\":\"confirmed\",\"verification_reason\":\"dialect2 clean\"}"},"finish_reason":"stop"}]}`))
		default:
			_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"verification_status\":\"confirmed\",\"verification_reason\":\"effort low\"}","reasoning_content":"brief"},"finish_reason":"stop"}]}`))
		}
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

	// Unit 1: 32K default truncates -> retries with Dialect 1 (chat_template_kwargs).
	// Dialect 1 emits reasoning_content AND valid non-truncated JSON:
	// must accept immediately (zero extra calls), advance to Dialect 2 (thinking.disabled),
	// and NOT poison thinkingSwitchUnusable!
	ctx1 := stageBudgetContext(t.Name(), "analyzer", 1)
	got1, err1, trunc1 := chatWithTransientRetryObserved(ctx1, adapter, []Message{{Role: "user", Content: "audit unit 1"}})
	if err1 != nil || trunc1 || !strings.Contains(got1, "dialect1 answered") {
		t.Fatalf("unit 1 failed to accept non-truncated ignored-switch reply: got=%q err=%v trunc=%t", got1, err1, trunc1)
	}
	if !reflect.DeepEqual(dialects, []string{"default", "chat_template_kwargs"}) {
		t.Fatalf("expected exactly 2 calls [default, chat_template_kwargs] with zero extra retry, got: %v", dialects)
	}
	route1 := completionRecoveryAdapterIdentity(ctx1, adapter)
	if adapterRouteThinkingSwitchUnusable(adapter, route1) {
		t.Fatalf("route was prematurely poisoned as thinkingSwitchUnusable after Dialect 1 non-truncated ignore")
	}
	snap, ok := GetRouteCapabilitySnapshot("openai", server.URL, "deepseek-v4.1-flash")
	if !ok || snap.ThinkingDialect != ThinkingDialectThinkingDisabled || snap.ThinkingSwitchUnusable {
		t.Fatalf("expected dialect cursor to advance to ThinkingDialectThinkingDisabled, got ok=%v snap=%+v", ok, snap)
	}

	// Unit 2: triggers thinking-disabled fallback and immediately uses Dialect 2 (thinking: {"type": "disabled"})!
	dialects = nil
	ctx2 := stageBudgetContext(t.Name(), "analyzer", 2)
	got2, err2, trunc2 := chatWithTransientRetryObserved(ctx2, adapter, []Message{{Role: "user", Content: "audit unit 2"}})
	if err2 != nil || trunc2 || !strings.Contains(got2, "dialect2 clean") {
		t.Fatalf("unit 2 failed on Dialect 2: got=%q err=%v trunc=%t", got2, err2, trunc2)
	}
	if !reflect.DeepEqual(dialects, []string{"default", "thinking.disabled"}) {
		t.Fatalf("unit 2 did not use advanced Dialect 2: %v", dialects)
	}

	// Also verify explicit withThinkingDisabled(ctx) advances from Dialect 2 -> Dialect 3 without poisoning route.
	isolateRouteCapabilitiesForTest(t)
	var explicitDialects []string
	server2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]interface{}
		_ = json.NewDecoder(r.Body).Decode(&body)
		d := "default"
		if _, ok := body["chat_template_kwargs"]; ok {
			d = "chat_template_kwargs"
		} else if _, ok := body["thinking"]; ok {
			d = "thinking.disabled"
		} else if _, ok := body["reasoning_effort"]; ok {
			d = "reasoning_effort.low"
		}
		explicitDialects = append(explicitDialects, d)
		w.Header().Set("Content-Type", "application/json")
		// All dialects return reasoning + valid content (not truncated).
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"ok\":true}","reasoning_content":"still thinking"},"finish_reason":"stop"}]}`))
	}))
	defer server2.Close()

	base2 := &OpenAIAdapter{
		provider: "openai",
		baseURL:  server2.URL,
		apiKey:   "test-key",
		model:    "hybrid-model",
		params:   llmParams{MaxTokens: 32768, TopP: 1},
		timeout:  2 * time.Second,
	}
	adapter2 := &budgetedAdapter{base: base2, budget: NewPromptBudget(131072, 32768)}
	for step, wantSent := range []string{"chat_template_kwargs", "thinking.disabled", "reasoning_effort.low"} {
		explicitDialects = nil
		c := withThinkingDisabled(stageBudgetContext(t.Name()+"-explicit", "business_chain_audit", step+1))
		got, err, trunc := chatWithTransientRetryObserved(c, adapter2, []Message{{Role: "user", Content: "drain"}})
		if err != nil || trunc || got != `{"ok":true}` || !reflect.DeepEqual(explicitDialects, []string{wantSent}) {
			t.Fatalf("step %d: got=%q err=%v trunc=%t dialects=%v want=[%s]", step+1, got, err, trunc, explicitDialects, wantSent)
		}
		if adapterRouteThinkingSwitchUnusable(adapter2, completionRecoveryAdapterIdentity(c, adapter2)) {
			t.Fatalf("step %d: route marked unusable despite non-truncated valid response", step+1)
		}
	}
}

func TestVerificationInitialOutputExpandsToRemediationAndMultiFileScanner(t *testing.T) {
	t.Setenv("AICR_VERIFICATION_INITIAL_OUTPUT_TOKENS", "32768")
	a := &needsBudgetFixture{}

	small := []Message{{Role: "user", Content: "short"}}
	medium := []Message{{Role: "user", Content: strings.Repeat("word ", 1200)}}        // ~2407 tokens: >= 2048, < 6144
	large := []Message{{Role: "user", Content: strings.Repeat("source_token ", 4000)}} // >= 6144
	if tok := EstimateMessageTokens(medium); tok < 2048 || tok >= 6144 {
		t.Fatalf("unexpected medium token estimate: %d", tok)
	}

	// Remediation: >= 2048 gets 32768; < 2048 keeps 16384.
	remCtx := WithLLMRequestMetadata(WithLLMTaskID(context.Background(), t.Name()), LLMRequestMetadata{Stage: "remediation", UnitID: "rem-1", InputCount: 1})
	if got := verificationInitialOutput(remCtx, a, medium, 16384, 32768); got != 32768 {
		t.Fatalf("remediation >= 2048 tokens got %d, want 32768", got)
	}
	if got := verificationInitialOutput(remCtx, a, small, 16384, 32768); got != 16384 {
		t.Fatalf("remediation < 2048 tokens got %d, want 16384", got)
	}

	// Scanner: InputCount >= 4 gets 32768 even below 6144 tokens; InputCount < 4 needs >= 6144 tokens.
	scanMultiCtx := WithLLMRequestMetadata(WithLLMTaskID(context.Background(), t.Name()), LLMRequestMetadata{Stage: string(AgentScanner), UnitID: "1-4", InputCount: 4})
	if got := verificationInitialOutput(scanMultiCtx, a, small, 16384, 32768); got != 32768 {
		t.Fatalf("scanner InputCount=4 got %d, want 32768", got)
	}
	scanSingleCtx := WithLLMRequestMetadata(WithLLMTaskID(context.Background(), t.Name()), LLMRequestMetadata{Stage: string(AgentScanner), UnitID: "1-1", InputCount: 1})
	if got := verificationInitialOutput(scanSingleCtx, a, medium, 16384, 32768); got != 16384 {
		t.Fatalf("single-file medium scanner got %d, want 16384", got)
	}
	if got := verificationInitialOutput(scanSingleCtx, a, large, 16384, 32768); got != 32768 {
		t.Fatalf("large >= 6144 token scanner got %d, want 32768", got)
	}
}

func TestRunawayFinishReasonOtherTriggersThinkingDisabledFallback(t *testing.T) {
	isolateRouteCapabilitiesForTest(t)

	calls := 0
	var disabledFlags []bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		var body map[string]interface{}
		_ = json.NewDecoder(r.Body).Decode(&body)
		_, disabled := body["chat_template_kwargs"]
		disabledFlags = append(disabledFlags, disabled)

		w.Header().Set("Content-Type", "application/json")
		if disabled {
			_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"verification_status\":\"rejected\",\"verification_reason\":\"rescued from finish_reason=other\"}"},"finish_reason":"stop"}]}`))
			return
		}
		// Return 33,000 chars of reasoning_content with empty content and an unknown finish_reason -> normalized to "other".
		longReasoning := strings.Repeat("r", 33000)
		_, _ = fmt.Fprintf(w, `{"choices":[{"message":{"content":"","reasoning_content":%q},"finish_reason":"upstream_abort_other"}]}`, longReasoning)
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
	ctx := stageBudgetContext(t.Name(), "confirmer", 1)

	got, err, truncated := chatWithTransientRetryObserved(ctx, adapter, []Message{{Role: "user", Content: "confirm finding"}})
	if err != nil || truncated || !strings.Contains(got, "rescued from finish_reason=other") {
		t.Fatalf("runaway finish_reason=other did not recover via thinking-disabled fallback: got=%q err=%v trunc=%t", got, err, truncated)
	}
	// Must NOT spend 3 identical transient retries before handing off to recovery!
	if calls != 2 || !reflect.DeepEqual(disabledFlags, []bool{false, true}) {
		t.Fatalf("expected 2 total calls [thinking, no-thinking], got calls=%d disabledFlags=%v", calls, disabledFlags)
	}
}

func TestParseValidatedFindingsSkipsRepairOnEmptyWrappedObject(t *testing.T) {
	isolateRouteCapabilitiesForTest(t)

	input := AgentInput{
		Files:   []string{"File: src/app.js\nLine 1 | const x = 1;"},
		Context: map[string]string{"output_language": "zh-CN"},
	}
	messages := []Message{{Role: "user", Content: "scan"}}

	for _, emptyResp := range []string{
		`[]`,
		"[\n  \n]",
		`{"findings": []}`,
		"```json\n{\n  \"findings\": [\n  ]\n}\n```",
	} {
		parsed, ok := parseFindingsWithStatus(emptyResp)
		if !ok || len(parsed) != 0 {
			t.Fatalf("parseFindingsWithStatus(%q) = (%v, %v), want (empty, true)", emptyResp, parsed, ok)
		}
		llm := &budgetTestLLM{response: `[]`}
		got := parseValidatedFindings(context.Background(), llm, messages, emptyResp, input)
		if len(got) != 0 || llm.calls != 0 {
			t.Fatalf("parseValidatedFindings(%q) made %d repair LLM calls (want 0), got=%+v", emptyResp, llm.calls, got)
		}
	}

	// Verify malformed/non-findings JSON still calls repairFindingInputs, AND
	// repairFindingInputs routes through chatWithTransientRetryObserved (escalating 8K -> 16K on truncation)!
	var repairMaxTokens []int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]interface{}
		_ = json.NewDecoder(r.Body).Decode(&body)
		mt := int(body["max_tokens"].(float64))
		repairMaxTokens = append(repairMaxTokens, mt)
		w.Header().Set("Content-Type", "application/json")
		if mt < 16384 {
			_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"[{\"file_path\":\"src/app.js\""},"finish_reason":"length"}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"[{\"file_path\":\"src/app.js\",\"line_number\":1,\"severity\":\"medium\",\"dimension\":\"security\",\"category\":\"SQL 注入\",\"title\":\"SQL 注入\",\"description\":\"拼接查询\",\"cwe\":\"CWE-89\",\"confidence\":0.8}]"},"finish_reason":"stop"}]}`))
	}))
	defer server.Close()

	oa := &OpenAIAdapter{
		provider: "openai",
		baseURL:  server.URL,
		apiKey:   "test-key",
		model:    "deepseek-v4.1-flash",
		params:   llmParams{MaxTokens: 8192, TopP: 1},
		timeout:  2 * time.Second,
	}
	budgeted := &budgetedAdapter{base: oa, budget: NewPromptBudget(131072, 8192)}
	ctx := stageBudgetContext(t.Name(), string(AgentScanner), 1)

	repaired := parseValidatedFindings(ctx, budgeted, messages, `{"unexpected_key": 123}`, input)
	if len(repaired) != 1 || repaired[0].FilePath != "src/app.js" {
		t.Fatalf("expected repairFindingInputs to recover finding via completion recovery, got: %+v", repaired)
	}
	if !reflect.DeepEqual(repairMaxTokens, []int{8192, 16384}) {
		t.Fatalf("repairFindingInputs bypassed completion recovery escalation: max_tokens=%v", repairMaxTokens)
	}
}

type scannerEscalationMockAdapter struct {
	mu           sync.Mutex
	calls        int
	seenMetadata []LLMRequestMetadata
}

func (m *scannerEscalationMockAdapter) Name() string { return "openai" }
func (m *scannerEscalationMockAdapter) ChatStream(context.Context, []Message, func(string)) error {
	return nil
}
func (m *scannerEscalationMockAdapter) Chat(ctx context.Context, messages []Message) (string, error) {
	m.mu.Lock()
	m.calls++
	callNum := m.calls
	m.seenMetadata = append(m.seenMetadata, llmRequestMetadata(ctx))
	m.mu.Unlock()

	if strings.Contains(messages[0].Content, "Repair the previous AICR finding JSON") {
		return `[{"file_path":"src/a.js","line_number":1,"severity":"high","dimension":"security","category":"命令注入","title":"命令注入","description":"危险命令调用","cwe":"CWE-78","confidence":0.85}]`, nil
	}
	if callNum == 1 {
		// Simulate 1st attempt at 16K truncating, while total elapsed could exceed 90s if summed.
		markCompletionTruncated(ctx)
		recordLLMPhysicalAttemptDuration(ctx, 55*time.Second)
		return `[{"file_path":"src/a.js"`, nil
	}
	// Final physical attempt at 32K completes in 40s (< 90s), returning an object needing repair so parseValidatedFindings logs/uses requestCtx!
	recordLLMPhysicalAttemptDuration(ctx, 40*time.Second)
	return `{"wrong_schema": true}`, nil
}

func TestScannerPreservesRequestContextAndAvoidsFalseBatchShrinkAfterEscalation(t *testing.T) {
	isolateRouteCapabilitiesForTest(t)

	mock := &scannerEscalationMockAdapter{}
	adapter := &budgetedAdapter{base: mock, budget: NewPromptBudget(131072, 16384)}
	agent := &ScannerAgent{llm: adapter}
	input := AgentInput{
		Files: []string{
			"File: src/a.js\nLine 1 | child_process.exec(req.query.cmd);",
			"File: src/b.js\nLine 1 | const safe = 1;",
		},
		Context: map[string]string{"scanner_batch_max_items": "16", "output_language": "zh-CN"},
	}

	out, err := agent.Execute(WithLLMTaskID(context.Background(), t.Name()), input)
	if err != nil {
		t.Fatalf("scanner Execute failed: %v", err)
	}
	if len(out.Findings) != 1 || out.Findings[0].FilePath != "src/a.js" {
		t.Fatalf("expected 1 repaired finding, got: %+v", out.Findings)
	}
	if gotLimit := agent.scannerBatchSizer(input).limit(); gotLimit != 16 {
		t.Fatalf("scanner batch sizer shrunk to %d despite <90s final physical attempt", gotLimit)
	}
	// Verify repair call inside parseValidatedFindings received requestCtx (UnitID == "1-2", Stage == "scanner")!
	mock.mu.Lock()
	defer mock.mu.Unlock()
	if len(mock.seenMetadata) != 3 {
		t.Fatalf("expected 3 calls (16K, 32K, repair), got %d: %+v", len(mock.seenMetadata), mock.seenMetadata)
	}
	repairMeta := mock.seenMetadata[2]
	if repairMeta.Stage != string(AgentScanner) || repairMeta.UnitID != "1-2" {
		t.Fatalf("scanner parseValidatedFindings lost requestCtx metadata: got Stage=%q UnitID=%q", repairMeta.Stage, repairMeta.UnitID)
	}

	// Also verify scanner_perspectives.go passes requestCtx (with perspective UnitID) into parseValidatedFindings.
	var perspectiveRepairMeta LLMRequestMetadata
	pMock := &perspectiveContextCaptureLLM{onRepair: func(meta LLMRequestMetadata) {
		perspectiveRepairMeta = meta
	}}
	fileInput := "File: src/a.js\nLine 1 | child_process.exec(req.query.cmd);"
	planRaw, _ := json.Marshal(ScannerPerspectivePlan{
		Samples: 1, Temperature: 0.4, MaxRequests: 4,
		Inputs: []ScannerPerspectiveInput{{Fingerprint: scannerInputFingerprint(fileInput), Categories: []string{"command_injection"}, Reason: "sink_model"}},
	})
	pInput := AgentInput{
		Files:   []string{fileInput},
		Context: map[string]string{ScannerPerspectivePlanContextKey: string(planRaw), "output_language": "zh-CN"},
	}
	_, err = (&ScannerAgent{llm: pMock}).Execute(WithLLMTaskID(context.Background(), t.Name()+"-persp"), pInput)
	if err != nil {
		t.Fatalf("perspective Execute failed: %v", err)
	}
	if perspectiveRepairMeta.Stage != string(AgentScanner) || !strings.HasPrefix(perspectiveRepairMeta.UnitID, PerspectiveUnitPrefix) {
		t.Fatalf("perspective parseValidatedFindings lost requestCtx metadata: %+v", perspectiveRepairMeta)
	}
}

type perspectiveContextCaptureLLM struct {
	onRepair func(LLMRequestMetadata)
}

func (p *perspectiveContextCaptureLLM) Name() string { return "persp-mock" }
func (p *perspectiveContextCaptureLLM) ChatStream(context.Context, []Message, func(string)) error {
	return nil
}
func (p *perspectiveContextCaptureLLM) Chat(ctx context.Context, messages []Message) (string, error) {
	if strings.Contains(messages[0].Content, "Repair the previous AICR finding JSON") {
		if p.onRepair != nil {
			p.onRepair(llmRequestMetadata(ctx))
		}
		return `[]`, nil
	}
	if strings.Contains(messages[len(messages)-1].Content, "视角）") {
		return `{"malformed_perspective_object": 1}`, nil
	}
	return `[]`, nil
}

func TestOpenAIAdapterDefaultSeedAndSpuriousToolCallsSuppression(t *testing.T) {
	isolateRouteCapabilitiesForTest(t)

	t.Run("default_seed_42_at_temp_0_and_cached_400_rejection", func(t *testing.T) {
		var seeds []interface{}
		rejectSeed := false
		calls := 0
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls++
			var body map[string]interface{}
			_ = json.NewDecoder(r.Body).Decode(&body)
			seeds = append(seeds, body["seed"])
			if rejectSeed {
				if _, hasSeed := body["seed"]; hasSeed {
					w.WriteHeader(http.StatusUnprocessableEntity)
					_, _ = w.Write([]byte(`{"error":{"message":"Extra inputs are not permitted: seed"}}`))
					return
				}
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"[]"},"finish_reason":"stop"}]}`))
		}))
		defer server.Close()

		a := &OpenAIAdapter{
			provider: "openai",
			baseURL:  server.URL,
			apiKey:   "test-key",
			model:    "seed-check-model",
			params:   llmParams{Temperature: 0, MaxTokens: 1024, TopP: 1},
			timeout:  2 * time.Second,
		}
		// 1. At temperature == 0 without explicit seed, sends seed=42.
		if _, err := a.Chat(context.Background(), []Message{{Role: "user", Content: "hi"}}); err != nil {
			t.Fatal(err)
		}
		if len(seeds) != 1 || seeds[0] != float64(42) {
			t.Fatalf("expected default seed=42 at temp=0, got: %v", seeds)
		}

		// 2. At temperature > 0 (e.g. sampling), does NOT inject default seed=42.
		seeds = nil
		if _, err := a.Chat(WithSamplingTemperature(context.Background(), 0.4), []Message{{Role: "user", Content: "hi"}}); err != nil {
			t.Fatal(err)
		}
		if len(seeds) != 1 || seeds[0] != nil {
			t.Fatalf("expected nil seed when temperature > 0, got: %v", seeds)
		}

		// 3. When seed is rejected with 400/422, sets seedUnsupported=true and subsequent calls waste 0 round-trips.
		rejectSeed = true
		seeds, calls = nil, 0
		if _, err := a.Chat(context.Background(), []Message{{Role: "user", Content: "hi"}}); err != nil {
			t.Fatal(err)
		}
		if calls != 2 || !a.seedUnsupported.Load() {
			t.Fatalf("expected 2 calls on initial rejection and seedUnsupported=true, got calls=%d unsupported=%v", calls, a.seedUnsupported.Load())
		}

		calls, seeds = 0, nil
		if _, err := a.Chat(context.Background(), []Message{{Role: "user", Content: "hi again"}}); err != nil {
			t.Fatal(err)
		}
		if calls != 1 || seeds[0] != nil {
			t.Fatalf("expected 1 direct call without seed after rejection remembered, got calls=%d seeds=%v", calls, seeds)
		}
	})

	t.Run("spurious_tool_calls_sets_flag_and_appends_no_tool_calls_instruction", func(t *testing.T) {
		priorDelays := llmTransientRetryDelays
		llmTransientRetryDelays = []time.Duration{0, 0}
		t.Cleanup(func() { llmTransientRetryDelays = priorDelays })

		calls := 0
		var systemPrompts []string
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls++
			var body struct {
				Messages []Message `json:"messages"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			sys := ""
			for _, m := range body.Messages {
				if m.Role == "system" {
					sys += m.Content
				}
			}
			systemPrompts = append(systemPrompts, sys)
			w.Header().Set("Content-Type", "application/json")
			if calls == 1 {
				_, _ = w.Write([]byte(`{"choices":[{"message":{"content":""},"finish_reason":"tool_calls"}]}`))
				return
			}
			_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"ok\":true}"},"finish_reason":"stop"}]}`))
		}))
		defer server.Close()

		a := &OpenAIAdapter{
			provider: "openai",
			baseURL:  server.URL,
			apiKey:   "test-key",
			model:    "hallucinating-tool-model",
			params:   llmParams{Temperature: 0, MaxTokens: 1024, TopP: 1},
			timeout:  2 * time.Second,
		}
		origMsgs := []Message{
			{Role: "system", Content: "Return JSON."},
			{Role: "user", Content: "Analyze code."},
		}
		got, err := ChatWithTransientRetry(context.Background(), a, origMsgs)
		if err != nil || got != `{"ok":true}` || calls != 2 {
			t.Fatalf("expected spurious tool_calls retry to succeed on 2nd attempt: got=%q err=%v calls=%d", got, err, calls)
		}
		if !a.spuriousToolCallsObserved.Load() {
			t.Fatal("expected a.spuriousToolCallsObserved to be true")
		}
		if strings.Contains(systemPrompts[0], noToolCallsSystemInstruction) {
			t.Fatalf("1st call unexpectedly had noToolCallsSystemInstruction: %q", systemPrompts[0])
		}
		if !strings.Contains(systemPrompts[1], noToolCallsSystemInstruction) {
			t.Fatalf("2nd call missing noToolCallsSystemInstruction: %q", systemPrompts[1])
		}
		if origMsgs[0].Content != "Return JSON." {
			t.Fatalf("caller's messages slice was mutated: %q", origMsgs[0].Content)
		}
	})
}

type deadLetter1203LLM struct {
	reply func(call int, messages []Message) string
	calls int
}

func (l *deadLetter1203LLM) Name() string { return "openai" }
func (l *deadLetter1203LLM) ChatStream(context.Context, []Message, func(string)) error {
	return nil
}
func (l *deadLetter1203LLM) Chat(_ context.Context, messages []Message) (string, error) {
	l.calls++
	return l.reply(l.calls, messages), nil
}

func TestDeadLetterBusinessChainExternalGuidanceAndSingleDimContractRepair(t *testing.T) {
	entryRef := RepositorySourceReference{
		Kind:     "business_chain_source",
		Symbol:   "adminUpdate",
		FilePath: "controllers/admin/update.js",
		Line:     10,
		EndLine:  12,
		Code:     "const doc = await Model.findOneAndUpdate({ _id: req.params.id }, req.body);\nreturn res.json(doc);\n}",
	}
	evID := sourceEvidenceID(entryRef)
	job := BusinessChainJob{
		ID:                "job-deadletter-1203",
		SourceFingerprint: "fp-1203",
		Entry:             FunctionSecuritySummary{ID: "adminUpdate", FilePath: entryRef.FilePath, Name: "update", Line: 10, EndLine: 12, Entry: true, EntryKind: "http_or_registered_entry"},
	}

	makeFiveDecidedWorking := func() businessChainDecision {
		var checks []BusinessChainCheck
		for _, dim := range businessChainDimensions[:5] { // leave transaction_boundary pending
			checks = append(checks, BusinessChainCheck{
				Dimension: dim,
				Status:    "no_issue_observed",
				Reason:    "已核验入口源码",
				Evidence:  []FindingChainNode{{EvidenceID: evID, EvidenceLine: 10, Role: "entry"}},
			})
		}
		return businessChainDecision{JobID: job.ID, Checks: checks}
	}

	t.Run("single_dim_contract_error_gets_one_bounded_repair_and_completes", func(t *testing.T) {
		var sawExternalGuidance bool
		var sawRepairError bool
		llm := &deadLetter1203LLM{reply: func(call int, messages []Message) string {
			userPayload := messages[len(messages)-1].Content
			if strings.Contains(userPayload, "DEAD-LETTER SINGLE-DIMENSION DRAIN") {
				sawExternalGuidance = true
			}
			if call == 1 {
				// Off-by-many line number (line 99 instead of 10) causes contract error on transaction_boundary!
				return fmt.Sprintf(`{"job_id":%q,"checks":[{"dimension":"transaction_boundary","status":"not_applicable","reason":"单文档原子更新","evidence":[{"evidence_id":%q,"evidence_line":99,"role":"operation"}]}],"findings":[],"evidence_requests":[]}`, job.ID, evID)
			}
			if strings.Contains(userPayload, `"repair_errors"`) && strings.Contains(userPayload, "transaction_boundary") && !strings.Contains(userPayload, "checks: missing object_ownership") {
				sawRepairError = true
			}
			return fmt.Sprintf(`{"job_id":%q,"checks":[{"dimension":"transaction_boundary","status":"not_applicable","reason":"单文档原子更新","evidence":[{"evidence_id":%q,"evidence_line":10,"role":"operation"}]}],"findings":[],"evidence_requests":[]}`, job.ID, evID)
		}}

		state := BusinessChainState{
			Policy:            BusinessChainPolicy,
			SourceFingerprint: job.SourceFingerprint,
			Round:             2,
			Packet:            BusinessChainPacket{References: []RepositorySourceReference{entryRef}},
			Working:           makeFiveDecidedWorking(),
			Result: BusinessChainResult{
				JobID:         job.ID,
				Status:        "incomplete",
				ProviderCalls: 4,
				Calls:         2,
				Gaps:          []string{"chain_output_truncated"},
			},
		}
		agent := &ScannerAgent{llm: llm}
		drained, _, improved := agent.drainDeadLetterBusinessChain(context.Background(), AgentInput{}, job, state)
		if !improved || drained.Status != "completed" || drained.CompletionBasis != "dead_letter_drain" {
			t.Fatalf("expected dead-letter 1-dim repair to complete chain: improved=%v drained=%+v", improved, drained)
		}
		if !sawExternalGuidance || !sawRepairError || llm.calls != 2 {
			t.Fatalf("expected external guidance + 1 clean single-dim repair (2 calls), sawGuidance=%v sawRepair=%v calls=%d", sawExternalGuidance, sawRepairError, llm.calls)
		}
	})

	t.Run("external_ownership_unknown_guided_to_supply_external_evidence", func(t *testing.T) {
		var working businessChainDecision
		working.JobID = job.ID
		for _, dim := range businessChainDimensions[1:] { // leave object_ownership pending
			working.Checks = append(working.Checks, BusinessChainCheck{
				Dimension: dim,
				Status:    "not_applicable",
				Reason:    "已核验入口源码",
				Evidence:  []FindingChainNode{{EvidenceID: evID, EvidenceLine: 10, Role: "entry"}},
			})
		}
		llm := &deadLetter1203LLM{reply: func(_ int, messages []Message) string {
			if !strings.Contains(messages[0].Content, "DEAD-LETTER SINGLE-DIMENSION DRAIN") {
				t.Errorf("system prompt missing DEAD-LETTER SINGLE-DIMENSION DRAIN guidance")
			}
			return fmt.Sprintf(`{"job_id":%q,"checks":[{"dimension":"object_ownership","status":"unknown","gap_scope":"external_or_deployment","missing_fact":"business_rule:multi_admin_record_isolation_policy","reason":"本地源码无跨管理员归属隔离字段，是否允许同后台管理员互改取决于外部业务归属策略","evidence":[{"evidence_id":%q,"evidence_line":10,"role":"entry_boundary"}]}],"findings":[],"evidence_requests":[]}`, job.ID, evID)
		}}
		state := BusinessChainState{
			Policy:            BusinessChainPolicy,
			SourceFingerprint: job.SourceFingerprint,
			Round:             2,
			Packet:            BusinessChainPacket{References: []RepositorySourceReference{entryRef}},
			Working:           working,
			Result: BusinessChainResult{
				JobID:         job.ID,
				Status:        "incomplete",
				ProviderCalls: 3,
				Calls:         2,
				Gaps:          []string{"chain_output_truncated"},
			},
		}
		drained, _, improved := (&ScannerAgent{llm: llm}).drainDeadLetterBusinessChain(context.Background(), AgentInput{}, job, state)
		if !improved || drained.NextAction != "supply_external_evidence" || drained.ExternalUnknownChecks != 1 {
			t.Fatalf("expected external_or_deployment convergence in dead-letter drain: improved=%v drained=%+v", improved, drained)
		}
	})
}

func TestBusinessChainDeduplicatesSuppliedCompleteFileRequests(t *testing.T) {
	completeFile := RepositorySourceReference{
		Kind:     "requested_source",
		FilePath: "controllers/coreControllers/adminAuth/index.js",
		Line:     1,
		EndLine:  4,
		Code:     "const isValidAuthToken = require('./isValidAuthToken');\nconst login = require('./login');\nconst logout = require('./logout');\nmodule.exports = { isValidAuthToken, login, logout };",
	}
	evID := sourceEvidenceID(completeFile)

	lookups := 0
	input := AgentInput{
		WorkerLimit: 1,
		BusinessChainJobs: []BusinessChainJob{{
			ID:    "chain-dedup-1203",
			Entry: FunctionSecuritySummary{ID: "entry", FilePath: completeFile.FilePath, Line: 1, EndLine: 4},
		}},
		PrepareBusinessChain: func(context.Context, BusinessChainJob, int) BusinessChainPacket {
			return BusinessChainPacket{References: []RepositorySourceReference{completeFile}}
		},
		ResolveFindingEvidence: func(_ context.Context, _ FindingInput, reqs []EvidenceRequest) EvidenceLookupResult {
			lookups++
			return EvidenceLookupResult{Complete: true, RequestedReferences: []RepositorySourceReference{completeFile}}
		},
	}

	adapter := &chainAuditFixture{respond: func(id string, _ BusinessChainPacket) string {
		var checks []BusinessChainCheck
		for _, d := range businessChainDimensions {
			checks = append(checks, BusinessChainCheck{
				Dimension: d,
				Status:    "no_issue_observed",
				Reason:    "完整文件已核验",
				Evidence:  []FindingChainNode{{EvidenceID: evID, EvidenceLine: 2, Role: "entry"}},
			})
		}
		// Model redundantly re-requests both whole file (no line range) and covered sub-range (1..3) of the already-supplied complete file!
		reqs := []EvidenceRequest{
			{Kind: "source", FilePath: "controllers/coreControllers/adminAuth/index.js"},
			{Kind: "source", FilePath: "adminAuth/index.js", Line: 1, EndLine: 3},
		}
		raw, _ := json.Marshal(map[string]interface{}{
			"job_id":            id,
			"checks":            checks,
			"findings":          []FindingInput{},
			"evidence_requests": reqs,
		})
		return string(raw)
	}}

	res := RunBusinessChainAudits(context.Background(), adapter, input)[0]
	if res.Status != "completed" || adapter.calls != 1 || lookups != 0 || len(res.LookupReviews) != 0 {
		t.Fatalf("redundant complete-file evidence_requests were not silently deduplicated: status=%s calls=%d lookups=%d reviews=%d", res.Status, adapter.calls, lookups, len(res.LookupReviews))
	}
}

type analyzerFallback1203LLM struct {
	mu                sync.Mutex
	calls             int
	seenNoThinking    []bool
	batchFirstID      string
	failFirstSingle   bool
	singleAttemptsRun int
}

func (l *analyzerFallback1203LLM) Name() string { return "analyzer-1203-mock" }
func (l *analyzerFallback1203LLM) ChatStream(context.Context, []Message, func(string)) error {
	return nil
}
func (l *analyzerFallback1203LLM) Chat(ctx context.Context, messages []Message) (string, error) {
	l.mu.Lock()
	l.calls++
	call := l.calls
	noThink := thinkingDisabledRequested(ctx)
	l.seenNoThinking = append(l.seenNoThinking, noThink)
	l.mu.Unlock()

	if call == 1 {
		// Batch of 2 returns only item 1, omitting item 2!
		return fmt.Sprintf(`[{"finding_id":%q,"verification_status":"rejected","verification_reason":"参数已做强类型转换","external_controllability":"proven","variable_connectivity":"proven","dangerous_call":"disproven","defense_effectiveness":"effective"}]`, l.batchFirstID), nil
	}
	l.mu.Lock()
	l.singleAttemptsRun++
	attempt := l.singleAttemptsRun
	l.mu.Unlock()
	if l.failFirstSingle && !noThink && attempt <= 2 {
		// Simulate first single-item verification + its repair failing to parse, forcing singleFindingAnalysisFailure (partial=true)!
		return "not valid json at all", nil
	}
	// Targeted thinking-disabled single-item fallback succeeds cleanly!
	return `{"verification_status":"confirmed","verification_reason":"外部输入直达命令执行无过滤","external_controllability":"proven","variable_connectivity":"proven","dangerous_call":"proven","defense_effectiveness":"absent","data_flow":"Source: req.Query(\"cmd\") (line 20) -> Sink: exec.Command(cmd) (line 20)","suggestion":"使用固定命令与参数白名单","confidence":0.9,"chain_nodes":[{"role":"source","name":"cmd","file_path":"src/second.go","line":20,"evidence":"exec.Command(req.Query(\"cmd\"))"},{"role":"sink","name":"exec.Command","file_path":"src/second.go","line":20,"evidence":"exec.Command(req.Query(\"cmd\"))"}]}`, nil
}

func TestAnalyzerTargetedFallbackEliminatesBatchRetryFailedForMissingItems(t *testing.T) {
	candidates := ensureFindingCandidateIDs([]FindingInput{
		{
			FilePath: "src/first.go", LineNumber: 10, Severity: "medium", Dimension: "security",
			Category: "SQL 注入", Title: "SQL 注入", Description: "疑似 SQL 拼接", CWE: "CWE-89",
			Status: "open", VerificationStatus: "needs_review",
		},
		{
			FilePath: "src/second.go", LineNumber: 20, Severity: "high", Dimension: "security",
			Category: "命令注入", Title: "命令注入", Description: "外部参数进入命令执行", CWE: "CWE-78",
			Status: "open", VerificationStatus: "needs_review",
		},
	})
	llm := &analyzerFallback1203LLM{
		batchFirstID:    candidates[0].CandidateID,
		failFirstSingle: true,
	}
	input := AgentInput{
		Files: []string{
			"File: src/first.go\nLine 10 | db.Query(\"select * from t where id = ?\", id)",
			"File: src/second.go\nLine 20 | exec.Command(req.Query(\"cmd\"))",
		},
		Context:  map[string]string{"output_language": "zh-CN"},
		Findings: candidates,
	}

	out, err := (&AnalyzerAgent{llm: llm}).Execute(context.Background(), input)
	if err != nil {
		t.Fatalf("AnalyzerAgent Execute failed: %v", err)
	}
	if len(out.Findings) != 2 || out.Findings[0].VerificationStatus != "rejected" || out.Findings[1].VerificationStatus != "confirmed" {
		t.Fatalf("unexpected verdicts after targeted missing-item fallback: %+v", out.Findings)
	}
	if gotFailed := metadataPositiveInt(out.Metadata["batch_retry_failed"]); gotFailed != 0 {
		t.Fatalf("expected batch_retry_failed == 0 after targeted fallback, got %d (meta=%+v)", gotFailed, out.Metadata)
	}
	if out.Metadata["batch_contract_missing"] != 1 || out.Metadata["batch_retry_recovered"] != 1 {
		t.Fatalf("unexpected batch recovery metadata: %+v", out.Metadata)
	}
}
