package ai

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"
)

// thinkingFirstFixture models the production failure: with thinking on, the
// reply spends the whole budget on reasoning and returns no content unless
// the budget reaches `need`. noThink is how a thinking-disabled request is
// treated: "answer", "partial" (answer begun, cut off below partialNeed),
// "ignore" (still thinks) or "reject" (400).
type thinkingFirstFixture struct {
	need        int
	noThink     string
	partialNeed int
	timeout     time.Duration
	calls       []ceilingCall
}

func (f *thinkingFirstFixture) Name() string                  { return SECLLMProvider }
func (f *thinkingFirstFixture) RequestTimeout() time.Duration { return f.timeout }
func (f *thinkingFirstFixture) ChatStream(context.Context, []Message, func(string)) error {
	return nil
}
func (f *thinkingFirstFixture) Chat(ctx context.Context, _ []Message) (string, error) {
	call := ceilingCall{output: requestCompletionTokens(ctx, 8192), noThinking: thinkingDisabledRequested(ctx)}
	f.calls = append(f.calls, call)
	if call.noThinking {
		switch f.noThink {
		case "json":
			return `{"checks":[]}`, nil
		case "answer":
			return "direct answer", nil
		case "partial":
			if call.output >= f.partialNeed {
				return "direct complete", nil
			}
			markCompletionTruncated(ctx)
			return `{"verification_status":`, nil
		case "reject":
			return "", errors.New("LLM error 400: unexpected chat_template_kwargs")
		}
	}
	if f.need > 0 && call.output >= f.need {
		return "complete", nil
	}
	markCompletionReasoning(ctx, 4096)
	return "", errEmptyCompletionTruncated
}

func TestReuseThinkingSwitchOnlyForUnitThatRecoveredJSON(t *testing.T) {
	isolateCompletionRouteLimits(t)
	f := &thinkingFirstFixture{noThink: "json"}
	adapter := thinkingFirstAdapter(f)
	run := func(unit int) {
		t.Helper()
		if _, err, truncated := chatWithTransientRetryObserved(stageBudgetContext(t.Name(), "analyzer", unit), adapter, nil); err != nil || truncated {
			t.Fatalf("unit %d: err=%v truncated=%t", unit, err, truncated)
		}
	}
	run(1)
	run(1)
	run(2)
	want := []ceilingCall{
		{output: 8192}, {output: 16384}, {output: 32768}, {output: 32768, noThinking: true},
		{output: 32768, noThinking: true},
		{output: 8192}, {output: 16384}, {output: 32768}, {output: 32768, noThinking: true},
	}
	if !reflect.DeepEqual(f.calls, want) {
		t.Fatalf("unexpected unit budgets: %+v", f.calls)
	}

	// Even if directJSON was remembered for a scope, sub-standard budgets must not
	// bypass escalating to 32K thinking.
	subStandardScope := completionRecoveryScope(stageBudgetContext(t.Name()+"-guard", "analyzer", 1), adapter, AdapterPromptBudget(adapter))
	updateCompletionRecovery(subStandardScope, func(s *completionRecoveryState) {
		s.directJSON = true
		s.highest = 16384
	})
	f2 := &thinkingFirstFixture{noThink: "json", need: 32768}
	if got, err, truncated := chatWithTransientRetryObserved(stageBudgetContext(t.Name()+"-guard", "analyzer", 1), thinkingFirstAdapter(f2), nil); got != "complete" || err != nil || truncated {
		t.Fatalf("sub-standard directJSON guard failed: %q %v %t", got, err, truncated)
	}
	wantGuard := []ceilingCall{{output: 16384}, {output: 32768}}
	if !reflect.DeepEqual(f2.calls, wantGuard) {
		t.Fatalf("sub-standard budget bypassed 32K thinking via directJSON: %+v", f2.calls)
	}
}

func thinkingFirstAdapter(f *thinkingFirstFixture) LLMAdapter {
	return &budgetedAdapter{base: f, budget: NewPromptBudget(250000, 8192)}
}

func TestReasoningExhaustionEscalatesToStandardBeforeDisablingThinking(t *testing.T) {
	for _, stage := range []string{"analyzer", "confirmer", "business_chain_audit", "scanner"} {
		t.Run(stage+"/fallback_after_32k", func(t *testing.T) {
			isolateCompletionRouteLimits(t)
			f := &thinkingFirstFixture{noThink: "answer"}
			got, err, truncated := chatWithTransientRetryObserved(stageBudgetContext(t.Name(), stage, 1), thinkingFirstAdapter(f), nil)
			want := []ceilingCall{{output: 8192}, {output: 16384}, {output: 32768}, {output: 32768, noThinking: true}}
			if got != "direct answer" || err != nil || truncated || !reflect.DeepEqual(f.calls, want) {
				t.Fatalf("expected thinking escalation to 32768 before noThinking: %q %v %t %+v", got, err, truncated, f.calls)
			}
		})
		t.Run(stage+"/succeeds_with_thinking_at_32k", func(t *testing.T) {
			isolateCompletionRouteLimits(t)
			f := &thinkingFirstFixture{need: 32768, noThink: "answer"}
			got, err, truncated := chatWithTransientRetryObserved(stageBudgetContext(t.Name(), stage, 2), thinkingFirstAdapter(f), nil)
			want := []ceilingCall{{output: 8192}, {output: 16384}, {output: 32768}}
			if got != "complete" || err != nil || truncated || !reflect.DeepEqual(f.calls, want) {
				t.Fatalf("expected 32K thinking completion without disabling thinking: %q %v %t %+v", got, err, truncated, f.calls)
			}
		})
	}
}

func TestThinkingDisabledAnswerCutOffThenEscalates(t *testing.T) {
	isolateCompletionRouteLimits(t)
	f := &thinkingFirstFixture{timeout: 900 * time.Second, noThink: "partial", partialNeed: 49152}
	got, err, truncated := chatWithTransientRetryObserved(stageBudgetContext(t.Name(), "analyzer", 1), thinkingFirstAdapter(f), nil)
	want := []ceilingCall{{output: 8192}, {output: 16384}, {output: 32768}, {output: 32768, noThinking: true}, {output: 49152, noThinking: true}}
	if got != "direct complete" || err != nil || truncated || !reflect.DeepEqual(f.calls, want) {
		t.Fatalf("a started thinking-disabled answer was not given more room: %q %v %t %+v", got, err, truncated, f.calls)
	}
}

func TestRouteWithoutThinkingSwitchResumesBudgetEscalation(t *testing.T) {
	for _, mode := range []string{"ignore", "reject"} {
		t.Run(mode, func(t *testing.T) {
			isolateCompletionRouteLimits(t)
			f := &thinkingFirstFixture{timeout: 900 * time.Second, noThink: mode, need: 49152}
			ctx1 := WithLLMRequestMetadata(WithLLMTaskID(context.Background(), t.Name()), LLMRequestMetadata{Stage: "confirmer", UnitID: "u1", InputCount: 1})
			got, err, truncated := chatWithTransientRetryObserved(ctx1, thinkingFirstAdapter(f), nil)
			want := []ceilingCall{{output: 8192}, {output: 16384}, {output: 32768}, {output: 32768, noThinking: true}, {output: 49152}}
			if got != "complete" || err != nil || truncated || !reflect.DeepEqual(f.calls, want) {
				t.Fatalf("a route that cannot disable thinking lost ceiling recovery: %q %v %t %+v", got, err, truncated, f.calls)
			}
			// The route is remembered; the next unit skips noThinking.
			f.calls = nil
			ctx2 := WithLLMRequestMetadata(WithLLMTaskID(context.Background(), t.Name()), LLMRequestMetadata{Stage: "confirmer", UnitID: "u2", InputCount: 1})
			_, _, _ = chatWithTransientRetryObserved(ctx2, thinkingFirstAdapter(f), nil)
			if want := []ceilingCall{{output: 8192}, {output: 16384}, {output: 32768}, {output: 49152}}; !reflect.DeepEqual(f.calls, want) {
				t.Fatalf("a route without the switch was asked again: %+v", f.calls)
			}
		})
	}
}

func TestOtherStagesKeepEscalatingOnReasoningExhaustion(t *testing.T) {
	isolateCompletionRouteLimits(t)
	f := &thinkingFirstFixture{noThink: "answer", need: 16384}
	got, err, truncated := chatWithTransientRetryObserved(stageBudgetContext(t.Name(), "remediation", 1), thinkingFirstAdapter(f), nil)
	want := []ceilingCall{{output: 8192}, {output: 16384}}
	if got != "complete" || err != nil || truncated || !reflect.DeepEqual(f.calls, want) {
		t.Fatalf("non-structured stage changed recovery: %q %v %t %+v", got, err, truncated, f.calls)
	}
}

func TestReasoningExhaustionBelowStandardRaisesStageStartUpTo32K(t *testing.T) {
	isolateCompletionRouteLimits(t)
	f := &thinkingFirstFixture{noThink: "answer"}
	for unit := 0; unit < 2*completionStageMinSamples; unit++ {
		_, _, _ = chatWithTransientRetryObserved(stageBudgetContext(t.Name(), "analyzer", unit), thinkingFirstAdapter(f), nil)
	}
	f.calls = nil
	_, _, _ = chatWithTransientRetryObserved(stageBudgetContext(t.Name(), "analyzer", 999), thinkingFirstAdapter(f), nil)
	want := []ceilingCall{{output: 32768}, {output: 32768, noThinking: true}}
	if !reflect.DeepEqual(f.calls, want) {
		t.Fatalf("sub-32K reasoning exhaustion did not raise stage start to 32768: %+v", f.calls)
	}
}

func TestVerificationInitialOutputCoversBusinessChainAndLowerThreshold(t *testing.T) {
	a := &thinkingFirstFixture{}
	medium := []Message{{Role: "user", Content: strings.Repeat("source ", 2500)}}
	if EstimateMessageTokens(medium) < 2048 || EstimateMessageTokens(medium) >= 20000 {
		t.Fatalf("unexpected fixture token size: %d", EstimateMessageTokens(medium))
	}
	small := []Message{{Role: "user", Content: "short prompt"}}

	t.Setenv("AICR_VERIFICATION_INITIAL_OUTPUT_TOKENS", "")
	if got := verificationInitialOutput(stageBudgetContext(t.Name(), "business_chain_audit", 1), a, medium, 8192, 32768); got != 8192 {
		t.Fatalf("unset env changed output: %d", got)
	}

	t.Setenv("AICR_VERIFICATION_INITIAL_OUTPUT_TOKENS", "32768")
	for _, stage := range []string{"analyzer", "confirmer", "business_chain_audit", "remediation", "scanner"} {
		if got := verificationInitialOutput(stageBudgetContext(t.Name(), stage, 1), a, medium, 8192, 32768); got != 32768 {
			t.Fatalf("stage %s did not receive initial 32768: %d", stage, got)
		}
		if got := verificationInitialOutput(stageBudgetContext(t.Name(), stage, 2), a, small, 8192, 32768); got != 8192 {
			t.Fatalf("stage %s small prompt below threshold changed output: %d", stage, got)
		}
	}
	subScannerThreshold := []Message{{Role: "user", Content: strings.Repeat("word ", 1200)}}
	if got := verificationInitialOutput(stageBudgetContext(t.Name(), "scanner", 3), a, subScannerThreshold, 8192, 32768); got != 8192 {
		t.Fatalf("single-file scanner below 6144 tokens changed output: %d", got)
	}
	for _, unrelated := range []string{"reporter", "recon"} {
		if got := verificationInitialOutput(stageBudgetContext(t.Name(), unrelated, 1), a, medium, 8192, 32768); got != 8192 {
			t.Fatalf("unrelated stage %s changed output: %d", unrelated, got)
		}
	}
}

func reasoningBudgetServer(t *testing.T, reject bool, bodies *[]map[string]interface{}) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		*bodies = append(*bodies, body)
		if _, ok := body["thinking_budget"]; ok && reject {
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprint(w, `{"error":{"message":"unknown field thinking_budget"}}`)
			return
		}
		fmt.Fprint(w, `{"choices":[{"message":{"content":"{}"},"finish_reason":"stop"}]}`)
	}))
	t.Cleanup(server.Close)
	return server
}

func TestReasoningBudgetFieldIsOptInForStructuredStages(t *testing.T) {
	var bodies []map[string]interface{}
	server := reasoningBudgetServer(t, false, &bodies)
	adapter := func() *OpenAIAdapter {
		return &OpenAIAdapter{provider: SECLLMProvider, baseURL: server.URL, apiKey: secFixtureKey, model: "agent", params: llmParams{MaxTokens: 16384}, timeout: time.Second}
	}
	analyzer := WithLLMRequestMetadata(context.Background(), LLMRequestMetadata{Stage: "analyzer"})

	if _, err := adapter().Chat(analyzer, nil); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AICR_LLM_REASONING_BUDGET_FIELD", "thinking_budget")
	if _, err := adapter().Chat(analyzer, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := adapter().Chat(context.WithValue(analyzer, completionTokensContextKey{}, 32768), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := adapter().Chat(WithLLMRequestMetadata(context.Background(), LLMRequestMetadata{Stage: "remediation"}), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := adapter().Chat(withThinkingDisabled(analyzer), nil); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AICR_LLM_REASONING_BUDGET_PERCENT", "50")
	if _, err := adapter().Chat(analyzer, nil); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AICR_LLM_REASONING_BUDGET_FIELD", "max_tokens") // owned field: ignored
	if _, err := adapter().Chat(analyzer, nil); err != nil {
		t.Fatal(err)
	}
	var got []interface{}
	for _, body := range bodies {
		got = append(got, body["thinking_budget"])
	}
	want := []interface{}{nil, float64(10649), float64(21299), nil, nil, float64(8192), nil}
	if !reflect.DeepEqual(got, want) || bodies[6]["max_tokens"] != float64(16384) {
		t.Fatalf("reasoning budget field = %v, want %v", got, want)
	}
}

func TestRejectedReasoningBudgetFieldIsDroppedForTheRoute(t *testing.T) {
	t.Setenv("AICR_LLM_REASONING_BUDGET_FIELD", "thinking_budget")
	var bodies []map[string]interface{}
	server := reasoningBudgetServer(t, true, &bodies)
	a := &OpenAIAdapter{provider: SECLLMProvider, baseURL: server.URL, apiKey: secFixtureKey, model: "agent", params: llmParams{MaxTokens: 16384}, timeout: time.Second}
	ctx := WithLLMRequestMetadata(context.Background(), LLMRequestMetadata{Stage: "confirmer"})
	for i := 0; i < 2; i++ {
		if got, err := a.Chat(ctx, nil); err != nil || got != "{}" {
			t.Fatalf("rejected optional field failed the request: %q %v", got, err)
		}
	}
	if len(bodies) != 3 || bodies[0]["thinking_budget"] == nil || bodies[1]["thinking_budget"] != nil || bodies[2]["thinking_budget"] != nil {
		t.Fatalf("rejected field was resent: %v", bodies)
	}
}

func TestSSEReadInterruptionsAreTransientUnlessCanceled(t *testing.T) {
	for _, err := range []error{
		fmt.Errorf("LLM SSE 读取中断: %w", io.ErrUnexpectedEOF),
		fmt.Errorf("LLM SSE 读取中断: read tcp 10.0.0.1:5000->10.0.0.2:80: read: connection timed out"),
		fmt.Errorf("LLM SSE 读取中断: read tcp 10.0.0.1:5000->10.0.0.2:80: read: connection reset by peer"),
		fmt.Errorf("LLM SSE 读取中断: read tcp 10.0.0.1:5000->10.0.0.2:80: i/o timeout"),
		fmt.Errorf("LLM SSE 读取中断: %w", errLLMStreamIdle),
		fmt.Errorf("LLM SSE 未收到完整结束标记: %w", io.ErrUnexpectedEOF),
	} {
		if !isTransientLLMError(err) {
			t.Errorf("SSE interruption not retryable: %v", err)
		}
	}
	for _, err := range []error{
		fmt.Errorf("LLM SSE 读取中断: %w", context.Canceled),
		fmt.Errorf("LLM SSE 读取中断: %w", context.DeadlineExceeded),
		errEmptyCompletionTruncated,
	} {
		if isTransientLLMError(err) {
			t.Errorf("non-transport failure retried: %v", err)
		}
	}
}

func TestIdleTimeoutBodyAbortsAStalledRead(t *testing.T) {
	reader, writer := io.Pipe()
	body := newIdleTimeoutBody(reader)
	body.arm(50 * time.Millisecond)
	go func() { _, _ = writer.Write([]byte("data: {}\n\n")) }()
	buf := make([]byte, 64)
	if n, err := body.Read(buf); n == 0 || err != nil {
		t.Fatalf("first event lost: %d %v", n, err)
	}
	started := time.Now()
	if _, err := body.Read(buf); !errors.Is(err, errLLMStreamIdle) || time.Since(started) > 2*time.Second {
		t.Fatalf("stalled stream was not aborted: %v after %s", err, time.Since(started))
	}
	_ = body.Close()
}

func TestIdleTimeoutBodyUnarmedNeverFires(t *testing.T) {
	body := newIdleTimeoutBody(io.NopCloser(strings.NewReader("{}")))
	body.arm(0)
	time.Sleep(20 * time.Millisecond)
	if data, err := io.ReadAll(body); err != nil || string(data) != "{}" {
		t.Fatalf("disabled watchdog changed the body: %q %v", data, err)
	}
}

func TestSSEIdleTimeoutSetting(t *testing.T) {
	for raw, want := range map[string]time.Duration{"": 120 * time.Second, "0": 0, "45": 45 * time.Second, "bad": 120 * time.Second, "-1": 120 * time.Second} {
		t.Setenv("AICR_LLM_SSE_IDLE_TIMEOUT_SECONDS", raw)
		if got := llmSSEIdleTimeout(); got != want {
			t.Errorf("%q: got %s want %s", raw, got, want)
		}
	}
}

// A gateway that stops sending mid-stream is abandoned after the idle limit
// and the request is resent through the ordinary transient retry.
func TestStalledSSEStreamIsRetried(t *testing.T) {
	t.Setenv("AICR_LLM_SSE_IDLE_TIMEOUT_SECONDS", "1")
	prior := llmTransientRetryDelays
	llmTransientRetryDelays = []time.Duration{0}
	t.Cleanup(func() { llmTransientRetryDelays = prior })
	release := make(chan struct{})
	defer close(release)
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("Content-Type", "text/event-stream")
		if calls == 1 {
			fmt.Fprint(w, "data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"thinking\"}}]}\n\n")
			w.(http.Flusher).Flush()
			select { // hang like the production gateway
			case <-release:
			case <-r.Context().Done():
			}
			return
		}
		fmt.Fprint(w, "data: {\"choices\":[{\"delta\":{\"content\":\"{}\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n")
	}))
	defer server.Close()
	a := &OpenAIAdapter{provider: SECLLMProvider, baseURL: server.URL, apiKey: secFixtureKey, model: "agent", params: llmParams{MaxTokens: 1024}, streamResponses: true, timeout: 30 * time.Second}
	started := time.Now()
	got, err := ChatWithTransientRetry(context.Background(), a, nil)
	if err != nil || got != "{}" || calls != 2 || time.Since(started) > 10*time.Second {
		t.Fatalf("stalled stream was not retried: %q %v calls=%d after %s", got, err, calls, time.Since(started))
	}
}

func TestLLMClientsUseKeepaliveTransport(t *testing.T) {
	client := newLLMHTTPClient(time.Minute)
	if client.Transport != llmHTTPTransport || client.Timeout != time.Minute || llmHTTPTransport.DialContext == nil {
		t.Fatal("LLM client does not use the dedicated keepalive transport")
	}
	if http.DefaultTransport == http.RoundTripper(llmHTTPTransport) {
		t.Fatal("process-wide transport was replaced")
	}
}
