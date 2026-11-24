package ai

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"
)

type streamingThinkingTimeoutFixture struct {
	timeout        time.Duration
	reasoningChars int
	timeoutErr     error
	noThinkReply   string
	calls          []ceilingCall
}

func (f *streamingThinkingTimeoutFixture) Name() string                  { return SECLLMProvider }
func (f *streamingThinkingTimeoutFixture) RequestTimeout() time.Duration { return f.timeout }
func (f *streamingThinkingTimeoutFixture) ChatStream(context.Context, []Message, func(string)) error {
	return nil
}
func (f *streamingThinkingTimeoutFixture) Chat(ctx context.Context, _ []Message) (string, error) {
	call := ceilingCall{
		output:     requestCompletionTokens(ctx, 8192),
		sampled:    requestTemperature(ctx, 0) > 0,
		noThinking: thinkingDisabledRequested(ctx),
	}
	f.calls = append(f.calls, call)
	if call.noThinking {
		return f.noThinkReply, nil
	}
	if f.reasoningChars > 0 {
		markCompletionReasoning(ctx, f.reasoningChars)
	}
	if f.timeoutErr != nil {
		return "", f.timeoutErr
	}
	return "", fmt.Errorf("LLM SSE 读取中断: %w", context.DeadlineExceeded)
}

func TestStreamingThinkingTimeoutAt32KTriggersEnableThinkingFalseFallback(t *testing.T) {
	t.Setenv("AICR_VERIFICATION_INITIAL_OUTPUT_TOKENS", "32768")
	medium := []Message{{Role: "user", Content: strings.Repeat("source_line ", 2500)}}

	for _, stage := range []string{"analyzer", "confirmer", "business_chain_audit"} {
		t.Run(stage, func(t *testing.T) {
			isolateCompletionRouteLimits(t)
			f := &streamingThinkingTimeoutFixture{
				timeout:        1200 * time.Second,
				reasoningChars: 18000,
				noThinkReply:   `{"verification_status":"confirmed","verification_reason":"direct answer"}`,
			}
			adapter := &budgetedAdapter{base: f, budget: NewPromptBudget(250000, 16384)}
			unitCtx := stageBudgetContext(t.Name(), stage, 1)

			got, err, truncated := chatWithTransientRetryObserved(unitCtx, adapter, medium)
			wantCalls := []ceilingCall{
				{output: 32768, noThinking: false},
				{output: 32768, noThinking: true},
			}
			if err != nil || truncated || got != f.noThinkReply || !reflect.DeepEqual(f.calls, wantCalls) {
				t.Fatalf("32K streaming thinking timeout did not trigger enable_thinking:false fallback: got=%q err=%v truncated=%t calls=%+v", got, err, truncated, f.calls)
			}

			// The recovered unit remembers directJSON for its next call at 32K.
			f.calls = nil
			got2, err2, truncated2 := chatWithTransientRetryObserved(unitCtx, adapter, medium)
			if err2 != nil || truncated2 || got2 != f.noThinkReply || !reflect.DeepEqual(f.calls, []ceilingCall{{output: 32768, noThinking: true}}) {
				t.Fatalf("unit did not reuse directJSON after 32K timeout recovery: got=%q err=%v truncated=%t calls=%+v", got2, err2, truncated2, f.calls)
			}

			// A 32K thinking timeout must NOT disable >32K ceiling on the route.
			route := completionRecoveryAdapterIdentity(unitCtx, adapter)
			if routeLimitMarked(completionRouteLimits.beyondStandardUnavailable, route) {
				t.Fatalf("32K streaming thinking timeout unexpectedly marked beyondStandardUnavailable")
			}
		})
	}
}

func TestZeroReasoningOrHeaderTimeoutAt32KDoesNotTriggerThinkingFallback(t *testing.T) {
	t.Setenv("AICR_VERIFICATION_INITIAL_OUTPUT_TOKENS", "32768")
	medium := []Message{{Role: "user", Content: strings.Repeat("source_line ", 2500)}}
	priorDelays := llmTransientRetryDelays
	llmTransientRetryDelays = nil
	t.Cleanup(func() { llmTransientRetryDelays = priorDelays })

	cases := []struct {
		name           string
		reasoningChars int
		timeoutErr     error
	}{
		{
			name:           "zero_reasoning_deadline_exceeded",
			reasoningChars: 0,
			timeoutErr:     context.DeadlineExceeded,
		},
		{
			name:           "awaiting_headers_timeout",
			reasoningChars: 1024,
			timeoutErr:     errors.New("LLM request failed: Client.Timeout exceeded while awaiting headers"),
		},
		{
			name:           "sse_idle_timeout",
			reasoningChars: 1024,
			timeoutErr:     fmt.Errorf("LLM SSE 读取中断: %w", errLLMStreamIdle),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			isolateCompletionRouteLimits(t)
			f := &streamingThinkingTimeoutFixture{
				timeout:        1200 * time.Second,
				reasoningChars: tc.reasoningChars,
				timeoutErr:     tc.timeoutErr,
				noThinkReply:   `{"verification_status":"confirmed"}`,
			}
			adapter := &budgetedAdapter{base: f, budget: NewPromptBudget(250000, 16384)}
			_, err, _ := chatWithTransientRetryObserved(stageBudgetContext(t.Name(), "analyzer", 1), adapter, medium)
			if err == nil {
				t.Fatalf("%s: expected timeout error to propagate, got nil", tc.name)
			}
			if len(f.calls) != 1 || f.calls[0].noThinking {
				t.Fatalf("%s: unexpectedly triggered thinking-disabled fallback: calls=%+v", tc.name, f.calls)
			}
		})
	}

	t.Run("non_structured_remediation_or_unusable_switch_preserves_timeout_error", func(t *testing.T) {
		isolateCompletionRouteLimits(t)
		f := &streamingThinkingTimeoutFixture{
			timeout:        1200 * time.Second,
			reasoningChars: 2048,
			noThinkReply:   `ok`,
		}
		adapter := &budgetedAdapter{base: f, budget: NewPromptBudget(250000, 32768)}
		_, err, _ := chatWithTransientRetryObserved(stageBudgetContext(t.Name(), "remediation", 1), adapter, medium)
		if !errors.Is(err, context.DeadlineExceeded) || len(f.calls) != 1 || f.calls[0].noThinking {
			t.Fatalf("remediation at 32K should propagate timeout error without disabling thinking: err=%v calls=%+v", err, f.calls)
		}

		// When route already marked thinkingSwitchUnusable, 32K timeout should
		// also propagate the real provider timeout error instead of masking it.
		ctx := stageBudgetContext(t.Name(), "analyzer", 2)
		route := completionRecoveryAdapterIdentity(ctx, adapter)
		markRouteLimit(completionRouteLimits.thinkingSwitchUnusable, route)
		f.calls = nil
		_, err, _ = chatWithTransientRetryObserved(ctx, adapter, medium)
		if !errors.Is(err, context.DeadlineExceeded) || len(f.calls) != 1 || f.calls[0].noThinking {
			t.Fatalf("unusable thinking switch at 32K should propagate timeout error: err=%v calls=%+v", err, f.calls)
		}
	})
}

func TestStreamingThinkingTimeoutAt32KEndToEndSSEPreservesLimiterAndRecovers(t *testing.T) {
	isolateCompletionRouteLimits(t)
	t.Setenv("AICR_VERIFICATION_INITIAL_OUTPUT_TOKENS", "32768")

	var bodies []map[string]interface{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
			return
		}
		bodies = append(bodies, body)
		w.Header().Set("Content-Type", "text/event-stream")
		flusher, _ := w.(http.Flusher)

		if _, disabled := body["chat_template_kwargs"]; disabled {
			_, _ = fmt.Fprint(w, "data: {\"choices\":[{\"delta\":{\"content\":\"{\\\"verification_status\\\":\\\"rejected\\\",\\\"verification_reason\\\":\\\"direct_json_ok\\\"}\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n")
			if flusher != nil {
				flusher.Flush()
			}
			return
		}

		// Stream substantial reasoning_content steadily until the single-request
		// context timeout fires (without triggering SSE idle stall).
		chunk := strings.Repeat("thinking_token ", 40)
		for i := 0; i < 20; i++ {
			select {
			case <-r.Context().Done():
				return
			default:
			}
			_, _ = fmt.Fprintf(w, "data: {\"choices\":[{\"delta\":{\"reasoning_content\":%q}}]}\n\n", chunk)
			if flusher != nil {
				flusher.Flush()
			}
			time.Sleep(15 * time.Millisecond)
		}
	}))
	defer server.Close()

	limiter := &sharedLLMLimiter{
		activeByTask:   map[string]int{},
		globalLimit:    12,
		effectiveLimit: 12,
		perTaskLimit:   12,
		perTaskBurst:   12,
	}
	base := &OpenAIAdapter{
		provider:        SECLLMProvider,
		baseURL:         server.URL,
		apiKey:          secFixtureKey,
		model:           SECLLMDefaultModel,
		params:          llmParams{MaxTokens: 16384, TopP: 1},
		streamResponses: true,
		timeout:         120 * time.Millisecond,
	}
	limited := &concurrencyLimitedAdapter{
		base:           base,
		limiter:        limiter,
		requestTimeout: 120 * time.Millisecond,
		queueTimeout:   2 * time.Second,
	}
	adapter := &budgetedAdapter{base: limited, budget: NewPromptBudget(250000, 16384)}

	medium := []Message{{Role: "user", Content: strings.Repeat("source_line ", 2500)}}
	got, err, truncated := chatWithTransientRetryObserved(stageBudgetContext(t.Name(), "confirmer", 1), adapter, medium)
	if err != nil || truncated || !strings.Contains(got, "direct_json_ok") {
		t.Fatalf("end-to-end 32K SSE thinking timeout recovery failed: got=%q err=%v truncated=%t", got, err, truncated)
	}
	if len(bodies) != 2 {
		t.Fatalf("expected exactly 2 HTTP calls (32K thinking timeout + enable_thinking:false), got %d", len(bodies))
	}
	if bodies[0]["max_tokens"] != float64(32768) || bodies[0]["chat_template_kwargs"] != nil {
		t.Fatalf("unexpected 1st request payload: %+v", bodies[0])
	}
	wantKwargs := map[string]interface{}{"enable_thinking": false, "thinking": false}
	if bodies[1]["max_tokens"] != float64(32768) || !reflect.DeepEqual(bodies[1]["chat_template_kwargs"], wantKwargs) {
		t.Fatalf("unexpected 2nd request payload: %+v", bodies[1])
	}

	limiter.mu.Lock()
	gotEffective := limiter.effectiveLimit
	limiter.mu.Unlock()
	if gotEffective != 12 {
		t.Fatalf("healthy long-stream 32K timeout halved shared limiter effectiveLimit to %d, want 12", gotEffective)
	}
}
