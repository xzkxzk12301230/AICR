package ai

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
)

func TestRepeatedHTTPResetsUseOutageBackoffWithinOriginalAttemptLimit(t *testing.T) {
	err := fmt.Errorf("LLM request failed: %w", &url.Error{Op: "Post", URL: "https://fixture.invalid", Err: syscall.ECONNRESET})
	if !isTransientLLMError(err) || httpPeerReset(errors.New("unrelated reset text")) || httpPeerReset(syscall.ECONNRESET) {
		t.Fatal("HTTP and non-HTTP errors were not distinguished")
	}
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		base := &budgetTestLLM{err: err}
		_, got := ChatWithTransientRetry(ctx, base, nil)
		if !errors.Is(got, context.DeadlineExceeded) || base.calls != 2 {
			t.Fatalf("second reset exhausted quick retries or ignored cancellation: calls=%d err=%v", base.calls, got)
		}
	})
}

func TestGateway403And500OverrideAuthorizationBody(t *testing.T) {
	for _, text := range []string{"LLM error 403: forbidden", "LLM error 500: authorization failed", "Claude error 403: denied", "HTTP 500: unavailable", "MiniMax API 错误 403: forbidden"} {
		err := errors.New(text)
		if !IsRetryableGatewayError(err) || !isTransientLLMError(err) || IsFatalLLMProviderError(err) || !limiterPressureError(err) {
			t.Fatalf("gateway error classified as permanent: %s", text)
		}
	}
	for _, text := range []string{"LLM error 401: upstream returned LLM error 403", "LLM error 4030: invalid", "permission denied", "candidate on line 500"} {
		if IsRetryableGatewayError(errors.New(text)) {
			t.Fatalf("unrelated error treated as gateway failure: %s", text)
		}
	}
}

func TestGatewayRetryDefaultsAndExhaustion(t *testing.T) {
	if fmt.Sprint(llmGatewayRetryDelays) != "[30s 1m0s 2m0s]" {
		t.Fatal(llmGatewayRetryDelays)
	}
	old := llmGatewayRetryDelays
	llmGatewayRetryDelays = []time.Duration{0, 0, 0}
	defer func() { llmGatewayRetryDelays = old }()
	for _, code := range []int{403, 500} {
		base := &budgetTestLLM{err: fmt.Errorf("LLM error %d: authorization failed", code)}
		tracked := NewFatalLLMTrackingAdapter(base)
		_, err := ChatWithTransientRetry(context.Background(), tracked, nil)
		if err == nil || base.calls != 4 || tracked.FatalError() != nil {
			t.Fatalf("retry cap/circuit: calls=%d err=%v fatal=%v", base.calls, err, tracked.FatalError())
		}
	}
}

func TestSECGatewayRetryRecoversJSONAndStreaming(t *testing.T) {
	old := llmGatewayRetryDelays
	llmGatewayRetryDelays = []time.Duration{0, 0, 0}
	defer func() { llmGatewayRetryDelays = old }()
	for _, stream := range []bool{false, true} {
		calls := 0
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls++
			if calls == 1 {
				http.Error(w, "forbidden", 403)
				return
			}
			if calls == 2 {
				http.Error(w, "upstream authorization failed", 500)
				return
			}
			if stream {
				w.Header().Set("Content-Type", "text/event-stream")
				fmt.Fprint(w, "data: {\"choices\":[{\"delta\":{\"content\":\"ok\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n")
			} else {
				fmt.Fprint(w, `{"choices":[{"message":{"content":"ok"},"finish_reason":"stop"}]}`)
			}
		}))
		base := &OpenAIAdapter{provider: SECLLMProvider, baseURL: server.URL, apiKey: secFixtureKey, model: SECLLMDefaultModel, params: llmParams{MaxTokens: 8192, TopP: 1}, timeout: time.Second, streamResponses: stream}
		tracked := NewFatalLLMTrackingAdapter(base)
		response, err := ChatWithTransientRetry(context.Background(), tracked, []Message{{Role: "user", Content: "fixture"}})
		server.Close()
		if err != nil || response != "ok" || calls != 3 || tracked.FatalError() != nil {
			t.Fatalf("stream=%v calls=%d response=%q err=%v", stream, calls, response, err)
		}
	}
}

func TestGatewayBackoffCanBeCancelled(t *testing.T) {
	base := &budgetTestLLM{err: errors.New("LLM error 403: forbidden")}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := ChatWithTransientRetry(ctx, base, nil)
	if !errors.Is(err, context.DeadlineExceeded) || base.calls != 1 || time.Since(start) > time.Second {
		t.Fatalf("backoff ignored cancellation: calls=%d err=%v", base.calls, err)
	}
}

type queuedResetAdapter struct {
	queueWait   time.Duration
	httpElapsed time.Duration
	err         error
	calls       *int
}

func (a *queuedResetAdapter) Name() string { return SECLLMProvider }
func (a *queuedResetAdapter) ChatStream(context.Context, []Message, func(string)) error {
	return a.err
}
func (a *queuedResetAdapter) Chat(ctx context.Context, _ []Message) (string, error) {
	*a.calls++
	time.Sleep(a.queueWait)
	time.Sleep(a.httpElapsed)
	recordLLMPhysicalAttemptDuration(ctx, a.httpElapsed)
	return "", a.err
}

func TestFastPlainHTTPResetUsesPhysicalDurationAcrossQueueWaitAndFastFails(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rawErr := fmt.Errorf("LLM request failed: %w", &url.Error{
			Op:  "Post",
			URL: "http://222.66.108.173/apigateway/SEDTAIGC/sec-llm-api/v1/chat/completions",
			Err: syscall.ECONNRESET,
		})
		calls := 0
		adapter := &queuedResetAdapter{
			queueWait:   4 * time.Second,
			httpElapsed: 25 * time.Millisecond,
			err:         rawErr,
			calls:       &calls,
		}
		start := time.Now()
		_, err := ChatWithTransientRetry(context.Background(), adapter, nil)
		elapsed := time.Since(start)
		if calls != 2 {
			t.Fatalf("expected exactly 1 fast retry before fast-fail (2 calls total), got calls=%d err=%v", calls, err)
		}
		if err == nil || !errors.Is(err, syscall.ECONNRESET) || !strings.Contains(err.Error(), "gateway_content_reset") {
			t.Fatalf("expected wrapped ECONNRESET with gateway_content_reset, got: %v", err)
		}
		if elapsed >= 15*time.Second {
			t.Fatalf("plain HTTP fast reset slept outage backoff instead of fast-failing: elapsed=%s", elapsed)
		}
	})
}

func TestOpenAIAdapterRecordsPhysicalAttemptDuration(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	serverURL := server.URL
	server.Close()

	adapter := &OpenAIAdapter{
		provider: SECLLMProvider,
		baseURL:  serverURL,
		apiKey:   secFixtureKey,
		model:    SECLLMDefaultModel,
		params:   llmParams{MaxTokens: 1024, TopP: 1},
		timeout:  time.Second,
	}
	ctx, timing := withLLMPhysicalAttemptTiming(context.Background())
	if _, err := adapter.Chat(ctx, []Message{{Role: "user", Content: "ping"}}); err == nil {
		t.Fatal("expected dial error against closed server")
	}
	if timing.Get() <= 0 {
		t.Fatalf("OpenAIAdapter.Chat did not record physical HTTP attempt duration: %s", timing.Get())
	}
}
