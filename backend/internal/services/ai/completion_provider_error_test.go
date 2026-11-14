package ai

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestCompletionProviderErrorClassification(t *testing.T) {
	for _, tc := range []struct {
		name, payload, kind                 string
		transient, gateway, fatal, overflow bool
	}{
		{"unknown", `{"error":{"message":"private credential"}}`, "unknown", true, false, false, false},
		{"success-false", `{"success":false,"message":"private credential"}`, "unknown", true, false, false, false},
		{"gateway-status", `{"error":{"status":503,"message":"authorization failed private credential"}}`, "gateway", true, true, false, false},
		{"gateway-code", `{"success":false,"code":"502","message":"private credential"}`, "gateway", true, true, false, false},
		{"gateway-forbidden", `{"error":{"code":403,"message":"authorization failed private credential"}}`, "gateway", true, true, false, false},
		{"gateway-type", `{"error":{"type":"server_error","message":"private credential"}}`, "gateway", true, true, false, false},
		{"throttle-code", `{"error":{"code":11203,"message":"authorization failed private credential"}}`, "rate_limit", true, false, false, false},
		{"throttle-status", `{"error":{"status_code":429,"message":"private credential"}}`, "rate_limit", true, false, false, false},
		{"admission", `{"error":{"status":400,"type":"invalid_request_error","message":"admission_rejected private credential"}}`, "rate_limit", true, false, false, false},
		{"invalid-key", `{"error":{"code":"invalid_api_key","message":"private credential"}}`, "authentication", false, false, true, false},
		{"unauthorized", `{"success":false,"status":401,"message":"private credential"}`, "authentication", false, false, true, false},
		{"quota", `{"error":{"status":429,"code":"insufficient_quota","message":"private credential"}}`, "quota", false, false, true, false},
		{"context", `{"error":{"status":400,"code":"context_length_exceeded","message":"private credential"}}`, "context_overflow", false, false, false, true},
		{"context-message", `{"error":{"type":"invalid_request_error","message":"maximum context length exceeded private credential"}}`, "context_overflow", false, false, false, true},
		{"invalid-request", `{"error":{"type":"invalid_request_error","message":"private credential"}}`, "invalid_request", false, false, false, false},
		{"unknown-sensitive-type", `{"error":{"type":"private credential","code":{"private credential":true}}}`, "unknown", true, false, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var envelope completionErrorEnvelope
			if err := json.Unmarshal([]byte(tc.payload), &envelope); err != nil {
				t.Fatal(err)
			}
			err := envelope.providerError()
			var providerErr *completionProviderError
			if !errors.As(err, &providerErr) || providerErr.kind != tc.kind {
				t.Fatalf("wrong category: %v", err)
			}
			wrapped := fmt.Errorf("provider call: %w", err)
			if isTransientLLMError(wrapped) != tc.transient || IsRetryableGatewayError(wrapped) != tc.gateway || IsFatalLLMProviderError(wrapped) != tc.fatal || IsContextOverflow(wrapped) != tc.overflow {
				t.Fatalf("wrong retry/fatal/context classification: %v", wrapped)
			}
			if limiterPressureError(wrapped) != (tc.gateway || tc.kind == "rate_limit" || tc.kind == "timeout") {
				t.Fatalf("wrong provider pressure classification: %v", wrapped)
			}
			if strings.Contains(err.Error(), "private") || strings.Contains(err.Error(), "credential") {
				t.Fatalf("provider message leaked: %v", err)
			}
		})
	}
	for _, payload := range []string{`{}`, `{"success":true}`, `{"success":true,"error":null}`} {
		var envelope completionErrorEnvelope
		_ = json.Unmarshal([]byte(payload), &envelope)
		if err := envelope.providerError(); err != nil {
			t.Fatalf("success interpreted as failure: %v", err)
		}
	}
}

// 2026-10-22/23: sixteen SSE business failures (7 analyzer, 5 business-chain,
// 4 confirmer) all stopped at attempt=1 because their generic text lost the
// provider classification. Exercise both wire formats and discard partial SSE.
func TestCompletionBusinessFailureRetriesWithoutAcceptingPartialContent(t *testing.T) {
	oldTransient, oldGateway := llmTransientRetryDelays, llmGatewayRetryDelays
	llmTransientRetryDelays, llmGatewayRetryDelays = []time.Duration{0}, []time.Duration{0, 0, 0}
	t.Cleanup(func() { llmTransientRetryDelays, llmGatewayRetryDelays = oldTransient, oldGateway })
	for _, stream := range []bool{false, true} {
		for _, tc := range []struct {
			name, payload string
			failures      int
		}{
			{"unclassified-business-error", `{"error":{"message":"private credential"}}`, 1},
			{"success-false", `{"success":false,"message":"private credential"}`, 1},
			{"gateway-outage", `{"error":{"status":503,"message":"private credential"}}`, 3},
		} {
			t.Run(fmt.Sprintf("%s/stream=%t", tc.name, stream), func(t *testing.T) {
				calls := 0
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					calls++
					if stream {
						w.Header().Set("Content-Type", "text/event-stream")
						if calls <= tc.failures {
							fmt.Fprintf(w, "data: {\"choices\":[{\"delta\":{\"content\":\"must discard\"}}]}\n\ndata: %s\n\n", tc.payload)
							return
						}
						fmt.Fprint(w, "data: {\"choices\":[{\"delta\":{\"content\":\"complete\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n")
					} else if calls <= tc.failures {
						io.WriteString(w, tc.payload)
					} else {
						io.WriteString(w, `{"choices":[{"message":{"content":"complete"},"finish_reason":"stop"}]}`)
					}
				}))
				defer server.Close()
				base := &OpenAIAdapter{provider: SECLLMProvider, baseURL: server.URL, apiKey: secFixtureKey, model: "fixture", params: llmParams{MaxTokens: 8192}, timeout: time.Second, streamResponses: stream}
				tracked := NewFatalLLMTrackingAdapter(base)
				got, err := ChatWithTransientRetry(context.Background(), tracked, nil)
				if err != nil || got != "complete" || calls != tc.failures+1 || tracked.FatalError() != nil {
					t.Fatalf("recovery failed: got=%q err=%v calls=%d fatal=%v", got, err, calls, tracked.FatalError())
				}
			})
		}
	}
}

func TestCompletionBusinessFailureRetryExhaustionAndFatalCircuit(t *testing.T) {
	old := llmTransientRetryDelays
	llmTransientRetryDelays = []time.Duration{0, 0, 0}
	t.Cleanup(func() { llmTransientRetryDelays = old })
	for _, tc := range []struct {
		payload string
		calls   int
		fatal   bool
	}{
		{`{"error":{"message":"private credential"}}`, 4, false},
		{`{"error":{"code":"invalid_api_key","message":"private credential"}}`, 1, true},
		{`{"error":{"code":"insufficient_quota","message":"private credential"}}`, 1, true},
		{`{"error":{"type":"invalid_request_error","message":"private credential"}}`, 1, false},
	} {
		var envelope completionErrorEnvelope
		_ = json.Unmarshal([]byte(tc.payload), &envelope)
		base := &budgetTestLLM{err: envelope.providerError()}
		tracked := NewFatalLLMTrackingAdapter(base)
		got, err := ChatWithTransientRetry(context.Background(), tracked, nil)
		if err == nil || got != "" || base.calls != tc.calls || (tracked.FatalError() != nil) != tc.fatal {
			t.Fatalf("wrong bounded failure behavior: got=%q err=%v calls=%d fatal=%v", got, err, base.calls, tracked.FatalError())
		}
	}
}
