package ai

// Regression cases recorded on 2026-10-12 (formerly completion_gateway_1012_test.go).

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestGatewayActualFramingSupportsBufferedJSONAndMislabeledSSE(t *testing.T) {
	jsonBody := `{"choices":[{"message":{"content":"完整结论"},"finish_reason":"stop"}],"usage":{"prompt_tokens":12,"completion_tokens":8}}`
	sseBody := "data: {\"choices\":[{\"delta\":{\"content\":\"完整结论\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n"
	for _, fixture := range []struct {
		name, header, body string
		stream             bool
	}{
		{"buffered-json", "application/json", jsonBody, true},
		{"buffered-json-text-header", "text/plain", jsonBody, true},
		{"json-under-sse-header", "text/event-stream", jsonBody, true},
		{"sse-under-json-header", "application/json", sseBody, true},
		{"sse-for-nonstream-request", "text/plain", sseBody, false},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			calls := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				var request map[string]interface{}
				_ = json.NewDecoder(r.Body).Decode(&request)
				if request["stream"] != fixture.stream || request["chat_template_kwargs"] != nil {
					t.Errorf("operator settings changed: stream=%v", request["stream"])
				}
				w.Header().Set("Content-Type", fixture.header)
				_, _ = io.WriteString(w, fixture.body)
			}))
			defer server.Close()
			adapter := &OpenAIAdapter{provider: SECLLMProvider, apiKey: secFixtureKey, baseURL: server.URL, model: "fixture", params: llmParams{MaxTokens: 8192}, timeout: time.Second, streamResponses: fixture.stream}
			ctx, observation := observeCompletion(context.Background())
			got, err := adapter.Chat(ctx, []Message{{Role: "user", Content: "original source"}})
			if got != "完整结论" || err != nil || observation.truncated || calls != 1 {
				t.Fatalf("valid framing failed or resent: %q %v truncated=%t calls=%d", got, err, observation.truncated, calls)
			}
		})
	}
}

func TestGatewayJSONFallbackRejectsUntrustedAndIncompleteBodies(t *testing.T) {
	for _, body := range []string{
		"<html>private gateway error</html>", "private plain text", `{"choices":`,
		`{"choices":[{"message":{"content":"first"},"finish_reason":"stop"}]}{"choices":[{"message":{"content":"second"}}]}`,
		`{"success":false,"error":{"message":"private credential"},"choices":[{"message":{"content":"must not accept"}}]}`,
		`{"choices":[{"message":{"reasoning_content":"private reasoning only"},"finish_reason":"stop"}]}`,
		`{"choices":[{"message":{"content":"must not accept"},"finish_reason":"content_filter"}]}`,
	} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, body)
		}))
		adapter := &OpenAIAdapter{provider: SECLLMProvider, apiKey: secFixtureKey, baseURL: server.URL, model: "fixture", params: llmParams{MaxTokens: 8192}, timeout: time.Second, streamResponses: true}
		got, err := adapter.Chat(context.Background(), nil)
		server.Close()
		if got != "" || err == nil || strings.Contains(err.Error(), "private") {
			t.Fatalf("malformed response accepted or leaked: %q %v", got, err)
		}
	}
}

func TestGatewayBufferedLengthRetainsObservedBudgetRecovery(t *testing.T) {
	var outputs []int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			MaxTokens int  `json:"max_tokens"`
			Stream    bool `json:"stream"`
		}
		_ = json.NewDecoder(r.Body).Decode(&request)
		outputs = append(outputs, request.MaxTokens)
		if !request.Stream {
			t.Error("request setting silently downgraded")
		}
		w.Header().Set("Content-Type", "application/json")
		if len(outputs) == 1 {
			_, _ = io.WriteString(w, `{"choices":[{"message":{"content":"JSON-shaped partial"},"finish_reason":"length"}]}`)
		} else {
			_, _ = io.WriteString(w, `{"choices":[{"message":{"content":"complete"},"finish_reason":"stop"}]}`)
		}
	}))
	defer server.Close()
	base := &OpenAIAdapter{provider: SECLLMProvider, apiKey: secFixtureKey, baseURL: server.URL, model: "fixture", params: llmParams{MaxTokens: 8192}, timeout: time.Second, streamResponses: true}
	adapter := &budgetedAdapter{base: base, budget: NewPromptBudget(250000, 8192)}
	ctx := WithLLMRequestMetadata(context.Background(), LLMRequestMetadata{Stage: "confirmer", UnitID: "one"})
	got, err, truncated := chatWithTransientRetryObserved(ctx, adapter, []Message{{Role: "user", Content: "original complete source"}})
	if got != "complete" || err != nil || truncated || !reflect.DeepEqual(outputs, []int{8192, 16384}) {
		t.Fatalf("lost buffered length semantics: %q %v %t %v", got, err, truncated, outputs)
	}
}

type interruptedThenCompleteFixture struct{ calls int }

func (*interruptedThenCompleteFixture) Name() string { return SECLLMProvider }
func (*interruptedThenCompleteFixture) ChatStream(context.Context, []Message, func(string)) error {
	return nil
}
func (f *interruptedThenCompleteFixture) Chat(ctx context.Context, _ []Message) (string, error) {
	f.calls++
	if f.calls == 1 {
		markCompletionTruncated(ctx)
		return "", io.ErrUnexpectedEOF
	}
	return "complete", nil
}
func TestGatewaySuccessfulRetryClearsPreviousAttemptTruncation(t *testing.T) {
	prior := llmTransientRetryDelays
	llmTransientRetryDelays = []time.Duration{0}
	t.Cleanup(func() { llmTransientRetryDelays = prior })
	fixture := &interruptedThenCompleteFixture{}
	ctx := WithLLMRequestMetadata(context.Background(), LLMRequestMetadata{Stage: "confirmer", UnitID: "retry"})
	got, err, truncated := chatWithTransientRetryObserved(ctx, fixture, nil)
	if got != "complete" || err != nil || truncated || fixture.calls != 2 {
		t.Fatalf("old failure poisoned final result: %q %v %t calls=%d", got, err, truncated, fixture.calls)
	}
	if !isTransientLLMError(errCompletionProtocol) || errors.Is(errCompletionProtocol, errEmptyCompletionTruncated) {
		t.Fatal("gateway protocol retry mislabeled output-budget exhaustion")
	}
}
