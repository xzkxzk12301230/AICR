package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"
)

func captureCompletionDiagnostics(t *testing.T) *bytes.Buffer {
	t.Helper()
	var output bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&output)
	t.Cleanup(func() { log.SetOutput(previous) })
	return &output
}

func TestCompletionStreamPrivacySafeDiagnostics(t *testing.T) {
	output := captureCompletionDiagnostics(t)
	wire := "data: " + `{"choices":[{"delta":{"reasoning":"private alternate reasoning","text":"private alternate result","private-source-key":"secret source"},"message":{"content":"private message body"},"finish_reason":"length"}],"usage":{"prompt_tokens":1200,"completion_tokens":8192,"completion_tokens_details":{"reasoning_tokens":8100}}}` + "\n\ndata: [DONE]\n\n"
	ctx, observed := observeCompletion(context.Background())
	var reasoning int
	got, err := readCompletionStreamObserved(ctx, strings.NewReader(wire), func(_, _, value int, _ bool) { reasoning = value })
	if got != "" || !errors.Is(err, errEmptyCompletionTruncated) || !observed.truncated || reasoning != 8100 {
		t.Fatalf("unexpected result or usage: %q %v truncated=%t reasoning=%d", got, err, observed.truncated, reasoning)
	}
	for _, want := range []string{"reasoning_tokens_present=true reasoning_tokens=8100", "reasoning:string", "text:string", "unknown_keys_max=1", "message_shape=\"[content:string]", "done=true"} {
		if !strings.Contains(output.String(), want) {
			t.Fatalf("missing diagnostic %q: %s", want, output.String())
		}
	}
	for _, secret := range []string{"private alternate", "private-source-key", "secret source", "private message body"} {
		if strings.Contains(output.String(), secret) {
			t.Fatalf("diagnostics leaked %q", secret)
		}
	}
}

func TestCompletionStreamUnsupportedContentShapeIsDiagnosticOnly(t *testing.T) {
	output := captureCompletionDiagnostics(t)
	wire := "data: " + `{"choices":[{"delta":{"content":[{"text":"private array result"}]},"finish_reason":"stop"}]}` + "\n\ndata: [DONE]\n\n"
	got, err := readCompletionStream(context.Background(), strings.NewReader(wire))
	if got != "" || err == nil || !strings.Contains(output.String(), "content:array") || strings.Contains(output.String(), "private array result") || strings.Contains(err.Error(), "private array result") {
		t.Fatalf("accepted or leaked incompatible content: %q %v %s", got, err, output.String())
	}
}

func TestCompletionUsageOptionalReasoningDetailsNeverRejectContent(t *testing.T) {
	for _, details := range []string{`{"reasoning_tokens":"private unexpected metadata"}`, `{"reasoning_tokens":-1}`, `{"reasoning_tokens":null}`, `[]`} {
		wire := "data: " + `{"choices":[{"delta":{"content":"complete"},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":5,"completion_tokens_details":` + details + "}}\n\ndata: [DONE]\n\n"
		got, err := readCompletionStream(context.Background(), strings.NewReader(wire))
		if got != "complete" || err != nil {
			t.Fatalf("optional metadata rejected content: %q %v", got, err)
		}
	}
}

func TestCompletionBodyPrivacySafeDiagnostics(t *testing.T) {
	output := captureCompletionDiagnostics(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `{"choices":[{"message":{"content":"","reasoning_content":"private known reasoning","reasoning":"private alternate reasoning","private-source-key":"secret source"},"finish_reason":"length"}],"usage":{"prompt_tokens":1200,"completion_tokens":8192,"completion_tokens_details":{"reasoning_tokens":8100}}}`)
	}))
	defer server.Close()
	adapter := &OpenAIAdapter{provider: SECLLMProvider, baseURL: server.URL, apiKey: secFixtureKey, model: "agent", params: llmParams{MaxTokens: 8192}, timeout: time.Second}
	ctx, observed := observeCompletion(context.Background())
	got, err := adapter.Chat(ctx, nil)
	if got != "" || !errors.Is(err, errEmptyCompletionTruncated) || !observed.truncated {
		t.Fatalf("length treated as success: %q %v truncated=%t", got, err, observed.truncated)
	}
	for _, want := range []string{"[LLM body summary]", "reasoning_tokens_present=true reasoning_tokens=8100", "content:string", "reasoning_content:string", "reasoning:string", "unknown_keys_max=1"} {
		if !strings.Contains(output.String(), want) {
			t.Fatalf("missing diagnostic %q: %s", want, output.String())
		}
	}
	for _, secret := range []string{"private known", "private alternate", "private-source-key", "secret source"} {
		if strings.Contains(output.String(), secret) {
			t.Fatalf("diagnostics leaked %q", secret)
		}
	}
}

func completionRecoveryTestContext(task, unit string) context.Context {
	return WithLLMRequestMetadata(WithLLMTaskID(context.Background(), task), LLMRequestMetadata{Stage: "confirmer", UnitID: unit})
}

func TestCompletionRecoveryScopedBudgetAlwaysContactsProvider(t *testing.T) {
	base := &budgetRecoveryFixture{}
	adapter := &budgetedAdapter{base: withDeterministicSeed(base, 0), budget: NewPromptBudget(250000, 8192)}
	ctx := completionRecoveryTestContext(t.Name(), "candidate")
	messages := []Message{{Role: "user", Content: "original source"}}
	for i := 0; i < 2; i++ {
		response, err, truncated := chatWithTransientRetryObserved(ctx, adapter, messages)
		if response != "" || err != nil || !truncated {
			t.Fatalf("empty failure became a verdict: %q %v %t", response, err, truncated)
		}
	}
	// The second call is the runaway's follow-up: resampled at the ceiling,
	// then one thinking-disabled attempt at the configured budget.
	if !reflect.DeepEqual(base.outputs, []int{8192, 16384, 32768, 32768, 8192}) {
		t.Fatalf("identical request skipped provider or restarted budget: %v", base.outputs)
	}
	changed := []Message{{Role: "user", Content: "original source plus new evidence"}}
	_, _, truncated := chatWithTransientRetryObserved(ctx, adapter, changed)
	if !truncated || !reflect.DeepEqual(base.outputs, []int{8192, 16384, 32768, 32768, 8192, 32768}) {
		t.Fatalf("new source skipped or budget reset: %v", base.outputs)
	}
	_, _, _ = chatWithTransientRetryObserved(completionRecoveryTestContext(t.Name()+"-other-task", "candidate"), adapter, messages)
	if !reflect.DeepEqual(base.outputs[6:], []int{8192, 16384, 32768}) {
		t.Fatalf("budget crossed tasks: %v", base.outputs)
	}
	_, _, _ = chatWithTransientRetryObserved(completionRecoveryTestContext(t.Name(), "other-candidate"), adapter, messages)
	if !reflect.DeepEqual(base.outputs[9:], []int{8192, 16384, 32768}) {
		t.Fatalf("budget crossed units: %v", base.outputs)
	}
}

func TestCompletionRecoveryNonDeterministicEmptyStillCallsProvider(t *testing.T) {
	base := &budgetRecoveryFixture{}
	adapter := &budgetedAdapter{base: base, budget: NewPromptBudget(250000, 8192)}
	ctx := completionRecoveryTestContext(t.Name(), "candidate")
	for i := 0; i < 2; i++ {
		_, err, truncated := chatWithTransientRetryObserved(ctx, adapter, nil)
		if err != nil || !truncated {
			t.Fatal(err, truncated)
		}
	}
	if !reflect.DeepEqual(base.outputs, []int{8192, 16384, 32768, 32768, 8192}) {
		t.Fatalf("non-deterministic failure was memoized or budget reset: %v", base.outputs)
	}
}

type mutableCompletionBudgetFixture struct {
	outputs  []int
	allowed  int
	complete bool
}

func (a *mutableCompletionBudgetFixture) Name() string { return SECLLMProvider }
func (a *mutableCompletionBudgetFixture) ChatStream(context.Context, []Message, func(string)) error {
	return nil
}
func (a *mutableCompletionBudgetFixture) Chat(ctx context.Context, _ []Message) (string, error) {
	output := requestCompletionTokens(ctx, 8192)
	a.outputs = append(a.outputs, output)
	if output > a.allowed {
		return "", errors.New("LLM error 400: max_tokens exceeds model limit")
	}
	if a.complete {
		return "complete response", nil
	}
	return "", errEmptyCompletionTruncated
}

func TestCompletionRecoveryLaterHealthyProviderCanAnswer(t *testing.T) {
	base := &mutableCompletionBudgetFixture{allowed: 32768}
	adapter := &budgetedAdapter{base: base, budget: NewPromptBudget(250000, 8192)}
	ctx := completionRecoveryTestContext(t.Name(), "candidate")
	_, _, truncated := chatWithTransientRetryObserved(ctx, adapter, nil)
	if !truncated {
		t.Fatal("initial exhaustion was accepted")
	}
	base.complete = true
	response, err, truncated := chatWithTransientRetryObserved(ctx, adapter, nil)
	if response != "complete response" || err != nil || truncated || !reflect.DeepEqual(base.outputs, []int{8192, 16384, 32768, 32768}) {
		t.Fatalf("recovered provider could not answer: %q %v %t %v", response, err, truncated, base.outputs)
	}
}

func TestCompletionRecoveryInheritedBudgetRejectionFallsBack(t *testing.T) {
	base := &mutableCompletionBudgetFixture{allowed: 32768}
	adapter := &budgetedAdapter{base: base, budget: NewPromptBudget(250000, 8192)}
	ctx := completionRecoveryTestContext(t.Name(), "candidate")
	_, _, _ = chatWithTransientRetryObserved(ctx, adapter, nil)
	base.allowed, base.complete = 8192, true
	response, err, truncated := chatWithTransientRetryObserved(ctx, adapter, nil)
	if response != "complete response" || err != nil || truncated || !reflect.DeepEqual(base.outputs, []int{8192, 16384, 32768, 32768, 8192}) {
		t.Fatalf("stale inherited budget blocked a healthy route: %q %v %t %v", response, err, truncated, base.outputs)
	}
	_, _, _ = chatWithTransientRetryObserved(ctx, adapter, nil)
	if base.outputs[len(base.outputs)-1] != 8192 {
		t.Fatal("rejected budget remained remembered")
	}
}

func TestCompletionRecoveryChangedSourceBoundsInheritedBudget(t *testing.T) {
	base := &budgetRecoveryFixture{}
	budget := NewPromptBudget(40000, 8192)
	adapter := &budgetedAdapter{base: base, budget: budget}
	ctx := completionRecoveryTestContext(t.Name(), "candidate")
	_, _, _ = chatWithTransientRetryObserved(ctx, adapter, nil)
	messages := []Message{{Role: "user", Content: strings.Repeat("source ", 7000)}}
	want := min(32768, budget.ContextWindow-budget.SafetyMargin-EstimateMessageTokens(messages))
	if want >= 32768 || want <= 8192 {
		t.Fatalf("invalid test source ceiling: %d", want)
	}
	_, err, truncated := chatWithTransientRetryObserved(ctx, adapter, messages)
	if err != nil || !truncated || len(base.outputs) != 5 || base.outputs[3] != want || base.outputs[4] != 8192 {
		t.Fatalf("larger source lost context reservation: %v %t %v want=%d", err, truncated, base.outputs, want)
	}
}

func TestCompletionRecoverySeedRejectedDoesNotSkipRepeatedFailure(t *testing.T) {
	var outputs []int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		if _, seeded := body["seed"]; seeded {
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprint(w, `{"error":"seed unsupported"}`)
			return
		}
		outputs = append(outputs, int(body["max_tokens"].(float64)))
		fmt.Fprint(w, `{"choices":[{"message":{"content":""},"finish_reason":"length"}]}`)
	}))
	defer server.Close()
	base := &OpenAIAdapter{provider: SECLLMProvider, baseURL: server.URL, apiKey: secFixtureKey, model: "agent", params: llmParams{MaxTokens: 8192}, timeout: time.Second}
	adapter := &budgetedAdapter{base: withDeterministicSeed(base, 0), budget: NewPromptBudget(250000, 8192)}
	ctx := completionRecoveryTestContext(t.Name(), "candidate")
	for i := 0; i < 2; i++ {
		_, err, truncated := chatWithTransientRetryObserved(ctx, adapter, nil)
		if err != nil || !truncated {
			t.Fatal(err, truncated)
		}
	}
	if !reflect.DeepEqual(outputs, []int{8192, 16384, 32768, 32768, 8192}) {
		t.Fatalf("unsupported seed inferred deterministic: %v", outputs)
	}
}

func TestCompletionRecoveryStateTTLAndBounds(t *testing.T) {
	completionRecoveryStates.Lock()
	previous := completionRecoveryStates.entries
	completionRecoveryStates.entries = make(map[string]completionRecoveryState)
	completionRecoveryStates.entries["expired"] = completionRecoveryState{highest: 32768, updated: time.Now().Add(-completionRecoveryStateTTL - time.Minute)}
	completionRecoveryStates.Unlock()
	t.Cleanup(func() {
		completionRecoveryStates.Lock()
		completionRecoveryStates.entries = previous
		completionRecoveryStates.Unlock()
	})
	if highest := rememberedCompletionRecovery("expired"); highest != 0 {
		t.Fatal("expired state reused")
	}
	for i := 0; i < completionRecoveryStateLimit+3; i++ {
		rememberCompletionRecovery(fmt.Sprintf("scope-%d", i), 32768)
	}
	completionRecoveryStates.Lock()
	defer completionRecoveryStates.Unlock()
	if len(completionRecoveryStates.entries) > completionRecoveryStateLimit {
		t.Fatal("completion recovery state is unbounded")
	}
}
