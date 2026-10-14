package ai

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"
)

type ceilingCall struct {
	output     int
	sampled    bool
	noThinking bool
}

// ceilingFixture models a reasoning route behind a request timeout: a greedy
// reply needs `need` tokens (0: it never finishes), a reply out of budget had
// begun its answer when `partial`, and a sampled reply answers when
// `sampledOK`. noThink is how the route treats a thinking-disabled request.
type ceilingFixture struct {
	timeout   time.Duration
	need      int
	partial   bool
	sampledOK bool
	noThink   string // "answer", "ignore" (still thinks) or "reject" (400)
	allowed   int    // provider max_tokens limit; 0 means none
	slowAbove int    // budgets above this outlast the request timeout; 0 means none
	calls     []ceilingCall
}

func (f *ceilingFixture) Name() string                  { return SECLLMProvider }
func (f *ceilingFixture) RequestTimeout() time.Duration { return f.timeout }
func (f *ceilingFixture) ChatStream(context.Context, []Message, func(string)) error {
	return nil
}
func (f *ceilingFixture) Chat(ctx context.Context, _ []Message) (string, error) {
	call := ceilingCall{output: requestCompletionTokens(ctx, 8192), sampled: requestTemperature(ctx, 0) > 0, noThinking: thinkingDisabledRequested(ctx)}
	f.calls = append(f.calls, call)
	if f.allowed > 0 && call.output > f.allowed {
		return "", errors.New("LLM error 400: max_tokens exceeds model limit")
	}
	if f.slowAbove > 0 && call.output > f.slowAbove && !call.noThinking {
		return "", fmt.Errorf("LLM request failed: %w", context.DeadlineExceeded)
	}
	if call.noThinking {
		switch f.noThink {
		case "answer":
			return "direct answer", nil
		case "reject":
			return "", errors.New("LLM error 400: unexpected chat_template_kwargs")
		}
		markCompletionReasoning(ctx, 100)
		return "", errEmptyCompletionTruncated
	}
	if call.sampled && f.sampledOK || f.need > 0 && call.output >= f.need {
		return "complete", nil
	}
	if f.partial {
		markCompletionTruncated(ctx)
		return `{"verification_status":`, nil
	}
	return "", errEmptyCompletionTruncated
}

func (f *ceilingFixture) outputs() []int {
	var outputs []int
	for _, call := range f.calls {
		outputs = append(outputs, call.output)
	}
	return outputs
}

func ceilingAdapter(f *ceilingFixture) LLMAdapter {
	return &budgetedAdapter{base: f, budget: NewPromptBudget(250000, 8192)}
}

// Route limits are process-wide; each test starts and ends without them.
func isolateCompletionRouteLimits(t *testing.T) {
	t.Helper()
	reset := func() {
		completionRouteLimits.Lock()
		clear(completionRouteLimits.beyondStandardUnavailable)
		clear(completionRouteLimits.thinkingSwitchUnusable)
		completionRouteLimits.Unlock()
	}
	reset()
	t.Cleanup(reset)
}

func TestOutputCeilingFollowsRequestTimeout(t *testing.T) {
	// 2026-10-14: 17.6 ms per token under load; 900 s delivers 48K, not 64K.
	for timeout, want := range map[time.Duration]int{0: 32768, 150 * time.Second: 32768, 600 * time.Second: 32768, 900 * time.Second: 49152, time.Hour: 65536} {
		if got := completionTimeoutCeiling(timeout); got != want {
			t.Errorf("timeout %s: ceiling %d, want %d", timeout, got, want)
		}
	}
	chain := &budgetedAdapter{base: &concurrencyLimitedAdapter{base: &OpenAIAdapter{timeout: 900 * time.Second}, requestTimeout: 600 * time.Second}}
	if got := completionRequestTimeout(chain); got != 600*time.Second {
		t.Fatalf("the tightest timeout on the chain must bound the budget, got %s", got)
	}
}

// 2026-10-13 21:14: business-chain replies that had finished thinking at 32K
// and were cut while writing the answer. Only they are continued past 32K;
// a reply still thinking at 32K is a runaway and is not replayed greedily.
func TestOnlyAStartedAnswerIsContinuedBeyond32K(t *testing.T) {
	isolateCompletionRouteLimits(t)
	started := &ceilingFixture{timeout: 900 * time.Second, need: 40000, partial: true}
	got, err, truncated := chatWithTransientRetryObserved(stageBudgetContext(t.Name(), "business_chain_audit", 1), ceilingAdapter(started), nil)
	if got != "complete" || err != nil || truncated || !reflect.DeepEqual(started.outputs(), []int{8192, 16384, 32768, 49152}) {
		t.Fatalf("a started answer was not continued to the timeout ceiling: %q %v %t %v", got, err, truncated, started.outputs())
	}

	thinking := &ceilingFixture{timeout: 900 * time.Second, need: 40000, sampledOK: true}
	unit := stageBudgetContext(t.Name(), "analyzer", 1)
	if _, _, truncated := chatWithTransientRetryObserved(unit, ceilingAdapter(thinking), nil); !truncated || !reflect.DeepEqual(thinking.outputs(), []int{8192, 16384, 32768}) {
		t.Fatalf("a reply still thinking at 32K was replayed greedily: %v", thinking.outputs())
	}
	thinking.calls = nil
	got, err, truncated = chatWithTransientRetryObserved(unit, ceilingAdapter(thinking), nil)
	if got != "complete" || err != nil || truncated || !reflect.DeepEqual(thinking.calls, []ceilingCall{{output: 49152, sampled: true}}) {
		t.Fatalf("the repair should sample a new trajectory at the ceiling: %q %v %t %+v", got, err, truncated, thinking.calls)
	}
}

func TestLearnedStartStaysAt32KUnderAHigherCeiling(t *testing.T) {
	isolateCompletionRouteLimits(t)
	f := &ceilingFixture{timeout: 900 * time.Second, need: 40000, partial: true}
	for unit := 0; unit < 3*completionStageMinSamples; unit++ {
		_, _, _ = chatWithTransientRetryObserved(stageBudgetContext(t.Name(), "business_chain_audit", unit), ceilingAdapter(f), nil)
	}
	f.calls = nil
	_, _, _ = chatWithTransientRetryObserved(stageBudgetContext(t.Name(), "business_chain_audit", 999), ceilingAdapter(f), nil)
	if outputs := f.outputs(); len(outputs) == 0 || outputs[0] != 32768 {
		t.Fatalf("ordinary requests should start at most at 32K: %v", outputs)
	}
}

func TestRouteRefusingMoreThan32KKeepsThePartialReply(t *testing.T) {
	isolateCompletionRouteLimits(t)
	f := &ceilingFixture{timeout: 900 * time.Second, need: 40000, partial: true, allowed: 32768}
	got, err, truncated := chatWithTransientRetryObserved(stageBudgetContext(t.Name(), "business_chain_audit", 1), ceilingAdapter(f), nil)
	if got != `{"verification_status":` || err != nil || !truncated {
		t.Fatalf("a refused budget above 32K lost the truncated reply: %q %v %t", got, err, truncated)
	}
	f.calls = nil
	_, _, _ = chatWithTransientRetryObserved(stageBudgetContext(t.Name(), "business_chain_audit", 2), ceilingAdapter(f), nil)
	if !reflect.DeepEqual(f.outputs(), []int{8192, 16384, 32768}) {
		t.Fatalf("a route that refused more than 32K was asked again: %v", f.outputs())
	}
}

func TestThinkingDisabledIsTheLastFallback(t *testing.T) {
	isolateCompletionRouteLimits(t)
	f := &ceilingFixture{timeout: 900 * time.Second, noThink: "answer"}
	unit := stageBudgetContext(t.Name(), "confirmer", 1)
	_, _, _ = chatWithTransientRetryObserved(unit, ceilingAdapter(f), nil)
	f.calls = nil
	got, err, truncated := chatWithTransientRetryObserved(unit, ceilingAdapter(f), nil)
	want := []ceilingCall{{output: 49152, sampled: true}, {output: 8192, sampled: true, noThinking: true}}
	if got != "direct answer" || err != nil || truncated || !reflect.DeepEqual(f.calls, want) {
		t.Fatalf("a resampled runaway did not fall back to answering without thinking: %q %v %t %+v", got, err, truncated, f.calls)
	}
	f.calls = nil
	_, _, _ = chatWithTransientRetryObserved(unit, ceilingAdapter(f), nil)
	for _, call := range f.calls {
		if call.sampled || call.noThinking {
			t.Fatalf("the unit's later calls must decode as configured: %+v", f.calls)
		}
	}
}

func TestRouteIgnoringOrRefusingTheThinkingSwitchIsNotAskedAgain(t *testing.T) {
	for _, behaviour := range []string{"ignore", "reject"} {
		t.Run(behaviour, func(t *testing.T) {
			isolateCompletionRouteLimits(t)
			f := &ceilingFixture{timeout: 900 * time.Second, noThink: behaviour}
			unit := stageBudgetContext(t.Name(), "confirmer", 1)
			_, _, _ = chatWithTransientRetryObserved(unit, ceilingAdapter(f), nil)
			got, err, truncated := chatWithTransientRetryObserved(unit, ceilingAdapter(f), nil)
			if got != "" || err != nil || !truncated || !f.calls[len(f.calls)-1].noThinking {
				t.Fatalf("the fallback must be tried once and end as the earlier truncation: %q %v %t %+v", got, err, truncated, f.calls)
			}
			other := stageBudgetContext(t.Name(), "confirmer", 2)
			_, _, _ = chatWithTransientRetryObserved(other, ceilingAdapter(f), nil)
			f.calls = nil
			_, _, _ = chatWithTransientRetryObserved(other, ceilingAdapter(f), nil)
			for _, call := range f.calls {
				if call.noThinking {
					t.Fatalf("a route that %ss the switch was asked again: %+v", behaviour, f.calls)
				}
			}
		})
	}
}

func TestThinkingDisabledRequestBody(t *testing.T) {
	var bodies []map[string]interface{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		bodies = append(bodies, body)
		fmt.Fprint(w, `{"choices":[{"message":{"content":"{}"},"finish_reason":"stop"}]}`)
	}))
	defer server.Close()
	adapter := &OpenAIAdapter{provider: SECLLMProvider, baseURL: server.URL, apiKey: secFixtureKey, model: "agent", params: llmParams{MaxTokens: 8192}, timeout: time.Second}
	if _, err := adapter.Chat(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := adapter.Chat(withThinkingDisabled(context.Background()), nil); err != nil {
		t.Fatal(err)
	}
	if _, present := bodies[0]["chat_template_kwargs"]; present {
		t.Fatalf("ordinary scan requests must keep the model's thinking mode: %v", bodies[0])
	}
	want := map[string]interface{}{"enable_thinking": false, "thinking": false}
	if !reflect.DeepEqual(bodies[1]["chat_template_kwargs"], want) {
		t.Fatalf("thinking switch not sent: %v", bodies[1]["chat_template_kwargs"])
	}
	if requestDecodingKey(withThinkingDisabled(context.Background())) == requestDecodingKey(context.Background()) {
		t.Fatal("a cached thinking reply could answer a thinking-disabled request")
	}
}

// 2026-10-14 idurar: a resampled analyzer repair at 64K produced ~51K tokens
// in 900 s and timed out, so the unit lost its thinking-disabled fallback and
// 15 minutes. A ceiling the route cannot deliver in time is a runaway.
func TestCeilingTimeoutStillFallsBackAndLowersTheRoute(t *testing.T) {
	isolateCompletionRouteLimits(t)
	f := &ceilingFixture{timeout: 900 * time.Second, slowAbove: 32768, noThink: "answer"}
	for unit, want := range [][]ceilingCall{
		{{output: 49152, sampled: true}, {output: 8192, sampled: true, noThinking: true}},
		{{output: 32768, sampled: true}, {output: 8192, sampled: true, noThinking: true}}, // the route stays at 32K
	} {
		ctx := stageBudgetContext(t.Name(), "analyzer", unit)
		_, _, _ = chatWithTransientRetryObserved(ctx, ceilingAdapter(f), nil)
		f.calls = nil
		got, err, truncated := chatWithTransientRetryObserved(ctx, ceilingAdapter(f), nil)
		if got != "direct answer" || err != nil || truncated || !reflect.DeepEqual(f.calls, want) {
			t.Fatalf("unit %d: a timed-out ceiling did not reach the fallback: %q %v %t %+v", unit, got, err, truncated, f.calls)
		}
	}
}
