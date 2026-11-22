package ai

// Regression cases recorded on 2026-10-07 (formerly scan_1007_regression_test.go).

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestSlowSuccessfulReasoningDoesNotCollapseConcurrency(t *testing.T) {
	l := &sharedLLMLimiter{activeByTask: map[string]int{}, globalLimit: 12, effectiveLimit: 12, perTaskLimit: 5, perTaskBurst: 12}
	for i := 0; i < 30; i++ {
		l.releaseWithOutcome("task", nil, 3*time.Minute)
	}
	if l.effectiveLimit != 12 {
		t.Fatalf("healthy completions collapsed limit to %d", l.effectiveLimit)
	}
	l.releaseWithOutcome("task", errors.New("LLM error 429: rate limit"), time.Second)
	if l.effectiveLimit != 6 {
		t.Fatal("actual provider pressure ignored")
	}
	l.releaseWithOutcome("task", errEmptyCompletionTruncated, time.Minute)
	if l.effectiveLimit != 6 {
		t.Fatal("output budget exhaustion is not overload")
	}
	q := &llmQueueTimeoutError{wait: time.Minute}
	if isProviderRequestTimeout(q) || limiterPressureError(q) {
		t.Fatal("local queue failure must not split source or throttle provider")
	}
}

func TestQueueWatchdogRetainsPositionWhileProviderProgresses(t *testing.T) {
	base := &taskAwareBlockingAdapter{started: make(chan string, 8), release: make(chan struct{}, 8)}
	l := &sharedLLMLimiter{activeByTask: map[string]int{}, globalLimit: 1, effectiveLimit: 1, perTaskLimit: 1, perTaskBurst: 1}
	a := &concurrencyLimitedAdapter{base: base, limiter: l, queueTimeout: 100 * time.Millisecond, requestTimeout: 2 * time.Second}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	done := make(chan error, 7)
	for i := 0; i < 7; i++ {
		go func() { _, err := a.Chat(WithLLMTaskID(ctx, "busy-task"), nil); done <- err }()
	}
	for i := 0; i < 7; i++ {
		select {
		case <-base.started:
		case <-ctx.Done():
			t.Fatal("queue stopped making progress")
		}
		time.Sleep(40 * time.Millisecond)
		base.release <- struct{}{}
	}
	for i := 0; i < 7; i++ {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	if state := l.taskSnapshot("busy-task"); state.Active != 0 || state.Queued != 0 {
		t.Fatalf("leaked slots: %+v", state)
	}
}

// A structured-JSON stage keeps thinking enabled and escalates below standard
// (32768) before retrying without thinking at 32768; other stages keep growing
// the budget with thinking on. Either way the selected source is resent unchanged.
func TestSECTruncationGrowsOutputWithoutChangingSourceOrThinking(t *testing.T) {
	for _, tc := range []struct {
		stream     bool
		stage      string
		noThinking bool
	}{{false, "confirmer", true}, {true, "confirmer", true}, {false, "remediation", false}, {true, "remediation", false}} {
		stream := tc.stream
		t.Run(fmt.Sprint(stream, "/", tc.stage), func(t *testing.T) {
			calls := 0
			messages := []Message{{Role: "user", Content: "original selected source; no compaction"}}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				var body struct {
					MaxTokens int         `json:"max_tokens"`
					Messages  []Message   `json:"messages"`
					Thinking  interface{} `json:"chat_template_kwargs"`
				}
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					t.Error(err)
				}
				// The transport adds the untrusted-source policy as a system message;
				// the selected source itself must reach the provider unchanged.
				wantTokens, wantThinking := 8192<<(calls-1), body.Thinking == nil
				if tc.noThinking && calls == 4 {
					wantTokens, wantThinking = 32768, body.Thinking != nil
				}
				if body.MaxTokens != wantTokens || len(body.Messages) != 2 || body.Messages[0].Role != "system" || !strings.Contains(body.Messages[0].Content, untrustedSourcePolicyMarker) || body.Messages[1] != messages[0] || !wantThinking {
					t.Errorf("unexpected retry payload (call=%d): %#v", calls, body)
				}
				stillTruncated := (!tc.noThinking && calls == 1) || (tc.noThinking && calls <= 3)
				if stream {
					w.Header().Set("Content-Type", "text/event-stream")
					if stillTruncated {
						fmt.Fprint(w, "data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"private reasoning\"},\"finish_reason\":\"length\"}]}\n\ndata: [DONE]\n\n")
					} else {
						fmt.Fprint(w, "data: {\"choices\":[{\"delta\":{\"content\":\"{\\\"verification_status\\\":\\\"needs_review\\\",\\\"verification_reason\\\":\\\"source gap\\\"}\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n")
					}
				} else if stillTruncated {
					fmt.Fprint(w, `{"choices":[{"message":{"reasoning_content":"private reasoning"},"finish_reason":"length"}]}`)
				} else {
					fmt.Fprint(w, `{"choices":[{"message":{"content":"{\"verification_status\":\"needs_review\",\"verification_reason\":\"source gap\"}"},"finish_reason":"stop"}]}`)
				}
			}))
			defer server.Close()
			base := &OpenAIAdapter{provider: SECLLMProvider, baseURL: server.URL, apiKey: secFixtureKey, model: "agent", params: llmParams{MaxTokens: 8192}, streamResponses: stream, timeout: time.Second}
			adapter := &budgetedAdapter{base: base, budget: NewPromptBudget(250000, 8192)}
			ctx := WithLLMRequestMetadata(WithLLMTaskID(context.Background(), "fixture"), LLMRequestMetadata{Stage: tc.stage, UnitID: "candidate"})
			response, err, truncated := chatWithTransientRetryObserved(ctx, adapter, messages)
			wantCalls := 2
			if tc.noThinking {
				wantCalls = 4
			}
			if err != nil || truncated || calls != wantCalls || !strings.Contains(response, "needs_review") || strings.Contains(response, "private reasoning") {
				t.Fatalf("recovery failed: %q %v %v calls=%d", response, err, truncated, calls)
			}
			if base.params.MaxTokens != 8192 {
				t.Fatal("shared runtime configuration mutated")
			}
		})
	}
}

type budgetRecoveryFixture struct {
	calls   int
	outputs []int
	reject  bool
}

func (l *budgetRecoveryFixture) Name() string { return SECLLMProvider }
func (l *budgetRecoveryFixture) ChatStream(context.Context, []Message, func(string)) error {
	return nil
}
func (l *budgetRecoveryFixture) Chat(ctx context.Context, _ []Message) (string, error) {
	l.calls++
	l.outputs = append(l.outputs, requestCompletionTokens(ctx, 8192))
	if l.reject && l.calls > 1 {
		return "", errors.New("LLM error 400: max_tokens exceeds model limit")
	}
	return "", errEmptyCompletionTruncated
}

func TestCompletionRecoveryIsBoundedAndRespectsProviderCeiling(t *testing.T) {
	for _, reject := range []bool{false, true} {
		l := &budgetRecoveryFixture{reject: reject}
		a := &budgetedAdapter{base: l, budget: NewPromptBudget(250000, 8192)}
		_, err, truncated := chatWithTransientRetryObserved(WithLLMRequestMetadata(context.Background(), LLMRequestMetadata{Stage: "analyzer"}), a, nil)
		want := 3
		if reject {
			want = 2
		}
		if err != nil || !truncated || l.calls != want {
			t.Fatalf("unbounded or hidden truncation: %v %v %#v", err, truncated, l)
		}
		for _, n := range l.outputs {
			if n > 32768 {
				t.Fatal("retry output exceeded ceiling")
			}
		}
	}
	l := &budgetRecoveryFixture{}
	a := &budgetedAdapter{base: l, budget: NewPromptBudget(10000, 8192)}
	_, _, truncated := chatWithTransientRetryObserved(WithLLMRequestMetadata(context.Background(), LLMRequestMetadata{Stage: "analyzer"}), a, []Message{{Role: "user", Content: strings.Repeat("x", 2200)}})
	if !truncated || l.calls != 2 || l.outputs[1] >= 9000 {
		t.Fatalf("context reservation ignored: %#v", l)
	}
}

func TestRecoveryPresentationKeepsOriginalSourceAndLineNumbers(t *testing.T) {
	p := &RepositoryEvidence{References: []RepositorySourceReference{{FilePath: "Controller.java", Line: 38, EndLine: 39, Code: "String x = input;\nquery(x);"}}}
	raw := string(recoveryEvidencePromptJSON(p, 4096))
	if !strings.Contains(raw, "38 | String x = input;") || !strings.Contains(raw, "39 | query(x);") || strings.Contains(p.References[0].Code, "38 |") {
		t.Fatal("line display or immutable source broken")
	}
}

func TestFormatRepairPreservesLateLogicNodesAndSourceRetrySchema(t *testing.T) {
	raw := `{"verification_status":"confirmed","verification_reason":"` + strings.Repeat("reason ", 1800) + `","chain_nodes":[{"role":"effect","line":91,"evidence":"finalWrite(input);"}]}`
	l := &recoveryLLM{replies: []string{`{"verification_status":"needs_review","verification_reason":"cannot decide"}`}}
	repairFindingVerificationDecision(context.Background(), recoveryAdapter(l), raw)
	if len(l.prompts) != 1 || !strings.Contains(l.prompts[0], "finalWrite(input);") {
		t.Fatal("normalizer discarded late proof nodes")
	}
	l = &recoveryLLM{replies: []string{`{"verification_status":"needs_review","verification_reason":"unknown"}`}}
	retryVerificationDecisionWithSource(context.Background(), recoveryAdapter(l), []Message{{Role: "user", Content: "MANDATORY LOGIC OUTPUT: source here"}}, `[]`)
	if len(l.prompts) != 1 || strings.Contains(l.prompts[0], `"role":"source|propagation|sink|defense"`) || !strings.Contains(l.prompts[0], "entry|subject|object") {
		t.Fatal("repair overwrote business logic contract")
	}
}

func TestScannerCacheSeparatesOutputRecoveryBudget(t *testing.T) {
	base := &deterministicCacheTestLLM{truncated: true}
	adapter := withDeterministicResponseCache(base, t.Name())
	messages := []Message{{Role: "user", Content: "source unchanged"}}
	for _, budget := range []int{8192, 16384, 16384} {
		ctx, _ := observeCompletion(context.WithValue(context.Background(), completionTokensContextKey{}, budget))
		if _, err := adapter.Chat(ctx, messages); err != nil {
			t.Fatal(err)
		}
	}
	if base.callCount() != 2 {
		t.Fatalf("cache replay prevented new-budget call: %d", base.callCount())
	}
}

func TestDecisionNestedPathAliasesRemainActionableAndConflictsInvalid(t *testing.T) {
	raw := `{"verification_status":"needs_review","verification_reason":"caller missing","evidence_requests":[{"kind":"source","filePath":"Service.java","lineNumber":"37","symbol":"run"}],"chain_nodes":[{"role":"entry","filePath":"Controller.java","lineNumber":"10","evidence":"run(input);"}]}`
	d, ok := parseFindingVerificationDecision(raw)
	if !ok || len(d.EvidenceRequests) != 1 || d.EvidenceRequests[0].FilePath != "Service.java" || d.EvidenceRequests[0].Line != 37 || len(d.ChainNodes) != 1 || d.ChainNodes[0].FilePath != "Controller.java" {
		t.Fatalf("nested locations lost: %#v", d)
	}
	_, ok = parseFindingVerificationDecision(strings.Replace(raw, `"filePath":"Service.java"`, `"filePath":"Service.java","file_path":"Other.java"`, 1))
	if ok {
		t.Fatal("conflicting locations must not select arbitrary evidence")
	}
}

func TestOutputLimitRejectionDoesNotCompactSource(t *testing.T) {
	l := &recoveryLLM{err: errors.New("LLM error 400: max_tokens exceeds token limit")}
	ctx := context.WithValue(context.Background(), completionTokensContextKey{}, 16384)
	_, err := ChatWithOverflowRetry(ctx, recoveryAdapter(l), []Message{{Role: "user", Content: strings.Repeat("source ", 1000)}})
	if err == nil || len(l.prompts) != 1 {
		t.Fatal("output ceiling triggered destructive input compaction/retry")
	}
}
