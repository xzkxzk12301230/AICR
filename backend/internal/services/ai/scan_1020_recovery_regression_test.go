package ai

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

// The 1020 SSE logs repeatedly returned length, 8192 reasoning tokens and no
// content in business_chain_audit. Exercise the real HTTP adapter, durable
// budget wrapper, completion recovery and strict check validator together.
// Below standard (32768), reasoning-only exhaustion keeps thinking enabled and
// escalates up to 32768; only once standard (32768) is exhausted on reasoning
// alone does recovery retry without thinking at 32768.
func TestScan1020BusinessChainRecoversReasoningOnlyCompletion(t *testing.T) {
	var limits []int
	var thinking []bool
	var prompts [][]Message
	var response string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			MaxTokens int             `json:"max_tokens"`
			Messages  []Message       `json:"messages"`
			Template  map[string]bool `json:"chat_template_kwargs"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		limits = append(limits, body.MaxTokens)
		enabled, set := body.Template["enable_thinking"]
		thinking = append(thinking, !set || enabled)
		prompts = append(prompts, body.Messages)
		if len(limits) <= 3 {
			fmt.Fprint(w, `{"choices":[{"message":{"reasoning_content":"reasoning only"},"finish_reason":"length"}]}`)
			return
		}
		fmt.Fprintf(w, `{"choices":[{"message":{"content":%q},"finish_reason":"stop"}]}`, response)
	}))
	defer server.Close()
	base := &OpenAIAdapter{provider: SECLLMProvider, baseURL: server.URL, apiKey: secFixtureKey, model: "agent", params: llmParams{MaxTokens: 8192}, timeout: time.Second}
	adapter := &budgetedAdapter{base: base, budget: NewPromptBudget(250000, 8192)}
	response = chainFixtureReply("test-chain", "no_issue_observed", nil)
	input := chainFixtureInput()
	var saved BusinessChainState
	reservations := map[int]int{}
	input.SaveBusinessChainState = func(s BusinessChainState) error {
		saved = cloneChainState(t, s)
		reservations[s.Result.ProviderCalls] = s.Result.ReservedTokens
		return nil
	}
	got := RunBusinessChainAudits(WithLLMTaskID(context.Background(), t.Name()), adapter, input)[0]
	if got.Status != "completed" || got.Calls != 1 || got.ProviderCalls != 4 ||
		len(limits) != 4 || limits[0] != 8192 || limits[1] != 16384 || limits[2] != 32768 || limits[3] != 32768 ||
		!thinking[0] || !thinking[1] || !thinking[2] || thinking[3] {
		t.Fatalf("business chain completion recovery mismatch: limits=%v thinking=%v result=%+v", limits, thinking, got)
	}
	a, _ := json.Marshal(prompts[0])
	for i := 1; i < len(prompts); i++ {
		b, _ := json.Marshal(prompts[i])
		if string(a) != string(b) {
			t.Fatal("completion recovery changed selected source")
		}
	}
	if base.params.MaxTokens != 8192 {
		t.Fatal("completion recovery mutated shared provider config")
	}
	// The durable meter charges every physical attempt: prompt + effective max_tokens.
	if reservations[2]-reservations[1] != reservations[1]+8192 ||
		reservations[4]-reservations[3] != reservations[3]-reservations[2] ||
		reservations[4] != got.ReservedTokens || saved.Result.ProviderCalls != 4 || saved.Result.ReservedTokens != got.ReservedTokens {
		t.Fatalf("completion recovery escaped durable budgets: reservations=%+v saved=%+v", reservations, saved.Result)
	}
}

func TestScan1020CompletionGrowthCannotEscapeChainBudget(t *testing.T) {
	base := &budgetRecoveryFixture{}
	budgeted := &budgetedAdapter{base: base, budget: NewPromptBudget(250000, 8192)}
	result := BusinessChainResult{ReservedTokens: businessChainMaxReservedTokens - 8192 - EstimateMessageTokens(nil)}
	var savedCalls, savedTokens int
	adapter := &businessChainBudgetAdapter{LLMAdapter: budgeted, result: &result, save: func() error {
		savedCalls, savedTokens = result.ProviderCalls, result.ReservedTokens
		return nil
	}}
	ctx := WithLLMRequestMetadata(WithLLMTaskID(context.Background(), t.Name()), LLMRequestMetadata{Stage: "business_chain_audit", UnitID: "unit"})
	_, err, _ := chatBusinessChainObserved(ctx, adapter, nil)
	if !errors.Is(err, errBusinessChainTokenBudget) || base.calls != 1 || savedCalls != 1 || savedTokens != businessChainMaxReservedTokens {
		t.Fatalf("growth sent without reserving actual allowance: %v %+v %+v", err, result, base)
	}
	// A request override itself must be charged even outside automatic growth.
	result = BusinessChainResult{}
	_, _ = adapter.Chat(context.WithValue(context.Background(), completionTokensContextKey{}, 32768), nil)
	if result.ReservedTokens != 32768+EstimateMessageTokens(nil) || result.ProviderCalls != 1 {
		t.Fatalf("effective max_tokens was not charged: %+v", result)
	}
}

func TestScan1020ChainWrapperPreservesProviderIdentityAndTimeout(t *testing.T) {
	base := &OpenAIAdapter{provider: SECLLMProvider, baseURL: "https://fixture.invalid", model: "agent", timeout: 900 * time.Second}
	adapter := &businessChainBudgetAdapter{LLMAdapter: &budgetedAdapter{base: base, budget: NewPromptBudget(250000, 8192)}}
	ctx := context.Background()
	if completionRecoveryAdapterIdentity(ctx, adapter) != completionRecoveryAdapterIdentity(ctx, base) || completionRequestTimeout(adapter) != 900*time.Second {
		t.Fatal("chain wrapper hid model identity or timeout from recovery")
	}
	before := completionRecoveryAdapterIdentity(ctx, adapter)
	base.model = "other-model"
	if before == completionRecoveryAdapterIdentity(ctx, adapter) {
		t.Fatal("different model reused learned output limits")
	}
}

func TestScan1020IncrementalRepairReceivesPreciseSourceError(t *testing.T) {
	for _, useID := range []bool{false, true} {
		t.Run(fmt.Sprint(useID), func(t *testing.T) {
			llm := &chainContractLLM{reply: func(_ context.Context, messages []Message, call int) string {
				d, dims := incrementalReply(messages)
				if call == 1 {
					if useID {
						d.Checks[2].Evidence[0].EvidenceID = "stale-id"
					} else {
						d.Checks[2].Evidence = []FindingChainNode{{FilePath: "entry.java", Line: 999, Evidence: "return service.read(key);"}}
					}
				} else {
					want := "source mismatch at entry.java:999"
					if useID {
						want = "invalid_evidence_id"
					}
					if len(dims) != 1 || dims[0] != "amount_integrity" || !strings.Contains(messages[1].Content, want) {
						t.Fatalf("repair lost precise validation error: dims=%v want=%s", dims, want)
					}
				}
				return encodedChain(d)
			}}
			got := RunBusinessChainAudits(context.Background(), llm, chainFixtureInput())[0]
			if got.Status != "completed" || got.Calls != 2 {
				t.Fatalf("targeted repair failed: %+v", got)
			}
		})
	}
}

func TestScan1020ThinkingFallbackPreservesHostFailures(t *testing.T) {
	for _, failure := range []error{errBusinessChainTokenBudget, errBusinessChainProviderBudget, errors.New("checkpoint_write_failed: unavailable")} {
		_, err, _ := finishThinkingDisabledFallback(context.Background(), "", "", "partial", "", failure, false, 0)
		if !errors.Is(err, failure) {
			t.Fatalf("host failure became provider truncation: %v => %v", failure, err)
		}
	}
}

func TestScan1020ExactContinuationsDoNotReplayCompletedRequests(t *testing.T) {
	page := EvidenceRequest{Kind: "source", FilePath: "Show.vue"}
	guard := EvidenceRequest{Kind: "source", FilePath: "Guard.php"}
	tail := EvidenceRequest{Kind: "source", FilePath: "Show.vue", Line: 481, EndLine: 540}
	result := EvidenceLookupResult{
		Missing: []string{"lookup_reference_window"}, Continuations: []EvidenceRequest{tail},
		RequestStatuses: []EvidenceRequestStatus{
			{Request: page, Status: "partial", Missing: []string{"lookup_reference_window"}, Targets: []EvidenceRequest{tail}},
			{Request: guard, Status: "supplied"},
		},
	}
	requests := []EvidenceRequest{page, guard}
	next := lookupRecoveryContinuations(requests, result)
	if len(next) != 1 || next[0] != tail {
		t.Fatalf("completed work replayed: %+v", next)
	}
	// A separate inventory may exhaust the window without enumerating targets.
	// Its original request must survive even when another request has a tail.
	result.RequestStatuses[1].Status = "partial"
	result.RequestStatuses[1].Missing = []string{"lookup_reference_window"}
	next = lookupRecoveryContinuations(requests, result)
	if len(next) != 2 || next[1] != guard {
		t.Fatalf("unaddressed inventory dropped: %+v", next)
	}
	// Old/custom resolvers without provenance retain the conservative fallback.
	result.RequestStatuses = nil
	next = lookupRecoveryContinuations(requests, result)
	if len(next) != 3 {
		t.Fatalf("legacy pending work dropped: %+v", next)
	}
}
