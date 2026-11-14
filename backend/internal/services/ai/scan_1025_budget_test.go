package ai

import (
	"context"
	"errors"
	"testing"
)

type scan1025FailedUsageLLM struct{ LLMAdapter }

func (l *scan1025FailedUsageLLM) Chat(ctx context.Context, messages []Message) (string, error) {
	response, _ := l.LLMAdapter.Chat(ctx, messages)
	return response, errors.New("provider request failed after reporting usage")
}

func TestScan1025BudgetSettlesOnlyReportedUnusedCompletion(t *testing.T) {
	for _, mode := range []string{"reported", "missing", "estimated_input", "estimated_output", "multiple", "truncated", "empty", "provider_failed", "settlement_failed"} {
		t.Run(mode, func(t *testing.T) {
			result := BusinessChainResult{}
			var saved []int
			llm := &chainContractLLM{reply: func(ctx context.Context, messages []Message, _ int) string {
				if result.ProviderCalls != 1 || len(saved) != 1 || saved[0] <= 230 {
					t.Fatal("provider called before durable full reservation")
				}
				input, output := 200, 30
				if mode == "estimated_input" {
					input = 0
				}
				if mode == "estimated_output" {
					output = 0
				}
				if mode != "missing" {
					recordLLMTokenUsage(ctx, "fixture", "fixture", messages, "{}", input, output, false)
				}
				if mode == "multiple" {
					recordLLMTokenUsage(ctx, "fixture", "fixture", messages, "{}", input, output, false)
				}
				if mode == "truncated" {
					markCompletionTruncated(ctx)
				}
				if mode == "empty" {
					return ""
				}
				return "{}"
			}}
			var provider LLMAdapter = llm
			if mode == "provider_failed" {
				provider = &scan1025FailedUsageLLM{LLMAdapter: llm}
			}
			adapter := &businessChainBudgetAdapter{LLMAdapter: provider, result: &result, save: func() error {
				saved = append(saved, result.ReservedTokens)
				if mode == "settlement_failed" && len(saved) == 2 {
					return errors.New("checkpoint_write_failed")
				}
				return nil
			}}
			ctx, _ := observeCompletion(context.Background())
			_, err := adapter.Chat(ctx, []Message{{Role: "user", Content: "audit"}})
			if mode == "reported" {
				if err != nil || len(saved) != 2 || result.ReservedTokens != 230 {
					t.Fatalf("reported completion not durably settled: %v %+v %v", err, result, saved)
				}
			} else if result.ReservedTokens != saved[0] {
				t.Fatalf("uncertain/unsaved usage released budget: %s %v %+v", mode, saved, result)
			}
			if (mode == "settlement_failed" || mode == "provider_failed") && err == nil {
				t.Fatal("failed request/settlement ignored")
			}
		})
	}
}

func TestScan1025BudgetStillReservesMaximumBeforeEachAttempt(t *testing.T) {
	result := BusinessChainResult{ReservedTokens: businessChainMaxReservedTokens - 1}
	llm := &chainContractLLM{reply: func(context.Context, []Message, int) string { t.Fatal("remaining allowance exceeded"); return "{}" }}
	adapter := &businessChainBudgetAdapter{LLMAdapter: llm, result: &result, save: func() error { t.Fatal("unaffordable request persisted"); return nil }}
	if _, err := adapter.Chat(context.Background(), []Message{{Role: "user", Content: "audit"}}); !errors.Is(err, errBusinessChainTokenBudget) || result.ProviderCalls != 0 {
		t.Fatal("hard reservation limit changed", err)
	}
}
