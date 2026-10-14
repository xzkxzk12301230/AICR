package ai

import (
	"context"
	"reflect"
	"testing"
)

// greedyRunawayFixture spends any budget thinking when decoding greedily and
// answers once sampled, like the 2026-10-13 21:14 confirmer units that ran
// out at 8K, 16K and 32K and then again in their 32K repair.
type greedyRunawayFixture struct {
	need  int // greedy replies below this budget still answer
	calls [][2]float64
}

func (a *greedyRunawayFixture) Name() string { return SECLLMProvider }
func (a *greedyRunawayFixture) ChatStream(context.Context, []Message, func(string)) error {
	return nil
}
func (a *greedyRunawayFixture) Chat(ctx context.Context, _ []Message) (string, error) {
	output, temperature := requestCompletionTokens(ctx, 8192), requestTemperature(ctx, 0)
	a.calls = append(a.calls, [2]float64{float64(output), temperature})
	if temperature == 0 && (a.need == 0 || output < a.need) {
		return "", errEmptyCompletionTruncated
	}
	return "complete", nil
}

func TestRunawayAtCeilingResamplesOnlyTheUnitsNextCall(t *testing.T) {
	base := &greedyRunawayFixture{}
	adapter := &budgetedAdapter{base: base, budget: NewPromptBudget(250000, 8192)}
	unit := stageBudgetContext(t.Name(), "confirmer", 1)
	if _, _, truncated := chatWithTransientRetryObserved(unit, adapter, nil); !truncated {
		t.Fatal("a greedy runaway at every budget was not reported as truncated")
	}
	if want := [][2]float64{{8192, 0}, {16384, 0}, {32768, 0}}; !reflect.DeepEqual(base.calls, want) {
		t.Fatalf("budget escalation changed: %v", base.calls)
	}

	base.calls = nil
	if got, err, truncated := chatWithTransientRetryObserved(unit, adapter, nil); got != "complete" || err != nil || truncated {
		t.Fatalf("the repair after a runaway was not resampled: %q %v %t %v", got, err, truncated, base.calls)
	}
	if want := [][2]float64{{32768, runawayResampleTemperature}}; !reflect.DeepEqual(base.calls, want) {
		t.Fatalf("the repair should keep the ceiling and sample once: %v", base.calls)
	}

	// The answered follow-up clears the mark; other units never had it.
	base.calls, base.need = nil, 1
	_, _, _ = chatWithTransientRetryObserved(unit, adapter, nil)
	_, _, _ = chatWithTransientRetryObserved(stageBudgetContext(t.Name(), "confirmer", 2), adapter, nil)
	for _, call := range base.calls {
		if call[1] != 0 {
			t.Fatalf("sampling leaked past the runaway's follow-up: %v", base.calls)
		}
	}
}

func TestRunawayResampleKeepsExplicitAndHigherTemperatures(t *testing.T) {
	base := &greedyRunawayFixture{}
	adapter := &budgetedAdapter{base: base, budget: NewPromptBudget(250000, 32768)}
	unit := stageBudgetContext(t.Name(), "business_chain_audit", 1)
	_, _, _ = chatWithTransientRetryObserved(unit, adapter, nil)
	base.calls = nil
	_, _, _ = chatWithTransientRetryObserved(WithSamplingTemperature(unit, 0.2), adapter, nil)
	if len(base.calls) != 1 || base.calls[0][1] != 0.2 {
		t.Fatalf("an explicit sampling temperature was replaced: %v", base.calls)
	}
	resample := withRunawayResample(context.Background())
	if requestTemperature(resample, 0.8) != 0.8 || requestTemperature(resample, 0) != runawayResampleTemperature {
		t.Fatal("resampling must only raise a lower configured temperature")
	}
	if requestTemperatureKey(resample) == requestTemperatureKey(context.Background()) {
		t.Fatal("a cached greedy reply could answer a resampled request")
	}
}

// Escalation that answers is long reasoning, not a runaway: keep it greedy.
func TestEscalationThatAnswersDoesNotResample(t *testing.T) {
	base := &greedyRunawayFixture{need: 12000}
	adapter := &budgetedAdapter{base: base, budget: NewPromptBudget(250000, 8192)}
	unit := stageBudgetContext(t.Name(), "analyzer", 1)
	_, _, _ = chatWithTransientRetryObserved(unit, adapter, nil)
	base.calls = nil
	_, _, _ = chatWithTransientRetryObserved(unit, adapter, nil)
	if len(base.calls) != 1 || base.calls[0][1] != 0 {
		t.Fatalf("a reply that answered within the ceiling triggered sampling: %v", base.calls)
	}
}
