package ai

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestCompletionOutcomeSeparatesRecoveredEmptyBodyFromFinalFailure(t *testing.T) {
	logs := captureCompletionDiagnostics(t)
	adapter := &budgetedAdapter{base: &budgetRecoveryFixture{}, budget: NewPromptBudget(250000, 8192)}
	ctx := completionRecoveryTestContext(t.Name(), "candidate")
	calls := 0
	ids := []string{}
	response, err, truncated := chatWithCompletionRecoveryObserved(ctx, adapter, nil, func(ctx context.Context, _ LLMAdapter, _ []Message) (string, error) {
		calls++
		id, output := completionDiagnosticFields(ctx)
		ids = append(ids, id)
		if output != 8192*calls {
			t.Fatalf("wrong effective request limit: %d", output)
		}
		if calls == 1 {
			return "", errEmptyCompletionTruncated
		}
		return "private model response", nil
	})
	if err != nil || truncated || response == "" || calls != 2 || ids[0] == "" || ids[0] != ids[1] {
		t.Fatalf("recovery changed: %v %t %d %v", err, truncated, calls, ids)
	}
	var outcome completionRecoveryDiagnostic
	for _, line := range strings.Split(logs.String(), "\n") {
		if _, raw, ok := strings.Cut(line, "[LLM completion outcome] "); ok {
			if err := json.Unmarshal([]byte(raw), &outcome); err != nil {
				t.Fatal(err)
			}
		}
	}
	if outcome.Outcome != "response_complete" || len(outcome.Attempts) != 2 || outcome.Attempts[0].Outcome != "empty_truncated" || outcome.Attempts[1].Output != 16384 {
		t.Fatalf("attempt failure mistaken for final failure: %+v", outcome)
	}
	if strings.Contains(logs.String(), "private model response") {
		t.Fatal("diagnostics leaked response text")
	}
}

func TestCompletionOutcomeKeepsExhaustionUnresolved(t *testing.T) {
	logs := captureCompletionDiagnostics(t)
	adapter := &budgetedAdapter{base: &budgetRecoveryFixture{}, budget: NewPromptBudget(250000, 8192)}
	_, err, truncated := chatWithCompletionRecoveryObserved(completionRecoveryTestContext(t.Name(), "candidate"), adapter, nil,
		func(context.Context, LLMAdapter, []Message) (string, error) { return "", errEmptyCompletionTruncated })
	if err != nil || !truncated || !strings.Contains(logs.String(), `"outcome":"empty_truncated","body_chars":0`) {
		t.Fatalf("empty exhaustion became completed: %v %t %s", err, truncated, logs)
	}
}
