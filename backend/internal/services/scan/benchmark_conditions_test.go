package scan

import (
	"encoding/json"
	"testing"
)

func TestBenchmarkConditionsIncludePromptsAndBuild(t *testing.T) {
	var snapshot map[string]interface{}
	_ = json.Unmarshal([]byte(qualityTask("task").SnapshotJSON), &snapshot)
	baseline := benchmarkConditionsFingerprint(snapshot, "agent")
	if baseline == "" {
		t.Fatal("complete conditions not recognized")
	}
	for _, key := range []string{"prompt_version", "custom_prompts", "app_version"} {
		previous := snapshot[key]
		snapshot[key] = "changed"
		if got := benchmarkConditionsFingerprint(snapshot, "agent"); got == "" || got == baseline {
			t.Fatalf("%s change ignored", key)
		}
		delete(snapshot, key)
		if benchmarkConditionsFingerprint(snapshot, "agent") != "" {
			t.Fatalf("missing %s treated as controlled", key)
		}
		snapshot[key] = previous
	}
}

func TestBenchmarkComparisonDoesNotTrustLegacyConditionHashes(t *testing.T) {
	a, _ := evaluateBenchmarkCases(qualityTask("a"), qualityCases(), nil)
	b, _ := evaluateBenchmarkCases(qualityTask("b"), qualityCases(), nil)
	var metrics map[string]interface{}
	_ = json.Unmarshal([]byte(b.MetricsJSON), &metrics)
	delete(metrics, "conditions_policy")
	raw, _ := json.Marshal(metrics)
	b.MetricsJSON = string(raw)
	if got := CompareBenchmarkRuns(*a, *b); got["comparable"] != true || got["controlled_conditions"] != false {
		t.Fatalf("legacy hash certified controlled conditions: %+v", got)
	}
}
