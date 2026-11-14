package ai

import (
	"testing"

	configpkg "github.com/aicr/platform/internal/config"
	"github.com/aicr/platform/internal/models"
)

func TestApplyStoredLLMConfigKeepsZeroTemperature(t *testing.T) {
	runtime := RuntimeConfig{Temperature: 0.2}
	applyStoredLLMConfig(&runtime, models.LLMConfig{Temperature: 0})
	if runtime.Temperature != 0 {
		t.Fatalf("temperature = %v, want 0", runtime.Temperature)
	}
}

func TestAgentRuntimeConfigPreservesInputBudget(t *testing.T) {
	previous := configpkg.Config
	configpkg.Config = &configpkg.AppConfig{AIAgentConcurrency: 2}
	t.Cleanup(func() { configpkg.Config = previous })
	runtime := AgentRuntimeConfig(RuntimeConfig{
		ContextWindow:    32000,
		MaxTokens:        27000,
		Temperature:      0.8,
		TopP:             0.4,
		FrequencyPenalty: 0.6,
		PresencePenalty:  0.7,
	})
	if runtime.MaxTokens != 8000 {
		t.Fatalf("agent max tokens = %d, want 8000", runtime.MaxTokens)
	}
	if runtime.Temperature != 0 || runtime.TopP != 1 || runtime.FrequencyPenalty != 0 || runtime.PresencePenalty != 0 || !runtime.Deterministic {
		t.Fatalf("agent generation parameters are not deterministic: %#v", runtime)
	}
	if budget := PromptBudgetForRuntime(runtime); budget.MaxInput < 20000 {
		t.Fatalf("agent input budget remained too small: %#v", budget)
	}
	low := AgentRuntimeConfig(RuntimeConfig{ContextWindow: 8192, MaxTokens: 700})
	if low.MaxTokens != 2048 {
		t.Fatalf("backend-derived output limit = %d, want 2048", low.MaxTokens)
	}
	if got := AgentRuntimeConfig(RuntimeConfig{Concurrent: 5}).Concurrent; got != 2 {
		t.Fatalf("agent concurrency = %d, want safe cap 2", got)
	}
}

func TestDynamicMaxOutputTokens(t *testing.T) {
	tests := []struct {
		contextWindow int
		want          int
	}{
		{contextWindow: 4096, want: 1024},
		{contextWindow: 8192, want: 2048},
		{contextWindow: 16384, want: 4096},
		{contextWindow: 32768, want: 8192},
		{contextWindow: 128000, want: 16384},
		{contextWindow: 0, want: 8192},
		{contextWindow: 1024, want: 8192},
	}
	for _, test := range tests {
		if got := DynamicMaxOutputTokens(test.contextWindow); got != test.want {
			t.Errorf("DynamicMaxOutputTokens(%d) = %d, want %d", test.contextWindow, got, test.want)
		}
	}
}

func TestApplyStoredLLMConfigIgnoresLegacyMaxTokens(t *testing.T) {
	runtime := RuntimeConfig{ContextWindow: 32768, MaxTokens: 4096}
	applyStoredLLMConfig(&runtime, models.LLMConfig{ContextWindow: 8192, MaxTokens: 27000})
	if runtime.ContextWindow != 8192 || runtime.MaxTokens != 2048 {
		t.Fatalf("stored token budget was not normalized: %#v", runtime)
	}
}

func TestEmbeddingConcurrencyIsIndependentFromLLMConcurrency(t *testing.T) {
	runtime := RuntimeConfig{Concurrent: 9, EmbeddingConcurrent: 7}
	applyStoredLLMConfig(&runtime, models.LLMConfig{
		Concurrent:          4,
		EmbeddingConcurrent: 3,
	})
	if runtime.Concurrent != 4 || runtime.EmbeddingConcurrent != 3 {
		t.Fatalf("stored concurrency settings were not applied independently: %#v", runtime)
	}

	previous := configpkg.Config
	configpkg.Config = &configpkg.AppConfig{AIAgentConcurrency: 2}
	t.Cleanup(func() { configpkg.Config = previous })
	agentRuntime := AgentRuntimeConfig(runtime)
	if agentRuntime.Concurrent != 2 {
		t.Fatalf("agent LLM concurrency = %d, want 2", agentRuntime.Concurrent)
	}
	if agentRuntime.EmbeddingConcurrent != 3 {
		t.Fatalf("agent cap changed embedding concurrency to %d, want 3", agentRuntime.EmbeddingConcurrent)
	}
}

func TestStoredAgentPerformanceAndStageModelsAreApplied(t *testing.T) {
	runtime := RuntimeConfig{Model: "default-model", Concurrent: 12}
	applyStoredLLMConfig(&runtime, models.LLMConfig{
		ScannerModel: "fast-model", AnalyzerModel: "strong-model", ConfirmerModel: "review-model",
		AgentPerTaskConcurrent: 3, AgentPerTaskBurst: 6, AgentRequestsPerSecond: 7.5, ScannerBatchMax: 18,
	})
	if runtime.ScannerModel != "fast-model" || runtime.AnalyzerModel != "strong-model" || runtime.ConfirmerModel != "review-model" {
		t.Fatalf("stage model routing was not restored: %#v", runtime)
	}
	if runtime.PerTaskConcurrent != 3 || runtime.PerTaskBurst != 6 || runtime.RequestsPerSecond != 7.5 || runtime.ScannerBatchMax != 18 {
		t.Fatalf("agent performance controls were not restored: %#v", runtime)
	}
}
