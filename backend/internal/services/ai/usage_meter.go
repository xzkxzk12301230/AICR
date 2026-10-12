package ai

import (
	"context"
	"log"
	"strings"
	"sync"
	"time"
)

// LLMTokenUsage represents one provider request, including retries. Estimated
// fields are separate from provider-reported values so dashboards do not imply
// billing-level precision when an API omits usage metadata.
type LLMTokenUsage struct {
	OccurredAt      time.Time
	TaskID          string
	Stage           string
	Provider        string
	Model           string
	InputTokens     int64
	OutputTokens    int64
	InputEstimated  bool
	OutputEstimated bool
	Stream          bool
}

var llmUsageSink struct {
	sync.RWMutex
	record func(LLMTokenUsage) error
}

// SetLLMUsageRecorder registers the persistence boundary without coupling the
// AI transport package to GORM or the database package.
func SetLLMUsageRecorder(recorder func(LLMTokenUsage) error) {
	llmUsageSink.Lock()
	llmUsageSink.record = recorder
	llmUsageSink.Unlock()
}

func buildLLMTokenUsage(ctx context.Context, provider, model string, messages []Message, content string, input, output int, stream bool) LLMTokenUsage {
	entry := LLMTokenUsage{
		OccurredAt: time.Now().UTC(),
		TaskID:     llmTaskID(ctx),
		Stage:      llmRequestMetadata(ctx).Stage,
		Provider:   strings.TrimSpace(provider),
		Model:      strings.TrimSpace(model),
		Stream:     stream,
	}
	if input > 0 {
		entry.InputTokens = int64(input)
	} else {
		entry.InputTokens = int64(EstimateMessageTokens(messages))
		entry.InputEstimated = true
	}
	if output > 0 {
		entry.OutputTokens = int64(output)
	} else {
		entry.OutputTokens = int64(EstimateTextTokens(content))
		entry.OutputEstimated = true
	}
	return entry
}

func recordLLMTokenUsage(ctx context.Context, provider, model string, messages []Message, content string, input, output int, stream bool) {
	recordLLMTokenUsageWithReasoning(ctx, provider, model, messages, content, input, output, 0, stream)
}

func recordLLMTokenUsageWithReasoning(ctx context.Context, provider, model string, messages []Message, content string, input, output, reasoningEstimate int, stream bool) {
	llmUsageSink.RLock()
	recorder := llmUsageSink.record
	llmUsageSink.RUnlock()
	if recorder == nil {
		return
	}
	entry := buildLLMTokenUsage(ctx, provider, model, messages, content, input, output, stream)
	if output <= 0 && reasoningEstimate > 0 {
		entry.OutputTokens += int64(reasoningEstimate)
		entry.OutputEstimated = true
	}
	if err := recorder(entry); err != nil {
		// Metering must never fail an otherwise successful scan.
		log.Printf("[LLM usage] persistence failed provider=%s model=%s task=%s: %v", entry.Provider, entry.Model, entry.TaskID, err)
	}
}
