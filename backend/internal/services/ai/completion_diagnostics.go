package ai

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

const CompletionDiagnosticsPolicy = "completion-budget-outcome-v1"

type completionDiagnosticKey struct{}
type completionDiagnosticContext struct {
	ID     string
	Output int
}

var completionDiagnosticSequence uint64

type completionAttemptDiagnostic struct {
	Output  int    `json:"effective_output_tokens"`
	Outcome string `json:"outcome"`
}

type completionRecoveryDiagnostic struct {
	Policy     string                        `json:"policy"`
	ID         string                        `json:"recovery_id"`
	Task       string                        `json:"task"`
	Stage      string                        `json:"stage"`
	Unit       string                        `json:"unit"`
	Configured int                           `json:"configured_output_tokens"`
	Attempts   []completionAttemptDiagnostic `json:"recovery_calls"`
	Outcome    string                        `json:"outcome"`
	BodyChars  int                           `json:"body_chars"`
}

func newCompletionRecoveryDiagnostic(ctx context.Context, configured int) *completionRecoveryDiagnostic {
	return &completionRecoveryDiagnostic{
		Policy: CompletionDiagnosticsPolicy,
		ID:     fmt.Sprintf("%x-%x", time.Now().UnixNano(), atomic.AddUint64(&completionDiagnosticSequence, 1)),
		Task:   llmTaskID(ctx), Stage: llmRequestMetadata(ctx).Stage, Unit: llmRequestMetadata(ctx).UnitID,
		Configured: configured,
	}
}

func completionDiagnosticFields(ctx context.Context) (string, int) {
	if ctx != nil {
		if value, ok := ctx.Value(completionDiagnosticKey{}).(completionDiagnosticContext); ok {
			return value.ID, value.Output
		}
	}
	return "", 0 // unknown, not a zero-token request
}

func completionResponseOutcome(response string, err error, truncated bool) string {
	if err != nil && !errors.Is(err, errEmptyCompletionTruncated) {
		return "request_failed"
	}
	if truncated || errors.Is(err, errEmptyCompletionTruncated) {
		if strings.TrimSpace(response) == "" {
			return "empty_truncated"
		}
		return "truncated"
	}
	if strings.TrimSpace(response) == "" {
		return "empty_content"
	}
	return "response_complete" // transport/body only; never a valid audit verdict
}

func (d *completionRecoveryDiagnostic) finish(response string, err error, truncated bool) {
	d.Outcome = completionResponseOutcome(response, err, truncated)
	d.BodyChars = utf8.RuneCountInString(response)
	// One recovery call may contain several transport retries. Physical SSE/body
	// summaries share recovery_id; do not sum these two levels as request counts.
	// No prompt, source, reasoning, response text, credentials or raw error is logged.
	raw, _ := json.Marshal(d)
	log.Printf("[LLM completion outcome] %s", raw)
}
