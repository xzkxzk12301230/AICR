package ai

import (
	"context"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

type analyzerBatchContextKey struct{}
type analyzerTailContextKey struct{}
type analyzerTailBudgetKey struct{}
type analyzerTailBudget struct {
	mu   sync.Mutex
	used int
}

func withAnalyzerTailBudget(ctx context.Context) context.Context {
	if ctx.Value(analyzerTailBudgetKey{}) == nil {
		return context.WithValue(ctx, analyzerTailBudgetKey{}, &analyzerTailBudget{})
	}
	return ctx
}

func analyzerGatewayExperimentEnabled() bool {
	val := strings.TrimSpace(os.Getenv("AICR_ANALYZER_GATEWAY_TAIL_RETRY"))
	if val == "" {
		return true
	}
	return !strings.EqualFold(val, "false") && !strings.EqualFold(val, "0") && !strings.EqualFold(val, "off")
}

func analyzerGatewaySplitEnabled() bool {
	val := strings.TrimSpace(os.Getenv("AICR_ANALYZER_GATEWAY_SPLIT_RETRY"))
	if val == "" {
		return true
	}
	return !strings.EqualFold(val, "false") && !strings.EqualFold(val, "0") && !strings.EqualFold(val, "off")
}

func verificationInitialOutputSetting() int {
	n, err := strconv.Atoi(strings.TrimSpace(os.Getenv("AICR_VERIFICATION_INITIAL_OUTPUT_TOKENS")))
	if err != nil || (n != 8192 && n != 16384 && n != 32768 && n != 49152) {
		return 0
	}
	return n
}

// Capture the effective knobs, including disabled defaults, in scan snapshots
// so a comparison cannot silently mix output, split and tail experiments.
func RecoveryExperimentSettings() map[string]interface{} {
	return map[string]interface{}{
		"verification_initial_output_tokens": verificationInitialOutputSetting(),
		"analyzer_gateway_split_retry":       analyzerGatewaySplitEnabled(),
		"analyzer_gateway_tail_retry":        analyzerGatewayExperimentEnabled(),
		"reasoning_budget_field":             llmReasoningBudgetField(),
		"reasoning_budget_percent":           llmReasoningBudgetPercent(),
		"sse_idle_timeout_seconds":           int(llmSSEIdleTimeout().Seconds()),
	}
}

var analyzerGatewayTailDelay = 30 * time.Second

// At most one same-stage tail attempt, after ordinary batches. Original
// failures remain in diagnostics; only a successful Analyzer result replaces
// its partial flag. Confirmer success does not authorize this replacement.
func (a *AnalyzerAgent) gatewayTailExecute(ctx context.Context, input AgentInput, originalReason string) (*AgentOutput, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ctx = withAnalyzerTailBudget(ctx)
	budget := ctx.Value(analyzerTailBudgetKey{}).(*analyzerTailBudget)
	budget.mu.Lock()
	allowed := budget.used < 4
	if allowed {
		budget.used++
	}
	budget.mu.Unlock()
	if !allowed {
		return &AgentOutput{Findings: markAnalyzerRequestFailed(findingsNeedingReview(input.Findings, originalReason)), NextAgent: AgentConfirmer,
			Metadata: map[string]interface{}{"partial": true, "failed_batches": 1, "partial_reasons": []string{originalReason}, "gateway_tail_budget_exhausted": true}}, nil
	}
	timer := time.NewTimer(analyzerGatewayTailDelay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-timer.C:
	}
	ctx = context.WithValue(ctx, analyzerTailContextKey{}, true)
	out, err := a.Execute(ctx, input)
	if out != nil {
		if out.Metadata == nil {
			out.Metadata = map[string]interface{}{}
		}
		out.Metadata["gateway_tail_retry_attempted"] = 1
		out.Metadata["gateway_tail_original_failure"] = originalReason
		// Malformed/incomplete verification output is not a successful rerun
		// of the failed stage, even if the adapter itself returned HTTP 200.
		if metadataPositiveInt(out.Metadata["batch_retry_failed"]) > 0 {
			out.Metadata["partial"], out.Metadata["failed_batches"] = true, 1
			out.Metadata["partial_reasons"] = append(agentOutputPartialReasons(out), originalReason+"；尾批重试仍未得到完整验证输出")
		}
		partial, _ := agentOutputPartial(out)
		out.Metadata["gateway_tail_retry_recovered"] = 0
		if err == nil && !partial {
			out.Metadata["gateway_tail_retry_recovered"] = 1
		}
	}
	return out, err
}

func metadataPositiveInt(v interface{}) int {
	switch n := v.(type) {
	case int:
		return max(0, n)
	case float64:
		return max(0, int(n))
	}
	return 0
}

// Carry same-stage retry diagnostics through a split. Mixed non-gateway
// failures must not be relabelled as retryable transport failures.
func mergedAnalyzerSplitMetadata(outputs ...*AgentOutput) map[string]interface{} {
	metadata := mergedAgentPartialMetadata(outputs...)
	counts := map[string]int{}
	retryable, otherFailure := false, false
	for _, out := range outputs {
		if out == nil {
			otherFailure = true
			continue
		}
		mergeAnalyzerRecoveryCounts(counts, out.Metadata)
		if partial, _ := agentOutputPartial(out); partial {
			if out.Metadata["gateway_retryable"] == true {
				retryable = true
			} else {
				otherFailure = true
			}
		}
	}
	metadata = attachAnalyzerRecoveryMetadata(metadata, counts)
	if retryable && !otherFailure {
		metadata["gateway_retryable"] = true
	}
	return metadata
}
