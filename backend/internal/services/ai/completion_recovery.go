package ai

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"
)

type completionTokensContextKey struct{}

const CompletionRecoveryPolicy = "sec-completion-recovery-v6-runaway-resample"

const (
	completionRecoveryStateLimit = 512
	completionRecoveryStateTTL   = 12 * time.Hour
)

type completionRecoveryState struct {
	highest int
	runaway bool // the unit's last reply ran out at the highest budget it could get
	updated time.Time
}

// Task-scoped numeric budgets and provider identity hashes only; no prompt, source,
// credential, reasoning text, or model response is retained here.
var completionRecoveryStates = struct {
	sync.Mutex
	entries map[string]completionRecoveryState
}{entries: make(map[string]completionRecoveryState)}

func completionRecoveryAdapterIdentity(ctx context.Context, adapter LLMAdapter) string {
	seed, seeded := deterministicSeedFromContext(ctx)
	identity := ""
	for depth := 0; adapter != nil && depth < 16; depth++ {
		switch a := adapter.(type) {
		case *budgetedAdapter:
			adapter = a.base
		case *concurrencyLimitedAdapter:
			adapter = a.base
		case *deterministicResponseCacheAdapter:
			adapter = a.base
		case *evidenceRecoveryRetryAdapter:
			adapter = a.base
		case *FatalLLMTrackingAdapter:
			if a.FatalError() != nil {
				return ""
			}
			adapter = a.base
		case *deterministicSeedAdapter:
			seed, seeded = a.seed, true
			adapter = a.base
		case *OpenAIAdapter:
			raw, _ := json.Marshal([]interface{}{a.Name(), a.baseURL, a.model, a.apiKey, a.params, a.streamResponses, a.disableThinking, seed, seeded})
			identity = fmt.Sprintf("%x", sha256.Sum256(raw))
			return identity
		default:
			return fmt.Sprintf("%s:seed=%d:seeded=%t", adapter.Name(), seed, seeded)
		}
	}
	return identity
}

func completionRecoveryScope(ctx context.Context, adapter LLMAdapter, budget PromptBudget) string {
	metadata := llmRequestMetadata(ctx)
	if adapter == nil || adapter.Name() != SECLLMProvider || llmTaskID(ctx) == "unscoped" || metadata.Stage == "" || metadata.UnitID == "" {
		return ""
	}
	identity := completionRecoveryAdapterIdentity(ctx, adapter)
	if identity == "" {
		return ""
	}
	scopeRaw, _ := json.Marshal([]interface{}{llmTaskID(ctx), metadata.Stage, metadata.UnitID, identity, budget.ContextWindow, budget.MaxOutput, budget.SafetyMargin})
	return fmt.Sprintf("%x", sha256.Sum256(scopeRaw))
}

func rememberedCompletionState(scope string) completionRecoveryState {
	if scope == "" {
		return completionRecoveryState{}
	}
	completionRecoveryStates.Lock()
	defer completionRecoveryStates.Unlock()
	state, ok := completionRecoveryStates.entries[scope]
	if !ok {
		return completionRecoveryState{}
	}
	if time.Since(state.updated) > completionRecoveryStateTTL {
		delete(completionRecoveryStates.entries, scope)
		return completionRecoveryState{}
	}
	return state
}

func rememberedCompletionRecovery(scope string) int {
	return rememberedCompletionState(scope).highest
}

func rememberCompletionRecovery(scope string, output int) {
	updateCompletionRecovery(scope, func(state *completionRecoveryState) {
		state.highest = max(state.highest, output)
	})
}

func rememberCompletionRunaway(scope string, runaway bool) {
	if !runaway && !rememberedCompletionState(scope).runaway {
		return // nothing to clear; do not create state for ordinary replies
	}
	updateCompletionRecovery(scope, func(state *completionRecoveryState) {
		state.runaway = runaway
	})
}

func updateCompletionRecovery(scope string, update func(*completionRecoveryState)) {
	if scope == "" {
		return
	}
	completionRecoveryStates.Lock()
	defer completionRecoveryStates.Unlock()
	now := time.Now()
	for key, state := range completionRecoveryStates.entries {
		if now.Sub(state.updated) > completionRecoveryStateTTL {
			delete(completionRecoveryStates.entries, key)
		}
	}
	state := completionRecoveryStates.entries[scope]
	update(&state)
	state.updated = now
	completionRecoveryStates.entries[scope] = state
	if len(completionRecoveryStates.entries) > completionRecoveryStateLimit {
		oldestKey, oldest := "", now
		for key, entry := range completionRecoveryStates.entries {
			if oldestKey == "" || entry.updated.Before(oldest) {
				oldestKey, oldest = key, entry.updated
			}
		}
		delete(completionRecoveryStates.entries, oldestKey)
	}
}

func forgetCompletionRecovery(scope string) {
	if scope == "" {
		return
	}
	completionRecoveryStates.Lock()
	delete(completionRecoveryStates.entries, scope)
	completionRecoveryStates.Unlock()
}

func requestCompletionTokens(ctx context.Context, configured int) int {
	if ctx != nil {
		if tokens, ok := ctx.Value(completionTokensContextKey{}).(int); ok && tokens > configured {
			return tokens
		}
	}
	return configured
}

// SEC's reasoning tokens share max_tokens with the final JSON body. Retrying
// the same exhausted 8192-token request as "format repair" cannot reliably
// repair it. Grow only an observed truncated scan call, with source unchanged,
// at most twice, bounded by the configured context and a 32K retry ceiling.
// Each retry traverses the normal fair limiter and token meter. No reasoning
// text becomes findings, and the operator's thinking mode is never changed.
func chatWithCompletionRecoveryObserved(ctx context.Context, adapter LLMAdapter, messages []Message, call func(context.Context, LLMAdapter, []Message) (string, error)) (string, error, bool) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return "", err, false
	}
	budget := AdapterPromptBudget(adapter)
	output := requestCompletionTokens(ctx, budget.MaxOutput)
	initialOutput := output
	ceiling := min(32768, budget.ContextWindow-budget.SafetyMargin-EstimateMessageTokens(messages))
	scope := completionRecoveryScope(ctx, adapter, budget)
	stageScope := completionStageScope(ctx, adapter, budget)
	if learned := learnedStageStartBudget(stageScope, output, ceiling); learned > output {
		log.Printf("[LLM completion recovery] task=%s stage=%s unit=%s event=stage_budget_learned output_tokens_before=%d output_tokens_after=%d", llmTaskID(ctx), llmRequestMetadata(ctx).Stage, llmRequestMetadata(ctx).UnitID, output, learned)
		output = learned
	}
	remembered := rememberedCompletionState(scope)
	if inherited := min(remembered.highest, ceiling); inherited > output {
		log.Printf("[LLM completion recovery] task=%s stage=%s unit=%s event=budget_inherited output_tokens_before=%d output_tokens_after=%d", llmTaskID(ctx), llmRequestMetadata(ctx).Stage, llmRequestMetadata(ctx).UnitID, output, inherited)
		output = inherited
	}
	if _, overridden := requestTemperatureOverride(ctx); remembered.runaway && !overridden {
		ctx = withRunawayResample(ctx)
		log.Printf("[LLM completion recovery] task=%s stage=%s unit=%s event=runaway_resample output_tokens=%d", llmTaskID(ctx), llmRequestMetadata(ctx).Stage, llmRequestMetadata(ctx).UnitID, output)
	}
	var prior string
	for attempt := 0; ; attempt++ {
		requestCtx := ctx
		if output > budget.MaxOutput {
			requestCtx = context.WithValue(ctx, completionTokensContextKey{}, output)
		}
		observedCtx, observation := observeCompletion(requestCtx)
		response, err := call(observedCtx, adapter, messages)
		truncated := observation.truncated || errors.Is(err, errEmptyCompletionTruncated)
		if errors.Is(err, errEmptyCompletionTruncated) {
			err = nil
		}
		if attempt == 0 && output > initialOutput && completionLimitRejected(err) {
			// A changed route may now reject an earlier accepted output budget.
			// Retry once at this caller's original budget without deleting source.
			forgetCompletionRecovery(scope)
			rejectStageBudget(stageScope, output)
			log.Printf("[LLM completion recovery] task=%s stage=%s unit=%s event=inherited_budget_rejected output_tokens_before=%d output_tokens_after=%d", llmTaskID(ctx), llmRequestMetadata(ctx).Stage, llmRequestMetadata(ctx).UnitID, output, initialOutput)
			output, ceiling = initialOutput, min(ceiling, initialOutput)
			continue
		}
		if attempt == 0 && err == nil {
			recordStageFirstAttempt(stageScope, output, truncated)
		}
		if err == nil && (truncated || output > budget.MaxOutput) {
			// Remember an accepted numeric budget, never a model failure or verdict.
			// Later calls still contact the provider so a recovered gateway can answer.
			rememberCompletionRecovery(scope, output)
		}
		if err == nil {
			// Only a reply that cannot get a larger budget marks the unit; the
			// next call of the unit (its repair) then samples a new trajectory.
			rememberCompletionRunaway(scope, truncated && output >= ceiling)
		}
		if attempt > 0 && completionLimitRejected(err) {
			// Provider output ceilings differ from context limits. Fall back to
			// existing batch/source recovery, never call the truncated result final.
			return prior, nil, true
		}
		if err != nil || !truncated || adapter == nil || adapter.Name() != SECLLMProvider || llmRequestMetadata(ctx).Stage == "" || attempt >= 2 || output >= ceiling {
			return response, err, truncated
		}
		prior = response
		next := min(ceiling, max(output+1024, output*2))
		log.Printf("[LLM completion recovery] task=%s stage=%s unit=%s output_tokens_before=%d output_tokens_after=%d reason=observed_truncation attempt=%d/2", llmTaskID(ctx), llmRequestMetadata(ctx).Stage, llmRequestMetadata(ctx).UnitID, output, next, attempt+1)
		output = next
	}
}

func completionLimitRejected(err error) bool {
	if err == nil {
		return false
	}
	text := strings.ToLower(err.Error())
	match := llmHTTPStatusPattern.FindStringSubmatch(text)
	return len(match) > 1 && (match[1] == "400" || match[1] == "422") &&
		(strings.Contains(text, "max_tokens") || strings.Contains(text, "max_completion_tokens") || strings.Contains(text, "max_output_tokens"))
}

func recoveryRequestFailureKind(err error) string {
	var queueErr *llmQueueTimeoutError
	if errors.As(err, &queueErr) {
		return "queue_stalled"
	}
	if isProviderRequestTimeout(err) {
		return "provider_timeout"
	}
	if IsRetryableGatewayError(err) || isTransientLLMError(err) {
		return "gateway_or_transport"
	}
	return "provider_error"
}
