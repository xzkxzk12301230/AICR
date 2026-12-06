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

const CompletionRecoveryPolicy = "sec-completion-recovery-v14-escalate-to-standard-before-no-thinking"

const (
	completionRecoveryStateLimit     = 4096
	completionRecoveryStateTTL       = 12 * time.Hour
	adaptiveThinkingDisableThreshold = 2
)

type adaptiveThinkingState struct {
	consecutiveEmpty int
	updated          time.Time
}

var adaptiveThinkingStates = struct {
	sync.Mutex
	entries map[string]adaptiveThinkingState
}{entries: make(map[string]adaptiveThinkingState)}

func adaptiveThinkingScope(ctx context.Context, adapter LLMAdapter) string {
	taskID := strings.TrimSpace(llmTaskID(ctx))
	stage := strings.TrimSpace(llmRequestMetadata(ctx).Stage)
	if !supportsCompatibleCompletionRecovery(adapter) || taskID == "" || taskID == "unscoped" || stage == "" {
		return ""
	}
	modelKey := ""
	if oa := unwrapOpenAIAdapter(adapter); oa != nil && strings.TrimSpace(oa.model) != "" {
		modelKey = oa.Name() + "|" + strings.TrimSpace(oa.baseURL) + "|" + strings.TrimSpace(oa.model)
	} else {
		modelKey = completionRecoveryAdapterIdentity(ctx, adapter)
	}
	if modelKey == "" {
		return ""
	}
	raw, _ := json.Marshal([]string{"adaptive-thinking-v1", taskID, stage, modelKey})
	return fmt.Sprintf("%x", sha256.Sum256(raw))
}

func adaptiveThinkingConsecutiveCount(scope string) int {
	if scope == "" {
		return 0
	}
	adaptiveThinkingStates.Lock()
	defer adaptiveThinkingStates.Unlock()
	state, ok := adaptiveThinkingStates.entries[scope]
	if !ok {
		return 0
	}
	if time.Since(state.updated) > completionRecoveryStateTTL {
		delete(adaptiveThinkingStates.entries, scope)
		return 0
	}
	return state.consecutiveEmpty
}

func recordAdaptiveThinkingExhaustion(scope string) int {
	if scope == "" {
		return 0
	}
	adaptiveThinkingStates.Lock()
	defer adaptiveThinkingStates.Unlock()
	now := time.Now()
	for key, entry := range adaptiveThinkingStates.entries {
		if now.Sub(entry.updated) > completionRecoveryStateTTL {
			delete(adaptiveThinkingStates.entries, key)
		}
	}
	state := adaptiveThinkingStates.entries[scope]
	state.consecutiveEmpty++
	state.updated = now
	adaptiveThinkingStates.entries[scope] = state
	if len(adaptiveThinkingStates.entries) > completionRecoveryStateLimit {
		oldestKey, oldest := "", now
		for key, entry := range adaptiveThinkingStates.entries {
			if oldestKey == "" || entry.updated.Before(oldest) {
				oldestKey, oldest = key, entry.updated
			}
		}
		delete(adaptiveThinkingStates.entries, oldestKey)
	}
	return state.consecutiveEmpty
}

func resetAdaptiveThinkingExhaustion(scope string, force bool) {
	if scope == "" {
		return
	}
	adaptiveThinkingStates.Lock()
	defer adaptiveThinkingStates.Unlock()
	state, ok := adaptiveThinkingStates.entries[scope]
	if !ok {
		return
	}
	if !force && state.consecutiveEmpty >= adaptiveThinkingDisableThreshold {
		return
	}
	delete(adaptiveThinkingStates.entries, scope)
}

func shouldAdaptivePreDisableThinking(ctx context.Context, adapter LLMAdapter, adaptiveScope, route string) (bool, int) {
	if adaptiveScope == "" || !strings.EqualFold(strings.TrimSpace(llmRequestMetadata(ctx).Stage), "business_chain_audit") {
		return false, 0
	}
	if thinkingDisabledRequested(ctx) || adapterRouteThinkingSwitchUnusable(adapter, route) {
		return false, 0
	}
	count := adaptiveThinkingConsecutiveCount(adaptiveScope)
	return count >= adaptiveThinkingDisableThreshold, count
}

func isTransientStreamTransportError(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	raw := err.Error()
	if strings.Contains(raw, "checkpoint_write_failed:") || strings.Contains(raw, "gateway_content_reset:") {
		return false
	}
	if IsContextOverflow(err) || IsFatalLLMProviderError(err) {
		return false
	}
	lower := strings.ToLower(raw)
	for _, marker := range []string{
		"read tcp",
		"connection reset",
		"forcibly closed",
		"wsarecv",
		"unexpected eof",
		"server sent goaway",
		"client connection lost",
		"stream error:",
		"broken pipe",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func callWithMidStreamTransportRetry(ctx context.Context, adapter LLMAdapter, messages []Message, call func(context.Context, LLMAdapter, []Message) (string, error)) (string, error) {
	response, err := call(ctx, adapter, messages)
	if err == nil || ctx.Err() != nil || isTransientLLMError(err) || !isTransientStreamTransportError(err) {
		return response, err
	}
	delays := llmTransientRetryDelays
	for retry := 0; retry < len(delays); retry++ {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		delay := delays[retry]
		metadata := llmRequestMetadata(ctx)
		providerName := "llm"
		if adapter != nil {
			providerName = adapter.Name()
		}
		log.Printf("[LLM retry] task=%s stage=%s unit=%s provider=%s transient_stream_error=%q attempt=%d/%d delay=%s", llmTaskID(ctx), metadata.Stage, metadata.UnitID, providerName, compactLLMLogError(err), retry+2, len(delays)+1, delay)
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return "", ctx.Err()
		case <-timer.C:
		}
		if observed, ok := ctx.Value(completionObservationContextKey{}).(*completionObservation); ok && observed != nil {
			observed.truncated = false
			observed.reasoningChars = 0
		}
		response, err = call(ctx, adapter, messages)
		if err == nil || ctx.Err() != nil || isTransientLLMError(err) || !isTransientStreamTransportError(err) {
			return response, err
		}
	}
	return response, err
}

type completionRecoveryState struct {
	highest    int
	runaway    bool // the unit's last reply ran away (see chatWithCompletionRecoveryObserved)
	directJSON bool // this unit recovered an empty reasoning-only response with valid JSON
	updated    time.Time
}

// Task-scoped numeric budgets and provider identity hashes only; no prompt, source,
// credential, reasoning text, or model response is retained here.
var completionRecoveryStates = struct {
	sync.Mutex
	entries map[string]completionRecoveryState
}{entries: make(map[string]completionRecoveryState)}

var initialOutputBudgetLogStates = struct {
	sync.Mutex
	entries map[string]time.Time
}{entries: make(map[string]time.Time)}

func shouldLogInitialOutputBudgetOnce(taskID, stage string) bool {
	key := strings.TrimSpace(taskID) + "|" + strings.TrimSpace(stage)
	now := time.Now()
	initialOutputBudgetLogStates.Lock()
	defer initialOutputBudgetLogStates.Unlock()
	if loggedAt, ok := initialOutputBudgetLogStates.entries[key]; ok {
		if now.Sub(loggedAt) <= completionRecoveryStateTTL {
			return false
		}
	}
	for k, ts := range initialOutputBudgetLogStates.entries {
		if now.Sub(ts) > completionRecoveryStateTTL {
			delete(initialOutputBudgetLogStates.entries, k)
		}
	}
	if len(initialOutputBudgetLogStates.entries) >= completionRecoveryStateLimit {
		oldestKey, oldest := "", now
		for k, ts := range initialOutputBudgetLogStates.entries {
			if oldestKey == "" || ts.Before(oldest) {
				oldestKey, oldest = k, ts
			}
		}
		if oldestKey != "" {
			delete(initialOutputBudgetLogStates.entries, oldestKey)
		}
	}
	initialOutputBudgetLogStates.entries[key] = now
	return true
}

func completionRecoveryAdapterIdentity(ctx context.Context, adapter LLMAdapter) string {
	seed, seeded := deterministicSeedFromContext(ctx)
	identity := ""
	for depth := 0; adapter != nil && depth < 16; depth++ {
		switch a := adapter.(type) {
		case *businessChainBudgetAdapter:
			adapter = a.LLMAdapter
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
		case *llmReplayAdapter:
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

func canonicalCompletionUnitID(unitID string) string {
	unitID = strings.TrimSpace(unitID)
	idx := strings.LastIndex(unitID, "-evidence-")
	if idx <= 0 {
		return unitID
	}
	suffix := unitID[idx+len("-evidence-"):]
	if len(suffix) == 0 {
		return unitID
	}
	for i := 0; i < len(suffix); i++ {
		if suffix[i] < '0' || suffix[i] > '9' {
			return unitID
		}
	}
	return unitID[:idx]
}

func completionRecoveryScope(ctx context.Context, adapter LLMAdapter, budget PromptBudget) string {
	metadata := llmRequestMetadata(ctx)
	unitID := canonicalCompletionUnitID(metadata.UnitID)
	if !supportsCompatibleCompletionRecovery(adapter) || llmTaskID(ctx) == "unscoped" || metadata.Stage == "" || unitID == "" {
		return ""
	}
	identity := completionRecoveryAdapterIdentity(ctx, adapter)
	if identity == "" {
		return ""
	}
	scopeRaw, _ := json.Marshal([]interface{}{llmTaskID(ctx), metadata.Stage, unitID, identity, budget.ContextWindow, budget.MaxOutput, budget.SafetyMargin})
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

// Output time on the SEC route is linear in tokens, but the rate depends on
// gateway load: about 5 ms per token on 2026-10-13, 7-10 ms at the median on
// 2026-10-14, when a 64K resample produced ~51K tokens in 900 s (17.6 ms per
// token) and timed out. The largest output budget is what the request timeout
// can deliver at that loaded rate, in 16K steps, never below the former fixed
// 32K and never above 64K: 900 s gives 48K and 1200 s gives 64K. Learned starts
// stay at or below 32K so ordinary requests never carry it.
const (
	completionStandardCeiling  = 32768
	completionMaxCeiling       = 65536
	completionSlowestTokenTime = 18 * time.Millisecond
)

func completionTimeoutCeiling(timeout time.Duration) int {
	if timeout <= 0 {
		return completionStandardCeiling
	}
	tokens := int(timeout/completionSlowestTokenTime) / 16384 * 16384
	return min(completionMaxCeiling, max(completionStandardCeiling, tokens))
}

type requestTimeoutProvider interface {
	RequestTimeout() time.Duration
}

// The tightest timeout on the adapter chain bounds every request.
func completionRequestTimeout(adapter LLMAdapter) time.Duration {
	var timeout time.Duration
	for depth := 0; adapter != nil && depth < 16; depth++ {
		if provider, ok := adapter.(requestTimeoutProvider); ok {
			if limit := provider.RequestTimeout(); limit > 0 && (timeout == 0 || limit < timeout) {
				timeout = limit
			}
		}
		switch a := adapter.(type) {
		case *businessChainBudgetAdapter:
			adapter = a.LLMAdapter
		case *budgetedAdapter:
			adapter = a.base
		case *concurrencyLimitedAdapter:
			if a.requestTimeout > 0 && (timeout == 0 || a.requestTimeout < timeout) {
				timeout = a.requestTimeout
			}
			adapter = a.base
		case *deterministicResponseCacheAdapter:
			adapter = a.base
		case *evidenceRecoveryRetryAdapter:
			adapter = a.base
		case *FatalLLMTrackingAdapter:
			adapter = a.base
		case *deterministicSeedAdapter:
			adapter = a.base
		case *llmReplayAdapter:
			adapter = a.base
		default:
			return timeout
		}
	}
	return timeout
}

// Per route (provider identity hash), what the route turned out not to
// support: an output budget above 32K (refused, or not delivered within the
// request timeout), or answering without thinking.
var completionRouteLimits = struct {
	sync.Mutex
	beyondStandardUnavailable map[string]time.Time
	thinkingSwitchUnusable    map[string]time.Time
}{beyondStandardUnavailable: map[string]time.Time{}, thinkingSwitchUnusable: map[string]time.Time{}}

func routeLimitMarked(entries map[string]time.Time, route string) bool {
	if route == "" {
		return false
	}
	completionRouteLimits.Lock()
	defer completionRouteLimits.Unlock()
	marked, ok := entries[route]
	if ok && time.Since(marked) > completionRecoveryStateTTL {
		delete(entries, route)
		return false
	}
	return ok
}

func markRouteLimit(entries map[string]time.Time, route string) {
	if route == "" {
		return
	}
	completionRouteLimits.Lock()
	defer completionRouteLimits.Unlock()
	if len(entries) >= completionRecoveryStateLimit {
		for key := range entries {
			delete(entries, key)
			break
		}
	}
	entries[route] = time.Now()
}

func completionOutputCeiling(adapter LLMAdapter, route string) int {
	ceiling := completionTimeoutCeiling(completionRequestTimeout(adapter))
	if routeLimitMarked(completionRouteLimits.beyondStandardUnavailable, route) {
		ceiling = min(ceiling, completionStandardCeiling)
	}
	if capTokens := adapterRouteOutputCeilingCap(adapter); capTokens > 0 {
		ceiling = min(ceiling, capTokens)
	}
	return ceiling
}

// SEC's reasoning tokens share max_tokens with the final JSON body. Retrying
// the same exhausted 8192-token request as "format repair" cannot reliably
// repair it. Grow only an observed truncated scan call, with source unchanged,
// keeping thinking enabled up to 32K (standard). Above 32K only a reply whose
// answer had already begun is continued, once, up to the timeout ceiling. If a
// structured-JSON reply still exhausts 32K+ on reasoning alone with no body,
// ask the route to answer without thinking; if the route cannot switch
// thinking off or the ceiling is exhausted, it is a runaway and the unit's
// next call samples a new trajectory at the ceiling. Each retry traverses the
// normal fair limiter and token meter. No reasoning text becomes findings.
func chatWithCompletionRecoveryObserved(ctx context.Context, adapter LLMAdapter, messages []Message, call func(context.Context, LLMAdapter, []Message) (string, error)) (finalResponse string, finalErr error, finalTruncated bool) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return "", err, false
	}
	budget := AdapterPromptBudget(adapter)
	diagnostic := newCompletionRecoveryDiagnostic(ctx, budget.MaxOutput)
	defer func() { diagnostic.finish(finalResponse, finalErr, finalTruncated) }()
	output := requestCompletionTokens(ctx, budget.MaxOutput)
	initialOutput := output
	scope := completionRecoveryScope(ctx, adapter, budget)
	stageScope := completionStageScope(ctx, adapter, budget)
	route := ""
	if scope != "" {
		route = completionRecoveryAdapterIdentity(ctx, adapter)
	}
	ceiling := min(completionOutputCeiling(adapter, route), budget.ContextWindow-budget.SafetyMargin-EstimateMessageTokens(messages))
	standard := min(completionStandardCeiling, ceiling)
	if start := verificationInitialOutput(ctx, adapter, messages, output, ceiling); start > output {
		taskID := llmTaskID(ctx)
		stage := llmRequestMetadata(ctx).Stage
		if shouldLogInitialOutputBudgetOnce(taskID, stage) {
			log.Printf("[LLM budget] task=%s stage=%s event=initial_output_budget output_tokens_before=%d output_tokens_after=%d", taskID, stage, output, start)
		}
		output = start
	}
	baseOutput := output
	if learned := learnedStageStartBudget(stageScope, output, standard); learned > output {
		log.Printf("[LLM completion recovery] task=%s stage=%s unit=%s event=stage_budget_learned output_tokens_before=%d output_tokens_after=%d", llmTaskID(ctx), llmRequestMetadata(ctx).Stage, llmRequestMetadata(ctx).UnitID, output, learned)
		output = learned
	}
	remembered := rememberedCompletionState(scope)
	if inherited := min(remembered.highest, ceiling); inherited > output {
		log.Printf("[LLM completion recovery] task=%s stage=%s unit=%s event=budget_inherited output_tokens_before=%d output_tokens_after=%d", llmTaskID(ctx), llmRequestMetadata(ctx).Stage, llmRequestMetadata(ctx).UnitID, output, inherited)
		output = inherited
	}
	adaptiveScope := adaptiveThinkingScope(ctx, adapter)
	adaptivePreDisabled, adaptiveCount := false, 0
	if scope != "" {
		adaptivePreDisabled, adaptiveCount = shouldAdaptivePreDisableThinking(ctx, adapter, adaptiveScope, route)
	}
	reuseDirect := ((remembered.directJSON && output >= standard) || adaptivePreDisabled) &&
		thinkingFirstRecoveryEligible(ctx, adapter, scope, route)
	if adaptivePreDisabled && reuseDirect {
		log.Printf("[LLM completion recovery] task=%s stage=%s unit=%s event=adaptive_thinking_predisabled consecutive=%d output_tokens=%d", llmTaskID(ctx), llmRequestMetadata(ctx).Stage, llmRequestMetadata(ctx).UnitID, adaptiveCount, output)
	}
	if _, overridden := requestTemperatureOverride(ctx); remembered.runaway && !overridden {
		// A new trajectory also gets the largest budget the timeout allows.
		ctx = withRunawayResample(ctx)
		output = max(output, ceiling)
		log.Printf("[LLM completion recovery] task=%s stage=%s unit=%s event=runaway_resample output_tokens=%d", llmTaskID(ctx), llmRequestMetadata(ctx).Stage, llmRequestMetadata(ctx).UnitID, output)
	}
	oa := unwrapOpenAIAdapter(adapter)
	multiDialectIgnore := oa != nil && oa.Name() == "openai" && !oa.singleAttempt
	dialectIgnores := 0
	var prior string
	// thinkingFirstTried: the empty-truncation thinking-disabled retry was
	// sent; thinkingFirstPending: its reply is the one being handled now.
	thinkingFirstTried, thinkingFirstPending := false, false
	attempt1EmptyThinkingFirst := false
	for attempt := 0; ; attempt++ {
		requestCtx := ctx
		if reuseDirect {
			requestCtx = withThinkingDisabled(requestCtx)
		}
		if output > budget.MaxOutput {
			requestCtx = context.WithValue(requestCtx, completionTokensContextKey{}, output)
		}
		sentDialect := ThinkingDialectChatTemplateKwargs
		if oa != nil && thinkingDisabledRequested(requestCtx) {
			sentDialect, _ = currentRouteThinkingDialect(oa)
		}
		requestCtx = context.WithValue(requestCtx, completionDiagnosticKey{}, completionDiagnosticContext{ID: diagnostic.ID, Output: output})
		noteLLMRecoveryAttempt(requestCtx)
		observedCtx, observation := observeCompletion(requestCtx)
		callStart := time.Now()
		response, err := callWithMidStreamTransportRetry(observedCtx, adapter, messages, call)
		noteLLMCallFallbackDuration(requestCtx, time.Since(callStart))
		truncated := observation.truncated || errors.Is(err, errEmptyCompletionTruncated)
		reasoningSpent := observation.reasoningChars > 0 || observation.reportedReasoningTokens != nil && *observation.reportedReasoningTokens > 0
		diagnostic.Attempts = append(diagnostic.Attempts, completionAttemptDiagnostic{Output: output, Outcome: completionResponseOutcome(response, err, truncated)})
		if errors.Is(err, errEmptyCompletionTruncated) {
			err = nil
		}
		if reuseDirect {
			reuseDirect = false
			if err == nil && !truncated && structuredCompletionJSON(response) {
				if reasoningSpent && !(multiDialectIgnore && sentDialect == ThinkingDialectReasoningEffortLow) {
					if multiDialectIgnore {
						if _, usable := advanceRouteThinkingDialect(oa, sentDialect, true); !usable {
							markRouteThinkingSwitchUnusable(oa)
							markRouteLimit(completionRouteLimits.thinkingSwitchUnusable, route)
						}
					} else {
						markRouteLimit(completionRouteLimits.thinkingSwitchUnusable, route)
					}
				}
				return response, nil, false
			}
			if reasoningSpent {
				if err == nil && multiDialectIgnore && dialectIgnores < 2 {
					if _, usable := advanceRouteThinkingDialect(oa, sentDialect, true); usable {
						dialectIgnores++
						reuseDirect = true
						continue
					}
					markRouteThinkingSwitchUnusable(oa)
				}
				markRouteLimit(completionRouteLimits.thinkingSwitchUnusable, route)
			}
			if adaptivePreDisabled {
				resetAdaptiveThinkingExhaustion(adaptiveScope, true)
				adaptivePreDisabled = false
			}
			updateCompletionRecovery(scope, func(s *completionRecoveryState) { s.directJSON = false })
			if err != nil && !completionLimitRejected(err) && !thinkingParameterRejected(err) {
				return response, err, truncated
			}
			if thinkingParameterRejected(err) && !completionLimitRejected(err) {
				markRouteLimit(completionRouteLimits.thinkingSwitchUnusable, route)
			}
			attempt = -1
			continue // resume the ordinary thinking path for this unit
		}
		if thinkingDisabledRequested(ctx) && !thinkingFirstPending {
			allDialectsExhausted := !multiDialectIgnore
			if err == nil && observation.reasoningChars > 0 && multiDialectIgnore {
				if sentDialect != ThinkingDialectReasoningEffortLow {
					if truncated || strings.TrimSpace(response) == "" {
						if dialectIgnores < 2 {
							if _, usable := advanceRouteThinkingDialect(oa, sentDialect, true); usable {
								dialectIgnores++
								continue
							}
						}
						markRouteThinkingSwitchUnusable(oa)
						allDialectsExhausted = true
					} else {
						if _, usable := advanceRouteThinkingDialect(oa, sentDialect, true); !usable {
							markRouteThinkingSwitchUnusable(oa)
							allDialectsExhausted = true
						}
					}
				} else if truncated || strings.TrimSpace(response) == "" {
					advanceRouteThinkingDialect(oa, sentDialect, true)
					markRouteThinkingSwitchUnusable(oa)
					allDialectsExhausted = true
				}
			}
			effectiveReasoning := observation.reasoningChars
			if multiDialectIgnore && sentDialect == ThinkingDialectReasoningEffortLow && err == nil && !truncated && strings.TrimSpace(response) != "" {
				effectiveReasoning = 0
			}
			return finishThinkingDisabledFallback(ctx, scope, route, prior, response, err, truncated, effectiveReasoning, allDialectsExhausted)
		}
		if thinkingFirstPending {
			allDialectsExhausted := !multiDialectIgnore
			if err == nil && observation.reasoningChars > 0 && multiDialectIgnore {
				if sentDialect != ThinkingDialectReasoningEffortLow {
					if truncated || strings.TrimSpace(response) == "" {
						if dialectIgnores < 2 {
							if _, usable := advanceRouteThinkingDialect(oa, sentDialect, true); usable {
								dialectIgnores++
								continue
							}
						}
						markRouteThinkingSwitchUnusable(oa)
						allDialectsExhausted = true
					} else {
						if _, usable := advanceRouteThinkingDialect(oa, sentDialect, true); !usable {
							markRouteThinkingSwitchUnusable(oa)
							allDialectsExhausted = true
						}
					}
				} else if truncated || strings.TrimSpace(response) == "" {
					advanceRouteThinkingDialect(oa, sentDialect, true)
					markRouteThinkingSwitchUnusable(oa)
					allDialectsExhausted = true
				}
			}
			thinkingFirstPending = false
			allowEffortReasoning := multiDialectIgnore && sentDialect == ThinkingDialectReasoningEffortLow && err == nil && !truncated && strings.TrimSpace(response) != ""
			effectiveReasoning := observation.reasoningChars
			if allowEffortReasoning {
				effectiveReasoning = 0
			}
			response, err, truncated = finishThinkingDisabledFallback(ctx, scope, route, prior, response, err, truncated, effectiveReasoning, allDialectsExhausted)
			recoveredEmptyViaThinkingFirst := err == nil && !truncated && (!reasoningSpent || allowEffortReasoning) &&
				(structuredCompletionJSON(response) || strings.TrimSpace(response) != "")
			if attempt1EmptyThinkingFirst && recoveredEmptyViaThinkingFirst && !adapterRouteThinkingSwitchUnusable(adapter, route) {
				newCount := recordAdaptiveThinkingExhaustion(adaptiveScope)
				log.Printf("[LLM completion recovery] task=%s stage=%s unit=%s event=adaptive_thinking_exhaustion_recorded consecutive=%d", llmTaskID(ctx), llmRequestMetadata(ctx).Stage, llmRequestMetadata(ctx).UnitID, newCount)
			}
			attempt1EmptyThinkingFirst = false
			if output >= standard && err == nil && !truncated && (!reasoningSpent || allowEffortReasoning) && structuredCompletionJSON(response) {
				updateCompletionRecovery(scope, func(s *completionRecoveryState) {
					s.directJSON = true
					s.highest = max(s.highest, output)
				})
			}
			switch {
			case err != nil || !truncated:
				return response, err, truncated
			case strings.TrimSpace(response) != "" && effectiveReasoning == 0:
				// The answer began without thinking but needs more room:
				// escalate below with thinking still disabled.
			default:
				// The route refused or ignored the switch, or still produced
				// nothing: resume the thinking path where the first reply left
				// it, exactly as before this retry existed.
				ctx = context.WithValue(ctx, thinkingDisabledContextKey{}, false)
				response, err, truncated = prior, nil, true
			}
		}
		if err != nil && ctx.Err() == nil && isProviderRequestTimeout(err) && supportsCompatibleCompletionRecovery(adapter) {
			streamingThinkingTimeout := output >= completionStandardCeiling &&
				observation.reasoningChars > 0 &&
				strings.TrimSpace(response) == "" &&
				!errors.Is(err, errLLMStreamIdle) &&
				!isConnectOrHeaderTimeoutError(err) &&
				!thinkingFirstTried &&
				thinkingFirstRecoveryEligible(ctx, adapter, scope, route)
			if output > completionStandardCeiling || streamingThinkingTimeout {
				// The route could not deliver this budget within the request
				// timeout: the reply was still being generated. Treat it as a
				// runaway/truncation so the unit's fallbacks (including
				// thinkingFirst enable_thinking:false at 32K+) still apply, and
				// keep this route at 32K when budgets above 32K time out.
				if output > completionStandardCeiling {
					markRouteLimit(completionRouteLimits.beyondStandardUnavailable, route)
					ceiling = output
				}
				if streamingThinkingTimeout {
					reasoningSpent = true
					log.Printf("[LLM completion recovery] task=%s stage=%s unit=%s event=streaming_thinking_timeout output_tokens=%d reasoning_chars=%d", llmTaskID(ctx), llmRequestMetadata(ctx).Stage, llmRequestMetadata(ctx).UnitID, output, observation.reasoningChars)
				} else {
					log.Printf("[LLM completion recovery] task=%s stage=%s unit=%s event=ceiling_timeout output_tokens=%d", llmTaskID(ctx), llmRequestMetadata(ctx).Stage, llmRequestMetadata(ctx).UnitID, output)
				}
				response, err, truncated = "", nil, true
			}
		}
		var finishOther *completionFinishError
		if err != nil && ctx.Err() == nil && errors.As(err, &finishOther) && finishOther.reason == "other" &&
			observation.reasoningChars >= 32000 && strings.TrimSpace(response) == "" &&
			!thinkingFirstTried && thinkingFirstRecoveryEligible(ctx, adapter, scope, route) {
			reasoningSpent = true
			if output < standard {
				output = standard
			}
			log.Printf("[LLM completion recovery] task=%s stage=%s unit=%s event=runaway_finish_other output_tokens=%d reasoning_chars=%d", llmTaskID(ctx), llmRequestMetadata(ctx).Stage, llmRequestMetadata(ctx).UnitID, output, observation.reasoningChars)
			response, err, truncated = "", nil, true
		}
		if attempt == 0 && output > initialOutput && completionLimitRejected(err) {
			// A changed route may now reject an earlier accepted output budget.
			// Retry once without deleting source: at 32K when only a larger
			// budget was refused, otherwise at this caller's original budget.
			forgetCompletionRecovery(scope)
			rejectStageBudget(stageScope, output)
			if oa != nil {
				recordRouteRejectedMaxTokens(oa, output)
			}
			fallback := initialOutput
			if output > completionStandardCeiling {
				markRouteLimit(completionRouteLimits.beyondStandardUnavailable, route)
				fallback = max(initialOutput, standard)
			}
			log.Printf("[LLM completion recovery] task=%s stage=%s unit=%s event=inherited_budget_rejected output_tokens_before=%d output_tokens_after=%d", llmTaskID(ctx), llmRequestMetadata(ctx).Stage, llmRequestMetadata(ctx).UnitID, output, fallback)
			output, ceiling = fallback, min(ceiling, fallback)
			standard = min(standard, ceiling)
			continue
		}
		partialAtCeilingWithReasoning := output >= ceiling && strings.TrimSpace(response) != ""
		thinkingFirst := !thinkingFirstTried && output >= standard && err == nil && truncated &&
			(strings.TrimSpace(response) == "" || partialAtCeilingWithReasoning) &&
			reasoningSpent && thinkingFirstRecoveryEligible(ctx, adapter, scope, route)
		if attempt == 0 && err == nil {
			// Below standard, even reasoning-only exhaustion teaches the stage to
			// raise its starting budget up to standard (32768) before disabling thinking.
			recordStageFirstAttempt(stageScope, output, truncated)
			if !truncated && strings.TrimSpace(response) != "" {
				resetAdaptiveThinkingExhaustion(adaptiveScope, false)
			}
		}
		if thinkingFirst {
			if attempt == 0 && strings.TrimSpace(response) == "" {
				attempt1EmptyThinkingFirst = true
			}
			thinkingFirstTried, thinkingFirstPending = true, true
			ctx = withThinkingDisabled(ctx)
			prior = response
			log.Printf("[LLM completion recovery] task=%s stage=%s unit=%s event=thinking_disabled_first output_tokens=%d", llmTaskID(ctx), llmRequestMetadata(ctx).Stage, llmRequestMetadata(ctx).UnitID, output)
			continue
		}
		if err == nil && (truncated || output > baseOutput) {
			// Remember an accepted numeric budget, never a model failure or verdict.
			// Later calls still contact the provider so a recovered gateway can answer.
			rememberCompletionRecovery(scope, output)
		}
		// Still thinking at 32K, or out of budget at the ceiling: more budget on
		// the same greedy trajectory replays it. The unit's next call (its
		// repair) samples a new one instead.
		runaway := err == nil && truncated && (output >= ceiling || output >= standard && strings.TrimSpace(response) == "")
		if err == nil {
			rememberCompletionRunaway(scope, runaway)
		}
		if attempt > 0 && completionLimitRejected(err) {
			// Provider output ceilings differ from context limits. Fall back to
			// existing batch/source recovery, never call the truncated result final.
			rejectStageBudget(stageScope, output)
			if oa != nil {
				recordRouteRejectedMaxTokens(oa, output)
			}
			if output > completionStandardCeiling {
				markRouteLimit(completionRouteLimits.beyondStandardUnavailable, route)
			}
			return prior, nil, true
		}
		// A single-candidate verifier cannot split its input. Do not spend an
		// evidence round or return needs_review merely to trigger the remembered
		// runaway on a later call. Perform its one resample here, with identical
		// source, the same timeout ceiling, limiter and physical request meter.
		metadata := llmRequestMetadata(ctx)
		if _, overridden := requestTemperatureOverride(ctx); runaway && strings.TrimSpace(response) == "" && !overridden && !runawayResampleRequested(ctx) && scope != "" && (metadata.InputCount == 1 || metadata.Stage == "business_chain_audit") && (metadata.Stage == "analyzer" || metadata.Stage == "confirmer" || metadata.Stage == "business_chain_audit") {
			ctx = withRunawayResample(ctx)
			prior = response
			output = max(output, ceiling)
			log.Printf("[LLM completion recovery] task=%s stage=%s unit=%s event=single_verification_resample output_tokens=%d", llmTaskID(ctx), metadata.Stage, metadata.UnitID, output)
			continue
		}
		if runaway && runawayResampleRequested(ctx) && scope != "" && !thinkingFirstTried && !adapterRouteThinkingSwitchUnusable(adapter, route) {
			ctx = withThinkingDisabled(ctx)
			prior = response
			output = min(ceiling, max(budget.MaxOutput, 8192)) // a direct answer is short
			log.Printf("[LLM completion recovery] task=%s stage=%s unit=%s event=thinking_disabled_fallback output_tokens=%d", llmTaskID(ctx), llmRequestMetadata(ctx).Stage, llmRequestMetadata(ctx).UnitID, output)
			continue
		}
		if err != nil || !truncated || runaway || !supportsCompatibleCompletionRecovery(adapter) || llmRequestMetadata(ctx).Stage == "" || output >= ceiling {
			return response, err, truncated
		}
		next, reason := ceiling, "answer_started"
		if output < standard {
			if attempt >= 4 {
				return response, err, truncated
			}
			next, reason = min(standard, max(output+1024, output*2)), "observed_truncation"
		}
		prior = response
		log.Printf("[LLM completion recovery] task=%s stage=%s unit=%s output_tokens_before=%d output_tokens_after=%d reason=%s attempt=%d", llmTaskID(ctx), llmRequestMetadata(ctx).Stage, llmRequestMetadata(ctx).UnitID, output, next, reason, attempt+1)
		output = next
	}
}

func structuredCompletionJSON(response string) bool {
	raw := strings.TrimSpace(response)
	return (strings.HasPrefix(raw, "{") || strings.HasPrefix(raw, "[")) && json.Valid([]byte(raw))
}

func thinkingParameterRejected(err error) bool {
	if err == nil {
		return false
	}
	match := llmHTTPStatusPattern.FindStringSubmatch(strings.ToLower(err.Error()))
	return len(match) > 1 && (match[1] == "400" || match[1] == "422")
}

// Production scans: when a structured-JSON stage exhausts a sub-32K budget
// (8K/16K) on reasoning alone, first keep thinking enabled and escalate up to
// standard (32768). Only when standard (32768+) is still exhausted on reasoning
// alone with no content does recovery retry at that budget with thinking
// disabled; budget escalation follows only when that answer started but was
// cut off, or when the route cannot switch thinking off.
func thinkingFirstRecoveryEligible(ctx context.Context, adapter LLMAdapter, scope, route string) bool {
	meta := llmRequestMetadata(ctx)
	eligibleStage := structuredJSONStage(meta.Stage) ||
		(meta.Stage == string(AgentScanner) && strings.HasPrefix(meta.UnitID, PerspectiveUnitPrefix))
	return supportsCompatibleCompletionRecovery(adapter) && scope != "" &&
		eligibleStage && !thinkingDisabledRequested(ctx) &&
		!adapterRouteThinkingSwitchUnusable(adapter, route)
}

// Opt-in single-variable experiment, not a new universal default. Keep the
// model, source and temperature unchanged and honor context/timeout ceilings.
func verificationInitialOutput(ctx context.Context, adapter LLMAdapter, messages []Message, output, ceiling int) int {
	if !supportsCompatibleCompletionRecovery(adapter) {
		return output
	}
	meta := llmRequestMetadata(ctx)
	tokens := EstimateMessageTokens(messages)
	eligible := false
	switch meta.Stage {
	case string(AgentAnalyzer), string(AgentConfirmer), "business_chain_audit", "remediation":
		eligible = tokens >= 2048
	case string(AgentScanner):
		eligible = meta.InputCount >= 4 || tokens >= 6144
	}
	if !eligible {
		return output
	}
	n := verificationInitialOutputSetting()
	if n == 0 {
		return output
	}
	return max(output, min(n, ceiling))
}

// The thinking-disabled attempt never makes a unit worse: a refused request
// returns the earlier truncated reply, and a route that refuses or ignores the
// switch (it still returned thinking text) is not asked again.
func finishThinkingDisabledFallback(ctx context.Context, scope, route, prior, response string, err error, truncated bool, reasoningChars int, dialectsExhausted ...bool) (string, error, bool) {
	allExhausted := true
	if len(dialectsExhausted) > 0 {
		allExhausted = dialectsExhausted[0]
	}
	outcome := "answered"
	switch {
	case errors.Is(err, errBusinessChainTokenBudget), errors.Is(err, errBusinessChainProviderBudget), err != nil && strings.Contains(err.Error(), "checkpoint_write_failed:"):
		// Host persistence/budget failures are not a rejected provider option.
		// Preserve their identity instead of disguising them as truncation.
		outcome = "aborted"
	case err != nil && ctx.Err() == nil && !IsFatalLLMProviderError(err):
		if thinkingParameterRejected(err) {
			markRouteLimit(completionRouteLimits.thinkingSwitchUnusable, route) // the parameter itself was refused
		}
		outcome, response, err, truncated = "request_failed", prior, nil, true
	case err != nil:
		outcome = "aborted"
	case reasoningChars > 0:
		if allExhausted {
			markRouteLimit(completionRouteLimits.thinkingSwitchUnusable, route)
			outcome = "switch_ignored"
		} else {
			outcome = "switch_ignored_dialect_advanced"
		}
	case truncated:
		outcome = "truncated"
	}
	if err == nil {
		rememberCompletionRunaway(scope, false)
	}
	log.Printf("[LLM completion recovery] task=%s stage=%s unit=%s event=thinking_disabled_result outcome=%s", llmTaskID(ctx), llmRequestMetadata(ctx).Stage, llmRequestMetadata(ctx).UnitID, outcome)
	return response, err, truncated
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
	var finish *completionFinishError
	if errors.As(err, &finish) {
		return "provider_finish_" + finish.reason
	}
	var queueErr *llmQueueTimeoutError
	if errors.As(err, &queueErr) {
		return "queue_stalled"
	}
	if isProviderRequestTimeout(err) {
		return "provider_timeout"
	}
	if IsRetryableGatewayError(err) || isTransientLLMError(err) || isTransientStreamTransportError(err) {
		return "gateway_or_transport"
	}
	return "provider_error"
}
