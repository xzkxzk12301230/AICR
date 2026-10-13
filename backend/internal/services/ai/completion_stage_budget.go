package ai

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"sync"
	"time"
)

// Reasoning models share max_tokens between thinking and the final JSON body.
// On 2026-10-13 half of all requests reached the configured 8192 tokens and
// 37% of request time went to first attempts that exhausted it and were then
// re-sent at 16K/32K. Every unit relearned this independently because the
// recovery budget was remembered per unit. A stage now learns from its own
// first attempts: once enough of them exhaust the starting level, later units
// in the same task and stage start one level higher. A larger cap costs
// nothing for replies that finish early, and a reply that needs it would be
// re-sent at that level anyway; source and prompts are unchanged. A 25%
// threshold left most of the waste in place: on the 2026-10-13 15:57 idurar
// scan 10% of analyzer requests needed more than 16K, and replayed against its
// requests 25% would have avoided 214 of 581 wasted provider-minutes, 10% 427.
const (
	completionStageMinSamples    = 8
	completionStageExhaustedRate = 0.10
)

type completionStageState struct {
	firstAttempts map[int]int
	exhausted     map[int]int
	ceiling       int // a provider-rejected budget; never start at or above it
	updated       time.Time
}

var completionStageStates = struct {
	sync.Mutex
	entries map[string]*completionStageState
}{entries: make(map[string]*completionStageState)}

// Same identity as completionRecoveryScope without the unit: numeric budget
// statistics only, never prompts, source, reasoning or responses.
func completionStageScope(ctx context.Context, adapter LLMAdapter, budget PromptBudget) string {
	metadata := llmRequestMetadata(ctx)
	if adapter == nil || adapter.Name() != SECLLMProvider || llmTaskID(ctx) == "unscoped" || metadata.Stage == "" {
		return ""
	}
	identity := completionRecoveryAdapterIdentity(ctx, adapter)
	if identity == "" {
		return ""
	}
	raw, _ := json.Marshal([]interface{}{"stage-budget", llmTaskID(ctx), metadata.Stage, identity, budget.ContextWindow, budget.MaxOutput, budget.SafetyMargin})
	return fmt.Sprintf("%x", sha256.Sum256(raw))
}

// learnedStageStartBudget returns the level a new unit should start at: the
// configured budget doubled while the stage's own first attempts at the
// current level exhausted it often enough, bounded by limit.
func learnedStageStartBudget(scope string, initial, limit int) int {
	if scope == "" || initial <= 0 {
		return initial
	}
	completionStageStates.Lock()
	defer completionStageStates.Unlock()
	state := completionStageStates.entries[scope]
	if state == nil {
		return initial
	}
	if time.Since(state.updated) > completionRecoveryStateTTL {
		delete(completionStageStates.entries, scope)
		return initial
	}
	level := initial
	for {
		next := level * 2
		if next > limit || state.ceiling > 0 && next >= state.ceiling {
			return level
		}
		attempts := state.firstAttempts[level]
		if attempts < completionStageMinSamples || float64(state.exhausted[level]) < completionStageExhaustedRate*float64(attempts) {
			return level
		}
		level = next
	}
}

func recordStageFirstAttempt(scope string, level int, exhausted bool) {
	if scope == "" || level <= 0 {
		return
	}
	completionStageStates.Lock()
	defer completionStageStates.Unlock()
	now := time.Now()
	for key, state := range completionStageStates.entries {
		if now.Sub(state.updated) > completionRecoveryStateTTL {
			delete(completionStageStates.entries, key)
		}
	}
	state := completionStageStates.entries[scope]
	if state == nil {
		if len(completionStageStates.entries) >= completionRecoveryStateLimit {
			return // bounded memory; the stage simply keeps the configured start
		}
		state = &completionStageState{firstAttempts: map[int]int{}, exhausted: map[int]int{}}
		completionStageStates.entries[scope] = state
	}
	state.firstAttempts[level]++
	if exhausted {
		state.exhausted[level]++
	}
	state.updated = now
}

// A route that rejects a learned budget must not keep receiving it.
func rejectStageBudget(scope string, rejected int) {
	if scope == "" {
		return
	}
	completionStageStates.Lock()
	defer completionStageStates.Unlock()
	state := completionStageStates.entries[scope]
	if state == nil {
		state = &completionStageState{firstAttempts: map[int]int{}, exhausted: map[int]int{}}
		completionStageStates.entries[scope] = state
	}
	if state.ceiling == 0 || rejected < state.ceiling {
		state.ceiling = rejected
	}
	state.updated = time.Now()
}
