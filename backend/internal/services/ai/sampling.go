package ai

import (
	"context"
	"strconv"
)

type samplingTemperatureContextKey struct{}

// WithSamplingTemperature overrides the configured temperature for requests
// made with ctx. Discovery uses it to draw diverse samples whose union raises
// recall; verdict stages never set it and keep the configured (usually 0)
// temperature, except for the one follow-up after a runaway (see below).
func WithSamplingTemperature(ctx context.Context, temperature float64) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if temperature < 0 {
		temperature = 0
	}
	if temperature > 2 {
		temperature = 2
	}
	return context.WithValue(ctx, samplingTemperatureContextKey{}, temperature)
}

func requestTemperatureOverride(ctx context.Context) (float64, bool) {
	if ctx == nil {
		return 0, false
	}
	value, ok := ctx.Value(samplingTemperatureContextKey{}).(float64)
	return value, ok
}

// Reasoning models decoding greedily can fall into a trajectory that never
// reaches an answer. On the 2026-10-13 21:14 scans, of the reworded analyzer
// repairs that followed a reply spending the whole 32K budget thinking, 92 of
// 124 answered and 67 of those in under 16K tokens: the question did not need
// the budget, the trajectory did. The other 32 ran away again, and those
// units ended unfinished. Re-sending greedily replays the same trajectory, so
// the follow-up of a unit whose reply ran away (still thinking at 32K, or out
// of budget at the ceiling) is sampled, at the temperature reasoning-model
// vendors recommend against endless repetition. A configured temperature at
// or above it is kept.
const runawayResampleTemperature = 0.6

type runawayResampleContextKey struct{}

func withRunawayResample(ctx context.Context) context.Context {
	return context.WithValue(ctx, runawayResampleContextKey{}, true)
}

func runawayResampleRequested(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	requested, _ := ctx.Value(runawayResampleContextKey{}).(bool)
	return requested
}

func requestTemperature(ctx context.Context, configured float64) float64 {
	if value, ok := requestTemperatureOverride(ctx); ok {
		return value
	}
	if runawayResampleRequested(ctx) && configured < runawayResampleTemperature {
		return runawayResampleTemperature
	}
	return configured
}

// The last fallback for a unit whose resampled follow-up also ran away asks
// the route to answer without thinking. Hybrid reasoning models read this from
// chat_template_kwargs (Qwen3: enable_thinking, DeepSeek-V3.1: thinking);
// templates ignore keys they do not use. Whether a route honours it is
// observed from the reply (see completionThinkingSwitch).
type thinkingDisabledContextKey struct{}

func withThinkingDisabled(ctx context.Context) context.Context {
	return context.WithValue(ctx, thinkingDisabledContextKey{}, true)
}

func thinkingDisabledRequested(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	disabled, _ := ctx.Value(thinkingDisabledContextKey{}).(bool)
	return disabled
}

// requestDecodingKey distinguishes sampled and thinking-disabled requests in
// response caches and replay recordings; identical prompts decoded
// differently are different requests.
func requestDecodingKey(ctx context.Context) string {
	key := requestTemperatureKey(ctx)
	if thinkingDisabledRequested(ctx) {
		key += "+no-thinking"
	}
	return key
}

func requestTemperatureKey(ctx context.Context) string {
	if value, ok := requestTemperatureOverride(ctx); ok {
		return strconv.FormatFloat(value, 'f', 3, 64)
	}
	if runawayResampleRequested(ctx) {
		return "runaway-resample"
	}
	return "configured"
}
