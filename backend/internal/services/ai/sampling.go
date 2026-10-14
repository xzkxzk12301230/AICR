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
// the follow-up of a unit whose reply ran out at the ceiling is sampled, at
// the temperature reasoning-model vendors recommend against endless
// repetition. A configured temperature at or above it is kept.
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

// requestTemperatureKey distinguishes sampled requests in response caches and
// replay recordings; identical prompts at different temperatures are
// different requests.
func requestTemperatureKey(ctx context.Context) string {
	if value, ok := requestTemperatureOverride(ctx); ok {
		return strconv.FormatFloat(value, 'f', 3, 64)
	}
	if runawayResampleRequested(ctx) {
		return "runaway-resample"
	}
	return "configured"
}
