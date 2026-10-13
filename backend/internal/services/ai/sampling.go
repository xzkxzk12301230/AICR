package ai

import (
	"context"
	"strconv"
)

type samplingTemperatureContextKey struct{}

// WithSamplingTemperature overrides the configured temperature for requests
// made with ctx. Discovery uses it to draw diverse samples whose union raises
// recall; verdict stages never set it and keep the configured (usually 0)
// temperature.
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

func requestTemperature(ctx context.Context, configured float64) float64 {
	if value, ok := requestTemperatureOverride(ctx); ok {
		return value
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
	return "configured"
}
