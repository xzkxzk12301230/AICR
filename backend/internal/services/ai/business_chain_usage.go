package ai

import (
	"context"
	"sync"
)

type businessChainUsageKey struct{}
type businessChainUsageObservation struct {
	mu    sync.Mutex
	count int
	usage LLMTokenUsage
}

func observeBusinessChainUsage(ctx context.Context) (context.Context, *businessChainUsageObservation) {
	observation := &businessChainUsageObservation{}
	return context.WithValue(ctx, businessChainUsageKey{}, observation), observation
}

func noteBusinessChainUsage(ctx context.Context, usage LLMTokenUsage) {
	if ctx == nil {
		return
	}
	if observation, ok := ctx.Value(businessChainUsageKey{}).(*businessChainUsageObservation); ok {
		observation.mu.Lock()
		defer observation.mu.Unlock()
		observation.count++
		observation.usage = usage
	}
}

const BusinessChainUsagePolicy = "chain-usage-v2-reported-success-settlement"

// The estimate is a preflight reservation, not cumulative consumption. Once a
// successful request has exactly one complete usage report, settle both input
// and output to that report. Never subtract cached input. Missing, estimated,
// multiple or inconsistent reports retain their full conservative reservation.
func (o *businessChainUsageObservation) unusedReservation(reserved int) int {
	o.mu.Lock()
	defer o.mu.Unlock()
	u := o.usage
	if o.count != 1 || u.InputEstimated || u.OutputEstimated || u.InputTokens <= 0 || u.OutputTokens <= 0 || u.InputTokens > int64(reserved) || u.OutputTokens > int64(reserved) {
		return 0
	}
	settled := u.InputTokens + u.OutputTokens
	if settled >= int64(reserved) {
		return 0
	}
	return reserved - int(settled)
}
