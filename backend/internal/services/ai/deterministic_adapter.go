package ai

import "context"

type deterministicSeedContextKey struct{}

type deterministicSeedAdapter struct {
	base LLMAdapter
	seed int
}

func withDeterministicSeed(base LLMAdapter, seed int) LLMAdapter {
	if base == nil {
		return nil
	}
	return &deterministicSeedAdapter{base: base, seed: seed}
}

func deterministicSeedFromContext(ctx context.Context) (int, bool) {
	if ctx == nil {
		return 0, false
	}
	seed, ok := ctx.Value(deterministicSeedContextKey{}).(int)
	return seed, ok
}

func (a *deterministicSeedAdapter) Name() string { return a.base.Name() }

func (a *deterministicSeedAdapter) PromptBudget() PromptBudget {
	return AdapterPromptBudget(a.base)
}

func (a *deterministicSeedAdapter) Chat(ctx context.Context, messages []Message) (string, error) {
	ctx = context.WithValue(ctx, deterministicSeedContextKey{}, a.seed)
	return a.base.Chat(ctx, messages)
}

func (a *deterministicSeedAdapter) ChatStream(ctx context.Context, messages []Message, onChunk func(string)) error {
	ctx = context.WithValue(ctx, deterministicSeedContextKey{}, a.seed)
	return a.base.ChatStream(ctx, messages, onChunk)
}
