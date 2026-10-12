package ai

import (
	"context"
	"crypto/sha256"
	"fmt"
	"strings"
	"sync"
)

// Embedding uses its own limiter pool. It must not share tokens with chat/LLM
// requests because providers commonly account for the two APIs separately.
type sharedEmbeddingLimiter struct {
	tokens chan struct{}
}

var sharedEmbeddingLimiters sync.Map

func embeddingLimiterFor(model, baseURL, apiKey string, limit int) *sharedEmbeddingLimiter {
	if limit <= 0 {
		limit = 1
	}
	identity := strings.Join([]string{
		strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		strings.TrimSpace(model),
		fmt.Sprintf("%x", sha256.Sum256([]byte(apiKey))),
		fmt.Sprintf("limit=%d", limit),
	}, "|")
	value, _ := sharedEmbeddingLimiters.LoadOrStore(identity, &sharedEmbeddingLimiter{
		tokens: make(chan struct{}, limit),
	})
	return value.(*sharedEmbeddingLimiter)
}

func (l *sharedEmbeddingLimiter) acquire(ctx context.Context) error {
	select {
	case l.tokens <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (l *sharedEmbeddingLimiter) release() { <-l.tokens }
