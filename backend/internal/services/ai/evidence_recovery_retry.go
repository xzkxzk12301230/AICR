package ai

import (
	"context"
	"errors"
	"log"
	"strings"
	"time"
)

// At most two requeues across ALL calls/repairs of one recovery invocation.
// These waits do not hold provider slots and are cancelled with the task.
var evidenceQueueRetryDelays = []time.Duration{10 * time.Second, 10 * time.Second}

type evidenceRecoveryRetryAdapter struct {
	base          LLMAdapter
	requeues      int
	calls         int
	nonQueueCalls int
	lastError     error
	onRetry       func()
}

type evidenceRecoveryCallSnapshot struct{ calls, nonQueueCalls int }

func (a *evidenceRecoveryRetryAdapter) snapshot() evidenceRecoveryCallSnapshot {
	return evidenceRecoveryCallSnapshot{a.calls, a.nonQueueCalls}
}

func (a *evidenceRecoveryRetryAdapter) onlyQueuedSince(before evidenceRecoveryCallSnapshot) bool {
	return a.calls > before.calls && a.nonQueueCalls == before.nonQueueCalls
}

func isLocalLLMQueueTimeout(err error) bool {
	var queueErr *llmQueueTimeoutError
	return errors.As(err, &queueErr)
}

func (a *evidenceRecoveryRetryAdapter) Name() string {
	if a.base == nil {
		return "unconfigured"
	}
	return a.base.Name()
}
func (a *evidenceRecoveryRetryAdapter) PromptBudget() PromptBudget {
	return AdapterPromptBudget(a.base)
}
func (a *evidenceRecoveryRetryAdapter) ChatStream(ctx context.Context, messages []Message, onChunk func(string)) error {
	// Evidence verification uses Chat (including buffered SSE), never replays
	// an externally emitted stream that could already have delivered chunks.
	if a.base == nil {
		return errors.New("LLM adapter is nil")
	}
	return a.base.ChatStream(ctx, messages, onChunk)
}

func (a *evidenceRecoveryRetryAdapter) Chat(ctx context.Context, messages []Message) (string, error) {
	if a.base == nil {
		return "", errors.New("LLM adapter is nil")
	}
	for {
		if err := ctx.Err(); err != nil {
			a.lastError = err
			return "", err
		}
		response, err := a.base.Chat(ctx, messages)
		a.calls++
		a.lastError = err
		if !isLocalLLMQueueTimeout(err) {
			a.nonQueueCalls++
			return response, err
		}
		if ctx.Err() != nil || a.requeues >= len(evidenceQueueRetryDelays) {
			return response, err
		}
		delay := evidenceQueueRetryDelays[a.requeues]
		a.requeues++
		if a.onRetry != nil {
			a.onRetry()
		}
		log.Printf("[LLM evidence recovery] task=%s stage=%s unit=%s event=queue_requeued retry=%d/%d delay=%s request_sent=false", llmTaskID(ctx), llmRequestMetadata(ctx).Stage, llmRequestMetadata(ctx).UnitID, a.requeues, len(evidenceQueueRetryDelays), delay)
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			a.lastError = ctx.Err()
			return "", ctx.Err()
		case <-timer.C:
		}
	}
}

func emptyRecoveryResponse(response string, err error) bool {
	if strings.TrimSpace(response) != "" {
		return false
	}
	return err == nil || errors.Is(err, errEmptyCompletion) || errors.Is(err, errEmptyCompletionTruncated) ||
		err.Error() == "LLM provider returned an empty response"
}
