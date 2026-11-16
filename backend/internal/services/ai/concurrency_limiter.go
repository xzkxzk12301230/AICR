package ai

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"
)

type llmTaskContextKey struct{}
type llmRequestMetadataContextKey struct{}
type llmRetryAttemptContextKey struct{}

// LLMRequestMetadata identifies one unit of model work without persisting the
// prompt or source code. It is deliberately small so provider telemetry can be
// correlated with the user-visible Agent progress event.
type LLMRequestMetadata struct {
	Stage              string
	UnitID             string
	InputCount         int
	BatchLimit         int
	SourceTokens       int
	PromptPrefixTokens int
	PromptPrefixHash   string
}

func WithLLMRequestMetadata(ctx context.Context, metadata LLMRequestMetadata) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	metadata.Stage = strings.TrimSpace(metadata.Stage)
	metadata.UnitID = strings.TrimSpace(metadata.UnitID)
	return context.WithValue(ctx, llmRequestMetadataContextKey{}, metadata)
}

func llmRequestMetadata(ctx context.Context) LLMRequestMetadata {
	if ctx != nil {
		if value, ok := ctx.Value(llmRequestMetadataContextKey{}).(LLMRequestMetadata); ok {
			return value
		}
	}
	return LLMRequestMetadata{}
}

func withLLMRetryAttempt(ctx context.Context, attempt int) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, llmRetryAttemptContextKey{}, max(1, attempt))
}

func llmRetryAttempt(ctx context.Context) int {
	if ctx != nil {
		if value, ok := ctx.Value(llmRetryAttemptContextKey{}).(int); ok && value > 0 {
			return value
		}
	}
	return 1
}

// WithLLMTaskID labels all provider calls made by one scan task. The shared
// scheduler uses this stable identity to prevent one large repository from
// occupying every provider slot while other tasks are waiting.
func WithLLMTaskID(ctx context.Context, taskID string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	taskID = strings.TrimSpace(taskID)
	if taskID == "" {
		taskID = "unscoped"
	}
	return context.WithValue(ctx, llmTaskContextKey{}, taskID)
}

func llmTaskID(ctx context.Context) string {
	if ctx != nil {
		if value, ok := ctx.Value(llmTaskContextKey{}).(string); ok && strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return "unscoped"
}

type llmSlotRequest struct {
	taskID    string
	ready     chan struct{}
	granted   bool
	cancelled bool
}

// sharedLLMLimiter is a provider-wide fair scheduler, not just a semaphore.
// It first gives every contending task its reserved share, then distributes
// otherwise-idle capacity up to the per-task burst without starvation.
type sharedLLMLimiter struct {
	mu             sync.Mutex
	waiting        []*llmSlotRequest
	activeTotal    int
	activeByTask   map[string]int
	globalLimit    int
	effectiveLimit int
	perTaskLimit   int
	perTaskBurst   int
	// fairShareMin enables dynamic fair sharing while several tasks contend:
	// each task's contended cap becomes max(fairShareMin, ceil(effective
	// limit / contending tasks)), never above perTaskLimit. 0 disables it.
	fairShareMin    int
	lastGrantedTask string
	successStreak   int
	pressureUntil   time.Time
	completionEpoch uint64

	rateMu       sync.Mutex
	nextRequest  time.Time
	rateInterval time.Duration
}

var sharedLLMLimiters sync.Map

type LLMTaskConcurrencySnapshot struct {
	Active int
	Queued int
	Limit  int
}

func (l *sharedLLMLimiter) taskSnapshot(taskID string) LLMTaskConcurrencySnapshot {
	if l == nil {
		return LLMTaskConcurrencySnapshot{}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	snapshot := LLMTaskConcurrencySnapshot{Active: l.activeByTask[taskID], Limit: l.effectiveLimit}
	for _, request := range l.waiting {
		if request != nil && !request.cancelled && request.taskID == taskID {
			snapshot.Queued++
		}
	}
	return snapshot
}

// CurrentLLMTaskConcurrency exposes admitted provider calls separately from
// goroutines waiting behind the fair scheduler. It contains no credential or
// prompt data and is safe to persist in scan progress metadata.
func CurrentLLMTaskConcurrency(taskID string) LLMTaskConcurrencySnapshot {
	taskID = strings.TrimSpace(taskID)
	if taskID == "" {
		return LLMTaskConcurrencySnapshot{}
	}
	snapshot := LLMTaskConcurrencySnapshot{}
	sharedLLMLimiters.Range(func(_, value interface{}) bool {
		limiter, ok := value.(*sharedLLMLimiter)
		if !ok || limiter == nil {
			return true
		}
		limiter.mu.Lock()
		active := limiter.activeByTask[taskID]
		queued := 0
		for _, request := range limiter.waiting {
			if request != nil && !request.cancelled && request.taskID == taskID {
				queued++
			}
		}
		if active > 0 || queued > 0 {
			snapshot.Active += active
			snapshot.Queued += queued
			snapshot.Limit += limiter.effectiveLimit
		}
		limiter.mu.Unlock()
		return true
	})
	return snapshot
}

type concurrencyLimitedAdapter struct {
	base           LLMAdapter
	limiter        *sharedLLMLimiter
	requestTimeout time.Duration
	queueTimeout   time.Duration
}

func withRuntimeConcurrencyLimit(base LLMAdapter, runtime RuntimeConfig) LLMAdapter {
	if base == nil {
		return nil
	}
	globalLimit := runtime.Concurrent
	if globalLimit <= 0 {
		globalLimit = 1
	}
	perTaskLimit := runtime.PerTaskConcurrent
	if perTaskLimit <= 0 || perTaskLimit > globalLimit {
		perTaskLimit = globalLimit
	}
	perTaskBurst := runtime.PerTaskBurst
	if perTaskBurst < perTaskLimit {
		perTaskBurst = perTaskLimit
	}
	if perTaskBurst > globalLimit {
		perTaskBurst = globalLimit
	}
	fairShareMin := runtime.FairShareMin
	if fairShareMin == 0 {
		fairShareMin = DefaultFairShareMin
	}
	fairShareMin = max(0, fairShareMin)
	rateInterval := time.Duration(0)
	if runtime.RequestsPerSecond > 0 {
		rateInterval = time.Duration(float64(time.Second) / runtime.RequestsPerSecond)
	}
	identity := strings.Join([]string{
		strings.ToLower(strings.TrimSpace(runtime.Provider)),
		strings.TrimRight(strings.TrimSpace(runtime.BaseURL), "/"),
		fmt.Sprintf("%x", sha256.Sum256([]byte(runtime.APIKey))),
	}, "|")
	created := &sharedLLMLimiter{
		activeByTask:   make(map[string]int),
		globalLimit:    globalLimit,
		effectiveLimit: globalLimit,
		perTaskLimit:   perTaskLimit,
		perTaskBurst:   perTaskBurst,
		fairShareMin:   fairShareMin,
		rateInterval:   rateInterval,
	}
	value, _ := sharedLLMLimiters.LoadOrStore(identity, created)
	limiter := value.(*sharedLLMLimiter)
	if limiter != created {
		now := time.Now()
		// Update shared credential limits dynamically from the caller's latest
		// runtime configuration so raised concurrency/rate settings take effect
		// immediately while preserving any active 429 adaptive backoff.
		limiter.rateMu.Lock()
		limiter.rateInterval = rateInterval
		if rateInterval <= 0 {
			limiter.nextRequest = time.Time{}
		} else {
			maxNext := now.Add(rateInterval)
			if limiter.nextRequest.After(maxNext) {
				limiter.nextRequest = maxNext
			}
		}
		limiter.rateMu.Unlock()

		limiter.mu.Lock()
		previousGlobal := limiter.globalLimit
		underBackoff := limiter.effectiveLimit < previousGlobal || now.Before(limiter.pressureUntil)
		limiter.globalLimit = globalLimit
		if underBackoff {
			limiter.effectiveLimit = max(1, min(limiter.effectiveLimit, globalLimit))
		} else {
			limiter.effectiveLimit = globalLimit
		}
		limiter.perTaskLimit = perTaskLimit
		limiter.perTaskBurst = max(perTaskBurst, perTaskLimit)
		limiter.fairShareMin = fairShareMin
		limiter.dispatchLocked()
		limiter.mu.Unlock()
	}
	requestTimeout := time.Duration(runtime.Timeout) * time.Second
	if requestTimeout <= 0 {
		requestTimeout = 150 * time.Second
	}
	// Queueing must be bounded independently from provider execution. A task
	// may wait longer than one request while other scans use their fair share,
	// but it must never sit in the scheduler forever.
	queueTimeout := max(5*time.Minute, 2*requestTimeout)
	if queueTimeout > 15*time.Minute {
		queueTimeout = 15 * time.Minute
	}
	return &concurrencyLimitedAdapter{
		base: base, limiter: limiter, requestTimeout: requestTimeout, queueTimeout: queueTimeout,
	}
}

func (a *concurrencyLimitedAdapter) acquire(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	request := &llmSlotRequest{taskID: llmTaskID(ctx), ready: make(chan struct{})}
	a.limiter.mu.Lock()
	epoch := a.limiter.completionEpoch
	a.limiter.waiting = append(a.limiter.waiting, request)
	a.limiter.dispatchLocked()
	a.limiter.mu.Unlock()

	// This is a no-progress watchdog, not an execution deadline. Fairly queued
	// requests keep their position while other provider calls are completing.
	// The caller's stage/task deadline and cancellation remain authoritative.
	var timer *time.Timer
	var timeout <-chan time.Time
	if a.queueTimeout > 0 {
		timer = time.NewTimer(a.queueTimeout)
		timeout = timer.C
		defer timer.Stop()
	}
	remove := func() {
		a.limiter.mu.Lock()
		if request.granted {
			a.limiter.mu.Unlock()
			a.limiter.release(request.taskID)
		} else {
			request.cancelled = true
			a.limiter.compactWaitingLocked()
			a.limiter.dispatchLocked()
			a.limiter.mu.Unlock()
		}
	}
	for {
		select {
		case <-request.ready:
			rateCtx, cancel := ctx, func() {}
			if a.queueTimeout > 0 {
				rateCtx, cancel = context.WithTimeout(ctx, a.queueTimeout)
			}
			defer cancel()
			if err := a.limiter.waitRate(rateCtx); err != nil {
				a.limiter.release(request.taskID)
				return err
			}
			return nil
		case <-ctx.Done():
			remove()
			return ctx.Err()
		case <-timeout:
			a.limiter.mu.Lock()
			progress := a.limiter.completionEpoch != epoch || request.granted
			epoch = a.limiter.completionEpoch
			a.limiter.mu.Unlock()
			if progress {
				timer.Reset(a.queueTimeout)
				log.Printf("[LLM request] event=queue_waiting task=%s stage=%s unit=%s reason=provider_making_progress", request.taskID, llmRequestMetadata(ctx).Stage, llmRequestMetadata(ctx).UnitID)
				continue
			}
			remove()
			return &llmQueueTimeoutError{wait: a.queueTimeout}
		}
	}
}

type llmQueueTimeoutError struct{ wait time.Duration }

func (e *llmQueueTimeoutError) Error() string {
	return fmt.Sprintf("LLM 本地调度排队 %s 无执行进展，请求尚未发送（queue_stalled）", e.wait)
}
func (e *llmQueueTimeoutError) Unwrap() error { return context.DeadlineExceeded }

func (l *sharedLLMLimiter) dispatchLocked() {
	for l.activeTotal < l.effectiveLimit {
		l.compactWaitingLocked()
		if len(l.waiting) == 0 {
			return
		}
		contendingTasks := make(map[string]struct{}, len(l.activeByTask)+len(l.waiting))
		for taskID, active := range l.activeByTask {
			if active > 0 {
				contendingTasks[taskID] = struct{}{}
			}
		}
		for _, request := range l.waiting {
			if !request.cancelled {
				contendingTasks[request.taskID] = struct{}{}
			}
		}
		candidate := -1
		// First grant every contending task up to its contended share, then
		// lend idle capacity up to the burst. A lone task keeps the burst.
		limits := []int{l.perTaskBurst}
		if contended := l.contendedTaskLimitLocked(len(contendingTasks)); contended < l.perTaskBurst {
			limits = []int{contended, l.perTaskBurst}
		}
		for _, limit := range limits {
			fallback := -1
			seenTask := make(map[string]bool)
			for index, request := range l.waiting {
				if request.cancelled || seenTask[request.taskID] || l.activeByTask[request.taskID] >= limit {
					continue
				}
				seenTask[request.taskID] = true
				if fallback < 0 {
					fallback = index
				}
				if request.taskID != l.lastGrantedTask {
					candidate = index
					break
				}
			}
			if candidate < 0 {
				candidate = fallback
			}
			if candidate >= 0 {
				break
			}
		}
		if candidate < 0 {
			return
		}
		request := l.waiting[candidate]
		l.waiting = append(l.waiting[:candidate], l.waiting[candidate+1:]...)
		request.granted = true
		l.activeTotal++
		l.activeByTask[request.taskID]++
		l.lastGrantedTask = request.taskID
		close(request.ready)
	}
}

// DefaultFairShareMin is the minimum per-task share while several scan tasks
// contend for one provider limit (RuntimeConfig.FairShareMin == 0).
const DefaultFairShareMin = 2

// contendedTaskLimitLocked is the per-task cap applied while more than one
// task holds or waits for a slot: the configured perTaskLimit, tightened to
// the fair share max(fairShareMin, ceil(effectiveLimit/contending)). With a
// single task, or fair sharing disabled, behaviour is unchanged.
func (l *sharedLLMLimiter) contendedTaskLimitLocked(contending int) int {
	if contending <= 1 {
		return l.perTaskBurst
	}
	limit := l.perTaskLimit
	if l.fairShareMin > 0 {
		share := max(l.fairShareMin, (l.effectiveLimit+contending-1)/contending)
		limit = min(limit, share)
	}
	return max(1, limit)
}

func (l *sharedLLMLimiter) compactWaitingLocked() {
	kept := l.waiting[:0]
	for _, request := range l.waiting {
		if request != nil && !request.cancelled {
			kept = append(kept, request)
		}
	}
	l.waiting = kept
}

func (l *sharedLLMLimiter) waitRate(ctx context.Context) error {
	if l == nil {
		return nil
	}
	l.rateMu.Lock()
	if l.rateInterval <= 0 {
		l.rateMu.Unlock()
		return nil
	}
	now := time.Now()
	scheduled := now
	if l.nextRequest.After(scheduled) {
		scheduled = l.nextRequest
	}
	l.nextRequest = scheduled.Add(l.rateInterval)
	l.rateMu.Unlock()
	wait := time.Until(scheduled)
	if wait <= 0 {
		return nil
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (l *sharedLLMLimiter) release(taskID string) {
	l.releaseWithOutcome(taskID, nil, 0)
}

// A reasoning model that spends its whole output budget thinking still
// completed the exchange normally (finish_reason=length). That is a budget
// outcome handled by completion recovery, not provider ill health; letting it
// reset the success streak kept concurrency at 1-2 for an hour after an outage.
func completedWithoutProviderFault(err error) bool {
	return errors.Is(err, errEmptyCompletionTruncated)
}

func limiterPressureError(err error) bool {
	var queueErr *llmQueueTimeoutError
	if errors.As(err, &queueErr) {
		return false
	}
	if err == nil || errors.Is(err, context.Canceled) {
		return false
	}
	var providerErr *completionProviderError
	if errors.As(err, &providerErr) {
		return providerErr.kind == "gateway" || providerErr.kind == "rate_limit" || providerErr.kind == "timeout"
	}
	if IsRetryableGatewayError(err) {
		return true
	}
	message := strings.ToLower(err.Error())
	for _, marker := range []string{
		"429", "too many requests", "rate limit", "timeout", "deadline exceeded",
		"502", "503", "504", "overloaded", "admission_rejected", "admission rejected",
		"no endpoint satisfies capacity limits",
	} {
		if strings.Contains(message, marker) {
			return true
		}
	}
	return false
}

// releaseWithOutcome applies provider-level additive increase/multiplicative
// decrease. The configured global limit remains the ceiling; transient
// throttling/timeout pressure temporarily lowers live concurrency and six
// healthy completions recover one slot at a time.
func (l *sharedLLMLimiter) releaseWithOutcome(taskID string, requestErr error, elapsed time.Duration) {
	if l == nil {
		return
	}
	l.mu.Lock()
	if l.activeTotal > 0 {
		l.activeTotal--
	}
	if active := l.activeByTask[taskID]; active <= 1 {
		delete(l.activeByTask, taskID)
	} else {
		l.activeByTask[taskID] = active - 1
	}
	now := time.Now()
	// A slow SUCCESS is not provider saturation. Reasoning models routinely
	// exceed two minutes; halving on success collapsed concurrency to one and
	// caused hundreds of requests to expire without ever reaching the gateway.
	pressure := limiterPressureError(requestErr)
	previousLimit := l.effectiveLimit
	if elapsed > 0 {
		l.completionEpoch++
	}
	if pressure {
		// perTaskLimit is a fairness ceiling, not a provider-capacity floor. Using
		// it as the floor kept the live limit at five in the exact situation where
		// the provider rejected all five concurrent requests. AIMD must be able to
		// drain to one request and then recover gradually.
		l.effectiveLimit = max(1, l.effectiveLimit/2)
		l.successStreak = 0
		l.pressureUntil = now.Add(10 * time.Second)
	} else if healthy := requestErr == nil || completedWithoutProviderFault(requestErr); healthy && elapsed > 0 && now.After(l.pressureUntil) && l.effectiveLimit < l.globalLimit {
		l.successStreak++
		if l.successStreak >= 6 {
			l.effectiveLimit++
			l.successStreak = 0
		}
	} else if !healthy {
		l.successStreak = 0
	}
	if previousLimit != l.effectiveLimit {
		log.Printf("[LLM scheduler] task=%s effective_limit_before=%d effective_limit_after=%d provider_pressure=%t provider_latency_ms=%d error=%q", taskID, previousLimit, l.effectiveLimit, pressure, elapsed.Milliseconds(), compactLLMLogError(requestErr))
	}
	l.dispatchLocked()
	l.mu.Unlock()
}

func (a *concurrencyLimitedAdapter) release(ctx context.Context) {
	a.limiter.release(llmTaskID(ctx))
}

func (a *concurrencyLimitedAdapter) Name() string { return a.base.Name() }

func (a *concurrencyLimitedAdapter) PromptBudget() PromptBudget {
	return AdapterPromptBudget(a.base)
}

func (a *concurrencyLimitedAdapter) Chat(ctx context.Context, messages []Message) (string, error) {
	taskID := llmTaskID(ctx)
	metadata := llmRequestMetadata(ctx)
	stage := firstNonEmpty(metadata.Stage, "unlabeled")
	unitID := firstNonEmpty(metadata.UnitID, "-")
	attempt := llmRetryAttempt(ctx)
	queueStarted := time.Now()
	if err := a.acquire(ctx); err != nil {
		snapshot := a.limiter.taskSnapshot(taskID)
		totalTokens := EstimateMessageTokens(messages)
		log.Printf("[LLM request] event=queue_failed task=%s stage=%s unit=%s attempt=%d batch_inputs=%d batch_limit=%d estimated_input_tokens=%d source_tokens=%d prompt_overhead_tokens=%d prompt_prefix_tokens=%d prompt_prefix_hash=%s queue_wait_ms=%d active=%d queued=%d effective_limit=%d error=%q",
			taskID, stage, unitID, attempt, metadata.InputCount, metadata.BatchLimit, totalTokens, metadata.SourceTokens, max(0, totalTokens-metadata.SourceTokens), metadata.PromptPrefixTokens, firstNonEmpty(metadata.PromptPrefixHash, "-"), time.Since(queueStarted).Milliseconds(), snapshot.Active, snapshot.Queued, snapshot.Limit, compactLLMLogError(err))
		return "", err
	}
	queueWait := time.Since(queueStarted)
	requestCtx := ctx
	requestCancel := func() {}
	if a.requestTimeout > 0 {
		requestCtx, requestCancel = context.WithTimeout(ctx, a.requestTimeout)
	}
	defer requestCancel()
	snapshot := a.limiter.taskSnapshot(taskID)
	totalTokens := EstimateMessageTokens(messages)
	log.Printf("[LLM request] event=started task=%s stage=%s unit=%s attempt=%d batch_inputs=%d batch_limit=%d estimated_input_tokens=%d source_tokens=%d prompt_overhead_tokens=%d prompt_prefix_tokens=%d prompt_prefix_hash=%s queue_wait_ms=%d active=%d queued=%d effective_limit=%d timeout_ms=%d",
		taskID, stage, unitID, attempt, metadata.InputCount, metadata.BatchLimit, totalTokens, metadata.SourceTokens, max(0, totalTokens-metadata.SourceTokens), metadata.PromptPrefixTokens, firstNonEmpty(metadata.PromptPrefixHash, "-"), queueWait.Milliseconds(), snapshot.Active, snapshot.Queued, snapshot.Limit, a.requestTimeout.Milliseconds())
	started := time.Now()
	response, err := a.base.Chat(requestCtx, messages)
	elapsed := time.Since(started)
	if err == nil && strings.TrimSpace(response) == "" {
		err = errors.New("LLM provider returned an empty response")
	}
	a.limiter.releaseWithOutcome(taskID, err, elapsed)
	snapshot = a.limiter.taskSnapshot(taskID)
	status := "completed"
	if err != nil {
		status = "failed"
	}
	log.Printf("[LLM request] event=%s task=%s stage=%s unit=%s attempt=%d provider_latency_ms=%d total_elapsed_ms=%d response_chars=%d active=%d queued=%d effective_limit=%d error=%q",
		status, taskID, stage, unitID, attempt, elapsed.Milliseconds(), (queueWait + elapsed).Milliseconds(), len(response), snapshot.Active, snapshot.Queued, snapshot.Limit, compactLLMLogError(err))
	return response, err
}

func (a *concurrencyLimitedAdapter) ChatStream(ctx context.Context, messages []Message, onChunk func(string)) error {
	taskID := llmTaskID(ctx)
	queueStarted := time.Now()
	if err := a.acquire(ctx); err != nil {
		log.Printf("[LLM request] event=queue_failed task=%s stage=stream queue_wait_ms=%d error=%q", taskID, time.Since(queueStarted).Milliseconds(), compactLLMLogError(err))
		return err
	}
	requestCtx := ctx
	requestCancel := func() {}
	if a.requestTimeout > 0 {
		requestCtx, requestCancel = context.WithTimeout(ctx, a.requestTimeout)
	}
	defer requestCancel()
	started := time.Now()
	err := a.base.ChatStream(requestCtx, messages, onChunk)
	elapsed := time.Since(started)
	a.limiter.releaseWithOutcome(taskID, err, elapsed)
	log.Printf("[LLM request] event=stream_finished task=%s provider_latency_ms=%d queue_wait_ms=%d error=%q", taskID, elapsed.Milliseconds(), time.Since(queueStarted).Milliseconds()-elapsed.Milliseconds(), compactLLMLogError(err))
	return err
}

func compactLLMLogError(err error) string {
	if err == nil {
		return ""
	}
	return strings.ReplaceAll(TruncateTextToTokens(err.Error(), 80), "\n", " ")
}
