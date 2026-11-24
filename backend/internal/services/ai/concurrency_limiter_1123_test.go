package ai

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestMaxLLMRequestTimeout1200EndToEnd(t *testing.T) {
	if MaxLLMRequestTimeoutSeconds != 1200 {
		t.Fatalf("MaxLLMRequestTimeoutSeconds = %d, want 1200", MaxLLMRequestTimeoutSeconds)
	}
	if got := completionTimeoutCeiling(1200 * time.Second); got != 65536 {
		t.Fatalf("completionTimeoutCeiling(1200s) = %d, want 65536", got)
	}
	if got := completionTimeoutCeiling(900 * time.Second); got != 49152 {
		t.Fatalf("completionTimeoutCeiling(900s) = %d, want 49152", got)
	}

	uniqueURL := fmt.Sprintf("https://example.invalid/timeout-1200-%d", time.Now().UnixNano())
	wrapped := withRuntimeConcurrencyLimit(&timingAdapter{}, RuntimeConfig{
		Provider:   SECLLMProvider,
		BaseURL:    uniqueURL,
		APIKey:     "k-1200",
		Concurrent: 12,
		Timeout:    1200,
	}).(*concurrencyLimitedAdapter)
	if wrapped.requestTimeout != 1200*time.Second {
		t.Fatalf("requestTimeout = %s, want 1200s", wrapped.requestTimeout)
	}
	if wrapped.queueTimeout != 20*time.Minute {
		t.Fatalf("queueTimeout = %s, want 20m", wrapped.queueTimeout)
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"findings\":[{\"title\":\"SQLi\",\"evidence\":\"concatenation\"}]}"},"finish_reason":"stop"}]}`))
	}))
	defer server.Close()
	result := TestSECScanConnection(context.Background(), server.URL, secFixtureKey, SECLLMDefaultModel, false, 1200, 32768)
	if !result.Success {
		t.Fatalf("TestSECScanConnection(timeout=1200) failed: %+v", result)
	}
}

func TestSharedLimiterBusyDoesNotOverwriteActiveScanFrom12To20(t *testing.T) {
	uniqueURL := fmt.Sprintf("https://example.invalid/no-overwrite-%d", time.Now().UnixNano())
	apiKey := "k-no-overwrite"

	scanBase := &auditFixLimiterTestAdapter{
		started: make(chan struct{}, 2),
		release: make(chan struct{}),
	}
	scanAdapter := withRuntimeConcurrencyLimit(scanBase, RuntimeConfig{
		Provider:          SECLLMProvider,
		BaseURL:           uniqueURL,
		APIKey:            apiKey,
		Concurrent:        12,
		PerTaskConcurrent: 4,
		PerTaskBurst:      8,
		RequestsPerSecond: 5,
	}).(*concurrencyLimitedAdapter)

	done := make(chan error, 1)
	go func() {
		_, err := scanAdapter.Chat(WithLLMTaskID(context.Background(), "active-scan"), []Message{{Role: "user", Content: "scan"}})
		done <- err
	}()
	select {
	case <-scanBase.started:
	case <-time.After(time.Second):
		t.Fatal("active scan request did not start")
	}

	// 1. Generic caller with higher LLM_CONCURRENCY=20 arriving while scan is busy
	// must NOT raise globalLimit/effectiveLimit from 12 to 20 or wipe RPS pacing.
	_ = withRuntimeConcurrencyLimit(&timingAdapter{}, RuntimeConfig{
		Provider:          SECLLMProvider,
		BaseURL:           uniqueURL,
		APIKey:            apiKey,
		Concurrent:        20,
		PerTaskConcurrent: 20,
		PerTaskBurst:      20,
		RequestsPerSecond: 0,
	})

	scanAdapter.limiter.mu.Lock()
	gotGlobal := scanAdapter.limiter.globalLimit
	gotEffective := scanAdapter.limiter.effectiveLimit
	gotPerTask := scanAdapter.limiter.perTaskLimit
	gotBurst := scanAdapter.limiter.perTaskBurst
	scanAdapter.limiter.mu.Unlock()
	scanAdapter.limiter.rateMu.Lock()
	gotRate := scanAdapter.limiter.rateInterval
	scanAdapter.limiter.rateMu.Unlock()

	if gotGlobal != 12 || gotEffective != 12 || gotPerTask != 4 || gotBurst != 8 {
		close(scanBase.release)
		t.Fatalf("busy shared limiter mutated by generic 20 caller: global=%d effective=%d perTask=%d burst=%d", gotGlobal, gotEffective, gotPerTask, gotBurst)
	}
	if gotRate <= 0 {
		close(scanBase.release)
		t.Fatalf("busy shared limiter rateInterval was cleared: %s", gotRate)
	}

	// 2. Auxiliary caller with PreserveSharedLimits=true and AdapterMaxConcurrent=4
	// must neither raise nor lower the shared limiter, while capping its own concurrency to 4.
	auxBase := &auditFixLimiterTestAdapter{
		started: make(chan struct{}, 8),
		release: make(chan struct{}),
	}
	auxAdapter := withRuntimeConcurrencyLimit(auxBase, RuntimeConfig{
		Provider:             SECLLMProvider,
		BaseURL:              uniqueURL,
		APIKey:               apiKey,
		Concurrent:           20,
		PreserveSharedLimits: true,
		AdapterMaxConcurrent: 4,
	}).(*concurrencyLimitedAdapter)

	scanAdapter.limiter.mu.Lock()
	if scanAdapter.limiter.globalLimit != 12 || scanAdapter.limiter.effectiveLimit != 12 {
		scanAdapter.limiter.mu.Unlock()
		close(scanBase.release)
		close(auxBase.release)
		t.Fatalf("PreserveSharedLimits mutated shared limiter: global=%d effective=%d", scanAdapter.limiter.globalLimit, scanAdapter.limiter.effectiveLimit)
	}
	scanAdapter.limiter.mu.Unlock()

	var auxWG sync.WaitGroup
	for i := 0; i < 6; i++ {
		auxWG.Add(1)
		go func(idx int) {
			defer auxWG.Done()
			_, _ = auxAdapter.Chat(WithLLMTaskID(context.Background(), fmt.Sprintf("remediation-%d", idx)), []Message{{Role: "user", Content: "fix"}})
		}(i)
	}
	for i := 0; i < 4; i++ {
		select {
		case <-auxBase.started:
		case <-time.After(2 * time.Second):
			close(scanBase.release)
			close(auxBase.release)
			t.Fatalf("only %d/4 auxiliary calls started", i)
		}
	}
	select {
	case <-auxBase.started:
		close(scanBase.release)
		close(auxBase.release)
		t.Fatal("auxiliary adapter exceeded AdapterMaxConcurrent=4")
	case <-time.After(150 * time.Millisecond):
	}

	close(auxBase.release)
	auxWG.Wait()
	close(scanBase.release)
	if err := <-done; err != nil {
		t.Fatalf("active scan failed: %v", err)
	}

	// Even when idle, PreserveSharedLimits=true must never overwrite 12 -> 20.
	_ = withRuntimeConcurrencyLimit(&timingAdapter{}, RuntimeConfig{
		Provider:             SECLLMProvider,
		BaseURL:              uniqueURL,
		APIKey:               apiKey,
		Concurrent:           20,
		PreserveSharedLimits: true,
	})
	scanAdapter.limiter.mu.Lock()
	defer scanAdapter.limiter.mu.Unlock()
	if scanAdapter.limiter.globalLimit != 12 || scanAdapter.limiter.effectiveLimit != 12 {
		t.Fatalf("idle PreserveSharedLimits mutated shared limiter: global=%d effective=%d", scanAdapter.limiter.globalLimit, scanAdapter.limiter.effectiveLimit)
	}
}

func TestSharedLimiterBusyStillAllowsTighteningLowerLimit(t *testing.T) {
	uniqueURL := fmt.Sprintf("https://example.invalid/tighten-busy-%d", time.Now().UnixNano())
	apiKey := "k-tighten"

	genericBase := &auditFixLimiterTestAdapter{
		started: make(chan struct{}, 2),
		release: make(chan struct{}),
	}
	genericAdapter := withRuntimeConcurrencyLimit(genericBase, RuntimeConfig{
		Provider:   SECLLMProvider,
		BaseURL:    uniqueURL,
		APIKey:     apiKey,
		Concurrent: 20,
	}).(*concurrencyLimitedAdapter)

	done := make(chan error, 1)
	go func() {
		_, err := genericAdapter.Chat(WithLLMTaskID(context.Background(), "generic"), nil)
		done <- err
	}()
	<-genericBase.started

	_ = withRuntimeConcurrencyLimit(&timingAdapter{}, RuntimeConfig{
		Provider:          SECLLMProvider,
		BaseURL:           uniqueURL,
		APIKey:            apiKey,
		Concurrent:        12,
		PerTaskConcurrent: 4,
		PerTaskBurst:      8,
	})

	genericAdapter.limiter.mu.Lock()
	gotGlobal, gotEffective, gotPerTask, gotBurst := genericAdapter.limiter.globalLimit, genericAdapter.limiter.effectiveLimit, genericAdapter.limiter.perTaskLimit, genericAdapter.limiter.perTaskBurst
	genericAdapter.limiter.mu.Unlock()
	close(genericBase.release)
	<-done

	if gotGlobal != 12 || gotEffective != 12 || gotPerTask != 4 || gotBurst != 8 {
		t.Fatalf("tightening busy limiter failed: global=%d effective=%d perTask=%d burst=%d", gotGlobal, gotEffective, gotPerTask, gotBurst)
	}
}

func TestHealthyLongStreamTimeoutDoesNotHalveConcurrency(t *testing.T) {
	limiter := &sharedLLMLimiter{
		activeByTask:   map[string]int{},
		globalLimit:    12,
		effectiveLimit: 12,
		perTaskLimit:   12,
		perTaskBurst:   12,
	}
	streamingAdapter := &auditFixLimiterTestAdapter{
		chatFn: func(ctx context.Context, _ []Message) (string, error) {
			// Simulate healthy continuous reasoning streaming until requestTimeout fires.
			markCompletionReasoning(ctx, 2048)
			<-ctx.Done()
			return "", fmt.Errorf("LLM SSE 读取中断: %w", ctx.Err())
		},
	}
	adapter := &concurrencyLimitedAdapter{
		base:           streamingAdapter,
		limiter:        limiter,
		requestTimeout: 60 * time.Millisecond,
		queueTimeout:   time.Second,
	}

	_, err := adapter.Chat(WithLLMTaskID(context.Background(), "long-stream"), []Message{{Role: "user", Content: "audit"}})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected deadline exceeded, got %v", err)
	}
	limiter.mu.Lock()
	gotEffective := limiter.effectiveLimit
	gotPressureUntil := limiter.pressureUntil
	limiter.mu.Unlock()
	if gotEffective != 12 {
		t.Fatalf("healthy long-stream single-request timeout halved effectiveLimit to %d, want 12", gotEffective)
	}
	if !gotPressureUntil.IsZero() {
		t.Fatalf("healthy long-stream timeout should not set pressureUntil, got %v", gotPressureUntil)
	}

	// Contrast: true gateway pressure (SSE idle timeout even after reasoning chars,
	// connect/header timeout, or zero-stream timeout) MUST halve effectiveLimit.
	cases := []struct {
		name    string
		outcome llmRequestOutcome
	}{
		{
			name: "sse_idle_timeout_after_reasoning",
			outcome: llmRequestOutcome{
				err:            fmt.Errorf("LLM SSE 读取中断: %w", errLLMStreamIdle),
				elapsed:        120 * time.Second,
				requestTimeout: 900 * time.Second,
				streamedChars:  4096,
			},
		},
		{
			name: "awaiting_headers_timeout",
			outcome: llmRequestOutcome{
				err:            errors.New("LLM request failed: Client.Timeout exceeded while awaiting headers"),
				elapsed:        900 * time.Second,
				requestTimeout: 900 * time.Second,
				streamedChars:  0,
			},
		},
		{
			name: "connect_dial_timeout",
			outcome: llmRequestOutcome{
				err:            errors.New("LLM request failed: dial tcp 10.0.0.1:80: i/o timeout"),
				elapsed:        30 * time.Second,
				requestTimeout: 900 * time.Second,
				streamedChars:  0,
			},
		},
		{
			name: "zero_progress_deadline_exceeded",
			outcome: llmRequestOutcome{
				err:            context.DeadlineExceeded,
				elapsed:        900 * time.Second,
				requestTimeout: 900 * time.Second,
				streamedChars:  0,
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			l := &sharedLLMLimiter{activeByTask: map[string]int{}, globalLimit: 12, effectiveLimit: 12, perTaskLimit: 12, perTaskBurst: 12}
			l.releaseWithOutcomeDetail("task", tc.outcome)
			if l.effectiveLimit != 6 {
				t.Fatalf("%s: effectiveLimit = %d, want 6", tc.name, l.effectiveLimit)
			}
		})
	}
}

func TestPerWaveBackoffDebouncePreventsCascadingCollapse(t *testing.T) {
	l := &sharedLLMLimiter{
		activeByTask:   map[string]int{},
		globalLimit:    20,
		effectiveLimit: 20,
		perTaskLimit:   12,
		perTaskBurst:   20,
	}
	wave1Start := time.Now().Add(-5 * time.Second)
	for i := 0; i < 10; i++ {
		l.releaseWithOutcomeDetail("task", llmRequestOutcome{
			err:       errors.New("LLM error 503: upstream overloaded"),
			elapsed:   5 * time.Second,
			startedAt: wave1Start.Add(time.Duration(i) * time.Millisecond),
		})
	}
	if l.effectiveLimit != 10 {
		t.Fatalf("same-wave concurrent 503s cascaded effectiveLimit to %d, want 10 (single halving per wave)", l.effectiveLimit)
	}

	// Wave 2 starts strictly after Wave 1's backoff timestamp and before now:
	// MUST halve once (10 -> 5) and debounce the rest of Wave 2.
	l.lastBackoffAt = time.Now().Add(-2 * time.Second)
	wave2Start := time.Now().Add(-1 * time.Second)
	for i := 0; i < 5; i++ {
		l.releaseWithOutcomeDetail("task", llmRequestOutcome{
			err:       errors.New("LLM error 503: upstream overloaded"),
			elapsed:   time.Second,
			startedAt: wave2Start.Add(time.Duration(i) * time.Millisecond),
		})
	}
	if l.effectiveLimit != 5 {
		t.Fatalf("wave 2 503s yielded effectiveLimit = %d, want 5", l.effectiveLimit)
	}

	// End-to-end concurrent adapter wave test: 8 concurrent in-flight Chat calls
	// that all fail together must only halve once (12 -> 6), never cascading to 1.
	gate := make(chan struct{})
	var entered atomic.Int32
	allEntered := make(chan struct{})
	waveLimiter := &sharedLLMLimiter{
		activeByTask:   map[string]int{},
		globalLimit:    12,
		effectiveLimit: 12,
		perTaskLimit:   12,
		perTaskBurst:   12,
	}
	waveAdapter := &concurrencyLimitedAdapter{
		base: &auditFixLimiterTestAdapter{
			chatFn: func(_ context.Context, _ []Message) (string, error) {
				if entered.Add(1) == 8 {
					close(allEntered)
				}
				<-gate
				return "", errors.New("LLM error 503: upstream overloaded")
			},
		},
		limiter:        waveLimiter,
		requestTimeout: 2 * time.Second,
		queueTimeout:   2 * time.Second,
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, _ = waveAdapter.Chat(WithLLMTaskID(context.Background(), fmt.Sprintf("wave-%d", idx)), nil)
		}(i)
	}
	select {
	case <-allEntered:
	case <-time.After(2 * time.Second):
		close(gate)
		t.Fatal("concurrent wave did not start all 8 requests")
	}
	close(gate)
	wg.Wait()
	waveLimiter.mu.Lock()
	gotWaveLimit := waveLimiter.effectiveLimit
	waveLimiter.mu.Unlock()
	if gotWaveLimit != 6 {
		t.Fatalf("end-to-end concurrent wave of 8 503s cascaded effectiveLimit to %d, want 6", gotWaveLimit)
	}
}

func TestTimeoutBackoffFloorNonOneVsSevereGatewayDrainToOne(t *testing.T) {
	l := &sharedLLMLimiter{
		activeByTask:   map[string]int{},
		globalLimit:    12,
		effectiveLimit: 12,
		perTaskLimit:   12,
		perTaskBurst:   12,
	}
	// Floor for perTaskLimit=12 is max(2, 12/3) = 4.
	var wantSeq = []int{6, 4, 4, 4}
	for wave, want := range wantSeq {
		if !l.lastBackoffAt.IsZero() {
			l.lastBackoffAt = time.Now().Add(-2 * time.Second)
		}
		l.releaseWithOutcomeDetail("task", llmRequestOutcome{
			err:       fmt.Errorf("LLM SSE 读取中断: %w", errLLMStreamIdle),
			elapsed:   120 * time.Second,
			startedAt: time.Now().Add(-time.Second),
		})
		if l.effectiveLimit != want {
			t.Fatalf("timeout wave %d: effectiveLimit = %d, want %d", wave+1, l.effectiveLimit, want)
		}
	}

	// Severe repeated 429/502/503/504 across waves CAN still drain to 1.
	for wave, want := range []int{2, 1} {
		l.lastBackoffAt = time.Now().Add(-2 * time.Second)
		l.releaseWithOutcomeDetail("task", llmRequestOutcome{
			err:       errors.New("LLM error 429: too many requests"),
			elapsed:   time.Second,
			startedAt: time.Now().Add(-time.Second),
		})
		if l.effectiveLimit != want {
			t.Fatalf("severe wave %d: effectiveLimit = %d, want %d", wave+1, l.effectiveLimit, want)
		}
	}

	// A timeout while already at effectiveLimit=1 must stay at 1 (never raise on error).
	l.lastBackoffAt = time.Now().Add(-2 * time.Second)
	l.releaseWithOutcomeDetail("task", llmRequestOutcome{
		err:       fmt.Errorf("LLM SSE 读取中断: %w", errLLMStreamIdle),
		elapsed:   120 * time.Second,
		startedAt: time.Now().Add(-time.Second),
	})
	if l.effectiveLimit != 1 {
		t.Fatalf("timeout at effectiveLimit=1 raised limit to %d", l.effectiveLimit)
	}

	// Verify smaller perTaskLimit (e.g. 4) still maintains non-1 floor of 2.
	small := &sharedLLMLimiter{activeByTask: map[string]int{}, globalLimit: 12, effectiveLimit: 12, perTaskLimit: 4, perTaskBurst: 8}
	for i := 0; i < 6; i++ {
		if !small.lastBackoffAt.IsZero() {
			small.lastBackoffAt = time.Now().Add(-2 * time.Second)
		}
		small.releaseWithOutcomeDetail("task", llmRequestOutcome{
			err:       errors.New("Client.Timeout exceeded while awaiting headers"),
			elapsed:   30 * time.Second,
			startedAt: time.Now().Add(-time.Second),
		})
	}
	if small.effectiveLimit != 2 {
		t.Fatalf("small perTaskLimit timeout floor = %d, want 2", small.effectiveLimit)
	}
}

func TestChatStreamHealthyLongStreamTimeoutDoesNotHalveConcurrency(t *testing.T) {
	limiter := &sharedLLMLimiter{
		activeByTask:   map[string]int{},
		globalLimit:    8,
		effectiveLimit: 8,
		perTaskLimit:   8,
		perTaskBurst:   8,
	}
	var streamed atomic.Int32
	base := &streamProgressTimeoutAdapter{
		onStream: func(ctx context.Context, onChunk func(string)) error {
			chunk := strings.Repeat("a", 300)
			onChunk(chunk)
			streamed.Add(int32(len(chunk)))
			<-ctx.Done()
			return ctx.Err()
		},
	}
	adapter := &concurrencyLimitedAdapter{
		base:           base,
		limiter:        limiter,
		requestTimeout: 50 * time.Millisecond,
		queueTimeout:   time.Second,
	}
	err := adapter.ChatStream(WithLLMTaskID(context.Background(), "stream-task"), nil, func(string) {})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected deadline exceeded, got %v", err)
	}
	if streamed.Load() < healthyLongStreamProgressMinChars {
		t.Fatalf("fixture did not stream enough chars: %d", streamed.Load())
	}
	limiter.mu.Lock()
	defer limiter.mu.Unlock()
	if limiter.effectiveLimit != 8 {
		t.Fatalf("healthy ChatStream long timeout halved effectiveLimit to %d, want 8", limiter.effectiveLimit)
	}
}

type streamProgressTimeoutAdapter struct {
	onStream func(context.Context, func(string)) error
}

func (a *streamProgressTimeoutAdapter) Chat(context.Context, []Message) (string, error) {
	return "ok", nil
}
func (a *streamProgressTimeoutAdapter) ChatStream(ctx context.Context, _ []Message, onChunk func(string)) error {
	return a.onStream(ctx, onChunk)
}
func (a *streamProgressTimeoutAdapter) Name() string { return SECLLMProvider }
