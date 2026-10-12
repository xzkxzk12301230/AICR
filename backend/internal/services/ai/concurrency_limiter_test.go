package ai

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"
)

type blockingConcurrencyAdapter struct {
	started chan struct{}
	release chan struct{}
}

type timingAdapter struct {
	mu    sync.Mutex
	times []time.Time
}

type taskAwareBlockingAdapter struct {
	started chan string
	release chan struct{}
}

func (a *taskAwareBlockingAdapter) Chat(ctx context.Context, _ []Message) (string, error) {
	select {
	case a.started <- llmTaskID(ctx):
	case <-ctx.Done():
		return "", ctx.Err()
	}
	select {
	case <-a.release:
		return "ok", nil
	case <-ctx.Done():
		return "", ctx.Err()
	}
}
func (a *taskAwareBlockingAdapter) ChatStream(ctx context.Context, messages []Message, _ func(string)) error {
	_, err := a.Chat(ctx, messages)
	return err
}
func (a *taskAwareBlockingAdapter) Name() string { return "task-aware-blocking" }

func (a *timingAdapter) Chat(context.Context, []Message) (string, error) {
	a.mu.Lock()
	a.times = append(a.times, time.Now())
	a.mu.Unlock()
	return "ok", nil
}
func (a *timingAdapter) ChatStream(ctx context.Context, messages []Message, onChunk func(string)) error {
	_, err := a.Chat(ctx, messages)
	return err
}
func (a *timingAdapter) Name() string { return "timing" }

func (a *blockingConcurrencyAdapter) Chat(ctx context.Context, _ []Message) (string, error) {
	select {
	case a.started <- struct{}{}:
	case <-ctx.Done():
		return "", ctx.Err()
	}
	select {
	case <-a.release:
		return "ok", nil
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

func (a *blockingConcurrencyAdapter) ChatStream(context.Context, []Message, func(string)) error {
	return nil
}

func (a *blockingConcurrencyAdapter) Name() string { return "blocking" }

func TestRuntimeConcurrencyLimitIsSharedAcrossAdapters(t *testing.T) {
	base := &blockingConcurrencyAdapter{started: make(chan struct{}), release: make(chan struct{}, 3)}
	runtime := RuntimeConfig{Provider: "test", BaseURL: "test://" + t.Name(), Model: "test", APIKey: t.Name(), Concurrent: 2}
	adapters := []LLMAdapter{
		withRuntimeConcurrencyLimit(base, runtime),
		withRuntimeConcurrencyLimit(base, runtime),
		withRuntimeConcurrencyLimit(base, runtime),
	}
	errors := make(chan error, len(adapters))
	for _, adapter := range adapters {
		go func(adapter LLMAdapter) {
			_, err := adapter.Chat(context.Background(), nil)
			errors <- err
		}(adapter)
	}
	for i := 0; i < 2; i++ {
		select {
		case <-base.started:
		case <-time.After(time.Second):
			t.Fatal("configured LLM concurrency was not reached")
		}
	}
	select {
	case <-base.started:
		t.Fatal("third request bypassed the shared concurrency limit")
	case <-time.After(100 * time.Millisecond):
	}
	base.release <- struct{}{}
	select {
	case <-base.started:
	case <-time.After(time.Second):
		t.Fatal("queued request did not start after a slot was released")
	}
	base.release <- struct{}{}
	base.release <- struct{}{}
	for range adapters {
		if err := <-errors; err != nil {
			t.Fatal(fmt.Errorf("limited request failed: %w", err))
		}
	}
}

func TestRuntimeRPSLimitIsSharedAcrossAdapters(t *testing.T) {
	base := &timingAdapter{}
	runtime := RuntimeConfig{Provider: "test", BaseURL: "test://" + t.Name(), Model: "test", APIKey: t.Name(), Concurrent: 3, RequestsPerSecond: 20}
	start := time.Now()
	for i := 0; i < 3; i++ {
		adapter := withRuntimeConcurrencyLimit(base, runtime)
		if _, err := adapter.Chat(context.Background(), nil); err != nil {
			t.Fatal(err)
		}
	}
	base.mu.Lock()
	times := append([]time.Time(nil), base.times...)
	base.mu.Unlock()
	if len(times) != 3 {
		t.Fatalf("unexpected request count: %d", len(times))
	}
	for i := 1; i < len(times); i++ {
		if delta := times[i].Sub(times[i-1]); delta < 40*time.Millisecond {
			t.Fatalf("shared RPS limiter allowed requests too close together: %v", delta)
		}
	}
	if time.Since(start) < 80*time.Millisecond {
		t.Fatal("RPS limiter did not delay the aggregate request stream")
	}
}

func TestRuntimeSchedulerGivesWaitingTaskTheNextSlot(t *testing.T) {
	base := &taskAwareBlockingAdapter{started: make(chan string, 8), release: make(chan struct{}, 8)}
	runtime := RuntimeConfig{
		Provider: "test", BaseURL: "test://" + t.Name(), Model: "test", APIKey: t.Name(),
		Concurrent: 2, PerTaskConcurrent: 1, PerTaskBurst: 2,
	}
	adapter := withRuntimeConcurrencyLimit(base, runtime)
	errors := make(chan error, 4)
	start := func(taskID string) {
		go func() {
			_, err := adapter.Chat(WithLLMTaskID(context.Background(), taskID), nil)
			errors <- err
		}()
	}
	start("task-a")
	start("task-a")
	for index := 0; index < 2; index++ {
		select {
		case taskID := <-base.started:
			if taskID != "task-a" {
				t.Fatalf("unexpected initial task: %s", taskID)
			}
		case <-time.After(time.Second):
			t.Fatal("single task did not use its configured burst")
		}
	}
	start("task-a")
	start("task-b")
	limited := adapter.(*concurrencyLimitedAdapter)
	deadline := time.Now().Add(time.Second)
	for {
		limited.limiter.mu.Lock()
		queued := len(limited.limiter.waiting)
		limited.limiter.mu.Unlock()
		if queued >= 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("contending tasks were not both queued")
		}
		time.Sleep(time.Millisecond)
	}
	base.release <- struct{}{}
	select {
	case taskID := <-base.started:
		if taskID != "task-b" {
			t.Fatalf("waiting task was starved; next slot went to %s", taskID)
		}
	case <-time.After(time.Second):
		t.Fatal("waiting task did not receive the released provider slot")
	}
	for index := 0; index < 3; index++ {
		base.release <- struct{}{}
	}
	for index := 0; index < 4; index++ {
		if err := <-errors; err != nil {
			t.Fatal(err)
		}
	}
}
