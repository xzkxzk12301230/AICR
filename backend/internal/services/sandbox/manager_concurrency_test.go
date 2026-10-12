package sandbox

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestManagerExecutionGateSerializesAtConfiguredLimit(t *testing.T) {
	manager := &Manager{config: Config{Concurrency: 1}}
	releaseFirst, err := manager.acquireExecutionSlot(context.Background())
	if err != nil {
		t.Fatalf("acquire first slot: %v", err)
	}

	acquiredSecond := make(chan struct{})
	go func() {
		releaseSecond, acquireErr := manager.acquireExecutionSlot(context.Background())
		if acquireErr == nil {
			close(acquiredSecond)
			releaseSecond()
		}
	}()

	select {
	case <-acquiredSecond:
		t.Fatal("second execution acquired the only slot before it was released")
	case <-time.After(25 * time.Millisecond):
	}

	releaseFirst()
	select {
	case <-acquiredSecond:
	case <-time.After(time.Second):
		t.Fatal("second execution did not acquire the released slot")
	}
}

func TestManagerExecutionGateHonorsCancellation(t *testing.T) {
	manager := &Manager{config: Config{Concurrency: 1}}
	release, err := manager.acquireExecutionSlot(context.Background())
	if err != nil {
		t.Fatalf("acquire first slot: %v", err)
	}
	defer release()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := manager.acquireExecutionSlot(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("acquireExecutionSlot() error = %v, want context.Canceled", err)
	}
}
