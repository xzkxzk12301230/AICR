package scan

import (
	"context"
	"testing"
	"time"

	"github.com/aicr/platform/internal/models"
)

func TestCancelSignalsActiveScanImmediately(t *testing.T) {
	taskID := "cancel-active-test"
	ctx, cancel := context.WithCancel(context.Background())
	activeScans.Store(taskID, activeScanControl{ctx: ctx, cancel: cancel})
	stageCtx, stopStage := scanExecutionContext(nil, taskID)
	t.Cleanup(func() {
		stopStage()
		cancel()
		activeScans.Delete(taskID)
	})

	if !Cancel(taskID) {
		t.Fatal("active scan was not found")
	}
	select {
	case <-ctx.Done():
	case <-time.After(100 * time.Millisecond):
		t.Fatal("active scan context was not cancelled promptly")
	}
	select {
	case <-stageCtx.Done():
	case <-time.After(100 * time.Millisecond):
		t.Fatal("scan stage did not inherit active task cancellation")
	}
	if !activeScanCancelled(&models.ScanTask{Base: models.Base{ID: taskID}}) {
		t.Fatal("cancelled active scan was not observable by finalization guards")
	}
}

func TestRemoveQueuedTaskDropsHeapEntry(t *testing.T) {
	scheduler := &Scheduler{
		queued: map[string]bool{},
		wake:   make(chan struct{}, 1),
	}
	scheduler.enqueueLocked("cancel-me", 10, time.Now())
	scheduler.enqueueLocked("keep-me", 1, time.Now().Add(time.Second))

	if !scheduler.removeQueued("cancel-me") {
		t.Fatal("queued task was not removed")
	}
	if scheduler.queued["cancel-me"] || scheduler.queue.Len() != 1 || scheduler.queue[0].taskID != "keep-me" {
		t.Fatalf("queue still contains cancelled task: queue=%#v queued=%#v", scheduler.queue, scheduler.queued)
	}
	if scheduler.removeQueued("cancel-me") {
		t.Fatal("removing the same task twice unexpectedly succeeded")
	}
}
