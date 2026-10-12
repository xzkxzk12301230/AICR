package scan

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/aicr/platform/internal/models"
)

func maintenanceScheduler(t *testing.T) *Scheduler {
	t.Helper()
	s := &Scheduler{workers: 1, queued: map[string]bool{}, wake: make(chan struct{}, 1)}
	defaultSchedulerMu.Lock()
	previous := defaultScheduler
	defaultScheduler = s
	defaultSchedulerMu.Unlock()
	t.Cleanup(func() {
		defaultSchedulerMu.Lock()
		defaultScheduler = previous
		defaultSchedulerMu.Unlock()
	})
	return s
}

func waitMaintenancePaused(t *testing.T) {
	t.Helper()
	deadline := time.After(time.Second)
	for {
		scanLifecycle.mu.Lock()
		paused, changed := scanLifecycle.paused, scanLifecycle.changed
		scanLifecycle.mu.Unlock()
		if paused {
			return
		}
		select {
		case <-changed:
		case <-deadline:
			t.Fatal("maintenance did not pause dispatch")
		}
	}
}

func expectMaintenanceCancellation(mock sqlmock.Sqlmock) {
	mock.ExpectExec(`UPDATE "scan_tasks" SET .*WHERE status IN`).WillReturnResult(sqlmock.NewResult(0, 2))
}

func TestScanSubmissionTokenExpiresOnRelease(t *testing.T) {
	ctx, release, err := BeginScanSubmission(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	scanLifecycle.mu.Lock()
	scanLifecycle.paused = true
	scanLifecycle.signalLocked()
	scanLifecycle.mu.Unlock()
	defer func() {
		scanLifecycle.mu.Lock()
		scanLifecycle.paused = false
		scanLifecycle.signalLocked()
		scanLifecycle.mu.Unlock()
	}()
	if next, err := BeginScanAdmission(); !errors.Is(err, ErrScanAdmissionPaused) {
		if next != nil {
			next()
		}
		t.Fatalf("new admission bypassed pause: %v", err)
	}
	nested, err := beginScanAdmission(ctx)
	if err != nil {
		t.Fatalf("existing submission could not finish enqueue: %v", err)
	}
	release()
	release()
	if next, err := beginScanAdmission(ctx); !errors.Is(err, ErrScanAdmissionPaused) {
		if next != nil {
			next()
		}
		t.Fatalf("released token bypassed pause: %v", err)
	}
	foreign := context.WithValue(context.Background(), scanSubmissionKey{}, &scanSubmissionToken{gate: &scanLifecycleGate{}, active: true})
	if next, err := beginScanAdmission(foreign); !errors.Is(err, ErrScanAdmissionPaused) {
		if next != nil {
			next()
		}
		t.Fatalf("foreign token bypassed pause: %v", err)
	}
	nested()
	nested()
	scanLifecycle.mu.Lock()
	count := scanLifecycle.admissions
	scanLifecycle.mu.Unlock()
	if count != 0 {
		t.Fatalf("admission count after repeated releases=%d", count)
	}
}

func TestAnalysisBarrierWaitsSubmissionAndExecutionTail(t *testing.T) {
	db, mock := deletedTaskTestDB(t)
	expectMaintenanceCancellation(mock)
	s := maintenanceScheduler(t)
	s.enqueue("queued-old", 1, time.Now())
	_, releaseSubmission, err := BeginScanSubmission(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer releaseSubmission()
	outer, err := BeginScanExecution("old-worker")
	if err != nil {
		t.Fatal(err)
	}
	defer outer()
	inner, err := BeginScanExecution("old-worker")
	if err != nil {
		t.Fatal(err)
	}
	defer inner()
	execCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	activeScans.Store("old-worker", activeScanControl{ctx: execCtx, cancel: cancel})
	defer activeScans.Delete("old-worker")
	ctx, stop := context.WithTimeout(context.Background(), 2*time.Second)
	defer stop()
	type result struct {
		release func()
		err     error
	}
	done := make(chan result, 1)
	go func() { release, err := AcquireAnalysisClearBarrier(ctx, db); done <- result{release, err} }()
	waitMaintenancePaused(t)
	select {
	case <-execCtx.Done():
	case <-time.After(time.Second):
		t.Fatal("active execution was not cancelled")
	}
	if item := s.pop(); item != nil {
		item.executionRelease()
		t.Fatal("dispatch continued while draining")
	}
	if release, err := BeginScanExecution("new-worker"); !errors.Is(err, ErrScanAdmissionPaused) {
		if release != nil {
			release()
		}
		t.Fatalf("new execution accepted during maintenance: %v", err)
	}
	// StartScan may enter through an existing scheduler lease after gate closure.
	nested, err := BeginScanExecution("old-worker")
	if err != nil {
		t.Fatal(err)
	}
	nested()
	inner()
	activeScans.Delete("old-worker")
	releaseSubmission()
	select {
	case r := <-done:
		if r.release != nil {
			r.release()
		}
		t.Fatalf("barrier returned before worker tail exited: %v", r.err)
	case <-time.After(40 * time.Millisecond):
	}
	// Model a queue write in the already leased retry tail after the initial
	// cancellation. The final queue clear must remove it before deletion.
	s.enqueue("stale-retry-tail", 1, time.Now())
	outer()
	var r result
	select {
	case r = <-done:
	case <-time.After(time.Second):
		t.Fatal("barrier did not finish after execution exited")
	}
	if r.err != nil {
		t.Fatal(r.err)
	}
	defer r.release()
	s.mu.Lock()
	queueSize, indexSize := len(s.queue), len(s.queued)
	s.mu.Unlock()
	if queueSize != 0 || indexSize != 0 {
		t.Fatalf("stale queue survived drain: %d/%d", queueSize, indexSize)
	}
	stop() // The deletion transaction retains its barrier after drain ctx exits.
	if !scanDispatchPaused() {
		t.Fatal("successful barrier was tied to drain context")
	}
	r.release()
	r.release()
	if scanDispatchPaused() {
		t.Fatal("release did not resume dispatch")
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestAnalysisBarrierTracksPoppedItemBeforeSafeExecute(t *testing.T) {
	db, mock := deletedTaskTestDB(t)
	expectMaintenanceCancellation(mock)
	s := maintenanceScheduler(t)
	s.enqueue("popped-old", 1, time.Now())
	item := s.pop()
	if item == nil || item.executionRelease == nil {
		t.Fatal("popped item has no execution lease")
	}
	defer item.executionRelease()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		release, err := AcquireAnalysisClearBarrier(ctx, db)
		if release != nil {
			release()
		}
		done <- err
	}()
	waitMaintenancePaused(t)
	select {
	case err := <-done:
		t.Fatalf("popped worker disappeared from drain: %v", err)
	case <-time.After(40 * time.Millisecond):
	}
	item.executionRelease()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestAnalysisBarrierWaitsSafeExecuteCompletionHook(t *testing.T) {
	db, mock := deletedTaskTestDB(t)
	s := maintenanceScheduler(t)
	s.db = db
	mock.ExpectQuery(`SELECT \* FROM "scan_tasks"`).WillReturnRows(sqlmock.NewRows([]string{"id", "status", "attempts", "max_attempts"}).AddRow("hook-tail", "pending", 2, 2))
	mock.ExpectExec(`UPDATE "scan_tasks"`).WillReturnResult(sqlmock.NewResult(0, 1))
	expectMaintenanceCancellation(mock)
	hookStarted, finishHook := make(chan struct{}), make(chan struct{})
	completionHookMu.RLock()
	previousHook := completionHook
	completionHookMu.RUnlock()
	SetCompletionHook(func(string) { close(hookStarted); <-finishHook })
	defer SetCompletionHook(previousHook)
	workerDone := make(chan struct{})
	go func() { defer close(workerDone); s.safeExecute(1, &scanQueueItem{taskID: "hook-tail"}) }()
	select {
	case <-hookStarted:
	case <-time.After(time.Second):
		t.Fatal("worker did not enter completion tail")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		release, err := AcquireAnalysisClearBarrier(ctx, db)
		if release != nil {
			release()
		}
		done <- err
	}()
	waitMaintenancePaused(t)
	select {
	case err := <-done:
		close(finishHook)
		t.Fatalf("barrier ignored completion hook: %v", err)
	case <-time.After(40 * time.Millisecond):
	}
	close(finishHook)
	<-workerDone
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestAnalysisBarrierTimeoutRestoresAdmissionWithoutFakingExit(t *testing.T) {
	db, mock := deletedTaskTestDB(t)
	expectMaintenanceCancellation(mock)
	maintenanceScheduler(t)
	releaseExecution, err := BeginScanExecution("slow-exit")
	if err != nil {
		t.Fatal(err)
	}
	defer releaseExecution()
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	release, err := AcquireAnalysisClearBarrier(ctx, db)
	if release != nil {
		release()
		t.Fatal("timed out drain granted deletion permission")
	}
	if !errors.Is(err, ErrAnalysisDrainTimeout) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("wrong timeout classification: %v", err)
	}
	if !hasScanExecution("slow-exit") {
		t.Fatal("timeout falsely released the still running worker")
	}
	admission, err := BeginScanAdmission()
	if err != nil {
		t.Fatalf("timeout left scheduler paused: %v", err)
	}
	admission()
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestAnalysisBarrierSubmissionTimeoutDoesNotCancelDurableRows(t *testing.T) {
	db, mock := deletedTaskTestDB(t)
	maintenanceScheduler(t)
	_, releaseSubmission, err := BeginScanSubmission(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer releaseSubmission()
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	release, err := AcquireAnalysisClearBarrier(ctx, db)
	if release != nil {
		release()
		t.Fatal("in-flight submission was ignored")
	}
	if !errors.Is(err, ErrAnalysisDrainTimeout) || scanDispatchPaused() {
		t.Fatalf("failed drain state: %v", err)
	}
	// No SQL is expected: an admitted submitter may still be creating its row.
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestAnalysisBarrierDatabaseFailurePreservesQueueAndResumes(t *testing.T) {
	db, mock := deletedTaskTestDB(t)
	mock.ExpectExec(`UPDATE "scan_tasks"`).WillReturnError(errors.New("database unavailable"))
	s := maintenanceScheduler(t)
	s.enqueue("keep-on-error", 1, time.Now())
	release, err := AcquireAnalysisClearBarrier(context.Background(), db)
	if release != nil {
		release()
		t.Fatal("database failure granted deletion permission")
	}
	if err == nil || scanDispatchPaused() {
		t.Fatalf("database failure did not restore scheduler: %v", err)
	}
	item := s.pop()
	if item == nil || item.taskID != "keep-on-error" {
		t.Fatal("database failure lost queued task")
	}
	item.executionRelease()
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestAnalysisBarrierRejectsConcurrentClear(t *testing.T) {
	db, mock := deletedTaskTestDB(t)
	expectMaintenanceCancellation(mock)
	maintenanceScheduler(t)
	release, err := AcquireAnalysisClearBarrier(context.Background(), db)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	second, err := AcquireAnalysisClearBarrier(context.Background(), db)
	if second != nil {
		second()
		t.Fatal("concurrent clear acquired barrier")
	}
	if !errors.Is(err, ErrAnalysisMaintenanceBusy) {
		t.Fatalf("wrong busy classification: %v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestSchedulerRetryCannotResurrectCancelledTask(t *testing.T) {
	db, mock := deletedTaskTestDB(t)
	mock.ExpectBegin()
	mock.ExpectExec(`UPDATE "scan_tasks" SET .*WHERE \(id = .* AND status =`).WillReturnResult(sqlmock.NewResult(0, 0))
	mock.ExpectRollback()
	s := &Scheduler{db: db}
	if s.prepareRetry(&models.ScanTask{Base: models.Base{ID: "cancelled-retry"}, Status: "failed"}) {
		t.Fatal("retry resurrected cancelled task")
	}
	// No finding deletion is allowed after the failed status comparison.
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestSchedulerDatabaseSurvivesSubmittingRequestCancellation(t *testing.T) {
	db, mock := deletedTaskTestDB(t)
	requestCtx, cancel := context.WithCancel(context.Background())
	requestDB := db.WithContext(requestCtx)
	workerDB := detachedSchedulerDB(requestDB)
	cancel()
	if !errors.Is(requestDB.Statement.Context.Err(), context.Canceled) {
		t.Fatal("test submitting request was not cancelled")
	}
	if err := workerDB.Statement.Context.Err(); err != nil {
		t.Fatalf("worker retained request cancellation: %v", err)
	}
	mock.ExpectQuery(`SELECT \* FROM "scan_tasks"`).WillReturnRows(sqlmock.NewRows([]string{"id", "status"}).AddRow("background-task", "pending"))
	var task models.ScanTask
	if err := workerDB.First(&task, "id = ?", "background-task").Error; err != nil {
		t.Fatalf("background queue query failed after response: %v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}
