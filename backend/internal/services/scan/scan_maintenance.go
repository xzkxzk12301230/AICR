package scan

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/aicr/platform/internal/models"
	"gorm.io/gorm"
)

var (
	ErrScanAdmissionPaused     = errors.New("scan submissions are paused for analysis maintenance")
	ErrAnalysisMaintenanceBusy = errors.New("analysis maintenance is already in progress")
	ErrAnalysisDrainTimeout    = errors.New("timed out waiting for scan executions to exit")
)

// This gate belongs to the single backend process. An execution lease covers
// the complete worker frame, including retry persistence and completion hooks.
type scanLifecycleGate struct {
	mu         sync.Mutex
	paused     bool
	admissions int
	executions map[string]int
	changed    chan struct{}
}

var scanLifecycle = scanLifecycleGate{executions: make(map[string]int), changed: make(chan struct{})}

type scanSubmissionKey struct{}
type scanSubmissionToken struct {
	gate   *scanLifecycleGate
	active bool // protected by gate.mu
}

func (g *scanLifecycleGate) signalLocked() {
	close(g.changed)
	g.changed = make(chan struct{})
}

// BeginScanSubmission protects DB task creation through EnqueueScan. Pass the
// returned context to EnqueueScan so this already admitted submission can finish
// even if maintenance starts between creation and enqueue. Release before long
// waits for scan completion; the worker owns a separate execution lease.
func BeginScanSubmission(ctx context.Context) (context.Context, func(), error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return ctx, nil, err
	}
	g := &scanLifecycle
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.paused {
		return ctx, nil, ErrScanAdmissionPaused
	}
	token := &scanSubmissionToken{gate: g, active: true}
	g.admissions++
	g.signalLocked()
	var once sync.Once
	release := func() {
		once.Do(func() {
			g.mu.Lock()
			token.active = false
			g.admissions--
			g.signalLocked()
			g.mu.Unlock()
		})
	}
	return context.WithValue(ctx, scanSubmissionKey{}, token), release, nil
}

// BeginScanAdmission is for operations that do not need nested admission.
func BeginScanAdmission() (func(), error) {
	return beginScanAdmission(context.Background())
}

func beginScanAdmission(ctx context.Context) (func(), error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	g := &scanLifecycle
	g.mu.Lock()
	defer g.mu.Unlock()
	token, _ := ctx.Value(scanSubmissionKey{}).(*scanSubmissionToken)
	admitted := token != nil && token.gate == g && token.active
	if g.paused && !admitted {
		return nil, ErrScanAdmissionPaused
	}
	g.admissions++
	g.signalLocked()
	var once sync.Once
	return func() {
		once.Do(func() {
			g.mu.Lock()
			g.admissions--
			g.signalLocked()
			g.mu.Unlock()
		})
	}, nil
}

// BeginScanExecution is also used by StartScan. The scheduler's outer lease and
// StartScan's inner lease may overlap for the same task, including after the
// gate closes. No new task may begin while maintenance is draining.
func BeginScanExecution(taskID string) (func(), error) {
	taskID = strings.TrimSpace(taskID)
	if taskID == "" {
		return nil, fmt.Errorf("cannot begin an empty scan execution")
	}
	g := &scanLifecycle
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.paused && g.executions[taskID] == 0 {
		return nil, ErrScanAdmissionPaused
	}
	return g.beginExecutionLocked(taskID), nil
}

func (g *scanLifecycleGate) beginExecutionLocked(taskID string) func() {
	g.executions[taskID]++
	g.signalLocked()
	var once sync.Once
	return func() {
		once.Do(func() {
			g.mu.Lock()
			g.executions[taskID]--
			if g.executions[taskID] == 0 {
				delete(g.executions, taskID)
			}
			g.signalLocked()
			g.mu.Unlock()
		})
	}
}

func scanDispatchPaused() bool {
	scanLifecycle.mu.Lock()
	defer scanLifecycle.mu.Unlock()
	return scanLifecycle.paused
}

func hasScanExecution(taskID string) bool {
	scanLifecycle.mu.Lock()
	defer scanLifecycle.mu.Unlock()
	return scanLifecycle.executions[taskID] > 0
}

func cancelLocalScanExecutions() bool {
	active := false
	activeScans.Range(func(_, value interface{}) bool {
		active = true
		if control, ok := value.(activeScanControl); ok && control.cancel != nil {
			control.cancel()
		}
		return true
	})
	return active
}

func wakeScanScheduler() {
	defaultSchedulerMu.Lock()
	s := defaultScheduler
	defaultSchedulerMu.Unlock()
	if s != nil {
		s.mu.Lock()
		workers := s.workers
		s.mu.Unlock()
		for i := 0; i < workers; i++ {
			s.signal()
		}
	}
}

func clearScanDispatchQueue() {
	defaultSchedulerMu.Lock()
	s := defaultScheduler
	defaultSchedulerMu.Unlock()
	if s != nil {
		s.mu.Lock()
		s.queue = nil
		s.queued = make(map[string]bool)
		s.mu.Unlock()
	}
}

// AcquireAnalysisClearBarrier pauses submissions and dispatch, cancels scans,
// and waits for all admitted writers and actual execution frames to leave.
// Only a successful acquisition permits the caller to delete analysis data.
// The successful barrier survives cancellation of ctx and must be released
// after the deletion transaction. Errors always reopen the gate.
func AcquireAnalysisClearBarrier(ctx context.Context, db *gorm.DB) (func(), error) {
	if db == nil {
		return nil, fmt.Errorf("analysis maintenance requires a database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if _, bounded := ctx.Deadline(); !bounded {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 45*time.Second)
		defer cancel()
	}
	g := &scanLifecycle
	g.mu.Lock()
	if g.paused {
		g.mu.Unlock()
		return nil, ErrAnalysisMaintenanceBusy
	}
	g.paused = true
	g.signalLocked()
	g.mu.Unlock()
	var once sync.Once
	release := func() {
		once.Do(func() {
			g.mu.Lock()
			g.paused = false
			g.signalLocked()
			g.mu.Unlock()
			wakeScanScheduler()
		})
	}
	succeeded := false
	defer func() {
		if !succeeded {
			release()
		}
	}()
	wait := func(executions bool) error {
		for {
			active := cancelLocalScanExecutions()
			g.mu.Lock()
			idle := g.admissions == 0 && (!executions || (len(g.executions) == 0 && !active))
			changed := g.changed
			g.mu.Unlock()
			if err := ctx.Err(); err != nil {
				return fmt.Errorf("%w: %w", ErrAnalysisDrainTimeout, err)
			}
			if idle {
				return nil
			}
			timer := time.NewTimer(25 * time.Millisecond)
			select {
			case <-ctx.Done():
				timer.Stop()
				return fmt.Errorf("%w: %w", ErrAnalysisDrainTimeout, ctx.Err())
			case <-changed:
				timer.Stop()
			case <-timer.C:
			}
		}
	}
	// Existing create+enqueue submissions finish first, so cancellation includes
	// every row they created. Active execution contexts are cancelled immediately.
	if err := wait(false); err != nil {
		return nil, err
	}
	if err := db.WithContext(ctx).Model(&models.ScanTask{}).
		Where("status IN ?", []string{"pending", "running", "queued", "paused"}).
		Updates(map[string]interface{}{"status": "cancelled", "phase": "cancelled", "completed_at": time.Now()}).Error; err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("%w: %w", ErrAnalysisDrainTimeout, ctx.Err())
		}
		return nil, fmt.Errorf("cancel scans before analysis maintenance: %w", err)
	}
	clearScanDispatchQueue()
	if err := wait(true); err != nil {
		return nil, err
	}
	// Already leased worker frames may finish queueing their retry after the
	// first cancellation. All frames are gone now, so this is the final heap.
	clearScanDispatchQueue()
	succeeded = true
	return release, nil
}
