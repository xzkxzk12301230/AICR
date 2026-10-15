package scan

import (
	"container/heap"
	"context"
	"fmt"
	"log"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aicr/platform/internal/config"
	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
	"gorm.io/gorm"
)

type scanQueueItem struct {
	taskID           string
	priority         int
	createdAt        time.Time
	executionRelease func()
}
type scanPriorityQueue []*scanQueueItem

const orphanedRunningTaskThreshold = 15 * time.Minute

// Infrastructure interruptions have their own bounded allowance; they are not
// completed scan failures. Keep Attempts as the physical execution count.
const maxInterruptedRecoveries = 3

// Executions ended by a user pause are not failures either, and have no cap.
func scanFailureAttempts(task models.ScanTask) int {
	return max(0, task.Attempts-task.InterruptedRecoveries-task.PausedExecutions)
}

func (q scanPriorityQueue) Len() int { return len(q) }
func (q scanPriorityQueue) Less(i, j int) bool {
	if q[i].priority != q[j].priority {
		return q[i].priority > q[j].priority
	}
	return q[i].createdAt.Before(q[j].createdAt)
}
func (q scanPriorityQueue) Swap(i, j int)           { q[i], q[j] = q[j], q[i] }
func (q *scanPriorityQueue) Push(value interface{}) { *q = append(*q, value.(*scanQueueItem)) }
func (q *scanPriorityQueue) Pop() interface{} {
	old := *q
	item := old[len(old)-1]
	*q = old[:len(old)-1]
	return item
}

// Scheduler keeps the durable queue in scan_tasks and uses this heap only as
// a bounded, priority-aware in-process dispatch index.
type Scheduler struct {
	db       *gorm.DB
	workers  int
	mu       sync.Mutex
	queue    scanPriorityQueue
	queued   map[string]bool
	wake     chan struct{}
	stop     chan struct{}
	stopOnce sync.Once
	wg       sync.WaitGroup
}

var (
	defaultSchedulerMu sync.Mutex
	defaultScheduler   *Scheduler
	completionHookMu   sync.RWMutex
	completionHook     func(string)
)

func SetCompletionHook(hook func(taskID string)) {
	completionHookMu.Lock()
	completionHook = hook
	completionHookMu.Unlock()
}

func StartScheduler(db *gorm.DB) *Scheduler {
	// Submission DB queries inherit the HTTP context, but worker queries must
	// remain valid after the submitting response has completed.
	db = detachedSchedulerDB(db)
	loadStoredScanConcurrency(db)
	defaultSchedulerMu.Lock()
	defer defaultSchedulerMu.Unlock()
	if defaultScheduler != nil {
		return defaultScheduler
	}
	s := &Scheduler{db: db, workers: scanWorkerCount(), queued: map[string]bool{}, wake: make(chan struct{}, scanWorkerCount()), stop: make(chan struct{})}
	heap.Init(&s.queue)
	s.recoverTasks()
	for i := 0; i < s.workers; i++ {
		s.wg.Add(1)
		go s.worker(i + 1)
	}
	s.wg.Add(1)
	go s.scheduleWorker()
	defaultScheduler = s
	log.Printf("[ScanScheduler] started %d workers with %d recovered tasks", s.workers, s.queue.Len())
	for i := 0; i < s.workers; i++ {
		s.signal()
	}
	return s
}

func detachedSchedulerDB(db *gorm.DB) *gorm.DB {
	if db == nil {
		return nil
	}
	return db.WithContext(context.Background())
}

func StopScheduler() {
	defaultSchedulerMu.Lock()
	s := defaultScheduler
	defaultScheduler = nil
	defaultSchedulerMu.Unlock()
	if s == nil {
		return
	}
	s.stopOnce.Do(func() { close(s.stop) })
	s.wg.Wait()
}

func EnqueueScan(db *gorm.DB, task *models.ScanTask, submissionContexts ...context.Context) error {
	if db == nil || task == nil || strings.TrimSpace(task.ID) == "" {
		return fmt.Errorf("cannot enqueue an empty scan task")
	}
	ctx := db.Statement.Context
	if len(submissionContexts) > 0 && submissionContexts[0] != nil {
		ctx = submissionContexts[0]
	}
	release, err := beginScanAdmission(ctx)
	if err != nil {
		return err
	}
	defer release()
	if ctx != nil {
		db = db.WithContext(ctx)
	}
	var project models.Project
	if err := db.First(&project, "id = ?", task.ProjectID).Error; err != nil {
		return fmt.Errorf("load project before queueing scan: %w", err)
	}
	if err := ensureScanTaskSourcePins(db, task, &project); err != nil {
		message := fmt.Sprintf("source revision pin failed: %v", err)
		now := time.Now()
		_ = db.Model(&models.ScanTask{}).Where("id = ?", task.ID).Updates(map[string]interface{}{
			"status": "failed", "phase": "source_pin_failed", "completed_at": now, "error_msg": message,
		}).Error
		return fmt.Errorf("%s", message)
	}
	if task.MaxAttempts <= 0 {
		task.MaxAttempts = 2
	}
	now := time.Now()
	if task.QueuedAt == nil {
		task.QueuedAt = &now
	}
	// Fix the branch at queue time: findings are tracked per project branch
	// and the project's configured branch may change later.
	if strings.TrimSpace(task.Branch) == "" {
		task.Branch = strings.TrimPrefix(strings.TrimSpace(project.RepoBranch), "refs/heads/")
	}
	if strings.TrimSpace(task.CommitSHA) == "" {
		task.CommitSHA = PrimarySourceRevision(task, &project)
	}
	if err := db.Model(&models.ScanTask{}).Where("id = ?", task.ID).Updates(map[string]interface{}{
		"status": "pending", "phase": "queued", "priority": task.Priority,
		"max_attempts": task.MaxAttempts, "queued_at": task.QueuedAt, "config": task.Config,
		"branch": task.Branch, "commit_sha": task.CommitSHA,
	}).Error; err != nil {
		return err
	}
	StartScheduler(db).enqueue(task.ID, task.Priority, task.CreatedAt)
	return nil
}

func loadStoredScanConcurrency(db *gorm.DB) {
	if db == nil {
		return
	}
	var setting models.SystemSetting
	if err := db.First(&setting, "key = ?", "scan_concurrency").Error; err != nil {
		return
	}
	value, err := strconv.Atoi(strings.TrimSpace(setting.Value))
	if err == nil && value > 0 {
		value = normalizeScanConcurrency(value)
		config.Config.ScanConcurrency = value
		normalized := strconv.Itoa(value)
		if strings.TrimSpace(setting.Value) != normalized {
			db.Model(&models.SystemSetting{}).Where("key = ?", "scan_concurrency").Update("value", normalized)
			log.Printf("[ScanScheduler] stored scan concurrency was reduced to the safe limit %d", value)
		}
	}
}

// ScanConcurrencyLimit returns the deployment safety ceiling. Running many
// Semgrep/CodeSAG jobs in parallel can starve PostgreSQL and Docker DNS even
// though LLM calls have their own limiter, so scan workers need a separate cap.
func ScanConcurrencyLimit() int {
	limit := 3
	if config.Config != nil && config.Config.ScanConcurrencyLimit > 0 {
		limit = config.Config.ScanConcurrencyLimit
	}
	if limit > 32 {
		return 32
	}
	return limit
}

func normalizeScanConcurrency(value int) int {
	if value < 1 {
		return 1
	}
	if limit := ScanConcurrencyLimit(); value > limit {
		return limit
	}
	return value
}

func scanWorkerCount() int {
	value := config.Config.ScanConcurrency
	if value <= 0 {
		value = 3
	}
	return normalizeScanConcurrency(value)
}

// ResizeScheduler applies scan concurrency changes without restarting active scans.
func ResizeScheduler(value int) int {
	value = normalizeScanConcurrency(value)
	defaultSchedulerMu.Lock()
	defer defaultSchedulerMu.Unlock()
	config.Config.ScanConcurrency = value
	s := defaultScheduler
	if s == nil {
		return value
	}
	s.mu.Lock()
	previous := s.workers
	s.workers = value
	s.mu.Unlock()
	if value > previous {
		for id := previous + 1; id <= value; id++ {
			s.wg.Add(1)
			go s.worker(id)
		}
	}
	for i := 0; i < value; i++ {
		s.signal()
	}
	return value
}

func (s *Scheduler) shouldRetire(workerID int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return workerID > s.workers
}

func (s *Scheduler) recoverTasks() {
	if s == nil || s.db == nil {
		return
	}
	release, err := BeginScanAdmission()
	if err != nil {
		return
	}
	defer release()
	var interrupted []models.ScanTask
	if err := s.db.Where("status = ?", "running").Find(&interrupted).Error; err != nil {
		log.Printf("[ScanScheduler] initial interrupted-task recovery failed: %v", err)
	} else {
		for i := range interrupted {
			s.recoverInterruptedTask(&interrupted[i], false)
		}
	}
	var tasks []models.ScanTask
	if err := s.db.Where("status = ?", "pending").Order("priority DESC").Order("created_at ASC").Find(&tasks).Error; err != nil {
		log.Printf("[ScanScheduler] load pending tasks failed: %v", err)
		return
	}
	for i := range tasks {
		s.enqueueLocked(tasks[i].ID, tasks[i].Priority, tasks[i].CreatedAt)
	}
}

// recoverOrphanedTasks retries startup recovery after transient database
// failures. A task that is still active in this process is never touched; only
// an old DB running row without a local execution lease is considered orphaned.
func (s *Scheduler) recoverOrphanedTasks() {
	if s == nil || s.db == nil {
		return
	}
	release, err := BeginScanAdmission()
	if err != nil {
		return
	}
	defer release()
	cutoff := time.Now().Add(-orphanedRunningTaskThreshold)
	var tasks []models.ScanTask
	if err := s.db.Where("status = ? AND updated_at < ?", "running", cutoff).
		Order("updated_at ASC").Limit(100).Find(&tasks).Error; err != nil {
		log.Printf("[ScanScheduler] orphaned-task recovery failed: %v", err)
		return
	}
	for i := range tasks {
		if _, active := activeScans.Load(tasks[i].ID); active || hasScanExecution(tasks[i].ID) {
			continue
		}
		s.recoverInterruptedTask(&tasks[i], true)
	}
}

func (s *Scheduler) recoverInterruptedTask(task *models.ScanTask, enqueue bool) {
	if s == nil || s.db == nil || task == nil || strings.TrimSpace(task.ID) == "" {
		return
	}
	maxAttempts := normalizedScanMaxAttempts(task.MaxAttempts)
	if task.InterruptedRecoveries >= maxInterruptedRecoveries {
		now := time.Now()
		terminalMessage := fmt.Sprintf("扫描执行进程中断，已用完独立恢复额度（%d/%d）；请检查后端容器重启、OOM、宿主机及数据库日志。此错误不是漏洞验证失败，已保留检查点。", task.InterruptedRecoveries, maxInterruptedRecoveries)
		errorMessage, _ := appendUniqueScanWarning(task.ErrorMsg, terminalMessage)
		result := s.db.Model(&models.ScanTask{}).Where("id = ? AND status = ?", task.ID, "running").Updates(map[string]interface{}{
			"status": "failed", "phase": "failed", "completed_at": now,
			"max_attempts": maxAttempts, "error_msg": errorMessage,
		})
		if result.Error != nil {
			log.Printf("[ScanScheduler] mark interrupted task %s failed: %v", task.ID, result.Error)
			return
		}
		if result.RowsAffected == 1 {
			log.Printf("[ScanScheduler] interrupted task %s exhausted infrastructure recovery allowance %d/%d", task.ID, task.InterruptedRecoveries, maxInterruptedRecoveries)
			s.notifyCompletion(task.ID)
		}
		return
	}

	resumePhase := "recovered"
	if strings.EqualFold(task.Phase, "reporting") {
		resumePhase = "resume_reporting"
	}
	now := time.Now()
	err := s.db.Transaction(func(tx *gorm.DB) error {
		result := tx.Model(&models.ScanTask{}).Where("id = ? AND status = ?", task.ID, "running").Updates(map[string]interface{}{
			"status": "pending", "phase": resumePhase, "started_at": nil,
			"completed_at": nil, "max_attempts": maxAttempts, "queued_at": now,
			"interrupted_recoveries": task.InterruptedRecoveries + 1,
			"total_files":            0, "scanned_files": 0, "findings": 0,
			"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0,
		})
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected != 1 {
			return fmt.Errorf("task is no longer in running state")
		}
		if resumePhase == "recovered" {
			return tx.Where("scan_task_id = ?", task.ID).Delete(&models.Finding{}).Error
		}
		return nil
	})
	if err != nil {
		log.Printf("[ScanScheduler] recover interrupted task %s failed: %v", task.ID, err)
		return
	}
	log.Printf("[ScanScheduler] recovered interrupted task %s: infrastructure recovery %d/%d; previous phase=%s; checkpoints retained", task.ID, task.InterruptedRecoveries+1, maxInterruptedRecoveries, task.Phase)
	if task.ScanType == "agent" {
		recordAgentEvent(s.db, task.ID, "task_interruption_recovered", "orchestrator", "Agent Orchestrator", resumePhase, "", "started",
			fmt.Sprintf("检测到执行进程中断，正在从可用检查点恢复（独立恢复额度 %d/%d，不消耗扫描失败重试额度）。如反复出现，请检查后端重启、宿主机资源及数据库连接。", task.InterruptedRecoveries+1, maxInterruptedRecoveries),
			map[string]interface{}{"interrupted_recoveries": task.InterruptedRecoveries + 1, "previous_phase": task.Phase, "previous_attempts": task.Attempts})
	}
	if enqueue {
		s.enqueue(task.ID, task.Priority, task.CreatedAt)
	}
}

func normalizedScanMaxAttempts(value int) int {
	if value <= 0 {
		return 2
	}
	return value
}

func (s *Scheduler) enqueue(taskID string, priority int, createdAt time.Time) {
	s.mu.Lock()
	s.enqueueLocked(taskID, priority, createdAt)
	s.mu.Unlock()
	s.signal()
}
func (s *Scheduler) enqueueLocked(taskID string, priority int, createdAt time.Time) {
	if s.queued[taskID] {
		return
	}
	if createdAt.IsZero() {
		createdAt = time.Now()
	}
	heap.Push(&s.queue, &scanQueueItem{taskID: taskID, priority: priority, createdAt: createdAt})
	s.queued[taskID] = true
}
func (s *Scheduler) signal() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}
func (s *Scheduler) pop() *scanQueueItem {
	// Keep gate closure and heap removal atomic. A worker already holding an
	// item still registers its execution before touching durable scan state.
	scanLifecycle.mu.Lock()
	defer scanLifecycle.mu.Unlock()
	if scanLifecycle.paused {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.queue.Len() == 0 {
		return nil
	}
	item := heap.Pop(&s.queue).(*scanQueueItem)
	// A popped item already counts as in flight, even if this goroutine is
	// descheduled before entering safeExecute.
	item.executionRelease = scanLifecycle.beginExecutionLocked(item.taskID)
	delete(s.queued, item.taskID)
	if s.queue.Len() > 0 {
		s.signal()
	}
	return item
}

func cancelQueuedTask(taskID string) bool {
	taskID = strings.TrimSpace(taskID)
	if taskID == "" {
		return false
	}
	defaultSchedulerMu.Lock()
	scheduler := defaultScheduler
	defaultSchedulerMu.Unlock()
	if scheduler == nil {
		return false
	}
	removed := scheduler.removeQueued(taskID)
	if removed {
		scheduler.signal()
	}
	return removed
}

func (s *Scheduler) removeQueued(taskID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.queued[taskID] {
		return false
	}
	for index, item := range s.queue {
		if item.taskID != taskID {
			continue
		}
		heap.Remove(&s.queue, index)
		delete(s.queued, taskID)
		return true
	}
	delete(s.queued, taskID)
	return false
}

func (s *Scheduler) worker(workerID int) {
	defer s.wg.Done()
	for {
		if s.shouldRetire(workerID) {
			return
		}
		item := s.pop()
		if item == nil {
			select {
			case <-s.wake:
				continue
			case <-s.stop:
				return
			}
		}
		s.safeExecute(workerID, item)
		select {
		case <-s.stop:
			return
		default:
		}
	}
}

func (s *Scheduler) safeExecute(workerID int, item *scanQueueItem) {
	if item == nil {
		return
	}
	release := item.executionRelease
	if release == nil {
		var err error
		release, err = BeginScanExecution(item.taskID)
		if err != nil {
			// Under the gate lock this item is either retained for dispatch on
			// resume, or removed by the barrier's final queue clear.
			scanLifecycle.mu.Lock()
			s.enqueue(item.taskID, item.priority, item.createdAt)
			scanLifecycle.mu.Unlock()
			return
		}
	}
	// Registered before panic recovery so its release runs after recovery,
	// retry persistence, and any completion notification have finished.
	defer release()
	defer func() {
		if recovered := recover(); recovered != nil {
			now := time.Now()
			s.db.Model(&models.ScanTask{}).Where("id = ? AND status IN ?", item.taskID, []string{"pending", "running"}).Updates(map[string]interface{}{
				"status": "failed", "phase": "failed", "completed_at": now,
				"error_msg": fmt.Sprintf("scan worker panic: %v", recovered),
			})
			log.Printf("[ScanScheduler worker=%d] task %s panic: %v", workerID, item.taskID, recovered)
			s.notifyCompletion(item.taskID)
		}
	}()
	s.execute(workerID, item)
}
func (s *Scheduler) execute(workerID int, item *scanQueueItem) {
	var task models.ScanTask
	if err := s.db.First(&task, "id = ?", item.taskID).Error; err != nil || task.Status != "pending" {
		return
	}
	if task.MaxAttempts <= 0 {
		task.MaxAttempts = 2
	}
	if scanFailureAttempts(task) >= task.MaxAttempts {
		result := s.db.Model(&models.ScanTask{}).Where("id = ? AND status = ?", task.ID, "pending").Updates(map[string]interface{}{"status": "failed", "phase": "failed", "completed_at": time.Now(), "error_msg": "scan retry limit exhausted"})
		if result.Error == nil && result.RowsAffected == 1 {
			s.notifyCompletion(task.ID)
		}
		return
	}
	task.Attempts++
	result := s.db.Model(&models.ScanTask{}).Where("id = ? AND status = ?", task.ID, "pending").Update("attempts", task.Attempts)
	if result.Error != nil || result.RowsAffected != 1 {
		log.Printf("[ScanScheduler worker=%d] reserve task %s failed: %v", workerID, task.ID, result.Error)
		return
	}
	log.Printf("[ScanScheduler worker=%d] starting task %s execution=%d failure-budget-attempt=%d/%d interruptions=%d priority=%d", workerID, task.ID, task.Attempts, scanFailureAttempts(task), task.MaxAttempts, task.InterruptedRecoveries, task.Priority)
	StartScan(s.db, &task)
	var finished models.ScanTask
	if err := s.db.First(&finished, "id = ?", task.ID).Error; err != nil {
		return
	}
	if finished.Status == "paused" {
		// Resume is refused while this lease is held, so the counter is settled
		// before the task can be queued again.
		if err := s.db.Model(&models.ScanTask{}).Where("id = ?", finished.ID).
			UpdateColumn("paused_executions", gorm.Expr("paused_executions + 1")).Error; err != nil {
			log.Printf("[ScanScheduler worker=%d] record paused execution for %s failed: %v", workerID, finished.ID, err)
		}
		return
	}
	if finished.Status == "failed" && scanFailureAttempts(finished) < finished.MaxAttempts && retryableScanFailure(finished.ErrorMsg) {
		if s.prepareRetry(&finished) {
			s.enqueue(finished.ID, finished.Priority, finished.CreatedAt)
		}
		return
	}
	if isTerminalSchedulerStatus(finished.Status) {
		s.notifyCompletion(finished.ID)
	}
}

func (s *Scheduler) prepareRetry(task *models.ScanTask) bool {
	if task == nil {
		return false
	}
	release, admissionErr := BeginScanAdmission()
	if admissionErr != nil {
		return false
	}
	defer release()
	lastError := strings.TrimSpace(task.ErrorMsg)
	now := time.Now()
	err := s.db.Transaction(func(tx *gorm.DB) error {
		result := tx.Model(&models.ScanTask{}).Where("id = ? AND status = ?", task.ID, "failed").Updates(map[string]interface{}{
			"status": "pending", "phase": "retry_queued", "queued_at": now,
			"started_at": nil, "completed_at": nil, "error_msg": "",
			"total_files": 0, "scanned_files": 0, "findings": 0,
			"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0,
		})
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected != 1 {
			return fmt.Errorf("task is no longer in failed state")
		}
		return tx.Where("scan_task_id = ?", task.ID).Delete(&models.Finding{}).Error
	})
	if err != nil {
		log.Printf("[ScanScheduler] prepare retry for %s failed: %v", task.ID, err)
		return false
	}
	log.Printf("[ScanScheduler] retrying task %s after attempt %d: %s", task.ID, task.Attempts, lastError)
	if task.ScanType == "agent" {
		recordAgentEvent(
			s.db, task.ID, "task_retry_scheduled", "orchestrator", "Agent Orchestrator",
			"retry_queued", "", "started",
			fmt.Sprintf("第 %d 次执行遇到可恢复错误，已安排第 %d 次执行（失败重试计数 %d/%d）。", task.Attempts, task.Attempts+1, scanFailureAttempts(*task)+1, task.MaxAttempts),
			map[string]interface{}{
				"failed_attempt": task.Attempts,
				"next_attempt":   task.Attempts + 1,
				"max_attempts":   task.MaxAttempts,
				"recovered":      false,
			},
		)
	}
	return true
}

func retryableScanFailure(message string) bool {
	if ai.IsRetryableGatewayError(fmt.Errorf("%s", message)) {
		return true
	}
	lower := strings.ToLower(message)
	for _, permanent := range []string{"project not found", "project does not exist", "invalid scan", "unsupported", "permission denied", "authentication failed", "authorization failed", "invalid api key", "unauthorized", "forbidden", "repository url is empty", "llm provider request denied", "llm error 401:", "llm error 403:", "uploaded source not found"} {
		if strings.Contains(lower, permanent) {
			return false
		}
	}
	return true
}
func isTerminalSchedulerStatus(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "completed", "completed_with_warnings", "failed", "cancelled":
		return true
	default:
		return false
	}
}
func (s *Scheduler) notifyCompletion(taskID string) {
	completionHookMu.RLock()
	hook := completionHook
	completionHookMu.RUnlock()
	if hook != nil {
		hook(taskID)
	}
}
