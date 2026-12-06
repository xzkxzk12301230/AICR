package scan

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/events"
	"gorm.io/gorm"
)

var (
	ErrScanNotPaused       = errors.New("scan is not paused")
	ErrScanStillStopping   = errors.New("paused scan execution has not exited yet")
	ErrScanSourceCleanedUp = errors.New("uploaded scan source was already cleaned up")
)

// Durable statuses that end an execution without completing it. Writes made
// while a scan winds down must not overwrite either one.
var scanStoppedStatuses = []string{"cancelled", "paused"}

// Pause stops a pending or running scan but keeps its checkpoints, so Resume
// continues from them. As with cancellation the durable status is written
// before the execution is interrupted; the winding-down execution then finds
// "paused" and leaves it in place.
func Pause(db *gorm.DB, taskID string) (bool, error) {
	taskID = strings.TrimSpace(taskID)
	result := db.Model(&models.ScanTask{}).Where("id = ? AND status IN ?", taskID, []string{"pending", "running"}).Update("status", "paused")
	if result.Error != nil {
		return false, result.Error
	}
	if result.RowsAffected == 0 {
		return false, nil
	}
	Cancel(taskID)
	var task models.ScanTask
	if err := db.Select("id", "scan_type", "phase").First(&task, "id = ?", taskID).Error; err == nil && task.ScanType == "agent" {
		recordAgentEvent(db, taskID, "task_paused", "orchestrator", "Agent Orchestrator", task.Phase, "", "paused", "AI Agent 扫描已暂停；已保存的检查点会在继续时复用", nil)
	}
	events.PublishScanEvent(context.Background(), taskID, map[string]interface{}{
		"event": "pause_requested", "status": "paused", "phase": task.Phase, "message": "scan pause requested",
	})
	return true, nil
}

func taskHasRetryableExecutionWarning(task models.ScanTask) bool {
	if strings.TrimSpace(task.Status) != "completed_with_warnings" {
		return false
	}
	msg := strings.TrimSpace(task.ErrorMsg)
	if msg == "" {
		return false
	}
	lower := strings.ToLower(msg)
	for _, marker := range []string{
		"请求失败",
		"请求均失败",
		"llm request failed",
		"连接重置",
		"connection reset",
		"gateway_content_reset",
		"扫描阶段仅部分完成",
		"分析阶段仅部分完成",
		"确认阶段仅部分完成",
		"超时",
		"context deadline exceeded",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func uploadedProjectSourceExists(project models.Project) bool {
	uploadPath := strings.TrimSpace(project.RepoURL)
	if uploadPath == "" {
		if strings.TrimSpace(project.ID) == "" {
			return false
		}
		uploadPath = filepath.Join(".", "uploads", project.ID)
	}
	info, err := os.Stat(uploadPath)
	return err == nil && info.IsDir()
}

// Resume queues a paused scan, a failed scan, or a completed_with_warnings scan
// with retryable execution failures again. Progress counters (total_files/scanned_files)
// stay: the resumed run continues from its checkpoints, so the queueing transition
// must not look like a restart from zero. Findings the next run regenerates are
// dropped, while checkpoints stay; findings of repositories whose verification
// checkpoint completed are kept when resuming a paused scan, because the resumed
// run restores them from that checkpoint instead of scanning the repository again.
func Resume(db *gorm.DB, taskID string) error {
	taskID = strings.TrimSpace(taskID)
	release, err := BeginScanAdmission()
	if err != nil {
		return err
	}
	defer release()
	// Until the paused execution exits it still owns the task; queueing now
	// would make the next execution race its shutdown.
	if _, active := activeScans.Load(taskID); active || hasScanExecution(taskID) {
		return ErrScanStillStopping
	}
	var task models.ScanTask
	if err := db.First(&task, "id = ?", taskID).Error; err != nil {
		return err
	}
	resumingFromWarning := taskHasRetryableExecutionWarning(task)
	resumingFromFailure := strings.EqualFold(strings.TrimSpace(task.Status), "failed")
	resumingFromTerminal := resumingFromWarning || resumingFromFailure
	if task.Status != "paused" && !resumingFromTerminal {
		return ErrScanNotPaused
	}
	if resumingFromTerminal && strings.TrimSpace(task.ProjectID) != "" {
		var project models.Project
		if err := db.First(&project, "id = ?", task.ProjectID).Error; err != nil {
			return err
		}
		if project.RepoType == "upload" && !uploadedProjectSourceExists(project) {
			return ErrScanSourceCleanedUp
		}
	}
	resumePhase := "resume_queued"
	if !resumingFromTerminal && (strings.EqualFold(task.Phase, "reporting") || strings.EqualFold(task.Phase, "resume_reporting")) {
		resumePhase = "resume_reporting"
	}
	var keep []string
	if !resumingFromTerminal {
		for _, ids := range loadCompletedAgentSources(db, task.ID) {
			keep = append(keep, ids...)
		}
	}
	now := time.Now()
	err = db.Transaction(func(tx *gorm.DB) error {
		updates := map[string]interface{}{
			"status": "pending", "phase": resumePhase, "started_at": nil,
			"completed_at": nil, "queued_at": now,
			"findings": 0,
			"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0,
		}
		if resumingFromTerminal {
			nextAttempts := task.Attempts + 1
			updates["error_msg"] = ""
			updates["attempts"] = nextAttempts
			resumedTask := task
			resumedTask.Attempts = nextAttempts
			// Scheduler.execute rejects pending tasks with scanFailureAttempts >= MaxAttempts
			// before incrementing Attempts; ensure a manual terminal resume retains budget.
			if maxAttempts := normalizedScanMaxAttempts(task.MaxAttempts); scanFailureAttempts(resumedTask) >= maxAttempts {
				updates["max_attempts"] = scanFailureAttempts(resumedTask) + 1
			}
		}
		result := tx.Model(&models.ScanTask{}).Where("id = ? AND status = ?", task.ID, task.Status).Updates(updates)
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected != 1 {
			return ErrScanNotPaused
		}
		if resumePhase == "resume_reporting" {
			return nil
		}
		if resumingFromTerminal {
			// Terminal scans (warning-completed or failed) may already have written
			// verification_complete; clear it so the resumed run re-enters
			// runAIAgentScan and reuses batch/verdict checkpoints for only unfinished units.
			if err := tx.Unscoped().Where("task_id = ? AND phase = ?", task.ID, "verification_complete").Delete(&models.AgentCheckpoint{}).Error; err != nil {
				return err
			}
		}
		findings := tx.Where("scan_task_id = ?", task.ID)
		if len(keep) > 0 {
			findings = findings.Where("id NOT IN ?", keep)
		}
		return findings.Delete(&models.Finding{}).Error
	})
	if err != nil {
		return err
	}
	if task.ScanType == "agent" {
		message := "AI Agent 扫描已继续，正在从已保存的检查点恢复"
		if resumingFromFailure {
			message = "失败扫描已重新继续，正在从已保存的检查点增量恢复未完成单元"
		} else if resumingFromWarning {
			message = "检测到可重试的执行失败告警，正在从已保存的检查点增量恢复未完成单元"
		}
		recordAgentEvent(db, task.ID, "task_resumed", "orchestrator", "Agent Orchestrator", resumePhase, "", "started",
			message,
			map[string]interface{}{"previous_phase": task.Phase, "kept_findings": len(keep)})
	}
	events.PublishScanEvent(context.Background(), task.ID, map[string]interface{}{
		"event": "resumed", "status": "pending", "phase": resumePhase, "message": "scan resumed",
	})
	StartScheduler(db).enqueue(task.ID, task.Priority, task.CreatedAt)
	return nil
}

// CancelPaused cancels a paused scan. Once its execution has exited nothing
// runs markScanCancelled any more, so the cleanup it would do happens here.
func CancelPaused(db *gorm.DB, taskID string) (bool, error) {
	taskID = strings.TrimSpace(taskID)
	var task models.ScanTask
	if err := db.First(&task, "id = ? AND status = ?", taskID, "paused").Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return false, nil
		}
		return false, err
	}
	result := db.Model(&models.ScanTask{}).Where("id = ? AND status = ?", taskID, "paused").Updates(map[string]interface{}{
		"status": "cancelled", "phase": "cancelled", "completed_at": time.Now(),
	})
	if result.Error != nil {
		return false, result.Error
	}
	if result.RowsAffected == 0 {
		return false, nil
	}
	// A pause still winding down reaches markScanCancelled, which now finds
	// "cancelled" and cleans up itself.
	if _, active := activeScans.Load(taskID); active {
		return true, nil
	}
	var project models.Project
	if err := db.First(&project, "id = ?", task.ProjectID).Error; err == nil {
		cleanupUploadedSourceAfterScan(db, &project)
	}
	if task.ScanType == "agent" {
		recordAgentEvent(db, taskID, "task_cancelled", "orchestrator", "Agent Orchestrator", "cancelled", "", "cancelled", "AI Agent 扫描已取消", nil)
	}
	return true, nil
}

func scanTaskPaused(db *gorm.DB, taskID string) bool {
	var task models.ScanTask
	return db.Select("status").First(&task, "id = ?", taskID).Error == nil && task.Status == "paused"
}

// markScanPaused reports an execution that stopped because its task was
// paused. Unlike cancellation it keeps the uploaded source the resumed run
// still needs.
func markScanPaused(task *models.ScanTask) {
	task.Status = "paused"
	events.PublishScanEvent(context.Background(), task.ID, map[string]interface{}{"event": "paused", "status": "paused", "phase": task.Phase})
}
