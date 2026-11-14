package scan

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/events"
	"gorm.io/gorm"
)

var (
	ErrScanNotPaused     = errors.New("scan is not paused")
	ErrScanStillStopping = errors.New("paused scan execution has not exited yet")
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

// Resume queues a paused scan again. Progress counters (total_files/
// scanned_files) stay: the resumed run continues from its checkpoints, so the
// queueing transition must not look like a restart from zero. Findings the
// next run regenerates are dropped, while checkpoints stay; findings of
// repositories whose verification checkpoint completed are kept, because the
// resumed run restores them from that checkpoint instead of scanning the
// repository again.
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
	if task.Status != "paused" {
		return ErrScanNotPaused
	}
	resumePhase := "resume_queued"
	if strings.EqualFold(task.Phase, "reporting") || strings.EqualFold(task.Phase, "resume_reporting") {
		resumePhase = "resume_reporting"
	}
	var keep []string
	for _, ids := range loadCompletedAgentSources(db, task.ID) {
		keep = append(keep, ids...)
	}
	now := time.Now()
	err = db.Transaction(func(tx *gorm.DB) error {
		result := tx.Model(&models.ScanTask{}).Where("id = ? AND status = ?", task.ID, "paused").Updates(map[string]interface{}{
			"status": "pending", "phase": resumePhase, "started_at": nil,
			"completed_at": nil, "queued_at": now,
			"findings": 0,
			"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0,
		})
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected != 1 {
			return ErrScanNotPaused
		}
		if resumePhase == "resume_reporting" {
			return nil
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
		recordAgentEvent(db, task.ID, "task_resumed", "orchestrator", "Agent Orchestrator", resumePhase, "", "started",
			"AI Agent 扫描已继续，正在从已保存的检查点恢复",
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
