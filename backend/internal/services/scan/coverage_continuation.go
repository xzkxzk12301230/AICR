package scan

import (
	"encoding/json"
	"fmt"
	"log"
	"sort"
	"strings"

	"github.com/aicr/platform/internal/models"
	"gorm.io/gorm"
)

// Budget-limited coverage must not end as a sentence in the report. When the
// aggregate source budget or the stage deadline left business files unread,
// a follow-up incremental task scans exactly those files at the same pinned
// revision. Chained continuations are bounded.
const maxCoverageContinuationDepth = 3

var continuationReasons = map[string]bool{"aggregate_byte_budget": true, "stage_interrupted": true}

type coverageContinuationDecision struct {
	Scheduled bool   `json:"scheduled"`
	TaskID    string `json:"task_id,omitempty"`
	Files     int    `json:"files"`
	Reason    string `json:"reason"`
}

func continuationFiles(uncovered []string, reasons map[string]string) []string {
	var files []string
	for _, file := range uncovered {
		if continuationReasons[reasons[file]] {
			files = append(files, file)
		}
	}
	sort.Strings(files)
	return files
}

// planCoverageContinuation decides without side effects.
func planCoverageContinuation(task *models.ScanTask, files []string, remoteSource, uploadDeletedAfterScan, multiSource bool) (map[string]interface{}, coverageContinuationDecision) {
	decision := coverageContinuationDecision{Files: len(files)}
	if task == nil || len(files) == 0 {
		decision.Reason = "no_budget_limited_files"
		return nil, decision
	}
	config := map[string]interface{}{}
	_ = json.Unmarshal([]byte(firstNonEmpty(task.Config, "{}")), &config)
	if enabled, ok := config["auto_continue_uncovered"].(bool); ok && !enabled {
		decision.Reason = "disabled_by_task_config"
		return nil, decision
	}
	depth := 0
	if value, ok := config["continuation_depth"].(float64); ok {
		depth = int(value)
	}
	switch {
	case depth >= maxCoverageContinuationDepth:
		decision.Reason = "continuation_depth_limit"
		return nil, decision
	case multiSource:
		decision.Reason = "multi_repository_project_requires_manual_rescan"
		return nil, decision
	case !remoteSource && uploadDeletedAfterScan:
		decision.Reason = "uploaded_source_deleted_after_scan"
		return nil, decision
	}
	next := map[string]interface{}{}
	for key, value := range config {
		switch key {
		case "changed_files", "files", "paths", "base_ref", "base", "base_sha", "head_ref", "head", "head_sha":
			continue
		}
		next[key] = value
	}
	next["changed_files"] = files
	next["continuation_of"] = task.ID
	next["continuation_depth"] = depth + 1
	decision.Scheduled = true
	decision.Reason = "budget_limited_source_coverage"
	return next, decision
}

func scheduleCoverageContinuation(db *gorm.DB, task *models.ScanTask, uncovered []string, reasons map[string]string) coverageContinuationDecision {
	files := continuationFiles(uncovered, reasons)
	if db == nil || task == nil || len(files) == 0 {
		return coverageContinuationDecision{Files: len(files), Reason: "no_budget_limited_files"}
	}
	var project models.Project
	if err := db.First(&project, "id = ?", task.ProjectID).Error; err != nil {
		return coverageContinuationDecision{Files: len(files), Reason: "project_unavailable"}
	}
	config, decision := planCoverageContinuation(task, files, isRemoteRepositoryType(project.RepoType), shouldDeleteUploadedSourceAfterScan(db), hasAdditionalScanSources(db, project.ID))
	if !decision.Scheduled {
		return decision
	}
	raw, _ := json.Marshal(config)
	next := &models.ScanTask{ProjectID: task.ProjectID, UserID: task.UserID, Status: "pending", ScanType: "incremental", Config: string(raw), Priority: task.Priority, TriggerSource: task.TriggerSource, Branch: task.Branch, CommitSHA: task.CommitSHA}
	if err := db.Create(next).Error; err != nil {
		decision.Scheduled, decision.Reason = false, "create_failed"
		return decision
	}
	if err := EnqueueScan(db, next); err != nil {
		log.Printf("[Scan %s] coverage continuation %s could not be queued: %v", task.ID, next.ID, err)
		decision.Scheduled, decision.Reason = false, "enqueue_failed: "+err.Error()
		return decision
	}
	decision.TaskID = next.ID
	recordScanNotice(db, task, fmt.Sprintf("源码预算/时限未覆盖的 %d 个业务文件已自动排入续扫任务 %s（同一源码版本，增量扫描）。", len(files), shortTaskID(next.ID)))
	return decision
}

func shortTaskID(id string) string {
	if len(id) > 8 {
		return id[:8]
	}
	return strings.TrimSpace(id)
}
