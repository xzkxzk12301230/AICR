package scan

import (
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/aicr/platform/internal/models"
	"gorm.io/gorm"
)

// healthCheckpointAgents are the only checkpoints the report reads; others
// (scanner batches, recovery traces) can be large and are not needed.
var healthCheckpointAgents = []string{"Independent Business Chain Audit", lookupAuditAgent, lookupAuditTotalAgent}

func loadScanHealthInput(db *gorm.DB, task models.ScanTask, findings []models.Finding) ScanHealthInput {
	input := ScanHealthInput{Task: task, Findings: findings}
	if err := db.Where("task_id = ? AND agent_name IN ?", task.ID, healthCheckpointAgents).Order("created_at ASC").Find(&input.Checkpoints).Error; err != nil {
		log.Printf("[Scan health] task=%s load checkpoints failed: %v", task.ID, err)
	}
	if err := db.Select("agent_name", "created_at").Where("task_id = ?", task.ID).Find(&input.Events).Error; err != nil {
		log.Printf("[Scan health] task=%s load events failed: %v", task.ID, err)
	}
	return input
}

// recordScanHealth builds the report when an agent scan finishes and stores
// it in quality_metrics_json.scan_health, as a "Scan Health" event, and in
// the log, so it reaches the task page and every export.
func recordScanHealth(db *gorm.DB, task *models.ScanTask, findings []models.Finding) {
	if db == nil || task == nil || task.ScanType != "agent" {
		return
	}
	snapshot := *task
	if snapshot.CompletedAt == nil {
		now := time.Now()
		snapshot.CompletedAt = &now
	}
	current := loadScanHealthInput(db, snapshot, findings)
	var previous *ScanHealthInput
	var prior models.ScanTask
	if err := db.Where("project_id = ? AND scan_type = ? AND id <> ? AND created_at < ? AND status IN ?", task.ProjectID, task.ScanType, task.ID, task.CreatedAt, []string{"completed", "completed_with_warnings"}).
		Order("created_at DESC").First(&prior).Error; err == nil {
		var priorFindings []models.Finding
		if err := db.Where("project_id = ? AND scan_task_id = ?", prior.ProjectID, prior.ID).Find(&priorFindings).Error; err == nil {
			input := loadScanHealthInput(db, prior, priorFindings)
			previous = &input
		}
	}
	report := BuildScanHealthReport(current, previous)

	var row models.ScanTask
	if err := db.Select("id", "quality_metrics_json").First(&row, "id = ?", task.ID).Error; err == nil {
		metrics := parseFindingObject(row.QualityMetricsJSON)
		metrics["scan_health"] = report
		if raw, err := json.Marshal(metrics); err == nil {
			db.Model(&models.ScanTask{}).Where("id = ?", task.ID).Update("quality_metrics_json", string(raw))
		}
	}
	recordAgentEvent(db, task.ID, "health", "health", "Scan Health", "reporting", "", "completed", scanHealthSummary(report),
		map[string]interface{}{"version": report.Version, "previous_task_id": report.PreviousTaskID, "alerts": report.Alerts})
	log.Printf("[Scan health] task=%s previous=%s %s", task.ID, firstNonEmpty(report.PreviousTaskID, "-"), scanHealthSummary(report))
}

func scanHealthSummary(report ScanHealthReport) string {
	if len(report.Alerts) == 0 {
		return "扫描自检：没有发现需要关注的问题"
	}
	levels := map[string]int{}
	var titles []string
	for _, alert := range report.Alerts {
		levels[alert.Level]++
		if len(titles) < 3 {
			titles = append(titles, alert.Title)
		}
	}
	return fmt.Sprintf("扫描自检：%d 项需要关注（高 %d，中 %d，提示 %d）：%s", len(report.Alerts), levels["high"], levels["medium"], levels["info"], strings.Join(titles, "；"))
}
