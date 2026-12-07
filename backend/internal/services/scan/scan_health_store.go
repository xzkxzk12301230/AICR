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

// HealthCheckpointAgentNames returns a copy of the checkpoint agent names read
// by Scan Health reports so maintenance clear can preserve those tiny summary
// rows while physically deleting bulky analysis/resume checkpoint blobs.
func HealthCheckpointAgentNames() []string {
	return append([]string(nil), healthCheckpointAgents...)
}

// scanHealthPriorTaskColumns projects only the ScanTask header and lightweight
// health columns needed to select a baseline scan, omitting snapshot_json,
// benchmark_metrics_json, and config TOAST blobs across the 10 candidate rows.
// Only the single selected baseline row fetches snapshot_json by primary key.
var scanHealthPriorTaskColumns = []string{
	"id", "project_id", "scan_type", "status", "phase", "error_msg",
	"created_at", "updated_at", "started_at", "completed_at", "deleted_at",
	"quality_metrics_json",
}

// scanHealthFindingColumns projects only the lightweight Finding columns read
// by collectScanHealthFacts, findingTaxonomy, and automatedEvidenceUnfinished,
// avoiding large TOAST columns (code_snippet, function_code, fix_code, poc,
// data_flow, evidence_json, chain_nodes).
var scanHealthFindingColumns = []string{
	"id", "project_id", "scan_task_id", "file_path", "line_number", "end_line",
	"function_start_line", "severity", "dimension", "scanner", "cwe", "category", "title",
	"vulnerability_type", "description", "status", "verification_status",
	"verification_reason", "confidence_tier", "missing_evidence", "finding_metadata",
}

func loadScanHealthInput(db *gorm.DB, task models.ScanTask, findings []models.Finding) ScanHealthInput {
	input := ScanHealthInput{Task: task, Findings: findings}
	if err := db.Where("task_id = ? AND agent_name IN ?", task.ID, healthCheckpointAgents).Order("created_at ASC").Find(&input.Checkpoints).Error; err != nil {
		log.Printf("[Scan health] task=%s load checkpoints failed: %v", task.ID, err)
	}
	if err := db.Select("agent_name", "event_type", "status", "metadata_json", "created_at").Where("task_id = ?", task.ID).Find(&input.Events).Error; err != nil {
		log.Printf("[Scan health] task=%s load events failed: %v", task.ID, err)
	}
	return input
}

func populatePriorTaskSnapshot(db *gorm.DB, prior *models.ScanTask) {
	if db == nil || prior == nil || strings.TrimSpace(prior.ID) == "" || strings.TrimSpace(prior.SnapshotJSON) != "" {
		return
	}
	var snapRow models.ScanTask
	if err := db.Unscoped().Select("snapshot_json").Where("id = ?", prior.ID).Limit(1).Find(&snapRow).Error; err == nil {
		prior.SnapshotJSON = snapRow.SnapshotJSON
	}
}

// previousScanHealthInput loads the project's previous finished scan of the
// same type. "清理分析数据" hides a scan by setting deleted_at and keeps its
// rows, so a hidden scan is still the baseline: on 2026-10-16 both projects
// were cleared a minute before their scans, and the reports compared with
// nothing. Rows of a hidden scan are read as they were when it finished;
// findings a restart replaced during the scan stay out.
func previousScanHealthInput(db *gorm.DB, task *models.ScanTask) *ScanHealthInput {
	var priors []models.ScanTask
	if err := db.Unscoped().Select(scanHealthPriorTaskColumns).Where("project_id = ? AND scan_type = ? AND id <> ? AND created_at < ? AND status IN ?", task.ProjectID, task.ScanType, task.ID, task.CreatedAt, []string{"completed", "completed_with_warnings"}).
		Order("created_at DESC").Limit(10).Find(&priors).Error; err != nil || len(priors) == 0 {
		return nil
	}
	if len(priors) == 1 {
		winner := loadPriorScanHealthCandidate(db, task, priors[0])
		if winner != nil {
			populatePriorTaskSnapshot(db, &winner.Task)
		}
		return winner
	}

	var fallbackLoaded *ScanHealthInput
	fallbackTried := false
	for i, prior := range priors {
		if healthy, decided := priorTaskHealthyFromMetrics(prior); decided {
			if !healthy {
				continue
			}
			if candidate := loadPriorScanHealthCandidate(db, task, prior); candidate != nil {
				populatePriorTaskSnapshot(db, &candidate.Task)
				return candidate
			}
			continue
		}
		if strings.EqualFold(strings.TrimSpace(prior.Status), "completed") {
			candidate := loadPriorScanHealthCandidate(db, task, prior)
			if i == 0 {
				fallbackLoaded = candidate
				fallbackTried = true
			}
			if candidate != nil {
				before := collectScanHealthFacts(*candidate)
				if isHealthyBaselineTask(prior, before.chains) {
					populatePriorTaskSnapshot(db, &candidate.Task)
					return candidate
				}
			}
		}
	}

	if fallbackTried {
		if fallbackLoaded != nil {
			populatePriorTaskSnapshot(db, &fallbackLoaded.Task)
		}
		return fallbackLoaded
	}
	winner := loadPriorScanHealthCandidate(db, task, priors[0])
	if winner != nil {
		populatePriorTaskSnapshot(db, &winner.Task)
	}
	return winner
}

func loadPriorScanHealthCandidate(db *gorm.DB, task *models.ScanTask, prior models.ScanTask) *ScanHealthInput {
	scoped := db
	if prior.DeletedAt.Valid {
		finished := prior.UpdatedAt
		if prior.CompletedAt != nil {
			finished = *prior.CompletedAt
		}
		scoped = db.Unscoped().Where("deleted_at IS NULL OR deleted_at >= ?", finished).Session(&gorm.Session{})
	}
	var priorFindings []models.Finding
	if err := scoped.Select(scanHealthFindingColumns).Where("project_id = ? AND scan_task_id = ?", prior.ProjectID, prior.ID).Find(&priorFindings).Error; err != nil {
		log.Printf("[Scan health] task=%s load previous findings failed: %v", task.ID, err)
		return nil
	}
	input := loadScanHealthInput(scoped, prior, priorFindings)
	return &input
}

func priorTaskHealthyFromMetrics(prior models.ScanTask) (healthy bool, decided bool) {
	if taskHasBaselineExecutionDegradation(prior) {
		return false, true
	}
	raw := strings.TrimSpace(prior.QualityMetricsJSON)
	if raw == "" {
		return false, false
	}
	var outer map[string]json.RawMessage
	if json.Unmarshal([]byte(raw), &outer) != nil {
		return false, false
	}
	shRaw, ok := outer["scan_health"]
	if !ok || len(shRaw) == 0 || string(shRaw) == "null" {
		return false, false
	}
	var sh map[string]json.RawMessage
	if json.Unmarshal(shRaw, &sh) != nil {
		return false, false
	}
	chainsRaw, hasChains := sh["business_chains"]
	if !hasChains {
		chainsRaw, hasChains = sh["chains"]
	}
	if hasChains && len(chainsRaw) > 0 && string(chainsRaw) != "null" {
		var chains ScanHealthChains
		if json.Unmarshal(chainsRaw, &chains) == nil {
			return isHealthyBaselineTask(prior, chains), true
		}
	}
	return isHealthyBaselineTask(prior, ScanHealthChains{}), true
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
	report := BuildScanHealthReport(current, previousScanHealthInput(db, task))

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
