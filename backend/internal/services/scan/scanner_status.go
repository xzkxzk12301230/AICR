package scan

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/events"
	"gorm.io/gorm"
)

func normalizeFindingStatsSeverity(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "critical", "high", "medium", "low", "info":
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		return "info"
	}
}

// updateScanStats 更新扫描统计
func updateScanStats(db *gorm.DB, task *models.ScanTask, findings []models.Finding) {
	if task == nil {
		return
	}
	stats := map[string]int{
		"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0,
	}
	reportable := 0
	for _, f := range findings {
		if !findingIsReportable(f) {
			continue
		}
		reportable++
		stats[normalizeFindingStatsSeverity(f.Severity)]++
	}
	task.Findings = reportable
	task.Critical = stats["critical"]
	task.High = stats["high"]
	task.Medium = stats["medium"]
	task.Low = stats["low"]
	task.Info = stats["info"]

	if db == nil {
		return
	}
	db.Model(task).Updates(map[string]interface{}{
		"findings": reportable,
		"critical": stats["critical"],
		"high":     stats["high"],
		"medium":   stats["medium"],
		"low":      stats["low"],
		"info":     stats["info"],
	})
	if activeScanCancelled(task) || isScanCancelled(db, task.ID) {
		return
	}
	events.PublishScanEvent(context.Background(), task.ID, map[string]interface{}{
		"event": "progress", "status": task.Status, "phase": firstNonEmpty(task.Phase, "scanning"),
		"scanned": task.ScannedFiles, "total": task.TotalFiles, "findings": reportable,
		"critical": stats["critical"], "high": stats["high"], "medium": stats["medium"], "low": stats["low"], "info": stats["info"],
	})
}

// Informational component risks (unreachable or dev-only dependencies) stay
// visible but are not counted as vulnerabilities.
func findingIsReportable(finding models.Finding) bool {
	return FindingIsFormal(finding) && FindingConfidenceTier(finding) != ConfidenceTierInformational
}

// FindingIsFormal is the single authoritative boundary between a persisted
// candidate and a user-facing vulnerability. AI/rule candidates that still
// need review stay available in the review queue but never inflate scan totals.
// Stable dependency/configuration scanners may use not_required because a
// source-to-sink LLM contract is not applicable to their deterministic proof.
func FindingIsFormal(finding models.Finding) bool {
	switch strings.ToLower(strings.TrimSpace(finding.Status)) {
	case "false_positive", "ignored":
		return false
	}
	if isAIGeneratedFinding(finding) && findingHasExplicitNegativeVerdict(finding) {
		return false
	}
	verificationRaw := strings.ToLower(strings.TrimSpace(finding.VerificationStatus))
	switch normalizeAgentVerificationStatus(verificationRaw) {
	case "confirmed":
		return true
	case "rejected", "needs_review", "unverified":
		return false
	case "not_required":
		return verificationRaw == "not_required" && findingHasStableDeterministicVerdict(finding)
	}
	status := strings.ToLower(strings.TrimSpace(finding.Status))
	return finding.IsVerified || status == "confirmed" || status == "fixed"
}

// FindingIsReviewCandidate reports active findings that have not crossed the
// formal evidence boundary. It intentionally includes invalid/legacy
// not_required rows so they remain visible for manual correction.
func FindingIsReviewCandidate(finding models.Finding) bool {
	switch strings.ToLower(strings.TrimSpace(finding.Status)) {
	case "false_positive", "ignored":
		return false
	}
	if normalizeAgentVerificationStatus(finding.VerificationStatus) == "rejected" || FindingIsFormal(finding) {
		return false
	}
	return true
}

func findingHasStableDeterministicVerdict(finding models.Finding) bool {
	findingType := ToolFindingTypeFromEvidence(finding.EvidenceJSON)
	text := findingEvidenceText(finding)
	switch findingType {
	case "dependency":
		hasAdvisory := strings.TrimSpace(finding.CVE) != "" || textContainsAny(text, "cve-", "ghsa-", "osv-")
		return hasAdvisory && findingHasStableDependencyToolEvidence(finding) && findingHasDependencyManifestEvidence(finding, text)
	case "misconfiguration":
		return isTrivyFinding(finding) && strings.TrimSpace(ToolRuleIDFromEvidence(finding.EvidenceJSON)) != "" &&
			strings.TrimSpace(finding.FilePath) != "" && finding.LineNumber > 0 &&
			(strings.TrimSpace(finding.CodeSnippet) != "" || strings.TrimSpace(finding.FunctionCode) != "")
	case "license":
		return isTrivyFinding(finding) && strings.TrimSpace(ToolRuleIDFromEvidence(finding.EvidenceJSON)) != "" &&
			strings.TrimSpace(finding.FilePath) != ""
	case "secret":
		return findingHasStableSecretToolEvidence(finding)
	}
	return false
}

func findingHasStableSecretToolEvidence(finding models.Finding) bool {
	if ToolFindingTypeFromEvidence(finding.EvidenceJSON) != "secret" || !dedicatedSecretScanner(finding.Scanner) || findingToolExcerptIncomplete(finding) {
		return false
	}
	var evidence toolFindingEvidence
	if json.Unmarshal([]byte(finding.EvidenceJSON), &evidence) != nil || !evidence.SecretProof {
		return false
	}
	return strings.TrimSpace(ToolRuleIDFromEvidence(finding.EvidenceJSON)) != "" &&
		strings.TrimSpace(finding.FilePath) != "" && finding.LineNumber > 0 &&
		(strings.TrimSpace(finding.CodeSnippet) != "" || strings.TrimSpace(finding.FunctionCode) != "")
}

// failScan 标记扫描失败
func failScan(db *gorm.DB, task *models.ScanTask, errMsg string) {
	if task == nil {
		return
	}
	if isScanCancelled(db, task.ID) {
		markScanCancelled(db, task)
		return
	}
	if task != nil {
		var project models.Project
		if err := db.First(&project, "id = ?", task.ProjectID).Error; err == nil {
			cleanupUploadedSourceAfterScan(db, &project)
		}
	}
	completedAt := time.Now()
	failure := db.Model(&models.ScanTask{}).Where("id = ? AND status NOT IN ?", task.ID, scanStoppedStatuses).Updates(map[string]interface{}{
		"status":       "failed",
		"phase":        "failed",
		"error_msg":    errMsg,
		"completed_at": completedAt,
	})
	if failure.RowsAffected == 0 && isScanCancelled(db, task.ID) {
		markScanCancelled(db, task)
		return
	}
	task.Status = "failed"
	task.Phase = "failed"
	task.ErrorMsg = errMsg
	task.CompletedAt = &completedAt
	events.PublishScanEvent(context.Background(), task.ID, map[string]interface{}{"event": "failed", "status": "failed", "phase": "failed", "message": errMsg})
	if task.ScanType == "agent" {
		recordAgentEvent(db, task.ID, "task_failed", "orchestrator", "Agent Orchestrator", task.Phase, "", "failed", errMsg, nil)
	}
}

var scanWarningMu sync.Mutex

func recordScanWarning(db *gorm.DB, task *models.ScanTask, message string) {
	if db == nil || task == nil || strings.TrimSpace(message) == "" {
		return
	}
	if activeScanCancelled(task) {
		return
	}
	log.Printf("[Scan %s] warning: %s", task.ID, message)
	scanWarningMu.Lock()
	defer scanWarningMu.Unlock()
	var current struct{ ErrorMsg string }
	if err := db.Model(&models.ScanTask{}).Where("id = ?", task.ID).Select("error_msg").Take(&current).Error; err == nil {
		for _, line := range strings.Split(current.ErrorMsg, "\n") {
			task.ErrorMsg, _ = appendUniqueScanWarning(task.ErrorMsg, line)
		}
	}
	warning, added := appendUniqueScanWarning(task.ErrorMsg, message)
	if !added {
		return
	}
	task.ErrorMsg = warning
	db.Model(&models.ScanTask{}).Where("id = ? AND status NOT IN ?", task.ID, scanStoppedStatuses).Update("error_msg", warning)
	recordAgentEvent(db, task.ID, "warning", "analysis", "Analysis Agent", firstNonEmpty(task.Phase, "analysis"), "", "warning", message, nil)
}

func recordScanNotice(db *gorm.DB, task *models.ScanTask, message string) {
	if db == nil || task == nil || strings.TrimSpace(message) == "" {
		return
	}
	if activeScanCancelled(task) {
		return
	}
	log.Printf("[Scan %s] notice: %s", task.ID, message)
	recordAgentEvent(db, task.ID, "notice", "analysis", "Analysis Agent", firstNonEmpty(task.Phase, "analysis"), "", "info", message, nil)
}

func appendUniqueScanWarning(existing, message string) (string, bool) {
	existing = strings.TrimSpace(existing)
	message = strings.TrimSpace(message)
	if message == "" {
		return existing, false
	}
	for _, item := range strings.Split(existing, "\n") {
		if strings.TrimSpace(item) == message {
			return existing, false
		}
	}
	if existing == "" {
		return message, true
	}
	return existing + "\n" + message, true
}

func recordScanPhase(db *gorm.DB, task *models.ScanTask, phase, message string) {
	if db == nil || task == nil || strings.TrimSpace(phase) == "" {
		return
	}
	if activeScanCancelled(task) {
		return
	}
	task.Phase = phase
	db.Model(&models.ScanTask{}).Where("id = ? AND status NOT IN ?", task.ID, scanStoppedStatuses).Update("phase", phase)
	events.PublishScanEvent(context.Background(), task.ID, map[string]interface{}{
		"event": "phase", "status": task.Status, "phase": phase, "message": message,
		"scanned": task.ScannedFiles, "total": task.TotalFiles, "findings": task.Findings,
	})
}

func checkScanCancelled(db *gorm.DB, taskID string) error {
	if isScanCancelled(db, taskID) {
		return errScanCancelled
	}
	return nil
}

func scanExecutionContext(_ *gorm.DB, taskID string) (context.Context, func()) {
	// StartScan owns the sole durable database watcher for a task. Every stage
	// inherits its in-memory context so concurrent tools do not each poll the
	// same scan_tasks row every 500ms.
	return context.WithCancel(activeScanContext(taskID))
}

func watchScanCancellation(ctx context.Context, db *gorm.DB, taskID string, cancel context.CancelFunc) {
	if db == nil || cancel == nil {
		return
	}
	ticker := time.NewTicker(scanCancellationPollInterval)
	defer ticker.Stop()
	watchScanCancellationTicks(ctx, db, taskID, cancel, ticker.C)
}

func watchScanCancellationTicks(ctx context.Context, db *gorm.DB, taskID string, cancel context.CancelFunc, ticks <-chan time.Time) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticks:
			queryCtx, stopQuery := context.WithTimeout(ctx, scanCancellationQueryTimeout)
			cancelled := isScanCancelledWithContext(queryCtx, db, taskID)
			stopQuery()
			if cancelled {
				cancel()
				return
			}
		}
	}
}

func isScanCancelled(db *gorm.DB, taskID string) bool {
	if activeScanContext(taskID).Err() != nil {
		return true
	}
	return isScanCancelledWithContext(context.Background(), db, taskID)
}

// A paused task stops its execution exactly like a cancelled one; only the
// final status written by markScanCancelled differs.
func isScanCancelledWithContext(ctx context.Context, db *gorm.DB, taskID string) bool {
	if db == nil {
		return false
	}
	var task models.ScanTask
	if err := db.WithContext(ctx).Select("status").First(&task, "id = ?", taskID).Error; err != nil {
		// A deleted (including soft-deleted) task no longer owns an execution
		// slot. Stop its LLM/tools instead of keeping new scans queued forever.
		// Transient database failures are not evidence of deletion.
		return errors.Is(err, gorm.ErrRecordNotFound)
	}
	return task.Status == "cancelled" || task.Status == "paused"
}

func markScanCancelled(db *gorm.DB, task *models.ScanTask) {
	if db == nil || task == nil {
		return
	}
	completedAt := time.Now()
	result := db.Model(&models.ScanTask{}).Where("id = ? AND status <> ?", task.ID, "paused").Updates(map[string]interface{}{
		"status":       "cancelled",
		"phase":        "cancelled",
		"completed_at": completedAt,
	})
	if result.Error == nil && result.RowsAffected == 0 && scanTaskPaused(db, task.ID) {
		markScanPaused(task)
		return
	}
	task.Status = "cancelled"
	task.Phase = "cancelled"
	task.CompletedAt = &completedAt
	events.PublishScanEvent(context.Background(), task.ID, map[string]interface{}{"event": "cancelled", "status": "cancelled", "phase": "cancelled"})
	if result.Error != nil || result.RowsAffected == 0 {
		// Do not recreate child records or remove project sources when the
		// parent task was already removed by maintenance or another process.
		return
	}
	var project models.Project
	if err := db.First(&project, "id = ?", task.ProjectID).Error; err == nil {
		cleanupUploadedSourceAfterScan(db, &project)
	}
	if task.ScanType == "agent" {
		recordAgentEvent(db, task.ID, "task_cancelled", "orchestrator", "Agent Orchestrator", task.Phase, "", "cancelled", "AI Agent 扫描已取消", nil)
	}
}

func normalizeRuleSeverity(severity string) string {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "critical", "crit", "严重":
		return "critical"
	case "high", "高危":
		return "high"
	case "medium", "moderate", "中危":
		return "medium"
	case "low", "低危":
		return "low"
	case "info", "informational", "信息":
		return "info"
	default:
		return "info"
	}
}
