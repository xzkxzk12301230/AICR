package scan

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"log"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/events"
	"gorm.io/gorm"
)

// Concurrent tool completions must not allocate identical event sequence IDs.
// Fixed stripes avoid an unbounded per-task lock registry.
var agentEventLocks [64]sync.Mutex

func recordAgentEvent(db *gorm.DB, taskID, eventType, agentID, agentName, phase, toolName, status, message string, metadata map[string]interface{}) {
	if db == nil || strings.TrimSpace(taskID) == "" {
		return
	}
	if !strings.EqualFold(status, "cancelled") && !strings.EqualFold(status, "paused") && activeScanContext(taskID).Err() != nil {
		return
	}
	var seq int64
	hash := uint32(2166136261)
	for _, b := range []byte(taskID) {
		hash = (hash ^ uint32(b)) * 16777619
	}
	lock := &agentEventLocks[hash%uint32(len(agentEventLocks))]
	lock.Lock()
	defer lock.Unlock()
	db.Model(&models.AgentEvent{}).Where("task_id = ?", taskID).Select("COALESCE(MAX(sequence), 0)").Scan(&seq)
	raw, _ := json.Marshal(metadata)
	_ = db.Create(&models.AgentEvent{
		TaskID:       taskID,
		Sequence:     seq + 1,
		EventType:    eventType,
		AgentID:      agentID,
		AgentName:    agentName,
		Phase:        phase,
		ToolName:     toolName,
		Status:       status,
		Message:      message,
		MetadataJSON: string(raw),
	}).Error
	if phase != "" {
		db.Model(&models.ScanTask{}).Where("id = ? AND status NOT IN ?", taskID, []string{"completed", "completed_with_warnings", "failed", "cancelled", "paused"}).Update("phase", phase)
	}
	events.PublishScanEvent(context.Background(), taskID, map[string]interface{}{
		"scope":        "agent_event",
		"sequence":     seq + 1,
		"event":        eventType,
		"event_type":   eventType,
		"phase":        phase,
		"status":       status,
		"event_status": status,
		"agent_id":     agentID,
		"agent_name":   agentName,
		"tool":         toolName,
		"tool_name":    toolName,
		"message":      message,
		"metadata":     metadata,
		"created_at":   time.Now().UTC(),
	})
}

func recordAgentCheckpoint(db *gorm.DB, taskID, agentID, agentName, phase string, iteration int, state map[string]interface{}) {
	if db == nil || strings.TrimSpace(taskID) == "" {
		return
	}
	raw, _ := json.Marshal(state)
	checkpoint := &models.AgentCheckpoint{
		TaskID:    taskID,
		AgentID:   agentID,
		AgentName: agentName,
		Phase:     phase,
		Iteration: iteration,
		StateJSON: string(raw),
	}
	if phase == "agent_stage_resume" {
		// Stage resume snapshots contain complete finding evidence and can be several
		// megabytes each. Only the latest resumable snapshot is useful; retaining
		// every agent lifecycle event caused unbounded database and API growth.
		_ = db.Transaction(func(tx *gorm.DB) error {
			if err := tx.Unscoped().Where("task_id = ? AND phase = ?", taskID, phase).Delete(&models.AgentCheckpoint{}).Error; err != nil {
				return err
			}
			return tx.Create(checkpoint).Error
		})
		return
	}
	_ = db.Create(checkpoint).Error
}

func recordAgentPhase(db *gorm.DB, task *models.ScanTask, phase, status, message string, metadata map[string]interface{}) {
	if task == nil || task.ScanType != "agent" {
		return
	}
	recordAgentEvent(db, task.ID, "phase_"+status, "orchestrator", "Agent Orchestrator", phase, "", status, message, metadata)
}

func recordAgentToolEvent(db *gorm.DB, task *models.ScanTask, phase, toolName, status string, findings int, message string) {
	if task == nil || task.ScanType != "agent" {
		return
	}
	if (status == "completed" || status == "failed") && !strings.Contains(strings.ToLower(message), "findings=") && !strings.Contains(message, "发现数=") {
		message = fmt.Sprintf("%s（发现数=%d）", strings.TrimSpace(message), findings)
	}
	recordAgentEvent(db, task.ID, "tool_"+status, "analysis", "Analysis Agent", phase, toolName, status, message, map[string]interface{}{
		"findings": findings,
	})
}

func agentEventStatus(eventType string) string {
	switch strings.ToLower(strings.TrimSpace(eventType)) {
	case "agent_complete":
		return "completed"
	case "agent_error":
		return "failed"
	default:
		return "running"
	}
}

func updateAgentQualityMetrics(db *gorm.DB, task *models.ScanTask, findings []models.Finding) {
	if db == nil || task == nil {
		return
	}
	quality, risk, metrics := computeScanQualityMetrics(findings)
	raw, _ := json.Marshal(metrics)
	db.Model(&models.ScanTask{}).Where("id = ?", task.ID).Updates(map[string]interface{}{
		"quality_score":        quality,
		"risk_score":           risk,
		"quality_metrics_json": string(raw),
	})
	if task.ScanType == "agent" {
		recordAgentEvent(db, task.ID, "metrics", "reporter", "Report Agent", "reporting", "", "completed",
			fmt.Sprintf("质量评分 %.1f，风险评分 %.1f", quality, risk), map[string]interface{}{"quality_score": quality, "risk_score": risk, "quality_metrics": metrics})
	}
}

func recordAgentFinalVerdict(db *gorm.DB, task *models.ScanTask, findings []models.Finding) {
	if db == nil || task == nil || task.ScanType != "agent" {
		return
	}
	formal, review, rejected := 0, 0, 0
	formalFingerprints := make([]string, 0)
	reviewFingerprints := make([]string, 0)
	rejectedFingerprints := make([]string, 0)
	resultFingerprints := make([]string, 0, len(findings))
	reviewReasonCounts := map[string]int{}
	reviewMissingCounts := map[string]int{}
	rejectedReasonCounts := map[string]int{}
	for _, finding := range findings {
		status := strings.ToLower(strings.TrimSpace(finding.Status))
		verification := normalizeAgentVerificationStatus(finding.VerificationStatus)
		fingerprint := firstNonEmpty(strings.TrimSpace(finding.Fingerprint), findingFingerprint(finding))
		if status == "false_positive" || status == "ignored" || verification == "rejected" {
			rejected++
			action, reason, _ := findingEvidenceContractSummary(finding)
			if action == "false_positive" && reason != "" {
				rejectedReasonCounts[reason]++
			} else {
				rejectedReasonCounts[finalVerdictReasonBucket(finding.VerificationReason, "其他自动驳回原因")]++
			}
			rejectedFingerprints = append(rejectedFingerprints, fingerprint)
			resultFingerprints = append(resultFingerprints, "rejected|"+fingerprint)
			continue
		}
		if FindingIsFormal(finding) {
			formal++
			formalFingerprints = append(formalFingerprints, fingerprint)
			resultFingerprints = append(resultFingerprints, "formal|"+fingerprint)
		} else if FindingIsReviewCandidate(finding) {
			review++
			_, reason, missing := findingEvidenceContractSummary(finding)
			if reason == "" {
				reason = finalVerdictReasonBucket(finding.VerificationReason, "模型未给出可落库的确定结论")
			}
			reviewReasonCounts[reason]++
			for _, item := range missing {
				reviewMissingCounts[item]++
			}
			reviewFingerprints = append(reviewFingerprints, fingerprint)
			resultFingerprints = append(resultFingerprints, "review|"+fingerprint)
		}
	}
	message := fmt.Sprintf(
		"最终证据判定：正式漏洞=%d，待复核候选=%d，已驳回=%d，已保存=%d",
		formal, review, rejected, len(findings),
	)
	if review > 0 {
		message += "；待复核主要原因=" + strings.Join(topFinalVerdictReasons(reviewReasonCounts, 3), "、")
	}
	evidencePolicy := agentAutomatedEvidenceReviewPolicy(db, task)
	autoRejectEligible := 0
	for _, finding := range findings {
		if evidencePolicy.autoRejectUnprovenForFinding(finding) {
			autoRejectEligible++
		}
	}
	metadata := map[string]interface{}{
		"formal_findings":    formal,
		"review_candidates":  review,
		"rejected":           rejected,
		"persisted_findings": len(findings),
		// Stable hashes make paired-scan comparisons exact without exporting
		// full finding payloads. result_fingerprint includes verdict classes;
		// the other hashes identify drift within each final bucket.
		"result_fingerprint":              stableFindingSetHash(resultFingerprints),
		"formal_fingerprint":              stableFindingSetHash(formalFingerprints),
		"review_fingerprint":              stableFindingSetHash(reviewFingerprints),
		"rejected_fingerprint":            stableFindingSetHash(rejectedFingerprints),
		"review_reason_counts":            reviewReasonCounts,
		"review_missing_counts":           reviewMissingCounts,
		"rejected_reason_counts":          rejectedReasonCounts,
		"auto_reject_unproven":            evidencePolicy.AutoRejectUnproven,
		"candidate_scoped_coverage":       evidencePolicy.CandidateScopedCoverage,
		"candidate_auto_reject_eligible":  autoRejectEligible,
		"candidate_auto_reject_protected": len(findings) - autoRejectEligible,
	}
	for key, value := range latestScannerCoverageMetadata(db, task.ID) {
		metadata[key] = value
	}
	for key, value := range latestReconCoverageMetadata(db, task.ID) {
		metadata[key] = value
	}
	for key, value := range latestLogicCoverageMetadata(db, task.ID) {
		metadata[key] = value
	}
	reasonSummary, _ := json.Marshal(map[string]interface{}{
		"review_reason_counts":   reviewReasonCounts,
		"review_missing_counts":  reviewMissingCounts,
		"rejected_reason_counts": rejectedReasonCounts,
	})
	log.Printf("[Scan %s] %s; auto_reject_unproven=%t; reason_counts=%s",
		task.ID, message, metadata["auto_reject_unproven"], string(reasonSummary))
	recordAgentEvent(db, task.ID, "final_verdict", "evidence_gate", "Final Evidence Gate", "reporting", "", "completed", message, metadata)
}

func findingEvidenceContractSummary(finding models.Finding) (string, string, []string) {
	metadata := parseFindingObject(finding.FindingMetadata)
	raw, ok := metadata["evidence_contract"].(map[string]interface{})
	if !ok {
		return "", "", nil
	}
	action, _ := raw["action"].(string)
	reason, _ := raw["reason"].(string)
	missing := make([]string, 0)
	switch values := raw["missing"].(type) {
	case []interface{}:
		for _, value := range values {
			if item := strings.TrimSpace(fmt.Sprint(value)); item != "" {
				missing = append(missing, item)
			}
		}
	case []string:
		for _, value := range values {
			if item := strings.TrimSpace(value); item != "" {
				missing = append(missing, item)
			}
		}
	}
	return strings.TrimSpace(action), strings.TrimSpace(reason), missing
}

func finalVerdictReasonBucket(reason, fallback string) string {
	lower := strings.ToLower(strings.TrimSpace(reason))
	switch {
	case lower == "":
		return fallback
	case strings.Contains(lower, "analyzer") && (strings.Contains(lower, "未返回") || strings.Contains(lower, "missing")):
		return "Analyzer 未返回完整候选结果"
	case strings.Contains(lower, "confirmer") && (strings.Contains(lower, "未返回") || strings.Contains(lower, "missing")):
		return "Confirmer 未返回完整候选结果"
	case strings.Contains(lower, "manual") || strings.Contains(lower, "人工") || strings.Contains(lower, "独立"):
		return "模型要求人工或独立复核"
	default:
		return fallback
	}
}

func topFinalVerdictReasons(counts map[string]int, limit int) []string {
	type item struct {
		name  string
		count int
	}
	items := make([]item, 0, len(counts))
	for name, count := range counts {
		items = append(items, item{name: name, count: count})
	}
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].count != items[j].count {
			return items[i].count > items[j].count
		}
		return items[i].name < items[j].name
	})
	if limit > 0 && len(items) > limit {
		items = items[:limit]
	}
	result := make([]string, 0, len(items))
	for _, item := range items {
		result = append(result, fmt.Sprintf("%s(%d)", item.name, item.count))
	}
	return result
}

func latestScannerCoverageMetadata(db *gorm.DB, taskID string) map[string]interface{} {
	var event models.AgentEvent
	if db == nil || db.Where("task_id = ? AND event_type = ? AND agent_id = ?", taskID, "agent_complete", "scanner").
		Order("sequence DESC").First(&event).Error != nil {
		return nil
	}
	var raw map[string]interface{}
	if json.Unmarshal([]byte(event.MetadataJSON), &raw) != nil {
		return nil
	}
	result := make(map[string]interface{})
	for _, key := range []string{"planned_inputs", "completed_inputs", "failed_inputs", "plan_fingerprint", "coverage_fingerprint", "coverage_complete", "failed_input_fingerprints", "repository_files", "source_input_files", "source_scope_complete", "source_scope_percent", "source_files_total", "source_chunks_selected", "source_chunks_total", "source_empty_files", "source_uncovered_files", "source_uncovered_reasons", "source_skip_reason_counts"} {
		if value, ok := raw[key]; ok {
			result[key] = value
		}
	}
	return result
}

func latestReconCoverageMetadata(db *gorm.DB, taskID string) map[string]interface{} {
	var event models.AgentEvent
	if db == nil || db.Where("task_id = ? AND event_type = ? AND agent_id = ?", taskID, "agent_complete", "recon").
		Order("sequence DESC").First(&event).Error != nil {
		return nil
	}
	var raw map[string]interface{}
	if json.Unmarshal([]byte(event.MetadataJSON), &raw) != nil {
		return nil
	}
	result := make(map[string]interface{})
	for _, key := range []string{"repository_files", "path_batches", "path_coverage_complete", "model_reviewed_paths", "fallback_reviewed_paths", "model_path_coverage_complete"} {
		if value, ok := raw[key]; ok {
			result["recon_"+key] = value
		}
	}
	return result
}

func latestLogicCoverageMetadata(db *gorm.DB, taskID string) map[string]interface{} {
	var checkpoint models.AgentCheckpoint
	if db == nil || db.Where("task_id = ? AND agent_id = ? AND phase = ?", taskID, "logic_discovery", "logic_semantic_graph").
		Order("created_at DESC").First(&checkpoint).Error != nil {
		return nil
	}
	var raw map[string]interface{}
	if json.Unmarshal([]byte(checkpoint.StateJSON), &raw) != nil {
		return nil
	}
	result := make(map[string]interface{})
	for _, key := range []string{"source_fingerprint", "eligible_files", "processed_files", "skipped_files", "coverage_complete", "coverage_percent", "source_shards", "processed_bytes", "module_coverage", "skip_reasons"} {
		if value, ok := raw[key]; ok {
			result["logic_"+key] = value
		}
	}
	return result
}

func stableFindingSetHash(fingerprints []string) string {
	values := append([]string(nil), fingerprints...)
	sort.Strings(values)
	sum := sha256.Sum256([]byte(strings.Join(values, "\n")))
	return fmt.Sprintf("%x", sum)
}

// recordAgentFindingSetCheckpoint exposes compact, non-sensitive hashes for
// paired-scan diagnostics. It makes it possible to tell whether drift entered
// with deterministic scanners, the LLM workflow, Code-SAG, or the final
// evidence gate without exporting every finding payload.
func recordAgentFindingSetCheckpoint(db *gorm.DB, task *models.ScanTask, phase, stage string, findings []models.Finding) {
	if db == nil || task == nil || task.ScanType != "agent" {
		return
	}
	identities := make([]string, 0, len(findings))
	verdicts := make([]string, 0, len(findings))
	contents := make([]string, 0, len(findings))
	for _, finding := range findings {
		taxonomy, _ := findingTaxonomy(finding)
		identity := strings.Join([]string{
			firstNonEmpty(strings.TrimSpace(finding.Fingerprint), findingFingerprint(finding)),
			taxonomy,
			strings.ToLower(strings.TrimSpace(finding.Scanner)),
			strings.ToLower(strings.TrimSpace(finding.CVE)),
			strings.ToLower(strings.TrimSpace(ToolRuleIDFromEvidence(finding.EvidenceJSON))),
		}, "|")
		identities = append(identities, identity)
		verdicts = append(verdicts, strings.Join([]string{
			strings.ToLower(strings.TrimSpace(finding.Status)),
			normalizeAgentVerificationStatus(finding.VerificationStatus),
			identity,
		}, "|"))
		// Identity/verdict hashes intentionally ignore explanatory payloads. A
		// separate content hash shows whether user-visible descriptions, flow
		// evidence, PoC, or Code-SAG enrichment drifted while finding IDs stayed
		// stable. External tools often embed their complete command output in
		// evidence_json; that operational transcript can contain timing, progress,
		// or temporary workspace paths, so hash only its semantic evidence fields.
		contents = append(contents, strings.Join([]string{
			identity,
			stableFindingContentText(finding.Title),
			stableFindingContentText(finding.Category),
			stableFindingContentText(finding.Description),
			stableFindingContentText(finding.DataFlow),
			stableFindingContentText(finding.CodeSnippet),
			stableFindingContentText(finding.FunctionCode),
			stableFindingContentText(finding.Suggestion),
			stableFindingContentText(finding.FixCode),
			stableFindingContentText(finding.POC),
			stableFindingContentText(finding.VerificationReason),
			stableFindingSemanticJSON(finding.ChainNodes),
			stableFindingSemanticEvidence(finding.EvidenceJSON),
			fmt.Sprintf("%.6f", finding.Confidence),
		}, "\x00"))
	}
	recordAgentEvent(
		db,
		task.ID,
		"stability_checkpoint",
		"orchestrator",
		"稳定性检查点",
		phase,
		stage,
		"completed",
		fmt.Sprintf("稳定性检查点 %s：发现数=%d", stage, len(findings)),
		map[string]interface{}{
			"stage":                stage,
			"findings":             len(findings),
			"identity_fingerprint": stableFindingSetHash(identities),
			"verdict_fingerprint":  stableFindingSetHash(verdicts),
			"content_fingerprint":  stableFindingSetHash(contents),
		},
	)
}

func stableFindingContentText(value string) string {
	value = strings.ReplaceAll(value, "\r\n", "\n")
	value = strings.ReplaceAll(value, "\r", "\n")
	return strings.TrimSpace(value)
}

func stableFindingSemanticJSON(value string) string {
	value = stableFindingContentText(value)
	if value == "" {
		return ""
	}
	var payload interface{}
	if json.Unmarshal([]byte(value), &payload) != nil {
		return value
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return value
	}
	return string(raw)
}

func stableFindingSemanticEvidence(value string) string {
	value = stableFindingContentText(value)
	if value == "" {
		return ""
	}
	var payload interface{}
	if json.Unmarshal([]byte(value), &payload) != nil {
		return value
	}
	removeOperationalEvidenceFields(payload)
	raw, err := json.Marshal(payload)
	if err != nil {
		return value
	}
	return string(raw)
}

func removeOperationalEvidenceFields(value interface{}) {
	switch typed := value.(type) {
	case map[string]interface{}:
		for key, child := range typed {
			switch strings.ToLower(strings.TrimSpace(key)) {
			case "raw_output", "task_id", "scan_task_id", "workspace", "workspace_path",
				"project_path", "started_at", "completed_at", "created_at", "updated_at",
				"timestamp", "duration", "duration_ms", "elapsed", "elapsed_ms":
				delete(typed, key)
				continue
			}
			removeOperationalEvidenceFields(child)
		}
	case []interface{}:
		for _, child := range typed {
			removeOperationalEvidenceFields(child)
		}
	}
}

func computeScanQualityMetrics(findings []models.Finding) (float64, float64, map[string]interface{}) {
	total := len(findings)
	metrics := map[string]interface{}{
		"evidence_followup":           ScanFollowupMetrics(findings),
		"total_findings":              total,
		"deterministic_tool_findings": 0,
		"ai_auditable_findings":       0,
		"ai_auditable_high_risk":      0,
		"by_severity":                 map[string]int{},
		"by_status":                   map[string]int{},
		"by_scanner":                  map[string]int{},
		"reportable_breakdown": map[string]int{
			"ai_confirmed":             0,
			"deterministic_dependency": 0,
			"needs_review_queue":       0,
			"rejected_false_positive":  0,
		},
	}
	if total == 0 {
		metrics["review_coverage"] = 1.0
		metrics["ai_review_rate"] = 1.0
		return 100.0, 0.0, metrics
	}
	weighted := 0
	reportable := 0
	aiConfirmedReportable := 0
	deterministicReportable := 0
	deterministicFactCount := 0
	deterministicHighRisk := 0
	highRisk := 0
	reviewedHighRisk := 0
	aiConfirmed := 0
	aiRejected := 0
	needsReview := 0
	reportableNeedsReview := 0
	sinkDiscovery := 0
	auditInfoHits := 0
	bySeverity := map[string]int{}
	byStatus := map[string]int{}
	byScanner := map[string]int{}
	for _, finding := range findings {
		severity := strings.ToLower(strings.TrimSpace(finding.Severity))
		status := strings.ToLower(strings.TrimSpace(finding.Status))
		scanner := strings.TrimSpace(finding.Scanner)
		bySeverity[firstNonEmpty(severity, "info")]++
		byStatus[firstNonEmpty(status, "open")]++
		byScanner[firstNonEmpty(scanner, "unknown")]++
		if scanner == "sink_discovery" {
			sinkDiscovery++
		}
		if strings.Contains(finding.EvidenceJSON, `"audit_info"`) && strings.Contains(finding.EvidenceJSON, `"verdict"`) {
			auditInfoHits++
		}
		verification := normalizeAgentVerificationStatus(finding.VerificationStatus)
		switch verification {
		case "confirmed":
			aiConfirmed++
		case "rejected":
			aiRejected++
		case "needs_review":
			needsReview++
		case "not_required":
			deterministicFactCount++
		}
		isFormal := FindingIsFormal(finding)
		if isFormal {
			reportable++
			if verification == "not_required" {
				deterministicReportable++
			} else {
				aiConfirmedReportable++
			}
			switch severity {
			case "critical":
				weighted += 10
			case "high":
				weighted += 7
			case "medium":
				weighted += 4
			case "low":
				weighted += 2
			default:
				weighted++
			}
		} else if FindingIsReviewCandidate(finding) {
			reportableNeedsReview++
		}
		if severity == "critical" || severity == "high" {
			highRisk++
			if verification == "not_required" {
				deterministicHighRisk++
			} else if verification == "confirmed" || verification == "rejected" || verification == "needs_review" {
				reviewedHighRisk++
			}
		}
	}
	risk := float64(weighted)
	if reportableNeedsReview > 0 {
		risk += float64(reportableNeedsReview) * 0.5
	}
	aiAuditableTotal := max(0, total-deterministicFactCount)
	aiAuditableHighRisk := max(0, highRisk-deterministicHighRisk)

	// 质量评分基于 AI 可审计范围的覆盖率、高危复核率和误报控制率；
	// 免 AI 传播链审查的确定性工具事实（not_required，如锁文件 CVE）不计入未复核分母。
	reviewCoverage := 1.0
	if aiAuditableHighRisk > 0 {
		reviewCoverage = float64(reviewedHighRisk) / float64(aiAuditableHighRisk)
		if reviewCoverage > 1.0 {
			reviewCoverage = 1.0
		}
	}
	aiReviewRate := 1.0
	if aiAuditableTotal > 0 {
		aiReviewRate = float64(aiConfirmed+aiRejected+needsReview) / float64(aiAuditableTotal)
		if aiReviewRate > 1.0 {
			aiReviewRate = 1.0
		}
	}
	falsePositiveRate := 0.0
	if aiAuditableTotal > 0 {
		fpCount := 0
		for _, f := range findings {
			verif := normalizeAgentVerificationStatus(f.VerificationStatus)
			if verif == "not_required" {
				continue
			}
			status := strings.ToLower(strings.TrimSpace(f.Status))
			if status == "false_positive" || verif == "rejected" {
				fpCount++
			}
		}
		falsePositiveRate = float64(fpCount) / float64(aiAuditableTotal)
		if falsePositiveRate > 1.0 {
			falsePositiveRate = 1.0
		}
	}
	falsePositiveControl := 1.0 - falsePositiveRate
	quality := aiReviewRate*40 + reviewCoverage*40 + falsePositiveControl*20
	if quality > 100 {
		quality = 100
	}
	if quality < 0 {
		quality = 0
	}
	metrics["by_severity"] = bySeverity
	metrics["by_status"] = byStatus
	metrics["by_scanner"] = byScanner
	metrics["reportable_findings"] = reportable
	metrics["deterministic_tool_findings"] = deterministicFactCount
	metrics["ai_auditable_findings"] = aiAuditableTotal
	metrics["ai_auditable_high_risk"] = aiAuditableHighRisk
	metrics["ai_review_rate"] = aiReviewRate
	metrics["reportable_breakdown"] = map[string]int{
		"ai_confirmed":             aiConfirmedReportable,
		"deterministic_dependency": deterministicReportable,
		"needs_review_queue":       reportableNeedsReview,
		"rejected_false_positive":  aiRejected,
	}
	metrics["sink_discovery_findings"] = sinkDiscovery
	metrics["ai_confirmed"] = aiConfirmed
	metrics["ai_rejected"] = aiRejected
	metrics["needs_review"] = needsReview
	metrics["audit_info_hits"] = auditInfoHits
	metrics["high_risk_findings"] = highRisk
	metrics["high_risk_reviewed"] = reviewedHighRisk
	metrics["review_coverage"] = reviewCoverage
	metrics["risk_score"] = risk
	metrics["quality_score"] = quality
	return quality, risk, metrics
}
