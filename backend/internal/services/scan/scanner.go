// Package scan 提供代码扫描服务
// 功能：文件遍历、规则匹配、LLM 分析、沙箱工具扫描、结果汇总
package scan

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/aicr/platform/internal/config"
	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
	"github.com/aicr/platform/internal/services/events"
	"github.com/aicr/platform/internal/services/vulnmonitor"
	"gorm.io/gorm"
)

var errScanCancelled = errors.New("scan cancelled")
var urlCredentialPattern = regexp.MustCompile(`(?i)(https?://)([^/\s@]+@)`)
var findingNormalizePattern = regexp.MustCompile(`[^a-z0-9]+`)

// API-triggered cancellation is delivered immediately through activeScans.
// The database watcher is only the durable cross-process fallback; polling it
// every two seconds per concurrent task created thousands of overlapping
// status queries while PostgreSQL was under recovery pressure.
const scanCancellationPollInterval = 10 * time.Second
const scanCancellationQueryTimeout = 1 * time.Second
const scanProgressFileBatch = 25

type activeScanControl struct {
	ctx    context.Context
	cancel context.CancelFunc
}

var activeScans sync.Map

// Cancel requests cancellation of the currently running scan. The database
// status remains the durable source of truth; this in-memory cancel function
// interrupts LLM and Docker contexts immediately in the same process.
func Cancel(taskID string) bool {
	taskID = strings.TrimSpace(taskID)
	removedFromQueue := cancelQueuedTask(taskID)
	if value, ok := activeScans.Load(taskID); ok {
		if control, ok := value.(activeScanControl); ok {
			control.cancel()
			return true
		}
	}
	return removedFromQueue
}

func activeScanContext(taskID string) context.Context {
	if value, ok := activeScans.Load(strings.TrimSpace(taskID)); ok {
		if control, ok := value.(activeScanControl); ok && control.ctx != nil {
			return control.ctx
		}
	}
	return context.Background()
}

func activeScanCancelled(task *models.ScanTask) bool {
	return task != nil && activeScanContext(task.ID).Err() != nil
}

func recordScanSnapshot(db *gorm.DB, task *models.ScanTask, project *models.Project) {
	if db == nil || task == nil || project == nil {
		return
	}
	llmRuntime := ai.AgentRuntimeConfig(ai.EffectiveRuntimeConfig(db, task.UserID))
	chainLimits, chainLimitNotes := businessChainLimitsForTask(task)
	if !taskHasExplicitBusinessChainBudget(task.Config) && llmRuntime.ContextWindow > 32768 && chainLimits.MaxReservedTokens < 2048000 {
		chainLimits.MaxReservedTokens = 2048000
	}
	cfg := json.RawMessage(task.Config)
	if !json.Valid(cfg) {
		cfg = json.RawMessage(`{}`)
	}
	payload := map[string]interface{}{
		"schema_version": 1,
		"captured_at":    time.Now().UTC().Format(time.RFC3339Nano),
		"app_version":    firstNonEmpty(config.Config.AppVersion, "unknown"),
		"scan_type":      task.ScanType,
		"task_config":    cfg,
		// Built-in prompt set; findings carry the same value in their metadata.
		"prompt_version": ai.PromptSetVersion(),
		// Active prompt templates that replace built-in stage prompts.
		"custom_prompts": ai.CustomPromptFingerprint(loadAgentPromptContext(db)),
		"project":        map[string]interface{}{"id": project.ID, "language": project.Language, "repo_type": project.RepoType, "repo_url": redactCredentials(project.RepoURL)},
		"llm": map[string]interface{}{
			"provider": llmRuntime.Provider, "model": llmRuntime.Model,
			"scanner_model":   firstNonEmpty(llmRuntime.ScannerModel, llmRuntime.Model),
			"analyzer_model":  firstNonEmpty(llmRuntime.AnalyzerModel, llmRuntime.Model),
			"confirmer_model": firstNonEmpty(llmRuntime.ConfirmerModel, llmRuntime.AnalyzerModel, llmRuntime.Model),
			"concurrency":     llmRuntime.Concurrent, "timeout_seconds": llmRuntime.Timeout,
			"per_task_concurrency": llmRuntime.PerTaskConcurrent, "per_task_burst": llmRuntime.PerTaskBurst,
			"requests_per_second": llmRuntime.RequestsPerSecond, "execution_mode": scanLLMExecutionMode(task),
			"context_window": llmRuntime.ContextWindow, "max_output_tokens": llmRuntime.MaxTokens,
			"temperature": llmRuntime.Temperature, "top_p": llmRuntime.TopP,
			"frequency_penalty": llmRuntime.FrequencyPenalty, "presence_penalty": llmRuntime.PresencePenalty,
			"deterministic": llmRuntime.Deterministic,
		},
		"limits": map[string]interface{}{
			"business_chain":             chainLimits,
			"business_chain_limit_notes": chainLimitNotes,
			"max_files":                  maxAnalyzeFiles(), "max_file_size_bytes": maxFileSizeBytes(), "scan_concurrency": scanConcurrency(),
			"ai_agent_concurrency": llmRuntime.Concurrent, "ai_agent_per_task_concurrency": llmRuntime.PerTaskConcurrent,
			"ai_agent_per_task_burst": llmRuntime.PerTaskBurst, "ai_agent_requests_per_second": llmRuntime.RequestsPerSecond,
			"ai_agent_scanner_batch_max": llmRuntime.ScannerBatchMax,
			"ai_agent_max_file_inputs":   maxAIAgentFileInputs(), "ai_agent_max_findings": maxAIAgentFindings(),
			"ai_agent_candidate_policy": "all_candidates_bounded_batches", "ai_agent_max_source_bytes": maxAIAgentSourceBytes(),
			"code_sag_max_files": codeSagMaxFiles(), "code_sag_max_relations": codeSagMaxRelations(),
			"code_sag_max_seeds_per_finding": codeSagMaxSeedsPerFinding(), "code_sag_max_related_events": codeSagMaxRelatedEvents(),
			"code_sag_max_findings":    codeSagMaxFindings(),
			"code_sag_timeout_seconds": int(codeSagTimeout() / time.Second), "code_sag_concurrency": codeSagConcurrency(),
			"code_sag_timeout_policy": "inventory_windows_2000", "code_sag_max_timeout_seconds": int(codeSagTimeoutCeiling() / time.Second),
			"evidence_recovery_requests_per_candidate_per_stage":          10,
			"evidence_recovery_high_risk_progress_extra_requests":         2,
			"evidence_recovery_high_risk_max_rounds":                      10,
			"evidence_recovery_integrity_repairs_per_candidate_per_stage": 1,
			"evidence_lookup_max_requests_per_batch":                      24,
			"evidence_lookup_policy":                                      "bounded-navigation-real-source-20261119",
			"recovery_experiments":                                        ai.RecoveryExperimentSettings(),
			"business_chain_usage_policy":                                 ai.BusinessChainUsagePolicy,
			"dependency_navigation_policy":                                ai.DependencyNavigationPolicy,
			"source_selection_policy":                                     SourceSelectionPolicy,
			"evidence_followup_policy":                                    ScanFollowupPolicy,
			"evidence_recovery_policy":                                    ai.EvidenceRecoveryPolicy,
			"business_chain_audit_policy":                                 ai.BusinessChainPolicy,
			"business_chain_completion_policy":                            "decided-candidate-configured-bounded-rounds-v4",
			"llm_gateway_retry_policy":                                    "gateway-403-500-502-503-504-30-60-120s-v2",
			"business_function_checkpoint_policy":                         businessSummaryPartsVersion,
			"llm_scheduler_policy":                                        "progress-aware-queue-six-success-10s-cooldown-budget-healthy-v4",
			"evidence_recovery_retry_policy":                              "queue-requeue-twice-pending-targets-v2",
			"llm_completion_recovery_policy":                              ai.CompletionRecoveryPolicy,
			"llm_completion_diagnostics_policy":                           ai.CompletionDiagnosticsPolicy,
			"llm_response_transport_policy":                               ai.CompletionTransportPolicy,
			"llm_verification_repair_policy":                              "single-verdict-source-only-role-consistent-v7",
			"false_positive_policy":                                       "operation-semantics-20260927",
			"confirmation_policy":                                         ai.BlindConfirmationPolicy,
			"finding_remediation_policy":                                  findingRemediationPolicy,
			"function_source_policy":                                      functionSourceArchiveVersion,
			"framework_defense_policy":                                    ai.FrameworkDefensePolicy,
			"untrusted_source_policy":                                     ai.UntrustedSourcePolicyVersion,
			"secret_redaction_policy":                                     ai.SecretRedactionPolicyVersion,
			"rejection_integrity_policy":                                  rejectionIntegrityPolicy,
			"noop_sanitizer_policy":                                       noopSanitizerPolicy,
			"function_summary_policy":                                     functionSummaryVersion,
			"verdict_cache_contract":                                      automatedVerdictContractVersion,
		},
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return
	}
	task.SnapshotJSON = string(raw)
	_ = db.Model(&models.ScanTask{}).Where("id = ?", task.ID).Update("snapshot_json", task.SnapshotJSON).Error
}

func recordScanSourceSnapshot(db *gorm.DB, task *models.ScanTask, sources []scanSource) {
	if db == nil || task == nil {
		return
	}
	orderedSources := append([]scanSource(nil), sources...)
	sort.Slice(orderedSources, func(i, j int) bool {
		left := orderedSources[i].Prefix + "\x00" + orderedSources[i].Name
		right := orderedSources[j].Prefix + "\x00" + orderedSources[j].Name
		return left < right
	})
	repositories := make([]map[string]interface{}, 0, len(orderedSources))
	benchmarkMatches := map[string]string{}
	combined := sha256.New()
	for _, source := range orderedSources {
		for cluster, revision := range collectBenchmarkSourceMatches(source.Root, source.Files) {
			benchmarkMatches[cluster] = revision
		}
		fingerprint, err := sourceTreeFingerprint(source.Root, source.Files)
		entry := map[string]interface{}{
			"name": source.Name, "prefix": source.Prefix, "file_count": len(source.Files),
		}
		if err != nil {
			entry["fingerprint_error"] = err.Error()
		} else {
			entry["tree_fingerprint"] = fingerprint
			_, _ = io.WriteString(combined, source.Name+"\x00"+source.Prefix+"\x00"+fingerprint+"\n")
		}
		if revision := gitSourceRevision(source.Root); revision != "" {
			entry["revision"] = revision
		}
		repositories = append(repositories, entry)
	}

	payload := map[string]interface{}{}
	if json.Unmarshal([]byte(task.SnapshotJSON), &payload) != nil {
		payload = map[string]interface{}{"schema_version": 1}
	}
	payload["source"] = map[string]interface{}{
		"fingerprint":  fmt.Sprintf("%x", combined.Sum(nil)),
		"repositories": repositories,
	}
	payload["benchmark_source_matches"] = benchmarkMatches
	raw, err := json.Marshal(payload)
	if err != nil {
		return
	}
	task.SnapshotJSON = string(raw)
	_ = db.Model(&models.ScanTask{}).Where("id = ?", task.ID).Update("snapshot_json", task.SnapshotJSON).Error
}

func sourceTreeFingerprint(root string, files []string) (string, error) {
	type sourceFile struct {
		path string
		rel  string
	}
	ordered := make([]sourceFile, 0, len(files))
	for _, filePath := range files {
		rel, err := filepath.Rel(root, filePath)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return "", fmt.Errorf("source file is outside project root: %s", filePath)
		}
		ordered = append(ordered, sourceFile{path: filePath, rel: filepath.ToSlash(rel)})
	}
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].rel < ordered[j].rel })

	hash := sha256.New()
	for _, item := range ordered {
		_, _ = io.WriteString(hash, item.rel+"\x00")
		file, err := os.Open(item.path)
		if err != nil {
			return "", err
		}
		_, copyErr := io.Copy(hash, file)
		closeErr := file.Close()
		if copyErr != nil {
			return "", copyErr
		}
		if closeErr != nil {
			return "", closeErr
		}
		_, _ = io.WriteString(hash, "\x00")
	}
	return fmt.Sprintf("%x", hash.Sum(nil)), nil
}

func gitSourceRevision(root string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, "git", "-C", root, "rev-parse", "HEAD").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(output))
}

// StartScan 启动扫描任务（异步执行）
func StartScan(db *gorm.DB, task *models.ScanTask) {
	if task == nil || strings.TrimSpace(task.ID) == "" {
		return
	}
	releaseExecution, err := BeginScanExecution(task.ID)
	if err != nil {
		return
	}
	defer releaseExecution()
	executionCtx, executionCancel := context.WithCancel(context.Background())
	if _, loaded := activeScans.LoadOrStore(task.ID, activeScanControl{ctx: executionCtx, cancel: executionCancel}); loaded {
		executionCancel()
		return
	}
	go watchScanCancellation(executionCtx, db, task.ID, executionCancel)
	defer func() {
		executionCancel()
		activeScans.Delete(task.ID)
	}()
	if isScanCancelled(db, task.ID) {
		markScanCancelled(db, task)
		return
	}

	// 更新状态为运行中
	now := time.Now()
	result := db.Model(&models.ScanTask{}).Where("id = ? AND status = ?", task.ID, "pending").Updates(map[string]interface{}{
		"status":     "running",
		"started_at": now,
	})
	if result.RowsAffected == 0 && isScanCancelled(db, task.ID) {
		markScanCancelled(db, task)
		return
	}
	if result.RowsAffected == 0 {
		return
	}
	task.Status = "running"
	task.StartedAt = &now
	events.PublishScanEvent(context.Background(), task.ID, map[string]interface{}{"event": "started", "status": "running", "phase": firstNonEmpty(task.Phase, "source")})
	if task.ScanType == "agent" {
		recordAgentEvent(db, task.ID, "task_started", "orchestrator", "Agent Orchestrator", "planning", "", "running", "AI Agent 扫描已启动", nil)
	}

	defer func() {
		if r := recover(); r != nil {
			message := fmt.Sprintf("panic: %v", r)
			log.Printf("[Scan %s] unrecovered panic: %s\n%s", task.ID, message, debug.Stack())
			failScan(db, task, message)
		}
	}()

	// 获取项目信息
	var project models.Project
	if err := db.First(&project, "id = ?", task.ProjectID).Error; err != nil {
		failScan(db, task, fmt.Sprintf("项目不存在: %v", err))
		return
	}
	// EnqueueScan normally records these pins at task creation. This fallback
	// also makes tasks recovered from an older deployment deterministic.
	if err := ensureScanTaskSourcePins(db, task, &project); err != nil {
		failScan(db, task, fmt.Sprintf("锁定扫描源版本失败: %v", err))
		return
	}
	task.Config = withScanOutputLanguage(task.Config, loadScanOutputLanguage(db))

	recordScanSnapshot(db, task, &project)
	// 根据扫描类型执行
	if task.Phase == "resume_reporting" {
		var persisted []models.Finding
		if err := db.Where("scan_task_id = ?", task.ID).Find(&persisted).Error; err == nil {
			log.Printf("[ScanScheduler] resuming task %s from reporting checkpoint", task.ID)
			updateScanStats(db, task, persisted)
			completeScan(db, task, &project)
			return
		}
	}
	err = nil
	switch task.ScanType {
	case "quick":
		err = runQuickScan(db, task, &project)
	case "agent":
		err = runAgentScan(db, task, &project)
	case "incremental":
		err = runIncrementalScan(db, task, &project)
	default:
		err = runFullScan(db, task, &project)
	}

	if err != nil {
		if errors.Is(err, errScanCancelled) || errors.Is(err, context.Canceled) || isScanCancelled(db, task.ID) {
			markScanCancelled(db, task)
			return
		}
		var cooldownErr *ai.ProviderCooldownError
		if errors.As(err, &cooldownErr) {
			failScanWithProviderCooldown(db, task, cooldownErr)
			return
		}
		var stageDegradedErr *StageGatewayDegradedError
		if errors.As(err, &stageDegradedErr) {
			failScanWithStageGatewayDegraded(db, task, stageDegradedErr)
			return
		}
		failScan(db, task, err.Error())
		return
	}

	if isScanCancelled(db, task.ID) {
		markScanCancelled(db, task)
		return
	}

	// 完成
	finalizeScanEvaluation(db, task)

	completedAt := time.Now()
	finalStatus := "completed"
	finalPhase := "completed"
	if strings.TrimSpace(task.ErrorMsg) != "" {
		finalStatus = "completed_with_warnings"
		finalPhase = "warning"
	}
	var changed int64
	completionErr := retryScanDatabaseOperation(activeScanContext(task.ID), task.ID, "complete_scan_task", func() error {
		var err error
		changed, err = persistScanCompletion(db, task, finalStatus, finalPhase, completedAt)
		return err
	})
	if completionErr != nil {
		if errors.Is(completionErr, context.Canceled) || activeScanCancelled(task) {
			markScanCancelled(db, task)
			return
		}
		failScan(db, task, fmt.Sprintf("persist scan completion: %v", completionErr))
		return
	}
	if changed == 0 && isScanCancelled(db, task.ID) {
		markScanCancelled(db, task)
		return
	}
	db.Model(&models.Project{}).Where("id = ?", task.ProjectID).Update("last_scan_id", task.ID)
	task.Status = finalStatus
	task.Phase = finalPhase
	task.CompletedAt = &completedAt
	if err := sealBenchmarkCompletion(db, task); err != nil {
		log.Printf("[Scan %s] seal benchmark timing failed: %v", task.ID, err)
	}
	events.PublishScanEvent(context.Background(), task.ID, map[string]interface{}{
		"event": "completed", "status": finalStatus, "phase": finalPhase,
		"scanned": task.ScannedFiles, "total": task.TotalFiles, "findings": task.Findings,
	})
	cleanupUploadedSourceAfterCompletion(db, task, &project, finalStatus)
	if changed > 0 && vulnmonitor.DefaultMonitor(nil).IsSchedulerStarted() {
		_, _, _ = vulnmonitor.DefaultMonitor(db).TriggerRematch(context.Background(), "scan_completed", 0)
	}
	if task.ScanType == "agent" {
		message := "AI Agent 扫描已完成"
		if finalStatus == "completed_with_warnings" {
			message = "AI Agent 扫描已完成（有警告）；请查看任务错误信息和警告事件"
		}
		if task.Attempts > 1 {
			message = fmt.Sprintf("%s；此前的可恢复错误已在第 %d 次执行中恢复", message, task.Attempts)
		}
		recordAgentEvent(db, task.ID, "task_completed", "orchestrator", "Agent Orchestrator", finalPhase, "", finalStatus, message, map[string]interface{}{
			"attempts":              task.Attempts,
			"recovered_after_retry": task.Attempts > 1,
		})
	}
}

// runFullScan 完整扫描
func completeScan(db *gorm.DB, task *models.ScanTask, project *models.Project) {
	finalizeScanEvaluation(db, task)

	completedAt := time.Now()
	finalStatus := "completed"
	finalPhase := "completed"
	if strings.TrimSpace(task.ErrorMsg) != "" {
		finalStatus = "completed_with_warnings"
		finalPhase = "warning"
	}
	var changed int64
	completionErr := retryScanDatabaseOperation(activeScanContext(task.ID), task.ID, "complete_resumed_scan_task", func() error {
		var err error
		changed, err = persistScanCompletion(db, task, finalStatus, finalPhase, completedAt)
		return err
	})
	if completionErr != nil {
		if errors.Is(completionErr, context.Canceled) || activeScanCancelled(task) {
			markScanCancelled(db, task)
			return
		}
		failScan(db, task, fmt.Sprintf("persist resumed scan completion: %v", completionErr))
		return
	}
	if changed == 0 && isScanCancelled(db, task.ID) {
		markScanCancelled(db, task)
		return
	}
	db.Model(&models.Project{}).Where("id = ?", task.ProjectID).Update("last_scan_id", task.ID)
	task.Status = finalStatus
	task.Phase = finalPhase
	task.CompletedAt = &completedAt
	if err := sealBenchmarkCompletion(db, task); err != nil {
		log.Printf("[Scan %s] seal resumed benchmark timing failed: %v", task.ID, err)
	}
	events.PublishScanEvent(context.Background(), task.ID, map[string]interface{}{
		"event": "completed", "status": finalStatus, "phase": finalPhase,
		"scanned": task.ScannedFiles, "total": task.TotalFiles, "findings": task.Findings,
	})
	cleanupUploadedSourceAfterCompletion(db, task, project, finalStatus)
	if changed > 0 && vulnmonitor.DefaultMonitor(nil).IsSchedulerStarted() {
		_, _, _ = vulnmonitor.DefaultMonitor(db).TriggerRematch(context.Background(), "scan_completed", 0)
	}
	if task.ScanType == "agent" {
		message := "AI Agent 扫描已完成"
		if finalStatus == "completed_with_warnings" {
			message = "AI Agent 扫描已完成（有警告）；请查看任务错误信息和警告事件"
		}
		if task.Attempts > 1 {
			message = fmt.Sprintf("%s；此前的可恢复错误已在第 %d 次执行中恢复", message, task.Attempts)
		}
		recordAgentEvent(db, task.ID, "task_completed", "orchestrator", "Agent Orchestrator", finalPhase, "", finalStatus, message, map[string]interface{}{
			"attempts":              task.Attempts,
			"recovered_after_retry": task.Attempts > 1,
		})
	}
}

const cleanupConfigSettingKey = "cleanup.config"
const outputLanguageSettingKey = "default_language"

func loadScanOutputLanguage(db *gorm.DB) string {
	if db == nil {
		return "zh-CN"
	}
	var settings []models.SystemSetting
	if err := db.Where("key = ?", outputLanguageSettingKey).Limit(1).Find(&settings).Error; err == nil && len(settings) > 0 {
		value := strings.Trim(strings.TrimSpace(settings[0].Value), "\"'")
		if strings.EqualFold(value, "en-US") {
			return "en-US"
		}
	}
	return "zh-CN"
}

func withScanOutputLanguage(configJSON, language string) string {
	values := make(map[string]interface{})
	if strings.TrimSpace(configJSON) != "" {
		_ = json.Unmarshal([]byte(configJSON), &values)
	}
	if values == nil {
		values = make(map[string]interface{})
	}
	if !strings.EqualFold(strings.TrimSpace(language), "en-US") {
		language = "zh-CN"
	} else {
		language = "en-US"
	}
	values["output_language"] = language
	raw, err := json.Marshal(values)
	if err != nil {
		return configJSON
	}
	return string(raw)
}

func scanOutputLanguage(task *models.ScanTask) string {
	if task != nil && strings.TrimSpace(task.Config) != "" {
		var values map[string]interface{}
		if json.Unmarshal([]byte(task.Config), &values) == nil {
			if value, ok := values["output_language"].(string); ok && strings.EqualFold(strings.TrimSpace(value), "en-US") {
				return "en-US"
			}
		}
	}
	return "zh-CN"
}

type scanCleanupConfig struct {
	Enabled               bool `json:"enabled"`
	DeleteSourceAfterScan bool `json:"delete_source_after_scan"`
}

func cleanupUploadedSourceAfterCompletion(db *gorm.DB, task *models.ScanTask, project *models.Project, finalStatus string) {
	if task != nil && finalStatus == "completed_with_warnings" {
		checkTask := *task
		checkTask.Status = finalStatus
		if taskHasRetryableExecutionWarning(checkTask) {
			log.Printf("[Scan %s] keeping uploaded source after %s for incremental warning resume", task.ID, finalStatus)
			return
		}
	}
	cleanupUploadedSourceAfterScan(db, project)
}

var rateLimitedProjectPreservation sync.Map

// StageGatewayDegradedError indicates an AI stage experienced excessive
// transport/gateway/request failures (>15% with planned>=10 and failed>=4) and
// aborted downstream execution to prevent a polluted warning baseline while
// preserving completed checkpoints for later resume.
type StageGatewayDegradedError struct {
	Stage   string
	Failed  int
	Planned int
	Detail  string
}

func (e *StageGatewayDegradedError) Error() string {
	if e == nil {
		return "AI 阶段网关/请求失败率超过阈值"
	}
	pct := 0.0
	if e.Planned > 0 {
		pct = float64(e.Failed) * 100.0 / float64(e.Planned)
	}
	msg := fmt.Sprintf("AI %s网关/请求失败率超过阈值（失败 %d/%d，%.1f%% > 15%%）", agentStageChineseName(e.Stage), e.Failed, e.Planned, pct)
	if detail := strings.TrimSpace(e.Detail); detail != "" {
		msg += "：" + detail
	}
	return msg
}

func (e *StageGatewayDegradedError) IsFatalLLMProviderError() bool {
	return e != nil
}

func formatProviderCooldownDurationText(reportedSeconds int, cooldown time.Duration) string {
	secs := reportedSeconds
	if secs <= 0 && cooldown > 0 {
		secs = int(cooldown.Round(time.Second) / time.Second)
	}
	if secs <= 0 {
		return "未知时长"
	}
	if secs >= 3600 {
		return fmt.Sprintf("%d 秒（约 %.1f 小时）", secs, float64(secs)/3600.0)
	}
	if secs >= 60 {
		return fmt.Sprintf("%d 秒（约 %.1f 分钟）", secs, float64(secs)/60.0)
	}
	return fmt.Sprintf("%d 秒", secs)
}

func formatProviderCooldownScanError(cooldownErr *ai.ProviderCooldownError) string {
	if cooldownErr == nil {
		return "模型服务商触发 429 限流熔断；已保留所有已完成的审计检查点（agent_checkpoints），待冷却恢复后重新运行将自动从断点续跑。"
	}
	provider := firstNonEmpty(cooldownErr.Provider, "unknown")
	model := firstNonEmpty(cooldownErr.Model, "default")
	causeText := ""
	if cooldownErr.Cause != nil {
		causeText = "；上游详情：" + strings.TrimSpace(cooldownErr.Cause.Error())
	}
	if cooldownErr.Kind == "gateway_outage" {
		return fmt.Sprintf(
			"模型网关连续出现上游故障/连接异常，请求失败率超过熔断阈值（provider=%s, model=%s，熔断冷却窗口 %s）；已快速中止扫描并完整保留所有已完成的审计检查点（agent_checkpoints）与上传源码，待上游恢复后重新运行或继续即可从已保存检查点自动续跑%s",
			provider, model, formatProviderCooldownDurationText(0, cooldownErr.Cooldown), causeText,
		)
	}
	if cooldownErr.ReportedSeconds > 0 {
		return fmt.Sprintf(
			"模型服务商触发长周期 429 限流熔断（provider=%s, model=%s，上游返回冷却时间 %s）；已快速中止扫描并完整保留所有已完成的审计检查点（agent_checkpoints），待上游冷却结束后重新运行即可从已保存检查点自动续跑%s",
			provider, model, formatProviderCooldownDurationText(cooldownErr.ReportedSeconds, cooldownErr.Cooldown), causeText,
		)
	}
	return fmt.Sprintf(
		"模型服务商连续触发 429 限流熔断（provider=%s, model=%s，熔断冷却窗口 %s）；已快速中止扫描并完整保留所有已完成的审计检查点（agent_checkpoints），待上游限流恢复后重新运行即可从已保存检查点自动续跑%s",
		provider, model, formatProviderCooldownDurationText(0, cooldownErr.Cooldown), causeText,
	)
}

func formatStageGatewayDegradedScanError(degradedErr *StageGatewayDegradedError) string {
	if degradedErr == nil {
		return "AI 阶段网关/请求失败率超过阈值；已中止扫描以避免生成不完整的污染基线，并完整保留所有已完成的审计检查点（agent_checkpoints），待上游恢复后即可从已保存检查点自动续跑。"
	}
	pct := 0.0
	if degradedErr.Planned > 0 {
		pct = float64(degradedErr.Failed) * 100.0 / float64(degradedErr.Planned)
	}
	detailText := ""
	if detail := strings.TrimSpace(degradedErr.Detail); detail != "" {
		detailText = "；阶段详情：" + detail
	}
	return fmt.Sprintf(
		"AI %s网关/请求失败率超过阈值（请求失败 %d/%d，%.1f%% > 15%%）；已中止扫描以避免生成污染基线，并完整保留所有已完成的审计检查点（agent_checkpoints）与上传源码，待上游恢复后继续即可从已保存检查点自动续跑%s",
		agentStageChineseName(degradedErr.Stage), degradedErr.Failed, degradedErr.Planned, pct, detailText,
	)
}

func failScanPreservingCheckpoints(db *gorm.DB, task *models.ScanTask, phase, errMsg string) {
	if task == nil {
		return
	}
	if strings.TrimSpace(task.ProjectID) != "" {
		rateLimitedProjectPreservation.Store(task.ProjectID, true)
		defer rateLimitedProjectPreservation.Delete(task.ProjectID)
	}
	failScan(db, task, errMsg)
	if task.Status != "failed" {
		return
	}
	if db != nil {
		_ = db.Model(&models.ScanTask{}).Where("id = ? AND status = ?", task.ID, "failed").Updates(map[string]interface{}{
			"phase":     phase,
			"error_msg": errMsg,
		}).Error
	}
	task.Phase = phase
	task.ErrorMsg = errMsg
	events.PublishScanEvent(context.Background(), task.ID, map[string]interface{}{
		"event":   "failed",
		"status":  "failed",
		"phase":   phase,
		"message": errMsg,
	})
}

func failScanWithProviderCooldown(db *gorm.DB, task *models.ScanTask, cooldownErr *ai.ProviderCooldownError) {
	phase := "provider_rate_limited"
	if cooldownErr != nil && cooldownErr.Kind == "gateway_outage" {
		phase = "provider_gateway_degraded"
	}
	failScanPreservingCheckpoints(db, task, phase, formatProviderCooldownScanError(cooldownErr))
}

func failScanWithStageGatewayDegraded(db *gorm.DB, task *models.ScanTask, degradedErr *StageGatewayDegradedError) {
	failScanPreservingCheckpoints(db, task, "provider_gateway_degraded", formatStageGatewayDegradedScanError(degradedErr))
}

func cleanupUploadedSourceAfterScan(db *gorm.DB, project *models.Project) {
	if project != nil && strings.TrimSpace(project.ID) != "" {
		if _, keep := rateLimitedProjectPreservation.Load(project.ID); keep {
			log.Printf("[Scan] keeping uploaded source after provider_rate_limited fast stop for project %s", project.ID)
			return
		}
	}
	if db == nil || project == nil || project.RepoType != "upload" || !shouldDeleteUploadedSourceAfterScan(db) {
		return
	}

	root := strings.TrimSpace(project.RepoURL)
	if root == "" {
		root = filepath.Join(".", "uploads", project.ID)
	}
	if err := validateUploadSourceCleanupPath(root); err != nil {
		log.Printf("[Scan] skip uploaded source cleanup for project %s: %v", project.ID, err)
		return
	}

	if err := os.RemoveAll(root); err != nil {
		log.Printf("[Scan] delete uploaded source failed for project %s: %v", project.ID, err)
		return
	}

	if err := db.Model(&models.Project{}).
		Where("id = ? AND repo_type = ?", project.ID, "upload").
		Update("repo_url", "").Error; err != nil {
		log.Printf("[Scan] clear uploaded source path failed for project %s: %v", project.ID, err)
		return
	}
	project.RepoURL = ""
	log.Printf("[Scan] uploaded source deleted after completed scan for project %s", project.ID)
}

func shouldDeleteUploadedSourceAfterScan(db *gorm.DB) bool {
	var setting models.SystemSetting
	if err := db.First(&setting, "key = ?", cleanupConfigSettingKey).Error; err != nil {
		return false
	}

	var cfg scanCleanupConfig
	if err := json.Unmarshal([]byte(setting.Value), &cfg); err != nil {
		return false
	}
	return cfg.Enabled && cfg.DeleteSourceAfterScan
}

func validateUploadSourceCleanupPath(targetPath string) error {
	absBase, err := filepath.Abs(filepath.Clean("./uploads"))
	if err != nil {
		return err
	}
	absTarget, err := filepath.Abs(filepath.Clean(targetPath))
	if err != nil {
		return err
	}
	rel, err := filepath.Rel(absBase, absTarget)
	if err != nil {
		return err
	}
	if rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || filepath.IsAbs(rel) {
		return fmt.Errorf("invalid upload source path")
	}
	if info, err := os.Stat(absTarget); err == nil && !info.IsDir() {
		return fmt.Errorf("uploaded source path is not a directory")
	}
	return nil
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			return trimmed
		}
	}
	return ""
}
