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
	"math"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aicr/platform/internal/config"
	"github.com/aicr/platform/internal/database"
	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
	"github.com/aicr/platform/internal/services/events"
	"github.com/aicr/platform/internal/services/reponet"
	"github.com/aicr/platform/internal/services/sandbox"
	cryptoutil "github.com/aicr/platform/pkg/crypto"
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
			"max_files": maxAnalyzeFiles(), "max_file_size_bytes": maxFileSizeBytes(), "scan_concurrency": scanConcurrency(),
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
			"evidence_recovery_requests_per_candidate_per_stage": 6,
			"evidence_lookup_policy":                             "selected-signature-template-source-review-nearest-paths-requested-file-20261013",
			"business_chain_audit_policy":                        ai.BusinessChainPolicy,
			"business_chain_completion_policy":                   "decided-candidate-or-supplied-source-v1",
			"llm_gateway_retry_policy":                           "gateway-403-500-502-503-504-30-60-120s-v2",
			"business_function_checkpoint_policy":                businessSummaryPartsVersion,
			"llm_scheduler_policy":                               "progress-aware-queue-six-success-10s-cooldown-budget-healthy-v4",
			"evidence_recovery_retry_policy":                     "queue-requeue-twice-pending-targets-v2",
			"llm_completion_recovery_policy":                     ai.CompletionRecoveryPolicy,
			"llm_response_transport_policy":                      ai.CompletionTransportPolicy,
			"llm_verification_repair_policy":                     "single-verdict-source-only-truncation-guard-braceless-v6",
			"false_positive_policy":                              "operation-semantics-20260927",
			"confirmation_policy":                                ai.BlindConfirmationPolicy,
			"finding_remediation_policy":                         findingRemediationPolicy,
			"function_source_policy":                             functionSourceArchiveVersion,
			"framework_defense_policy":                           ai.FrameworkDefensePolicy,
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
	var completion *gorm.DB
	completionErr := retryScanDatabaseOperation(activeScanContext(task.ID), task.ID, "complete_scan_task", func() error {
		completion = db.Model(&models.ScanTask{}).Where("id = ? AND status <> ?", task.ID, "cancelled").Updates(map[string]interface{}{
			"status":       finalStatus,
			"phase":        finalPhase,
			"completed_at": completedAt,
		})
		return completion.Error
	})
	if completionErr != nil {
		if errors.Is(completionErr, context.Canceled) || activeScanCancelled(task) {
			markScanCancelled(db, task)
			return
		}
		failScan(db, task, fmt.Sprintf("persist scan completion: %v", completionErr))
		return
	}
	if completion.RowsAffected == 0 && isScanCancelled(db, task.ID) {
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
	cleanupUploadedSourceAfterScan(db, &project)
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
	var completion *gorm.DB
	completionErr := retryScanDatabaseOperation(activeScanContext(task.ID), task.ID, "complete_resumed_scan_task", func() error {
		completion = db.Model(&models.ScanTask{}).Where("id = ? AND status <> ?", task.ID, "cancelled").Updates(map[string]interface{}{
			"status": finalStatus, "phase": finalPhase, "completed_at": completedAt,
		})
		return completion.Error
	})
	if completionErr != nil {
		if errors.Is(completionErr, context.Canceled) || activeScanCancelled(task) {
			markScanCancelled(db, task)
			return
		}
		failScan(db, task, fmt.Sprintf("persist resumed scan completion: %v", completionErr))
		return
	}
	if completion.RowsAffected == 0 && isScanCancelled(db, task.ID) {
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
	cleanupUploadedSourceAfterScan(db, project)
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

func cleanupUploadedSourceAfterScan(db *gorm.DB, project *models.Project) {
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

func runFullScan(db *gorm.DB, task *models.ScanTask, project *models.Project) error {
	recordScanPhase(db, task, "indexing", "正在收集项目文件")
	// 1. 获取源代码
	sources, cleanup, err := prepareScanSources(db, task, project)
	if err != nil {
		return fmt.Errorf("获取源代码失败: %w", err)
	}
	defer cleanup()

	if err := checkScanCancelled(db, task.ID); err != nil {
		return err
	}

	// 2. 收集待扫描文件
	totalFiles := 0
	for i := range sources {
		files, err := collectFiles(sources[i].Root, project.Language, task.Config)
		if err != nil {
			return fmt.Errorf("收集文件失败: %w", err)
		}
		sources[i].Files = files
		totalFiles += len(files)
	}

	task.TotalFiles = totalFiles
	db.Model(task).Update("total_files", task.TotalFiles)
	recordScanSourceSnapshot(db, task, sources)

	// 3. 获取审计规则
	rules := loadScanRules(db, project, "")
	recordScanPhase(db, task, "scanning", "正在运行确定性规则和沙箱扫描器")

	// 4. 执行规则扫描
	var findings []models.Finding
	for _, source := range sources {
		sourceFindings := scanFiles(db, task, source.Root, source.Files, rules)
		if err := checkScanCancelled(db, task.ID); err != nil {
			updateScanStats(db, task, findings)
			return err
		}

		// 5. 沙箱工具扫描（如果 Docker 可用）
		recordScanPhase(db, task, "sandbox", fmt.Sprintf("正在对 %s 运行沙箱工具", source.Name))
		sandboxFindings := runSandboxToolsScanSelected(db, task, source.Root, project.Language, source.Files)
		if err := checkScanCancelled(db, task.ID); err != nil {
			updateScanStats(db, task, findings)
			return err
		}
		recordScanPhase(db, task, "verification", fmt.Sprintf("正在校验 %s 的扫描发现", source.Name))
		sourceFindings = append(sourceFindings, sandboxFindings...)
		sourceFindings = append(sourceFindings, discoverSinkCandidates(db, task, source.Root, source.Files)...)
		if err := checkScanCancelled(db, task.ID); err != nil {
			updateScanStats(db, task, findings)
			return err
		}
		normalizeProgress, finishNormalize := startPreparationProgress(db, task, "candidate_normalization", "候选标准化", len(sourceFindings))
		normalizedSeeds, normalizeErr := normalizeCandidateFindingsResumable(db, task, sourceFindings, normalizeProgress)
		finishNormalize()
		if normalizeErr != nil {
			return normalizeErr
		}
		_, finishMerge := startPreparationProgress(db, task, "candidate_merge", "候选整理与去重", -1)
		seedFindings := mergeScanFindingsObserved(normalizedSeeds, db, task)
		finishMerge()
		sourceFindings = seedFindings
		agentFindings, aiErr := runAIAgentScan(db, task, source.Root, source.Files, seedFindings)
		if err := checkScanCancelled(db, task.ID); err != nil {
			updateScanStats(db, task, findings)
			return err
		}
		if aiErr != nil {
			recordScanWarning(db, task, fmt.Sprintf("AI Agent 分析 %s 失败：%v", source.Name, aiErr))
		} else {
			sourceFindings = agentFindings
		}
		sourceFindings, err = finalizeCandidateFindings(db, task, source.Root, source.Prefix, sourceFindings)
		if err != nil {
			return fmt.Errorf("finalize findings for %s: %w", source.Name, err)
		}
		findings = append(findings, sourceFindings...)
	}
	recordScanPhase(db, task, "reporting", "正在汇总扫描发现")

	// 6. 统计结果
	updateScanStats(db, task, findings)

	return nil
}

// runQuickScan 快速扫描（规则匹配 + 配置可用时的轻量 LLM 分析）
func runQuickScan(db *gorm.DB, task *models.ScanTask, project *models.Project) error {
	recordScanPhase(db, task, "indexing", "正在收集项目文件")
	sources, cleanup, err := prepareScanSources(db, task, project)
	if err != nil {
		return err
	}
	defer cleanup()

	totalFiles := 0
	for i := range sources {
		files, err := collectFiles(sources[i].Root, project.Language, task.Config)
		if err != nil {
			return err
		}
		sources[i].Files = files
		totalFiles += len(files)
	}

	task.TotalFiles = totalFiles
	db.Model(task).Update("total_files", task.TotalFiles)

	rules := loadScanRules(db, project, "regex")
	recordScanPhase(db, task, "scanning", "正在运行快速规则扫描")

	var findings []models.Finding
	for _, source := range sources {
		sourceFindings := scanFiles(db, task, source.Root, source.Files, rules)
		if err := checkScanCancelled(db, task.ID); err != nil {
			updateScanStats(db, task, findings)
			return err
		}
		for index := range sourceFindings {
			sourceFindings[index] = archiveFindingRepairSource(source.Root, sourceFindings[index])
		}
		sourceFindings, err = finalizeQuickCandidateFindings(db, task, source.Prefix, sourceFindings)
		if err != nil {
			return fmt.Errorf("finalize findings for %s: %w", source.Name, err)
		}
		findings = append(findings, sourceFindings...)
	}
	recordScanPhase(db, task, "reporting", "正在汇总快速扫描发现")

	updateScanStats(db, task, findings)
	return nil
}

func runAgentScan(db *gorm.DB, task *models.ScanTask, project *models.Project) error {
	recordAgentPhase(db, task, "source", "started", "正在准备源代码", nil)
	sources, cleanup, err := prepareScanSources(db, task, project)
	if err != nil {
		recordAgentPhase(db, task, "source", "failed", err.Error(), nil)
		return fmt.Errorf("fetch source code failed: %w", err)
	}
	defer cleanup()
	recordAgentPhase(db, task, "source", "completed", "源代码已准备完成", map[string]interface{}{"repositories": len(sources)})

	if err := checkScanCancelled(db, task.ID); err != nil {
		return err
	}

	recordAgentPhase(db, task, "indexing", "started", "正在收集项目文件", nil)
	totalFiles := 0
	for i := range sources {
		files, err := collectFiles(sources[i].Root, project.Language, task.Config)
		if err != nil {
			recordAgentPhase(db, task, "indexing", "failed", err.Error(), nil)
			return fmt.Errorf("collect source files failed: %w", err)
		}
		sources[i].Files = files
		totalFiles += len(files)
	}

	task.TotalFiles = totalFiles
	db.Model(task).Update("total_files", task.TotalFiles)
	recordScanSourceSnapshot(db, task, sources)
	recordAgentCheckpoint(db, task.ID, "indexer", "Index Agent", "indexing", 1, map[string]interface{}{
		"total_files":  task.TotalFiles,
		"language":     project.Language,
		"repositories": len(sources),
	})
	recordAgentPhase(db, task, "indexing", "completed", "项目文件索引已完成", map[string]interface{}{"total_files": task.TotalFiles})

	recordAgentPhase(db, task, "rules", "started", "正在加载项目规则", nil)
	rules := loadScanRules(db, project, "")
	recordAgentPhase(db, task, "rules", "completed", "项目规则已加载", map[string]interface{}{"rules": len(rules)})

	var findings []models.Finding
	completedSources := loadCompletedAgentSources(db, task.ID)
	for _, source := range sources {
		sourceCheckpointID := agentSourceCheckpointID(source)
		if checkpointFindingIDs, ok := completedSources[sourceCheckpointID]; ok {
			restored := loadCheckpointFindings(db, task.ID, checkpointFindingIDs)
			findings = append(findings, restored...)
			recordAgentPhase(db, task, "verification", "resumed", fmt.Sprintf("已从检查点恢复完成的代码库 %s", source.Name), map[string]interface{}{"findings": len(restored)})
			continue
		}
		// 1. 计划阶段：使用真实项目清单。实际 LLM 多 Agent 编排在
		// runAIAgentScan 中统一执行实际项目分析。
		recordAgentPhase(db, task, "planning", "started", "正在构建基于项目特征的审计计划", nil)
		recordAgentPhase(db, task, "planning", "completed", "基于项目特征的审计计划已完成", map[string]interface{}{
			"language": project.Language,
			"files":    len(source.Files),
			"rules":    len(rules),
		})

		// 2. 规则与 Sink 发现阶段
		recordAgentToolEvent(db, task, "sandbox", "security_tools", "started", 0, fmt.Sprintf("%s 的沙箱工具已进入独立队列，与源码规则扫描并行", source.Name))
		joinSandbox := startSandboxScan(db, task, source.Root, project.Language, source.Files)
		defer joinSandbox() // also join on cancellation before cleanup()
		recordAgentToolEvent(db, task, "analysis", "rule_scan", "started", 0, fmt.Sprintf("正在对 %s 运行确定性规则扫描", source.Name))
		sourceFindings := scanFiles(db, task, source.Root, source.Files, rules)
		recordAgentToolEvent(db, task, "analysis", "rule_scan", "completed", len(sourceFindings), fmt.Sprintf("%s 的确定性规则扫描已完成", source.Name))

		if err := checkScanCancelled(db, task.ID); err != nil {
			updateScanStats(db, task, findings)
			return err
		}

		recordAgentToolEvent(db, task, "analysis", "sink_discovery", "started", 0, fmt.Sprintf("正在发现 %s 的候选危险调用点", source.Name))
		sinkFindings := discoverSinkCandidates(db, task, source.Root, source.Files)
		if err := checkScanCancelled(db, task.ID); err != nil {
			updateScanStats(db, task, findings)
			return err
		}

		// 写入由真实源码命中产生的 Sink 到 Neo4j
		neo4jWriteFailures := 0
		sinkCtx := activeScanContext(task.ID)
		for i, sf := range sinkFindings {
			if sinkCtx.Err() != nil {
				break
			}
			if err := database.SaveSinkNode(sinkCtx, database.SinkNode{
				TaskID:       task.ID,
				NodeID:       fmt.Sprintf("sink_%s_%d", task.ID, i),
				FilePath:     sf.FilePath,
				LineNum:      sf.LineNumber,
				CodeSnippet:  sf.CodeSnippet,
				RiskCategory: sf.Category,
			}); err != nil {
				neo4jWriteFailures++
			}
		}
		if err := checkScanCancelled(db, task.ID); err != nil {
			updateScanStats(db, task, findings)
			return err
		}
		if neo4jWriteFailures > 0 {
			recordScanWarning(db, task, fmt.Sprintf("Neo4j 危险点图谱持久化失败：%d/%d 个候选项未写入", neo4jWriteFailures, len(sinkFindings)))
		}

		sourceFindings = append(sourceFindings, sinkFindings...)
		recordAgentToolEvent(db, task, "analysis", "sink_discovery", "completed", len(sinkFindings), fmt.Sprintf("%s 的危险调用点发现已完成", source.Name))

		// Join only at the evidence boundary, not before local source analysis.
		_, finishTools := startPreparationProgress(db, task, "tool_evidence_join", "等待剩余工具证据（源码扫描已完成）", -1)
		sandboxFindings := joinSandbox()
		finishTools()
		if err := checkScanCancelled(db, task.ID); err != nil {
			updateScanStats(db, task, findings)
			return err
		}
		sourceFindings = append(sourceFindings, sandboxFindings...)
		recordAgentToolEvent(db, task, "sandbox", "security_tools", "completed", len(sandboxFindings), fmt.Sprintf("%s 的沙箱安全工具已完成", source.Name))

		// 3. AI 调用链分析阶段
		normalizeProgress, finishNormalize := startPreparationProgress(db, task, "candidate_normalization", "候选标准化", len(sourceFindings))
		normalizedSeeds, normalizeErr := normalizeCandidateFindingsResumable(db, task, sourceFindings, normalizeProgress)
		finishNormalize()
		if normalizeErr != nil {
			return normalizeErr
		}
		_, finishMerge := startPreparationProgress(db, task, "candidate_merge", "候选整理与去重", -1)
		seedFindings := mergeScanFindingsObserved(normalizedSeeds, db, task)
		finishMerge()
		sourceFindings = seedFindings
		recordAgentFindingSetCheckpoint(db, task, "analysis", "seed_findings", seedFindings)
		recordAgentToolEvent(db, task, "analysis", "ai_agent", "started", len(seedFindings), fmt.Sprintf("正在对 %s 运行 AI 验证编排", source.Name))
		agentFindings, aiErr := runAIAgentScan(db, task, source.Root, source.Files, seedFindings)
		if err := checkScanCancelled(db, task.ID); err != nil {
			updateScanStats(db, task, findings)
			return err
		}
		if aiErr != nil {
			recordAgentToolEvent(db, task, "analysis", "ai_agent", "failed", 0, fmt.Sprintf("%s 的 AI Agent 分析失败：%v", source.Name, aiErr))
			if ai.IsFatalLLMProviderError(aiErr) {
				return fmt.Errorf("LLM provider request denied：模型服务返回不可自动恢复的认证或账户错误，已终止任务以避免生成未经 AI 复核的误导性结果；请检查凭据和账户状态：%w", aiErr)
			}
			recordScanWarning(db, task, fmt.Sprintf("AI Agent 分析 %s 失败；已保留确定性规则和沙箱工具结果：%v", source.Name, aiErr))
		} else {
			sourceFindings = agentFindings
			recordAgentToolEvent(db, task, "analysis", "ai_agent", "completed", len(agentFindings), fmt.Sprintf("%s 的 AI 验证编排已完成", source.Name))
			recordAgentFindingSetCheckpoint(db, task, "analysis", "agent_findings", agentFindings)
		}

		recordAgentPhase(db, task, "verification", "started", fmt.Sprintf("正在校验 %s 的扫描发现", source.Name), nil)
		sourceFindings, err = finalizeCandidateFindings(db, task, source.Root, source.Prefix, sourceFindings)
		if err != nil {
			return fmt.Errorf("finalize findings for %s: %w", source.Name, err)
		}
		findings = append(findings, sourceFindings...)
		recordAgentCheckpoint(db, task.ID, sourceCheckpointID, "Repository Verification", "verification_complete", 1, map[string]interface{}{
			"source_name": source.Name,
			"prefix":      source.Prefix,
			"finding_ids": findingIDs(sourceFindings),
		})
		recordAgentPhase(db, task, "verification", "completed", fmt.Sprintf("%s 的扫描发现校验已完成", source.Name), map[string]interface{}{"findings": len(sourceFindings)})
	}

	updateScanStats(db, task, findings)
	recordAgentFinalVerdict(db, task, findings)
	recordAgentCheckpoint(db, task.ID, "reporter", "Report Agent", "reporting", 1, map[string]interface{}{
		"findings": len(findings),
		"critical": task.Critical,
		"high":     task.High,
		"medium":   task.Medium,
		"low":      task.Low,
	})
	recordAgentPhase(db, task, "reporting", "completed", "AI Agent 扫描报告已生成", map[string]interface{}{"findings": len(findings)})
	return nil
}

// runIncrementalScan 增量扫描（仅扫描变更文件）
func runIncrementalScan(db *gorm.DB, task *models.ScanTask, project *models.Project) error {
	recordScanPhase(db, task, "indexing", "正在检测变更文件")
	if hasAdditionalScanSources(db, project.ID) {
		log.Printf("[Scan %s] using multi-repository incremental path", task.ID)
		return runIncrementalMultiScan(db, task, project)
	}

	codePath, cleanup, err := fetchSourceCode(db, task, project)
	if err != nil {
		return fmt.Errorf("获取源代码失败: %w", err)
	}
	defer cleanup()

	if err := checkScanCancelled(db, task.ID); err != nil {
		return err
	}

	allFiles, err := collectFiles(codePath, project.Language, task.Config)
	if err != nil {
		return fmt.Errorf("收集文件失败: %w", err)
	}

	files, detected, err := collectIncrementalFiles(task, project, codePath, allFiles)
	if err != nil {
		log.Printf("[Scan %s] incremental file detection failed: %v", task.ID, err)
		return fmt.Errorf("incremental file detection failed: %w", err)
	}
	if !detected {
		return fmt.Errorf("incremental scan requires changed_files or a valid base_ref/head_ref baseline")
	}

	task.TotalFiles = len(files)
	db.Model(task).Update("total_files", task.TotalFiles)
	if len(files) == 0 {
		updateScanStats(db, task, nil)
		return nil
	}
	changedLines := collectIncrementalChangedLineMap(task, project, codePath, files)
	if note := describeChangedLineMap(changedLines); note != "" {
		recordScanWarning(db, task, note)
	}

	rules := loadScanRules(db, project, "")

	findings := scanFiles(db, task, codePath, files, rules)
	if err := checkScanCancelled(db, task.ID); err != nil {
		updateScanStats(db, task, findings)
		return err
	}

	recordScanPhase(db, task, "sandbox", "正在对变更文件运行沙箱工具")
	sandboxFindings := runSandboxToolsScanForFiles(db, task, codePath, project.Language, files)
	if err := checkScanCancelled(db, task.ID); err != nil {
		updateScanStats(db, task, findings)
		return err
	}
	recordScanPhase(db, task, "verification", "正在校验增量扫描发现")
	findings = append(findings, sandboxFindings...)
	findings = append(findings, discoverSinkCandidates(db, task, codePath, files)...)
	if err := checkScanCancelled(db, task.ID); err != nil {
		updateScanStats(db, task, findings)
		return err
	}
	seedFindings := prepareSeedFindings(task, findings)
	agentFindings, aiErr := runAIAgentScan(db, task, codePath, files, seedFindings)
	if err := checkScanCancelled(db, task.ID); err != nil {
		updateScanStats(db, task, findings)
		return err
	}
	if aiErr != nil {
		recordScanWarning(db, task, fmt.Sprintf("AI Agent 分析失败：%v", aiErr))
		findings = seedFindings
	} else {
		findings = agentFindings
	}
	findings = filterFindingsToChangedLines(findings, changedLines)
	findings, err = finalizeCandidateFindings(db, task, codePath, "", findings)
	if err != nil {
		return fmt.Errorf("finalize incremental findings: %w", err)
	}

	updateScanStats(db, task, findings)
	return nil
}

// runIncrementalMultiScan keeps repository boundaries and applies the same
// changed-file rules to every attached repository instead of silently turning
// the request into a full scan of only the primary repository.
func runIncrementalMultiScan(db *gorm.DB, task *models.ScanTask, project *models.Project) error {
	recordScanPhase(db, task, "indexing", "正在收集全部代码库的变更文件")
	sources, cleanup, err := prepareScanSources(db, task, project)
	if err != nil {
		return fmt.Errorf("prepare incremental repositories failed: %w", err)
	}
	defer cleanup()
	rules := loadScanRules(db, project, "")
	recordScanPhase(db, task, "scanning", "正在运行增量扫描器")
	var findings []models.Finding
	totalFiles := 0
	for i := range sources {
		files, collectErr := collectFiles(sources[i].Root, project.Language, task.Config)
		if collectErr != nil {
			return collectErr
		}
		sources[i].Files = files
		totalFiles += len(files)
	}
	task.TotalFiles = totalFiles
	db.Model(task).Update("total_files", task.TotalFiles)

	selectedTotal := 0
	for _, source := range sources {
		files, detected, detectErr := collectIncrementalFilesForSource(task, source, source.Files)
		if detectErr != nil {
			return fmt.Errorf("incremental change detection failed for %s: %w", source.Name, detectErr)
		}
		if !detected {
			return fmt.Errorf("no incremental baseline was available for %s", source.Name)
		}
		if len(files) == 0 {
			continue
		}
		selectedTotal += len(files)
		if err := checkScanCancelled(db, task.ID); err != nil {
			updateScanStats(db, task, findings)
			return err
		}

		changedLines := collectIncrementalChangedLineMapForSource(task, source, files)
		if note := describeChangedLineMap(changedLines); note != "" {
			recordScanWarning(db, task, fmt.Sprintf("%s: %s", source.Name, note))
		}
		sourceFindings := scanFiles(db, task, source.Root, files, rules)
		recordScanPhase(db, task, "sandbox", fmt.Sprintf("正在对 %s 运行沙箱工具", source.Name))
		sourceFindings = append(sourceFindings, runSandboxToolsScanForFiles(db, task, source.Root, project.Language, files)...)
		if err := checkScanCancelled(db, task.ID); err != nil {
			updateScanStats(db, task, findings)
			return err
		}
		recordScanPhase(db, task, "verification", fmt.Sprintf("正在校验 %s 的扫描发现", source.Name))
		sourceFindings = append(sourceFindings, discoverSinkCandidates(db, task, source.Root, files)...)
		if err := checkScanCancelled(db, task.ID); err != nil {
			updateScanStats(db, task, findings)
			return err
		}
		seedFindings := prepareSeedFindings(task, sourceFindings)
		sourceFindings = seedFindings
		agentFindings, aiErr := runAIAgentScan(db, task, source.Root, files, seedFindings)
		if err := checkScanCancelled(db, task.ID); err != nil {
			updateScanStats(db, task, findings)
			return err
		}
		if aiErr != nil {
			recordScanWarning(db, task, fmt.Sprintf("AI Agent 分析 %s 失败：%v", source.Name, aiErr))
		} else {
			sourceFindings = agentFindings
		}
		sourceFindings = filterFindingsToChangedLines(sourceFindings, changedLines)
		finalized, finalizeErr := finalizeCandidateFindings(db, task, source.Root, source.Prefix, sourceFindings)
		if finalizeErr != nil {
			return fmt.Errorf("finalize incremental findings for %s: %w", source.Name, finalizeErr)
		}
		findings = append(findings, finalized...)
	}
	if selectedTotal != task.TotalFiles {
		task.TotalFiles = selectedTotal
		_ = db.Model(task).Update("total_files", task.TotalFiles).Error
	}
	updateScanStats(db, task, findings)
	return nil
}

func collectIncrementalFilesForSource(task *models.ScanTask, source scanSource, allFiles []string) ([]string, bool, error) {
	paths, hasExplicitPaths, baseRef, headRef, err := parseIncrementalConfig(task.Config)
	if err != nil {
		return nil, false, err
	}
	if hasExplicitPaths {
		return expandIncrementalImpactFiles(source.Root, allFiles, scopedIncrementalPaths(paths, source.Prefix), ""), true, nil
	}
	if baseRef != "" || headRef != "" {
		if baseRef == "" || headRef == "" {
			return nil, false, fmt.Errorf("incremental scan requires both base_ref and head_ref")
		}
		paths, err := gitDiffChangedFiles(source.Root, baseRef, headRef)
		if err != nil {
			return nil, false, err
		}
		return expandIncrementalImpactFiles(source.Root, allFiles, paths, baseRef), true, nil
	}
	if source.RepoType == "local" && isGitRepository(source.Root) {
		paths, err := gitWorkingTreeChangedFiles(source.Root)
		if err != nil {
			return nil, false, err
		}
		return expandIncrementalImpactFiles(source.Root, allFiles, paths, "HEAD"), true, nil
	}
	return nil, false, nil
}

func scopedIncrementalPaths(paths []string, prefix string) []string {
	prefix = normalizeRelativePath(prefix)
	if prefix == "" {
		return paths
	}
	result := make([]string, 0, len(paths))
	prefixWithSlash := prefix + "/"
	for _, path := range paths {
		path = normalizeRelativePath(path)
		if strings.HasPrefix(path, prefixWithSlash) {
			result = append(result, strings.TrimPrefix(path, prefixWithSlash))
			continue
		}
		// A path without a repository prefix is interpreted relative to each
		// repository, which supports CI payloads that send one list per repo.
		if !strings.Contains(path, "/") {
			result = append(result, path)
		}
	}
	return uniqueStrings(result)
}

func collectIncrementalChangedLineMapForSource(task *models.ScanTask, source scanSource, files []string) map[string]map[int]bool {
	_, hasExplicitPaths, baseRef, headRef, err := parseIncrementalConfig(task.Config)
	if err != nil || hasExplicitPaths {
		return nil
	}
	if baseRef != "" && headRef != "" {
		return markIncrementalImpactFiles(gitChangedLineMap(source.Root, baseRef, headRef), source.Root, files)
	}
	if source.RepoType == "local" && isGitRepository(source.Root) {
		return markIncrementalImpactFiles(gitChangedLineMap(source.Root, "HEAD", ""), source.Root, files)
	}
	return nil
}

func hasAdditionalScanSources(db *gorm.DB, projectID string) bool {
	var count int64
	db.Model(&models.ProjectRepository{}).
		Where("project_id = ? AND is_active = ? AND is_primary = ?", projectID, true, false).
		Count(&count)
	return count > 0
}

// fetchSourceCode 获取项目源代码。
// 返回的 cleanup 只清理扫描过程产生的临时文件，不会删除用户上传的源码目录。
func fetchSourceCode(db *gorm.DB, task *models.ScanTask, project *models.Project) (string, func(), error) {
	switch project.RepoType {
	case "upload":
		uploadPath := strings.TrimSpace(project.RepoURL)
		if uploadPath == "" {
			uploadPath = filepath.Join(".", "uploads", project.ID)
		}
		info, err := os.Stat(uploadPath)
		if err != nil {
			return "", func() {}, fmt.Errorf("uploaded source not found: %w", err)
		}
		if !info.IsDir() {
			return "", func() {}, fmt.Errorf("uploaded source path is not a directory: %s", uploadPath)
		}
		return stageSourceForSandboxContext(activeScanContext(task.ID), uploadPath)
	case "local":
		localPath := strings.TrimSpace(project.RepoURL)
		if localPath == "" {
			return "", func() {}, fmt.Errorf("local repo path is empty")
		}
		info, err := os.Stat(localPath)
		if err != nil {
			return "", func() {}, fmt.Errorf("local source not found: %w", err)
		}
		if !info.IsDir() {
			return "", func() {}, fmt.Errorf("local source path is not a directory: %s", localPath)
		}
		return stageSourceForSandboxContext(activeScanContext(task.ID), localPath)
	case "github", "gitlab", "gitea":
		return cloneRepo(db, task, project)
	default:
		return "", func() {}, fmt.Errorf("unsupported repo type: %s", project.RepoType)
	}
}

// stageSourceForSandbox makes sources that only exist inside the backend
// container visible to sibling sandbox containers. In the Compose deployment,
// the Docker daemon can mount the shared workspace from the host, but it cannot
// resolve private backend paths such as /app/uploads. Passing such a path to
// docker run silently creates an empty host directory and scanners see zero
// files. A read-only snapshot below SandboxWorkspaceRoot avoids that ambiguity.
func stageSourceForSandbox(sourcePath string) (string, func(), error) {
	return stageSourceForSandboxContext(context.Background(), sourcePath)
}

func stageSourceForSandboxContext(ctx context.Context, sourcePath string) (string, func(), error) {
	if config.Config == nil || !config.Config.SandboxEnabled {
		return sourcePath, func() {}, nil
	}
	workspaceRoot := strings.TrimSpace(config.Config.SandboxWorkspaceRoot)
	hostWorkspaceRoot := strings.TrimSpace(config.Config.SandboxHostWorkspaceRoot)
	if workspaceRoot == "" || hostWorkspaceRoot == "" {
		return sourcePath, func() {}, nil
	}

	absSource, err := filepath.Abs(sourcePath)
	if err != nil {
		return "", func() {}, fmt.Errorf("resolve source path for sandbox: %w", err)
	}
	absWorkspace, err := filepath.Abs(workspaceRoot)
	if err != nil {
		return "", func() {}, fmt.Errorf("resolve sandbox workspace: %w", err)
	}
	if pathWithinRoot(absWorkspace, absSource) {
		return absSource, func() {}, nil
	}
	if err := os.MkdirAll(absWorkspace, 0o750); err != nil {
		return "", func() {}, fmt.Errorf("create sandbox workspace: %w", err)
	}
	snapshotRoot, err := os.MkdirTemp(absWorkspace, "aicr-source-*")
	if err != nil {
		return "", func() {}, fmt.Errorf("create sandbox source snapshot: %w", err)
	}
	cleanup := func() {
		if err := os.RemoveAll(snapshotRoot); err != nil {
			log.Printf("cleanup sandbox source snapshot failed: %v", err)
		}
	}
	destination := filepath.Join(snapshotRoot, "source")
	if err := copySandboxSourceTree(ctx, absSource, destination, absWorkspace); err != nil {
		cleanup()
		return "", func() {}, fmt.Errorf("stage source in sandbox workspace: %w", err)
	}
	return destination, cleanup, nil
}

func pathWithinRoot(root, path string) bool {
	rel, err := filepath.Rel(root, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func copySandboxSourceTree(ctx context.Context, source, destination, workspaceRoot string) error {
	return filepath.WalkDir(source, func(path string, entry os.DirEntry, walkErr error) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if walkErr != nil {
			return walkErr
		}
		if path != source && pathWithinRoot(workspaceRoot, path) {
			if entry.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if entry.Type()&os.ModeSymlink != 0 {
			if entry.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		rel, err := filepath.Rel(source, path)
		if err != nil {
			return err
		}
		target := filepath.Join(destination, rel)
		if entry.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		input, err := os.Open(path)
		if err != nil {
			return err
		}
		mode := info.Mode().Perm() | 0o444
		output, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
		if err != nil {
			_ = input.Close()
			return err
		}
		_, copyErr := io.Copy(output, input)
		closeOutputErr := output.Close()
		closeInputErr := input.Close()
		if copyErr != nil {
			return copyErr
		}
		if closeOutputErr != nil {
			return closeOutputErr
		}
		return closeInputErr
	})
}

type scanSource struct {
	Name     string
	Root     string
	Prefix   string
	RepoType string
	Files    []string
}

func prepareScanSources(db *gorm.DB, task *models.ScanTask, project *models.Project) ([]scanSource, func(), error) {
	var sources []scanSource
	var cleanups []func()
	cleanupAll := func() {
		for i := len(cleanups) - 1; i >= 0; i-- {
			if cleanups[i] != nil {
				cleanups[i]()
			}
		}
	}

	addSource := func(name string, sourceProject *models.Project, isPrimary bool) error {
		root, cleanup, err := fetchSourceCode(db, task, sourceProject)
		if err != nil {
			return err
		}
		cleanups = append(cleanups, cleanup)
		prefix := ""
		if !isPrimary {
			prefix = sourcePathPrefix(name)
		}
		sources = append(sources, scanSource{
			Name:     firstNonEmpty(name, sourceProject.Name, "primary"),
			Root:     root,
			Prefix:   prefix,
			RepoType: sourceProject.RepoType,
		})
		return nil
	}

	if err := addSource(firstNonEmpty(project.Name, "primary"), project, true); err != nil {
		cleanupAll()
		return nil, func() {}, err
	}

	var repositories []models.ProjectRepository
	if err := db.Where("project_id = ? AND is_active = ?", project.ID, true).
		Order("is_primary DESC, created_at ASC").
		Find(&repositories).Error; err != nil {
		cleanupAll()
		return nil, func() {}, err
	}

	for _, repository := range repositories {
		if repository.IsPrimary {
			continue
		}
		repoProject := *project
		repoProject.Name = firstNonEmpty(repository.Name, project.Name)
		repoProject.RepoType = firstNonEmpty(repository.RepoType, project.RepoType)
		repoProject.RepoURL = repository.RepoURL
		repoProject.RepoBranch = firstNonEmpty(repository.Branch, project.RepoBranch)
		if err := addSource(repoProject.Name, &repoProject, false); err != nil {
			cleanupAll()
			return nil, func() {}, fmt.Errorf("repository %s: %w", firstNonEmpty(repository.Name, repository.RepoURL), err)
		}
	}

	return sources, cleanupAll, nil
}

func sourcePathPrefix(name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return "repository"
	}
	var builder strings.Builder
	for _, r := range name {
		switch r {
		case '/', '\\', ':', '*', '?', '"', '<', '>', '|':
			builder.WriteByte('-')
		default:
			if r >= 32 {
				builder.WriteRune(r)
			}
		}
	}
	prefix := strings.Trim(builder.String(), " .-/\\")
	if prefix == "" || prefix == ".." {
		return "repository"
	}
	return prefix
}

func prefixSourceFindings(db *gorm.DB, findings []models.Finding, prefix string) []models.Finding {
	prefix = strings.Trim(filepath.ToSlash(prefix), "/")
	if prefix == "" {
		return findings
	}

	for i := range findings {
		cleanPath := strings.Trim(strings.TrimSpace(findings[i].FilePath), "/\\")
		if cleanPath == "" {
			continue
		}
		prefixedPath := filepath.ToSlash(filepath.Join(prefix, cleanPath))
		findings[i].FilePath = prefixedPath
		if findings[i].ID != "" {
			db.Model(&models.Finding{}).Where("id = ?", findings[i].ID).Update("file_path", prefixedPath)
		}
	}
	return findings
}

// cloneRepo 克隆代码仓库
func cloneRepo(db *gorm.DB, task *models.ScanTask, project *models.Project) (string, func(), error) {
	repoURL := strings.TrimSpace(project.RepoURL)
	if err := reponet.Validate(activeScanContext(task.ID), repoURL); err != nil {
		return "", func() {}, err
	}
	if repoURL == "" {
		return "", func() {}, fmt.Errorf("repo url is empty")
	}

	// 创建临时目录
	// Keep cloned repositories below the shared workspace when configured. The
	// host Docker daemon cannot mount the backend container's private /tmp into
	// sibling sandbox containers.
	workspaceRoot := ""
	if config.Config != nil {
		workspaceRoot = strings.TrimSpace(config.Config.SandboxWorkspaceRoot)
	}
	if workspaceRoot != "" {
		if err := os.MkdirAll(workspaceRoot, 0o750); err != nil {
			return "", func() {}, fmt.Errorf("create scan workspace: %w", err)
		}
	}
	tmpDir, err := cloneWorkspaceDir(workspaceRoot, task.ID)
	if err != nil {
		return "", func() {}, err
	}
	cleanup := func() {
		if err := os.RemoveAll(tmpDir); err != nil {
			log.Printf("cleanup scan temp dir failed: %v", err)
		}
	}

	pinnedRevision := taskPinnedSourceRevision(task.Config, repoURL, project.RepoBranch)
	destDir := filepath.Join(tmpDir, "source")
	if reusableCloneWorkspace(tmpDir, destDir, task.ID, repoURL, project.RepoBranch, pinnedRevision) {
		log.Printf("[Scan %s] reusing interrupted scan source workspace %s", task.ID, destDir)
		return destDir, cleanup, nil
	}
	if err := os.RemoveAll(tmpDir); err != nil {
		return "", func() {}, fmt.Errorf("reset scan workspace: %w", err)
	}
	if err := os.MkdirAll(tmpDir, 0o750); err != nil {
		return "", func() {}, fmt.Errorf("create task scan workspace: %w", err)
	}
	args := []string{
		"clone",
		"-c", "http.version=HTTP/1.1",
		"-c", "http.postBuffer=1048576000",
		"-c", "core.compression=0",
	}
	// Full/agent/quick scans only inspect the checked-out source tree. Fetching
	// the complete repository history needlessly increases the chance of TLS
	// EOF/early-EOF failures on large repositories. Incremental scans retain the
	// full history because their configured base revision may be older than HEAD.
	if !strings.EqualFold(strings.TrimSpace(task.ScanType), "incremental") {
		args = append(args, "--depth", "1", "--no-tags")
	}
	if branch := strings.TrimSpace(project.RepoBranch); branch != "" && pinnedRevision == "" {
		args = append(args, "--branch", branch)
	}
	args = append(args, repoURL, destDir)

	baseCtx, stop := scanExecutionContext(db, task.ID)
	defer stop()
	ctx, cancel := context.WithTimeout(baseCtx, 10*time.Minute)
	defer cancel()

	auth, err := loadProjectGitCloneAuth(db, task, project)
	if err != nil {
		cleanup()
		return "", func() {}, err
	}
	privateKey, err := loadSSHPrivateKey(db, project)
	if err != nil {
		cleanup()
		return "", func() {}, err
	}
	var networkCleanups []func()
	defer func() {
		for _, closeNetwork := range networkCleanups {
			closeNetwork()
		}
	}()
	configureGitCommand := func(cmd *exec.Cmd) error {
		cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
		if auth != nil {
			if err := configureGitAskPass(cmd, tmpDir, *auth); err != nil {
				return err
			}
		}
		if privateKey != "" {
			if err := configureGitSSHCommand(cmd, tmpDir, privateKey); err != nil {
				return err
			}
		}
		closeNetwork, err := reponet.Prepare(ctx, cmd, repoURL)
		if err != nil {
			return err
		}
		networkCleanups = append(networkCleanups, closeNetwork)
		return nil
	}

	maxRetries := 3
	var cloneFailure error
cloneAttempts:
	for i := 0; i < maxRetries; i++ {
		os.RemoveAll(destDir)

		cmd := exec.CommandContext(ctx, "git", args...)
		if err := configureGitCommand(cmd); err != nil {
			cleanup()
			return "", func() {}, err
		}

		output, commandErr := cmd.CombinedOutput()
		err = commandErr
		if err == nil {
			break
		}
		cloneFailure = reponet.GitCommandError(output)
		log.Printf("[Scan %s] Git clone attempt=%d/%d failed: %v", task.ID, i+1, maxRetries, cloneFailure)
		if ctx.Err() != nil {
			break
		}
		retryDelay := time.NewTimer(time.Duration(i+1) * 2 * time.Second)
		select {
		case <-ctx.Done():
			if !retryDelay.Stop() {
				<-retryDelay.C
			}
			break cloneAttempts
		case <-retryDelay.C:
		}
	}

	if err != nil {
		cleanup()
		if errors.Is(ctx.Err(), context.Canceled) {
			return "", func() {}, errScanCancelled
		}
		if ctx.Err() == context.DeadlineExceeded {
			return "", func() {}, fmt.Errorf("git clone timed out")
		}
		return "", func() {}, cloneFailure
	}
	if pinnedRevision != "" {
		if err := checkoutPinnedSourceRevision(ctx, destDir, project.RepoBranch, pinnedRevision, configureGitCommand); err != nil {
			cleanup()
			return "", func() {}, err
		}
	}
	if markerErr := writeCloneWorkspaceMarker(tmpDir, task.ID, repoURL, project.RepoBranch, pinnedRevision); markerErr != nil {
		log.Printf("[Scan %s] warning: cloned source cannot be reused after interruption: %v", task.ID, markerErr)
	}

	return destDir, cleanup, nil
}

const cloneWorkspaceMarkerName = ".aicr-clone-workspace.json"

type cloneWorkspaceMarker struct {
	TaskID   string `json:"task_id"`
	Identity string `json:"identity"`
}

func cloneWorkspaceDir(workspaceRoot, taskID string) (string, error) {
	taskID = strings.TrimSpace(taskID)
	if taskID == "" {
		return "", fmt.Errorf("scan task id is empty")
	}
	for _, r := range taskID {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '-' {
			return "", fmt.Errorf("scan task id contains unsafe workspace characters")
		}
	}
	root := strings.TrimSpace(workspaceRoot)
	if root == "" {
		root = os.TempDir()
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return "", fmt.Errorf("resolve scan workspace root: %w", err)
	}
	absDir := filepath.Join(absRoot, "aicr-scan-"+taskID)
	if !pathWithinRoot(absRoot, absDir) || absDir == absRoot {
		return "", fmt.Errorf("resolved scan workspace is outside its root")
	}
	return absDir, nil
}

func cloneWorkspaceIdentity(repoURL, branch string, revision ...string) string {
	pinnedRevision := ""
	if len(revision) > 0 {
		pinnedRevision = strings.ToLower(strings.TrimSpace(revision[0]))
	}
	sum := sha256.Sum256([]byte(strings.TrimSpace(repoURL) + "\x00" + strings.TrimSpace(branch) + "\x00" + pinnedRevision))
	return fmt.Sprintf("%x", sum[:])
}

func reusableCloneWorkspace(tmpDir, destDir, taskID, repoURL, branch string, revision ...string) bool {
	markerBytes, err := os.ReadFile(filepath.Join(tmpDir, cloneWorkspaceMarkerName))
	if err != nil {
		return false
	}
	var marker cloneWorkspaceMarker
	if json.Unmarshal(markerBytes, &marker) != nil || marker.TaskID != taskID || marker.Identity != cloneWorkspaceIdentity(repoURL, branch, revision...) {
		return false
	}
	gitInfo, err := os.Stat(filepath.Join(destDir, ".git"))
	return err == nil && gitInfo.IsDir()
}

func writeCloneWorkspaceMarker(tmpDir, taskID, repoURL, branch string, revision ...string) error {
	raw, err := json.Marshal(cloneWorkspaceMarker{TaskID: taskID, Identity: cloneWorkspaceIdentity(repoURL, branch, revision...)})
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(tmpDir, cloneWorkspaceMarkerName), raw, 0o600)
}

type gitCloneAuth struct {
	Username string
	Token    string
}

func loadProjectGitCloneAuth(db *gorm.DB, task *models.ScanTask, project *models.Project) (*gitCloneAuth, error) {
	auth, err := loadGitCloneAuth(db, task.UserID, project)
	if err != nil || auth != nil || project == nil || project.OwnerID == "" || project.OwnerID == task.UserID {
		return auth, err
	}
	return loadGitCloneAuth(db, project.OwnerID, project)
}

func loadGitCloneAuth(db *gorm.DB, userID string, project *models.Project) (*gitCloneAuth, error) {
	if db == nil || userID == "" || project == nil {
		return nil, nil
	}

	var cred models.GitCredential
	err := db.Where("user_id = ? AND platform = ?", userID, project.RepoType).
		Order("created_at DESC").
		First(&cred).Error
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, nil
		}
		return nil, fmt.Errorf("load git credential failed: %w", err)
	}

	if !gitCredentialMatchesRepo(cred, project.RepoURL) {
		return nil, nil
	}

	token, err := cryptoutil.AESDecryptString(gitCredentialEncryptionKey(), cred.TokenEncrypted)
	if err != nil {
		return nil, fmt.Errorf("decrypt git credential failed: %w", err)
	}
	token = strings.TrimSpace(token)
	if token == "" {
		return nil, fmt.Errorf("git credential token is empty")
	}

	username := strings.TrimSpace(cred.Username)
	if username == "" {
		username = defaultGitUsername(project.RepoType)
	}

	return &gitCloneAuth{Username: username, Token: token}, nil
}

func gitCredentialEncryptionKey() []byte {
	seed := ""
	if config.Config != nil {
		seed = config.Config.EncryptionKey
		if seed == "" {
			seed = config.Config.JWTSecret
		}
	}
	return cryptoutil.DeriveKey("aicr-git-cred:" + seed)
}

func gitCredentialMatchesRepo(cred models.GitCredential, repoURL string) bool {
	baseURL := strings.TrimSpace(cred.BaseURL)
	if baseURL == "" {
		return true
	}

	baseHost := gitURLHost(baseURL)
	repoHost := gitURLHost(repoURL)
	return baseHost != "" && repoHost != "" && strings.EqualFold(baseHost, repoHost)
}

func gitURLHost(rawURL string) string {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return ""
	}

	if parsed, err := url.Parse(rawURL); err == nil && parsed.Hostname() != "" {
		return strings.ToLower(parsed.Hostname())
	}

	if at := strings.Index(rawURL, "@"); at >= 0 {
		hostPart := rawURL[at+1:]
		if colon := strings.Index(hostPart, ":"); colon >= 0 {
			hostPart = hostPart[:colon]
		}
		if slash := strings.Index(hostPart, "/"); slash >= 0 {
			hostPart = hostPart[:slash]
		}
		return strings.ToLower(strings.TrimSpace(hostPart))
	}

	return ""
}

func defaultGitUsername(platform string) string {
	switch strings.ToLower(strings.TrimSpace(platform)) {
	case "github":
		return "x-access-token"
	case "gitlab":
		return "oauth2"
	default:
		return "git"
	}
}

func configureGitAskPass(cmd *exec.Cmd, tmpDir string, auth gitCloneAuth) error {
	askPassPath := filepath.Join(tmpDir, "git-askpass")
	script := "#!/bin/sh\ncase \"$1\" in\n*Username*) printf '%s\\n' \"$AICR_GIT_USERNAME\" ;;\n*) printf '%s\\n' \"$AICR_GIT_TOKEN\" ;;\nesac\n"
	mode := os.FileMode(0700)
	if runtime.GOOS == "windows" {
		askPassPath += ".cmd"
		script = "@echo off\r\necho %1 | findstr /I \"Username\" >nul\r\nif not errorlevel 1 (\r\n  powershell -NoProfile -Command \"[Console]::Out.WriteLine($env:AICR_GIT_USERNAME)\"\r\n) else (\r\n  powershell -NoProfile -Command \"[Console]::Out.WriteLine($env:AICR_GIT_TOKEN)\"\r\n)\r\n"
		mode = 0600
	}

	if err := os.WriteFile(askPassPath, []byte(script), mode); err != nil {
		return fmt.Errorf("create git askpass helper failed: %w", err)
	}

	cmd.Env = append(os.Environ(),
		"GIT_ASKPASS="+askPassPath,
		"GIT_TERMINAL_PROMPT=0",
		"AICR_GIT_USERNAME="+auth.Username,
		"AICR_GIT_TOKEN="+auth.Token,
	)
	return nil
}

func loadSSHPrivateKey(db *gorm.DB, project *models.Project) (string, error) {
	if db == nil || project == nil || project.SSHCredID == nil || strings.TrimSpace(*project.SSHCredID) == "" {
		return "", nil
	}

	var cred models.SSHCred
	if err := db.First(&cred, "id = ?", *project.SSHCredID).Error; err != nil {
		return "", fmt.Errorf("load ssh credential failed: %w", err)
	}

	privateKey, err := decryptSSHPrivateKey(cred.PrivateKey)
	if err != nil {
		return "", fmt.Errorf("decrypt ssh credential failed: %w", err)
	}
	return privateKey, nil
}

func decryptSSHPrivateKey(value string) (string, error) {
	if strings.TrimSpace(value) == "" {
		return "", fmt.Errorf("ssh private key is empty")
	}

	plain, err := cryptoutil.AESDecryptString(sshCredentialEncryptionKey(), value)
	if err == nil {
		return plain, nil
	}

	// Backward compatibility for credentials created before encryption was added.
	if looksLikeSSHPrivateKey(value) {
		return value, nil
	}
	return "", err
}

func sshCredentialEncryptionKey() []byte {
	seed := ""
	if config.Config != nil {
		seed = config.Config.EncryptionKey
		if seed == "" {
			seed = config.Config.JWTSecret
		}
	}
	return cryptoutil.DeriveKey("aicr-ssh-cred:" + seed)
}

func looksLikeSSHPrivateKey(value string) bool {
	value = strings.TrimSpace(value)
	return strings.Contains(value, "-----BEGIN ") && strings.Contains(value, "PRIVATE KEY-----")
}

func configureGitSSHCommand(cmd *exec.Cmd, tmpDir, privateKey string) error {
	keyPath := filepath.Join(tmpDir, "git-ssh-key")
	if runtime.GOOS == "windows" {
		keyPath += ".key"
	}

	if !strings.HasSuffix(privateKey, "\n") {
		privateKey += "\n"
	}
	if err := os.WriteFile(keyPath, []byte(privateKey), 0600); err != nil {
		return fmt.Errorf("create git ssh key failed: %w", err)
	}

	sshCommand := fmt.Sprintf("ssh -i %s -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new", shellQuotePath(keyPath))
	env := cmd.Env
	if len(env) == 0 {
		env = os.Environ()
	}
	cmd.Env = append(env, "GIT_SSH_COMMAND="+sshCommand)
	return nil
}

func shellQuotePath(path string) string {
	if runtime.GOOS == "windows" {
		return `"` + strings.ReplaceAll(path, `"`, `\"`) + `"`
	}
	return "'" + strings.ReplaceAll(path, "'", "'\\''") + "'"
}

// collectFiles 收集待扫描的源代码文件
func collectFiles(rootPath, language string, configJSON ...string) ([]string, error) {
	var files []string
	info, err := os.Stat(rootPath)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("source path is not a directory: %s", rootPath)
	}
	ignoreDirs := map[string]bool{".git": true, "node_modules": true, "miniprogram_npm": true, "vendor": true, "dist": true, "build": true, "__pycache__": true, ".idea": true, ".vscode": true, "target": true, "bin": true, "obj": true}
	extMap := getFileExtensions(language)
	limit := maxAnalyzeFiles()
	if limit <= 0 {
		limit = 10000
	}
	err = filepath.WalkDir(rootPath, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return fmt.Errorf("enumerate source %s: %w", path, walkErr)
		}
		// Never follow repository-controlled symlinks. This also prevents a
		// source tree from escaping the staging directory during analysis.
		if entry.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if entry.IsDir() {
			if path != rootPath && ignoreDirs[entry.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if !isScannableProjectFile(path, extMap) {
			return nil
		}
		fileInfo, infoErr := entry.Info()
		if infoErr != nil {
			return fmt.Errorf("inspect source %s: %w", path, infoErr)
		}
		if isGeneratedOrBundledSourceFile(path, fileInfo) {
			return nil
		}
		if len(files) >= limit {
			return fmt.Errorf("project contains more than %d analyzable files", limit)
		}
		files = append(files, path)
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(configJSON) > 0 {
		files = filterSelectedFiles(rootPath, files, configJSON[0])
	}
	sort.Strings(files)
	return files, nil
}

const (
	generatedSourceMinBytes      = 16 << 10
	generatedSourceLongLineBytes = 8 << 10
)

// isGeneratedOrBundledSourcePath identifies dependency copies and build
// artifacts which should be covered by dependency/SBOM scanners, not treated
// as first-party application source by rule or AI scanners.
func isGeneratedOrBundledSourcePath(path string) bool {
	if bundledBrowserLibrary(path) || generatedFrontendReleaseChunk(path) || generatedAPIDocumentation(path) {
		return true
	}
	cleaned := "/" + strings.Trim(strings.ToLower(filepath.ToSlash(filepath.Clean(strings.TrimSpace(path)))), "/") + "/"
	if cleaned == "//" {
		return false
	}
	for _, segment := range []string{
		"/node_modules/", "/miniprogram_npm/", "/vendor/", "/dist/", "/build/", "/coverage/",
		"/generated/", "/public/static/js/tinymce/", "/tinymce/",
	} {
		if strings.Contains(cleaned, segment) {
			return true
		}
	}
	name := strings.Trim(cleaned, "/")
	if separator := strings.LastIndex(name, "/"); separator >= 0 {
		name = name[separator+1:]
	}
	for _, suffix := range []string{".min.js", ".min.css", ".bundle.js", ".bundle.css", ".d.ts", ".js.map", ".css.map"} {
		if strings.HasSuffix(name, suffix) {
			return true
		}
	}
	return false
}

func isGeneratedOrBundledSourceFile(path string, info os.FileInfo) bool {
	if isGeneratedOrBundledSourcePath(path) {
		return true
	}
	if info == nil || info.Size() < generatedSourceMinBytes {
		return false
	}
	switch strings.ToLower(filepath.Ext(path)) {
	case ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".css":
	default:
		return false
	}
	content, reason := readAuditableSource(path)
	if reason != "" {
		return false
	}
	physicalLineBytes := 0
	for _, current := range content {
		if current == '\n' || current == '\r' {
			physicalLineBytes = 0
			continue
		}
		physicalLineBytes++
		if physicalLineBytes > generatedSourceLongLineBytes {
			return true
		}
	}
	return false
}

// getFileExtensions 获取语言对应的文件扩展名
func getFileExtensions(language string) map[string]bool {
	all := map[string]bool{
		".py": true, ".js": true, ".mjs": true, ".cjs": true, ".ts": true, ".jsx": true, ".tsx": true,
		".java": true, ".go": true, ".c": true, ".cpp": true, ".h": true,
		".hpp": true, ".cs": true, ".php": true, ".rb": true, ".rs": true,
		".kt": true, ".swift": true, ".m": true, ".scala": true,
		".vue": true, ".svelte": true,
		".sql": true, ".sh": true, ".bash": true,
		".xml": true, ".yaml": true, ".yml": true, ".json": true,
		".html": true, ".htm": true, ".jsp": true, ".jspx": true,
		".ftl": true, ".vm": true, ".twig": true, ".j2": true,
		".jinja": true, ".jinja2": true, ".erb": true, ".phtml": true,
		".pug": true,
		".css": true, ".scss": true,
	}

	_ = language
	return all
}

// scanFiles 扫描文件（规则匹配 + LLM 分析）
func scanFiles(db *gorm.DB, task *models.ScanTask, rootPath string, files []string, rules []models.AuditRule) []models.Finding {
	var allFindings []models.Finding
	var mu sync.Mutex
	workerCount := scanConcurrency()
	if workerCount > len(files) {
		workerCount = len(files)
	}
	if workerCount < 1 {
		return allFindings
	}
	jobs := make(chan string)
	ctx, stop := scanExecutionContext(db, task.ID)
	defer stop()
	scanned := task.ScannedFiles
	lastPersistedProgress := scanned
	var progress struct{ ScannedFiles int }
	if err := db.Model(&models.ScanTask{}).Select("scanned_files").Where("id = ?", task.ID).Scan(&progress).Error; err == nil {
		scanned = progress.ScannedFiles
	}

	var wg sync.WaitGroup
	worker := func() {
		defer wg.Done()
		for filePath := range jobs {
			if ctx.Err() != nil {
				return
			}
			content, reason := readAuditableSource(filePath)
			if reason != "" {
				mu.Lock()
				// Preserve the inventory denominator when a read fails.
				recordScanWarning(db, task, fmt.Sprintf("规则扫描源码未覆盖 %s：%s（单文件保护边界 %d 字节）", relativeDisplayPath(rootPath, filePath), reason, maxAuditableSourceBytes))
				mu.Unlock()
				continue
			}
			displayPath := relativeDisplayPath(rootPath, filePath)
			findings := scanFileWithRules(displayPath, filePath, string(content), rules)
			mu.Lock()
			for _, finding := range findings {
				finding.ScanTaskID = task.ID
				finding.ProjectID = task.ProjectID
				allFindings = append(allFindings, finding)
			}
			scanned++
			task.ScannedFiles = scanned
			if shouldPersistScanProgress(scanned, task.TotalFiles, lastPersistedProgress) {
				_ = db.Model(&models.ScanTask{}).Where("id = ?", task.ID).Update("scanned_files", scanned).Error
				events.PublishScanEvent(context.Background(), task.ID, map[string]interface{}{"event": "progress", "status": task.Status, "phase": firstNonEmpty(task.Phase, "scanning"), "scanned": scanned, "total": task.TotalFiles, "findings": task.Findings})
				lastPersistedProgress = scanned
			}
			mu.Unlock()
		}
	}
	wg.Add(workerCount)
	for i := 0; i < workerCount; i++ {
		go worker()
	}
queueFiles:
	for _, file := range files {
		select {
		case jobs <- file:
		case <-ctx.Done():
			break queueFiles
		}
	}
	close(jobs)
	wg.Wait()
	mu.Lock()
	if scanned != lastPersistedProgress {
		_ = db.Model(&models.ScanTask{}).Where("id = ?", task.ID).Update("scanned_files", scanned).Error
		events.PublishScanEvent(context.Background(), task.ID, map[string]interface{}{"event": "progress", "status": task.Status, "phase": firstNonEmpty(task.Phase, "scanning"), "scanned": scanned, "total": task.TotalFiles, "findings": task.Findings})
	}
	mu.Unlock()
	return allFindings
}

func shouldPersistScanProgress(scanned, total, lastPersisted int) bool {
	if scanned <= lastPersisted {
		return false
	}
	return (total > 0 && scanned >= total) || scanned-lastPersisted >= scanProgressFileBatch
}

// scanFilesWithRules 仅使用规则扫描
func scanFilesWithRules(rootPath string, files []string, rules []models.AuditRule) []models.Finding {
	var findings []models.Finding
	for _, file := range files {
		content, reason := readAuditableSource(file)
		if reason != "" {
			continue
		}
		findings = append(findings, scanFileWithRules(relativeDisplayPath(rootPath, file), file, string(content), rules)...)
	}
	return findings
}

func collectIncrementalFiles(task *models.ScanTask, project *models.Project, rootPath string, allFiles []string) ([]string, bool, error) {
	configPaths, hasExplicitPaths, baseRef, headRef, err := parseIncrementalConfig(task.Config)
	if err != nil {
		return nil, false, err
	}

	if hasExplicitPaths {
		return expandIncrementalImpactFiles(rootPath, allFiles, configPaths, ""), true, nil
	}

	if baseRef != "" || headRef != "" {
		if baseRef == "" || headRef == "" {
			return nil, false, fmt.Errorf("incremental scan requires both base_ref and head_ref")
		}
		paths, err := gitDiffChangedFiles(rootPath, baseRef, headRef)
		if err != nil {
			return nil, false, err
		}
		return expandIncrementalImpactFiles(rootPath, allFiles, paths, baseRef), true, nil
	}

	if project.RepoType == "local" && isGitRepository(rootPath) {
		paths, err := gitWorkingTreeChangedFiles(rootPath)
		if err != nil {
			return nil, false, err
		}
		return expandIncrementalImpactFiles(rootPath, allFiles, paths, "HEAD"), true, nil
	}

	return nil, false, nil
}

func parseIncrementalConfig(configJSON string) ([]string, bool, string, string, error) {
	configJSON = strings.TrimSpace(configJSON)
	if configJSON == "" {
		configJSON = "{}"
	}

	var raw map[string]interface{}
	if err := json.Unmarshal([]byte(configJSON), &raw); err != nil {
		return nil, false, "", "", fmt.Errorf("invalid incremental config: %w", err)
	}

	var paths []string
	hasExplicitPaths := false
	for _, key := range []string{"changed_files", "files", "paths"} {
		value, exists := raw[key]
		if !exists {
			continue
		}
		hasExplicitPaths = true
		paths = append(paths, configStringList(value)...)
	}

	baseRef := firstNonEmpty(
		configString(raw["base_ref"]),
		configString(raw["base"]),
		configString(raw["base_sha"]),
	)
	headRef := firstNonEmpty(
		configString(raw["head_ref"]),
		configString(raw["head"]),
		configString(raw["head_sha"]),
	)

	return uniqueStrings(paths), hasExplicitPaths, baseRef, headRef, nil
}

func configString(value interface{}) string {
	if value == nil {
		return ""
	}
	switch typed := value.(type) {
	case string:
		return strings.TrimSpace(typed)
	default:
		return strings.TrimSpace(fmt.Sprint(typed))
	}
}

func configStringList(value interface{}) []string {
	switch typed := value.(type) {
	case []interface{}:
		items := make([]string, 0, len(typed))
		for _, item := range typed {
			if text := configString(item); text != "" {
				items = append(items, text)
			}
		}
		return items
	case []string:
		return uniqueStrings(typed)
	case string:
		parts := strings.FieldsFunc(typed, func(r rune) bool {
			return r == ',' || r == '\n' || r == '\r' || r == '\t'
		})
		items := make([]string, 0, len(parts))
		for _, part := range parts {
			if text := strings.TrimSpace(part); text != "" {
				items = append(items, text)
			}
		}
		return items
	default:
		if text := configString(typed); text != "" {
			return []string{text}
		}
		return nil
	}
}

func matchChangedFiles(rootPath string, allFiles []string, changedPaths []string) []string {
	if len(changedPaths) == 0 || len(allFiles) == 0 {
		return nil
	}

	fileByRel := make(map[string]string, len(allFiles))
	for _, file := range allFiles {
		fileByRel[normalizeRelativePath(relativeDisplayPath(rootPath, file))] = file
	}

	selected := make(map[string]bool)
	for _, changedPath := range changedPaths {
		relPath, ok := changedPathRelativeToRoot(rootPath, changedPath)
		if !ok {
			continue
		}

		if file, exists := fileByRel[relPath]; exists {
			selected[file] = true
			continue
		}

		dirPrefix := strings.TrimSuffix(relPath, "/") + "/"
		for rel, file := range fileByRel {
			if strings.HasPrefix(rel, dirPrefix) {
				selected[file] = true
			}
		}
	}

	files := make([]string, 0, len(selected))
	for file := range selected {
		files = append(files, file)
	}
	sort.Strings(files)
	return files
}

func changedPathRelativeToRoot(rootPath, changedPath string) (string, bool) {
	cleaned := strings.TrimSpace(changedPath)
	if cleaned == "" {
		return "", false
	}
	cleaned = strings.Trim(cleaned, "`\"'")

	pathValue := filepath.Clean(filepath.FromSlash(cleaned))
	if filepath.IsAbs(pathValue) {
		absRoot, rootErr := filepath.Abs(rootPath)
		absPath, pathErr := filepath.Abs(pathValue)
		if rootErr != nil || pathErr != nil {
			return "", false
		}
		rel, err := filepath.Rel(absRoot, absPath)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
			return "", false
		}
		return normalizeRelativePath(rel), true
	}

	if pathValue == "." || strings.HasPrefix(pathValue, ".."+string(os.PathSeparator)) || pathValue == ".." {
		return "", false
	}
	return normalizeRelativePath(pathValue), true
}

func normalizeRelativePath(pathValue string) string {
	return strings.TrimPrefix(filepath.ToSlash(filepath.Clean(filepath.FromSlash(pathValue))), "./")
}

func isGitRepository(rootPath string) bool {
	info, err := os.Stat(filepath.Join(rootPath, ".git"))
	return err == nil && info != nil
}

func gitDiffChangedFiles(rootPath, baseRef, headRef string) ([]string, error) {
	paths, err := runGitChangedPaths(rootPath, baseRef+"..."+headRef)
	if err == nil {
		return paths, nil
	}
	return runGitChangedPaths(rootPath, baseRef, headRef)
}

func gitWorkingTreeChangedFiles(rootPath string) ([]string, error) {
	var allPaths []string
	for _, args := range [][]string{
		{"diff", "--name-only", "--diff-filter=ACMRTUXB", "HEAD"},
		{"diff", "--name-only", "--cached", "--diff-filter=ACMRTUXB"},
		{"ls-files", "--others", "--exclude-standard"},
	} {
		paths, err := runGitNameOnly(rootPath, args...)
		if err != nil {
			return nil, err
		}
		allPaths = append(allPaths, paths...)
	}
	return uniqueStrings(allPaths), nil
}

func runGitNameOnly(rootPath string, args ...string) ([]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	cmdArgs := append([]string{"-C", rootPath}, args...)
	cmd := exec.CommandContext(ctx, "git", cmdArgs...)
	output, err := cmd.CombinedOutput()
	if err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			return nil, fmt.Errorf("git %s timed out", strings.Join(args, " "))
		}
		return nil, fmt.Errorf("git %s failed: %s", strings.Join(args, " "), trimCommandOutput(redactCredentials(string(output)), err))
	}
	return parseNameOnlyOutput(string(output)), nil
}

func parseNameOnlyOutput(output string) []string {
	lines := strings.Split(output, "\n")
	paths := make([]string, 0, len(lines))
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line != "" {
			paths = append(paths, line)
		}
	}
	return uniqueStrings(paths)
}

func uniqueStrings(values []string) []string {
	seen := make(map[string]bool, len(values))
	unique := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		unique = append(unique, value)
	}
	sort.Strings(unique)
	return unique
}

func runAIAgentScan(db *gorm.DB, task *models.ScanTask, rootPath string, files []string, seedFindings []models.Finding) ([]models.Finding, error) {
	llmRuntime := ai.EffectiveRuntimeConfig(db, task.UserID)
	if !ai.RuntimeConfigAvailable(llmRuntime) {
		return nil, fmt.Errorf("LLM is not configured")
	}

	agentRuntime := ai.AgentRuntimeConfig(llmRuntime)
	adapter := ai.NewAdapterWithRuntimeConfig(agentRuntime)
	return runAIAgentScanWithActiveConfig(db, task, rootPath, files, seedFindings, adapter, agentRuntime)
}

func runAIAgentScanWithActiveConfig(db *gorm.DB, task *models.ScanTask, rootPath string, files []string, seedFindings []models.Finding, adapter ai.LLMAdapter, runtime ai.RuntimeConfig) ([]models.Finding, error) {
	baseCtx, stop := scanExecutionContext(db, task.ID)
	defer stop()
	runtime = ai.AgentRuntimeConfig(runtime)
	executionMode := scanLLMExecutionMode(task)
	resumeAgent, resumeFindings := restoreAgentCheckpoint(db, task.ID)
	semanticCtx, stopSemanticIndex := context.WithTimeout(baseCtx, codeSagTimeout())
	_, finishIndex := startPreparationProgress(db, task, "semantic_index", "跨文件语义索引", -1)
	semanticIndex := buildRepositorySemanticIndex(semanticCtx, rootPath, files)
	finishIndex()
	stopSemanticIndex()
	recordAgentCheckpoint(db, task.ID, "repository_semantics", "Java/PHP Cross-File Evidence", "repository_semantic_index", len(semanticIndex.methods), semanticIndex.stats())
	if !semanticIndex.coverage.complete() {
		recordScanNotice(db, task, fmt.Sprintf("Java/PHP 跨文件索引覆盖不完整：文件=%d/%d，原因=%v；未知调用或未覆盖路径不能视为安全", semanticIndex.coverage.ProcessedFiles, semanticIndex.coverage.EligibleFiles, semanticIndex.coverage.SkipReasons))
	}
	if !semanticIndex.resolutionComplete {
		recordScanNotice(db, task, "Java/PHP 跨文件调用或框架绑定未完成；已保留部分源码证据及具体缺口，文件读取完成不代表关系分析完成。")
	}
	_, finishLogic := startPreparationProgress(db, task, "logic_discovery", "逻辑候选与业务关系分析", -1)
	logicFindings, logicContext, logicGraph := discoverBusinessLogicCandidates(rootPath, files, task, semanticIndex)
	finishLogic()
	var chainIndex *businessChainIndex
	chainCompleted := restoreBusinessChainResults(db, task.ID)
	if selectedScanDimensions(task.Config)["security"] && parseScanSelection(task.Config).LogicScanMode != "off" {
		chainCtx, stopChainIndex := context.WithTimeout(baseCtx, codeSagTimeout())
		_, finishChains := startPreparationProgress(db, task, "business_chain_index", "独立业务链与函数安全摘要", -1)
		chainIndex = buildBusinessChainIndex(chainCtx, rootPath, files, semanticIndex)
		finishChains()
		stopChainIndex()
		if err := persistBusinessChainIndex(db, task, chainIndex); err != nil {
			recordScanWarning(db, task, fmt.Sprintf("函数安全摘要外部持久化失败：%v；本次仍使用本地索引审计，重启后需要重建", err))
		}
		if len(chainIndex.gaps) > 0 {
			recordScanWarning(db, task, fmt.Sprintf("独立业务链清点存在 %d 个源码缺口；摘要不是安全结论，请查看 business_chain_plan 检查点", len(chainIndex.gaps)))
		}
	}
	if resumeAgent != "" {
		seedFindings = resumeFindings
	} else {
		if len(logicFindings) > 0 {
			seedFindings = mergeScanFindings(append(seedFindings, logicFindings...))
		}
		if logicContext != "" {
			recordAgentCheckpoint(db, task.ID, "logic_discovery", "Business Logic Graph", "logic_semantic_graph", len(logicFindings), map[string]interface{}{
				"candidates":         len(logicFindings),
				"mode":               parseScanSelection(task.Config).LogicScanMode,
				"source_fingerprint": logicGraph.SourceFingerprint,
				"eligible_files":     logicGraph.EligibleFiles,
				"processed_files":    logicGraph.Files,
				"skipped_files":      logicGraph.SkippedFiles,
				"coverage_complete":  logicGraph.CoverageComplete,
				"coverage_percent":   logicGraph.CoveragePercent,
				"source_shards":      logicGraph.SourceShards,
				"processed_bytes":    logicGraph.ProcessedBytes,
				"module_coverage":    logicGraph.ModuleCoverage,
				"skip_reasons":       logicGraph.SkipReasons,
			})
			if !logicGraph.CoverageComplete {
				recordScanNotice(db, task, fmt.Sprintf(
					"逻辑语义分析覆盖不完整：已处理 %d/%d 个候选源码或配置文件（%.2f%%），跳过原因=%v。未处理文件中的逻辑漏洞不能视为已覆盖。",
					logicGraph.Files, logicGraph.EligibleFiles, logicGraph.CoveragePercent, logicGraph.SkipReasons,
				))
			}
		}
		log.Printf("[Scan %s] deterministic business-logic discovery generated %d hypotheses; source coverage=%d/%d (%.2f%%), shards=%d, skipped=%v",
			task.ID, len(logicFindings), logicGraph.Files, logicGraph.EligibleFiles, logicGraph.CoveragePercent, logicGraph.SourceShards, logicGraph.SkipReasons)

		// Build deterministic repository graph evidence before selecting or
		// invoking the Analyzer. Previously Code-SAG ran only during finalization,
		// so Analyzer/Confirmer could not use its cross-file call references and
		// downgraded most otherwise decidable findings to manual review.
		seedFindings = mergeScanFindings(seedFindings)
		beforeNodes := findingChainNodeTotal(seedFindings)
		_, finishGraph := startPreparationProgress(db, task, "graph_evidence", "候选图谱补证", -1)
		seedFindings = enrichFindingsWithCodeSAG(db, task, rootPath, seedFindings, semanticIndex)
		finishGraph()
		seedFindings = mergeScanFindings(seedFindings)
		afterNodes := findingChainNodeTotal(seedFindings)
		recordAgentCheckpoint(db, task.ID, "code_sag_pre_analysis", "Code-SAG Pre-Analysis", "verification", len(seedFindings), map[string]interface{}{
			"candidate_findings": len(seedFindings),
			"chain_nodes_before": beforeNodes,
			"chain_nodes_after":  afterNodes,
			"completed":          true,
		})
		recordAgentFindingSetCheckpoint(db, task, "verification", "pre_analysis_code_sag", seedFindings)
	}
	if executionMode != "stability" {
		if cachedSeeds, cacheStats, cacheErr := applyExactAutomatedVerdictKnowledge(db, task, seedFindings); cacheErr != nil {
			log.Printf("[Scan %s] pre-analysis exact verdict cache unavailable; continuing with live verification: %v", task.ID, cacheErr)
		} else {
			seedFindings = cachedSeeds
			if cacheStats.Matched > 0 {
				recordAgentCheckpoint(db, task.ID, "verdict_cache", "Pre-Analysis Exact Verdict Cache", "verification", cacheStats.Matched, map[string]interface{}{
					"execution_mode": executionMode, "eligible": cacheStats.Eligible, "matched": cacheStats.Matched,
					"confirmed": cacheStats.Confirmed, "rejected": cacheStats.Rejected,
				})
			}
		}
	}
	// Tool triage: unverified secrets go to model review, unreachable/dev-only
	// dependency advisories become component risks, Trivy lines are folded.
	var toolTriageCounts map[string]int
	seedFindings, toolTriageCounts = triageDeterministicToolFindings(rootPath, files, seedFindings, toolTriageOptions{RouteSecretsToModel: true})
	if len(toolTriageCounts) > 0 {
		recordAgentCheckpoint(db, task.ID, "tool_triage", "Deterministic Tool Triage", "verification", len(seedFindings), map[string]interface{}{"version": toolTriageVersion, "counts": toolTriageCounts})
	}
	// Project defense profile: located global defenses, template escaping and
	// raw interpolation facts shared by every verification stage.
	_, finishDefense := startPreparationProgress(db, task, "defense_profile", "项目级防御画像", -1)
	securityModels := loadSecurityModelLibrary(db, task.ProjectID, rootPath)
	defenseProfile := buildDefenseProfile(rootPath, files, securityModels)
	if coverage, notice := languageCoverage(rootPath, files); len(coverage) > 0 {
		recordAgentCheckpoint(db, task.ID, "language_coverage", "Language Support Coverage", "preparation", len(coverage), map[string]interface{}{"languages": coverage})
		if notice != "" {
			recordScanNotice(db, task, notice)
		}
	}
	var defenseTriageCounts, pathRuleCounts map[string]int
	seedFindings, defenseTriageCounts = applyDefenseProfileTriage(rootPath, files, seedFindings, securityModels)
	seedFindings, pathRuleCounts = applyAnalystPathRules(seedFindings, securityModels)
	for key, value := range pathRuleCounts {
		defenseTriageCounts["path_rule_"+key] = value
	}
	finishDefense()
	recordAgentCheckpoint(db, task.ID, "defense_profile", "Project Defense Profile", "verification", len(defenseProfile.Facts), map[string]interface{}{
		"policy": defenseProfile.Version, "facts": defenseProfile.Facts, "triage": defenseTriageCounts, "security_models": securityModels.Fingerprint(), "model_errors": securityModels.Errors,
	})
	// Review all candidates. The pipeline already has bounded per-request
	// batches and provider/task concurrency. A top-N selection left the tail
	// permanently unverified; it was never actually scheduled for another pass.
	selectedFindings, deferredFindings := selectAIAgentFindings(seedFindings, 0)
	selectedReviewFindings, totalReviewFindings := aiAgentReviewCoverage(selectedFindings, deferredFindings)
	// AIAgentMaxFileInputs is a scheduling window, not a repository coverage
	// limit. ScannerAgent already bounds each provider request by token budget,
	// batch cardinality and worker concurrency. Truncating the repository here
	// silently skipped the tail chunks of large files (for example routes/web.php)
	// even though those chunks could have been processed by later batches.
	inputSchedulingWindow := maxAIAgentFileInputs()
	agentSourceFiles := prioritizeAIAgentSourceFiles(rootPath, files, selectedFindings, 0)
	// Entry slices: one Scanner input per externally reachable entry point
	// with its call closure; entry-reachable files are read first under the
	// aggregate source budget.
	var entrySlices []string
	var entryReport entrySliceReport
	if scanEntrySlicesEnabled(task) {
		_, finishEntries := startPreparationProgress(db, task, "entry_slices", "入口切片与调用闭包", -1)
		var reachableFiles map[string]bool
		entrySlices, reachableFiles, entryReport = buildEntrySlices(rootPath, files, semanticIndex, defenseProfile)
		agentSourceFiles = prioritizeReachableSourceFiles(rootPath, agentSourceFiles, reachableFiles)
		finishEntries()
	}
	_, finishInputs := startPreparationProgress(db, task, "model_input", "模型输入分片准备", -1)
	uncappedAgentFiles, inputBuildReport := buildAgentFileInputsWithReport(rootPath, agentSourceFiles, agentCodeChunkTokenLimit(runtime), semanticIndex)
	finishInputs()
	uncappedInputs := len(uncappedAgentFiles)
	agentFiles := scheduleAllAIAgentFileInputs(uncappedAgentFiles, inputSchedulingWindow)
	if inputSchedulingWindow > 0 && uncappedInputs > inputSchedulingWindow {
		log.Printf("[Scan %s] AI source scheduling window=%d inputs=%d continuation_inputs=%d; full source coverage retained",
			task.ID, inputSchedulingWindow, uncappedInputs, uncappedInputs-inputSchedulingWindow)
	}
	sourceCoverage := aiAgentAuditableInputCoverageReport(
		rootPath, files, uncappedAgentFiles, agentFiles, inputBuildReport,
	)
	sourceFilesSelected, sourceFilesTotal := sourceCoverage.SelectedFiles, sourceCoverage.TotalFiles
	sourceChunksSelected, sourceChunksTotal := sourceCoverage.SelectedChunks, sourceCoverage.TotalChunks
	sourceScopeComplete := sourceCoverage.Complete
	if len(sourceCoverage.PolicyExcludedFiles) > 0 {
		recordScanNotice(db, task, fmt.Sprintf("AI 业务源码范围：按策略排除 %d 个依赖分发/生成文件（包括浏览器库和生成文档）；这些文件不计入业务源码覆盖率，不代表已完成安全审查。依赖与密钥工具扫描仍独立执行。", len(sourceCoverage.PolicyExcludedFiles)))
	}
	if len(agentFiles) == 0 && (chainIndex == nil || len(chainIndex.jobs) == 0) {
		log.Printf("[Scan %s] AI agent scan skipped: no eligible files", task.ID)
		return append([]models.Finding(nil), seedFindings...), nil
	}
	if message := aiDeepReviewBudgetMessage(
		len(agentSourceFiles), len(files),
		len(agentFiles), uncappedInputs,
		selectedReviewFindings, totalReviewFindings,
	); message != "" {
		recordScanNotice(db, task, message)
	}
	log.Printf(
		"[Scan %s] AI review selection reviewable=%d/%d deterministic_bypassed=%d deferred=%d",
		task.ID, selectedReviewFindings, totalReviewFindings,
		len(selectedFindings)-selectedReviewFindings, len(deferredFindings),
	)
	_, finishContext := startPreparationProgress(db, task, "evidence_context", "检索与证据上下文准备", -1)
	ragContext := buildAgentEvidenceContext(rootPath, agentSourceFiles, selectedFindings, runtime)
	finishContext()

	agentContext := baseAIAgentPromptContext(task)
	agentContext["llm_execution_mode"] = executionMode
	agentContext["scanner_batch_max_items"] = strconv.Itoa(runtime.ScannerBatchMax)
	agentContext["scanner_model"] = firstNonEmpty(runtime.ScannerModel, runtime.Model)
	agentContext["analyzer_model"] = firstNonEmpty(runtime.AnalyzerModel, runtime.Model)
	agentContext["confirmer_model"] = firstNonEmpty(runtime.ConfirmerModel, runtime.AnalyzerModel, runtime.Model)
	if logicContext != "" {
		agentContext["logic_context"] = logicContext
	}
	if ragContext != "" {
		agentContext["rag_context"] = ragContext
		log.Printf("[Scan %s] AI agent deterministic source context enabled", task.ID)
	}
	_, finishProfile := startPreparationProgress(db, task, "framework_profile", "框架与增量影响范围分析", -1)
	profile := detectFrameworkProfile(rootPath, files)
	if len(profile.Frameworks) > 0 || len(profile.Languages) > 0 {
		agentContext["framework_profile"] = frameworkProfileJSON(profile)
	}
	changeProfile := buildIncrementalChangeRiskProfile(rootPath, task, files)
	finishProfile()
	if changeContext := changeRiskProfileJSON(changeProfile); changeContext != "" {
		agentContext["change_risk_profile"] = changeContext
		log.Printf("[Scan %s] incremental change risk profile tags=%s changed=%d impact=%d", task.ID, strings.Join(changeProfile.Tags, ","), changeProfile.ChangedFiles, changeProfile.SelectedImpactFiles)
	}
	knowledgePacks := ai.SelectAuditKnowledgePacks(ai.AuditKnowledgeSelection{
		Languages:  profile.Languages,
		Frameworks: profile.Frameworks,
		Dimensions: parseScanSelection(task.Config).Dimensions,
		Files:      files,
		RiskTags:   changeProfile.Tags,
		Limit:      8,
	})
	if knowledgeContext := ai.RenderAuditKnowledgeContext(knowledgePacks); knowledgeContext != "" {
		agentContext["knowledge_context"] = knowledgeContext
		knowledgeIDs := make([]string, 0, len(knowledgePacks))
		for _, pack := range knowledgePacks {
			knowledgeIDs = append(knowledgeIDs, pack.ID+"@"+pack.Version)
		}
		agentContext["knowledge_pack_ids"] = strings.Join(knowledgeIDs, ", ")
		log.Printf("[Scan %s] approved knowledge packs=%s", task.ID, agentContext["knowledge_pack_ids"])
	}
	for key, value := range loadAgentPromptContext(db) {
		agentContext[key] = value
	}
	if customRules := buildAgentCustomRuleContext(loadLLMScanRules(db, scanProjectForRules(db, task), files)); customRules != "" {
		agentContext["custom_rules"] = customRules
	}
	if auditInfo := buildAuditInfoContext(db, task); auditInfo != "" {
		agentContext["audit_info"] = auditInfo
	}
	promptBudget := ai.PromptBudgetForRuntime(runtime)
	agentContext = ai.BudgetAgentContext(agentContext, promptBudget.MaxInput*35/100)
	// Rendered per finding/batch by category, so it is kept outside the
	// shared context budget; the Analyzer reserves room for it.
	if profileJSON := defenseProfileJSON(defenseProfile); profileJSON != "" {
		agentContext["defense_profile_json"] = profileJSON
	}
	agentContext["agent_source_scope_complete"] = strconv.FormatBool(sourceScopeComplete)
	sourceScopePercent := percentage(sourceFilesSelected, sourceFilesTotal)
	if chunkPercent := percentage(sourceChunksSelected, sourceChunksTotal); chunkPercent < sourceScopePercent {
		sourceScopePercent = chunkPercent
	}
	agentContext["agent_source_scope_percent"] = strconv.FormatFloat(sourceScopePercent, 'f', 2, 64)
	agentContext["agent_source_files_selected"] = strconv.Itoa(sourceFilesSelected)
	agentContext["agent_source_files_total"] = strconv.Itoa(sourceFilesTotal)
	agentContext["agent_source_chunks_selected"] = strconv.Itoa(sourceChunksSelected)
	agentContext["agent_source_chunks_total"] = strconv.Itoa(sourceChunksTotal)
	agentContext["agent_source_policy_excluded_count"] = strconv.Itoa(len(sourceCoverage.PolicyExcludedFiles))
	if raw, marshalErr := json.Marshal(sourceCoverage.PolicyExcludedFiles[:min(20, len(sourceCoverage.PolicyExcludedFiles))]); marshalErr == nil {
		agentContext["agent_source_policy_excluded_sample"] = string(raw)
	}
	if raw, marshalErr := json.Marshal(sourceCoverage.UncoveredFiles); marshalErr == nil {
		agentContext["agent_source_uncovered_files"] = string(raw)
	}
	if raw, marshalErr := json.Marshal(sourceCoverage.UncoveredReasons); marshalErr == nil {
		agentContext["agent_source_uncovered_reasons"] = string(raw)
	}
	if raw, marshalErr := json.Marshal(sourceCoverage.SkipReasonCounts); marshalErr == nil {
		agentContext["agent_source_skip_reason_counts"] = string(raw)
	}
	agentContext["agent_source_empty_files"] = strconv.Itoa(sourceCoverage.EmptyFiles)
	if len(sourceCoverage.UncoveredFiles) > 0 {
		displayedUncovered := sourceCoverage.UncoveredFiles[:min(len(sourceCoverage.UncoveredFiles), 20)]
		log.Printf("[Scan %s] AI auditable source coverage incomplete: files=%d/%d chunks=%d/%d uncovered=%v reasons=%v",
			task.ID, sourceFilesSelected, sourceFilesTotal, sourceChunksSelected, sourceChunksTotal,
			displayedUncovered, sourceCoverage.SkipReasonCounts)
		notice := fmt.Sprintf("AI 可审计源码覆盖不完整：文件=%d/%d，分片=%d/%d，未覆盖=%s，原因=%v。最终证据门禁只会将涉及这些路径的候选保留待复核。",
			sourceFilesSelected, sourceFilesTotal, sourceChunksSelected, sourceChunksTotal,
			strings.Join(displayedUncovered, ", "), sourceCoverage.SkipReasonCounts)
		if len(displayedUncovered) < len(sourceCoverage.UncoveredFiles) {
			notice += fmt.Sprintf("（另有 %d 个未展开路径）", len(sourceCoverage.UncoveredFiles)-len(displayedUncovered))
		}
		recordScanNotice(db, task, notice)
	}
	if len(entrySlices) > 0 {
		agentFiles = append(append([]string(nil), entrySlices...), agentFiles...)
	}
	if plan := buildScannerPerspectivePlan(task, agentFiles, securityModels, executionMode); plan != nil {
		agentContext[ai.ScannerPerspectivePlanContextKey] = scannerPerspectivePlanJSON(plan)
		recordAgentCheckpoint(db, task.ID, "perspective_plan", "Perspective Plan", "analysis", len(plan.Inputs), perspectivePlanSummary(plan))
	}
	if entryReport.Entries > 0 {
		recordAgentCheckpoint(db, task.ID, "entry_slices", "Entry Slices", "analysis", entryReport.Sliced, map[string]interface{}{"report": entryReport, "entry_ids": firstStrings(entryReport.EntryIDs, 200)})
		if entryReport.SkippedBudget > 0 || entryReport.Unresolved > 0 {
			recordScanNotice(db, task, fmt.Sprintf("入口切片：共 %d 个入口，已打包 %d 个；超出切片预算 %d 个、处理函数未解析 %d 个（这些入口仍通过文件分片审计）。", entryReport.Entries, entryReport.Sliced, entryReport.SkippedBudget, entryReport.Unresolved))
		}
	}
	trackedAdapter := ai.NewFatalLLMTrackingAdapter(adapter)
	stageAdapter := func(model string) *ai.FatalLLMTrackingAdapter {
		model = strings.TrimSpace(model)
		if model == "" || strings.EqualFold(model, runtime.Model) {
			return trackedAdapter
		}
		stageRuntime := runtime
		stageRuntime.Model = model
		return ai.NewFatalLLMTrackingAdapter(ai.NewAdapterWithRuntimeConfig(stageRuntime))
	}
	scannerRuntime := runtime
	scannerModel := strings.TrimSpace(runtime.ScannerModel)
	scannerBase := adapter
	scannerUsesDefaultAdapter := true
	if scannerModel != "" && !strings.EqualFold(scannerModel, runtime.Model) {
		scannerRuntime.Model = scannerModel
		scannerBase = ai.NewAdapterWithRuntimeConfig(scannerRuntime)
		scannerUsesDefaultAdapter = false
	}
	responseReuseEnabled := scannerResponseReuseEnabled(executionMode)
	var trackedScanner *ai.FatalLLMTrackingAdapter
	if responseReuseEnabled {
		scannerBase = ai.WithDeterministicResponseCache(scannerBase, scannerRuntime, "scanner-discovery-v5-url-protocol-evidence")
		trackedScanner = ai.NewFatalLLMTrackingAdapter(scannerBase)
	} else if scannerUsesDefaultAdapter {
		trackedScanner = trackedAdapter
	} else {
		trackedScanner = ai.NewFatalLLMTrackingAdapter(scannerBase)
	}
	trackedAnalyzer := stageAdapter(runtime.AnalyzerModel)
	trackedConfirmer := stageAdapter(firstNonEmpty(runtime.ConfirmerModel, runtime.AnalyzerModel))
	if resumeAgent != "" {
		if chainIndex != nil {
			for _, job := range chainIndex.jobs {
				if _, complete := chainCompleted[job.ID]; !complete {
					resumeAgent = string(ai.AgentScanner)
					break
				}
			}
		}
		agentContext["resume_agent"] = resumeAgent
	}
	scannerCompletedInputs, scannerResumeFindings := restoreScannerBatchCheckpoints(db, task.ID)

	_, finishPlan := startPreparationProgress(db, task, "model_plan", "模型批次与证据输入编排", -1)
	evidenceResolver := newRepositoryEvidenceResolver(rootPath, files, semanticIndex)
	prefetcher := newEvidencePrefetcher(rootPath, files, evidenceResolver, defenseProfile).withCalleeSummaries(securityModels)
	input := ai.AgentInput{
		// The physical workspace contains the task UUID. It is not usable by the
		// remote model and made otherwise identical paired scans receive
		// different prompts (and therefore different seeded generations).
		ProjectPath:            ".",
		WorkspacePath:          rootPath,
		FilePaths:              relativeAgentFilePaths(rootPath, files),
		Files:                  agentFiles,
		Context:                agentContext,
		Findings:               modelFindingsToAgentInputs(selectedFindings),
		ScannerCompletedInputs: scannerCompletedInputs,
		ScannerResumeFindings:  scannerResumeFindings,
		WorkerLimit:            runtime.PerTaskBurst,
		// Index-owned evidence first (it rebuilds RepositoryEvidence), then the
		// deterministic prefetch merges predictable references on top.
		PrepareFindingEvidence: composeFindingEvidencePreparers(semanticIndex.prepareFindingsObserved(db, task), prefetcher.prefetch),
		ResolveFindingEvidence: evidenceResolver.resolve,
		EvidenceRecoveryBudget: ai.NewCandidateEvidenceRecoveryBudget(6),
		EvidenceRecoveryProgress: func(event ai.EvidenceRecoveryEvent) {
			recordAgentCheckpoint(db, task.ID, "verification", "Evidence Recovery", "evidence_recovery", len(event.Trace.Steps), map[string]interface{}{"finding_id": event.CandidateID, "file_path": event.FilePath, "trace": event.Trace})
		},
	}
	if chainIndex != nil {
		input.BusinessChainJobs = chainIndex.jobs
		input.PrepareBusinessChain = chainIndex.prepare
		input.CompletedBusinessChains = chainCompleted
		input.BusinessChainProgress = func(progress ai.BusinessChainProgress) { recordBusinessChainProgress(db, task, progress) }
		if len(chainIndex.jobs) > 0 {
			recordBusinessChainProgress(db, task, ai.BusinessChainProgress{Planned: len(chainIndex.jobs), Result: ai.BusinessChainResult{Status: "planned"}})
		}
	}
	originalScannerContextTokens, scopedScannerContextTokens := ai.ScannerPromptContextTokenCounts(trackedScanner, input)
	plannedScannerBatches := ai.ScannerPlannedBatchCount(trackedScanner, input, runtime.ScannerBatchMax)
	agentTimeoutSecondsValue := agentTimeoutSeconds(runtime.Timeout, plannedScannerBatches+len(input.BusinessChainJobs)*3, selectedReviewFindings, input.WorkerLimit)
	agentTimeout := time.Duration(agentTimeoutSecondsValue) * time.Second
	log.Printf("[Scan %s] AI agent execution plan source_inputs=%d scanner_batches=%d review_findings=%d worker_limit=%d request_timeout_seconds=%d aggregate_timeout_seconds=%d scanner_context_tokens_before=%d scanner_context_tokens_after=%d scanner_context_tokens_saved=%d scanner_response_reuse_enabled=%t execution_mode=%s",
		task.ID, len(agentFiles), plannedScannerBatches, selectedReviewFindings, input.WorkerLimit, runtime.Timeout, agentTimeoutSecondsValue,
		originalScannerContextTokens, scopedScannerContextTokens, max(0, originalScannerContextTokens-scopedScannerContextTokens), responseReuseEnabled, executionMode)
	ctx, cancel := context.WithTimeout(baseCtx, agentTimeout)
	defer cancel()
	ctx = ai.WithLLMTaskID(ctx, task.ID)
	ctx, responseReuseObserver := ai.ObserveDeterministicResponseReuse(ctx)
	orchestrator := ai.NewOrchestratorWithStageAdapters(trackedAdapter, trackedScanner, trackedAnalyzer, trackedConfirmer, agentTimeout)
	// High-impact review. The second model is deliberately not wrapped in the
	// fatal-error tracker: its unavailability withholds nothing and must never
	// abort the scan.
	highImpact := ai.HighImpactReviewConfig{Adversarial: runtime.AdversarialReview}
	if secondRuntime, ok := ai.SecondOpinionRuntimeConfig(runtime); ok {
		highImpact.SecondOpinion = ai.NewAdapterWithRuntimeConfig(secondRuntime)
		agentContext["second_opinion_model"] = secondRuntime.Provider + "/" + secondRuntime.Model
	}
	orchestrator.ConfigureHighImpactReview(highImpact)
	recordAgentCheckpoint(db, task.ID, "high_impact_review", "High-Impact Review", "verification", 0, map[string]interface{}{
		"policy": ai.HighImpactReviewPolicy, "adversarial": highImpact.Adversarial, "second_opinion": agentContext["second_opinion_model"],
	})
	var agentProgressMu sync.Mutex
	input.Progress = func(progress ai.AgentProgress) {
		agentProgressMu.Lock()
		recordAgentWorkProgress(db, task, progress)
		agentProgressMu.Unlock()
	}

	finishPlan()
	agentOutputs, err := orchestrator.Run(ctx, input, func(event ai.Event) {
		eventMessage := compactAIEventMessage(event)
		if event.Partial {
			recordScanWarning(db, task, partialAIStageWarning(event, eventMessage))
		}
		log.Printf("[Scan %s] AI agent event type=%s agent=%s findings=%d message=%s",
			task.ID, event.Type, event.Agent, event.Findings, trimCommandOutput(eventMessage))
		recordAgentEvent(db, task.ID, event.Type, firstNonEmpty(event.Agent, "analysis"), firstNonEmpty(event.Agent, "Analysis Agent"),
			"analysis", "", agentEventStatus(event.Type), eventMessage, mergeAgentEventMetadata(event.Metadata, map[string]interface{}{"findings": event.Findings}))
		if shouldRecordAgentResumeCheckpoint(event) {
			snapshot := compactAgentCheckpointSnapshot(event.Snapshot)
			recordAgentCheckpoint(db, task.ID, firstNonEmpty(event.Agent, "orchestrator"), firstNonEmpty(event.Agent, "Agent Orchestrator"), "analysis", event.Iter, map[string]interface{}{"event_type": event.Type, "message": eventMessage, "findings": event.Findings, "agent_iteration": event.Iter, "next_agent": event.NextAgent, "snapshot": snapshot})
		}
	})
	recordAgentCheckpoint(db, task.ID, "evidence_prefetch", "Deterministic Evidence Prefetch", "verification", prefetcher.Stats()["findings_enriched"], map[string]interface{}{"version": evidencePrefetchVersion, "stats": prefetcher.Stats()})
	if err == nil {
		recordEntryCoverage(db, task, entryReport)
		if continuation := scheduleCoverageContinuation(db, task, sourceCoverage.UncoveredFiles, sourceCoverage.UncoveredReasons); continuation.Files > 0 {
			recordAgentCheckpoint(db, task.ID, "coverage_continuation", "Coverage Continuation", "analysis", continuation.Files, map[string]interface{}{"decision": continuation})
		}
	}
	responseReuse := responseReuseObserver.Snapshot()
	log.Printf("[Scan %s] Scanner exact-response reuse enabled=%t cache_hits=%d coalesced_waiters=%d truncated_reuses=%d",
		task.ID, responseReuseEnabled, responseReuse.CacheHits, responseReuse.CoalescedWaiters, responseReuse.TruncatedReuses)
	recordAgentCheckpoint(db, task.ID, "scanner_response_reuse", "Scanner Exact Response Reuse", "analysis", int(responseReuse.CacheHits+responseReuse.CoalescedWaiters), map[string]interface{}{
		"enabled": responseReuseEnabled, "execution_mode": executionMode,
		"cache_hits": responseReuse.CacheHits, "coalesced_waiters": responseReuse.CoalescedWaiters,
		"truncated_reuses": responseReuse.TruncatedReuses,
	})
	var fatalErr error
	seenTrackers := map[*ai.FatalLLMTrackingAdapter]bool{}
	for _, tracker := range []*ai.FatalLLMTrackingAdapter{trackedAdapter, trackedScanner, trackedAnalyzer, trackedConfirmer} {
		if tracker == nil || seenTrackers[tracker] {
			continue
		}
		seenTrackers[tracker] = true
		if fatalErr = tracker.FatalError(); fatalErr != nil {
			break
		}
	}
	if fatalErr != nil {
		log.Printf("[Scan %s] AI agent provider authentication/authorization failed: %v", task.ID, fatalErr)
		return nil, fmt.Errorf("LLM provider request denied：请结合原始状态码检查凭据、账号额度、网关策略及上游响应后重新扫描：%w", fatalErr)
	}
	if err != nil {
		log.Printf("[Scan %s] AI agent scan failed: %v", task.ID, err)
		return nil, err
	}

	mergedByKey := make(map[string]models.Finding, len(agentOutputs)+len(deferredFindings))
	order := make([]string, 0, len(agentOutputs)+len(deferredFindings))
	for _, output := range agentOutputs {
		finding, ok := agentInputToModelFinding(task, rootPath, output)
		if !ok {
			continue
		}

		key := agentModelFindingKey(finding)
		if existing, exists := mergedByKey[key]; exists {
			mergedByKey[key] = mergeFinding(existing, finding)
			continue
		}
		mergedByKey[key] = finding
		order = append(order, key)
	}
	for _, finding := range deferredFindings {
		key := agentModelFindingKey(finding)
		if _, exists := mergedByKey[key]; exists {
			continue
		}
		order = append(order, key)
		mergedByKey[key] = finding
	}

	findings := make([]models.Finding, 0, len(order))
	for _, key := range order {
		findings = append(findings, mergedByKey[key])
	}

	log.Printf("[Scan %s] AI agent scan completed: %d findings", task.ID, len(findings))
	return findings, nil
}

func scannerResponseReuseEnabled(executionMode string) bool {
	return !strings.EqualFold(strings.TrimSpace(executionMode), "stability")
}

func recordAgentWorkProgress(db *gorm.DB, task *models.ScanTask, progress ai.AgentProgress) {
	if db == nil || task == nil || strings.TrimSpace(string(progress.Agent)) == "" || strings.TrimSpace(progress.Status) == "" {
		return
	}
	processed := progress.CompletedInputs + progress.FailedInputs
	provider := ai.CurrentLLMTaskConcurrency(task.ID)
	progress.ProviderActive = provider.Active
	progress.ProviderQueued = provider.Queued
	progress.ProviderLimit = provider.Limit
	progressPercent := 0.0
	if progress.PlannedInputs > 0 {
		progressPercent = math.Min(100, float64(processed)*100/float64(progress.PlannedInputs))
	}
	metadata := map[string]interface{}{
		"unit_id": progress.UnitID, "input_fingerprints": progress.InputFingerprints,
		"unit_index": progress.UnitIndex, "unit_total": progress.UnitTotal,
		"input_count": len(progress.InputFingerprints), "finding_count": len(progress.Findings),
		"planned_inputs": progress.PlannedInputs, "completed_inputs": progress.CompletedInputs,
		"failed_inputs": progress.FailedInputs, "processed_inputs": processed,
		"active_units": progress.ActiveUnits, "findings_total": progress.FindingsTotal,
		"provider_active": progress.ProviderActive, "provider_queued": progress.ProviderQueued,
		"provider_limit":   progress.ProviderLimit,
		"progress_percent": progressPercent, "total_dynamic": progress.TotalDynamic,
		"stalled_seconds": progress.StalledSeconds,
	}
	log.Printf("[Scan %s] AI work progress agent=%s status=%s unit=%s processed=%d/%d failed=%d active=%d provider_active=%d provider_queued=%d provider_limit=%d stalled_seconds=%d message=%s",
		task.ID, progress.Agent, progress.Status, progress.UnitID, processed, progress.PlannedInputs, progress.FailedInputs,
		progress.ActiveUnits, progress.ProviderActive, progress.ProviderQueued, progress.ProviderLimit, progress.StalledSeconds, trimCommandOutput(progress.Message))
	if progress.Agent == ai.AgentScanner && progress.Status == "completed" {
		state := map[string]interface{}{
			"unit_id": progress.UnitID, "completed_inputs": progress.InputFingerprints,
			"findings": progress.Findings, "completed_at": time.Now().UTC(),
		}
		recordAgentCheckpoint(db, task.ID, "scanner", "Scan Agent", "scanner_batch", len(progress.InputFingerprints), state)
	}
	eventType := string(progress.Agent) + "_progress"
	agentName := string(progress.Agent) + " Agent"
	toolName := "llm_" + string(progress.Agent)
	switch progress.Agent {
	case ai.AgentScanner:
		eventType, agentName, toolName = "scanner_batch", "Scan Agent", "llm_source_batch"
	case ai.AgentAnalyzer:
		agentName, toolName = "Analyzer Agent", "llm_candidate_analysis"
	case ai.AgentConfirmer:
		agentName, toolName = "Confirmer Agent", "llm_independent_confirmation"
	}
	recordAgentEvent(
		db, task.ID, eventType, string(progress.Agent), agentName, "analysis", toolName,
		progress.Status, agentWorkProgressMessage(progress), metadata,
	)
}

func agentWorkProgressMessage(progress ai.AgentProgress) string {
	if progress.Status == "stalled" {
		return fmt.Sprintf("LLM %s 阶段已 %s 无新的完成或失败结果；当前模型执行中 %d，排队 %d。%s",
			progress.Agent, (time.Duration(progress.StalledSeconds) * time.Second).Round(time.Second), progress.ProviderActive, progress.ProviderQueued, progress.Message)
	}
	processed := progress.CompletedInputs + progress.FailedInputs
	total := strconv.Itoa(progress.PlannedInputs)
	if progress.TotalDynamic {
		total = "动态规划中"
	}
	unit := ""
	if progress.UnitIndex > 0 {
		unit = fmt.Sprintf("，当前工作单元 %d", progress.UnitIndex)
		if progress.UnitTotal > 0 {
			unit += fmt.Sprintf("/%d", progress.UnitTotal)
		}
	}
	failures := ""
	if progress.FailedInputs > 0 {
		failures = fmt.Sprintf("，失败 %d", progress.FailedInputs)
	}
	active := fmt.Sprintf("，活跃工作线程 %d，模型执行中 %d，排队 %d", progress.ActiveUnits, progress.ProviderActive, progress.ProviderQueued)
	switch progress.Agent {
	case ai.AgentScanner:
		return fmt.Sprintf("LLM 源码扫描：已处理 %d/%s 个源码分片%s%s%s，累计候选 %d", processed, total, failures, active, unit, progress.FindingsTotal)
	case ai.AgentAnalyzer:
		return fmt.Sprintf("LLM 候选分析：已分析 %d/%s 个候选%s%s%s，已形成判定 %d", processed, total, failures, active, unit, progress.FindingsTotal)
	case ai.AgentConfirmer:
		return fmt.Sprintf("LLM 独立复核：已复核 %d/%s 个候选%s%s%s", processed, total, failures, active, unit)
	default:
		return firstNonEmpty(strings.TrimSpace(progress.Message), string(progress.Agent)+" progress "+progress.Status)
	}
}

func restoreScannerBatchCheckpoints(db *gorm.DB, taskID string) (map[string]bool, []ai.FindingInput) {
	completed := make(map[string]bool)
	if db == nil || strings.TrimSpace(taskID) == "" {
		return completed, nil
	}
	var checkpoints []models.AgentCheckpoint
	if db.Where("task_id = ? AND phase = ?", taskID, "scanner_batch").Order("created_at ASC, id ASC").Find(&checkpoints).Error != nil {
		return completed, nil
	}
	findings := make([]ai.FindingInput, 0)
	seenFindings := make(map[string]bool)
	for _, checkpoint := range checkpoints {
		var state struct {
			CompletedInputs []string          `json:"completed_inputs"`
			Findings        []ai.FindingInput `json:"findings"`
		}
		if json.Unmarshal([]byte(checkpoint.StateJSON), &state) != nil {
			continue
		}
		for _, fingerprint := range state.CompletedInputs {
			if fingerprint = strings.TrimSpace(fingerprint); fingerprint != "" {
				completed[fingerprint] = true
			}
		}
		for _, finding := range state.Findings {
			key := strings.ToLower(strings.Join([]string{
				cleanAgentFilePath(finding.FilePath), fmt.Sprintf("%d", finding.LineNumber),
				finding.Title, finding.Category, finding.CWE,
			}, "|"))
			if seenFindings[key] {
				continue
			}
			seenFindings[key] = true
			findings = append(findings, finding)
		}
	}
	return completed, findings
}

func mergeAgentEventMetadata(primary, extra map[string]interface{}) map[string]interface{} {
	result := make(map[string]interface{}, len(primary)+len(extra))
	for key, value := range primary {
		result[key] = value
	}
	for key, value := range extra {
		result[key] = value
	}
	return result
}

// baseAIAgentPromptContext contains only source- and configuration-stable
// values. A scan task ID is operational metadata, not audit evidence; exposing
// it to the model makes otherwise identical scans produce different prompts
// and bypass the deterministic response cache.
func baseAIAgentPromptContext(task *models.ScanTask) map[string]string {
	contextValues := map[string]string{
		"mode": "scan",
	}
	if task == nil {
		return contextValues
	}
	contextValues["autonomous"] = fmt.Sprintf("%t", task.ScanType == "agent")
	contextValues["dimensions"] = scanDimensionsContext(task.Config)
	contextValues["output_language"] = scanOutputLanguage(task)
	contextValues["llm_execution_mode"] = scanLLMExecutionMode(task)
	return contextValues
}

func agentStageChineseName(agent string) string {
	switch strings.ToLower(strings.TrimSpace(agent)) {
	case "recon":
		return "侦察阶段"
	case "scanner":
		return "扫描阶段"
	case "analyzer":
		return "分析阶段"
	case "confirmer":
		return "确认阶段"
	case "reporter":
		return "报告阶段"
	default:
		return "Agent 阶段"
	}
}

func restoreAgentCheckpoint(db *gorm.DB, taskID string) (string, []models.Finding) {
	if db == nil || strings.TrimSpace(taskID) == "" {
		return "", nil
	}
	var checkpoint models.AgentCheckpoint
	if db.Where("task_id = ? AND phase = ?", taskID, "analysis").Order("created_at DESC").First(&checkpoint).Error != nil {
		return "", nil
	}
	var state struct {
		NextAgent string            `json:"next_agent"`
		Snapshot  []ai.FindingInput `json:"snapshot"`
	}
	if json.Unmarshal([]byte(checkpoint.StateJSON), &state) != nil || state.NextAgent == "" || len(state.Snapshot) == 0 {
		return "", nil
	}
	var task models.ScanTask
	if db.Select("id", "project_id").First(&task, "id = ?", taskID).Error != nil {
		return "", nil
	}
	result := make([]models.Finding, 0, len(state.Snapshot))
	for _, item := range state.Snapshot {
		evidenceJSON := restoredToolEvidenceJSONWithType(item.Scanner, item.ToolFindingType, item.ToolRuleID, item.Title, item.Description, item.Suggestion)
		evidenceJSON = withEvidenceScanners(evidenceJSON, item.EvidenceScanners)
		result = append(result, models.Finding{
			ScanTaskID: task.ID, ProjectID: task.ProjectID,
			FilePath: item.FilePath, LineNumber: item.LineNumber, EndLine: item.EndLine,
			Severity: item.Severity, Dimension: item.Dimension, Category: item.Category,
			VulnerabilityType: item.VulnerabilityType, Title: item.Title, Scanner: item.Scanner,
			Description: item.Description, DataFlow: item.DataFlow, Source: item.Source, Sink: item.Sink,
			SourceVariable: item.SourceVariable, FunctionName: item.FunctionName, ClassName: item.ClassName,
			CodeSnippet: item.CodeSnippet, CodeContext: item.CodeContext, FunctionCode: item.FunctionCode,
			Suggestion: item.Suggestion, FixCode: item.FixCode, FixDescription: item.FixDescription,
			POC: item.POC, POCCode: item.POCCode, POCDescription: item.POCDescription, POCSteps: marshalFindingList(item.POCSteps),
			CWE: item.CWE, CVE: item.CVE, Confidence: item.Confidence, Status: item.Status,
			EvidenceJSON:       evidenceJSON,
			VerificationStatus: item.VerificationStatus, VerificationReason: item.VerificationReason,
			VerificationMethod: item.VerificationMethod, AIExplanation: item.AIExplanation,
			References: marshalFindingList(item.References), CVSSScore: item.CVSSScore, CVSSVector: item.CVSSVector,
			Tags: marshalFindingList(item.Tags), ChainNodes: agentChainNodesJSON(item.ChainNodes),
		})
	}
	return state.NextAgent, result
}
func compactAIEventMessage(event ai.Event) string {
	if event.Type == "agent_complete" && event.Agent == "recon" && event.Metadata["planning_mode"] == "deterministic_full_inventory" {
		return fmt.Sprintf("侦察规划已完成：本地遍历 %v 个文件路径；大项目不等待模型逐批解释路径，继续全量源码扫描与候选验证。本阶段未执行模型源码审计。", event.Metadata["locally_planned_paths"])
	}
	if event.Type == "agent_complete" && event.Agent == "recon" && event.Metadata["fallback"] == true {
		return fmt.Sprintf("AI 侦察阶段降级完成：模型已覆盖路径=%v，备用计划覆盖路径=%v；模型侦察未完整成功，已使用确定性备用计划继续扫描。", event.Metadata["model_reviewed_paths"], event.Metadata["fallback_reviewed_paths"])
	}
	message := strings.TrimSpace(event.Message)
	agent := firstNonEmpty(event.Agent, "analysis")
	stage := agentStageChineseName(agent)
	if message == "" {
		return fmt.Sprintf("AI %s事件=%s，发现数=%d", stage, event.Type, event.Findings)
	}
	lower := strings.ToLower(message)
	looksStructured := strings.HasPrefix(lower, "```json") || strings.HasPrefix(lower, "{") || strings.HasPrefix(lower, "[")
	if event.Type == "agent_complete" && looksStructured {
		return fmt.Sprintf("AI %s已完成，发现数=%d；结构化摘要已从任务日志中省略。", stage, event.Findings)
	}
	runes := []rune(message)
	if len(runes) > 1200 {
		return fmt.Sprintf("%s\n\n[日志已截断：省略 %d 个字符]", string(runes[:1200]), len(runes)-1200)
	}
	return message
}

func partialAIStageWarning(event ai.Event, eventMessage string) string {
	message := fmt.Sprintf(
		"AI %s仅部分完成（%d 个审计单元的结论或证据尚未闭合）；请在重新执行未完成阶段后再比较扫描结果。",
		agentStageChineseName(event.Agent), max(1, event.Failed),
	)
	var reasons []string
	switch values := event.Metadata["partial_reasons"].(type) {
	case []string:
		reasons = values
	case []interface{}:
		for _, value := range values {
			if reason, ok := value.(string); ok && strings.TrimSpace(reason) != "" {
				reasons = append(reasons, reason)
			}
		}
	}
	if len(reasons) > 0 {
		eventMessage = strings.Join(reasons[:min(3, len(reasons))], "; ")
	}
	detail := strings.Join(strings.Fields(strings.TrimSpace(eventMessage)), " ")
	if detail == "" {
		return message
	}
	return message + " 具体原因：" + truncateUTF8Text(detail, 500, "...")
}

func shouldRecordAgentResumeCheckpoint(event ai.Event) bool {
	next := strings.TrimSpace(string(event.NextAgent))
	return next != "" && !strings.EqualFold(next, "done") && len(event.Snapshot) > 0
}

func compactAgentCheckpointSnapshot(snapshot []ai.FindingInput) []ai.FindingInput {
	if len(snapshot) == 0 {
		return nil
	}
	// Keep every candidate so resume semantics are lossless at the finding
	// level, while bounding the complete snapshot to roughly 120k estimated
	// tokens. Per-item compaction preserves immutable identity/location/status
	// fields and removes redundant full-file/remediation copies first.
	const (
		maxSnapshotTokens = 120000
		maxFindingTokens  = 1800
		minFindingTokens  = 256
	)
	perFinding := maxFindingTokens
	if budget := maxSnapshotTokens / len(snapshot); budget < perFinding {
		perFinding = max(minFindingTokens, budget)
	}
	result := make([]ai.FindingInput, len(snapshot))
	for i := range snapshot {
		result[i] = ai.CompactFindingForBudget(snapshot[i], perFinding)
	}
	return result
}

func enrichExistingFindingFromAgent(db *gorm.DB, id string, input ai.FindingInput, modelFinding models.Finding) {
	updates := map[string]interface{}{}
	if value := strings.TrimSpace(input.Description); value != "" {
		updates["description"] = value
	}
	if value := strings.TrimSpace(input.VulnerabilityType); value != "" {
		updates["vulnerability_type"] = value
	}
	if value := strings.TrimSpace(input.DataFlow); value != "" {
		updates["data_flow"] = value
	}
	if value := strings.TrimSpace(input.Source); value != "" {
		updates["source"] = value
	}
	if value := strings.TrimSpace(input.Sink); value != "" {
		updates["sink"] = value
	}
	if value := strings.TrimSpace(input.SourceVariable); value != "" {
		updates["source_variable"] = value
	}
	if value := strings.TrimSpace(input.FunctionName); value != "" {
		updates["function_name"] = value
	}
	if value := strings.TrimSpace(input.ClassName); value != "" {
		updates["class_name"] = value
	}
	if value := strings.TrimSpace(input.Suggestion); value != "" {
		updates["suggestion"] = value
	}
	if value := strings.TrimSpace(input.FixCode); value != "" {
		updates["fix_code"] = value
	}
	if value := strings.TrimSpace(input.POC); value != "" {
		updates["poc"] = value
	}
	if value := strings.TrimSpace(input.POCCode); value != "" {
		updates["poc_code"] = value
	}
	if value := strings.TrimSpace(input.POCDescription); value != "" {
		updates["poc_description"] = value
	}
	if len(input.POCSteps) > 0 {
		updates["poc_steps"] = marshalFindingList(input.POCSteps)
	}
	if value := strings.TrimSpace(input.FunctionCode); value != "" {
		updates["function_code"] = value
	} else if strings.TrimSpace(modelFinding.FunctionCode) != "" {
		updates["function_code"] = modelFinding.FunctionCode
	}
	if value := strings.TrimSpace(input.CodeContext); value != "" {
		updates["code_context"] = value
	}
	if value := strings.TrimSpace(input.FixDescription); value != "" {
		updates["fix_description"] = value
	}
	if modelFinding.Confidence > 0 {
		updates["confidence"] = modelFinding.Confidence
	}
	if status := normalizeAgentFindingStatus(modelFinding.Status); status != "" {
		updates["status"] = status
	}
	if status := normalizeAgentVerificationStatus(input.VerificationStatus); status != "" {
		updates["verification_status"] = status
		if derived := statusFromAgentVerification(modelFinding.Status, status); derived != "" {
			updates["status"] = derived
		}
	}
	if value := strings.TrimSpace(input.VerificationReason); value != "" {
		updates["verification_reason"] = value
	}
	if value := strings.TrimSpace(input.VerificationMethod); value != "" {
		updates["verification_method"] = value
	}
	if value := strings.TrimSpace(input.AIExplanation); value != "" {
		updates["ai_explanation"] = value
	}
	if len(input.ChainNodes) > 0 {
		chainNodes := agentChainNodesJSON(input.ChainNodes)
		updates["chain_nodes"] = chainNodes
		updates["data_flow_path"] = chainNodes
	}
	if len(input.References) > 0 {
		updates["references"] = marshalFindingList(input.References)
	}
	if len(input.Tags) > 0 {
		updates["tags"] = marshalFindingList(input.Tags)
	}
	if input.CVSSScore > 0 {
		updates["cvss_score"] = input.CVSSScore
	}
	if value := strings.TrimSpace(input.CVSSVector); value != "" {
		updates["cvss_vector"] = value
	}
	if len(updates) == 0 {
		return
	}
	if err := db.Model(&models.Finding{}).Where("id = ?", id).Updates(updates).Error; err != nil {
		log.Printf("AI enrichment update failed for finding %s: %v", id, err)
	}
}

func loadAgentPromptContext(db *gorm.DB) map[string]string {
	context := make(map[string]string)
	if db == nil {
		return context
	}

	var templates []models.PromptTemplate
	if err := db.Where("is_active = ? AND is_default = ?", true, true).
		Order("updated_at DESC, id ASC").
		Find(&templates).Error; err != nil {
		return context
	}

	for _, template := range templates {
		key := agentPromptContextKey(template.Category)
		if key == "" || strings.TrimSpace(template.Content) == "" {
			continue
		}
		if _, exists := context[key]; !exists {
			context[key] = template.Content
		}
	}
	return context
}

func scanProjectForRules(db *gorm.DB, task *models.ScanTask) *models.Project {
	if task == nil {
		return nil
	}
	if task.Project != nil {
		return task.Project
	}
	if db == nil || strings.TrimSpace(task.ProjectID) == "" {
		return nil
	}
	var project models.Project
	if err := db.First(&project, "id = ?", task.ProjectID).Error; err != nil {
		return nil
	}
	return &project
}

func buildAgentCustomRuleContext(rules []models.AuditRule) string {
	if len(rules) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("Apply these project custom LLM/hybrid audit rules in addition to the built-in checks. Return findings that match them with the most specific category, CWE and severity.\n")
	limit := len(rules)
	if limit > 30 {
		limit = 30
	}
	for i := 0; i < limit; i++ {
		rule := rules[i]
		fmt.Fprintf(&b, "- %s [%s/%s]", firstNonEmpty(rule.Name, rule.ID), firstNonEmpty(rule.RuleType, "llm"), firstNonEmpty(rule.Severity, "medium"))
		if strings.TrimSpace(rule.Category) != "" {
			fmt.Fprintf(&b, " category=%s", strings.TrimSpace(rule.Category))
		}
		if strings.TrimSpace(rule.CWE) != "" {
			fmt.Fprintf(&b, " cwe=%s", strings.TrimSpace(rule.CWE))
		}
		b.WriteString("\n")
		if strings.TrimSpace(rule.Description) != "" {
			fmt.Fprintf(&b, "  description: %s\n", strings.TrimSpace(rule.Description))
		}
		if strings.TrimSpace(rule.Pattern) != "" {
			fmt.Fprintf(&b, "  detection guidance: %s\n", strings.TrimSpace(rule.Pattern))
		}
	}
	return strings.TrimSpace(b.String())
}

func agentPromptContextKey(category string) string {
	switch strings.ToLower(strings.TrimSpace(category)) {
	case "recon", "agent_recon", "recon_agent":
		return "prompt.recon"
	case "scanner", "scan", "agent_scanner", "scanner_agent":
		return "prompt.scanner"
	case "analyzer", "analysis", "agent_analyzer", "analyzer_agent":
		return "prompt.analyzer"
	case "reporter", "report", "agent_reporter", "reporter_agent":
		return "prompt.reporter"
	default:
		return ""
	}
}

func agentTimeoutSeconds(requestTimeout, scannerBatches, reviewFindings, workerLimit int) int {
	if requestTimeout <= 0 {
		requestTimeout = 150
	}
	scannerBatches = max(0, scannerBatches)
	reviewFindings = max(0, reviewFindings)
	workerLimit = max(1, workerLimit)
	analyzerWorkers := max(1, workerLimit/4)
	scannerWorkers := max(1, workerLimit-analyzerWorkers)
	scannerWaves := (scannerBatches + scannerWorkers - 1) / scannerWorkers
	// Use one finding per Analyzer wave as the conservative bound. The real
	// Analyzer may batch several compact findings, so this protects coverage
	// without assuming a fixed cardinality that differs by model context size.
	analyzerWaves := (reviewFindings + analyzerWorkers - 1) / analyzerWorkers
	pipelineWaves := max(scannerWaves, analyzerWaves)
	// Independent confirmation is capped at forty findings by the Agent and can
	// use all task workers after source scanning has completed.
	confirmationInputs := min(40, reviewFindings)
	confirmationWaves := (confirmationInputs + workerLimit - 1) / workerLimit
	// Ten waves cover recon/report/repair overhead. A two-times multiplier keeps
	// bounded transient retries and adaptive split retries inside the aggregate
	// deadline while each individual provider call retains its own hard timeout.
	requestWaves := pipelineWaves + confirmationWaves + 10
	seconds := requestTimeout * requestWaves * 2
	if seconds < 30*60 {
		return 30 * 60
	}
	return seconds
}

type rankedAIAgentFinding struct {
	index int
	score int
	key   string
}

func selectAIAgentFindings(findings []models.Finding, limit int) ([]models.Finding, []models.Finding) {
	// Semgrep, Bandit and gosec are heuristic/static-analysis producers whose
	// findings require LLM reachability and defense validation before they can
	// be trusted. They are mandatory review inputs and therefore do not consume
	// the ordinary candidate budget; otherwise a large dependency scan can push
	// them out of the top-N selection and leave false positives unverified.
	//
	// Deterministic dependency advisories and Trivy configuration findings do
	// not use a source-to-sink LLM review at all. The analyzer preserves them and
	// validates their package/configuration evidence separately, so counting
	// them against this budget used to produce misleading 304/322 coverage
	// notices and could defer actual source-code candidates.
	required := make([]rankedAIAgentFinding, 0)
	bypassed := make([]rankedAIAgentFinding, 0)
	ranked := make([]rankedAIAgentFinding, 0, len(findings))
	for i := range findings {
		item := rankedAIAgentFinding{
			index: i,
			score: aiAgentFindingPriority(findings[i]),
			key:   aiAgentFindingStableKey(findings[i]),
		}
		if requiresLLMVerification(findings[i]) {
			required = append(required, item)
			continue
		}
		if bypassesLLMChainVerification(findings[i]) {
			bypassed = append(bypassed, item)
			continue
		}
		ranked = append(ranked, item)
	}
	sortRankedAIAgentFindings(required)
	sortRankedAIAgentFindings(bypassed)
	sortRankedAIAgentFindings(ranked)

	ordinaryLimit := len(ranked)
	if limit > 0 {
		ordinaryLimit = min(limit, len(ranked))
	}
	selected := make([]models.Finding, 0, len(required)+ordinaryLimit+len(bypassed))
	selectedIndexes := make(map[int]bool, len(required)+ordinaryLimit+len(bypassed))
	appendSelected := func(items []rankedAIAgentFinding) {
		for _, item := range items {
			selected = append(selected, findings[item.index])
			selectedIndexes[item.index] = true
		}
	}
	// Put real LLM inputs first so source-file prioritization is based on the
	// findings that the model will inspect. Bypassed evidence is appended only
	// for lossless pass-through by the analyzer.
	appendSelected(required)
	appendSelected(ranked[:ordinaryLimit])
	appendSelected(bypassed)

	deferred := make([]models.Finding, 0, len(findings)-len(selectedIndexes))
	for _, item := range ranked[ordinaryLimit:] {
		finding := findings[item.index]
		verification := strings.ToLower(strings.TrimSpace(finding.VerificationStatus))
		if verification != "confirmed" && verification != "rejected" {
			finding.VerificationStatus = "needs_review"
			finding.Status = "open"
			finding.MissingEvidence = marshalFindingList(appendUniqueFindingString(parseFindingStringList(finding.MissingEvidence), "analyzer_budget_deferred"))
			if strings.TrimSpace(finding.VerificationReason) == "" {
				finding.VerificationReason = "达到单次扫描的 AI 深度复核预算上限；候选未经过模型验证，需安排后续自动验证批次，不应直接进入人工漏洞复核。"
			}
		}
		deferred = append(deferred, finding)
	}
	return selected, deferred
}

func sortRankedAIAgentFindings(findings []rankedAIAgentFinding) {
	sort.Slice(findings, func(i, j int) bool {
		if findings[i].score != findings[j].score {
			return findings[i].score > findings[j].score
		}
		if findings[i].key != findings[j].key {
			return findings[i].key < findings[j].key
		}
		return findings[i].index < findings[j].index
	})
}

func aiAgentFindingStableKey(finding models.Finding) string {
	taxonomy, _ := findingTaxonomy(finding)
	return strings.Join([]string{
		firstNonEmpty(strings.TrimSpace(finding.Fingerprint), findingFingerprint(finding)),
		strings.ToLower(normalizeRelativePath(finding.FilePath)),
		fmt.Sprintf("%09d", finding.LineNumber),
		strings.ToLower(strings.TrimSpace(taxonomy)),
		strings.ToLower(strings.TrimSpace(finding.Scanner)),
		strings.ToLower(strings.TrimSpace(ToolRuleIDFromEvidence(finding.EvidenceJSON))),
	}, "|")
}

func bypassesLLMChainVerification(finding models.Finding) bool {
	switch ToolFindingTypeFromEvidence(finding.EvidenceJSON) {
	case "dependency":
		return true
	case "misconfiguration":
		return isTrivyFinding(finding)
	case "license":
		return isTrivyFinding(finding)
	case "secret":
		// Unverified hits are routed to the model by tool triage.
		return findingHasStableSecretToolEvidence(finding) && !findingHasTag(finding, secretModelTriageTag)
	}

	scanner := strings.ToLower(strings.TrimSpace(finding.Scanner))
	switch scanner {
	case "osv-scanner", "npm-audit", "pip-audit", "safety", "govulncheck":
		return true
	case "trivy":
		if strings.TrimSpace(finding.CVE) != "" {
			return true
		}
		ruleID := strings.ToLower(strings.TrimSpace(ToolRuleIDFromEvidence(finding.EvidenceJSON)))
		return strings.HasPrefix(ruleID, "cve-") || strings.HasPrefix(ruleID, "ghsa-") ||
			strings.HasPrefix(ruleID, "osv-") || strings.HasPrefix(strings.ToUpper(ruleID), "DS-") ||
			strings.HasPrefix(strings.ToUpper(ruleID), "AVD-DS-")
	default:
		return false
	}
}

func aiAgentReviewCoverage(selected, deferred []models.Finding) (int, int) {
	selectedReviewable := 0
	for _, finding := range selected {
		if requiresLLMVerification(finding) || !bypassesLLMChainVerification(finding) {
			selectedReviewable++
		}
	}
	deferredReviewable := 0
	for _, finding := range deferred {
		if requiresLLMVerification(finding) || !bypassesLLMChainVerification(finding) {
			deferredReviewable++
		}
	}
	return selectedReviewable, selectedReviewable + deferredReviewable
}

func requiresLLMVerification(finding models.Finding) bool {
	scanners := append([]string{finding.Scanner}, EvidenceScannersFromJSON(finding.EvidenceJSON)...)
	for _, scanner := range scanners {
		switch strings.ToLower(strings.TrimSpace(scanner)) {
		case "semgrep", "joern", "bandit", "gosec", "logic_semantic":
			return true
		}
	}
	return false
}

func aiAgentFindingPriority(finding models.Finding) int {
	score := 0
	switch strings.ToLower(strings.TrimSpace(finding.Severity)) {
	case "critical":
		score += 1000
	case "high":
		score += 700
	case "medium":
		score += 400
	case "low":
		score += 200
	default:
		score += 100
	}
	switch strings.ToLower(strings.TrimSpace(finding.VerificationStatus)) {
	case "confirmed":
		score += 2000
	case "rejected":
		score += 1800
	}
	scanner := strings.ToLower(strings.TrimSpace(finding.Scanner))
	switch {
	case scanner == "logic_semantic":
		score += 650
	case scanner == "sink_discovery":
		score += 600
	case scanner == "joern":
		// An interprocedural flow with both endpoints located.
		score += 550
	case strings.Contains(scanner, "semgrep"), strings.Contains(scanner, "gitleaks"), strings.Contains(scanner, "trufflehog"), strings.Contains(scanner, "bandit"), strings.Contains(scanner, "gosec"):
		score += 400
	case strings.Contains(scanner, "trivy"), strings.Contains(scanner, "osv"), strings.Contains(scanner, "npm-audit"):
		score += 100
	case strings.Contains(scanner, "rule"):
		score += 200
	}
	if finding.LineNumber > 0 {
		score += 50
	}
	if finding.Confidence > 0 {
		score += int(finding.Confidence * 100)
	}
	return score + defenseAssessmentPriorityDelta(finding)
}

func prioritizeAIAgentSourceFiles(rootPath string, files []string, findings []models.Finding, limit int) []string {
	if len(files) == 0 {
		return nil
	}
	candidateRank := make(map[string]int, len(findings))
	for index, finding := range findings {
		key := normalizedAIAgentPath(finding.FilePath)
		if key != "" {
			if _, exists := candidateRank[key]; !exists {
				candidateRank[key] = index
			}
		}
	}
	result := append([]string(nil), files...)
	sort.SliceStable(result, func(i, j int) bool {
		leftPath := relativeDisplayPath(rootPath, result[i])
		rightPath := relativeDisplayPath(rootPath, result[j])
		leftScore := aiAgentSourceFilePriority(leftPath, candidateRank)
		rightScore := aiAgentSourceFilePriority(rightPath, candidateRank)
		if leftScore != rightScore {
			return leftScore > rightScore
		}
		return normalizedAIAgentPath(leftPath) < normalizedAIAgentPath(rightPath)
	})
	if limit > 0 && len(result) > limit {
		result = moduleStratifiedAIAgentFiles(rootPath, result, candidateRank, limit)
	}
	return result
}

func moduleStratifiedAIAgentFiles(rootPath string, ordered []string, candidateRank map[string]int, limit int) []string {
	if limit <= 0 || len(ordered) <= limit {
		return append([]string(nil), ordered...)
	}
	result := make([]string, 0, limit)
	selected := make(map[string]bool, limit)
	for _, filePath := range ordered {
		key := normalizedAIAgentPath(relativeDisplayPath(rootPath, filePath))
		if _, isCandidate := candidateRank[key]; !isCandidate {
			continue
		}
		result = append(result, filePath)
		selected[key] = true
		if len(result) >= limit {
			return result
		}
	}
	groups := make(map[string][]string)
	moduleOrder := make([]string, 0)
	for _, filePath := range ordered {
		key := normalizedAIAgentPath(relativeDisplayPath(rootPath, filePath))
		if selected[key] {
			continue
		}
		module := logicModuleForPath(relativeDisplayPath(rootPath, filePath))
		if _, exists := groups[module]; !exists {
			moduleOrder = append(moduleOrder, module)
		}
		groups[module] = append(groups[module], filePath)
	}
	for depth := 0; len(result) < limit; depth++ {
		added := false
		for _, module := range moduleOrder {
			if depth >= len(groups[module]) {
				continue
			}
			result = append(result, groups[module][depth])
			added = true
			if len(result) >= limit {
				break
			}
		}
		if !added {
			break
		}
	}
	return result
}

func aiAgentSourceFilePriority(filePath string, candidateRank map[string]int) int {
	key := normalizedAIAgentPath(filePath)
	score := 0
	// Dumped HTML/JS and code generation examples must not consume the source
	// budget ahead of executable business handlers. They remain in inventory.
	if strings.HasSuffix(key, ".sql") || strings.Contains("/"+key, "/doc/") || strings.Contains("/"+key, "/docs/") {
		score -= 200000
	}
	if rank, ok := candidateRank[key]; ok {
		score += 100000 - min(rank, 10000)
	}
	switch strings.ToLower(filepath.Ext(key)) {
	case ".go", ".java", ".kt", ".js", ".jsx", ".ts", ".tsx", ".php", ".py", ".rb", ".cs", ".c", ".cpp", ".rs":
		score += 500
	case ".html", ".pug", ".vue", ".svelte", ".xml", ".yaml", ".yml", ".json", ".sql":
		score += 250
	}
	for _, keyword := range []string{"auth", "security", "route", "router", "controller", "handler", "middleware", "permission", "policy", "repository", "service", "database", "upload", "webhook", "graphql", "rpc"} {
		if strings.Contains(key, keyword) {
			score += 80
		}
	}
	if strings.Contains(key, "/test/") || strings.Contains(key, "/tests/") || strings.Contains(key, "fixture") || strings.Contains(key, "example") || strings.Contains(key, "demo") {
		score -= 300
	}
	if strings.Contains(key, "node_modules/") || strings.Contains(key, "miniprogram_npm/") || strings.Contains(key, "vendor/") || strings.Contains(key, "generated") || strings.HasSuffix(key, ".lock") {
		score -= 500
	}
	return score
}

func normalizedAIAgentPath(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	value = filepath.ToSlash(filepath.Clean(value))
	value = strings.TrimPrefix(value, "./")
	return strings.ToLower(value)
}

func limitAIAgentFileInputs(inputs []string, limit int) []string {
	if limit <= 0 || len(inputs) <= limit {
		return append([]string(nil), inputs...)
	}
	type inputGroup struct {
		items []string
	}
	groups := make([]inputGroup, 0)
	groupIndexes := make(map[string]int)
	for _, input := range inputs {
		key := aiAgentInputFileKey(input)
		index, exists := groupIndexes[key]
		if !exists {
			index = len(groups)
			groupIndexes[key] = index
			groups = append(groups, inputGroup{})
		}
		groups[index].items = append(groups[index].items, input)
	}
	result := make([]string, 0, limit)
	for depth := 0; len(result) < limit; depth++ {
		added := false
		for _, group := range groups {
			if depth >= len(group.items) {
				continue
			}
			result = append(result, group.items[depth])
			added = true
			if len(result) >= limit {
				break
			}
		}
		if !added {
			break
		}
	}
	return result
}

// scheduleAllAIAgentFileInputs uses the configured input limit only as an
// initial scheduling window. The first window is spread across files so an
// interrupted run obtains broad repository coverage early; every remaining
// chunk is then appended for lossless continuation. It must never reduce the
// source set supplied to ScannerAgent.
func scheduleAllAIAgentFileInputs(inputs []string, window int) []string {
	if window <= 0 || len(inputs) <= window {
		return append([]string(nil), inputs...)
	}
	primary := limitAIAgentFileInputs(inputs, window)
	remaining := make(map[string]int, len(primary))
	for _, input := range primary {
		remaining[input]++
	}
	result := make([]string, 0, len(inputs))
	result = append(result, primary...)
	for _, input := range inputs {
		if remaining[input] > 0 {
			remaining[input]--
			continue
		}
		result = append(result, input)
	}
	return result
}

func aiAgentInputFileKey(input string) string {
	firstLine := input
	if index := strings.IndexByte(firstLine, '\n'); index >= 0 {
		firstLine = firstLine[:index]
	}
	firstLine = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(firstLine), "File:"))
	if index := strings.LastIndex(firstLine, " (part "); index >= 0 {
		firstLine = firstLine[:index]
	}
	return normalizedAIAgentPath(firstLine)
}

type aiAgentInputBuildReport struct {
	EmptyFiles  map[string]bool
	SkipReasons map[string]string
}

type aiAgentSourceCoverageReport struct {
	PolicyExcludedFiles []string
	SelectedFiles       int
	TotalFiles          int
	SelectedChunks      int
	TotalChunks         int
	EmptyFiles          int
	Complete            bool
	UncoveredFiles      []string
	UncoveredReasons    map[string]string
	SkipReasonCounts    map[string]int
}

// aiAgentAuditableInputCoverage compares the source/configuration inventory
// used by deterministic semantic discovery with the actual chunks delivered to
// the Scanner Agent. It is kept as the compact compatibility surface used by
// existing callers and tests; the detailed report below drives candidate-level
// evidence gating and diagnostics.
func aiAgentAuditableInputCoverage(rootPath string, files, uncappedInputs, selectedInputs []string) (selectedFiles, totalFiles, selectedChunks, totalChunks int) {
	report := aiAgentAuditableInputCoverageReport(rootPath, files, uncappedInputs, selectedInputs, aiAgentInputBuildReport{})
	return report.SelectedFiles, report.TotalFiles, report.SelectedChunks, report.TotalChunks
}

func aiAgentAuditableInputCoverageReport(rootPath string, files, uncappedInputs, selectedInputs []string, buildReport aiAgentInputBuildReport) aiAgentSourceCoverageReport {
	eligible := make(map[string]bool)
	for _, entry := range logicSourceInventory(rootPath, files) {
		if key := normalizedAIAgentPath(entry.rel); key != "" {
			eligible[key] = true
		}
	}
	report := aiAgentSourceCoverageReport{
		TotalFiles:       len(eligible),
		UncoveredReasons: make(map[string]string),
		SkipReasonCounts: make(map[string]int),
	}
	for p, reason := range buildReport.SkipReasons {
		if reason == "generated_or_bundled_source" {
			report.PolicyExcludedFiles = append(report.PolicyExcludedFiles, p)
		}
	}
	sort.Strings(report.PolicyExcludedFiles)
	availableChunks := make(map[string]int)
	for _, input := range uncappedInputs {
		key := aiAgentInputFileKey(input)
		if !eligible[key] {
			continue
		}
		availableChunks[key]++
		report.TotalChunks++
	}
	selectedChunksByFile := make(map[string]int)
	for _, input := range selectedInputs {
		key := aiAgentInputFileKey(input)
		if !eligible[key] {
			continue
		}
		selectedChunksByFile[key]++
		report.SelectedChunks++
	}
	for key := range eligible {
		available := availableChunks[key]
		selected := selectedChunksByFile[key]
		switch {
		case buildReport.EmptyFiles[key]:
			// An empty source/configuration file contains no statements the LLM
			// could inspect. Treat it as an auditable no-op rather than allowing it
			// to disable automatic verdicts for the entire repository.
			report.SelectedFiles++
			report.EmptyFiles++
		case available > 0 && selected == available:
			report.SelectedFiles++
		case available > 0 && selected < available:
			report.UncoveredReasons[key] = "input_limit"
		case buildReport.SkipReasons[key] != "":
			reason := buildReport.SkipReasons[key]
			report.UncoveredReasons[key] = reason
			report.TotalChunks++ // represent the unavailable file in the denominator
		default:
			report.UncoveredReasons[key] = "source_file_limit"
			report.TotalChunks++
		}
	}
	for filePath, reason := range report.UncoveredReasons {
		report.UncoveredFiles = append(report.UncoveredFiles, filePath)
		report.SkipReasonCounts[reason]++
	}
	sort.Strings(report.UncoveredFiles)
	report.Complete = len(report.UncoveredFiles) == 0 && report.SelectedChunks == report.TotalChunks
	return report
}

type agentSourceLine struct {
	number int
	text   string
}

type agentSourceChunk struct {
	startLine int
	endLine   int
	lines     []agentSourceLine
}

var agentDeclarationPattern = regexp.MustCompile(`(?i)^\s*(?:func\s+|def\s+|class\s+|interface\s+|type\s+\w+\s+(?:struct|interface)|(?:public|private|protected|internal|static|async|export|final|abstract|sealed|open)\s+.*(?:class|interface|function)|(?:export\s+)?(?:async\s+)?function\s+)`)

func agentCodeChunkTokenLimit(runtime ai.RuntimeConfig) int {
	budget := ai.PromptBudgetForRuntime(runtime)
	limit := budget.MaxInput / 6
	if limit > 3000 {
		limit = 3000
	}
	if limit < 800 {
		limit = 800
	}
	return limit
}

func buildAgentFileInputs(rootPath string, files []string, chunkTokenLimit int) []string {
	inputs, _ := buildAgentFileInputsWithReport(rootPath, files, chunkTokenLimit)
	return inputs
}

func buildAgentFileInputsWithReport(rootPath string, files []string, chunkTokenLimit int, indexes ...*repositorySemanticIndex) ([]string, aiAgentInputBuildReport) {
	maxAgentInputBytes := maxAIAgentSourceBytes()
	if chunkTokenLimit <= 0 {
		chunkTokenLimit = 2000
	}
	inputs := make([]string, 0, len(files))
	report := aiAgentInputBuildReport{EmptyFiles: make(map[string]bool), SkipReasons: make(map[string]string)}
	var totalBytes int64
	for _, file := range files {
		key := normalizedAIAgentPath(relativeDisplayPath(rootPath, file))
		if isGeneratedOrBundledSourcePath(relativeDisplayPath(rootPath, file)) {
			report.SkipReasons[key] = "generated_or_bundled_source"
			continue
		}
		content, reason := readIndexedAuditableSource(rootPath, file, indexes...)
		if reason != "" {
			report.SkipReasons[key] = reason
			continue
		}
		// Source is split by tokens below, so the general 200 KiB scanner limit
		// must not silently discard a large source file. Single-file protection
		// and the configurable per-task aggregate memory budget are independent.
		if totalBytes+int64(len(content)) > maxAgentInputBytes {
			report.SkipReasons[key] = "aggregate_byte_budget"
			continue
		}
		if len(content) == 0 {
			report.EmptyFiles[key] = true
			continue
		}
		totalBytes += int64(len(content))
		relPath := relativeDisplayPath(rootPath, file)
		chunks := splitAgentSourceByTokens(string(content), chunkTokenLimit, chunkTokenLimit/12)
		for part, chunk := range chunks {
			partPath := relPath
			if len(chunks) > 1 {
				partPath = fmt.Sprintf("%s (part %d, lines %d-%d)", relPath, part+1, chunk.startLine, chunk.endLine)
			}
			var numbered strings.Builder
			for lineOffset, line := range chunk.lines {
				fmt.Fprintf(&numbered, "Line %d | %s", line.number, line.text)
				if lineOffset < len(chunk.lines)-1 {
					numbered.WriteByte('\n')
				}
			}
			inputs = append(inputs, fmt.Sprintf("File: %s\n```%s\n%s\n```", partPath, languageFenceForFile(file), numbered.String()))
		}
	}
	return inputs, report
}

// splitAgentSourceByTokens prefers function/class boundaries, falls back to
// source lines, and preserves a small overlap with original line numbers.
func splitAgentSourceByTokens(content string, maxTokens, overlapTokens int) []agentSourceChunk {
	if strings.TrimSpace(content) == "" {
		return nil
	}
	if maxTokens < 128 {
		maxTokens = 128
	}
	lines := make([]agentSourceLine, 0, strings.Count(content, "\n")+1)
	for index, sourceLine := range strings.Split(content, "\n") {
		lineNumber := index + 1
		remaining := sourceLine
		for ai.EstimateTextTokens(remaining) > maxTokens {
			piece := ai.PrefixTextToTokens(remaining, maxTokens-16)
			if piece == "" || len(piece) >= len(remaining) {
				break
			}
			lines = append(lines, agentSourceLine{number: lineNumber, text: piece})
			remaining = remaining[len(piece):]
		}
		lines = append(lines, agentSourceLine{number: lineNumber, text: remaining})
	}

	chunks := make([]agentSourceChunk, 0)
	for start := 0; start < len(lines); {
		end := start
		tokens := 0
		for end < len(lines) {
			lineTokens := ai.EstimateTextTokens(lines[end].text) + 4
			isBoundary := agentDeclarationPattern.MatchString(lines[end].text)
			if end > start && isBoundary && tokens >= maxTokens/2 {
				break
			}
			if end > start && tokens+lineTokens > maxTokens {
				break
			}
			tokens += lineTokens
			end++
		}
		if end == start {
			end++
		}
		chunkLines := append([]agentSourceLine(nil), lines[start:end]...)
		chunks = append(chunks, agentSourceChunk{startLine: chunkLines[0].number, endLine: chunkLines[len(chunkLines)-1].number, lines: chunkLines})
		if end >= len(lines) {
			break
		}
		nextStart := end
		if overlapTokens > 0 {
			overlap := 0
			for candidate := end - 1; candidate > start; candidate-- {
				overlap += ai.EstimateTextTokens(lines[candidate].text) + 4
				if overlap > overlapTokens {
					break
				}
				nextStart = candidate
			}
		}
		if nextStart <= start {
			nextStart = end
		}
		start = nextStart
	}
	return chunks
}

func languageFenceForFile(filePath string) string {
	switch strings.ToLower(filepath.Ext(filePath)) {
	case ".py":
		return "python"
	case ".js", ".jsx":
		return "javascript"
	case ".ts", ".tsx":
		return "typescript"
	case ".java":
		return "java"
	case ".go":
		return "go"
	case ".c", ".h":
		return "c"
	case ".cpp", ".hpp":
		return "cpp"
	case ".cs":
		return "csharp"
	case ".php":
		return "php"
	case ".rb":
		return "ruby"
	case ".rs":
		return "rust"
	case ".kt":
		return "kotlin"
	case ".swift":
		return "swift"
	case ".sql":
		return "sql"
	case ".sh", ".bash":
		return "bash"
	case ".xml":
		return "xml"
	case ".yaml", ".yml":
		return "yaml"
	case ".json":
		return "json"
	case ".html":
		return "html"
	case ".pug":
		return "pug"
	case ".css", ".scss":
		return "css"
	default:
		return ""
	}
}

func truncateForAgent(content string, maxRunes int) string {
	if maxRunes <= 0 {
		return content
	}
	runes := []rune(content)
	if len(runes) <= maxRunes {
		return content
	}
	return string(runes[:maxRunes]) + "\n\n[truncated]"
}

func modelFindingsToAgentInputs(findings []models.Finding) []ai.FindingInput {
	inputs := make([]ai.FindingInput, 0, len(findings))
	for _, finding := range findings {
		inputs = append(inputs, ai.FindingInput{
			RepositoryEvidence: repositoryEvidenceFromMetadata(finding.FindingMetadata),
			EvidenceRecovery:   recoveryTraceFromMetadata(finding.FindingMetadata),
			FilePath:           finding.FilePath,
			LineNumber:         finding.LineNumber,
			EndLine:            finding.EndLine,
			Severity:           finding.Severity,
			Dimension:          normalizeFindingDimension(finding.Dimension, finding.Category),
			Category:           finding.Category,
			VulnerabilityType:  finding.VulnerabilityType,
			Title:              finding.Title,
			Description:        finding.Description,
			DataFlow:           appendTextBlock(appendTextBlock(finding.DataFlow, relatedCandidatePromptContext(finding.FindingMetadata)), defenseAssessmentPromptContext(finding.FindingMetadata)),
			Source:             finding.Source,
			Sink:               finding.Sink,
			SourceVariable:     finding.SourceVariable,
			FunctionName:       finding.FunctionName,
			ClassName:          finding.ClassName,
			CodeSnippet:        finding.CodeSnippet,
			CodeContext:        finding.CodeContext,
			FunctionCode:       finding.FunctionCode,
			Suggestion:         finding.Suggestion,
			FixCode:            finding.FixCode,
			FixDescription:     finding.FixDescription,
			POC:                finding.POC,
			POCCode:            finding.POCCode,
			POCDescription:     finding.POCDescription,
			POCSteps:           parseFindingStringList(finding.POCSteps),
			CWE:                finding.CWE,
			CVE:                finding.CVE,
			Scanner:            finding.Scanner,
			EvidenceScanners:   EvidenceScannersFromJSON(finding.EvidenceJSON),
			ToolRuleID:         ToolRuleIDFromEvidence(finding.EvidenceJSON),
			ToolFindingType:    ToolFindingTypeFromEvidence(finding.EvidenceJSON),
			Confidence:         finding.Confidence,
			Status:             finding.Status,
			VerificationStatus: finding.VerificationStatus,
			VerificationReason: finding.VerificationReason,
			VerificationMethod: finding.VerificationMethod,
			AIExplanation:      finding.AIExplanation,
			References:         parseFindingStringList(finding.References),
			CVSSScore:          finding.CVSSScore,
			CVSSVector:         finding.CVSSVector,
			Tags:               parseFindingStringList(finding.Tags),
			ChainNodes:         modelChainNodesToAgent(finding.ChainNodes),
			MissingEvidence:    parseFindingStringList(finding.MissingEvidence),
		})
	}
	return inputs
}

func agentInputToModelFinding(task *models.ScanTask, rootPath string, input ai.FindingInput) (models.Finding, bool) {
	cleanPath := cleanAgentFilePath(input.FilePath)
	if cleanPath == "" {
		return models.Finding{}, false
	}

	resolvedPath, ok := resolveFindingPath(rootPath, cleanPath)
	if !ok {
		return models.Finding{}, false
	}

	line := input.LineNumber
	if line < 1 {
		line = 1
	}
	sourceBytes, _ := os.ReadFile(resolvedPath)
	sourceCode := string(sourceBytes)
	if line > sourceLineCount(sourceCode) {
		// A finding whose location is outside the source file cannot be made
		// reproducible. Do not clamp it to the last line and accidentally attach
		// unrelated code as evidence.
		return models.Finding{}, false
	}
	snippet, endLine := codeSnippetForFinding(resolvedPath, line)
	if endLine < line {
		endLine = line
	}
	if input.EndLine >= line && input.EndLine > endLine {
		endLine = input.EndLine
	}
	// Always prefer the function extracted from the file on disk. LLM-provided
	// function_code is useful only as a fallback when local extraction fails.
	functionCode, functionStartLine := functionCodeForFindingWithStart(resolvedPath, line)
	if strings.TrimSpace(functionCode) == "" {
		functionCode = strings.TrimSpace(input.FunctionCode)
		functionStartLine = line
	}
	dataFlow := strings.TrimSpace(input.DataFlow)
	if dataFlow == "" || !dataFlowHasSourceCode(dataFlow, sourceCode) {
		dataFlow = defaultDataFlowDetailed(input.Category, input.Title, relativeDisplayPath(rootPath, resolvedPath), line, sourceCode)
	}
	fixCode := sanitizeFixCode(input.FixCode, functionCode)
	if fixCode != "" && !fixCodeHasSourceEvidence(fixCode, functionCode, snippet) {
		fixCode = ""
	}

	description := strings.TrimSpace(input.Description)
	verificationStatus := normalizeAgentVerificationStatus(input.VerificationStatus)
	status := normalizeAgentFindingStatus(input.Status)
	if status == "" {
		status = "open"
	}
	status = statusFromAgentVerification(status, verificationStatus)

	scanner := normalizeAgentScannerAttribution(input.Scanner, input.ToolRuleID, input.EvidenceScanners)
	evidenceJSON := restoredToolEvidenceJSONWithType(scanner, input.ToolFindingType, input.ToolRuleID, input.Title, input.Description, input.Suggestion)
	evidenceJSON = withEvidenceScanners(evidenceJSON, input.EvidenceScanners)
	modelFinding := models.Finding{
		FindingMetadata:    recoveryTraceMetadata(repositoryEvidenceMetadata("", input.RepositoryEvidence), input.EvidenceRecovery),
		ScanTaskID:         task.ID,
		ProjectID:          task.ProjectID,
		FilePath:           relativeDisplayPath(rootPath, resolvedPath),
		LineNumber:         line,
		EndLine:            endLine,
		Severity:           normalizeRuleSeverity(input.Severity),
		Dimension:          normalizeFindingDimension(input.Dimension, input.Category),
		Category:           strings.TrimSpace(input.Category),
		VulnerabilityType:  strings.TrimSpace(input.VulnerabilityType),
		Title:              strings.TrimSpace(input.Title),
		Scanner:            scanner,
		Description:        description,
		DataFlow:           dataFlow,
		Source:             strings.TrimSpace(input.Source),
		Sink:               strings.TrimSpace(input.Sink),
		SourceVariable:     strings.TrimSpace(input.SourceVariable),
		FunctionName:       strings.TrimSpace(input.FunctionName),
		ClassName:          strings.TrimSpace(input.ClassName),
		CodeSnippet:        snippet,
		CodeContext:        strings.TrimSpace(input.CodeContext),
		FunctionCode:       functionCode,
		Suggestion:         strings.TrimSpace(input.Suggestion),
		FixCode:            fixCode,
		FixDescription:     strings.TrimSpace(input.FixDescription),
		POC:                strings.TrimSpace(input.POC),
		POCCode:            strings.TrimSpace(input.POCCode),
		POCDescription:     strings.TrimSpace(input.POCDescription),
		POCSteps:           marshalFindingList(input.POCSteps),
		CWE:                strings.TrimSpace(input.CWE),
		CVE:                strings.TrimSpace(input.CVE),
		Status:             status,
		EvidenceJSON:       evidenceJSON,
		Confidence:         agentConfidence(input.Confidence),
		VerificationStatus: firstNonEmpty(verificationStatus, "unverified"),
		VerificationReason: strings.TrimSpace(input.VerificationReason),
		VerificationMethod: strings.TrimSpace(input.VerificationMethod),
		AIExplanation:      strings.TrimSpace(input.AIExplanation),
		References:         marshalFindingList(input.References),
		CVSSScore:          input.CVSSScore,
		CVSSVector:         strings.TrimSpace(input.CVSSVector),
		Tags:               marshalFindingList(input.Tags),
		MissingEvidence:    marshalFindingList(input.MissingEvidence),
		ChainNodes:         agentChainNodesJSON(normalizeFindingChainNodes(rootPath, input.ChainNodes, dataFlow, relativeDisplayPath(rootPath, resolvedPath), line, functionCode, functionStartLine)),
	}
	modelFinding.DataFlowPath = modelFinding.ChainNodes
	modelFinding = ArchiveFindingFunctionSources(rootPath, modelFinding)
	return RestoreToolFindingPresentation(modelFinding), true
}

// normalizeAgentScannerAttribution prevents a model-created finding from
// escaping AI evidence rules by inventing a scanner name such as "AICR_Scan".
// Existing deterministic/external scanner names are preserved because the
// analyzer and confirmer receive them from the seed finding.
func normalizeAgentScannerAttribution(value, toolRuleID string, evidenceScanners []string) string {
	trimmed := strings.TrimSpace(value)
	lower := strings.ToLower(trimmed)
	switch lower {
	case "ai_llm", "ai_agent", "logic_semantic":
		return lower
	case "sink_discovery":
		return lower
	case "semgrep", "joern", "bandit", "gosec", "trivy", "osv-scanner", "npm-audit", "pip-audit", "gitleaks", "trufflehog", "verified_merged":
		if strings.TrimSpace(toolRuleID) != "" || stringSliceContainsFold(evidenceScanners, lower) {
			return lower
		}
	}
	if strings.HasPrefix(lower, "rule:") {
		return trimmed
	}
	return "ai_llm"
}

func stringSliceContainsFold(values []string, expected string) bool {
	for _, value := range values {
		if strings.EqualFold(strings.TrimSpace(value), strings.TrimSpace(expected)) {
			return true
		}
	}
	return false
}

func normalizeFindingChainNodes(rootPath string, nodes []ai.FindingChainNode, dataFlow, filePath string, findingLine int, fallbackCode string, fallbackStartLine int) []ai.FindingChainNode {
	if len(nodes) == 0 {
		nodes = chainNodesFromDataFlow(dataFlow, filePath, findingLine, fallbackCode, fallbackStartLine)
	}
	result := make([]ai.FindingChainNode, 0, len(nodes))
	for _, node := range nodes {
		node.FilePath = firstNonEmpty(cleanAgentFilePath(node.FilePath), filePath)
		if node.Line < 1 {
			node.Line = findingLine
		}
		if resolved, ok := resolveFindingPath(rootPath, node.FilePath); ok {
			if code, start := functionCodeForFindingWithStart(resolved, node.Line); strings.TrimSpace(code) != "" {
				node.FunctionCode = code
				node.FunctionStartLine = start
			}
		}
		if strings.TrimSpace(node.FunctionCode) == "" {
			node.FunctionCode = fallbackCode
			node.FunctionStartLine = fallbackStartLine
		}
		if strings.TrimSpace(node.Name) == "" && strings.TrimSpace(node.Evidence) == "" {
			continue
		}
		result = append(result, node)
	}
	completed := completeFindingChainNodes(result, inferFunctionChainNodes(fallbackCode, fallbackStartLine, filePath, findingLine))
	return validateFindingChainNodes(completed, fallbackCode, fallbackStartLine, filePath, findingLine)
}

var inferredSinkCallPattern = regexp.MustCompile(`(?i)(?:\b(queryForList|queryForObject|jdbcTemplate\.(?:query|update|execute|batchUpdate)|executeQuery|executeUpdate|execute\s*\(|db\.(?:Query|QueryContext|Exec|ExecContext)|cursor\.execute|connection\.execute|Runtime\.getRuntime|exec\.Command|ProcessBuilder|system\s*\(|popen\s*\(|eval\s*\(|render\s*\(|print(?:ln)?\s*\(|write\s*\(|sendRedirect|open\s*\(|readAll|Files\.(?:read|write|delete|move)|MessageDigest\.getInstance|Cipher\.getInstance|readObject|XMLReader|DocumentBuilder|URL\.openConnection|httpClient\.(?:send|execute)|fetch\s*\(|(?:logger|log)\.(?:trace|debug|info|warn|error|fatal)\s*\(|permitAll|hasRole|hasAuthority)|th:u?text\s*=)`)

var jspRawRequestOutputPattern = regexp.MustCompile(`(?i)<%=\s*(?:request\s*\.\s*)?getParameter\s*\(`)

func executableSinkEvidence(evidence string) bool {
	return inferredSinkCallPattern.MatchString(evidence) || jspRawRequestOutputPattern.MatchString(evidence)
}

func validateFindingChainNodes(nodes []ai.FindingChainNode, fallbackCode string, fallbackStartLine int, filePath string, findingLine int) []ai.FindingChainNode {
	validated := make([]ai.FindingChainNode, 0, len(nodes))
	for _, node := range nodes {
		role := strings.ToLower(strings.TrimSpace(node.Role))
		if role != "source" && role != "propagation" && role != "sink" && role != "defense" &&
			role != "entry" && role != "subject" && role != "object" && role != "guard" &&
			role != "state_check" && role != "effect" && role != "commit" {
			continue
		}
		evidence := strings.TrimSpace(node.Evidence)
		code := firstNonEmpty(node.FunctionCode, fallbackCode)
		if evidence == "" || code == "" || !flowEvidenceMatchesSource(evidence, code) {
			continue
		}
		if role == "sink" {
			if nonExecutableEvidenceLine(evidence) || !executableSinkEvidence(evidence) {
				continue
			}
			if jspRawRequestOutputPattern.MatchString(evidence) {
				node.Name = "JSP 原始表达式输出"
			} else if name := inferredCallName(evidence); name != "" {
				node.Name = name
			}
		}
		if role == "source" {
			name := strings.TrimSpace(node.Name)
			if nonExecutableEvidenceLine(evidence) || invalidSourceNodeName(name) || !sourceNameMatchesEvidence(name, evidence) {
				continue
			}
		}
		if role == "entry" || role == "subject" || role == "object" || role == "guard" || role == "state_check" || role == "effect" || role == "commit" {
			if nonExecutableEvidenceLine(evidence) {
				continue
			}
			if strings.TrimSpace(node.Name) == "" || genericChainNodeName(node.Name) {
				node.Name = firstNonEmpty(inferredCallName(evidence), "business_operation")
			}
		}
		node.Role = role
		node.FilePath = firstNonEmpty(node.FilePath, filePath)
		node.FunctionCode = code
		if node.FunctionStartLine < 1 {
			node.FunctionStartLine = fallbackStartLine
		}
		node.Line = sourceLineForEvidence(code, node.FunctionStartLine, evidence, firstPositive(node.Line, findingLine))
		validated = append(validated, node)
	}
	return validated
}

func firstPositive(values ...int) int {
	for _, value := range values {
		if value > 0 {
			return value
		}
	}
	return 1
}

func nonExecutableEvidenceLine(value string) bool {
	trimmed := strings.TrimSpace(value)
	return trimmed == "" || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "#") ||
		strings.HasPrefix(trimmed, "/*") || strings.HasPrefix(trimmed, "*") || strings.HasPrefix(trimmed, "--")
}

func sourceNameMatchesEvidence(name, evidence string) bool {
	name = strings.TrimSpace(name)
	if name == "" {
		return false
	}
	normalizedEvidence := normalizeSourceText(evidence)
	if strings.Contains(strings.ToLower(normalizedEvidence), strings.ToLower(normalizeSourceText(name))) {
		return true
	}
	// Models and graph analyzers may name a source as an expression such as
	// request.getParameter or req.body.userId. Match its meaningful identifiers
	// rather than wrapping punctuation in word boundaries, which can never
	// match expression-shaped names.
	identifiers := regexp.MustCompile(`[A-Za-z_$][A-Za-z0-9_$]*`).FindAllString(name, -1)
	ignored := map[string]bool{"request": true, "req": true, "httpservletrequest": true, "string": true, "object": true}
	for index := len(identifiers) - 1; index >= 0; index-- {
		identifier := strings.TrimSpace(identifiers[index])
		if len(identifier) < 2 || ignored[strings.ToLower(identifier)] {
			continue
		}
		if regexp.MustCompile(`(?i)\b` + regexp.QuoteMeta(identifier) + `\b`).MatchString(normalizedEvidence) {
			return true
		}
	}
	return false
}

func completeFindingChainNodes(nodes, inferred []ai.FindingChainNode) []ai.FindingChainNode {
	byRole := make(map[string][]int)
	for index := range nodes {
		role := strings.ToLower(strings.TrimSpace(nodes[index].Role))
		byRole[role] = append(byRole[role], index)
	}
	for _, candidate := range inferred {
		role := strings.ToLower(strings.TrimSpace(candidate.Role))
		positions := byRole[role]
		if len(positions) == 0 {
			byRole[role] = []int{len(nodes)}
			nodes = append(nodes, candidate)
			continue
		}
		if role == "propagation" {
			// Preserve all distinct source-derived transformations.
			duplicate := false
			for _, position := range positions {
				if normalizeSourceText(nodes[position].Evidence) == normalizeSourceText(candidate.Evidence) {
					duplicate = true
					break
				}
			}
			if !duplicate {
				byRole[role] = append(byRole[role], len(nodes))
				nodes = append(nodes, candidate)
			}
			continue
		}
		position := positions[0]
		if genericChainNodeName(nodes[position].Name) || strings.TrimSpace(nodes[position].Evidence) == "" {
			nodes[position].Name = candidate.Name
			nodes[position].Evidence = candidate.Evidence
			nodes[position].Line = candidate.Line
			nodes[position].FilePath = candidate.FilePath
		}
	}
	sort.SliceStable(nodes, func(i, j int) bool {
		order := map[string]int{"entry": 0, "subject": 1, "source": 1, "object": 2, "propagation": 3, "guard": 4, "state_check": 4, "defense": 4, "effect": 5, "sink": 5, "commit": 6}
		left, right := order[strings.ToLower(nodes[i].Role)], order[strings.ToLower(nodes[j].Role)]
		if left != right {
			return left < right
		}
		return nodes[i].Line < nodes[j].Line
	})
	return nodes
}

// repairFindingNodeEvidenceFromSource expands graph/model summaries back to
// the exact source line carried by each node. LLM JSON responses can truncate
// code at a quote, closing brace or call argument (for example
// queryForList(query) -> queryForList). The old source matcher accepted that
// prefix as authentic evidence, but the taint contract then could not see the
// variable passed to the sink and rejected a flow the analyzers had confirmed.
// The repair is conservative: replacement only happens when a longer physical
// source line contains the existing evidence, preferably at the node's exact
// line number.
func repairFindingNodeEvidenceFromSource(nodes []ai.FindingChainNode) []ai.FindingChainNode {
	for index := range nodes {
		current := normalizeSourceText(nodes[index].Evidence)
		code := strings.ReplaceAll(nodes[index].FunctionCode, "\r\n", "\n")
		if current == "" || strings.TrimSpace(code) == "" {
			continue
		}
		lines := strings.Split(code, "\n")
		best := ""
		if nodes[index].Line > 0 && nodes[index].FunctionStartLine > 0 {
			position := nodes[index].Line - nodes[index].FunctionStartLine
			if position >= 0 && position < len(lines) {
				candidate := strings.TrimSpace(lines[position])
				normalized := normalizeSourceText(candidate)
				if len(normalized) > len(current) && strings.Contains(normalized, current) {
					best = candidate
				}
			}
		}
		if best == "" {
			for _, line := range lines {
				candidate := strings.TrimSpace(line)
				normalized := normalizeSourceText(candidate)
				if len(normalized) > len(current) && strings.Contains(normalized, current) && len(normalized) > len(normalizeSourceText(best)) {
					best = candidate
				}
			}
		}
		if best != "" {
			nodes[index].Evidence = best
		}
	}
	return nodes
}

// repairFindingSinkNodes prevents an approximate Code-SAG/model node from
// shadowing the exact sink statement recovered from the supplied function.
// A truncated queryForList token or an unrelated LOG call used to survive the
// generic completion pass, making a genuinely connected SQL/XSS flow fail the
// final evidence contract.
func repairFindingSinkNodes(nodes, inferred []ai.FindingChainNode, key string) []ai.FindingChainNode {
	if !findingRequiresTaintEvidence(key) {
		return nodes
	}
	var exact *ai.FindingChainNode
	for index := range inferred {
		candidate := inferred[index]
		if strings.EqualFold(strings.TrimSpace(candidate.Role), "sink") && taintSinkEvidenceMatches(key, candidate.Evidence, candidate.FilePath) {
			exact = &candidate
			break
		}
	}
	result := make([]ai.FindingChainNode, 0, len(nodes)+1)
	hasExact := false
	for _, node := range nodes {
		if !strings.EqualFold(strings.TrimSpace(node.Role), "sink") {
			result = append(result, node)
			continue
		}
		appropriate := taintSinkEvidenceMatches(key, node.Evidence, node.FilePath)
		needsExact := !appropriate
		if appropriate && exact != nil {
			current := strings.ToLower(normalizeSourceText(node.Evidence))
			candidate := strings.ToLower(normalizeSourceText(exact.Evidence))
			// Graph summaries sometimes stop immediately before the argument
			// list. Prefer the longer, source-backed statement in that case.
			needsExact = current != candidate && len(current) < len(candidate) && strings.Contains(candidate, current)
		}
		if needsExact {
			if exact != nil && !hasExact {
				result = append(result, *exact)
				hasExact = true
			}
			continue
		}
		if exact != nil && normalizeSourceText(node.Evidence) == normalizeSourceText(exact.Evidence) {
			hasExact = true
		}
		result = append(result, node)
	}
	if exact != nil && !hasExact {
		result = append(result, *exact)
	}
	return result
}

func genericChainNodeName(name string) bool {
	value := strings.ToLower(strings.TrimSpace(name))
	return ai.IsGenericFindingIdentity(value) || ai.IsBareCWEFindingIdentity(value) || value == "" || value == "source" || value == "sink" || value == "propagation" ||
		value == "dangerous function" || value == "dangerous call" || value == "entry point" ||
		value == "危险函数" || value == "危险调用" || value == "污点源" || value == "污点源头" || value == "外部输入" ||
		strings.Contains(value, "污点参数") || strings.Contains(value, "执行函数") || strings.Contains(value, "传播函数")
}

func invalidSourceNodeName(name string) bool {
	value := strings.ToLower(strings.TrimSpace(name))
	return value == "" || ai.IsBareCWEFindingIdentity(value) || ai.IsNegativeFindingIdentity(value) ||
		value == "source" || value == "sink" || value == "propagation" ||
		value == "dangerous function" || value == "dangerous call" || value == "entry point" ||
		value == "危险函数" || value == "危险调用" || value == "污点源" || value == "污点源头" ||
		strings.Contains(value, "污点参数") || strings.Contains(value, "执行函数") || strings.Contains(value, "传播函数")
}

func inferFunctionChainNodes(functionCode string, functionStartLine int, filePath string, findingLine int) []ai.FindingChainNode {
	if len(functionCode) > candidateCodeBytes || strings.HasSuffix(strings.ToLower(filePath), ".map") {
		return nil
	}
	code := strings.ReplaceAll(strings.TrimSpace(functionCode), "\r\n", "\n")
	if code == "" {
		return nil
	}
	lines := strings.Split(code, "\n")
	signatureIndex, signature := inferredFunctionSignature(lines)
	parameters := inferredParameterNames(signature)
	sinkIndex := inferredSinkLine(lines, functionStartLine, findingLine)
	if sinkIndex < 0 {
		return nil
	}
	sinkEvidence := strings.TrimSpace(lines[sinkIndex])
	sourceName := inferredSourceParameter(parameters, lines, signatureIndex, sinkIndex)
	if sourceName == "" {
		sourceName = inferredAssignedSource(lines, signatureIndex, sinkIndex)
	}
	if sourceName == "" && jspRawRequestOutputPattern.MatchString(sinkEvidence) {
		// In a JSP expression the request read and response write are the same
		// physical statement, so there is no assignment for the generic source
		// inference to discover.
		sourceName = firstNonEmpty(jspRequestParameterExpression(sinkEvidence), "request.getParameter")
	}

	nodes := make([]ai.FindingChainNode, 0, 6)
	if sourceName != "" && signatureIndex >= 0 {
		nodes = append(nodes, inferredChainNode("source", sourceName, filePath, functionStartLine+signatureIndex, strings.TrimSpace(signature), functionCode, functionStartLine))
	} else if sourceName != "" && jspRawRequestOutputPattern.MatchString(sinkEvidence) {
		nodes = append(nodes, inferredChainNode("source", sourceName, filePath, functionStartLine+sinkIndex, sinkEvidence, functionCode, functionStartLine))
	}
	if sourceName != "" {
		nodes = append(nodes, inferredPropagationNodes(lines, signatureIndex, sinkIndex, sourceName, filePath, functionStartLine, functionCode)...)
	}
	sinkName := inferredCallName(sinkEvidence)
	if sinkName == "" {
		sinkName = "最终执行语句"
	}
	nodes = append(nodes, inferredChainNode("sink", sinkName, filePath, functionStartLine+sinkIndex, sinkEvidence, functionCode, functionStartLine))
	return nodes
}

func jspRequestParameterExpression(evidence string) string {
	match := regexp.MustCompile(`(?i)(?:request\s*\.\s*)?getParameter\s*\(\s*["'][^"']+["']\s*\)`).FindString(evidence)
	return strings.TrimSpace(match)
}

func inferredChainNode(role, name, filePath string, line int, evidence, functionCode string, functionStartLine int) ai.FindingChainNode {
	if line < 1 {
		line = 1
	}
	return ai.FindingChainNode{Role: role, Name: name, FilePath: filePath, Line: line, Evidence: evidence, FunctionCode: functionCode, FunctionStartLine: functionStartLine}
}

func inferredFunctionSignature(lines []string) (int, string) {
	for index, line := range lines {
		trimmed := strings.TrimSpace(line)
		lower := strings.ToLower(trimmed)
		if !strings.Contains(trimmed, "(") || strings.HasPrefix(lower, "if ") || strings.HasPrefix(lower, "for ") || strings.HasPrefix(lower, "while ") || strings.HasPrefix(lower, "switch ") || strings.HasPrefix(lower, "catch ") {
			continue
		}
		var signature strings.Builder
		for cursor := index; cursor < len(lines) && cursor <= index+5; cursor++ {
			if signature.Len() > 0 {
				signature.WriteString(" ")
			}
			signature.WriteString(strings.TrimSpace(lines[cursor]))
			if strings.Contains(lines[cursor], ")") {
				return index, signature.String()
			}
		}
	}
	return -1, ""
}

func inferredParameterNames(signature string) []string {
	if len(signature) > 4096 || strings.Count(signature, ",") > 64 {
		return nil
	}
	start, end := strings.Index(signature, "("), strings.LastIndex(signature, ")")
	if start < 0 || end <= start {
		return nil
	}
	isGo := strings.Contains(signature[:start], "func ")
	result := make([]string, 0, 4)
	identifier := regexp.MustCompile(`[A-Za-z_$][A-Za-z0-9_$]*`)
	for _, part := range strings.Split(signature[start+1:end], ",") {
		part = strings.TrimSpace(strings.SplitN(part, "=", 2)[0])
		tokens := identifier.FindAllString(part, -1)
		if len(tokens) == 0 {
			continue
		}
		name := tokens[len(tokens)-1]
		if isGo && len(tokens) > 1 {
			name = tokens[0]
		} else if strings.Contains(part, ":") {
			name = tokens[0]
		}
		if !regexp.MustCompile(`(?i)^(string|int|long|bool|boolean|float|double|byte|char|object|request|response|context|ctx)$`).MatchString(name) {
			result = append(result, name)
		}
	}
	return result
}

func inferredSourceParameter(parameters, lines []string, start, sink int) string {
	best, bestScore := "", 0
	for _, parameter := range parameters {
		pattern := regexp.MustCompile(`\b` + regexp.QuoteMeta(parameter) + `\b`)
		score := 0
		for index := max(0, start+1); index <= sink && index < len(lines); index++ {
			if pattern.MatchString(lines[index]) {
				score++
				if index == sink {
					score += 3
				}
			}
		}
		if score > bestScore {
			best, bestScore = parameter, score
		}
	}
	return best
}

func inferredAssignedSource(lines []string, start, sink int) string {
	assignment := regexp.MustCompile(`(?:^|\s)([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::=|=)`)
	for index := max(0, start+1); index < sink && index < len(lines); index++ {
		if !defaultFlowSourcePattern.MatchString(lines[index]) {
			continue
		}
		if match := assignment.FindStringSubmatch(lines[index]); len(match) > 1 {
			return match[1]
		}
	}
	return ""
}

func inferredSinkLine(lines []string, functionStartLine, findingLine int) int {
	target := findingLine - functionStartLine
	if target < 0 || target >= len(lines) {
		target = 0
	}
	best, bestDistance := -1, len(lines)+1
	for index, line := range lines {
		if nonExecutableEvidenceLine(line) || !executableSinkEvidence(line) {
			continue
		}
		distance := absInt(index - target)
		if index >= target {
			distance--
		}
		if distance < bestDistance {
			best, bestDistance = index, distance
		}
	}
	if best >= 0 {
		return best
	}
	return -1
}

func inferredPropagationNodes(lines []string, start, sink int, sourceName, filePath string, functionStartLine int, functionCode string) []ai.FindingChainNode {
	tainted := map[string]bool{sourceName: true}
	assignment := regexp.MustCompile(`(?:^|\s)([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::=|=)`)
	result := make([]ai.FindingChainNode, 0, 4)
	for index := max(0, start+1); index < sink && index < len(lines); index++ {
		line := strings.TrimSpace(lines[index])
		if line == "" {
			continue
		}
		usesTainted := false
		for name := range tainted {
			if regexp.MustCompile(`\b` + regexp.QuoteMeta(name) + `\b`).MatchString(line) {
				usesTainted = true
				break
			}
		}
		if !usesTainted {
			continue
		}
		match := assignment.FindStringSubmatch(line)
		if len(match) < 2 {
			continue
		}
		tainted[match[1]] = true
		name := inferredCallName(line)
		if name == "" {
			name = match[1]
		}
		result = append(result, inferredChainNode("propagation", name, filePath, functionStartLine+index, line, functionCode, functionStartLine))
		if len(result) >= 4 {
			break
		}
	}
	return result
}

func inferredCallName(line string) string {
	matches := regexp.MustCompile(`\b[A-Za-z_$][A-Za-z0-9_$]*(?:\.[A-Za-z_$][A-Za-z0-9_$]*)*\s*\(`).FindAllString(line, -1)
	for index := len(matches) - 1; index >= 0; index-- {
		name := strings.TrimSpace(strings.TrimSuffix(matches[index], "("))
		base := strings.ToLower(name[strings.LastIndex(name, ".")+1:])
		if base != "if" && base != "for" && base != "while" && base != "switch" && base != "catch" {
			return name
		}
	}
	return ""
}

func chainNodesFromDataFlow(dataFlow, filePath string, findingLine int, functionCode string, functionStartLine int) []ai.FindingChainNode {
	if strings.TrimSpace(dataFlow) == "" || strings.TrimSpace(functionCode) == "" {
		return nil
	}
	steps := splitDataFlowSteps(dataFlow)
	result := make([]ai.FindingChainNode, 0, len(steps))
	for index, step := range steps {
		evidence := flowStepEvidence(step)
		if evidence == "" || !flowEvidenceMatchesSource(evidence, functionCode) {
			continue
		}
		role := flowStepRole(step, index, len(steps))
		line := flowStepLine(step)
		if line < 1 {
			line = sourceLineForEvidence(functionCode, functionStartLine, evidence, findingLine)
		}
		result = append(result, ai.FindingChainNode{
			Role:              role,
			Name:              firstNonEmpty(flowStepName(step), role),
			FilePath:          filePath,
			Line:              line,
			Evidence:          evidence,
			FunctionCode:      functionCode,
			FunctionStartLine: functionStartLine,
		})
	}
	return result
}

func splitDataFlowSteps(dataFlow string) []string {
	value := strings.TrimSpace(dataFlow)
	if value == "" {
		return nil
	}
	parts := regexp.MustCompile(`\s*(?:→|->|=>)\s*`).Split(value, -1)
	if len(parts) == 1 {
		parts = strings.Split(value, "\n")
	}
	result := make([]string, 0, len(parts))
	for _, part := range parts {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			result = append(result, trimmed)
		}
	}
	return result
}

func flowStepRole(step string, index, total int) string {
	lower := strings.ToLower(step)
	switch {
	case strings.Contains(lower, "source") || strings.Contains(step, "污点源") || strings.Contains(step, "污点参数") || strings.Contains(step, "外部输入"):
		return "source"
	case strings.Contains(lower, "sink") || strings.Contains(step, "执行点") || strings.Contains(step, "执行函数") || strings.Contains(step, "危险函数"):
		return "sink"
	case strings.Contains(lower, "propagat") || strings.Contains(step, "传播") || strings.Contains(step, "中间"):
		return "propagation"
	case index == 0:
		return "source"
	case index == total-1:
		return "sink"
	default:
		return "propagation"
	}
}

func flowStepName(step string) string {
	trimmed := strings.TrimSpace(step)
	if colon := strings.IndexAny(trimmed, ":："); colon >= 0 {
		name := strings.TrimSpace(trimmed[:colon])
		name = strings.TrimSpace(strings.TrimSuffix(name, ")"))
		return name
	}
	return ""
}

func flowStepEvidence(step string) string {
	trimmed := strings.TrimSpace(step)
	if match := regexp.MustCompile("`([^`\\r\\n]+)`").FindStringSubmatch(trimmed); len(match) > 1 {
		return strings.TrimSpace(match[1])
	}
	colon := strings.IndexAny(trimmed, ":：")
	if colon < 0 || colon+1 >= len(trimmed) {
		return ""
	}
	evidence := strings.TrimSpace(trimmed[colon+1:])
	evidence = regexp.MustCompile(`\s+\([^)]*:\d+\)\s*$`).ReplaceAllString(evidence, "")
	evidence = regexp.MustCompile(`\s+\(line\s+\d+\)\s*$`).ReplaceAllString(evidence, "")
	evidence = strings.TrimSpace(strings.Trim(evidence, "`"))
	if !strings.ContainsAny(evidence, "(){}=;:@$.") && !regexp.MustCompile(`(?i)\b(return|new|select|query|write|read|open|exec|execute)\b`).MatchString(evidence) {
		return ""
	}
	return evidence
}

func flowStepLine(step string) int {
	patterns := []*regexp.Regexp{
		regexp.MustCompile(`(?i)\bline\s+(\d+)`),
		regexp.MustCompile(`:(\d+)\)?\s*$`),
	}
	for _, pattern := range patterns {
		match := pattern.FindStringSubmatch(step)
		if len(match) > 1 {
			var line int
			if _, err := fmt.Sscanf(match[1], "%d", &line); err == nil && line > 0 {
				return line
			}
		}
	}
	return 0
}

func flowEvidenceMatchesSource(evidence, functionCode string) bool {
	evidence = normalizeSourceText(evidence)
	if evidence == "" {
		return false
	}
	for _, line := range strings.Split(strings.ReplaceAll(functionCode, "\r\n", "\n"), "\n") {
		sourceLine := normalizeSourceText(line)
		if sourceLine != "" && (strings.Contains(sourceLine, evidence) || strings.Contains(evidence, sourceLine)) {
			return true
		}
	}
	return false
}

func sourceLineForEvidence(functionCode string, functionStartLine int, evidence string, fallback int) int {
	normalizedEvidence := normalizeSourceText(evidence)
	if normalizedEvidence == "" {
		return fallback
	}
	for index, line := range strings.Split(strings.ReplaceAll(functionCode, "\r\n", "\n"), "\n") {
		if sourceLine := normalizeSourceText(line); sourceLine != "" && strings.Contains(sourceLine, normalizedEvidence) {
			if functionStartLine > 0 {
				return functionStartLine + index
			}
		}
	}
	return fallback
}

func normalizeSourceText(value string) string {
	return strings.Join(strings.Fields(strings.TrimSpace(strings.Trim(value, "`"))), " ")
}
func normalizeFindingDimension(dimension, category string) string {
	dimension = strings.ToLower(strings.TrimSpace(dimension))
	switch dimension {
	case "security", "bug", "performance", "style", "maintainability":
		return dimension
	}
	value := strings.ToLower(category)
	switch {
	case strings.Contains(value, "performance") || strings.Contains(value, "slow") || strings.Contains(value, "性能"):
		return "performance"
	case strings.Contains(value, "style") || strings.Contains(value, "readability") || strings.Contains(value, "风格"):
		return "style"
	case strings.Contains(value, "maintain") || strings.Contains(value, "complexity") || strings.Contains(value, "维护"):
		return "maintainability"
	case strings.Contains(value, "bug") || strings.Contains(value, "correctness") || strings.Contains(value, "错误"):
		return "bug"
	default:
		return "security"
	}
}
func dataFlowHasSourceCode(dataFlow, sourceCode string) bool {
	flow := strings.TrimSpace(dataFlow)
	if flow == "" || strings.TrimSpace(sourceCode) == "" {
		return false
	}
	for _, line := range strings.Split(strings.ReplaceAll(sourceCode, "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(line)
		if len(trimmed) < 6 || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.Contains(flow, trimmed) {
			return true
		}
	}
	return false
}

func fixCodeHasSourceEvidence(fixCode, functionCode, snippet string) bool {
	fix := stripCodeFences(strings.TrimSpace(fixCode))
	source := strings.TrimSpace(firstNonEmpty(functionCode, snippet))
	if fix == "" || source == "" {
		return false
	}
	lower := strings.ToLower(fix)
	for _, marker := range []string{
		"example:",
		"use the full function body",
		"validate untrusted input",
		"apply the patch to the function",
		"refactor this code path",
		"暂无修复代码",
	} {
		if strings.Contains(lower, marker) {
			return false
		}
	}
	meaningfulLines := 0
	for _, line := range strings.Split(strings.ReplaceAll(fix, "\r\n", "\n"), "\n") {
		if strings.TrimSpace(line) != "" {
			meaningfulLines++
		}
	}
	if meaningfulLines < 2 || !codeShapeMatchesSource(fix, source) {
		return false
	}
	if normalizeSourceText(stripStandaloneComments(fix)) == normalizeSourceText(stripStandaloneComments(source)) {
		return false
	}

	names := sourceCallableNames(source)
	if len(names) > 0 {
		matched := false
		for _, name := range names {
			if regexp.MustCompile(`\b` + regexp.QuoteMeta(name) + `\s*\(`).MatchString(fix) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}

	identifierPattern := regexp.MustCompile(`[A-Za-z_][A-Za-z0-9_]{1,}`)
	sourceTokens := map[string]bool{}
	for _, token := range identifierPattern.FindAllString(source, -1) {
		sourceTokens[strings.ToLower(token)] = true
	}
	fixTokens := map[string]bool{}
	for _, token := range identifierPattern.FindAllString(fix, -1) {
		fixTokens[strings.ToLower(token)] = true
	}
	shared := 0
	for token := range fixTokens {
		if sourceTokens[token] {
			shared++
		}
	}
	return shared >= 3 && shared*2 >= len(fixTokens)
}

func stripStandaloneComments(value string) string {
	lines := strings.Split(strings.ReplaceAll(value, "\r\n", "\n"), "\n")
	result := make([]string, 0, len(lines))
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "# ") || strings.HasPrefix(trimmed, "-- ") {
			continue
		}
		result = append(result, line)
	}
	return strings.TrimSpace(strings.Join(result, "\n"))
}

func stripCodeFences(value string) string {
	lines := strings.Split(strings.ReplaceAll(value, "\r\n", "\n"), "\n")
	filtered := make([]string, 0, len(lines))
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "```") {
			continue
		}
		filtered = append(filtered, line)
	}
	return strings.TrimSpace(strings.Join(filtered, "\n"))
}

func sourceCallableNames(source string) []string {
	pattern := regexp.MustCompile(`\b([A-Za-z_$][A-Za-z0-9_$]*)\s*\(`)
	seen := map[string]bool{}
	names := make([]string, 0, 4)
	for _, match := range pattern.FindAllStringSubmatch(source, -1) {
		if len(match) < 2 {
			continue
		}
		name := match[1]
		switch strings.ToLower(name) {
		case "if", "for", "while", "switch", "catch", "try", "return", "new", "query", "write", "read", "open":
			continue
		}
		if !seen[name] {
			seen[name] = true
			names = append(names, name)
		}
	}
	return names
}

func codeShapeMatchesSource(fix, source string) bool {
	if strings.Contains(source, "{") && (!strings.Contains(fix, "{") || !strings.Contains(fix, "}")) {
		return false
	}
	if strings.Contains(source, "def ") && !strings.Contains(fix, "def ") {
		return false
	}
	if strings.Contains(source, "func ") && !strings.Contains(fix, "func ") {
		return false
	}
	return true
}

func modelChainNodesToAgent(raw string) []ai.FindingChainNode {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "null" {
		return nil
	}
	var nodes []ai.FindingChainNode
	if err := json.Unmarshal([]byte(raw), &nodes); err != nil {
		return nil
	}
	return nodes
}

func agentChainNodesJSON(nodes []ai.FindingChainNode) string {
	if len(nodes) == 0 {
		return "[]"
	}
	raw, err := json.Marshal(nodes)
	if err != nil {
		return "[]"
	}
	return string(raw)
}

func normalizeAgentVerificationStatus(status string) string {
	normalized := strings.ToLower(strings.TrimSpace(status))
	normalized = strings.ReplaceAll(normalized, "-", "_")
	normalized = strings.ReplaceAll(normalized, " ", "_")
	switch normalized {
	case "confirmed", "true_positive", "vulnerable", "likely_vulnerable":
		return "confirmed"
	case "rejected", "false_positive", "safe", "not_vulnerable":
		return "rejected"
	case "needs_review", "needs_manual_review", "review", "uncertain", "unknown", "inconclusive":
		return "needs_review"
	case "not_required", "skipped":
		return "not_required"
	case "unverified":
		return "unverified"
	default:
		return ""
	}
}

func normalizeAgentFindingStatus(status string) string {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "open", "confirmed", "fixed", "false_positive", "ignored":
		return strings.ToLower(strings.TrimSpace(status))
	default:
		return ""
	}
}

func statusFromAgentVerification(status, verificationStatus string) string {
	switch normalizeAgentVerificationStatus(verificationStatus) {
	case "confirmed":
		return "confirmed"
	case "rejected":
		return "false_positive"
	default:
		return normalizeAgentFindingStatus(status)
	}
}

func cleanAgentFilePath(filePath string) string {
	cleaned := strings.TrimSpace(filePath)
	if strings.HasPrefix(strings.ToLower(cleaned), "file:") {
		cleaned = strings.TrimSpace(cleaned[5:])
	}
	cleaned = strings.Trim(cleaned, "`\"'")
	if marker := strings.LastIndex(cleaned, " (part "); marker > 0 && strings.HasSuffix(cleaned, ")") {
		cleaned = cleaned[:marker]
	}
	return filepath.ToSlash(cleaned)
}

func resolveFindingPath(rootPath, filePath string) (string, bool) {
	cleanPath := filepath.Clean(filepath.FromSlash(filePath))
	var candidate string
	if filepath.IsAbs(cleanPath) {
		candidate = cleanPath
	} else {
		candidate = filepath.Join(rootPath, cleanPath)
	}

	absRoot, rootErr := filepath.Abs(rootPath)
	absCandidate, candidateErr := filepath.Abs(candidate)
	if rootErr != nil || candidateErr != nil {
		return "", false
	}
	realRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return "", false
	}
	realCandidate, err := filepath.EvalSymlinks(absCandidate)
	if err != nil {
		return "", false
	}

	rel, err := filepath.Rel(realRoot, realCandidate)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return "", false
	}

	info, err := os.Stat(realCandidate)
	if err != nil || info.IsDir() {
		return "", false
	}
	return realCandidate, true
}

func codeSnippetForFinding(filePath string, line int) (string, int) {
	content, reason := readAuditableSource(filePath)
	if reason != "" || len(content) == 0 {
		return "", line
	}
	return codeSnippet(strings.Split(string(content), "\n"), line, 2)
}

func codeSnippetForFindingLine(filePath string, line int) string {
	snippet, _ := codeSnippetForFinding(filePath, line)
	return snippet
}

func functionCodeForFinding(filePath string, line int) string {
	code, _ := functionCodeForFindingWithStart(filePath, line)
	return code
}

func functionCodeForFindingWithStart(filePath string, line int) (string, int) {
	content, reason := readAuditableSource(filePath)
	if reason != "" || len(content) == 0 {
		return "", line
	}
	lines := strings.Split(string(content), "\n")
	return functionCodeFromSourceLines(filePath, lines, line)
}

func functionCodeFromSourceLines(filePath string, lines []string, line int) (string, int) {
	if len(lines) == 0 {
		return "", line
	}
	if source := extractCompleteFunctionSource(filePath, strings.Join(lines, "\n"), 1, line, true); source.Status == "complete" {
		return source.Code, source.StartLine
	}
	if line < 1 {
		line = 1
	}
	if line > len(lines) {
		line = len(lines)
	}
	if isPythonLikeFile(filePath) {
		if block, start := pythonBlockAroundLineWithStart(lines, line); block != "" {
			return block, start
		}
	}
	if block, start := braceBlockAroundLineWithStart(lines, line); block != "" && strings.Contains(block, "{") {
		return block, start
	}
	start := line - 12
	if start < 1 {
		start = 1
	}
	end := line + 12
	if end > len(lines) {
		end = len(lines)
	}
	return strings.Join(lines[start-1:end], "\n"), start
}

func isPythonLikeFile(filePath string) bool {
	ext := strings.ToLower(filepath.Ext(filePath))
	return ext == ".py" || ext == ".rb"
}

func pythonBlockAroundLine(lines []string, line int) string {
	block, _ := pythonBlockAroundLineWithStart(lines, line)
	return block
}

func pythonBlockAroundLineWithStart(lines []string, line int) (string, int) {
	idx := line - 1
	start := idx
	headerRe := regexp.MustCompile(`^\s*(async\s+def|def|class)\s+`)
	for i := idx; i >= 0 && idx-i <= 120; i-- {
		if headerRe.MatchString(lines[i]) {
			start = i
			break
		}
	}
	baseIndent := leadingSpaces(lines[start])
	end := start
	for i := start + 1; i < len(lines) && i-start <= 260; i++ {
		trimmed := strings.TrimSpace(lines[i])
		if trimmed != "" && leadingSpaces(lines[i]) <= baseIndent && headerRe.MatchString(lines[i]) {
			break
		}
		if trimmed != "" && leadingSpaces(lines[i]) < baseIndent {
			break
		}
		end = i
	}
	return strings.Join(lines[start:end+1], "\n"), start + 1
}

func braceBlockAroundLine(lines []string, line int) string {
	block, _ := braceBlockAroundLineWithStart(lines, line)
	return block
}

// braceBlockAroundLineWithStart returns the enclosing function/method rather
// than the nearest nested try/catch/if block. The returned text is copied from
// the scanned source file and therefore remains source-backed evidence.
func braceBlockAroundLineWithStart(lines []string, line int) (string, int) {
	idx := line - 1
	if idx < 0 || idx >= len(lines) {
		return "", line
	}

	openStack := make([]int, 0, 8)
	for i := 0; i <= idx; i++ {
		for _, r := range lines[i] {
			switch r {
			case '{':
				openStack = append(openStack, i)
			case '}':
				if len(openStack) > 0 {
					openStack = openStack[:len(openStack)-1]
				}
			}
		}
	}

	start := -1
	for i := len(openStack) - 1; i >= 0; i-- {
		if candidate := functionHeaderStart(lines, openStack[i]); candidate >= 0 {
			start = candidate
			break
		}
	}
	if start < 0 {
		if len(openStack) > 0 {
			start = openStack[len(openStack)-1]
		} else {
			start = idx
		}
	}

	depth := 0
	seenOpen := false
	end := start
	for i := start; i < len(lines); i++ {
		for _, r := range lines[i] {
			switch r {
			case '{':
				depth++
				seenOpen = true
			case '}':
				if depth > 0 {
					depth--
				}
			}
		}
		end = i
		if seenOpen && depth == 0 && i >= idx {
			break
		}
	}
	return strings.Join(lines[start:end+1], "\n"), start + 1
}

func functionHeaderStart(lines []string, openLine int) int {
	for start := openLine; start >= 0 && openLine-start <= 20; start-- {
		header := strings.TrimSpace(strings.Join(lines[start:openLine+1], " "))
		if isFunctionHeader(header) {
			return start
		}
	}
	return -1
}

func isFunctionHeader(header string) bool {
	trimmed := strings.TrimSpace(header)
	if trimmed == "" {
		return false
	}
	lower := strings.ToLower(strings.TrimSpace(strings.TrimLeft(trimmed, "} \t")))
	for _, keyword := range []string{"if", "for", "while", "switch", "catch", "try", "else", "finally", "do", "synchronized"} {
		if strings.HasPrefix(lower, keyword+" ") || strings.HasPrefix(lower, keyword+"(") {
			return false
		}
	}
	if strings.Contains(lower, " class ") && !strings.Contains(lower, "(") {
		return false
	}
	if !strings.Contains(trimmed, "(") && !strings.Contains(trimmed, "=>") {
		return false
	}
	return strings.Contains(lower, "func ") || strings.Contains(lower, "function ") ||
		strings.Contains(lower, "def ") || strings.Contains(trimmed, "=>") ||
		strings.Contains(trimmed, ")")
}

func leadingSpaces(line string) int {
	count := 0
	for _, r := range line {
		if r == ' ' {
			count++
			continue
		}
		if r == '\t' {
			count += 4
			continue
		}
		break
	}
	return count
}

func defaultDataFlow(category, title, filePath string, line int) string {
	name := firstNonEmpty(category, title, "security finding")
	return fmt.Sprintf("入口/外部输入需要沿调用链追踪；当前命中点位于 %s:%d，规则或工具将其识别为 %s。请结合完整函数查看输入是否流入危险 sink。", filePath, line, name)
}

func defaultPOC(category, title, filePath string, line int) string {
	name := firstNonEmpty(category, title, "finding")
	return fmt.Sprintf("验证思路：定位 %s:%d 的 %s 代码路径，构造能到达该函数的最小请求或输入；先使用正常输入确认路径可达，再替换为对应漏洞类型的边界 payload，观察是否触发危险函数、异常回显、越权结果或敏感数据访问。", filePath, line, name)
}

func isExternalToolScanner(scannerName string) bool {
	switch strings.ToLower(strings.TrimSpace(scannerName)) {
	case "semgrep", "joern", "bandit", "gitleaks", "trufflehog", "trivy", "osv-scanner", "npm-audit", "pip-audit", "gosec":
		return true
	default:
		return false
	}
}

func externalToolDataFlow(tool, filePath string, line int, code string) string {
	statement := strings.TrimSpace(code)
	if statement == "" {
		statement = "<工具未返回源代码片段>"
	}
	return fmt.Sprintf("工具证据（%s）：%s:%d\n实际代码语句：\n%s\n该外部工具尚未证明从输入源到危险点的完整传播关系，需要结合 LLM 或人工复核调用链。", tool, filePath, line, statement)
}

func agentFindingKey(filePath string, line int, title string) string {
	return strings.ToLower(strings.TrimSpace(filepath.ToSlash(filePath))) + "|" +
		fmt.Sprintf("%d", line) + "|" +
		strings.ToLower(strings.TrimSpace(title))
}

func agentModelFindingKey(finding models.Finding) string {
	identity := firstNonEmpty(finding.CWE, finding.Category, finding.Title)
	if isTrivyFinding(finding) {
		identity = "trivy:" + firstNonEmpty(ToolRuleIDFromEvidence(finding.EvidenceJSON), finding.Title)
	}
	return agentFindingKey(finding.FilePath, finding.LineNumber, identity)
}

func legacyDefaultDataFlowDetailed(category, title, filePath string, line int) string {
	name := firstNonEmpty(category, title, "security finding")
	text := strings.ToLower(category + " " + title)
	switch {
	case strings.Contains(text, "sql"):
		return fmt.Sprintf("Source(污点参数): HTTP 请求参数/请求体输入 (外部用户可控)\n→ Propagation(传播函数): 参数传入字符串拼接构造 SQL 语句 (%s:%d)\n→ Sink(执行函数): database.Query/Exec 执行拼接的 SQL 语句 (%s:%d)\n验证要点: 用户可控数据是否未经参数化绑定直接进入 SQL 查询。", filePath, line, filePath, line)
	case strings.Contains(text, "xss"):
		return fmt.Sprintf("Source(污点参数): HTTP 请求参数/存储的数据 (外部用户可控)\n→ Propagation(传播函数): 数据传入模板渲染或响应输出 (%s:%d)\n→ Sink(执行函数): HTTP 响应输出到浏览器执行 (%s:%d)\n验证要点: 输出编码是否匹配 HTML/JS 上下文。", filePath, line, filePath, line)
	case strings.Contains(text, "command"):
		return fmt.Sprintf("Source(污点参数): HTTP 请求/命令行输入 (外部用户可控)\n→ Propagation(传播函数): 参数传入命令拼接构造 (%s:%d)\n→ Sink(执行函数): exec.Command/system 执行拼接的命令 (%s:%d)\n验证要点: 不可信输入是否能改变可执行文件名、参数、shell 元字符或文件路径。", filePath, line, filePath, line)
	case strings.Contains(text, "path") || strings.Contains(text, "file"):
		return fmt.Sprintf("Source(污点参数): 外部文件名/路径输入 (外部用户可控)\n→ Propagation(传播函数): 路径拼接/open/read/write 操作 (%s:%d)\n→ Sink(执行函数): 文件系统访问 (%s:%d)\n验证要点: 是否做了路径规范化检查和基目录限制。", filePath, line, filePath, line)
	case strings.Contains(text, "redirect"):
		return fmt.Sprintf("Source(污点参数): HTTP 请求参数 (外部用户可控)\n→ Propagation(传播函数): 参数传入重定向目标构造 (%s:%d)\n→ Sink(执行函数): HTTP 重定向执行 (%s:%d)\n验证要点: 是否有白名单检查和同源限制。", filePath, line, filePath, line)
	case strings.Contains(text, "secret") || strings.Contains(text, "token") || strings.Contains(text, "password"):
		return fmt.Sprintf("Source(污点参数): 硬编码或日志记录的敏感值\n→ Propagation(传播函数): 敏感值写入源码/构建产物/运行时日志 (%s:%d)\n→ Sink(执行函数): 敏感信息暴露 (%s:%d)\n验证要点: 值是否为真实敏感数据，若已暴露需轮换。", filePath, line, filePath, line)
	default:
		return fmt.Sprintf("Source(污点参数): 外部输入或敏感状态 (外部用户可控)\n→ Propagation(传播函数): 数据经过代码路径传播 (%s:%d)\n→ Sink(执行函数): %s 危险操作或策略违规 (%s:%d)\n验证要点: 使用完整函数体确认 Source、Propagation 变量和 Sink。", filePath, line, name, filePath, line)
	}
}

var (
	defaultFlowSourcePattern     = regexp.MustCompile(`(?i)(@Request(?:Param|Body|Header|Part)|@PathVariable|HttpServletRequest|getParameter\s*\(|\b(?:req|request)\.(?:query|body|params|headers|cookies)\b|\b(?:request|flask\.request)\.(?:args|form|json|files|headers|cookies)\b|\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b|\b(?:r\.URL\.Query|c\.Query|FormValue|os\.Args|process\.env)\b)`)
	defaultFlowAssignmentPattern = regexp.MustCompile(`(?i)(:=|=|return\b|\b(?:trim|parse|convert|normalize|bind|decode|validate|filter|map)\w*\s*\()`)
	defaultFlowSinkPattern       = regexp.MustCompile(`(?i)(query|exec|execute|write|read|open|redirect|send|delete|update|save|create|parse|load|eval|authorize|antMatchers|requestMatchers|permitAll|hasRole|hasAuthority|csrf|sessionManagement|logout|selectById|getById|findById|deleteById|updateById)`)
)

type defaultFlowEvidence struct {
	code string
	line int
}

// defaultDataFlowDetailed only emits code that can be found in the supplied source.
// The old implementation generated a prose Source/Propagation/Sink triad and reused
// the finding location for every item, which made unrelated steps look identical.
func defaultDataFlowDetailed(category, title, filePath string, line int, sourceCode ...string) string {
	code := ""
	for _, candidate := range sourceCode {
		if strings.TrimSpace(candidate) != "" {
			code = strings.ReplaceAll(candidate, "\r\n", "\n")
			break
		}
	}
	if strings.TrimSpace(code) == "" {
		return ""
	}

	lines := strings.Split(code, "\n")
	fullFile := line > 0 && line <= len(lines)
	sourceIndex := -1
	for index, sourceLine := range lines {
		if defaultFlowSourcePattern.MatchString(sourceLine) {
			sourceIndex = index
			break
		}
	}

	sinkIndex := -1
	if fullFile {
		sinkIndex = nearestFlowCodeLine(lines, line-1)
	} else {
		categoryText := strings.ToLower(category + " " + title)
		for index, sourceLine := range lines {
			if defaultFlowSinkPattern.MatchString(sourceLine) ||
				(strings.Contains(categoryText, "auth") && strings.Contains(strings.ToLower(sourceLine), "http")) {
				sinkIndex = index
			}
		}
	}
	if fullFile && sinkIndex >= 0 {
		// Keep the source search in the same nearby code path. A repository can
		// contain many unrelated request handlers before the finding location.
		sourceIndex = -1
		for index := sinkIndex - 1; index >= 0 && sinkIndex-index <= 120; index-- {
			if defaultFlowSourcePattern.MatchString(lines[index]) {
				sourceIndex = index
				break
			}
		}
	}

	var steps []defaultFlowEvidence
	sourceAdded := false
	if sourceIndex >= 0 && (sinkIndex < 0 || sourceIndex <= sinkIndex) {
		steps = append(steps, defaultFlowEvidence{code: lines[sourceIndex], line: sourceLineNumber(fullFile, line, sourceIndex)})
		sourceAdded = true
	}
	if sourceIndex >= 0 && sinkIndex > sourceIndex+1 {
		for index := sourceIndex + 1; index < sinkIndex; index++ {
			if defaultFlowAssignmentPattern.MatchString(lines[index]) && strings.TrimSpace(lines[index]) != "" {
				steps = append(steps, defaultFlowEvidence{code: lines[index], line: sourceLineNumber(fullFile, line, index)})
				break
			}
		}
	}
	if sinkIndex >= 0 {
		sink := defaultFlowEvidence{code: lines[sinkIndex], line: sourceLineNumber(fullFile, line, sinkIndex)}
		if len(steps) == 0 || strings.TrimSpace(steps[len(steps)-1].code) != strings.TrimSpace(sink.code) {
			steps = append(steps, sink)
		}
	}

	if len(steps) == 0 {
		for index, sourceLine := range lines {
			trimmed := strings.TrimSpace(sourceLine)
			if trimmed != "" && !strings.HasPrefix(trimmed, "//") && !strings.HasPrefix(trimmed, "#") {
				steps = append(steps, defaultFlowEvidence{code: sourceLine, line: sourceLineNumber(fullFile, line, index)})
				break
			}
		}
	}
	if len(steps) == 0 {
		return ""
	}

	roles := make([]string, 0, len(steps))
	if sourceAdded {
		roles = append(roles, "Source(污点参数)")
		if len(steps) == 2 {
			roles = append(roles, "Sink(执行函数)")
		} else if len(steps) >= 3 {
			roles = append(roles, "Propagation(传播函数)", "Sink(执行函数)")
		}
	} else if sinkIndex >= 0 {
		roles = append(roles, "Sink(执行函数)")
	} else {
		roles = append(roles, "实际代码")
	}

	parts := make([]string, 0, len(steps))
	for index, step := range steps {
		role := "实际代码"
		if index < len(roles) {
			role = roles[index]
		}
		literal := strings.ReplaceAll(strings.TrimSpace(step.code), "`", "'")
		location := strings.TrimSpace(filePath)
		if step.line > 0 {
			location = fmt.Sprintf("%s:%d", location, step.line)
		}
		parts = append(parts, fmt.Sprintf("%s: `%s` (%s)", role, literal, location))
	}
	return strings.Join(parts, "\n-> ")
}

func sourceLineNumber(fullFile bool, findingLine, index int) int {
	if fullFile {
		return index + 1
	}
	return 0
}

func nearestFlowCodeLine(lines []string, index int) int {
	if index >= 0 && index < len(lines) && strings.TrimSpace(lines[index]) != "" {
		return index
	}
	for offset := 1; offset < len(lines); offset++ {
		for _, candidate := range []int{index - offset, index + offset} {
			if candidate >= 0 && candidate < len(lines) && strings.TrimSpace(lines[candidate]) != "" {
				return candidate
			}
		}
	}
	return -1
}

func agentConfidence(confidence float64) float64 {
	if confidence <= 0 || confidence > 1 {
		return 0.6
	}
	return confidence
}

// scanFileWithRules 使用规则扫描单个文件
func scanFileWithRules(filePath, realFilePath, content string, rules []models.AuditRule) []models.Finding {
	var findings []models.Finding
	if strings.TrimSpace(content) == "" || len(rules) == 0 {
		return findings
	}

	lines := strings.Split(content, "\n")
	offsets := lineOffsets(content)
	executable := vueSourceRegions(filePath, content, false)

	for _, rule := range rules {
		if !auditRuleAppliesToFile(rule, filePath) {
			continue
		}
		ruleType := strings.ToLower(strings.TrimSpace(rule.RuleType))
		if ruleType != "" && ruleType != "regex" && ruleType != "hybrid" {
			continue
		}

		pattern := strings.TrimSpace(rule.Pattern)
		if pattern == "" {
			continue
		}

		re, err := regexp.Compile(pattern)
		if err != nil {
			log.Printf("invalid audit rule regex %q (%s): %v", rule.Name, rule.ID, err)
			continue
		}

		matches := re.FindAllStringIndex(ruleOperationRegions(filePath, content, executable, normalizeCWEValue(rule.CWE)), -1)
		if len(matches) == 0 {
			continue
		}

		seenLines := make(map[int]bool)
		for _, loc := range matches {
			if len(loc) != 2 {
				continue
			}
			if nonExecutableRuleMatch(filePath, content, executable, normalizeCWEValue(rule.CWE), loc[0]) {
				continue
			}
			line := lineForOffset(offsets, loc[0])
			if line < 1 || line > len(lines) || shouldSkipSinkDiscoveryLine(lines[line-1]) {
				continue
			}
			if seenLines[line] {
				continue
			}
			seenLines[line] = true

			endOffset := loc[1] - 1
			if endOffset < loc[0] {
				endOffset = loc[0]
			}
			endLine := lineForOffset(offsets, endOffset)
			snippet, snippetEndLine := codeSnippet(lines, line, 2)
			if snippetEndLine > endLine {
				endLine = snippetEndLine
			}

			functionCode := functionCodeForFinding(firstNonEmpty(realFilePath, filePath), line)
			fixCode := defaultFixCode(rule, functionCode, snippet)
			findings = append(findings, models.Finding{
				FilePath:     filePath,
				LineNumber:   line,
				EndLine:      endLine,
				Severity:     normalizeRuleSeverity(rule.Severity),
				Category:     firstNonEmpty(rule.Category, "规则扫描"),
				Title:        firstNonEmpty(rule.Name, "规则命中"),
				Scanner:      "rule:" + firstNonEmpty(rule.Name, rule.Category, "regex"),
				Description:  findingDescription(rule, filePath, line),
				DataFlow:     defaultDataFlowDetailed(rule.Category, rule.Name, filePath, line, content),
				CodeSnippet:  snippet,
				FunctionCode: functionCode,
				Suggestion:   findingSuggestion(rule),
				FixCode:      fixCode,
				POC:          defaultPOC(rule.Category, rule.Name, filePath, line),
				CWE:          rule.CWE,
				Status:       "open",
				Confidence:   0.7,
			})
		}
	}

	return findings
}

func prepareSeedFindings(task *models.ScanTask, findings []models.Finding) []models.Finding {
	return mergeScanFindings(normalizeCandidateFindings(task, findings))
}

func finalizeQuickCandidateFindings(db *gorm.DB, task *models.ScanTask, sourcePrefix string, findings []models.Finding) ([]models.Finding, error) {
	if activeScanCancelled(task) {
		return nil, errScanCancelled
	}
	findings = filterFindingsBySelectedDimensions(task, findings)
	candidates := prepareSeedFindings(task, findings)
	if len(candidates) == 0 {
		return nil, nil
	}
	candidates = prefixSourceFindings(db, candidates, sourcePrefix)
	candidates = applyFindingEvidenceContract(candidates)
	var err error
	candidates, _, err = applyExactAutomatedVerdictKnowledge(db, task, candidates)
	if err != nil {
		return nil, err
	}
	candidates, err = applyFindingReviewKnowledge(db, task, candidates)
	if err != nil {
		return nil, err
	}
	candidates, err = applyFindingSuppressionRules(db, task, candidates)
	if err != nil {
		return nil, err
	}
	candidates, err = applySimilarFalsePositiveSuppression(db, task, candidates)
	if err != nil {
		return nil, err
	}
	candidates, err = applyFindingEvidenceBreakdown(db, task, candidates)
	if err != nil {
		return nil, err
	}
	candidates = restoreToolFindingPresentations(candidates)
	candidates, err = generateScanFindingRepairs(db, task, candidates)
	if err != nil {
		return nil, err
	}
	return saveFinalFindings(db, task, candidates)
}
func prepareCandidateFindings(db *gorm.DB, task *models.ScanTask, codePath string, findings []models.Finding) []models.Finding {
	if len(findings) == 0 || activeScanCancelled(task) {
		return nil
	}
	candidates := normalizeCandidateFindings(task, findings)
	if activeScanCancelled(task) {
		return nil
	}
	candidates = validateFindingsWithSandbox(db, task, codePath, candidates)
	if activeScanCancelled(task) {
		return nil
	}
	// Code-SAG works on logical candidates, not duplicate copies from rule,
	// sandbox, and AI sources. Agent scans normally completed this stage before
	// Analyzer so running it again here would rebuild the same graph and could
	// make wall-clock load affect results. Legacy/resumed tasks without the
	// pre-analysis checkpoint retain the finalization fallback.
	candidates = mergeScanFindings(candidates)
	recordAgentFindingSetCheckpoint(db, task, "verification", "pre_code_sag", candidates)
	if !agentPreAnalysisCodeSagComplete(db, task) {
		candidates = enrichFindingsWithCodeSAG(db, task, codePath, candidates)
	}

	// Re-run the merge after enrichment so any newly completed semantic
	// evidence is normalized consistently before the evidence contract.
	candidates = mergeScanFindings(candidates)
	recordAgentFindingSetCheckpoint(db, task, "verification", "post_code_sag", candidates)

	return candidates
}

func findingChainNodeTotal(findings []models.Finding) int {
	total := 0
	for _, finding := range findings {
		total += chainNodeCount(finding.ChainNodes)
	}
	return total
}

func agentPreAnalysisCodeSagComplete(db *gorm.DB, task *models.ScanTask) bool {
	if db == nil || task == nil || task.ScanType != "agent" || strings.TrimSpace(task.ID) == "" {
		return false
	}
	var count int64
	if err := db.Model(&models.AgentCheckpoint{}).
		Where("task_id = ? AND agent_id = ? AND phase = ?", task.ID, "code_sag_pre_analysis", "verification").
		Count(&count).Error; err != nil {
		return false
	}
	return count > 0
}

func finalizeCandidateFindings(db *gorm.DB, task *models.ScanTask, codePath, sourcePrefix string, findings []models.Finding) ([]models.Finding, error) {
	if activeScanCancelled(task) {
		return nil, errScanCancelled
	}
	findings = filterFindingsBySelectedDimensions(task, findings)
	// Deterministic part of tool triage for paths where the AI stage did not
	// run (or failed); idempotent when it already ran.
	var triageFiles []string
	if findingsNeedDependencyReachability(findings) {
		triageFiles, _ = collectFiles(codePath, "", task.Config)
	}
	findings, _ = triageDeterministicToolFindings(codePath, triageFiles, findings, toolTriageOptions{})
	if triageFiles == nil {
		triageFiles, _ = collectFiles(codePath, "", task.Config)
	}
	noopSanitizers := buildNoopSanitizerIndex(codePath, triageFiles)
	candidates := prepareCandidateFindings(db, task, codePath, findings)
	if len(candidates) == 0 || activeScanCancelled(task) {
		if activeScanCancelled(task) {
			return nil, errScanCancelled
		}
		return nil, nil
	}
	for index := range candidates {
		candidates[index] = archiveFindingRepairSource(codePath, candidates[index])
	}
	// Re-derive claimed flows from the original source before the evidence
	// contract and persistence (paths are still repository-relative here).
	proofModels := loadSecurityModelLibrary(db, task.ProjectID, codePath)
	candidates, _ = applyAnalystPathRules(candidates, proofModels)
	var proofCounts map[string]int
	candidates, proofCounts = applyChainProofs(codePath, candidates, proofModels, noopSanitizers)
	if len(proofCounts) > 0 {
		recordAgentCheckpoint(db, task.ID, "chain_proof", "Deterministic Chain Proof", "verification", proofCounts[proofStatusVerified], map[string]interface{}{"version": chainProofVersion, "counts": proofCounts})
		if proofCounts["downgraded"] > 0 {
			recordScanNotice(db, task, fmt.Sprintf("确定性链路检查将 %d 个模型确认的发现降为待复核：引用节点不在源码中、经过净化函数或函数内无数据流；断点已写入缺失证据。", proofCounts["downgraded"]))
		}
	}
	var integrityCounts map[string]int
	candidates, integrityCounts = applyRejectionIntegrityGuard(codePath, candidates, noopSanitizers)
	if integrityCounts["reopened"] > 0 {
		recordAgentCheckpoint(db, task.ID, "rejection_integrity", "Rejection Integrity Guard", "verification", integrityCounts["reopened"], map[string]interface{}{"policy": rejectionIntegrityPolicy, "counts": integrityCounts, "noop_sanitizers": len(noopSanitizers.facts())})
		recordScanNotice(db, task, fmt.Sprintf("驳回完整性检查重新打开 %d 个模型驳回的候选：附近源码含面向审计模型的指令 %d 个、仅以注释作为防御 %d 个、引用了空操作净化函数 %d 个。", integrityCounts["reopened"], integrityCounts[rejectionReasonInjection], integrityCounts[rejectionReasonCommentGuard], integrityCounts[rejectionReasonNoopDefense]))
	}
	candidates = prefixSourceFindings(db, candidates, sourcePrefix)
	if activeScanCancelled(task) {
		return nil, errScanCancelled
	}
	evidencePolicy := agentAutomatedEvidenceReviewPolicy(db, task)
	autoRejectEligible := 0
	for _, finding := range candidates {
		if evidencePolicy.autoRejectUnprovenForFinding(finding) {
			autoRejectEligible++
		}
	}
	log.Printf("[Scan %s] final evidence gate started: auto_reject_unproven=%t source_scope_complete=%t candidate_auto_reject_eligible=%d/%d uncovered_source_files=%d",
		task.ID, evidencePolicy.AutoRejectUnproven, evidencePolicy.SourceScopeComplete,
		autoRejectEligible, len(candidates), len(evidencePolicy.UncoveredSourceFiles))
	candidates = applyFindingEvidenceContractWithPolicy(candidates, evidencePolicy)
	blockedEvidence := 0
	for _, candidate := range candidates {
		if normalizeAgentVerificationStatus(candidate.VerificationStatus) == "needs_review" && findingHasAutomatedVerificationFailure(candidate) {
			blockedEvidence++
		}
	}
	if blockedEvidence > 0 {
		recordScanWarning(db, task, fmt.Sprintf("%d 个候选的自动补证尚未完成：%s。这些候选不是已确认漏洞，也不能按误报处理；请按补证轨迹区分检索缺口与执行失败。", blockedEvidence, automatedEvidenceGapSummary(candidates)))
	}
	recordAgentFindingSetCheckpoint(db, task, "verification", "final_evidence_contract", candidates)
	var err error
	if scanLLMExecutionMode(task) != "stability" {
		var cacheStats exactVerdictCacheStats
		candidates, cacheStats, err = applyExactAutomatedVerdictKnowledge(db, task, candidates)
		if err != nil {
			return nil, err
		}
		if cacheStats.Eligible > 0 {
			recordAgentCheckpoint(db, task.ID, "verdict_cache", "P2 Exact Verdict Cache", "verification", cacheStats.Matched, map[string]interface{}{
				"eligible": cacheStats.Eligible, "matched": cacheStats.Matched,
				"confirmed": cacheStats.Confirmed, "rejected": cacheStats.Rejected,
				"source_fingerprint": scanTaskSourceFingerprint(task),
			})
		}
	} else {
		recordAgentCheckpoint(db, task.ID, "verdict_cache", "Stability Mode", "verification", 0, map[string]interface{}{
			"execution_mode": "stability", "exact_verdict_cache_disabled": true,
		})
	}
	recordAgentFindingSetCheckpoint(db, task, "verification", "final_exact_verdict_cache", candidates)
	candidates, err = applyFindingReviewKnowledge(db, task, candidates)
	if err != nil {
		return nil, err
	}
	recordAgentFindingSetCheckpoint(db, task, "verification", "final_review_knowledge", candidates)
	candidates, err = applyFindingSuppressionRules(db, task, candidates)
	if err != nil {
		return nil, err
	}
	recordAgentFindingSetCheckpoint(db, task, "verification", "final_suppression_rules", candidates)
	candidates, err = applySimilarFalsePositiveSuppression(db, task, candidates)
	if err != nil {
		return nil, err
	}
	recordAgentFindingSetCheckpoint(db, task, "verification", "final_similar_suppression", candidates)
	candidates, err = applyFindingEvidenceBreakdown(db, task, candidates)
	if err != nil {
		return nil, err
	}
	candidates = restoreToolFindingPresentations(candidates)
	recordAgentFindingSetCheckpoint(db, task, "verification", "pre_persistence", candidates)
	candidates, err = generateScanFindingRepairs(db, task, candidates)
	if err != nil {
		return nil, err
	}
	return saveFinalFindings(db, task, candidates)
}

func filterFindingsBySelectedDimensions(task *models.ScanTask, findings []models.Finding) []models.Finding {
	if task == nil || len(findings) == 0 {
		return findings
	}
	selected := selectedScanDimensions(task.Config)
	if len(selected) == len(supportedScanDimensions) {
		return findings
	}
	filtered := make([]models.Finding, 0, len(findings))
	for _, finding := range findings {
		dimension := normalizeFindingDimension(finding.Dimension, finding.Category)
		if selected[dimension] {
			filtered = append(filtered, finding)
		}
	}
	return filtered
}
func ensureFindingChainNodes(finding models.Finding) string {
	if !findingNeedsSourceFlow(finding) {
		return "[]"
	}
	finding = guardCandidateResources(finding)
	nodes := modelChainNodesToAgent(finding.ChainNodes)
	if len(nodes) == 0 {
		nodes = chainNodesFromDataFlow(finding.DataFlow, finding.FilePath, finding.LineNumber, finding.FunctionCode, estimatedFunctionStartLine(finding))
	}
	functionStartLine := estimatedFunctionStartLine(finding)
	for index := range nodes {
		nodes[index].FilePath = firstNonEmpty(nodes[index].FilePath, finding.FilePath)
		if nodes[index].Line < 1 {
			nodes[index].Line = finding.LineNumber
		}
		if strings.TrimSpace(nodes[index].FunctionCode) == "" {
			nodes[index].FunctionCode = finding.FunctionCode
			nodes[index].FunctionStartLine = functionStartLine
		}
	}
	nodes = repairFindingNodeEvidenceFromSource(nodes)
	inferred := inferFunctionChainNodes(finding.FunctionCode, functionStartLine, finding.FilePath, finding.LineNumber)
	nodes = completeFindingChainNodes(nodes, inferred)
	key, _ := findingTaxonomy(finding)
	nodes = repairFindingSinkNodes(nodes, inferred, key)
	nodes = validateFindingChainNodes(nodes, finding.FunctionCode, functionStartLine, finding.FilePath, finding.LineNumber)
	return agentChainNodesJSON(nodes)
}

func estimatedFunctionStartLine(finding models.Finding) int {
	if strings.TrimSpace(finding.FunctionCode) == "" || finding.LineNumber < 1 {
		return max(1, finding.LineNumber)
	}
	linePattern := regexp.MustCompile(`(?m)^\s*` + regexp.QuoteMeta(fmt.Sprintf("%d", finding.LineNumber)) + `\s*\|\s*(.*)$`)
	match := linePattern.FindStringSubmatch(finding.CodeSnippet)
	if len(match) < 2 {
		return finding.LineNumber
	}
	target := normalizeSourceText(match[1])
	for index, line := range strings.Split(strings.ReplaceAll(finding.FunctionCode, "\r\n", "\n"), "\n") {
		if source := normalizeSourceText(line); source != "" && source == target {
			return max(1, finding.LineNumber-index)
		}
	}
	return finding.LineNumber
}
func normalizeCandidateFindings(task *models.ScanTask, findings []models.Finding) []models.Finding {
	return normalizeCandidateFindingsObserved(task, findings, nil)
}
func normalizeCandidateFindingsObserved(task *models.ScanTask, findings []models.Finding, progress func(int)) []models.Finding {
	normalized := make([]models.Finding, 0, len(findings))
	for i, finding := range findings {
		if progress != nil {
			progress(i)
		} // all preceding inputs, including filtered ones, are finished
		finding = guardCandidateResources(finding)
		finding = RestoreToolFindingPresentation(finding)
		if strings.TrimSpace(finding.FilePath) == "" && strings.TrimSpace(finding.Title) == "" {
			continue
		}
		finding.ID = ""
		if task != nil {
			finding.ScanTaskID = task.ID
			finding.ProjectID = task.ProjectID
		}
		finding.FilePath = normalizeRelativePath(finding.FilePath)
		finding.Severity = normalizeRuleSeverity(finding.Severity)
		finding.Scanner = firstNonEmpty(finding.Scanner, "candidate")
		externalToolFinding := isExternalToolScanner(finding.Scanner)
		finding.Category = cleanFindingDisplayValue(finding.Category)
		finding.Title = cleanFindingDisplayValue(finding.Title)
		if !externalToolFinding {
			finding.Description = cleanFindingDisplayValue(finding.Description)
		}
		finding.CWE = normalizeCWEValue(finding.CWE)
		finding = normalizeFindingCWEIdentityPresentation(finding)
		aiGenerated := isAIGeneratedFinding(finding)
		if aiGenerated {
			scanner := strings.ToLower(strings.TrimSpace(finding.Scanner))
			if scanner == "candidate" || strings.HasPrefix(scanner, "aicr") {
				finding.Scanner = "ai_llm"
			}
		}
		if isGeneratedOrBundledSourceFinding(finding) {
			continue
		}
		if aiGenerated && findingHasNegativeIdentity(finding) {
			continue
		}
		if aiGenerated && ai.IsGenericFindingIdentity(finding.Category) {
			finding.Category = ""
		}
		if aiGenerated && ai.IsGenericFindingIdentity(finding.Title) {
			finding.Title = ""
		}
		if aiGenerated && ai.IsGenericFindingIdentity(finding.VulnerabilityType) {
			finding.VulnerabilityType = ""
		}
		key, label := findingTaxonomy(finding)
		inferredIdentity := localizedTaxonomyLabel(key, label, scanOutputLanguage(task))
		if aiGenerated {
			var canonical bool
			finding, canonical = canonicalizeAIFindingIdentity(finding)
			if !canonical {
				continue
			}
			inferredIdentity = finding.Title
		}
		finding.Category = firstNonEmpty(finding.Category, finding.Title, inferredIdentity)
		finding.Title = firstNonEmpty(finding.Title, finding.Category, inferredIdentity)
		// AI candidates must explain a concrete issue. A source location and a
		// syntactically valid line are evidence of code, not evidence of a flaw.
		if aiGenerated && (!findingHasSpecificIssueIdentity(finding) || strings.TrimSpace(finding.Description) == "") {
			continue
		}
		finding.Category = firstNonEmpty(finding.Category, localizedFindingCategory(scanOutputLanguage(task)))
		finding.Dimension = normalizeFindingDimension(finding.Dimension, finding.Category)
		finding.Title = firstNonEmpty(finding.Title, finding.Category, localizedFindingTitle(finding, scanOutputLanguage(task)))
		if !externalToolFinding {
			finding = localizeFindingText(finding, scanOutputLanguage(task))
		}
		if aiGenerated && !findingHasSpecificIssueIdentity(finding) {
			continue
		}
		finding.Status = firstNonEmpty(finding.Status, "open")
		finding.VerificationStatus = firstNonEmpty(normalizeAgentVerificationStatus(finding.VerificationStatus), "unverified")
		if strings.TrimSpace(finding.ChainNodes) == "" {
			finding.ChainNodes = "[]"
		}
		if finding.LineNumber < 0 {
			finding.LineNumber = 0
		}
		if finding.EndLine < finding.LineNumber {
			finding.EndLine = finding.LineNumber
		}
		if finding.Confidence <= 0 || finding.Confidence > 1 {
			finding.Confidence = 0.55
		}
		// 验证和清理 FixCode：如果不是实际代码则清空
		finding.FixCode = sanitizeFixCode(finding.FixCode, finding.FunctionCode)
		if finding.FixCode != "" && !fixCodeHasSourceEvidence(finding.FixCode, finding.FunctionCode, finding.CodeSnippet) {
			finding.FixCode = ""
		}
		if finding.FixCode == "" && !externalToolFinding && !strings.EqualFold(finding.Status, "false_positive") && !strings.EqualFold(finding.VerificationStatus, "rejected") {
			finding.FixCode = defaultFixCode(models.AuditRule{Category: finding.Category, Name: finding.Title, CWE: finding.CWE}, finding.FunctionCode, finding.CodeSnippet)
		}
		finding.POC = sanitizePOC(finding.POC)
		if strings.TrimSpace(finding.POC) == "" && !isExternalToolScanner(finding.Scanner) {
			finding.POC = verificationMethodForFinding(finding, scanOutputLanguage(task))
		}
		// 如果 DataFlow 为空，使用默认数据流
		if strings.TrimSpace(finding.DataFlow) == "" && !isExternalToolScanner(finding.Scanner) {
			finding.DataFlow = defaultDataFlowDetailed(
				finding.Category,
				finding.Title,
				finding.FilePath,
				finding.LineNumber,
				firstNonEmpty(finding.FunctionCode, finding.CodeSnippet),
			)
		}
		finding.ChainNodes = ensureFindingChainNodes(finding)
		finding = PrepareFindingForDetail(finding)
		finding = RestoreToolFindingPresentation(finding)
		normalized = append(normalized, finding)
	}
	if progress != nil {
		progress(len(findings))
	}
	return normalized
}

func cleanFindingDisplayValue(value string) string {
	trimmed := strings.TrimSpace(value)
	normalized := strings.ToLower(strings.Trim(trimmed, "-_/.,;:()[]{}<>`'\""))
	switch normalized {
	case "", "none", "null", "nil", "n/a", "na", "unknown", "undefined", "not provided", "未提供", "未知", "无":
		return ""
	default:
		return trimmed
	}
}

var findingCWEIDPattern = regexp.MustCompile(`(?i)\bCWE[-_ ]?(\d+)\b`)

func normalizeCWEValue(value string) string {
	matches := findingCWEIDPattern.FindAllStringSubmatch(value, -1)
	if len(matches) == 0 {
		trimmed := strings.TrimSpace(value)
		if len([]rune(trimmed)) > 200 {
			return string([]rune(trimmed)[:200])
		}
		return trimmed
	}
	seen := make(map[string]bool)
	ids := make([]string, 0, len(matches))
	for _, match := range matches {
		id := "CWE-" + match[1]
		if !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	return strings.Join(ids, ", ")
}

func findingHasExactCWE(finding models.Finding, expected ...string) bool {
	text := strings.Join([]string{finding.CWE, finding.Title, finding.Category, finding.VulnerabilityType}, " ")
	wanted := make(map[string]bool, len(expected))
	for _, value := range expected {
		wanted[strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(value)), "CWE-")] = true
	}
	for _, match := range findingCWEIDPattern.FindAllStringSubmatch(text, -1) {
		if len(match) > 1 && wanted[match[1]] {
			return true
		}
	}
	return false
}

func containsHan(value string) bool {
	for _, r := range value {
		if r >= '\u3400' && r <= '\u9fff' {
			return true
		}
	}
	return false
}

func predominantlyEnglish(value string) bool {
	latin, han := 0, 0
	for _, r := range value {
		switch {
		case r >= '\u3400' && r <= '\u9fff':
			han++
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z'):
			latin++
		}
	}
	return latin > 0 && (han == 0 || latin > han*3)
}

func localizedFindingCategory(language string) string {
	if language == "en-US" {
		return "Security vulnerability"
	}
	return "安全漏洞"
}

func localizedFindingTitle(finding models.Finding, language string) string {
	if identity := ai.LocalizedCWEIdentity(finding.CWE, language); identity != "" {
		return identity
	}
	if language == "en-US" {
		return firstNonEmpty(finding.Category, "Security vulnerability")
	}
	if containsHan(finding.Category) {
		return finding.Category
	}
	if !ai.IsGenericFindingIdentity(finding.Category) {
		return finding.Category
	}
	if !ai.IsGenericFindingIdentity(finding.Title) {
		return finding.Title
	}
	return "安全漏洞"
}

func isAIGeneratedFinding(finding models.Finding) bool {
	scanner := strings.ToLower(strings.TrimSpace(finding.Scanner))
	return scanner == "ai_llm" || scanner == "ai_agent" || scanner == "candidate" || scanner == "logic_semantic" ||
		strings.HasPrefix(scanner, "ai_llm:") || strings.HasPrefix(scanner, "ai_agent:") ||
		strings.HasPrefix(scanner, "aicr")
}

func isGeneratedOrBundledSourceFinding(finding models.Finding) bool {
	if !isGeneratedOrBundledSourcePath(finding.FilePath) {
		return false
	}
	// Dependency, image and configuration findings refer to manifests or
	// installed packages and remain valid even when the package lives under a
	// generated dependency directory. Only source-analysis findings are gated.
	if findingType := ToolFindingTypeFromEvidence(finding.EvidenceJSON); findingType == "dependency" || findingType == "misconfiguration" || findingType == "secret" || findingType == "license" {
		return false
	}
	if isAIGeneratedFinding(finding) {
		return true
	}
	scanner := strings.ToLower(strings.TrimSpace(finding.Scanner))
	return scanner == "semgrep" || scanner == "joern" || scanner == "bandit" || scanner == "gosec" ||
		scanner == "sink_discovery" || scanner == "candidate" || strings.HasPrefix(scanner, "rule:")
}

func findingHasNegativeIdentity(finding models.Finding) bool {
	for _, value := range []string{finding.Title, finding.Category, finding.VulnerabilityType} {
		if ai.IsNegativeFindingIdentity(value) {
			return true
		}
	}
	return false
}

func findingHasExplicitNegativeVerdict(finding models.Finding) bool {
	// Some verifier responses have returned `confirmed` alongside a reason
	// explicitly disproving the reported vulnerability. The structured flag
	// cannot override that source-backed counterexample.
	reason := strings.ToLower(strings.TrimSpace(finding.VerificationReason))
	if reason == "" {
		return false
	}
	return textContainsAny(reason,
		"未发现对象级授权缺失", "未发现功能级授权缺失", "未发现授权缺失",
		"外部无法控制目标对象", "请求参数未被使用，外部无法控制",
		"不构成漏洞", "不存在该漏洞", "不是漏洞",
		"not vulnerable", "no vulnerability", "no authorization bypass",
		"target object is not externally controllable",
	)
}

func localizedTaxonomyLabel(key, label, language string) string {
	if key == "" || ai.IsGenericFindingIdentity(label) {
		return ""
	}
	if strings.HasPrefix(key, "cwe:") {
		return ai.LocalizedCWEIdentity(label, language)
	}
	if language != "en-US" {
		return label
	}
	switch key {
	case "class:sql_injection":
		return "SQL injection"
	case "class:open_redirect":
		return "Open redirect"
	case "class:cryptography":
		return "Weak cryptography"
	case "class:xss":
		return "Cross-site scripting (XSS)"
	case "class:path_traversal":
		return "Path traversal"
	case "class:command_injection":
		return "OS command injection"
	case "class:secret_exposure":
		return "Sensitive information exposure"
	case "class:ssrf":
		return "Server-side request forgery (SSRF)"
	case "class:csrf":
		return "Cross-site request forgery (CSRF)"
	case "class:deserialization":
		return "Unsafe deserialization"
	case "class:mass_assignment":
		return "Mass assignment"
	case "class:object_authorization":
		return "Broken object-level authorization (IDOR/BOLA)"
	case "class:function_authorization":
		return "Broken function-level authorization"
	case "class:role_escalation":
		return "Unauthorized role or permission modification"
	case "class:workflow":
		return "Improper enforcement of behavioral workflow"
	case "class:single_use":
		return "Improper enforcement of a single-use action"
	case "class:price_tampering":
		return "Client-controlled price or amount tampering"
	case "class:race_condition":
		return "Time-of-check time-of-use race condition (TOCTOU)"
	case "class:authorization":
		return "Broken access control"
	case "class:xxe":
		return "XML external entity injection (XXE)"
	case "class:template_injection":
		return "Server-side template injection (SSTI)"
	case "class:nosql_injection":
		return "NoSQL injection"
	case "class:ldap_injection":
		return "LDAP injection"
	case "class:file_upload":
		return "Unrestricted file upload"
	}
	return label
}

func findingHasSpecificIssueIdentity(finding models.Finding) bool {
	for _, value := range []string{finding.Title, finding.Category, finding.VulnerabilityType} {
		if ai.IsSpecificFindingIdentity(value) {
			return true
		}
	}
	key, label := findingTaxonomy(finding)
	if strings.HasPrefix(key, "class:") {
		return !ai.IsGenericFindingIdentity(label)
	}
	return strings.HasPrefix(key, "cwe:") && ai.LocalizedCWEIdentity(finding.CWE, "zh-CN") != ""
}

func findingHasConcreteDisplayIdentity(finding models.Finding) bool {
	for _, value := range []string{finding.Title, finding.Category, finding.VulnerabilityType} {
		if ai.IsSpecificFindingIdentity(value) {
			return true
		}
	}
	return ai.LocalizedCWEIdentity(finding.CWE, "zh-CN") != ""
}

func localizeFindingText(finding models.Finding, language string) models.Finding {
	if language == "en-US" {
		return finding
	}
	if !containsHan(finding.Title) {
		finding.Title = localizedFindingTitle(finding, language)
	}
	if !containsHan(finding.Category) {
		finding.Category = localizedFindingTitle(finding, language)
	}
	if cleanFindingDisplayValue(finding.Description) == "" || predominantlyEnglish(finding.Description) {
		finding.Description = fmt.Sprintf("在 %s:%d 检测到“%s”。请结合源码证据、污点传播链和下方验证方式，确认外部输入的可控性、执行路径以及现有防护是否有效。", finding.FilePath, finding.LineNumber, finding.Title)
	}
	return finding
}

func verificationMethodForFinding(finding models.Finding, language string) string {
	location := finding.FilePath
	if finding.LineNumber > 0 {
		location = fmt.Sprintf("%s:%d", location, finding.LineNumber)
	}
	if language == "en-US" {
		return fmt.Sprintf("Verification method:\n1. Prerequisite: run the affected component in an isolated test environment and enable request/application logs.\n2. Vulnerability input: call the code path at %s with a boundary or malicious value that reaches the reported source variable.\n3. Safe control: repeat the same call with a normal allowed value.\n4. Vulnerable observation: compare whether only the vulnerability input reaches the reported sink, changes authorization/data, or triggers unsafe behavior.\n5. Fixed observation: after applying the fix, the malicious input must be rejected, encoded, allow-listed, or safely parameterized while the safe control still succeeds.", location)
	}
	return fmt.Sprintf("验证方式：\n1. 前置条件：在隔离测试环境启动受影响组件，并开启请求日志和应用日志。\n2. 漏洞输入：调用 %s 对应代码路径，向报告中的源头变量传入可到达该漏洞类型的边界值或恶意值。\n3. 正常对照：使用合法普通值重复同一调用。\n4. 漏洞判定：对比两次结果，确认是否只有漏洞输入到达最终执行函数，并造成越权、数据变化、异常执行或危险输出。\n5. 修复判定：应用修复后，恶意值应被拒绝、编码、白名单限制或参数化处理，同时正常对照仍能成功。", location)
}

// sanitizeFixCode 检查 FixCode 是否为有效代码，清理非代码文本
func sanitizeFixCode(fixCode, functionCode string) string {
	code := stripCodeFences(strings.TrimSpace(fixCode))
	if code == "" {
		return ""
	}
	// 检测常见的非代码文本模式（仅清理明显的非代码描述）
	lowerCode := strings.ToLower(code)
	nonCodePatterns := []string{
		"use the full function body",
		"validate untrusted input",
		"preserve typed data",
		"call safe framework apis",
		"add a regression test",
		"apply the patch to the function",
		"see the function above",
		"refer to the function",
		"modify the function to",
		"update the function to",
		"refactor this code path",
		"untrusted input is validated at the boundary",
	}
	for _, pattern := range nonCodePatterns {
		if strings.Contains(lowerCode, pattern) {
			return ""
		}
	}
	// 仅在极短且完全无代码特征时才清空
	hasCodeFeature := false
	codeFeatures := []string{
		// Go
		"func ", "package ", "import ", "var ", "const ", "type ", "struct ", "interface ",
		":=", "=>", "err :=", "return ",
		// Java
		"public ", "private ", "protected ", "static ", "void ", "class ", "new ",
		"@Override", "@RequestMapping", "@GetMapping", "@PostMapping", "@PathVariable",
		"import ", "package ", "throws ", "try ", "catch ", "finally ",
		"PreparedStatement", "ResultSet", "Connection", "Statement",
		"String ", "int ", "boolean ", "double ", "float ", "long ", "char ",
		// Python
		"def ", "self.", "import ", "from ", "elif ", "print(",
		// JavaScript/TypeScript
		"function ", "let ", "const ", "async ", "await ", "=>", "export ",
		// C/C++
		"#include", "int main", "printf(", "malloc(", "free(",
		// C#
		"using ", "namespace ", "var ",
		// Ruby
		"def ", "end", "puts ",
		// PHP
		"function ", "$", "->", "::",
		// 通用代码特征
		"{}", "();", "(){", "{\n", ";\n", "(\n",
		"SELECT ", "INSERT ", "UPDATE ", "DELETE ", "FROM ", "WHERE ",
		"if ", "for ", "while ", "switch ", "case ",
	}
	for _, feature := range codeFeatures {
		if strings.Contains(code, feature) {
			hasCodeFeature = true
			break
		}
	}
	// 仅当极短（<50字符）且无任何代码特征时才视为非代码
	if !hasCodeFeature && len(code) < 50 {
		return ""
	}
	return code
}

func sanitizePOC(poc string) string {
	value := strings.TrimSpace(poc)
	if value == "" || cleanFindingDisplayValue(value) == "" {
		return ""
	}
	// POC is a reviewer-facing verification method. It may be executable code,
	// a curl/test command, or a precise non-destructive procedure with a normal
	// control and expected observations. Dynamic validation separately extracts
	// executable fenced blocks and safely ignores prose-only methods.
	if len([]rune(value)) < 12 {
		return ""
	}
	lower := strings.ToLower(value)
	for _, marker := range []string{
		"[truncated to token budget]",
		"[context compacted automatically]",
		"[truncated]",
		"https://example.com",
		"http://example.com",
		"httprequest()",
	} {
		if strings.Contains(lower, marker) {
			return ""
		}
	}
	return value
}

// A final scan can take hours, so waiting up to five minutes for PostgreSQL
// crash recovery is cheaper and safer than discarding the completed analysis
// and rerunning every external tool and LLM batch.
var scanDatabaseRetryDelays = []time.Duration{
	1 * time.Second,
	2 * time.Second,
	4 * time.Second,
	8 * time.Second,
	15 * time.Second,
	30 * time.Second,
	30 * time.Second,
	30 * time.Second,
	30 * time.Second,
	30 * time.Second,
	30 * time.Second,
	30 * time.Second,
	30 * time.Second,
	30 * time.Second,
}

func retryScanDatabaseOperation(ctx context.Context, taskID, operation string, operationFn func() error) error {
	if operationFn == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	var lastErr error
	for attempt := 0; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		lastErr = operationFn()
		if lastErr == nil {
			return nil
		}
		if !retryableScanDatabaseError(lastErr) || attempt >= len(scanDatabaseRetryDelays) {
			return lastErr
		}
		delay := scanDatabaseRetryDelays[attempt]
		log.Printf("[Scan %s] database operation %s failed transiently (attempt %d/%d): %v; retrying in %s",
			taskID, operation, attempt+1, len(scanDatabaseRetryDelays)+1, lastErr, delay)
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				<-timer.C
			}
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func retryableScanDatabaseError(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	lower := strings.ToLower(err.Error())
	return textContainsAny(lower,
		"connection refused", "connection reset", "broken pipe", "server closed", "unexpected eof", "eof",
		"no such host", "temporary failure", "i/o timeout", "timeout", "too many clients", "remaining connection slots",
		"database system is starting up", "database system is in recovery", "database system is not yet accepting connections",
		"sqlstate 57p01", "sqlstate 57p02", "sqlstate 57p03", "sqlstate 08000", "sqlstate 08003",
		"sqlstate 08006", "sqlstate 08001", "failed to connect",
	)
}

func saveFinalFindings(db *gorm.DB, task *models.ScanTask, findings []models.Finding) ([]models.Finding, error) {
	if len(findings) == 0 {
		return nil, nil
	}
	if db == nil {
		return nil, errors.New("persist final findings: database is nil")
	}
	prepared := make([]models.Finding, 0, len(findings))
	invalidAICandidates := 0
	invalidNamedCandidates := 0
	generatedSourceCandidates := 0
	for _, finding := range findings {
		if activeScanCancelled(task) {
			return nil, errScanCancelled
		}
		finding.ID = ""
		finding.CWE = normalizeCWEValue(finding.CWE)
		finding.CVE = strings.TrimSpace(finding.CVE)
		if isGeneratedOrBundledSourceFinding(finding) {
			generatedSourceCandidates++
			continue
		}
		// This is the final persistence boundary. Agent parsing and candidate
		// normalization already enforce the same contract, but resumed scans,
		// imported checkpoints, and future call sites must not be able to publish
		// "template", "Security", a file type, a language, a bare CWE, or an
		// explicit no-vulnerability verdict as if it were a real vulnerability.
		if isAIGeneratedFinding(finding) {
			if findingHasNegativeIdentity(finding) || !findingHasSpecificIssueIdentity(finding) {
				invalidAICandidates++
				continue
			}
			var canonical bool
			finding, canonical = canonicalizeAIFindingIdentity(finding)
			if !canonical {
				invalidAICandidates++
				continue
			}
		}
		finding = PrepareFindingForDetail(finding)
		if !findingHasConcreteDisplayIdentity(finding) {
			invalidNamedCandidates++
			continue
		}
		if task != nil {
			finding.ScanTaskID = task.ID
			finding.ProjectID = task.ProjectID
		}
		finding.ConfidenceTier = computeFindingConfidenceTier(finding)
		prepared = append(prepared, finding)
	}
	if invalidAICandidates > 0 {
		taskID := ""
		if task != nil {
			taskID = task.ID
		}
		log.Printf("[Scan %s] withheld %d AI candidate(s) that could not be mapped to a standardized Chinese vulnerability name at persistence boundary", taskID, invalidAICandidates)
	}
	if invalidNamedCandidates > 0 {
		taskID := ""
		if task != nil {
			taskID = task.ID
		}
		log.Printf("[Scan %s] withheld %d finding(s) whose user-facing identity is only a context, tool, severity, or placeholder label", taskID, invalidNamedCandidates)
	}
	if generatedSourceCandidates > 0 {
		taskID := ""
		if task != nil {
			taskID = task.ID
		}
		log.Printf("[Scan %s] withheld %d source-analysis finding(s) from generated, bundled, minified, or vendored files", taskID, generatedSourceCandidates)
	}
	if len(prepared) == 0 {
		return nil, nil
	}
	taskID := ""
	ctx := context.Background()
	if task != nil {
		taskID = task.ID
		ctx = activeScanContext(task.ID)
	}
	err := retryScanDatabaseOperation(ctx, taskID, "persist_final_findings", func() error {
		return db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
			// One failed insert rolls the whole candidate set back. The previous
			// per-row continue path silently produced partial reports whenever
			// PostgreSQL restarted or entered recovery during finalization.
			return tx.CreateInBatches(&prepared, 25).Error
		})
	})
	if err != nil {
		return nil, fmt.Errorf("persist final findings atomically: %w", err)
	}
	for _, finding := range prepared {
		persistFindingChainGraph(ctx, db, finding)
		persistFindingAuditInfoKnowledge(db, task, finding)
	}
	return prepared, nil
}

func applyFindingReviewKnowledge(db *gorm.DB, task *models.ScanTask, findings []models.Finding) ([]models.Finding, error) {
	if db == nil || task == nil || len(findings) == 0 {
		return findings, nil
	}
	falsePositive, ignored, review, confirmed, err := loadScanLearningSignals(db, task)
	if err != nil {
		return nil, fmt.Errorf("load final review knowledge: %w", err)
	}
	if len(falsePositive) == 0 && len(ignored) == 0 && len(review) == 0 && len(confirmed) == 0 {
		return findings, nil
	}
	for i := range findings {
		signatures := findingReviewSignatures(findings[i])
		if len(signatures) == 0 {
			continue
		}
		if item, ok := firstKnowledgeMatch(falsePositive, signatures); ok {
			findings[i] = ApplyFindingLearningDecisionMetadata(findings[i], "false_positive", item)
			findings[i].Status = "false_positive"
			findings[i].VerificationStatus = "rejected"
			findings[i].VerificationReason = appendTextBlock(findings[i].VerificationReason, scanLearningNote("误报", item))
			if findings[i].Confidence > 0.35 {
				findings[i].Confidence = 0.35
			}
			findings[i].Description = appendTextBlock(findings[i].Description, scanLearningNote("误报", item))
			continue
		}
		if item, ok := firstKnowledgeMatch(ignored, signatures); ok {
			findings[i] = ApplyFindingLearningDecisionMetadata(findings[i], "ignored", item)
			findings[i].Status = "ignored"
			findings[i].VerificationStatus = "rejected"
			findings[i].VerificationReason = appendTextBlock(findings[i].VerificationReason, scanLearningNote("已忽略", item))
			if findings[i].Confidence > 0.45 {
				findings[i].Confidence = 0.45
			}
			findings[i].Description = appendTextBlock(findings[i].Description, scanLearningNote("已忽略", item))
			continue
		}
		reviewMatched := false
		if item, ok := firstKnowledgeMatch(review, signatures); ok {
			findings[i] = ApplyFindingLearningDecisionMetadata(findings[i], "needs_review", item)
			reviewMatched = true
			findings[i].VerificationStatus = "needs_review"
			findings[i].VerificationReason = appendTextBlock(findings[i].VerificationReason, scanLearningNote("待复核", item))
			if findings[i].Confidence > 0.65 {
				findings[i].Confidence = 0.65
			}
			findings[i].Description = appendTextBlock(findings[i].Description, scanLearningNote("待复核", item))
		}
		if item, ok := firstKnowledgeMatch(confirmed, signatures); ok {
			if reviewMatched && item.Source != "人工复核知识库" {
				continue
			}
			findings[i] = ApplyFindingLearningDecisionMetadata(findings[i], "confirmed", item)
			findings[i].Status = "confirmed"
			findings[i].VerificationStatus = "confirmed"
			findings[i].VerificationReason = appendTextBlock(findings[i].VerificationReason, scanLearningNote("已确认", item))
			if findings[i].Confidence < 0.85 {
				findings[i].Confidence = 0.85
			}
			findings[i].Description = appendTextBlock(findings[i].Description, scanLearningNote("已确认", item))
		}
	}
	return findings, nil
}

type scanLearningSignal struct {
	Signature  string
	Source     string
	Title      string
	FilePath   string
	LineNumber int
	Content    string
}

func loadScanLearningSignals(db *gorm.DB, task *models.ScanTask) (
	map[string]scanLearningSignal,
	map[string]scanLearningSignal,
	map[string]scanLearningSignal,
	map[string]scanLearningSignal,
	error,
) {
	falsePositive := map[string]scanLearningSignal{}
	ignored := map[string]scanLearningSignal{}
	review := map[string]scanLearningSignal{}
	confirmed := map[string]scanLearningSignal{}
	var knowledge []models.FindingReviewKnowledge
	ctx := activeScanContext(task.ID)
	err := retryScanDatabaseOperation(ctx, task.ID, "load_review_knowledge", func() error {
		knowledge = nil
		return scanReviewKnowledgeQuery(db.WithContext(ctx), task).
			Where("project_id = ? AND active = ? AND verdict IN ?", task.ProjectID, true, []string{"false_positive", "confirmed", "ignored"}).
			Order("updated_at DESC, id ASC").
			Find(&knowledge).Error
	})
	if err != nil {
		return falsePositive, ignored, review, confirmed, err
	}
	{
		for _, item := range knowledge {
			signal := scanLearningSignal{
				Signature:  item.Signature,
				Source:     "人工复核知识库",
				Title:      item.Title,
				FilePath:   item.FilePath,
				LineNumber: item.LineNumber,
				Content:    item.Content,
			}
			switch item.Verdict {
			case "false_positive":
				falsePositive[item.Signature] = signal
			case "ignored":
				ignored[item.Signature] = signal
			case "confirmed":
				confirmed[item.Signature] = signal
			}
		}
	}

	var cases []models.BenchmarkCase
	err = retryScanDatabaseOperation(ctx, task.ID, "load_benchmark_learning_cases", func() error {
		cases = nil
		return scanReferenceSnapshotQuery(db.WithContext(ctx), task).
			Where("project_id = ? AND is_active = ?", task.ProjectID, true).
			Order("created_at ASC, id ASC").
			Find(&cases).Error
	})
	if err != nil {
		return falsePositive, ignored, review, confirmed, err
	}
	for _, item := range cases {
		if benchmarkCaseEvaluationOnly(item) {
			continue
		}
		finding := benchmarkCaseFinding(item, task.ProjectID)
		signatures := findingReviewSignatures(finding)
		if len(signatures) == 0 {
			continue
		}
		expectation := benchmarkCaseLearningExpectation(item)
		for _, signature := range signatures {
			signal := scanLearningSignal{
				Signature:  signature,
				Source:     "Benchmark样本",
				Title:      item.Title,
				FilePath:   item.FilePath,
				LineNumber: item.LineNumber,
				Content:    firstNonEmpty(item.Expected, item.Description),
			}
			switch expectation {
			case "not_report":
				if _, exists := falsePositive[signature]; !exists {
					falsePositive[signature] = signal
				}
			case "review":
				if _, exists := review[signature]; !exists {
					review[signature] = signal
				}
			default:
				if _, exists := confirmed[signature]; !exists {
					confirmed[signature] = signal
				}
			}
		}
	}
	return falsePositive, ignored, review, confirmed, nil
}

func firstKnowledgeMatch(items map[string]scanLearningSignal, signatures []string) (scanLearningSignal, bool) {
	for _, signature := range signatures {
		if item, ok := items[signature]; ok {
			return item, true
		}
	}
	return scanLearningSignal{}, false
}

func scanLearningNote(verdictLabel string, item scanLearningSignal) string {
	location := strings.TrimSpace(filepath.ToSlash(item.FilePath))
	if item.LineNumber > 0 {
		location = fmt.Sprintf("%s:%d", location, item.LineNumber)
	}
	if location == "" {
		location = strings.TrimSpace(item.Signature)
	}
	source := firstNonEmpty(item.Source, "学习样本")
	if content := strings.TrimSpace(item.Content); content != "" {
		source = source + " AuditInfo: " + truncateAuditInfoText(content, 240)
	}
	return fmt.Sprintf("命中%s：历史样本将相同项目、同类问题判定为%s；参考位置：%s。", source, verdictLabel, location)
}

func benchmarkCaseFinding(item models.BenchmarkCase, projectID string) models.Finding {
	return models.Finding{
		ProjectID:   projectID,
		FilePath:    item.FilePath,
		LineNumber:  item.LineNumber,
		Severity:    item.Severity,
		Category:    item.Category,
		Title:       item.Title,
		Description: item.Description,
		Suggestion:  item.Expected,
		Status:      "open",
	}
}

func benchmarkCaseLearningExpectation(item models.BenchmarkCase) string {
	text := strings.ToLower(strings.TrimSpace(strings.Join([]string{item.Expected, item.Description, item.Title}, " ")))
	if strings.TrimSpace(item.Expected) != "" {
		var payload map[string]interface{}
		if json.Unmarshal([]byte(item.Expected), &payload) == nil {
			candidates := []string{
				fmt.Sprint(payload["expectation"]),
				fmt.Sprint(payload["expected"]),
				fmt.Sprint(payload["action"]),
				fmt.Sprint(payload["verdict"]),
				fmt.Sprint(payload["type"]),
			}
			text = strings.ToLower(strings.Join(candidates, " "))
		}
	}
	switch {
	case strings.Contains(text, "not_report"),
		strings.Contains(text, "not report"),
		strings.Contains(text, "false_positive"),
		strings.Contains(text, "false positive"),
		strings.Contains(text, "negative"),
		strings.Contains(text, "suppress"),
		strings.Contains(text, "误报"),
		strings.Contains(text, "不应报告"),
		strings.Contains(text, "不要报告"):
		return "not_report"
	case strings.Contains(text, "review"),
		strings.Contains(text, "manual"),
		strings.Contains(text, "待复核"),
		strings.Contains(text, "人工复核"):
		return "review"
	default:
		return "report"
	}
}

type findingEvidenceDecision struct {
	Action        string
	Reason        string
	Missing       []string
	ConfidenceCap float64
}

type findingEvidencePolicy struct {
	// AutoRejectUnproven is enabled only after Scanner, Analyzer and Confirmer
	// all report complete, non-partial execution. CandidateScopedCoverage below
	// ensures a repository-level source gap protects only affected candidates.
	AutoRejectUnproven bool
	// CandidateScopedCoverage is set when the Scanner publishes an exact list
	// of uncovered source paths. A partial repository scan then blocks automatic
	// rejection only for findings which actually touch those paths.
	CandidateScopedCoverage bool
	SourceScopeComplete     bool
	UncoveredSourceFiles    map[string]bool
	// ReviewBlockers are structured task-level reasons why unresolved local
	// candidates cannot be auto-rejected (for example a truncated Analyzer
	// stage). They are copied onto affected findings so the review queue never
	// falls back to a generic "AI needs review" label.
	ReviewBlockers []string
}

func (policy findingEvidencePolicy) autoRejectUnprovenForFinding(finding models.Finding) bool {
	if !policy.AutoRejectUnproven {
		return false
	}
	if containsAnyString(parseFindingStringList(finding.MissingEvidence), "analyzer_budget_deferred") {
		return false
	}
	if findingHasAutomatedVerificationFailure(finding) {
		return false
	}
	if !policy.CandidateScopedCoverage || policy.SourceScopeComplete {
		return true
	}
	paths := findingLocalEvidencePaths(finding)
	if len(paths) == 0 {
		return false
	}
	for uncovered := range policy.UncoveredSourceFiles {
		for _, candidatePath := range paths {
			if coveragePathsOverlap(candidatePath, uncovered) {
				return false
			}
		}
	}
	return true
}

func findingHasAutomatedVerificationFailure(finding models.Finding) bool {
	if trace := recoveryTraceFromMetadata(finding.FindingMetadata); trace != nil && trace.Blocked {
		return true
	}
	for _, value := range parseFindingStringList(finding.MissingEvidence) {
		normalized := strings.NewReplacer("-", "_", " ", "_").Replace(strings.ToLower(strings.TrimSpace(value)))
		if strings.HasPrefix(normalized, "evidence_closure_incomplete") {
			return true
		}
		for _, marker := range []string{
			"automated_verification_incomplete", "analyzer_output_missing", "analyzer_request_failed",
			"independent_confirmation_evidence_incomplete",
			"confirmer_request_failed", "confirmer_invalid_output", "confirmer_parallel_failed",
			"confirmer_output_missing", "confirmer_budget_deferred",
		} {
			if normalized == marker || strings.HasPrefix(normalized, marker+"_") {
				return true
			}
		}
	}
	// Backward compatibility for findings saved before structured failure keys
	// were attached. Operational failures must wait for a stage rerun; they must
	// neither be auto-rejected nor become human vulnerability-verification work.
	reason := strings.ToLower(strings.Join([]string{finding.VerificationReason, finding.Description}, "\n"))
	return textContainsAny(reason,
		"analyzer llm 请求失败", "analyzer 批次执行失败", "analyzer 未返回该候选项",
		"确认 agent 请求失败", "confirmer 并行执行失败", "confirmer 未返回判定结果",
		"确认 agent 的判定输出无效")
}

func findingLocalEvidencePaths(finding models.Finding) []string {
	paths := make([]string, 0, 8)
	if value := strings.TrimSpace(finding.FilePath); value != "" {
		paths = append(paths, value)
	}
	for _, node := range modelChainNodesToAgent(finding.ChainNodes) {
		if value := strings.TrimSpace(node.FilePath); value != "" {
			paths = append(paths, value)
		}
	}
	return compactStringList(paths)
}

func coveragePathsOverlap(left, right string) bool {
	normalize := func(value string) string {
		value = strings.ToLower(strings.TrimSpace(filepath.ToSlash(filepath.Clean(value))))
		value = strings.TrimPrefix(value, "./")
		return strings.Trim(value, "/")
	}
	left, right = normalize(left), normalize(right)
	if left == "" || right == "" {
		return false
	}
	return left == right || strings.HasSuffix(left, "/"+right) || strings.HasSuffix(right, "/"+left)
}

func applyFindingEvidenceContract(findings []models.Finding) []models.Finding {
	return applyFindingEvidenceContractWithPolicy(findings, findingEvidencePolicy{})
}

func applyFindingEvidenceContractWithPolicy(findings []models.Finding, policy findingEvidencePolicy) []models.Finding {
	if len(findings) == 0 {
		return findings
	}
	for i := range findings {
		// Reporter merging and checkpoint restoration happen after the normal
		// candidate normalization pass. Rebuild exact, source-backed chain nodes
		// at the final evidence boundary so a later truncated JSON node cannot
		// overturn an Analyzer/Confirmer verdict.
		findings[i].ChainNodes = ensureFindingChainNodes(findings[i])
		findings[i].DataFlowPath = findings[i].ChainNodes
		candidatePolicy := policy
		candidatePolicy.AutoRejectUnproven = policy.autoRejectUnprovenForFinding(findings[i])
		decision := evaluateFindingEvidenceContractWithPolicy(findings[i], candidatePolicy)
		candidateStillUnresolved := normalizeAgentVerificationStatus(findings[i].VerificationStatus) == "needs_review" ||
			normalizeAgentVerificationStatus(findings[i].VerificationStatus) == "unverified" || strings.TrimSpace(findings[i].VerificationStatus) == ""
		if policy.AutoRejectUnproven && !candidatePolicy.AutoRejectUnproven &&
			(decision.Action == "review" || decision.Action == "pass" && candidateStillUnresolved) {
			decision.Action = "review"
			if containsAnyString(parseFindingStringList(findings[i].MissingEvidence), "analyzer_budget_deferred") {
				decision.Reason = appendTextBlock(decision.Reason, "候选尚未进入本次 AI 验证批次；需继续自动验证，不能交由人工代替模型复核。")
				decision.Missing = appendUniqueString(decision.Missing, "analyzer_budget_deferred")
			} else if findingHasAutomatedVerificationFailure(findings[i]) {
				decision.Reason = appendTextBlock(decision.Reason, "自动验证尚未闭合："+automatedEvidenceGapLabel(findings[i])+"。该状态不是漏洞确认或误报结论。")
				decision.Missing = appendUniqueString(decision.Missing, "automated_verification_incomplete")
			} else {
				decision.Reason = appendTextBlock(decision.Reason, "候选证据涉及未覆盖源码范围，仅保留该候选等待复核，不影响其他已覆盖候选自动收敛。")
				decision.Missing = append(decision.Missing, "candidate-scoped uncovered source")
			}
		}
		if !policy.AutoRejectUnproven && len(policy.ReviewBlockers) > 0 && candidateStillUnresolved {
			decision.Action = "review"
			decision.Reason = appendTextBlock(decision.Reason, "自动验证阶段未完整完成，仅保留受影响候选等待复核。")
			decision.Missing = append(decision.Missing, policy.ReviewBlockers...)
		}
		findings[i] = ApplyFindingEvidenceDecisionMetadata(
			findings[i],
			firstNonEmpty(decision.Action, "pass"),
			decision.Reason,
			decision.Missing,
		)
		if decision.Action == "" || decision.Action == "pass" {
			continue
		}
		if decision.Action == "false_positive" {
			findings[i].Status = "false_positive"
			findings[i].VerificationStatus = "rejected"
			findings[i].FixCode = ""
		} else if decision.Action == "review" {
			// Missing or weak evidence may downgrade an unverified/confirmed
			// candidate to manual review, but it must never resurrect a finding
			// that an earlier verifier already rejected. Dynamic sandbox notes can
			// vary between timeout and inconclusive outcomes; allowing "review" to
			// overwrite "rejected" caused one reportable finding to oscillate.
			status := strings.ToLower(strings.TrimSpace(findings[i].Status))
			if normalizeAgentVerificationStatus(findings[i].VerificationStatus) != "rejected" &&
				status != "false_positive" && status != "ignored" {
				findings[i].VerificationStatus = "needs_review"
				findings[i].Status = "open"
			}
			missing := parseFindingStringList(findings[i].MissingEvidence)
			for _, value := range decision.Missing {
				if strings.TrimSpace(value) != "" {
					missing = appendUniqueFindingString(missing, value)
				}
			}
			findings[i].MissingEvidence = marshalFindingList(missing)
		}
		if decision.ConfidenceCap > 0 && findings[i].Confidence > decision.ConfidenceCap {
			findings[i].Confidence = decision.ConfidenceCap
		}
		note := findingEvidenceContractNote(decision)
		findings[i].Description = appendTextBlock(findings[i].Description, note)
		findings[i].VerificationReason = appendTextBlock(findings[i].VerificationReason, note)
	}
	return findings
}

func evaluateFindingEvidenceContract(finding models.Finding) findingEvidenceDecision {
	return evaluateFindingEvidenceContractWithPolicy(finding, findingEvidencePolicy{})
}

func evaluateFindingEvidenceContractWithPolicy(finding models.Finding, policy findingEvidencePolicy) findingEvidenceDecision {
	if finding.VerificationMethod == "independent_blind_review" && normalizeAgentVerificationStatus(finding.VerificationStatus) == "needs_review" {
		return findingEvidenceDecision{Action: "review", Reason: "独立盲审尚未闭合；不能用旧结论、覆盖率或缺少证据替代本轮验证", Missing: parseFindingStringList(finding.MissingEvidence), ConfidenceCap: 0.6}
	}
	if strings.Contains(finding.MissingEvidence, "independent_confirmation_evidence_incomplete") &&
		normalizeAgentVerificationStatus(finding.VerificationStatus) != "rejected" {
		return findingEvidenceDecision{Action: "review", Reason: "独立盲审的源码证明或反证尚未通过校验，不能凭覆盖率或上一轮结论确认/驳回", Missing: []string{"independent_confirmation_evidence_incomplete"}, ConfidenceCap: 0.6}
	}
	key, _ := findingTaxonomy(finding)
	text := findingEvidenceText(finding)
	hasFile := strings.TrimSpace(finding.FilePath) != ""
	hasLine := finding.LineNumber > 0
	hasSnippet := strings.TrimSpace(finding.CodeSnippet) != "" || strings.TrimSpace(finding.FunctionCode) != ""
	hasTool := findingHasToolEvidence(finding)
	findingType := ToolFindingTypeFromEvidence(finding.EvidenceJSON)
	if isTrivyFinding(finding) && strings.TrimSpace(ToolRuleIDFromEvidence(finding.EvidenceJSON)) != "" && hasFile &&
		(findingType == "license" || findingType == "misconfiguration") {
		// These deterministic tool records are compliance/configuration facts,
		// not taint-flow hypotheses. Do not run a stale CWE/category through the
		// source-to-sink contract and turn the item into a false positive.
		return findingEvidenceDecision{Action: "pass"}
	}
	if isChangeRiskTestPath(finding.FilePath) && !isExternalToolScanner(finding.Scanner) &&
		ToolFindingTypeFromEvidence(finding.EvidenceJSON) == "" {
		return findingEvidenceDecision{
			Action:        "false_positive",
			Reason:        "候选仅位于测试源码或测试夹具中，不属于可部署生产代码的漏洞",
			ConfidenceCap: 0.35,
		}
	}
	if isAIGeneratedFinding(finding) && (findingHasNegativeIdentity(finding) || findingHasExplicitNegativeVerdict(finding)) {
		return findingEvidenceDecision{
			Action:        "false_positive",
			Reason:        "AI 验证理由明确否定该漏洞，不能同时按已确认漏洞落库",
			ConfidenceCap: 0.35,
		}
	}
	if !findingHasSpecificIssueIdentity(finding) && (isAIGeneratedFinding(finding) || !hasTool) {
		return findingEvidenceDecision{
			Action:        "false_positive",
			Reason:        "候选结果没有识别出具体漏洞类型，也没有提供可解释的 CWE",
			Missing:       []string{"具体漏洞类型"},
			ConfidenceCap: 0.35,
		}
	}
	if isAIGeneratedFinding(finding) && !findingHasCanonicalAITaxonomy(key, finding) {
		return findingEvidenceDecision{
			Action:        "false_positive",
			Reason:        "AI 候选只给出了场景句或自定义标签，无法映射到可解释的标准漏洞类型",
			Missing:       []string{"标准漏洞名称或可解释的 CWE"},
			ConfidenceCap: 0.35,
		}
	}
	storageClaim, storageWrite := findingStorageWriteEvidenceState(finding)
	if normalizeAgentVerificationStatus(finding.VerificationStatus) != "rejected" && storageClaim && !storageWrite {
		return findingEvidenceDecision{Action: "review", Reason: "字段声明或列映射不是明文存储证明，需要实际写入语句与转换路径的源码证据", Missing: []string{"persistence_mapping:actual_write_and_transform"}, ConfidenceCap: 0.6}
	}
	if containsAnyString(parseFindingStringList(finding.MissingEvidence), "analyzer_budget_deferred") &&
		normalizeAgentVerificationStatus(finding.VerificationStatus) != "rejected" &&
		normalizeAgentVerificationStatus(finding.VerificationStatus) != "confirmed" {
		return findingEvidenceDecision{
			Action: "review", Reason: "候选尚未进入 AI 深度验证批次，不能以缺少模型证据为由判误报",
			Missing: []string{"analyzer_budget_deferred"}, ConfidenceCap: 0.6,
		}
	}
	if strings.EqualFold(strings.TrimSpace(finding.Scanner), "sink_discovery") &&
		(normalizeAgentVerificationStatus(finding.VerificationStatus) != "confirmed" || !findingHasFlowEvidence(finding)) {
		if normalizeAgentVerificationStatus(finding.VerificationStatus) != "rejected" && findingHasAutomatedVerificationFailure(finding) {
			return findingEvidenceDecision{Action: "review", Reason: "自动补证未完成，不能把未知传播链作为误报反证", Missing: []string{"automated_verification_incomplete"}, ConfidenceCap: 0.6}
		}
		if normalizeAgentVerificationStatus(finding.VerificationStatus) == "needs_review" &&
			strings.Contains(finding.VerificationReason, "Conflicting verification evidence") {
			return findingEvidenceDecision{Action: "review", Reason: "同一候选存在确认与驳回冲突，必须重新核对具体函数和防护证据，不能将结论冲突当作误报证据", Missing: []string{"冲突证据裁决"}, ConfidenceCap: 0.6}
		}
		return findingEvidenceDecision{
			Action:        "false_positive",
			Reason:        "sink discovery candidate was not proven by a source-backed confirmed flow",
			Missing:       []string{"source-backed confirmed flow"},
			ConfidenceCap: 0.35,
		}
	}

	if key == "class:secret_exposure" {
		if dedicatedSecretScanner(finding.Scanner) && ToolFindingTypeFromEvidence(finding.EvidenceJSON) == "secret" &&
			!findingHasStableSecretToolEvidence(finding) {
			return findingEvidenceDecision{
				Action: "false_positive", Reason: "敏感信息工具未证明凭据值位于报告行，或命中内容仅为不含凭据的连接地址",
				Missing: []string{"报告行上的真实敏感值"}, ConfidenceCap: 0.35,
			}
		}
		if findingSecretLooksPlaceholder(finding) {
			return findingEvidenceDecision{
				Action:        "false_positive",
				Reason:        "secret-like evidence is a sample, placeholder, or intentionally fake value",
				ConfidenceCap: 0.35,
			}
		}
		if !hasSnippet && !hasTool {
			return findingEvidenceDecision{
				Action:        "review",
				Reason:        "secret finding lacks extracted secret context or a dedicated secret-scanning source",
				Missing:       []string{"secret context"},
				ConfidenceCap: 0.55,
			}
		}
		if !hasTool && !storageWrite && !findingSecretHasConcreteExposureEvidence(finding) {
			return findingEvidenceDecision{
				Action:        "false_positive",
				Reason:        "仅发现运行时敏感键名读取，未发现硬编码凭据或将敏感值输出到外部的泄露点",
				Missing:       []string{"硬编码敏感值或明确的敏感信息泄露点"},
				ConfidenceCap: 0.35,
			}
		}
		return findingEvidenceDecision{Action: "pass"}
	}

	if findingLooksDependencyIssue(finding, text) {
		hasAdvisory := strings.TrimSpace(finding.CVE) != "" || strings.Contains(text, "cve-") || strings.Contains(text, "ghsa-") || strings.Contains(text, "osv-")
		hasManifest := findingHasDependencyManifestEvidence(finding, text)
		hasStableDependencyTool := findingHasStableDependencyToolEvidence(finding)
		if hasStableDependencyTool && hasAdvisory && hasManifest {
			return findingEvidenceDecision{Action: "pass"}
		}
		missing := []string{}
		if !hasAdvisory {
			missing = append(missing, "advisory ID")
		}
		if !hasStableDependencyTool {
			missing = append(missing, "stable dependency scanner evidence")
		}
		if !hasManifest {
			missing = append(missing, "manifest or lockfile evidence")
		}
		action := "review"
		confidenceCap := 0.55
		if policy.AutoRejectUnproven || !hasAdvisory && !hasStableDependencyTool {
			action = "false_positive"
			confidenceCap = 0.35
		}
		return findingEvidenceDecision{
			Action:        action,
			Reason:        "dependency issue lacks stable advisory/tool and manifest evidence",
			Missing:       missing,
			ConfidenceCap: confidenceCap,
		}
	}

	if findingRequiresLogicEvidence(key, finding) {
		if hasFile && hasLine && hasSnippet && findingHasIsolatedLogicProof(finding) {
			return findingEvidenceDecision{Action: "pass", Reason: "源码绑定的隔离业务对照测试已观察到不变量被破坏"}
		}
		missing := make([]string, 0, 5)
		if !hasFile {
			missing = append(missing, "file")
		}
		if !hasLine {
			missing = append(missing, "line")
		}
		if !hasSnippet {
			missing = append(missing, "code snippet")
		}
		if !findingHasVerifiedLogicChain(finding, key) {
			missing = append(missing, "business entry/object-or-state/sensitive-effect chain")
		}
		if !findingLogicCounterexamplesInspected(finding) {
			missing = append(missing, "global control and counterexample inspection")
		}
		if len(missing) > 0 {
			action := "review"
			reason := "logic vulnerability lacks a complete invariant and counterexample evidence contract"
			confidenceCap := 0.68
			if policy.AutoRejectUnproven && !findingHasExternalEvidenceGap(finding) &&
				!strings.Contains(finding.MissingEvidence, "local_security_invariant_unresolved") &&
				containsAnyString(missing, "file", "line", "code snippet", "business entry/object-or-state/sensitive-effect chain") {
				action = "false_positive"
				reason = "完整自动审查后仍未证明业务入口、受保护对象/状态与敏感操作构成可利用逻辑链"
				confidenceCap = 0.35
			}
			return findingEvidenceDecision{
				Action:        action,
				Reason:        reason,
				Missing:       missing,
				ConfidenceCap: confidenceCap,
			}
		}
		return findingEvidenceDecision{Action: "pass"}
	}

	if findingRequiresTaintEvidence(key) {
		if normalizeAgentVerificationStatus(finding.VerificationStatus) != "rejected" && findingHasAutomatedVerificationFailure(finding) {
			return findingEvidenceDecision{Action: "review", Reason: "自动补证未完成，不能因当前片段缺少跨文件危险点而判为误报", Missing: []string{"automated_verification_incomplete"}, ConfidenceCap: 0.6}
		}
		missing := make([]string, 0, 3)
		taintState := findingTaintEvidenceStateFor(finding, key)
		if !hasFile {
			missing = append(missing, "file")
		}
		if !hasLine {
			missing = append(missing, "line")
		}
		if !hasSnippet {
			missing = append(missing, "code snippet")
		}
		if !taintState.HasSource || !taintState.HasSink || !taintState.Connected {
			missing = append(missing, "verified source-to-sink flow")
		}
		if len(missing) > 0 {
			action := "review"
			reason := "code-level vulnerability lacks enough reproducible evidence"
			confidenceCap := 0.55
			scanner := strings.ToLower(strings.TrimSpace(finding.Scanner))
			if hasSnippet && !findingHasCategorySinkEvidence(finding, key) {
				action = "false_positive"
				reason = "reported vulnerability has no category-appropriate sink in the supplied source"
				confidenceCap = 0.35
			} else if strings.HasPrefix(scanner, "rule:") {
				// A regex hit is only a discovery hint. If Analyzer/Confirmer and
				// Code-SAG could not establish the complete source-to-sink flow, it
				// must not remain as a vulnerability-like review item. Dedicated
				// Semgrep/Bandit/gosec results keep their explicit LLM-review path.
				action = "false_positive"
				reason = "regex candidate did not establish a reproducible external-input-to-sensitive-sink flow"
				confidenceCap = 0.35
			} else if policy.AutoRejectUnproven && !findingHasExternalEvidenceGap(finding) {
				action = "false_positive"
				reason = "完整自动审查后仍未证明外部输入传播到对应危险函数"
				confidenceCap = 0.35
			}
			return findingEvidenceDecision{
				Action:        action,
				Reason:        reason,
				Missing:       missing,
				ConfidenceCap: confidenceCap,
			}
		}
		if taintState.Defended {
			return findingEvidenceDecision{
				Action:        "false_positive",
				Reason:        "已验证的安全防护在同一传播路径上、危险函数执行前阻断或中和了外部输入：" + taintState.DefenseReason,
				ConfidenceCap: 0.35,
			}
		}
		// Sandbox context notes are an early heuristic. Once Analyzer/Confirmer
		// has confirmed a complete, connected source-to-sink flow, a stale
		// "context insufficient" sentence appended to Description must not
		// downgrade the finding back to manual review.
		if normalizeAgentVerificationStatus(finding.VerificationStatus) != "confirmed" && findingContextMarkedWeak(text) {
			return findingEvidenceDecision{
				Action:        "review",
				Reason:        "sandbox/context check found incomplete exploit evidence",
				Missing:       []string{"context support"},
				ConfidenceCap: 0.60,
			}
		}
		return findingEvidenceDecision{Action: "pass"}
	}

	if !hasFile && !hasSnippet && !hasTool {
		action := "review"
		reason := "generic finding lacks file, code, or scanner evidence"
		confidenceCap := 0.55
		if policy.AutoRejectUnproven && !findingHasExternalEvidenceGap(finding) {
			action = "false_positive"
			reason = "完整自动审查后仍未提供文件位置、源码或扫描器证据"
			confidenceCap = 0.35
		}
		return findingEvidenceDecision{
			Action:        action,
			Reason:        reason,
			Missing:       []string{"file", "code or scanner evidence"},
			ConfidenceCap: confidenceCap,
		}
	}
	verification := normalizeAgentVerificationStatus(finding.VerificationStatus)
	if policy.AutoRejectUnproven && (verification == "" || verification == "unverified" || verification == "needs_review") &&
		!findingHasExternalEvidenceGap(finding) {
		return findingEvidenceDecision{
			Action:        "false_positive",
			Reason:        "完整自动审查后 Analyzer/Confirmer 仍未建立可落库的本地漏洞证据",
			Missing:       []string{"可验证的本地漏洞证据"},
			ConfidenceCap: 0.35,
		}
	}
	return findingEvidenceDecision{Action: "pass"}
}

func containsAnyString(values []string, expected ...string) bool {
	for _, value := range values {
		for _, candidate := range expected {
			if strings.EqualFold(strings.TrimSpace(value), strings.TrimSpace(candidate)) {
				return true
			}
		}
	}
	return false
}

func findingHasExternalEvidenceGap(finding models.Finding) bool {
	allowed := []string{"cross_repository", "external_service", "reflection_target", "runtime_configuration"}
	for _, raw := range parseFindingStringList(finding.MissingEvidence) {
		gap := strings.ToLower(strings.TrimSpace(raw))
		gap = strings.NewReplacer("-", "_", " ", "_").Replace(gap)
		for _, category := range allowed {
			if gap == category || strings.HasPrefix(gap, category+"_") || strings.HasPrefix(gap, category+":") {
				return true
			}
		}
	}
	return false
}

func agentAutomatedEvidenceReviewComplete(db *gorm.DB, task *models.ScanTask) bool {
	return agentAutomatedEvidenceReviewPolicy(db, task).AutoRejectUnproven
}

func agentAutomatedEvidenceReviewPolicy(db *gorm.DB, task *models.ScanTask) findingEvidencePolicy {
	policy := findingEvidencePolicy{}
	if db == nil || task == nil || task.ScanType != "agent" || strings.TrimSpace(task.ID) == "" {
		return policy
	}
	for _, agentID := range []string{"scanner", "analyzer", "reporter"} {
		event, found, err := latestAgentLifecycleEvent(db, task.ID, agentID)
		if err != nil {
			policy.ReviewBlockers = append(policy.ReviewBlockers, agentID+"_stage_status_error")
			return policy
		}
		allowsPartialCandidateIsolation := agentID == "scanner" || agentID == "analyzer"
		lifecycleComplete := agentLifecycleAllowsAutomatedEvidenceReview(event, found, false)
		if allowsPartialCandidateIsolation {
			lifecycleComplete = agentLifecycleCompletedEvenIfPartial(event, found, false)
		}
		if !lifecycleComplete {
			policy.ReviewBlockers = append(policy.ReviewBlockers, agentLifecycleReviewBlocker(agentID, event, found))
			return policy
		}
		var metadata map[string]interface{}
		_ = json.Unmarshal([]byte(event.MetadataJSON), &metadata)
		if agentID == "scanner" {
			// Scanner request failures reduce discovery recall and keep the task in
			// warning state, but they do not invalidate Analyzer/Confirmer evidence
			// for every already-discovered candidate. Physical source-scope gaps are
			// still protected candidate by candidate below.
			if _, present := metadata["source_scope_complete"]; present {
				policy.CandidateScopedCoverage = true
				policy.SourceScopeComplete = metadataBool(metadata, "source_scope_complete")
				policy.UncoveredSourceFiles = metadataStringSet(metadata, "source_uncovered_files")
				if !policy.SourceScopeComplete && len(policy.UncoveredSourceFiles) == 0 {
					// Old or malformed metadata cannot safely identify which candidates
					// were affected, so retain the previous conservative behavior.
					policy.ReviewBlockers = append(policy.ReviewBlockers, "scanner_source_scope_unknown")
					return policy
				}
			}
		}
	}
	// Confirmer is intentionally skipped when Analyzer produced no high-risk
	// finding with concrete evidence. If it was invoked, however, it must also
	// have completed without a partial/truncated result.
	confirmer, found, err := latestAgentLifecycleEvent(db, task.ID, "confirmer")
	if err != nil {
		policy.ReviewBlockers = append(policy.ReviewBlockers, "confirmer_stage_status_error")
		return policy
	}
	if !agentLifecycleCompletedEvenIfPartial(confirmer, found, true) {
		policy.ReviewBlockers = append(policy.ReviewBlockers, agentLifecycleReviewBlocker("confirmer", confirmer, found))
		return policy
	}
	policy.AutoRejectUnproven = true
	return policy
}

func agentLifecycleCompletedEvenIfPartial(event models.AgentEvent, found, optional bool) bool {
	if !found {
		return optional
	}
	return strings.EqualFold(strings.TrimSpace(event.EventType), "agent_complete") &&
		strings.EqualFold(strings.TrimSpace(event.Status), "completed")
}

func agentLifecycleReviewBlocker(agentID string, event models.AgentEvent, found bool) string {
	agentID = strings.ToLower(strings.TrimSpace(agentID))
	if agentID == "" {
		agentID = "agent"
	}
	if !found {
		return agentID + "_stage_missing"
	}
	var metadata map[string]interface{}
	_ = json.Unmarshal([]byte(event.MetadataJSON), &metadata)
	if metadataBool(metadata, "partial") {
		return agentID + "_stage_partial_or_truncated"
	}
	if strings.EqualFold(strings.TrimSpace(event.EventType), "agent_error") || strings.EqualFold(strings.TrimSpace(event.Status), "failed") {
		return agentID + "_stage_failed"
	}
	return agentID + "_stage_incomplete"
}

func metadataStringSet(metadata map[string]interface{}, key string) map[string]bool {
	result := make(map[string]bool)
	if metadata == nil {
		return result
	}
	raw, exists := metadata[key]
	if !exists {
		return result
	}
	var values []string
	switch typed := raw.(type) {
	case []string:
		values = append(values, typed...)
	case []interface{}:
		for _, item := range typed {
			values = append(values, fmt.Sprint(item))
		}
	case string:
		if json.Unmarshal([]byte(strings.TrimSpace(typed)), &values) != nil {
			values = strings.Fields(strings.Trim(strings.TrimSpace(typed), "[]"))
		}
	}
	for _, value := range values {
		if normalized := normalizedAIAgentPath(value); normalized != "" {
			result[normalized] = true
		}
	}
	return result
}

func latestAgentLifecycleEvent(db *gorm.DB, taskID, agentID string) (models.AgentEvent, bool, error) {
	var event models.AgentEvent
	err := agentLifecycleEventQuery(db, taskID, agentID).First(&event).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return models.AgentEvent{}, false, nil
	}
	if err != nil {
		return models.AgentEvent{}, false, err
	}
	return event, true, nil
}

func agentLifecycleEventQuery(db *gorm.DB, taskID, agentID string) *gorm.DB {
	return db.Where(
		"task_id = ? AND agent_id = ? AND event_type IN ?",
		taskID,
		agentID,
		[]string{"agent_start", "agent_complete", "agent_error"},
	).Order("sequence DESC")
}

func agentLifecycleAllowsAutomatedEvidenceReview(event models.AgentEvent, found, optional bool) bool {
	if !found {
		return optional
	}
	if event.EventType != "agent_complete" || !strings.EqualFold(strings.TrimSpace(event.Status), "completed") {
		return false
	}
	var metadata map[string]interface{}
	if json.Unmarshal([]byte(event.MetadataJSON), &metadata) != nil {
		return false
	}
	return !metadataBool(metadata, "partial")
}

func metadataBool(metadata map[string]interface{}, key string) bool {
	value, exists := metadata[key]
	if !exists {
		return false
	}
	switch typed := value.(type) {
	case bool:
		return typed
	case string:
		parsed, _ := strconv.ParseBool(strings.TrimSpace(typed))
		return parsed
	default:
		return false
	}
}

func metadataBoolPresentAndFalse(metadata map[string]interface{}, key string) bool {
	if _, exists := metadata[key]; !exists {
		return false
	}
	return !metadataBool(metadata, key)
}

func findingHasCanonicalAITaxonomy(key string, finding models.Finding) bool {
	if strings.HasPrefix(key, "class:") {
		return true
	}
	return strings.HasPrefix(key, "cwe:") && ai.LocalizedCWEIdentity(finding.CWE, "zh-CN") != ""
}

// canonicalizeAIFindingIdentity is deliberately used both during candidate
// normalization and immediately before persistence. The second call protects
// resumed/imported checkpoints from bypassing the normal candidate pipeline.
func canonicalizeAIFindingIdentity(finding models.Finding) (models.Finding, bool) {
	key, label := findingTaxonomy(finding)
	if !findingHasCanonicalAITaxonomy(key, finding) {
		return finding, false
	}
	// AI findings are persisted with a Chinese weakness name regardless of the
	// model response language. This is a storage contract, not a UI fallback:
	// English or opaque identities must never leak into new finding rows.
	identity := localizedTaxonomyLabel(key, label, "zh-CN")
	if strings.TrimSpace(identity) == "" || !containsHan(identity) {
		return finding, false
	}
	// Keep a concrete Chinese weakness name supplied by the analyzer (for
	// example “PBKDF2 迭代次数过低” or “Session Cookie 缺少 HttpOnly”), while
	// still storing the broad canonical taxonomy in Category. This avoids
	// presenting every cryptographic issue merely as “弱加密/密码学风险”.
	specificIdentity := ""
	for _, candidate := range []string{finding.VulnerabilityType, finding.Title} {
		candidate = strings.TrimSpace(candidate)
		if containsHan(candidate) && ai.IsSpecificFindingIdentity(candidate) && !ai.IsGenericFindingIdentity(candidate) &&
			compactFindingIdentity(candidate) != compactFindingIdentity(identity) {
			specificIdentity = candidate
			break
		}
	}
	finding.Title = firstNonEmpty(specificIdentity, identity)
	finding.Category = identity
	finding.VulnerabilityType = firstNonEmpty(specificIdentity, identity)
	scanner := strings.ToLower(strings.TrimSpace(finding.Scanner))
	if scanner == "candidate" || strings.HasPrefix(scanner, "aicr") {
		finding.Scanner = "ai_llm"
	}
	return finding, true
}

func compactFindingIdentity(value string) string {
	return strings.ToLower(regexp.MustCompile(`[^\p{L}\p{N}]+`).ReplaceAllString(strings.TrimSpace(value), ""))
}

func findingEvidenceText(finding models.Finding) string {
	return strings.ToLower(strings.Join([]string{
		finding.Title,
		finding.Category,
		finding.Scanner,
		finding.Description,
		finding.DataFlow,
		finding.CodeSnippet,
		finding.FunctionCode,
		finding.POC,
		finding.Suggestion,
		finding.CWE,
		finding.CVE,
		ToolRuleIDFromEvidence(finding.EvidenceJSON),
		finding.FilePath,
	}, " "))
}

func findingRequiresTaintEvidence(key string) bool {
	switch key {
	case "class:sql_injection", "class:xss", "class:ssrf", "class:path_traversal", "class:command_injection", "class:open_redirect",
		"class:template_injection", "class:nosql_injection", "class:ldap_injection", "class:xpath_injection", "class:code_injection",
		"class:response_splitting", "class:log_injection", "class:file_upload", "class:deserialization":
		return true
	default:
		return false
	}
}

func findingRequiresLogicEvidence(key string, finding models.Finding) bool {
	if findingHasExactCWE(finding, "601", "338") {
		return false
	}
	if findingIsDirectSecurityConfigurationWeakness(finding) {
		return false
	}
	switch key {
	case "class:authorization", "class:object_authorization", "class:function_authorization", "class:mass_assignment", "class:race_condition", "class:workflow", "class:single_use", "class:price_tampering", "class:role_escalation":
		return true
	}
	text := strings.ToLower(strings.Join([]string{finding.Scanner, finding.Tags, finding.CWE}, " "))
	return strings.EqualFold(strings.TrimSpace(finding.Scanner), "logic_semantic") ||
		textContainsAny(text, "business_logic", "logic:", "cwe-841", "cwe-837")
}

func findingIsDirectSecurityConfigurationWeakness(finding models.Finding) bool {
	identity := strings.ToLower(strings.Join([]string{finding.Title, finding.Category, finding.VulnerabilityType}, " "))
	code := strings.ToLower(strings.Join([]string{finding.CodeSnippet, finding.FunctionCode, finding.CodeContext, finding.DataFlow}, "\n"))
	return strings.Contains(identity, "h2") && strings.Contains(code, "h2-console") && strings.Contains(code, "permitall")
}

func findingHasVerifiedLogicChain(finding models.Finding, key string) bool {
	roles := make(map[string]bool)
	for _, node := range modelChainNodesToAgent(finding.ChainNodes) {
		role := strings.ToLower(strings.TrimSpace(node.Role))
		evidence := strings.TrimSpace(node.Evidence)
		code := firstNonEmpty(node.FunctionCode, finding.FunctionCode, finding.CodeSnippet)
		if evidence == "" || code == "" || !flowEvidenceMatchesSource(evidence, code) || nonExecutableEvidenceLine(evidence) {
			continue
		}
		roles[role] = true
	}
	if !roles["entry"] || (!roles["effect"] && !roles["commit"]) {
		return false
	}
	switch key {
	case "class:race_condition":
		return roles["state_check"] && roles["commit"]
	case "class:workflow", "class:single_use":
		return (roles["object"] || roles["state_check"]) && (roles["effect"] || roles["commit"])
	default:
		return roles["object"] && (roles["effect"] || roles["commit"])
	}
}

func findingLogicCounterexamplesInspected(finding models.Finding) bool {
	if normalizeAgentVerificationStatus(finding.VerificationStatus) != "confirmed" {
		return false
	}
	text := strings.ToLower(strings.Join([]string{
		finding.VerificationReason, finding.AIExplanation, finding.DataFlow, finding.Description,
	}, " "))
	return textContainsAny(text,
		"middleware", "aop", "global", "tenant", "owner", "policy", "plugin", "database constraint", "unique constraint", "transaction", "lock", "version",
		"中间件", "全局", "租户", "归属", "策略", "插件", "数据库约束", "唯一约束", "事务", "行锁", "版本号", "反例",
	)
}

func findingHasFlowEvidence(finding models.Finding) bool {
	nodes := modelChainNodesToAgent(finding.ChainNodes)
	hasSource, hasSink := false, false
	for _, node := range nodes {
		code := firstNonEmpty(node.FunctionCode, finding.FunctionCode, finding.CodeSnippet)
		if strings.TrimSpace(node.Evidence) == "" || !flowEvidenceMatchesSource(node.Evidence, code) {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(node.Role)) {
		case "source":
			hasSource = true
		case "sink":
			hasSink = !nonExecutableEvidenceLine(node.Evidence) && inferredSinkCallPattern.MatchString(node.Evidence)
		}
	}
	return hasSource && hasSink
}

func findingHasVerifiedTaintFlow(finding models.Finding, key string) bool {
	state := findingTaintEvidenceStateFor(finding, key)
	return state.HasSource && state.HasSink && state.Connected
}

type findingTaintEvidenceState struct {
	HasSource     bool
	HasSink       bool
	Connected     bool
	Defended      bool
	DefenseReason string
}

func findingTaintEvidenceStateFor(finding models.Finding, key string) findingTaintEvidenceState {
	nodes := modelChainNodesToAgent(finding.ChainNodes)
	state := findingTaintEvidenceState{}
	tainted := map[string]bool{}
	connectedSinks := make([]ai.FindingChainNode, 0, 2)
	for _, node := range nodes {
		if !strings.EqualFold(strings.TrimSpace(node.Role), "source") {
			continue
		}
		evidence := strings.TrimSpace(node.Evidence)
		code := firstNonEmpty(node.FunctionCode, finding.FunctionCode, finding.CodeSnippet)
		name := strings.TrimSpace(node.Name)
		if evidence == "" || code == "" || !flowEvidenceMatchesSource(evidence, code) || nonExecutableEvidenceLine(evidence) ||
			name == "" || invalidSourceNodeName(name) || !sourceNameMatchesEvidence(name, evidence) ||
			!taintSourceEvidenceMatches(key, evidence) {
			continue
		}
		state.HasSource = true
		for _, identifier := range taintIdentifiers(name) {
			tainted[identifier] = true
		}
		// Keep expression sources (for example request.getParameter) so a
		// direct source call inside the sink is also recognized.
		normalized := strings.ToLower(normalizeSourceText(name))
		if normalized != "" {
			tainted[normalized] = true
		}
	}

	for nodeIndex, node := range nodes {
		if !strings.EqualFold(strings.TrimSpace(node.Role), "propagation") {
			continue
		}
		evidence := strings.TrimSpace(node.Evidence)
		code := firstNonEmpty(node.FunctionCode, finding.FunctionCode, finding.CodeSnippet)
		if evidence == "" || code == "" || !flowEvidenceMatchesSource(evidence, code) {
			continue
		}
		if !evidenceUsesTaint(evidence, tainted) {
			for _, parameter := range taintedIndexedCallParameters(finding, node, nodes[:nodeIndex], tainted) {
				tainted[strings.ToLower(parameter)] = true
			}
			for _, parameter := range taintedParametersAcrossCallBoundary(nodes[:nodeIndex], evidence, tainted) {
				tainted[strings.ToLower(parameter)] = true
			}
		}
		if !evidenceUsesTaint(evidence, tainted) {
			continue
		}
		if assigned := assignedIdentifier(evidence); assigned != "" {
			tainted[strings.ToLower(assigned)] = true
		}
		for _, parameter := range inferredParameterNames(evidence) {
			tainted[strings.ToLower(parameter)] = true
		}
		if name := strings.TrimSpace(node.Name); name != "" && !genericChainNodeName(name) && sourceNameMatchesEvidence(name, evidence) {
			for _, identifier := range taintIdentifiers(name) {
				tainted[identifier] = true
			}
		}
	}

	for _, node := range nodes {
		if !strings.EqualFold(strings.TrimSpace(node.Role), "sink") {
			continue
		}
		evidence := strings.TrimSpace(node.Evidence)
		code := firstNonEmpty(node.FunctionCode, finding.FunctionCode, finding.CodeSnippet)
		if evidence == "" || code == "" || !flowEvidenceMatchesSource(evidence, code) || !taintSinkEvidenceMatches(key, evidence, firstNonEmpty(node.FilePath, finding.FilePath)) {
			continue
		}
		state.HasSink = true
		if evidenceUsesTaint(evidence, tainted) {
			state.Connected = true
			connectedSinks = append(connectedSinks, node)
		}
	}
	if state.Connected {
		// Every connected sink must be protected. A safe query/output does not
		// disprove an unsafe sibling operation in this same candidate.
		state.Defended = true
		for _, sink := range connectedSinks {
			// Source-owned exact proofs do not depend on whether the LLM
			// remembered to label the actual binding/encoder as a defense node.
			reason, defended := exactSourceSinkDefense(key, sink, finding, tainted)
			if defended {
				state.DefenseReason = reason
				continue
			}
			for _, defense := range nodes {
				if !strings.EqualFold(strings.TrimSpace(defense.Role), "defense") {
					continue
				}
				if reason, ok := findingDefenseAppliesToSink(key, defense, sink, finding, tainted); ok {
					defended = true
					state.DefenseReason = reason
					break
				}
			}
			if !defended {
				state.Defended = false
				state.DefenseReason = ""
				break
			}
		}
	}
	return state
}

// taintedParametersAcrossCallBoundary maps tainted caller arguments to the
// corresponding callee parameters. Code-SAG can build an inter-file chain such
// as controller.simpleQuery(customer.getName()) -> simpleQuery(String name),
// but identifier-only propagation cannot otherwise know that name is tainted.
func taintedParametersAcrossCallBoundary(prior []ai.FindingChainNode, declaration string, tainted map[string]bool) []string {
	if !looksLikeFunctionDeclaration(declaration) {
		return nil
	}
	callee := inferredCallName(declaration)
	parameters := inferredParameterNames(declaration)
	if callee == "" || len(parameters) == 0 {
		return nil
	}
	callee = callee[strings.LastIndex(callee, ".")+1:]
	result := make([]string, 0, len(parameters))
	for _, node := range prior {
		if strings.EqualFold(strings.TrimSpace(node.Role), "sink") || looksLikeFunctionDeclaration(node.Evidence) {
			continue
		}
		arguments := callArgumentsForName(node.Evidence, callee)
		for index, argument := range arguments {
			if index >= len(parameters) {
				break
			}
			if evidenceUsesTaint(argument, tainted) && !containsString(result, parameters[index]) {
				result = append(result, parameters[index])
			}
		}
	}
	return result
}

func looksLikeFunctionDeclaration(evidence string) bool {
	trimmed := strings.TrimSpace(evidence)
	if trimmed == "" {
		return false
	}
	close := strings.LastIndex(trimmed, ")")
	if close < 0 {
		return false
	}
	tail := strings.TrimSpace(trimmed[close+1:])
	return strings.HasPrefix(tail, "{") || strings.HasPrefix(strings.ToLower(tail), "throws ")
}

func callArgumentsForName(evidence, functionName string) []string {
	if strings.TrimSpace(evidence) == "" || strings.TrimSpace(functionName) == "" {
		return nil
	}
	pattern := regexp.MustCompile(`(?i)\b` + regexp.QuoteMeta(functionName) + `\s*\(`)
	location := pattern.FindStringIndex(evidence)
	if len(location) != 2 {
		return nil
	}
	open := location[1] - 1
	depth, quote, escaped := 0, rune(0), false
	for index, char := range evidence[open:] {
		absolute := open + index
		if quote != 0 {
			if escaped {
				escaped = false
				continue
			}
			if char == '\\' {
				escaped = true
				continue
			}
			if char == quote {
				quote = 0
			}
			continue
		}
		if char == '\'' || char == '"' || char == '`' {
			quote = char
			continue
		}
		switch char {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return splitTopLevelArguments(evidence[open+1 : absolute])
			}
		}
	}
	return nil
}

func splitTopLevelArguments(value string) []string {
	result := []string{}
	start, depth, quote, escaped := 0, 0, rune(0), false
	for index, char := range value {
		if quote != 0 {
			if escaped {
				escaped = false
				continue
			}
			if char == '\\' {
				escaped = true
				continue
			}
			if char == quote {
				quote = 0
			}
			continue
		}
		if char == '\'' || char == '"' || char == '`' {
			quote = char
			continue
		}
		switch char {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case ',':
			if depth == 0 {
				result = append(result, strings.TrimSpace(value[start:index]))
				start = index + 1
			}
		}
	}
	if tail := strings.TrimSpace(value[start:]); tail != "" {
		result = append(result, tail)
	}
	return result
}

func findingDefenseAppliesToSink(key string, defense, sink ai.FindingChainNode, finding models.Finding, tainted map[string]bool) (string, bool) {
	evidence := strings.TrimSpace(defense.Evidence)
	code := firstNonEmpty(defense.FunctionCode, finding.FunctionCode, finding.CodeSnippet)
	if evidence == "" || code == "" || nonExecutableEvidenceLine(evidence) || !flowEvidenceMatchesSource(evidence, code) {
		return "", false
	}
	defensePath := normalizeRelativePath(firstNonEmpty(defense.FilePath, finding.FilePath))
	sinkPath := normalizeRelativePath(firstNonEmpty(sink.FilePath, finding.FilePath))
	if defensePath == "" || sinkPath == "" || defensePath != sinkPath {
		return "", false
	}
	// A defense is path-bound only when it executes before the connected sink
	// in the same source file and close enough to belong to the same local flow.
	if defense.Line > 0 && sink.Line > 0 && (defense.Line > sink.Line || sink.Line-defense.Line > 500) {
		return "", false
	}
	code, start, end, local := localDefenseSource(defense, sink, finding)
	if !local {
		return "", false
	}
	if localFrameworkOverride(finding, defense, sink, code) {
		return "", false
	}

	switch key {
	case "class:xss":
		if contextualXSSDefense(code, start, end, defense, sink, tainted) {
			return "当前输出的 HTML 文本位置使用匹配的转义，且使用的是同一路径上未被覆盖的转义结果", true
		}
	case "class:sql_injection":
		localDefense, localSink := defense, sink
		localDefense.FunctionCode, localSink.FunctionCode = code, code
		if jdbcTemplateBoundSQLDefense(localDefense, localSink) || exactPreparedSQLDefense(code, sink.Evidence) {
			return "当前执行器使用固定 SQL 占位符和独立参数绑定，未混用相邻方法或其他执行器的防护", true
		}
	case "class:path_traversal":
		if exactPathBoundaryDefense(code, start, end, defense, sink) {
			return "同一 Path 对象解析为真实路径后经过目录边界拒绝检查，且未被重新赋值后进入读取操作", true
		}
	}
	// Other framework/custom guards are reviewed with their actual source by
	// the independent model. Names, CSP and nearby return/throw keywords alone
	// must not override that review with a deterministic false-positive verdict.
	return "", false
}

func taintSourceEvidenceMatches(key, evidence string) bool {
	if key != "class:deserialization" {
		return true
	}
	// A fixed local file passed to ObjectInputStream is not evidence of an
	// exploitable deserialization vulnerability. For this category the source
	// must show an external/request-controlled origin.
	return defaultFlowSourcePattern.MatchString(evidence) || textContainsAny(strings.ToLower(evidence),
		"multipartfile", "fileupload", "inputstream request", "socket.getinputstream", "message.getbody", "@message", "@payload",
	)
}

func taintIdentifiers(value string) []string {
	ignored := map[string]bool{
		"request": true, "req": true, "getparameter": true, "query": true, "body": true,
		"params": true, "headers": true, "cookies": true, "string": true, "object": true,
	}
	result := make([]string, 0, 4)
	for _, identifier := range regexp.MustCompile(`[A-Za-z_$][A-Za-z0-9_$]*`).FindAllString(strings.ToLower(value), -1) {
		if len(identifier) < 2 || ignored[identifier] || containsString(result, identifier) {
			continue
		}
		result = append(result, identifier)
	}
	return result
}

func evidenceUsesTaint(evidence string, tainted map[string]bool) bool {
	normalized := strings.ToLower(normalizeSourceText(evidence))
	for name := range tainted {
		if name == "" {
			continue
		}
		if strings.Contains(name, ".") || strings.Contains(name, "(") {
			if strings.Contains(normalized, name) {
				return true
			}
			continue
		}
		if regexp.MustCompile(`\b` + regexp.QuoteMeta(name) + `\b`).MatchString(normalized) {
			return true
		}
	}
	return false
}

func assignedIdentifier(evidence string) string {
	match := regexp.MustCompile(`(?:^|\s)([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::=|=)`).FindStringSubmatch(evidence)
	if len(match) > 1 {
		return match[1]
	}
	return ""
}

func findingHasCategorySinkEvidence(finding models.Finding, key string) bool {
	code := firstNonEmpty(finding.FunctionCode, finding.CodeSnippet)
	for _, line := range strings.Split(strings.ReplaceAll(code, "\r\n", "\n"), "\n") {
		if taintSinkEvidenceMatches(key, line, finding.FilePath) {
			return true
		}
	}
	return false
}

func taintSinkEvidenceMatches(key, evidence string, filePaths ...string) bool {
	if nonExecutableEvidenceLine(evidence) {
		return false
	}
	if key == "class:path_traversal" && len(filePaths) > 0 && isJavaScriptSource(filePaths[0]) {
		// A generated source/sink node cannot turn a browser dialog into a
		// filesystem operation. Preserve other real calls on the same line.
		masked := []byte(evidence)
		for _, loc := range filesystemOpenCall.FindAllStringIndex(evidence, -1) {
			if nonFilesystemOpen(filePaths[0], evidence, loc[0]) {
				copy(masked[loc[0]:loc[1]], blankSourceRegion(evidence[loc[0]:loc[1]]))
			}
		}
		evidence = string(masked)
	}
	patterns := map[string]*regexp.Regexp{
		"class:sql_injection":      regexp.MustCompile(`(?i)\b(queryForList|queryForObject|jdbcTemplate\.(?:query|update|execute|batchUpdate)|executeQuery|executeUpdate|createStatement|db\.(?:Query|QueryContext|Exec|ExecContext)|cursor\.execute|connection\.execute)\b`),
		"class:xss":                regexp.MustCompile(`(?i)(<%=\s*(?:request\s*\.\s*)?getParameter\s*\(|response\.(?:getWriter|write)|\.print(?:ln)?\s*\(|\.write\s*\(|render\s*\(|innerHTML|dangerouslySetInnerHTML|v-html\s*=|(?:v-bind:|:)href\s*=|th:u?text\s*=)`),
		"class:ssrf":               regexp.MustCompile(`(?i)(openConnection|httpClient\.(?:send|execute)|fetch\s*\(|requests\.(?:get|post|request)|http\.(?:Get|Post)|RestTemplate)`),
		"class:path_traversal":     regexp.MustCompile(`(?i)\b(FileInputStream|FileOutputStream|Files\.(?:read|write|delete|move)|open\s*\(|readFile|writeFile)`),
		"class:command_injection":  regexp.MustCompile(`(?i)(Runtime\.getRuntime|exec\.Command|ProcessBuilder|system\s*\(|popen\s*\()`),
		"class:open_redirect":      regexp.MustCompile(`(?i)(sendRedirect|redirect\s*\()`),
		"class:template_injection": regexp.MustCompile(`(?i)(render_template_string|Template\s*\(|FreeMarker|Velocity|Thymeleaf|SpEL|OGNL|eval\s*\(|Function\s*\()`),
		"class:nosql_injection":    regexp.MustCompile(`(?i)(mongo(?:Template|Client|Collection)|\.find\s*\(|\.aggregate\s*\(|\$where|\$regex)`),
		"class:ldap_injection":     regexp.MustCompile(`(?i)(DirContext\.search|LdapTemplate\.search|ldap_search|\.search\s*\()`),
		"class:xpath_injection":    regexp.MustCompile(`(?i)(XPathExpression|XPathFactory|xpath\.evaluate|selectNodes?\s*\()`),
		"class:code_injection":     regexp.MustCompile(`(?i)(eval\s*\(|exec\s*\(|Function\s*\(|ScriptEngine|GroovyShell|compile\s*\()`),
		"class:response_splitting": regexp.MustCompile(`(?i)(setHeader\s*\(|addHeader\s*\(|Header\s*\(|writeHead\s*\()`),
		"class:log_injection":      regexp.MustCompile(`(?i)((?:logger|log)\.(?:trace|debug|info|warn|warning|error|fatal|print|printf|println|log)\s*\()`),
		"class:file_upload":        regexp.MustCompile(`(?i)(MultipartFile|transferTo\s*\(|Files\.(?:write|copy)|FileOutputStream|writeFile\s*\(|move\s*\()`),
		"class:deserialization":    regexp.MustCompile(`(?i)(ObjectInputStream|\.readObject\s*\(|pickle\.loads?\s*\(|yaml\.load\s*\(|BinaryFormatter|DeserializeObject\s*\(|JSON\.parseObject\s*\()`),
	}
	pattern := patterns[key]
	return pattern != nil && pattern.MatchString(evidence)
}

func sourceLineCount(source string) int {
	if source == "" {
		return 0
	}
	lines := strings.Split(strings.ReplaceAll(source, "\r\n", "\n"), "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	return len(lines)
}

func findingHasToolEvidence(finding models.Finding) bool {
	text := strings.ToLower(strings.Join([]string{finding.Scanner, finding.Description, finding.DataFlow, finding.Category}, " "))
	return textContainsAny(text,
		"semgrep", "joern", "bandit", "gitleaks", "trufflehog", "trivy", "osv-scanner", "npm-audit", "pip-audit", "gosec",
		"govulncheck", "snyk", "rule:", "cve-", "ghsa-", "osv-",
	)
}

func findingHasStableDependencyToolEvidence(finding models.Finding) bool {
	text := strings.ToLower(strings.Join([]string{finding.Scanner, finding.Description, finding.DataFlow, finding.Category}, " "))
	return textContainsAny(text,
		"trivy", "osv-scanner", "npm-audit", "npm audit", "pip-audit", "pip audit", "safety", "govulncheck", "snyk",
	)
}

func findingLooksDependencyIssue(finding models.Finding, text string) bool {
	switch ToolFindingTypeFromEvidence(finding.EvidenceJSON) {
	case "dependency":
		return true
	case "misconfiguration", "secret", "license":
		return false
	}
	if strings.TrimSpace(finding.CVE) != "" || strings.Contains(text, "cve-") || strings.Contains(text, "ghsa-") || strings.Contains(text, "osv-") {
		return true
	}
	// A manifest is only a location. Treating every issue in pom.xml as an SCA
	// result caused plugin passwords and configuration weaknesses to be rejected
	// merely because they did not have a CVE.
	semanticText := strings.ToLower(strings.Join([]string{
		finding.Title, finding.Category, finding.VulnerabilityType,
		finding.Description, finding.DataFlow, finding.Scanner,
	}, " "))
	if findingHasStableDependencyToolEvidence(finding) && findingHasDependencyManifestEvidence(finding, text) {
		return true
	}
	return textContainsAny(semanticText,
		"dependency vulnerability", "vulnerable dependency", "known vulnerable package", "affected package",
		"npm audit", "osv-scanner", "govulncheck",
		"依赖漏洞", "组件漏洞",
	)
}

func findingHasDependencyManifestEvidence(finding models.Finding, text string) bool {
	path := strings.ToLower(filepath.ToSlash(strings.TrimSpace(finding.FilePath)))
	if textContainsAny(path,
		"package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml",
		"go.mod", "go.sum", "pom.xml", "build.gradle", "gradle.lockfile",
		"requirements.txt", "poetry.lock", "pipfile.lock", "composer.lock", "gemfile.lock",
	) {
		return true
	}
	return textContainsAny(text,
		"manifest", "lockfile", "package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml",
		"go.mod", "go.sum", "pom.xml", "build.gradle", "gradle.lockfile",
		"requirements.txt", "poetry.lock", "pipfile.lock", "composer.lock", "gemfile.lock",
	)
}

func findingSecretLooksPlaceholder(finding models.Finding) bool {
	if hasLiteralPasswordHashInput(strings.Join([]string{finding.CodeSnippet, finding.FunctionCode}, "\n")) {
		// A default password actually fed to a password hash is not neutralized
		// by a filename/description saying "sample" or "demo".
		return false
	}
	// Filenames, POCs and words elsewhere in the function cannot neutralize
	// an actual credential. Default passwords such as changeme remain findings.
	values := credentialLiteralAssignments(strings.Join([]string{finding.CodeSnippet, finding.FunctionCode}, "\n"))
	if len(values) == 0 {
		return false
	}
	for _, value := range values {
		if !explicitCredentialPlaceholder(value[2]) {
			return false
		}
	}
	return true
}

var (
	findingYAMLCredentialPattern    = regexp.MustCompile(`(?im)^\s*(?:password|passwd|credential|keystore[_-]?pass(?:word)?)\s*:\s*[A-Za-z0-9._@!#%+\-/]{1,128}\s*(?:#.*)?$`)
	findingXMLCredentialPattern     = regexp.MustCompile(`(?is)<(?:password|passwd|credential|keystorepass(?:word)?)>\s*[^<$][^<]{0,127}\s*</(?:password|passwd|credential|keystorepass(?:word)?)>`)
	findingCredentialBuilderPattern = regexp.MustCompile(`(?i)\.(?:password|setPassword|withPassword)\s*\([^;\r\n]*["'][^"'\r\n]+["'][^;\r\n]*\)`)
	findingPrivateSaltPattern       = regexp.MustCompile(`(?i)\b(?:private[_-]?salt|pepper)[A-Za-z0-9_]*\b\s*(?::|=)[^;\r\n]*(?:\{\s*\d|["'][^"'\r\n]+["'])`)
	findingSecretExposureSink       = regexp.MustCompile(`(?i)\b(?:console\.log|(?:logger|log)\.(?:trace|debug|info|warn|warning|error|fatal|log)|print|printf|document\.write|innerhtml|res\.(?:json|send|write)|response\.write)\s*\(`)
)

func findingSecretHasConcreteExposureEvidence(finding models.Finding) bool {
	code := strings.Join([]string{finding.CodeSnippet, finding.FunctionCode, finding.CodeContext}, "\n")
	if hasLiteralPasswordHashInput(code) {
		return true
	}
	if hasConcreteCredentialAssignment(code) ||
		findingYAMLCredentialPattern.MatchString(code) || findingXMLCredentialPattern.MatchString(code) ||
		findingCredentialBuilderPattern.MatchString(code) || findingPrivateSaltPattern.MatchString(code) ||
		strings.Contains(strings.ToUpper(code), "BEGIN PRIVATE KEY") {
		return true
	}
	if sensitiveArgumentExposure(code, finding.FilePath) {
		return true
	}
	for _, node := range modelChainNodesToAgent(firstNonEmpty(finding.DataFlowPath, finding.ChainNodes)) {
		if strings.EqualFold(strings.TrimSpace(node.Role), "sink") &&
			sensitiveArgumentExposure(node.Evidence, firstNonEmpty(node.FilePath, finding.FilePath)) {
			return true
		}
	}
	return false
}

func findingContextMarkedWeak(text string) bool {
	return textContainsAny(text,
		"evidence incomplete", "context unsupported", "context check found incomplete",
		"context support missing", "上下文特征不足", "上下文证据不足", "建议人工复核",
	)
}

func findingEvidenceContractNote(decision findingEvidenceDecision) string {
	parts := []string{}
	if strings.TrimSpace(decision.Reason) != "" {
		parts = append(parts, decision.Reason)
	}
	if len(decision.Missing) > 0 {
		parts = append(parts, "缺少："+strings.Join(decision.Missing, "、"))
	}
	if len(parts) == 0 {
		parts = append(parts, "证据需要分析人员复核")
	}
	label := "人工复核"
	if decision.Action == "false_positive" {
		label = "误报"
	}
	return fmt.Sprintf("证据合同：%s；判定：%s。", strings.Join(parts, "; "), label)
}

func textContainsAny(text string, needles ...string) bool {
	for _, needle := range needles {
		if needle != "" && strings.Contains(text, strings.ToLower(needle)) {
			return true
		}
	}
	return false
}

type findingMergeGroup struct {
	finding   models.Finding
	label     string
	count     int
	locations map[string]bool
	scanners  map[string]bool
	statuses  map[string]int
}

func dependencyFindingMergeKey(finding models.Finding) string {
	if findingType := ToolFindingTypeFromEvidence(finding.EvidenceJSON); findingType != "" && findingType != "dependency" {
		return ""
	}
	scanner := strings.ToLower(strings.TrimSpace(finding.Scanner))
	if ToolFindingTypeFromEvidence(finding.EvidenceJSON) != "dependency" {
		switch scanner {
		case "trivy", "osv-scanner", "npm-audit", "pip-audit", "safety", "govulncheck":
		default:
			return ""
		}
	}
	advisory := firstNonEmpty(strings.TrimSpace(finding.CVE), strings.TrimSpace(ToolRuleIDFromEvidence(finding.EvidenceJSON)))
	if externalAdvisoryID(advisory) == "" && !strings.HasPrefix(strings.ToLower(advisory), "go-") && !strings.HasPrefix(strings.ToLower(advisory), "pysec-") {
		return ""
	}
	packageName, version := toolDependencyIdentityFromEvidence(finding.EvidenceJSON)
	if packageName == "" {
		if separator := strings.Index(finding.Title, "："); separator > 0 {
			packageName = strings.TrimSpace(finding.Title[:separator])
		}
	}
	if packageName == "" {
		return ""
	}
	return strings.Join([]string{
		"dependency", strings.ToLower(advisory), strings.ToLower(packageName), strings.ToLower(version),
	}, "|")
}

func mergeScanFindings(findings []models.Finding) []models.Finding {
	return mergeScanFindingsObserved(findings, nil, nil)
}
func mergeScanFindingsObserved(findings []models.Finding, db *gorm.DB, task *models.ScanTask) []models.Finding {
	if len(findings) == 0 {
		return nil
	}
	// Rule scanning and some sandbox tools collect results concurrently. Sort
	// before grouping so equal findings always choose the same merge base and
	// downstream LLM review receives the same candidate order.
	findings = append([]models.Finding(nil), findings...)
	for i := range findings {
		findings[i] = RestoreToolFindingPresentation(findings[i])
	}
	sort.SliceStable(findings, func(i, j int) bool {
		return stableFindingOrderKey(findings[i]) < stableFindingOrderKey(findings[j])
	})
	groups := map[string]*findingMergeGroup{}
	order := make([]string, 0, len(findings))
	for _, finding := range findings {
		key, label := "", ""
		dependencyKey := dependencyFindingMergeKey(finding)
		if dependencyKey != "" {
			key = dependencyKey
			label = firstNonEmpty(finding.Category, finding.Scanner, "第三方依赖已知漏洞")
		} else if isTrivyFinding(finding) {
			key = "tool:trivy:" + normalizeFindingText(firstNonEmpty(ToolRuleIDFromEvidence(finding.EvidenceJSON), finding.Title))
			label = "trivy"
		} else {
			key, label = findingTaxonomy(finding)
		}
		if strings.TrimSpace(key) == "" {
			key = findingIssueKey(finding)
			label = firstNonEmpty(finding.Category, finding.Title, "安全发现")
		}
		// Source findings at different locations remain distinct. The same
		// package/version/advisory reported from inherited multi-module manifests
		// is one component exposure and is grouped across those manifests.
		if dependencyKey == "" {
			fileKey := normalizeRelativePath(finding.FilePath)
			if finding.LineNumber > 0 {
				key = fmt.Sprintf("%s|line:%d:%d|%s", fileKey, finding.LineNumber, finding.EndLine, key)
			} else {
				key = fileKey + "|unlocated:" + normalizeFindingText(firstNonEmpty(finding.Title, finding.CodeSnippet, finding.Scanner)) + "|" + key
			}
		}
		group, exists := groups[key]
		if !exists {
			group = &findingMergeGroup{
				finding:   finding,
				label:     label,
				locations: map[string]bool{},
				scanners:  map[string]bool{},
				statuses:  map[string]int{},
			}
			groups[key] = group
			order = append(order, key)
		} else {
			group.finding = mergeFinding(group.finding, finding)
		}
		group.count++
		if location := findingLocationKey(finding); location != "" {
			group.locations[location] = true
		}
		if scanner := strings.TrimSpace(finding.Scanner); scanner != "" {
			group.scanners[scanner] = true
		}
		group.statuses[strings.ToLower(firstNonEmpty(finding.Status, "open"))]++
	}

	merged := make([]models.Finding, 0, len(order))
	for _, key := range order {
		group := groups[key]
		finding := group.finding
		finding.Category = group.label
		finding.EvidenceJSON = withEvidenceScanners(finding.EvidenceJSON, sortedMapKeys(group.scanners, 0))
		if len(group.scanners) > 1 {
			finding.Scanner = "verified_merged"
		}
		finding.Status = mergedFindingStatus(group.statuses, group.count)
		finding.Status = statusWithVerification(finding.Status, finding.VerificationStatus)
		displayCount := findingMergeDisplayCount(group)
		if displayCount > 1 {
			finding.Title = fmt.Sprintf("%s（归并 %d 处）", group.label, displayCount)
			finding.Description = prependMergeSummary(finding.Description, group)
			finding.DataFlow = appendTextBlock(finding.DataFlow, mergeEvidenceBlock(group))
		} else {
			finding.Title = cleanScanMergeTitle(finding.Title, group.label)
			finding.Description = cleanSingleScanMergeText(finding.Description)
			finding.DataFlow = cleanSingleScanMergeText(finding.DataFlow)
		}
		reportableStatus := finding.Status != "false_positive" && finding.Status != "ignored"
		if reportableStatus && finding.Confidence < 0.6 {
			finding.Confidence = 0.6
		}
		if reportableStatus && displayCount > 1 && finding.Confidence < 0.85 {
			finding.Confidence += 0.05
		}
		if finding.Confidence > 1 {
			finding.Confidence = 1
		}
		finding = RestoreToolFindingPresentation(finding)
		merged = append(merged, finding)
	}

	progress, finish := startPreparationProgress(db, task, "semantic_merge", "同文件同类型语义去重", len(merged))
	merged = mergeSemanticScanFindingsObserved(merged, progress)
	finish()
	merged = relateOverlappingAuthorizationCandidates(merged)
	sort.SliceStable(merged, func(i, j int) bool {
		left := scanSeverityRank(merged[i].Severity)
		right := scanSeverityRank(merged[j].Severity)
		if left != right {
			return left > right
		}
		return stableFindingOrderKey(merged[i]) < stableFindingOrderKey(merged[j])
	})
	return merged
}

func stableFindingOrderKey(finding models.Finding) string {
	return strings.Join([]string{
		strings.ToLower(strings.TrimSpace(finding.Title)),
		normalizeRelativePath(finding.FilePath),
		fmt.Sprintf("%010d", max(0, finding.LineNumber)),
		fmt.Sprintf("%010d", max(0, finding.EndLine)),
		strings.ToLower(strings.TrimSpace(finding.Scanner)),
		strings.ToLower(strings.TrimSpace(ToolRuleIDFromEvidence(finding.EvidenceJSON))),
		strings.ToLower(strings.TrimSpace(finding.Category)),
		strings.ToLower(strings.TrimSpace(finding.CWE)),
		strings.ToLower(strings.TrimSpace(finding.CVE)),
		strings.ToLower(strings.TrimSpace(finding.Description)),
		strings.ToLower(strings.TrimSpace(finding.DataFlow)),
		strings.ToLower(strings.TrimSpace(finding.CodeSnippet)),
		strings.ToLower(strings.TrimSpace(finding.FunctionCode)),
		strings.ToLower(strings.TrimSpace(finding.Suggestion)),
		strings.ToLower(strings.TrimSpace(finding.VerificationStatus)),
		strings.ToLower(strings.TrimSpace(finding.VerificationReason)),
		strings.TrimSpace(finding.ChainNodes),
	}, "\x00")
}

func mergeFinding(base, incoming models.Finding) models.Finding {
	base = RestoreToolFindingPresentation(base)
	incoming = RestoreToolFindingPresentation(incoming)
	protectedTrivy := isTrivyFinding(base)
	title, category := base.Title, base.Category
	description, suggestion := base.Description, base.Suggestion
	scanner := base.Scanner
	if scanSeverityRank(incoming.Severity) > scanSeverityRank(base.Severity) {
		base.Severity = incoming.Severity
	}
	if incoming.Confidence > base.Confidence {
		base.Confidence = incoming.Confidence
	}
	if incoming.LineNumber > 0 && (base.LineNumber == 0 || incoming.LineNumber < base.LineNumber) {
		base.LineNumber = incoming.LineNumber
	}
	if incoming.EndLine > base.EndLine {
		base.EndLine = incoming.EndLine
	}
	if len(strings.TrimSpace(incoming.Description)) > len(strings.TrimSpace(base.Description)) {
		base.Description = incoming.Description
	}
	if len(strings.TrimSpace(incoming.DataFlow)) > len(strings.TrimSpace(base.DataFlow)) {
		base.DataFlow = incoming.DataFlow
	}
	if strings.TrimSpace(base.CodeSnippet) == "" {
		base.CodeSnippet = incoming.CodeSnippet
	}
	if len(strings.TrimSpace(incoming.FunctionCode)) > len(strings.TrimSpace(base.FunctionCode)) {
		base.FunctionCode = incoming.FunctionCode
	}
	if strings.TrimSpace(base.Suggestion) == "" || len(strings.TrimSpace(incoming.Suggestion)) > len(strings.TrimSpace(base.Suggestion)) {
		base.Suggestion = incoming.Suggestion
	}
	if strings.TrimSpace(base.FixCode) == "" || len(strings.TrimSpace(incoming.FixCode)) > len(strings.TrimSpace(base.FixCode)) {
		base.FixCode = incoming.FixCode
	}
	if strings.TrimSpace(base.POC) == "" || len(strings.TrimSpace(incoming.POC)) > len(strings.TrimSpace(base.POC)) {
		base.POC = incoming.POC
	}
	if strings.TrimSpace(base.CWE) == "" {
		base.CWE = incoming.CWE
	}
	if status := strongerFindingStatus(base.Status, incoming.Status); status != "" {
		base.Status = status
	}
	base = mergeFindingVerification(base, incoming)
	base.Status = statusWithVerification(base.Status, base.VerificationStatus)
	if protectedTrivy {
		base.Title, base.Category = title, category
		base.Description, base.Suggestion = description, suggestion
		base.Scanner = scanner
		base = RestoreToolFindingPresentation(base)
	}
	return mergeFindingDetailFields(base, incoming)
}

func mergeFindingVerification(base, incoming models.Finding) models.Finding {
	incomingStatus := normalizeAgentVerificationStatus(incoming.VerificationStatus)
	baseStatus := normalizeAgentVerificationStatus(base.VerificationStatus)
	// A rejected result must not silently outrank a confirmed result (and vice
	// versa). Conflicting independent evidence is explicitly reviewable.
	if (baseStatus == "rejected" && incomingStatus == "confirmed") || (baseStatus == "confirmed" && incomingStatus == "rejected") {
		base.VerificationStatus = "needs_review"
		base.VerificationReason = "Conflicting verification evidence: confirmed and rejected results were returned by different scanners."
		base.Status = "open"
	} else if verificationRank(incomingStatus) > verificationRank(baseStatus) {
		base.VerificationStatus = incomingStatus
		base.VerificationReason = incoming.VerificationReason
	} else if incomingStatus != "" && incomingStatus == baseStatus && len(strings.TrimSpace(incoming.VerificationReason)) > len(strings.TrimSpace(base.VerificationReason)) {
		base.VerificationReason = incoming.VerificationReason
	}
	if chainNodeCount(incoming.ChainNodes) > chainNodeCount(base.ChainNodes) {
		base.ChainNodes = incoming.ChainNodes
	}
	if strings.TrimSpace(incoming.MissingEvidence) != "" && strings.TrimSpace(incoming.MissingEvidence) != "[]" {
		base.MissingEvidence = incoming.MissingEvidence
	} else if normalizeAgentVerificationStatus(incoming.VerificationStatus) == "confirmed" || normalizeAgentVerificationStatus(incoming.VerificationStatus) == "rejected" {
		base.MissingEvidence = "[]"
	}
	base.EvidenceJSON = mergeEvidenceJSON(base.EvidenceJSON, incoming.EvidenceJSON)
	return base
}

func mergeEvidenceJSON(base, incoming string) string {
	base, incoming = strings.TrimSpace(base), strings.TrimSpace(incoming)
	if base == "" {
		return incoming
	}
	if incoming == "" || incoming == base {
		return base
	}
	var left, right map[string]interface{}
	if json.Unmarshal([]byte(base), &left) != nil || json.Unmarshal([]byte(incoming), &right) != nil {
		if len(incoming) > len(base) {
			return incoming
		}
		return base
	}
	result := evidenceMapWithoutSources(left)
	sources := deduplicateEvidenceSources(append(evidenceSourceEntries(left), evidenceSourceEntries(right)...))
	if len(sources) > 0 {
		result["evidence_sources"] = sources
	}
	scanners := append(EvidenceScannersFromJSON(base), EvidenceScannersFromJSON(incoming)...)
	resultJSON, err := json.Marshal(result)
	if err != nil {
		return base
	}
	return withEvidenceScanners(string(resultJSON), scanners)
}

func evidenceMapWithoutSources(source map[string]interface{}) map[string]interface{} {
	result := make(map[string]interface{}, len(source))
	for key, value := range source {
		if key != "evidence_sources" {
			result[key] = value
		}
	}
	return result
}

func evidenceSourceEntries(source map[string]interface{}) []interface{} {
	entries := []interface{}{evidenceMapWithoutSources(source)}
	if existing, ok := source["evidence_sources"].([]interface{}); ok {
		entries = append(entries, existing...)
	}
	return entries
}

func deduplicateEvidenceSources(values []interface{}) []interface{} {
	result := make([]interface{}, 0, len(values))
	seen := map[string]bool{}
	for _, value := range values {
		raw, err := json.Marshal(value)
		if err != nil || seen[string(raw)] {
			continue
		}
		seen[string(raw)] = true
		result = append(result, value)
	}
	return result
}

// EvidenceScannersFromJSON returns the durable scanner provenance attached to
// a finding, including provenance nested by repeated merge operations.
func EvidenceScannersFromJSON(raw string) []string {
	var payload map[string]interface{}
	if json.Unmarshal([]byte(strings.TrimSpace(raw)), &payload) != nil {
		return nil
	}
	seen := map[string]bool{}
	var collect func(map[string]interface{})
	collect = func(item map[string]interface{}) {
		for _, key := range []string{"tool", "scanner"} {
			if value, ok := item[key].(string); ok && strings.TrimSpace(value) != "" && value != "verified_merged" {
				seen[strings.TrimSpace(value)] = true
			}
		}
		if values, ok := item["evidence_scanners"].([]interface{}); ok {
			for _, value := range values {
				if name, ok := value.(string); ok && strings.TrimSpace(name) != "" && name != "verified_merged" {
					seen[strings.TrimSpace(name)] = true
				}
			}
		}
		if sources, ok := item["evidence_sources"].([]interface{}); ok {
			for _, source := range sources {
				if child, ok := source.(map[string]interface{}); ok {
					collect(child)
				}
			}
		}
	}
	collect(payload)
	return sortedMapKeys(seen, 0)
}

func withEvidenceScanners(raw string, scanners []string) string {
	payload := map[string]interface{}{}
	_ = json.Unmarshal([]byte(strings.TrimSpace(raw)), &payload)
	seen := map[string]bool{}
	for _, scanner := range append(EvidenceScannersFromJSON(raw), scanners...) {
		scanner = strings.TrimSpace(scanner)
		if scanner != "" && scanner != "verified_merged" {
			seen[scanner] = true
		}
	}
	if len(seen) == 0 {
		return raw
	}
	payload["evidence_scanners"] = sortedMapKeys(seen, 0)
	result, err := json.Marshal(payload)
	if err != nil {
		return raw
	}
	return string(result)
}

func verificationRank(status string) int {
	switch normalizeAgentVerificationStatus(status) {
	case "rejected":
		return 5
	case "confirmed":
		return 4
	case "not_required":
		return 3
	case "needs_review":
		return 2
	case "unverified":
		return 1
	default:
		return 0
	}
}

func chainNodeCount(raw string) int {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "null" {
		return 0
	}
	var nodes []json.RawMessage
	if err := json.Unmarshal([]byte(raw), &nodes); err != nil {
		return 0
	}
	return len(nodes)
}

func strongerFindingStatus(base, incoming string) string {
	base = normalizeAgentFindingStatus(base)
	incoming = normalizeAgentFindingStatus(incoming)
	if findingStatusRank(incoming) > findingStatusRank(base) {
		return incoming
	}
	return base
}

func findingStatusRank(status string) int {
	switch normalizeAgentFindingStatus(status) {
	case "false_positive":
		return 5
	case "confirmed":
		return 4
	case "fixed":
		return 3
	case "ignored":
		return 2
	case "open":
		return 1
	default:
		return 0
	}
}

func statusWithVerification(status, verificationStatus string) string {
	status = normalizeAgentFindingStatus(status)
	switch normalizeAgentVerificationStatus(verificationStatus) {
	case "rejected":
		return "false_positive"
	case "confirmed":
		if status == "" || status == "open" {
			return "confirmed"
		}
	case "needs_review", "unverified":
		// A review-only result is not a formal vulnerability even if an earlier
		// stage left Status=confirmed. Keep both persisted fields consistent.
		if status == "confirmed" {
			return "open"
		}
	}
	if status == "" {
		return "open"
	}
	return status
}

func findingTaxonomy(finding models.Finding) (string, string) {
	// A structured CWE is stronger evidence than model-generated prose. The
	// previous mixed switch evaluated title text first, so CWE-1004 accompanied
	// by an XSS narrative became class:xss and CWE-798 accompanied by an access
	// control narrative became class:authorization. Both were then evaluated by
	// the wrong evidence contract and rejected despite exact local evidence.
	if key, label := findingExactCWETaxonomy(finding); key != "" {
		return key, label
	}
	text := strings.ToLower(strings.Join([]string{
		finding.Title,
		finding.Category,
		finding.Description,
		finding.DataFlow,
		finding.CWE,
	}, " "))

	switch {
	case findingHasExactCWE(finding, "89") || strings.Contains(text, "sql injection") || strings.Contains(text, "sql 注入") || strings.Contains(text, "sql注入"):
		return "class:sql_injection", "SQL 注入"
	case findingHasExactCWE(finding, "94") || strings.Contains(text, "code injection") || strings.Contains(text, "eval injection") || strings.Contains(text, "代码注入") || strings.Contains(text, "动态代码求值注入"):
		return "class:code_injection", "代码注入"
	case findingHasExactCWE(finding, "78") || strings.Contains(text, "command injection") || strings.Contains(text, "os command injection") || strings.Contains(text, "命令注入") || strings.Contains(text, "命令执行"):
		return "class:command_injection", "命令注入"
	case findingHasExactCWE(finding, "611") || strings.Contains(text, "xml external entity") || strings.Contains(text, "xxe") || strings.Contains(text, "外部实体"):
		return "class:xxe", "XML 外部实体注入（XXE）"
	case findingHasExactCWE(finding, "79") || strings.Contains(text, "xss") || strings.Contains(text, "cross-site scripting") || strings.Contains(text, "跨站"):
		return "class:xss", "跨站脚本 XSS"
	case findingHasExactCWE(finding, "918") || strings.Contains(text, "ssrf") || strings.Contains(text, "server-side request forgery") || strings.Contains(text, "服务端请求伪造"):
		return "class:ssrf", "服务端请求伪造（SSRF）"
	case findingHasExactCWE(finding, "352") || strings.Contains(text, "csrf") || strings.Contains(text, "cross-site request forgery") || strings.Contains(text, "跨站请求伪造"):
		return "class:csrf", "跨站请求伪造（CSRF）"
	case findingHasExactCWE(finding, "1336") || strings.Contains(text, "server-side template injection") || strings.Contains(text, "template injection") || strings.Contains(text, "ssti") || strings.Contains(text, "模板注入"):
		return "class:template_injection", "服务端模板注入（SSTI）"
	case findingHasExactCWE(finding, "943") || strings.Contains(text, "nosql injection") || strings.Contains(text, "nosql 注入"):
		return "class:nosql_injection", "NoSQL 注入"
	case findingHasExactCWE(finding, "90") || strings.Contains(text, "ldap injection") || strings.Contains(text, "ldap 注入"):
		return "class:ldap_injection", "LDAP 注入"
	case findingHasExactCWE(finding, "643") || strings.Contains(text, "xpath injection") || strings.Contains(text, "xpath 注入"):
		return "class:xpath_injection", "XPath 注入"
	case findingHasExactCWE(finding, "93", "113") || strings.Contains(text, "crlf injection") || strings.Contains(text, "http response splitting") || strings.Contains(text, "header injection") || strings.Contains(text, "响应拆分") || strings.Contains(text, "crlf 注入"):
		return "class:response_splitting", "HTTP 响应拆分（CRLF 注入）"
	case findingHasExactCWE(finding, "117") || strings.Contains(text, "log injection") || strings.Contains(text, "log forging") || strings.Contains(text, "日志注入") || strings.Contains(text, "日志伪造"):
		return "class:log_injection", "日志注入"
	case findingHasExactCWE(finding, "434") || strings.Contains(text, "unrestricted upload") || strings.Contains(text, "unsafe file upload") || strings.Contains(text, "file upload") || strings.Contains(text, "文件上传") || strings.Contains(text, "上传文件"):
		return "class:file_upload", "危险文件上传限制不当"
	case findingHasExactCWE(finding, "22", "23", "36") || strings.Contains(text, "path traversal") || strings.Contains(text, "directory traversal") || strings.Contains(text, "路径遍历") || strings.Contains(text, "路径穿越"):
		return "class:path_traversal", "路径穿越"
	case findingHasExactCWE(finding, "601") || strings.Contains(text, "open redirect") || strings.Contains(text, "开放重定向"):
		return "class:open_redirect", "开放重定向"
	case strings.Contains(text, "idor") || strings.Contains(text, "bola") || strings.Contains(text, "对象级授权"):
		return "class:object_authorization", "对象级授权缺失（IDOR/BOLA）"
	case strings.Contains(text, "角色或权限字段越权修改") || strings.Contains(text, "role escalation") || strings.Contains(text, "permission modification"):
		return "class:role_escalation", "角色或权限字段越权修改"
	case strings.Contains(text, "关键功能缺少权限校验") || strings.Contains(text, "function-level authorization"):
		return "class:function_authorization", "关键功能缺少权限校验"
	case findingHasExactCWE(finding, "862", "863", "639") || strings.Contains(text, "broken access control") || strings.Contains(text, "missing authorization") || strings.Contains(text, "improper authorization") || strings.Contains(text, "authorization bypass") || strings.Contains(text, "越权") || strings.Contains(text, "权限校验") || strings.Contains(text, "访问控制") || strings.Contains(text, "缺少授权") || strings.Contains(text, "修复授权"):
		return "class:authorization", "访问控制缺陷"
	case findingHasExactCWE(finding, "287", "306") || strings.Contains(text, "authentication bypass") || strings.Contains(text, "missing authentication") || strings.Contains(text, "improper authentication") || strings.Contains(text, "身份认证") || strings.Contains(text, "认证绕过"):
		return "class:authentication", "身份认证缺陷"
	case findingHasExactCWE(finding, "521") || strings.Contains(text, "weak password") || strings.Contains(text, "password policy") || strings.Contains(text, "密码强度") || strings.Contains(text, "弱口令策略"):
		return "class:weak_password", "密码强度要求不足"
	case findingHasExactCWE(finding, "295") || strings.Contains(text, "certificate validation") || strings.Contains(text, "certificate verification") || strings.Contains(text, "证书验证"):
		return "class:certificate_validation", "证书验证不当"
	case findingHasExactCWE(finding, "312", "319") || strings.Contains(text, "cleartext storage") || strings.Contains(text, "cleartext transmission") || strings.Contains(text, "plaintext storage") || strings.Contains(text, "plaintext transmission") || strings.Contains(text, "明文存储") || strings.Contains(text, "明文传输"):
		return "class:cleartext_exposure", "敏感信息明文存储或传输"
	case findingHasExactCWE(finding, "209", "215") || strings.Contains(text, "error message information") || strings.Contains(text, "debug information") || strings.Contains(text, "stack trace exposure") || strings.Contains(text, "错误消息泄露") || strings.Contains(text, "调试信息泄露"):
		return "class:information_exposure", "敏感信息泄露"
	case findingHasExactCWE(finding, "614", "1004", "1275") || strings.Contains(text, "insecure cookie") || strings.Contains(text, "missing httponly") || strings.Contains(text, "missing secure flag") || strings.Contains(text, "samesite") || strings.Contains(text, "cookie 安全"):
		return "class:cookie_security", "Cookie 安全属性配置不当"
	case findingHasExactCWE(finding, "942") || strings.Contains(text, "permissive cors") || strings.Contains(text, "cors misconfiguration") || strings.Contains(text, "cross-origin resource sharing") || strings.Contains(text, "跨域资源共享"):
		return "class:cors", "跨域资源共享配置过宽（CORS）"
	case findingHasExactCWE(finding, "841") || strings.Contains(text, "workflow bypass") || strings.Contains(text, "业务流程状态跳转") || strings.Contains(text, "行为工作流"):
		return "class:workflow", "业务流程状态跳转校验缺失"
	case findingHasExactCWE(finding, "837") || strings.Contains(text, "single-use") || strings.Contains(text, "单次业务操作") || strings.Contains(text, "重复执行"):
		return "class:single_use", "单次业务操作可被重复执行"
	case strings.Contains(text, "客户端可控金额") || strings.Contains(text, "price tampering") || strings.Contains(text, "amount tampering"):
		return "class:price_tampering", "客户端可控金额或价格篡改"
	case findingHasExactCWE(finding, "362", "367") || strings.Contains(text, "race condition") || strings.Contains(text, "toctou") || strings.Contains(text, "竞态条件"):
		return "class:race_condition", "竞态条件"
	case findingHasExactCWE(finding, "400", "770", "1333") || strings.Contains(text, "resource consumption") || strings.Contains(text, "missing rate limit") || strings.Contains(text, "rate limiting") || strings.Contains(text, "regular expression denial") || strings.Contains(text, "redos") || strings.Contains(text, "资源消耗") || strings.Contains(text, "速率限制") || strings.Contains(text, "正则表达式拒绝服务"):
		return "class:resource_exhaustion", "资源耗尽型拒绝服务"
	case findingHasExactCWE(finding, "330", "331", "338") || strings.Contains(text, "insufficiently random") || strings.Contains(text, "predictable random") || strings.Contains(text, "weak random") || strings.Contains(text, "insufficient entropy") || strings.Contains(text, "随机数") || strings.Contains(text, "熵值不足"):
		return "class:weak_random", "随机数安全性不足"
	case findingHasExactCWE(finding, "384") || strings.Contains(text, "session fixation") || strings.Contains(text, "会话固定"):
		return "class:session_fixation", "会话固定"
	case findingHasExactCWE(finding, "16") || strings.Contains(text, "security misconfiguration") || strings.Contains(text, "insecure configuration") || strings.Contains(text, "debug mode enabled") || strings.Contains(text, "安全配置不当") || strings.Contains(text, "调试模式启用"):
		return "class:security_configuration", "安全配置不当"
	case findingHasExactCWE(finding, "20") || strings.Contains(text, "improper input validation") || strings.Contains(text, "insufficient input validation") || strings.Contains(text, "输入验证不当"):
		return "class:input_validation", "输入验证不当"
	case findingHasExactCWE(finding, "321"):
		return "class:hardcoded_crypto_key", "使用硬编码加密密钥"
	case findingHasExactCWE(finding, "325", "326", "327", "328", "329", "780") || strings.Contains(text, "cryptographic") || strings.Contains(text, "crypto") || strings.Contains(text, "weak cipher") || strings.Contains(text, "md5") || strings.Contains(text, "sha1") || strings.Contains(text, "sha1withdsa") || strings.Contains(text, "oaep") || strings.Contains(text, "弱加密") || strings.Contains(text, "不安全的加密") || strings.Contains(text, "密码学风险"):
		return "class:cryptography", "弱加密/密码学风险"
	case findingHasExactCWE(finding, "798") || strings.Contains(text, "hard-coded credential") || strings.Contains(text, "hardcoded credential") || strings.Contains(text, "secret exposure") || strings.Contains(text, "secret") || strings.Contains(text, "token") || strings.Contains(text, "password") || strings.Contains(text, "credential") || strings.Contains(text, "敏感信息泄露") || strings.Contains(text, "硬编码凭据") || strings.Contains(text, "密钥") || strings.Contains(text, "密码"):
		return "class:secret_exposure", "敏感信息泄露"
	case findingHasExactCWE(finding, "502") || strings.Contains(text, "deserial") || strings.Contains(text, "反序列化"):
		return "class:deserialization", "反序列化风险"
	case findingHasExactCWE(finding, "915") || strings.Contains(text, "mass assignment") || strings.Contains(text, "批量赋值"):
		return "class:mass_assignment", "批量赋值"
	}

	if cwe := strings.ToUpper(strings.TrimSpace(finding.CWE)); cwe != "" {
		return "cwe:" + strings.ToLower(cwe), cwe
	}
	category := strings.TrimSpace(finding.Category)
	if category != "" && !isToolCategory(category) && !ai.IsGenericFindingIdentity(category) {
		return "category:" + normalizeFindingText(category), category
	}
	title := strings.TrimSpace(stripToolTitle(finding.Title))
	if title != "" && !ai.IsGenericFindingIdentity(title) {
		return "title:" + normalizeFindingText(title), title
	}
	return "", ""
}

func findingExactCWETaxonomy(finding models.Finding) (string, string) {
	switch {
	case findingHasExactCWE(finding, "89"):
		return "class:sql_injection", "SQL 注入"
	case findingHasExactCWE(finding, "94"):
		return "class:code_injection", "代码注入"
	case findingHasExactCWE(finding, "78"):
		return "class:command_injection", "命令注入"
	case findingHasExactCWE(finding, "611"):
		return "class:xxe", "XML 外部实体注入（XXE）"
	case findingHasExactCWE(finding, "79"):
		return "class:xss", "跨站脚本 XSS"
	case findingHasExactCWE(finding, "918"):
		return "class:ssrf", "服务端请求伪造（SSRF）"
	case findingHasExactCWE(finding, "352"):
		return "class:csrf", "跨站请求伪造（CSRF）"
	case findingHasExactCWE(finding, "1336"):
		return "class:template_injection", "服务端模板注入（SSTI）"
	case findingHasExactCWE(finding, "943"):
		return "class:nosql_injection", "NoSQL 注入"
	case findingHasExactCWE(finding, "90"):
		return "class:ldap_injection", "LDAP 注入"
	case findingHasExactCWE(finding, "643"):
		return "class:xpath_injection", "XPath 注入"
	case findingHasExactCWE(finding, "93", "113"):
		return "class:response_splitting", "HTTP 响应拆分（CRLF 注入）"
	case findingHasExactCWE(finding, "117"):
		return "class:log_injection", "日志注入"
	case findingHasExactCWE(finding, "434"):
		return "class:file_upload", "危险文件上传限制不当"
	case findingHasExactCWE(finding, "22", "23", "36"):
		return "class:path_traversal", "路径穿越"
	case findingHasExactCWE(finding, "601"):
		return "class:open_redirect", "开放重定向"
	case findingHasExactCWE(finding, "639"):
		return "class:object_authorization", "对象级授权缺失（IDOR/BOLA）"
	case findingHasExactCWE(finding, "269", "284", "285", "862", "863"):
		return "class:authorization", "访问控制缺陷"
	case findingHasExactCWE(finding, "287", "306"):
		return "class:authentication", "身份认证缺陷"
	case findingHasExactCWE(finding, "521"):
		return "class:weak_password", "密码强度要求不足"
	case findingHasExactCWE(finding, "295"):
		return "class:certificate_validation", "证书验证不当"
	case findingHasExactCWE(finding, "312", "319"):
		return "class:cleartext_exposure", "敏感信息明文存储或传输"
	case findingHasExactCWE(finding, "209", "215"):
		return "class:information_exposure", "敏感信息泄露"
	case findingHasExactCWE(finding, "614", "1004", "1275"):
		return "class:cookie_security", "Cookie 安全属性配置不当"
	case findingHasExactCWE(finding, "942"):
		return "class:cors", "跨域资源共享配置过宽（CORS）"
	case findingHasExactCWE(finding, "841"):
		return "class:workflow", "业务流程状态跳转校验缺失"
	case findingHasExactCWE(finding, "837"):
		return "class:single_use", "单次业务操作可被重复执行"
	case findingHasExactCWE(finding, "362", "367"):
		return "class:race_condition", "竞态条件"
	case findingHasExactCWE(finding, "400", "770", "1333"):
		return "class:resource_exhaustion", "资源耗尽型拒绝服务"
	case findingHasExactCWE(finding, "330", "331", "338"):
		return "class:weak_random", "随机数安全性不足"
	case findingHasExactCWE(finding, "384"):
		return "class:session_fixation", "会话固定"
	case findingHasExactCWE(finding, "16"):
		return "class:security_configuration", "安全配置不当"
	case findingHasExactCWE(finding, "20"):
		return "class:input_validation", "输入验证不当"
	case findingHasExactCWE(finding, "321"):
		return "class:hardcoded_crypto_key", "使用硬编码加密密钥"
	case findingHasExactCWE(finding, "325", "326", "327", "328", "329", "759", "760", "780", "916"):
		return "class:cryptography", "弱加密/密码学风险"
	case findingHasExactCWE(finding, "532", "798"):
		return "class:secret_exposure", "敏感信息泄露"
	case findingHasExactCWE(finding, "502"):
		return "class:deserialization", "反序列化风险"
	case findingHasExactCWE(finding, "915"):
		return "class:mass_assignment", "批量赋值"
	default:
		return "", ""
	}
}

func findingIssueKey(finding models.Finding) string {
	key, _ := findingTaxonomy(finding)
	return strings.Join([]string{
		normalizeRelativePath(finding.FilePath),
		fmt.Sprintf("%d", finding.LineNumber),
		key,
		normalizeFindingText(finding.Title),
	}, "|")
}

func findingLocationKey(finding models.Finding) string {
	pathValue := strings.TrimSpace(normalizeRelativePath(finding.FilePath))
	if pathValue == "" {
		return ""
	}
	if finding.LineNumber > 0 {
		return fmt.Sprintf("%s:%d", pathValue, finding.LineNumber)
	}
	return pathValue
}

func findingMergeDisplayCount(group *findingMergeGroup) int {
	if group == nil {
		return 0
	}
	if len(group.locations) > 0 {
		return len(group.locations)
	}
	return group.count
}

func mergedFindingStatus(statuses map[string]int, total int) string {
	if len(statuses) == 0 {
		return "open"
	}
	if statuses["open"] > 0 {
		return "open"
	}
	if statuses["confirmed"] > 0 {
		return "confirmed"
	}
	if total > 0 && statuses["fixed"] == total {
		return "fixed"
	}
	if statuses["false_positive"] > 0 {
		return "false_positive"
	}
	if statuses["ignored"] > 0 {
		return "ignored"
	}
	return "open"
}

func cleanScanMergeTitle(title, label string) string {
	title = strings.TrimSpace(title)
	if title == "" {
		return strings.TrimSpace(label)
	}
	if strings.Contains(title, "归并") || strings.Contains(strings.ToLower(title), "merged") {
		return firstNonEmpty(label, title)
	}
	return title
}

func cleanSingleScanMergeText(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	replacements := []string{
		"已按漏洞类型和位置归并 1 处命中。",
		"已按漏洞类型和位置归并 1 处命中",
		"已通过验证流程归并 1 处命中，按同类漏洞合并为当前问题。",
		"已通过验证流程归并 1 处命中，按同类漏洞合并为当前问题",
	}
	for _, old := range replacements {
		value = strings.ReplaceAll(value, old, "")
	}
	value = strings.ReplaceAll(value, "归并位置：", "影响位置：")
	return strings.TrimSpace(value)
}

func findingReviewSignature(finding models.Finding) string {
	signatures := findingReviewSignatures(finding)
	if len(signatures) == 0 {
		return ""
	}
	return signatures[0]
}

func findingReviewSignatures(finding models.Finding) []string {
	key, _ := findingTaxonomy(finding)
	if strings.TrimSpace(key) == "" {
		key = findingIssueKey(finding)
	}
	if key == "" {
		return nil
	}
	cwe := normalizeFindingText(finding.CWE)
	path := strings.ToLower(strings.TrimSpace(normalizeRelativePath(finding.FilePath)))
	addCWE := func(parts []string) []string {
		if cwe != "" {
			parts = append(parts, "cwe:"+cwe)
		}
		return parts
	}
	seen := map[string]bool{}
	result := make([]string, 0, 4)
	add := func(parts []string) {
		signature := strings.Join(addCWE(parts), "|")
		if signature != "" && !seen[signature] {
			seen[signature] = true
			result = append(result, signature)
		}
	}
	if fingerprint := strings.TrimSpace(finding.Fingerprint); fingerprint != "" {
		add([]string{"fingerprint:" + fingerprint})
	}
	if path != "" && finding.LineNumber > 0 {
		add([]string{key, "loc:" + fmt.Sprintf("%s:%d", path, finding.LineNumber)})
	}
	if path != "" {
		add([]string{key, "file:" + path})
	}
	if path == "" {
		global := normalizeFindingText(firstNonEmpty(finding.Title, finding.Category, finding.Scanner))
		if global != "" {
			add([]string{key, "global:" + global})
		}
	}
	return result
}

func normalizeFindingText(value string) string {
	value = strings.ToLower(strings.TrimSpace(stripToolTitle(value)))
	value = findingNormalizePattern.ReplaceAllString(value, "_")
	return strings.Trim(value, "_")
}

func stripToolTitle(value string) string {
	value = strings.TrimSpace(value)
	if strings.HasPrefix(value, "[") {
		if idx := strings.Index(value, "]"); idx >= 0 && idx+1 < len(value) {
			value = strings.TrimSpace(value[idx+1:])
		}
	}
	value = strings.TrimPrefix(value, "rule:")
	return strings.TrimSpace(value)
}

func isToolCategory(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "semgrep", "joern", "bandit", "gitleaks", "trufflehog", "trivy", "osv-scanner", "npm-audit", "pip-audit", "gosec", "ai_llm", "rule", "regex":
		return true
	default:
		return false
	}
}

func prependMergeSummary(description string, group *findingMergeGroup) string {
	summary := fmt.Sprintf("已通过验证流程归并 %d 处命中，按同类漏洞合并为当前问题。", findingMergeDisplayCount(group))
	locations := sortedMapKeys(group.locations, 8)
	if len(locations) > 0 {
		summary += "\n影响位置：" + strings.Join(locations, "；")
	}
	scanners := sortedMapKeys(group.scanners, 6)
	if len(scanners) > 0 {
		summary += "\n证据来源：" + strings.Join(scanners, "、")
	}
	return appendTextBlock(summary, description)
}

func mergeEvidenceBlock(group *findingMergeGroup) string {
	locations := sortedMapKeys(group.locations, 12)
	if len(locations) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("影响位置：")
	for _, location := range locations {
		b.WriteString("\n- " + location)
	}
	return b.String()
}

func sortedMapKeys(values map[string]bool, limit int) []string {
	keys := make([]string, 0, len(values))
	for value := range values {
		if strings.TrimSpace(value) != "" {
			keys = append(keys, value)
		}
	}
	sort.Strings(keys)
	if limit > 0 && len(keys) > limit {
		keys = append(keys[:limit], fmt.Sprintf("等 %d 项", len(keys)))
	}
	return keys
}

func appendTextBlock(base, extra string) string {
	base = strings.TrimSpace(base)
	extra = strings.TrimSpace(extra)
	if extra == "" {
		return base
	}
	if base == "" {
		return extra
	}
	if strings.Contains(base, extra) {
		return base
	}
	return base + "\n\n" + extra
}

func scanSeverityRank(severity string) int {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "critical":
		return 5
	case "high":
		return 4
	case "medium":
		return 3
	case "low":
		return 2
	default:
		return 1
	}
}

// updateScanStats 更新扫描统计
func updateScanStats(db *gorm.DB, task *models.ScanTask, findings []models.Finding) {
	stats := map[string]int{
		"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0,
	}
	reportable := 0
	for _, f := range findings {
		if !findingIsReportable(f) {
			continue
		}
		reportable++
		stats[f.Severity]++
	}
	task.Findings = reportable
	task.Critical = stats["critical"]
	task.High = stats["high"]
	task.Medium = stats["medium"]
	task.Low = stats["low"]
	task.Info = stats["info"]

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
	failure := db.Model(&models.ScanTask{}).Where("id = ? AND status <> ?", task.ID, "cancelled").Updates(map[string]interface{}{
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
	db.Model(&models.ScanTask{}).Where("id = ? AND status <> ?", task.ID, "cancelled").Update("error_msg", warning)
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
	db.Model(&models.ScanTask{}).Where("id = ? AND status <> ?", task.ID, "cancelled").Update("phase", phase)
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
	return task.Status == "cancelled"
}

func markScanCancelled(db *gorm.DB, task *models.ScanTask) {
	if db == nil || task == nil {
		return
	}
	completedAt := time.Now()
	result := db.Model(&models.ScanTask{}).Where("id = ?", task.ID).Updates(map[string]interface{}{
		"status":       "cancelled",
		"phase":        "cancelled",
		"completed_at": completedAt,
	})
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

func maxAnalyzeFiles() int {
	if config.Config != nil && config.Config.MaxAnalyzeFiles > 0 {
		return config.Config.MaxAnalyzeFiles
	}
	return 100000
}

func maxFileSizeBytes() int {
	if config.Config != nil && config.Config.MaxFileSizeKB > 0 {
		return config.Config.MaxFileSizeKB * 1024
	}
	return 200 * 1024
}

func maxAIAgentFileInputs() int {
	if config.Config != nil && config.Config.AIAgentMaxFileInputs > 0 {
		return config.Config.AIAgentMaxFileInputs
	}
	return config.DefaultAIAgentMaxFileInputs
}

func maxAIAgentFindings() int {
	if config.Config != nil && config.Config.AIAgentMaxFindings > 0 {
		return config.Config.AIAgentMaxFindings
	}
	return config.DefaultAIAgentMaxFindings
}

func aiDeepReviewBudgetMessage(sourceSelected, sourceTotal, inputSelected, inputTotal, findingSelected, findingTotal int) string {
	limited := make([]string, 0, 3)
	if sourceSelected < sourceTotal {
		limited = append(limited, fmt.Sprintf("source_files=%d/%d", sourceSelected, sourceTotal))
	}
	if inputSelected < inputTotal {
		limited = append(limited, fmt.Sprintf("file_inputs=%d/%d", inputSelected, inputTotal))
	}
	if findingSelected < findingTotal {
		limited = append(limited, fmt.Sprintf("findings=%d/%d", findingSelected, findingTotal))
	}
	if len(limited) == 0 {
		return ""
	}
	return "AI 深度复核覆盖范围提示：" + strings.Join(limited, ", ") +
		"；请检查具体源码读取/资源预算缺口及未完成批次；候选不会因历史数量上限被跳过，规则及沙箱工具覆盖情况另行报告"
}

func scanConcurrency() int {
	if config.Config != nil && config.Config.ScanConcurrency > 0 {
		return config.Config.ScanConcurrency
	}
	return 5
}

func relativeDisplayPath(rootPath, filePath string) string {
	absRoot, rootErr := filepath.Abs(rootPath)
	absFile, fileErr := filepath.Abs(filePath)
	if rootErr == nil && fileErr == nil {
		if rel, err := filepath.Rel(absRoot, absFile); err == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
			return filepath.ToSlash(rel)
		}
	}
	return filepath.ToSlash(filePath)
}

func relativeAgentFilePaths(rootPath string, files []string) []string {
	paths := make([]string, 0, len(files))
	for _, file := range files {
		paths = append(paths, relativeDisplayPath(rootPath, file))
	}
	return paths
}

func lineOffsets(content string) []int {
	offsets := []int{0}
	for i := 0; i < len(content); i++ {
		if content[i] == '\n' {
			offsets = append(offsets, i+1)
		}
	}
	return offsets
}

func lineForOffset(offsets []int, offset int) int {
	if len(offsets) == 0 || offset <= 0 {
		return 1
	}
	line := sort.Search(len(offsets), func(i int) bool {
		return offsets[i] > offset
	})
	if line < 1 {
		return 1
	}
	return line
}

func codeSnippet(lines []string, line, radius int) (string, int) {
	if len(lines) == 0 {
		return "", line
	}
	if line < 1 {
		line = 1
	}
	if line > len(lines) {
		line = len(lines)
	}

	start := line - radius
	if start < 1 {
		start = 1
	}
	end := line + radius
	if end > len(lines) {
		end = len(lines)
	}

	var b strings.Builder
	for i := start; i <= end; i++ {
		fmt.Fprintf(&b, "%4d | %s\n", i, lines[i-1])
	}
	return strings.TrimRight(b.String(), "\n"), end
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

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func findingDescription(rule models.AuditRule, filePath string, line int) string {
	if desc := strings.TrimSpace(rule.Description); desc != "" {
		return desc
	}
	name := firstNonEmpty(rule.Name, rule.Category, "审计规则")
	return fmt.Sprintf("规则 %s 在 %s:%d 匹配到可疑代码，请结合上下文确认风险。", name, filePath, line)
}

func findingSuggestion(rule models.AuditRule) string {
	text := strings.ToLower(rule.Category + " " + rule.Name)
	switch {
	case strings.Contains(text, "sql"):
		return "使用参数化查询或 ORM 绑定变量，避免把用户输入拼接进 SQL。"
	case strings.Contains(text, "xss"):
		return "对输出进行上下文相关编码，避免直接写入 HTML，并优先使用框架的安全渲染 API。"
	case strings.Contains(text, "命令") || strings.Contains(text, "command"):
		return "避免把外部输入传给系统命令；如必须执行，使用参数数组、白名单和最小权限账户。"
	case strings.Contains(text, "路径") || strings.Contains(text, "path"):
		return "对文件名做规范化和根目录约束，拒绝绝对路径和包含上级目录跳转的输入。"
	case strings.Contains(text, "密钥") || strings.Contains(text, "secret") || strings.Contains(text, "token") || strings.Contains(text, "password"):
		return "移除硬编码敏感信息，改用密钥管理服务或环境变量，并轮换已暴露的凭据。"
	case strings.Contains(text, "反序列化") || strings.Contains(text, "deserialize"):
		return "不要反序列化不可信数据；如无法避免，使用安全格式、类型白名单和完整性校验。"
	case strings.Contains(text, "ssrf"):
		return "对目标 URL 做协议、主机和网段白名单校验，禁止访问内网和元数据服务地址。"
	case strings.Contains(text, "xxe"):
		return "禁用外部实体解析和 DTD，使用安全的 XML parser 配置。"
	default:
		return "请审查该匹配位置，确认输入来源、信任边界和防护措施是否充分。"
	}
}

// generateFixReference 基于源代码生成默认修复参考
// 修复代码必须基于实际源代码进行修改，不可使用未出现的代码或通用示例
func defaultFixCode(rule models.AuditRule, functionCode, snippet string) string {
	return sourceDerivedFixCode(rule.Category+" "+rule.Name+" "+rule.CWE, firstNonEmpty(functionCode, snippet))
}

func generateFixReference(functionCode, snippet, category, suggestion string) string {
	return sourceDerivedFixCode(category+" "+suggestion, firstNonEmpty(functionCode, snippet))
}

// fixSQLInjection 基于源代码修复 SQL 注入
func fixSQLInjection(code, lowerCode string) string {
	if !strings.Contains(lowerCode, "select") && !strings.Contains(lowerCode, "insert") && !strings.Contains(lowerCode, "update") && !strings.Contains(lowerCode, "delete") && !strings.Contains(lowerCode, "execute") && !strings.Contains(lowerCode, "query") {
		return code
	}

	fixed := code

	if strings.Contains(lowerCode, "statement") || strings.Contains(lowerCode, "jdbc") || strings.Contains(lowerCode, "java") {
		fixed = replaceSQLStringConcatJava(fixed)
	} else if strings.Contains(lowerCode, "db.query") || strings.Contains(lowerCode, "db.exec") || strings.Contains(lowerCode, "go") {
		fixed = replaceSQLStringConcatGo(fixed)
	} else if strings.Contains(lowerCode, "cursor.execute") || strings.Contains(lowerCode, "connection.execute") || strings.Contains(lowerCode, "python") {
		fixed = replaceSQLStringConcatPython(fixed)
	} else if strings.Contains(lowerCode, "pdo") || strings.Contains(lowerCode, "php") {
		fixed = replaceSQLStringConcatPHP(fixed)
	} else if strings.Contains(lowerCode, "sqlcommand") || strings.Contains(lowerCode, "sqldataadapter") || strings.Contains(lowerCode, "c#") {
		fixed = replaceSQLStringConcatCSharp(fixed)
	} else if strings.Contains(lowerCode, "string.format") || strings.Contains(lowerCode, "concat") {
		fixed = replaceSQLStringConcatGeneric(fixed)
	}

	return fixed
}

func replaceSQLStringConcatJava(code string) string {
	re := regexp.MustCompile(`(executeQuery|executeUpdate|execute)\s*\(\s*(".*?"|'.*?')\s*(\+\s*[\w.]+)*\s*\)`)
	return re.ReplaceAllString(code, "executeQuery(sql, $3)")
}

func replaceSQLStringConcatGo(code string) string {
	re := regexp.MustCompile(`(db\.Query|db\.Exec|db\.QueryContext|db\.ExecContext)\s*\(\s*(".*?"|'.*?')\s*(\+.*?)\)`)
	return re.ReplaceAllString(code, "$1(ctx, $2, args...)")
}

func replaceSQLStringConcatPython(code string) string {
	re := regexp.MustCompile(`(execute|executemany)\s*\(\s*(".*?"|'.*?')\s*(\+.*?)\)`)
	return re.ReplaceAllString(code, "$1($2, params)")
}

func replaceSQLStringConcatPHP(code string) string {
	re := regexp.MustCompile(`(prepare|query|execute)\s*\(\s*(".*?"|'.*?')\s*(\.\s*\$[\w]+)*\s*\)`)
	return re.ReplaceAllString(code, "$1($2)")
}

func replaceSQLStringConcatCSharp(code string) string {
	re := regexp.MustCompile(`(ExecuteReader|ExecuteNonQuery|ExecuteScalar)\s*\(\s*(".*?"|'.*?')\s*(\+\s*[\w.]+)*\s*\)`)
	return re.ReplaceAllString(code, "$1(command, args)")
}

func replaceSQLStringConcatGeneric(code string) string {
	re := regexp.MustCompile(`(".*?"|'.*?')\s*(\+\s*[\w.]+)+`)
	return re.ReplaceAllString(code, "$1")
}

// fixXSS 基于源代码修复 XSS
func fixXSS(code, lowerCode string) string {
	if !strings.Contains(lowerCode, "print") && !strings.Contains(lowerCode, "write") && !strings.Contains(lowerCode, "echo") && !strings.Contains(lowerCode, "html") && !strings.Contains(lowerCode, "render") && !strings.Contains(lowerCode, "response") {
		return code
	}

	if strings.Contains(lowerCode, "java") || strings.Contains(lowerCode, "jsp") || strings.Contains(lowerCode, "thymeleaf") {
		return code
	} else if strings.Contains(lowerCode, "go") {
		return strings.ReplaceAll(code, ".Write(", ".Write(html.EscapeString(")
	} else if strings.Contains(lowerCode, "python") || strings.Contains(lowerCode, "django") || strings.Contains(lowerCode, "flask") {
		return strings.ReplaceAll(code, "return ", "return mark_safe(escape(")
	}

	return code
}

// fixCommandInjection 基于源代码修复命令注入
func fixCommandInjection(code, lowerCode string) string {
	if !strings.Contains(lowerCode, "exec") && !strings.Contains(lowerCode, "system") && !strings.Contains(lowerCode, "command") && !strings.Contains(lowerCode, "shell") && !strings.Contains(lowerCode, "bash") && !strings.Contains(lowerCode, "cmd") {
		return code
	}

	if strings.Contains(lowerCode, "exec.command") {
		re := regexp.MustCompile(`exec\.Command\s*\(\s*(".*?"|'.*?')\s*(\+.*?)\)`)
		return re.ReplaceAllString(code, "exec.Command($1, args...)")
	} else if strings.Contains(lowerCode, "runtime.exec") {
		re := regexp.MustCompile(`Runtime\.getRuntime\(\)\.exec\s*\(\s*(".*?"|'.*?')\s*(\+.*?)\)`)
		return re.ReplaceAllString(code, "Runtime.getRuntime().exec(new String[]{$1, args})")
	}

	return code
}

// fixPathTraversal 基于源代码修复路径遍历
func fixPathTraversal(code, lowerCode string) string {
	if !strings.Contains(lowerCode, "filepath") && !strings.Contains(lowerCode, "path") && !strings.Contains(lowerCode, "file") && !strings.Contains(lowerCode, "open") && !strings.Contains(lowerCode, "read") {
		return code
	}

	if strings.Contains(lowerCode, "go") {
		return code
	} else if strings.Contains(lowerCode, "java") {
		return code
	}

	return code
}

// fixHardcodedSecret 基于源代码修复硬编码密钥
func fixHardcodedSecret(code, lowerCode string) string {
	if !strings.Contains(lowerCode, "secret") && !strings.Contains(lowerCode, "password") && !strings.Contains(lowerCode, "token") && !strings.Contains(lowerCode, "key") && !strings.Contains(lowerCode, "apikey") {
		return code
	}

	re := regexp.MustCompile(`(secret|password|token|key|apikey)\s*[=:]\s*(".*?"|'.*?')`)
	return re.ReplaceAllString(code, "$1 = os.Getenv(\"$1\")")
}

// fixDeserialization 基于源代码修复不安全反序列化
func fixDeserialization(code, lowerCode string) string {
	if !strings.Contains(lowerCode, "deserial") && !strings.Contains(lowerCode, "readobject") && !strings.Contains(lowerCode, "unmarshal") && !strings.Contains(lowerCode, "json.parse") {
		return code
	}
	return code
}

// fixSSRF 基于源代码修复 SSRF
func fixSSRF(code, lowerCode string) string {
	if !strings.Contains(lowerCode, "http") && !strings.Contains(lowerCode, "request") && !strings.Contains(lowerCode, "url") && !strings.Contains(lowerCode, "fetch") && !strings.Contains(lowerCode, "client") {
		return code
	}
	return code
}

// fixXXE 基于源代码修复 XXE
func fixXXE(code, lowerCode string) string {
	if !strings.Contains(lowerCode, "xml") && !strings.Contains(lowerCode, "parser") && !strings.Contains(lowerCode, "documentbuilder") {
		return code
	}
	return code
}

func legacyDefaultFixCode(rule models.AuditRule, functionCode, snippet string) string {
	text := strings.ToLower(rule.Category + " " + rule.Name)
	switch {
	case strings.Contains(text, "sql"):
		return `// Example: bind untrusted data as parameters instead of concatenating SQL.
rows, err := db.QueryContext(ctx,
    "SELECT * FROM users WHERE id = ?",
    userID,
)`
	case strings.Contains(text, "xss"):
		return `// Example: escape output for the exact rendering context.
safeValue := html.EscapeString(userControlledValue)
fmt.Fprint(w, safeValue)`
	case strings.Contains(text, "command"):
		return `// Example: avoid shell interpretation and validate commands with an allow-list.
allowed := map[string]string{"status": "git"}
bin, ok := allowed[action]
if !ok {
    return errors.New("unsupported action")
}
cmd := exec.CommandContext(ctx, bin, "status", "--short")`
	case strings.Contains(text, "path") || strings.Contains(text, "file"):
		return `// Example: canonicalize and enforce that the final path stays under the allowed root.
clean := filepath.Clean(userPath)
target := filepath.Join(baseDir, clean)
rel, err := filepath.Rel(baseDir, target)
if err != nil || rel == ".." || strings.HasPrefix(rel, "../") {
    return errors.New("invalid path")
}`
	case strings.Contains(text, "redirect"):
		return `// Example: only redirect to known relative paths or allow-listed hosts.
u, err := url.Parse(target)
if err != nil || u.IsAbs() || !strings.HasPrefix(u.Path, "/") {
    target = "/"
}
http.Redirect(w, r, target, http.StatusFound)`
	case strings.Contains(text, "crypto"):
		return `// Example: replace weak primitives with modern authenticated encryption or approved hashes.
block, err := aes.NewCipher(key)
gcm, err := cipher.NewGCM(block)
ciphertext := gcm.Seal(nonce, nonce, plaintext, nil)`
	case strings.Contains(text, "secret") || strings.Contains(text, "token") || strings.Contains(text, "password"):
		return `// Example: read secrets from a managed secret store or environment, never from source code.
token := os.Getenv("SERVICE_TOKEN")
if token == "" {
    return errors.New("SERVICE_TOKEN is not configured")
}`
	default:
		code := strings.TrimSpace(functionCode)
		if code == "" {
			code = strings.TrimSpace(snippet)
		}
		if code == "" {
			return "Refactor this code path so untrusted input is validated at the boundary, transformed into typed values, and passed to safe APIs without string concatenation or implicit execution."
		}
		return "Use the full function body above as the patch target. Validate untrusted input at the boundary, preserve typed data, call safe framework APIs, and add a regression test for the vulnerable path."
	}
}

func redactCredentials(output string) string {
	return urlCredentialPattern.ReplaceAllString(output, "${1}***@")
}

func trimCommandOutput(output string, errs ...error) string {
	output = strings.TrimSpace(output)
	if output == "" {
		for _, err := range errs {
			if err != nil && strings.TrimSpace(err.Error()) != "" {
				return err.Error()
			}
		}
		return "unknown error"
	}
	return truncateUTF8Text(output, 1000, "...")
}

// runSandboxToolsScan 执行沙箱工具扫描
// 调用 Semgrep、Bandit、Gitleaks 等外部安全工具
func runSandboxToolsScan(db *gorm.DB, task *models.ScanTask, codePath, language string) []models.Finding {
	manager := sandbox.DefaultManager()
	if !manager.IsAvailable() {
		diagnosis := manager.Diagnosis()
		log.Printf("[Scan %s] Docker 沙箱不可用，跳过工具扫描: %s", task.ID, diagnosis)
		recordScanWarning(db, task, "已跳过沙箱安全工具："+diagnosis)
		return nil
	}

	log.Printf("[Scan %s] Docker 沙箱可用，开始工具扫描 (language=%s)", task.ID, language)

	tools := sandbox.NewExternalTools(manager)
	ctx, stop := scanExecutionContext(db, task.ID)
	defer stop()

	// 执行所有适用的工具
	results := tools.RunAllObserved(ctx, codePath, ".", language, 0, func(event sandbox.ToolRunEvent) {
		recordSandboxToolRunEvent(db, task, event)
	})
	if scanJoernEnabled(task) && ctx.Err() == nil {
		results = append(results, runObservedSandboxTool(db, task, "joern", func() sandbox.ToolScanResult { return tools.RunJoern(ctx, codePath, 0) }))
	}

	var findings []models.Finding
	for _, result := range results {
		if isScanCancelled(db, task.ID) {
			break
		}
		log.Printf("[Scan %s] 工具 %s: success=%v, findings=%d, error=%s",
			task.ID, result.Tool, result.Success, len(result.Findings), result.Error)
		if strings.TrimSpace(result.Error) != "" {
			recordScanWarning(db, task, fmt.Sprintf("沙箱工具 %s 未成功完成：%s", result.Tool, firstNonEmpty(result.Error, "进程返回非零退出码")))
		}

		for _, tf := range result.Findings {
			if (strings.EqualFold(result.Tool, "gitleaks") || strings.EqualFold(result.Tool, "trufflehog")) &&
				!secretToolFindingHasLocalProof(codePath, tf) {
				continue
			}
			findings = append(findings, modelFindingFromExternalTool(task, codePath, result, tf))
		}
	}

	log.Printf("[Scan %s] 沙箱工具扫描完成，共发现 %d 个问题", task.ID, len(findings))
	return findings
}

func recordSandboxToolRunEvent(db *gorm.DB, task *models.ScanTask, event sandbox.ToolRunEvent) {
	tool := firstNonEmpty(event.Tool, event.Result.Tool, "unknown")
	if event.Status == "started" {
		log.Printf("[Scan %s] sandbox tool %s started", task.ID, tool)
		metadata := map[string]interface{}{"tool": tool, "timeout_seconds": sandbox.DefaultManager().Timeout()}
		if tool == "trufflehog" {
			metadata["timeout_seconds"] = sandbox.TruffleHogTimeoutSeconds(0, sandbox.DefaultManager().Timeout())
		}
		if task.ScanType == "agent" {
			recordAgentEvent(db, task.ID, "tool_started", "analysis", "Analysis Agent", "sandbox", tool, "started",
				fmt.Sprintf("Sandbox tool %s started", tool), metadata)
		} else {
			events.PublishScanEvent(context.Background(), task.ID, map[string]interface{}{
				"event": "tool_started", "phase": "sandbox", "tool": tool, "status": "started",
				"message": fmt.Sprintf("沙箱工具 %s 已启动", tool), "metadata": metadata,
			})
		}
		return
	}
	success := strings.TrimSpace(event.Result.Error) == ""
	status := "completed"
	if !success {
		status = "failed"
	}
	durationMS := event.Duration.Milliseconds()
	statusLabel := "已完成"
	if !success {
		statusLabel = "失败"
	}
	message := fmt.Sprintf("沙箱工具 %s %s：发现数=%d，耗时=%s", tool, statusLabel, len(event.Result.Findings), event.Duration.Round(time.Millisecond))
	if len(event.Result.ExcludedPaths) > 0 {
		message += fmt.Sprintf("，按源码策略跳过构建产物/依赖路径=%d（不计为已扫描）", len(event.Result.ExcludedPaths))
	}
	if !success {
		message += "，错误=" + event.Result.Error
	}
	log.Printf("[Scan %s] %s", task.ID, message)
	metadata := map[string]interface{}{
		"tool":             tool,
		"success":          success,
		"findings":         len(event.Result.Findings),
		"error":            event.Result.Error,
		"duration_ms":      durationMS,
		"duration_seconds": event.Duration.Seconds(),
	}
	if len(event.Result.ExcludedPaths) > 0 {
		metadata["source_excluded_count"] = len(event.Result.ExcludedPaths)
		metadata["source_excluded_examples"] = event.Result.ExcludedPaths[:min(20, len(event.Result.ExcludedPaths))]
	}
	if task.ScanType == "agent" {
		recordAgentEvent(db, task.ID, "tool_"+status, "analysis", "Analysis Agent", "sandbox", tool, status, message, metadata)
		// Persist each completed tool independently. No raw stdout/credentials
		// are copied; parsed evidence survives even if another tool later stalls.
		recordAgentCheckpoint(db, task.ID, tool, "Sandbox Tool", "sandbox_tool_result", len(event.Result.Findings), map[string]interface{}{
			"tool": tool, "success": success, "error": event.Result.Error,
			"duration_ms": durationMS, "findings": event.Result.Findings,
			"source_excluded_paths": event.Result.ExcludedPaths,
		})
	} else {
		events.PublishScanEvent(context.Background(), task.ID, map[string]interface{}{
			"event": "tool_" + status, "phase": "sandbox", "tool": tool, "status": status,
			"message": message, "metadata": metadata,
		})
	}
}
