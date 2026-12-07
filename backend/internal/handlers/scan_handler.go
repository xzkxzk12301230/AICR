// Package handlers - 扫描任务处理器
package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"log"
	"net/http"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf16"

	"github.com/aicr/platform/internal/middleware"
	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/events"
	"github.com/aicr/platform/internal/services/scan"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

type CreateScanRequest struct {
	ProjectID string `json:"project_id" binding:"required"`
	ScanType  string `json:"scan_type" binding:"omitempty,oneof=full quick agent incremental"`
	Priority  int    `json:"priority"`
	Config    string `json:"config"` // JSON 配置
}

const lightweightScanOptionsSelectColumns = "scan_tasks.id, scan_tasks.created_at, scan_tasks.updated_at, scan_tasks.project_id, scan_tasks.user_id, scan_tasks.status, scan_tasks.phase, scan_tasks.scan_type, scan_tasks.priority, scan_tasks.branch, scan_tasks.commit_sha, scan_tasks.total_files, scan_tasks.scanned_files, scan_tasks.findings, scan_tasks.completed_at, scan_tasks.error_msg"

const lightweightFindingListSelectColumns = "findings.id, findings.created_at, findings.updated_at, findings.deleted_at, findings.scan_task_id, findings.project_id, findings.file_path, findings.line_number, findings.end_line, findings.column_start, findings.column_end, findings.severity, findings.dimension, findings.category, findings.title, findings.vulnerability_type, findings.scanner, findings.description, findings.function_name, findings.class_name, findings.data_flow, findings.source, findings.sink, findings.source_variable, LEFT(COALESCE(findings.code_snippet, ''), 500) AS code_snippet, findings.suggestion, LEFT(COALESCE(findings.fix_code, ''), 96) AS fix_code, findings.fix_description, LEFT(COALESCE(findings.poc, ''), 160) AS poc, findings.has_poc, findings.cwe, findings.cve, findings.status, findings.confidence, findings.is_verified, findings.verification_status, findings.verification_reason, findings.verification_method, findings.matched_rule_code, findings.cvss_score, findings.tags, findings.finding_metadata, findings.fingerprint, findings.evidence_json, findings.evidence_grade, findings.missing_evidence, findings.confidence_tier, findings.track_id"

func latestCompletedScanIDsSubquery(db *gorm.DB) *gorm.DB {
	return db.Model(&models.ScanTask{}).
		Select("DISTINCT ON (project_id) id").
		Where("status IN ?", []string{"completed", "completed_with_warnings"}).
		Order("project_id, created_at DESC, id DESC")
}

// ListScans 获取扫描任务列表
func (h *Handler) ListScans(c *gin.Context) {
	userID := middleware.GetUserID(c)
	role := middleware.GetUserRole(c)
	page := getIntQuery(c, "page", 1)
	pageSize := getIntQuery(c, "page_size", 20)
	status := c.Query("status")
	projectID := c.Query("project_id")
	search := c.Query("search")
	optionsView := strings.EqualFold(strings.TrimSpace(c.Query("view")), "options")

	query := h.DB.Model(&models.ScanTask{}).Preload("Project")
	if !optionsView {
		query = query.Preload("User")
	}
	joinedProjects := false

	// 权限过滤：统一走 access_scope.go，按扫描所属项目判断可见性
	if !roleCanReadProjectData(role) {
		c.JSON(http.StatusForbidden, gin.H{"error": "forbidden"})
		return
	}
	query = h.scopeByProjectColumn(query, role, userID, "scan_tasks.project_id")

	if status != "" {
		if status == "completed" {
			query = query.Where("scan_tasks.status IN ?", []string{"completed", "completed_with_warnings"})
		} else {
			query = query.Where("scan_tasks.status = ?", status)
		}
	}
	if projectID != "" {
		query = query.Where("scan_tasks.project_id = ?", projectID)
	}
	if search != "" {
		if !joinedProjects {
			query = query.Joins("LEFT JOIN projects ON projects.id = scan_tasks.project_id")
		}
		query = query.Where("projects.name ILIKE ?", "%"+search+"%")
	}

	if page < 1 {
		page = 1
	}
	if pageSize < 1 {
		pageSize = 20
	}
	if optionsView && pageSize > 200 {
		pageSize = 200
	}

	var total int64
	if err := query.Session(&gorm.Session{}).Count(&total).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "list_scans_failed", "message": err.Error()})
		return
	}

	var scans []models.ScanTask
	listQuery := query.Session(&gorm.Session{})
	if optionsView {
		listQuery = listQuery.Select(lightweightScanOptionsSelectColumns)
	} else {
		listQuery = listQuery.Omit("snapshot_json", "benchmark_metrics_json", "quality_metrics_json", "config")
	}
	if err := listQuery.
		Order("scan_tasks.created_at DESC").
		Offset((page - 1) * pageSize).
		Limit(pageSize).
		Find(&scans).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "list_scans_failed", "message": err.Error()})
		return
	}
	if !optionsView {
		visible := make([]*models.ScanTask, len(scans))
		for i := range scans {
			visible[i] = &scans[i]
		}
		if err := attachTaskLLMUsage(h.DB, visible...); err != nil {
			log.Printf("[LLM usage] scan list aggregation failed: %v", err)
		}
	}

	c.JSON(http.StatusOK, gin.H{
		"items":     scans,
		"total":     total,
		"page":      page,
		"page_size": pageSize,
	})
}

// CreateScan 创建扫描任务
func (h *Handler) CreateScan(c *gin.Context) {
	var req CreateScanRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request", "message": err.Error()})
		return
	}

	// 验证项目存在
	var project models.Project
	if err := h.DB.First(&project, "id = ?", req.ProjectID).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "project_not_found"})
		return
	}
	if !h.canWriteProject(c, &project) {
		c.JSON(http.StatusForbidden, gin.H{"error": "forbidden"})
		return
	}

	scanType := req.ScanType
	if scanType == "" {
		scanType = "agent"
	}

	// Config 字段为 jsonb 类型，空字符串会导致插入失败，使用默认空对象
	configJSON := strings.TrimSpace(req.Config)
	if configJSON == "" {
		configJSON = "{}"
	} else if !json.Valid([]byte(configJSON)) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_config", "message": "config must be valid JSON"})
		return
	}

	submissionCtx, releaseSubmission, admitted := beginScanSubmission(c)
	if !admitted {
		return
	}
	defer releaseSubmission()
	task := models.ScanTask{
		ProjectID: req.ProjectID,
		UserID:    middleware.GetUserID(c),
		Status:    "pending",
		ScanType:  scanType,
		Priority:  req.Priority,
		Config:    configJSON,
	}

	if err := h.DB.Create(&task).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "create_error", "message": fmt.Sprintf("创建扫描任务失败: %v", err)})
		return
	}

	// 异步启动扫描
	taskCopy := task
	if !h.enqueueScanWithCleanup(c, &taskCopy, submissionCtx, nil) {
		return
	}
	task.Config = taskCopy.Config
	releaseSubmission()

	h.recordAuditLogWithDetail(middleware.GetUserID(c), "start_scan", "scan", task.ID, c, gin.H{
		"project_id":   task.ProjectID,
		"project_name": project.Name,
		"scan_type":    task.ScanType,
		"priority":     task.Priority,
		"config":       task.Config,
	})
	c.JSON(http.StatusCreated, task)
}

func (h *Handler) cleanupPendingScanTask(taskID string) {
	if h == nil || h.DB == nil || strings.TrimSpace(taskID) == "" {
		return
	}
	if err := h.DB.Unscoped().Delete(&models.ScanTask{}, "id = ?", taskID).Error; err != nil {
		log.Printf("[ScanSubmission] failed to clean up pending scan task %s: %v", taskID, err)
	}
}

func (h *Handler) enqueueScanWithCleanup(c *gin.Context, task *models.ScanTask, submissionCtx context.Context, cleanupExtra func()) bool {
	if err := scan.EnqueueScan(h.DB, task, submissionCtx); err != nil {
		if cleanupExtra != nil {
			cleanupExtra()
		}
		if task != nil {
			h.cleanupPendingScanTask(task.ID)
		}
		if respondScanSubmissionPaused(c, err) {
			return false
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "queue_error", "message": err.Error()})
		return false
	}
	if task != nil && h != nil && h.DB != nil {
		merged := scan.MergeProjectBusinessInvariantsConfig(h.DB, task.ProjectID, task.Config)
		if merged != task.Config {
			task.Config = merged
			_ = h.DB.Model(&models.ScanTask{}).Where("id = ?", task.ID).Update("config", merged).Error
		}
	}
	return true
}

func findingSeverityOrderClause(qualifier string) string {
	prefix := findingQueryQualifier(qualifier)
	return fmt.Sprintf(
		"CASE LOWER(COALESCE(TRIM(%sseverity), '')) WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 WHEN 'low' THEN 4 ELSE 5 END ASC, %screated_at DESC",
		prefix, prefix,
	)
}

// GetScan 获取扫描任务详情
func (h *Handler) GetScan(c *gin.Context) {
	id := c.Param("id")
	var task models.ScanTask
	query := h.DB.
		Preload("Project").
		Preload("User")
	includeDetails := !strings.EqualFold(strings.TrimSpace(c.Query("view")), "summary")
	if includeDetails {
		query = query.Preload("AgentEvents", func(db *gorm.DB) *gorm.DB {
			// Long LLM scans can produce thousands of batch events. Returning the
			// first page left the detail modal frozen on hours-old activity. Load
			// the latest durable window; clients sort it chronologically.
			return db.Order("sequence DESC, created_at DESC").Limit(500)
		}).Preload("AgentCheckpoints", func(db *gorm.DB) *gorm.DB {
			return db.Select("id", "task_id", "agent_id", "agent_name", "phase", "iteration", "created_at", "updated_at").
				Order("created_at DESC").Limit(20)
		})
	} else {
		query = query.Omit("snapshot_json", "benchmark_metrics_json", "config")
	}
	if err := query.First(&task, "id = ?", id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return
	}
	if !h.canAccessProject(c, task.Project) {
		c.JSON(http.StatusForbidden, gin.H{"error": "forbidden"})
		return
	}
	if includeDetails {
		loadScanProgressMilestones(h.DB, &task)
	}
	if err := attachTaskLLMUsage(h.DB, &task); err != nil {
		log.Printf("[LLM usage] scan detail aggregation failed task=%s: %v", task.ID, err)
	}
	c.JSON(http.StatusOK, task)
}

// loadScanProgressMilestones keeps the latest progress counters and stage
// completion markers available even when a very long scan has more events
// than the detail window. Without these markers the UI cannot distinguish an
// active Analyzer from a Scanner that completed thousands of events ago.
func loadScanProgressMilestones(db *gorm.DB, task *models.ScanTask) {
	if db == nil || task == nil || strings.TrimSpace(task.ID) == "" {
		return
	}
	seen := make(map[string]bool, len(task.AgentEvents)+32)
	for _, event := range task.AgentEvents {
		seen[event.ID] = true
	}
	appendUnique := func(events []models.AgentEvent) {
		for _, event := range events {
			if event.ID == "" || seen[event.ID] {
				continue
			}
			seen[event.ID] = true
			task.AgentEvents = append(task.AgentEvents, event)
		}
	}
	var lifecycle []models.AgentEvent
	if db.Where("task_id = ? AND event_type IN ?", task.ID, []string{"agent_start", "agent_complete", "agent_error"}).
		Order("sequence ASC, created_at ASC").Limit(50).Find(&lifecycle).Error == nil {
		appendUnique(lifecycle)
	}
	// Each LLM stage keeps its own latest counters; the perspective re-audit
	// and business chains report separately from the source chunks.
	for _, milestone := range [][2]string{
		{"scanner", "scanner_batch"}, {"scanner", "scanner_perspective"}, {"business_chain", "business_chain_audit"},
		{"analyzer", "analyzer_progress"}, {"confirmer", "confirmer_progress"},
	} {
		var event models.AgentEvent
		if db.Where("task_id = ? AND agent_id = ? AND event_type = ?", task.ID, milestone[0], milestone[1]).
			Order("sequence DESC, created_at DESC").First(&event).Error == nil {
			appendUnique([]models.AgentEvent{event})
		}
	}
	sort.SliceStable(task.AgentEvents, func(i, j int) bool {
		if task.AgentEvents[i].Sequence != task.AgentEvents[j].Sequence {
			return task.AgentEvents[i].Sequence < task.AgentEvents[j].Sequence
		}
		return task.AgentEvents[i].CreatedAt.Before(task.AgentEvents[j].CreatedAt)
	})
}

// StreamScanLog 流式输出扫描日志 (SSE)
func (h *Handler) StreamScanLog(c *gin.Context) {
	if h.streamScanLogRedis(c) {
		return
	}
	id := c.Param("id")

	// 验证扫描任务存在
	var task models.ScanTask
	if err := h.DB.Preload("Project").First(&task, "id = ?", id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return
	}
	if !h.canAccessProject(c, task.Project) {
		c.JSON(http.StatusForbidden, gin.H{"error": "forbidden"})
		return
	}

	// 设置 SSE headers
	prepareSSE(c)
	pubsub, err := events.SubscribeScan(c.Request.Context(), id)
	if err != nil {
		writeSSE(c, "error", gin.H{"message": "scan event stream unavailable"})
		return
	}
	defer pubsub.Close()

	// 发送当前状态
	writeSSE(c, "status", gin.H{
		"status":               task.Status,
		"phase":                task.Phase,
		"scanned":              task.ScannedFiles,
		"total":                task.TotalFiles,
		"findings":             task.Findings,
		"quality_score":        task.QualityScore,
		"risk_score":           task.RiskScore,
		"quality_metrics_json": task.QualityMetricsJSON,
	})

	// 如果扫描已完成，发送最终结果后关闭
	if isTerminalScanStatus(task.Status) {
		writeSSE(c, "done", gin.H{"status": task.Status, "findings": task.Findings})
		return
	}

	// 轮询发送进度（实际实现应使用 channel 或 Redis pub/sub）
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	timeout := time.After(30 * time.Minute) // 最大30分钟

	for {
		select {
		case <-ticker.C:
			// 重新查询状态
			h.DB.First(&task, "id = ?", id)
			writeSSE(c, "progress", gin.H{
				"status":               task.Status,
				"phase":                task.Phase,
				"scanned":              task.ScannedFiles,
				"total":                task.TotalFiles,
				"findings":             task.Findings,
				"quality_score":        task.QualityScore,
				"risk_score":           task.RiskScore,
				"quality_metrics_json": task.QualityMetricsJSON,
			})
			if isTerminalScanStatus(task.Status) {
				writeSSE(c, "done", gin.H{"status": task.Status, "findings": task.Findings})
				return
			}
		case <-timeout:
			writeSSE(c, "error", gin.H{"message": "timeout"})
			return
		case <-c.Request.Context().Done():
			return
		}
	}
}

// CancelScan 取消扫描
func (h *Handler) CancelScan(c *gin.Context) {
	id := c.Param("id")
	var task models.ScanTask
	if err := h.DB.Preload("Project").First(&task, "id = ?", id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return
	}
	if !h.canWriteProject(c, task.Project) {
		c.JSON(http.StatusForbidden, gin.H{"error": "project_write_forbidden"})
		return
	}
	cancelledAt := time.Now()
	result := h.DB.Model(&models.ScanTask{}).Where("id = ? AND status IN ?", id, []string{"pending", "running"}).
		Updates(map[string]interface{}{"status": "cancelled", "phase": "cancelled", "completed_at": cancelledAt})
	if result.Error != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "cancel_failed", "message": result.Error.Error()})
		return
	}
	if result.RowsAffected == 0 {
		cancelled, err := scan.CancelPaused(h.DB, id)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "cancel_failed", "message": err.Error()})
			return
		}
		if !cancelled {
			c.JSON(http.StatusBadRequest, gin.H{"error": "not_cancellable", "message": "当前扫描状态不可取消"})
			return
		}
	} else {
		// Persist cancellation before waking in-flight LLM or sandbox requests.
		// Otherwise the scan goroutine can enter expensive finalization while the
		// database still briefly reports the task as running.
		scan.Cancel(id)
	}
	events.PublishScanEvent(c.Request.Context(), id, map[string]interface{}{
		"event":   "cancel_requested",
		"status":  "cancelled",
		"phase":   "cancelled",
		"message": "scan cancellation requested",
	})
	go h.createScanCompletionNotification(id)
	c.JSON(http.StatusOK, gin.H{"message": "扫描已取消"})
}

// PauseScan 暂停扫描：中断当前执行，保留检查点
func (h *Handler) PauseScan(c *gin.Context) {
	id := c.Param("id")
	var task models.ScanTask
	if err := h.DB.Preload("Project").First(&task, "id = ?", id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return
	}
	if !h.canWriteProject(c, task.Project) {
		c.JSON(http.StatusForbidden, gin.H{"error": "project_write_forbidden"})
		return
	}
	respondScanPause(c, h.DB, id)
}

// ResumeScan 继续已暂停的扫描：重新排队并从检查点恢复
func (h *Handler) ResumeScan(c *gin.Context) {
	id := c.Param("id")
	var task models.ScanTask
	if err := h.DB.Preload("Project").First(&task, "id = ?", id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return
	}
	if !h.canWriteProject(c, task.Project) {
		c.JSON(http.StatusForbidden, gin.H{"error": "project_write_forbidden"})
		return
	}
	respondScanResume(c, h.DB, id)
}

// Shared by the scan center and agent task endpoints.
func respondScanPause(c *gin.Context, db *gorm.DB, id string) {
	paused, err := scan.Pause(db, id)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "pause_failed", "message": err.Error()})
		return
	}
	if !paused {
		c.JSON(http.StatusBadRequest, gin.H{"error": "not_pausable", "message": "只有等待中或运行中的扫描可以暂停"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": "扫描已暂停"})
}

func respondScanResume(c *gin.Context, db *gorm.DB, id string) {
	err := scan.Resume(db, id)
	if err == nil {
		c.JSON(http.StatusOK, gin.H{"message": "扫描已继续，正在重新排队"})
		return
	}
	if respondScanSubmissionPaused(c, err) {
		return
	}
	switch {
	case errors.Is(err, scan.ErrScanNotPaused):
		c.JSON(http.StatusBadRequest, gin.H{"error": "not_paused", "message": "只有已暂停、失败或存在可重试执行失败告警的扫描可以继续"})
	case errors.Is(err, scan.ErrScanStillStopping):
		c.JSON(http.StatusConflict, gin.H{"error": "pause_in_progress", "message": "扫描仍在停止当前步骤，请稍后再继续"})
	case errors.Is(err, scan.ErrScanSourceCleanedUp):
		c.JSON(http.StatusConflict, gin.H{"error": "source_cleaned_up", "message": "该扫描上传的源码目录已被清理，无法继续恢复，请重新上传源码后再扫描"})
	default:
		c.JSON(http.StatusInternalServerError, gin.H{"error": "resume_failed", "message": err.Error()})
	}
}

// ListFindings 获取扫描发现列表
func (h *Handler) ListFindings(c *gin.Context) {
	scanID := c.Param("id")
	page := getIntQuery(c, "page", 1)
	pageSize := getIntQuery(c, "page_size", 50)
	severity := c.Query("severity")
	status := c.Query("status")
	scanner := strings.TrimSpace(c.Query("scanner"))
	category := strings.TrimSpace(c.Query("category"))
	cwe := strings.TrimSpace(c.Query("cwe"))
	ruleID := strings.TrimSpace(c.Query("rule_id"))
	search := strings.TrimSpace(c.Query("search"))

	var task models.ScanTask
	if err := h.DB.Preload("Project").First(&task, "id = ?", scanID).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return
	}
	if !h.canAccessProject(c, task.Project) {
		c.JSON(http.StatusForbidden, gin.H{"error": "forbidden"})
		return
	}

	query := h.DB.Model(&models.Finding{}).Where("scan_task_id = ?", scanID)

	if severity != "" {
		query = query.Where("severity = ?", severity)
	}
	query = applyFindingVisibilityScopeWithTier(query, "", status, strings.EqualFold(c.Query("include_review"), "true"), c.Query("confidence_tier"))
	if scanner != "" {
		query = query.Where("(scanner = ? OR CAST(evidence_json AS TEXT) ILIKE ?)", scanner, "%\""+scanner+"\"%")
	}
	if category != "" {
		query = query.Where("category = ?", category)
	}
	if cwe != "" {
		query = query.Where("cwe = ?", cwe)
	}
	if ruleID != "" {
		query = query.Where("title ILIKE ?", "%"+ruleID+"%")
	}
	if search != "" {
		like := "%" + search + "%"
		query = query.Where("(title ILIKE ? OR description ILIKE ? OR file_path ILIKE ? OR category ILIKE ? OR scanner ILIKE ?)",
			like, like, like, like, like)
	}

	if strings.EqualFold(c.Query("grouped"), "true") {
		var allFindings []models.Finding
		query.Preload("ScanTask").Preload("ScanTask.Project").
			Order(findingSeverityOrderClause("")).
			Find(&allFindings)
		respondGroupedFindings(c, allFindings, page, pageSize)
		return
	}

	var total int64
	query.Session(&gorm.Session{}).Count(&total)
	stats := rawFindingStats(query, total)

	var findings []models.Finding
	query.Session(&gorm.Session{}).
		Order(findingSeverityOrderClause("")).
		Offset((page - 1) * pageSize).
		Limit(pageSize).
		Find(&findings)
	for i := range findings {
		findings[i] = scan.PrepareFindingForDetail(findings[i])
	}

	c.JSON(http.StatusOK, gin.H{
		"items":     findings,
		"total":     total,
		"page":      page,
		"page_size": pageSize,
		"stats":     stats,
	})
}

// scopeAllFindingsToUser limits findings to the projects visible to role
// (see access_scope.go). deptID is only used for dept_admin.
func scopeAllFindingsToUser(query *gorm.DB, role, userID, deptID string) *gorm.DB {
	return scopeByProjectColumnWith(query, query, role, userID, deptID, "findings.project_id")
}

// ListAllFindings 获取所有发现（跨扫描任务）
func (h *Handler) ListAllFindings(c *gin.Context) {
	userID := middleware.GetUserID(c)
	role := middleware.GetUserRole(c)
	page := getIntQuery(c, "page", 1)
	pageSize := getIntQuery(c, "page_size", 50)
	severity := c.Query("severity")
	status := c.Query("status")
	projectID := c.Query("project_id")
	scanID := strings.TrimSpace(c.Query("scan_task_id"))
	if scanID == "" {
		scanID = strings.TrimSpace(c.Query("scan_id"))
	}
	scanScope := strings.ToLower(strings.TrimSpace(c.Query("scan_scope")))
	scanner := strings.TrimSpace(c.Query("scanner"))
	category := strings.TrimSpace(c.Query("category"))
	cwe := strings.TrimSpace(c.Query("cwe"))
	ruleID := strings.TrimSpace(c.Query("rule_id"))
	search := strings.TrimSpace(c.Query("search"))

	if !roleCanViewFindingDetail(role) {
		c.JSON(http.StatusForbidden, gin.H{"error": "forbidden", "message": "当前角色只能查看漏洞统计"})
		return
	}
	query := h.DB.Model(&models.Finding{}).Preload("ScanTask").Preload("ScanTask.Project")

	// 权限过滤：统一走 access_scope.go（super_admin/security_officer 全局，其余按项目范围）
	query = h.scopeByProjectColumn(query, role, userID, "findings.project_id")
	if component := strings.TrimSpace(c.Query("component")); component != "" {
		query = query.Where("findings.evidence_json->>'finding_type' = 'dependency' AND lower(findings.evidence_json->>'package_name')=lower(?)", component)
		if manifest := c.Query("manifest"); manifest != "" {
			query = query.Where("findings.file_path=?", manifest)
		}
	}

	if severity != "" {
		query = query.Where("findings.severity = ?", severity)
	}
	query = applyFindingVisibilityScopeWithTier(query, "findings", status, strings.EqualFold(c.Query("include_review"), "true"), c.Query("confidence_tier"))
	if projectID != "" {
		query = query.Where("findings.project_id = ?", projectID)
	}
	if scanID != "" {
		query = query.Where("findings.scan_task_id = ?", scanID)
	} else if scanScope == "latest" {
		query = query.Where("findings.scan_task_id IN (?)", latestCompletedScanIDsSubquery(h.DB))
	}
	if scanner != "" {
		query = query.Where("(findings.scanner = ? OR CAST(findings.evidence_json AS TEXT) ILIKE ?)", scanner, "%\""+scanner+"\"%")
	}
	if category != "" {
		query = query.Where("findings.category = ?", category)
	}
	if cwe != "" {
		query = query.Where("findings.cwe = ?", cwe)
	}
	if ruleID != "" {
		query = query.Where("findings.title ILIKE ?", "%"+ruleID+"%")
	}
	if search != "" {
		like := "%" + search + "%"
		query = query.Where("(findings.title ILIKE ? OR findings.description ILIKE ? OR findings.file_path ILIKE ? OR findings.category ILIKE ? OR findings.scanner ILIKE ?)",
			like, like, like, like, like)
	}

	if strings.EqualFold(c.Query("grouped"), "true") {
		var allFindings []models.Finding
		query.Select(lightweightFindingListSelectColumns).
			Order(findingSeverityOrderClause("findings")).
			Find(&allFindings)
		respondGroupedFindingsWithOptions(c, allFindings, page, pageSize, scanID == "" && scanScope == "all")
		return
	}

	var total int64
	query.Session(&gorm.Session{}).Count(&total)
	stats := rawFindingStats(query, total)

	var findings []models.Finding
	query.Session(&gorm.Session{}).
		Select(lightweightFindingListSelectColumns).
		Order(findingSeverityOrderClause("findings")).
		Offset((page - 1) * pageSize).
		Limit(pageSize).
		Find(&findings)
	for i := range findings {
		findings[i] = scan.PrepareFindingForDetail(findings[i])
	}

	c.JSON(http.StatusOK, gin.H{
		"items":     findings,
		"total":     total,
		"page":      page,
		"page_size": pageSize,
		"stats":     stats,
	})
}

type groupedFindingResponse struct {
	models.Finding
	EvidenceCount     int              `json:"evidence_count"`
	AffectedLocations []string         `json:"affected_locations"`
	EvidenceScanners  []string         `json:"evidence_scanners"`
	MemberFindings    []models.Finding `json:"member_findings"`
}

type findingDisplayGroup struct {
	key       string
	label     string
	primary   models.Finding
	members   []models.Finding
	locations map[string]bool
	scanners  map[string]bool
}

func respondGroupedFindings(c *gin.Context, findings []models.Finding, page, pageSize int) {
	respondGroupedFindingsWithOptions(c, findings, page, pageSize, false)
}

func respondGroupedFindingsWithOptions(c *gin.Context, findings []models.Finding, page, pageSize int, isolateByScan bool) {
	if page < 1 {
		page = 1
	}
	if pageSize < 1 {
		pageSize = 50
	}
	if pageSize > 500 {
		pageSize = 500
	}

	groups := groupFindingsForResponseWithOptions(findings, isolateByScan)
	stats := groupedFindingStats(groups, len(findings))
	rawSeverity := map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
	compliance := 0
	for _, finding := range findings {
		severity := strings.ToLower(strings.TrimSpace(finding.Severity))
		if _, ok := rawSeverity[severity]; !ok {
			severity = "info"
		}
		rawSeverity[severity]++
		if scan.ToolFindingTypeFromEvidence(finding.EvidenceJSON) == "license" {
			compliance++
		}
	}
	stats["raw_severity"] = rawSeverity
	stats["compliance_total"] = compliance
	total := len(groups)
	start := (page - 1) * pageSize
	if start > total {
		start = total
	}
	end := start + pageSize
	if end > total {
		end = total
	}

	c.JSON(http.StatusOK, gin.H{
		"items":     groups[start:end],
		"total":     total,
		"raw_total": len(findings),
		"page":      page,
		"page_size": pageSize,
		"grouped":   true,
		"stats":     stats,
	})
}

func groupFindingsForResponse(findings []models.Finding) []groupedFindingResponse {
	return groupFindingsForResponseWithOptions(findings, false)
}

func groupFindingsForResponseWithOptions(findings []models.Finding, isolateByScan bool) []groupedFindingResponse {
	groups := map[string]*findingDisplayGroup{}
	order := make([]string, 0, len(findings))

	for _, finding := range findings {
		finding = scan.PrepareFindingForDetail(scan.RestoreToolFindingPresentation(finding))
		key, label := findingResponseGroupKeyWithOptions(finding, isolateByScan)
		group, exists := groups[key]
		if !exists {
			group = &findingDisplayGroup{
				key:       key,
				label:     label,
				primary:   finding,
				locations: map[string]bool{},
				scanners:  map[string]bool{},
			}
			groups[key] = group
			order = append(order, key)
		} else {
			group.primary = mergeFindingForResponse(group.primary, finding)
		}
		group.members = append(group.members, finding)
		if location := findingLocationForResponse(finding); location != "" {
			group.locations[location] = true
		}
		evidenceScanners := scan.EvidenceScannersFromJSON(finding.EvidenceJSON)
		if len(evidenceScanners) > 0 {
			for _, scannerName := range evidenceScanners {
				group.scanners[scannerName] = true
			}
		} else if scannerName := strings.TrimSpace(finding.Scanner); scannerName != "" {
			group.scanners[scannerName] = true
		}
	}

	result := make([]groupedFindingResponse, 0, len(order))
	for _, key := range order {
		group := groups[key]
		sort.SliceStable(group.members, func(i, j int) bool {
			left := group.members[i]
			right := group.members[j]
			if normalizeFindingPath(left.FilePath) != normalizeFindingPath(right.FilePath) {
				return normalizeFindingPath(left.FilePath) < normalizeFindingPath(right.FilePath)
			}
			if left.LineNumber != right.LineNumber {
				return left.LineNumber < right.LineNumber
			}
			return left.CreatedAt.After(right.CreatedAt)
		})

		primary := scan.RestoreToolFindingPresentation(group.primary)
		if strings.EqualFold(strings.TrimSpace(primary.Scanner), "trivy") {
			primary.Category = "trivy"
		} else {
			primary.Category = group.label
		}
		scannerNames := sortedFindingMapKeys(group.scanners, 20)
		if len(scannerNames) > 1 {
			primary.Scanner = "verified_merged"
		} else if len(scannerNames) == 1 {
			primary.Scanner = scannerNames[0]
		}
		primary.Status = findingGroupStatus(group.members)
		primary.Status = statusWithVerificationForResponse(primary.Status, primary.VerificationStatus)
		displayCount := findingGroupDisplayCount(group)
		if displayCount > 1 {
			primary.Title = fmt.Sprintf("%s（归并 %d 处）", group.label, displayCount)
			primary.Description = mergeFindingDescription(primary.Description, group)
			primary.DataFlow = mergeFindingDataFlow(primary.DataFlow, group)
			if primary.Confidence < 0.75 {
				primary.Confidence = 0.75
			}
		} else {
			primary.Title = cleanFindingMergeTitle(primary.Title, group.label)
			primary.Description = cleanSingleFindingMergeText(primary.Description)
			primary.DataFlow = cleanSingleFindingMergeText(primary.DataFlow)
		}
		if primary.Confidence <= 0 {
			primary.Confidence = 0.6
		}
		if primary.Confidence > 1 {
			primary.Confidence = 1
		}
		primary = scan.PrepareFindingForDetail(scan.RestoreToolFindingPresentation(primary))

		slimMembers := make([]models.Finding, len(group.members))
		for i, m := range group.members {
			slimMembers[i] = slimMemberFinding(m)
		}

		result = append(result, groupedFindingResponse{
			Finding:           primary,
			EvidenceCount:     displayCount,
			AffectedLocations: sortedFindingMapKeys(group.locations, 100),
			EvidenceScanners:  scannerNames,
			MemberFindings:    slimMembers,
		})
	}

	sort.SliceStable(result, func(i, j int) bool {
		left := result[i]
		right := result[j]
		if severityRank(left.Severity) != severityRank(right.Severity) {
			return severityRank(left.Severity) < severityRank(right.Severity)
		}
		if left.EvidenceCount != right.EvidenceCount {
			return left.EvidenceCount > right.EvidenceCount
		}
		if !left.CreatedAt.Equal(right.CreatedAt) {
			return left.CreatedAt.After(right.CreatedAt)
		}
		return strings.ToLower(left.Title) < strings.ToLower(right.Title)
	})
	return result
}

func slimMemberFinding(m models.Finding) models.Finding {
	m.CodeSnippet = ""
	m.CodeContext = ""
	m.FunctionCode = ""
	m.ChainNodes = ""
	m.EvidenceJSON = ""
	m.DataFlow = ""
	m.Description = ""
	m.Suggestion = ""
	m.FixCode = ""
	m.POC = ""
	m.POCCode = ""
	m.ScanTask = nil
	return m
}

func findingResponseGroupKeyWithOptions(finding models.Finding, isolateByScan bool) (string, string) {
	baseKey, label := findingResponseGroupKey(finding)
	if isolateByScan && strings.TrimSpace(finding.ScanTaskID) != "" {
		baseKey = "scan:" + strings.TrimSpace(finding.ScanTaskID) + "|" + baseKey
	}
	if strings.TrimSpace(finding.ProjectID) != "" {
		baseKey = "project:" + strings.TrimSpace(finding.ProjectID) + "|" + baseKey
	}
	return baseKey, label
}

func findingResponseGroupKey(finding models.Finding) (string, string) {
	classKey, label := findingResponseClass(finding)
	fileKey := normalizeFindingPath(finding.FilePath)
	if fileKey == "" {
		fileKey = "global"
	}
	if finding.LineNumber > 0 {
		return fmt.Sprintf("%s|file:%s|line:%d:%d", classKey, fileKey, finding.LineNumber, finding.EndLine), label
	}
	return classKey + "|file:" + fileKey + "|unlocated:" + strings.ToLower(strings.TrimSpace(firstNonEmpty(finding.Title, finding.Scanner))), label
}

func findingResponseClass(finding models.Finding) (string, string) {
	finding = scan.RestoreToolFindingPresentation(finding)
	if strings.EqualFold(strings.TrimSpace(finding.Scanner), "trivy") {
		title := firstNonEmpty(finding.Title, "Trivy finding")
		identity := firstNonEmpty(scan.ToolRuleIDFromEvidence(finding.EvidenceJSON), title)
		return "tool:trivy:" + normalizeFindingToken(identity), title
	}
	text := strings.ToLower(strings.Join([]string{
		finding.Title,
		finding.Category,
		finding.Description,
		finding.DataFlow,
		finding.CWE,
	}, " "))

	switch {
	case strings.Contains(text, "cwe-89") || strings.Contains(text, "sql"):
		return "class:sql_injection", "SQL 注入"
	case strings.Contains(text, "redirect") || strings.Contains(text, "重定向"):
		return "class:open_redirect", "开放重定向"
	case strings.Contains(text, "cryptographic") || strings.Contains(text, "crypto") || strings.Contains(text, "weak cipher") || strings.Contains(text, "md5") || strings.Contains(text, "sha1") || strings.Contains(text, "弱加密"):
		return "class:cryptography", "弱加密 / 密码学风险"
	case strings.Contains(text, "xss") || strings.Contains(text, "cross-site scripting") || strings.Contains(text, "跨站"):
		return "class:xss", "跨站脚本 XSS"
	case strings.Contains(text, "path traversal") || strings.Contains(text, "directory traversal") || strings.Contains(text, "路径遍历") || strings.Contains(text, "路径穿越"):
		return "class:path_traversal", "路径遍历"
	case strings.Contains(text, "command injection") || strings.Contains(text, "os command") || strings.Contains(text, "exec") || strings.Contains(text, "命令执行"):
		return "class:command_injection", "命令执行"
	case strings.Contains(text, "secret") || strings.Contains(text, "token") || strings.Contains(text, "password") || strings.Contains(text, "credential") || strings.Contains(text, "密钥") || strings.Contains(text, "密码"):
		return "class:secret_exposure", "敏感信息泄露"
	case strings.Contains(text, "ssrf"):
		return "class:ssrf", "SSRF"
	case strings.Contains(text, "csrf"):
		return "class:csrf", "CSRF"
	case strings.Contains(text, "deserial") || strings.Contains(text, "反序列化"):
		return "class:deserialization", "反序列化风险"
	case strings.Contains(text, "mass assignment"):
		return "class:mass_assignment", "批量赋值"
	}

	if cwe := strings.TrimSpace(finding.CWE); cwe != "" {
		return "cwe:" + normalizeFindingToken(cwe), strings.ToUpper(cwe)
	}
	if category := strings.TrimSpace(finding.Category); category != "" && !isScannerCategory(category) {
		return "category:" + normalizeFindingToken(category), category
	}
	if title := strings.TrimSpace(stripScannerTitle(finding.Title)); title != "" {
		return "title:" + normalizeFindingToken(title), title
	}
	return "class:unknown", "安全发现"
}

func mergeFindingForResponse(base, incoming models.Finding) models.Finding {
	if severityRank(incoming.Severity) < severityRank(base.Severity) {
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
	if strings.TrimSpace(base.CVE) == "" {
		base.CVE = incoming.CVE
	}
	if status := strongerFindingStatusForResponse(base.Status, incoming.Status); status != "" {
		base.Status = status
	}
	base = mergeFindingVerificationForResponse(base, incoming)
	base.Status = statusWithVerificationForResponse(base.Status, base.VerificationStatus)
	return base
}

func mergeFindingVerificationForResponse(base, incoming models.Finding) models.Finding {
	incomingStatus := normalizeVerificationStatusForResponse(incoming.VerificationStatus)
	baseStatus := normalizeVerificationStatusForResponse(base.VerificationStatus)
	if (baseStatus == "rejected" && incomingStatus == "confirmed") || (baseStatus == "confirmed" && incomingStatus == "rejected") {
		base.VerificationStatus = "needs_review"
		base.VerificationReason = "Conflicting verification evidence: confirmed and rejected results require review."
		base.Status = "open"
	} else if verificationRankForResponse(incomingStatus) > verificationRankForResponse(baseStatus) {
		base.VerificationStatus = incomingStatus
		base.VerificationReason = incoming.VerificationReason
	} else if incomingStatus != "" && incomingStatus == baseStatus &&
		len(strings.TrimSpace(incoming.VerificationReason)) > len(strings.TrimSpace(base.VerificationReason)) {
		base.VerificationReason = incoming.VerificationReason
	}
	if chainNodeCountForResponse(incoming.ChainNodes) > chainNodeCountForResponse(base.ChainNodes) {
		base.ChainNodes = incoming.ChainNodes
	}
	return base
}

func normalizeVerificationStatusForResponse(status string) string {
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

func normalizeFindingStatusForResponse(status string) string {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "open", "confirmed", "fixed", "false_positive", "ignored":
		return strings.ToLower(strings.TrimSpace(status))
	default:
		return ""
	}
}

func verificationRankForResponse(status string) int {
	switch normalizeVerificationStatusForResponse(status) {
	case "rejected":
		return 5
	case "confirmed":
		return 4
	case "needs_review":
		return 3
	case "not_required":
		return 2
	case "unverified":
		return 1
	default:
		return 0
	}
}

func chainNodeCountForResponse(raw string) int {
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

func strongerFindingStatusForResponse(base, incoming string) string {
	base = normalizeFindingStatusForResponse(base)
	incoming = normalizeFindingStatusForResponse(incoming)
	if findingStatusRankForResponse(incoming) > findingStatusRankForResponse(base) {
		return incoming
	}
	return base
}

func findingStatusRankForResponse(status string) int {
	switch normalizeFindingStatusForResponse(status) {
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

func statusWithVerificationForResponse(status, verificationStatus string) string {
	status = normalizeFindingStatusForResponse(status)
	switch normalizeVerificationStatusForResponse(verificationStatus) {
	case "rejected":
		return "false_positive"
	case "confirmed":
		if status == "" || status == "open" {
			return "confirmed"
		}
	}
	if status == "" {
		return "open"
	}
	return status
}

func findingGroupDisplayCount(group *findingDisplayGroup) int {
	if group == nil {
		return 0
	}
	if len(group.locations) > 0 {
		return len(group.locations)
	}
	return len(group.members)
}

func cleanFindingMergeTitle(title, label string) string {
	title = strings.TrimSpace(title)
	if title == "" {
		return strings.TrimSpace(label)
	}
	if strings.Contains(title, "归并") || strings.Contains(strings.ToLower(title), "merged") {
		return firstNonEmpty(label, title)
	}
	return title
}

func cleanSingleFindingMergeText(value string) string {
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

func mergeFindingDescription(description string, group *findingDisplayGroup) string {
	locations := sortedFindingMapKeys(group.locations, 12)
	scanners := sortedFindingMapKeys(group.scanners, 8)
	summary := fmt.Sprintf("已按漏洞类型和位置归并 %d 处命中。", findingGroupDisplayCount(group))
	if len(locations) > 0 {
		summary += "\n影响位置：" + strings.Join(locations, "；")
	}
	if len(scanners) > 0 {
		summary += "\n证据来源：" + strings.Join(scanners, "、")
	}
	if strings.TrimSpace(description) == "" {
		return summary
	}
	return summary + "\n\n" + strings.TrimSpace(description)
}

func mergeFindingDataFlow(dataFlow string, group *findingDisplayGroup) string {
	locations := sortedFindingMapKeys(group.locations, 30)
	if len(locations) == 0 {
		return dataFlow
	}
	lines := make([]string, 0, len(locations)+1)
	lines = append(lines, "影响位置：")
	for _, location := range locations {
		lines = append(lines, "- "+location)
	}
	block := strings.Join(lines, "\n")
	if strings.TrimSpace(dataFlow) == "" {
		return block
	}
	return strings.TrimSpace(dataFlow) + "\n\n" + block
}

func findingGroupStatus(items []models.Finding) string {
	if len(items) == 0 {
		return "open"
	}
	hasOpen := false
	hasConfirmed := false
	hasFalsePositive := false
	hasIgnored := false
	allFixed := true
	for _, item := range items {
		switch item.Status {
		case "open":
			hasOpen = true
		case "confirmed":
			hasConfirmed = true
		case "fixed":
		case "false_positive":
			hasFalsePositive = true
			allFixed = false
		case "ignored":
			hasIgnored = true
			allFixed = false
		default:
			allFixed = false
		}
		if item.Status != "fixed" {
			allFixed = false
		}
	}
	if hasOpen {
		return "open"
	}
	if hasConfirmed {
		return "confirmed"
	}
	if allFixed {
		return "fixed"
	}
	if hasFalsePositive {
		return "false_positive"
	}
	if hasIgnored {
		return "ignored"
	}
	return items[0].Status
}

func groupedFindingStats(groups []groupedFindingResponse, rawTotal int) gin.H {
	severityCounts := map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
	statusCounts := map[string]int{"open": 0, "confirmed": 0, "fixed": 0, "false_positive": 0, "ignored": 0}
	for _, group := range groups {
		severity := strings.ToLower(strings.TrimSpace(group.Severity))
		if _, ok := severityCounts[severity]; !ok || severity == "" {
			severity = "info"
		}
		status := strings.ToLower(strings.TrimSpace(group.Status))
		if _, ok := statusCounts[status]; !ok || status == "" {
			status = "open"
		}
		severityCounts[severity]++
		statusCounts[status]++
	}
	return gin.H{
		"severity":  severityCounts,
		"status":    statusCounts,
		"total":     len(groups),
		"raw_total": rawTotal,
	}
}

func rawFindingStats(query *gorm.DB, total int64) gin.H {
	severityCounts := map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
	statusCounts := map[string]int{"open": 0, "confirmed": 0, "fixed": 0, "false_positive": 0, "ignored": 0}

	type countRow struct {
		Key   string
		Count int64
	}

	var severityRows []countRow
	query.Session(&gorm.Session{}).
		Select("LOWER(COALESCE(NULLIF(TRIM(findings.severity), ''), 'info')) AS key, COUNT(*) AS count").
		Group("key").
		Scan(&severityRows)
	for _, row := range severityRows {
		key := strings.ToLower(strings.TrimSpace(row.Key))
		if _, ok := severityCounts[key]; !ok || key == "" {
			key = "info"
		}
		severityCounts[key] += int(row.Count)
	}

	var statusRows []countRow
	query.Session(&gorm.Session{}).
		Select("LOWER(COALESCE(NULLIF(TRIM(findings.status), ''), 'open')) AS key, COUNT(*) AS count").
		Group("key").
		Scan(&statusRows)
	for _, row := range statusRows {
		key := strings.ToLower(strings.TrimSpace(row.Key))
		if _, ok := statusCounts[key]; !ok || key == "" {
			key = "open"
		}
		statusCounts[key] += int(row.Count)
	}

	return gin.H{
		"severity": severityCounts,
		"status":   statusCounts,
		"total":    total,
	}
}

func findingLocationForResponse(finding models.Finding) string {
	path := strings.TrimSpace(strings.ReplaceAll(finding.FilePath, "\\", "/"))
	if path == "" {
		return ""
	}
	if finding.LineNumber > 0 {
		return fmt.Sprintf("%s:%d", path, finding.LineNumber)
	}
	return path
}

func normalizeFindingPath(value string) string {
	return strings.ToLower(strings.Trim(strings.ReplaceAll(value, "\\", "/"), " /"))
}

func normalizeFindingToken(value string) string {
	value = strings.ToLower(strings.TrimSpace(stripScannerTitle(value)))
	var builder strings.Builder
	lastSeparator := false
	for _, r := range value {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			builder.WriteRune(r)
			lastSeparator = false
			continue
		}
		if !lastSeparator {
			builder.WriteByte('_')
			lastSeparator = true
		}
	}
	return strings.Trim(builder.String(), "_")
}

func stripScannerTitle(value string) string {
	value = strings.TrimSpace(value)
	if strings.HasPrefix(value, "[") {
		if idx := strings.Index(value, "]"); idx >= 0 && idx+1 < len(value) {
			value = strings.TrimSpace(value[idx+1:])
		}
	}
	value = strings.TrimPrefix(value, "rule:")
	return strings.TrimSpace(value)
}

func isScannerCategory(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "semgrep", "joern", "bandit", "gitleaks", "trufflehog", "trivy", "osv-scanner", "npm-audit", "pip-audit", "gosec", "ai_llm", "rule", "regex":
		return true
	default:
		return false
	}
}

func sortedFindingMapKeys(values map[string]bool, limit int) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		if strings.TrimSpace(key) != "" {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	if limit > 0 && len(keys) > limit {
		return keys[:limit]
	}
	return keys
}

func isAllowedFindingStatus(status string) bool {
	switch status {
	case "open", "confirmed", "fixed", "false_positive", "ignored":
		return true
	default:
		return false
	}
}

// UpdateFindingStatus 更新发现状态
func (h *Handler) UpdateFindingStatus(c *gin.Context) {
	id := c.Param("id")
	var req struct {
		Status        string `json:"status" binding:"required,oneof=open confirmed fixed false_positive ignored"`
		ReviewComment string `json:"review_comment"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request"})
		return
	}

	var finding models.Finding
	if err := h.DB.Preload("ScanTask.Project").First(&finding, "id = ?", id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return
	}
	var project *models.Project
	if finding.ScanTask != nil && finding.ScanTask.Project != nil {
		project = finding.ScanTask.Project
	} else {
		var fallback models.Project
		if err := h.DB.First(&fallback, "id = ?", finding.ProjectID).Error; err != nil {
			c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
			return
		}
		project = &fallback
	}
	if !h.canWriteProject(c, project) {
		c.JSON(http.StatusForbidden, gin.H{"error": "project_write_forbidden"})
		return
	}
	if err := h.DB.Model(&models.Finding{}).Where("id = ?", id).Updates(findingStatusMutation(req.Status)).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "update_failed"})
		return
	}
	finding.Status = req.Status
	if err := h.recordFindingReviewKnowledge(c, finding, req.Status); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "knowledge_update_failed"})
		return
	}
	h.refreshScanFindingCounts(finding.ScanTaskID)
	h.syncFindingReview(c, []string{finding.ID}, req.ReviewComment)
	c.JSON(http.StatusOK, gin.H{"message": "状态已更新"})
}

func (h *Handler) recordFindingReviewKnowledge(c *gin.Context, finding models.Finding, verdict string) error {
	// Every analyst verdict also becomes an evaluation label. A missing source
	// snapshot is not an error for the triage request itself.
	if err := scan.RecordTriageBenchmarkLabel(h.DB, finding, verdict); err != nil {
		log.Printf("[Review] triage benchmark label for finding %s not recorded: %v", finding.ID, err)
	}
	switch verdict {
	case "false_positive", "confirmed", "ignored":
	default:
		return nil
	}
	signatures := findingReviewKnowledgeSignatures(finding)
	if len(signatures) == 0 {
		return nil
	}
	userID := middleware.GetUserID(c)
	if verdict == "confirmed" || verdict == "false_positive" || verdict == "ignored" {
		opposites := make([]string, 0, 2)
		for _, item := range []string{"confirmed", "false_positive", "ignored"} {
			if item != verdict {
				opposites = append(opposites, item)
			}
		}
		if err := h.DB.Model(&models.FindingReviewKnowledge{}).
			Where("project_id = ? AND signature IN ? AND verdict IN ?", finding.ProjectID, signatures, opposites).
			Update("active", false).Error; err != nil {
			return err
		}
	}
	content := findingReviewKnowledgeContent(finding, verdict)
	evidenceJSON := findingReviewKnowledgeEvidenceJSON(finding)
	values := map[string]interface{}{
		"finding_id":    finding.ID,
		"scan_task_id":  finding.ScanTaskID,
		"user_id":       userID,
		"title":         finding.Title,
		"category":      finding.Category,
		"scanner":       finding.Scanner,
		"file_path":     finding.FilePath,
		"line_number":   finding.LineNumber,
		"cwe":           finding.CWE,
		"confidence":    finding.Confidence,
		"scope":         "finding",
		"source":        "manual_review",
		"content":       content,
		"evidence_json": evidenceJSON,
		"active":        true,
	}
	for _, signature := range signatures {
		if signature == "" {
			continue
		}
		var existing models.FindingReviewKnowledge
		err := h.DB.Where("project_id = ? AND signature = ? AND verdict = ?", finding.ProjectID, signature, verdict).First(&existing).Error
		if err == nil {
			if err := h.DB.Model(&existing).Updates(values).Error; err != nil {
				return err
			}
			continue
		}
		if err != nil && err != gorm.ErrRecordNotFound {
			return err
		}
		record := models.FindingReviewKnowledge{
			ProjectID:    finding.ProjectID,
			FindingID:    finding.ID,
			ScanTaskID:   finding.ScanTaskID,
			UserID:       userID,
			Verdict:      verdict,
			Signature:    signature,
			Title:        finding.Title,
			Category:     finding.Category,
			Scanner:      finding.Scanner,
			FilePath:     finding.FilePath,
			LineNumber:   finding.LineNumber,
			CWE:          finding.CWE,
			Confidence:   finding.Confidence,
			Scope:        "finding",
			Source:       "manual_review",
			Content:      content,
			EvidenceJSON: evidenceJSON,
			Active:       true,
		}
		if err := h.DB.Create(&record).Error; err != nil {
			return err
		}
	}
	return nil
}

func findingReviewKnowledgeContent(finding models.Finding, verdict string) string {
	parts := []string{"verdict=" + verdict}
	if strings.TrimSpace(finding.VerificationStatus) != "" {
		parts = append(parts, "verification_status="+finding.VerificationStatus)
	}
	if strings.TrimSpace(finding.VerificationReason) != "" {
		parts = append(parts, "reason="+finding.VerificationReason)
	}
	if strings.TrimSpace(finding.DataFlow) != "" {
		parts = append(parts, "data_flow="+truncateFindingReviewText(finding.DataFlow, 500))
	}
	if len(parts) == 1 {
		parts = append(parts, firstNonEmpty(finding.Description, finding.Title, finding.Category))
	}
	return strings.Join(parts, "\n")
}

func findingReviewKnowledgeEvidenceJSON(finding models.Finding) string {
	chainNodes := strings.TrimSpace(finding.ChainNodes)
	if chainNodes == "" || !json.Valid([]byte(chainNodes)) {
		chainNodes = "[]"
	}
	raw, err := json.Marshal(map[string]interface{}{
		"verification_status": finding.VerificationStatus,
		"verification_reason": finding.VerificationReason,
		"data_flow":           finding.DataFlow,
		"chain_nodes":         json.RawMessage(chainNodes),
	})
	if err != nil {
		return "{}"
	}
	return string(raw)
}

func truncateFindingReviewText(value string, limit int) string {
	value = strings.TrimSpace(value)
	if limit <= 0 {
		return value
	}
	runes := []rune(strings.ToValidUTF8(value, "\uFFFD"))
	if len(runes) <= limit {
		return string(runes)
	}
	return string(runes[:limit]) + "..."
}

func findingReviewKnowledgeSignature(finding models.Finding) string {
	signatures := findingReviewKnowledgeSignatures(finding)
	if len(signatures) == 0 {
		return ""
	}
	return signatures[0]
}

func findingReviewKnowledgeSignatures(finding models.Finding) []string {
	classKey, _ := findingResponseClass(finding)
	if classKey == "" {
		return nil
	}
	cwe := normalizeFindingToken(finding.CWE)
	path := normalizeFindingPath(finding.FilePath)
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
		add([]string{classKey, "loc:" + fmt.Sprintf("%s:%d", path, finding.LineNumber)})
	}
	if path != "" {
		add([]string{classKey, "file:" + path})
	}
	if path == "" {
		global := normalizeFindingToken(firstNonEmpty(finding.Title, finding.Category, finding.Scanner))
		if global != "" {
			add([]string{classKey, "global:" + global})
		}
	}
	return result
}

// GetScanReport 获取扫描报告
func (h *Handler) GetScanReport(c *gin.Context) {
	id := c.Param("id")
	var task models.ScanTask
	if err := h.DB.Preload("Project").Preload("User").Preload("Findings2").First(&task, "id = ?", id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return
	}
	if !h.canAccessProject(c, task.Project) {
		c.JSON(http.StatusForbidden, gin.H{"error": "forbidden"})
		return
	}

	formalFindings := reportFindingsForTask(&task)
	reviewCandidateCount := reportReviewCandidateCount(&task)
	severityCounts := reportSeverityCounts(formalFindings)
	report := gin.H{
		"scan": gin.H{
			"id":            task.ID,
			"status":        task.Status,
			"scan_type":     task.ScanType,
			"started_at":    task.StartedAt,
			"completed_at":  task.CompletedAt,
			"total_files":   task.TotalFiles,
			"scanned_files": task.ScannedFiles,
		},
		"project": task.Project,
		"summary": gin.H{
			"total":             len(formalFindings),
			"formal_findings":   len(formalFindings),
			"review_candidates": reviewCandidateCount,
			"critical":          severityCounts["critical"],
			"high":              severityCounts["high"],
			"medium":            severityCounts["medium"],
			"low":               severityCounts["low"],
			"info":              severityCounts["info"],
		},
		"findings": formalFindings,
	}

	c.JSON(http.StatusOK, report)
}

// DownloadReport 下载报告 (Markdown 格式)
func (h *Handler) DownloadReport(c *gin.Context) {
	id := c.Param("id")
	format := c.DefaultQuery("format", "markdown")

	var task models.ScanTask
	if err := h.DB.Preload("Project").Preload("Findings2").First(&task, "id = ?", id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return
	}
	if !h.canAccessProject(c, task.Project) {
		c.JSON(http.StatusForbidden, gin.H{"error": "forbidden"})
		return
	}

	var content string
	var payload []byte
	var contentType string
	var filename string

	switch format {
	case "json":
		content = generateJSONReport(&task)
		contentType = "application/json"
		filename = fmt.Sprintf("aicr-report-%s.json", id[:8])
	case "html":
		content = generateHTMLReport(&task)
		contentType = "text/html; charset=utf-8"
		filename = fmt.Sprintf("aicr-report-%s.html", id[:8])
	case "pdf":
		payload = generateSimplePDFReport(&task)
		contentType = "application/pdf"
		filename = fmt.Sprintf("aicr-report-%s.pdf", id[:8])
	default:
		content = generateMarkdownReport(&task)
		contentType = "text/markdown"
		filename = fmt.Sprintf("aicr-report-%s.md", id[:8])
	}

	c.Header("Content-Disposition", fmt.Sprintf("attachment; filename=%s", filename))
	if payload == nil {
		payload = []byte(content)
	}
	c.Data(http.StatusOK, contentType, payload)
}

func isTerminalScanStatus(status string) bool {
	return status == "completed" || status == "completed_with_warnings" || status == "failed" || status == "cancelled"
}

// generateMarkdownReport 生成 Markdown 报告
func generateMarkdownReport(task *models.ScanTask) string {
	return buildScanMarkdownReport(task)
}

func reportFindingsForTask(task *models.ScanTask) []models.Finding {
	findings := benchmarkReportableFindings(task.Findings2)
	sort.SliceStable(findings, func(i, j int) bool {
		left := findings[i]
		right := findings[j]
		if severityRank(left.Severity) != severityRank(right.Severity) {
			return severityRank(left.Severity) < severityRank(right.Severity)
		}
		leftPath := normalizeFindingPath(left.FilePath)
		rightPath := normalizeFindingPath(right.FilePath)
		if leftPath != rightPath {
			return leftPath < rightPath
		}
		if left.LineNumber != right.LineNumber {
			return left.LineNumber < right.LineNumber
		}
		return left.CreatedAt.After(right.CreatedAt)
	})
	return findings
}

func reportReviewCandidateCount(task *models.ScanTask) int {
	if task == nil {
		return 0
	}
	return len(reviewCandidateFindings(task.Findings2))
}

func buildScanMarkdownReport(task *models.ScanTask) string {
	projectName := "-"
	if task.Project != nil {
		projectName = task.Project.Name
	}
	startedAt := "-"
	if task.StartedAt != nil {
		startedAt = task.StartedAt.Format("2006-01-02 15:04:05")
	}
	findings := reportFindingsForTask(task)
	reviewCandidateCount := reportReviewCandidateCount(task)
	severityCounts := reportSeverityCounts(findings)
	var b strings.Builder
	b.WriteString("# AICR 安全审计报告\n\n")
	b.WriteString("## 项目信息\n\n")
	b.WriteString(fmt.Sprintf("- **项目名称**: %s\n- **扫描类型**: %s\n- **扫描时间**: %s\n- **扫描状态**: %s\n\n",
		projectName, task.ScanType, startedAt, task.Status))
	b.WriteString("## 扫描概要\n\n")
	b.WriteString(fmt.Sprintf("- **总文件数**: %d\n- **已扫描**: %d\n- **正式漏洞**: %d\n- **待复核候选**: %d\n\n",
		task.TotalFiles, task.ScannedFiles, len(findings), reviewCandidateCount))
	b.WriteString("| 严重程度 | 数量 |\n| --- | ---: |\n")
	b.WriteString(fmt.Sprintf("| 严重 | %d |\n| 高危 | %d |\n| 中危 | %d |\n| 低危 | %d |\n| 信息 | %d |\n\n",
		severityCounts["critical"], severityCounts["high"], severityCounts["medium"], severityCounts["low"], severityCounts["info"]))
	b.WriteString("## 正式漏洞清单\n\n")
	if len(findings) == 0 {
		b.WriteString("本次扫描未形成已确认的正式漏洞；待复核候选不会进入正式报告。\n\n")
	}
	for i, f := range findings {
		b.WriteString(fmt.Sprintf("### %d. [%s] %s\n\n", i+1, reportSeverityLabel(f.Severity), firstNonEmpty(f.Title, f.Category, "安全发现")))
		b.WriteString(fmt.Sprintf("- **状态**: %s\n", firstNonEmpty(f.Status, "open")))
		if verification := reportVerificationLabel(f.VerificationStatus); verification != "" {
			b.WriteString(fmt.Sprintf("- **AI Verification**: %s\n", verification))
		}
		b.WriteString(fmt.Sprintf("- **可信度分级**: %s\n", reportConfidenceTierLabel(f)))
		if reason := strings.TrimSpace(f.VerificationReason); reason != "" {
			b.WriteString(fmt.Sprintf("- **Verification Reason**: %s\n", reason))
		}
		b.WriteString(fmt.Sprintf("- **文件**: %s\n", findingLocationForResponse(f)))
		b.WriteString(fmt.Sprintf("- **类别**: %s\n", firstNonEmpty(f.Category, "-")))
		if f.CWE != "" {
			b.WriteString(fmt.Sprintf("- **CWE**: %s\n", f.CWE))
		}
		b.WriteString(fmt.Sprintf("\n**漏洞描述**:\n%s\n\n", f.Description))
		if f.DataFlow != "" {
			b.WriteString(fmt.Sprintf("**数据流**:\n%s\n\n", f.DataFlow))
		}
		if f.CodeSnippet != "" || f.FunctionCode != "" {
			b.WriteString(fmt.Sprintf("**问题代码**:\n```\n%s\n```\n\n", firstNonEmpty(f.FunctionCode, f.CodeSnippet)))
		}
		b.WriteString(fmt.Sprintf("**修复建议**:\n%s\n\n", f.Suggestion))
		if f.FixCode != "" {
			b.WriteString(fmt.Sprintf("**修复代码参考**:\n```\n%s\n```\n\n", f.FixCode))
		}
		if f.POC != "" {
			b.WriteString(fmt.Sprintf("**POC / 验证方式**:\n%s\n\n", f.POC))
		}
		b.WriteString("---\n\n")
	}
	return b.String()
}

// generateJSONReport 生成 JSON 报告
func generateJSONReport(task *models.ScanTask) string {
	projectName := "-"
	if task.Project != nil {
		projectName = task.Project.Name
	}
	findings := reportFindingsForTask(task)
	reviewCandidateCount := reportReviewCandidateCount(task)
	severityCounts := reportSeverityCounts(findings)
	payload := map[string]interface{}{
		"scan": map[string]interface{}{
			"id":            task.ID,
			"status":        task.Status,
			"scan_type":     task.ScanType,
			"started_at":    task.StartedAt,
			"completed_at":  task.CompletedAt,
			"total_files":   task.TotalFiles,
			"scanned_files": task.ScannedFiles,
		},
		"project": map[string]interface{}{
			"id":   task.ProjectID,
			"name": projectName,
		},
		"summary": map[string]interface{}{
			"total":             len(findings),
			"formal_findings":   len(findings),
			"review_candidates": reviewCandidateCount,
			"critical":          severityCounts["critical"],
			"high":              severityCounts["high"],
			"medium":            severityCounts["medium"],
			"low":               severityCounts["low"],
			"info":              severityCounts["info"],
		},
		"findings": findings,
	}
	raw, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return "{}"
	}
	return string(raw)
}

func generateHTMLReport(task *models.ScanTask) string {
	return buildReadableHTMLReport(task)
}

func writeHTMLSection(b *strings.Builder, title, value string, code bool) {
	value = strings.TrimSpace(value)
	if value == "" {
		return
	}
	b.WriteString(`<div class="section"><h3>` + html.EscapeString(title) + `</h3>`)
	if code {
		b.WriteString(`<pre><code>` + html.EscapeString(value) + `</code></pre>`)
	} else {
		b.WriteString(`<p>` + html.EscapeString(value) + `</p>`)
	}
	b.WriteString(`</div>`)
}

func generateSimplePDFReport(task *models.ScanTask) []byte {
	return simplePDFDocument(buildReadablePDFReportText(task))
}

func buildReadableHTMLReport(task *models.ScanTask) string {
	projectName := "-"
	if task.Project != nil {
		projectName = task.Project.Name
	}
	startedAt := "-"
	if task.StartedAt != nil {
		startedAt = task.StartedAt.Format("2006-01-02 15:04:05")
	}
	completedAt := "-"
	if task.CompletedAt != nil {
		completedAt = task.CompletedAt.Format("2006-01-02 15:04:05")
	}
	findings := reportFindingsForTask(task)
	reviewCandidateCount := reportReviewCandidateCount(task)
	severityCounts := reportSeverityCounts(findings)
	categoryCounts := reportCategoryCounts(findings)

	var categoryTags strings.Builder
	for _, item := range categoryCounts {
		categoryTags.WriteString(fmt.Sprintf(`<span class="pill">%s <strong>%d</strong></span>`, html.EscapeString(item.Name), item.Count))
	}
	if categoryTags.Len() == 0 {
		categoryTags.WriteString(`<span class="pill">无漏洞 <strong>0</strong></span>`)
	}

	var rows strings.Builder
	for i, finding := range findings {
		rows.WriteString(fmt.Sprintf(`<tr><td>%d</td><td><span class="sev %s">%s</span></td><td>%s</td><td><code>%s</code></td><td>%s</td></tr>`,
			i+1,
			reportSeverityClass(finding.Severity),
			html.EscapeString(reportSeverityLabel(finding.Severity)),
			html.EscapeString(firstNonEmpty(finding.Title, finding.Category, "安全发现")),
			html.EscapeString(findingLocationForResponse(finding)),
			html.EscapeString(firstNonEmpty(finding.Status, "open")),
		))
	}
	if rows.Len() == 0 {
		rows.WriteString(`<tr><td colspan="5" class="empty-cell">本次扫描未形成已确认的正式漏洞；待复核候选不会进入正式报告</td></tr>`)
	}

	var detailBlocks strings.Builder
	for i, finding := range findings {
		openAttr := ""
		if i < 5 {
			openAttr = " open"
		}
		detailBlocks.WriteString(fmt.Sprintf(`<details class="finding %s"%s><summary><span class="sev %s">%s</span><strong>%s</strong><em>%s</em></summary>`,
			reportSeverityClass(finding.Severity),
			openAttr,
			reportSeverityClass(finding.Severity),
			html.EscapeString(reportSeverityLabel(finding.Severity)),
			html.EscapeString(firstNonEmpty(finding.Title, finding.Category, "安全发现")),
			html.EscapeString(findingLocationForResponse(finding)),
		))
		detailBlocks.WriteString(`<div class="finding-body">`)
		detailBlocks.WriteString(fmt.Sprintf(`<div class="kv"><span>类别</span><strong>%s</strong><span>状态</span><strong>%s</strong><span>AI Verification</span><strong>%s</strong><span>CWE</span><strong>%s</strong></div>`,
			html.EscapeString(firstNonEmpty(finding.Category, "-")),
			html.EscapeString(firstNonEmpty(finding.Status, "open")),
			html.EscapeString(firstNonEmpty(reportVerificationLabel(finding.VerificationStatus), "-")+" · "+reportConfidenceTierLabel(finding)),
			html.EscapeString(firstNonEmpty(finding.CWE, "-")),
		))
		writeHTMLSection(&detailBlocks, "Verification Reason", reportTruncate(finding.VerificationReason, 1000), false)
		writeHTMLSection(&detailBlocks, "漏洞说明", reportTruncate(firstNonEmpty(finding.Description, finding.DataFlow), 1600), false)
		writeHTMLSection(&detailBlocks, "数据流", reportTruncate(finding.DataFlow, 1800), false)
		writeHTMLSection(&detailBlocks, "修复建议", reportTruncate(finding.Suggestion, 1400), false)
		writeHTMLSection(&detailBlocks, "POC / 验证方式", reportTruncate(finding.POC, 1200), false)
		writeHTMLSection(&detailBlocks, "关键代码", reportTruncate(firstNonEmpty(finding.FunctionCode, finding.CodeSnippet), 2400), true)
		detailBlocks.WriteString(`</div></details>`)
	}

	return `<!doctype html><html><head><meta charset="utf-8"><title>AICR 安全审计报告</title><style>
:root{--bg:#f4f7fb;--text:#172033;--muted:#64748b;--line:#dce3ee;--panel:#fff;--brand:#1d4ed8}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","Microsoft YaHei",Arial,sans-serif;line-height:1.6}
.page{max-width:1280px;margin:0 auto;padding:32px 28px 60px}.hero{background:#111827;color:#fff;border-radius:8px;padding:28px 32px}.hero h1{margin:0 0 8px;font-size:30px;letter-spacing:0}.hero p{margin:0;color:#cbd5e1}
.cards{display:grid;grid-template-columns:repeat(6,minmax(0,1fr));gap:12px;margin:16px 0}.card{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:14px}.card span{display:block;color:var(--muted);font-size:12px}.card strong{font-size:24px}
.layout{display:grid;grid-template-columns:280px minmax(0,1fr);gap:16px}.side{position:sticky;top:16px;align-self:start;background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:16px}.side h2,.content h2{font-size:16px;margin:0 0 12px}.pill{display:flex;justify-content:space-between;gap:10px;border:1px solid var(--line);border-radius:6px;padding:8px 10px;margin:8px 0;background:#f8fafc}
.content{min-width:0}.panel{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:16px;margin-bottom:16px}.table-wrap{overflow:auto}table{border-collapse:collapse;width:100%;font-size:13px}th,td{border-bottom:1px solid #eef2f7;padding:10px;text-align:left;vertical-align:top}th{background:#f8fafc;color:#475569;position:sticky;top:0}code{font-family:"SFMono-Regular",Consolas,monospace;word-break:break-all}
.sev{border-radius:999px;padding:3px 8px;font-size:12px;font-weight:700;white-space:nowrap}.sev.critical{background:#fee2e2;color:#991b1b}.sev.high{background:#ffedd5;color:#9a3412}.sev.medium{background:#fef3c7;color:#92400e}.sev.low{background:#dbeafe;color:#1e40af}.sev.info{background:#e5e7eb;color:#374151}
.finding{background:var(--panel);border:1px solid var(--line);border-radius:8px;margin-bottom:12px;overflow:hidden}.finding summary{cursor:pointer;display:grid;grid-template-columns:auto 1fr auto;gap:10px;align-items:center;padding:14px 16px}.finding summary strong{min-width:0}.finding summary em{color:var(--muted);font-style:normal;font-size:12px;word-break:break-all}.finding-body{border-top:1px solid #edf2f7;padding:14px 16px}.kv{display:grid;grid-template-columns:80px 1fr 80px 1fr;gap:8px 12px;background:#f8fafc;border:1px solid #eef2f7;border-radius:6px;padding:10px;margin-bottom:12px}.kv span{color:var(--muted)}
.section{margin:12px 0}.section h3{font-size:14px;margin:0 0 6px;color:#334155}.section p{margin:0;white-space:pre-wrap}.section pre{margin:0;background:#0f172a;color:#e2e8f0;border-radius:6px;padding:12px;overflow:auto;font-size:12px;line-height:1.55}.empty-cell{text-align:center;color:var(--muted);padding:22px}
@media(max-width:960px){.cards{grid-template-columns:repeat(2,minmax(0,1fr))}.layout{grid-template-columns:1fr}.side{position:static}.finding summary{grid-template-columns:1fr}.kv{grid-template-columns:1fr}}@media print{body{background:#fff}.page{padding:0}.side{position:static}.finding{break-inside:avoid}}
</style></head><body><main class="page"><header class="hero"><h1>AICR 安全审计报告</h1><p>` + html.EscapeString(projectName) + ` · ` + html.EscapeString(task.ScanType) + ` · ` + html.EscapeString(task.Status) + ` · ` + html.EscapeString(startedAt) + ` - ` + html.EscapeString(completedAt) + `</p></header>
<section class="cards"><div class="card"><span>正式漏洞</span><strong>` + fmt.Sprint(len(findings)) + `</strong></div><div class="card"><span>待复核候选</span><strong>` + fmt.Sprint(reviewCandidateCount) + `</strong></div><div class="card"><span>扫描文件</span><strong>` + fmt.Sprintf("%d/%d", task.ScannedFiles, task.TotalFiles) + `</strong></div><div class="card"><span>严重/高危</span><strong>` + fmt.Sprintf("%d/%d", severityCounts["critical"], severityCounts["high"]) + `</strong></div><div class="card"><span>中危</span><strong>` + fmt.Sprint(severityCounts["medium"]) + `</strong></div><div class="card"><span>低危/信息</span><strong>` + fmt.Sprintf("%d/%d", severityCounts["low"], severityCounts["info"]) + `</strong></div></section>
<div class="layout"><aside class="side"><h2>正式漏洞类别</h2>` + categoryTags.String() + `</aside><section class="content"><div class="panel"><h2>正式漏洞清单</h2><div class="table-wrap"><table><thead><tr><th>#</th><th>严重程度</th><th>标题</th><th>位置</th><th>状态</th></tr></thead><tbody>` + rows.String() + `</tbody></table></div></div><div class="panel"><h2>正式漏洞详情</h2>` + detailBlocks.String() + `</div></section></div></main></body></html>`
}

func buildReadablePDFReportText(task *models.ScanTask) string {
	projectName := "-"
	if task.Project != nil {
		projectName = task.Project.Name
	}
	startedAt := "-"
	if task.StartedAt != nil {
		startedAt = task.StartedAt.Format("2006-01-02 15:04:05")
	}
	findings := reportFindingsForTask(task)
	reviewCandidateCount := reportReviewCandidateCount(task)
	severityCounts := reportSeverityCounts(findings)
	var b strings.Builder
	b.WriteString("AICR 安全审计报告\n")
	b.WriteString("项目: " + projectName + "\n")
	b.WriteString("扫描类型: " + task.ScanType + "    状态: " + task.Status + "    时间: " + startedAt + "\n")
	b.WriteString(fmt.Sprintf("扫描文件: %d/%d    正式漏洞: %d    待复核候选: %d\n\n",
		task.ScannedFiles, task.TotalFiles, len(findings), reviewCandidateCount))
	b.WriteString("严重程度分布\n")
	for _, severity := range []string{"critical", "high", "medium", "low", "info"} {
		b.WriteString(fmt.Sprintf("- %s: %d\n", reportSeverityLabel(severity), severityCounts[severity]))
	}
	b.WriteString("\n正式漏洞清单\n")
	limit := len(findings)
	if limit > 80 {
		limit = 80
	}
	for i := 0; i < limit; i++ {
		finding := findings[i]
		b.WriteString(fmt.Sprintf("%02d. [%s] %s | %s\n",
			i+1,
			reportSeverityLabel(finding.Severity),
			reportTruncate(firstNonEmpty(finding.Title, finding.Category, "安全发现"), 72),
			reportTruncate(findingLocationForResponse(finding), 72),
		))
	}
	if len(findings) > limit {
		b.WriteString(fmt.Sprintf("... 另有 %d 个漏洞请查看 HTML 报告。\n", len(findings)-limit))
	}
	b.WriteString("\n重点详情\n")
	detailLimit := len(findings)
	if detailLimit > 20 {
		detailLimit = 20
	}
	for i := 0; i < detailLimit; i++ {
		finding := findings[i]
		b.WriteString(fmt.Sprintf("\n%d. %s\n", i+1, firstNonEmpty(finding.Title, finding.Category, "安全发现")))
		b.WriteString(fmt.Sprintf("严重程度: %s    位置: %s\n", reportSeverityLabel(finding.Severity), findingLocationForResponse(finding)))
		if finding.CWE != "" {
			b.WriteString("CWE: " + finding.CWE + "\n")
		}
		if verification := reportVerificationLabel(finding.VerificationStatus); verification != "" {
			b.WriteString("AI Verification: " + verification + "\n")
		}
		b.WriteString("可信度分级: " + reportConfidenceTierLabel(finding) + "\n")
		if reason := reportTruncate(finding.VerificationReason, 220); reason != "" {
			b.WriteString("Verification Reason: " + reason + "\n")
		}
		if desc := reportTruncate(firstNonEmpty(finding.Description, finding.DataFlow), 420); desc != "" {
			b.WriteString("说明: " + desc + "\n")
		}
		if suggestion := reportTruncate(finding.Suggestion, 360); suggestion != "" {
			b.WriteString("建议: " + suggestion + "\n")
		}
	}
	if len(findings) == 0 {
		b.WriteString("本次扫描未形成已确认的正式漏洞；待复核候选不会进入正式报告。\n")
	}
	return b.String()
}

type reportCount struct {
	Name  string
	Count int
}

func reportSeverityCounts(findings []models.Finding) map[string]int {
	counts := map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
	for _, finding := range findings {
		key := reportSeverityClass(finding.Severity)
		counts[key]++
	}
	return counts
}

func reportCategoryCounts(findings []models.Finding) []reportCount {
	counts := map[string]int{}
	for _, finding := range findings {
		counts[firstNonEmpty(finding.Category, "未分类")]++
	}
	items := make([]reportCount, 0, len(counts))
	for name, count := range counts {
		items = append(items, reportCount{Name: name, Count: count})
	}
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].Count != items[j].Count {
			return items[i].Count > items[j].Count
		}
		return items[i].Name < items[j].Name
	})
	if len(items) > 14 {
		return items[:14]
	}
	return items
}

func reportSeverityClass(severity string) string {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "critical":
		return "critical"
	case "high":
		return "high"
	case "medium":
		return "medium"
	case "low":
		return "low"
	default:
		return "info"
	}
}

func reportSeverityLabel(severity string) string {
	switch reportSeverityClass(severity) {
	case "critical":
		return "严重"
	case "high":
		return "高危"
	case "medium":
		return "中危"
	case "low":
		return "低危"
	default:
		return "信息"
	}
}

func reportConfidenceTierLabel(finding models.Finding) string {
	switch scan.FindingConfidenceTier(finding) {
	case scan.ConfidenceTierConfirmed:
		return "确定性确认（源码链路已由主机复核 / 工具确定性证据 / 人工确认）"
	case scan.ConfidenceTierLikely:
		return "模型确认（较可信，确定性检查未覆盖）"
	case scan.ConfidenceTierInformational:
		return "组件风险（不可达或仅开发依赖）"
	case scan.ConfidenceTierRejected:
		return "已排除"
	default:
		return "待复核"
	}
}

func reportVerificationLabel(status string) string {
	switch normalizeVerificationStatusForResponse(status) {
	case "confirmed":
		return "confirmed"
	case "rejected":
		return "rejected"
	case "needs_review":
		return "needs_review"
	case "not_required":
		return "not_required"
	case "unverified":
		return "unverified"
	default:
		return ""
	}
}

func reportTruncate(value string, maxRunes int) string {
	value = strings.TrimSpace(value)
	if value == "" || maxRunes <= 0 {
		return value
	}
	runes := []rune(value)
	if len(runes) <= maxRunes {
		return value
	}
	return string(runes[:maxRunes]) + "..."
}

func markdownToPreHTML(title, markdown string) string {
	return markdownToStyledHTML(title, markdown)
}

func markdownToStyledHTML(title, markdown string) string {
	escaped := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(markdown)
	html := renderSimpleMarkdownHTML(escaped)
	return `<!doctype html><html><head><meta charset="utf-8"><title>` + title + `</title>
<style>
body{margin:0;background:#f5f7fb;color:#172033;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","Microsoft YaHei",Arial,sans-serif;line-height:1.62}
.page{max-width:1120px;margin:0 auto;padding:36px 28px 56px}
.report{background:#fff;border:1px solid #e6eaf2;border-radius:8px;box-shadow:0 8px 28px rgba(20,32,56,.08);overflow:hidden}
.header{padding:28px 32px;background:#182235;color:#fff}
.header h1{margin:0;font-size:28px;letter-spacing:0}
.content{padding:28px 32px}
h2{font-size:20px;margin:28px 0 12px;border-bottom:1px solid #e8edf5;padding-bottom:8px}
h3{font-size:17px;margin:26px 0 10px;color:#172033}
ul{padding-left:22px}li{margin:4px 0}
table{border-collapse:collapse;width:100%;margin:12px 0 22px}th,td{border:1px solid #dce3ee;padding:8px 10px;text-align:left}th{background:#f1f5fa}
pre{background:#101827;color:#e9eef8;border-radius:6px;padding:14px 16px;overflow:auto;font-size:12px;line-height:1.55}
code{font-family:"JetBrains Mono","SFMono-Regular",Consolas,monospace}
hr{border:0;border-top:1px solid #e6eaf2;margin:26px 0}
p{white-space:pre-wrap}
</style></head><body><div class="page"><article class="report"><div class="header"><h1>` + title + `</h1></div><div class="content">` + html + `</div></article></div></body></html>`
}

func renderSimpleMarkdownHTML(escaped string) string {
	lines := strings.Split(escaped, "\n")
	var b strings.Builder
	inList := false
	inCode := false
	inTable := false
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "```") {
			if inCode {
				b.WriteString("</code></pre>")
				inCode = false
			} else {
				closeMarkdownBlocks(&b, &inList, &inTable)
				b.WriteString("<pre><code>")
				inCode = true
			}
			continue
		}
		if inCode {
			b.WriteString(line + "\n")
			continue
		}
		if strings.HasPrefix(trimmed, "|") && strings.HasSuffix(trimmed, "|") {
			if strings.Contains(trimmed, "---") {
				continue
			}
			if !inTable {
				closeMarkdownBlocks(&b, &inList, &inTable)
				b.WriteString("<table>")
				inTable = true
			}
			cells := strings.Split(strings.Trim(trimmed, "|"), "|")
			b.WriteString("<tr>")
			for _, cell := range cells {
				b.WriteString("<td>" + strings.TrimSpace(cell) + "</td>")
			}
			b.WriteString("</tr>")
			continue
		}
		if inTable {
			b.WriteString("</table>")
			inTable = false
		}
		switch {
		case strings.HasPrefix(trimmed, "# "):
			closeMarkdownBlocks(&b, &inList, &inTable)
			b.WriteString("<h1>" + strings.TrimSpace(strings.TrimPrefix(trimmed, "# ")) + "</h1>")
		case strings.HasPrefix(trimmed, "## "):
			closeMarkdownBlocks(&b, &inList, &inTable)
			b.WriteString("<h2>" + strings.TrimSpace(strings.TrimPrefix(trimmed, "## ")) + "</h2>")
		case strings.HasPrefix(trimmed, "### "):
			closeMarkdownBlocks(&b, &inList, &inTable)
			b.WriteString("<h3>" + strings.TrimSpace(strings.TrimPrefix(trimmed, "### ")) + "</h3>")
		case strings.HasPrefix(trimmed, "- "):
			if !inList {
				b.WriteString("<ul>")
				inList = true
			}
			b.WriteString("<li>" + strings.TrimSpace(strings.TrimPrefix(trimmed, "- ")) + "</li>")
		case trimmed == "---":
			closeMarkdownBlocks(&b, &inList, &inTable)
			b.WriteString("<hr>")
		case trimmed == "":
			closeMarkdownBlocks(&b, &inList, &inTable)
		default:
			closeMarkdownBlocks(&b, &inList, &inTable)
			b.WriteString("<p>" + trimmed + "</p>")
		}
	}
	closeMarkdownBlocks(&b, &inList, &inTable)
	if inCode {
		b.WriteString("</code></pre>")
	}
	return b.String()
}

func closeMarkdownBlocks(b *strings.Builder, inList *bool, inTable *bool) {
	if *inList {
		b.WriteString("</ul>")
		*inList = false
	}
	if *inTable {
		b.WriteString("</table>")
		*inTable = false
	}
}

func simplePDFDocument(text string) []byte {
	lines := wrapPDFLines(text, 95)
	if len(lines) == 0 {
		lines = []string{""}
	}
	const linesPerPage = 48
	pageCount := (len(lines) + linesPerPage - 1) / linesPerPage
	kids := make([]string, 0, pageCount)
	for i := 0; i < pageCount; i++ {
		kids = append(kids, fmt.Sprintf("%d 0 R", 5+i*2))
	}

	objects := []string{
		"<< /Type /Catalog /Pages 2 0 R >>",
		fmt.Sprintf("<< /Type /Pages /Kids [%s] /Count %d >>", strings.Join(kids, " "), pageCount),
		"<< /Type /Font /Subtype /Type0 /BaseFont /STSong-Light /Encoding /UniGB-UCS2-H /DescendantFonts [4 0 R] >>",
		"<< /Type /Font /Subtype /CIDFontType0 /BaseFont /STSong-Light /CIDSystemInfo << /Registry (Adobe) /Ordering (GB1) /Supplement 2 >> /DW 1000 /CIDToGIDMap /Identity >>",
	}
	for page := 0; page < pageCount; page++ {
		start := page * linesPerPage
		end := start + linesPerPage
		if end > len(lines) {
			end = len(lines)
		}
		contentObjectID := 6 + page*2
		stream := pdfTextStream(lines[start:end])
		objects = append(objects,
			fmt.Sprintf("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 3 0 R >> >> /Contents %d 0 R >>", contentObjectID),
			fmt.Sprintf("<< /Length %d >>\nstream\n%s\nendstream", len([]byte(stream)), stream),
		)
	}
	var b strings.Builder
	b.WriteString("%PDF-1.4\n")
	offsets := make([]int, 0, len(objects))
	for i, obj := range objects {
		offsets = append(offsets, b.Len())
		b.WriteString(fmt.Sprintf("%d 0 obj\n%s\nendobj\n", i+1, obj))
	}
	xref := b.Len()
	b.WriteString(fmt.Sprintf("xref\n0 %d\n0000000000 65535 f \n", len(objects)+1))
	for _, offset := range offsets {
		b.WriteString(fmt.Sprintf("%010d 00000 n \n", offset))
	}
	b.WriteString(fmt.Sprintf("trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF", len(objects)+1, xref))
	return []byte(b.String())
}

func wrapPDFLines(text string, maxRunes int) []string {
	var wrapped []string
	for _, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			wrapped = append(wrapped, "")
			continue
		}
		runes := []rune(line)
		for len(runes) > maxRunes {
			wrapped = append(wrapped, string(runes[:maxRunes]))
			runes = runes[maxRunes:]
		}
		wrapped = append(wrapped, string(runes))
	}
	return wrapped
}

func pdfTextStream(lines []string) string {
	var stream strings.Builder
	stream.WriteString("BT /F1 10 Tf 50 790 Td 14 TL\n")
	for _, line := range lines {
		if line == "" {
			stream.WriteString("T*\n")
			continue
		}
		stream.WriteString(fmt.Sprintf("<%s> Tj T*\n", pdfHexText(line)))
	}
	stream.WriteString("ET")
	return stream.String()
}

func pdfHexText(line string) string {
	encoded := utf16.Encode([]rune(line))
	var b strings.Builder
	b.WriteString("FEFF")
	for _, value := range encoded {
		b.WriteString(fmt.Sprintf("%04X", value))
	}
	return b.String()
}
