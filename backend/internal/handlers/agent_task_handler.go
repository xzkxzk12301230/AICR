package handlers

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/aicr/platform/internal/middleware"
	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/scan"
	"github.com/gin-gonic/gin"
)

func (h *Handler) CreateAgentTask(c *gin.Context) {
	var req struct {
		ProjectID string      `json:"project_id" binding:"required"`
		Priority  int         `json:"priority"`
		Config    interface{} `json:"config"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request", "message": err.Error()})
		return
	}
	var project models.Project
	if err := h.DB.First(&project, "id = ?", req.ProjectID).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "project_not_found"})
		return
	}
	if !h.canWriteProject(c, &project) {
		c.JSON(http.StatusForbidden, gin.H{"error": "forbidden"})
		return
	}
	configJSON := "{}"
	if req.Config != nil {
		raw, err := json.Marshal(req.Config)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_config"})
			return
		}
		configJSON = string(raw)
	}
	submissionCtx, releaseSubmission, admitted := beginScanSubmission(c)
	if !admitted {
		return
	}
	defer releaseSubmission()
	task := models.ScanTask{
		ProjectID: project.ID,
		UserID:    middleware.GetUserID(c),
		Status:    "pending",
		ScanType:  "agent",
		Priority:  req.Priority,
		Config:    configJSON,
	}
	if err := h.DB.Create(&task).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "create_error"})
		return
	}
	taskCopy := task
	if !h.enqueueScanWithCleanup(c, &taskCopy, submissionCtx, nil) {
		return
	}
	releaseSubmission()
	c.JSON(http.StatusCreated, agentTaskResponse(&task))
}

func (h *Handler) ListAgentTasks(c *gin.Context) {
	userID := middleware.GetUserID(c)
	role := middleware.GetUserRole(c)
	page := getIntQuery(c, "page", 1)
	pageSize := getIntQuery(c, "page_size", 20)
	status := c.Query("status")

	query := h.DB.Model(&models.ScanTask{}).Preload("Project").Preload("User").Where("scan_type = ?", "agent")
	if !roleCanReadProjectData(role) {
		c.JSON(http.StatusForbidden, gin.H{"error": "forbidden"})
		return
	}
	query = h.scopeByProjectColumn(query, role, userID, "scan_tasks.project_id")
	if strings.TrimSpace(status) != "" {
		if status == "completed" {
			query = query.Where("scan_tasks.status IN ?", []string{"completed", "completed_with_warnings"})
		} else {
			query = query.Where("scan_tasks.status = ?", status)
		}
	}

	var total int64
	query.Count(&total)
	var tasks []models.ScanTask
	query.Order("scan_tasks.created_at DESC").Offset((page - 1) * pageSize).Limit(pageSize).Find(&tasks)
	visible := make([]*models.ScanTask, len(tasks))
	for i := range tasks {
		visible[i] = &tasks[i]
	}
	if err := attachTaskLLMUsage(h.DB, visible...); err != nil {
		log.Printf("[LLM usage] agent task list aggregation failed: %v", err)
	}
	items := make([]gin.H, 0, len(tasks))
	for i := range tasks {
		items = append(items, agentTaskResponse(&tasks[i]))
	}
	c.JSON(http.StatusOK, gin.H{"items": items, "total": total, "page": page, "page_size": pageSize})
}

func (h *Handler) GetAgentTask(c *gin.Context) {
	task, ok := h.loadAgentTaskForAccess(c)
	if !ok {
		return
	}
	if err := attachTaskLLMUsage(h.DB, task); err != nil {
		log.Printf("[LLM usage] agent task detail aggregation failed task=%s: %v", task.ID, err)
	}
	c.JSON(http.StatusOK, agentTaskResponse(task))
}

func (h *Handler) CancelAgentTask(c *gin.Context) {
	task, ok := h.loadAgentTaskForWrite(c)
	if !ok {
		return
	}
	cancelledAt := time.Now()
	result := h.DB.Model(&models.ScanTask{}).Where("id = ? AND status IN ?", task.ID, []string{"pending", "running"}).Updates(map[string]interface{}{
		"status":       "cancelled",
		"phase":        "cancelled",
		"completed_at": cancelledAt,
	})
	if result.RowsAffected == 0 {
		cancelled, err := scan.CancelPaused(h.DB, task.ID)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "cancel_failed", "message": err.Error()})
			return
		}
		if !cancelled {
			c.JSON(http.StatusBadRequest, gin.H{"error": "not_cancellable"})
			return
		}
	} else {
		scan.Cancel(task.ID)
	}
	go h.createScanCompletionNotification(task.ID)
	c.JSON(http.StatusOK, gin.H{"message": "agent task cancelled"})
}

func (h *Handler) PauseAgentTask(c *gin.Context) {
	task, ok := h.loadAgentTaskForWrite(c)
	if !ok {
		return
	}
	respondScanPause(c, h.DB, task.ID)
}

func (h *Handler) ResumeAgentTask(c *gin.Context) {
	task, ok := h.loadAgentTaskForWrite(c)
	if !ok {
		return
	}
	respondScanResume(c, h.DB, task.ID)
}

func (h *Handler) GetAgentTaskFindings(c *gin.Context) {
	task, ok := h.loadAgentTaskForAccess(c)
	if !ok {
		return
	}
	var findings []models.Finding
	query := h.DB.Where("scan_task_id = ?", task.ID)
	query = applyFindingVisibilityScopeWithTier(query, "", strings.TrimSpace(c.Query("status")), strings.EqualFold(c.Query("include_review"), "true"), c.Query("confidence_tier"))
	query.Order(findingSeverityOrderClause("")).Find(&findings)
	for i := range findings {
		findings[i] = scan.PrepareFindingForDetail(findings[i])
	}
	c.JSON(http.StatusOK, gin.H{"items": findings, "total": len(findings)})
}

func (h *Handler) GetAgentTaskSummary(c *gin.Context) {
	task, ok := h.loadAgentTaskForAccess(c)
	if !ok {
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"task": agentTaskResponse(task),
		"summary": gin.H{
			"total":    task.Findings,
			"critical": task.Critical,
			"high":     task.High,
			"medium":   task.Medium,
			"low":      task.Low,
			"info":     task.Info,
		},
	})
}

func (h *Handler) GetAgentTaskEvents(c *gin.Context) {
	task, ok := h.loadAgentTaskForAccess(c)
	if !ok {
		return
	}
	after := getIntQuery(c, "after_sequence", 0)
	limit := getIntQuery(c, "limit", 500)
	if limit <= 0 || limit > 2000 {
		limit = 500
	}
	var events []models.AgentEvent
	query := h.DB.Where("task_id = ?", task.ID)
	if after > 0 {
		query = query.Where("sequence > ?", after)
	}
	query.Order("sequence ASC, created_at ASC").Limit(limit).Find(&events)
	if len(events) == 0 {
		c.JSON(http.StatusOK, gin.H{"items": fallbackAgentEvents(task)})
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": events})
}

func (h *Handler) GetAgentTaskLogs(c *gin.Context) {
	task, ok := h.loadAgentTaskForAccess(c)
	if !ok {
		return
	}
	var events []models.AgentEvent
	h.DB.Where("task_id = ?", task.ID).Order("sequence ASC, created_at ASC").Find(&events)
	if len(events) == 0 {
		c.JSON(http.StatusOK, gin.H{"items": fallbackAgentEvents(task)})
		return
	}
	items := make([]gin.H, 0, len(events))
	for _, event := range events {
		items = append(items, gin.H{
			"id":         event.ID,
			"sequence":   event.Sequence,
			"type":       event.EventType,
			"agent":      firstNonEmpty(event.AgentName, event.AgentID),
			"phase":      event.Phase,
			"tool":       event.ToolName,
			"status":     event.Status,
			"message":    event.Message,
			"created_at": event.CreatedAt,
		})
	}
	c.JSON(http.StatusOK, gin.H{"items": items})
}

func (h *Handler) StreamAgentTaskEvents(c *gin.Context) {
	if h.streamAgentTaskEventsRedis(c) {
		return
	}
	task, ok := h.loadAgentTaskForAccess(c)
	if !ok {
		return
	}
	after := int64(getIntQuery(c, "after_sequence", 0))
	prepareSSE(c)

	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	deadline := time.After(30 * time.Minute)

	sendBatch := func() bool {
		var events []models.AgentEvent
		h.DB.Where("task_id = ? AND sequence > ?", task.ID, after).Order("sequence ASC").Limit(100).Find(&events)
		for _, event := range events {
			after = event.Sequence
			writeSSE(c, "agent_event", event)
		}
		var latest models.ScanTask
		if err := h.DB.First(&latest, "id = ?", task.ID).Error; err == nil {
			writeSSE(c, "status", agentTaskResponse(&latest))
			if isTerminalScanStatus(latest.Status) && len(events) == 0 {
				writeSSE(c, "done", gin.H{"status": latest.Status})
				return true
			}
		}
		return false
	}
	if sendBatch() {
		return
	}
	for {
		select {
		case <-ticker.C:
			if sendBatch() {
				return
			}
		case <-deadline:
			writeSSE(c, "timeout", gin.H{"message": "stream timeout"})
			return
		case <-c.Request.Context().Done():
			return
		}
	}
}

func (h *Handler) GetAgentTaskTree(c *gin.Context) {
	task, ok := h.loadAgentTaskForAccess(c)
	if !ok {
		return
	}
	var events []models.AgentEvent
	h.DB.Where("task_id = ? AND agent_id <> ''", task.ID).Order("sequence ASC").Find(&events)
	seen := map[string]bool{}
	children := []gin.H{}
	for _, event := range events {
		id := event.AgentID
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		children = append(children, gin.H{
			"id":             id,
			"agent_id":       id,
			"agent_name":     firstNonEmpty(event.AgentName, id),
			"agent_type":     event.Phase,
			"phase":          event.Phase,
			"status":         event.Status,
			"findings_count": task.Findings,
		})
	}
	if len(children) == 0 {
		children = []gin.H{
			{"id": task.ID + "-rules", "agent_id": "rules", "agent_name": "Rule scan", "agent_type": "analysis", "status": task.Status},
			{"id": task.ID + "-rag", "agent_id": "rag", "agent_name": "RAG context", "agent_type": "analysis", "status": task.Status},
			{"id": task.ID + "-sandbox", "agent_id": "sandbox", "agent_name": "沙箱位置校验", "agent_type": "verification", "status": task.Status},
		}
	}
	c.JSON(http.StatusOK, gin.H{
		"root": gin.H{
			"id":         task.ID,
			"agent_id":   "orchestrator",
			"agent_name": "Agent Scan",
			"name":       "Agent Scan",
			"status":     task.Status,
			"phase":      task.Phase,
			"children":   children,
		},
	})
}

func (h *Handler) GetAgentTaskCheckpoints(c *gin.Context) {
	task, ok := h.loadAgentTaskForAccess(c)
	if !ok {
		return
	}
	var checkpoints []models.AgentCheckpoint
	h.DB.Select("id", "task_id", "agent_id", "agent_name", "phase", "iteration", "created_at", "updated_at").
		Where("task_id = ?", task.ID).Order("created_at DESC").Limit(200).Find(&checkpoints)
	if len(checkpoints) == 0 {
		c.JSON(http.StatusOK, gin.H{"items": []gin.H{
			{"id": task.ID + "-created", "name": "Created", "phase": "planning", "created_at": task.CreatedAt},
		}})
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": checkpoints})
}

func (h *Handler) GetAgentTaskCheckpoint(c *gin.Context) {
	task, ok := h.loadAgentTaskForAccess(c)
	if !ok {
		return
	}
	if c.Param("checkpoint_id") == task.ID+"-created" {
		c.JSON(http.StatusOK, gin.H{
			"id":         task.ID + "-created",
			"task_id":    task.ID,
			"agent_id":   "orchestrator",
			"agent_name": "Agent Scan",
			"phase":      "planning",
			"iteration":  0,
			"state_json": "{}",
			"created_at": task.CreatedAt,
		})
		return
	}
	var checkpoint models.AgentCheckpoint
	if err := h.DB.First(&checkpoint, "id = ? AND task_id = ?", c.Param("checkpoint_id"), task.ID).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return
	}
	c.JSON(http.StatusOK, checkpoint)
}

func (h *Handler) UpdateAgentTaskFinding(c *gin.Context) {
	task, ok := h.loadAgentTaskForFindingAudit(c)
	if !ok {
		return
	}
	var req struct {
		Status        string   `json:"status"`
		Severity      string   `json:"severity"`
		Confidence    *float64 `json:"confidence"`
		Suggestion    string   `json:"suggestion"`
		ReviewComment string   `json:"review_comment"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request"})
		return
	}
	if req.Suggestion != "" && middleware.GetUserRole(c) == models.RoleSecurityOfficer {
		c.JSON(http.StatusForbidden, gin.H{"error": "forbidden", "message": securityOfficerFieldsMessage})
		return
	}
	if req.Status != "" && !isAllowedFindingStatus(req.Status) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_status"})
		return
	}
	if req.Severity != "" && !validFindingSeverity(req.Severity) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_severity"})
		return
	}

	var finding models.Finding
	if err := h.DB.First(&finding, "id = ? AND scan_task_id = ?", c.Param("finding_id"), task.ID).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return
	}

	updates := map[string]interface{}{}
	if req.Status != "" {
		for key, value := range findingStatusMutation(req.Status) {
			updates[key] = value
		}
	}
	if req.Severity != "" {
		updates["severity"] = req.Severity
	}
	if req.Confidence != nil {
		updates["confidence"] = *req.Confidence
	}
	if req.Suggestion != "" {
		updates["suggestion"] = req.Suggestion
	}
	if len(updates) > 0 {
		if err := h.DB.Model(&models.Finding{}).Where("id = ? AND scan_task_id = ?", finding.ID, task.ID).Updates(updates).Error; err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "update_failed"})
			return
		}
		if req.Status != "" {
			finding.Status = req.Status
		}
		if req.Confidence != nil {
			finding.Confidence = *req.Confidence
		}
		if req.Suggestion != "" {
			finding.Suggestion = req.Suggestion
		}
		if req.Severity != "" {
			finding.Severity = req.Severity
		}
		if req.Status != "" {
			if err := h.recordFindingReviewKnowledge(c, finding, finding.Status); err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"error": "knowledge_update_failed"})
				return
			}
			h.refreshScanFindingCounts(task.ID)
			h.syncFindingReview(c, []string{finding.ID}, req.ReviewComment)
		} else {
			if req.Severity != "" {
				// severity counts on the scan follow the new rating
				h.refreshScanFindingCounts(task.ID)
			}
			h.syncFindingRows(finding.ID)
		}
	}
	c.JSON(http.StatusOK, gin.H{"message": "finding updated"})
}

func (h *Handler) UpdateAgentTaskFindingStatus(c *gin.Context) {
	h.UpdateAgentTaskFinding(c)
}

func (h *Handler) DownloadAgentTaskReport(c *gin.Context) {
	task, ok := h.loadAgentTaskForAccess(c)
	if !ok {
		return
	}
	h.DB.Preload("Project").Preload("Findings2").First(task, "id = ?", task.ID)
	format := c.DefaultQuery("format", "markdown")
	switch format {
	case "json":
		c.Header("Content-Disposition", "attachment; filename=agent-report-"+task.ID[:8]+".json")
		c.Data(http.StatusOK, "application/json", []byte(generateJSONReport(task)))
		return
	case "html":
		c.Header("Content-Disposition", "attachment; filename=agent-report-"+task.ID[:8]+".html")
		c.Data(http.StatusOK, "text/html; charset=utf-8", []byte(generateHTMLReport(task)))
		return
	case "pdf":
		c.Header("Content-Disposition", "attachment; filename=agent-report-"+task.ID[:8]+".pdf")
		c.Data(http.StatusOK, "application/pdf", generateSimplePDFReport(task))
		return
	}
	c.Header("Content-Disposition", "attachment; filename=agent-report-"+task.ID[:8]+".md")
	c.Data(http.StatusOK, "text/markdown", []byte(generateMarkdownReport(task)))
}

func (h *Handler) GetAgentTaskBenchmarkHistory(c *gin.Context) {
	task, ok := h.loadAgentTaskForAccess(c)
	if !ok {
		return
	}
	limit := getIntQuery(c, "limit", 20)
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	var runs []models.BenchmarkRun
	query := h.DB.Where("project_id = ?", task.ProjectID)
	if c.Query("scope") == "task" {
		query = query.Where("scan_task_id = ?", task.ID)
	}
	if err := query.Order("created_at DESC").Limit(limit).Find(&runs).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "benchmark_history_failed"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": runs, "total": len(runs)})
}

func (h *Handler) DownloadAgentTaskBenchmarkReport(c *gin.Context) {
	task, ok := h.loadAgentTaskForAccess(c)
	if !ok {
		return
	}
	var run models.BenchmarkRun
	query := h.DB.Where("scan_task_id = ? AND project_id = ?", task.ID, task.ProjectID)
	if runID := strings.TrimSpace(c.Query("run_id")); runID != "" {
		query = query.Where("id = ?", runID)
	}
	if err := query.Order("created_at DESC").First(&run).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "benchmark_not_found"})
		return
	}
	text := benchmarkReportText("Task", task.ID, run)
	format := c.DefaultQuery("format", "markdown")
	if format == "html" {
		c.Header("Content-Disposition", "attachment; filename=benchmark-"+task.ID[:8]+".html")
		c.Data(http.StatusOK, "text/html; charset=utf-8", []byte(markdownToPreHTML("Benchmark Report", text)))
		return
	}
	if format == "pdf" {
		c.Header("Content-Disposition", "attachment; filename=benchmark-"+task.ID[:8]+".pdf")
		c.Data(http.StatusOK, "application/pdf", simplePDFDocument(text))
		return
	}
	c.Header("Content-Disposition", "attachment; filename=benchmark-"+task.ID[:8]+".md")
	c.Data(http.StatusOK, "text/markdown; charset=utf-8", []byte(text))
}

func (h *Handler) DownloadMultiRepoAgentReport(c *gin.Context) {
	var req struct {
		TaskIDs []string `json:"task_ids"`
	}
	_ = c.ShouldBindJSON(&req)
	if len(req.TaskIDs) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "task_ids_required"})
		return
	}
	var tasks []models.ScanTask
	h.DB.Preload("Project").Where("id IN ? AND scan_type = ?", req.TaskIDs, "agent").Find(&tasks)
	var b strings.Builder
	b.WriteString("# Multi Repository Agent Report\n\n")
	for _, task := range tasks {
		if !h.canAccessProject(c, task.Project) {
			continue
		}
		projectName := task.ProjectID
		if task.Project != nil {
			projectName = task.Project.Name
		}
		repositoryPrefixes := map[string]string{}
		var repositories []models.ProjectRepository
		h.DB.Where("project_id = ? AND is_active = ? AND is_primary = ?", task.ProjectID, true, false).Find(&repositories)
		for _, repository := range repositories {
			prefix := reportSourcePrefix(repository.Name)
			repositoryPrefixes[prefix] = firstNonEmpty(repository.Name, repository.RepoURL, prefix)
		}

		var findings []models.Finding
		h.DB.Where("scan_task_id = ?", task.ID).Find(&findings)
		reviewCandidateCount := len(reviewCandidateFindings(findings))
		findings = benchmarkReportableFindings(findings)
		b.WriteString(fmt.Sprintf("## %s\n\n- Task: %s\n- Status: %s\n- Formal findings: %d\n- Review candidates: %d\n- Risk: %.1f\n\n",
			projectName, task.ID, task.Status, len(findings), reviewCandidateCount, task.RiskScore))
		severityCounts := map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
		repositoryCounts := map[string]int{"primary": 0}
		for _, finding := range findings {
			severityCounts[strings.ToLower(firstNonEmpty(finding.Severity, "info"))]++
			repositoryCounts[findingRepositoryName(finding.FilePath, repositoryPrefixes)]++
		}

		b.WriteString("### Severity\n\n")
		for _, severity := range []string{"critical", "high", "medium", "low", "info"} {
			b.WriteString(fmt.Sprintf("- %s: %d\n", severity, severityCounts[severity]))
		}
		b.WriteString("\n### Repository Distribution\n\n")
		repositoryNames := make([]string, 0, len(repositoryCounts))
		for name := range repositoryCounts {
			repositoryNames = append(repositoryNames, name)
		}
		sort.Strings(repositoryNames)
		for _, name := range repositoryNames {
			b.WriteString(fmt.Sprintf("- %s: %d\n", name, repositoryCounts[name]))
		}

		sort.SliceStable(findings, func(i, j int) bool {
			left := severityRank(findings[i].Severity)
			right := severityRank(findings[j].Severity)
			if left == right {
				return findings[i].CreatedAt.Before(findings[j].CreatedAt)
			}
			return left < right
		})
		b.WriteString("\n### Top Findings\n\n")
		limit := len(findings)
		if limit > 10 {
			limit = 10
		}
		if limit == 0 {
			b.WriteString("- No confirmed formal findings recorded. Review candidates are excluded from the formal report.\n\n")
			continue
		}
		for i := 0; i < limit; i++ {
			finding := findings[i]
			b.WriteString(fmt.Sprintf("- [%s] %s `%s:%d`\n",
				firstNonEmpty(finding.Severity, "info"), firstNonEmpty(finding.Title, "Finding"), finding.FilePath, finding.LineNumber))
		}
		b.WriteString("\n")
	}
	format := c.DefaultQuery("format", "markdown")
	if format == "html" {
		c.Data(http.StatusOK, "text/html; charset=utf-8", []byte(markdownToPreHTML("Multi Repository Agent Report", b.String())))
		return
	}
	c.Data(http.StatusOK, "text/markdown; charset=utf-8", []byte(b.String()))
}

func reportSourcePrefix(name string) string {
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

func findingRepositoryName(path string, prefixes map[string]string) string {
	normalized := strings.Trim(strings.ReplaceAll(path, "\\", "/"), "/")
	for prefix, name := range prefixes {
		if normalized == prefix || strings.HasPrefix(normalized, prefix+"/") {
			return name
		}
	}
	return "primary"
}

func severityRank(severity string) int {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "critical":
		return 0
	case "high":
		return 1
	case "medium":
		return 2
	case "low":
		return 3
	default:
		return 4
	}
}

func (h *Handler) loadAgentTask(c *gin.Context) (*models.ScanTask, bool) {
	id := c.Param("task_id")
	if id == "" {
		id = c.Param("id")
	}
	var task models.ScanTask
	if err := h.DB.Preload("Project").First(&task, "id = ? AND scan_type = ?", id, "agent").Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return nil, false
	}
	return &task, true
}

func (h *Handler) loadAgentTaskForAccess(c *gin.Context) (*models.ScanTask, bool) {
	task, ok := h.loadAgentTask(c)
	if !ok {
		return nil, false
	}
	if !h.canAccessProject(c, task.Project) {
		c.JSON(http.StatusForbidden, gin.H{"error": "forbidden"})
		return nil, false
	}
	return task, true
}

// loadAgentTaskForFindingAudit loads the task for a finding audit action
// (status/confidence/review comment), which security_officer may perform.
func (h *Handler) loadAgentTaskForFindingAudit(c *gin.Context) (*models.ScanTask, bool) {
	task, ok := h.loadAgentTask(c)
	if !ok {
		return nil, false
	}
	if !h.canAuditFindingProject(c, task.Project) {
		c.JSON(http.StatusForbidden, gin.H{"error": "project_write_forbidden"})
		return nil, false
	}
	return task, true
}

func (h *Handler) loadAgentTaskForWrite(c *gin.Context) (*models.ScanTask, bool) {
	task, ok := h.loadAgentTask(c)
	if !ok {
		return nil, false
	}
	if !h.canWriteProject(c, task.Project) {
		c.JSON(http.StatusForbidden, gin.H{"error": "project_write_forbidden"})
		return nil, false
	}
	return task, true
}

// DownloadAgentTaskEvidenceExport emits the complete persisted audit lineage.
// It is intentionally JSON (rather than a UI-shaped summary) so repeat-scan
// tooling can distinguish candidate generation, verification and final-gate
// outcomes and compare the scanner coverage fingerprint.
func (h *Handler) DownloadAgentTaskEvidenceExport(c *gin.Context) {
	task, ok := h.loadAgentTaskForAccess(c)
	if !ok {
		return
	}
	var findings []models.Finding
	var events []models.AgentEvent
	var checkpoints []models.AgentCheckpoint
	var benchmarkCases []models.BenchmarkCase
	var benchmarkRuns []models.BenchmarkRun
	h.DB.Where("scan_task_id = ?", task.ID).Order("file_path ASC, line_number ASC, id ASC").Find(&findings)
	h.DB.Where("task_id = ?", task.ID).Order("sequence ASC, created_at ASC").Find(&events)
	h.DB.Where("task_id = ?", task.ID).Order("created_at ASC").Find(&checkpoints)
	h.DB.Where("project_id = ? AND is_active = ?", task.ProjectID, true).Order("cluster_id ASC, id ASC").Find(&benchmarkCases)
	h.DB.Where("scan_task_id = ?", task.ID).Order("created_at ASC").Find(&benchmarkRuns)

	c.Header("Content-Type", "application/json; charset=utf-8")
	c.Header("Content-Disposition", fmt.Sprintf("attachment; filename=aicr-agent-task-%s-evidence.json", task.ID))
	c.Status(http.StatusOK)
	_ = json.NewEncoder(c.Writer).Encode(gin.H{
		"version": "aicr-finding-lineage-v1", "exported_at": time.Now().UTC(),
		"task": task, "findings": findings, "agent_events": events, "agent_checkpoints": checkpoints,
		"benchmark_cases": benchmarkCases, "benchmark_runs": benchmarkRuns,
	})
}

func agentTaskResponse(task *models.ScanTask) gin.H {
	var benchmarkMetrics interface{}
	if strings.TrimSpace(task.BenchmarkMetricsJSON) != "" {
		_ = json.Unmarshal([]byte(task.BenchmarkMetricsJSON), &benchmarkMetrics)
	}
	response := gin.H{
		"id":                   task.ID,
		"project_id":           task.ProjectID,
		"project":              task.Project,
		"user":                 task.User,
		"status":               task.Status,
		"priority":             task.Priority,
		"total_files":          task.TotalFiles,
		"scanned_files":        task.ScannedFiles,
		"findings":             task.Findings,
		"critical":             task.Critical,
		"high":                 task.High,
		"medium":               task.Medium,
		"low":                  task.Low,
		"info":                 task.Info,
		"config":               task.Config,
		"phase":                task.Phase,
		"quality_score":        task.QualityScore,
		"risk_score":           task.RiskScore,
		"quality_metrics_json": task.QualityMetricsJSON,
		"benchmark_metrics":    benchmarkMetrics,
		"created_at":           task.CreatedAt,
		"started_at":           task.StartedAt,
		"completed_at":         task.CompletedAt,
		"error_msg":            task.ErrorMsg,
	}
	// SSE status snapshots do not query usage on every heartbeat. Omitting a
	// nil field keeps the latest polled total visible in the task detail UI.
	if task.LLMUsage != nil {
		response["llm_usage"] = task.LLMUsage
	}
	return response
}

func fallbackAgentEvents(task *models.ScanTask) []gin.H {
	events := []gin.H{
		{"type": "task_created", "event_type": "task_created", "time": task.CreatedAt, "created_at": task.CreatedAt, "message": "AI Agent 任务已创建", "sequence": 1},
	}
	if task.StartedAt != nil {
		events = append(events, gin.H{"type": "task_started", "event_type": "task_started", "time": task.StartedAt, "created_at": task.StartedAt, "message": "AI Agent 扫描已启动", "sequence": 2})
	}
	if task.CompletedAt != nil {
		events = append(events, gin.H{"type": "task_completed", "event_type": "task_completed", "time": task.CompletedAt, "created_at": task.CompletedAt, "message": "AI Agent 扫描已结束，状态：" + agentTaskStatusChinese(task.Status), "sequence": 3})
	}
	return events
}

func agentTaskStatusChinese(status string) string {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "pending":
		return "待处理"
	case "running":
		return "运行中"
	case "paused":
		return "已暂停"
	case "completed":
		return "已完成"
	case "completed_with_warnings":
		return "完成（有警告）"
	case "failed":
		return "失败"
	case "cancelled":
		return "已取消"
	default:
		return firstNonEmpty(strings.TrimSpace(status), "未知")
	}
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}
