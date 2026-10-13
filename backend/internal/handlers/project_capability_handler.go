package handlers

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/aicr/platform/internal/middleware"
	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/reponet"
	"github.com/aicr/platform/internal/services/scan"
	cryptoutil "github.com/aicr/platform/pkg/crypto"
	"github.com/gin-gonic/gin"
)

const (
	projectRuleCategory             = "project_rules"
	projectRulePrefix               = "project.rules."
	projectRuleLanguageScopeVersion = 2
)

type projectRuleSelection struct {
	EnabledRuleIDs       []string  `json:"enabled_rule_ids"`
	LanguageScopeVersion int       `json:"language_scope_version"`
	SavedAt              time.Time `json:"-"`
}

func (h *Handler) GetProjectRules(c *gin.Context) {
	project, ok := h.loadProjectForAccess(c)
	if !ok {
		return
	}

	var rules []models.AuditRule
	query := h.DB.Model(&models.AuditRule{})
	if project.Language != "" && !strings.EqualFold(strings.TrimSpace(project.Language), "multi") {
		query = query.Where("language = ? OR language = 'multi' OR language = ''", project.Language)
	}
	query.Order("is_builtin DESC, category ASC, created_at DESC").Find(&rules)

	selection, hasSelection := h.loadProjectRuleSelection(project.ID)
	enabled := map[string]bool{}
	if hasSelection {
		for _, id := range selection.EnabledRuleIDs {
			enabled[id] = true
		}
		for _, rule := range rules {
			if rule.IsBuiltin && rule.IsActive && !selection.SavedAt.IsZero() && rule.CreatedAt.After(selection.SavedAt) {
				enabled[rule.ID] = true
			}
			if strings.EqualFold(strings.TrimSpace(project.Language), "multi") &&
				selection.LanguageScopeVersion < projectRuleLanguageScopeVersion && rule.IsBuiltin && rule.IsActive &&
				strings.TrimSpace(rule.Language) != "" && !strings.EqualFold(strings.TrimSpace(rule.Language), "multi") {
				enabled[rule.ID] = true
			}
		}
	} else {
		for _, rule := range rules {
			if rule.IsActive {
				enabled[rule.ID] = true
			}
		}
	}

	items := make([]gin.H, 0, len(rules))
	for _, rule := range rules {
		items = append(items, gin.H{
			"id":          rule.ID,
			"name":        rule.Name,
			"description": rule.Description,
			"category":    rule.Category,
			"severity":    rule.Severity,
			"language":    rule.Language,
			"rule_type":   rule.RuleType,
			"is_builtin":  rule.IsBuiltin,
			"is_active":   rule.IsActive,
			"cwe":         rule.CWE,
			"selected":    enabled[rule.ID],
		})
	}

	c.JSON(http.StatusOK, gin.H{
		"items":            items,
		"enabled_rule_ids": selection.EnabledRuleIDs,
	})
}

func (h *Handler) UpdateProjectRules(c *gin.Context) {
	project, ok := h.loadProjectForAccess(c)
	if !ok {
		return
	}

	var req struct {
		EnabledRuleIDs []string `json:"enabled_rule_ids"`
		RuleIDs        []string `json:"rule_ids"`
		Rules          []struct {
			ID       string `json:"id"`
			Selected bool   `json:"selected"`
		} `json:"rules"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request", "message": err.Error()})
		return
	}

	ids := append([]string{}, req.EnabledRuleIDs...)
	ids = append(ids, req.RuleIDs...)
	for _, rule := range req.Rules {
		if rule.Selected {
			ids = append(ids, rule.ID)
		}
	}
	ids = uniqueNonEmptyStrings(ids)

	if len(ids) > 0 {
		var count int64
		query := h.DB.Model(&models.AuditRule{}).Where("id IN ?", ids)
		if project.Language != "" && !strings.EqualFold(strings.TrimSpace(project.Language), "multi") {
			query = query.Where("language = ? OR language = 'multi' OR language = ''", project.Language)
		}
		query.Count(&count)
		if count != int64(len(ids)) {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_rules", "message": "some rules do not exist or do not match project language"})
			return
		}
	}

	raw, _ := json.Marshal(projectRuleSelection{EnabledRuleIDs: ids, LanguageScopeVersion: projectRuleLanguageScopeVersion})
	if err := h.DB.Save(&models.SystemSetting{
		Key:       projectRulePrefix + project.ID,
		Value:     string(raw),
		Category:  projectRuleCategory,
		UpdatedAt: time.Now(),
	}).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "save_error"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "project rules updated", "enabled_rule_ids": ids})
}

func (h *Handler) loadProjectRuleSelection(projectID string) (projectRuleSelection, bool) {
	var setting models.SystemSetting
	if err := h.DB.First(&setting, "key = ?", projectRulePrefix+projectID).Error; err != nil {
		return projectRuleSelection{}, false
	}
	var selection projectRuleSelection
	_ = json.Unmarshal([]byte(setting.Value), &selection)
	selection.EnabledRuleIDs = uniqueNonEmptyStrings(selection.EnabledRuleIDs)
	selection.SavedAt = setting.UpdatedAt
	return selection, true
}

func (h *Handler) ListProjectFiles(c *gin.Context) {
	project, ok := h.loadProjectForAccess(c)
	if !ok {
		return
	}
	root, ok := localProjectSourceRoot(project)
	if !ok {
		c.JSON(http.StatusOK, gin.H{"items": []gin.H{}, "total": 0, "message": "local source is not available for this project"})
		return
	}
	if _, err := os.Stat(root); err != nil {
		c.JSON(http.StatusOK, gin.H{"items": []gin.H{}, "total": 0, "message": "source directory does not exist"})
		return
	}

	limit := getIntQuery(c, "limit", 1000)
	if limit <= 0 || limit > 5000 {
		limit = 1000
	}
	var items []gin.H
	_ = filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil || path == root {
			return nil
		}
		name := entry.Name()
		if entry.IsDir() && shouldSkipProjectFileDir(name) {
			return filepath.SkipDir
		}
		if len(items) >= limit {
			return filepath.SkipDir
		}
		info, statErr := entry.Info()
		if statErr != nil {
			return nil
		}
		rel, relErr := filepath.Rel(root, path)
		if relErr != nil {
			return nil
		}
		items = append(items, gin.H{
			"path":        filepath.ToSlash(rel),
			"name":        name,
			"is_dir":      entry.IsDir(),
			"size":        info.Size(),
			"modified_at": info.ModTime(),
		})
		return nil
	})
	sort.Slice(items, func(i, j int) bool {
		leftDir, _ := items[i]["is_dir"].(bool)
		rightDir, _ := items[j]["is_dir"].(bool)
		if leftDir != rightDir {
			return leftDir
		}
		return fmt.Sprint(items[i]["path"]) < fmt.Sprint(items[j]["path"])
	})
	c.JSON(http.StatusOK, gin.H{"items": items, "total": len(items)})
}

func (h *Handler) GetProjectBranches(c *gin.Context) {
	project, ok := h.loadProjectForAccess(c)
	if !ok {
		return
	}

	branches := []string{}
	warning := ""
	if root, hasRoot := localProjectSourceRoot(project); hasRoot && isLocalGitRepository(root) {
		branches = localGitBranches(root)
	}
	if len(branches) == 0 && strings.TrimSpace(project.RepoURL) != "" && isRemoteRepoType(project.RepoType) {
		currentUserID := middleware.GetUserID(c)
		result := h.remoteGitBranchesForUser(currentUserID, project.RepoType, project.RepoURL)
		branches = result.Branches
		warning = result.Message()
		if len(branches) == 0 && project.OwnerID != "" && project.OwnerID != currentUserID {
			result = h.remoteGitBranchesForUser(project.OwnerID, project.RepoType, project.RepoURL)
			branches = result.Branches
			if result.Message() != "" {
				warning = result.Message()
			}
		}
	}
	if len(branches) == 0 && project.RepoBranch != "" {
		branches = []string{project.RepoBranch}
	}
	resp := gin.H{"items": uniqueNonEmptyStrings(branches)}
	if warning != "" {
		resp["warning"] = warning
	}
	c.JSON(http.StatusOK, resp)
}

func (h *Handler) PreviewProjectBranches(c *gin.Context) {
	var req struct {
		RepoType string `json:"repo_type"`
		RepoURL  string `json:"repo_url"`
		Username string `json:"username"`
		Token    string `json:"token"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request", "message": err.Error()})
		return
	}

	repoType := strings.ToLower(strings.TrimSpace(req.RepoType))
	repoURL := strings.TrimSpace(req.RepoURL)
	if !isRemoteRepoType(repoType) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_repo_type"})
		return
	}
	if repoURL == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "repo_url_required"})
		return
	}

	var result branchLookupResult
	if strings.TrimSpace(req.Token) != "" {
		username := strings.TrimSpace(req.Username)
		if username == "" {
			username = defaultPreviewGitUsername(repoType)
		}
		result = lookupRemoteGitBranches(repoType, repoURL, &previewGitAuth{
			Username: username,
			Token:    strings.TrimSpace(req.Token),
		})
	}
	if len(result.Branches) == 0 {
		result = h.remoteGitBranchesForUser(middleware.GetUserID(c), repoType, repoURL)
	}
	branches := uniqueNonEmptyStrings(result.Branches)
	if len(branches) == 0 {
		message := "未读取到远程分支，请检查仓库地址、网络连通性或 Git 凭证"
		if detail := result.Message(); detail != "" {
			message += ": " + detail
		}
		c.JSON(http.StatusUnprocessableEntity, gin.H{
			"error":   "branch_read_failed",
			"message": message,
			"items":   []string{},
		})
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": branches, "source": result.Source})
}

func (h *Handler) StartProjectScan(c *gin.Context) {
	project, ok := h.loadProjectForAccess(c)
	if !ok {
		return
	}
	var req struct {
		ScanType string `json:"scan_type"`
		Priority int    `json:"priority"`
		Config   string `json:"config"`
	}
	if err := c.ShouldBindJSON(&req); err != nil && err.Error() != "EOF" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request", "message": err.Error()})
		return
	}
	scanType := strings.TrimSpace(req.ScanType)
	if scanType == "" {
		scanType = "agent"
	}
	if !isAllowedScanType(scanType) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_scan_type"})
		return
	}
	configJSON := strings.TrimSpace(req.Config)
	if configJSON == "" {
		configJSON = "{}"
	}
	if !json.Valid([]byte(configJSON)) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_config", "message": "config must be valid JSON"})
		return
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
		ScanType:  scanType,
		Priority:  req.Priority,
		Config:    configJSON,
	}
	if err := h.DB.Create(&task).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "create_error"})
		return
	}
	taskCopy := task
	if err := scan.EnqueueScan(h.DB, &taskCopy, submissionCtx); err != nil {
		if respondScanSubmissionPaused(c, err) {
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "queue_error", "message": err.Error()})
		return
	}
	releaseSubmission()
	h.recordAuditLogWithDetail(middleware.GetUserID(c), "start_scan", "scan", task.ID, c, gin.H{
		"project_id":   task.ProjectID,
		"project_name": project.Name,
		"scan_type":    task.ScanType,
		"priority":     task.Priority,
		"config":       task.Config,
		"source":       "project",
	})
	c.JSON(http.StatusCreated, task)
}

func (h *Handler) ListProjectRepositories(c *gin.Context) {
	project, ok := h.loadProjectForAccess(c)
	if !ok {
		return
	}
	var repos []models.ProjectRepository
	h.DB.Where("project_id = ?", project.ID).Order("is_primary DESC, created_at ASC").Find(&repos)
	c.JSON(http.StatusOK, gin.H{"items": repos})
}

func (h *Handler) CreateProjectRepository(c *gin.Context) {
	project, ok := h.loadProjectForAccess(c)
	if !ok {
		return
	}
	var repo models.ProjectRepository
	if err := c.ShouldBindJSON(&repo); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request", "message": err.Error()})
		return
	}
	repo.ID = ""
	if repo.RepoType == "" {
		repo.RepoType = project.RepoType
	}
	if !validateRepositoryInput(c, repo.RepoType, repo.RepoURL) {
		return
	}
	repo.ProjectID = project.ID
	if repo.Branch == "" {
		repo.Branch = "main"
	}
	repo.IsActive = true
	if err := h.DB.Create(&repo).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "create_error"})
		return
	}
	c.JSON(http.StatusCreated, repo)
}

func (h *Handler) UpdateProjectRepository(c *gin.Context) {
	project, ok := h.loadProjectForAccess(c)
	if !ok {
		return
	}
	var req models.ProjectRepository
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request"})
		return
	}
	if req.RepoType == "" {
		req.RepoType = project.RepoType
	}
	if !validateRepositoryInput(c, req.RepoType, req.RepoURL) {
		return
	}
	updates := map[string]interface{}{
		"name":       req.Name,
		"repo_type":  req.RepoType,
		"repo_url":   req.RepoURL,
		"branch":     req.Branch,
		"is_primary": req.IsPrimary,
		"is_active":  req.IsActive,
	}
	result := h.DB.Model(&models.ProjectRepository{}).
		Where("id = ? AND project_id = ?", c.Param("repository_id"), project.ID).
		Updates(updates)
	if result.RowsAffected == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": "repository updated"})
}

func (h *Handler) DeleteProjectRepository(c *gin.Context) {
	project, ok := h.loadProjectForAccess(c)
	if !ok {
		return
	}
	result := h.DB.Delete(&models.ProjectRepository{}, "id = ? AND project_id = ?", c.Param("repository_id"), project.ID)
	if result.RowsAffected == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": "repository deleted"})
}

func (h *Handler) ListProjectBenchmarks(c *gin.Context) {
	project, ok := h.loadProjectForAccess(c)
	if !ok {
		return
	}
	_, _ = scan.EnsureCuratedProjectBenchmarks(h.DB, project)
	var cases []models.BenchmarkCase
	h.DB.Where("project_id = ?", project.ID).Order("created_at DESC").Find(&cases)
	c.JSON(http.StatusOK, gin.H{"items": cases})
}

func (h *Handler) CreateProjectBenchmark(c *gin.Context) {
	project, ok := h.loadProjectForAccess(c)
	if !ok {
		return
	}
	var item models.BenchmarkCase
	if err := c.ShouldBindJSON(&item); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request"})
		return
	}
	item.ID = ""
	item.ProjectID = project.ID
	item.IsActive = true
	if err := scan.PrepareEvaluationBenchmark(&item); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_benchmark_label", "message": err.Error()})
		return
	}
	if err := h.DB.Create(&item).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "create_error"})
		return
	}
	c.JSON(http.StatusCreated, item)
}

const maxBenchmarkImportBytes = 16 << 20

// ImportProjectBenchmarks bulk-imports an evaluation corpus: OWASP Benchmark
// expectedresults CSV, vulnerable/fixed commit pairs, or audit-report labels.
func (h *Handler) ImportProjectBenchmarks(c *gin.Context) {
	project, ok := h.loadProjectForAccess(c)
	if !ok {
		return
	}
	var req struct {
		Format         string `json:"format" form:"format"`
		Content        string `json:"content" form:"content"`
		SourceRevision string `json:"source_revision" form:"source_revision"`
		PathPrefix     string `json:"path_prefix" form:"path_prefix"`
	}
	var data []byte
	if strings.HasPrefix(c.ContentType(), "multipart/") {
		if err := c.ShouldBind(&req); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request"})
			return
		}
		file, err := c.FormFile("file")
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "file_required"})
			return
		}
		if file.Size > maxBenchmarkImportBytes {
			c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error": "file_too_large"})
			return
		}
		reader, err := file.Open()
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "file_unreadable"})
			return
		}
		defer reader.Close()
		data, err = io.ReadAll(io.LimitReader(reader, maxBenchmarkImportBytes+1))
		if err != nil || len(data) > maxBenchmarkImportBytes {
			c.JSON(http.StatusBadRequest, gin.H{"error": "file_unreadable"})
			return
		}
	} else {
		c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxBenchmarkImportBytes)
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request"})
			return
		}
		data = []byte(req.Content)
	}
	result, err := scan.ParseBenchmarkImport(req.Format, data, scan.BenchmarkImportOptions{
		ProjectID: project.ID, SourceRevision: strings.TrimSpace(req.SourceRevision), PathPrefix: strings.TrimSpace(req.PathPrefix),
	})
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_benchmark_import", "message": err.Error()})
		return
	}
	var existing []models.BenchmarkCase
	if err := h.DB.Where("project_id = ? AND is_active = ?", project.ID, true).Find(&existing).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "query_error"})
		return
	}
	fresh, skipped := scan.FilterNewBenchmarkCases(existing, result.Cases)
	if len(fresh) > 0 {
		if err := h.DB.CreateInBatches(&fresh, 200).Error; err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "create_error"})
			return
		}
	}
	warnings := result.Warnings
	if len(warnings) > 50 {
		warnings = append(warnings[:50], fmt.Sprintf("另有 %d 条警告未展示", len(result.Warnings)-50))
	}
	c.JSON(http.StatusCreated, gin.H{"format": result.Format, "parsed": result.Parsed, "created": len(fresh), "skipped_duplicates": skipped, "warnings": warnings})
}

func (h *Handler) CreateProjectBenchmarkFromFinding(c *gin.Context) {
	project, ok := h.loadProjectForAccess(c)
	if !ok {
		return
	}
	var req struct {
		FindingID   string `json:"finding_id" binding:"required"`
		Title       string `json:"title"`
		Expectation string `json:"expectation" binding:"required,oneof=report not_report review"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request", "message": err.Error()})
		return
	}
	var finding models.Finding
	if err := h.DB.First(&finding, "id = ? AND project_id = ?", req.FindingID, project.ID).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "finding_not_found"})
		return
	}
	title := strings.TrimSpace(req.Title)
	if title == "" {
		title = finding.Title
	}
	var task models.ScanTask
	if err := h.DB.First(&task, "id = ? AND project_id = ?", finding.ScanTaskID, project.ID).Error; err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "source_scan_not_found"})
		return
	}
	item, err := scan.EvaluationBenchmarkFromFinding(finding, &task, req.Expectation, title)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_benchmark_source", "message": err.Error()})
		return
	}
	if err := h.DB.Create(&item).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "create_error"})
		return
	}
	c.JSON(http.StatusCreated, item)
}

func (h *Handler) DeleteProjectBenchmark(c *gin.Context) {
	project, ok := h.loadProjectForAccess(c)
	if !ok {
		return
	}
	result := h.DB.Delete(&models.BenchmarkCase{}, "id = ? AND project_id = ?", c.Param("case_id"), project.ID)
	if result.RowsAffected == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": "benchmark deleted"})
}

func (h *Handler) EvaluateProjectBenchmark(c *gin.Context) {
	project, ok := h.loadProjectForAccess(c)
	if !ok {
		return
	}
	task, ok := h.loadBenchmarkScanTask(c, project.ID)
	if !ok {
		return
	}
	run, metrics, err := scan.RunBenchmarkRegression(h.DB, task)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "create_error"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"run": run, "metrics": metrics})
}

func (h *Handler) ListProjectBenchmarkHistory(c *gin.Context) {
	project, ok := h.loadProjectForAccess(c)
	if !ok {
		return
	}
	limit := getIntQuery(c, "limit", 20)
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	var runs []models.BenchmarkRun
	h.DB.Where("project_id = ?", project.ID).Order("created_at DESC").Limit(limit).Find(&runs)
	c.JSON(http.StatusOK, gin.H{"items": runs, "total": len(runs)})
}

func (h *Handler) CompareProjectBenchmarks(c *gin.Context) {
	project, ok := h.loadProjectForAccess(c)
	if !ok {
		return
	}
	var current, baseline models.BenchmarkRun
	if c.Query("current") == "" || c.Query("baseline") == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "benchmark_ids_required"})
		return
	}
	if err := h.DB.Where("project_id = ? AND id = ?", project.ID, c.Query("current")).First(&current).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "benchmark_not_found"})
		return
	}
	if err := h.DB.Where("project_id = ? AND id = ?", project.ID, c.Query("baseline")).First(&baseline).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "benchmark_not_found"})
		return
	}
	c.JSON(http.StatusOK, scan.CompareBenchmarkRuns(current, baseline))
}

func (h *Handler) DownloadProjectBenchmarkReport(c *gin.Context) {
	project, ok := h.loadProjectForAccess(c)
	if !ok {
		return
	}
	var run models.BenchmarkRun
	query := h.DB.Where("project_id = ?", project.ID)
	if scanID := strings.TrimSpace(c.Query("scan_id")); scanID != "" {
		query = query.Where("scan_task_id = ?", scanID)
	}
	if runID := strings.TrimSpace(c.Query("run_id")); runID != "" {
		query = query.Where("id = ?", runID)
	}
	if err := query.Order("created_at DESC").First(&run).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "benchmark_not_found"})
		return
	}
	text := benchmarkReportText("Project", project.Name, run)
	format := c.DefaultQuery("format", "markdown")
	if format == "html" {
		c.Header("Content-Disposition", fmt.Sprintf("attachment; filename=benchmark-%s.html", project.ID[:8]))
		c.Data(http.StatusOK, "text/html; charset=utf-8", []byte(markdownToPreHTML("Benchmark Report", text)))
		return
	}
	if format == "pdf" {
		c.Header("Content-Disposition", fmt.Sprintf("attachment; filename=benchmark-%s.pdf", project.ID[:8]))
		c.Data(http.StatusOK, "application/pdf", simplePDFDocument(text))
		return
	}
	c.Header("Content-Disposition", fmt.Sprintf("attachment; filename=benchmark-%s.md", project.ID[:8]))
	c.Data(http.StatusOK, "text/markdown; charset=utf-8", []byte(text))
}

type benchmarkReportMetrics struct {
	MetricVersion     string `json:"metric_version"`
	RecallAvailable   *bool  `json:"recall_available"`
	UnlabeledFindings int    `json:"unlabeled_findings"`
	InapplicableCases int    `json:"inapplicable_cases"`
	Cases             []struct {
		Title            string `json:"title"`
		FilePath         string `json:"file_path"`
		LineNumber       int    `json:"line_number"`
		Severity         string `json:"severity"`
		Expectation      string `json:"expectation"`
		Outcome          string `json:"outcome"`
		ReportMatched    bool   `json:"report_matched"`
		MatchedFindingID string `json:"matched_finding_id"`
	} `json:"cases"`
}

func benchmarkReportText(scopeLabel, scopeValue string, run models.BenchmarkRun) string {
	var metrics benchmarkReportMetrics
	_ = json.Unmarshal([]byte(run.MetricsJSON), &metrics)
	var b strings.Builder
	b.WriteString("# Benchmark Report\n\n")
	b.WriteString(fmt.Sprintf("- %s: %s\n", scopeLabel, scopeValue))
	if run.ID != "" {
		b.WriteString(fmt.Sprintf("- Evaluation run: %s\n", run.ID))
	}
	if run.ScanTaskID != "" {
		b.WriteString(fmt.Sprintf("- Scan: %s\n", run.ScanTaskID))
	}
	b.WriteString(fmt.Sprintf("- Total cases: %d\n- Matched: %d\n- Missed: %d\n", run.TotalCases, run.MatchedCases, run.MissedCases))
	if metrics.RecallAvailable != nil && !*metrics.RecallAvailable {
		b.WriteString("- Recall: N/A (no applicable positive cases)\n")
	} else {
		b.WriteString(fmt.Sprintf("- Candidate recall: %.2f\n- Report recall: %.2f\n", run.CandidateRecall, run.ReportRecall))
	}
	if metrics.MetricVersion == "benchmark-v2" || metrics.MetricVersion == "benchmark-v3-quality" {
		b.WriteString(fmt.Sprintf("- Known-negative false positives: %d\n- Unlabeled findings (not false positives): %d\n- Source-inapplicable cases: %d\n", run.FalsePositives, metrics.UnlabeledFindings, metrics.InapplicableCases))
	} else {
		b.WriteString(fmt.Sprintf("- False positives (legacy metric): %d\n", run.FalsePositives))
	}
	b.WriteString(scan.BenchmarkQualityReport(run.MetricsJSON))

	if strings.TrimSpace(run.MetricsJSON) == "" || json.Unmarshal([]byte(run.MetricsJSON), &metrics) != nil || len(metrics.Cases) == 0 {
		return b.String()
	}

	b.WriteString("\n## Case Details\n\n")
	for _, item := range metrics.Cases {
		status := firstNonEmpty(item.Outcome, "missed")
		if status == "missed" && item.ReportMatched {
			status = "matched"
		}
		location := strings.TrimSpace(item.FilePath)
		if item.LineNumber > 0 {
			location = fmt.Sprintf("%s:%d", location, item.LineNumber)
		}
		b.WriteString(fmt.Sprintf("- [%s] %s", status, firstNonEmpty(item.Title, "Benchmark case")))
		if location != "" {
			b.WriteString(fmt.Sprintf(" `%s`", location))
		}
		if item.Severity != "" {
			b.WriteString(fmt.Sprintf(" severity=%s", item.Severity))
		}
		if item.Expectation != "" {
			b.WriteString(fmt.Sprintf(" expectation=%s", item.Expectation))
		}
		if item.MatchedFindingID != "" {
			b.WriteString(fmt.Sprintf(" finding=%s", item.MatchedFindingID))
		}
		b.WriteString("\n")
	}
	return b.String()
}

func (h *Handler) loadBenchmarkScanTask(c *gin.Context, projectID string) (*models.ScanTask, bool) {
	scanID := strings.TrimSpace(c.Query("scan_id"))
	var task models.ScanTask
	query := h.DB.Where("project_id = ?", projectID)
	if scanID != "" {
		query = query.Where("id = ?", scanID)
	} else {
		query = query.Where("status IN ?", []string{"completed", "completed_with_warnings"}).Order("created_at DESC")
	}
	if err := query.First(&task).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "scan_not_found"})
		return nil, false
	}
	return &task, true
}

func benchmarkReportableFindings(findings []models.Finding) []models.Finding {
	result := make([]models.Finding, 0, len(findings))
	for _, finding := range findings {
		if findingIsFormalReportFinding(finding) {
			result = append(result, finding)
		}
	}
	return result
}

// Component risks (unreachable / dev-only dependencies) are not vulnerabilities
// and stay out of the formal report body.
func findingIsFormalReportFinding(finding models.Finding) bool {
	return scan.FindingIsFormal(finding) && scan.FindingConfidenceTier(finding) != scan.ConfidenceTierInformational
}

func reviewCandidateFindings(findings []models.Finding) []models.Finding {
	result := make([]models.Finding, 0, len(findings))
	for _, finding := range findings {
		if scan.FindingIsReviewCandidate(finding) {
			result = append(result, finding)
		}
	}
	return result
}

func benchmarkCaseExpectation(item models.BenchmarkCase) string {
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

func benchmarkCaseMatched(item models.BenchmarkCase, findings []models.Finding) *models.Finding {
	for i := range findings {
		finding := &findings[i]
		if item.FilePath != "" && !strings.EqualFold(filepath.ToSlash(item.FilePath), filepath.ToSlash(finding.FilePath)) {
			continue
		}
		if item.LineNumber > 0 && finding.LineNumber > 0 {
			delta := finding.LineNumber - item.LineNumber
			if delta < 0 {
				delta = -delta
			}
			if delta > 3 {
				continue
			}
		}
		if item.Severity != "" && !strings.EqualFold(item.Severity, finding.Severity) {
			continue
		}
		if item.Title != "" {
			left := strings.ToLower(item.Title + " " + item.Category)
			right := strings.ToLower(finding.Title + " " + finding.Category + " " + finding.Description)
			matchedText := false
			if title := strings.TrimSpace(item.Title); title != "" && strings.Contains(right, strings.ToLower(title)) {
				matchedText = true
			}
			if category := strings.TrimSpace(item.Category); category != "" && strings.Contains(right, strings.ToLower(category)) {
				matchedText = true
			}
			if category := strings.TrimSpace(finding.Category); category != "" && strings.Contains(left, strings.ToLower(category)) {
				matchedText = true
			}
			if !matchedText {
				continue
			}
		}
		return finding
	}
	return nil
}

func (h *Handler) GetProjectZip(c *gin.Context) {
	project, ok := h.loadProjectForAccess(c)
	if !ok {
		return
	}
	root, hasRoot := localProjectSourceRoot(project)
	if !hasRoot {
		c.JSON(http.StatusOK, gin.H{"exists": false})
		return
	}
	info, err := os.Stat(root)
	if err != nil {
		c.JSON(http.StatusOK, gin.H{"exists": false})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"exists":      true,
		"path":        root,
		"is_dir":      info.IsDir(),
		"modified_at": info.ModTime(),
	})
}

func (h *Handler) DeleteProjectZip(c *gin.Context) {
	project, ok := h.loadProjectForAccess(c)
	if !ok {
		return
	}
	if project.RepoType != "upload" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_repo_type"})
		return
	}
	root := getProjectUploadDir(project.ID)
	if err := validateUploadPath("./uploads", root); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_path"})
		return
	}
	if err := os.RemoveAll(root); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "delete_error"})
		return
	}
	h.DB.Model(project).Update("repo_url", "")
	c.JSON(http.StatusOK, gin.H{"message": "uploaded source deleted"})
}

func (h *Handler) loadProjectForAccess(c *gin.Context) (*models.Project, bool) {
	var project models.Project
	if err := h.DB.First(&project, "id = ?", c.Param("id")).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "project_not_found"})
		return nil, false
	}
	if !h.canAccessProject(c, &project) {
		c.JSON(http.StatusForbidden, gin.H{"error": "forbidden"})
		return nil, false
	}
	return &project, true
}

func localProjectSourceRoot(project *models.Project) (string, bool) {
	if project == nil {
		return "", false
	}
	if project.RepoType == "upload" {
		if strings.TrimSpace(project.RepoURL) != "" {
			return project.RepoURL, true
		}
		return getProjectUploadDir(project.ID), true
	}
	if project.RepoType == "local" && strings.TrimSpace(project.RepoURL) != "" {
		return project.RepoURL, true
	}
	return "", false
}

func shouldSkipProjectFileDir(name string) bool {
	switch strings.ToLower(name) {
	case ".git", "node_modules", "vendor", ".venv", "venv", "__pycache__", "dist", "build", ".idea":
		return true
	default:
		return false
	}
}

func isLocalGitRepository(root string) bool {
	info, err := os.Stat(filepath.Join(root, ".git"))
	return err == nil && info.IsDir()
}

func localGitBranches(root string) []string {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "git", "branch", "--format=%(refname:short)")
	cmd.Dir = root
	out, err := cmd.Output()
	if err != nil {
		return nil
	}
	return splitLines(string(out))
}

type branchLookupResult struct {
	Branches []string
	Source   string
	Err      error
}

func (r branchLookupResult) Message() string {
	if r.Err == nil {
		return ""
	}
	return r.Err.Error()
}

func remoteGitBranches(repoURL string) ([]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "git", "ls-remote", "--heads", repoURL)
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	out, err := reponet.Output(ctx, cmd, repoURL)
	if err != nil {
		return nil, err
	}
	return parseRemoteGitBranches(string(out)), nil
}

func parseRemoteGitBranches(output string) []string {
	var branches []string
	for _, line := range splitLines(output) {
		parts := strings.Fields(line)
		if len(parts) < 2 {
			continue
		}
		branches = append(branches, strings.TrimPrefix(parts[1], "refs/heads/"))
	}
	return branches
}

type previewGitAuth struct {
	Username string
	Token    string
}

func lookupRemoteGitBranches(repoType, repoURL string, auth *previewGitAuth) branchLookupResult {
	if err := reponet.Validate(context.Background(), repoURL); err != nil {
		return branchLookupResult{Err: err}
	}
	var branches []string
	var gitErr error
	if auth == nil {
		branches, gitErr = remoteGitBranches(repoURL)
	} else {
		branches, gitErr = remoteGitBranchesWithAuth(repoURL, *auth)
	}
	if len(branches) > 0 {
		return branchLookupResult{Branches: branches, Source: "git"}
	}

	apiBranches, apiErr := hostedRepoBranches(repoType, repoURL, auth)
	if len(apiBranches) > 0 {
		return branchLookupResult{Branches: apiBranches, Source: "api"}
	}
	if apiErr != nil {
		return branchLookupResult{Err: apiErr}
	}
	return branchLookupResult{Err: gitErr}
}

func (h *Handler) remoteGitBranchesForUser(userID, repoType, repoURL string) branchLookupResult {
	result := lookupRemoteGitBranches(repoType, repoURL, nil)
	if len(result.Branches) > 0 {
		return result
	}
	auth, err := h.loadPreviewGitAuth(userID, repoType, repoURL)
	if err != nil || auth == nil {
		return result
	}
	authResult := lookupRemoteGitBranches(repoType, repoURL, auth)
	if len(authResult.Branches) > 0 || authResult.Err != nil {
		return authResult
	}
	return result
}

func (h *Handler) loadPreviewGitAuth(userID, repoType, repoURL string) (*previewGitAuth, error) {
	if userID == "" || !isRemoteRepoType(repoType) {
		return nil, nil
	}

	var cred models.GitCredential
	err := h.DB.Where("user_id = ? AND platform = ?", userID, repoType).
		Order("created_at DESC").
		First(&cred).Error
	if err != nil {
		return nil, nil
	}
	if !previewGitCredentialMatchesRepo(cred, repoURL) {
		return nil, nil
	}

	token, err := cryptoutil.AESDecryptString(gitCredentialEncryptionKey(), cred.TokenEncrypted)
	if err != nil {
		return nil, err
	}
	token = strings.TrimSpace(token)
	if token == "" {
		return nil, nil
	}

	username := strings.TrimSpace(cred.Username)
	if username == "" {
		username = defaultPreviewGitUsername(repoType)
	}
	return &previewGitAuth{Username: username, Token: token}, nil
}

func remoteGitBranchesWithAuth(repoURL string, auth previewGitAuth) ([]string, error) {
	tmpDir, err := os.MkdirTemp("", "aicr-branches-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "git", "ls-remote", "--heads", repoURL)
	if err := configurePreviewGitAskPass(cmd, tmpDir, auth); err != nil {
		return nil, err
	}
	out, err := reponet.Output(ctx, cmd, repoURL)
	if err != nil {
		return nil, err
	}
	return parseRemoteGitBranches(string(out)), nil
}

func hostedRepoBranches(repoType, repoURL string, auth *previewGitAuth) ([]string, error) {
	endpoint, err := hostedRepoBranchesEndpoint(repoType, repoURL)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "AICR-branch-preview")
	if auth != nil && strings.TrimSpace(auth.Token) != "" {
		switch strings.ToLower(strings.TrimSpace(repoType)) {
		case "gitlab":
			req.Header.Set("PRIVATE-TOKEN", strings.TrimSpace(auth.Token))
		default:
			req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(auth.Token))
		}
	}
	client, closeClient, err := reponet.HTTPClient(ctx, endpoint)
	if err != nil {
		return nil, err
	}
	defer closeClient()
	resp, err := client.Do(req)
	if err != nil {
		return nil, reponet.GitError()
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024*1024))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("branch API returned HTTP %d", resp.StatusCode)
	}
	var rows []map[string]interface{}
	if err := json.Unmarshal(body, &rows); err != nil {
		return nil, fmt.Errorf("branch API response is invalid JSON: %w", err)
	}
	branches := make([]string, 0, len(rows))
	for _, row := range rows {
		if name, ok := row["name"].(string); ok && strings.TrimSpace(name) != "" {
			branches = append(branches, strings.TrimSpace(name))
		}
	}
	return branches, nil
}

func hostedRepoBranchesEndpoint(repoType, repoURL string) (string, error) {
	host, path := previewGitRepoHostPath(repoURL)
	if host == "" || path == "" {
		return "", fmt.Errorf("unsupported repository URL")
	}
	path = strings.TrimSuffix(strings.Trim(path, "/"), ".git")
	origin := "https://" + host
	if parsed, err := url.Parse(repoURL); err == nil && (parsed.Scheme == "http" || parsed.Scheme == "https") {
		origin = parsed.Scheme + "://" + parsed.Host
	}
	switch strings.ToLower(strings.TrimSpace(repoType)) {
	case "github":
		if strings.EqualFold(host, "github.com") {
			return "https://api.github.com/repos/" + path + "/branches?per_page=100", nil
		}
		return origin + "/api/v3/repos/" + path + "/branches?per_page=100", nil
	case "gitlab":
		return origin + "/api/v4/projects/" + url.PathEscape(path) + "/repository/branches?per_page=100", nil
	case "gitea":
		return origin + "/api/v1/repos/" + path + "/branches?limit=100", nil
	default:
		return "", fmt.Errorf("unsupported repo type")
	}
}

func previewGitRepoHostPath(rawURL string) (string, string) {
	rawURL = strings.TrimSpace(rawURL)
	if parsed, err := url.Parse(rawURL); err == nil && parsed.Hostname() != "" {
		return strings.ToLower(parsed.Hostname()), strings.Trim(parsed.Path, "/")
	}
	if at := strings.Index(rawURL, "@"); at >= 0 {
		hostPart := rawURL[at+1:]
		if colon := strings.Index(hostPart, ":"); colon >= 0 {
			host := hostPart[:colon]
			path := hostPart[colon+1:]
			return strings.ToLower(strings.TrimSpace(host)), strings.Trim(path, "/")
		}
	}
	return "", ""
}

func trimBranchLookupError(output string, err error) string {
	output = strings.TrimSpace(redactPreviewGitSecret(output))
	if output == "" && err != nil {
		output = err.Error()
	}
	if output == "" {
		return "unknown error"
	}
	runes := []rune(strings.ToValidUTF8(output, "\uFFFD"))
	if len(runes) > 400 {
		return string(runes[:400]) + "..."
	}
	return string(runes)
}

func redactPreviewGitSecret(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return value
	}
	if parsed, err := url.Parse(value); err == nil && parsed.User != nil {
		parsed.User = url.User("***")
		return parsed.String()
	}
	return value
}

func configurePreviewGitAskPass(cmd *exec.Cmd, tmpDir string, auth previewGitAuth) error {
	askPassPath := filepath.Join(tmpDir, "git-askpass")
	script := "#!/bin/sh\ncase \"$1\" in\n*Username*) printf '%s\\n' \"$AICR_GIT_USERNAME\" ;;\n*) printf '%s\\n' \"$AICR_GIT_TOKEN\" ;;\nesac\n"
	mode := os.FileMode(0700)
	if runtime.GOOS == "windows" {
		askPassPath += ".cmd"
		script = "@echo off\r\necho %1 | findstr /I \"Username\" >nul\r\nif not errorlevel 1 (\r\n  powershell -NoProfile -Command \"[Console]::Out.WriteLine($env:AICR_GIT_USERNAME)\"\r\n) else (\r\n  powershell -NoProfile -Command \"[Console]::Out.WriteLine($env:AICR_GIT_TOKEN)\"\r\n)\r\n"
		mode = 0600
	}

	if err := os.WriteFile(askPassPath, []byte(script), mode); err != nil {
		return err
	}
	cmd.Env = append(os.Environ(),
		"GIT_ASKPASS="+askPassPath,
		"GIT_TERMINAL_PROMPT=0",
		"AICR_GIT_USERNAME="+auth.Username,
		"AICR_GIT_TOKEN="+auth.Token,
	)
	return nil
}

func isRemoteRepoType(repoType string) bool {
	switch strings.ToLower(strings.TrimSpace(repoType)) {
	case "github", "gitlab", "gitea":
		return true
	default:
		return false
	}
}

func previewGitCredentialMatchesRepo(cred models.GitCredential, repoURL string) bool {
	baseURL := strings.TrimSpace(cred.BaseURL)
	if baseURL == "" {
		return true
	}

	baseHost := previewGitURLHost(baseURL)
	repoHost := previewGitURLHost(repoURL)
	return baseHost != "" && repoHost != "" && strings.EqualFold(baseHost, repoHost)
}

func previewGitURLHost(rawURL string) string {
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

func defaultPreviewGitUsername(platform string) string {
	switch strings.ToLower(strings.TrimSpace(platform)) {
	case "github":
		return "x-access-token"
	case "gitlab":
		return "oauth2"
	default:
		return "git"
	}
}

func splitLines(value string) []string {
	var out []string
	for _, line := range strings.Split(value, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			out = append(out, line)
		}
	}
	return out
}

func uniqueNonEmptyStrings(values []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		out = append(out, value)
	}
	return out
}
