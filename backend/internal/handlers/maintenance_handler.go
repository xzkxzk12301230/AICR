package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/sbom"
	"github.com/aicr/platform/internal/services/scan"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

const cleanupConfigKey = "cleanup.config"

const analysisClearDrainTimeout = 45 * time.Second
const databaseClearTransactionTimeout = 30 * time.Second

var acquireAnalysisClearBarrier = scan.AcquireAnalysisClearBarrier

var (
	cleanupSchedulerOnce sync.Once
	cleanupStopChan      chan struct{}
)

type cleanupConfig struct {
	Enabled               bool `json:"enabled"`
	RetainCompletedDays   int  `json:"retain_completed_days"`
	RetainFailedDays      int  `json:"retain_failed_days"`
	DeleteSourceAfterScan bool `json:"delete_source_after_scan"`
}

type databaseImportPayload struct {
	Departments            []models.Department             `json:"departments"`
	Users                  []databaseBackupUser            `json:"users"`
	APITokens              []databaseBackupAPIToken        `json:"api_tokens"`
	Projects               []models.Project                `json:"projects"`
	ProjectMembers         []models.ProjectMember          `json:"project_members"`
	ProjectRepositories    []models.ProjectRepository      `json:"project_repositories"`
	SSHCredentials         []databaseBackupSSHCredential   `json:"ssh_credentials"`
	GitCredentials         []databaseBackupGitCredential   `json:"git_credentials"`
	LLMConfigs             []databaseBackupLLMConfig       `json:"llm_configs"`
	AuditRuleSets          []models.AuditRuleSet           `json:"audit_rule_sets"`
	AuditRuleSetVersions   []models.AuditRuleSetVersion    `json:"audit_rule_set_versions"`
	AuditRules             []models.AuditRule              `json:"audit_rules"`
	PromptTemplates        []models.PromptTemplate         `json:"prompt_templates"`
	SystemSettings         []models.SystemSetting          `json:"system_settings"`
	SBOMSnapshots          []models.SBOMSnapshot           `json:"sbom_snapshots"`
	SBOMComponents         []models.SBOMComponent          `json:"sbom_components"`
	ScanTasks              []models.ScanTask               `json:"scan_tasks"`
	BenchmarkCases         []models.BenchmarkCase          `json:"benchmark_cases"`
	BenchmarkRuns          []models.BenchmarkRun           `json:"benchmark_runs"`
	Findings               []models.Finding                `json:"findings"`
	FindingChainNodes      []models.FindingChainNode       `json:"finding_chain_nodes"`
	FindingChainEdges      []models.FindingChainEdge       `json:"finding_chain_edges"`
	FindingReviewKnowledge []models.FindingReviewKnowledge `json:"finding_review_knowledge"`
	FindingSuppressions    []models.FindingSuppressionRule `json:"finding_suppressions"`
	AgentEvents            []models.AgentEvent             `json:"agent_events"`
	AgentCheckpoints       []models.AgentCheckpoint        `json:"agent_checkpoints"`
	InstantAnalyses        []models.InstantAnalysis        `json:"instant_analyses"`
	ScanSchedules          []models.ScanSchedule           `json:"scan_schedules"`
	RepositoryWebhooks     []models.RepositoryWebhook      `json:"repository_webhooks"`
	FixProposals           []models.FixProposal            `json:"fix_proposals"`
	AuditLogs              []models.AuditLog               `json:"audit_logs"`
	OAuthLoginStates       []databaseBackupOAuthLoginState `json:"oauth_login_states"`
}

func saveImportedRows[T any](db *gorm.DB, table string, items []T) (int, error) {
	count := 0
	for _, item := range items {
		if err := db.Save(&item).Error; err != nil {
			return count, fmt.Errorf("import %s: %w", table, err)
		}
		count++
	}
	return count, nil
}

func saveImportedTable[T any](db *gorm.DB, imported gin.H, table string, items []T) error {
	count, err := saveImportedRows(db, table, items)
	if err != nil {
		return err
	}
	imported[table] = count
	return nil
}

func (h *Handler) DatabaseExport(c *gin.Context) {
	var payload databaseImportPayload
	h.DB.Find(&payload.Departments)
	var users []models.User
	h.DB.Find(&users)
	payload.Users = backupUsers(users)
	var apiTokens []models.APIToken
	h.DB.Find(&apiTokens)
	payload.APITokens = backupAPITokens(apiTokens)
	h.DB.Find(&payload.Projects)
	h.DB.Find(&payload.ProjectMembers)
	h.DB.Find(&payload.ProjectRepositories)
	var sshCredentials []models.SSHCred
	h.DB.Find(&sshCredentials)
	payload.SSHCredentials = backupSSHCredentials(sshCredentials)
	var gitCredentials []models.GitCredential
	h.DB.Find(&gitCredentials)
	payload.GitCredentials = backupGitCredentials(gitCredentials)
	var llmConfigs []models.LLMConfig
	h.DB.Find(&llmConfigs)
	payload.LLMConfigs = backupLLMConfigs(llmConfigs)
	h.DB.Find(&payload.AuditRuleSets)
	h.DB.Find(&payload.AuditRuleSetVersions)
	h.DB.Find(&payload.AuditRules)
	h.DB.Find(&payload.PromptTemplates)
	h.DB.Find(&payload.SystemSettings)
	h.DB.Find(&payload.ScanTasks)
	visibleSnapshots := h.DB.Model(&models.SBOMSnapshot{}).Where("scan_id IN (?)", h.DB.Model(&models.ScanTask{}).Select("id"))
	visibleSnapshots.Session(&gorm.Session{}).Find(&payload.SBOMSnapshots)
	h.DB.Where("snapshot_id IN (?)", visibleSnapshots.Select("id")).Find(&payload.SBOMComponents)
	h.DB.Find(&payload.BenchmarkCases)
	h.DB.Find(&payload.BenchmarkRuns)
	h.DB.Find(&payload.Findings)
	h.DB.Find(&payload.FindingChainNodes)
	h.DB.Find(&payload.FindingChainEdges)
	h.DB.Find(&payload.FindingReviewKnowledge)
	h.DB.Find(&payload.FindingSuppressions)
	h.DB.Find(&payload.AgentEvents)
	h.DB.Find(&payload.AgentCheckpoints)
	h.DB.Find(&payload.InstantAnalyses)
	h.DB.Find(&payload.ScanSchedules)
	h.DB.Find(&payload.RepositoryWebhooks)
	h.DB.Find(&payload.FixProposals)
	h.DB.Find(&payload.AuditLogs)
	var oauthStates []models.OAuthLoginState
	h.DB.Find(&oauthStates)
	payload.OAuthLoginStates = backupOAuthLoginStates(oauthStates)

	c.Header("Content-Disposition", "attachment; filename=aicr-database-export.json")
	c.JSON(http.StatusOK, gin.H{
		"version": "renew-export-v2", "exported_at": time.Now(),
		"credential_encryption_note": "Encrypted credentials can be restored only when the target instance uses the same application encryption key.",
		"data":                       payload,
	})
}

func (h *Handler) DatabaseImport(c *gin.Context) {
	var raw []byte
	if strings.Contains(c.ContentType(), "multipart/form-data") {
		file, err := c.FormFile("file")
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "file_required"})
			return
		}
		in, err := file.Open()
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "file_open_error"})
			return
		}
		defer in.Close()
		raw, err = io.ReadAll(in)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_json"})
			return
		}
	} else {
		var err error
		raw, err = io.ReadAll(c.Request.Body)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request", "message": err.Error()})
			return
		}
	}

	var envelope struct {
		Data databaseImportPayload `json:"data"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_json"})
		return
	}
	payload := envelope.Data
	// v1 exports stored the data at the document root; keep them importable.
	if len(payload.Projects) == 0 && len(payload.Users) == 0 && len(payload.ScanTasks) == 0 && len(payload.AuditRules) == 0 {
		if err := json.Unmarshal(raw, &payload); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_json"})
			return
		}
	}

	// Imports can restore scan tasks, findings and checkpoints. Serialize this
	// writer with analysis maintenance so a concurrent import cannot repopulate
	// rows while the clear transaction is deleting their parents.
	releaseImport, admissionErr := scan.BeginScanAdmission()
	if admissionErr != nil {
		c.JSON(http.StatusConflict, gin.H{"error": "analysis_maintenance_in_progress", "message": "分析数据正在清理，请等待完成后再导入数据。"})
		return
	}
	defer releaseImport()
	imported := gin.H{}
	if err := h.DB.Transaction(func(tx *gorm.DB) error {
		steps := []func() error{
			func() error { return saveImportedTable(tx, imported, "departments", payload.Departments) },
			func() error { return saveImportedTable(tx, imported, "users", restoreBackupUsers(payload.Users)) },
			func() error {
				return saveImportedTable(tx, imported, "api_tokens", restoreBackupAPITokens(payload.APITokens))
			},
			func() error { return saveImportedTable(tx, imported, "projects", payload.Projects) },
			func() error { return saveImportedTable(tx, imported, "project_members", payload.ProjectMembers) },
			func() error {
				return saveImportedTable(tx, imported, "project_repositories", payload.ProjectRepositories)
			},
			func() error {
				return saveImportedTable(tx, imported, "ssh_credentials", restoreBackupSSHCredentials(payload.SSHCredentials))
			},
			func() error {
				return saveImportedTable(tx, imported, "git_credentials", restoreBackupGitCredentials(payload.GitCredentials))
			},
			func() error {
				return saveImportedTable(tx, imported, "llm_configs", restoreBackupLLMConfigs(payload.LLMConfigs))
			},
			func() error { return saveImportedTable(tx, imported, "audit_rule_sets", payload.AuditRuleSets) },
			func() error {
				return saveImportedTable(tx, imported, "audit_rule_set_versions", payload.AuditRuleSetVersions)
			},
			func() error { return saveImportedTable(tx, imported, "audit_rules", payload.AuditRules) },
			func() error { return saveImportedTable(tx, imported, "prompt_templates", payload.PromptTemplates) },
			func() error { return saveImportedTable(tx, imported, "system_settings", payload.SystemSettings) },
			func() error { return saveImportedTable(tx, imported, "scan_tasks", payload.ScanTasks) },
			func() error { return saveImportedTable(tx, imported, "sbom_snapshots", payload.SBOMSnapshots) },
			func() error {
				for i := range payload.SBOMComponents {
					payload.SBOMComponents[i].SemverKey = sbom.VersionKey(payload.SBOMComponents[i].Version)
				}
				return saveImportedTable(tx, imported, "sbom_components", payload.SBOMComponents)
			},
			func() error { return saveImportedTable(tx, imported, "benchmark_cases", payload.BenchmarkCases) },
			func() error { return saveImportedTable(tx, imported, "benchmark_runs", payload.BenchmarkRuns) },
			func() error { return saveImportedTable(tx, imported, "findings", payload.Findings) },
			func() error { return saveImportedTable(tx, imported, "finding_chain_nodes", payload.FindingChainNodes) },
			func() error { return saveImportedTable(tx, imported, "finding_chain_edges", payload.FindingChainEdges) },
			func() error {
				return saveImportedTable(tx, imported, "finding_review_knowledge", payload.FindingReviewKnowledge)
			},
			func() error {
				return saveImportedTable(tx, imported, "finding_suppressions", payload.FindingSuppressions)
			},
			func() error { return saveImportedTable(tx, imported, "agent_events", payload.AgentEvents) },
			func() error { return saveImportedTable(tx, imported, "agent_checkpoints", payload.AgentCheckpoints) },
			func() error { return saveImportedTable(tx, imported, "instant_analyses", payload.InstantAnalyses) },
			func() error { return saveImportedTable(tx, imported, "scan_schedules", payload.ScanSchedules) },
			func() error {
				return saveImportedTable(tx, imported, "repository_webhooks", payload.RepositoryWebhooks)
			},
			func() error { return saveImportedTable(tx, imported, "fix_proposals", payload.FixProposals) },
			func() error { return saveImportedTable(tx, imported, "audit_logs", payload.AuditLogs) },
			func() error {
				return saveImportedTable(tx, imported, "oauth_login_states", restoreBackupOAuthLoginStates(payload.OAuthLoginStates))
			},
		}
		for _, step := range steps {
			if err := step(); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "import_failed", "message": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": "import completed", "imported": imported})
}
func (h *Handler) DatabaseClear(c *gin.Context) {
	var req struct {
		Confirm        string `json:"confirm"`
		Scope          string `json:"scope"`
		ResetKnowledge bool   `json:"reset_knowledge"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request"})
		return
	}
	if req.Confirm != "CLEAR" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "confirmation_required", "message": "confirm must be CLEAR"})
		return
	}
	scope := strings.TrimSpace(req.Scope)
	if scope == "" {
		scope = strings.TrimSpace(c.Query("scope"))
	}
	if scope == "" {
		scope = "analysis"
	}
	if scope != "analysis" && scope != "rules" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_scope"})
		return
	}
	resetKnowledge := req.ResetKnowledge || strings.EqualFold(strings.TrimSpace(c.Query("reset_knowledge")), "true")
	if h.DB == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "database_unavailable", "message": "数据库不可用，尚未清理数据。"})
		return
	}
	if scope == "analysis" {
		waitCtx, cancelWait := context.WithTimeout(c.Request.Context(), analysisClearDrainTimeout)
		release, err := acquireAnalysisClearBarrier(waitCtx, h.DB)
		cancelWait()
		if err != nil {
			status, code, message := http.StatusInternalServerError, "analysis_clear_prepare_failed", "无法暂停扫描并等待执行退出，尚未删除分析数据，请检查服务日志后重试。"
			switch {
			case errors.Is(err, scan.ErrAnalysisMaintenanceBusy):
				status, code, message = http.StatusConflict, "analysis_clear_busy", "另一个分析数据清理操作正在进行，请等待完成后刷新。"
			case errors.Is(err, scan.ErrAnalysisDrainTimeout), errors.Is(err, context.DeadlineExceeded):
				status, code, message = http.StatusConflict, "analysis_clear_timeout", "扫描尚未全部退出，未删除任何分析数据。请稍后重试。"
			case errors.Is(err, context.Canceled):
				status, code, message = http.StatusRequestTimeout, "analysis_clear_cancelled", "清理请求已取消，尚未删除分析数据。"
			}
			log.Printf("[Maintenance] analysis clear preparation failed: %v", err)
			c.JSON(status, gin.H{"error": code, "message": message})
			return
		}
		defer release()
	}
	transactionCtx, cancelTransaction := context.WithTimeout(c.Request.Context(), databaseClearTransactionTimeout)
	defer cancelTransaction()
	var clearErr error
	if err := h.DB.WithContext(transactionCtx).Transaction(func(tx *gorm.DB) error {
		if scope == "analysis" {
			clearErr = clearAnalysisDatabaseWithOptions(tx, resetKnowledge)
		} else {
			clearErr = clearCustomRulesDatabase(tx)
		}
		return clearErr
	}); err != nil {
		log.Printf("[Maintenance] database clear scope=%s transaction failed: %v", scope, err)
		message := "数据库清理事务未成功完成。请刷新数据状态并检查数据库日志后重试。"
		if clearErr != nil {
			message = "数据库清理失败，删除事务已回滚，未清除所选范围的数据。请检查数据库日志后重试。"
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "database_clear_failed", "message": message, "scope": scope})
		return
	}
	message := "数据清理完成。"
	resp := gin.H{"message": message, "scope": scope}
	if scope == "analysis" {
		if resetKnowledge {
			message = "已取消运行和排队扫描，分析数据清理完成（含全部复核知识重置），页面不再展示，原始记录仍保留在数据库中。"
		} else {
			message = "已取消运行和排队扫描，分析数据清理完成，人工裁决知识已保留，页面不再展示，原始记录仍保留在数据库中。"
		}
		resp["message"] = message
		resp["reset_knowledge"] = resetKnowledge
	}
	c.JSON(http.StatusOK, resp)
}

func clearAnalysisDatabase(tx *gorm.DB) error {
	return clearAnalysisDatabaseWithOptions(tx, false)
}

func clearAnalysisDatabaseWithOptions(tx *gorm.DB, resetKnowledge bool) error {
	// Clearing hides analysis data from the UI while retaining the lightweight
	// baseline rows read by previousScanHealthInput (scan_tasks, findings,
	// agent_events, and the three tiny health summary checkpoint types).
	// Bulky resumable/scanner/recovery agent_checkpoints (~89 MB per scan) are
	// physically deleted so repeated scans + clears do not leak TOAST space.
	// Human-adjudicated review knowledge is preserved unless resetKnowledge is true.
	for _, target := range []struct {
		name  string
		model interface{}
	}{
		{"finding_chain_edges", &models.FindingChainEdge{}},
		{"finding_chain_nodes", &models.FindingChainNode{}},
		{"fix_proposals", &models.FixProposal{}},
		{"finding_review_knowledge", &models.FindingReviewKnowledge{}},
		{"agent_events", &models.AgentEvent{}},
		{"agent_checkpoints", &models.AgentCheckpoint{}},
		{"benchmark_runs", &models.BenchmarkRun{}},
		{"findings", &models.Finding{}},
		{"instant_analyses", &models.InstantAnalysis{}},
		{"scan_tasks", &models.ScanTask{}},
	} {
		if target.name == "agent_checkpoints" {
			if err := tx.Unscoped().
				Where("COALESCE(agent_name, '') NOT IN ?", scan.HealthCheckpointAgentNames()).
				Delete(&models.AgentCheckpoint{}).Error; err != nil {
				return fmt.Errorf("purge %s: %w", target.name, err)
			}
		}
		var query *gorm.DB
		if target.name == "finding_review_knowledge" && !resetKnowledge {
			query = tx.Where("deleted_at IS NULL AND source = ?", "ai_verification")
		} else {
			query = tx.Where("deleted_at IS NULL")
		}
		if err := query.Delete(target.model).Error; err != nil {
			return fmt.Errorf("hide %s: %w", target.name, err)
		}
	}
	if err := tx.Where("source_type = ?", "scan_task").Delete(&models.Notification{}).Error; err != nil {
		return fmt.Errorf("hide scan notifications: %w", err)
	}
	if err := tx.Where("1 = 1").Delete(&models.FindingTrack{}).Error; err != nil {
		return fmt.Errorf("clear finding tracks: %w", err)
	}
	if err := tx.Where("key = ?", "findingtrack.reconcile_watermark").Delete(&models.SystemSetting{}).Error; err != nil {
		return fmt.Errorf("reset findingtrack watermark: %w", err)
	}
	return nil
}

func clearCustomRulesDatabase(tx *gorm.DB) error {
	// Match the existing custom-rule scope, atomically. Built-in rules and
	// templates remain available for future scans.
	for _, target := range []struct {
		name  string
		model interface{}
	}{
		{"audit_rules", &models.AuditRule{}},
		{"audit_rule_sets", &models.AuditRuleSet{}},
		{"prompt_templates", &models.PromptTemplate{}},
	} {
		if err := tx.Where("is_builtin = ?", false).Delete(target.model).Error; err != nil {
			return fmt.Errorf("delete %s: %w", target.name, err)
		}
	}
	return nil
}

func (h *Handler) DatabaseStats(c *gin.Context) {
	var projects, scanTasks, findings, findingReviewKnowledge, users, auditRules, auditRuleSets, promptTemplates, instantAnalyses, benchmarkRuns, agentEvents int64
	h.DB.Model(&models.Project{}).Count(&projects)
	h.DB.Model(&models.ScanTask{}).Count(&scanTasks)
	h.DB.Model(&models.Finding{}).Count(&findings)
	h.DB.Model(&models.FindingReviewKnowledge{}).Count(&findingReviewKnowledge)
	h.DB.Model(&models.User{}).Count(&users)
	h.DB.Model(&models.AuditRule{}).Count(&auditRules)
	h.DB.Model(&models.AuditRuleSet{}).Count(&auditRuleSets)
	h.DB.Model(&models.PromptTemplate{}).Count(&promptTemplates)
	h.DB.Model(&models.InstantAnalysis{}).Count(&instantAnalyses)
	h.DB.Model(&models.BenchmarkRun{}).Count(&benchmarkRuns)
	h.DB.Model(&models.AgentEvent{}).Count(&agentEvents)
	c.JSON(http.StatusOK, gin.H{"counts": gin.H{
		"projects":                 projects,
		"scan_tasks":               scanTasks,
		"findings":                 findings,
		"finding_review_knowledge": findingReviewKnowledge,
		"users":                    users,
		"audit_rules":              auditRules,
		"audit_rule_sets":          auditRuleSets,
		"prompt_templates":         promptTemplates,
		"instant_analyses":         instantAnalyses,
		"benchmark_runs":           benchmarkRuns,
		"agent_events":             agentEvents,
	}})
}

func (h *Handler) DatabaseHealth(c *gin.Context) {
	sqlDB, err := h.DB.DB()
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"ok": false, "error": err.Error()})
		return
	}
	if err := sqlDB.Ping(); err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"ok": false, "error": err.Error()})
		return
	}
	staleFeedNames := []string{}
	anyStale := false
	var feedStatuses []models.VulnerabilityFeedStatus
	if err := h.DB.Order("feed_name ASC").Find(&feedStatuses).Error; err == nil {
		now := time.Now()
		for _, fs := range feedStatuses {
			if fs.IsStale(now) {
				anyStale = true
				staleFeedNames = append(staleFeedNames, fs.FeedName)
			}
		}
	}
	c.JSON(http.StatusOK, gin.H{
		"ok":               true,
		"stats":            sqlDB.Stats(),
		"vuln_feeds_stale": anyStale,
		"stale_vuln_feeds": staleFeedNames,
	})
}

func (h *Handler) GetCleanupConfig(c *gin.Context) {
	c.JSON(http.StatusOK, h.loadCleanupConfig())
}

func (h *Handler) UpdateCleanupConfig(c *gin.Context) {
	var cfg cleanupConfig
	if err := c.ShouldBindJSON(&cfg); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request"})
		return
	}
	if cfg.RetainCompletedDays <= 0 {
		cfg.RetainCompletedDays = 30
	}
	if cfg.RetainFailedDays <= 0 {
		cfg.RetainFailedDays = 90
	}
	raw, _ := json.Marshal(cfg)
	if err := h.DB.Save(&models.SystemSetting{
		Key:       cleanupConfigKey,
		Value:     string(raw),
		Category:  "cleanup",
		UpdatedAt: time.Now(),
	}).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "save_error"})
		return
	}
	c.JSON(http.StatusOK, cfg)
}

func (h *Handler) CleanupStats(c *gin.Context) {
	cfg := h.loadCleanupConfig()
	completedBefore := time.Now().AddDate(0, 0, -cfg.RetainCompletedDays)
	failedBefore := time.Now().AddDate(0, 0, -cfg.RetainFailedDays)
	var completed, failed int64
	h.DB.Model(&models.ScanTask{}).Where("status IN ? AND completed_at < ?", []string{"completed", "completed_with_warnings"}, completedBefore).Count(&completed)
	h.DB.Model(&models.ScanTask{}).Where("status IN ? AND created_at < ?", []string{"failed", "cancelled"}, failedBefore).Count(&failed)
	c.JSON(http.StatusOK, gin.H{"config": cfg, "eligible_completed": completed, "eligible_failed": failed})
}

func (h *Handler) RunCleanup(c *gin.Context) {
	cfg := h.loadCleanupConfig()
	if !cfg.Enabled {
		c.JSON(http.StatusBadRequest, gin.H{"error": "cleanup_disabled"})
		return
	}
	deleted, err := cleanupOldScanTasks(h.DB, cfg)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "cleanup_failed", "message": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"deleted_scan_tasks": deleted})
}

func (h *Handler) loadCleanupConfig() cleanupConfig {
	return loadCleanupConfigFromDB(h.DB)
}

func StartCleanupScheduler(db *gorm.DB) {
	cleanupSchedulerOnce.Do(func() {
		cleanupStopChan = make(chan struct{})
		go func() {
			runScheduledCleanup(db)
			ticker := time.NewTicker(time.Hour)
			defer ticker.Stop()
			for {
				select {
				case <-ticker.C:
					runScheduledCleanup(db)
				case <-cleanupStopChan:
					return
				}
			}
		}()
	})
}

func StopCleanupScheduler() {
	if cleanupStopChan != nil {
		close(cleanupStopChan)
		cleanupStopChan = nil
	}
}

func runScheduledCleanup(db *gorm.DB) {
	cfg := loadCleanupConfigFromDB(db)
	if !cfg.Enabled {
		return
	}
	deleted, err := cleanupOldScanTasks(db, cfg)
	if err != nil {
		log.Printf("[Maintenance] scheduled cleanup failed: %v", err)
		return
	}
	if deleted > 0 {
		log.Printf("[Maintenance] scheduled cleanup deleted %d scan tasks", deleted)
	}
}

func loadCleanupConfigFromDB(db *gorm.DB) cleanupConfig {
	cfg := cleanupConfig{Enabled: false, RetainCompletedDays: 30, RetainFailedDays: 90}
	if db == nil {
		return cfg
	}
	var setting models.SystemSetting
	if err := db.First(&setting, "key = ?", cleanupConfigKey).Error; err == nil {
		_ = json.Unmarshal([]byte(setting.Value), &cfg)
	}
	if cfg.RetainCompletedDays <= 0 {
		cfg.RetainCompletedDays = 30
	}
	if cfg.RetainFailedDays <= 0 {
		cfg.RetainFailedDays = 90
	}
	return cfg
}

func cleanupOldScanTasks(db *gorm.DB, cfg cleanupConfig) (int, error) {
	if db == nil {
		return 0, nil
	}
	completedBefore := time.Now().AddDate(0, 0, -cfg.RetainCompletedDays)
	failedBefore := time.Now().AddDate(0, 0, -cfg.RetainFailedDays)
	var oldTasks []models.ScanTask
	if err := db.Where("(status IN ? AND completed_at < ?) OR (status IN ? AND created_at < ?)",
		[]string{"completed", "completed_with_warnings"}, completedBefore, []string{"failed", "cancelled"}, failedBefore).Find(&oldTasks).Error; err != nil {
		return 0, err
	}
	deleted := 0
	for _, task := range oldTasks {
		if err := db.Delete(&models.AgentEvent{}, "task_id = ?", task.ID).Error; err != nil {
			return deleted, err
		}
		if err := db.Delete(&models.AgentCheckpoint{}, "task_id = ?", task.ID).Error; err != nil {
			return deleted, err
		}
		if err := db.Delete(&models.BenchmarkRun{}, "scan_task_id = ?", task.ID).Error; err != nil {
			return deleted, err
		}
		if err := db.Delete(&models.Finding{}, "scan_task_id = ?", task.ID).Error; err != nil {
			return deleted, err
		}
		if err := db.Delete(&models.ScanTask{}, "id = ?", task.ID).Error; err != nil {
			return deleted, err
		}
		deleted++
	}
	return deleted, nil
}
