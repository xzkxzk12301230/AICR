// Package handlers 提供 HTTP 请求处理器
package handlers

import (
	"log"
	"net/http"

	"github.com/aicr/platform/internal/middleware"
	"github.com/aicr/platform/internal/services/findingtrack"
	"github.com/aicr/platform/internal/services/license"
	"github.com/aicr/platform/internal/services/scan"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

// Handler 依赖容器
type Handler struct {
	DB      *gorm.DB
	License *license.Service
}

// NewHandler 创建 Handler
func NewHandler(db *gorm.DB, lic *license.Service) *Handler {
	handler := &Handler{DB: db, License: lic}
	scan.SetCompletionHook(func(taskID string) {
		go handler.createScanCompletionNotification(taskID)
		go func() {
			// Match findings to their stable identities first, so a receiver
			// that pulls findings on the callback sees this scan's results.
			if err := findingtrack.ObserveScan(handler.DB, taskID); err != nil {
				log.Printf("[FindingTrack] observe scan %s failed: %v", taskID, err)
			}
			handler.dispatchCICDCallback(taskID)
		}()
		go handler.dispatchRepositoryScanResult(taskID)
	})
	return handler
}

// SetupRoutes 设置所有路由
func (h *Handler) SetupRoutes(r *gin.Engine) {
	// 全局中间件：License 检查 + Setup 检查
	// 这两个中间件会放行公共接口（license 激活、setup、健康检查）
	r.Use(middleware.LicenseCheck(h.License))
	r.Use(middleware.SetupCheck(h.DB))

	// 公共路由（无需认证）
	public := r.Group("/api/v1")
	{
		// License 相关（激活流程）
		public.GET("/license/status", h.GetLicenseStatus)
		public.POST("/license/activate", h.ActivateLicense)

		// 系统初始化向导
		public.GET("/setup/status", h.GetSetupStatus)
		public.POST("/setup/admin", h.SetupAdmin)

		// 公开展示设置（系统名称、描述、默认语言）
		public.GET("/settings/public", h.GetPublicSettings)

		// 认证相关
		public.POST("/auth/login", h.Login)
		public.POST("/auth/register", h.Register)
		public.POST("/auth/ldap/login", h.LDAPLogin)
		public.POST("/auth/2fa/email/send", h.SendEmail2FA)
		public.POST("/auth/2fa/email/verify", h.VerifyEmail2FA)
		public.POST("/auth/refresh", h.RefreshToken)
		public.GET("/auth/oauth/:provider/login", h.OAuthLogin)
		public.GET("/auth/oauth/:provider/callback", h.OAuthCallback)
	}

	h.registerAuthenticatedRoutes(r)

	// CI/CD API（使用 API Token 认证）
	h.registerCICDRoutes(r.Group("/api/v1/cicd"))

	// 健康检查
	r.POST("/api/v1/webhooks/repositories/:webhook_id", h.ReceiveRepositoryWebhook)
	r.GET("/health", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"status": "ok", "service": "AICR"})
	})
}

// registerAuthenticatedRoutes mounts the JWT-authenticated API (authed,
// admin and superAdmin groups). Role lists come from access_scope.go.
func (h *Handler) registerAuthenticatedRoutes(r *gin.Engine) {
	// 需要认证的路由
	authed := r.Group("/api/v1")
	authed.Use(middleware.JWTAuth(h.DB))
	authed.Use(middleware.AuditLog(h.DB))
	h.registerSBOMRoutes(authed)
	{
		// 用户信息
		// Role lists live in access_scope.go. canWrite: project/scan/config
		// writers (security_officer and auditor excluded). findingAudit: the
		// finding audit actions, which security_officer may also perform; the
		// handler still checks the concrete project via canAuditFindingProject.
		canWrite := middleware.RequireRole(projectWriterRoles...)
		findingAudit := middleware.RequireRole(findingAuditRoles...)
		authed.GET("/license/machine-code", middleware.RequireRole("super_admin"), h.GetMachineCode)
		projectWrite := h.requireProjectWrite()
		projectWriteAllowDeleted := h.requireProjectWriteAllowDeleted()
		authed.GET("/auth/me", h.GetCurrentUser)
		authed.PUT("/auth/me", h.UpdateCurrentUser)
		authed.PUT("/auth/password", h.ChangePassword)
		authed.POST("/auth/logout", h.Logout)
		authed.POST("/auth/2fa/totp/setup", h.SetupTOTP)
		authed.POST("/auth/2fa/totp/verify", h.VerifyTOTP)
		authed.POST("/auth/2fa/disable", h.Disable2FA)

		// 项目管理
		authed.GET("/projects", h.ListProjects)
		authed.POST("/projects", canWrite, h.CreateProject)
		authed.POST("/projects/branches/preview", canWrite, h.PreviewProjectBranches)
		authed.GET("/projects/deleted", h.ListDeletedProjects)
		authed.GET("/projects/:id", h.GetProject)
		authed.PUT("/projects/:id", canWrite, projectWrite, h.UpdateProject)
		authed.DELETE("/projects/:id", canWrite, projectWrite, h.DeleteProject)
		authed.POST("/projects/:id/restore", canWrite, projectWriteAllowDeleted, h.RestoreProject)
		authed.DELETE("/projects/:id/permanent", canWrite, projectWriteAllowDeleted, h.PermanentDeleteProject)
		authed.POST("/projects/:id/upload", canWrite, projectWrite, h.UploadProjectCode)
		authed.GET("/projects/:id/files", h.ListProjectFiles)
		authed.GET("/projects/:id/branches", h.GetProjectBranches)
		authed.POST("/projects/:id/scan", canWrite, projectWrite, h.StartProjectScan)
		authed.GET("/projects/:id/rules", h.GetProjectRules)
		authed.PUT("/projects/:id/rules", canWrite, projectWrite, h.UpdateProjectRules)
		authed.GET("/projects/:id/business-invariants", h.GetProjectBusinessInvariants)
		authed.POST("/projects/:id/business-invariants", canWrite, projectWrite, h.UpdateProjectBusinessInvariants)
		authed.GET("/projects/:id/repositories", h.ListProjectRepositories)
		authed.GET("/projects/:id/members", h.ListProjectMembers)
		authed.POST("/projects/:id/members", canWrite, projectWrite, h.AddProjectMember)
		authed.PUT("/projects/:id/members/:member_id", canWrite, projectWrite, h.UpdateProjectMember)
		authed.DELETE("/projects/:id/members/:member_id", canWrite, projectWrite, h.DeleteProjectMember)
		authed.GET("/projects/:id/schedules", h.ListScanSchedules)
		authed.POST("/projects/:id/schedules", canWrite, projectWrite, h.CreateScanSchedule)
		authed.PUT("/projects/:id/schedules/:schedule_id", canWrite, projectWrite, h.UpdateScanSchedule)
		authed.DELETE("/projects/:id/schedules/:schedule_id", canWrite, projectWrite, h.DeleteScanSchedule)
		authed.GET("/projects/:id/webhooks", h.ListRepositoryWebhooks)
		authed.POST("/projects/:id/webhooks", canWrite, projectWrite, h.CreateRepositoryWebhook)
		authed.DELETE("/projects/:id/webhooks/:webhook_id", canWrite, projectWrite, h.DeleteRepositoryWebhook)
		authed.POST("/projects/:id/repositories", canWrite, projectWrite, h.CreateProjectRepository)
		authed.PUT("/projects/:id/repositories/:repository_id", canWrite, projectWrite, h.UpdateProjectRepository)
		authed.DELETE("/projects/:id/repositories/:repository_id", canWrite, projectWrite, h.DeleteProjectRepository)
		authed.GET("/projects/:id/benchmarks", h.ListProjectBenchmarks)
		authed.POST("/projects/:id/benchmarks", canWrite, projectWrite, h.CreateProjectBenchmark)
		authed.POST("/projects/:id/benchmarks/from-finding", canWrite, projectWrite, h.CreateProjectBenchmarkFromFinding)
		authed.POST("/projects/:id/benchmarks/import", canWrite, projectWrite, h.ImportProjectBenchmarks)
		authed.GET("/projects/:id/security-models", h.ListProjectSecurityModels)
		authed.POST("/projects/:id/security-models", canWrite, projectWrite, h.CreateProjectSecurityModel)
		authed.POST("/projects/:id/security-models/:entry_id/review", canWrite, projectWrite, h.ReviewProjectSecurityModel)
		authed.DELETE("/projects/:id/security-models/:entry_id", canWrite, projectWrite, h.DeleteProjectSecurityModel)
		authed.POST("/projects/:id/benchmarks/evaluate", canWrite, projectWrite, h.EvaluateProjectBenchmark)
		authed.GET("/projects/:id/benchmarks/history", h.ListProjectBenchmarkHistory)
		authed.GET("/projects/:id/benchmarks/compare", h.CompareProjectBenchmarks)
		authed.GET("/projects/:id/benchmarks/report", h.DownloadProjectBenchmarkReport)
		authed.DELETE("/projects/:id/benchmarks/:case_id", canWrite, projectWrite, h.DeleteProjectBenchmark)
		authed.GET("/projects/:id/zip", h.GetProjectZip)
		authed.POST("/projects/:id/zip", canWrite, projectWrite, h.UploadProjectZip)
		authed.DELETE("/projects/:id/zip", canWrite, projectWrite, h.DeleteProjectZip)

		// 扫描任务
		authed.GET("/scans", h.ListScans)
		authed.POST("/scans", canWrite, h.CreateScan)
		authed.GET("/scans/:id", h.GetScan)
		authed.GET("/scans/:id/stream", h.StreamScanLog) // SSE 流式日志
		authed.POST("/scans/:id/cancel", canWrite, h.CancelScan)
		authed.POST("/scans/:id/pause", canWrite, h.PauseScan)
		authed.POST("/scans/:id/resume", canWrite, h.ResumeScan)
		authed.GET("/scans/:id/findings", h.ListFindings)
		authed.POST("/scans/:id/findings/manual", canWrite, h.CreateManualFinding)
		authed.GET("/scans/:id/sarif", h.DownloadScanSARIF)
		authed.GET("/notifications", h.ListNotifications)
		authed.PATCH("/notifications/:id/read", h.MarkNotificationRead)
		authed.POST("/notifications/read-all", h.MarkAllNotificationsRead)
		authed.POST("/scan/upload-zip", canWrite, h.UploadZipAndScan)
		authed.POST("/scan/scan-stored-zip", canWrite, h.ScanStoredZip)
		authed.POST("/scan/instant", canWrite, h.RunInstantAnalysis)
		authed.GET("/scan/instant/history", h.ListInstantAnalysisHistory)
		authed.GET("/scan/instant/history/:analysis_id", h.GetInstantAnalysis)
		authed.DELETE("/scan/instant/history/:analysis_id", canWrite, h.DeleteInstantAnalysis)
		authed.DELETE("/scan/instant/history", canWrite, h.ClearInstantAnalysisHistory)
		authed.GET("/scan/instant/history/:analysis_id/report", h.DownloadInstantAnalysisReport)
		authed.GET("/agent-tasks", h.ListAgentTasks)
		authed.POST("/agent-tasks", canWrite, h.CreateAgentTask)
		authed.POST("/agent-tasks/reports/multi-repo", h.DownloadMultiRepoAgentReport)
		authed.GET("/agent-tasks/:task_id", h.GetAgentTask)
		authed.POST("/agent-tasks/:task_id/cancel", canWrite, h.CancelAgentTask)
		authed.POST("/agent-tasks/:task_id/pause", canWrite, h.PauseAgentTask)
		authed.POST("/agent-tasks/:task_id/resume", canWrite, h.ResumeAgentTask)
		authed.GET("/agent-tasks/:task_id/logs", h.GetAgentTaskLogs)
		authed.GET("/agent-tasks/:task_id/events", h.GetAgentTaskEvents)
		authed.GET("/agent-tasks/:task_id/stream", h.StreamAgentTaskEvents)
		authed.GET("/agent-tasks/:task_id/events/list", h.GetAgentTaskEvents)
		authed.GET("/agent-tasks/:task_id/findings", h.GetAgentTaskFindings)
		authed.GET("/agent-tasks/:task_id/findings/:finding_id/chain", h.GetAgentTaskFindingChain)
		authed.PATCH("/agent-tasks/:task_id/findings/:finding_id", findingAudit, h.UpdateAgentTaskFinding)
		authed.PATCH("/agent-tasks/:task_id/findings/:finding_id/status", findingAudit, h.UpdateAgentTaskFindingStatus)
		authed.GET("/agent-tasks/:task_id/summary", h.GetAgentTaskSummary)
		authed.GET("/agent-tasks/:task_id/agent-tree", h.GetAgentTaskTree)
		authed.GET("/agent-tasks/:task_id/checkpoints", h.GetAgentTaskCheckpoints)
		authed.GET("/agent-tasks/:task_id/checkpoints/:checkpoint_id", h.GetAgentTaskCheckpoint)
		authed.GET("/agent-tasks/:task_id/benchmark/history", h.GetAgentTaskBenchmarkHistory)
		authed.GET("/agent-tasks/:task_id/benchmark/report", h.DownloadAgentTaskBenchmarkReport)
		authed.GET("/agent-tasks/:task_id/report", h.DownloadAgentTaskReport)
		authed.GET("/agent-tasks/:task_id/evidence-export", h.DownloadAgentTaskEvidenceExport)

		// 审计发现
		authed.GET("/findings", h.ListAllFindings)
		authed.GET("/findings/stats", h.GetFindingStats) // 仅计数；auditor 可用（全局）
		authed.GET("/findings/projects-summary", h.GetFindingProjectsSummary)
		authed.GET("/findings/review-queue", h.GetFindingReviewQueue)
		authed.PUT("/finding-review-clusters/:cluster_id/status", findingAudit, h.UpdateFindingReviewCluster)
		authed.GET("/findings/:id", h.GetFindingDetail)
		authed.GET("/findings/:id/chain", h.GetFindingChain)
		authed.POST("/findings/:id/fix-code", canWrite, h.GenerateFindingFixCode)
		authed.PUT("/findings/:id", findingAudit, h.UpdateFinding)
		authed.POST("/findings/:id/false-positive-feedback", findingAudit, h.SubmitFalsePositiveFeedback)
		authed.DELETE("/findings/:id", canWrite, h.DeleteManualFinding)
		authed.POST("/findings/:id/fix-proposals", canWrite, h.CreateFixProposal)
		authed.PUT("/fix-proposals/:proposal_id/status", canWrite, h.UpdateFixProposalStatus)
		authed.POST("/fix-proposals/:proposal_id/publish", canWrite, h.PublishFixProposal)
		authed.POST("/fix-proposals/:proposal_id/verify", canWrite, h.VerifyFixProposal)
		authed.GET("/finding-suppressions", h.ListFindingSuppressions)
		authed.POST("/finding-suppressions", canWrite, h.CreateFindingSuppression)
		authed.DELETE("/finding-suppressions/:id", canWrite, h.DisableFindingSuppression)

		// SSH 凭证
		authed.GET("/ssh-credentials", h.ListSSHCreds)
		authed.POST("/ssh-credentials/generate", canWrite, h.GenerateSSHKey)
		authed.DELETE("/ssh-credentials/known-hosts", canWrite, h.ClearSSHKnownHosts)
		authed.POST("/ssh-credentials", canWrite, h.CreateSSHCred)
		authed.POST("/ssh-credentials/:id/test", h.TestSSHCred)
		authed.DELETE("/ssh-credentials/:id", canWrite, h.DeleteSSHCred)

		// Git 平台凭证（每用户独立，加密存储）
		authed.GET("/git-credentials", h.ListGitCredentials)
		authed.POST("/git-credentials", canWrite, h.CreateGitCredential)
		authed.PUT("/git-credentials/:id", canWrite, h.UpdateGitCredential)
		authed.POST("/git-credentials/:id/test", h.TestGitCredential)
		authed.DELETE("/git-credentials/:id", canWrite, h.DeleteGitCredential)

		// 审计规则
		authed.GET("/audit-rule-sets", h.ListAuditRuleSets)
		authed.POST("/audit-rule-sets", middleware.RequireRole("super_admin", "dept_admin"), h.CreateAuditRuleSet)
		authed.GET("/audit-rule-sets/:id/versions", h.ListAuditRuleSetVersions)
		authed.PUT("/audit-rule-sets/:id", middleware.RequireRole("super_admin", "dept_admin"), h.UpdateAuditRuleSet)
		authed.DELETE("/audit-rule-sets/:id", middleware.RequireRole("super_admin", "dept_admin"), h.DeleteAuditRuleSet)
		authed.GET("/audit-rules", h.ListAuditRules)
		authed.POST("/audit-rules", middleware.RequireRole("super_admin", "dept_admin"), h.CreateAuditRule)
		authed.GET("/audit-rules/export", h.ExportAuditRules)
		authed.POST("/audit-rules/import", middleware.RequireRole("super_admin", "dept_admin"), h.ImportAuditRules)
		authed.GET("/audit-rules/:id", h.GetAuditRule)
		authed.PUT("/audit-rules/:id", middleware.RequireRole("super_admin", "dept_admin"), h.UpdateAuditRule)
		authed.PUT("/audit-rules/:id/toggle", middleware.RequireRole("super_admin", "dept_admin"), h.ToggleAuditRule)
		authed.DELETE("/audit-rules/:id", middleware.RequireRole("super_admin", "dept_admin"), h.DeleteAuditRule)

		// 提示词模板
		authed.GET("/prompt-templates", h.ListPromptTemplates)
		authed.POST("/prompt-templates", middleware.RequireRole("super_admin"), h.CreatePromptTemplate)
		authed.POST("/prompt-templates/test", middleware.RequireRole("super_admin"), h.TestPromptTemplate)
		authed.GET("/prompt-templates/:id", h.GetPromptTemplate)
		authed.POST("/prompt-templates/:id/set-default", middleware.RequireRole("super_admin"), h.SetDefaultPromptTemplate)
		authed.PUT("/prompt-templates/:id", middleware.RequireRole("super_admin"), h.UpdatePromptTemplate)
		authed.DELETE("/prompt-templates/:id", middleware.RequireRole("super_admin"), h.DeletePromptTemplate)

		// 报告
		authed.GET("/scans/:id/report", h.GetScanReport)
		authed.GET("/scans/:id/report/download", h.DownloadReport)

		// 仪表盘
		authed.GET("/dashboard/stats", h.GetDashboardStats)
		authed.GET("/dashboard/llm-usage", h.GetLLMUsageStats)

		// API Token 管理
		authed.GET("/api-tokens", h.ListAPITokens)
		authed.POST("/api-tokens", canWrite, h.CreateAPIToken)
		authed.DELETE("/api-tokens/:id", canWrite, h.DeleteAPIToken)
		authed.POST("/api-tokens/:id/rotate", canWrite, h.RotateAPIToken)

		// LLM 供应商信息（所有认证用户可查看）
		authed.GET("/llm/providers", middleware.RequireRole("super_admin"), h.GetLLMProviders)
		authed.GET("/llm/providers/:provider", middleware.RequireRole("super_admin"), h.GetLLMProviderInfo)
		authed.POST("/llm/test-connection", canWrite, h.TestLLMConnection)
		authed.POST("/llm/test-embedding", canWrite, h.TestEmbeddingConnection)

		// LLM 配置管理（权限分级：超管全局/部门管理员本部门/普通用户仅个人）
		authed.GET("/llm/config", h.GetLLMConfig)
		authed.POST("/llm/config", canWrite, h.SaveLLMConfig)
		authed.DELETE("/llm/config/:id", canWrite, h.DeleteLLMConfig)

		// 审计日志：super_admin 与 auditor 全局只读
		authed.GET("/audit-logs", middleware.RequireRole(auditLogReaderRoles...), h.ListAuditLogs)
	}

	// 需要管理员权限的路由
	admin := r.Group("/api/v1")
	admin.Use(middleware.JWTAuth(h.DB))
	admin.Use(middleware.RequireRole("super_admin", "dept_admin"))
	admin.Use(middleware.AuditLog(h.DB))
	{
		// 成员管理
		admin.GET("/members", h.ListMembers)
		admin.POST("/members", h.CreateMember)
		admin.GET("/members/:id", h.GetMember)
		admin.PUT("/members/:id", h.UpdateMember)
		admin.DELETE("/members/:id", h.DeleteMember)
		admin.POST("/members/:id/reset-password", h.ResetMemberPassword)
		admin.PUT("/members/:id/role", h.UpdateMemberRole)
		admin.PUT("/members/:id/status", h.UpdateMemberStatus)

		// 部门管理
		admin.GET("/departments", h.ListDepartments)
		admin.POST("/departments", h.CreateDepartment)
		admin.PUT("/departments/:id", h.UpdateDepartment)
		admin.DELETE("/departments/:id", h.DeleteDepartment)

		// 沙箱状态检查与测试
		admin.GET("/sandbox/status", h.GetSandboxStatus)
		admin.POST("/sandbox/test", h.TestSandbox)
	}

	// 仅超级管理员
	superAdmin := r.Group("/api/v1")
	superAdmin.Use(middleware.JWTAuth(h.DB))
	superAdmin.Use(middleware.RequireRole("super_admin"))
	superAdmin.Use(middleware.AuditLog(h.DB))
	{
		// 系统设置
		superAdmin.GET("/settings", h.GetSettings)
		superAdmin.PUT("/settings", h.UpdateSettings)
		superAdmin.GET("/settings/repository-access", h.GetRepositoryAccessSettings)
		superAdmin.PUT("/settings/repository-access", h.UpdateRepositoryAccessSettings)

		// 认证配置
		superAdmin.GET("/settings/auth", h.GetAuthSettings)
		superAdmin.PUT("/settings/auth", h.UpdateAuthSettings)

		// License 管理（已激活后更换 License）
		superAdmin.POST("/license/upload", h.UploadLicense)
		superAdmin.GET("/database/export", h.DatabaseExport)
		superAdmin.POST("/database/import", h.DatabaseImport)
		superAdmin.DELETE("/database/clear", h.DatabaseClear)
		superAdmin.GET("/database/stats", h.DatabaseStats)
		superAdmin.GET("/database/health", h.DatabaseHealth)
		superAdmin.GET("/cleanup/config", h.GetCleanupConfig)
		superAdmin.PUT("/cleanup/config", h.UpdateCleanupConfig)
		superAdmin.GET("/cleanup/stats", h.CleanupStats)
		superAdmin.POST("/cleanup/run", h.RunCleanup)

		// Sandbox image and vulnerability database maintenance can execute Docker
		// builds, so these operations are restricted to super administrators.
		superAdmin.GET("/sandbox/versions", h.GetSandboxToolVersions)
		superAdmin.POST("/sandbox/update", h.StartSandboxImageUpdate)
		superAdmin.GET("/sandbox/update/status", h.GetSandboxImageUpdateStatus)
		superAdmin.POST("/sandbox/trivy-db/update", h.UpdateTrivyDB)
		superAdmin.PUT("/sandbox/settings", h.UpdateSandboxSettings)
	}
}

// registerCICDRoutes mounts the API-token endpoints for CI/CD pipelines and
// external systems such as vulnerability management.
func (h *Handler) registerCICDRoutes(cicd *gin.RouterGroup) {
	cicd.Use(middleware.APITokenAuth())
	cicd.Use(h.cicdRateLimit())
	cicd.Use(h.cicdAuditLog())
	{
		cicd.POST("/scan", h.CICDTriggerScan)             // 触发扫描
		cicd.GET("/scan/:id", h.CICDGetScanStatus)        // 查询扫描状态
		cicd.GET("/scan/:id/findings", h.CICDGetFindings) // 获取发现
		cicd.GET("/scan/:id/sarif", h.CICDDownloadScanSARIF)
		cicd.GET("/scan/:id/gate", h.CICDGetQualityGate)        // 质量门禁
		cicd.POST("/scan/:id/callback", h.CICDRegisterCallback) // 注册回调

		// 漏洞管理系统对接（新增）
		cicd.GET("/findings", h.CICDListFindings) // 跨扫描增量发现
		cicd.GET("/projects", h.CICDListProjects) // 项目列表
		cicd.GET("/scans", h.CICDListScans)       // 扫描列表
		cicd.POST("/callbacks", h.CICDCreateCallback)
		cicd.GET("/callbacks", h.CICDListCallbacks)
		cicd.PATCH("/callbacks/:id", h.CICDUpdateCallback)
		cicd.DELETE("/callbacks/:id", h.CICDDeleteCallback)
		cicd.POST("/callbacks/:id/test", h.CICDTestCallback)
		cicd.GET("/callbacks/:id/deliveries", h.CICDListCallbackDeliveries)
		cicd.POST("/deliveries/:id/redeliver", h.CICDRedeliver)
	}
}
