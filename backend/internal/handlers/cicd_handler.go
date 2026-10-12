// Package handlers - CI/CD API 处理器
// 提供 RESTful API 供 CI/CD 流水线集成
// 认证方式：X-AICR-Token header
package handlers

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/scan"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

type CICDTriggerScanRequest struct {
	ProjectID     string      `json:"project_id" binding:"required"`
	ScanType      string      `json:"scan_type"`
	Priority      int         `json:"priority"`
	Config        interface{} `json:"config"`
	ChangedFiles  []string    `json:"changed_files"`
	Files         []string    `json:"files"`
	Paths         []string    `json:"paths"`
	BaseRef       string      `json:"base_ref"`
	HeadRef       string      `json:"head_ref"`
	BaseSHA       string      `json:"base_sha"`
	HeadSHA       string      `json:"head_sha"`
	CallbackURL   string      `json:"callback_url"`
	CallbackToken string      `json:"callback_token"`
	Wait          bool        `json:"wait"`
	Timeout       int         `json:"timeout"`
}

// CICDTriggerScan CI/CD 触发扫描
// POST /api/v1/cicd/scan
// Header: X-AICR-Token: aicr_xxx
// Body: { "project_id": "uuid", "scan_type": "full", "wait": false }
func (h *Handler) cicdTriggerScanLegacy(c *gin.Context) {
	token := c.GetString("api_token")
	if token == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "no_token"})
		return
	}

	// 验证 token 并获取用户
	user, err := h.validateAPIToken(token, "scan:trigger")
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid_token", "message": err.Error()})
		return
	}

	var req struct {
		ProjectID string `json:"project_id" binding:"required"`
		ScanType  string `json:"scan_type"`
		Wait      bool   `json:"wait"`    // 是否同步等待结果
		Timeout   int    `json:"timeout"` // 同步等待超时（秒）
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request", "message": err.Error()})
		return
	}

	// 验证项目
	var project models.Project
	if err := h.DB.First(&project, "id = ?", req.ProjectID).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "project_not_found"})
		return
	}
	if !h.canUserAccessProject(user, &project) {
		c.JSON(http.StatusForbidden, gin.H{"error": "forbidden"})
		return
	}

	scanType := req.ScanType
	if scanType == "" {
		scanType = "full"
	}

	submissionCtx, releaseSubmission, admitted := beginScanSubmission(c)
	if !admitted {
		return
	}
	defer releaseSubmission()
	task := models.ScanTask{
		ProjectID: req.ProjectID,
		UserID:    user.ID,
		Status:    "pending",
		ScanType:  scanType,
	}

	if err := h.DB.Create(&task).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "create_error"})
		return
	}

	// 异步启动扫描
	taskCopy := task
	if err := scan.EnqueueScan(h.DB, &taskCopy, submissionCtx); err != nil {
		if respondScanSubmissionPaused(c, err) {
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "queue_error", "message": err.Error()})
		return
	}
	releaseSubmission()

	// 如果需要同步等待
	if req.Wait {
		timeout := req.Timeout
		if timeout <= 0 {
			timeout = 600 // 默认10分钟
		}
		deadline := time.Now().Add(time.Duration(timeout) * time.Second)

		for time.Now().Before(deadline) {
			h.DB.First(&task, "id = ?", task.ID)
			if isTerminalScanStatus(task.Status) {
				break
			}
			time.Sleep(3 * time.Second)
		}

		c.JSON(http.StatusOK, gin.H{
			"scan_id":  task.ID,
			"status":   task.Status,
			"findings": task.Findings,
			"summary": gin.H{
				"critical": task.Critical,
				"high":     task.High,
				"medium":   task.Medium,
				"low":      task.Low,
			},
		})
		return
	}

	c.JSON(http.StatusAccepted, gin.H{
		"scan_id": task.ID,
		"status":  "pending",
		"message": "Scan started. Use GET /api/v1/cicd/scan/:id to check status.",
	})
}

// CICDGetScanStatus 查询扫描状态
// GET /api/v1/cicd/scan/:id
func (h *Handler) CICDGetScanStatus(c *gin.Context) {
	token := c.GetString("api_token")
	user, err := h.validateAPIToken(token, "scan:read")
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid_token"})
		return
	}

	id := c.Param("id")
	var task models.ScanTask
	if err := h.DB.Preload("Project").First(&task, "id = ?", id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return
	}

	// 验证权限
	if !h.canUserAccessProject(user, task.Project) {
		c.JSON(http.StatusForbidden, gin.H{"error": "forbidden"})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"scan_id":       task.ID,
		"project":       task.Project.Name,
		"status":        task.Status,
		"scan_type":     task.ScanType,
		"total_files":   task.TotalFiles,
		"scanned_files": task.ScannedFiles,
		"findings":      task.Findings,
		"summary": gin.H{
			"critical": task.Critical,
			"high":     task.High,
			"medium":   task.Medium,
			"low":      task.Low,
			"info":     task.Info,
		},
		"started_at":   task.StartedAt,
		"completed_at": task.CompletedAt,
		"error":        task.ErrorMsg,
	})
}

// CICDGetFindings 获取扫描发现
// GET /api/v1/cicd/scan/:id/findings
func (h *Handler) CICDGetFindings(c *gin.Context) {
	token := c.GetString("api_token")
	user, err := h.validateAPIToken(token, "finding:read", "scan:read")
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid_token"})
		return
	}

	id := c.Param("id")
	severity := c.Query("severity")

	var task models.ScanTask
	if err := h.DB.Preload("Project").First(&task, "id = ?", id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return
	}

	if !h.canUserAccessProject(user, task.Project) {
		c.JSON(http.StatusForbidden, gin.H{"error": "forbidden"})
		return
	}

	query := h.DB.Model(&models.Finding{}).Where("scan_task_id = ?", id)
	if strings.EqualFold(c.Query("include_review"), "true") {
		query = applyActiveFindingScope(query, "")
	} else {
		query = applyFormalFindingScope(query, "")
	}
	if severity != "" {
		query = query.Where("severity = ?", severity)
	}

	var findings []models.Finding
	query.Order("severity DESC").Find(&findings)

	c.JSON(http.StatusOK, gin.H{
		"scan_id":  id,
		"findings": findings,
		"total":    len(findings),
	})
}

// CICDRegisterCallback 注册扫描完成回调
// POST /api/v1/cicd/scan/:id/callback
// Body: { "url": "https://ci.example.com/callback", "token": "secret" }
func (h *Handler) cicdRegisterCallbackLegacy(c *gin.Context) {
	token := c.GetString("api_token")
	user, err := h.validateAPIToken(token, "scan:trigger")
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid_token"})
		return
	}

	id := c.Param("id")
	var task models.ScanTask
	if err := h.DB.Preload("Project").First(&task, "id = ?", id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return
	}

	if !h.canUserAccessProject(user, task.Project) {
		c.JSON(http.StatusForbidden, gin.H{"error": "forbidden"})
		return
	}

	var req struct {
		URL   string `json:"url" binding:"required,url"`
		Token string `json:"token"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request"})
		return
	}

	if err := h.saveCICDCallback(id, req.URL, req.Token); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_callback", "message": err.Error()})
		return
	}
	if isTerminalScanStatus(task.Status) {
		go h.dispatchCICDCallback(id)
	} else {
		go h.waitAndDispatchCICDCallback(id)
	}

	c.JSON(http.StatusOK, gin.H{
		"message": "callback registered",
		"url":     req.URL,
	})
}

// validateAPIToken 验证 API Token 并返回用户
func (h *Handler) validateAPIToken(token string, requiredScopes ...string) (*models.User, error) {
	// 哈希 token 进行查找
	hashed := hashSHA256(token)

	var apiToken models.APIToken
	if err := h.DB.Where("token_hash = ? AND is_active = ?", hashed, true).First(&apiToken).Error; err != nil {
		if err == gorm.ErrRecordNotFound {
			return nil, fmt.Errorf("token not found or inactive")
		}
		return nil, err
	}

	// 检查过期
	if apiToken.ExpiresAt != nil && apiToken.ExpiresAt.Before(time.Now()) {
		return nil, fmt.Errorf("token expired")
	}

	// 更新最后使用时间
	if len(requiredScopes) > 0 && !apiTokenAllowsScope(apiToken.Scopes, requiredScopes...) {
		return nil, fmt.Errorf("insufficient token scope")
	}

	now := time.Now()
	h.DB.Model(&apiToken).Update("last_used_at", now)

	// 获取用户
	var user models.User
	if err := h.DB.First(&user, "id = ?", apiToken.UserID).Error; err != nil {
		return nil, fmt.Errorf("user not found")
	}

	if !user.IsActive {
		return nil, fmt.Errorf("user disabled")
	}

	return &user, nil
}

func apiTokenAllowsScope(raw string, requiredScopes ...string) bool {
	if len(requiredScopes) == 0 {
		return true
	}
	scopes := parseAPITokenScopes(raw)
	for _, required := range requiredScopes {
		for _, scope := range scopes {
			if scope == required {
				return true
			}
		}
	}
	return false
}

// Suppress unused import
var _ = sha256.New
var _ = hex.EncodeToString
