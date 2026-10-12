// Package handlers - Git 平台凭证管理（每用户独立，加密存储）
package handlers

import (
	"net/http"
	"strings"

	"github.com/aicr/platform/internal/config"
	"github.com/aicr/platform/internal/middleware"
	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/pkg/crypto"
	"github.com/gin-gonic/gin"
)

// gitCredentialEncryptionKey 获取加密密钥（使用 JWT Secret 派生）
func gitCredentialEncryptionKey() []byte {
	seed := config.Config.EncryptionKey
	if seed == "" {
		seed = config.Config.JWTSecret
	}
	return crypto.DeriveKey("aicr-git-cred:" + seed)
}

// maskToken 脱敏显示 token
func maskToken(token string) string {
	token = strings.TrimSpace(token)
	if token == "" {
		return ""
	}
	if len(token) <= 4 {
		return strings.Repeat("*", len(token))
	}
	if len(token) <= 12 {
		return token[:2] + strings.Repeat("*", len(token)-4) + token[len(token)-2:]
	}
	return token[:4] + "..." + token[len(token)-4:]
}

// ListGitCredentials 获取当前用户的 Git 凭证列表
// GET /api/v1/git-credentials
func (h *Handler) ListGitCredentials(c *gin.Context) {
	userID := middleware.GetUserID(c)
	var creds []models.GitCredential
	h.DB.Where("user_id = ?", userID).Order("platform ASC, created_at DESC").Find(&creds)
	c.JSON(http.StatusOK, gin.H{"items": creds})
}

// CreateGitCredential 创建 Git 凭证
// POST /api/v1/git-credentials
func (h *Handler) CreateGitCredential(c *gin.Context) {
	var req struct {
		Platform string `json:"platform" binding:"required,oneof=github gitlab gitea"`
		Token    string `json:"token" binding:"required"`
		BaseURL  string `json:"base_url"`
		Username string `json:"username"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request", "message": err.Error()})
		return
	}

	userID := middleware.GetUserID(c)

	// 检查是否已存在同平台凭证（每用户每平台一个）
	var count int64
	h.DB.Model(&models.GitCredential{}).Where("user_id = ? AND platform = ?", userID, req.Platform).Count(&count)
	if count > 0 {
		c.JSON(http.StatusConflict, gin.H{"error": "already_exists", "message": "该平台凭证已存在，请编辑或删除后重新添加"})
		return
	}

	// 加密 token
	key := gitCredentialEncryptionKey()
	encrypted, err := crypto.AESEncryptString(key, req.Token)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "encrypt_error", "message": "加密失败"})
		return
	}

	cred := models.GitCredential{
		UserID:         userID,
		Platform:       req.Platform,
		TokenEncrypted: encrypted,
		TokenMasked:    maskToken(req.Token),
		BaseURL:        req.BaseURL,
		Username:       req.Username,
	}

	if err := h.DB.Create(&cred).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "create_error", "message": "创建失败"})
		return
	}

	h.recordAuditLog(userID, "create_git_credential", "git_credential", cred.ID, c)
	c.JSON(http.StatusCreated, cred)
}

// UpdateGitCredential 更新 Git 凭证
// PUT /api/v1/git-credentials/:id
func (h *Handler) UpdateGitCredential(c *gin.Context) {
	id := c.Param("id")
	userID := middleware.GetUserID(c)

	var req struct {
		Token    string `json:"token"`
		BaseURL  string `json:"base_url"`
		Username string `json:"username"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request"})
		return
	}

	// 验证归属权
	var cred models.GitCredential
	if err := h.DB.Where("id = ? AND user_id = ?", id, userID).First(&cred).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found", "message": "凭证不存在或无权操作"})
		return
	}

	updates := map[string]interface{}{
		"base_url": req.BaseURL,
		"username": req.Username,
	}

	// 如果提供了新 token，则更新加密 token
	if req.Token != "" {
		key := gitCredentialEncryptionKey()
		encrypted, err := crypto.AESEncryptString(key, req.Token)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "encrypt_error", "message": "加密失败"})
			return
		}
		updates["token_encrypted"] = encrypted
		updates["token_masked"] = maskToken(req.Token)
	}

	h.DB.Model(&cred).Updates(updates)
	h.recordAuditLog(userID, "update_git_credential", "git_credential", id, c)
	c.JSON(http.StatusOK, gin.H{"message": "已更新"})
}

// TestGitCredential 使用指定仓库地址验证当前 Git 凭证是否能读取远端分支。
// POST /api/v1/git-credentials/:id/test
func (h *Handler) TestGitCredential(c *gin.Context) {
	id := c.Param("id")
	userID := middleware.GetUserID(c)
	var req struct {
		RepoURL string `json:"repo_url" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request", "message": "请填写要验证的仓库地址"})
		return
	}

	var cred models.GitCredential
	if err := h.DB.Where("id = ? AND user_id = ?", id, userID).First(&cred).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found", "message": "凭证不存在或无权操作"})
		return
	}

	token, err := crypto.AESDecryptString(gitCredentialEncryptionKey(), cred.TokenEncrypted)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "decrypt_error", "message": "凭证解密失败，请重新保存 Token 后再试"})
		return
	}
	token = strings.TrimSpace(token)
	if token == "" {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"error": "empty_token", "message": "Token 为空，请重新保存凭证"})
		return
	}
	username := strings.TrimSpace(cred.Username)
	if username == "" {
		username = defaultPreviewGitUsername(cred.Platform)
	}
	result := lookupRemoteGitBranches(cred.Platform, strings.TrimSpace(req.RepoURL), &previewGitAuth{
		Username: username,
		Token:    token,
	})
	branches := uniqueNonEmptyStrings(result.Branches)
	if len(branches) == 0 {
		message := "凭证验证失败：无法读取远端分支，请检查仓库地址、Token 权限和平台 Base URL"
		if detail := result.Message(); detail != "" {
			message += ": " + detail
		}
		c.JSON(http.StatusUnprocessableEntity, gin.H{"error": "credential_test_failed", "message": message})
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": "凭证验证成功", "items": branches, "source": result.Source})
}

// DeleteGitCredential 删除 Git 凭证
// DELETE /api/v1/git-credentials/:id
func (h *Handler) DeleteGitCredential(c *gin.Context) {
	id := c.Param("id")
	userID := middleware.GetUserID(c)

	result := h.DB.Where("id = ? AND user_id = ?", id, userID).Delete(&models.GitCredential{})
	if result.RowsAffected == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found", "message": "凭证不存在或无权操作"})
		return
	}

	h.recordAuditLog(userID, "delete_git_credential", "git_credential", id, c)
	c.JSON(http.StatusOK, gin.H{"message": "已删除"})
}
