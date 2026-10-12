package handlers

import (
	"net/http"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/auth"
	"github.com/gin-gonic/gin"
)

func (h *Handler) Disable2FA(c *gin.Context) {
	var req struct {
		Code string `json:"code" binding:"required,len=6"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request", "message": err.Error()})
		return
	}

	userID := c.GetString("user_id")
	var user models.User
	if err := h.DB.First(&user, "id = ?", userID).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return
	}
	if !user.TOTPEnabled || user.TOTPSecret == "" {
		c.JSON(http.StatusOK, gin.H{"message": "双因子认证已禁用", "enabled": false})
		return
	}
	if !auth.ValidateTOTP(user.TOTPSecret, req.Code) {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid_code", "message": "验证码错误"})
		return
	}

	if err := h.DB.Model(&user).Updates(map[string]interface{}{
		"totp_enabled": false,
		"totp_secret":  "",
	}).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "update_error"})
		return
	}

	h.recordAuditLog(user.ID, "disable_2fa", "user", user.ID, c)
	c.JSON(http.StatusOK, gin.H{"message": "双因子认证已禁用", "enabled": false})
}
