package handlers

import (
	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/auth"
	"github.com/gin-gonic/gin"
	"net/http"
)

func requireSecurityAdministrator(c *gin.Context) bool {
	if c.GetString("user_role") != models.RoleSuperAdmin {
		c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "forbidden", "message": "仅超级管理员可访问系统安全配置"})
		return false
	}
	return true
}

func requireAccountTOTP(c *gin.Context, user models.User, code string) bool {
	if !user.TOTPEnabled {
		return true
	}
	if code == "" {
		c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "totp_required", "requires_2fa": true, "message": "请输入双因素验证码；第三方登录请改用支持验证码的登录方式"})
		return false
	}
	if !auth.ValidateTOTP(user.TOTPSecret, code) {
		c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "invalid_totp", "message": "双因素验证码错误"})
		return false
	}
	return true
}
