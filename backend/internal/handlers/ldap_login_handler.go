package handlers

import (
	"net/http"
	"strings"

	"github.com/aicr/platform/internal/config"
	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/auth"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

// ldapAuthenticate is a seam for tests; production uses authenticateLDAP.
var ldapAuthenticate = authenticateLDAP

type ldapLoginRequest struct {
	Email    string `json:"email"`
	Username string `json:"username"`
	Password string `json:"password" binding:"required"`
	TOTPCode string `json:"totp_code"`
}

func (h *Handler) LDAPLogin(c *gin.Context) {
	var req ldapLoginRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request", "message": err.Error()})
		return
	}
	if !config.Config.AuthLDAPEnabled {
		c.JSON(http.StatusBadRequest, gin.H{"error": "ldap_disabled", "message": "LDAP 认证未启用"})
		return
	}

	identifier := strings.TrimSpace(req.Email)
	if identifier == "" {
		identifier = strings.TrimSpace(req.Username)
	}
	if identifier == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request", "message": "email or username is required"})
		return
	}
	if !h.admitLogin(c, identifier) {
		return
	}
	if !ldapAuthenticate(identifier, req.Password) {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid_credentials", "message": "LDAP 认证失败"})
		return
	}

	var user models.User
	result := h.DB.Where("email = ? OR username = ?", identifier, identifier).First(&user)
	if result.Error == gorm.ErrRecordNotFound {
		username := ldapUsername(identifier)
		user = models.User{
			Email:    identifier,
			Username: username,
			FullName: identifier,
			Role:     models.RoleMember,
			IsActive: false,
			IsLDAP:   true,
		}
		if err := h.DB.Create(&user).Error; err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "create_error", "message": "创建 LDAP 用户失败"})
			return
		}
	} else if result.Error != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "db_error"})
		return
	} else if !user.IsLDAP {
		// A successful LDAP bind only proves control of the directory account.
		// It must never be used to sign in as a same-named local account
		// (e.g. a local super admin), so refuse instead of issuing tokens.
		c.JSON(http.StatusConflict, gin.H{"error": "local_account_conflict", "message": "该账号为本地账号，不能通过 LDAP 登录"})
		return
	}

	if !h.admitAccountLogin(c, user.ID) {
		return
	}
	if !user.IsActive {
		c.JSON(http.StatusForbidden, gin.H{"error": "account_disabled"})
		return
	}
	if user.TOTPEnabled {
		if req.TOTPCode == "" {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "totp_required", "requires_2fa": true})
			return
		}
		if !auth.ValidateTOTP(user.TOTPSecret, req.TOTPCode) {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid_totp", "message": "双因子验证码错误"})
			return
		}
	}

	binding := ""
	if user.TOTPEnabled {
		binding = auth.TOTPBinding(user.TOTPSecret)
	}
	token, refreshToken, err := auth.GenerateVerifiedTokenPair(user.ID, user.Email, user.Role, binding)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "token_error"})
		return
	}
	h.recordAuditLog(user.ID, "ldap_login", "auth", "", c)
	c.JSON(http.StatusOK, TokenResponse{
		AccessToken:  token,
		RefreshToken: refreshToken,
		TokenType:    "bearer",
		ExpiresIn:    config.Config.JWTExpireHours * 3600,
		User:         toUserInfo(&user),
	})
}

func ldapUsername(identifier string) string {
	identifier = strings.TrimSpace(identifier)
	if at := strings.Index(identifier, "@"); at > 0 {
		return identifier[:at]
	}
	if slash := strings.LastIndex(identifier, `\`); slash >= 0 && slash+1 < len(identifier) {
		return identifier[slash+1:]
	}
	return identifier
}
