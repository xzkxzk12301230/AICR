// Package handlers - 认证相关处理器
package handlers

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/smtp"
	"strings"

	"github.com/aicr/platform/internal/config"
	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/auth"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

// ==================== 请求/响应结构 ====================

type LoginRequest struct {
	Email    string `json:"email" binding:"required"` // 支持邮箱或用户名
	Password string `json:"password" binding:"required"`
	TOTPCode string `json:"totp_code"` // 如果启用了 TOTP
}

type RegisterRequest struct {
	Email    string `json:"email" binding:"required,email"`
	Username string `json:"username" binding:"required,min=3,max=50"`
	Password string `json:"password" binding:"required,min=8"`
	FullName string `json:"full_name" binding:"required"`
	// DepartmentID is required: a self-registered account always belongs to
	// a department so its dept_admin can enable and manage it.
	DepartmentID string `json:"department_id" binding:"required"`
}

type TokenResponse struct {
	AccessToken  string    `json:"access_token"`
	RefreshToken string    `json:"refresh_token"`
	TokenType    string    `json:"token_type"`
	ExpiresIn    int       `json:"expires_in"`
	User         *UserInfo `json:"user"`
}

type UserInfo struct {
	ID           string  `json:"id"`
	Email        string  `json:"email"`
	Username     string  `json:"username"`
	FullName     string  `json:"full_name"`
	Phone        string  `json:"phone"`
	Role         string  `json:"role"`
	DepartmentID *string `json:"department_id"`
	AvatarURL    string  `json:"avatar_url"`
	TOTPEnabled  bool    `json:"totp_enabled"`
}

type TOTPSetupResponse struct {
	Secret string `json:"secret"`
	URI    string `json:"uri"` // otpauth:// URI for QR code
}

type Email2FARequest struct {
	Email string `json:"email" binding:"required,email"`
}

type Email2FAVerifyRequest struct {
	Email string `json:"email" binding:"required,email"`
	Code  string `json:"code" binding:"required,len=6"`
}

// ==================== 本地认证 ====================

// Login 本地登录
func (h *Handler) Login(c *gin.Context) {
	var req LoginRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request", "message": err.Error()})
		return
	}
	if !config.Config.AuthLocalEnabled {
		c.JSON(http.StatusBadRequest, gin.H{"error": "local_auth_disabled", "message": "本地认证未启用"})
		return
	}

	// 支持邮箱或用户名登录
	if !h.admitLogin(c, req.Email) {
		return
	}
	var user models.User
	result := h.DB.Where("email = ? OR username = ?", req.Email, req.Email).First(&user)
	if result.Error != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid_credentials", "message": "账号或密码错误"})
		return
	}

	if !h.admitAccountLogin(c, user.ID) {
		return
	}
	if !user.IsActive {
		c.JSON(http.StatusForbidden, gin.H{"error": "account_disabled", "message": "账户已被禁用"})
		return
	}

	// LDAP 用户不通过本地密码登录
	if user.IsLDAP {
		c.JSON(http.StatusBadRequest, gin.H{"error": "ldap_user", "message": "请使用 LDAP 登录"})
		return
	}

	// 检查 admin 是否已设置密码（首次部署场景）
	if user.HashedPassword == "" {
		c.JSON(http.StatusForbidden, gin.H{
			"error":   "setup_required",
			"message": "管理员密码尚未设置，请先完成系统初始化",
			"code":    "SETUP_REQUIRED",
		})
		return
	}

	// 验证密码
	if !auth.CheckPassword(req.Password, user.HashedPassword) {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid_credentials", "message": "账号或密码错误"})
		return
	}

	// 检查 TOTP 双因素（支持 Google Authenticator / Microsoft Authenticator）
	if user.TOTPEnabled {
		if req.TOTPCode == "" {
			c.JSON(http.StatusUnauthorized, gin.H{
				"error":        "totp_required",
				"message":      "请输入双因素验证码",
				"requires_2fa": true,
			})
			return
		}
		if !auth.ValidateTOTP(user.TOTPSecret, req.TOTPCode) {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid_totp", "message": "双因素验证码错误"})
			return
		}
	}

	// 生成 token
	binding := ""
	if user.TOTPEnabled {
		binding = auth.TOTPBinding(user.TOTPSecret)
	}
	token, refreshToken, err := auth.GenerateVerifiedTokenPair(user.ID, user.Email, user.Role, binding)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "token_error", "message": "生成令牌失败"})
		return
	}

	// 记录审计日志
	h.recordAuditLogWithDetail(user.ID, "login", "auth", "", c, gin.H{
		"email":    user.Email,
		"username": user.Username,
		"role":     user.Role,
		"method":   "local",
	})

	c.JSON(http.StatusOK, TokenResponse{
		AccessToken:  token,
		RefreshToken: refreshToken,
		TokenType:    "bearer",
		ExpiresIn:    config.Config.JWTExpireHours * 3600,
		User:         toUserInfo(&user),
	})
}

// Register 自助注册只创建待管理员启用的成员，不签发会话。
func (h *Handler) Register(c *gin.Context) {
	var req RegisterRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request", "message": err.Error()})
		return
	}
	deptID := strings.TrimSpace(req.DepartmentID)
	if deptID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "department_required", "message": "请选择所属部门"})
		return
	}
	if !h.validateDepartmentID(c, &deptID) {
		return
	}

	// 检查邮箱是否已存在
	var existing models.User
	if result := h.DB.Where("email = ?", req.Email).First(&existing); result.Error == nil {
		c.JSON(http.StatusConflict, gin.H{"error": "email_exists", "message": "邮箱已被注册"})
		return
	}

	// 检查用户名是否已存在
	if result := h.DB.Where("username = ?", req.Username).First(&existing); result.Error == nil {
		c.JSON(http.StatusConflict, gin.H{"error": "username_exists", "message": "用户名已被使用"})
		return
	}

	// 哈希密码
	hashed, err := auth.HashPassword(req.Password)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "hash_error", "message": "密码处理失败"})
		return
	}

	user := models.User{
		Email:          req.Email,
		Username:       req.Username,
		HashedPassword: hashed,
		FullName:       req.FullName,
		Role:           models.RoleMember,
		DepartmentID:   &deptID,
		IsActive:       false,
	}

	if err := h.DB.Create(&user).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "create_error", "message": "创建用户失败"})
		return
	}

	c.JSON(http.StatusCreated, gin.H{
		"status": "pending_approval", "is_active": false,
		"message": "注册成功，请等待超级管理员或所属部门管理员启用账号后登录。",
		"user":    toUserInfo(&user),
	})
}

// ListRegistrationDepartments 公开返回注册表单可选的部门（仅 id 与名称）。
// 本地账号登录关闭时不开放注册，也不返回部门。
func (h *Handler) ListRegistrationDepartments(c *gin.Context) {
	if config.Config != nil && !config.Config.AuthLocalEnabled {
		c.JSON(http.StatusForbidden, gin.H{"error": "registration_disabled", "message": "未开放注册"})
		return
	}
	type item struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	items := []item{}
	if err := h.DB.Model(&models.Department{}).Select("id, name").Order("name ASC").Scan(&items).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "list_failed"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items})
}

// GetCurrentUser 获取当前用户信息
func (h *Handler) GetCurrentUser(c *gin.Context) {
	userID := c.GetString("user_id")
	var user models.User
	if err := h.DB.First(&user, "id = ?", userID).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found", "message": "用户不存在"})
		return
	}
	c.JSON(http.StatusOK, toUserInfo(&user))
}

// UpdateCurrentUser 更新当前用户信息
func (h *Handler) UpdateCurrentUser(c *gin.Context) {
	userID := c.GetString("user_id")
	var user models.User
	if err := h.DB.First(&user, "id = ?", userID).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found", "message": "用户不存在"})
		return
	}

	var updates struct {
		FullName  string `json:"full_name"`
		Phone     string `json:"phone"`
		AvatarURL string `json:"avatar_url"`
	}
	if err := c.ShouldBindJSON(&updates); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request", "message": err.Error()})
		return
	}

	h.DB.Model(&user).Updates(map[string]interface{}{
		"full_name":  updates.FullName,
		"phone":      updates.Phone,
		"avatar_url": updates.AvatarURL,
	})
	user.FullName = updates.FullName
	user.Phone = updates.Phone
	user.AvatarURL = updates.AvatarURL

	c.JSON(http.StatusOK, toUserInfo(&user))
}

// ChangePassword 修改密码
func (h *Handler) ChangePassword(c *gin.Context) {
	userID := c.GetString("user_id")
	var req struct {
		OldPassword string `json:"old_password" binding:"required"`
		NewPassword string `json:"new_password" binding:"required,min=8"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request", "message": err.Error()})
		return
	}

	var user models.User
	if err := h.DB.First(&user, "id = ?", userID).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found", "message": "用户不存在"})
		return
	}

	if !auth.CheckPassword(req.OldPassword, user.HashedPassword) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "wrong_password", "message": "原密码错误"})
		return
	}

	hashed, _ := auth.HashPassword(req.NewPassword)
	h.DB.Model(&user).Update("hashed_password", hashed)

	c.JSON(http.StatusOK, gin.H{"message": "密码修改成功"})
}

// Logout 退出登录。JWT 是无状态令牌，服务端提供一致接口，前端负责清理本地 token。
func (h *Handler) Logout(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"message": "已退出登录"})
}

// RefreshToken 刷新令牌
func (h *Handler) RefreshToken(c *gin.Context) {
	var req struct {
		RefreshToken string `json:"refresh_token" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request", "message": err.Error()})
		return
	}

	claims, err := auth.ParseRefreshToken(strings.TrimSpace(req.RefreshToken))
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid_refresh_token", "message": err.Error()})
		return
	}

	var user models.User
	if err := h.DB.First(&user, "id = ?", claims.UserID).Error; err != nil || !user.IsActive {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "account_unavailable"})
		return
	}

	if user.TOTPEnabled && (claims.TOTPBinding == "" || claims.TOTPBinding != auth.TOTPBinding(user.TOTPSecret)) {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "totp_reauthentication_required", "message": "请重新登录并验证双因素验证码"})
		return
	}
	token, refreshToken, err := auth.GenerateVerifiedTokenPair(user.ID, user.Email, user.Role, claims.TOTPBinding)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "token_error"})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"access_token":  token,
		"refresh_token": refreshToken,
		"token_type":    "bearer",
		"expires_in":    config.Config.JWTExpireHours * 3600,
		"user":          toUserInfo(&user),
	})
}

// ==================== TOTP 双因素认证 ====================

// SetupTOTP 设置 TOTP（生成密钥和二维码 URI）
func (h *Handler) SetupTOTP(c *gin.Context) {
	userID := c.GetString("user_id")
	if userID == "" {
		// 未认证的请求，可能是登录前设置，使用请求中的 email
		var req struct {
			Email string `json:"email" binding:"required,email"`
		}
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request", "message": err.Error()})
			return
		}

		secret, err := auth.GenerateTOTPSecret()
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "secret_error"})
			return
		}

		uri := auth.GenerateTOTPURI(secret, req.Email, "AICR")
		c.JSON(http.StatusOK, TOTPSetupResponse{Secret: secret, URI: uri})
		return
	}

	// 已认证用户，保存密钥
	var user models.User
	if err := h.DB.First(&user, "id = ?", userID).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return
	}

	if user.TOTPEnabled && user.TOTPSecret != "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "already_setup", "message": "TOTP已启用，如需重新设置请先禁用"})
		return
	}

	secret, err := auth.GenerateTOTPSecret()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "secret_error"})
		return
	}

	// 暂存密钥（用户验证后才启用）
	if err := h.DB.Model(&user).Update("totp_secret", secret).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "update_error", "message": "保存双因素密钥失败"})
		return
	}

	uri := auth.GenerateTOTPURI(secret, user.Email, "AICR")
	c.JSON(http.StatusOK, TOTPSetupResponse{Secret: secret, URI: uri})
}

// VerifyTOTP 验证 TOTP 码并启用双因素
func (h *Handler) VerifyTOTP(c *gin.Context) {
	var req struct {
		Email  string `json:"email"`
		Code   string `json:"code" binding:"required,len=6"`
		Enable bool   `json:"enable"` // 是否启用
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request", "message": err.Error()})
		return
	}

	var user models.User
	userID := c.GetString("user_id")
	if userID != "" {
		if err := h.DB.First(&user, "id = ?", userID).Error; err != nil {
			c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
			return
		}
	} else if req.Email != "" {
		if err := h.DB.Where("email = ?", req.Email).First(&user).Error; err != nil {
			c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
			return
		}
	} else {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request", "message": "email is required"})
		return
	}

	if user.ID == "" {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return
	}

	if user.TOTPSecret == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "not_setup", "message": "请先设置 TOTP"})
		return
	}

	if !auth.ValidateTOTP(user.TOTPSecret, req.Code) {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid_code", "message": "验证码错误"})
		return
	}

	if req.Enable {
		if err := h.DB.Model(&user).Update("totp_enabled", true).Error; err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "update_error", "message": "启用双因素认证失败"})
			return
		}
		user.TOTPEnabled = true
	}

	c.JSON(http.StatusOK, gin.H{"message": "验证成功", "enabled": req.Enable})
}

// ==================== 邮件双因素认证 ====================

// SendEmail2FA 发送邮件验证码
func (h *Handler) sendEmail2FALegacy(c *gin.Context) {
	var req Email2FARequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request", "message": err.Error()})
		return
	}

	// 检查用户是否存在
	var user models.User
	if err := h.DB.Where("email = ?", req.Email).First(&user).Error; err != nil {
		// 不暴露用户是否存在
		c.JSON(http.StatusOK, gin.H{"message": "验证码已发送"})
		return
	}

	// 生成验证码
	code := auth.GenerateEmailCode()

	// legacy handler; active implementation stores a hashed challenge with expiry.

	// 发送邮件
	if err := sendEmail(req.Email, "AICR 双因素验证码", fmt.Sprintf("您的验证码是: %s\n\n验证码有效期为5分钟。", code)); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "email_error", "message": "邮件发送失败"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "验证码已发送"})
}

// VerifyEmail2FA 验证邮件验证码
func (h *Handler) verifyEmail2FALegacy(c *gin.Context) {
	var req Email2FAVerifyRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request", "message": err.Error()})
		return
	}

	// legacy handler; active implementation verifies the stored hashed challenge.
	c.JSON(http.StatusOK, gin.H{"message": "验证成功"})
}

// ==================== LDAP 认证 ====================

// LDAPLogin LDAP 登录
func (h *Handler) ldapLoginLegacy(c *gin.Context) {
	var req LoginRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request", "message": err.Error()})
		return
	}

	if !config.Config.AuthLDAPEnabled {
		c.JSON(http.StatusBadRequest, gin.H{"error": "ldap_disabled", "message": "LDAP 认证未启用"})
		return
	}

	// LDAP 认证逻辑
	if !h.admitLogin(c, req.Email) {
		return
	}
	// 1. 连接 LDAP 服务器
	// 2. 使用用户凭据绑定
	// 3. 搜索用户信息
	// 4. 如果认证成功，查找或创建本地用户记录
	ldapOK := authenticateLDAP(req.Email, req.Password)
	if !ldapOK {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid_credentials", "message": "LDAP 认证失败"})
		return
	}

	// 查找或创建用户
	var user models.User
	result := h.DB.Where("email = ?", req.Email).First(&user)
	if result.Error == gorm.ErrRecordNotFound {
		// 创建 LDAP 用户
		user = models.User{
			Email:    req.Email,
			Username: strings.Split(req.Email, "@")[0],
			FullName: req.Email,
			Role:     models.RoleMember,
			IsActive: false,
			IsLDAP:   true,
		}
		if err := h.DB.Create(&user).Error; err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "create_error"})
			return
		}
	} else if result.Error != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "db_error"})
		return
	} else if !user.IsLDAP {
		c.JSON(http.StatusConflict, gin.H{"error": "local_account_conflict", "message": "该账号为本地账号，不能通过 LDAP 登录"})
		return
	}

	if !user.IsActive {
		c.JSON(http.StatusForbidden, gin.H{"error": "account_disabled"})
		return
	}

	if !h.admitAccountLogin(c, user.ID) || !requireAccountTOTP(c, user, req.TOTPCode) {
		return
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
	c.JSON(http.StatusOK, TokenResponse{
		AccessToken:  token,
		RefreshToken: refreshToken,
		TokenType:    "bearer",
		ExpiresIn:    config.Config.JWTExpireHours * 3600,
		User:         toUserInfo(&user),
	})
}

// authenticateLDAP 执行 LDAP 认证
func authenticateLDAPLegacy(email, password string) bool {
	// Kept only for source-compatibility while routes use LDAPLogin in
	// ldap_login_handler.go and authenticateLDAP in ldap_client.go.
	return false
}

func toUserInfo(u *models.User) *UserInfo {
	return &UserInfo{
		ID:           u.ID,
		Email:        u.Email,
		Username:     u.Username,
		FullName:     u.FullName,
		Phone:        u.Phone,
		Role:         u.Role,
		DepartmentID: u.DepartmentID,
		AvatarURL:    u.AvatarURL,
		TOTPEnabled:  u.TOTPEnabled,
	}
}

// recordAuditLog 记录审计日志
func (h *Handler) recordAuditLog(userID, action, resource, resID string, c *gin.Context) {
	h.recordAuditLogWithDetail(userID, action, resource, resID, c, nil)
}

func (h *Handler) recordAuditLogWithDetail(userID, action, resource, resID string, c *gin.Context, detail interface{}) {
	detailJSON := "{}"
	if detail != nil {
		if raw, err := json.Marshal(detail); err == nil && json.Valid(raw) {
			detailJSON = string(raw)
		}
	}
	entry := models.AuditLog{
		UserID:    userID,
		Action:    action,
		Resource:  resource,
		ResID:     resID,
		Detail:    detailJSON,
		IP:        c.ClientIP(),
		UserAgent: c.Request.UserAgent(),
	}
	if err := h.DB.Create(&entry).Error; err != nil {
		log.Printf("[Audit] write failed action=%s resource=%s res_id=%s: %v", action, resource, resID, err)
		return
	}
	c.Set("audit_logged", true)
}

// sendEmail 发送邮件
func sendEmail(to, subject, body string) error {
	if config.Config.SMTPHost == "" {
		return fmt.Errorf("SMTP not configured")
	}
	from := config.Config.SMTPFrom
	if from == "" {
		from = config.Config.SMTPUser
	}

	addr := fmt.Sprintf("%s:%d", config.Config.SMTPHost, config.Config.SMTPPort)
	var smtpAuth smtp.Auth
	if config.Config.SMTPUser != "" {
		smtpAuth = smtp.PlainAuth("", config.Config.SMTPUser, config.Config.SMTPPassword, config.Config.SMTPHost)
	}

	msg := fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n%s",
		from, to, subject, body)

	// 使用 TLS
	if config.Config.SMTPPort == 465 {
		return sendEmailWithTLS(addr, smtpAuth, from, []string{to}, []byte(msg))
	}

	return smtp.SendMail(addr, smtpAuth, from, []string{to}, []byte(msg))
}

// sendEmailWithTLS 使用 TLS 发送邮件
func sendEmailWithTLS(addr string, auth smtp.Auth, from string, to []string, msg []byte) error {
	host, _, ok := strings.Cut(addr, ":")
	if !ok {
		host = config.Config.SMTPHost
	}
	conn, err := tls.Dial("tcp", addr, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
	if err != nil {
		return err
	}
	defer conn.Close()

	client, err := smtp.NewClient(conn, host)
	if err != nil {
		return err
	}
	defer client.Quit()

	if auth != nil {
		if err := client.Auth(auth); err != nil {
			return err
		}
	}
	if err := client.Mail(from); err != nil {
		return err
	}
	for _, recipient := range to {
		if err := client.Rcpt(recipient); err != nil {
			return err
		}
	}
	writer, err := client.Data()
	if err != nil {
		return err
	}
	if _, err := writer.Write(msg); err != nil {
		_ = writer.Close()
		return err
	}
	return writer.Close()
}

// Suppress unused import warning
var _ = tls.Config{}
