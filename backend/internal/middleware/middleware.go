// Package middleware 提供 HTTP 中间件
// 包含：License 验证、Setup 检查、JWT 认证、RBAC 权限控制、CORS、审计日志
package middleware

import (
	"encoding/json"
	"log"
	"net/http"
	"strings"

	"github.com/aicr/platform/internal/config"
	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/auth"
	"github.com/aicr/platform/internal/services/license"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

// 允许在未激活/未初始化状态下访问的路径白名单
var publicPaths = map[string]bool{
	"/api/v1/license/status":       true,
	"/api/v1/license/machine-code": true,
	"/api/v1/license/activate":     true,
	"/api/v1/license/upload":       true, // 允许管理员在过期后上传新 License
	"/api/v1/settings/public":      true,
	"/api/v1/setup/status":         true,
	"/api/v1/setup/admin":          true,
	"/api/v1/auth/login":           true, // 允许在过期后登录后台
	"/api/v1/auth/refresh":         true, // 允许客户端在服务重启后恢复已有会话
	"/health":                      true,
	"/":                            true,
}

// isPublicPath 判断是否为公共路径（无需 License 和 Setup）
func isPublicPath(path string) bool {
	return publicPaths[path]
}

// LicenseCheck License 验证中间件
// 在严格模式下，无有效 License 拒绝所有请求（除了激活和初始化相关接口）
func LicenseCheck(licSvc *license.Service) gin.HandlerFunc {
	return func(c *gin.Context) {
		// 允许 license 激活、setup、健康检查等公共接口
		if isPublicPath(c.Request.URL.Path) {
			c.Next()
			return
		}

		if !licSvc.IsValid() {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
				"error":   "license_invalid",
				"message": "License invalid or expired. Please activate with a valid license file.",
				"code":    "LICENSE_REQUIRED",
			})
			return
		}
		c.Next()
	}
}

// SetupCheck 初始化检查中间件
// 如果系统未完成初始化（admin 密码未设置），只允许访问 setup 相关接口
func SetupCheck(db *gorm.DB) gin.HandlerFunc {
	return func(c *gin.Context) {
		// 公共接口放行
		if isPublicPath(c.Request.URL.Path) {
			c.Next()
			return
		}

		// 检查 admin 账号是否已设置密码
		var admin models.User
		result := db.Where("username = ?", "admin").First(&admin)
		if result.Error != nil {
			// admin 不存在，需要初始化
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
				"error":   "setup_required",
				"message": "System initialization required. Please complete the setup.",
				"code":    "SETUP_REQUIRED",
			})
			return
		}

		// admin 密码为空，需要设置
		if admin.HashedPassword == "" {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
				"error":   "setup_required",
				"message": "Administrator password not set. Please complete the initial setup.",
				"code":    "SETUP_REQUIRED",
			})
			return
		}

		c.Next()
	}
}

// RequireFeature 功能权限中间件
func RequireFeature(licSvc *license.Service, feature string) gin.HandlerFunc {
	return func(c *gin.Context) {
		if !licSvc.HasFeature(feature) {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
				"error":   "feature_not_licensed",
				"message": "This feature is not available in your license tier.",
			})
			return
		}
		c.Next()
	}
}

// JWTAuth JWT 认证中间件
func JWTAuth(db *gorm.DB) gin.HandlerFunc {
	return func(c *gin.Context) {
		// 从 Header 获取 token
		authHeader := c.GetHeader("Authorization")
		if authHeader == "" {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
				"error":   "unauthorized",
				"message": "Authorization header is required",
			})
			return
		}

		// 解析 Bearer token
		parts := strings.SplitN(authHeader, " ", 2)
		if len(parts) != 2 || parts[0] != "Bearer" {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
				"error":   "unauthorized",
				"message": "Invalid authorization header format",
			})
			return
		}

		claims, err := auth.ParseAccessToken(parts[1])
		if err != nil {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
				"error":   "unauthorized",
				"message": err.Error(),
			})
			return
		}

		// Do not trust an old JWT after deactivation, deletion or role changes.
		var user models.User
		if db == nil || db.First(&user, "id = ?", claims.UserID).Error != nil || !user.IsActive {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "account_disabled", "message": "账号未启用或会话已失效，请联系管理员。"})
			return
		}
		if user.TOTPEnabled && (claims.TOTPBinding == "" || claims.TOTPBinding != auth.TOTPBinding(user.TOTPSecret)) {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "totp_reauthentication_required", "message": "请重新登录并验证双因素验证码"})
			return
		}
		// 将数据库中的当前权限存入 context
		c.Set("user_id", claims.UserID)
		c.Set("user_email", user.Email)
		c.Set("user_role", user.Role)
		c.Next()
	}
}

// APITokenAuth API Token 认证中间件（用于 CI/CD 集成）
// 支持 X-AICR-Token header
func APITokenAuth() gin.HandlerFunc {
	return func(c *gin.Context) {
		token := c.GetHeader("X-AICR-Token")
		if token == "" {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
				"error":   "unauthorized",
				"message": "API token is required",
			})
			return
		}
		// Token 验证逻辑在 handler 中通过 repository 完成
		c.Set("api_token", token)
		c.Next()
	}
}

// RequireRole 角色权限中间件
// roles: 允许访问的角色列表
func RequireRole(roles ...string) gin.HandlerFunc {
	allowed := make(map[string]bool)
	for _, r := range roles {
		allowed[r] = true
	}

	return func(c *gin.Context) {
		role, exists := c.Get("user_role")
		if !exists {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
				"error":   "unauthorized",
				"message": "Authentication required",
			})
			return
		}

		userRole := role.(string)
		// 超级管理员拥有所有权限
		if userRole == "super_admin" {
			c.Next()
			return
		}

		if !allowed[userRole] {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
				"error":   "forbidden",
				"message": "You don't have permission to perform this action",
			})
			return
		}
		c.Next()
	}
}

// AuditLog records successful mutating API requests that were not logged by a handler.
func AuditLog(db *gorm.DB) gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Next()

		if db == nil || c.GetBool("audit_logged") || !isAuditableMethod(c.Request.Method) {
			return
		}
		status := c.Writer.Status()
		if status >= http.StatusBadRequest {
			return
		}
		userID := GetUserID(c)
		if userID == "" {
			return
		}

		fullPath := c.FullPath()
		if fullPath == "" {
			fullPath = c.Request.URL.Path
		}
		resource, resID := auditResourceFromRequest(c)
		detail, _ := json.Marshal(gin.H{
			"method": c.Request.Method,
			"path":   fullPath,
			"status": status,
		})
		if err := db.Create(&models.AuditLog{
			UserID:    userID,
			Action:    auditAction(c.Request.Method, fullPath),
			Resource:  resource,
			ResID:     resID,
			Detail:    string(detail),
			IP:        c.ClientIP(),
			UserAgent: c.Request.UserAgent(),
		}).Error; err != nil {
			log.Printf("[Audit] write failed action=%s resource=%s res_id=%s: %v", auditAction(c.Request.Method, fullPath), resource, resID, err)
		}
	}
}

func isAuditableMethod(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}

func auditAction(method, path string) string {
	path = strings.Trim(path, "/")
	path = strings.ReplaceAll(path, "/:", "_")
	path = strings.ReplaceAll(path, "/", "_")
	path = strings.ReplaceAll(path, "-", "_")
	if path == "" {
		path = "root"
	}
	return strings.ToLower(method + "_" + path)
}

func auditResourceFromRequest(c *gin.Context) (string, string) {
	fullPath := strings.Trim(c.FullPath(), "/")
	parts := strings.Split(fullPath, "/")
	resource := ""
	for _, part := range parts {
		if part == "" || strings.HasPrefix(part, ":") || part == "api" || part == "v1" {
			continue
		}
		resource = strings.ReplaceAll(part, "-", "_")
		break
	}
	for _, name := range []string{"id", "task_id", "project_id", "finding_id", "repository_id", "case_id"} {
		if value := c.Param(name); value != "" {
			return resource, value
		}
	}
	return resource, ""
}

// CORS 跨域中间件
func CORS() gin.HandlerFunc {
	return func(c *gin.Context) {
		origin := c.Request.Header.Get("Origin")
		allowed := false

		for _, o := range config.Config.CORSOrigins {
			if o == "*" || o == origin {
				allowed = true
				break
			}
		}

		if allowed {
			c.Header("Access-Control-Allow-Origin", origin)
			c.Header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS, PATCH")
			c.Header("Access-Control-Allow-Headers", "Origin, Content-Type, Accept, Authorization, X-AICR-Token")
			c.Header("Access-Control-Allow-Credentials", "true")
			c.Header("Access-Control-Max-Age", "86400")
		}

		if c.Request.Method == "OPTIONS" {
			c.AbortWithStatus(http.StatusNoContent)
			return
		}

		c.Next()
	}
}

// GetUserID 从 context 获取用户 ID
func GetUserID(c *gin.Context) string {
	if v, exists := c.Get("user_id"); exists {
		return v.(string)
	}
	return ""
}

// GetUserRole 从 context 获取用户角色
func GetUserRole(c *gin.Context) string {
	if v, exists := c.Get("user_role"); exists {
		return v.(string)
	}
	return ""
}

// GetUserEmail 从 context 获取用户邮箱
func GetUserEmail(c *gin.Context) string {
	if v, exists := c.Get("user_email"); exists {
		return v.(string)
	}
	return ""
}
