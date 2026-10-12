package handlers

import (
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/aicr/platform/internal/services/auth"
	"github.com/gin-gonic/gin"
)

func (h *Handler) reserveAuthentication(c *gin.Context, scope, value string, limit int, window time.Duration) bool {
	result, err := auth.ReserveLoginAttempt(c.Request.Context(), h.DB, auth.LoginBucketKey(scope, value), limit, window)
	if err != nil {
		// Do not silently disable protection when the shared store is unavailable.
		c.Header("Retry-After", "30")
		c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{"error": "authentication_temporarily_unavailable", "message": "认证保护服务暂不可用，请稍后重试。"})
		return false
	}
	if result.Attempts > limit {
		c.Header("Retry-After", strconv.Itoa(result.WaitSeconds))
		c.AbortWithStatusJSON(http.StatusTooManyRequests, gin.H{"error": "login_rate_limited", "message": "登录尝试过于频繁，请稍后重试。", "retry_after_seconds": result.WaitSeconds})
		return false
	}
	return true
}

func (h *Handler) admitLogin(c *gin.Context, identifier string) bool {
	ip := auth.LoginClientIP(c.Request, os.Getenv("AICR_AUTH_TRUSTED_PROXY_CIDRS"))
	return h.reserveAuthentication(c, "ip", ip, 30, time.Minute) && h.reserveAuthentication(c, "identifier", identifier, 5, 15*time.Minute)
}

func (h *Handler) admitAccountLogin(c *gin.Context, userID string) bool {
	return h.reserveAuthentication(c, "account", userID, 5, 15*time.Minute)
}
