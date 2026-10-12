package handlers

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/aicr/platform/internal/config"
	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/auth"
	"github.com/gin-gonic/gin"
)

const (
	email2FACategory    = "email_2fa"
	email2FAExpiry      = 5 * time.Minute
	email2FAMaxAttempts = 5
)

type email2FAChallenge struct {
	CodeHash  string    `json:"code_hash"`
	ExpiresAt time.Time `json:"expires_at"`
	Attempts  int       `json:"attempts"`
}

func (h *Handler) SendEmail2FA(c *gin.Context) {
	var req Email2FARequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request", "message": err.Error()})
		return
	}
	if !config.Config.Auth2FAEnabled || !config.Config.AuthEmail2FAEnabled {
		c.JSON(http.StatusBadRequest, gin.H{"error": "email_2fa_disabled", "message": "邮件验证码未启用"})
		return
	}

	var user models.User
	if err := h.DB.Where("email = ?", req.Email).First(&user).Error; err != nil || !user.IsActive {
		c.JSON(http.StatusOK, gin.H{"message": "验证码已发送"})
		return
	}

	code := auth.GenerateEmailCode()
	if err := h.saveEmail2FAChallenge(req.Email, code); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "challenge_error", "message": "验证码生成失败"})
		return
	}

	body := fmt.Sprintf("您的验证码是: %s\n\n验证码有效期为 5 分钟。", code)
	if err := sendEmail(req.Email, "AICR 双因子验证码", body); err != nil {
		h.deleteEmail2FAChallenge(req.Email)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "email_error", "message": "邮件发送失败"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "验证码已发送"})
}

func (h *Handler) VerifyEmail2FA(c *gin.Context) {
	var req Email2FAVerifyRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request", "message": err.Error()})
		return
	}

	ok, err := h.verifyEmail2FAChallenge(req.Email, req.Code)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "challenge_error", "message": "验证码校验失败"})
		return
	}
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid_code", "message": "验证码无效或已过期"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "验证成功"})
}

func (h *Handler) saveEmail2FAChallenge(email, code string) error {
	challenge := email2FAChallenge{
		CodeHash:  hashEmail2FACode(email, code),
		ExpiresAt: time.Now().Add(email2FAExpiry),
		Attempts:  0,
	}
	raw, err := json.Marshal(challenge)
	if err != nil {
		return err
	}
	return h.DB.Save(&models.SystemSetting{
		Key:       email2FASettingKey(email),
		Value:     string(raw),
		Category:  email2FACategory,
		UpdatedAt: time.Now(),
	}).Error
}

func (h *Handler) verifyEmail2FAChallenge(email, code string) (bool, error) {
	key := email2FASettingKey(email)
	var setting models.SystemSetting
	if err := h.DB.First(&setting, "key = ?", key).Error; err != nil {
		return false, nil
	}

	var challenge email2FAChallenge
	if err := json.Unmarshal([]byte(setting.Value), &challenge); err != nil {
		_ = h.DB.Delete(&models.SystemSetting{}, "key = ?", key).Error
		return false, err
	}

	if time.Now().After(challenge.ExpiresAt) {
		_ = h.DB.Delete(&models.SystemSetting{}, "key = ?", key).Error
		return false, nil
	}

	expected := hashEmail2FACode(email, code)
	if hmac.Equal([]byte(expected), []byte(challenge.CodeHash)) {
		_ = h.DB.Delete(&models.SystemSetting{}, "key = ?", key).Error
		return true, nil
	}

	challenge.Attempts++
	if challenge.Attempts >= email2FAMaxAttempts {
		_ = h.DB.Delete(&models.SystemSetting{}, "key = ?", key).Error
		return false, nil
	}
	raw, err := json.Marshal(challenge)
	if err != nil {
		return false, err
	}
	setting.Value = string(raw)
	setting.UpdatedAt = time.Now()
	return false, h.DB.Save(&setting).Error
}

func (h *Handler) deleteEmail2FAChallenge(email string) {
	_ = h.DB.Delete(&models.SystemSetting{}, "key = ?", email2FASettingKey(email)).Error
}

func email2FASettingKey(email string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(email))))
	return "email_2fa." + hex.EncodeToString(sum[:])[:32]
}

func hashEmail2FACode(email, code string) string {
	normalized := strings.ToLower(strings.TrimSpace(email))
	seed := fmt.Sprintf("%s:%s:%s", normalized, strings.TrimSpace(code), config.Config.JWTSecret)
	sum := sha256.Sum256([]byte(seed))
	return hex.EncodeToString(sum[:])
}
