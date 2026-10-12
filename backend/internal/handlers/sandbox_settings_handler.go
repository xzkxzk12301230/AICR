package handlers

import (
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/aicr/platform/internal/config"
	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/sandbox"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

const (
	sandboxTimeoutSettingKey      = "sandbox.timeout"
	sandboxRuntimeSettingCategory = "sandbox"
)

type updateSandboxSettingsRequest struct {
	Timeout int `json:"timeout"`
}

func applyStoredSandboxSettings(db *gorm.DB) error {
	var setting models.SystemSetting
	if err := db.First(&setting, "key = ?", sandboxTimeoutSettingKey).Error; err != nil {
		if err == gorm.ErrRecordNotFound {
			return nil
		}
		return err
	}
	timeout, err := strconv.Atoi(setting.Value)
	if err != nil {
		return fmt.Errorf("parse sandbox timeout: %w", err)
	}
	if err := sandbox.ValidateTimeout(timeout); err != nil {
		return err
	}
	config.Config.SandboxTimeout = timeout
	return nil
}

// UpdateSandboxSettings persists and hot-applies sandbox runtime settings.
func (h *Handler) UpdateSandboxSettings(c *gin.Context) {
	var req updateSandboxSettingsRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request"})
		return
	}
	if err := sandbox.ValidateTimeout(req.Timeout); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_sandbox_timeout", "message": err.Error()})
		return
	}
	setting := models.SystemSetting{
		Key:       sandboxTimeoutSettingKey,
		Value:     strconv.Itoa(req.Timeout),
		Category:  sandboxRuntimeSettingCategory,
		UpdatedAt: time.Now(),
	}
	if err := h.DB.Save(&setting).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "save_sandbox_settings_failed"})
		return
	}
	manager := sandbox.DefaultManager()
	if err := manager.SetTimeout(req.Timeout); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "apply_sandbox_settings_failed", "message": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"success":         true,
		"timeout":         manager.Timeout(),
		"timeout_min":     sandbox.MinTimeoutSeconds,
		"timeout_max":     sandbox.MaxTimeoutSeconds,
		"effective_scope": "subsequent_commands",
	})
}
