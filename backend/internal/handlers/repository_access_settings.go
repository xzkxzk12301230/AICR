package handlers

import (
	"encoding/json"
	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/reponet"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm/clause"
	"net/http"
	"time"
)

func (h *Handler) GetRepositoryAccessSettings(c *gin.Context) {
	if !requireSecurityAdministrator(c) {
		return
	}
	s, err := reponet.ReadSettings(c.Request.Context(), h.DB)
	if err != nil {
		c.JSON(503, gin.H{"error": "repository_policy_unavailable", "message": "无法读取 Git 访问策略，请检查数据库或历史配置"})
		return
	}
	c.JSON(http.StatusOK, s)
}
func (h *Handler) UpdateRepositoryAccessSettings(c *gin.Context) {
	if !requireSecurityAdministrator(c) {
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 128*1024)
	var req struct {
		Entries *[]reponet.Entry `json:"entries"`
	}
	if c.ShouldBindJSON(&req) != nil || req.Entries == nil {
		c.JSON(400, gin.H{"error": "invalid_request", "message": "请提供 entries 数组；空数组表示清空白名单"})
		return
	}
	s := reponet.Settings{Entries: *req.Entries}
	if err := reponet.ValidateSettings(&s); err != nil {
		c.JSON(400, gin.H{"error": "invalid_policy", "message": err.Error()})
		return
	}
	raw, _ := json.Marshal(s)
	row := models.SystemSetting{Key: reponet.SettingsKey, Value: string(raw), Category: "repository_access", UpdatedAt: time.Now()}
	err := h.DB.WithContext(c.Request.Context()).Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "key"}}, DoUpdates: clause.AssignmentColumns([]string{"value", "category", "updated_at"})}).Create(&row).Error
	if err != nil {
		c.JSON(500, gin.H{"error": "save_failed", "message": "Git 白名单保存失败，原配置未被替换"})
		return
	}
	h.recordAuditLogWithDetail(c.GetString("user_id"), "update_repository_access", "settings", reponet.SettingsKey, c, s)
	c.JSON(200, s)
}
