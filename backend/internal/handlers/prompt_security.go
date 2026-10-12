package handlers

import (
	"github.com/aicr/platform/internal/middleware"
	"github.com/aicr/platform/internal/models"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
	"net/http"
)

type promptUpdateRequest struct {
	Name        *string `json:"name"`
	Description *string `json:"description"`
	Category    *string `json:"category"`
	Content     *string `json:"content"`
	Language    *string `json:"language"`
	IsActive    *bool   `json:"is_active"`
	IsDefault   *bool   `json:"is_default"`
}

func promptUpdateFields(req promptUpdateRequest, tpl *models.PromptTemplate) map[string]interface{} {
	updates := map[string]interface{}{}
	for _, field := range []struct {
		key   string
		value *string
		dest  *string
	}{
		{"name", req.Name, &tpl.Name}, {"description", req.Description, &tpl.Description},
		{"category", req.Category, &tpl.Category}, {"content", req.Content, &tpl.Content}, {"language", req.Language, &tpl.Language},
	} {
		if field.value != nil {
			*field.dest = *field.value
			updates[field.key] = *field.value
		}
	}
	if req.IsActive != nil {
		tpl.IsActive = *req.IsActive
		updates["is_active"] = *req.IsActive
	}
	if req.IsDefault != nil {
		tpl.IsDefault = *req.IsDefault
		updates["is_default"] = *req.IsDefault
	}
	return updates
}

// Templates have global scope, not department or owner scope.
func requirePromptAdministrator(c *gin.Context) bool {
	if middleware.GetUserRole(c) == models.RoleSuperAdmin {
		return true
	}
	c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "forbidden", "message": "只有超级管理员可以修改或测试全局提示词模板。"})
	return false
}

// Serialize every global template mutation, including create/update with
// is_default=true, so concurrent requests cannot install multiple defaults.
func (h *Handler) promptMutation(c *gin.Context, fn func(*gorm.DB) error) bool {
	err := h.DB.WithContext(c.Request.Context()).Transaction(func(tx *gorm.DB) error {
		if err := tx.Exec("SELECT pg_advisory_xact_lock(734821905)").Error; err != nil {
			return err
		}
		return fn(tx)
	})
	if err != nil {
		if err == gorm.ErrRecordNotFound {
			c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		} else {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "template_update_failed", "message": "提示词模板更新失败"})
		}
		return false
	}
	return true
}

func clearOtherPromptDefaults(tx *gorm.DB, tpl models.PromptTemplate) error {
	if !tpl.IsDefault {
		return nil
	}
	return tx.Model(&models.PromptTemplate{}).Where("category = ? AND language = ? AND id <> ?", tpl.Category, tpl.Language, tpl.ID).Update("is_default", false).Error
}
