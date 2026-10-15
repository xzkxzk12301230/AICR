package handlers

import (
	"net/http"
	"strings"
	"time"

	"github.com/aicr/platform/internal/middleware"
	"github.com/aicr/platform/internal/models"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

const (
	defaultTokenRotationGraceDays = 7
	maxTokenRotationGraceDays     = 90
)

// validateTokenProjectIDs checks that every project a token is limited to
// exists and is accessible to the creating user.
func (h *Handler) validateTokenProjectIDs(c *gin.Context, values []string) ([]string, bool) {
	ids := uniqueConfigStrings(values)
	for _, id := range ids {
		var project models.Project
		if err := h.DB.First(&project, "id = ?", id).Error; err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_project_ids", "message": "project not found: " + id})
			return nil, false
		}
		if !h.canAccessProject(c, &project) {
			c.JSON(http.StatusForbidden, gin.H{"error": "forbidden", "message": "no access to project: " + id})
			return nil, false
		}
	}
	return ids, true
}

// RotateAPIToken issues a successor with the same scopes, project limit and
// lineage, and lets the old token keep working for a grace period so the
// consumer can switch without downtime.
// POST /api/v1/api-tokens/:id/rotate  {"grace_days": 7, "expires_days": 90, "name": "..."}
func (h *Handler) RotateAPIToken(c *gin.Context) {
	userID := middleware.GetUserID(c)
	var old models.APIToken
	if err := h.DB.First(&old, "id = ? AND user_id = ?", c.Param("id"), userID).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return
	}
	now := time.Now()
	if !old.IsActive || (old.ExpiresAt != nil && old.ExpiresAt.Before(now)) {
		c.JSON(http.StatusConflict, gin.H{"error": "token_inactive", "message": "只能轮换仍然有效的 Token"})
		return
	}
	var req struct {
		Name        string `json:"name"`
		GraceDays   *int   `json:"grace_days"`
		ExpiresDays *int   `json:"expires_days"`
	}
	if c.Request.ContentLength != 0 {
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request"})
			return
		}
	}
	grace := defaultTokenRotationGraceDays
	if req.GraceDays != nil {
		grace = *req.GraceDays
	}
	if grace < 0 || grace > maxTokenRotationGraceDays {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_grace_days", "message": "grace_days must be between 0 and 90"})
		return
	}
	var expiresAt *time.Time
	switch {
	case req.ExpiresDays != nil && *req.ExpiresDays > 0:
		value := now.AddDate(0, 0, *req.ExpiresDays)
		expiresAt = &value
	case req.ExpiresDays == nil && old.ExpiresAt != nil:
		// Keep the original lifetime.
		value := now.Add(old.ExpiresAt.Sub(old.CreatedAt))
		expiresAt = &value
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = old.Name
	}

	plain := generateAPIToken()
	rotatedFrom := old.ID
	successor := models.APIToken{
		Base:          models.Base{ID: uuid.New().String()},
		UserID:        userID,
		Name:          name,
		TokenHash:     hashToken(plain),
		TokenPrefix:   plain[:12],
		Scopes:        old.Scopes,
		ProjectIDs:    old.ProjectIDs,
		LineageID:     apiTokenLineage(old),
		RotatedFromID: &rotatedFrom,
		ExpiresAt:     expiresAt,
		IsActive:      true,
	}
	oldUpdates := map[string]interface{}{"lineage_id": apiTokenLineage(old)}
	oldExpiry := now.AddDate(0, 0, grace)
	if grace == 0 {
		oldUpdates["is_active"] = false
	} else if old.ExpiresAt == nil || old.ExpiresAt.After(oldExpiry) {
		oldUpdates["expires_at"] = oldExpiry
	}
	if err := h.DB.Transaction(func(tx *gorm.DB) error {
		if err := tx.Create(&successor).Error; err != nil {
			return err
		}
		return tx.Model(&models.APIToken{}).Where("id = ?", old.ID).Updates(oldUpdates).Error
	}); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "rotate_failed"})
		return
	}
	h.recordAuditLog(userID, "rotate_api_token", "api_token", old.ID, c)
	var oldExpiresAt interface{}
	if grace == 0 {
		oldExpiresAt = now
	} else if value, ok := oldUpdates["expires_at"]; ok {
		oldExpiresAt = value
	} else {
		oldExpiresAt = old.ExpiresAt
	}
	c.JSON(http.StatusCreated, gin.H{
		"id":                successor.ID,
		"name":              successor.Name,
		"token":             plain, // shown once
		"token_prefix":      successor.TokenPrefix,
		"scopes":            parseAPITokenScopes(successor.Scopes),
		"project_ids":       nonNilStrings(parseAPITokenProjectIDs(successor.ProjectIDs)),
		"lineage_id":        successor.LineageID,
		"rotated_from":      old.ID,
		"expires_at":        successor.ExpiresAt,
		"old_token_id":      old.ID,
		"old_token_active":  grace > 0,
		"old_token_expires": oldExpiresAt,
		"grace_period_days": grace,
		"created_at":        successor.CreatedAt,
	})
}

func nonNilStrings(values []string) []string {
	if values == nil {
		return []string{}
	}
	return values
}
