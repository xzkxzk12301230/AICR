package handlers

import (
	"encoding/json"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/aicr/platform/internal/middleware"
	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/scan"
	"github.com/gin-gonic/gin"
)

// SubmitFalsePositiveFeedback records WHY an analyst considers a finding a
// false positive. Reusable reasons (sanitizer, global filter, non-production
// or unreachable path) become pending project security-model entries that a
// project writer must approve before they influence scans.
func (h *Handler) SubmitFalsePositiveFeedback(c *gin.Context) {
	var finding models.Finding
	if err := h.DB.Preload("ScanTask.Project").First(&finding, "id = ?", c.Param("id")).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return
	}
	if finding.ScanTask == nil || finding.ScanTask.Project == nil || !h.canAuditFindingProject(c, finding.ScanTask.Project) {
		c.JSON(http.StatusForbidden, gin.H{"error": "forbidden"})
		return
	}
	var feedback scan.FalsePositiveFeedback
	if err := c.ShouldBindJSON(&feedback); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request"})
		return
	}
	entry, err := scan.SecurityModelEntryFromFeedback(finding, feedback)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_feedback", "message": err.Error()})
		return
	}
	// The stated reason becomes the review comment of the false positive.
	h.syncFindingReview(c, []string{finding.ID}, falsePositiveFeedbackComment(feedback))
	if entry == nil {
		c.JSON(http.StatusOK, gin.H{"entry": nil, "message": "已记录原因；该原因属于业务意图，不生成可复用的防御条目"})
		return
	}
	entry.CreatedBy = middleware.GetUserID(c)
	if err := h.DB.Create(entry).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "create_failed"})
		return
	}
	c.JSON(http.StatusCreated, gin.H{"entry": entry, "message": "已生成待审批的防御条目，审批通过后对后续扫描生效"})
}

func (h *Handler) ListProjectSecurityModels(c *gin.Context) {
	project, ok := h.loadProjectForAccess(c)
	if !ok {
		return
	}
	query := h.DB.Where("project_id = ?", project.ID)
	if status := strings.TrimSpace(c.Query("status")); status != "" {
		query = query.Where("status = ?", status)
	}
	var entries []models.ProjectSecurityModel
	if err := query.Order("created_at DESC").Limit(500).Find(&entries).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "query_failed"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": entries, "total": len(entries)})
}

// CreateProjectSecurityModel adds a manual entry (pending until reviewed).
func (h *Handler) CreateProjectSecurityModel(c *gin.Context) {
	project, ok := h.loadProjectForAccess(c)
	if !ok {
		return
	}
	var req struct {
		Kind   string          `json:"kind" binding:"required,oneof=source sink sanitizer defense auto_escape path_rule"`
		Entry  json.RawMessage `json:"entry" binding:"required"`
		Reason string          `json:"reason"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request", "message": err.Error()})
		return
	}
	if err := scan.ValidateProjectSecurityModelEntry(req.Kind, string(req.Entry)); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_entry", "message": err.Error()})
		return
	}
	entry := models.ProjectSecurityModel{ProjectID: project.ID, Kind: req.Kind, EntryJSON: string(req.Entry), Status: "pending", Origin: "manual", Reason: strings.TrimSpace(req.Reason), CreatedBy: middleware.GetUserID(c)}
	if err := h.DB.Create(&entry).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "create_failed"})
		return
	}
	c.JSON(http.StatusCreated, entry)
}

func (h *Handler) ReviewProjectSecurityModel(c *gin.Context) {
	project, ok := h.loadProjectForAccess(c)
	if !ok {
		return
	}
	var req struct {
		Decision string `json:"decision" binding:"required,oneof=approve reject"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request"})
		return
	}
	var entry models.ProjectSecurityModel
	if err := h.DB.First(&entry, "id = ? AND project_id = ?", c.Param("entry_id"), project.ID).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return
	}
	status := "approved"
	if req.Decision == "reject" {
		status = "rejected"
	}
	if status == "approved" {
		if err := scan.ValidateProjectSecurityModelEntry(entry.Kind, entry.EntryJSON); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_entry", "message": err.Error()})
			return
		}
	}
	now := time.Now().UTC()
	if err := h.DB.Model(&entry).Updates(map[string]interface{}{"status": status, "reviewed_by": middleware.GetUserID(c), "reviewed_at": &now}).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "update_failed"})
		return
	}
	h.invalidateProjectVerdictCache(project.ID)
	h.recordAuditLog(middleware.GetUserID(c), "review_security_model_"+status, "project_security_model", entry.ID, c)
	entry.Status = status
	c.JSON(http.StatusOK, entry)
}

func (h *Handler) DeleteProjectSecurityModel(c *gin.Context) {
	project, ok := h.loadProjectForAccess(c)
	if !ok {
		return
	}
	result := h.DB.Where("id = ? AND project_id = ?", c.Param("entry_id"), project.ID).Delete(&models.ProjectSecurityModel{})
	if result.Error != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "delete_failed"})
		return
	}
	if result.RowsAffected == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return
	}
	h.invalidateProjectVerdictCache(project.ID)
	c.JSON(http.StatusOK, gin.H{"message": "deleted"})
}

// Approved defenses change how verdicts are decided; cached automated verdicts
// for the project were decided without them.
func (h *Handler) invalidateProjectVerdictCache(projectID string) {
	if err := scan.InvalidateAutomatedVerdictCache(h.DB, projectID); err != nil {
		log.Printf("[SecurityModels] verdict cache invalidation for project %s failed: %v", projectID, err)
	}
}
