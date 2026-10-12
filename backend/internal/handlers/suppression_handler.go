package handlers

import (
	"net/http"
	"strings"
	"time"

	"github.com/aicr/platform/internal/middleware"
	"github.com/aicr/platform/internal/models"
	"github.com/gin-gonic/gin"
)

func (h *Handler) ListFindingSuppressions(c *gin.Context) {
	projectID := strings.TrimSpace(c.Query("project_id"))
	if projectID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "project_id_required"})
		return
	}
	var project models.Project
	if err := h.DB.First(&project, "id = ?", projectID).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "project_not_found"})
		return
	}
	if !h.canAccessProject(c, &project) {
		c.JSON(http.StatusForbidden, gin.H{"error": "forbidden"})
		return
	}
	var rules []models.FindingSuppressionRule
	h.DB.Where("project_id = ?", projectID).Order("active DESC, updated_at DESC").Find(&rules)
	c.JSON(http.StatusOK, gin.H{"items": rules, "total": len(rules)})
}

func (h *Handler) CreateFindingSuppression(c *gin.Context) {
	var req struct {
		FindingID string `json:"finding_id" binding:"required"`
		Reason    string `json:"reason"`
		ExpiresAt string `json:"expires_at"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request"})
		return
	}
	var finding models.Finding
	if err := h.DB.Preload("ScanTask.Project").First(&finding, "id = ?", req.FindingID).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "finding_not_found"})
		return
	}
	project, ok := h.findingAccessProject(&finding)
	if !ok || !h.canAccessProject(c, project) {
		c.JSON(http.StatusForbidden, gin.H{"error": "forbidden"})
		return
	}
	signature := findingReviewKnowledgeSignature(finding)
	if signature == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "signature_unavailable"})
		return
	}
	var expiresAt *time.Time
	if strings.TrimSpace(req.ExpiresAt) != "" {
		if parsed, err := time.Parse(time.RFC3339, req.ExpiresAt); err == nil {
			expiresAt = &parsed
		}
	}
	classKey, _ := findingResponseClass(finding)
	rule := models.FindingSuppressionRule{
		ProjectID:       finding.ProjectID,
		SourceFindingID: finding.ID,
		OwnerID:         middleware.GetUserID(c),
		Signature:       signature,
		ClassKey:        classKey,
		FilePath:        finding.FilePath,
		Reason:          strings.TrimSpace(req.Reason),
		Active:          true,
		ExpiresAt:       expiresAt,
	}
	if err := h.DB.Create(&rule).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "create_failed"})
		return
	}
	h.DB.Model(&models.Finding{}).Where("id = ?", finding.ID).Updates(map[string]interface{}{
		"status":              "ignored",
		"verification_status": "rejected",
		"confidence_tier":     "rejected",
	})
	finding.Status = "ignored"
	finding.VerificationStatus = "rejected"
	_ = h.recordFindingReviewKnowledge(c, finding, "ignored")
	h.refreshScanFindingCounts(finding.ScanTaskID)
	c.JSON(http.StatusOK, gin.H{"item": rule})
}

func (h *Handler) DisableFindingSuppression(c *gin.Context) {
	id := c.Param("id")
	var rule models.FindingSuppressionRule
	if err := h.DB.First(&rule, "id = ?", id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return
	}
	var project models.Project
	if err := h.DB.First(&project, "id = ?", rule.ProjectID).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "project_not_found"})
		return
	}
	if !h.canAccessProject(c, &project) {
		c.JSON(http.StatusForbidden, gin.H{"error": "forbidden"})
		return
	}
	h.DB.Model(&rule).Update("active", false)
	c.JSON(http.StatusOK, gin.H{"message": "suppression disabled"})
}
