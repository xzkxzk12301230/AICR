package handlers

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/scan"
	"github.com/gin-gonic/gin"
)

// CICDGetQualityGate evaluates a finished scan against a CI policy.
// GET /api/v1/cicd/scan/:id/gate?fail_on=high&tiers=confirmed,likely&baseline=latest&new_only=true&max_blocking=0
// baseline: empty (none), "latest" (latest finished full scan of the project
// before this one) or a scan id of the same project.
func (h *Handler) CICDGetQualityGate(c *gin.Context) {
	user, err := h.validateAPIToken(c.GetString("api_token"), "finding:read", "scan:read")
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid_token"})
		return
	}
	var task models.ScanTask
	if err := h.DB.Preload("Project").First(&task, "id = ?", c.Param("id")).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return
	}
	if !h.canUserAccessProject(user, task.Project) {
		c.JSON(http.StatusForbidden, gin.H{"error": "forbidden"})
		return
	}
	if !isTerminalScanStatus(task.Status) {
		c.JSON(http.StatusConflict, gin.H{"error": "scan_not_finished", "status": task.Status})
		return
	}
	if task.Status == "failed" || task.Status == "cancelled" {
		c.JSON(http.StatusOK, gin.H{"scan_id": task.ID, "status": task.Status, "gate": scan.QualityGateResult{Passed: false, Reason: "scan " + task.Status, Blocking: []scan.QualityGateFinding{}}})
		return
	}
	policy := scan.QualityGatePolicy{
		FailOn:  c.DefaultQuery("fail_on", "high"),
		NewOnly: strings.EqualFold(c.Query("new_only"), "true"),
	}
	if tiers := strings.TrimSpace(c.Query("tiers")); tiers != "" {
		policy.Tiers = strings.Split(tiers, ",")
	}
	if value, err := strconv.Atoi(c.DefaultQuery("max_blocking", "0")); err == nil {
		policy.MaxBlocking = value
	}

	var current []models.Finding
	if err := h.DB.Where("scan_task_id = ?", task.ID).Find(&current).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "query_error"})
		return
	}
	var baseline []models.Finding
	baselineID, err := h.resolveGateBaseline(&task, strings.TrimSpace(c.Query("baseline")))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_baseline", "message": err.Error()})
		return
	}
	if baselineID != "" {
		baseline = []models.Finding{}
		if err := h.DB.Where("scan_task_id = ?", baselineID).Find(&baseline).Error; err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "query_error"})
			return
		}
	} else if policy.NewOnly {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_baseline", "message": "new_only requires a baseline (baseline=latest or a scan id)"})
		return
	}
	result := scan.EvaluateQualityGate(current, baseline, policy)
	result.BaselineScanID = baselineID
	c.JSON(http.StatusOK, gin.H{"scan_id": task.ID, "status": task.Status, "gate": result})
}

type gateBaselineError string

func (e gateBaselineError) Error() string { return string(e) }

func (h *Handler) resolveGateBaseline(task *models.ScanTask, value string) (string, error) {
	switch strings.ToLower(value) {
	case "", "none":
		return "", nil
	case "latest":
		var previous models.ScanTask
		err := h.DB.Where("project_id = ? AND id <> ? AND status IN ? AND scan_type IN ? AND created_at < ?",
			task.ProjectID, task.ID, []string{"completed", "completed_with_warnings"}, []string{"full", "agent", "quick"}, task.CreatedAt).
			Order("created_at DESC").First(&previous).Error
		if err != nil {
			return "", gateBaselineError("no finished full scan of this project before this scan")
		}
		return previous.ID, nil
	}
	var previous models.ScanTask
	if err := h.DB.First(&previous, "id = ?", value).Error; err != nil || previous.ProjectID != task.ProjectID {
		return "", gateBaselineError("baseline scan not found in this project")
	}
	if !isTerminalScanStatus(previous.Status) || previous.Status == "failed" || previous.Status == "cancelled" {
		return "", gateBaselineError("baseline scan has not finished successfully")
	}
	return previous.ID, nil
}
