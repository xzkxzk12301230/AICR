package handlers

import (
	"net/http"
	"strings"

	"github.com/aicr/platform/internal/middleware"
	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/scan"
	"github.com/gin-gonic/gin"
)

type manualFindingRequest struct {
	FilePath     string  `json:"file_path"`
	LineNumber   int     `json:"line_number"`
	EndLine      int     `json:"end_line"`
	Severity     string  `json:"severity"`
	Dimension    string  `json:"dimension"`
	Category     string  `json:"category"`
	Title        string  `json:"title"`
	Description  string  `json:"description"`
	DataFlow     string  `json:"data_flow"`
	CodeSnippet  string  `json:"code_snippet"`
	FunctionCode string  `json:"function_code"`
	Suggestion   string  `json:"suggestion"`
	FixCode      string  `json:"fix_code"`
	POC          string  `json:"poc"`
	CWE          string  `json:"cwe"`
	CVE          string  `json:"cve"`
	Status       string  `json:"status"`
	Confidence   float64 `json:"confidence"`
}

func validFindingSeverity(v string) bool {
	switch v {
	case "critical", "high", "medium", "low", "info":
		return true
	}
	return false
}
func validFindingDimension(v string) bool {
	switch v {
	case "security", "bug", "performance", "style", "maintainability":
		return true
	}
	return false
}

func (h *Handler) CreateManualFinding(c *gin.Context) {
	var task models.ScanTask
	if h.DB.Preload("Project").First(&task, "id = ?", c.Param("id")).Error != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "scan_not_found"})
		return
	}
	if task.Project == nil || !h.canWriteProject(c, task.Project) {
		c.JSON(http.StatusForbidden, gin.H{"error": "forbidden"})
		return
	}
	var req manualFindingRequest
	if c.ShouldBindJSON(&req) != nil || strings.TrimSpace(req.Title) == "" || strings.TrimSpace(req.FilePath) == "" || !validFindingSeverity(req.Severity) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request"})
		return
	}
	if req.Dimension == "" {
		req.Dimension = "security"
	}
	if !validFindingDimension(req.Dimension) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_dimension"})
		return
	}
	if req.Status == "" {
		req.Status = "open"
	}
	if !isAllowedFindingStatus(req.Status) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_status"})
		return
	}
	if req.LineNumber < 1 {
		req.LineNumber = 1
	}
	if req.EndLine < req.LineNumber {
		req.EndLine = req.LineNumber
	}
	if req.Confidence <= 0 {
		req.Confidence = 1
	}
	finding := models.Finding{ScanTaskID: task.ID, ProjectID: task.ProjectID, FilePath: req.FilePath, LineNumber: req.LineNumber, EndLine: req.EndLine, Severity: req.Severity, Dimension: req.Dimension, Category: req.Category, Title: req.Title, Scanner: "manual", Description: req.Description, DataFlow: req.DataFlow, CodeSnippet: req.CodeSnippet, FunctionCode: req.FunctionCode, Suggestion: req.Suggestion, FixCode: req.FixCode, POC: req.POC, CWE: req.CWE, CVE: req.CVE, Status: req.Status, Confidence: req.Confidence, VerificationStatus: "needs_review", VerificationReason: "manually created by " + middleware.GetUserID(c)}
	finding = scan.PrepareFindingForDetail(finding)
	if h.DB.Create(&finding).Error != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "create_failed"})
		return
	}
	h.refreshScanFindingCounts(task.ID)
	h.syncFindingRows(finding.ID)
	c.JSON(http.StatusCreated, finding)
}

func (h *Handler) UpdateFinding(c *gin.Context) {
	var finding models.Finding
	if h.DB.Preload("ScanTask.Project").First(&finding, "id = ?", c.Param("id")).Error != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return
	}
	if finding.ScanTask == nil || finding.ScanTask.Project == nil || !h.canAuditFindingProject(c, finding.ScanTask.Project) {
		c.JSON(http.StatusForbidden, gin.H{"error": "forbidden"})
		return
	}
	var payload map[string]interface{}
	if c.ShouldBindJSON(&payload) != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request"})
		return
	}
	// security_officer audits the verdict and severity only; editing the
	// finding's content stays with project writers.
	payloadKeys := make([]string, 0, len(payload))
	for key := range payload {
		payloadKeys = append(payloadKeys, key)
	}
	if denied := restrictedAuditFields(middleware.GetUserRole(c), payloadKeys); len(denied) > 0 {
		c.JSON(http.StatusForbidden, gin.H{"error": "forbidden", "message": securityOfficerFieldsMessage, "fields": denied})
		return
	}
	allowed := map[string]bool{"file_path": true, "line_number": true, "end_line": true, "severity": true, "dimension": true, "category": true, "title": true, "description": true, "data_flow": true, "code_snippet": true, "function_code": true, "suggestion": true, "fix_code": true, "poc": true, "cwe": true, "cve": true, "status": true, "confidence": true}
	updates := map[string]interface{}{}
	for key, value := range payload {
		if allowed[key] {
			updates[key] = value
		}
	}
	if value, ok := updates["status"].(string); ok && !isAllowedFindingStatus(value) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_status"})
		return
	} else if ok {
		for key, mutation := range findingStatusMutation(value) {
			updates[key] = mutation
		}
	}
	if value, ok := updates["severity"].(string); ok && !validFindingSeverity(value) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_severity"})
		return
	}
	if value, ok := updates["dimension"].(string); ok && !validFindingDimension(value) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_dimension"})
		return
	}
	if len(updates) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "no_editable_fields"})
		return
	}
	if h.DB.Model(&finding).Updates(updates).Error != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "update_failed"})
		return
	}
	h.DB.First(&finding, "id = ?", finding.ID)
	h.refreshScanFindingCounts(finding.ScanTaskID)
	if status, ok := updates["status"].(string); ok {
		_ = h.recordFindingReviewKnowledge(c, finding, status)
		comment, _ := payload["review_comment"].(string)
		h.syncFindingReview(c, []string{finding.ID}, comment)
	} else {
		h.syncFindingRows(finding.ID)
	}
	c.JSON(http.StatusOK, finding)
}

func (h *Handler) DeleteManualFinding(c *gin.Context) {
	var finding models.Finding
	if h.DB.Preload("ScanTask.Project").First(&finding, "id = ?", c.Param("id")).Error != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return
	}
	if finding.ScanTask == nil || finding.ScanTask.Project == nil || !h.canWriteProject(c, finding.ScanTask.Project) {
		c.JSON(http.StatusForbidden, gin.H{"error": "forbidden"})
		return
	}
	if finding.Scanner != "manual" {
		c.JSON(http.StatusConflict, gin.H{"error": "only_manual_findings_can_be_deleted"})
		return
	}
	h.DB.Delete(&finding)
	h.refreshScanFindingCounts(finding.ScanTaskID)
	h.syncFindingTracks(finding.TrackID)
	c.JSON(http.StatusOK, gin.H{"message": "finding_deleted"})
}

func (h *Handler) refreshScanFindingCounts(taskID string) {
	if h == nil || h.DB == nil || strings.TrimSpace(taskID) == "" {
		return
	}
	var rows []struct {
		Severity string
		Count    int64
	}
	const normalizedSeverityExpr = "LOWER(COALESCE(NULLIF(TRIM(severity), ''), 'info'))"
	query := h.DB.Model(&models.Finding{}).
		Select(normalizedSeverityExpr+" AS severity, count(*) as count").
		Where("scan_task_id = ?", taskID)
	query = applyFormalFindingScope(query, "")
	if err := query.Group(normalizedSeverityExpr).Scan(&rows).Error; err != nil {
		return
	}
	counts := map[string]int64{
		"critical": 0,
		"high":     0,
		"medium":   0,
		"low":      0,
		"info":     0,
	}
	total := int64(0)
	for _, row := range rows {
		total += row.Count
		key := strings.ToLower(strings.TrimSpace(row.Severity))
		if _, ok := counts[key]; !ok {
			key = "info"
		}
		counts[key] += row.Count
	}
	updates := map[string]interface{}{
		"findings": total,
		"critical": counts["critical"],
		"high":     counts["high"],
		"medium":   counts["medium"],
		"low":      counts["low"],
		"info":     counts["info"],
	}
	h.DB.Model(&models.ScanTask{}).Where("id = ?", taskID).Updates(updates)
}
