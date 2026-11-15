package handlers

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/scan"
	"github.com/gin-gonic/gin"
)

func (h *Handler) CICDTriggerScan(c *gin.Context) {
	token := c.GetString("api_token")
	if token == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "no_token"})
		return
	}

	principal, err := h.cicdAuthenticate(c, "scan:trigger")
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid_token", "message": err.Error()})
		return
	}
	user := &principal.User

	var req CICDTriggerScanRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request", "message": err.Error()})
		return
	}

	var project models.Project
	if err := h.DB.First(&project, "id = ?", req.ProjectID).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "project_not_found"})
		return
	}
	if !h.principalCanAccessProject(principal, &project) || !roleCanModifyProjects(principal.User.Role) {
		c.JSON(http.StatusForbidden, gin.H{"error": "forbidden"})
		return
	}
	triggerSource := strings.ToLower(strings.TrimSpace(req.TriggerSource))
	if triggerSource == "" {
		triggerSource = "cicd"
	}
	if triggerSource != "cicd" && triggerSource != "api" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_trigger_source", "message": "trigger_source must be cicd or api"})
		return
	}

	scanType := strings.TrimSpace(req.ScanType)
	if scanType == "" {
		scanType = "full"
	}
	if !isAllowedScanType(scanType) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_scan_type"})
		return
	}

	configJSON, err := buildCICDScanConfig(req)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_config", "message": err.Error()})
		return
	}

	submissionCtx, releaseSubmission, admitted := beginScanSubmission(c)
	if !admitted {
		return
	}
	defer releaseSubmission()
	task := models.ScanTask{
		ProjectID: req.ProjectID,
		UserID:    user.ID,
		Status:    "pending",
		ScanType:  scanType,
		Priority:  req.Priority,
		Config:    configJSON,

		TriggerSource: triggerSource,
		Branch:        branchFromRef(req.HeadRef),
	}
	if err := h.DB.Create(&task).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "create_error"})
		return
	}

	var cleanupCallback func()
	if req.CallbackURL != "" {
		if err := h.saveCICDCallback(task.ID, req.CallbackURL, req.CallbackToken); err != nil {
			h.cleanupPendingScanTask(task.ID)
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_callback", "message": err.Error()})
			return
		}
		cleanupCallback = func() {
			if err := h.DB.Unscoped().Delete(&models.SystemSetting{}, "key = ?", cicdCallbackPrefix+task.ID).Error; err != nil {
				log.Printf("[CICD] failed to clean up callback setting for task %s: %v", task.ID, err)
			}
		}
	}

	if !h.enqueueScanWithCleanup(c, &task, submissionCtx, cleanupCallback) {
		return
	}
	releaseSubmission()

	if req.Wait {
		timeout := req.Timeout
		if timeout <= 0 {
			timeout = 600
		}
		deadline := time.Now().Add(time.Duration(timeout) * time.Second)
		for time.Now().Before(deadline) {
			h.DB.First(&task, "id = ?", task.ID)
			if isTerminalScanStatus(task.Status) {
				break
			}
			time.Sleep(3 * time.Second)
		}

		if !isTerminalScanStatus(task.Status) {
			c.JSON(http.StatusRequestTimeout, gin.H{
				"error":   "timeout",
				"message": "Scan did not complete within the timeout period",
				"scan_id": task.ID,
				"status":  task.Status,
			})
			return
		}

		c.JSON(http.StatusOK, gin.H{
			"scan_id":  task.ID,
			"status":   task.Status,
			"findings": task.Findings,
			"summary": gin.H{
				"critical": task.Critical,
				"high":     task.High,
				"medium":   task.Medium,
				"low":      task.Low,
				"info":     task.Info,
			},
		})
		return
	}

	c.JSON(http.StatusAccepted, gin.H{
		"scan_id": task.ID,
		"status":  "pending",
		"message": "Scan started. Use GET /api/v1/cicd/scan/:id to check status.",
	})
}

func buildCICDScanConfig(req CICDTriggerScanRequest) (string, error) {
	cfg := map[string]interface{}{}
	if req.Config != nil {
		switch typed := req.Config.(type) {
		case map[string]interface{}:
			for key, value := range typed {
				cfg[key] = value
			}
		case string:
			if strings.TrimSpace(typed) != "" {
				if err := json.Unmarshal([]byte(typed), &cfg); err != nil {
					return "", err
				}
			}
		default:
			raw, err := json.Marshal(typed)
			if err != nil {
				return "", err
			}
			if err := json.Unmarshal(raw, &cfg); err != nil {
				return "", err
			}
		}
	}

	changedFiles := append([]string{}, req.ChangedFiles...)
	changedFiles = append(changedFiles, req.Files...)
	changedFiles = append(changedFiles, req.Paths...)
	if len(changedFiles) > 0 {
		cfg["changed_files"] = uniqueConfigStrings(changedFiles)
	}
	if req.BaseRef != "" {
		cfg["base_ref"] = req.BaseRef
	}
	if req.HeadRef != "" {
		cfg["head_ref"] = req.HeadRef
	}
	if req.BaseSHA != "" {
		cfg["base_sha"] = req.BaseSHA
	}
	if req.HeadSHA != "" {
		cfg["head_sha"] = req.HeadSHA
	}
	for _, key := range []string{"base_ref", "base", "base_sha", "head_ref", "head", "head_sha"} {
		if value, ok := cfg[key].(string); ok {
			if err := scan.ValidateGitRef(value); err != nil {
				return "", err
			}
		}
	}

	raw, err := json.Marshal(cfg)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

// branchFromRef returns the branch named by a head ref, or "" when the ref
// is a commit id (the project's configured branch then applies).
func branchFromRef(ref string) string {
	ref = strings.TrimPrefix(strings.TrimSpace(ref), "refs/heads/")
	if len(ref) >= 7 && len(ref) <= 64 && strings.Trim(strings.ToLower(ref), "0123456789abcdef") == "" {
		return ""
	}
	return ref
}

func uniqueConfigStrings(values []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		out = append(out, value)
	}
	return out
}

func isAllowedScanType(scanType string) bool {
	switch scanType {
	case "full", "quick", "agent", "incremental":
		return true
	default:
		return false
	}
}

func callbackPayload(task *models.ScanTask) gin.H {
	return gin.H{
		"scan_id":       task.ID,
		"project_id":    task.ProjectID,
		"status":        task.Status,
		"scan_type":     task.ScanType,
		"total_files":   task.TotalFiles,
		"scanned_files": task.ScannedFiles,
		"findings":      task.Findings,
		"summary": gin.H{
			"critical": task.Critical,
			"high":     task.High,
			"medium":   task.Medium,
			"low":      task.Low,
			"info":     task.Info,
		},
		"started_at":   task.StartedAt,
		"completed_at": task.CompletedAt,
		"error":        task.ErrorMsg,
	}
}

func callbackError(err error) string {
	if err == nil {
		return ""
	}
	return fmt.Sprintf("%v", err)
}
