package handlers

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/aicr/platform/internal/middleware"
	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/scan"
	cryptoutil "github.com/aicr/platform/pkg/crypto"
	"github.com/gin-gonic/gin"
)

func (h *Handler) ListScanSchedules(c *gin.Context) {
	var project models.Project
	if h.DB.First(&project, "id = ?", c.Param("id")).Error != nil {
		c.JSON(404, gin.H{"error": "project_not_found"})
		return
	}
	if !h.canAccessProject(c, &project) {
		c.JSON(403, gin.H{"error": "forbidden"})
		return
	}
	var items []models.ScanSchedule
	h.DB.Where("project_id = ?", project.ID).Order("created_at desc").Find(&items)
	c.JSON(200, gin.H{"items": items})
}
func normalizeScheduledScanConfig(scanType string, raw []byte) ([]byte, error) {
	if scanType != "incremental" {
		return raw, nil
	}
	config := map[string]interface{}{}
	if len(raw) > 0 && string(raw) != "null" {
		if err := json.Unmarshal(raw, &config); err != nil {
			return nil, err
		}
	}
	if config == nil {
		config = map[string]interface{}{}
	}
	hasBaseline := false
	for _, key := range []string{"base_ref", "head_ref", "base", "head", "base_sha", "head_sha", "changed_files", "files", "paths"} {
		if value, exists := config[key]; exists && strings.TrimSpace(fmt.Sprint(value)) != "" && fmt.Sprint(value) != "[]" {
			hasBaseline = true
			break
		}
	}
	if !hasBaseline {
		config["base_ref"] = "HEAD~1"
		config["head_ref"] = "HEAD"
	}
	return json.Marshal(config)
}

func (h *Handler) CreateScanSchedule(c *gin.Context) {
	var project models.Project
	if h.DB.First(&project, "id = ?", c.Param("id")).Error != nil {
		c.JSON(404, gin.H{"error": "project_not_found"})
		return
	}
	if !h.canWriteProject(c, &project) {
		c.JSON(403, gin.H{"error": "forbidden"})
		return
	}
	var req struct {
		Name     string      `json:"name"`
		Cron     string      `json:"cron"`
		ScanType string      `json:"scan_type"`
		Priority int         `json:"priority"`
		Config   interface{} `json:"config"`
		Enabled  *bool       `json:"enabled"`
	}
	if c.ShouldBindJSON(&req) != nil || strings.TrimSpace(req.Name) == "" {
		c.JSON(400, gin.H{"error": "invalid_request"})
		return
	}
	if err := scan.ValidateCron(req.Cron); err != nil {
		c.JSON(400, gin.H{"error": "invalid_cron", "message": err.Error()})
		return
	}
	switch req.ScanType {
	case "full", "quick", "agent", "incremental":
	default:
		req.ScanType = "full"
	}
	raw, _ := json.Marshal(req.Config)
	if string(raw) == "null" {
		raw = []byte("{}")
	}
	if normalized, err := normalizeScheduledScanConfig(req.ScanType, raw); err != nil {
		c.JSON(400, gin.H{"error": "invalid_incremental_config", "message": err.Error()})
		return
	} else {
		raw = normalized
	}

	next, _ := scan.CronNext(req.Cron, time.Now())
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	item := models.ScanSchedule{ProjectID: project.ID, CreatorID: middleware.GetUserID(c), Name: req.Name, Cron: req.Cron, ScanType: req.ScanType, Priority: req.Priority, Config: string(raw), Enabled: enabled, NextRunAt: next}
	if h.DB.Create(&item).Error != nil {
		c.JSON(500, gin.H{"error": "create_failed"})
		return
	}
	c.JSON(201, item)
}
func (h *Handler) UpdateScanSchedule(c *gin.Context) {
	var item models.ScanSchedule
	if h.DB.Preload("Project").First(&item, "id = ? AND project_id = ?", c.Param("schedule_id"), c.Param("id")).Error != nil {
		c.JSON(404, gin.H{"error": "not_found"})
		return
	}
	if item.Project == nil || !h.canWriteProject(c, item.Project) {
		c.JSON(403, gin.H{"error": "forbidden"})
		return
	}
	var req struct {
		Name     string      `json:"name"`
		Cron     string      `json:"cron"`
		ScanType string      `json:"scan_type"`
		Priority *int        `json:"priority"`
		Config   interface{} `json:"config"`
		Enabled  *bool       `json:"enabled"`
	}
	if c.ShouldBindJSON(&req) != nil {
		c.JSON(400, gin.H{"error": "invalid_request"})
		return
	}
	updates := map[string]interface{}{}
	targetScanType := item.ScanType
	if req.ScanType != "" {
		targetScanType = req.ScanType
	}

	if req.Name != "" {
		updates["name"] = req.Name
	}
	if req.Cron != "" {
		if err := scan.ValidateCron(req.Cron); err != nil {
			c.JSON(400, gin.H{"error": "invalid_cron"})
			return
		}
		updates["cron"] = req.Cron
		next, _ := scan.CronNext(req.Cron, time.Now())
		updates["next_run_at"] = next
	}
	if req.ScanType != "" {
		updates["scan_type"] = req.ScanType
	}
	if req.Priority != nil {
		updates["priority"] = *req.Priority
	}
	rawConfig := []byte(item.Config)
	if req.Config != nil {
		rawConfig, _ = json.Marshal(req.Config)
	}
	if req.Config != nil || targetScanType == "incremental" {
		normalized, err := normalizeScheduledScanConfig(targetScanType, rawConfig)
		if err != nil {
			c.JSON(400, gin.H{"error": "invalid_incremental_config", "message": err.Error()})
			return
		}
		updates["config"] = string(normalized)
	}

	if req.Enabled != nil {
		updates["enabled"] = *req.Enabled
	}
	h.DB.Model(&item).Updates(updates)
	h.DB.First(&item, "id = ?", item.ID)
	c.JSON(200, item)
}
func (h *Handler) DeleteScanSchedule(c *gin.Context) {
	var item models.ScanSchedule
	if h.DB.Preload("Project").First(&item, "id = ? AND project_id = ?", c.Param("schedule_id"), c.Param("id")).Error != nil {
		c.JSON(404, gin.H{"error": "not_found"})
		return
	}
	if item.Project == nil || !h.canWriteProject(c, item.Project) {
		c.JSON(403, gin.H{"error": "forbidden"})
		return
	}
	h.DB.Delete(&item)
	c.JSON(200, gin.H{"message": "schedule_deleted"})
}

func newWebhookSecret() string {
	raw := make([]byte, 32)
	_, _ = rand.Read(raw)
	return hex.EncodeToString(raw)
}
func (h *Handler) ListRepositoryWebhooks(c *gin.Context) {
	var project models.Project
	if h.DB.First(&project, "id = ?", c.Param("id")).Error != nil {
		c.JSON(404, gin.H{"error": "project_not_found"})
		return
	}
	if !h.canAccessProject(c, &project) {
		c.JSON(403, gin.H{"error": "forbidden"})
		return
	}
	var items []models.RepositoryWebhook
	h.DB.Where("project_id = ?", project.ID).Find(&items)
	c.JSON(200, gin.H{"items": items})
}
func (h *Handler) CreateRepositoryWebhook(c *gin.Context) {
	var project models.Project
	if h.DB.First(&project, "id = ?", c.Param("id")).Error != nil {
		c.JSON(404, gin.H{"error": "project_not_found"})
		return
	}
	if !h.canWriteProject(c, &project) {
		c.JSON(403, gin.H{"error": "forbidden"})
		return
	}
	var req struct {
		Provider string `json:"provider"`
		ScanType string `json:"scan_type"`
	}
	if c.ShouldBindJSON(&req) != nil {
		c.JSON(400, gin.H{"error": "invalid_request"})
		return
	}
	if req.Provider != "github" && req.Provider != "gitlab" {
		c.JSON(400, gin.H{"error": "invalid_provider"})
		return
	}
	if req.ScanType == "" {
		req.ScanType = "incremental"
	}
	secret := newWebhookSecret()
	encrypted, err := cryptoutil.AESEncryptString(gitCredentialEncryptionKey(), secret)
	if err != nil {
		c.JSON(500, gin.H{"error": "encrypt_failed"})
		return
	}
	item := models.RepositoryWebhook{ProjectID: project.ID, CreatorID: middleware.GetUserID(c), Provider: req.Provider, SecretEncrypted: encrypted, Enabled: true, ScanType: req.ScanType}
	if h.DB.Create(&item).Error != nil {
		c.JSON(500, gin.H{"error": "create_failed"})
		return
	}
	c.JSON(201, gin.H{"webhook": item, "secret": secret, "url": fmt.Sprintf("/api/v1/webhooks/repositories/%s", item.ID)})
}
func (h *Handler) DeleteRepositoryWebhook(c *gin.Context) {
	var item models.RepositoryWebhook
	if h.DB.Preload("Project").First(&item, "id = ? AND project_id = ?", c.Param("webhook_id"), c.Param("id")).Error != nil {
		c.JSON(404, gin.H{"error": "not_found"})
		return
	}
	if item.Project == nil || !h.canWriteProject(c, item.Project) {
		c.JSON(403, gin.H{"error": "forbidden"})
		return
	}
	h.DB.Delete(&item)
	c.JSON(200, gin.H{"message": "webhook_deleted"})
}

func (h *Handler) ReceiveRepositoryWebhook(c *gin.Context) {
	var hook models.RepositoryWebhook
	if h.DB.Preload("Project").First(&hook, "id = ? AND enabled = ?", c.Param("webhook_id"), true).Error != nil {
		c.JSON(404, gin.H{"error": "webhook_not_found"})
		return
	}
	secret, err := cryptoutil.AESDecryptString(gitCredentialEncryptionKey(), hook.SecretEncrypted)
	if err != nil {
		c.JSON(500, gin.H{"error": "secret_unavailable"})
		return
	}
	body, err := io.ReadAll(io.LimitReader(c.Request.Body, 5<<20))
	if err != nil {
		c.JSON(400, gin.H{"error": "invalid_body"})
		return
	}
	delivery := firstNonEmpty(c.GetHeader("X-GitHub-Delivery"), c.GetHeader("X-Gitlab-Event-UUID"))
	valid := false
	if hook.Provider == "github" {
		signature := strings.TrimPrefix(c.GetHeader("X-Hub-Signature-256"), "sha256=")
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write(body)
		expected, _ := hex.DecodeString(signature)
		valid = hmac.Equal(mac.Sum(nil), expected)
	} else {
		valid = hmac.Equal([]byte(c.GetHeader("X-Gitlab-Token")), []byte(secret))
	}
	if !valid {
		c.JSON(401, gin.H{"error": "invalid_signature"})
		return
	}
	if delivery != "" && delivery == hook.LastDeliveryID {
		c.JSON(200, gin.H{"message": "duplicate_ignored"})
		return
	}
	var payload struct {
		Before      string `json:"before"`
		After       string `json:"after"`
		PullRequest struct {
			Base struct {
				SHA string `json:"sha"`
			} `json:"base"`
			Head struct {
				SHA string `json:"sha"`
			} `json:"head"`
		} `json:"pull_request"`
		Repository struct {
			FullName string `json:"full_name"`
			WebURL   string `json:"web_url"`
		} `json:"repository"`
		Project struct {
			PathWithNamespace string `json:"path_with_namespace"`
			WebURL            string `json:"web_url"`
		} `json:"project"`
		Number           int `json:"number"`
		ObjectAttributes struct {
			IID        int `json:"iid"`
			LastCommit struct {
				ID string `json:"id"`
			} `json:"last_commit"`
			TargetBranch string `json:"target_branch"`
			SourceBranch string `json:"source_branch"`
		} `json:"object_attributes"`
		Commits []struct{ Added, Modified, Removed []string } `json:"commits"`
	}
	if json.Unmarshal(body, &payload) != nil {
		c.JSON(400, gin.H{"error": "invalid_payload"})
		return
	}
	base := firstNonEmpty(payload.PullRequest.Base.SHA, payload.Before, payload.ObjectAttributes.TargetBranch)
	head := firstNonEmpty(payload.PullRequest.Head.SHA, payload.After, payload.ObjectAttributes.LastCommit.ID, payload.ObjectAttributes.SourceBranch)
	changed := []string{}
	for _, commit := range payload.Commits {
		changed = append(changed, commit.Added...)
		changed = append(changed, commit.Modified...)
		changed = append(changed, commit.Removed...)
	}
	cfg, _ := json.Marshal(gin.H{"base_ref": base, "head_ref": head, "changed_files": changed, "trigger": "webhook", "delivery_id": delivery, "webhook_id": hook.ID, "provider": hook.Provider, "repository": firstNonEmpty(payload.Repository.FullName, payload.Project.PathWithNamespace), "pull_request_number": firstNonZero(payload.Number, payload.ObjectAttributes.IID)})
	submissionCtx, releaseSubmission, admitted := beginScanSubmission(c)
	if !admitted {
		return
	}
	defer releaseSubmission()
	task := models.ScanTask{ProjectID: hook.ProjectID, UserID: hook.CreatorID, Status: "pending", ScanType: hook.ScanType, Config: string(cfg), TriggerSource: "cicd"}
	if h.DB.Create(&task).Error != nil {
		c.JSON(500, gin.H{"error": "task_create_failed"})
		return
	}
	if err := scan.EnqueueScan(h.DB, &task, submissionCtx); err != nil {
		_ = h.DB.Unscoped().Delete(&models.ScanTask{}, "id = ?", task.ID)
		if respondScanSubmissionPaused(c, err) {
			return
		}
		c.JSON(500, gin.H{"error": "queue_failed"})
		return
	}
	now := time.Now()
	hookUpdates := map[string]interface{}{"last_triggered_at": &now}
	if delivery != "" {
		hookUpdates["last_delivery_id"] = delivery
	}
	_ = h.DB.Model(&models.RepositoryWebhook{}).Where("id = ?", hook.ID).Updates(hookUpdates)
	releaseSubmission()
	c.JSON(202, gin.H{"scan_task_id": task.ID})
}

func (h *Handler) CreateFixProposal(c *gin.Context) {
	var finding models.Finding
	if h.DB.Preload("ScanTask.Project").First(&finding, "id = ?", c.Param("id")).Error != nil {
		c.JSON(404, gin.H{"error": "not_found"})
		return
	}
	if finding.ScanTask == nil || finding.ScanTask.Project == nil || !h.canWriteProject(c, finding.ScanTask.Project) {
		c.JSON(403, gin.H{"error": "forbidden"})
		return
	}
	finding, _ = scan.PrepareFindingFunctionSources(finding, nil)
	finding = scan.PrepareFindingRemediationForDetail(finding)
	if strings.TrimSpace(finding.FixCode) == "" {
		c.JSON(409, gin.H{"error": "fix_code_unavailable"})
		return
	}
	patch := fmt.Sprintf("--- a/%s\n+++ b/%s\n@@ proposed replacement @@\n-%s\n+%s\n", finding.FilePath, finding.FilePath, strings.ReplaceAll(finding.FunctionCode, "\n", "\n-"), strings.ReplaceAll(finding.FixCode, "\n", "\n+"))
	proposal := models.FixProposal{FindingID: finding.ID, ProjectID: finding.ProjectID, CreatedBy: middleware.GetUserID(c), FilePath: finding.FilePath, OriginalCode: finding.FunctionCode, FixedCode: finding.FixCode, Patch: patch, Status: "proposed"}
	// Fast deterministic re-check at creation; the model review runs on
	// demand (verify) or before publishing.
	verification := h.fixProposalVerification(c.Request.Context(), &models.FixProposal{Finding: &finding, FilePath: finding.FilePath, OriginalCode: proposal.OriginalCode, FixedCode: proposal.FixedCode}, middleware.GetUserID(c), false)
	raw, _ := json.Marshal(verification)
	proposal.VerificationStatus, proposal.VerificationJSON = verification.Status, string(raw)
	if h.DB.Create(&proposal).Error != nil {
		c.JSON(500, gin.H{"error": "create_failed"})
		return
	}
	c.JSON(201, gin.H{"id": proposal.ID, "finding_id": proposal.FindingID, "file_path": proposal.FilePath, "patch": proposal.Patch, "status": proposal.Status,
		"verification_status": proposal.VerificationStatus, "verification": verification, "verification_reasons": verification.Reasons(),
		"original_code": proposal.OriginalCode, "fixed_code": proposal.FixedCode})
}
func (h *Handler) UpdateFixProposalStatus(c *gin.Context) {
	var proposal models.FixProposal
	if h.DB.Preload("Finding.ScanTask.Project").First(&proposal, "id = ?", c.Param("proposal_id")).Error != nil {
		c.JSON(404, gin.H{"error": "not_found"})
		return
	}
	if proposal.Finding == nil || proposal.Finding.ScanTask == nil || proposal.Finding.ScanTask.Project == nil || !h.canWriteProject(c, proposal.Finding.ScanTask.Project) {
		c.JSON(403, gin.H{"error": "forbidden"})
		return
	}
	if proposal.Status == "published" {
		c.JSON(409, gin.H{"error": "proposal_already_published"})
		return
	}
	var req struct {
		Status string `json:"status"`
	}
	if c.ShouldBindJSON(&req) != nil || (req.Status != "approved" && req.Status != "rejected") {
		c.JSON(400, gin.H{"error": "invalid_status"})
		return
	}
	if err := h.DB.Model(&models.FixProposal{}).Where("id = ? AND status <> ?", proposal.ID, "published").Update("status", req.Status).Error; err != nil {
		c.JSON(500, gin.H{"error": "update_failed"})
		return
	}
	proposal.Status = req.Status
	c.JSON(200, proposal)
}

func firstNonZero(values ...int) int {
	for _, value := range values {
		if value > 0 {
			return value
		}
	}
	return 0
}
