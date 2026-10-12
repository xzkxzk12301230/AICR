package handlers

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/aicr/platform/internal/models"
	cryptoutil "github.com/aicr/platform/pkg/crypto"
)

type webhookScanContext struct {
	Trigger           string `json:"trigger"`
	Provider          string `json:"provider"`
	Repository        string `json:"repository"`
	HeadRef           string `json:"head_ref"`
	PullRequestNumber int    `json:"pull_request_number"`
}

func (h *Handler) dispatchRepositoryScanResult(taskID string) {
	var task models.ScanTask
	if h.DB.First(&task, "id = ?", taskID).Error != nil {
		return
	}
	var metadata webhookScanContext
	if json.Unmarshal([]byte(task.Config), &metadata) != nil || metadata.Trigger != "webhook" || metadata.Repository == "" || metadata.HeadRef == "" {
		return
	}
	var cred models.GitCredential
	if h.DB.Where("user_id = ? AND platform = ?", task.UserID, metadata.Provider).Order("updated_at desc").First(&cred).Error != nil {
		log.Printf("[Webhook] no %s credential for result callback task=%s", metadata.Provider, taskID)
		return
	}
	token, err := cryptoutil.AESDecryptString(gitCredentialEncryptionKey(), cred.TokenEncrypted)
	if err != nil {
		return
	}
	state := "success"
	if task.Status == "failed" || task.Status == "cancelled" {
		state = "failure"
	}
	description := fmt.Sprintf("AICR %s: %d findings (%d critical, %d high)", task.Status, task.Findings, task.Critical, task.High)
	comment := fmt.Sprintf("### AICR code audit\n\n- Status: **%s**\n- Findings: **%d**\n- Critical / High / Medium / Low: **%d / %d / %d / %d**\n- Scan task: `%s`", task.Status, task.Findings, task.Critical, task.High, task.Medium, task.Low, task.ID)
	if metadata.Provider == "github" {
		h.postGitHubScanResult(cred.BaseURL, token, metadata, state, description, comment)
	} else if metadata.Provider == "gitlab" {
		h.postGitLabScanResult(cred.BaseURL, token, metadata, state, description, comment)
	}
}
func callbackHTTP(method, endpoint string, headers map[string]string, payload interface{}) error {
	raw, _ := json.Marshal(payload)
	request, err := http.NewRequest(method, endpoint, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		request.Header.Set(k, v)
	}
	client := &http.Client{Timeout: 20 * time.Second}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(response.Body, 4096))
		return fmt.Errorf("callback %s: %s", response.Status, string(body))
	}
	return nil
}
func githubAPIBase(base string) string {
	base = strings.TrimRight(strings.TrimSpace(base), "/")
	if base == "" || strings.Contains(base, "github.com") {
		return "https://api.github.com"
	}
	if !strings.HasSuffix(base, "/api/v3") {
		base += "/api/v3"
	}
	return base
}
func (h *Handler) postGitHubScanResult(base, token string, meta webhookScanContext, state, description, comment string) {
	api := githubAPIBase(base)
	headers := map[string]string{"Authorization": "Bearer " + token, "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
	if err := callbackHTTP("POST", fmt.Sprintf("%s/repos/%s/statuses/%s", api, meta.Repository, url.PathEscape(meta.HeadRef)), headers, map[string]interface{}{"state": state, "context": "AICR/code-audit", "description": description}); err != nil {
		log.Printf("[Webhook] GitHub status failed: %v", err)
	}
	if meta.PullRequestNumber > 0 {
		if err := callbackHTTP("POST", fmt.Sprintf("%s/repos/%s/issues/%d/comments", api, meta.Repository, meta.PullRequestNumber), headers, map[string]string{"body": comment}); err != nil {
			log.Printf("[Webhook] GitHub comment failed: %v", err)
		}
	}
}
func gitLabAPIBase(base string) string {
	base = strings.TrimRight(strings.TrimSpace(base), "/")
	if base == "" {
		base = "https://gitlab.com"
	}
	if !strings.HasSuffix(base, "/api/v4") {
		base += "/api/v4"
	}
	return base
}
func (h *Handler) postGitLabScanResult(base, token string, meta webhookScanContext, state, description, comment string) {
	api := gitLabAPIBase(base)
	headers := map[string]string{"PRIVATE-TOKEN": token}
	gitlabState := "success"
	if state != "success" {
		gitlabState = "failed"
	}
	project := url.PathEscape(meta.Repository)
	if err := callbackHTTP("POST", fmt.Sprintf("%s/projects/%s/statuses/%s", api, project, url.PathEscape(meta.HeadRef)), headers, map[string]interface{}{"state": gitlabState, "name": "AICR/code-audit", "description": description}); err != nil {
		log.Printf("[Webhook] GitLab status failed: %v", err)
	}
	if meta.PullRequestNumber > 0 {
		if err := callbackHTTP("POST", fmt.Sprintf("%s/projects/%s/merge_requests/%d/notes", api, project, meta.PullRequestNumber), headers, map[string]string{"body": comment}); err != nil {
			log.Printf("[Webhook] GitLab comment failed: %v", err)
		}
	}
}
