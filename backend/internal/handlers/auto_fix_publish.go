package handlers

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	"github.com/aicr/platform/internal/middleware"
	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/scan"
	cryptoutil "github.com/aicr/platform/pkg/crypto"
	"github.com/gin-gonic/gin"
)

func repositorySlug(raw string) string {
	raw = strings.TrimSpace(strings.TrimSuffix(raw, ".git"))
	if strings.Contains(raw, "@") && strings.Contains(raw, ":") && !strings.Contains(raw, "://") {
		raw = strings.SplitN(raw, ":", 2)[1]
	} else if parsed, err := url.Parse(raw); err == nil && parsed.Path != "" {
		raw = parsed.Path
	}
	return strings.Trim(strings.ReplaceAll(raw, "\\", "/"), "/")
}
func providerJSON(method, endpoint string, headers map[string]string, payload interface{}, out interface{}) error {
	var body io.Reader
	if payload != nil {
		raw, _ := json.Marshal(payload)
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, endpoint, body)
	if err != nil {
		return err
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 10<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("provider API %s: %s", resp.Status, string(raw))
	}
	if out != nil {
		return json.Unmarshal(raw, out)
	}
	return nil
}
func replaceProposalSource(content string, proposal *models.FixProposal) (string, error) {
	original := strings.TrimSpace(proposal.OriginalCode)
	fixed := strings.TrimSpace(proposal.FixedCode)
	if original == "" || fixed == "" {
		return "", fmt.Errorf("proposal lacks source or fixed code")
	}
	if !strings.Contains(content, original) {
		return "", fmt.Errorf("source changed since proposal was created")
	}
	return strings.Replace(content, original, fixed, 1), nil
}

func (h *Handler) PublishFixProposal(c *gin.Context) {
	var proposal models.FixProposal
	if h.DB.Preload("Finding.ScanTask.Project").First(&proposal, "id = ?", c.Param("proposal_id")).Error != nil {
		c.JSON(404, gin.H{"error": "not_found"})
		return
	}
	if proposal.Finding == nil || proposal.Finding.ScanTask == nil || proposal.Finding.ScanTask.Project == nil || !h.canWriteProject(c, proposal.Finding.ScanTask.Project) {
		c.JSON(403, gin.H{"error": "forbidden"})
		return
	}
	if proposal.Status != "approved" {
		c.JSON(409, gin.H{"error": "proposal_must_be_approved"})
		return
	}
	project := proposal.Finding.ScanTask.Project
	provider := strings.ToLower(project.RepoType)
	if provider != "github" && provider != "gitlab" {
		c.JSON(409, gin.H{"error": "provider_not_supported"})
		return
	}
	var req struct {
		BaseBranch string `json:"base_branch"`
		Title      string `json:"title"`
		// AcknowledgeUnverified publishes a fix the re-check could not verify;
		// the reviewer's id is recorded with the verification.
		AcknowledgeUnverified bool `json:"acknowledge_unverified"`
	}
	_ = c.ShouldBindJSON(&req)
	if proposal.VerificationStatus != scan.FixVerified {
		verification := h.fixProposalVerification(c.Request.Context(), &proposal, middleware.GetUserID(c), true)
		if verification.Status != scan.FixVerified {
			if !req.AcknowledgeUnverified || verification.Status == scan.FixRejected {
				h.storeFixVerification(&proposal, verification)
				c.JSON(409, gin.H{"error": "fix_not_verified", "verification": verification, "reasons": verification.Reasons()})
				return
			}
			verification.Acknowledged = middleware.GetUserID(c)
		}
		h.storeFixVerification(&proposal, verification)
	}
	if req.BaseBranch == "" {
		req.BaseBranch = firstNonEmpty(project.RepoBranch, "main")
	}
	if req.Title == "" {
		req.Title = "fix: " + proposal.Finding.Title
	}
	currentUserID := middleware.GetUserID(c)
	var cred models.GitCredential
	if h.DB.Where("user_id = ? AND platform = ?", currentUserID, provider).Order("updated_at desc").First(&cred).Error != nil {
		c.JSON(409, gin.H{"error": "git_credential_not_configured"})
		return
	}
	token, err := cryptoutil.AESDecryptString(gitCredentialEncryptionKey(), cred.TokenEncrypted)
	if err != nil {
		c.JSON(500, gin.H{"error": "credential_decrypt_failed"})
		return
	}
	shortID := strings.ReplaceAll(proposal.ID, "-", "")
	if len(shortID) > 12 {
		shortID = shortID[:12]
	}
	branch := firstNonEmpty(strings.TrimSpace(proposal.BranchName), "aicr/fix-"+shortID)
	var prURL string
	var branchPushed bool
	if provider == "github" {
		prURL, branchPushed, err = h.publishGitHubFix(project, token, &proposal, branch, req.BaseBranch, req.Title, cred.BaseURL)
	} else {
		prURL, branchPushed, err = h.publishGitLabFix(project, token, &proposal, branch, req.BaseBranch, req.Title, cred.BaseURL)
	}
	if err != nil {
		resp := gin.H{"error": "publish_failed", "message": err.Error()}
		if branchPushed {
			_ = h.DB.Model(&models.FixProposal{}).Where("id = ?", proposal.ID).Update("branch_name", branch).Error
			proposal.BranchName = branch
			resp["branch_name"] = branch
		}
		c.JSON(502, resp)
		return
	}
	h.DB.Model(&models.FixProposal{}).Where("id = ?", proposal.ID).Updates(map[string]interface{}{"status": "published", "branch_name": branch, "pull_request_url": prURL})
	proposal.Status = "published"
	proposal.BranchName = branch
	proposal.PullRequestURL = prURL
	c.JSON(200, proposal)
}
func (h *Handler) publishGitHubFix(project *models.Project, token string, proposal *models.FixProposal, branch, baseBranch, title, configuredBase string) (string, bool, error) {
	api := githubAPIBase(configuredBase)
	repo := repositorySlug(project.RepoURL)
	headers := map[string]string{"Authorization": "Bearer " + token, "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
	var ref struct {
		Object struct {
			SHA string `json:"sha"`
		} `json:"object"`
	}
	if err := providerJSON("GET", fmt.Sprintf("%s/repos/%s/git/ref/heads/%s", api, repo, url.PathEscape(baseBranch)), headers, nil, &ref); err != nil {
		return "", false, err
	}
	branchExisted := false
	if err := providerJSON("POST", fmt.Sprintf("%s/repos/%s/git/refs", api, repo), headers, map[string]string{"ref": "refs/heads/" + branch, "sha": ref.Object.SHA}, nil); err != nil {
		if !strings.Contains(err.Error(), "422") {
			return "", false, err
		}
		branchExisted = true
	}
	filePath := strings.TrimPrefix(filepath.ToSlash(proposal.FilePath), "/")
	var file struct {
		SHA     string `json:"sha"`
		Content string `json:"content"`
	}
	if err := providerJSON("GET", fmt.Sprintf("%s/repos/%s/contents/%s?ref=%s", api, repo, filePath, url.QueryEscape(branch)), headers, nil, &file); err != nil {
		return "", false, err
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(file.Content, "\n", ""))
	if err != nil {
		return "", false, err
	}
	if !branchAlreadyContainsFix(string(decoded), proposal, branchExisted) {
		updated, err := replaceProposalSource(string(decoded), proposal)
		if err != nil {
			return "", false, err
		}
		payload := map[string]string{"message": title, "content": base64.StdEncoding.EncodeToString([]byte(updated)), "sha": file.SHA, "branch": branch}
		if err := providerJSON("PUT", fmt.Sprintf("%s/repos/%s/contents/%s", api, repo, filePath), headers, payload, nil); err != nil {
			return "", false, err
		}
	}
	var pr struct {
		HTMLURL string `json:"html_url"`
	}
	if err := providerJSON("POST", fmt.Sprintf("%s/repos/%s/pulls", api, repo), headers, map[string]string{"title": title, "head": branch, "base": baseBranch, "body": "Automated fix proposal generated by AICR. Review and test before merging."}, &pr); err != nil {
		return "", true, err
	}
	return pr.HTMLURL, true, nil
}
func (h *Handler) publishGitLabFix(project *models.Project, token string, proposal *models.FixProposal, branch, baseBranch, title, configuredBase string) (string, bool, error) {
	api := gitLabAPIBase(configuredBase)
	repo := repositorySlug(project.RepoURL)
	projectID := url.PathEscape(repo)
	headers := map[string]string{"PRIVATE-TOKEN": token}
	branchExisted := false
	if err := providerJSON("POST", fmt.Sprintf("%s/projects/%s/repository/branches", api, projectID), headers, map[string]string{"branch": branch, "ref": baseBranch}, nil); err != nil {
		if !strings.Contains(err.Error(), "already exists") {
			return "", false, err
		}
		branchExisted = true
	}
	filePath := strings.TrimPrefix(filepath.ToSlash(proposal.FilePath), "/")
	var file struct {
		Content string `json:"content"`
	}
	if err := providerJSON("GET", fmt.Sprintf("%s/projects/%s/repository/files/%s?ref=%s", api, projectID, url.PathEscape(filePath), url.QueryEscape(branch)), headers, nil, &file); err != nil {
		return "", false, err
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(file.Content, "\n", ""))
	if err != nil {
		return "", false, err
	}
	if !branchAlreadyContainsFix(string(decoded), proposal, branchExisted) {
		updated, err := replaceProposalSource(string(decoded), proposal)
		if err != nil {
			return "", false, err
		}
		commit := map[string]interface{}{"branch": branch, "commit_message": title, "actions": []map[string]string{{"action": "update", "file_path": filePath, "content": updated}}}
		if err := providerJSON("POST", fmt.Sprintf("%s/projects/%s/repository/commits", api, projectID), headers, commit, nil); err != nil {
			return "", false, err
		}
	}
	var mr struct {
		WebURL string `json:"web_url"`
	}
	if err := providerJSON("POST", fmt.Sprintf("%s/projects/%s/merge_requests", api, projectID), headers, map[string]string{"source_branch": branch, "target_branch": baseBranch, "title": title, "description": "Automated fix proposal generated by AICR. Review and test before merging."}, &mr); err != nil {
		return "", true, err
	}
	return mr.WebURL, true, nil
}

func branchAlreadyContainsFix(content string, proposal *models.FixProposal, branchExisted bool) bool {
	if !branchExisted || proposal == nil {
		return false
	}
	fixed := strings.TrimSpace(proposal.FixedCode)
	original := strings.TrimSpace(proposal.OriginalCode)
	return fixed != "" && strings.Contains(content, fixed) && (original == "" || !strings.Contains(content, original))
}
