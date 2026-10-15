package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/reponet"
	"gorm.io/gorm"
)

const sourceRevisionCacheTTL = 30 * time.Second

type cachedSourceRevision struct {
	revision  string
	expiresAt time.Time
}

var sourceRevisionCache = struct {
	sync.Mutex
	items map[string]cachedSourceRevision
}{items: map[string]cachedSourceRevision{}}

// ensureScanTaskSourcePins resolves remote branch heads before a task enters
// the queue. The pin lives in task.Config, so delayed execution and retries
// cannot silently scan a newer checkout than the source selected at creation.
func ensureScanTaskSourcePins(db *gorm.DB, task *models.ScanTask, project *models.Project) error {
	if db == nil || task == nil || project == nil {
		return fmt.Errorf("cannot pin source revision without task and project")
	}

	values := map[string]interface{}{}
	if strings.TrimSpace(task.Config) != "" {
		if err := json.Unmarshal([]byte(task.Config), &values); err != nil {
			return fmt.Errorf("invalid scan config: %w", err)
		}
	}
	if values == nil {
		values = map[string]interface{}{}
	}
	pins := sourceRevisionPins(values["source_revisions"])

	type remoteSource struct {
		project *models.Project
		primary bool
	}
	sources := make([]remoteSource, 0, 1)
	if isRemoteRepositoryType(project.RepoType) && strings.TrimSpace(project.RepoURL) != "" {
		sources = append(sources, remoteSource{project: project, primary: true})
	}

	var repositories []models.ProjectRepository
	if err := db.Where("project_id = ? AND is_active = ?", project.ID, true).
		Order("is_primary DESC, created_at ASC").Find(&repositories).Error; err != nil {
		return fmt.Errorf("load project repositories before source pin: %w", err)
	}
	for i := range repositories {
		repository := repositories[i]
		effectiveRepoType := firstNonEmpty(repository.RepoType, project.RepoType)
		if repository.IsPrimary || !isRemoteRepositoryType(effectiveRepoType) || strings.TrimSpace(repository.RepoURL) == "" {
			continue
		}
		repoProject := *project
		repoProject.RepoType = effectiveRepoType
		repoProject.RepoURL = repository.RepoURL
		repoProject.RepoBranch = firstNonEmpty(repository.Branch, project.RepoBranch)
		sources = append(sources, remoteSource{project: &repoProject})
	}
	if len(sources) == 0 {
		return nil
	}

	changed := false
	for _, source := range sources {
		key := scanSourceRevisionKey(source.project.RepoURL, source.project.RepoBranch)
		if validGitRevision(pins[key]) {
			continue
		}
		revision := ""
		if source.primary {
			revision = configuredSourceRevision(values)
		}
		if revision == "" {
			var err error
			revision, err = resolveRemoteSourceRevision(db, task, source.project)
			if err != nil {
				return fmt.Errorf("pin source revision for %s: %w", redactCredentials(source.project.RepoURL), err)
			}
		}
		pins[key] = revision
		changed = true
	}
	if !changed {
		return nil
	}

	values["source_revisions"] = pins
	values["source_pinned_at"] = time.Now().UTC().Format(time.RFC3339Nano)
	raw, err := json.Marshal(values)
	if err != nil {
		return fmt.Errorf("encode source revision pins: %w", err)
	}
	task.Config = string(raw)
	if err := db.Model(&models.ScanTask{}).Where("id = ?", task.ID).Update("config", task.Config).Error; err != nil {
		return fmt.Errorf("persist source revision pins: %w", err)
	}
	return nil
}

func isRemoteRepositoryType(repoType string) bool {
	switch strings.ToLower(strings.TrimSpace(repoType)) {
	case "github", "gitlab", "gitea", "git":
		return true
	default:
		return false
	}
}

func configuredSourceRevision(values map[string]interface{}) string {
	for _, key := range []string{"head_sha", "commit_sha", "source_revision"} {
		if value, ok := values[key].(string); ok && validGitRevision(value) {
			return strings.ToLower(strings.TrimSpace(value))
		}
	}
	return ""
}

func sourceRevisionPins(raw interface{}) map[string]string {
	result := map[string]string{}
	switch values := raw.(type) {
	case map[string]interface{}:
		for key, value := range values {
			if revision, ok := value.(string); ok && validGitRevision(revision) {
				result[key] = strings.ToLower(strings.TrimSpace(revision))
			}
		}
	case map[string]string:
		for key, revision := range values {
			if validGitRevision(revision) {
				result[key] = strings.ToLower(strings.TrimSpace(revision))
			}
		}
	}
	return result
}

func scanSourceRevisionKey(repoURL, branch string) string {
	return cloneWorkspaceIdentity(repoURL, branch, "")
}

func taskPinnedSourceRevision(configJSON, repoURL, branch string) string {
	var values map[string]interface{}
	if json.Unmarshal([]byte(configJSON), &values) != nil {
		return ""
	}
	return sourceRevisionPins(values["source_revisions"])[scanSourceRevisionKey(repoURL, branch)]
}

func validGitRevision(value string) bool {
	value = strings.TrimSpace(value)
	if len(value) != 40 && len(value) != 64 {
		return false
	}
	for _, char := range value {
		if !((char >= '0' && char <= '9') || (char >= 'a' && char <= 'f') || (char >= 'A' && char <= 'F')) {
			return false
		}
	}
	return true
}

func resolveRemoteSourceRevision(db *gorm.DB, task *models.ScanTask, project *models.Project) (string, error) {
	baseCtx := activeScanContext(task.ID)
	if err := reponet.Validate(baseCtx, project.RepoURL); err != nil {
		return "", err
	}
	// Scope the short-lived batching cache to the credential owner. Reusing a
	// public revision is harmless, but a global private-repository cache would
	// disclose its current object ID to another project without credentials.
	sshCredentialID := ""
	if project.SSHCredID != nil {
		sshCredentialID = strings.TrimSpace(*project.SSHCredID)
	}
	cacheKey := strings.Join([]string{
		scanSourceRevisionKey(project.RepoURL, project.RepoBranch),
		strings.TrimSpace(task.UserID), strings.TrimSpace(project.OwnerID), sshCredentialID,
	}, "\x00")
	now := time.Now()
	sourceRevisionCache.Lock()
	if cached, ok := sourceRevisionCache.items[cacheKey]; ok && now.Before(cached.expiresAt) {
		sourceRevisionCache.Unlock()
		return cached.revision, nil
	}
	sourceRevisionCache.Unlock()

	tmpDir, err := os.MkdirTemp("", "aicr-git-pin-*")
	if err != nil {
		return "", fmt.Errorf("create git credential workspace: %w", err)
	}
	defer func() {
		if removeErr := os.RemoveAll(tmpDir); removeErr != nil {
			// The directory contains only per-command credential helpers and is
			// already bounded by MkdirTemp; failure is non-fatal to the task pin.
			return
		}
	}()

	auth, err := loadProjectGitCloneAuth(db, task, project)
	if err != nil {
		return "", err
	}
	privateKey, err := loadSSHPrivateKey(db, project)
	if err != nil {
		return "", err
	}

	branch := strings.TrimSpace(project.RepoBranch)
	refs := []string{"HEAD"}
	if branch != "" {
		if strings.HasPrefix(branch, "refs/") {
			refs = []string{branch}
		} else {
			refs = []string{"refs/heads/" + branch, "refs/tags/" + branch + "^{}", "refs/tags/" + branch}
		}
	}
	args := append([]string{"ls-remote", "--exit-code", strings.TrimSpace(project.RepoURL)}, refs...)
	ctx, cancel := context.WithTimeout(baseCtx, 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	if auth != nil {
		if err := configureGitAskPass(cmd, tmpDir, *auth); err != nil {
			return "", err
		}
	}
	if privateKey != "" {
		if err := configureGitSSHCommand(cmd, tmpDir, privateKey); err != nil {
			return "", err
		}
	}
	output, err := reponet.Output(ctx, cmd, project.RepoURL)
	if err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			return "", fmt.Errorf("git ls-remote timed out")
		}
		return "", err
	}
	revision := parseRemoteSourceRevision(string(output), refs)
	if revision == "" {
		return "", fmt.Errorf("remote branch or tag %q did not resolve to a commit", firstNonEmpty(branch, "HEAD"))
	}

	sourceRevisionCache.Lock()
	sourceRevisionCache.items[cacheKey] = cachedSourceRevision{revision: revision, expiresAt: now.Add(sourceRevisionCacheTTL)}
	for key, cached := range sourceRevisionCache.items {
		if now.After(cached.expiresAt) {
			delete(sourceRevisionCache.items, key)
		}
	}
	sourceRevisionCache.Unlock()
	return revision, nil
}

func parseRemoteSourceRevision(output string, preferredRefs []string) string {
	resolved := map[string]string{}
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || !validGitRevision(fields[0]) {
			continue
		}
		resolved[fields[1]] = strings.ToLower(fields[0])
	}
	for _, ref := range preferredRefs {
		if revision := resolved[ref]; revision != "" {
			return revision
		}
	}
	return ""
}

type gitCommandConfigurer func(*exec.Cmd) error

func checkoutPinnedSourceRevision(ctx context.Context, destination, branch, revision string, configure gitCommandConfigurer) error {
	revision = strings.ToLower(strings.TrimSpace(revision))
	if !validGitRevision(revision) {
		return fmt.Errorf("invalid pinned git revision")
	}
	run := func(args ...string) ([]byte, error) {
		cmd := exec.CommandContext(ctx, "git", args...)
		cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
		if configure != nil {
			if err := configure(cmd); err != nil {
				return nil, err
			}
		}
		return cmd.CombinedOutput()
	}
	current, _ := run("-C", destination, "rev-parse", "HEAD")
	if strings.EqualFold(strings.TrimSpace(string(current)), revision) {
		return nil
	}

	checkout := func() error {
		_, err := run("-C", destination, "checkout", "--detach", revision)
		if err != nil {
			return reponet.GitError()
		}
		return nil
	}
	if err := checkout(); err != nil {
		_, fetchErr := run("-C", destination, "fetch", "--depth", "1", "--no-tags", "origin", revision)
		if fetchErr != nil && strings.TrimSpace(branch) != "" {
			_, fetchErr = run("-C", destination, "fetch", "--depth", "200", "--no-tags", "origin", strings.TrimSpace(branch))
		}
		if fetchErr != nil {
			return reponet.GitError()
		}
		if err := checkout(); err != nil {
			return err
		}
	}
	verified, err := run("-C", destination, "rev-parse", "HEAD")
	if err != nil || !strings.EqualFold(strings.TrimSpace(string(verified)), revision) {
		return fmt.Errorf("checked out source does not match pinned revision %s", revision)
	}
	return nil
}

// PrimarySourceRevision returns the commit a task scanned (or will scan) for
// the project's primary source: an explicit head_sha/commit_sha in the task
// config, the revision pinned at queue time, or the revision recorded in the
// source snapshot. It returns "" when none is known (uploaded archives).
func PrimarySourceRevision(task *models.ScanTask, project *models.Project) string {
	if task == nil {
		return ""
	}
	values := map[string]interface{}{}
	if json.Unmarshal([]byte(task.Config), &values) == nil && values != nil {
		if revision := configuredSourceRevision(values); revision != "" {
			return revision
		}
		if project != nil {
			if revision := taskPinnedSourceRevision(task.Config, project.RepoURL, project.RepoBranch); revision != "" {
				return revision
			}
		}
	}
	var snapshot struct {
		Source struct {
			Repositories []struct {
				Prefix   string `json:"prefix"`
				Revision string `json:"revision"`
			} `json:"repositories"`
		} `json:"source"`
	}
	if json.Unmarshal([]byte(task.SnapshotJSON), &snapshot) == nil {
		fallback := ""
		for _, repository := range snapshot.Source.Repositories {
			revision := strings.ToLower(strings.TrimSpace(repository.Revision))
			if !validGitRevision(revision) {
				continue
			}
			if strings.TrimSpace(repository.Prefix) == "" {
				return revision
			}
			if fallback == "" {
				fallback = revision
			}
		}
		if fallback != "" {
			return fallback
		}
	}
	return ""
}
