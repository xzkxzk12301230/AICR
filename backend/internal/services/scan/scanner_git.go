package scan

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/aicr/platform/internal/config"
	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/reponet"
	cryptoutil "github.com/aicr/platform/pkg/crypto"
	"gorm.io/gorm"
)

// cloneRepo 克隆代码仓库
func cloneRepo(db *gorm.DB, task *models.ScanTask, project *models.Project) (string, func(), error) {
	repoURL := strings.TrimSpace(project.RepoURL)
	if err := reponet.Validate(activeScanContext(task.ID), repoURL); err != nil {
		return "", func() {}, err
	}
	if repoURL == "" {
		return "", func() {}, fmt.Errorf("repo url is empty")
	}

	// 创建临时目录
	// Keep cloned repositories below the shared workspace when configured. The
	// host Docker daemon cannot mount the backend container's private /tmp into
	// sibling sandbox containers.
	workspaceRoot := ""
	if config.Config != nil {
		workspaceRoot = strings.TrimSpace(config.Config.SandboxWorkspaceRoot)
	}
	if workspaceRoot != "" {
		if err := os.MkdirAll(workspaceRoot, 0o750); err != nil {
			return "", func() {}, fmt.Errorf("create scan workspace: %w", err)
		}
	}
	tmpDir, err := cloneWorkspaceDir(workspaceRoot, task.ID)
	if err != nil {
		return "", func() {}, err
	}
	cleanup := func() {
		if err := os.RemoveAll(tmpDir); err != nil {
			log.Printf("cleanup scan temp dir failed: %v", err)
		}
	}

	pinnedRevision := taskPinnedSourceRevision(task.Config, repoURL, project.RepoBranch)
	destDir := filepath.Join(tmpDir, "source")
	if reusableCloneWorkspace(tmpDir, destDir, task.ID, repoURL, project.RepoBranch, pinnedRevision) {
		log.Printf("[Scan %s] reusing interrupted scan source workspace %s", task.ID, destDir)
		return destDir, cleanup, nil
	}
	if err := os.RemoveAll(tmpDir); err != nil {
		return "", func() {}, fmt.Errorf("reset scan workspace: %w", err)
	}
	if err := os.MkdirAll(tmpDir, 0o750); err != nil {
		return "", func() {}, fmt.Errorf("create task scan workspace: %w", err)
	}
	args := []string{
		"clone",
		"-c", "http.version=HTTP/1.1",
		"-c", "http.postBuffer=1048576000",
		"-c", "core.compression=0",
	}
	// Full/agent/quick scans only inspect the checked-out source tree. Fetching
	// the complete repository history needlessly increases the chance of TLS
	// EOF/early-EOF failures on large repositories. Incremental scans retain the
	// full history because their configured base revision may be older than HEAD.
	if !strings.EqualFold(strings.TrimSpace(task.ScanType), "incremental") {
		args = append(args, "--depth", "1", "--no-tags")
	}
	if branch := strings.TrimSpace(project.RepoBranch); branch != "" && pinnedRevision == "" {
		args = append(args, "--branch", branch)
	}
	args = append(args, repoURL, destDir)

	baseCtx, stop := scanExecutionContext(db, task.ID)
	defer stop()
	ctx, cancel := context.WithTimeout(baseCtx, 10*time.Minute)
	defer cancel()

	auth, err := loadProjectGitCloneAuth(db, task, project)
	if err != nil {
		cleanup()
		return "", func() {}, err
	}
	privateKey, err := loadSSHPrivateKey(db, project)
	if err != nil {
		cleanup()
		return "", func() {}, err
	}
	var networkCleanups []func()
	defer func() {
		for _, closeNetwork := range networkCleanups {
			closeNetwork()
		}
	}()
	configureGitCommand := func(cmd *exec.Cmd) error {
		cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
		if auth != nil {
			if err := configureGitAskPass(cmd, tmpDir, *auth); err != nil {
				return err
			}
		}
		if privateKey != "" {
			if err := configureGitSSHCommand(cmd, tmpDir, privateKey); err != nil {
				return err
			}
		}
		closeNetwork, err := reponet.Prepare(ctx, cmd, repoURL)
		if err != nil {
			return err
		}
		networkCleanups = append(networkCleanups, closeNetwork)
		return nil
	}

	maxRetries := 3
	var cloneFailure error
cloneAttempts:
	for i := 0; i < maxRetries; i++ {
		os.RemoveAll(destDir)

		cmd := exec.CommandContext(ctx, "git", args...)
		if err := configureGitCommand(cmd); err != nil {
			cleanup()
			return "", func() {}, err
		}

		output, commandErr := cmd.CombinedOutput()
		err = commandErr
		if err == nil {
			break
		}
		cloneFailure = reponet.GitCommandError(output)
		log.Printf("[Scan %s] Git clone attempt=%d/%d failed: %v", task.ID, i+1, maxRetries, cloneFailure)
		if ctx.Err() != nil {
			break
		}
		retryDelay := time.NewTimer(time.Duration(i+1) * 2 * time.Second)
		select {
		case <-ctx.Done():
			if !retryDelay.Stop() {
				<-retryDelay.C
			}
			break cloneAttempts
		case <-retryDelay.C:
		}
	}

	if err != nil {
		cleanup()
		if errors.Is(ctx.Err(), context.Canceled) {
			return "", func() {}, errScanCancelled
		}
		if ctx.Err() == context.DeadlineExceeded {
			return "", func() {}, fmt.Errorf("git clone timed out")
		}
		return "", func() {}, cloneFailure
	}
	if pinnedRevision != "" {
		if err := checkoutPinnedSourceRevision(ctx, destDir, project.RepoBranch, pinnedRevision, configureGitCommand); err != nil {
			cleanup()
			return "", func() {}, err
		}
	}
	if markerErr := writeCloneWorkspaceMarker(tmpDir, task.ID, repoURL, project.RepoBranch, pinnedRevision); markerErr != nil {
		log.Printf("[Scan %s] warning: cloned source cannot be reused after interruption: %v", task.ID, markerErr)
	}

	return destDir, cleanup, nil
}

const cloneWorkspaceMarkerName = ".aicr-clone-workspace.json"

type cloneWorkspaceMarker struct {
	TaskID   string `json:"task_id"`
	Identity string `json:"identity"`
}

func cloneWorkspaceDir(workspaceRoot, taskID string) (string, error) {
	taskID = strings.TrimSpace(taskID)
	if taskID == "" {
		return "", fmt.Errorf("scan task id is empty")
	}
	for _, r := range taskID {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '-' {
			return "", fmt.Errorf("scan task id contains unsafe workspace characters")
		}
	}
	root := strings.TrimSpace(workspaceRoot)
	if root == "" {
		root = os.TempDir()
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return "", fmt.Errorf("resolve scan workspace root: %w", err)
	}
	absDir := filepath.Join(absRoot, "aicr-scan-"+taskID)
	if !pathWithinRoot(absRoot, absDir) || absDir == absRoot {
		return "", fmt.Errorf("resolved scan workspace is outside its root")
	}
	return absDir, nil
}

func cloneWorkspaceIdentity(repoURL, branch string, revision ...string) string {
	pinnedRevision := ""
	if len(revision) > 0 {
		pinnedRevision = strings.ToLower(strings.TrimSpace(revision[0]))
	}
	sum := sha256.Sum256([]byte(strings.TrimSpace(repoURL) + "\x00" + strings.TrimSpace(branch) + "\x00" + pinnedRevision))
	return fmt.Sprintf("%x", sum[:])
}

func reusableCloneWorkspace(tmpDir, destDir, taskID, repoURL, branch string, revision ...string) bool {
	markerBytes, err := os.ReadFile(filepath.Join(tmpDir, cloneWorkspaceMarkerName))
	if err != nil {
		return false
	}
	var marker cloneWorkspaceMarker
	if json.Unmarshal(markerBytes, &marker) != nil || marker.TaskID != taskID || marker.Identity != cloneWorkspaceIdentity(repoURL, branch, revision...) {
		return false
	}
	gitInfo, err := os.Stat(filepath.Join(destDir, ".git"))
	return err == nil && gitInfo.IsDir()
}

func writeCloneWorkspaceMarker(tmpDir, taskID, repoURL, branch string, revision ...string) error {
	raw, err := json.Marshal(cloneWorkspaceMarker{TaskID: taskID, Identity: cloneWorkspaceIdentity(repoURL, branch, revision...)})
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(tmpDir, cloneWorkspaceMarkerName), raw, 0o600)
}

type gitCloneAuth struct {
	Username string
	Token    string
}

func loadProjectGitCloneAuth(db *gorm.DB, task *models.ScanTask, project *models.Project) (*gitCloneAuth, error) {
	auth, err := loadGitCloneAuth(db, task.UserID, project)
	if err != nil || auth != nil || project == nil || project.OwnerID == "" || project.OwnerID == task.UserID {
		return auth, err
	}
	return loadGitCloneAuth(db, project.OwnerID, project)
}

func loadGitCloneAuth(db *gorm.DB, userID string, project *models.Project) (*gitCloneAuth, error) {
	if db == nil || userID == "" || project == nil {
		return nil, nil
	}

	var cred models.GitCredential
	err := db.Where("user_id = ? AND platform = ?", userID, project.RepoType).
		Order("created_at DESC").
		First(&cred).Error
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, nil
		}
		return nil, fmt.Errorf("load git credential failed: %w", err)
	}

	if !gitCredentialMatchesRepo(cred, project.RepoURL) {
		return nil, nil
	}

	token, err := cryptoutil.AESDecryptString(gitCredentialEncryptionKey(), cred.TokenEncrypted)
	if err != nil {
		return nil, fmt.Errorf("decrypt git credential failed: %w", err)
	}
	token = strings.TrimSpace(token)
	if token == "" {
		return nil, fmt.Errorf("git credential token is empty")
	}

	username := strings.TrimSpace(cred.Username)
	if username == "" {
		username = defaultGitUsername(project.RepoType)
	}

	return &gitCloneAuth{Username: username, Token: token}, nil
}

func gitCredentialEncryptionKey() []byte {
	seed := ""
	if config.Config != nil {
		seed = config.Config.EncryptionKey
		if seed == "" {
			seed = config.Config.JWTSecret
		}
	}
	return cryptoutil.DeriveKey("aicr-git-cred:" + seed)
}

func gitCredentialMatchesRepo(cred models.GitCredential, repoURL string) bool {
	baseURL := strings.TrimSpace(cred.BaseURL)
	if baseURL == "" {
		return true
	}

	baseHost := gitURLHost(baseURL)
	repoHost := gitURLHost(repoURL)
	return baseHost != "" && repoHost != "" && strings.EqualFold(baseHost, repoHost)
}

func gitURLHost(rawURL string) string {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return ""
	}

	if parsed, err := url.Parse(rawURL); err == nil && parsed.Hostname() != "" {
		return strings.ToLower(parsed.Hostname())
	}

	if at := strings.Index(rawURL, "@"); at >= 0 {
		hostPart := rawURL[at+1:]
		if colon := strings.Index(hostPart, ":"); colon >= 0 {
			hostPart = hostPart[:colon]
		}
		if slash := strings.Index(hostPart, "/"); slash >= 0 {
			hostPart = hostPart[:slash]
		}
		return strings.ToLower(strings.TrimSpace(hostPart))
	}

	return ""
}

func defaultGitUsername(platform string) string {
	switch strings.ToLower(strings.TrimSpace(platform)) {
	case "github":
		return "x-access-token"
	case "gitlab":
		return "oauth2"
	default:
		return "git"
	}
}

func configureGitAskPass(cmd *exec.Cmd, tmpDir string, auth gitCloneAuth) error {
	askPassPath := filepath.Join(tmpDir, "git-askpass")
	script := "#!/bin/sh\ncase \"$1\" in\n*Username*) printf '%s\\n' \"$AICR_GIT_USERNAME\" ;;\n*) printf '%s\\n' \"$AICR_GIT_TOKEN\" ;;\nesac\n"
	mode := os.FileMode(0700)
	if runtime.GOOS == "windows" {
		askPassPath += ".cmd"
		script = "@echo off\r\necho %1 | findstr /I \"Username\" >nul\r\nif not errorlevel 1 (\r\n  powershell -NoProfile -Command \"[Console]::Out.WriteLine($env:AICR_GIT_USERNAME)\"\r\n) else (\r\n  powershell -NoProfile -Command \"[Console]::Out.WriteLine($env:AICR_GIT_TOKEN)\"\r\n)\r\n"
		mode = 0600
	}

	if err := os.WriteFile(askPassPath, []byte(script), mode); err != nil {
		return fmt.Errorf("create git askpass helper failed: %w", err)
	}

	cmd.Env = append(os.Environ(),
		"GIT_ASKPASS="+askPassPath,
		"GIT_TERMINAL_PROMPT=0",
		"AICR_GIT_USERNAME="+auth.Username,
		"AICR_GIT_TOKEN="+auth.Token,
	)
	return nil
}

func loadSSHPrivateKey(db *gorm.DB, project *models.Project) (string, error) {
	if db == nil || project == nil || project.SSHCredID == nil || strings.TrimSpace(*project.SSHCredID) == "" {
		return "", nil
	}

	var cred models.SSHCred
	if err := db.First(&cred, "id = ?", *project.SSHCredID).Error; err != nil {
		return "", fmt.Errorf("load ssh credential failed: %w", err)
	}

	privateKey, err := decryptSSHPrivateKey(cred.PrivateKey)
	if err != nil {
		return "", fmt.Errorf("decrypt ssh credential failed: %w", err)
	}
	return privateKey, nil
}

func decryptSSHPrivateKey(value string) (string, error) {
	if strings.TrimSpace(value) == "" {
		return "", fmt.Errorf("ssh private key is empty")
	}

	plain, err := cryptoutil.AESDecryptString(sshCredentialEncryptionKey(), value)
	if err == nil {
		return plain, nil
	}

	// Backward compatibility for credentials created before encryption was added.
	if looksLikeSSHPrivateKey(value) {
		return value, nil
	}
	return "", err
}

func sshCredentialEncryptionKey() []byte {
	seed := ""
	if config.Config != nil {
		seed = config.Config.EncryptionKey
		if seed == "" {
			seed = config.Config.JWTSecret
		}
	}
	return cryptoutil.DeriveKey("aicr-ssh-cred:" + seed)
}

func looksLikeSSHPrivateKey(value string) bool {
	value = strings.TrimSpace(value)
	return strings.Contains(value, "-----BEGIN ") && strings.Contains(value, "PRIVATE KEY-----")
}

func configureGitSSHCommand(cmd *exec.Cmd, tmpDir, privateKey string) error {
	keyPath := filepath.Join(tmpDir, "git-ssh-key")
	if runtime.GOOS == "windows" {
		keyPath += ".key"
	}

	if !strings.HasSuffix(privateKey, "\n") {
		privateKey += "\n"
	}
	if err := os.WriteFile(keyPath, []byte(privateKey), 0600); err != nil {
		return fmt.Errorf("create git ssh key failed: %w", err)
	}

	sshCommand := fmt.Sprintf("ssh -i %s -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new", shellQuotePath(keyPath))
	env := cmd.Env
	if len(env) == 0 {
		env = os.Environ()
	}
	cmd.Env = append(env, "GIT_SSH_COMMAND="+sshCommand)
	return nil
}

func shellQuotePath(path string) string {
	if runtime.GOOS == "windows" {
		return `"` + strings.ReplaceAll(path, `"`, `\"`) + `"`
	}
	return "'" + strings.ReplaceAll(path, "'", "'\\''") + "'"
}

func isGitRepository(rootPath string) bool {
	info, err := os.Stat(filepath.Join(rootPath, ".git"))
	return err == nil && info != nil
}

func gitDiffChangedFiles(rootPath, baseRef, headRef string) ([]string, error) {
	if err := validateGitRefs(baseRef, headRef); err != nil {
		return nil, err
	}
	paths, err := runGitChangedPaths(rootPath, baseRef+"..."+headRef)
	if err == nil {
		return paths, nil
	}
	return runGitChangedPaths(rootPath, baseRef, headRef)
}

func gitWorkingTreeChangedFiles(rootPath string) ([]string, error) {
	var allPaths []string
	for _, args := range [][]string{
		{"diff", "--name-only", "--diff-filter=ACMRTUXB", "HEAD"},
		{"diff", "--name-only", "--cached", "--diff-filter=ACMRTUXB"},
		{"ls-files", "--others", "--exclude-standard"},
	} {
		paths, err := runGitNameOnly(rootPath, args...)
		if err != nil {
			return nil, err
		}
		allPaths = append(allPaths, paths...)
	}
	return uniqueStrings(allPaths), nil
}

func runGitNameOnly(rootPath string, args ...string) ([]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	cmdArgs := append([]string{"-C", rootPath}, args...)
	cmd := exec.CommandContext(ctx, "git", cmdArgs...)
	output, err := cmd.CombinedOutput()
	if err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			return nil, fmt.Errorf("git %s timed out", strings.Join(args, " "))
		}
		return nil, fmt.Errorf("git %s failed: %s", strings.Join(args, " "), trimCommandOutput(redactCredentials(string(output)), err))
	}
	return parseNameOnlyOutput(string(output)), nil
}

func parseNameOnlyOutput(output string) []string {
	lines := strings.Split(output, "\n")
	paths := make([]string, 0, len(lines))
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line != "" {
			paths = append(paths, line)
		}
	}
	return uniqueStrings(paths)
}

func uniqueStrings(values []string) []string {
	seen := make(map[string]bool, len(values))
	unique := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		unique = append(unique, value)
	}
	sort.Strings(unique)
	return unique
}

func redactCredentials(output string) string {
	return urlCredentialPattern.ReplaceAllString(output, "${1}***@")
}

func trimCommandOutput(output string, errs ...error) string {
	output = strings.TrimSpace(output)
	if output == "" {
		for _, err := range errs {
			if err != nil && strings.TrimSpace(err.Error()) != "" {
				return err.Error()
			}
		}
		return "unknown error"
	}
	return truncateUTF8Text(output, 1000, "...")
}
