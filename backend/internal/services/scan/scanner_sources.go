package scan

import (
	"context"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"

	"github.com/aicr/platform/internal/config"
	"github.com/aicr/platform/internal/models"
	"gorm.io/gorm"
)

func collectIncrementalFilesForSource(task *models.ScanTask, source scanSource, allFiles []string) ([]string, bool, error) {
	paths, hasExplicitPaths, baseRef, headRef, err := parseIncrementalConfig(task.Config)
	if err != nil {
		return nil, false, err
	}
	if hasExplicitPaths {
		return expandIncrementalImpactFiles(source.Root, allFiles, scopedIncrementalPaths(paths, source.Prefix), ""), true, nil
	}
	if baseRef != "" || headRef != "" {
		if baseRef == "" || headRef == "" {
			return nil, false, fmt.Errorf("incremental scan requires both base_ref and head_ref")
		}
		paths, err := gitDiffChangedFiles(source.Root, baseRef, headRef)
		if err != nil {
			return nil, false, err
		}
		return expandIncrementalImpactFiles(source.Root, allFiles, paths, baseRef), true, nil
	}
	if source.RepoType == "local" && isGitRepository(source.Root) {
		paths, err := gitWorkingTreeChangedFiles(source.Root)
		if err != nil {
			return nil, false, err
		}
		return expandIncrementalImpactFiles(source.Root, allFiles, paths, "HEAD"), true, nil
	}
	return nil, false, nil
}

func scopedIncrementalPaths(paths []string, prefix string) []string {
	prefix = normalizeRelativePath(prefix)
	if prefix == "" {
		return paths
	}
	result := make([]string, 0, len(paths))
	prefixWithSlash := prefix + "/"
	for _, path := range paths {
		path = normalizeRelativePath(path)
		if strings.HasPrefix(path, prefixWithSlash) {
			result = append(result, strings.TrimPrefix(path, prefixWithSlash))
			continue
		}
		// A path without a repository prefix is interpreted relative to each
		// repository, which supports CI payloads that send one list per repo.
		if !strings.Contains(path, "/") {
			result = append(result, path)
		}
	}
	return uniqueStrings(result)
}

func collectIncrementalChangedLineMapForSource(task *models.ScanTask, source scanSource, files []string) map[string]map[int]bool {
	_, hasExplicitPaths, baseRef, headRef, err := parseIncrementalConfig(task.Config)
	if err != nil || hasExplicitPaths {
		return nil
	}
	if baseRef != "" && headRef != "" {
		return markIncrementalImpactFiles(gitChangedLineMap(source.Root, baseRef, headRef), source.Root, files)
	}
	if source.RepoType == "local" && isGitRepository(source.Root) {
		return markIncrementalImpactFiles(gitChangedLineMap(source.Root, "HEAD", ""), source.Root, files)
	}
	return nil
}

func hasAdditionalScanSources(db *gorm.DB, projectID string) bool {
	var count int64
	db.Model(&models.ProjectRepository{}).
		Where("project_id = ? AND is_active = ? AND is_primary = ?", projectID, true, false).
		Count(&count)
	return count > 0
}

// fetchSourceCode 获取项目源代码。
// 返回的 cleanup 只清理扫描过程产生的临时文件，不会删除用户上传的源码目录。
func fetchSourceCode(db *gorm.DB, task *models.ScanTask, project *models.Project) (string, func(), error) {
	switch project.RepoType {
	case "upload":
		uploadPath := strings.TrimSpace(project.RepoURL)
		if uploadPath == "" {
			uploadPath = filepath.Join(".", "uploads", project.ID)
		}
		info, err := os.Stat(uploadPath)
		if err != nil {
			return "", func() {}, fmt.Errorf("uploaded source not found: %w", err)
		}
		if !info.IsDir() {
			return "", func() {}, fmt.Errorf("uploaded source path is not a directory: %s", uploadPath)
		}
		return stageSourceForSandboxContext(activeScanContext(task.ID), uploadPath)
	case "local":
		localPath := strings.TrimSpace(project.RepoURL)
		if localPath == "" {
			return "", func() {}, fmt.Errorf("local repo path is empty")
		}
		info, err := os.Stat(localPath)
		if err != nil {
			return "", func() {}, fmt.Errorf("local source not found: %w", err)
		}
		if !info.IsDir() {
			return "", func() {}, fmt.Errorf("local source path is not a directory: %s", localPath)
		}
		return stageSourceForSandboxContext(activeScanContext(task.ID), localPath)
	case "github", "gitlab", "gitea":
		return cloneRepo(db, task, project)
	default:
		return "", func() {}, fmt.Errorf("unsupported repo type: %s", project.RepoType)
	}
}

// stageSourceForSandbox makes sources that only exist inside the backend
// container visible to sibling sandbox containers. In the Compose deployment,
// the Docker daemon can mount the shared workspace from the host, but it cannot
// resolve private backend paths such as /app/uploads. Passing such a path to
// docker run silently creates an empty host directory and scanners see zero
// files. A read-only snapshot below SandboxWorkspaceRoot avoids that ambiguity.
func stageSourceForSandbox(sourcePath string) (string, func(), error) {
	return stageSourceForSandboxContext(context.Background(), sourcePath)
}

func stageSourceForSandboxContext(ctx context.Context, sourcePath string) (string, func(), error) {
	if config.Config == nil || !config.Config.SandboxEnabled {
		return sourcePath, func() {}, nil
	}
	workspaceRoot := strings.TrimSpace(config.Config.SandboxWorkspaceRoot)
	hostWorkspaceRoot := strings.TrimSpace(config.Config.SandboxHostWorkspaceRoot)
	if workspaceRoot == "" || hostWorkspaceRoot == "" {
		return sourcePath, func() {}, nil
	}

	absSource, err := filepath.Abs(sourcePath)
	if err != nil {
		return "", func() {}, fmt.Errorf("resolve source path for sandbox: %w", err)
	}
	absWorkspace, err := filepath.Abs(workspaceRoot)
	if err != nil {
		return "", func() {}, fmt.Errorf("resolve sandbox workspace: %w", err)
	}
	if pathWithinRoot(absWorkspace, absSource) {
		return absSource, func() {}, nil
	}
	if err := os.MkdirAll(absWorkspace, 0o750); err != nil {
		return "", func() {}, fmt.Errorf("create sandbox workspace: %w", err)
	}
	snapshotRoot, err := os.MkdirTemp(absWorkspace, "aicr-source-*")
	if err != nil {
		return "", func() {}, fmt.Errorf("create sandbox source snapshot: %w", err)
	}
	cleanup := func() {
		if err := os.RemoveAll(snapshotRoot); err != nil {
			log.Printf("cleanup sandbox source snapshot failed: %v", err)
		}
	}
	destination := filepath.Join(snapshotRoot, "source")
	if err := copySandboxSourceTree(ctx, absSource, destination, absWorkspace); err != nil {
		cleanup()
		return "", func() {}, fmt.Errorf("stage source in sandbox workspace: %w", err)
	}
	return destination, cleanup, nil
}

func pathWithinRoot(root, path string) bool {
	rel, err := filepath.Rel(root, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func copySandboxSourceTree(ctx context.Context, source, destination, workspaceRoot string) error {
	return filepath.WalkDir(source, func(path string, entry os.DirEntry, walkErr error) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if walkErr != nil {
			return walkErr
		}
		if path != source && pathWithinRoot(workspaceRoot, path) {
			if entry.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if entry.Type()&os.ModeSymlink != 0 {
			if entry.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		rel, err := filepath.Rel(source, path)
		if err != nil {
			return err
		}
		target := filepath.Join(destination, rel)
		if entry.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		input, err := os.Open(path)
		if err != nil {
			return err
		}
		mode := info.Mode().Perm() | 0o444
		output, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
		if err != nil {
			_ = input.Close()
			return err
		}
		_, copyErr := io.Copy(output, input)
		closeOutputErr := output.Close()
		closeInputErr := input.Close()
		if copyErr != nil {
			return copyErr
		}
		if closeOutputErr != nil {
			return closeOutputErr
		}
		return closeInputErr
	})
}

type scanSource struct {
	Name     string
	Root     string
	Prefix   string
	Branch   string
	RepoType string
	Files    []string
}

func prepareScanSources(db *gorm.DB, task *models.ScanTask, project *models.Project) ([]scanSource, func(), error) {
	var sources []scanSource
	var cleanups []func()
	cleanupAll := func() {
		for i := len(cleanups) - 1; i >= 0; i-- {
			if cleanups[i] != nil {
				cleanups[i]()
			}
		}
	}

	addSource := func(name string, sourceProject *models.Project, isPrimary bool) error {
		root, cleanup, err := fetchSourceCode(db, task, sourceProject)
		if err != nil {
			return err
		}
		cleanups = append(cleanups, cleanup)
		prefix := ""
		if !isPrimary {
			prefix = sourcePathPrefix(name)
		}
		sources = append(sources, scanSource{
			Name:     firstNonEmpty(name, sourceProject.Name, "primary"),
			Root:     root,
			Prefix:   prefix,
			Branch:   sourceProject.RepoBranch,
			RepoType: sourceProject.RepoType,
		})
		return nil
	}

	if err := addSource(firstNonEmpty(project.Name, "primary"), project, true); err != nil {
		cleanupAll()
		return nil, func() {}, err
	}

	var repositories []models.ProjectRepository
	if err := db.Where("project_id = ? AND is_active = ?", project.ID, true).
		Order("is_primary DESC, created_at ASC").
		Find(&repositories).Error; err != nil {
		cleanupAll()
		return nil, func() {}, err
	}

	for _, repository := range repositories {
		if repository.IsPrimary {
			continue
		}
		repoProject := *project
		repoProject.Name = firstNonEmpty(repository.Name, project.Name)
		repoProject.RepoType = firstNonEmpty(repository.RepoType, project.RepoType)
		repoProject.RepoURL = repository.RepoURL
		repoProject.RepoBranch = firstNonEmpty(repository.Branch, project.RepoBranch)
		if err := addSource(repoProject.Name, &repoProject, false); err != nil {
			cleanupAll()
			return nil, func() {}, fmt.Errorf("repository %s: %w", firstNonEmpty(repository.Name, repository.RepoURL), err)
		}
	}

	return sources, cleanupAll, nil
}

func sourcePathPrefix(name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return "repository"
	}
	var builder strings.Builder
	for _, r := range name {
		switch r {
		case '/', '\\', ':', '*', '?', '"', '<', '>', '|':
			builder.WriteByte('-')
		default:
			if r >= 32 {
				builder.WriteRune(r)
			}
		}
	}
	prefix := strings.Trim(builder.String(), " .-/\\")
	if prefix == "" || prefix == ".." {
		return "repository"
	}
	return prefix
}

func prefixSourceFindings(db *gorm.DB, findings []models.Finding, prefix string) []models.Finding {
	prefix = strings.Trim(filepath.ToSlash(prefix), "/")
	if prefix == "" {
		return findings
	}

	for i := range findings {
		cleanPath := strings.Trim(strings.TrimSpace(findings[i].FilePath), "/\\")
		if cleanPath == "" {
			continue
		}
		prefixedPath := filepath.ToSlash(filepath.Join(prefix, cleanPath))
		findings[i].FilePath = prefixedPath
		if findings[i].ID != "" {
			db.Model(&models.Finding{}).Where("id = ?", findings[i].ID).Update("file_path", prefixedPath)
		}
	}
	return findings
}
