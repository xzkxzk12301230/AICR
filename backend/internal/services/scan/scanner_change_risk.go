package scan

import (
	"encoding/json"
	"path/filepath"
	"sort"
	"strings"

	"github.com/aicr/platform/internal/models"
)

// changeRiskProfile prioritizes incremental review. Tags are routing hints,
// never vulnerability findings or severity inputs.
type changeRiskProfile struct {
	Mode                string   `json:"mode"`
	ChangedFiles        int      `json:"changed_files"`
	SelectedImpactFiles int      `json:"selected_impact_files"`
	TestFilesChanged    bool     `json:"test_files_changed"`
	ProductionChanged   bool     `json:"production_files_changed"`
	Languages           []string `json:"languages"`
	Tags                []string `json:"tags"`
	SensitiveFiles      []string `json:"sensitive_files"`
	Reasons             []string `json:"reasons"`
}

func buildIncrementalChangeRiskProfile(rootPath string, task *models.ScanTask, selectedFiles []string) changeRiskProfile {
	if task == nil || task.ScanType != "incremental" {
		return changeRiskProfile{}
	}
	paths, explicit, baseRef, headRef, err := parseIncrementalConfig(task.Config)
	mode := "selected_files"
	if err == nil {
		switch {
		case explicit:
			mode = "explicit_paths"
		case baseRef != "" && headRef != "":
			mode = "git_refs"
			if changed, diffErr := gitDiffChangedFiles(rootPath, baseRef, headRef); diffErr == nil {
				paths = changed
			}
		case isGitRepository(rootPath):
			mode = "git_worktree"
			if changed, diffErr := gitWorkingTreeChangedFiles(rootPath); diffErr == nil {
				paths = changed
			}
		}
	}
	if len(paths) == 0 {
		for _, file := range selectedFiles {
			paths = append(paths, relativeDisplayPath(rootPath, file))
		}
	}
	return buildChangeRiskProfileFromPaths(mode, paths, rootPath, selectedFiles)
}

func buildChangeRiskProfileFromPaths(mode string, changedPaths []string, rootPath string, selectedFiles []string) changeRiskProfile {
	profile := changeRiskProfile{Mode: mode, ChangedFiles: len(uniqueStrings(changedPaths)), SelectedImpactFiles: len(selectedFiles)}
	tags := map[string]bool{}
	languages := map[string]bool{}
	for _, pathValue := range uniqueStrings(changedPaths) {
		pathValue = normalizeRelativePath(pathValue)
		lower := strings.ToLower(filepath.ToSlash(pathValue))
		base := strings.ToLower(filepath.Base(lower))
		ext := strings.ToLower(filepath.Ext(lower))
		if isChangeRiskTestPath(lower) {
			profile.TestFilesChanged = true
		} else {
			profile.ProductionChanged = true
		}
		if language := changeRiskLanguage(ext); language != "" {
			languages[language] = true
		}
		matchedSensitive := false
		for tag, needles := range map[string][]string{
			"auth":        {"auth", "oauth", "login", "session", "jwt", "rbac", "permission", "access_control"},
			"security":    {"security", "crypto", "secret", "token", "password", "credential", "certificate"},
			"database":    {"database", "/db/", "repository", "model", "query", "schema"},
			"migration":   {"migration", "migrations", "migrate"},
			"concurrency": {"worker", "queue", "async", "concurrent", "scheduler", "job"},
			"frontend":    {"frontend", ".tsx", ".jsx", ".vue", ".svelte"},
		} {
			for _, needle := range needles {
				if strings.Contains(lower, needle) {
					tags[tag] = true
					matchedSensitive = true
					break
				}
			}
		}
		if isChangeRiskConfig(base, lower) {
			tags["config"] = true
			matchedSensitive = true
		}
		if isDependencyManifest(lower) {
			tags["dependency"] = true
			matchedSensitive = true
		}
		if ext == ".sql" {
			tags["database"] = true
			matchedSensitive = true
		}
		if matchedSensitive && len(profile.SensitiveFiles) < 30 {
			profile.SensitiveFiles = append(profile.SensitiveFiles, pathValue)
		}
	}
	if profile.ProductionChanged && !profile.TestFilesChanged {
		tags["no_test_changes"] = true
		profile.Reasons = append(profile.Reasons, "Production code changed without a corresponding test-file change; verify existing coverage before reporting a gap.")
	}
	if profile.ChangedFiles > 20 {
		tags["large_change"] = true
		profile.Reasons = append(profile.Reasons, "More than 20 changed files require risk-based review ordering.")
	}
	if len(languages) > 2 {
		tags["multi_language"] = true
		profile.Reasons = append(profile.Reasons, "The change crosses more than two implementation languages.")
	}
	if !profile.ProductionChanged && profile.TestFilesChanged {
		tags["test_only"] = true
	}
	profile.Tags = sortedBoolKeys(tags)
	profile.Languages = sortedBoolKeys(languages)
	sort.Strings(profile.SensitiveFiles)
	return profile
}

func changeRiskProfileJSON(profile changeRiskProfile) string {
	if profile.Mode == "" {
		return ""
	}
	raw, err := json.Marshal(profile)
	if err != nil {
		return ""
	}
	return string(raw)
}

func isChangeRiskTestPath(pathValue string) bool {
	normalized := "/" + strings.Trim(filepath.ToSlash(strings.ToLower(pathValue)), "/") + "/"
	base := strings.ToLower(filepath.Base(pathValue))
	return strings.Contains(normalized, "/test/") || strings.Contains(normalized, "/tests/") || strings.Contains(normalized, "/__tests__/") ||
		strings.Contains(normalized, "/spec/") || strings.Contains(normalized, "/specs/") ||
		strings.Contains(normalized, "/mock/") || strings.Contains(normalized, "/mocks/") ||
		strings.Contains(normalized, "/fixtures/") || strings.Contains(normalized, "/fixture/") ||
		strings.Contains(normalized, "/testdata/") ||
		strings.HasPrefix(base, "test_") || strings.Contains(base, "_test.") || strings.Contains(base, ".test.") || strings.Contains(base, ".spec.") ||
		strings.HasSuffix(base, "test.java") || strings.HasSuffix(base, "testcase.java") || strings.HasSuffix(base, "tests.java") || strings.HasSuffix(base, "it.java") ||
		strings.HasSuffix(base, "test.php")
}

func isChangeRiskConfig(base, pathValue string) bool {
	if strings.HasPrefix(base, ".env") || strings.HasPrefix(base, "dockerfile") || strings.Contains(pathValue, "/config/") || strings.Contains(base, "config.") {
		return true
	}
	switch base {
	case "docker-compose.yml", "docker-compose.yaml", "go.mod", "go.sum", "package.json", "package-lock.json", "pyproject.toml", "requirements.txt", "cargo.toml", "composer.json":
		return true
	default:
		return false
	}
}

func changeRiskLanguage(ext string) string {
	switch ext {
	case ".go":
		return "go"
	case ".ts", ".tsx":
		return "typescript"
	case ".js", ".jsx":
		return "javascript"
	case ".py":
		return "python"
	case ".java":
		return "java"
	case ".cs":
		return "csharp"
	case ".php":
		return "php"
	case ".rs":
		return "rust"
	case ".c", ".h", ".cpp", ".hpp":
		return "c_cpp"
	default:
		return ""
	}
}

func sortedBoolKeys(values map[string]bool) []string {
	result := make([]string, 0, len(values))
	for key, enabled := range values {
		if enabled {
			result = append(result, key)
		}
	}
	sort.Strings(result)
	return result
}
