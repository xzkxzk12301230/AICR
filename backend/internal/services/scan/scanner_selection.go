package scan

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/aicr/platform/internal/models"
)

type scanSelectionConfig struct {
	ComposerSourcePackages []string                    `json:"composer_source_packages"`
	TargetFiles            []string                    `json:"target_files"`
	ExcludePatterns        []string                    `json:"exclude_patterns"`
	Dimensions             []string                    `json:"dimensions"`
	LogicScanMode          string                      `json:"logic_scan_mode"`
	LogicDynamicValidation string                      `json:"logic_dynamic_validation"`
	LogicTestProfiles      []logicTestProfileSelection `json:"logic_test_profiles"`
	BusinessInvariants     []string                    `json:"business_invariants"`
	LLMExecutionMode       string                      `json:"llm_execution_mode"`
}

type logicTestProfileSelection struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

// Names are relative to vendor/. Descend only through a selected package's
// ancestors and its own tree. A nested vendor is a separate dependency.
func (cfg scanSelectionConfig) composerSourcePath(rel string) (inVendor, included bool) {
	_, suffix, ok := strings.Cut("/"+filepath.ToSlash(rel)+"/", "/vendor/")
	if !ok {
		return false, false
	}
	suffix = strings.TrimSuffix(suffix, "/")
	for _, pkg := range cfg.ComposerSourcePackages {
		if !composerSourcePackage.MatchString(pkg) {
			continue
		}
		owner, _, _ := strings.Cut(pkg, "/")
		if suffix == "" || suffix == owner || suffix == pkg || strings.HasPrefix(suffix, pkg+"/") && !strings.Contains("/"+suffix+"/", "/vendor/") {
			return true, true
		}
	}
	return true, false
}

var composerSourcePackage = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]*/[a-z0-9][a-z0-9_.-]*$`)

func (cfg scanSelectionConfig) skipSourceDir(rel, name string) bool {
	if vendor, included := cfg.composerSourcePath(rel); vendor && (!included || name == "vendor") {
		return !included
	}
	return sourceDirectoryExcluded(name)
}

// Preserve the normal build-output exclusions inside opted-in PHP packages.
func (cfg scanSelectionConfig) generatedSourceFile(path, rel string, info os.FileInfo) bool {
	if _, included := cfg.composerSourcePath(rel); included && strings.EqualFold(filepath.Ext(rel), ".php") {
		return isGeneratedOrBundledSourcePath(strings.Replace("/"+filepath.ToSlash(rel), "/vendor/", "/", 1))
	}
	return isGeneratedOrBundledSourceFile(path, info)
}

func parseScanSelection(raw string) scanSelectionConfig {
	var cfg scanSelectionConfig
	_ = json.Unmarshal([]byte(raw), &cfg)
	cfg.Dimensions = normalizeScanDimensions(cfg.Dimensions)
	if len(cfg.Dimensions) == 0 {
		cfg.Dimensions = []string{"security", "bug", "performance", "style", "maintainability"}
	}
	cfg.LogicScanMode = normalizeLogicScanMode(cfg.LogicScanMode)
	cfg.LogicDynamicValidation = normalizeLogicDynamicValidation(cfg.LogicDynamicValidation)
	cfg.BusinessInvariants = normalizeBusinessInvariants(cfg.BusinessInvariants)
	cfg.LLMExecutionMode = normalizeLLMExecutionMode(cfg.LLMExecutionMode)
	return cfg
}

func normalizeLLMExecutionMode(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "stability", "benchmark", "repeatability":
		return "stability"
	case "production_incremental", "incremental":
		return "production_incremental"
	case "production_full", "full":
		return "production_full"
	default:
		return "auto"
	}
}

func scanLLMExecutionMode(task *models.ScanTask) string {
	if task == nil {
		return "production_full"
	}
	mode := parseScanSelection(task.Config).LLMExecutionMode
	if mode == "stability" {
		return mode
	}
	if strings.EqualFold(strings.TrimSpace(task.ScanType), "incremental") {
		return "production_incremental"
	}
	return "production_full"
}

func normalizeLogicScanMode(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "off", "disabled", "none":
		return "off"
	case "deep":
		return "deep"
	default:
		return "standard"
	}
}

func normalizeLogicDynamicValidation(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "plan":
		return "plan"
	case "isolated":
		return "isolated"
	default:
		return "off"
	}
}

func normalizeBusinessInvariants(values []string) []string {
	seen := make(map[string]bool)
	result := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		if len([]rune(value)) > 300 {
			value = string([]rune(value)[:300])
		}
		result = append(result, value)
		if len(result) >= 40 {
			break
		}
	}
	return result
}

var supportedScanDimensions = map[string]bool{"security": true, "bug": true, "performance": true, "style": true, "maintainability": true}

func normalizeScanDimensions(values []string) []string {
	seen := map[string]bool{}
	result := make([]string, 0, len(values))
	for _, value := range values {
		dimension := strings.ToLower(strings.TrimSpace(value))
		if dimension == "" || !supportedScanDimensions[dimension] || seen[dimension] {
			continue
		}
		seen[dimension] = true
		result = append(result, dimension)
	}
	return result
}

func selectedScanDimensions(raw string) map[string]bool {
	cfg := parseScanSelection(raw)
	selected := make(map[string]bool, len(cfg.Dimensions))
	for _, dimension := range cfg.Dimensions {
		selected[dimension] = true
	}
	return selected
}

func filterSelectedFiles(root string, files []string, rawConfig string) []string {
	cfg := parseScanSelection(rawConfig)
	selected := make([]string, 0, len(files))
	for _, file := range files {
		rel, err := filepath.Rel(root, file)
		if err != nil {
			continue
		}
		rel = filepath.ToSlash(rel)
		if len(cfg.TargetFiles) > 0 && !matchesAnyScanPattern(rel, cfg.TargetFiles) {
			continue
		}
		if matchesAnyScanPattern(rel, cfg.ExcludePatterns) {
			continue
		}
		selected = append(selected, file)
	}
	sort.Strings(selected)
	return selected
}

func matchesAnyScanPattern(rel string, patterns []string) bool {
	rel = strings.TrimPrefix(filepath.ToSlash(rel), "./")
	for _, pattern := range patterns {
		pattern = strings.TrimSpace(strings.TrimPrefix(filepath.ToSlash(pattern), "./"))
		if pattern == "" {
			continue
		}
		if rel == pattern || strings.HasPrefix(rel, strings.TrimSuffix(pattern, "/")+"/") {
			return true
		}
		expression := regexp.QuoteMeta(pattern)
		expression = strings.ReplaceAll(expression, `\*\*`, `.*`)
		expression = strings.ReplaceAll(expression, `\*`, `[^/]*`)
		expression = strings.ReplaceAll(expression, `\?`, `[^/]`)
		if ok, _ := regexp.MatchString(`^`+expression+`$`, rel); ok {
			return true
		}
	}
	return false
}

func isScannableProjectFile(path string, extensions map[string]bool) bool {
	base := strings.ToLower(filepath.Base(path))
	// Application markdown is rendered input (for example Jetstream policy
	// and terms pages). Include it in default collection; explicit targets
	// and excludes are still applied by filterSelectedFiles afterwards.
	if strings.EqualFold(filepath.Ext(path), ".md") && strings.Contains("/"+strings.ToLower(filepath.ToSlash(path)), "/resources/markdown/") {
		return true
	}
	if extensions[strings.ToLower(filepath.Ext(path))] {
		return true
	}
	if strings.HasPrefix(base, ".env") || strings.HasPrefix(base, "dockerfile") || strings.HasPrefix(base, "containerfile") {
		return true
	}
	switch base {
	case "makefile", "rakefile", "gemfile", "procfile", "jenkinsfile", "vagrantfile", "go.mod", "go.sum", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "pipfile", "pipfile.lock", "poetry.lock", "cargo.lock", "composer.lock":
		return true
	}
	switch strings.ToLower(filepath.Ext(path)) {
	case ".toml", ".properties", ".conf", ".config", ".ini", ".lock", ".tf", ".tfvars", ".gradle", ".kts", ".proto", ".graphql", ".gql", ".env":
		return true
	}
	return false
}

func scanDimensionsContext(raw string) string {
	cfg := parseScanSelection(raw)
	return strings.Join(cfg.Dimensions, ", ")
}
