package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/aicr/platform/internal/config"
	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/events"
	"gorm.io/gorm"
)

// collectFiles 收集待扫描的源代码文件
func collectFiles(rootPath, language string, configJSON ...string) ([]string, error) {
	var files []string
	info, err := os.Stat(rootPath)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("source path is not a directory: %s", rootPath)
	}
	extMap := getFileExtensions(language)
	var selection scanSelectionConfig
	if len(configJSON) > 0 {
		selection = parseScanSelection(configJSON[0])
	}
	limit := maxAnalyzeFiles()
	if limit <= 0 {
		limit = 10000
	}
	err = filepath.WalkDir(rootPath, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return fmt.Errorf("enumerate source %s: %w", path, walkErr)
		}
		// Never follow repository-controlled symlinks. This also prevents a
		// source tree from escaping the staging directory during analysis.
		if entry.Type()&os.ModeSymlink != 0 {
			return nil
		}
		rel := relativeDisplayPath(rootPath, path)
		if entry.IsDir() {
			if path != rootPath && selection.skipSourceDir(rel, entry.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		if !isScannableProjectFile(path, extMap) {
			return nil
		}
		fileInfo, infoErr := entry.Info()
		if infoErr != nil {
			return fmt.Errorf("inspect source %s: %w", path, infoErr)
		}
		if selection.generatedSourceFile(path, rel, fileInfo) {
			return nil
		}
		if len(files) >= limit {
			return fmt.Errorf("project contains more than %d analyzable files", limit)
		}
		files = append(files, path)
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(configJSON) > 0 {
		files = filterSelectedFiles(rootPath, files, configJSON[0])
	}
	sort.Strings(files)
	return files, nil
}

const (
	generatedSourceMinBytes      = 16 << 10
	generatedSourceLongLineBytes = 8 << 10
)

// isGeneratedOrBundledSourcePath identifies dependency copies and build
// artifacts which should be covered by dependency/SBOM scanners, not treated
// as first-party application source by rule or AI scanners.
func isGeneratedOrBundledSourcePath(path string) bool {
	if bundledBrowserLibrary(path) || generatedFrontendReleaseChunk(path) || generatedAPIDocumentation(path) {
		return true
	}
	cleaned := "/" + strings.Trim(strings.ToLower(filepath.ToSlash(filepath.Clean(strings.TrimSpace(path)))), "/") + "/"
	if cleaned == "//" {
		return false
	}
	for _, segment := range []string{
		"/node_modules/", "/miniprogram_npm/", "/vendor/", "/dist/", "/build/", "/coverage/",
		"/generated/", "/public/static/js/tinymce/", "/tinymce/",
	} {
		if strings.Contains(cleaned, segment) {
			return true
		}
	}
	name := strings.Trim(cleaned, "/")
	if separator := strings.LastIndex(name, "/"); separator >= 0 {
		name = name[separator+1:]
	}
	for _, suffix := range []string{".min.js", ".min.css", ".bundle.js", ".bundle.css", ".d.ts", ".js.map", ".css.map"} {
		if strings.HasSuffix(name, suffix) {
			return true
		}
	}
	return false
}

func isGeneratedOrBundledSourceFile(path string, info os.FileInfo) bool {
	if isGeneratedOrBundledSourcePath(path) {
		return true
	}
	if info == nil || info.Size() < generatedSourceMinBytes {
		return false
	}
	switch strings.ToLower(filepath.Ext(path)) {
	case ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".css":
	default:
		return false
	}
	content, reason := readAuditableSource(path)
	if reason != "" {
		return false
	}
	physicalLineBytes := 0
	for _, current := range content {
		if current == '\n' || current == '\r' {
			physicalLineBytes = 0
			continue
		}
		physicalLineBytes++
		if physicalLineBytes > generatedSourceLongLineBytes {
			return true
		}
	}
	return false
}

// getFileExtensions 获取语言对应的文件扩展名
func getFileExtensions(language string) map[string]bool {
	all := map[string]bool{
		".py": true, ".js": true, ".mjs": true, ".cjs": true, ".ts": true, ".jsx": true, ".tsx": true,
		".java": true, ".go": true, ".c": true, ".cpp": true, ".h": true,
		".hpp": true, ".cs": true, ".php": true, ".rb": true, ".rs": true,
		".kt": true, ".swift": true, ".m": true, ".scala": true,
		".vue": true, ".svelte": true,
		".sql": true, ".sh": true, ".bash": true,
		".xml": true, ".yaml": true, ".yml": true, ".json": true,
		".html": true, ".htm": true, ".jsp": true, ".jspx": true,
		".ftl": true, ".vm": true, ".twig": true, ".j2": true,
		".jinja": true, ".jinja2": true, ".erb": true, ".phtml": true,
		".pug": true,
		".css": true, ".scss": true,
	}

	_ = language
	return all
}

const (
	projectBusinessInvariantsCategory = "project_business_invariants"
	projectBusinessInvariantsPrefix   = "project.business_invariants."
)

// ProjectBusinessInvariantsSettingKey returns the SystemSetting key storing a project's persistent business invariants.
func ProjectBusinessInvariantsSettingKey(projectID string) string {
	return projectBusinessInvariantsPrefix + strings.TrimSpace(projectID)
}

// NormalizeProjectBusinessInvariants deduplicates, trims, and bounds business invariants consistently with scan selection.
func NormalizeProjectBusinessInvariants(values []string) []string {
	normalized := normalizeBusinessInvariants(values)
	if normalized == nil {
		return []string{}
	}
	return normalized
}

// LoadProjectBusinessInvariants loads persisted project-level business invariants from SystemSetting.
func LoadProjectBusinessInvariants(db *gorm.DB, projectID string) []string {
	projectID = strings.TrimSpace(projectID)
	if db == nil || projectID == "" {
		return []string{}
	}
	var setting models.SystemSetting
	if err := db.First(&setting, "key = ?", ProjectBusinessInvariantsSettingKey(projectID)).Error; err != nil {
		return []string{}
	}
	raw := strings.TrimSpace(setting.Value)
	if raw == "" {
		return []string{}
	}
	var list []string
	if err := json.Unmarshal([]byte(raw), &list); err == nil {
		return NormalizeProjectBusinessInvariants(list)
	}
	var obj struct {
		Invariants         []string `json:"invariants"`
		BusinessInvariants []string `json:"business_invariants"`
	}
	if err := json.Unmarshal([]byte(raw), &obj); err == nil {
		combined := append(append([]string(nil), obj.Invariants...), obj.BusinessInvariants...)
		return NormalizeProjectBusinessInvariants(combined)
	}
	return []string{}
}

// SaveProjectBusinessInvariants persists project-level business invariants, merging with existing rules unless replace is true.
func SaveProjectBusinessInvariants(db *gorm.DB, projectID string, incoming []string, replace bool) ([]string, int, error) {
	projectID = strings.TrimSpace(projectID)
	if db == nil || projectID == "" {
		return []string{}, 0, fmt.Errorf("invalid project or database")
	}
	normalized := NormalizeProjectBusinessInvariants(incoming)
	var next []string
	added := 0
	if replace {
		next = normalized
		added = len(next)
	} else {
		existing := LoadProjectBusinessInvariants(db, projectID)
		seen := make(map[string]bool, len(existing))
		for _, item := range existing {
			seen[item] = true
		}
		for _, item := range normalized {
			if !seen[item] {
				added++
				seen[item] = true
			}
		}
		next = NormalizeProjectBusinessInvariants(append(existing, normalized...))
	}
	raw, err := json.Marshal(next)
	if err != nil {
		return nil, 0, err
	}
	if err := db.Save(&models.SystemSetting{
		Key:       ProjectBusinessInvariantsSettingKey(projectID),
		Value:     string(raw),
		Category:  projectBusinessInvariantsCategory,
		UpdatedAt: time.Now(),
	}).Error; err != nil {
		return nil, 0, err
	}
	return next, added, nil
}

// MergeProjectBusinessInvariantsConfig injects saved project-level business_invariants into rawConfig when rawConfig did not override them.
func MergeProjectBusinessInvariantsConfig(db *gorm.DB, projectID, rawConfig string) string {
	projectID = strings.TrimSpace(projectID)
	if db == nil || projectID == "" {
		return rawConfig
	}
	trimmed := strings.TrimSpace(rawConfig)
	if trimmed == "" {
		trimmed = "{}"
	}
	if !json.Valid([]byte(trimmed)) {
		return rawConfig
	}
	if len(parseScanSelection(trimmed).BusinessInvariants) > 0 {
		return rawConfig
	}
	saved := LoadProjectBusinessInvariants(db, projectID)
	if len(saved) == 0 {
		return rawConfig
	}
	var payload map[string]interface{}
	if err := json.Unmarshal([]byte(trimmed), &payload); err != nil || payload == nil {
		payload = map[string]interface{}{}
	}
	payload["business_invariants"] = saved
	merged, err := json.Marshal(payload)
	if err != nil {
		return rawConfig
	}
	return string(merged)
}

var nodeServerImportPattern = regexp.MustCompile(`(?i)(?:from\s+["']|require\s*\(\s*["'])(?:node:)?(?:fs|fs/promises|child_process|express|koa|fastify|hapi|http|https|http2|net|tls|dgram|cluster|worker_threads|mongoose|mongodb|sequelize|prisma|@prisma/client|pg|mysql|mysql2|sqlite3|better-sqlite3|knex|typeorm)(?:["'/])|["']use\s+server["']`)

func isPureBrowserFrontendComponent(relPath, content string) bool {
	norm := "/" + strings.ToLower(normalizeRelativePath(relPath))
	if !strings.Contains(norm, "/frontend/src/") && !strings.Contains(norm, "/client/src/") {
		return false
	}
	if strings.Contains(norm, "/pages/api/") || strings.Contains(norm, "/app/api/") || strings.Contains(norm, "/server/") || strings.Contains(norm, ".server.") {
		return false
	}
	switch strings.ToLower(filepath.Ext(norm)) {
	case ".jsx", ".tsx", ".vue", ".svelte", ".js", ".ts", ".mjs":
	default:
		return false
	}
	return !nodeServerImportPattern.MatchString(content)
}

func isServerSideOnlyBuiltinAuditRule(rule models.AuditRule) bool {
	if !rule.IsBuiltin && strings.TrimSpace(rule.ID) != "" {
		return false
	}
	name := strings.ToLower(strings.TrimSpace(rule.Name))
	cat := strings.ToLower(strings.TrimSpace(rule.Category))
	cwe := strings.ToUpper(strings.TrimSpace(rule.CWE))
	switch {
	case strings.Contains(name, "路径遍历") || strings.Contains(cat, "路径遍历") || strings.Contains(name, "path traversal") || strings.Contains(cat, "path traversal") || cwe == "CWE-22":
		return true
	case name == "ssrf" || cat == "ssrf" || strings.Contains(name, "server-side request forgery") || strings.Contains(cat, "server-side request forgery") || cwe == "CWE-918":
		return true
	case strings.Contains(name, "nosql") || strings.Contains(cat, "nosql") || cwe == "CWE-943":
		return true
	case strings.Contains(name, "sql 注入") || strings.Contains(name, "sql注入") || strings.Contains(cat, "sql 注入") || strings.Contains(cat, "sql注入") || strings.Contains(name, "sql injection") || strings.Contains(cat, "sql injection") || cwe == "CWE-89":
		return true
	default:
		return false
	}
}

func filterRulesForPureBrowserComponent(relPath, content string, rules []models.AuditRule) []models.AuditRule {
	if len(rules) == 0 || !isPureBrowserFrontendComponent(relPath, content) {
		return rules
	}
	filtered := make([]models.AuditRule, 0, len(rules))
	for _, rule := range rules {
		if isServerSideOnlyBuiltinAuditRule(rule) {
			continue
		}
		filtered = append(filtered, rule)
	}
	return filtered
}

// scanFiles 扫描文件（规则匹配 + LLM 分析）
func scanFiles(db *gorm.DB, task *models.ScanTask, rootPath string, files []string, rules []models.AuditRule) []models.Finding {
	if db != nil && task != nil && strings.TrimSpace(task.ProjectID) != "" {
		if merged := MergeProjectBusinessInvariantsConfig(db, task.ProjectID, task.Config); merged != task.Config {
			task.Config = merged
			if strings.TrimSpace(task.ID) != "" {
				_ = db.Model(&models.ScanTask{}).Where("id = ?", task.ID).Update("config", merged).Error
			}
		}
	}
	var allFindings []models.Finding
	var mu sync.Mutex
	workerCount := scanConcurrency()
	if workerCount > len(files) {
		workerCount = len(files)
	}
	if workerCount < 1 {
		return allFindings
	}
	jobs := make(chan string)
	ctx, stop := scanExecutionContext(db, task.ID)
	defer stop()
	scanned := task.ScannedFiles
	lastPersistedProgress := scanned
	var progress struct{ ScannedFiles int }
	if err := db.Model(&models.ScanTask{}).Select("scanned_files").Where("id = ?", task.ID).Scan(&progress).Error; err == nil {
		scanned = progress.ScannedFiles
	}

	var wg sync.WaitGroup
	worker := func() {
		defer wg.Done()
		for filePath := range jobs {
			if ctx.Err() != nil {
				return
			}
			content, reason := readAuditableSource(filePath)
			if reason != "" {
				mu.Lock()
				// Preserve the inventory denominator when a read fails.
				recordScanWarning(db, task, fmt.Sprintf("规则扫描源码未覆盖 %s：%s（单文件保护边界 %d 字节）", relativeDisplayPath(rootPath, filePath), reason, maxAuditableSourceBytes))
				mu.Unlock()
				continue
			}
			displayPath := relativeDisplayPath(rootPath, filePath)
			effectiveRules := filterRulesForPureBrowserComponent(displayPath, string(content), rules)
			findings := scanFileWithRules(displayPath, filePath, string(content), effectiveRules)
			mu.Lock()
			for _, finding := range findings {
				finding.ScanTaskID = task.ID
				finding.ProjectID = task.ProjectID
				allFindings = append(allFindings, finding)
			}
			scanned++
			task.ScannedFiles = scanned
			if shouldPersistScanProgress(scanned, task.TotalFiles, lastPersistedProgress) {
				_ = db.Model(&models.ScanTask{}).Where("id = ?", task.ID).Update("scanned_files", scanned).Error
				events.PublishScanEvent(context.Background(), task.ID, map[string]interface{}{"event": "progress", "status": task.Status, "phase": firstNonEmpty(task.Phase, "scanning"), "scanned": scanned, "total": task.TotalFiles, "findings": task.Findings})
				lastPersistedProgress = scanned
			}
			mu.Unlock()
		}
	}
	wg.Add(workerCount)
	for i := 0; i < workerCount; i++ {
		go worker()
	}
queueFiles:
	for _, file := range files {
		select {
		case jobs <- file:
		case <-ctx.Done():
			break queueFiles
		}
	}
	close(jobs)
	wg.Wait()
	mu.Lock()
	if scanned != lastPersistedProgress {
		_ = db.Model(&models.ScanTask{}).Where("id = ?", task.ID).Update("scanned_files", scanned).Error
		events.PublishScanEvent(context.Background(), task.ID, map[string]interface{}{"event": "progress", "status": task.Status, "phase": firstNonEmpty(task.Phase, "scanning"), "scanned": scanned, "total": task.TotalFiles, "findings": task.Findings})
	}
	mu.Unlock()
	return allFindings
}

func shouldPersistScanProgress(scanned, total, lastPersisted int) bool {
	if scanned <= lastPersisted {
		return false
	}
	return (total > 0 && scanned >= total) || scanned-lastPersisted >= scanProgressFileBatch
}

// scanFilesWithRules 仅使用规则扫描
func scanFilesWithRules(rootPath string, files []string, rules []models.AuditRule) []models.Finding {
	var findings []models.Finding
	for _, file := range files {
		content, reason := readAuditableSource(file)
		if reason != "" {
			continue
		}
		relPath := relativeDisplayPath(rootPath, file)
		effectiveRules := filterRulesForPureBrowserComponent(relPath, string(content), rules)
		findings = append(findings, scanFileWithRules(relPath, file, string(content), effectiveRules)...)
	}
	return findings
}

func collectIncrementalFiles(task *models.ScanTask, project *models.Project, rootPath string, allFiles []string) ([]string, bool, error) {
	configPaths, hasExplicitPaths, baseRef, headRef, err := parseIncrementalConfig(task.Config)
	if err != nil {
		return nil, false, err
	}

	if hasExplicitPaths {
		return expandIncrementalImpactFiles(rootPath, allFiles, configPaths, ""), true, nil
	}

	if baseRef != "" || headRef != "" {
		if baseRef == "" || headRef == "" {
			return nil, false, fmt.Errorf("incremental scan requires both base_ref and head_ref")
		}
		paths, err := gitDiffChangedFiles(rootPath, baseRef, headRef)
		if err != nil {
			return nil, false, err
		}
		return expandIncrementalImpactFiles(rootPath, allFiles, paths, baseRef), true, nil
	}

	if project.RepoType == "local" && isGitRepository(rootPath) {
		paths, err := gitWorkingTreeChangedFiles(rootPath)
		if err != nil {
			return nil, false, err
		}
		return expandIncrementalImpactFiles(rootPath, allFiles, paths, "HEAD"), true, nil
	}

	return nil, false, nil
}

func parseIncrementalConfig(configJSON string) ([]string, bool, string, string, error) {
	configJSON = strings.TrimSpace(configJSON)
	if configJSON == "" {
		configJSON = "{}"
	}

	var raw map[string]interface{}
	if err := json.Unmarshal([]byte(configJSON), &raw); err != nil {
		return nil, false, "", "", fmt.Errorf("invalid incremental config: %w", err)
	}

	var paths []string
	hasExplicitPaths := false
	for _, key := range []string{"changed_files", "files", "paths"} {
		value, exists := raw[key]
		if !exists {
			continue
		}
		hasExplicitPaths = true
		paths = append(paths, configStringList(value)...)
	}

	baseRef := firstNonEmpty(
		configString(raw["base_ref"]),
		configString(raw["base"]),
		configString(raw["base_sha"]),
	)
	headRef := firstNonEmpty(
		configString(raw["head_ref"]),
		configString(raw["head"]),
		configString(raw["head_sha"]),
	)

	if err := validateGitRefs(baseRef, headRef); err != nil {
		return nil, false, "", "", fmt.Errorf("invalid incremental config: %w", err)
	}

	return uniqueStrings(paths), hasExplicitPaths, baseRef, headRef, nil
}

func configString(value interface{}) string {
	if value == nil {
		return ""
	}
	switch typed := value.(type) {
	case string:
		return strings.TrimSpace(typed)
	default:
		return strings.TrimSpace(fmt.Sprint(typed))
	}
}

func configStringList(value interface{}) []string {
	switch typed := value.(type) {
	case []interface{}:
		items := make([]string, 0, len(typed))
		for _, item := range typed {
			if text := configString(item); text != "" {
				items = append(items, text)
			}
		}
		return items
	case []string:
		return uniqueStrings(typed)
	case string:
		parts := strings.FieldsFunc(typed, func(r rune) bool {
			return r == ',' || r == '\n' || r == '\r' || r == '\t'
		})
		items := make([]string, 0, len(parts))
		for _, part := range parts {
			if text := strings.TrimSpace(part); text != "" {
				items = append(items, text)
			}
		}
		return items
	default:
		if text := configString(typed); text != "" {
			return []string{text}
		}
		return nil
	}
}

func matchChangedFiles(rootPath string, allFiles []string, changedPaths []string) []string {
	if len(changedPaths) == 0 || len(allFiles) == 0 {
		return nil
	}

	fileByRel := make(map[string]string, len(allFiles))
	for _, file := range allFiles {
		fileByRel[normalizeRelativePath(relativeDisplayPath(rootPath, file))] = file
	}

	selected := make(map[string]bool)
	for _, changedPath := range changedPaths {
		relPath, ok := changedPathRelativeToRoot(rootPath, changedPath)
		if !ok {
			continue
		}

		if file, exists := fileByRel[relPath]; exists {
			selected[file] = true
			continue
		}

		dirPrefix := strings.TrimSuffix(relPath, "/") + "/"
		for rel, file := range fileByRel {
			if strings.HasPrefix(rel, dirPrefix) {
				selected[file] = true
			}
		}
	}

	files := make([]string, 0, len(selected))
	for file := range selected {
		files = append(files, file)
	}
	sort.Strings(files)
	return files
}

func changedPathRelativeToRoot(rootPath, changedPath string) (string, bool) {
	cleaned := strings.TrimSpace(changedPath)
	if cleaned == "" {
		return "", false
	}
	cleaned = strings.Trim(cleaned, "`\"'")

	pathValue := filepath.Clean(filepath.FromSlash(cleaned))
	if filepath.IsAbs(pathValue) {
		absRoot, rootErr := filepath.Abs(rootPath)
		absPath, pathErr := filepath.Abs(pathValue)
		if rootErr != nil || pathErr != nil {
			return "", false
		}
		rel, err := filepath.Rel(absRoot, absPath)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
			return "", false
		}
		return normalizeRelativePath(rel), true
	}

	if pathValue == "." || strings.HasPrefix(pathValue, ".."+string(os.PathSeparator)) || pathValue == ".." {
		return "", false
	}
	return normalizeRelativePath(pathValue), true
}

func normalizeRelativePath(pathValue string) string {
	return strings.TrimPrefix(filepath.ToSlash(filepath.Clean(filepath.FromSlash(pathValue))), "./")
}

func maxAnalyzeFiles() int {
	if config.Config != nil && config.Config.MaxAnalyzeFiles > 0 {
		return config.Config.MaxAnalyzeFiles
	}
	return 100000
}

func maxFileSizeBytes() int {
	if config.Config != nil && config.Config.MaxFileSizeKB > 0 {
		return config.Config.MaxFileSizeKB * 1024
	}
	return 200 * 1024
}

func maxAIAgentFileInputs() int {
	if config.Config != nil && config.Config.AIAgentMaxFileInputs > 0 {
		return config.Config.AIAgentMaxFileInputs
	}
	return config.DefaultAIAgentMaxFileInputs
}

func maxAIAgentFindings() int {
	if config.Config != nil && config.Config.AIAgentMaxFindings > 0 {
		return config.Config.AIAgentMaxFindings
	}
	return config.DefaultAIAgentMaxFindings
}

func aiDeepReviewBudgetMessage(sourceSelected, sourceTotal, inputSelected, inputTotal, findingSelected, findingTotal int) string {
	limited := make([]string, 0, 3)
	if sourceSelected < sourceTotal {
		limited = append(limited, fmt.Sprintf("source_files=%d/%d", sourceSelected, sourceTotal))
	}
	if inputSelected < inputTotal {
		limited = append(limited, fmt.Sprintf("file_inputs=%d/%d", inputSelected, inputTotal))
	}
	if findingSelected < findingTotal {
		limited = append(limited, fmt.Sprintf("findings=%d/%d", findingSelected, findingTotal))
	}
	if len(limited) == 0 {
		return ""
	}
	return "AI 深度复核覆盖范围提示：" + strings.Join(limited, ", ") +
		"；请检查具体源码读取/资源预算缺口及未完成批次；候选不会因历史数量上限被跳过，规则及沙箱工具覆盖情况另行报告"
}

func scanConcurrency() int {
	if config.Config != nil && config.Config.ScanConcurrency > 0 {
		return config.Config.ScanConcurrency
	}
	return 5
}

func relativeDisplayPath(rootPath, filePath string) string {
	absRoot, rootErr := filepath.Abs(rootPath)
	absFile, fileErr := filepath.Abs(filePath)
	if rootErr == nil && fileErr == nil {
		if rel, err := filepath.Rel(absRoot, absFile); err == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
			return filepath.ToSlash(rel)
		}
	}
	return filepath.ToSlash(filePath)
}

func relativeAgentFilePaths(rootPath string, files []string) []string {
	paths := make([]string, 0, len(files))
	for _, file := range files {
		paths = append(paths, relativeDisplayPath(rootPath, file))
	}
	return paths
}

func lineOffsets(content string) []int {
	offsets := []int{0}
	for i := 0; i < len(content); i++ {
		if content[i] == '\n' {
			offsets = append(offsets, i+1)
		}
	}
	return offsets
}

func lineForOffset(offsets []int, offset int) int {
	if len(offsets) == 0 || offset <= 0 {
		return 1
	}
	line := sort.Search(len(offsets), func(i int) bool {
		return offsets[i] > offset
	})
	if line < 1 {
		return 1
	}
	return line
}

func codeSnippet(lines []string, line, radius int) (string, int) {
	if len(lines) == 0 {
		return "", line
	}
	if line < 1 {
		line = 1
	}
	if line > len(lines) {
		line = len(lines)
	}

	start := line - radius
	if start < 1 {
		start = 1
	}
	end := line + radius
	if end > len(lines) {
		end = len(lines)
	}

	var b strings.Builder
	for i := start; i <= end; i++ {
		fmt.Fprintf(&b, "%4d | %s\n", i, lines[i-1])
	}
	return strings.TrimRight(b.String(), "\n"), end
}
