// Package sandbox - 外部安全工具集成
// 集成 Semgrep、Bandit、Gitleaks、TruffleHog、OSV-Scanner、npm audit 等专业安全工具
package sandbox

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ToolFinding 工具扫描发现
type ToolFinding struct {
	Tool             string `json:"tool"`
	FindingType      string `json:"finding_type,omitempty"`
	RuleID           string `json:"rule_id"`
	Title            string `json:"title,omitempty"`
	Description      string `json:"description,omitempty"`
	Suggestion       string `json:"suggestion,omitempty"`
	Message          string `json:"message"`
	Severity         string `json:"severity"`
	FilePath         string `json:"file_path"`
	LineNumber       int    `json:"line_number"`
	EndLine          int    `json:"end_line,omitempty"`
	Column           int    `json:"column,omitempty"`
	CodeSnippet      string `json:"code_snippet,omitempty"`
	CWE              string `json:"cwe,omitempty"`
	PackageName      string `json:"package_name,omitempty"`
	InstalledVersion string `json:"installed_version,omitempty"`
	FixedVersion     string `json:"fixed_version,omitempty"`
	AdvisoryTitle    string `json:"advisory_title,omitempty"`
	// Only used while correlating a detector hit with the exact source line.
	// Never serialize the detected secret into checkpoints or finding evidence.
	SecretRaw string `json:"-"`
	// SecretProof records that this candidate passed the line-bound local proof
	// at scan time. Checkpoints persist it because SecretRaw is never stored,
	// so a restored result cannot re-run the proof and must reuse the verdict.
	SecretProof   bool `json:"secret_proof,omitempty"`
	SecretVerified bool `json:"secret_verified,omitempty"`
	// DataFlow is a tool-reported Source -> Sink path (Joern), rendered in the
	// Source/Propagation/Sink format the verification stages expect.
	DataFlow string `json:"data_flow,omitempty"`
}

// ToolScanResult 工具扫描结果
type ToolScanResult struct {
	Tool      string        `json:"tool"`
	Success   bool          `json:"success"`
	Findings  []ToolFinding `json:"findings"`
	Error     string        `json:"error,omitempty"`
	RawOutput string        `json:"raw_output,omitempty"`
	// Paths deliberately outside AST source analysis, not successfully scanned
	// files. Keep them visible in task events/checkpoints without fabricating a
	// parse success or weakening errors for ordinary application source.
	ExcludedPaths []string `json:"excluded_paths,omitempty"`
}

type ToolRunEvent struct {
	Tool   string
	// Target is the scan target the tool ran against; it pairs with Tool to
	// identify the persisted result a resumed execution can reuse.
	Target   string
	Status   string
	Result   ToolScanResult
	Duration time.Duration
}

type ToolRunObserver func(ToolRunEvent)

// ExternalTools 外部安全工具集
type ExternalTools struct {
	manager *Manager
}

const maxRetainedToolOutput = 64 << 10

const semgrepZeroFilesError = "Semgrep scanned zero files; verify the sandbox workspace bind mount and target path"

const (
	// Several common bundled chart/debug assets are only 90-230 KiB but keep
	// almost the entire program on one physical line. Semgrep reports
	// PartialParsing for these files and marks an otherwise healthy task as
	// completed-with-warnings. Keep the long-line requirement so normal source
	// remains covered, while recognizing these smaller generated bundles.
	semgrepGeneratedSourceMinBytes  = 64 << 10
	semgrepGeneratedSourceLineBytes = 32 << 10
)

// Semgrep parses entire syntax trees and is the most memory-intensive local
// scanner. A large batch of scan workers must queue here instead of launching
// one Semgrep container per task and forcing every instance (and PostgreSQL)
// into host-level memory pressure and timeouts.
var semgrepExecutionSlots = make(chan struct{}, 2)

func retainToolOutput(output string) string {
	if len(output) <= maxRetainedToolOutput {
		return strings.ToValidUTF8(output, "\uFFFD")
	}
	return strings.ToValidUTF8(output[:maxRetainedToolOutput], "\uFFFD") + "\n...[工具输出在解析后被截断]"
}

// NewExternalTools 创建外部工具实例
func NewExternalTools(m *Manager) *ExternalTools {
	if m == nil {
		m = DefaultManager()
	}
	return &ExternalTools{manager: m}
}

// smartResolveTargetPath 智能解析目标路径
// 返回容器内使用的安全路径
func smartResolveTargetPath(targetPath, projectRoot string) string {
	projectDirName := filepath.Base(filepath.Clean(projectRoot))

	if targetPath == "" || targetPath == "." || targetPath == "./" {
		return "."
	}
	if targetPath == projectDirName || targetPath == "./"+projectDirName {
		return "."
	}
	// 相对路径
	return strings.TrimPrefix(targetPath, "/")
}

// RunSemgrep 执行 Semgrep 静态分析
// rules: 规则集，如 p/security-audit, p/owasp-top-ten
// targetPath: 扫描目标路径（相对项目根目录）
func (t *ExternalTools) RunSemgrep(ctx context.Context, projectRoot, targetPath, rules string, timeout int) ToolScanResult {
	safePath := smartResolveTargetPath(targetPath, projectRoot)
	if strings.TrimSpace(rules) != "" {
		return t.runSemgrepConfigs(ctx, projectRoot, safePath, splitSemgrepConfigs(rules), timeout)
	}
	local := t.runSemgrepConfigs(ctx, projectRoot, safePath, []string{"/opt/aicr-rules/semgrep/aicr-security.yml"}, timeout)
	registry := strings.TrimSpace(os.Getenv("AICR_SEMGREP_REGISTRY_CONFIGS"))
	if registry == "" {
		// Registry rules require semgrep.dev and make offline/restricted scans
		// block until the network timeout. Local rules are the safe default;
		// operators can explicitly opt in through this variable.
		return local
	}
	if strings.EqualFold(registry, "off") || strings.EqualFold(registry, "disabled") || strings.EqualFold(registry, "none") {
		return local
	}
	return mergeToolScanResults(local, t.runSemgrepConfigs(ctx, projectRoot, safePath, splitSemgrepConfigs(registry), timeout))
}

func (t *ExternalTools) runSemgrepConfigs(ctx context.Context, projectRoot, safePath string, configs []string, timeout int) ToolScanResult {
	args := []string{"scan", "--json", "--metrics=off", "--no-git-ignore", "--disable-version-check"}
	args = append(args, semgrepResourceArgs(t.manager.config.CPULimit)...)
	networkMode := "none"
	for _, config := range configs {
		args = append(args, "--config", config)
		if strings.HasPrefix(config, "p/") || strings.HasPrefix(config, "http://") || strings.HasPrefix(config, "https://") {
			networkMode = "bridge"
		}
	}
	generatedExcludes := semgrepGeneratedSourceExcludes(ctx, projectRoot, safePath)
	for _, path := range generatedExcludes {
		args = append(args, "--exclude", path)
	}
	if len(generatedExcludes) > 0 {
		log.Printf("[AICR] Semgrep excluded %d generated, bundled, or minified source path(s): %s", len(generatedExcludes), strings.Join(generatedExcludes, ", "))
	}
	args = append(args, safePath)
	select {
	case semgrepExecutionSlots <- struct{}{}:
		defer func() { <-semgrepExecutionSlots }()
	case <-ctx.Done():
		return ToolScanResult{Tool: "semgrep", Error: ctx.Err().Error()}
	}
	// Initial execution and targeted retries share one wall-clock tool budget.
	toolCtx, cancel := context.WithTimeout(ctx, time.Duration(t.manager.resolveTimeout(timeout))*time.Second)
	defer cancel()
	result := parseSemgrepResult(t.manager.ExecuteToolArgs(toolCtx, "semgrep", projectRoot, nil, timeout, networkMode, args...))
	result = retrySemgrepTimeoutFiles(toolCtx, result, projectRoot, configs, func(retryCtx context.Context, retryArgs []string) ExecutionResult {
		return t.manager.ExecuteToolArgs(retryCtx, "semgrep", projectRoot, nil, 180, networkMode, retryArgs...)
	})
	result.ExcludedPaths = generatedExcludes
	return normalizeSemgrepZeroScan(result, semgrepTargetHasSupportedSource(projectRoot, safePath, generatedExcludes...))
}

func semgrepResourceArgs(cpuLimit float64) []string {
	jobs := 2
	if cpuLimit > 0 {
		jobs = max(1, min(4, int(cpuLimit)))
	}
	// Bound engine parallelism by the container quota, not visible host cores.
	// A slow rule must not silently prevent remaining rules scanning that file.
	return []string{"--jobs", strconv.Itoa(jobs), "--timeout", "10", "--timeout-threshold", "0"}
}

func normalizeSemgrepZeroScan(result ToolScanResult, hasSupportedSource bool) ToolScanResult {
	if result.Error == semgrepZeroFilesError && !hasSupportedSource {
		// A mounted repository can legitimately contain no language supported by
		// the bundled Semgrep rules. Other scanners may still analyze it, so this
		// is a successful no-op rather than a workspace failure.
		result.Success = true
		result.Error = ""
	}
	return result
}

func semgrepTargetHasSupportedSource(projectRoot, safePath string, excludedPaths ...string) bool {
	target := projectRoot
	if cleaned := strings.TrimSpace(safePath); cleaned != "" && cleaned != "." && cleaned != "./" {
		target = filepath.Join(projectRoot, filepath.FromSlash(cleaned))
	}
	supported := map[string]bool{
		".py": true, ".js": true, ".jsx": true, ".mjs": true, ".cjs": true,
		".ts": true, ".tsx": true, ".vue": true, ".svelte": true,
		".java": true, ".go": true, ".php": true, ".rb": true,
	}
	excluded := make([]string, 0, len(excludedPaths))
	for _, path := range excludedPaths {
		excluded = append(excluded, strings.Trim(filepath.ToSlash(filepath.Clean(path)), "/"))
	}
	isExcluded := func(path string) bool {
		rel, err := filepath.Rel(projectRoot, path)
		if err != nil {
			return false
		}
		cleaned := strings.Trim(filepath.ToSlash(filepath.Clean(rel)), "/")
		for _, excludedPath := range excluded {
			if cleaned == excludedPath || strings.HasPrefix(cleaned, excludedPath+"/") {
				return true
			}
		}
		return false
	}
	info, err := os.Stat(target)
	if err != nil {
		return false
	}
	if !info.IsDir() {
		return supported[strings.ToLower(filepath.Ext(target))] && !isExcluded(target)
	}
	found := false
	_ = filepath.WalkDir(target, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if entry.IsDir() {
			switch strings.ToLower(entry.Name()) {
			case ".git", "node_modules", "vendor":
				if path != target {
					return filepath.SkipDir
				}
			}
			return nil
		}
		if supported[strings.ToLower(filepath.Ext(entry.Name()))] && !isExcluded(path) {
			found = true
			return filepath.SkipAll
		}
		return nil
	})
	return found
}

// semgrepGeneratedSourceExcludes identifies generated declaration files,
// packaged mini-program dependencies, and JS/TS artifacts with very long
// physical lines (including smaller hashed release chunks). Running every AST
// rule against these outputs can consume the entire Semgrep budget without
// useful application-source findings. This scope does not change secret or
// dependency scanning; excluding a bundle does not establish that it is safe.
func semgrepGeneratedSourceExcludes(ctx context.Context, projectRoot, safePath string) []string {
	root, err := filepath.Abs(projectRoot)
	if err != nil {
		return nil
	}
	target := root
	if cleaned := strings.TrimSpace(safePath); cleaned != "" && cleaned != "." && cleaned != "./" {
		target = filepath.Join(root, filepath.FromSlash(cleaned))
	}
	target, err = filepath.Abs(target)
	if err != nil {
		return nil
	}
	if rel, relErr := filepath.Rel(root, target); relErr != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return nil
	}

	supported := map[string]bool{
		".js": true, ".jsx": true, ".mjs": true, ".cjs": true,
		".ts": true, ".tsx": true,
	}
	excluded := make([]string, 0, 4)
	_ = filepath.WalkDir(target, func(path string, entry os.DirEntry, walkErr error) error {
		if ctx.Err() != nil {
			return filepath.SkipAll
		}
		if walkErr != nil {
			return nil
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return nil // never inspect repository-controlled links outside the workspace
		}
		if entry.IsDir() {
			switch strings.ToLower(entry.Name()) {
			case ".git", "node_modules", "vendor":
				if path != target {
					return filepath.SkipDir
				}
			case "miniprogram_npm":
				if path != target {
					rel, relErr := filepath.Rel(root, path)
					if relErr == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
						excluded = append(excluded, filepath.ToSlash(rel))
					}
					return filepath.SkipDir
				}
			}
			return nil
		}
		if !supported[strings.ToLower(filepath.Ext(entry.Name()))] {
			return nil
		}
		if strings.HasSuffix(strings.ToLower(entry.Name()), ".d.ts") {
			rel, relErr := filepath.Rel(root, path)
			if relErr == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				excluded = append(excluded, filepath.ToSlash(rel))
			}
			return nil
		}
		info, infoErr := entry.Info()
		if infoErr != nil || !info.Mode().IsRegular() {
			return nil
		}
		rel, relErr := filepath.Rel(root, path)
		if relErr == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			// Do not lower the generic threshold for every JS file. Only a
			// recognizable hashed asset in a distribution directory uses the
			// smaller limit already used by application source selection.
			minBytes, lineBytes := semgrepGeneratedSourceMinBytes, semgrepGeneratedSourceLineBytes
			if semgrepHashedReleaseAsset(rel) {
				minBytes, lineBytes = 16<<10, 8<<10
			}
			if info.Size() >= int64(minBytes) && fileHasLineLongerThan(path, lineBytes) {
				excluded = append(excluded, filepath.ToSlash(rel))
			}
		}
		return nil
	})
	sort.Strings(excluded)
	return excluded
}

func fileHasLineLongerThan(path string, limit int) bool {
	file, err := os.Open(path)
	if err != nil {
		return false
	}
	defer file.Close()

	buffer := make([]byte, 16<<10)
	lineBytes := 0
	for {
		read, readErr := file.Read(buffer)
		for _, char := range buffer[:read] {
			if char == '\n' || char == '\r' {
				lineBytes = 0
				continue
			}
			lineBytes++
			if lineBytes > limit {
				return true
			}
		}
		if readErr != nil {
			return false
		}
	}
}

func splitSemgrepConfigs(value string) []string {
	return strings.FieldsFunc(value, func(r rune) bool { return r == ',' || r == ';' || r == '\n' || r == '\r' })
}

func mergeToolScanResults(results ...ToolScanResult) ToolScanResult {
	merged := ToolScanResult{Tool: "semgrep"}
	seen := make(map[string]struct{})
	excluded := make(map[string]bool)
	for _, result := range results {
		for _, path := range result.ExcludedPaths {
			if !excluded[path] {
				excluded[path] = true
				merged.ExcludedPaths = append(merged.ExcludedPaths, path)
			}
		}
		if result.Success {
			merged.Success = true
		}
		merged.RawOutput += result.RawOutput
		if result.Error != "" {
			if merged.Error != "" {
				merged.Error += "; "
			}
			merged.Error += result.Error
		}
		for _, finding := range result.Findings {
			key := fmt.Sprintf("%s\x00%s\x00%d", finding.RuleID, finding.FilePath, finding.LineNumber)
			if _, exists := seen[key]; exists {
				continue
			}
			seen[key] = struct{}{}
			merged.Findings = append(merged.Findings, finding)
		}
	}
	merged.Success = merged.Success || len(merged.Findings) > 0 || merged.Error == ""
	sort.Strings(merged.ExcludedPaths)
	return merged
}

type flexibleStrings []string

func (s *flexibleStrings) UnmarshalJSON(data []byte) error {
	var list []string
	if err := json.Unmarshal(data, &list); err == nil {
		*s = list
		return nil
	}
	var single string
	if err := json.Unmarshal(data, &single); err != nil {
		return err
	}
	if single != "" {
		*s = []string{single}
	}
	return nil
}

func parseSemgrepResult(result ExecutionResult) ToolScanResult {
	scanResult := ToolScanResult{
		Tool:      "semgrep",
		Success:   result.Success,
		RawOutput: result.Stdout,
	}
	if !result.Success && result.ExitCode != 1 {
		// exit_code=1 表示发现漏洞，不是错误
		scanResult.Error = fmt.Sprintf("Semgrep 执行失败 (exit=%d): %s", result.ExitCode, result.Stderr)
		return scanResult
	}

	// 解析 JSON 输出
	jsonStart := strings.Index(result.Stdout, "{")
	if jsonStart < 0 {
		scanResult.Success = false
		scanResult.Error = "Semgrep 输出无 JSON"
		return scanResult
	}

	var semgrepResp struct {
		Results []struct {
			CheckID string `json:"check_id"`
			Path    string `json:"path"`
			Start   struct {
				Line int `json:"line"`
				Col  int `json:"col"`
			} `json:"start"`
			End struct {
				Line int `json:"line"`
			} `json:"end"`
			Extra struct {
				Message  string `json:"message"`
				Severity string `json:"severity"`
				Lines    string `json:"lines"`
				Metadata struct {
					CWE flexibleStrings `json:"cwe"`
				} `json:"metadata"`
			} `json:"extra"`
		} `json:"results"`
		Paths *struct {
			Scanned []string `json:"scanned"`
		} `json:"paths"`
		Errors []json.RawMessage `json:"errors"`
	}

	if err := json.NewDecoder(strings.NewReader(result.Stdout[jsonStart:])).Decode(&semgrepResp); err != nil {
		scanResult.Success = false
		scanResult.Error = fmt.Sprintf("解析 Semgrep 结果失败: %v", err)
		return scanResult
	}
	scanResult.Success = true
	scanResult.Error = ""
	if semgrepResp.Paths != nil && len(semgrepResp.Paths.Scanned) == 0 {
		scanResult.Success = false
		scanResult.Error = semgrepZeroFilesError
	}
	if len(semgrepResp.Errors) > 0 {
		scanResult.Success = false
		scanResult.Error = fmt.Sprintf("Semgrep reported %d scan error(s)", len(semgrepResp.Errors))
		if detail := summarizeSemgrepErrors(semgrepResp.Errors); detail != "" {
			scanResult.Error += ": " + detail
		}
	}

	for _, r := range semgrepResp.Results {
		cwe := ""
		if len(r.Extra.Metadata.CWE) > 0 {
			cwe = r.Extra.Metadata.CWE[0]
		}
		scanResult.Findings = append(scanResult.Findings, ToolFinding{
			Tool:        "semgrep",
			RuleID:      r.CheckID,
			Message:     r.Extra.Message,
			Severity:    normalizeSeverity(r.Extra.Severity),
			FilePath:    r.Path,
			LineNumber:  r.Start.Line,
			Column:      r.Start.Col,
			CodeSnippet: r.Extra.Lines,
			CWE:         cwe,
		})
	}
	return scanResult
}

// summarizeSemgrepErrors retains actionable error type, file/rule and message
// in the task log instead of reducing Semgrep's errors array to only a count.
func summarizeSemgrepErrors(errors []json.RawMessage) string {
	const displayed = 3
	items := make([]string, 0, min(displayed, len(errors)))
	for _, raw := range errors {
		if len(items) >= displayed {
			break
		}
		var payload struct {
			Type    json.RawMessage `json:"type"`
			Code    interface{}     `json:"code"`
			Message string          `json:"message"`
			Path    string          `json:"path"`
			RuleID  string          `json:"rule_id"`
		}
		parts := make([]string, 0, 4)
		if json.Unmarshal(raw, &payload) == nil {
			kind, locations := semgrepErrorVariant(payload.Type)
			if kind = firstNonEmptySemgrepValue(kind, payload.Code); kind != "" {
				parts = append(parts, "type="+kind)
			}
			filePath := strings.TrimSpace(payload.Path)
			if filePath == "" && len(locations) > 0 {
				filePath = locations[0].Path
			}
			if filePath != "" {
				parts = append(parts, "path="+filePath)
				for _, location := range locations {
					if location.Path == filePath && location.Start.Line > 0 {
						parts = append(parts, fmt.Sprintf("line=%d col=%d", location.Start.Line, location.Start.Col))
						break
					}
				}
			}
			if ruleID := strings.TrimSpace(payload.RuleID); ruleID != "" {
				parts = append(parts, "rule="+ruleID)
			}
			if message := strings.TrimSpace(payload.Message); message != "" {
				parts = append(parts, message)
			}
		}
		if len(parts) == 0 {
			parts = append(parts, strings.TrimSpace(string(raw)))
		}
		item := strings.ToValidUTF8(strings.Join(parts, " "), "\uFFFD")
		runes := []rune(item)
		if len(runes) > 360 {
			item = string(runes[:360]) + "..."
		}
		if item != "" {
			items = append(items, item)
		}
	}
	if remaining := len(errors) - len(items); remaining > 0 {
		items = append(items, fmt.Sprintf("%d more error(s)", remaining))
	}
	return strings.Join(items, "; ")
}

func firstNonEmptySemgrepValue(values ...interface{}) string {
	for _, value := range values {
		if value == nil {
			continue
		}
		text := strings.TrimSpace(fmt.Sprint(value))
		if text != "" && text != "<nil>" {
			return text
		}
	}
	return ""
}

// RunBandit executes the Bandit Python security scanner.
func (t *ExternalTools) RunBandit(ctx context.Context, projectRoot, targetPath string, timeout int) ToolScanResult {
	safePath := smartResolveTargetPath(targetPath, projectRoot)
	result := t.manager.ExecuteToolArgs(ctx, "bandit", projectRoot, nil, timeout, "none", "-r", safePath, "-f", "json", "-q")
	return parseBanditResult(result)
}

func parseBanditResult(result ExecutionResult) ToolScanResult {
	scanResult := ToolScanResult{
		Tool:      "bandit",
		Success:   result.Success,
		RawOutput: result.Stdout,
	}
	if !result.Success && result.ExitCode != 1 {
		scanResult.Error = fmt.Sprintf("Bandit 执行失败 (exit=%d): %s", result.ExitCode, result.Stderr)
		return scanResult
	}

	jsonStart := strings.Index(result.Stdout, "{")
	if jsonStart < 0 {
		scanResult.Error = "Bandit 输出无 JSON"
		return scanResult
	}

	var banditResp struct {
		Results []struct {
			TestID      string `json:"test_id"`
			TestName    string `json:"test_name"`
			IssueText   string `json:"issue_text"`
			Severity    string `json:"issue_severity"`
			Confidence  string `json:"issue_confidence"`
			Filename    string `json:"filename"`
			LineNumber  int    `json:"line_number"`
			LineRange   []int  `json:"line_range"`
			CodeSnippet string `json:"code"`
			CWE         struct {
				ID int `json:"id"`
			} `json:"issue_cwe"`
		} `json:"results"`
	}

	if err := json.Unmarshal([]byte(result.Stdout[jsonStart:]), &banditResp); err != nil {
		scanResult.Error = fmt.Sprintf("解析 Bandit 结果失败: %v", err)
		return scanResult
	}

	for _, r := range banditResp.Results {
		scanResult.Findings = append(scanResult.Findings, ToolFinding{
			Tool:        "bandit",
			RuleID:      r.TestID,
			Message:     r.IssueText,
			Severity:    normalizeSeverity(r.Severity),
			FilePath:    r.Filename,
			LineNumber:  r.LineNumber,
			CodeSnippet: r.CodeSnippet,
			CWE:         formatCWEID(r.CWE.ID),
		})
	}
	return scanResult
}

// RunGitleaks 执行 Gitleaks 密钥泄露扫描
func (t *ExternalTools) RunGitleaks(ctx context.Context, projectRoot, targetPath string, timeout int) ToolScanResult {
	safePath := smartResolveTargetPath(targetPath, projectRoot)
	// gitleaks 需要输出到文件再读取
	cmd := fmt.Sprintf("rm -f /tmp/gitleaks-report.json; if [ -d .git ]; then gitleaks detect --source . --report-path /tmp/gitleaks-report.json --report-format json --exit-code 0; else gitleaks detect --source %s --report-path /tmp/gitleaks-report.json --report-format json --exit-code 0 --no-git; fi; cat /tmp/gitleaks-report.json", shellQuoteToolPath(safePath))

	result := t.manager.ExecuteToolCommand(ctx, cmd, projectRoot, nil, timeout, "none")
	return parseGitleaksResult(result)
}

func parseGitleaksResult(result ExecutionResult) ToolScanResult {
	scanResult := ToolScanResult{
		Tool:      "gitleaks",
		Success:   result.Success,
		RawOutput: result.Stdout,
	}
	if !result.Success {
		scanResult.Error = fmt.Sprintf("Gitleaks 执行失败 (exit=%d): %s", result.ExitCode, result.Stderr)
		return scanResult
	}

	// gitleaks 输出为 JSON 数组
	var leaks []struct {
		RuleID      string `json:"RuleID"`
		Description string `json:"Description"`
		Secret      string `json:"Secret"`
		File        string `json:"File"`
		StartLine   int    `json:"StartLine"`
		EndLine     int    `json:"EndLine"`
		StartColumn int    `json:"StartColumn"`
	}

	jsonStart := strings.Index(result.Stdout, "[")
	if jsonStart < 0 {
		// 无泄露时输出为空数组或空
		return scanResult
	}

	if err := json.Unmarshal([]byte(result.Stdout[jsonStart:]), &leaks); err != nil {
		scanResult.Error = fmt.Sprintf("解析 Gitleaks 结果失败: %v", err)
		return scanResult
	}

	for _, l := range leaks {
		scanResult.Findings = append(scanResult.Findings, ToolFinding{
			Tool:       "gitleaks",
			RuleID:     l.RuleID,
			Message:    l.Description,
			Severity:   "high", // 密钥泄露默认高危
			FilePath:   l.File,
			LineNumber: l.StartLine,
			Column:     l.StartColumn,
			SecretRaw:  l.Secret,
		})
	}
	return scanResult
}

// RunTruffleHog 执行 TruffleHog 密钥扫描
func TruffleHogTimeoutSeconds(requested, managerLimit int) int {
	if requested > 0 {
		return requested
	}
	timeout := 600
	if configured, err := strconv.Atoi(os.Getenv("AICR_TRUFFLEHOG_TIMEOUT_SECONDS")); err == nil && configured > 0 {
		timeout = configured
	}
	if managerLimit > 0 && managerLimit < timeout {
		timeout = managerLimit
	}
	return timeout
}

func truffleHogCommand(safePath string) string {
	// This sandbox has network=none. Online secret verification can only wait
	// for network failures; retain all unverified detections instead.
	flags := " --json --no-update --no-verification --concurrency=2"
	filesystem := fmt.Sprintf("trufflehog filesystem %s%s --exclude-paths=/opt/aicr-rules/trufflehog-exclude.txt", shellQuoteToolPath(safePath), flags)
	if safePath != "." || !strings.EqualFold(strings.TrimSpace(os.Getenv("AICR_TRUFFLEHOG_SCAN_HISTORY")), "true") {
		return filesystem
	}
	return "git config --global --add safe.directory /workspace && if [ -d .git ]; then trufflehog git file:///workspace" + flags + "; else " + filesystem + "; fi"
}

func (t *ExternalTools) RunTruffleHog(ctx context.Context, projectRoot, targetPath string, timeout int) ToolScanResult {
	timeout = TruffleHogTimeoutSeconds(timeout, t.manager.Timeout())
	safePath := smartResolveTargetPath(targetPath, projectRoot)
	cmd := truffleHogCommand(safePath)
	log.Printf("[AICR] TruffleHog scope=%s online_verification=false timeout=%ds", map[bool]string{true: "git_history_opt_in", false: "current_source"}[safePath == "." && strings.EqualFold(strings.TrimSpace(os.Getenv("AICR_TRUFFLEHOG_SCAN_HISTORY")), "true")], timeout)

	result := t.manager.ExecuteToolCommand(ctx, cmd, projectRoot, nil, timeout, "none")
	return parseTruffleHogResult(result)
}

func parseTruffleHogResult(result ExecutionResult) ToolScanResult {
	scanResult := ToolScanResult{
		Tool:      "trufflehog",
		Success:   result.Success,
		RawOutput: result.Stdout,
	}
	// trufflehog 输出为 JSONL（每行一个 JSON）
	lines := strings.Split(result.Stdout, "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "{") {
			continue
		}
		var finding struct {
			SourceMetadata struct {
				Data struct {
					Filesystem struct {
						File string `json:"file"`
						Path string `json:"path"`
						Line int    `json:"line"`
					} `json:"Filesystem"`
					Git struct {
						File string `json:"file"`
						Line int    `json:"line"`
					} `json:"Git"`
				} `json:"Data"`
			} `json:"SourceMetadata"`
			DetectorName string `json:"DetectorName"`
			Verified     bool   `json:"Verified"`
			Raw          string `json:"Raw"`
		}
		if err := json.Unmarshal([]byte(line), &finding); err != nil {
			continue
		}
		filePath := finding.SourceMetadata.Data.Filesystem.File
		if filePath == "" {
			filePath = finding.SourceMetadata.Data.Filesystem.Path
		}
		if filePath == "" {
			filePath = finding.SourceMetadata.Data.Git.File
		}
		lineNumber := finding.SourceMetadata.Data.Filesystem.Line
		if lineNumber <= 0 {
			lineNumber = finding.SourceMetadata.Data.Git.Line
		}
		if lineNumber <= 0 {
			lineNumber = 1
		}
		scanResult.Findings = append(scanResult.Findings, ToolFinding{
			Tool:           "trufflehog",
			RuleID:         finding.DetectorName,
			Message:        fmt.Sprintf("检测到 %s (verified: %v)", finding.DetectorName, finding.Verified),
			Severity:       "high",
			FilePath:       filePath,
			LineNumber:     lineNumber,
			SecretRaw:      finding.Raw,
			SecretVerified: finding.Verified,
		})
	}
	if !result.Success {
		detail := firstNonEmptyString(result.Error, result.Stderr, "unknown execution error")
		if len(scanResult.Findings) == 0 {
			scanResult.Error = fmt.Sprintf("TruffleHog 执行失败 (exit=%d): %s", result.ExitCode, detail)
		} else {
			scanResult.Error = fmt.Sprintf("TruffleHog 失败前返回了部分发现（exit=%d）：%s", result.ExitCode, detail)
		}
	}
	return scanResult
}

// RunOSVScanner 执行 OSV-Scanner 依赖漏洞扫描
func (t *ExternalTools) RunOSVScanner(ctx context.Context, projectRoot, targetPath string, timeout int) ToolScanResult {
	safePath := smartResolveTargetPath(targetPath, projectRoot)
	cacheKey := osvDependencyFingerprint(projectRoot, safePath)
	if cacheKey == "" {
		return t.runOSVScannerUncached(ctx, projectRoot, safePath, timeout)
	}
	for {
		now := time.Now()
		sharedOSVResults.Lock()
		if entry, ok := sharedOSVResults.entries[cacheKey]; ok {
			if now.Sub(entry.createdAt) <= osvResultCacheTTL {
				result := cloneToolScanResult(entry.result)
				sharedOSVResults.Unlock()
				log.Printf("[AICR] OSV-Scanner deterministic result reuse fingerprint=%s findings=%d", cacheKey[:12], len(result.Findings))
				return result
			}
			delete(sharedOSVResults.entries, cacheKey)
		}
		if flight, ok := sharedOSVResults.inflight[cacheKey]; ok {
			sharedOSVResults.Unlock()
			select {
			case <-ctx.Done():
				return ToolScanResult{Tool: "osv-scanner", Success: false, Error: ctx.Err().Error()}
			case <-flight.done:
				if flight.result.Success {
					result := cloneToolScanResult(flight.result)
					log.Printf("[AICR] OSV-Scanner deterministic in-flight reuse fingerprint=%s findings=%d", cacheKey[:12], len(result.Findings))
					return result
				}
				continue
			}
		}
		flight := &osvResultFlight{done: make(chan struct{})}
		sharedOSVResults.inflight[cacheKey] = flight
		sharedOSVResults.Unlock()

		result := t.runOSVScannerUncached(ctx, projectRoot, safePath, timeout)
		cacheResult := cloneToolScanResult(result)
		cacheResult.RawOutput = ""
		sharedOSVResults.Lock()
		delete(sharedOSVResults.inflight, cacheKey)
		flight.result = cacheResult
		if cacheResult.Success {
			evictOldestOSVResultLocked()
			sharedOSVResults.entries[cacheKey] = osvResultCacheEntry{result: cacheResult, createdAt: now}
		}
		close(flight.done)
		sharedOSVResults.Unlock()
		return result
	}
}

func (t *ExternalTools) runOSVScannerUncached(ctx context.Context, projectRoot, safePath string, timeout int) ToolScanResult {
	cmd := osvScannerCommand(safePath)
	timeout = t.osvScannerTimeout(timeout)

	select {
	case osvScannerExecutionSlot <- struct{}{}:
		defer func() { <-osvScannerExecutionSlot }()
	case <-ctx.Done():
		return ToolScanResult{Tool: "osv-scanner", Success: false, Error: ctx.Err().Error()}
	}

	result := t.manager.ExecuteToolCommand(ctx, cmd, projectRoot, nil, timeout, "bridge")
	parsed := parseOSVScannerResult(result)
	if parsed.Success && len(parsed.Findings) == 0 && osvProjectHasDependencyManifests(projectRoot) && ctx.Err() == nil {
		log.Printf("[AICR] OSV-Scanner returned zero findings for a project with dependency manifests; retrying once")
		retry := parseOSVScannerResult(t.manager.ExecuteToolCommand(ctx, cmd, projectRoot, nil, timeout, "bridge"))
		if !retry.Success || len(retry.Findings) > 0 {
			return retry
		}
	}
	return parsed
}

// OSV's complete JSON embeds long advisory details and affected-version data
// for every package occurrence. Large repositories can exceed the sandbox
// stdout limit even though AICR only consumes a small subset of those fields.
// Compact inside the container so the JSON remains complete and parseable.
const minOSVScannerTimeoutSeconds = 300
const osvResultCacheTTL = 12 * time.Hour
const osvResultCacheLimit = 32

// OSV source scans query a shared remote advisory service. Serializing this
// network-bound tool prevents concurrent scan workers from turning identical
// lockfiles into alternating successful-empty and populated responses.
var osvScannerExecutionSlot = make(chan struct{}, 1)

type osvResultCacheEntry struct {
	result    ToolScanResult
	createdAt time.Time
}

type osvResultFlight struct {
	done   chan struct{}
	result ToolScanResult
}

var sharedOSVResults = struct {
	sync.Mutex
	entries  map[string]osvResultCacheEntry
	inflight map[string]*osvResultFlight
}{
	entries:  make(map[string]osvResultCacheEntry),
	inflight: make(map[string]*osvResultFlight),
}

var osvDependencyManifestNames = map[string]bool{
	"go.mod": true, "go.sum": true, "pom.xml": true, "build.gradle": true, "build.gradle.kts": true,
	"gradle.lockfile": true, "package.json": true, "package-lock.json": true, "npm-shrinkwrap.json": true,
	"yarn.lock": true, "pnpm-lock.yaml": true, "bun.lock": true, "bun.lockb": true,
	"requirements.txt": true, "poetry.lock": true, "pipfile.lock": true, "pyproject.toml": true, "uv.lock": true,
	"gemfile.lock": true, "composer.lock": true, "cargo.lock": true, "packages.lock.json": true,
	"packages.config": true, "deps.edn": true, "mix.lock": true, "pubspec.lock": true,
	"podfile.lock": true, "package.resolved": true, ".osv-scanner.toml": true,
}

func osvProjectHasDependencyManifests(projectRoot string) bool {
	return len(projectFilesByName(projectRoot, osvDependencyManifestNames)) > 0
}

func osvDependencyFingerprint(projectRoot, safePath string) string {
	target := projectRoot
	if cleaned := strings.TrimSpace(safePath); cleaned != "" && cleaned != "." && cleaned != "./" {
		target = filepath.Join(projectRoot, filepath.FromSlash(cleaned))
	}
	files := projectFilesByName(target, osvDependencyManifestNames)
	if len(files) == 0 {
		return ""
	}
	sort.Strings(files)
	hash := sha256.New()
	_, _ = io.WriteString(hash, "aicr-osv-result-v1\x00")
	for _, filePath := range files {
		info, err := os.Lstat(filePath)
		if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return ""
		}
		relative, err := filepath.Rel(projectRoot, filePath)
		if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
			return ""
		}
		_, _ = io.WriteString(hash, filepath.ToSlash(relative)+"\x00")
		file, err := os.Open(filePath)
		if err != nil {
			return ""
		}
		_, copyErr := io.Copy(hash, file)
		closeErr := file.Close()
		if copyErr != nil || closeErr != nil {
			return ""
		}
		_, _ = io.WriteString(hash, "\x00")
	}
	return fmt.Sprintf("%x", hash.Sum(nil))
}

func cloneToolScanResult(result ToolScanResult) ToolScanResult {
	result.Findings = append([]ToolFinding(nil), result.Findings...)
	return result
}

func evictOldestOSVResultLocked() {
	if len(sharedOSVResults.entries) < osvResultCacheLimit {
		return
	}
	oldestKey := ""
	var oldest time.Time
	for key, entry := range sharedOSVResults.entries {
		if oldestKey == "" || entry.createdAt.Before(oldest) {
			oldestKey = key
			oldest = entry.createdAt
		}
	}
	if oldestKey != "" {
		delete(sharedOSVResults.entries, oldestKey)
	}
}

func (t *ExternalTools) osvScannerTimeout(requested int) int {
	if requested > 0 {
		return requested
	}
	return max(t.manager.Timeout(), minOSVScannerTimeoutSeconds)
}

const osvScannerCompactFilter = `{
  results: [
    .results[]? | {
      source: {path: .source.path},
      packages: [
        .packages[]? | {
          package: .package,
          vulnerabilities: [
            .vulnerabilities[]? | {
              id: .id,
              aliases: (.aliases // []),
              summary: (.summary // ""),
              details: ((.details // "")[0:2048]),
              severity: (.severity // []),
              database_specific: {severity: .database_specific.severity},
              affected: [
                .affected[]? | {
                  ranges: [
                    .ranges[]? | {
                      events: [
                        .events[]?
                        | select(.fixed != null and .fixed != "")
                        | {fixed: .fixed}
                      ]
                    }
                  ]
                }
              ]
            }
          ]
        }
      ]
    }
  ]
}`

func osvScannerCommand(safePath string) string {
	// osv-scanner writes progress to stderr; jq only receives JSON stdout.
	return fmt.Sprintf(
		"osv-scanner scan source --format json --recursive %s | jq -c %s",
		shellQuoteToolPath(safePath), shellQuoteToolPath(osvScannerCompactFilter),
	)
}

func parseOSVScannerResult(result ExecutionResult) ToolScanResult {
	scanResult := ToolScanResult{
		Tool:      "osv-scanner",
		Success:   result.Success,
		RawOutput: result.Stdout,
	}
	jsonStart := strings.Index(result.Stdout, "{")
	if jsonStart < 0 {
		combinedOutput := strings.ToLower(strings.TrimSpace(result.Stdout + "\n" + result.Stderr))
		if strings.Contains(combinedOutput, "no package sources found") {
			scanResult.Success = true
			scanResult.Error = ""
			return scanResult
		}
		// 没有找到 JSON 输出
		if !result.Success {
			errMsg := firstNonEmptyString(result.Error, result.Stderr, result.Stdout)
			if errMsg == "" {
				errMsg = fmt.Sprintf("OSV-Scanner 执行失败 (exit=%d)", result.ExitCode)
			}
			scanResult.Error = errMsg
		}
		return scanResult
	}

	var osvResp struct {
		Results []struct {
			Source struct {
				Path string `json:"path"`
			} `json:"source"`
			Packages []struct {
				Package struct {
					Name      string `json:"name"`
					Version   string `json:"version"`
					Ecosystem string `json:"ecosystem"`
				} `json:"package"`
				Vulnerabilities []struct {
					ID       string   `json:"id"`
					Aliases  []string `json:"aliases"`
					Summary  string   `json:"summary"`
					Details  string   `json:"details"`
					Severity []struct {
						Type  string `json:"type"`
						Score string `json:"score"`
					} `json:"severity"`
					DatabaseSpecific map[string]interface{} `json:"database_specific"`
					Affected         []struct {
						Ranges []struct {
							Events []struct {
								Fixed string `json:"fixed"`
							} `json:"events"`
						} `json:"ranges"`
					} `json:"affected"`
				} `json:"vulnerabilities"`
			} `json:"packages"`
		} `json:"results"`
	}

	if err := json.NewDecoder(strings.NewReader(result.Stdout[jsonStart:])).Decode(&osvResp); err != nil {
		scanResult.Success = false
		if detail := firstNonEmptyString(result.Error, result.Stderr); detail != "" {
			scanResult.Error = fmt.Sprintf("OSV-Scanner 返回了不完整的 JSON (exit=%d): %s", result.ExitCode, detail)
		} else {
			scanResult.Error = fmt.Sprintf("解析 OSV-Scanner 结果失败: %v", err)
		}
		return scanResult
	}
	scanResult.Success = true
	scanResult.Error = ""

	for _, r := range osvResp.Results {
		for _, pkg := range r.Packages {
			for _, v := range pkg.Vulnerabilities {
				description := strings.TrimSpace(v.Summary)
				if description == "" {
					description = strings.TrimSpace(v.Details)
				}
				identity := v.ID
				if len(v.Aliases) > 0 {
					identity += " (" + strings.Join(v.Aliases, ", ") + ")"
				}
				fixedVersions := osvFixedVersions(v.Affected)
				fixNote := ""
				if len(fixedVersions) > 0 {
					fixNote = "; fixed in " + strings.Join(fixedVersions, ", ")
				}
				packageLabel := strings.TrimSpace(pkg.Package.Name + "@" + pkg.Package.Version)
				scanResult.Findings = append(scanResult.Findings, ToolFinding{
					Tool:             "osv-scanner",
					RuleID:           v.ID,
					Message:          fmt.Sprintf("Dependency %s (%s) is affected by %s: %s%s", packageLabel, pkg.Package.Ecosystem, identity, description, fixNote),
					Severity:         osvVulnerabilitySeverity(v.Severity, v.DatabaseSpecific),
					FilePath:         firstNonEmptyString(r.Source.Path, pkg.Package.Name),
					LineNumber:       1,
					PackageName:      pkg.Package.Name,
					InstalledVersion: pkg.Package.Version,
					FixedVersion:     strings.Join(fixedVersions, ", "),
					AdvisoryTitle:    description,
				})
			}
		}
	}
	return scanResult
}

func osvVulnerabilitySeverity(scores []struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}, databaseSpecific map[string]interface{}) string {
	if value := strings.TrimSpace(fmt.Sprint(databaseSpecific["severity"])); value != "" && value != "<nil>" {
		return normalizeSeverity(value)
	}
	for _, score := range scores {
		if numeric, err := strconv.ParseFloat(strings.TrimSpace(score.Score), 64); err == nil {
			switch {
			case numeric >= 9:
				return "critical"
			case numeric >= 7:
				return "high"
			case numeric >= 4:
				return "medium"
			default:
				return "low"
			}
		}
	}
	return "high"
}

func osvFixedVersions(affected []struct {
	Ranges []struct {
		Events []struct {
			Fixed string `json:"fixed"`
		} `json:"events"`
	} `json:"ranges"`
}) []string {
	seen := map[string]bool{}
	var versions []string
	for _, item := range affected {
		for _, versionRange := range item.Ranges {
			for _, event := range versionRange.Events {
				fixed := strings.TrimSpace(event.Fixed)
				if fixed != "" && !seen[fixed] {
					seen[fixed] = true
					versions = append(versions, fixed)
				}
			}
		}
	}
	return versions
}

func firstNonEmptyString(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}

func (t *ExternalTools) RunNpmAudit(ctx context.Context, projectRoot string, timeout int) ToolScanResult {
	return t.RunNpmAuditAt(ctx, projectRoot, ".", timeout)
}

func (t *ExternalTools) RunNpmAuditAt(ctx context.Context, projectRoot, targetPath string, timeout int) ToolScanResult {
	safePath := smartResolveTargetPath(targetPath, projectRoot)
	cmd := npmAuditCommand(safePath)
	result := parseNpmAuditResult(t.manager.ExecuteToolCommand(ctx, cmd, projectRoot, nil, timeout, "bridge"))
	prefix := strings.Trim(filepath.ToSlash(targetPath), "./")
	for i := range result.Findings {
		if prefix != "" {
			result.Findings[i].FilePath = filepath.ToSlash(filepath.Join(prefix, result.Findings[i].FilePath))
		}
	}
	return result
}

func npmAuditCommand(safePath string) string {
	return fmt.Sprintf(`
if ! cd %s; then
  echo "npm audit target directory is unavailable" >&2
  exit 2
fi
tmp="$(mktemp -d /tmp/aicr-npm-audit-XXXXXX)" || exit 2
for f in package.json package-lock.json npm-shrinkwrap.json; do
  if [ -f "$f" ]; then
    cp -- "$f" "$tmp/" || exit 2
  fi
done
cd "$tmp" || exit 2
if [ ! -f package.json ]; then
  printf '%%s\n' '{"auditReportVersion":2,"vulnerabilities":{},"metadata":{"aicrSkipped":"missing-package-json"}}'
  exit 0
fi
if [ ! -f package-lock.json ] && [ ! -f npm-shrinkwrap.json ]; then
  printf '%%s\n' '{"auditReportVersion":2,"vulnerabilities":{},"metadata":{"aicrSkipped":"missing-npm-lockfile"}}'
  exit 0
fi
cache=/tmp/aicr-npm-cache
mkdir -p "$cache" || exit 2
offline_output="$tmp/npm-audit-offline.json"
offline_error="$tmp/npm-audit-offline.err"
npm_config_cache="$cache" npm audit --json --offline >"$offline_output" 2>"$offline_error"
offline_status=$?
if grep -q '"auditReportVersion"' "$offline_output" || grep -q '"vulnerabilities"' "$offline_output"; then
  cat "$offline_output"
  cat "$offline_error" >&2
  exit "$offline_status"
fi
npm_config_cache="$cache" npm audit --json
`, shellQuoteToolPath(safePath))
}

func parseNpmAuditResult(result ExecutionResult) ToolScanResult {
	scanResult := ToolScanResult{
		Tool:      "npm-audit",
		RawOutput: result.Stdout,
	}
	jsonStart := strings.Index(result.Stdout, "{")
	if jsonStart < 0 {
		scanResult.Error = fmt.Sprintf("npm audit 未返回 JSON（exit=%d）：%s", result.ExitCode, firstNonEmptyString(result.Stderr, result.Error))
		return scanResult
	}

	var npmResp struct {
		AuditReportVersion int `json:"auditReportVersion"`
		Vulnerabilities    map[string]struct {
			Severity string        `json:"severity"`
			Name     string        `json:"name"`
			Via      []interface{} `json:"via"`
		} `json:"vulnerabilities"`
		Advisories map[string]struct {
			ModuleName string `json:"module_name"`
			Severity   string `json:"severity"`
			Title      string `json:"title"`
		} `json:"advisories"`
		Error struct {
			Code    string `json:"code"`
			Summary string `json:"summary"`
			Detail  string `json:"detail"`
		} `json:"error"`
	}

	if err := json.NewDecoder(strings.NewReader(result.Stdout[jsonStart:])).Decode(&npmResp); err != nil {
		scanResult.Error = fmt.Sprintf("解析 npm audit 结果失败: %v", err)
		return scanResult
	}

	if npmResp.Error.Code != "" || npmResp.Error.Summary != "" || npmResp.Error.Detail != "" {
		if strings.EqualFold(strings.TrimSpace(npmResp.Error.Code), "ENOLOCK") {
			scanResult.Success = true
			return scanResult
		}
		scanResult.Error = firstNonEmptyString(npmResp.Error.Summary, npmResp.Error.Detail, npmResp.Error.Code)
		return scanResult
	}

	scanResult.Success = true
	for name, v := range npmResp.Vulnerabilities {
		advisoryTitle := npmAuditAdvisoryTitle(v.Via)
		scanResult.Findings = append(scanResult.Findings, ToolFinding{
			Tool:          "npm-audit",
			RuleID:        name,
			Message:       fmt.Sprintf("npm 依赖 %s 存在漏洞 (%s)", name, v.Severity),
			Severity:      normalizeSeverity(v.Severity),
			FilePath:      "package.json",
			PackageName:   firstNonEmptyString(v.Name, name),
			AdvisoryTitle: advisoryTitle,
		})
	}
	for id, advisory := range npmResp.Advisories {
		name := firstNonEmptyString(advisory.ModuleName, id)
		scanResult.Findings = append(scanResult.Findings, ToolFinding{
			Tool:          "npm-audit",
			RuleID:        id,
			Message:       firstNonEmptyString(advisory.Title, fmt.Sprintf("npm dependency %s has a known vulnerability", name)),
			Severity:      normalizeSeverity(advisory.Severity),
			FilePath:      "package.json",
			PackageName:   name,
			AdvisoryTitle: advisory.Title,
		})
	}
	return scanResult
}

func npmAuditAdvisoryTitle(via []interface{}) string {
	for _, item := range via {
		payload, ok := item.(map[string]interface{})
		if !ok {
			continue
		}
		if title := strings.TrimSpace(fmt.Sprint(payload["title"])); title != "" && title != "<nil>" {
			return title
		}
	}
	return ""
}

// RunAll 对项目执行所有适用的工具
// language 用于选择合适的工具（python 用 bandit，js 用 npm audit 等）
func (t *ExternalTools) RunAll(ctx context.Context, projectRoot, targetPath, language string, timeout int) []ToolScanResult {
	return t.RunAllObserved(ctx, projectRoot, targetPath, language, timeout, nil)
}

// RunAllObserved emits progress immediately before and after each tool run.
func (t *ExternalTools) RunAllObserved(ctx context.Context, projectRoot, targetPath, language string, timeout int, observer ToolRunObserver) []ToolScanResult {
	return t.RunAllObservedFiltered(ctx, projectRoot, targetPath, language, timeout, observer, nil)
}

// RunAllObservedFiltered behaves like RunAllObserved but skips every tool whose
// (tool, target) pair the resume callback reports as already persisted. Skipped
// tools produce no result entry and no events; the caller re-attaches their
// persisted results. Targets mirror the paths passed to each tool so a resumed
// execution reuses results of the exact same invocation.
func (t *ExternalTools) RunAllObservedFiltered(ctx context.Context, projectRoot, targetPath, language string, timeout int, observer ToolRunObserver, resume func(tool, target string) bool) []ToolScanResult {
	var jobs []ToolJob
	run := func(tool, target string, execute func() ToolScanResult) {
		if resume != nil && resume(tool, target) {
			return
		}
		jobs = append(jobs, ToolJob{Tool: tool, Target: target, Execute: execute})
	}

	// Semgrep 适用于所有语言
	run("semgrep", targetPath, func() ToolScanResult { return t.RunSemgrep(ctx, projectRoot, targetPath, "", timeout) })

	// Gitleaks 适用于所有项目（密钥泄露）
	run("gitleaks", targetPath, func() ToolScanResult { return t.RunGitleaks(ctx, projectRoot, targetPath, timeout) })

	// TruffleHog 使用不同的检测器补充 Gitleaks，并可标识已验证凭证。
	run("trufflehog", targetPath, func() ToolScanResult { return t.RunTruffleHog(ctx, projectRoot, targetPath, timeout) })
	// Trivy complements language-specific tools with cross-language SCA and IaC/license checks.
	run("trivy", targetPath, func() ToolScanResult { return t.RunTrivyFS(ctx, projectRoot, targetPath, timeout) })

	// 按语言选择工具
	language = strings.ToLower(strings.TrimSpace(language))
	pythonManifests := projectFilesByName(projectRoot, map[string]bool{
		"requirements.txt": true, "requirements-dev.txt": true, "requirements-prod.txt": true, "requirements-test.txt": true,
		"pyproject.toml": true, "poetry.lock": true, "pipfile.lock": true,
	})
	if language == "python" || language == "py" || len(pythonManifests) > 0 {
		run("bandit", targetPath, func() ToolScanResult { return t.RunBandit(ctx, projectRoot, targetPath, timeout) })
	}
	for _, manifest := range pythonManifests {
		if strings.HasPrefix(strings.ToLower(filepath.Base(manifest)), "requirements") {
			pipTarget := relativeToolTarget(projectRoot, manifest)
			run("pip-audit", pipTarget, func() ToolScanResult { return t.RunPipAudit(ctx, projectRoot, pipTarget, timeout) })
		}
	}

	goManifests := projectFilesByName(projectRoot, map[string]bool{"go.mod": true})
	for _, directory := range uniqueToolDirectories(projectRoot, goManifests) {
		run("gosec", directory, func() ToolScanResult { return t.RunGosec(ctx, projectRoot, directory, timeout) })
	}

	jsManifests := projectFilesByName(projectRoot, map[string]bool{
		"package.json": true, "package-lock.json": true, "npm-shrinkwrap.json": true, "yarn.lock": true, "pnpm-lock.yaml": true,
	})
	for _, directory := range uniqueToolDirectories(projectRoot, jsManifests) {
		run("npm-audit", directory, func() ToolScanResult { return t.RunNpmAuditAt(ctx, projectRoot, directory, timeout) })
	}

	// OSV-Scanner 适用于所有有依赖文件的项目
	run("osv-scanner", targetPath, func() ToolScanResult { return t.RunOSVScanner(ctx, projectRoot, targetPath, timeout) })

	return RunToolJobs(ctx, jobs, 2, observer)
}

// normalizeSeverity 标准化严重程度
func formatCWEID(id int) string {
	if id <= 0 {
		return ""
	}
	return fmt.Sprintf("CWE-%d", id)
}
func normalizeSeverity(s string) string {
	switch strings.ToLower(s) {
	case "error", "critical":
		return "critical"
	case "high":
		return "high"
	case "warning", "medium", "moderate":
		return "medium"
	case "info", "low":
		return "low"
	default:
		return "info"
	}
}
