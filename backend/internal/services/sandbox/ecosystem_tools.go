package sandbox

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func shellQuoteToolPath(value string) string {
	return "'" + strings.ReplaceAll(filepath.ToSlash(value), "'", "'\\''") + "'"
}

func projectFilesByName(root string, names map[string]bool) []string {
	var files []string
	_ = filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if entry.IsDir() {
			switch strings.ToLower(entry.Name()) {
			case ".git", "node_modules", "vendor", "dist", "build", "target", ".venv", "venv":
				if path != root {
					return filepath.SkipDir
				}
			}
			return nil
		}
		if names[strings.ToLower(entry.Name())] {
			files = append(files, path)
		}
		return nil
	})
	return files
}

func relativeToolTarget(root, path string) string {
	rel, err := filepath.Rel(root, path)
	if err != nil || strings.HasPrefix(rel, "..") {
		return "."
	}
	return filepath.ToSlash(rel)
}

func uniqueToolDirectories(root string, files []string) []string {
	seen := map[string]bool{}
	var directories []string
	for _, file := range files {
		directory := relativeToolTarget(root, filepath.Dir(file))
		if directory == "" {
			directory = "."
		}
		if !seen[directory] {
			seen[directory] = true
			directories = append(directories, directory)
		}
	}
	return directories
}
func (t *ExternalTools) RunGosec(ctx context.Context, projectRoot, targetPath string, timeout int) ToolScanResult {
	safePath := smartResolveTargetPath(targetPath, projectRoot)
	cmd := fmt.Sprintf("cd %s && gosec -fmt=json ./...", shellQuoteToolPath(safePath))
	result := t.manager.ExecuteToolCommand(ctx, cmd, projectRoot, nil, timeout, "none")
	return parseGosecResult(result)
}

func parseGosecResult(result ExecutionResult) ToolScanResult {
	scanResult := ToolScanResult{Tool: "gosec", Success: result.Success, RawOutput: result.Stdout}
	jsonStart := strings.Index(result.Stdout, "{")
	if jsonStart < 0 {
		if !result.Success {
			scanResult.Error = firstNonEmptyString(result.Stderr, result.Error, result.Stdout)
		}
		return scanResult
	}
	var report struct {
		Issues []struct {
			Severity   string `json:"severity"`
			Confidence string `json:"confidence"`
			RuleID     string `json:"rule_id"`
			Details    string `json:"details"`
			File       string `json:"file"`
			Code       string `json:"code"`
			Line       string `json:"line"`
			CWE        struct {
				ID string `json:"id"`
			} `json:"cwe"`
		} `json:"Issues"`
	}
	if err := json.Unmarshal([]byte(result.Stdout[jsonStart:]), &report); err != nil {
		scanResult.Error = fmt.Sprintf("解析 gosec 结果失败：%v", err)
		return scanResult
	}
	scanResult.Success = true
	for _, issue := range report.Issues {
		line, _ := strconv.Atoi(strings.Split(issue.Line, "-")[0])
		cwe := strings.TrimSpace(issue.CWE.ID)
		if cwe != "" && !strings.HasPrefix(strings.ToUpper(cwe), "CWE-") {
			cwe = "CWE-" + cwe
		}
		scanResult.Findings = append(scanResult.Findings, ToolFinding{
			Tool: "gosec", RuleID: issue.RuleID, Message: issue.Details,
			Severity: normalizeSeverity(issue.Severity), FilePath: issue.File,
			LineNumber: line, CodeSnippet: issue.Code, CWE: cwe,
		})
	}
	return scanResult
}

func (t *ExternalTools) RunPipAudit(ctx context.Context, projectRoot, manifestPath string, timeout int) ToolScanResult {
	safePath := smartResolveTargetPath(manifestPath, projectRoot)
	cmd := fmt.Sprintf("pip-audit -r %s -f json --progress-spinner off", shellQuoteToolPath(safePath))
	result := t.manager.ExecuteToolCommand(ctx, cmd, projectRoot, nil, timeout, "bridge")
	return parsePipAuditResult(result, filepath.ToSlash(manifestPath))
}

type pipAuditDependency struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Vulns   []struct {
		ID          string   `json:"id"`
		Aliases     []string `json:"aliases"`
		Description string   `json:"description"`
		FixVersions []string `json:"fix_versions"`
	} `json:"vulns"`
}

func parsePipAuditResult(result ExecutionResult, manifestPath string) ToolScanResult {
	scanResult := ToolScanResult{Tool: "pip-audit", Success: result.Success, RawOutput: result.Stdout}
	jsonStart := strings.Index(result.Stdout, "[")
	objectStart := strings.Index(result.Stdout, "{")
	var dependencies []pipAuditDependency
	var err error
	if jsonStart >= 0 && (objectStart < 0 || jsonStart < objectStart) {
		err = json.Unmarshal([]byte(result.Stdout[jsonStart:]), &dependencies)
	} else if objectStart >= 0 {
		var report struct {
			Dependencies []pipAuditDependency `json:"dependencies"`
		}
		err = json.Unmarshal([]byte(result.Stdout[objectStart:]), &report)
		dependencies = report.Dependencies
	} else {
		if !result.Success {
			scanResult.Error = firstNonEmptyString(result.Stderr, result.Error, result.Stdout)
		}
		return scanResult
	}
	if err != nil {
		scanResult.Error = fmt.Sprintf("解析 pip-audit 结果失败：%v", err)
		return scanResult
	}
	scanResult.Success = true
	for _, dependency := range dependencies {
		for _, vuln := range dependency.Vulns {
			identity := vuln.ID
			if len(vuln.Aliases) > 0 {
				identity += " (" + strings.Join(vuln.Aliases, ", ") + ")"
			}
			message := fmt.Sprintf("Python dependency %s@%s is affected by %s: %s", dependency.Name, dependency.Version, identity, vuln.Description)
			if len(vuln.FixVersions) > 0 {
				message += "; fixed in " + strings.Join(vuln.FixVersions, ", ")
			}
			scanResult.Findings = append(scanResult.Findings, ToolFinding{
				Tool: "pip-audit", RuleID: vuln.ID, Message: message,
				Severity: "high", FilePath: manifestPath, LineNumber: 1,
				PackageName: dependency.Name, InstalledVersion: dependency.Version,
				FixedVersion: strings.Join(vuln.FixVersions, ", "), AdvisoryTitle: vuln.Description,
			})
		}
	}
	return scanResult
}
