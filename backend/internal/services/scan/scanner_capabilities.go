package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
	"github.com/aicr/platform/internal/services/sandbox"
	"gorm.io/gorm"
)

const (
	maxRAGFileBytes int64 = 512 << 10
)

func runSandboxToolsScanSelected(db *gorm.DB, task *models.ScanTask, codePath, language string, files []string, sourceScopes ...string) []models.Finding {
	srcScope := resolveCheckpointSourceScope(task, sourceScopes...)
	scopedTask := taskWithCheckpointSourceScope(task, srcScope)
	selection := parseScanSelection(scopedTask.Config)
	if scopedTask.ScanType != "incremental" && len(selection.TargetFiles) == 0 && len(selection.ExcludePatterns) == 0 {
		return runSandboxToolsScan(db, scopedTask, codePath, language)
	}
	return runSandboxToolsScanForFiles(db, scopedTask, codePath, language, files, srcScope)
}
func runSandboxToolsScanForFiles(db *gorm.DB, task *models.ScanTask, codePath, language string, files []string, sourceScopes ...string) []models.Finding {
	srcScope := resolveCheckpointSourceScope(task, sourceScopes...)
	task = taskWithCheckpointSourceScope(task, srcScope)
	manager := sandbox.DefaultManager()
	if !manager.IsAvailable() {
		diagnosis := manager.Diagnosis()
		log.Printf("[Scan %s] incremental sandbox scan skipped: %s", task.ID, diagnosis)
		recordScanWarning(db, task, "已跳过增量沙箱安全工具："+diagnosis)
		return nil
	}

	targets := sandboxTargetsForChangedFiles(codePath, files, 0)
	if len(targets) == 0 {
		return nil
	}

	tools := sandbox.NewExternalTools(manager)
	ctx, stop := scanExecutionContext(db, task.ID)
	defer stop()
	scope := sandboxToolCheckpointScope(task, language, srcScope)
	restored := restoreSandboxToolResults(db, task.ID, scope)
	var jobs []sandbox.ToolJob
	queue := func(tool, target string, execute func() sandbox.ToolScanResult) {
		if _, done := restored[sandboxToolJobKey(tool, target)]; done {
			return
		}
		jobs = append(jobs, sandbox.ToolJob{Tool: tool, Target: target, Execute: execute})
	}
	ecosystemTargets := map[string]bool{}

	for _, target := range targets {
		queue("semgrep", target, func() sandbox.ToolScanResult { return tools.RunSemgrep(ctx, codePath, target, "", 0) })
		queue("gitleaks", target, func() sandbox.ToolScanResult { return tools.RunGitleaks(ctx, codePath, target, 0) })
		queue("trufflehog", target, func() sandbox.ToolScanResult { return tools.RunTruffleHog(ctx, codePath, target, 0) })

		if strings.EqualFold(filepath.Ext(target), ".py") {
			queue("bandit", target, func() sandbox.ToolScanResult { return tools.RunBandit(ctx, codePath, target, 0) })
		}
		if isDependencyManifest(target) {
			queue("osv-scanner", target, func() sandbox.ToolScanResult { return tools.RunOSVScanner(ctx, codePath, target, 0) })
			directory := filepath.ToSlash(filepath.Dir(target))
			if directory == "" {
				directory = "."
			}
			base := strings.ToLower(filepath.Base(target))
			key := base + "|" + directory
			if !ecosystemTargets[key] {
				ecosystemTargets[key] = true
				switch {
				case base == "package.json" || base == "package-lock.json" || base == "npm-shrinkwrap.json":
					queue("npm-audit", directory, func() sandbox.ToolScanResult { return tools.RunNpmAuditAt(ctx, codePath, directory, 0) })
				case strings.HasPrefix(base, "requirements") && strings.HasSuffix(base, ".txt"):
					queue("pip-audit", target, func() sandbox.ToolScanResult { return tools.RunPipAudit(ctx, codePath, target, 0) })
				case base == "go.mod":
					queue("gosec", directory, func() sandbox.ToolScanResult { return tools.RunGosec(ctx, codePath, directory, 0) })
				}
			}
		}
	}
	// Respect explicit target/exclude selection for cross-language SCA and IaC checks.
	selection := parseScanSelection(task.Config)
	if len(selection.TargetFiles) == 0 && len(selection.ExcludePatterns) == 0 {
		queue("trivy", sandboxToolRootTarget, func() sandbox.ToolScanResult { return tools.RunTrivyFS(ctx, codePath, ".", 0) })
	} else {
		seenTrivyTargets := map[string]bool{}
		for _, target := range targets {
			ext := strings.ToLower(filepath.Ext(target))
			base := strings.ToLower(filepath.Base(target))
			if !isDependencyManifest(target) && ext != ".tf" && ext != ".tfvars" && ext != ".yaml" && ext != ".yml" && !strings.HasPrefix(base, "dockerfile") {
				continue
			}
			if !seenTrivyTargets[target] {
				seenTrivyTargets[target] = true
				queue("trivy", target, func() sandbox.ToolScanResult { return tools.RunTrivyFS(ctx, codePath, target, 0) })
			}
		}
	}
	observer := func(event sandbox.ToolRunEvent) {
		recordSandboxToolRunEvent(db, task, codePath, scope, event)
	}
	allResults := sandbox.RunToolJobs(ctx, jobs, 2, observer)
	allResults = appendRestoredSandboxToolResults(db, task, restored, allResults)
	return saveSandboxToolFindings(db, task, codePath, allResults)
}

func runObservedSandboxTool(db *gorm.DB, task *models.ScanTask, codePath, scope, tool, target string, execute func() sandbox.ToolScanResult) sandbox.ToolScanResult {
	recordSandboxToolRunEvent(db, task, codePath, scope, sandbox.ToolRunEvent{Tool: tool, Target: target, Status: "started", Result: sandbox.ToolScanResult{Tool: tool}})
	started := time.Now()
	result := execute()
	result.RawOutput = trimCommandOutput(result.RawOutput)
	status := "completed"
	if strings.TrimSpace(result.Error) != "" {
		status = "failed"
	}
	recordSandboxToolRunEvent(db, task, codePath, scope, sandbox.ToolRunEvent{Tool: tool, Target: target, Status: status, Result: result, Duration: time.Since(started)})
	return result
}

func saveSandboxToolFindings(db *gorm.DB, task *models.ScanTask, codePath string, results []sandbox.ToolScanResult) []models.Finding {
	var findings []models.Finding
	for _, result := range results {
		if isScanCancelled(db, task.ID) {
			break
		}
		log.Printf("[Scan %s] tool %s: success=%v findings=%d error=%s",
			task.ID, result.Tool, result.Success, len(result.Findings), result.Error)
		if strings.TrimSpace(result.Error) != "" {
			recordScanWarning(db, task, fmt.Sprintf("增量沙箱工具 %s 未成功完成：%s", result.Tool, firstNonEmpty(result.Error, "进程返回非零退出码")))
		}

		for _, tf := range result.Findings {
			if (strings.EqualFold(result.Tool, "gitleaks") || strings.EqualFold(result.Tool, "trufflehog")) &&
				!tf.SecretProof && !secretToolFindingHasLocalProof(codePath, tf) {
				continue
			}
			findings = append(findings, modelFindingFromExternalTool(task, codePath, result, tf))
		}
	}
	return findings
}

func sandboxTargetsForChangedFiles(rootPath string, files []string, limit int) []string {
	if limit <= 0 {
		limit = len(files)
	}
	seen := map[string]bool{}
	targets := make([]string, 0, minInt(limit, len(files)))
	for _, file := range files {
		if len(targets) >= limit {
			break
		}
		rel := normalizeRelativePath(relativeDisplayPath(rootPath, file))
		if rel == "" || seen[rel] {
			continue
		}
		seen[rel] = true
		targets = append(targets, rel)
	}
	return targets
}

func isJavaScriptProject(language string) bool {
	switch strings.ToLower(strings.TrimSpace(language)) {
	case "javascript", "js", "typescript", "ts", "multi":
		return true
	default:
		return false
	}
}

func isDependencyManifest(pathValue string) bool {
	name := strings.ToLower(filepath.Base(pathValue))
	switch name {
	case "package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml",
		"requirements.txt", "poetry.lock", "pipfile.lock", "go.mod", "go.sum",
		"pom.xml", "build.gradle", "composer.lock", "gemfile.lock", "cargo.lock":
		return true
	default:
		return false
	}
}

func validateFindingsWithSandbox(db *gorm.DB, task *models.ScanTask, codePath string, findings []models.Finding) []models.Finding {
	if len(findings) == 0 {
		return findings
	}
	manager := sandbox.DefaultManager()
	sandboxAvailable := manager.IsAvailable()
	executor := sandbox.NewCodeExecutor(manager)
	ctx, stop := scanExecutionContext(db, task.ID)
	defer stop()
	findings = runSelectedLogicScenarios(ctx, db, task, codePath, findings, executor)
	validated := 0
	for i := range findings {
		if ctx.Err() != nil {
			break
		}
		_, ok := sandboxValidationRelPath(codePath, findings[i].FilePath)
		if !ok {
			continue
		}
		line := findings[i].LineNumber
		if line < 1 {
			line = 1
		}
		scenarioSection, _ := findingEvidenceSection(findings[i].EvidenceJSON, "dynamic_validation").(map[string]interface{})
		scenarioValidated := scenarioSection["type"] == "isolated_logic_scenario"
		if pocCode, pocLanguage, ok := extractExecutablePOC(findings[i].POC, findings[i].FilePath); sandboxAvailable && ok && !scenarioValidated {
			result, attempts := runPOCWithRetry(ctx, executor, pocCode, pocLanguage, codePath, pocRepairerForFinding(db, task, findings[i]))
			recordAgentCheckpoint(db, task.ID, "verification", "Verification Agent", "poc_validation", attempts, map[string]interface{}{"finding_id": findings[i].ID, "file_path": findings[i].FilePath, "language": pocLanguage, "poc_attempts": attempts, "success": result.Success, "vulnerable": result.Vulnerable, "exit_code": result.ExitCode, "error": result.Error, "stdout": trimCommandOutput(result.Stdout), "stderr": trimCommandOutput(result.Stderr)})
			// An unavailable, failed, or inconclusive dynamic check is not
			// counter-evidence. Preserve an Analyzer/Confirmer verdict instead of
			// turning it into needs_review based on transient sandbox behaviour.
			// Printed proof from generated code is an observation, not a verdict.
			findings[i] = applySandboxPOCVerdict(findings[i], result)
			dynamicEvidence := map[string]interface{}{
				"language": pocLanguage, "attempts": attempts, "success": result.Success,
				"exit_code": result.ExitCode, "vulnerable": false,
				"evidence": result.Evidence, "error": result.Error,
				"stdout": trimCommandOutput(result.Stdout), "stderr": trimCommandOutput(result.Stderr),
			}
			findings[i].EvidenceJSON = mergeFindingEvidenceSection(findings[i].EvidenceJSON, "dynamic_validation", dynamicEvidence)
			findings[i].Description = appendTextBlock(findings[i].Description, findings[i].VerificationReason)
			if strings.TrimSpace(findings[i].ID) != "" {
				_ = db.Model(&models.Finding{}).Where("id = ?", findings[i].ID).Updates(map[string]interface{}{
					"confidence_tier": computeFindingConfidenceTier(findings[i]),
					"status":          findings[i].Status, "verification_status": findings[i].VerificationStatus,
					"verification_reason": findings[i].VerificationReason, "description": findings[i].Description,
					"evidence_json": findings[i].EvidenceJSON,
				}).Error
			}
		}

		// This check only reads an already checked-in source file and matches
		// deterministic nearby tokens. Spawning a Docker/Python sandbox once per
		// finding made this step take 16 minutes on average (and over 40 minutes in
		// the 10-run export) without adding any isolation value. Keep real
		// executable POCs in the sandbox, but perform this read-only check in Go.
		validation, ok := validateSourceFindingContext(codePath, findings[i])
		if !ok {
			continue
		}
		if !validation.LinePresent {
			continue
		}

		newConfidence := findings[i].Confidence
		if validation.Applicable {
			if validation.ContextSupported {
				if newConfidence < 0.7 {
					newConfidence = 0.7
				} else if newConfidence < 0.95 {
					newConfidence += 0.04
				}
			} else {
				if newConfidence <= 0 {
					newConfidence = 0.5
				}
				if newConfidence > 0.65 {
					newConfidence = 0.65
				}
			}
		}
		if newConfidence > 1 {
			newConfidence = 1
		}

		updates := map[string]interface{}{"confidence": newConfidence}
		if !strings.Contains(findings[i].Description, "源码位置校验") {
			updates["description"] = appendTextBlock(findings[i].Description, sandboxValidationNote(validation))
		}
		if strings.TrimSpace(findings[i].ID) != "" {
			if err := db.Model(&models.Finding{}).Where("id = ?", findings[i].ID).Updates(updates).Error; err != nil {
				log.Printf("[Scan %s] deterministic source location check update failed: %v", task.ID, err)
				continue
			}
		}
		findings[i].Confidence = newConfidence
		if description, ok := updates["description"].(string); ok {
			findings[i].Description = description
		}
		validated++
	}
	if validated > 0 {
		log.Printf("[Scan %s] deterministic source location check confirmed %d finding locations", task.ID, validated)
	}
	return findings
}

func applySandboxPOCVerdict(finding models.Finding, result sandbox.CodeExecutionResult) models.Finding {
	// LLM-generated programs can print arbitrary AICR_PROOF JSON. Only the
	// fixed source-pinned scenario harness may supply promotable observations.

	current := normalizeAgentVerificationStatus(finding.VerificationStatus)
	if current == "" || current == "unverified" {
		finding.VerificationStatus = "needs_review"
		finding.Status = "open"
	}
	finding.VerificationReason = appendTextBlock(finding.VerificationReason, "生成式 PoC 的输出不属于可信业务对照测试证明，不能据此改变原有复核结论。")
	return finding
}

type sandboxValidationPayload struct {
	LinePresent      bool     `json:"line_present"`
	Applicable       bool     `json:"applicable"`
	ContextSupported bool     `json:"context_supported"`
	Features         []string `json:"features"`
	Reason           string   `json:"reason"`
}

var (
	sandboxHardcodedSecretPattern   = regexp.MustCompile(`(?i)\b[a-z0-9_]*(?:api_?key|secret|token|password|passwd|credential|private_?key)[a-z0-9_]*\b\s*[:=]\s*["'][^"'\r\n]{8,}["']`)
	sandboxCredentialCallPattern    = regexp.MustCompile(`(?i)(?:\.password|passwordencoder\s*\.\s*encode)\s*\(\s*["'][^"'\r\n]{4,}["']\s*\)`)
	sandboxConfigCredentialPattern  = regexp.MustCompile(`(?im)^\s*(?:password|passwd|secret|token|api[_-]?key)\s*:\s*[^\s#]{2,}\s*$`)
	sandboxPlaceholderSecretPattern = regexp.MustCompile(`(?i)(?:api_?key|secret|token|password|passwd|credential|private_?key)[a-z0-9_]*\b\s*[:=]\s*["'](?:example|sample|dummy|fake|test|todo|x{3,}|placeholder|changeme)[^"'\r\n]*["']`)
)

func validateSourceFindingContext(rootPath string, finding models.Finding) (sandboxValidationPayload, bool) {
	resolved, ok := resolveFindingPath(rootPath, finding.FilePath)
	if !ok {
		return sandboxValidationPayload{}, false
	}
	content, err := os.ReadFile(resolved)
	if err != nil {
		return sandboxValidationPayload{}, false
	}
	lines := strings.Split(strings.ReplaceAll(string(content), "\r\n", "\n"), "\n")
	line := finding.LineNumber
	if line < 1 {
		line = 1
	}
	payload := sandboxValidationPayload{LinePresent: line <= len(lines) && strings.TrimSpace(lines[line-1]) != ""}
	// Tool/model line numbers can be stale or refer to a generated source map.
	// Keep LinePresent=false for such findings, but clamp the read-only context
	// window before slicing. Previously a 145-line finding against a 22-line
	// file attempted lines[137:22] and crashed the entire scan task.
	windowLine := min(line, len(lines))
	start := max(0, windowLine-32)
	end := min(len(lines), windowLine+32)
	text := strings.ToLower(strings.Join([]string{
		strings.Join(lines[start:end], "\n"),
		finding.FunctionCode,
		finding.CodeSnippet,
		finding.DataFlow,
		finding.Source,
		finding.Sink,
	}, "\n"))
	focusedText := strings.ToLower(strings.Join([]string{
		finding.FunctionCode,
		finding.CodeSnippet,
		finding.DataFlow,
		finding.Source,
		finding.Sink,
	}, "\n"))
	if strings.TrimSpace(focusedText) == "" {
		focusedText = text
	}
	issueKey, _ := findingTaxonomy(finding)
	hasAny := func(values ...string) bool {
		for _, value := range values {
			if strings.Contains(text, value) {
				return true
			}
		}
		return false
	}
	hasFocused := func(values ...string) bool {
		for _, value := range values {
			if strings.Contains(focusedText, value) {
				return true
			}
		}
		return false
	}
	addFeature := func(condition bool, label string) {
		if condition {
			payload.Features = append(payload.Features, label)
		}
	}

	switch {
	case strings.Contains(issueKey, "sql_injection") || strings.Contains(issueKey, "cwe-89"):
		payload.Applicable = true
		// Keep defenses function-scoped. A nearby prepared/escaped query in a
		// sibling method must not neutralize the vulnerable function currently
		// being validated. Prefer the already reconstructed chain when it proves
		// the exact source, propagation and SQL sink.
		taintState := findingTaintEvidenceStateFor(finding, issueKey)
		connectedFlow := taintState.HasSource && taintState.HasSink && taintState.Connected
		sink := connectedFlow || hasFocused("executequery", "execute(", "query(", "queryforlist", "statement", "select ", "insert ", "update ", "delete ", " where ", " from ")
		input := connectedFlow || hasFocused("request", "param", "body", "form", "payload", "filter", "getparameter", "@requestparam")
		safe := taintState.Defended || hasFocused("preparedstatement", "preparestatement", "parameterized", "mybatis", "#{", "encodeforsql")
		addFeature(sink, "SQL 执行点或拼接语句")
		addFeature(input, "外部可控输入")
		addFeature(safe, "参数化或安全 API")
		payload.ContextSupported = sink && input && !safe
		payload.Reason = "SQL 注入证据不完整，或代码使用了安全 API"
		if payload.ContextSupported {
			payload.Reason = "外部可控输入到达 SQL 执行点"
		}
	case strings.Contains(issueKey, "secret_exposure"):
		payload.Applicable = true
		secret := hasAny("api_key", "apikey", "secret", "token", "password", "credential", "private_key")
		placeholder := sandboxPlaceholderSecretPattern.MatchString(text)
		interpolated := hasAny("${", "{{", "process.env", "getenv(", "os.getenv(")
		hardcoded := (sandboxHardcodedSecretPattern.MatchString(text) || sandboxCredentialCallPattern.MatchString(text) || sandboxConfigCredentialPattern.MatchString(text)) && !interpolated
		if hasLiteralPasswordHashInput(strings.Join([]string{finding.CodeSnippet, finding.FunctionCode}, "\n")) {
			hardcoded = true
			placeholder = false
		}
		privateKey := strings.Contains(text, "begin private key")
		exposure := secret && hasAny("console.log(", "logger.debug(", "logger.info(", "logger.warn(", "logger.error(", "print(", "printf(", "document.write(", "innerhtml", "res.json(", "res.send(", "response.write(")
		runtimeLookup := hasAny("getstoragesync(", "getitem(", "getenv(", "process.env", "os.getenv(", "secretmanager", "vault")
		addFeature(secret, "敏感信息关键词")
		addFeature(hardcoded || privateKey, "硬编码敏感值")
		addFeature(exposure, "敏感信息泄露点")
		addFeature(runtimeLookup, "运行时敏感键名读取")
		addFeature(placeholder, "疑似示例或占位值")
		payload.ContextSupported = (hardcoded || privateKey || exposure) && !placeholder
		payload.Reason = "敏感信息证据不足，或命中内容仅为示例/占位值"
		if payload.ContextSupported {
			payload.Reason = "发现硬编码敏感值或明确的敏感信息泄露点"
		} else if runtimeLookup {
			payload.Reason = "仅发现运行时敏感键名读取，未发现硬编码敏感值或泄露点"
		}
	case strings.Contains(issueKey, "open_redirect"):
		payload.Applicable = true
		sink := hasAny("redirect", "location", "sendredirect", "header(")
		input := hasAny("request", "param", "query", "url", "next", "return")
		allowlist := hasAny("allowlist", "whitelist", "sameorigin", "isallowed", "validated")
		addFeature(sink, "重定向执行点")
		addFeature(input, "外部可控 URL")
		addFeature(allowlist, "白名单或目标校验")
		payload.ContextSupported = sink && input && !allowlist
		payload.Reason = "开放重定向证据不完整，或代码已校验目标地址"
		if payload.ContextSupported {
			payload.Reason = "外部可控目标到达重定向执行点"
		}
	case strings.Contains(issueKey, "xss"):
		payload.Applicable = true
		sink := hasAny("innerhtml", "dangerouslysetinnerhtml", "document.write", "render", "html(", "out.println", "printwriter", "response.getwriter", "th:utext")
		input := hasAny("request", "param", "query", "body", "props", "payload", "getparameter", "@requestparam", "@modelattribute")
		escape := hasAny("sanitize", "htmlspecialchars", "encodeforhtml", "forhtml(", "escapehtml", "htmlencode", "esapi.encoder", "<c:out", "th:text")
		addFeature(sink, "HTML 写入点")
		addFeature(input, "外部可控输入")
		addFeature(escape, "转义或净化处理")
		payload.ContextSupported = sink && input && !escape
		payload.Reason = "XSS 证据不完整，或代码已进行转义/净化"
		if payload.ContextSupported {
			payload.Reason = "外部可控输入到达 HTML 写入点"
		}
	case strings.Contains(issueKey, "path_traversal"):
		payload.Applicable = true
		sink := hasAny("open(", "readfile", "writefile", "filepath", "path.join", "file(")
		input := hasAny("request", "param", "query", "filename", "path", "body")
		clean := hasAny("clean(", "normalize", "rel(", "safe", "basename", "filepath.clean")
		addFeature(sink, "文件路径操作点")
		addFeature(input, "外部可控路径")
		addFeature(clean, "路径规范化或边界校验")
		payload.ContextSupported = sink && input && !clean
		payload.Reason = "路径遍历证据不完整，或代码已进行路径规范化"
		if payload.ContextSupported {
			payload.Reason = "外部可控路径到达文件操作点"
		}
	case strings.Contains(issueKey, "command_injection"):
		payload.Applicable = true
		sink := hasAny("exec(", "system(", "spawn", "runtime.exec", "command(")
		input := hasAny("request", "param", "query", "body", "args", "payload")
		addFeature(sink, "命令执行点")
		addFeature(input, "外部可控输入")
		payload.ContextSupported = sink && input
		payload.Reason = "命令注入证据不完整"
		if payload.ContextSupported {
			payload.Reason = "外部可控输入到达命令执行点"
		}
	case strings.Contains(issueKey, "ssrf"):
		payload.Applicable = true
		sink := hasAny("http.get", "http.post", "requests.", "fetch(", "resttemplate", "urlopen", "client.get")
		input := hasAny("request", "param", "query", "url", "uri", "body")
		addFeature(sink, "外部请求发送点")
		addFeature(input, "外部可控 URL")
		payload.ContextSupported = sink && input
		payload.Reason = "SSRF 证据不完整"
		if payload.ContextSupported {
			payload.Reason = "外部可控 URL 到达请求发送点"
		}
	default:
		payload.Reason = "该漏洞类型不适用局部关键字启发式判定，保留已有工具和 Agent 证据结论"
	}
	return payload, true
}

func sandboxValidationResult(stdout string) sandboxValidationPayload {
	idx := strings.LastIndex(stdout, "{")
	if idx < 0 {
		return sandboxValidationPayload{}
	}
	var payload sandboxValidationPayload
	if err := json.Unmarshal([]byte(strings.TrimSpace(stdout[idx:])), &payload); err != nil {
		return sandboxValidationPayload{}
	}
	return payload
}

func sandboxValidationLinePresent(stdout string) bool {
	return sandboxValidationResult(stdout).LinePresent
}

func sandboxValidationNote(payload sandboxValidationPayload) string {
	if !payload.Applicable {
		reason := strings.TrimSpace(payload.Reason)
		if reason == "" {
			reason = "该漏洞类型不适用局部关键字启发式判定"
		}
		return fmt.Sprintf("源码位置校验：已确认项目中的文件和目标行存在；上下文校验：不改变原有证据结论；原因：%s。该步骤是只读静态验证，不是动态利用验证。", reason)
	}
	features := "无明显漏洞上下文特征"
	if len(payload.Features) > 0 {
		features = strings.Join(payload.Features, "、")
	}
	result := "上下文特征不足，建议人工复核"
	if payload.ContextSupported {
		result = "上下文特征支持该发现"
	}
	reason := strings.TrimSpace(payload.Reason)
	if reason == "" {
		reason = "仅完成命中位置校验"
	}
	return fmt.Sprintf("源码位置校验：已确认项目中的文件和目标行存在；上下文校验：%s；特征：%s；原因：%s。该步骤是只读静态验证，不是动态利用验证。", result, features, reason)
}

func sandboxValidationRelPath(rootPath, filePath string) (string, bool) {
	cleaned := strings.TrimSpace(filePath)
	if cleaned == "" {
		return "", false
	}
	if rel, ok := changedPathRelativeToRoot(rootPath, cleaned); ok {
		return rel, true
	}
	return "", false
}

func buildAgentEvidenceContext(rootPath string, files []string, seedFindings []models.Finding, runtime ai.RuntimeConfig) string {
	query := ragSecurityQuery(seedFindings)
	builtinContext := ai.BuiltinSecurityContext(query, 6)
	if len(files) == 0 {
		return builtinContext
	}
	ragBudget := ai.PromptBudgetForRuntime(runtime).MaxInput / 5
	sourceContext := deterministicAgentSourceContext(rootPath, files, seedFindings, ragBudget-ai.EstimateTextTokens(builtinContext)-32)
	return ai.TruncateTextToTokens(strings.TrimSpace(strings.Join([]string{builtinContext, sourceContext}, "\n\n")), ragBudget)
}

type agentSourceContextLocation struct {
	filePath string
	line     int
}

func deterministicAgentSourceContext(rootPath string, files []string, seedFindings []models.Finding, tokenBudget int) string {
	if tokenBudget < 128 || len(files) == 0 {
		return ""
	}
	type sourceFile struct {
		absolute string
		relative string
	}
	sourceFiles := make([]sourceFile, 0, len(files))
	byPath := make(map[string]sourceFile, len(files))
	for _, absolute := range files {
		relative := relativeDisplayPath(rootPath, absolute)
		source := sourceFile{absolute: absolute, relative: relative}
		sourceFiles = append(sourceFiles, source)
		byPath[normalizedAIAgentPath(relative)] = source
	}

	locations := make([]agentSourceContextLocation, 0, 6)
	seen := make(map[string]bool)
	appendLocation := func(source sourceFile, line int) {
		key := normalizedAIAgentPath(source.relative) + fmt.Sprintf(":%d", line)
		if source.absolute == "" || seen[key] || len(locations) >= 6 {
			return
		}
		seen[key] = true
		locations = append(locations, agentSourceContextLocation{filePath: source.absolute, line: line})
	}
	for _, finding := range seedFindings {
		key := normalizedAIAgentPath(finding.FilePath)
		source, ok := byPath[key]
		if !ok {
			for _, candidate := range sourceFiles {
				candidateKey := normalizedAIAgentPath(candidate.relative)
				if strings.HasSuffix(candidateKey, "/"+key) || strings.HasSuffix(key, "/"+candidateKey) {
					source, ok = candidate, true
					break
				}
			}
		}
		if ok {
			appendLocation(source, finding.LineNumber)
		}
		if len(locations) >= 6 {
			break
		}
	}
	for _, source := range sourceFiles {
		if len(locations) >= 6 {
			break
		}
		appendLocation(source, 0)
	}

	var builder strings.Builder
	builder.WriteString("Deterministic source context selected from the current source snapshot. Use it only as supporting evidence.\n")
	for _, location := range locations {
		info, err := os.Lstat(location.filePath)
		if err != nil || info.Mode()&os.ModeSymlink != 0 || info.Size() > maxRAGFileBytes {
			continue
		}
		content, err := os.ReadFile(location.filePath)
		if err != nil || len(content) == 0 {
			continue
		}
		lines := strings.Split(strings.ReplaceAll(string(content), "\r\n", "\n"), "\n")
		start, end := 1, min(len(lines), 80)
		if location.line > 0 {
			start = max(1, location.line-20)
			end = min(len(lines), location.line+30)
		}
		if start > end || start < 1 {
			continue
		}
		relative := relativeDisplayPath(rootPath, location.filePath)
		fmt.Fprintf(&builder, "\n[Source context] %s lines %d-%d\n", relative, start, end)
		for line := start; line <= end; line++ {
			fmt.Fprintf(&builder, "Line %d | %s\n", line, lines[line-1])
		}
		if ai.EstimateTextTokens(builder.String()) >= tokenBudget {
			break
		}
	}
	return ai.TruncateTextToTokens(strings.TrimSpace(builder.String()), tokenBudget)
}

func ragSecurityQuery(seedFindings []models.Finding) string {
	if len(seedFindings) == 0 {
		return "security sensitive input validation authentication authorization injection path traversal secrets SSRF deserialization"
	}
	var parts []string
	for _, finding := range seedFindings {
		if len(parts) >= 12 {
			break
		}
		parts = append(parts, finding.Title, finding.Category, finding.Description, finding.FilePath)
	}
	return strings.Join(parts, "\n")
}

func pocRepairerForFinding(db *gorm.DB, task *models.ScanTask, finding models.Finding) pocRepairFunc {
	if db == nil || task == nil {
		return nil
	}
	runtimeConfig := ai.EffectiveRuntimeConfig(db, task.UserID)
	if !ai.RuntimeConfigAvailable(runtimeConfig) {
		return nil
	}
	return func(ctx context.Context, code, language string, result sandbox.CodeExecutionResult) (string, string, error) {
		prompt := fmt.Sprintf(`You are a vulnerability verification agent repairing an isolated, non-destructive PoC.
The previous PoC failed to execute. Return exactly one fenced executable code block and no prose.
Keep the same language unless the original language is clearly wrong. Do not use the network, modify the project, access host paths, or install packages.
The project is mounted read-only at /workspace. A confirmed proof must print one line in this exact form:
AICR_PROOF={"vulnerable":true,"exploit_observation":"...","control_observation":"...","evidence":["..."]}
Only print that proof when exploit and safe-control behavior are both actually observed and differ.

Finding: %s
File: %s:%d
Category/CWE: %s / %s
Previous language: %s
Previous code:
%s

Exit code: %d
Error: %s
Stdout: %s
Stderr: %s`,
			finding.Title, finding.FilePath, finding.LineNumber, finding.Category, finding.CWE,
			language, code, result.ExitCode, result.Error, trimCommandOutput(result.Stdout), trimCommandOutput(result.Stderr))
		adapter := ai.NewAdapterWithRuntimeConfig(runtimeConfig)
		response, callErr := ai.ChatWithOverflowRetry(ctx, adapter, []ai.Message{
			{Role: "system", Content: "You repair safe vulnerability verification scripts. Return one fenced code block only."},
			{Role: "user", Content: prompt},
		})
		if callErr != nil {
			return "", "", callErr
		}
		repairedCode, repairedLanguage, ok := extractExecutablePOC(response, finding.FilePath)
		if !ok {
			return "", "", fmt.Errorf("verification agent returned no executable fenced code")
		}
		return repairedCode, repairedLanguage, nil
	}
}
func extractExecutablePOC(poc, filePath string) (string, string, bool) {
	value := strings.TrimSpace(poc)
	lower := strings.ToLower(value)
	if strings.HasPrefix(lower, "curl ") || strings.HasPrefix(lower, "#!/bin/sh") || strings.HasPrefix(lower, "#!/bin/bash") ||
		strings.HasPrefix(lower, "python ") || strings.HasPrefix(lower, "python3 ") || strings.HasPrefix(lower, "pytest ") ||
		strings.HasPrefix(lower, "node ") || strings.HasPrefix(lower, "php ") || strings.HasPrefix(lower, "ruby ") ||
		strings.HasPrefix(lower, "go test ") || strings.HasPrefix(lower, "go run ") || strings.HasPrefix(lower, "java ") {
		return value, "bash", true
	}
	if !strings.HasPrefix(value, "```") {
		return "", "", false
	}
	lines := strings.Split(value, "\n")
	if len(lines) < 3 {
		return "", "", false
	}
	language := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(lines[0], "```")))
	if language == "" {
		language = languageFenceForFile(filePath)
	}
	allowed := map[string]bool{"python": true, "py": true, "javascript": true, "js": true, "node": true, "php": true, "ruby": true, "rb": true, "go": true, "java": true, "bash": true, "sh": true, "shell": true}
	if !allowed[language] {
		return "", "", false
	}
	end := len(lines) - 1
	if strings.TrimSpace(lines[end]) != "```" {
		return "", "", false
	}
	code := strings.TrimSpace(strings.Join(lines[1:end], "\n"))
	return code, language, code != ""
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
