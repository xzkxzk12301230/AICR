package scan

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/aicr/platform/internal/models"
)

func normalizeAgentVerificationStatus(status string) string {
	normalized := strings.ToLower(strings.TrimSpace(status))
	normalized = strings.ReplaceAll(normalized, "-", "_")
	normalized = strings.ReplaceAll(normalized, " ", "_")
	switch normalized {
	case "confirmed", "true_positive", "vulnerable", "likely_vulnerable":
		return "confirmed"
	case "rejected", "false_positive", "safe", "not_vulnerable":
		return "rejected"
	case "needs_review", "needs_manual_review", "review", "uncertain", "unknown", "inconclusive":
		return "needs_review"
	case "not_required", "skipped":
		return "not_required"
	case "unverified":
		return "unverified"
	default:
		return ""
	}
}

func normalizeAgentFindingStatus(status string) string {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "open", "confirmed", "fixed", "false_positive", "ignored":
		return strings.ToLower(strings.TrimSpace(status))
	default:
		return ""
	}
}

func statusFromAgentVerification(status, verificationStatus string) string {
	switch normalizeAgentVerificationStatus(verificationStatus) {
	case "confirmed":
		return "confirmed"
	case "rejected":
		return "false_positive"
	default:
		return normalizeAgentFindingStatus(status)
	}
}

func cleanAgentFilePath(filePath string) string {
	cleaned := strings.TrimSpace(filePath)
	if strings.HasPrefix(strings.ToLower(cleaned), "file:") {
		cleaned = strings.TrimSpace(cleaned[5:])
	}
	cleaned = strings.Trim(cleaned, "`\"'")
	if marker := strings.LastIndex(cleaned, " (part "); marker > 0 && strings.HasSuffix(cleaned, ")") {
		cleaned = cleaned[:marker]
	}
	return filepath.ToSlash(cleaned)
}

func resolveFindingPath(rootPath, filePath string) (string, bool) {
	cleanPath := filepath.Clean(filepath.FromSlash(filePath))
	var candidate string
	if filepath.IsAbs(cleanPath) {
		candidate = cleanPath
	} else {
		candidate = filepath.Join(rootPath, cleanPath)
	}

	absRoot, rootErr := filepath.Abs(rootPath)
	absCandidate, candidateErr := filepath.Abs(candidate)
	if rootErr != nil || candidateErr != nil {
		return "", false
	}
	realRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return "", false
	}
	realCandidate, err := filepath.EvalSymlinks(absCandidate)
	if err != nil {
		return "", false
	}

	rel, err := filepath.Rel(realRoot, realCandidate)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return "", false
	}

	info, err := os.Stat(realCandidate)
	if err != nil || info.IsDir() {
		return "", false
	}
	return realCandidate, true
}

func codeSnippetForFinding(filePath string, line int) (string, int) {
	content, reason := readAuditableSource(filePath)
	if reason != "" || len(content) == 0 {
		return "", line
	}
	return codeSnippet(strings.Split(string(content), "\n"), line, 2)
}

func codeSnippetForFindingLine(filePath string, line int) string {
	snippet, _ := codeSnippetForFinding(filePath, line)
	return snippet
}

func functionCodeForFinding(filePath string, line int) string {
	code, _ := functionCodeForFindingWithStart(filePath, line)
	return code
}

func functionCodeForFindingWithStart(filePath string, line int) (string, int) {
	content, reason := readAuditableSource(filePath)
	if reason != "" || len(content) == 0 {
		return "", line
	}
	lines := strings.Split(string(content), "\n")
	return functionCodeFromSourceLines(filePath, lines, line)
}

func functionCodeFromSourceLines(filePath string, lines []string, line int) (string, int) {
	if len(lines) == 0 {
		return "", line
	}
	if source := extractCompleteFunctionSource(filePath, strings.Join(lines, "\n"), 1, line, true); source.Status == "complete" {
		return source.Code, source.StartLine
	}
	if line < 1 {
		line = 1
	}
	if line > len(lines) {
		line = len(lines)
	}
	if isPythonLikeFile(filePath) {
		if block, start := pythonBlockAroundLineWithStart(lines, line); block != "" {
			return block, start
		}
	}
	if block, start := braceBlockAroundLineWithStart(lines, line); block != "" && strings.Contains(block, "{") {
		return block, start
	}
	start := line - 12
	if start < 1 {
		start = 1
	}
	end := line + 12
	if end > len(lines) {
		end = len(lines)
	}
	return strings.Join(lines[start-1:end], "\n"), start
}

func isPythonLikeFile(filePath string) bool {
	ext := strings.ToLower(filepath.Ext(filePath))
	return ext == ".py" || ext == ".rb"
}

func pythonBlockAroundLine(lines []string, line int) string {
	block, _ := pythonBlockAroundLineWithStart(lines, line)
	return block
}

func pythonBlockAroundLineWithStart(lines []string, line int) (string, int) {
	idx := line - 1
	start := idx
	headerRe := regexp.MustCompile(`^\s*(async\s+def|def|class)\s+`)
	for i := idx; i >= 0 && idx-i <= 120; i-- {
		if headerRe.MatchString(lines[i]) {
			start = i
			break
		}
	}
	baseIndent := leadingSpaces(lines[start])
	end := start
	for i := start + 1; i < len(lines) && i-start <= 260; i++ {
		trimmed := strings.TrimSpace(lines[i])
		if trimmed != "" && leadingSpaces(lines[i]) <= baseIndent && headerRe.MatchString(lines[i]) {
			break
		}
		if trimmed != "" && leadingSpaces(lines[i]) < baseIndent {
			break
		}
		end = i
	}
	return strings.Join(lines[start:end+1], "\n"), start + 1
}

func braceBlockAroundLine(lines []string, line int) string {
	block, _ := braceBlockAroundLineWithStart(lines, line)
	return block
}

// braceBlockAroundLineWithStart returns the enclosing function/method rather
// than the nearest nested try/catch/if block. The returned text is copied from
// the scanned source file and therefore remains source-backed evidence.
func braceBlockAroundLineWithStart(lines []string, line int) (string, int) {
	idx := line - 1
	if idx < 0 || idx >= len(lines) {
		return "", line
	}

	openStack := make([]int, 0, 8)
	for i := 0; i <= idx; i++ {
		for _, r := range lines[i] {
			switch r {
			case '{':
				openStack = append(openStack, i)
			case '}':
				if len(openStack) > 0 {
					openStack = openStack[:len(openStack)-1]
				}
			}
		}
	}

	start := -1
	for i := len(openStack) - 1; i >= 0; i-- {
		if candidate := functionHeaderStart(lines, openStack[i]); candidate >= 0 {
			start = candidate
			break
		}
	}
	if start < 0 {
		if len(openStack) > 0 {
			start = openStack[len(openStack)-1]
		} else {
			start = idx
		}
	}

	depth := 0
	seenOpen := false
	end := start
	for i := start; i < len(lines); i++ {
		for _, r := range lines[i] {
			switch r {
			case '{':
				depth++
				seenOpen = true
			case '}':
				if depth > 0 {
					depth--
				}
			}
		}
		end = i
		if seenOpen && depth == 0 && i >= idx {
			break
		}
	}
	return strings.Join(lines[start:end+1], "\n"), start + 1
}

func functionHeaderStart(lines []string, openLine int) int {
	for start := openLine; start >= 0 && openLine-start <= 20; start-- {
		header := strings.TrimSpace(strings.Join(lines[start:openLine+1], " "))
		if isFunctionHeader(header) {
			return start
		}
	}
	return -1
}

func isFunctionHeader(header string) bool {
	trimmed := strings.TrimSpace(header)
	if trimmed == "" {
		return false
	}
	lower := strings.ToLower(strings.TrimSpace(strings.TrimLeft(trimmed, "} \t")))
	for _, keyword := range []string{"if", "for", "while", "switch", "catch", "try", "else", "finally", "do", "synchronized"} {
		if strings.HasPrefix(lower, keyword+" ") || strings.HasPrefix(lower, keyword+"(") {
			return false
		}
	}
	if strings.Contains(lower, " class ") && !strings.Contains(lower, "(") {
		return false
	}
	if !strings.Contains(trimmed, "(") && !strings.Contains(trimmed, "=>") {
		return false
	}
	return strings.Contains(lower, "func ") || strings.Contains(lower, "function ") ||
		strings.Contains(lower, "def ") || strings.Contains(trimmed, "=>") ||
		strings.Contains(trimmed, ")")
}

func leadingSpaces(line string) int {
	count := 0
	for _, r := range line {
		if r == ' ' {
			count++
			continue
		}
		if r == '\t' {
			count += 4
			continue
		}
		break
	}
	return count
}

func defaultDataFlow(category, title, filePath string, line int) string {
	name := firstNonEmpty(category, title, "security finding")
	return fmt.Sprintf("入口/外部输入需要沿调用链追踪；当前命中点位于 %s:%d，规则或工具将其识别为 %s。请结合完整函数查看输入是否流入危险 sink。", filePath, line, name)
}

func defaultPOC(category, title, filePath string, line int) string {
	name := firstNonEmpty(category, title, "finding")
	return fmt.Sprintf("验证思路：定位 %s:%d 的 %s 代码路径，构造能到达该函数的最小请求或输入；先使用正常输入确认路径可达，再替换为对应漏洞类型的边界 payload，观察是否触发危险函数、异常回显、越权结果或敏感数据访问。", filePath, line, name)
}

func isExternalToolScanner(scannerName string) bool {
	switch strings.ToLower(strings.TrimSpace(scannerName)) {
	case "semgrep", "joern", "bandit", "gitleaks", "trufflehog", "trivy", "osv-scanner", "npm-audit", "pip-audit", "gosec":
		return true
	default:
		return false
	}
}

func externalToolDataFlow(tool, filePath string, line int, code string) string {
	statement := strings.TrimSpace(code)
	if statement == "" {
		statement = "<工具未返回源代码片段>"
	}
	return fmt.Sprintf("工具证据（%s）：%s:%d\n实际代码语句：\n%s\n该外部工具尚未证明从输入源到危险点的完整传播关系，需要结合 LLM 或人工复核调用链。", tool, filePath, line, statement)
}

func agentFindingKey(filePath string, line int, title string) string {
	return strings.ToLower(strings.TrimSpace(filepath.ToSlash(filePath))) + "|" +
		fmt.Sprintf("%d", line) + "|" +
		strings.ToLower(strings.TrimSpace(title))
}

func agentModelFindingKey(finding models.Finding) string {
	identity := firstNonEmpty(finding.CWE, finding.Category, finding.Title)
	if isTrivyFinding(finding) {
		identity = "trivy:" + firstNonEmpty(ToolRuleIDFromEvidence(finding.EvidenceJSON), finding.Title)
	}
	return agentFindingKey(finding.FilePath, finding.LineNumber, identity)
}

func legacyDefaultDataFlowDetailed(category, title, filePath string, line int) string {
	name := firstNonEmpty(category, title, "security finding")
	text := strings.ToLower(category + " " + title)
	switch {
	case strings.Contains(text, "sql"):
		return fmt.Sprintf("Source(污点参数): HTTP 请求参数/请求体输入 (外部用户可控)\n→ Propagation(传播函数): 参数传入字符串拼接构造 SQL 语句 (%s:%d)\n→ Sink(执行函数): database.Query/Exec 执行拼接的 SQL 语句 (%s:%d)\n验证要点: 用户可控数据是否未经参数化绑定直接进入 SQL 查询。", filePath, line, filePath, line)
	case strings.Contains(text, "xss"):
		return fmt.Sprintf("Source(污点参数): HTTP 请求参数/存储的数据 (外部用户可控)\n→ Propagation(传播函数): 数据传入模板渲染或响应输出 (%s:%d)\n→ Sink(执行函数): HTTP 响应输出到浏览器执行 (%s:%d)\n验证要点: 输出编码是否匹配 HTML/JS 上下文。", filePath, line, filePath, line)
	case strings.Contains(text, "command"):
		return fmt.Sprintf("Source(污点参数): HTTP 请求/命令行输入 (外部用户可控)\n→ Propagation(传播函数): 参数传入命令拼接构造 (%s:%d)\n→ Sink(执行函数): exec.Command/system 执行拼接的命令 (%s:%d)\n验证要点: 不可信输入是否能改变可执行文件名、参数、shell 元字符或文件路径。", filePath, line, filePath, line)
	case strings.Contains(text, "path") || strings.Contains(text, "file"):
		return fmt.Sprintf("Source(污点参数): 外部文件名/路径输入 (外部用户可控)\n→ Propagation(传播函数): 路径拼接/open/read/write 操作 (%s:%d)\n→ Sink(执行函数): 文件系统访问 (%s:%d)\n验证要点: 是否做了路径规范化检查和基目录限制。", filePath, line, filePath, line)
	case strings.Contains(text, "redirect"):
		return fmt.Sprintf("Source(污点参数): HTTP 请求参数 (外部用户可控)\n→ Propagation(传播函数): 参数传入重定向目标构造 (%s:%d)\n→ Sink(执行函数): HTTP 重定向执行 (%s:%d)\n验证要点: 是否有白名单检查和同源限制。", filePath, line, filePath, line)
	case strings.Contains(text, "secret") || strings.Contains(text, "token") || strings.Contains(text, "password"):
		return fmt.Sprintf("Source(污点参数): 硬编码或日志记录的敏感值\n→ Propagation(传播函数): 敏感值写入源码/构建产物/运行时日志 (%s:%d)\n→ Sink(执行函数): 敏感信息暴露 (%s:%d)\n验证要点: 值是否为真实敏感数据，若已暴露需轮换。", filePath, line, filePath, line)
	default:
		return fmt.Sprintf("Source(污点参数): 外部输入或敏感状态 (外部用户可控)\n→ Propagation(传播函数): 数据经过代码路径传播 (%s:%d)\n→ Sink(执行函数): %s 危险操作或策略违规 (%s:%d)\n验证要点: 使用完整函数体确认 Source、Propagation 变量和 Sink。", filePath, line, name, filePath, line)
	}
}

var (
	defaultFlowSourcePattern     = regexp.MustCompile(`(?i)(@Request(?:Param|Body|Header|Part)|@PathVariable|HttpServletRequest|getParameter\s*\(|\b(?:req|request)\.(?:query|body|params|headers|cookies)\b|\b(?:request|flask\.request)\.(?:args|form|json|files|headers|cookies)\b|\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b|\b(?:r\.URL\.Query|c\.Query|FormValue|os\.Args|process\.env)\b)`)
	defaultFlowAssignmentPattern = regexp.MustCompile(`(?i)(:=|=|return\b|\b(?:trim|parse|convert|normalize|bind|decode|validate|filter|map)\w*\s*\()`)
	defaultFlowSinkPattern       = regexp.MustCompile(`(?i)(query|exec|execute|write|read|open|redirect|send|delete|update|save|create|parse|load|eval|authorize|antMatchers|requestMatchers|permitAll|hasRole|hasAuthority|csrf|sessionManagement|logout|selectById|getById|findById|deleteById|updateById)`)
)

type defaultFlowEvidence struct {
	code string
	line int
}

// defaultDataFlowDetailed only emits code that can be found in the supplied source.
// The old implementation generated a prose Source/Propagation/Sink triad and reused
// the finding location for every item, which made unrelated steps look identical.
func defaultDataFlowDetailed(category, title, filePath string, line int, sourceCode ...string) string {
	code := ""
	for _, candidate := range sourceCode {
		if strings.TrimSpace(candidate) != "" {
			code = strings.ReplaceAll(candidate, "\r\n", "\n")
			break
		}
	}
	if strings.TrimSpace(code) == "" {
		return ""
	}

	lines := strings.Split(code, "\n")
	fullFile := line > 0 && line <= len(lines)
	sourceIndex := -1
	for index, sourceLine := range lines {
		if defaultFlowSourcePattern.MatchString(sourceLine) {
			sourceIndex = index
			break
		}
	}

	sinkIndex := -1
	if fullFile {
		sinkIndex = nearestFlowCodeLine(lines, line-1)
	} else {
		categoryText := strings.ToLower(category + " " + title)
		for index, sourceLine := range lines {
			if defaultFlowSinkPattern.MatchString(sourceLine) ||
				(strings.Contains(categoryText, "auth") && strings.Contains(strings.ToLower(sourceLine), "http")) {
				sinkIndex = index
			}
		}
	}
	if fullFile && sinkIndex >= 0 {
		// Keep the source search in the same nearby code path. A repository can
		// contain many unrelated request handlers before the finding location.
		sourceIndex = -1
		for index := sinkIndex - 1; index >= 0 && sinkIndex-index <= 120; index-- {
			if defaultFlowSourcePattern.MatchString(lines[index]) {
				sourceIndex = index
				break
			}
		}
	}

	var steps []defaultFlowEvidence
	sourceAdded := false
	if sourceIndex >= 0 && (sinkIndex < 0 || sourceIndex <= sinkIndex) {
		steps = append(steps, defaultFlowEvidence{code: lines[sourceIndex], line: sourceLineNumber(fullFile, line, sourceIndex)})
		sourceAdded = true
	}
	if sourceIndex >= 0 && sinkIndex > sourceIndex+1 {
		for index := sourceIndex + 1; index < sinkIndex; index++ {
			if defaultFlowAssignmentPattern.MatchString(lines[index]) && strings.TrimSpace(lines[index]) != "" {
				steps = append(steps, defaultFlowEvidence{code: lines[index], line: sourceLineNumber(fullFile, line, index)})
				break
			}
		}
	}
	if sinkIndex >= 0 {
		sink := defaultFlowEvidence{code: lines[sinkIndex], line: sourceLineNumber(fullFile, line, sinkIndex)}
		if len(steps) == 0 || strings.TrimSpace(steps[len(steps)-1].code) != strings.TrimSpace(sink.code) {
			steps = append(steps, sink)
		}
	}

	if len(steps) == 0 {
		for index, sourceLine := range lines {
			trimmed := strings.TrimSpace(sourceLine)
			if trimmed != "" && !strings.HasPrefix(trimmed, "//") && !strings.HasPrefix(trimmed, "#") {
				steps = append(steps, defaultFlowEvidence{code: sourceLine, line: sourceLineNumber(fullFile, line, index)})
				break
			}
		}
	}
	if len(steps) == 0 {
		return ""
	}

	roles := make([]string, 0, len(steps))
	if sourceAdded {
		roles = append(roles, "Source(污点参数)")
		if len(steps) == 2 {
			roles = append(roles, "Sink(执行函数)")
		} else if len(steps) >= 3 {
			roles = append(roles, "Propagation(传播函数)", "Sink(执行函数)")
		}
	} else if sinkIndex >= 0 {
		roles = append(roles, "Sink(执行函数)")
	} else {
		roles = append(roles, "实际代码")
	}

	parts := make([]string, 0, len(steps))
	for index, step := range steps {
		role := "实际代码"
		if index < len(roles) {
			role = roles[index]
		}
		literal := strings.ReplaceAll(strings.TrimSpace(step.code), "`", "'")
		location := strings.TrimSpace(filePath)
		if step.line > 0 {
			location = fmt.Sprintf("%s:%d", location, step.line)
		}
		parts = append(parts, fmt.Sprintf("%s: `%s` (%s)", role, literal, location))
	}
	return strings.Join(parts, "\n-> ")
}

func sourceLineNumber(fullFile bool, findingLine, index int) int {
	if fullFile {
		return index + 1
	}
	return 0
}

func nearestFlowCodeLine(lines []string, index int) int {
	if index >= 0 && index < len(lines) && strings.TrimSpace(lines[index]) != "" {
		return index
	}
	for offset := 1; offset < len(lines); offset++ {
		for _, candidate := range []int{index - offset, index + offset} {
			if candidate >= 0 && candidate < len(lines) && strings.TrimSpace(lines[candidate]) != "" {
				return candidate
			}
		}
	}
	return -1
}

func agentConfidence(confidence float64) float64 {
	if confidence <= 0 || confidence > 1 {
		return 0.6
	}
	return confidence
}
