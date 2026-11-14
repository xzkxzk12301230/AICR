package scan

import (
	"encoding/json"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/aicr/platform/internal/models"
)

// FunctionSource is an entire source declaration, never a fixed-size window.
type FunctionSource struct {
	Code      string `json:"function_code"`
	StartLine int    `json:"function_start_line"`
	EndLine   int    `json:"function_end_line"`
	Name      string `json:"function_name"`
	Status    string `json:"function_source_status"`
	Reason    string `json:"function_source_reason"`
}

type functionSourceArchive struct {
	Version string                    `json:"version"`
	Main    FunctionSource            `json:"main"`
	Nodes   []models.FindingChainNode `json:"nodes"`
}

const functionSourceArchiveVersion = "scanned-function-source-v1"

func unavailableFunctionSource(reason string) FunctionSource {
	return FunctionSource{Status: "unavailable", Reason: reason}
}

// ExtractCompleteFunctionSource is shared by source-backed persistence and
// remediation. sourceStartLine is the original first line of code; line is the
// original node location. Braces in comments/literals cannot terminate a body.
func ExtractCompleteFunctionSource(filePath, code string, sourceStartLine, line int) FunctionSource {
	return extractCompleteFunctionSource(filePath, code, sourceStartLine, line, false)
}

func extractCompleteFunctionSource(filePath, code string, sourceStartLine, line int, wholeFile bool) FunctionSource {
	if code == "" || sourceStartLine < 1 || line < sourceStartLine || strings.Contains(code, "[证据片段已截取") || strings.Contains(code, "[truncated") {
		return unavailableFunctionSource("缺少原始源码或函数片段已截断，无法提供完整函数")
	}
	lines := strings.Split(strings.ReplaceAll(code, "\r\n", "\n"), "\n")
	index := line - sourceStartLine
	if index >= len(lines) {
		return unavailableFunctionSource("节点原始行号不在已保存源码范围内")
	}
	ext := strings.ToLower(filepath.Ext(filePath))
	if ext == ".py" {
		return completePythonFunction(lines, sourceStartLine, index, wholeFile)
	}
	if ext == ".rb" || ext == ".rake" {
		return completeRubyFunction(lines, sourceStartLine, index, wholeFile)
	}
	switch ext {
	case ".json", ".yaml", ".yml", ".xml", ".sql", ".md", ".txt":
		return unavailableFunctionSource("当前节点位于非函数源码或暂不支持精确函数边界的文件")
	}
	tokens, _ := lexSourceForPath(filePath, sourceExecutionRegions(filePath, strings.Join(lines, "\n")))
	bestStart, bestEnd, bestName := -1, -1, ""
	for open, token := range tokens {
		if token.text != "{" || token.pair <= open || token.line-1 > index || tokens[token.pair].line-1 < index {
			continue
		}
		start := open - 1
		for start >= 0 {
			if tokens[start].text == ";" || tokens[start].text == "{" || tokens[start].text == "}" {
				break
			}
			if tokens[start].pair >= 0 && (tokens[start].text == ")" || tokens[start].text == "]") {
				start = tokens[start].pair - 1
				continue
			}
			start--
		}
		start++
		if start >= open {
			continue
		}
		var header strings.Builder
		for _, t := range tokens[start:open] {
			if t.kind != "literal" {
				header.WriteString(t.text)
				header.WriteByte(' ')
			}
		}
		text := strings.TrimSpace(header.String())
		if !completeFunctionHeader(text) {
			continue
		}
		first, last := tokens[start].line-1, tokens[token.pair].line-1
		if first <= index && (bestStart < 0 || last-first < bestEnd-bestStart) {
			bestStart, bestEnd, bestName = first, last, logicFunctionName(text)
		}
	}
	if bestStart < 0 {
		return unavailableFunctionSource("已保存源码未包含节点所在函数的完整声明和闭合边界")
	}
	return FunctionSource{Code: strings.Join(lines[bestStart:bestEnd+1], "\n"), StartLine: sourceStartLine + bestStart, EndLine: sourceStartLine + bestEnd, Name: bestName, Status: "complete"}
}

func stripEnclosedHeader(s string) string {
	var b strings.Builder
	depth := 0
	for _, r := range s {
		if r == '(' || r == '[' {
			depth++
			continue
		}
		if r == ')' || r == ']' {
			if depth > 0 {
				depth--
			}
			continue
		}
		if depth == 0 {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func completeFunctionHeader(header string) bool {
	lower := strings.ToLower(strings.TrimSpace(header))
	for _, word := range []string{"if", "for", "while", "switch", "catch", "try", "else", "finally", "do", "synchronized", "class", "interface", "struct", "namespace"} {
		if strings.HasPrefix(lower, word+" ") || strings.HasPrefix(lower, word+"(") {
			return false
		}
	}
	if strings.HasPrefix(lower, "return ") || strings.HasPrefix(lower, "new ") {
		return false
	}
	// An invocation passing or returning a closure (e.g. $this->transaction(function ...) or Db::transaction(function ...))
	// is a statement-level closure expression, not an enclosing top-level function declaration.
	if open := strings.Index(lower, "("); open > 0 {
		beforeParen := lower[:open]
		if strings.Contains(beforeParen, "->") || strings.Contains(beforeParen, "::") {
			return false
		}
	}
	if strings.Contains(lower, "function ") || strings.HasPrefix(lower, "func ") || strings.HasPrefix(lower, "fn ") || strings.HasPrefix(lower, "fun ") || strings.Contains(header, "=>") {
		return true
	}
	// Strip parameter lists and annotations (...) before testing for assignment or class keyword,
	// so attributes like @Transactional(value = "...", rollbackFor = Exception.class) or default
	// parameter values foo(int x = 0) do not cause false negative rejections.
	stripped := stripEnclosedHeader(header)
	lowerStripped := strings.ToLower(stripped)
	if strings.Contains(stripped, "=") || strings.Contains(lowerStripped, " class ") {
		return false
	}
	return strings.Contains(header, "(") && strings.Contains(header, ")")
}

func completePythonFunction(lines []string, first, index int, wholeFile bool) FunctionSource {
	header := regexp.MustCompile(`^\s*(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(`)
	for start := index; start >= 0; start-- {
		match := header.FindStringSubmatch(lines[start])
		if len(match) < 2 {
			continue
		}
		indent, end, closed := leadingSpaces(lines[start]), len(lines)-1, wholeFile
		for at := start + 1; at < len(lines); at++ {
			if strings.TrimSpace(lines[at]) != "" && leadingSpaces(lines[at]) <= indent {
				end, closed = at-1, true
				break
			}
		}
		if end < index {
			continue
		}
		if !closed {
			return unavailableFunctionSource("Python 函数片段在文件末尾截断，无法核实完整缩进边界")
		}
		for start > 0 && strings.HasPrefix(strings.TrimSpace(lines[start-1]), "@") && leadingSpaces(lines[start-1]) == indent {
			start--
		}
		return FunctionSource{Code: strings.Join(lines[start:end+1], "\n"), StartLine: first + start, EndLine: first + end, Name: match[1], Status: "complete"}
	}
	return unavailableFunctionSource("节点所在 Python 函数完整声明缺失")
}

func findingFunctionArchive(finding models.Finding) functionSourceArchive {
	var metadata struct {
		Sources functionSourceArchive `json:"function_sources"`
	}
	_ = json.Unmarshal([]byte(finding.FindingMetadata), &metadata)
	if metadata.Sources.Version != functionSourceArchiveVersion {
		return functionSourceArchive{}
	}
	return metadata.Sources
}

func applyMainFunctionSource(finding *models.Finding, source FunctionSource) {
	finding.FunctionSourceStatus, finding.FunctionSourceReason = source.Status, source.Reason
	finding.FunctionStartLine, finding.FunctionEndLine = source.StartLine, source.EndLine
	if source.Status == "complete" {
		finding.FunctionCode, finding.FunctionName = source.Code, source.Name
	}
}

func applyNodeFunctionSource(node *models.FindingChainNode, source FunctionSource) {
	node.FunctionSourceStatus, node.FunctionSourceReason = source.Status, source.Reason
	node.FunctionStartLine, node.FunctionEndLine = source.StartLine, source.EndLine
	node.FunctionCode, node.FunctionName = source.Code, source.Name
}

func sameFunctionNode(left, right models.FindingChainNode) bool {
	return normalizeRelativePath(left.FilePath) == normalizeRelativePath(right.FilePath) && left.LineNumber == right.LineNumber
}

func functionSourceForStoredPoint(finding models.Finding, path string, line int, code string, start int) FunctionSource {
	if evidence := repositoryEvidenceFromMetadata(finding.FindingMetadata); evidence != nil {
		for _, ref := range evidence.References {
			if !ref.Truncated && normalizeRelativePath(ref.FilePath) == normalizeRelativePath(path) && line >= ref.Line && (ref.EndLine == 0 || line <= ref.EndLine) {
				if source := ExtractCompleteFunctionSource(path, ref.Code, ref.Line, line); source.Status == "complete" {
					return source
				}
			}
		}
	}
	if start > 0 && code != "" {
		if source := ExtractCompleteFunctionSource(path, code, start, line); source.Status == "complete" {
			source.Reason = "来自已保存的扫描函数源码；原始仓库可能已清理"
			return source
		}
	}
	return unavailableFunctionSource("未保存完整函数源码；原始扫描文件已清理或证据只保留片段")
}

// PrepareFindingFunctionSources also enriches historical graph rows from the
// finding's source-backed JSON and repository evidence, without cloning a newer
// revision or accepting an AI-generated replacement for missing original code.
func PrepareFindingFunctionSources(finding models.Finding, nodes []models.FindingChainNode) (models.Finding, []models.FindingChainNode) {
	archive := findingFunctionArchive(finding)
	payloads := normalizedFindingChainPayloads(finding)
	if len(nodes) == 0 {
		if len(archive.Nodes) > 0 {
			nodes = append([]models.FindingChainNode(nil), archive.Nodes...)
		} else {
			for _, payload := range payloads {
				nodes = append(nodes, models.FindingChainNode{FindingID: finding.ID, ScanTaskID: finding.ScanTaskID, ProjectID: finding.ProjectID, FilePath: payload.FilePath, LineNumber: firstPositive(payload.Line, payload.LineNumber), Role: payload.Role, Name: payload.Name, Evidence: payload.Evidence})
			}
		}
	}
	for index := range nodes {
		node := &nodes[index]
		source := unavailableFunctionSource("未保存完整函数源码")
		for _, saved := range archive.Nodes {
			if sameFunctionNode(*node, saved) && saved.FunctionSourceStatus == "complete" {
				source = FunctionSource{Code: saved.FunctionCode, StartLine: saved.FunctionStartLine, EndLine: saved.FunctionEndLine, Name: saved.FunctionName, Status: "complete"}
				break
			}
		}
		if source.Status != "complete" {
			code, start := node.FunctionCode, node.FunctionStartLine
			for _, payload := range payloads {
				if normalizeRelativePath(payload.FilePath) == normalizeRelativePath(node.FilePath) && firstPositive(payload.Line, payload.LineNumber) == node.LineNumber {
					code, start = payload.FunctionCode, payload.FunctionStartLine
					break
				}
			}
			source = functionSourceForStoredPoint(finding, node.FilePath, node.LineNumber, code, start)
		}
		applyNodeFunctionSource(node, source)
	}
	source := archive.Main
	if source.Status != "complete" {
		start := finding.FunctionStartLine
		if start < 1 {
			start = exactStoredFunctionStart(finding)
		}
		source = functionSourceForStoredPoint(finding, finding.FilePath, finding.LineNumber, finding.FunctionCode, start)
	}
	if source.Status != "complete" {
		for _, node := range nodes {
			if node.FunctionSourceStatus == "complete" && normalizeRelativePath(node.FilePath) == normalizeRelativePath(finding.FilePath) && finding.LineNumber >= node.FunctionStartLine && finding.LineNumber <= node.FunctionEndLine {
				source = FunctionSource{Code: node.FunctionCode, StartLine: node.FunctionStartLine, EndLine: node.FunctionEndLine, Name: node.FunctionName, Status: "complete"}
				break
			}
		}
	}
	applyMainFunctionSource(&finding, source)
	if source.Status == "complete" {
		for index := range nodes {
			node := &nodes[index]
			if node.FunctionSourceStatus != "complete" && normalizeRelativePath(node.FilePath) == normalizeRelativePath(finding.FilePath) && node.LineNumber >= source.StartLine && node.LineNumber <= source.EndLine {
				applyNodeFunctionSource(node, source)
			}
		}
	}
	return finding, nodes
}

func exactStoredFunctionStart(finding models.Finding) int {
	var anchor string
	for _, line := range strings.Split(finding.CodeSnippet, "\n") {
		match := regexp.MustCompile(`^\s*(?:Line\s+)?(\d+)\s*\|\s*(.*)$`).FindStringSubmatch(line)
		if len(match) == 3 && match[1] == strconv.Itoa(finding.LineNumber) {
			anchor = strings.TrimSpace(match[2])
			break
		}
	}
	if anchor == "" {
		if !strings.Contains(strings.TrimSpace(finding.CodeSnippet), "\n") {
			anchor = strings.TrimSpace(finding.CodeSnippet)
		}
		if anchor == "" {
			return 0
		}
	}
	start := 0
	for index, line := range strings.Split(finding.FunctionCode, "\n") {
		if strings.TrimSpace(line) == anchor {
			if start > 0 {
				return 0 // a repeated statement cannot establish original offsets
			}
			start = finding.LineNumber - index
		}
	}
	return start
}

// ArchiveFindingFunctionSources must run while the selected scan source still
// exists. Metadata is intentionally separate from bounded model prompt fields,
// so reviewer-facing full functions survive context trimming and clone cleanup.
func ArchiveFindingFunctionSources(rootPath string, finding models.Finding) models.Finding {
	if strings.TrimSpace(rootPath) == "" {
		finding, _ = PrepareFindingFunctionSources(finding, nil)
		return finding
	}
	_, nodes := PrepareFindingFunctionSources(finding, nil)
	read := func(path string, line int) FunctionSource {
		resolved, ok := resolveFindingPath(rootPath, path)
		if !ok {
			return unavailableFunctionSource("原始扫描文件不可读取")
		}
		code, reason := readAuditableSource(resolved)
		if reason != "" {
			return unavailableFunctionSource("原始扫描文件不可读取：" + reason)
		}
		source := extractCompleteFunctionSource(path, string(code), 1, line, true)
		if source.Status != "complete" && line > 0 {
			text := strings.ReplaceAll(string(code), "\r\n", "\n")
			lines := strings.Split(text, "\n")
			if line <= len(lines) {
				name := "模块顶层（完整文件）"
				if isRepairConfiguration(path) {
					name = "完整配置文件"
				}
				return FunctionSource{Code: text, StartLine: 1, EndLine: len(lines), Name: name, Status: "complete", Reason: "节点位于函数之外，展示完整原始文件"}
			}
		}
		return source
	}
	archive := functionSourceArchive{Version: functionSourceArchiveVersion, Main: read(finding.FilePath, finding.LineNumber)}
	for i := range nodes {
		applyNodeFunctionSource(&nodes[i], read(nodes[i].FilePath, nodes[i].LineNumber))
	}
	archive.Nodes = nodes
	metadata := map[string]interface{}{}
	_ = json.Unmarshal([]byte(finding.FindingMetadata), &metadata)
	if metadata == nil {
		metadata = map[string]interface{}{}
	}
	metadata["function_sources"] = archive
	raw, _ := json.Marshal(metadata)
	finding.FindingMetadata = string(raw)
	applyMainFunctionSource(&finding, archive.Main)
	return finding
}

var (
	rubyBlockOpener   = regexp.MustCompile(`^(?:def|class|module|if|unless|while|until|case|for|begin)\b`)
	rubyDoBlock       = regexp.MustCompile(`\bdo\s*(?:\|[^|]*\|)?\s*$`)
	rubyAssignedBlock = regexp.MustCompile(`=\s*(?:if|unless|case|begin|while|until)\b`)
	rubyEnd           = regexp.MustCompile(`(?:^|[\s;])end\b`)
	rubyDefHeader     = regexp.MustCompile(`^\s*def\s+(?:self\.)?([A-Za-z_]\w*[!?=]?)`)
	rubyEndlessDef    = regexp.MustCompile(`^\s*def\s+(?:self\.)?[A-Za-z_]\w*[!?]?\s*(?:\([^)]*\))?\s*=[^=~>]`)
)

// rubyCode strips a trailing comment and string contents so keywords inside
// them do not change block depth. Heredocs are not tracked.
func rubyCode(line string) string {
	var builder strings.Builder
	quote := byte(0)
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case quote != 0:
			if c == '\\' {
				i++
			} else if c == quote {
				quote = 0
				builder.WriteByte(c)
			}
		case c == '#':
			return builder.String()
		case c == '"' || c == '\'':
			quote = c
			builder.WriteByte(c)
		default:
			builder.WriteByte(c)
		}
	}
	return builder.String()
}

func rubyDepthDelta(line string) int {
	code := strings.TrimSpace(rubyCode(line))
	if code == "" || strings.HasPrefix(code, "=begin") {
		return 0
	}
	opens := 0
	if rubyBlockOpener.MatchString(code) && !rubyEndlessDef.MatchString(code) {
		opens++
	}
	if rubyAssignedBlock.MatchString(code) {
		opens++
	}
	if rubyDoBlock.MatchString(code) {
		opens++
	}
	return opens - len(rubyEnd.FindAllString(code, -1))
}

// completeRubyFunction finds the enclosing def ... end by keyword depth.
func completeRubyFunction(lines []string, first, index int, wholeFile bool) FunctionSource {
	for start := index; start >= 0; start-- {
		match := rubyDefHeader.FindStringSubmatch(lines[start])
		if match == nil {
			continue
		}
		if rubyEndlessDef.MatchString(rubyCode(lines[start])) {
			if start == index {
				return FunctionSource{Code: lines[start], StartLine: first + start, EndLine: first + start, Name: match[1], Status: "complete"}
			}
			continue
		}
		depth, end := 0, -1
		for at := start; at < len(lines); at++ {
			depth += rubyDepthDelta(lines[at])
			if depth <= 0 {
				end = at
				break
			}
		}
		if end < 0 {
			if wholeFile {
				return unavailableFunctionSource("Ruby 方法缺少匹配的 end，无法确定边界")
			}
			return unavailableFunctionSource("Ruby 方法片段在末尾截断，无法核实完整边界")
		}
		if end < index {
			continue // index lies after this method; keep searching outward
		}
		return FunctionSource{Code: strings.Join(lines[start:end+1], "\n"), StartLine: first + start, EndLine: first + end, Name: match[1], Status: "complete"}
	}
	return unavailableFunctionSource("未找到包含该行的 Ruby 方法定义")
}
