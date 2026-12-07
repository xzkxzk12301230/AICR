package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"strings"

	"github.com/aicr/platform/internal/models"
	"gorm.io/gorm"
)

func init() {
	inferredSinkCallPattern = regexp.MustCompile(
		inferredSinkCallPattern.String() +
			`|(?i)(?:\.limit\s*\(|\b(?:res|response)\s*\.\s*(?:status\s*\([^)]*\)\s*\.\s*)?(?:json|jsonp|send)\s*\(|\.json\s*\()`,
	)
}

type sinkDiscoveryPattern struct {
	Risk     string
	Severity string
	CWE      string
	Title    string
	RE       *regexp.Regexp
	// ModelID is set for sinks contributed by the security model library.
	ModelID string
}

type sinkDiscoveryNode struct {
	Role     string `json:"role,omitempty"`
	Name     string `json:"name,omitempty"`
	FilePath string `json:"file_path,omitempty"`
	Line     int    `json:"line,omitempty"`
	Evidence string `json:"evidence,omitempty"`
}

var sinkDiscoveryPatterns = []sinkDiscoveryPattern{
	{
		Risk:     "SQL Injection",
		Severity: "high",
		CWE:      "CWE-89",
		Title:    "SQL execution sink",
		RE:       regexp.MustCompile(`(?i)\b(db\.(Raw|Exec|Query|QueryContext|QueryRow|QueryRowContext)|Query(Context|Row|Rows|ForList|ForObject|ForMap|ForRowSet)?|jdbcTemplate\.(update|batchUpdate|execute)|DB::(select|statement|unprepared|raw)|whereRaw|orWhereRaw|havingRaw|orderByRaw|selectRaw|execute(Query|Update)?|create(Native)?Query|prepare(Statement)?|mysqli_query|mysql_query|sequelize\.query|knex\.raw)\s*\(`),
	},
	{
		Risk:     "Command Injection",
		Severity: "critical",
		CWE:      "CWE-78",
		Title:    "OS command execution sink",
		RE:       regexp.MustCompile(`(?i)\b(exec\.Command(Context)?|os\.system|subprocess\.(Popen|run|call)|Runtime\.getRuntime\(\)\.exec|ProcessBuilder|child_process\.(exec|execFile|spawn)|shell_exec|system|popen|passthru)\s*\(`),
	},
	{
		Risk:     "SSRF",
		Severity: "high",
		CWE:      "CWE-918",
		Title:    "Outbound request sink",
		RE:       regexp.MustCompile(`(?i)\b(http\.(Get|Post|Do)|requests\.(get|post|request)|axios\.(get|post|request)|fetch|RestTemplate\.(getFor|postFor|exchange)|curl_exec)\s*\(`),
	},
	{
		Risk:     "Path Traversal",
		Severity: "high",
		CWE:      "CWE-22",
		Title:    "Filesystem access sink",
		RE:       regexp.MustCompile(`(?i)\b(os\.(Open|ReadFile|WriteFile|Create)|ioutil\.(ReadFile|WriteFile)|File\.open|open|send_file|readFile|writeFile|createReadStream|Files\.(read|write)|FileInputStream|Path\.of)\s*\(`),
	},
	{
		Risk:     "XSS",
		Severity: "medium",
		CWE:      "CWE-79",
		Title:    "HTML/script rendering sink",
		RE:       regexp.MustCompile(`(?i)\b(innerHTML|dangerouslySetInnerHTML|document\.write|template\.HTML|v-html|res\.send|Response\.write|render_template_string)\b`),
	},
	{
		Risk:     "Unsafe Deserialization",
		Severity: "critical",
		CWE:      "CWE-502",
		Title:    "Deserialization sink",
		RE:       regexp.MustCompile(`(?i)\b(pickle\.loads|yaml\.load|ObjectInputStream|readObject|unserialize|jsonpickle\.decode|BinaryFormatter|marshal\.loads)\s*\(`),
	},
	{
		Risk:     "XXE",
		Severity: "high",
		CWE:      "CWE-611",
		Title:    "XML parser sink",
		RE:       regexp.MustCompile(`(?i)\b(DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|etree\.parse|xml2js\.parseString|simplexml_load_string)\s*\(`),
	},
	{
		Risk:     "Open Redirect",
		Severity: "medium",
		CWE:      "CWE-601",
		Title:    "Redirect sink",
		RE:       regexp.MustCompile(`(?i)\b(http\.Redirect|redirect|res\.redirect|sendRedirect|Redirect)\s*\(`),
	},
	{
		Risk:     "Authorization Bypass",
		Severity: "medium",
		CWE:      "CWE-862",
		Title:    "Authorization bypass marker",
		RE:       regexp.MustCompile(`(?i)\b(skipAuth|disableAuth|permitAll|AllowAll|@PermitAll)\b`),
	},
}

var sinkSourceCuePattern = regexp.MustCompile(`(?i)\b(request|req\.|r\.URL|param|query|body|header|cookie|form|input|argv|getenv|\$_(GET|POST|REQUEST|COOKIE)|@RequestParam|@PathVariable|@RequestBody|@RequestHeader|@ModelAttribute|c\.(Query|Param|PostForm|Bind)|ctx\.(Params|Query|Body)|req\.(params|body|query))\b`)
var sinkDefenseCuePattern = regexp.MustCompile(`(?i)\b(validate|validator|sanitize|escape|encode|allowlist|whitelist|authorize|permission|checkAuth|filepath\.Clean|path\.Clean|url\.Parse|prepared|parameter|bind|csrf|safe|PreparedStatement|HtmlUtils|DOMPurify|StringEscapeUtils|SecurityUtil)\b`)

func discoverSinkCandidates(db *gorm.DB, task *models.ScanTask, rootPath string, files []string) []models.Finding {
	if task == nil || strings.TrimSpace(rootPath) == "" || len(files) == 0 {
		return nil
	}
	ctx, stop := scanExecutionContext(db, task.ID)
	defer stop()
	library := loadSecurityModelLibrary(db, task.ProjectID, rootPath)
	for _, problem := range library.Errors {
		recordScanNotice(db, task, "安全模型库条目无效，已跳过："+problem)
	}
	findings, report := discoverSinkCandidatesWithModels(ctx, task, rootPath, files, library)
	recordAgentCheckpoint(db, task.ID, "sink_discovery", "Sink Discovery", "sink_source_coverage", report.Coverage.ProcessedFiles, map[string]interface{}{
		"coverage": report.Coverage, "coverage_complete": report.Coverage.complete(),
		"candidate_findings": len(findings), "observations": report.Observations,
		"observation_samples": report.Samples,
	})
	if !report.Coverage.complete() {
		recordScanNotice(db, task, fmt.Sprintf("危险调用分析覆盖不完整：文件=%d/%d，原因=%v，未覆盖=%v", report.Coverage.ProcessedFiles, report.Coverage.EligibleFiles, report.Coverage.SkipReasons, firstStrings(report.Coverage.missingPaths(), 20)))
	}
	return findings
}

type sinkDiscoveryReport struct {
	Coverage     sourceAnalysisCoverage
	Observations map[string]int
	Samples      []map[string]interface{}
}

func discoverSinkCandidatesWithReport(ctx context.Context, task *models.ScanTask, rootPath string, files []string) ([]models.Finding, sinkDiscoveryReport) {
	return discoverSinkCandidatesWithModels(ctx, task, rootPath, files, builtinSecurityModelLibrary())
}

// modelSinkDiscoveryPatterns converts library sinks applicable to file into
// discovery patterns. Risk labels match the built-in patterns so the same
// location is deduplicated instead of reported twice.
func modelSinkDiscoveryPatterns(library *securityModelLibrary, file string) []sinkDiscoveryPattern {
	sinks := library.sinksFor(file)
	patterns := make([]sinkDiscoveryPattern, 0, len(sinks))
	for _, sink := range sinks {
		risk, severity, cwe, title := securityModelSinkPresentation(sink.Category)
		if risk == "" {
			continue
		}
		patterns = append(patterns, sinkDiscoveryPattern{Risk: risk, Severity: severity, CWE: cwe, Title: title, RE: sink.re, ModelID: sink.ID})
	}
	return patterns
}

func discoverSinkCandidatesWithModels(ctx context.Context, task *models.ScanTask, rootPath string, files []string, library *securityModelLibrary) ([]models.Finding, sinkDiscoveryReport) {
	report := sinkDiscoveryReport{Coverage: newSourceAnalysisCoverage(len(files)), Observations: map[string]int{}}

	findings := make([]models.Finding, 0)
	seen := map[string]bool{}
	for fileIndex, file := range files {
		if ctx.Err() != nil {
			for _, pending := range files[fileIndex:] {
				report.Coverage.skip(relativeDisplayPath(rootPath, pending), "stage_interrupted")
			}
			return findings, report
		}
		raw, reason := readAuditableSource(file)
		if reason != "" {
			report.Coverage.skip(relativeDisplayPath(rootPath, file), reason)
			continue
		}

		content := string(raw)
		lines := strings.Split(content, "\n")
		executable := sourceExecutionRegions(file, content)
		executableLines := strings.Split(executable, "\n")
		maskedLines := strings.Split(sinkCodeMask(executable), "\n")
		displayPath := relativeDisplayPath(rootPath, file)
		patterns := sinkDiscoveryPatterns
		if library != nil {
			patterns = append(append([]sinkDiscoveryPattern(nil), sinkDiscoveryPatterns...), modelSinkDiscoveryPatterns(library, displayPath)...)
		}
		for i, line := range lines {
			if i%sourceAnalysisShardLines == 0 {
				if ctx.Err() != nil {
					for _, pending := range files[fileIndex:] {
						report.Coverage.skip(relativeDisplayPath(rootPath, pending), "stage_interrupted")
					}
					return findings, report
				}
				report.Coverage.ProcessedShards++
			}
			lineNumber := i + 1
			if shouldSkipSinkDiscoveryLine(line) {
				continue
			}
			// A risk already decided by a built-in pattern on this line (accepted
			// or rejected by its semantic classifier) is not re-decided by a
			// model sink; models only add coverage the built-ins lack.
			evaluatedRisks := map[string]bool{}
			for _, pattern := range patterns {
				if pattern.ModelID != "" && evaluatedRisks[pattern.Risk] {
					continue
				}
				if !executableSinkPattern(file, pattern.CWE, executableLines[i], maskedLines[i], pattern.RE) {
					continue
				}
				evaluatedRisks[pattern.Risk] = true
				var sqlDecision sinkSemanticDecision
				if pattern.CWE == "CWE-89" || pattern.CWE == "CWE-22" && isJavaScriptSource(file) {
					matches := pattern.RE.FindAllStringIndex(maskedLines[i], -1)
					startLine := max(0, i-8)
					prefix := strings.Join(executableLines[startLine:i], "\n")
					if i > startLine {
						prefix += "\n"
					}
					statement := prefix + strings.Join(executableLines[i:min(len(lines), i+64)], "\n")
					for _, match := range matches {
						decision := sinkSemanticDecision{Candidate: true}
						if pattern.CWE == "CWE-89" {
							decision = classifySQLSink(file, statement, len(prefix)+match[0], line[match[0]:match[1]])
						} else if nonFilesystemOpen(file, statement, len(prefix)+match[0]) {
							decision = sinkSemanticDecision{Call: "open", Reason: "browser_ui_not_filesystem"}
						}
						if decision.Candidate {
							sqlDecision = decision
							break
						}
						report.Observations[decision.Reason]++
						if len(report.Samples) < 50 {
							report.Samples = append(report.Samples, map[string]interface{}{"file_path": displayPath, "line": lineNumber, "call": decision.Call, "reason": decision.Reason})
						}
					}
					if !sqlDecision.Candidate {
						continue
					}
				}
				key := strings.ToLower(fmt.Sprintf("%s|%s|%d", pattern.Risk, displayPath, lineNumber))
				if seen[key] {
					continue
				}
				seen[key] = true
				snippet, endLine := codeSnippet(lines, lineNumber, 2)
				functionCode := hydratedSinkFunctionCode(displayPath, file, content, lines, lineNumber)
				semantics := map[string]interface{}{"call": sqlDecision.Call, "reason": sqlDecision.Reason, "version": "sink-semantics-v3-executable-operations"}
				if pattern.ModelID != "" {
					semantics["security_model"] = pattern.ModelID
				}
				metadata, _ := json.Marshal(map[string]interface{}{"sink_semantics": semantics})
				rule := models.AuditRule{
					Name:     pattern.Title,
					Category: pattern.Risk,
					Severity: pattern.Severity,
					CWE:      pattern.CWE,
				}
				findings = append(findings, models.Finding{
					ScanTaskID:         task.ID,
					ProjectID:          task.ProjectID,
					FilePath:           displayPath,
					LineNumber:         lineNumber,
					EndLine:            endLine,
					Severity:           normalizeRuleSeverity(pattern.Severity),
					Category:           pattern.Risk,
					Title:              "[Sink] " + pattern.Title,
					Scanner:            "sink_discovery",
					Description:        fmt.Sprintf("Sink discovery matched a %s candidate at %s:%d. Confirm only after proving reachability, controllability, and missing or bypassable defenses.", pattern.Risk, displayPath, lineNumber),
					DataFlow:           defaultDataFlowDetailed(pattern.Risk, pattern.Title, displayPath, lineNumber, content),
					CodeSnippet:        snippet,
					FunctionCode:       functionCode,
					FindingMetadata:    string(metadata),
					Suggestion:         findingSuggestion(rule),
					CWE:                pattern.CWE,
					Status:             "open",
					Confidence:         sinkDiscoveryConfidence(lines, lineNumber),
					VerificationStatus: "unverified",
					VerificationReason: "Sink discovery produced this as a candidate. Analyzer/Confirmer must verify the source-to-sink triad.",
					ChainNodes:         sinkDiscoveryChainNodesJSON(pattern, displayPath, lineNumber, lines),
				})
			}
		}
		if isJavaScriptSource(file) {
			findings = append(findings, discoverJSNoSQLSinkCandidates(task, displayPath, file, content, lines, executableLines, maskedLines, seen)...)
			if isBackendNonTestJSSource(displayPath, file) {
				findings = append(findings, discoverJSUnboundedLimitCandidates(task, displayPath, file, content, lines, executableLines, maskedLines, seen)...)
				findings = append(findings, discoverJSRawErrorExposureCandidates(task, displayPath, file, content, lines, executableLines, maskedLines, seen)...)
			}
		}
		report.Coverage.ProcessedFiles++
		report.Coverage.ProcessedBytes += int64(len(raw))
	}
	if ctx.Err() == nil {
		findings = append(findings, discoverJavaReflectedXSSCandidates(task, rootPath, files)...)
	}
	return findings, report
}

func shouldSkipSinkDiscoveryLine(line string) bool {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return true
	}
	return strings.HasPrefix(trimmed, "//") ||
		strings.HasPrefix(trimmed, "#") ||
		strings.HasPrefix(trimmed, "*") ||
		strings.HasPrefix(trimmed, "/*") ||
		strings.HasPrefix(trimmed, "<!--")
}

func sinkDiscoveryConfidence(lines []string, lineNumber int) float64 {
	confidence := 0.58
	if lineNumber < 1 || lineNumber > len(lines) {
		return confidence
	}
	window := sinkDiscoveryWindow(lines, lineNumber, 4)
	if sinkSourceCuePattern.MatchString(window) {
		confidence += 0.07
	}
	if sinkDefenseCuePattern.MatchString(window) {
		confidence -= 0.05
	}
	if confidence < 0.45 {
		return 0.45
	}
	if confidence > 0.72 {
		return 0.72
	}
	return confidence
}

func sinkDiscoveryChainNodesJSON(pattern sinkDiscoveryPattern, filePath string, lineNumber int, lines []string) string {
	nodes := make([]sinkDiscoveryNode, 0, 3)
	if sourceLine, evidence := nearbySinkCue(lines, lineNumber, sinkSourceCuePattern); sourceLine > 0 {
		nodes = append(nodes, sinkDiscoveryNode{
			Role:     "source",
			Name:     "Nearby external input cue",
			FilePath: filePath,
			Line:     sourceLine,
			Evidence: evidence,
		})
	}
	if defenseLine, evidence := nearbySinkCue(lines, lineNumber, sinkDefenseCuePattern); defenseLine > 0 {
		nodes = append(nodes, sinkDiscoveryNode{
			Role:     "defense",
			Name:     "Nearby defense cue",
			FilePath: filePath,
			Line:     defenseLine,
			Evidence: evidence,
		})
	}
	nodes = append(nodes, sinkDiscoveryNode{
		Role:     "sink",
		Name:     pattern.Title,
		FilePath: filePath,
		Line:     lineNumber,
		Evidence: sinkLineEvidence(lines, lineNumber),
	})
	raw, err := json.Marshal(nodes)
	if err != nil {
		return "[]"
	}
	return string(raw)
}

func nearbySinkCue(lines []string, lineNumber int, pattern *regexp.Regexp) (int, string) {
	if pattern == nil || len(lines) == 0 {
		return 0, ""
	}
	start := lineNumber - 4
	if start < 1 {
		start = 1
	}
	end := lineNumber + 2
	if end > len(lines) {
		end = len(lines)
	}
	for i := start; i <= end; i++ {
		line := strings.TrimSpace(lines[i-1])
		if line == "" || shouldSkipSinkDiscoveryLine(line) {
			continue
		}
		if pattern.MatchString(line) {
			return i, truncateSinkEvidence(line)
		}
	}
	return 0, ""
}

func sinkDiscoveryWindow(lines []string, lineNumber, radius int) string {
	if len(lines) == 0 {
		return ""
	}
	start := lineNumber - radius
	if start < 1 {
		start = 1
	}
	end := lineNumber + radius
	if end > len(lines) {
		end = len(lines)
	}
	return strings.Join(lines[start-1:end], "\n")
}

func sinkLineEvidence(lines []string, lineNumber int) string {
	if lineNumber < 1 || lineNumber > len(lines) {
		return ""
	}
	return truncateSinkEvidence(strings.TrimSpace(lines[lineNumber-1]))
}

func truncateSinkEvidence(value string) string {
	value = strings.TrimSpace(value)
	return truncateUTF8Text(value, 220, "...")
}

func hydratedSinkFunctionCode(displayPath, file, content string, lines []string, lineNumber int) string {
	if isJavaScriptSource(file) {
		for _, fn := range extractLogicFunctions(logicSourceSnapshot{path: displayPath, content: content}, "deep") {
			if lineNumber >= fn.startLine && lineNumber <= fn.endLine && len(fn.lines) > 0 {
				raw := make([]string, 0, len(fn.lines))
				for _, l := range fn.lines {
					raw = append(raw, l.text)
				}
				return strings.Join(raw, "\n")
			}
		}
	}
	functionCode, _ := functionCodeFromSourceLines(file, lines, lineNumber)
	return functionCode
}

type jsNoSQLTaintOrigin struct {
	name     string
	line     int
	evidence string
}

type jsSinkLineSpan struct {
	start int
	end   int
}

var (
	jsDestructStartRE      = regexp.MustCompile(`^\s*(?:const|let|var)\s*\{`)
	jsDestructReqSourceRE  = regexp.MustCompile(`(?i)(?:const|let|var)\s*\{([^}]+)\}\s*=\s*(?:req|request)\.(body|query)\b`)
	jsDirectReqAssignRE    = regexp.MustCompile(`(?i)^\s*(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:req|request)\.(body|query)(?:\.[A-Za-z_$][\w$]*|\[\s*['"][^'"]+['"]\s*\])?\s*;?\s*$`)
	jsObjContainerAssignRE = regexp.MustCompile(`^\s*(?:(?:const|let|var)\s+)?([A-Za-z_$][\w$]*)\s*=\s*(.*)$`)
	jsContainerMutateRE    = regexp.MustCompile(`^\s*([A-Za-z_$][\w$]*)\s*(?:\.[$\w]+|\[\s*[^\]]+\s*\])*\s*(?:\.\s*push\s*\(|=\s*)`)
	jsNoSQLReceiverCallRE  = regexp.MustCompile(`(?i)\b[A-Za-z_$][\w$]*\s*\.\s*(findOneAndUpdate|findOneAndDelete|findOneAndRemove|findOne|findById|find|countDocuments|updateOne|updateMany|deleteOne|deleteMany|aggregate)\s*\(`)
	jsNoSQLChainStepRE     = regexp.MustCompile(`(?i)\.(where|equals)\s*\(`)
	jsNoSQLDirectSourceRE  = regexp.MustCompile(`(?i)(?:\b(?:req|request)\.(?:body|query)\b|\$where\b|\$regex\b)`)
	jsArrayArrowCallback   = regexp.MustCompile(`\.\s*find\s*\(\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>`)
)

func isBackendNonTestJSSource(displayPath, file string) bool {
	normFile := strings.ToLower(strings.ReplaceAll(file, "\\", "/"))
	switch path.Ext(normFile) {
	case ".js", ".mjs", ".cjs", ".ts":
	default:
		return false
	}
	if isChangeRiskTestPath(displayPath) {
		return false
	}
	return businessChainEntryKind(displayPath, false) != "frontend_component"
}

func extractJSSinkLineSpans(displayPath, content string, lineCount int) []jsSinkLineSpan {
	funcs := extractLogicFunctions(logicSourceSnapshot{path: displayPath, content: content}, "deep")
	spans := make([]jsSinkLineSpan, 0, len(funcs)+1)
	coveredByFunc := make([]bool, lineCount+1)
	for _, fn := range funcs {
		if fn.startLine >= 1 && fn.endLine <= lineCount && fn.startLine <= fn.endLine {
			spans = append(spans, jsSinkLineSpan{start: fn.startLine, end: fn.endLine})
			for ln := fn.startLine; ln <= fn.endLine; ln++ {
				coveredByFunc[ln] = true
			}
		}
	}
	topStart := 0
	for ln := 1; ln <= lineCount; ln++ {
		if !coveredByFunc[ln] {
			if topStart == 0 {
				topStart = ln
			}
		} else if topStart > 0 {
			spans = append(spans, jsSinkLineSpan{start: topStart, end: ln - 1})
			topStart = 0
		}
	}
	if topStart > 0 {
		spans = append(spans, jsSinkLineSpan{start: topStart, end: lineCount})
	}
	return spans
}

func isReservedJSContainerIdent(name string) bool {
	switch name {
	case "", "req", "request", "res", "response", "module", "exports", "console", "JSON", "Math", "Object", "Array":
		return true
	default:
		return false
	}
}

func discoverJSNoSQLSinkCandidates(
	task *models.ScanTask,
	displayPath, file, content string,
	lines, executableLines, maskedLines []string,
	seen map[string]bool,
) []models.Finding {
	if len(lines) == 0 {
		return nil
	}
	spans := extractJSSinkLineSpans(displayPath, content, len(lines))

	var out []models.Finding
	chainedContinuation := make(map[int]bool)

	for _, span := range spans {
		tainted := make(map[string]jsNoSQLTaintOrigin)
		for ln := span.start; ln <= span.end; ln++ {
			execLine := executableLines[ln-1]
			if shouldSkipSinkDiscoveryLine(execLine) {
				continue
			}
			if m := jsDirectReqAssignRE.FindStringSubmatch(execLine); len(m) > 1 {
				id := strings.TrimSpace(m[1])
				if id != "" {
					tainted[id] = jsNoSQLTaintOrigin{name: id, line: ln, evidence: strings.TrimSpace(lines[ln-1])}
				}
				continue
			}
			if jsDestructStartRE.MatchString(execLine) {
				joined := execLine
				lastJoinLn := ln
				endJoin := min(span.end, ln+8)
				for k := ln + 1; k <= endJoin && !strings.Contains(joined, "}"); k++ {
					joined += " " + strings.TrimSpace(executableLines[k-1])
					lastJoinLn = k
				}
				if m := jsDestructReqSourceRE.FindStringSubmatch(joined); len(m) > 1 {
					evLn := ln
					if !strings.Contains(lines[ln-1], "req") && strings.Contains(lines[lastJoinLn-1], "req") {
						evLn = lastJoinLn
					}
					for _, id := range parseJSDestructuredIdentifiers(m[1]) {
						tainted[id] = jsNoSQLTaintOrigin{name: id, line: evLn, evidence: strings.TrimSpace(lines[evLn-1])}
					}
					continue
				}
			}
			if m := jsObjContainerAssignRE.FindStringSubmatch(execLine); len(m) > 2 {
				lhs := strings.TrimSpace(m[1])
				rhs := strings.TrimSpace(m[2])
				if !isReservedJSContainerIdent(lhs) {
					if _, exists := tainted[lhs]; !exists && (strings.Contains(rhs, "{") || strings.Contains(rhs, "RegExp") || strings.Contains(rhs, "Object.assign")) {
						braceDepth := strings.Count(maskedLines[ln-1], "{") - strings.Count(maskedLines[ln-1], "}")
						for k := ln + 1; k <= min(span.end, ln+8) && braceDepth > 0; k++ {
							rhs += " " + strings.TrimSpace(executableLines[k-1])
							braceDepth += strings.Count(maskedLines[k-1], "{") - strings.Count(maskedLines[k-1], "}")
						}
						if jsNoSQLDirectSourceRE.MatchString(rhs) {
							tainted[lhs] = jsNoSQLTaintOrigin{name: lhs, line: ln, evidence: strings.TrimSpace(lines[ln-1])}
						} else {
							for varName, origin := range tainted {
								if origin.line <= ln && jsQueryUsesTaintedFilterVar(rhs, varName) {
									tainted[lhs] = origin
									break
								}
							}
						}
					}
				}
			}
			if m := jsContainerMutateRE.FindStringSubmatch(execLine); len(m) > 1 {
				container := strings.TrimSpace(m[1])
				if !isReservedJSContainerIdent(container) {
					if _, exists := tainted[container]; !exists {
						stmt := strings.TrimSpace(execLine)
						pDepth := strings.Count(maskedLines[ln-1], "(") - strings.Count(maskedLines[ln-1], ")")
						bDepth := strings.Count(maskedLines[ln-1], "{") - strings.Count(maskedLines[ln-1], "}")
						for k := ln + 1; k <= min(span.end, ln+6) && (pDepth > 0 || bDepth > 0); k++ {
							stmt += " " + strings.TrimSpace(executableLines[k-1])
							pDepth += strings.Count(maskedLines[k-1], "(") - strings.Count(maskedLines[k-1], ")")
							bDepth += strings.Count(maskedLines[k-1], "{") - strings.Count(maskedLines[k-1], "}")
						}
						if jsNoSQLDirectSourceRE.MatchString(stmt) {
							tainted[container] = jsNoSQLTaintOrigin{name: container, line: ln, evidence: strings.TrimSpace(lines[ln-1])}
						} else {
							for varName, origin := range tainted {
								if origin.line <= ln && jsQueryUsesTaintedFilterVar(stmt, varName) {
									tainted[container] = origin
									break
								}
							}
						}
					}
				}
			}
		}

		for ln := span.start; ln <= span.end; ln++ {
			if chainedContinuation[ln] {
				continue
			}
			execLine := executableLines[ln-1]
			maskedLine := maskedLines[ln-1]
			if shouldSkipSinkDiscoveryLine(execLine) {
				continue
			}
			isReceiverQuery := jsNoSQLReceiverCallRE.MatchString(maskedLine) || jsNoSQLReceiverCallRE.MatchString(execLine)
			isStandaloneChain := !isReceiverQuery && (jsNoSQLChainStepRE.MatchString(maskedLine) || jsNoSQLChainStepRE.MatchString(execLine))
			if !isReceiverQuery && !isStandaloneChain {
				continue
			}

			windowLines := []string{strings.TrimSpace(execLine)}
			sourceLineInChain := 0
			if jsNoSQLDirectSourceRE.MatchString(execLine) {
				sourceLineInChain = ln
			}
			parenDepth := strings.Count(maskedLine, "(") - strings.Count(maskedLine, ")")
			for k := ln + 1; k <= min(span.end, ln+20); k++ {
				nextExec := strings.TrimSpace(executableLines[k-1])
				nextMasked := strings.TrimSpace(maskedLines[k-1])
				if parenDepth > 0 || strings.HasPrefix(nextExec, ".") {
					windowLines = append(windowLines, nextExec)
					if jsNoSQLChainStepRE.MatchString(nextMasked) || jsNoSQLChainStepRE.MatchString(nextExec) {
						chainedContinuation[k] = true
					}
					if sourceLineInChain == 0 && jsNoSQLDirectSourceRE.MatchString(nextExec) {
						sourceLineInChain = k
					}
					parenDepth += strings.Count(nextMasked, "(") - strings.Count(nextMasked, ")")
					continue
				}
				break
			}
			joinedCall := strings.Join(windowLines, " ")
			if jsArrayArrowCallback.MatchString(joinedCall) && !strings.Contains(joinedCall, "$where") {
				continue
			}
			filterExpr := extractNoSQLQueryFilterPortion(joinedCall)

			matchedSourceLine := 0
			matchedSourceName := ""
			matchedSourceEvidence := ""
			if sourceLineInChain > 0 && jsNoSQLDirectSourceRE.MatchString(filterExpr) {
				matchedSourceLine = sourceLineInChain
				matchedSourceName = "req.query/req.body"
				matchedSourceEvidence = strings.TrimSpace(lines[sourceLineInChain-1])
			} else {
				for varName, origin := range tainted {
					if origin.line > ln {
						continue
					}
					if jsQueryUsesTaintedFilterVar(filterExpr, varName) {
						if matchedSourceLine == 0 || origin.line < matchedSourceLine {
							matchedSourceLine = origin.line
							matchedSourceName = varName
							matchedSourceEvidence = origin.evidence
						}
					}
				}
			}
			if matchedSourceLine == 0 {
				continue
			}

			key := strings.ToLower(fmt.Sprintf("%s|%s|%d", "NoSQL Injection", displayPath, ln))
			if seen[key] {
				continue
			}
			seen[key] = true

			snippet, endLine := codeSnippet(lines, ln, 2)
			functionCode := hydratedSinkFunctionCode(displayPath, file, content, lines, ln)
			nodes := []sinkDiscoveryNode{
				{
					Role:     "source",
					Name:     matchedSourceName,
					FilePath: displayPath,
					Line:     matchedSourceLine,
					Evidence: truncateSinkEvidence(matchedSourceEvidence),
				},
			}
			if defLine, defEv := nearbySinkCue(lines, ln, sinkDefenseCuePattern); defLine > 0 && defLine != matchedSourceLine {
				nodes = append(nodes, sinkDiscoveryNode{
					Role:     "defense",
					Name:     "Nearby defense cue",
					FilePath: displayPath,
					Line:     defLine,
					Evidence: defEv,
				})
			}
			nodes = append(nodes, sinkDiscoveryNode{
				Role:     "sink",
				Name:     "NoSQL query sink",
				FilePath: displayPath,
				Line:     ln,
				Evidence: sinkLineEvidence(lines, ln),
			})
			nodesJSON, _ := json.Marshal(nodes)
			metadata, _ := json.Marshal(map[string]interface{}{
				"sink_semantics": map[string]interface{}{
					"call":    "mongoose_query",
					"reason":  "request_body_or_query_filter",
					"version": "sink-semantics-v3-executable-operations",
				},
			})
			rule := models.AuditRule{
				Name:     "NoSQL query sink",
				Category: "NoSQL Injection",
				Severity: "high",
				CWE:      "CWE-943",
			}
			out = append(out, models.Finding{
				ScanTaskID:         task.ID,
				ProjectID:          task.ProjectID,
				FilePath:           displayPath,
				LineNumber:         ln,
				EndLine:            endLine,
				Severity:           normalizeRuleSeverity("high"),
				Category:           "NoSQL Injection",
				Title:              "[Sink] NoSQL query sink",
				Scanner:            "sink_discovery",
				Description:        fmt.Sprintf("Sink discovery matched a NoSQL Injection candidate at %s:%d fed by request query/body input. Confirm only after proving reachability, controllability, and missing or bypassable schema/type defenses.", displayPath, ln),
				DataFlow:           defaultDataFlowDetailed("NoSQL Injection", "NoSQL query sink", displayPath, ln, content),
				CodeSnippet:        snippet,
				FunctionCode:       functionCode,
				FindingMetadata:    string(metadata),
				Suggestion:         findingSuggestion(rule),
				CWE:                "CWE-943",
				Status:             "open",
				Confidence:         0.65,
				VerificationStatus: "unverified",
				VerificationReason: "Sink discovery produced this as a candidate. Analyzer/Confirmer must verify the source-to-sink triad.",
				ChainNodes:         string(nodesJSON),
			})
		}
	}
	return out
}

func parseJSDestructuredIdentifiers(raw string) []string {
	var ids []string
	identRE := regexp.MustCompile(`^[A-Za-z_$][\w$]*$`)
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if eq := strings.Index(part, "="); eq >= 0 {
			part = strings.TrimSpace(part[:eq])
		}
		if colon := strings.Index(part, ":"); colon >= 0 {
			part = strings.TrimSpace(part[colon+1:])
		}
		part = strings.TrimSpace(strings.TrimPrefix(part, "..."))
		if identRE.MatchString(part) {
			ids = append(ids, part)
		}
	}
	return ids
}

func extractNoSQLQueryFilterPortion(callExpr string) string {
	var parts []string
	if m := jsNoSQLReceiverCallRE.FindStringSubmatch(callExpr); len(m) > 1 {
		args := callArgumentsForName(callExpr, m[1])
		if len(args) > 0 {
			parts = append(parts, args[0])
		}
	}
	for _, chainFn := range []string{"where", "equals"} {
		search := callExpr
		re := regexp.MustCompile(`(?i)\.\s*` + chainFn + `\s*\(`)
		for {
			loc := re.FindStringIndex(search)
			if len(loc) != 2 {
				break
			}
			sub := search[loc[0]+1:]
			if args := callArgumentsForName(sub, chainFn); len(args) > 0 {
				parts = append(parts, strings.Join(args, " , "))
			}
			search = search[loc[1]:]
		}
	}
	if len(parts) == 0 {
		return callExpr
	}
	return strings.Join(parts, " ; ")
}

func jsQueryUsesTaintedFilterVar(callExpr, varName string) bool {
	escaped := regexp.QuoteMeta(varName)
	coercedRE := regexp.MustCompile(`(?i)\b(?:String|Number|parseInt|parseFloat|Boolean|ObjectId)\s*\(\s*` + escaped + `\s*\)`)
	if coercedRE.MatchString(callExpr) {
		return false
	}
	patterns := []*regexp.Regexp{
		regexp.MustCompile(`:\s*` + escaped + `\b`),
		regexp.MustCompile(`\[\s*` + escaped + `\s*\]\s*:`),
		regexp.MustCompile(`\.\.\.\s*` + escaped + `\b`),
		regexp.MustCompile(`(?i)\bnew\s+RegExp\s*\(\s*` + escaped + `\b`),
		regexp.MustCompile(`\{\s*(?:[^{}]*,\s*)?` + escaped + `\s*(?:,|\})`),
		regexp.MustCompile(`(?i)\.(?:where|equals|find|findOne|findById|countDocuments|deleteOne|deleteMany)\s*\(\s*` + escaped + `\s*(?:,|\))`),
	}
	for _, re := range patterns {
		if re.MatchString(callExpr) {
			return true
		}
	}
	return false
}

var (
	jsLimitAssignFromQueryRE = regexp.MustCompile(`(?i)^\s*(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*([^;]*\b(?:parseInt|Number)\s*\(\s*(?:req|request)\.query\.[A-Za-z_$][\w$]*[^;]*|(?:\+\s*)?(?:req|request)\.query\.[A-Za-z_$][\w$]*[^;]*)`)
	jsDirectLimitCallRE      = regexp.MustCompile(`(?i)\.\s*limit\s*\(\s*(?:(?:parseInt|Number)\s*\(\s*|\+\s*)?(?:req|request)\.query\.[A-Za-z_$][\w$]*`)
	jsCatchBlockHeaderRE     = regexp.MustCompile(`\bcatch\s*\(\s*([A-Za-z_$][\w$]*)\s*\)\s*\{`)
	jsErrorResponseCallRE    = regexp.MustCompile(`(?i)\b(?:res|response)\s*\.\s*(?:status\s*\(\s*[45]\d{2}\s*\)\s*\.\s*)?(?:json|jsonp|send)\s*\(`)
)

func jsHasUpperBoundCap(region, varName string) bool {
	escaped := regexp.QuoteMeta(varName)
	if strings.Contains(region, "Math.min") {
		minAssignRE := regexp.MustCompile(`\b` + escaped + `\s*=\s*[^;]*\bMath\s*\.\s*min\s*\(`)
		minUseRE := regexp.MustCompile(`\bMath\s*\.\s*min\s*\([^;]*\b` + escaped + `\b`)
		if minAssignRE.MatchString(region) || minUseRE.MatchString(region) {
			return true
		}
	}
	capPatterns := []*regexp.Regexp{
		regexp.MustCompile(`\b` + escaped + `\s*(?:>|>=|<|<=)\s*[1-9]\d*`),
		regexp.MustCompile(`\b[1-9]\d*\s*(?:>|>=|<|<=)\s*` + escaped + `\b`),
		regexp.MustCompile(`(?i)\bclamp\s*\(\s*` + escaped + `\b`),
	}
	for _, re := range capPatterns {
		if re.MatchString(region) {
			return true
		}
	}
	return false
}

func discoverJSUnboundedLimitCandidates(
	task *models.ScanTask,
	displayPath, file, content string,
	lines, executableLines, maskedLines []string,
	seen map[string]bool,
) []models.Finding {
	if len(lines) == 0 || task == nil {
		return nil
	}
	spans := extractJSSinkLineSpans(displayPath, content, len(lines))
	var out []models.Finding

	emit := func(anchorLine, sourceLine, sinkLine int, sourceName string) {
		key := strings.ToLower(fmt.Sprintf("%s|%s|%d", "Resource Exhaustion", displayPath, anchorLine))
		if seen[key] {
			return
		}
		seen[key] = true
		snippet, endLine := codeSnippet(lines, anchorLine, 2)
		functionCode := hydratedSinkFunctionCode(displayPath, file, content, lines, anchorLine)
		nodes := []sinkDiscoveryNode{
			{
				Role:     "source",
				Name:     sourceName,
				FilePath: displayPath,
				Line:     sourceLine,
				Evidence: sinkLineEvidence(lines, sourceLine),
			},
			{
				Role:     "sink",
				Name:     "Unbounded query .limit()",
				FilePath: displayPath,
				Line:     sinkLine,
				Evidence: sinkLineEvidence(lines, sinkLine),
			},
		}
		nodesJSON, _ := json.Marshal(nodes)
		metadata, _ := json.Marshal(map[string]interface{}{
			"sink_semantics": map[string]interface{}{
				"call":    "query_limit",
				"reason":  "unbounded_request_query_limit",
				"version": "sink-semantics-v3-executable-operations",
			},
		})
		rule := models.AuditRule{
			Name:     "Unbounded query limit from request",
			Category: "Resource Exhaustion",
			Severity: "medium",
			CWE:      "CWE-770",
		}
		out = append(out, models.Finding{
			ScanTaskID:         task.ID,
			ProjectID:          task.ProjectID,
			FilePath:           displayPath,
			LineNumber:         anchorLine,
			EndLine:            endLine,
			Severity:           normalizeRuleSeverity("medium"),
			Category:           "Resource Exhaustion",
			Title:              "[Sink] Unbounded query limit from request",
			Scanner:            "sink_discovery",
			Description:        fmt.Sprintf("Sink discovery matched a Resource Exhaustion (CWE-770) candidate at %s:%d where request query pagination size flows into .limit() without an upper-bound cap.", displayPath, anchorLine),
			DataFlow:           defaultDataFlowDetailed("Resource Exhaustion", "Unbounded query limit from request", displayPath, anchorLine, content),
			CodeSnippet:        snippet,
			FunctionCode:       functionCode,
			FindingMetadata:    string(metadata),
			Suggestion:         findingSuggestion(rule),
			CWE:                "CWE-770",
			Status:             "open",
			Confidence:         0.64,
			VerificationStatus: "unverified",
			VerificationReason: "Sink discovery produced this as a candidate. Analyzer/Confirmer must verify reachability and absence of upper-bound enforcement.",
			ChainNodes:         string(nodesJSON),
		})
	}

	for _, span := range spans {
		limitVars := make(map[string]int)
		for ln := span.start; ln <= span.end; ln++ {
			execLine := executableLines[ln-1]
			if shouldSkipSinkDiscoveryLine(execLine) {
				continue
			}
			if m := jsLimitAssignFromQueryRE.FindStringSubmatch(execLine); len(m) > 2 {
				varName := strings.TrimSpace(m[1])
				rhs := m[2]
				isParsed := strings.Contains(rhs, "parseInt") || strings.Contains(rhs, "Number") || strings.Contains(strings.TrimSpace(rhs), "+req")
				isLimitNamed := strings.EqualFold(varName, "limit") || strings.EqualFold(varName, "pagesize") || strings.EqualFold(varName, "perpage")
				if varName != "" && (isParsed || isLimitNamed) && !jsHasUpperBoundCap(execLine, varName) {
					limitVars[varName] = ln
				}
			}
			if jsDestructStartRE.MatchString(execLine) {
				joined := execLine
				endJoin := min(span.end, ln+8)
				for k := ln + 1; k <= endJoin && !strings.Contains(joined, "}"); k++ {
					joined += " " + strings.TrimSpace(executableLines[k-1])
				}
				if m := jsDestructReqSourceRE.FindStringSubmatch(joined); len(m) > 2 && strings.EqualFold(m[2], "query") {
					for _, id := range parseJSDestructuredIdentifiers(m[1]) {
						if strings.EqualFold(id, "limit") || strings.EqualFold(id, "pagesize") || strings.EqualFold(id, "perpage") {
							if _, exists := limitVars[id]; !exists {
								limitVars[id] = ln
							}
						}
					}
				}
			}
		}

		for ln := span.start; ln <= span.end; ln++ {
			execLine := executableLines[ln-1]
			if shouldSkipSinkDiscoveryLine(execLine) || !strings.Contains(execLine, ".limit") {
				continue
			}
			if jsDirectLimitCallRE.MatchString(execLine) && !strings.Contains(execLine, "Math.min") {
				emit(ln, ln, ln, "req.query")
				continue
			}
			for varName, sourceLn := range limitVars {
				if sourceLn > ln {
					continue
				}
				escaped := regexp.QuoteMeta(varName)
				limitVarCallRE := regexp.MustCompile(`\.\s*limit\s*\(\s*(?:(?:parseInt|Number)\s*\(\s*|\+\s*)?` + escaped + `\b`)
				if !limitVarCallRE.MatchString(execLine) {
					continue
				}
				windowRegion := strings.Join(executableLines[sourceLn-1:ln], "\n")
				if jsHasUpperBoundCap(windowRegion, varName) {
					continue
				}
				_ = maskedLines
				emit(sourceLn, sourceLn, ln, varName)
				break
			}
		}
	}
	return out
}

func jsResponseExposesRawErrorObject(callText, errVar string) bool {
	escaped := regexp.QuoteMeta(errVar)
	patterns := []*regexp.Regexp{
		regexp.MustCompile(`(?:^|[{,])\s*[A-Za-z_$][\w$]*\s*:\s*` + escaped + `\s*(?:[,}]|$)`),
		regexp.MustCompile(`(?:^|[{,])\s*` + escaped + `\s*(?:[,}]|$)`),
		regexp.MustCompile(`(?i)\b(?:json|jsonp|send)\s*\(\s*` + escaped + `\s*\)`),
		regexp.MustCompile(`\b` + escaped + `\s*\.\s*stack\b`),
	}
	for _, re := range patterns {
		if re.MatchString(callText) {
			return true
		}
	}
	return false
}

func discoverJSRawErrorExposureCandidates(
	task *models.ScanTask,
	displayPath, file, content string,
	lines, executableLines, maskedLines []string,
	seen map[string]bool,
) []models.Finding {
	if len(lines) == 0 || task == nil {
		return nil
	}
	var out []models.Finding
	for ln := 1; ln <= len(lines); ln++ {
		execLine := executableLines[ln-1]
		if shouldSkipSinkDiscoveryLine(execLine) {
			continue
		}
		m := jsCatchBlockHeaderRE.FindStringSubmatch(execLine)
		if len(m) < 2 {
			continue
		}
		errVar := strings.TrimSpace(m[1])
		if errVar == "" {
			continue
		}
		catchIdx := strings.Index(maskedLines[ln-1], "catch")
		headerTail := maskedLines[ln-1]
		if catchIdx >= 0 {
			headerTail = headerTail[catchIdx:]
		}
		braceDepth := strings.Count(headerTail, "{") - strings.Count(headerTail, "}")
		if braceDepth <= 0 {
			braceDepth = 1
		}
		catchEnd := ln
		for k := ln + 1; k <= min(len(lines), ln+60) && braceDepth > 0; k++ {
			braceDepth += strings.Count(maskedLines[k-1], "{") - strings.Count(maskedLines[k-1], "}")
			catchEnd = k
		}

		for respLn := ln; respLn <= catchEnd; respLn++ {
			respExec := executableLines[respLn-1]
			if shouldSkipSinkDiscoveryLine(respExec) || !jsErrorResponseCallRE.MatchString(respExec) {
				continue
			}
			callText := strings.TrimSpace(respExec)
			pDepth := strings.Count(maskedLines[respLn-1], "(") - strings.Count(maskedLines[respLn-1], ")")
			callEnd := respLn
			for k := respLn + 1; k <= min(catchEnd, respLn+15) && pDepth > 0; k++ {
				callText += " " + strings.TrimSpace(executableLines[k-1])
				pDepth += strings.Count(maskedLines[k-1], "(") - strings.Count(maskedLines[k-1], ")")
				callEnd = k
			}
			if !jsResponseExposesRawErrorObject(callText, errVar) {
				respLn = callEnd
				continue
			}
			key := strings.ToLower(fmt.Sprintf("%s|%s|%d", "Information Exposure", displayPath, respLn))
			if seen[key] {
				respLn = callEnd
				continue
			}
			seen[key] = true
			snippet, endLine := codeSnippet(lines, respLn, 3)
			if callEnd > endLine {
				endLine = callEnd
			}
			functionCode := hydratedSinkFunctionCode(displayPath, file, content, lines, respLn)
			nodes := []sinkDiscoveryNode{
				{
					Role:     "source",
					Name:     errVar,
					FilePath: displayPath,
					Line:     ln,
					Evidence: sinkLineEvidence(lines, ln),
				},
				{
					Role:     "sink",
					Name:     "Raw error HTTP response",
					FilePath: displayPath,
					Line:     respLn,
					Evidence: sinkLineEvidence(lines, respLn),
				},
			}
			nodesJSON, _ := json.Marshal(nodes)
			metadata, _ := json.Marshal(map[string]interface{}{
				"sink_semantics": map[string]interface{}{
					"call":    "express_error_json",
					"reason":  "raw_exception_object_serialized",
					"version": "sink-semantics-v3-executable-operations",
				},
			})
			rule := models.AuditRule{
				Name:     "Raw exception object exposed in HTTP response",
				Category: "Information Exposure",
				Severity: "medium",
				CWE:      "CWE-209",
			}
			out = append(out, models.Finding{
				ScanTaskID:         task.ID,
				ProjectID:          task.ProjectID,
				FilePath:           displayPath,
				LineNumber:         respLn,
				EndLine:            endLine,
				Severity:           normalizeRuleSeverity("medium"),
				Category:           "Information Exposure",
				Title:              "[Sink] Raw exception object exposed in HTTP response",
				Scanner:            "sink_discovery",
				Description:        fmt.Sprintf("Sink discovery matched an Information Exposure (CWE-209) candidate at %s:%d where caught exception object %q is serialized directly into the HTTP response.", displayPath, respLn, errVar),
				DataFlow:           defaultDataFlowDetailed("Information Exposure", "Raw exception object exposed in HTTP response", displayPath, respLn, content),
				CodeSnippet:        snippet,
				FunctionCode:       functionCode,
				FindingMetadata:    string(metadata),
				Suggestion:         findingSuggestion(rule),
				CWE:                "CWE-209",
				Status:             "open",
				Confidence:         0.65,
				VerificationStatus: "unverified",
				VerificationReason: "Sink discovery produced this as a candidate. Analyzer/Confirmer must verify reachability and whether internal error details leak to clients.",
				ChainNodes:         string(nodesJSON),
			})
			respLn = callEnd
		}
	}
	return out
}
