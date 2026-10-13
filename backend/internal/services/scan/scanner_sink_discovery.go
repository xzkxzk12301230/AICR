package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/aicr/platform/internal/models"
	"gorm.io/gorm"
)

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
				functionCode, _ := functionCodeFromSourceLines(file, lines, lineNumber)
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
