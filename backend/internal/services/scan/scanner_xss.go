package scan

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/aicr/platform/internal/models"
)

type javaReflectedXSSFlow struct {
	SourceVariable string
	SinkVariable   string
	SourceLine     int
	SinkLine       int
	SourceEvidence string
	SinkEvidence   string
	Propagations   []sinkDiscoveryNode
}

var javaServletSourceAssignmentPattern = regexp.MustCompile(`(?i)\b(?:String|Object|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*[A-Za-z_$][A-Za-z0-9_$.]*\s*\.\s*(?:getParameter|getHeader|getQueryString)\s*\(`)
var javaWriterAssignmentPattern = regexp.MustCompile(`(?i)\b(?:PrintWriter|Writer)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*[A-Za-z_$][A-Za-z0-9_$.]*\s*\.\s*getWriter\s*\(\s*\)`)
var javaSimpleAssignmentPattern = regexp.MustCompile(`(?i)\b(?:String|Object|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(.+);\s*$`)
var javaHTMLSanitizerPattern = regexp.MustCompile(`(?i)(?:Encode\.(?:forHtml|forHtmlAttribute|forJavaScript)|encodeForHTML|htmlEscape|escapeHtml|Jsoup\.clean|sanitize)\s*\(`)
var javaDirectResponseWriterPattern = regexp.MustCompile(`(?i)\b[A-Za-z_$][A-Za-z0-9_$.]*\s*\.\s*getWriter\s*\(\s*\)\s*\.\s*(?:print|println|write|printf|format)\s*\(`)

func discoverJavaReflectedXSSCandidates(task *models.ScanTask, rootPath string, files []string) []models.Finding {
	if task == nil {
		return nil
	}
	findings := make([]models.Finding, 0)
	seenFunctions := make(map[string]bool)
	for _, file := range files {
		if !strings.EqualFold(filepath.Ext(file), ".java") {
			continue
		}
		raw, reason := readAuditableSource(file)
		if reason != "" || len(raw) == 0 {
			continue
		}
		fileLines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
		for index, line := range fileLines {
			if !javaServletSourceAssignmentPattern.MatchString(line) {
				continue
			}
			functionCode, functionStart := functionCodeForFindingWithStart(file, index+1)
			key := fmt.Sprintf("%s:%d", file, functionStart)
			if functionCode == "" || seenFunctions[key] {
				continue
			}
			seenFunctions[key] = true
			flows := javaReflectedXSSFlows(functionCode)
			for _, flow := range flows {
				sinkLine := functionStart + flow.SinkLine - 1
				snippet, endLine := codeSnippet(fileLines, sinkLine, 2)
				displayPath := relativeDisplayPath(rootPath, file)
				nodes := []sinkDiscoveryNode{{Role: "source", Name: flow.SourceVariable, FilePath: displayPath, Line: functionStart + flow.SourceLine - 1, Evidence: flow.SourceEvidence}}
				for _, node := range flow.Propagations {
					node.FilePath = displayPath
					node.Line += functionStart - 1
					nodes = append(nodes, node)
				}
				nodes = append(nodes, sinkDiscoveryNode{Role: "sink", Name: "PrintWriter output", FilePath: displayPath, Line: sinkLine, Evidence: flow.SinkEvidence})
				chainJSON, _ := json.Marshal(nodes)
				findings = append(findings, models.Finding{
					ScanTaskID: task.ID, ProjectID: task.ProjectID,
					FilePath: displayPath, LineNumber: sinkLine, EndLine: endLine,
					Severity: "high", Dimension: "security", Category: "XSS", CWE: "CWE-79",
					Title: "反射型 XSS - Servlet 输出未编码", Scanner: "rule:xss_reflected_dataflow",
					Description: fmt.Sprintf("请求输入变量 %s 未经上下文编码即写入 HTML 响应，可造成反射型跨站脚本。", flow.SourceVariable),
					DataFlow:    fmt.Sprintf("Source: %s at %s:%d -> Sink: %s at %s:%d", flow.SourceEvidence, displayPath, functionStart+flow.SourceLine-1, flow.SinkEvidence, displayPath, sinkLine),
					CodeSnippet: snippet, FunctionCode: functionCode,
					Suggestion: "在写入 HTML 响应时使用与输出上下文匹配的编码器；不要依赖前端输入校验。",
					FixCode:    sourceDerivedFixCode("XSS CWE-79", functionCode),
					POC:        defaultPOC("XSS", "Reflected XSS", displayPath, sinkLine),
					Status:     "open", Confidence: 0.88, VerificationStatus: "unverified",
					VerificationReason: "Deterministic Java source-to-sink analysis found an unencoded request parameter in a servlet HTML output call.",
					ChainNodes:         string(chainJSON),
				})
			}
		}
	}
	return findings
}

func javaReflectedXSSFlows(functionCode string) []javaReflectedXSSFlow {
	lines := strings.Split(strings.ReplaceAll(strings.TrimSpace(functionCode), "\r\n", "\n"), "\n")
	writers := make(map[string]bool)
	for _, line := range lines {
		for _, match := range javaWriterAssignmentPattern.FindAllStringSubmatch(line, -1) {
			if len(match) > 1 {
				writers[match[1]] = true
			}
		}
	}

	flows := make([]javaReflectedXSSFlow, 0)
	for sourceIndex, line := range lines {
		match := javaServletSourceAssignmentPattern.FindStringSubmatch(line)
		if len(match) < 2 {
			continue
		}
		sourceName := match[1]
		tainted := map[string]bool{sourceName: true}
		propagationByName := make(map[string]sinkDiscoveryNode)
		for pass := 0; pass < 4; pass++ {
			changed := false
			for lineIndex, candidate := range lines {
				assignment := javaSimpleAssignmentPattern.FindStringSubmatch(strings.TrimSpace(candidate))
				if len(assignment) < 3 || tainted[assignment[1]] || javaHTMLSanitizerPattern.MatchString(assignment[2]) {
					continue
				}
				for name := range tainted {
					if javaLineContainsIdentifier(assignment[2], name) {
						tainted[assignment[1]] = true
						propagationByName[assignment[1]] = sinkDiscoveryNode{Role: "propagation", Name: assignment[1], Line: lineIndex + 1, Evidence: strings.TrimSpace(candidate)}
						changed = true
						break
					}
				}
			}
			if !changed {
				break
			}
		}

		taintedNames := make([]string, 0, len(tainted))
		for name := range tainted {
			taintedNames = append(taintedNames, name)
		}
		sort.Strings(taintedNames)
		for sinkIndex := sourceIndex; sinkIndex < len(lines); sinkIndex++ {
			candidate := lines[sinkIndex]
			if javaHTMLSanitizerPattern.MatchString(candidate) || !javaServletOutputSinkLine(candidate, writers) {
				continue
			}
			for _, name := range taintedNames {
				if !javaLineContainsIdentifier(candidate, name) {
					continue
				}
				propagations := make([]sinkDiscoveryNode, 0, len(propagationByName))
				for _, node := range propagationByName {
					propagations = append(propagations, node)
				}
				sort.Slice(propagations, func(i, j int) bool { return propagations[i].Line < propagations[j].Line })
				flows = append(flows, javaReflectedXSSFlow{
					SourceVariable: sourceName, SinkVariable: name,
					SourceLine: sourceIndex + 1, SinkLine: sinkIndex + 1,
					SourceEvidence: strings.TrimSpace(line), SinkEvidence: strings.TrimSpace(candidate),
					Propagations: propagations,
				})
				break
			}
			if len(flows) > 0 && flows[len(flows)-1].SourceLine == sourceIndex+1 {
				break
			}
		}
	}
	return flows
}

func javaServletOutputSinkLine(line string, writerNames map[string]bool) bool {
	if javaDirectResponseWriterPattern.MatchString(line) {
		return true
	}
	for name := range writerNames {
		pattern := regexp.MustCompile(`(^|[;{}]\s*)` + regexp.QuoteMeta(name) + `\s*\.\s*(?:print|println|write|printf|format)\s*\(`)
		if pattern.MatchString(strings.TrimSpace(line)) {
			return true
		}
	}
	return false
}

func javaLineContainsIdentifier(line, identifier string) bool {
	return regexp.MustCompile(`(^|[^A-Za-z0-9_$])` + regexp.QuoteMeta(identifier) + `([^A-Za-z0-9_$]|$)`).MatchString(line)
}
