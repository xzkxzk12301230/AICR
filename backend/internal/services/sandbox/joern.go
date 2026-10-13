package sandbox

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Joern builds a code property graph and answers interprocedural
// reachability questions that pattern scanners and per-file prompts miss
// (source in a controller, sink three calls away in a DAO). It is optional:
// the sandbox image installs it only with INSTALL_JOERN=true and scans run it
// only when AICR_JOERN_ENABLED=true or the task asks for it. Every flow it
// reports is a candidate for LLM verification, never a verdict.

//go:embed joern_taint_flows.sc
var joernTaintFlowScript string

const (
	joernOutputBegin       = "AICR_JOERN_BEGIN"
	joernOutputEnd         = "AICR_JOERN_END"
	joernMissingMarker     = "AICR_JOERN_MISSING"
	joernScriptDelimiter   = "AICR_JOERN_SCRIPT_EOF"
	defaultJoernHeap       = "2g"
	defaultJoernTimeoutSec = 1200
	defaultJoernMaxFlows   = 200
	maxJoernPathNodes      = 12
)

var joernHeapPattern = regexp.MustCompile(`^[1-9][0-9]{0,4}[mMgG]$`)

// JoernEnabledByEnvironment reports the deployment-level opt-in.
func JoernEnabledByEnvironment() bool {
	value := strings.ToLower(strings.TrimSpace(os.Getenv("AICR_JOERN_ENABLED")))
	return value == "1" || value == "true" || value == "yes"
}

func joernTimeoutSeconds(timeout int) int {
	if timeout > 0 {
		return timeout
	}
	if value, err := strconv.Atoi(strings.TrimSpace(os.Getenv("AICR_JOERN_TIMEOUT_SECONDS"))); err == nil && value > 0 {
		return value
	}
	return defaultJoernTimeoutSec
}

func joernCommand(heap string, maxFlows int) string {
	if !joernHeapPattern.MatchString(heap) {
		heap = defaultJoernHeap
	}
	if maxFlows <= 0 || maxFlows > 5000 {
		maxFlows = defaultJoernMaxFlows
	}
	// The workspace is mounted read-only; Joern keeps its CPG workspace under
	// the current directory, so it runs from /tmp.
	return strings.Join([]string{
		"command -v joern >/dev/null 2>&1 || { echo '" + joernMissingMarker + "'; exit 127; }",
		"mkdir -p /tmp/aicr-joern && cd /tmp/aicr-joern",
		"cat > taint.sc <<'" + joernScriptDelimiter + "'\n" + joernTaintFlowScript + "\n" + joernScriptDelimiter,
		fmt.Sprintf("JAVA_OPTS=-Djava.io.tmpdir=/tmp joern -J-Xmx%s --script taint.sc --param inputPath=/workspace --param outFile=/tmp/aicr-joern/flows.json --param maxFlows=%d >/tmp/aicr-joern/joern.log 2>&1 || { tail -c 4000 /tmp/aicr-joern/joern.log; exit 1; }", heap, maxFlows),
		"echo '" + joernOutputBegin + "'; cat /tmp/aicr-joern/flows.json; echo; echo '" + joernOutputEnd + "'",
	}, "\n")
}

// RunJoern exports interprocedural taint flows for the whole repository.
func (t *ExternalTools) RunJoern(ctx context.Context, projectRoot string, timeout int) ToolScanResult {
	heap := firstNonEmptyString(strings.TrimSpace(os.Getenv("AICR_JOERN_HEAP")), defaultJoernHeap)
	maxFlows, _ := strconv.Atoi(strings.TrimSpace(os.Getenv("AICR_JOERN_MAX_FLOWS")))
	result := t.manager.ExecuteToolCommand(ctx, joernCommand(heap, maxFlows), projectRoot, nil, joernTimeoutSeconds(timeout), "none")
	return parseJoernResult(result)
}

type joernFlowNode struct {
	Code   string `json:"code"`
	File   string `json:"file"`
	Line   int    `json:"line"`
	Method string `json:"method"`
}

type joernFlow struct {
	Category string          `json:"category"`
	Path     []joernFlowNode `json:"path"`
}

var joernCategoryPresentation = map[string]struct {
	title, cwe, severity string
}{
	"sql_injection":     {"跨过程 SQL 注入候选（Joern 数据流）", "CWE-89", "high"},
	"command_injection": {"跨过程命令注入候选（Joern 数据流）", "CWE-78", "critical"},
	"path_traversal":    {"跨过程路径遍历候选（Joern 数据流）", "CWE-22", "high"},
	"ssrf":              {"跨过程 SSRF 候选（Joern 数据流）", "CWE-918", "high"},
	"deserialization":   {"跨过程不安全反序列化候选（Joern 数据流）", "CWE-502", "critical"},
	"xss":               {"跨过程 XSS 候选（Joern 数据流）", "CWE-79", "medium"},
}

func joernRelativePath(file string) string {
	file = strings.ReplaceAll(strings.TrimSpace(file), "\\", "/")
	file = strings.TrimPrefix(file, "/workspace/")
	file = strings.TrimPrefix(file, "./")
	if strings.HasPrefix(file, "/") || strings.Contains(file, "..") || file == "" || strings.HasPrefix(file, "<") {
		return ""
	}
	return file
}

func parseJoernResult(result ExecutionResult) ToolScanResult {
	scan := ToolScanResult{Tool: "joern", Success: result.Success, RawOutput: retainToolOutput(result.Stdout)}
	if strings.Contains(result.Stdout, joernMissingMarker) {
		scan.Success = false
		scan.Error = "沙箱镜像未安装 Joern（构建时设置 INSTALL_JOERN=true）"
		return scan
	}
	begin := strings.Index(result.Stdout, joernOutputBegin)
	end := strings.LastIndex(result.Stdout, joernOutputEnd)
	if !result.Success || begin < 0 || end <= begin {
		scan.Success = false
		scan.Error = fmt.Sprintf("Joern 执行失败 (exit=%d): %s", result.ExitCode, strings.TrimSpace(firstNonEmptyString(result.Error, lastBytes(result.Stdout, 2000), lastBytes(result.Stderr, 2000))))
		return scan
	}
	var flows []joernFlow
	if err := json.Unmarshal([]byte(strings.TrimSpace(result.Stdout[begin+len(joernOutputBegin):end])), &flows); err != nil {
		scan.Success = false
		scan.Error = "Joern 输出不是有效 JSON：" + err.Error()
		return scan
	}
	scan.Findings = joernFlowsToFindings(flows)
	return scan
}

func lastBytes(value string, limit int) string {
	if len(value) <= limit {
		return value
	}
	return value[len(value)-limit:]
}

// joernFlowsToFindings keeps one candidate per (category, source, sink):
// Joern returns every path variant between the same endpoints.
func joernFlowsToFindings(flows []joernFlow) []ToolFinding {
	seen := map[string]bool{}
	var findings []ToolFinding
	for _, flow := range flows {
		presentation, ok := joernCategoryPresentation[flow.Category]
		if !ok || len(flow.Path) < 2 {
			continue
		}
		nodes := make([]joernFlowNode, 0, len(flow.Path))
		for _, node := range flow.Path {
			node.File = joernRelativePath(node.File)
			if node.File == "" || node.Line <= 0 {
				continue
			}
			if n := len(nodes); n > 0 && nodes[n-1].File == node.File && nodes[n-1].Line == node.Line {
				continue // several CPG nodes on one statement
			}
			nodes = append(nodes, node)
		}
		if len(nodes) < 2 {
			continue
		}
		source, sink := nodes[0], nodes[len(nodes)-1]
		key := fmt.Sprintf("%s|%s:%d|%s:%d", flow.Category, source.File, source.Line, sink.File, sink.Line)
		if seen[key] {
			continue
		}
		seen[key] = true
		findings = append(findings, ToolFinding{
			Tool: "joern", FindingType: "taint_flow", RuleID: "joern-taint-" + flow.Category,
			Title: presentation.title, Severity: presentation.severity, CWE: presentation.cwe,
			FilePath: sink.File, LineNumber: sink.Line, CodeSnippet: strings.TrimSpace(sink.Code),
			Message:  fmt.Sprintf("Joern 发现从 %s:%d（%s）到 %s:%d（%s）的跨过程数据流，需复核中间是否存在有效防御。", source.File, source.Line, source.Method, sink.File, sink.Line, sink.Method),
			DataFlow: renderJoernDataFlow(nodes),
		})
	}
	sort.SliceStable(findings, func(i, j int) bool {
		if findings[i].FilePath != findings[j].FilePath {
			return findings[i].FilePath < findings[j].FilePath
		}
		return findings[i].LineNumber < findings[j].LineNumber
	})
	return findings
}

// renderJoernDataFlow writes the path in the Source/Propagation/Sink format,
// eliding the middle of very long paths but always keeping both endpoints.
func renderJoernDataFlow(nodes []joernFlowNode) string {
	if len(nodes) > maxJoernPathNodes {
		head := nodes[:maxJoernPathNodes/2]
		tail := nodes[len(nodes)-maxJoernPathNodes/2:]
		nodes = append(append(append([]joernFlowNode(nil), head...), joernFlowNode{Code: fmt.Sprintf("…（省略 %d 个中间节点）", len(nodes)-maxJoernPathNodes)}), tail...)
	}
	parts := make([]string, 0, len(nodes))
	for i, node := range nodes {
		role := "Propagation"
		switch i {
		case 0:
			role = "Source"
		case len(nodes) - 1:
			role = "Sink"
		}
		if node.File == "" {
			parts = append(parts, "Propagation: "+node.Code)
			continue
		}
		code := strings.Join(strings.Fields(node.Code), " ")
		if len(code) > 200 {
			code = code[:200] + "…"
		}
		parts = append(parts, fmt.Sprintf("%s: %s in %s (%s:%d)", role, code, firstNonEmptyString(node.Method, "<unknown>"), node.File, node.Line))
	}
	return strings.Join(parts, " → ")
}
