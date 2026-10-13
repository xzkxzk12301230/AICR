package sandbox

// Regression cases recorded on 2026-10-13 (formerly joern_1013_test.go).

import (
	"strings"
	"testing"
)

func TestParseJoernResultBuildsDeduplicatedFlowCandidates(t *testing.T) {
	stdout := "noise\n" + joernOutputBegin + `
[{"category":"sql_injection","path":[
  {"code":"request.getParameter(\"id\")","file":"/workspace/src/main/java/app/UserController.java","line":12,"method":"get"},
  {"code":"id","file":"/workspace/src/main/java/app/UserController.java","line":12,"method":"get"},
  {"code":"service.find(id)","file":"/workspace/src/main/java/app/UserController.java","line":13,"method":"get"},
  {"code":"stmt.executeQuery(\"select * from u where id=\" + id)","file":"/workspace/src/main/java/app/UserDao.java","line":30,"method":"find"}]},
 {"category":"sql_injection","path":[
  {"code":"request.getParameter(\"id\")","file":"/workspace/src/main/java/app/UserController.java","line":12,"method":"get"},
  {"code":"stmt.executeQuery(q)","file":"/workspace/src/main/java/app/UserDao.java","line":30,"method":"find"}]},
 {"category":"unknown","path":[{"code":"a","file":"a.java","line":1},{"code":"b","file":"a.java","line":2}]},
 {"category":"xss","path":[{"code":"x","file":"<empty>","line":0,"method":""}]}]
` + joernOutputEnd + "\n"
	result := parseJoernResult(ExecutionResult{Success: true, Stdout: stdout})
	if !result.Success || result.Error != "" {
		t.Fatalf("result=%+v", result)
	}
	if len(result.Findings) != 1 {
		t.Fatalf("path variants between the same endpoints collapse; unknown categories and node-less flows drop: %+v", result.Findings)
	}
	finding := result.Findings[0]
	if finding.Tool != "joern" || finding.FilePath != "src/main/java/app/UserDao.java" || finding.LineNumber != 30 || finding.CWE != "CWE-89" || finding.FindingType != "taint_flow" {
		t.Fatalf("finding anchored at the sink with workspace-relative path: %+v", finding)
	}
	if !strings.HasPrefix(finding.DataFlow, "Source: request.getParameter(\"id\") in get (src/main/java/app/UserController.java:12)") ||
		!strings.Contains(finding.DataFlow, "→ Propagation: service.find(id)") || !strings.Contains(finding.DataFlow, "→ Sink: stmt.executeQuery") {
		t.Fatalf("data flow uses the Source/Propagation/Sink format: %s", finding.DataFlow)
	}
	if strings.Count(finding.DataFlow, "UserController.java:12") != 1 {
		t.Fatal("several CPG nodes on one statement render once")
	}
}

func TestParseJoernResultFailures(t *testing.T) {
	if result := parseJoernResult(ExecutionResult{Success: false, ExitCode: 127, Stdout: joernMissingMarker}); result.Success || !strings.Contains(result.Error, "INSTALL_JOERN") {
		t.Fatalf("missing Joern explains how to install it: %+v", result)
	}
	if result := parseJoernResult(ExecutionResult{Success: false, ExitCode: 1, Stdout: "java.lang.OutOfMemoryError"}); result.Success || !strings.Contains(result.Error, "OutOfMemoryError") {
		t.Fatalf("failures keep the log tail: %+v", result)
	}
	if result := parseJoernResult(ExecutionResult{Success: true, Stdout: joernOutputBegin + "{broken" + joernOutputEnd}); result.Success {
		t.Fatal("invalid JSON is a failure, not zero findings")
	}
}

func TestJoernCommandIsSafe(t *testing.T) {
	command := joernCommand("4g; rm -rf /", 99999)
	if strings.Contains(command, "rm -rf") || !strings.Contains(command, "-J-Xmx"+defaultJoernHeap) || !strings.Contains(command, "maxFlows=200") {
		t.Fatalf("heap and flow cap are validated: %s", command)
	}
	if strings.Count(joernTaintFlowScript, joernScriptDelimiter) != 0 {
		t.Fatal("the embedded script must not contain the heredoc delimiter")
	}
	if !strings.Contains(command, "cd /tmp/aicr-joern") || !strings.Contains(command, "inputPath=/workspace") {
		t.Fatal("Joern runs outside the read-only workspace")
	}
	long := make([]joernFlowNode, 20)
	for i := range long {
		long[i] = joernFlowNode{Code: "n", File: "a.js", Line: i + 1, Method: "m"}
	}
	rendered := renderJoernDataFlow(long)
	if !strings.Contains(rendered, "省略 8 个中间节点") || !strings.HasPrefix(rendered, "Source:") || !strings.Contains(rendered, "Sink: n in m (a.js:20)") {
		t.Fatalf("long paths keep both endpoints: %s", rendered)
	}
}
