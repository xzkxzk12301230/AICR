package scan

// Regression cases recorded on 2026-10-13 (formerly joern_scan_1013_test.go).

import (
	"strings"
	"testing"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/sandbox"
)

func TestJoernScanSwitchAndCandidateConversion(t *testing.T) {
	t.Setenv("AICR_JOERN_ENABLED", "")
	if scanJoernEnabled(&models.ScanTask{Config: `{}`}) || !scanJoernEnabled(&models.ScanTask{Config: `{"joern":true}`}) {
		t.Fatal("Joern is opt-in per task")
	}
	t.Setenv("AICR_JOERN_ENABLED", "true")
	if !scanJoernEnabled(&models.ScanTask{Config: `{}`}) || scanJoernEnabled(&models.ScanTask{Config: `{"joern":false}`}) || scanJoernEnabled(&models.ScanTask{ScanType: "incremental", Config: `{"joern":true}`}) {
		t.Fatal("deployment default, task override, never incremental")
	}

	task := &models.ScanTask{Base: models.Base{ID: "t"}, ProjectID: "p"}
	tf := sandbox.ToolFinding{Tool: "joern", FindingType: "taint_flow", RuleID: "joern-taint-sql_injection", Title: "跨过程 SQL 注入候选（Joern 数据流）",
		Severity: "high", CWE: "CWE-89", FilePath: "src/Dao.java", LineNumber: 3, CodeSnippet: "stmt.executeQuery(q)",
		DataFlow: "Source: req.getParameter(\"q\") in get (src/C.java:5) → Sink: stmt.executeQuery(q) in find (src/Dao.java:3)"}
	finding := modelFindingFromExternalTool(task, t.TempDir(), sandbox.ToolScanResult{Tool: "joern"}, tf)
	if finding.Scanner != "joern" || finding.DataFlow != tf.DataFlow || finding.Confidence != 0.6 || finding.VerificationStatus != "needs_review" {
		t.Fatalf("Joern flows stay reviewable candidates with their full path: %+v", finding)
	}
	if !requiresLLMVerification(finding) || !isExternalToolScanner("joern") || !strings.Contains(finding.Title, "Joern") {
		t.Fatal("Joern candidates must go through LLM verification")
	}
}
