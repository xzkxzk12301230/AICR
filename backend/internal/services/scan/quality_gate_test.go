package scan

import (
	"testing"

	"github.com/aicr/platform/internal/models"
)

func gateFinding(id, file string, line int, severity, snippet, verification string) models.Finding {
	return models.Finding{Base: models.Base{ID: id}, FilePath: file, LineNumber: line, Severity: severity, CWE: "CWE-89", Title: "SQL 注入",
		FunctionName: "find", CodeSnippet: snippet, VerificationStatus: verification, Status: "open", FindingMetadata: "{}"}
}

func TestQualityGateNewOnlyIgnoresMovedExistingFindings(t *testing.T) {
	baseline := []models.Finding{gateFinding("old", "src/Dao.java", 40, "high", `stmt.executeQuery("select " + q);`, "confirmed")}
	current := []models.Finding{
		gateFinding("moved", "src/Dao.java", 52, "high", `  stmt.executeQuery("select " +  q);`, "confirmed"),
		gateFinding("new", "src/Other.java", 10, "critical", `stmt.execute(sql + id);`, "confirmed"),
		gateFinding("low", "src/Other.java", 30, "low", `log(x)`, "confirmed"),
		gateFinding("review", "src/Third.java", 5, "critical", `exec(cmd)`, "needs_review"),
		gateFinding("rejected", "src/Fourth.java", 5, "critical", `exec(cmd)`, "rejected"),
	}
	result := EvaluateQualityGate(current, baseline, QualityGatePolicy{FailOn: "high", NewOnly: true})
	if result.Passed || len(result.Blocking) != 1 || result.Blocking[0].ID != "new" || result.Blocking[0].Baseline != "new" {
		t.Fatalf("result=%+v", result)
	}
	if result.Counts["baseline_existing"] != 1 || result.Fixed != 0 {
		t.Fatalf("a finding that only moved lines is existing, not fixed: %+v", result.Counts)
	}
	all := EvaluateQualityGate(current, baseline, QualityGatePolicy{FailOn: "high"})
	if len(all.Blocking) != 2 {
		t.Fatalf("without new_only existing findings block too: %+v", all.Blocking)
	}
	withReview := EvaluateQualityGate(current, nil, QualityGatePolicy{FailOn: "critical", Tiers: []string{"confirmed", "likely", "needs_review"}})
	if len(withReview.Blocking) != 2 {
		t.Fatalf("needs_review tier must count only when selected: %+v", withReview.Blocking)
	}
}

func TestQualityGateReportOnlyAndFixedCount(t *testing.T) {
	baseline := []models.Finding{gateFinding("gone", "src/Dao.java", 40, "high", `stmt.executeQuery("select " + q);`, "confirmed")}
	result := EvaluateQualityGate(nil, baseline, QualityGatePolicy{FailOn: "none"})
	if !result.Passed || result.Fixed != 1 {
		t.Fatalf("result=%+v", result)
	}
	allowance := EvaluateQualityGate([]models.Finding{gateFinding("a", "x.go", 1, "high", "a()", "confirmed")}, nil, QualityGatePolicy{FailOn: "high", MaxBlocking: 1})
	if !allowance.Passed {
		t.Fatal("max_blocking allows that many blocking findings")
	}
}
