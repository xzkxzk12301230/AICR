package handlers

import (
	"encoding/json"
	"net/http/httptest"
	"testing"

	"github.com/aicr/platform/internal/models"
	"github.com/gin-gonic/gin"
)

func TestGroupedFindingResponseKeepsRawSeverityAndCompliance(t *testing.T) {
	rows := []models.Finding{
		{Title: "MIT 许可证合规项", Scanner: "trivy", FilePath: "composer.lock", LineNumber: 1, Severity: "low", EvidenceJSON: `{"finding_type":"license","rule_id":"license:MIT"}`},
		{Title: "MIT 许可证合规项", Scanner: "trivy", FilePath: "composer.lock", LineNumber: 1, Severity: "low", EvidenceJSON: `{"finding_type":"license","rule_id":"license:MIT"}`},
	}
	recorder := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(recorder)
	respondGroupedFindings(ctx, rows, 1, 20)
	var result struct {
		Total int `json:"total"`
		Stats struct {
			RawTotal    int            `json:"raw_total"`
			Compliance  int            `json:"compliance_total"`
			RawSeverity map[string]int `json:"raw_severity"`
		} `json:"stats"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result.Total != 1 || result.Stats.RawTotal != 2 || result.Stats.RawSeverity["low"] != 2 || result.Stats.Compliance != 2 {
		t.Fatal(recorder.Body.String())
	}
}

func TestCommandInjectionIsNotRenamedSQLByGrouping(t *testing.T) {
	key, _ := findingResponseClass(models.Finding{Title: "命令注入", CWE: "CWE-78", Description: "OS command injection"})
	if key == "class:sql_injection" {
		t.Fatal("command injection merged into SQL")
	}
}
