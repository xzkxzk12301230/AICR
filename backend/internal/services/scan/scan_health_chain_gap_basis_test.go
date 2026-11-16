package scan

import (
	"encoding/json"
	"testing"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
)

// gap_groups must use the same membership basis as the business_chain_audit
// partial-reason text (ai.BusinessChainDiagnosticGaps); previously the text
// also counted final-round input-window gaps while gap_groups did not.
func TestScanHealthChainGapGroupsUseDiagnosticBasis(t *testing.T) {
	results := []ai.BusinessChainResult{
		{JobID: "a", Status: "incomplete", Gaps: []string{"no_new_chain_source"}, RecoverySteps: []ai.EvidenceRecoveryStep{{InputGaps: []string{"repository_evidence_prompt_budget"}}}},
		{JobID: "b", Status: "incomplete", Gaps: []string{"unclosed_business_checks", "repository_evidence_prompt_budget"}},
		{JobID: "c", Status: "completed", RecoverySteps: []ai.EvidenceRecoveryStep{{InputGaps: []string{"repository_evidence_prompt_budget"}}}},
	}
	var checkpoints []models.AgentCheckpoint
	for _, result := range results {
		raw, _ := json.Marshal(map[string]interface{}{"result": result})
		checkpoints = append(checkpoints, models.AgentCheckpoint{AgentName: "Independent Business Chain Audit", StateJSON: string(raw)})
	}
	report := BuildScanHealthReport(ScanHealthInput{Task: models.ScanTask{Base: models.Base{ID: "t"}}, Checkpoints: checkpoints}, nil)
	got := 0
	for _, group := range report.Chains.GapGroups {
		if group.Key == "repository_evidence_prompt_budget" {
			got = group.Count
		}
	}
	if got != 2 {
		t.Fatalf("gap_groups must count both incomplete jobs with an input-window gap, got %d: %+v", got, report.Chains.GapGroups)
	}
}
