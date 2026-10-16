package scan

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
)

func healthFinding(file string, line int, cwe, status, verification string, missing []string, metadata map[string]interface{}) models.Finding {
	rawMissing, _ := json.Marshal(missing)
	rawMeta, _ := json.Marshal(metadata)
	return models.Finding{FilePath: file, LineNumber: line, CWE: cwe, Title: cwe, Scanner: "ai_llm", Status: status, VerificationStatus: verification,
		MissingEvidence: string(rawMissing), FindingMetadata: string(rawMeta)}
}

func healthCheckpoint(agent string, state interface{}) models.AgentCheckpoint {
	raw, _ := json.Marshal(state)
	return models.AgentCheckpoint{AgentName: agent, StateJSON: string(raw)}
}

func healthEvents(agent string, start time.Time, minutes int) []models.AgentEvent {
	first, last := models.AgentEvent{AgentName: agent}, models.AgentEvent{AgentName: agent}
	first.CreatedAt, last.CreatedAt = start, start.Add(time.Duration(minutes)*time.Minute)
	return []models.AgentEvent{first, last}
}

// A synthetic 1015-0949 idurar scan against 1014-1626: the business_rule
// category turned rejected IDORs into human review.
func TestScanHealthReportsWhatPostmortemsFoundByHand(t *testing.T) {
	start := time.Date(2026, 10, 15, 9, 49, 0, 0, time.UTC)
	previous := ScanHealthInput{Task: models.ScanTask{Base: models.Base{ID: "prev"}}}
	current := ScanHealthInput{Task: models.ScanTask{Base: models.Base{ID: "cur"}}}
	for i := 0; i < 20; i++ {
		file := fmt.Sprintf("backend/src/controllers/c%d/remove.js", i)
		previous.Findings = append(previous.Findings, healthFinding(file, 9, "CWE-639", "false_positive", "rejected", nil, nil))
		if i < 12 {
			current.Findings = append(current.Findings, healthFinding(file, 9, "CWE-639", "open", "needs_review",
				[]string{"business_rule: 同一公司内多个管理员之间是否要按 createdBy 隔离"},
				map[string]interface{}{"evidence_recovery": ai.EvidenceRecoveryTrace{StopReason: "external_evidence_required"}}))
		} else {
			current.Findings = append(current.Findings, healthFinding(file, 9, "CWE-639", "false_positive", "rejected", nil, nil))
		}
	}
	current.Findings = append(current.Findings,
		healthFinding("backend/src/helpers.js", 24, "CWE-22", "open", "needs_review", []string{"evidence_closure_incomplete:round_limit"},
			map[string]interface{}{"evidence_recovery": ai.EvidenceRecoveryTrace{StopReason: "round_limit", Blocked: true, Steps: []ai.EvidenceRecoveryStep{
				{Round: 1, Requests: []ai.EvidenceRequest{{Kind: "source", FilePath: "backend/src/pdf/Quote.pug", Symbol: "image"}}},
				{Round: 2, Requests: []ai.EvidenceRequest{{Kind: "source", FilePath: "backend/src/pdf/Quote.pug", Symbol: "image"}}}}}}),
		healthFinding("backend/src/emailTemplate/emailVerfication.js", 20, "CWE-79", "open", "needs_review", nil,
			map[string]interface{}{"rejection_integrity": map[string]interface{}{"markers": []string{"emailVerfication.js:14 [hidden_unicode]"}}}),
		healthFinding("access-control/src/main/resources/application.yml", 10, "CWE-489", "open", "needs_review", nil, nil))
	previous.Findings = append(previous.Findings, healthFinding("access-control/src/main/resources/application.yml", 10, "CWE-16", "confirmed", "confirmed", nil, nil))
	current.Checkpoints = []models.AgentCheckpoint{
		healthCheckpoint("Independent Business Chain Audit", map[string]interface{}{"result": ai.BusinessChainResult{JobID: "a", Status: "completed", Calls: 3}}),
		healthCheckpoint("Independent Business Chain Audit", map[string]interface{}{"result": ai.BusinessChainResult{JobID: "b", Status: "incomplete", Calls: 14, Gaps: []string{"chain_output_truncated"},
			Checks: []ai.BusinessChainCheck{{Dimension: "object_ownership", Status: "unknown"}}}}),
		healthCheckpoint(lookupAuditAgent, map[string]interface{}{"violation": LookupViolation{Kind: LookupSymbolNotDelivered, Anchor: "backend/src/helpers.js:24",
			Request: ai.EvidenceRequest{Kind: "source", FilePath: "backend/src/pdf/Quote.pug", Symbol: "image"}, Detail: "image 出现在 Quote.pug 中，但返回的该文件源码不包含它"}}),
		healthCheckpoint(lookupAuditTotalAgent, map[string]interface{}{"counts": map[string]int{LookupSymbolNotDelivered: 4}}),
	}
	current.Events = healthEvents("Business Chain Audit", start, 330)
	previous.Events = healthEvents("Business Chain Audit", start, 196)

	report := BuildScanHealthReport(current, &previous)
	kinds := map[string]ScanHealthAlert{}
	for _, alert := range report.Alerts {
		kinds[alert.Kind] = alert
	}
	for _, kind := range []string{"lookup_violation", "verdict_drift", "open_gap_surge", "recovery_incomplete", "chain_incomplete", "integrity_reopened", "slower_stage", "cwe_label_change"} {
		if _, ok := kinds[kind]; !ok {
			t.Errorf("missing alert %s; got %+v", kind, report.Alerts)
		}
	}
	if report.Alerts[0].Level != "high" || kinds["lookup_violation"].Detail == "" || !strings.HasPrefix(kinds["lookup_violation"].Detail, "4 次") {
		t.Errorf("lookup violations must lead with their total: %+v", report.Alerts[0])
	}
	if drift := strings.Join(kinds["verdict_drift"].Examples, ";"); !strings.Contains(drift, "object_authorization") || !strings.Contains(drift, "驳回 20→8") {
		t.Errorf("the IDOR drift was not described: %s", drift)
	}
	if report.ChangeCount != 12 || report.RepeatedLookups.Count != 1 || report.Chains.Incomplete != 1 || report.Chains.Calls != 17 {
		t.Errorf("counts: changes=%d repeated=%d chains=%+v", report.ChangeCount, report.RepeatedLookups.Count, report.Chains)
	}
	for _, want := range []string{"# 扫描自检报告", "## 需要关注（8）", "| object_authorization ⚠ |", "## 结论变化的位置（12）", "| Business Chain Audit | 330.0 | 196.0 |"} {
		if !strings.Contains(report.Markdown, want) {
			t.Errorf("markdown lacks %q:\n%s", want, report.Markdown)
		}
	}
}

func TestScanHealthIsQuietForAStableScan(t *testing.T) {
	scan := func(id string) ScanHealthInput {
		input := ScanHealthInput{Task: models.ScanTask{Base: models.Base{ID: id}}}
		for i := 0; i < 10; i++ {
			input.Findings = append(input.Findings, healthFinding(fmt.Sprintf("src/a%d.js", i), 3, "CWE-639", "false_positive", "rejected", nil, nil))
		}
		input.Events = healthEvents("Analyzer Agent", time.Unix(0, 0), 40)
		return input
	}
	previous := scan("prev")
	report := BuildScanHealthReport(scan("cur"), &previous)
	if len(report.Alerts) != 0 || !strings.Contains(report.Markdown, "没有发现需要关注的问题") {
		t.Fatalf("a stable scan raised alerts: %+v", report.Alerts)
	}
	if first := BuildScanHealthReport(scan("cur"), nil); len(first.Alerts) != 0 || first.PreviousTaskID != "" || !strings.Contains(first.Markdown, "没有可对比的上一次扫描") {
		t.Fatalf("a first scan must not compare: %+v", first)
	}
}
