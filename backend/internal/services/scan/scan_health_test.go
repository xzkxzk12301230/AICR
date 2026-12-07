package scan

import (
	"database/sql/driver"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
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
		healthFinding("access-control/src/main/resources/application.yml", 10, "CWE-489", "open", "needs_review", nil, nil),
		healthFinding("backend/src/controllers/order.js", 42, "CWE-89", "open", "needs_review", nil, nil))
	previous.Findings = append(previous.Findings,
		healthFinding("access-control/src/main/resources/application.yml", 10, "CWE-16", "confirmed", "confirmed", nil, nil),
		healthFinding("backend/src/controllers/order.js", 42, "CWE-639", "confirmed", "confirmed", nil, nil))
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
	if report.ChangeCount != 12 || report.RepeatedLookups.Count != 1 || report.Chains.Incomplete != 1 || report.Chains.LocalIncomplete != 1 || report.Chains.Calls != 17 {
		t.Errorf("counts: changes=%d repeated=%d chains=%+v", report.ChangeCount, report.RepeatedLookups.Count, report.Chains)
	}
	if !strings.Contains(kinds["chain_incomplete"].Title, "业务链本地未完成 1/2 条") {
		t.Errorf("chain_incomplete alert title must report local incomplete count: %+v", kinds["chain_incomplete"])
	}
	if len(report.CWEChanges) != 2 || len(kinds["cwe_label_change"].Examples) != 1 || !strings.Contains(kinds["cwe_label_change"].Examples[0], "order.js:42") {
		t.Errorf("same-family CWE swap must stay in JSON details while only cross-family swap alerts: all=%v alert=%+v", report.CWEChanges, kinds["cwe_label_change"])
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

// The 1016 java export listed the totals checkpoint before its examples.
func TestScanHealthLookupTotalsDoNotDependOnCheckpointOrder(t *testing.T) {
	example := healthCheckpoint(lookupAuditAgent, map[string]interface{}{"violation": LookupViolation{Kind: LookupDeclarationNotDeliver, Anchor: "AES.java:62", Detail: "AES"}})
	totals := healthCheckpoint(lookupAuditTotalAgent, map[string]interface{}{"counts": map[string]int{LookupDeclarationNotDeliver: 2}})
	for _, order := range [][]models.AgentCheckpoint{{example, example, totals}, {totals, example, example}} {
		report := BuildScanHealthReport(ScanHealthInput{Task: models.ScanTask{Base: models.Base{ID: "java"}}, Checkpoints: order}, nil)
		if len(report.LookupViolations) != 1 || report.LookupViolations[0].Count != 2 {
			t.Fatalf("totals counted with examples: %+v", report.LookupViolations)
		}
	}
}

// On 2026-10-16 the idurar scan stored "business_rule：上次 0" and "重复检索
// 68 个（上次 0 个）" with no previous scan to compare with.
func TestScanHealthFirstScanReportsNoSurge(t *testing.T) {
	current := ScanHealthInput{Task: models.ScanTask{Base: models.Base{ID: "cur"}}}
	repeated := map[string]interface{}{"evidence_recovery": ai.EvidenceRecoveryTrace{StopReason: "external_evidence_required", Steps: []ai.EvidenceRecoveryStep{
		{Round: 1, Requests: []ai.EvidenceRequest{{Kind: "source", FilePath: "src/a.js", Symbol: "load"}}},
		{Round: 2, Requests: []ai.EvidenceRequest{{Kind: "source", FilePath: "src/a.js", Symbol: "load"}}}}}}
	for i := 0; i < 8; i++ {
		current.Findings = append(current.Findings, healthFinding(fmt.Sprintf("src/c%d.js", i), 9, "CWE-639", "open", "needs_review",
			[]string{"business_rule: 管理员之间是否隔离"}, repeated))
	}
	current.Events = healthEvents("Analyzer Agent", time.Unix(0, 0), 90)
	report := BuildScanHealthReport(current, nil)
	if report.RepeatedLookups.Count != 8 || len(report.OpenGaps) == 0 || report.OpenGaps[0].Count != 8 {
		t.Fatalf("the counts themselves are still reported: repeated=%+v gaps=%+v", report.RepeatedLookups, report.OpenGaps)
	}
	for _, alert := range report.Alerts {
		if alert.Kind == "open_gap_surge" || alert.Kind == "repeated_lookup" || strings.Contains(alert.Title, "上次") {
			t.Errorf("a first scan compared with nothing: %+v", alert)
		}
	}
	for _, want := range []string{"| business_rule | 8 | - |", "重复检索 8 次（上次 - 次）", "| Analyzer Agent | 90.0 | - |"} {
		if !strings.Contains(report.Markdown, want) {
			t.Errorf("markdown lacks %q:\n%s", want, report.Markdown)
		}
	}
}

// "清理分析数据" sets deleted_at and keeps the rows. On 2026-10-16 both
// projects were cleared a minute before their scans and the reports had no
// baseline; the cleared scan is still the previous scan.
func TestScanHealthComparesWithAClearedPreviousScan(t *testing.T) {
	created := time.Date(2026, 10, 16, 11, 4, 0, 0, time.UTC)
	finished := time.Date(2026, 10, 15, 13, 0, 0, 0, time.UTC)
	cleared := time.Date(2026, 10, 16, 11, 3, 47, 0, time.UTC)
	task := &models.ScanTask{Base: models.Base{ID: "cur", CreatedAt: created}, ProjectID: "proj", ScanType: "agent"}
	for _, hidden := range []bool{true, false} {
		db, mock := deletedTaskTestDB(t)
		var deletedAt driver.Value
		args := []driver.Value{"proj", "prev"}
		// Each read of a hidden scan carries the cut-off once and nothing
		// from the reads before it.
		where := func(table, rest string) string {
			if hidden {
				return `WHERE \(deleted_at IS NULL OR deleted_at >= \$1\) AND \(?` + rest + `\)?`
			}
			return `WHERE \(?` + rest + `\)? AND "` + table + `"."deleted_at" IS NULL`
		}
		n := 1
		if hidden {
			deletedAt, n = cleared, 2
			args = append([]driver.Value{finished}, args...)
		}
		mock.ExpectQuery(`^SELECT "id","project_id","scan_type","status","phase","error_msg","created_at","updated_at","started_at","completed_at","deleted_at","quality_metrics_json" FROM "scan_tasks" WHERE [^"]*ORDER BY created_at DESC LIMIT \$7$`).
			WithArgs("proj", "agent", "cur", created, "completed", "completed_with_warnings", 10).
			WillReturnRows(sqlmock.NewRows([]string{"id", "project_id", "scan_type", "status", "created_at", "completed_at", "deleted_at"}).
				AddRow("prev", "proj", "agent", "completed_with_warnings", finished.Add(-4*time.Hour), finished, deletedAt))
		mock.ExpectQuery(`^SELECT "id","project_id","scan_task_id","file_path","line_number","end_line","function_start_line","severity","dimension","scanner","cwe","category","title","vulnerability_type","description","status","verification_status","verification_reason","confidence_tier","missing_evidence","finding_metadata" FROM "findings" ` + where("findings", fmt.Sprintf(`project_id = \$%d AND scan_task_id = \$%d`, n, n+1)) + `$`).WithArgs(args...).
			WillReturnRows(sqlmock.NewRows([]string{"id", "scan_task_id", "file_path", "line_number", "cwe", "status", "verification_status"}).
				AddRow("f1", "prev", "src/a.js", 3, "CWE-639", "false_positive", "rejected"))
		mock.ExpectQuery(`^SELECT \* FROM "agent_checkpoints" ` + where("agent_checkpoints", fmt.Sprintf(`task_id = \$%d AND agent_name IN \(\$%d,\$%d,\$%d\)`, n, n+1, n+2, n+3)) + ` ORDER BY created_at ASC$`).
			WillReturnRows(sqlmock.NewRows([]string{"id"}))
		mock.ExpectQuery(`^SELECT "agent_name","event_type","status","metadata_json","created_at" FROM "agent_events" ` + where("agent_events", fmt.Sprintf(`task_id = \$%d`, n)) + `$`).
			WillReturnRows(sqlmock.NewRows([]string{"agent_name", "event_type", "status", "metadata_json", "created_at"}))
		mock.ExpectQuery(`^SELECT "snapshot_json" FROM "scan_tasks" WHERE id = \$1 LIMIT \$2$`).
			WithArgs("prev", 1).
			WillReturnRows(sqlmock.NewRows([]string{"snapshot_json"}).AddRow("{}"))
		previous := previousScanHealthInput(db, task)
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatalf("hidden=%v: %v", hidden, err)
		}
		if previous == nil || previous.Task.ID != "prev" || len(previous.Findings) != 1 {
			t.Fatalf("hidden=%v: the previous scan was not loaded: %+v", hidden, previous)
		}
		report := BuildScanHealthReport(ScanHealthInput{Task: *task}, previous)
		if report.PreviousTaskID != "prev" || report.PreviousHidden != hidden || strings.Contains(report.Markdown, "已被“清理分析数据”隐藏") != hidden {
			t.Fatalf("hidden=%v: report previous=%q hidden=%v", hidden, report.PreviousTaskID, report.PreviousHidden)
		}
	}
}

func TestScanHealthExternalOnlyChainsDoNotRaiseMediumIncompleteAlert(t *testing.T) {
	t.Run("zero local incomplete with external-only chains raises info only", func(t *testing.T) {
		current := ScanHealthInput{
			Task: models.ScanTask{Base: models.Base{ID: "idurar-ext-only"}},
			Checkpoints: []models.AgentCheckpoint{
				healthCheckpoint("Independent Business Chain Audit", map[string]interface{}{
					"result": ai.BusinessChainResult{JobID: "done-1", Status: "completed", Calls: 2},
				}),
				healthCheckpoint("Independent Business Chain Audit", map[string]interface{}{
					"result": ai.BusinessChainResult{
						JobID:                 "ext-1",
						Status:                "incomplete",
						Calls:                 4,
						ExternalUnknownChecks: 1,
						Gaps:                  []string{"chain_external_evidence_required"},
						Checks: []ai.BusinessChainCheck{
							{Dimension: "object_ownership", Status: "no_issue_observed"},
							{Dimension: "tenant_isolation", Status: "unknown"},
						},
					},
				}),
				healthCheckpoint("Independent Business Chain Audit", map[string]interface{}{
					"result": ai.BusinessChainResult{
						JobID:                 "ext-2",
						Status:                "incomplete",
						Calls:                 3,
						ExternalUnknownChecks: 2,
						Gaps:                  []string{"chain_external_evidence_required", "reference_not_found:legacy"},
						Checks: []ai.BusinessChainCheck{
							{Dimension: "tenant_isolation", Status: "unknown"},
							{Dimension: "idempotency", Status: "unknown"},
						},
					},
				}),
			},
		}
		report := BuildScanHealthReport(current, nil)
		if report.Chains.Total != 3 || report.Chains.Incomplete != 2 || report.Chains.LocalIncomplete != 0 || report.Chains.ExternalOnlyIncomplete != 2 {
			t.Fatalf("unexpected chain counts: %+v", report.Chains)
		}
		hasExternalInfo := false
		for _, alert := range report.Alerts {
			if alert.Kind == "chain_incomplete" {
				t.Fatalf("external-only chains must not raise chain_incomplete alert: %+v", alert)
			}
			if alert.Level == "medium" || alert.Level == "high" {
				t.Fatalf("expected no medium/high alert when LocalIncomplete == 0, got %+v", alert)
			}
			if alert.Kind == "chain_external_evidence" && alert.Level == "info" {
				hasExternalInfo = true
			}
		}
		if !hasExternalInfo {
			t.Fatalf("expected info-level chain_external_evidence alert, got %+v", report.Alerts)
		}
	})

	t.Run("mixed local and external-only chains report local count clearly", func(t *testing.T) {
		current := ScanHealthInput{
			Task: models.ScanTask{Base: models.Base{ID: "mixed-chains"}},
			Checkpoints: []models.AgentCheckpoint{
				healthCheckpoint("Independent Business Chain Audit", map[string]interface{}{
					"result": ai.BusinessChainResult{JobID: "done-1", Status: "completed", Calls: 2},
				}),
				healthCheckpoint("Independent Business Chain Audit", map[string]interface{}{
					"result": ai.BusinessChainResult{
						JobID:                 "ext-1",
						Status:                "incomplete",
						Calls:                 3,
						ExternalUnknownChecks: 1,
						Gaps:                  []string{"chain_external_evidence_required"},
						Checks:                []ai.BusinessChainCheck{{Dimension: "tenant_isolation", Status: "unknown"}},
					},
				}),
				healthCheckpoint("Independent Business Chain Audit", map[string]interface{}{
					"result": ai.BusinessChainResult{
						JobID:  "local-1",
						Status: "incomplete",
						Calls:  6,
						Gaps:   []string{"chain_output_truncated"},
						Checks: []ai.BusinessChainCheck{{Dimension: "object_ownership", Status: "unknown"}},
					},
				}),
			},
		}
		report := BuildScanHealthReport(current, nil)
		if report.Chains.Total != 3 || report.Chains.Incomplete != 2 || report.Chains.LocalIncomplete != 1 || report.Chains.ExternalOnlyIncomplete != 1 {
			t.Fatalf("unexpected mixed chain counts: %+v", report.Chains)
		}
		var incompleteAlert *ScanHealthAlert
		for i := range report.Alerts {
			if report.Alerts[i].Kind == "chain_incomplete" {
				incompleteAlert = &report.Alerts[i]
			}
		}
		if incompleteAlert == nil || incompleteAlert.Level != "medium" {
			t.Fatalf("expected medium chain_incomplete alert for LocalIncomplete=1, got %+v", report.Alerts)
		}
		if !strings.Contains(incompleteAlert.Title, "业务链本地未完成 1/3 条") || !strings.Contains(incompleteAlert.Title, "另有 1 条仅缺外部/部署证据") {
			t.Fatalf("unexpected chain_incomplete title: %q", incompleteAlert.Title)
		}
		if !strings.Contains(incompleteAlert.Detail, "chain_output_truncated 1") || strings.Contains(incompleteAlert.Detail, "chain_external_evidence_required") {
			t.Fatalf("expected chain_incomplete detail to list only local gaps, got %q", incompleteAlert.Detail)
		}
	})
}

func TestScanHealthCWEChangeFiltersSameContractFamilySwaps(t *testing.T) {
	previous := ScanHealthInput{
		Task: models.ScanTask{Base: models.Base{ID: "prev-cwe"}},
		Findings: []models.Finding{
			healthFinding("src/a.js", 10, "CWE-639", "confirmed", "confirmed", nil, nil),
			healthFinding("src/b.js", 20, "CWE-362", "confirmed", "confirmed", nil, nil),
			healthFinding("src/c.js", 30, "CWE-284", "confirmed", "confirmed", nil, nil),
			healthFinding("src/d.js", 40, "CWE-16", "confirmed", "confirmed", nil, nil),
		},
	}
	sameFamilyCurrent := ScanHealthInput{
		Task: models.ScanTask{Base: models.Base{ID: "cur-same-cwe"}},
		Findings: []models.Finding{
			healthFinding("src/a.js", 10, "CWE-862", "confirmed", "confirmed", nil, nil),
			healthFinding("src/b.js", 20, "CWE-662", "confirmed", "confirmed", nil, nil),
			healthFinding("src/c.js", 30, "CWE-200", "confirmed", "confirmed", nil, nil),
			healthFinding("src/d.js", 40, "CWE-489", "confirmed", "confirmed", nil, nil),
		},
	}
	report := BuildScanHealthReport(sameFamilyCurrent, &previous)
	if len(report.CWEChanges) != 4 {
		t.Fatalf("same-family CWE swaps must stay in JSON details (CWEChanges), got %d: %v", len(report.CWEChanges), report.CWEChanges)
	}
	for _, alert := range report.Alerts {
		if alert.Kind == "cwe_label_change" {
			t.Fatalf("same-family CWE swaps must not emit cwe_label_change alert: %+v", alert)
		}
	}

	// Adding a cross-family swap (authorization CWE-639 -> sql CWE-89) must emit the alert with only that swap.
	previous.Findings = append(previous.Findings, healthFinding("src/e.js", 50, "CWE-639", "confirmed", "confirmed", nil, nil))
	crossFamilyCurrent := sameFamilyCurrent
	crossFamilyCurrent.Task.ID = "cur-cross-cwe"
	crossFamilyCurrent.Findings = append(append([]models.Finding(nil), sameFamilyCurrent.Findings...),
		healthFinding("src/e.js", 50, "CWE-89", "confirmed", "confirmed", nil, nil))

	crossReport := BuildScanHealthReport(crossFamilyCurrent, &previous)
	if len(crossReport.CWEChanges) != 5 {
		t.Fatalf("expected all 5 CWE swaps in JSON details, got %d: %v", len(crossReport.CWEChanges), crossReport.CWEChanges)
	}
	var cweAlert *ScanHealthAlert
	for i := range crossReport.Alerts {
		if crossReport.Alerts[i].Kind == "cwe_label_change" {
			cweAlert = &crossReport.Alerts[i]
		}
	}
	if cweAlert == nil || cweAlert.Level != "info" {
		t.Fatalf("expected info cwe_label_change alert for cross-family swap, got %+v", crossReport.Alerts)
	}
	if len(cweAlert.Examples) != 1 || !strings.Contains(cweAlert.Examples[0], "src/e.js:50") {
		t.Fatalf("expected only cross-family swap in alert examples, got %v", cweAlert.Examples)
	}
}

func TestScanHealthCrossModelVerdictDriftDowngradesToInfo(t *testing.T) {
	previous := ScanHealthInput{
		Task: models.ScanTask{
			Base:         models.Base{ID: "prev-v3"},
			SnapshotJSON: `{"llm":{"model":"deepseek-v3.2","analyzer_model":"deepseek-v3.2","confirmer_model":"deepseek-v3.2"}}`,
		},
	}
	current := ScanHealthInput{
		Task: models.ScanTask{
			Base:         models.Base{ID: "cur-v4"},
			SnapshotJSON: `{"llm":{"model":"deepseek-v4.1-flash","analyzer_model":"deepseek-v4.1-flash","confirmer_model":"deepseek-v4.1-flash"}}`,
		},
	}
	for i := 0; i < 10; i++ {
		file := fmt.Sprintf("src/ctrl%d.js", i)
		if i < 6 {
			previous.Findings = append(previous.Findings, healthFinding(file, 12, "CWE-639", "confirmed", "confirmed", nil, nil))
		} else {
			previous.Findings = append(previous.Findings, healthFinding(file, 12, "CWE-639", "false_positive", "rejected", nil, nil))
		}
		if i < 2 {
			current.Findings = append(current.Findings, healthFinding(file, 12, "CWE-639", "confirmed", "confirmed", nil, nil))
		} else {
			current.Findings = append(current.Findings, healthFinding(file, 12, "CWE-639", "false_positive", "rejected", nil, nil))
		}
	}

	report := BuildScanHealthReport(current, &previous)
	if report.PreviousModel != "deepseek-v3.2" || report.CurrentModel != "deepseek-v4.1-flash" {
		t.Fatalf("unexpected model identities: prev=%q curr=%q", report.PreviousModel, report.CurrentModel)
	}
	var drift *ScanHealthAlert
	for i := range report.Alerts {
		if report.Alerts[i].Kind == "verdict_drift" {
			drift = &report.Alerts[i]
		}
		if report.Alerts[i].Level == "high" {
			t.Fatalf("cross-model drift must never emit high alert: %+v", report.Alerts[i])
		}
	}
	if drift == nil || drift.Level != "info" {
		t.Fatalf("expected info verdict_drift alert, got %+v", report.Alerts)
	}
	wantTitle := "与上次扫描（跨模型：deepseek-v3.2 → deepseek-v4.1-flash）相比，结论分布变化"
	if drift.Title != wantTitle {
		t.Fatalf("drift.Title = %q, want %q", drift.Title, wantTitle)
	}
}

func TestScanHealthSameModelReviewBacklogConvergenceDowngradesToInfo(t *testing.T) {
	const snap = `{"llm":{"model":"deepseek-v4.1-flash"}}`
	previous := ScanHealthInput{Task: models.ScanTask{Base: models.Base{ID: "prev-same"}, SnapshotJSON: snap}}
	current := ScanHealthInput{Task: models.ScanTask{Base: models.Base{ID: "cur-same"}, SnapshotJSON: snap}}
	for i := 0; i < 12; i++ {
		file := fmt.Sprintf("src/order%d.js", i)
		switch {
		case i < 2:
			previous.Findings = append(previous.Findings, healthFinding(file, 15, "CWE-639", "confirmed", "confirmed", nil, nil))
		case i < 4:
			previous.Findings = append(previous.Findings, healthFinding(file, 15, "CWE-639", "false_positive", "rejected", nil, nil))
		default:
			previous.Findings = append(previous.Findings, healthFinding(file, 15, "CWE-639", "open", "needs_review", nil, nil))
		}
		switch {
		case i < 4:
			current.Findings = append(current.Findings, healthFinding(file, 15, "CWE-639", "confirmed", "confirmed", nil, nil))
		default:
			current.Findings = append(current.Findings, healthFinding(file, 15, "CWE-639", "false_positive", "rejected", nil, nil))
		}
	}

	report := BuildScanHealthReport(current, &previous)
	var drift *ScanHealthAlert
	for i := range report.Alerts {
		if report.Alerts[i].Kind == "verdict_drift" {
			drift = &report.Alerts[i]
		}
	}
	if drift == nil || drift.Level != "info" || drift.Title != "与上次扫描相比，待复核积压已收敛为明确结论" {
		t.Fatalf("expected info review-backlog convergence alert, got %+v", report.Alerts)
	}

	// Losing confirmed findings on the same model must remain high.
	regressed := ScanHealthInput{Task: models.ScanTask{Base: models.Base{ID: "cur-regressed"}, SnapshotJSON: snap}}
	for i := 0; i < 12; i++ {
		file := fmt.Sprintf("src/order%d.js", i)
		regressed.Findings = append(regressed.Findings, healthFinding(file, 15, "CWE-639", "false_positive", "rejected", nil, nil))
	}
	regReport := BuildScanHealthReport(regressed, &previous)
	var regDrift *ScanHealthAlert
	for i := range regReport.Alerts {
		if regReport.Alerts[i].Kind == "verdict_drift" {
			regDrift = &regReport.Alerts[i]
		}
	}
	if regDrift == nil || regDrift.Level != "high" {
		t.Fatalf("confirmed finding loss must remain high alert, got %+v", regReport.Alerts)
	}
}

func TestScanHealthOptionAInconclusiveChainsAndClosureRate(t *testing.T) {
	makeCohort := func(residualTrunc int) ScanHealthInput {
		in := ScanHealthInput{Task: models.ScanTask{Base: models.Base{ID: "cohort-40"}}}
		idx := 0
		add := func(res ai.BusinessChainResult) {
			idx++
			res.JobID = fmt.Sprintf("job-%02d", idx)
			in.Checkpoints = append(in.Checkpoints, healthCheckpoint("Independent Business Chain Audit", map[string]interface{}{"result": res}))
		}
		completedCount := 38 - 2 - residualTrunc
		for i := 0; i < completedCount; i++ {
			add(ai.BusinessChainResult{Status: "completed", Calls: 2})
		}
		for i := 0; i < 2; i++ {
			add(ai.BusinessChainResult{
				Status:                "incomplete",
				Calls:                 3,
				ExternalUnknownChecks: 1,
				Gaps:                  []string{"chain_external_evidence_required"},
				Checks:                []ai.BusinessChainCheck{{Dimension: "tenant_isolation", Status: "unknown"}},
			})
		}
		for i := 0; i < 2; i++ {
			add(ai.BusinessChainResult{
				Status: "incomplete",
				Calls:  6,
				Gaps:   []string{"no_new_chain_source"},
				Checks: []ai.BusinessChainCheck{{Dimension: "idempotency", Status: "unknown"}},
			})
		}
		for i := 0; i < residualTrunc; i++ {
			add(ai.BusinessChainResult{
				Status: "incomplete",
				Calls:  8,
				Gaps:   []string{"chain_output_truncated"},
				Checks: []ai.BusinessChainCheck{{Dimension: "state_transition", Status: "unknown"}},
			})
		}
		return in
	}

	okReport := BuildScanHealthReport(makeCohort(1), nil)
	if okReport.Chains.Total != 40 || okReport.Chains.Completed != 35 || okReport.Chains.ExternalOnlyIncomplete != 2 ||
		okReport.Chains.LocalIncomplete != 3 || okReport.Chains.Inconclusive != 3 || okReport.Chains.ExecutionFailed != 0 {
		t.Fatalf("unexpected Option-A chain counts: %+v", okReport.Chains)
	}
	if okReport.Chains.ClosureRate != 0.9211 {
		t.Fatalf("ClosureRate = %v, want 0.9211", okReport.Chains.ClosureRate)
	}
	for _, alert := range okReport.Alerts {
		if alert.Level == "medium" || alert.Level == "high" {
			t.Fatalf("Option-A inconclusive cohort must not emit medium/high alert, got %+v", alert)
		}
	}
	if !strings.Contains(okReport.Markdown, "有效闭合率 92.1%") || !strings.Contains(okReport.Markdown, "有界未决 3 条、执行异常 0 条") {
		t.Fatalf("markdown missing closure_rate / inconclusive summary:\n%s", okReport.Markdown)
	}

	// Exceeding Option A (> 2 residual output/contract stops) must raise medium chain_incomplete.
	overReport := BuildScanHealthReport(makeCohort(3), nil)
	if overReport.Chains.ExecutionFailed != 3 {
		t.Fatalf("expected ExecutionFailed=3 when Option A exceeded, got %+v", overReport.Chains)
	}
	hasMedium := false
	for _, alert := range overReport.Alerts {
		if alert.Kind == "chain_incomplete" && alert.Level == "medium" {
			hasMedium = true
		}
	}
	if !hasMedium {
		t.Fatalf("expected medium chain_incomplete alert when Option A exceeded, got %+v", overReport.Alerts)
	}
}
