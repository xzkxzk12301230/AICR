package scan

import (
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
)

func TestGolden1204AnalyzerStreamingStageTimingExcludesUpstreamWait(t *testing.T) {
	// Real 2026-12-04 13:49 idurar scan profile:
	// - Scan Agent runs 13:50:00 -> 14:54:00 (64m)
	// - Analyzer Agent streams early batches 13:50:00 -> 14:54:00 (64m active),
	//   sits idle 14:54:00 -> 19:15:30 (261.5m upstream wait while Business Chain Audit runs),
	//   then analyzes business-chain findings 19:15:30 -> 19:45:30 (30m active).
	// Total Analyzer ActiveMinutes = 94.0m, UpstreamWaitMinutes = 261.5m, SpanMinutes = 355.5m.
	base := time.Date(2026, 12, 4, 13, 50, 0, 0, time.UTC)
	var events []models.AgentEvent

	// Outer orchestrator start for Analyzer Agent at 13:50:00
	events = append(events, models.AgentEvent{
		Base:      models.Base{CreatedAt: base},
		AgentName: "Analyzer Agent",
		EventType: "agent_start",
		Status:    "running",
	})
	// Early streaming batches from 13:50 to 14:54 (16 sequential 4-minute batches = 64m)
	for i := 0; i < 16; i++ {
		bStart := base.Add(time.Duration(i*4) * time.Minute)
		bEnd := bStart.Add(4 * time.Minute)
		events = append(events,
			models.AgentEvent{
				Base:      models.Base{CreatedAt: bStart},
				AgentName: "Scan Agent",
				EventType: "scanner_batch",
				Status:    "running",
			},
			models.AgentEvent{
				Base:      models.Base{CreatedAt: bEnd},
				AgentName: "Scan Agent",
				EventType: "scanner_batch",
				Status:    "completed",
			},
			models.AgentEvent{
				Base:      models.Base{CreatedAt: bStart},
				AgentName: "Analyzer Agent",
				EventType: "analyzer_progress",
				Status:    "running",
			},
			models.AgentEvent{
				Base:      models.Base{CreatedAt: bEnd},
				AgentName: "Analyzer Agent",
				EventType: "analyzer_progress",
				Status:    "completed",
			},
		)
	}
	// Pipeline finalization markers at 14:54:00
	window1End := base.Add(64 * time.Minute)
	events = append(events,
		models.AgentEvent{
			Base:      models.Base{CreatedAt: window1End},
			AgentName: "Analyzer Agent",
			EventType: "analyzer_progress",
			Status:    "running",
		},
		models.AgentEvent{
			Base:      models.Base{CreatedAt: window1End},
			AgentName: "Analyzer Agent",
			EventType: "analyzer_progress",
			Status:    "completed",
		},
	)

	// Business Chain Audit runs from 14:54:00 to 19:15:30 (261.5m), emitting chain completions
	chainStart := window1End
	chainEnd := chainStart.Add(261*time.Minute + 30*time.Second)
	for offset := 0 * time.Minute; offset <= 260*time.Minute; offset += 10 * time.Minute {
		events = append(events, models.AgentEvent{
			Base:      models.Base{CreatedAt: chainStart.Add(offset)},
			AgentName: "Business Chain Audit",
			EventType: "business_chain_audit",
			Status:    "completed",
		})
	}
	events = append(events, models.AgentEvent{
		Base:      models.Base{CreatedAt: chainEnd},
		AgentName: "Business Chain Audit",
		EventType: "business_chain_audit",
		Status:    "completed",
	})

	// Second Analyzer window: 19:15:30 -> 19:45:30 (6 batches x 5m = 30m active)
	for i := 0; i < 6; i++ {
		bStart := chainEnd.Add(time.Duration(i*5) * time.Minute)
		bEnd := bStart.Add(5 * time.Minute)
		events = append(events,
			models.AgentEvent{
				Base:      models.Base{CreatedAt: bStart},
				AgentName: "Analyzer Agent",
				EventType: "analyzer_progress",
				Status:    "running",
			},
			models.AgentEvent{
				Base:      models.Base{CreatedAt: bEnd},
				AgentName: "Analyzer Agent",
				EventType: "analyzer_progress",
				Status:    "completed",
			},
		)
	}
	window2End := chainEnd.Add(30 * time.Minute)
	events = append(events, models.AgentEvent{
		Base:      models.Base{CreatedAt: window2End},
		AgentName: "Analyzer Agent",
		EventType: "agent_complete",
		Status:    "completed",
	})
	// Single start+complete pair stage (Confirmer Agent, 2 events, 22m) must keep full span as ActiveMinutes.
	events = append(events,
		models.AgentEvent{Base: models.Base{CreatedAt: window2End}, AgentName: "Confirmer Agent", EventType: "agent_start", Status: "running"},
		models.AgentEvent{Base: models.Base{CreatedAt: window2End.Add(22 * time.Minute)}, AgentName: "Confirmer Agent", EventType: "agent_complete", Status: "completed"},
	)

	prevStart := base.Add(-24 * time.Hour)
	previous := ScanHealthInput{
		Task: models.ScanTask{Base: models.Base{ID: "scan-1203"}, Status: "completed"},
		Events: append(
			healthEvents("Analyzer Agent", prevStart, 85),
			healthEvents("Business Chain Audit", prevStart, 250)...,
		),
	}
	startedAt := base
	completedAt := window2End.Add(22 * time.Minute)
	current := ScanHealthInput{
		Task: models.ScanTask{
			Base:        models.Base{ID: "scan-1204-1349"},
			Status:      "completed",
			StartedAt:   &startedAt,
			CompletedAt: &completedAt,
		},
		Events: events,
	}

	report := BuildScanHealthReport(current, &previous)
	stageByName := map[string]ScanHealthStage{}
	for _, st := range report.Stages {
		stageByName[st.Name] = st
	}
	analyzerStage, ok := stageByName["Analyzer Agent"]
	if !ok {
		t.Fatalf("missing Analyzer Agent stage in %+v", report.Stages)
	}
	if math.Abs(analyzerStage.ActiveMinutes-94.0) > 0.2 || math.Abs(analyzerStage.Minutes-94.0) > 0.2 {
		t.Fatalf("Analyzer ActiveMinutes/Minutes = %.1f/%.1f, want ~94.0", analyzerStage.ActiveMinutes, analyzerStage.Minutes)
	}
	if math.Abs(analyzerStage.UpstreamWaitMinutes-261.5) > 0.2 {
		t.Fatalf("Analyzer UpstreamWaitMinutes = %.1f, want ~261.5", analyzerStage.UpstreamWaitMinutes)
	}
	if math.Abs(analyzerStage.SpanMinutes-355.5) > 0.2 {
		t.Fatalf("Analyzer SpanMinutes = %.1f, want ~355.5", analyzerStage.SpanMinutes)
	}

	confirmerStage := stageByName["Confirmer Agent"]
	if confirmerStage.ActiveMinutes != 22.0 || confirmerStage.UpstreamWaitMinutes != 0 {
		t.Fatalf("2-event Confirmer Agent stage must keep full span=22.0m active, got %+v", confirmerStage)
	}

	for _, alert := range report.Alerts {
		if alert.Kind == "slower_stage" {
			t.Fatalf("Analyzer upstream wait must not trigger slower_stage alert: %+v", alert)
		}
	}
	if !strings.Contains(report.Markdown, "94.0 (等待上游 261.5 分钟)") {
		t.Fatalf("markdown must display active time and upstream wait note:\n%s", report.Markdown)
	}
}

func TestGolden1204TestingPhasePreservesMediumRecoveryIncompleteAlert(t *testing.T) {
	// Critical testing-phase requirement: bounded-depth / unfinished evidence recovery
	// (round_limit, no_new_evidence, request_budget_exhausted) MUST still emit a medium
	// recovery_incomplete alert ("[中] 自动补证未完成 N 个"), never downgraded to info.
	current := ScanHealthInput{
		Task: models.ScanTask{Base: models.Base{ID: "scan-1204-bounded"}},
		Findings: []models.Finding{
			healthFinding("backend/src/controllers/quote.js", 34, "CWE-639", "open", "needs_review",
				[]string{"evidence_closure_incomplete:round_limit"},
				map[string]interface{}{"evidence_recovery": ai.EvidenceRecoveryTrace{StopReason: "round_limit", Blocked: true}}),
			healthFinding("backend/src/controllers/invoice.js", 58, "CWE-840", "open", "needs_review",
				[]string{"evidence_closure_incomplete:no_new_evidence"},
				map[string]interface{}{"evidence_recovery": ai.EvidenceRecoveryTrace{StopReason: "no_new_evidence", Blocked: true}}),
		},
	}
	// Add 30 clean rejected findings so bounded-depth ratio is well under 15% (2/32 = 6.25%).
	for i := 0; i < 30; i++ {
		current.Findings = append(current.Findings, healthFinding(fmt.Sprintf("backend/src/clean_%d.js", i), 10, "CWE-639", "false_positive", "rejected", nil, nil))
	}

	report := BuildScanHealthReport(current, nil)
	var recAlert *ScanHealthAlert
	for i := range report.Alerts {
		if report.Alerts[i].Kind == "recovery_incomplete" {
			recAlert = &report.Alerts[i]
		}
	}
	if recAlert == nil {
		t.Fatalf("expected recovery_incomplete alert, got %+v", report.Alerts)
	}
	if recAlert.Level != "medium" || recAlert.Title != "自动补证未完成 2 个" {
		t.Fatalf("recovery_incomplete must stay medium '自动补证未完成 2 个' in testing phase, got %+v", *recAlert)
	}
	if !strings.Contains(report.Markdown, "**[中] 自动补证未完成 2 个**") {
		t.Fatalf("markdown missing '[中] 自动补证未完成 2 个':\n%s", report.Markdown)
	}
}

func TestGolden1204OpenGapDeduplicationAndIncompleteBaselineInfoLevel(t *testing.T) {
	t.Run("deduplicates multiple business_rule gaps in same finding and same function", func(t *testing.T) {
		previous := ScanHealthInput{
			Task: models.ScanTask{Base: models.Base{ID: "prev-clean"}, Status: "completed"},
			Findings: []models.Finding{
				healthFinding("backend/src/controllers/lead.js", 20, "CWE-639", "open", "needs_review",
					[]string{"business_rule: 销售代表之间是否共享线索"}, nil),
			},
		}

		// Current scan has 1 existing + 4 unmerged findings inside invoiceController/create.js (FunctionStartLine=15),
		// each carrying multiple business_rule entries. Without dedup this would count 1 + 4*2 = 9 (surge vs 1!);
		// with per-finding + per-function dedup it counts 1 + 1 = 2 (delta=1 < 3 -> NO surge!).
		f1 := healthFinding("backend/src/controllers/invoiceController/create.js", 51, "CWE-840", "open", "needs_review",
			[]string{"business_rule: 是否允许折扣后零金额发票", "business_rule: 是否要求客户端传参幂等键"}, nil)
		f1.FunctionStartLine = 15
		f2 := healthFinding("backend/src/controllers/invoiceController/create.js", 62, "CWE-799", "open", "needs_review",
			[]string{"business_rule: 是否要求发票号服务端唯一锁", "business_rule: 是否限制同客户并发创建"}, nil)
		f2.FunctionStartLine = 15
		f3 := healthFinding("backend/src/controllers/invoiceController/create.js", 74, "CWE-841", "open", "needs_review",
			[]string{"business_rule: 草稿发票是否可直接标记已付"}, nil)
		f3.FunctionStartLine = 15

		current := ScanHealthInput{
			Task: models.ScanTask{Base: models.Base{ID: "cur-dedup"}, Status: "completed"},
			Findings: []models.Finding{
				healthFinding("backend/src/controllers/lead.js", 20, "CWE-639", "open", "needs_review",
					[]string{"business_rule: 销售代表之间是否共享线索", "business_rule: 管理员是否可跨部门读取"}, nil),
				f1, f2, f3,
			},
		}

		report := BuildScanHealthReport(current, &previous)
		if len(report.OpenGaps) != 1 || report.OpenGaps[0].Key != "business_rule" || report.OpenGaps[0].Count != 2 {
			t.Fatalf("expected deduplicated business_rule count=2, got %+v", report.OpenGaps)
		}
		for _, alert := range report.Alerts {
			if alert.Kind == "open_gap_surge" {
				t.Fatalf("same-finding and same-function variants must not trigger open_gap_surge: %+v", alert)
			}
		}
	})

	t.Run("incomplete prior baseline downgrades genuine open_gap_surge to info", func(t *testing.T) {
		previous := ScanHealthInput{
			Task: models.ScanTask{Base: models.Base{ID: "prev-incomplete"}, Status: "completed"},
		}
		// Previous scan had 10 chains, only 8 completed -> closure rate 80% (< 95%).
		for i := 0; i < 8; i++ {
			previous.Checkpoints = append(previous.Checkpoints, healthCheckpoint("Independent Business Chain Audit", map[string]interface{}{
				"result": ai.BusinessChainResult{JobID: fmt.Sprintf("p-%d", i), Status: "completed", Calls: 2},
			}))
		}
		for i := 8; i < 10; i++ {
			previous.Checkpoints = append(previous.Checkpoints, healthCheckpoint("Independent Business Chain Audit", map[string]interface{}{
				"result": ai.BusinessChainResult{JobID: fmt.Sprintf("p-%d", i), Status: "incomplete", Calls: 4, Gaps: []string{"chain_output_truncated"},
					Checks: []ai.BusinessChainCheck{{Dimension: "object_ownership", Status: "unknown"}}},
			}))
		}

		current := ScanHealthInput{
			Task: models.ScanTask{Base: models.Base{ID: "cur-complete"}, Status: "completed"},
		}
		// Current scan has 10/10 chains completed -> closure rate 100% (>= 95%), and 4 distinct functions with business_rule.
		for i := 0; i < 10; i++ {
			current.Checkpoints = append(current.Checkpoints, healthCheckpoint("Independent Business Chain Audit", map[string]interface{}{
				"result": ai.BusinessChainResult{JobID: fmt.Sprintf("c-%d", i), Status: "completed", Calls: 2},
			}))
		}
		for i := 0; i < 4; i++ {
			f := healthFinding(fmt.Sprintf("backend/src/controllers/mod%d/create.js", i), 20, "CWE-639", "open", "needs_review",
				[]string{"business_rule: 同公司管理员是否共享记录"}, nil)
			f.FunctionStartLine = 10
			current.Findings = append(current.Findings, f)
		}

		report := BuildScanHealthReport(current, &previous)
		var surge *ScanHealthAlert
		for i := range report.Alerts {
			if report.Alerts[i].Kind == "open_gap_surge" {
				surge = &report.Alerts[i]
			}
		}
		if surge == nil || surge.Level != "info" {
			t.Fatalf("expected open_gap_surge at info level against incomplete baseline, got %+v", report.Alerts)
		}
	})
}

func TestGolden1204ContractOverridesAndExpandedCWEFamilies(t *testing.T) {
	current := ScanHealthInput{
		Task: models.ScanTask{Base: models.Base{ID: "cur-overrides"}},
	}
	for i := 0; i < 6; i++ {
		f := healthFinding(fmt.Sprintf("backend/src/controllers/pay%d.js", i), 30+i, "CWE-840", "open", "needs_review",
			nil, map[string]interface{}{"contract_override": true})
		f.VerificationReason = "独立盲审已确认但静态连接器未闭合，护栏保留待复核"
		current.Findings = append(current.Findings, f)
	}
	report := BuildScanHealthReport(current, nil)
	if report.ContractOverrides.Key != "contract_overrides" || report.ContractOverrides.Count != 6 || len(report.ContractOverrides.Examples) != 5 {
		t.Fatalf("unexpected ContractOverrides: %+v", report.ContractOverrides)
	}
	if !strings.Contains(report.Markdown, "契约护栏保留待复核（contract_overrides）6 个") {
		t.Fatalf("markdown missing contract_overrides summary:\n%s", report.Markdown)
	}

	for cwe, wantFamily := range map[string]string{
		"CWE-1104": "dependency",
		"CWE-1395": "dependency",
		"CWE-613":  "intrinsic",
		"CWE-620":  "intrinsic",
		"CWE-640":  "intrinsic",
		"CWE-203":  "intrinsic",
		"CWE-204":  "intrinsic",
		"CWE-829":  "intrinsic",
		"CWE-494":  "intrinsic",
		"CWE-460":  "intrinsic",
		"CWE-476":  "intrinsic",
	} {
		if got := healthCWEContractFamily(cwe); got != wantFamily {
			t.Fatalf("healthCWEContractFamily(%q) = %q, want %q", cwe, got, wantFamily)
		}
	}
}

func TestGolden1204FinalizeEvaluationNarrowColumnsAndBenchmarkGates(t *testing.T) {
	// 1. Verify scanEvaluationFindingColumns excludes multi-hundred-KB TOAST columns.
	joined := "," + strings.Join(scanEvaluationFindingColumns, ",") + ","
	for _, toastCol := range []string{"code_context", "function_code", "poc", "poc_code", "fix_code", "data_flow", "chain_nodes"} {
		if strings.Contains(joined, ","+toastCol+",") {
			t.Fatalf("scanEvaluationFindingColumns must omit TOAST column %q", toastCol)
		}
	}
	for _, requiredCol := range []string{"id", "project_id", "scan_task_id", "file_path", "line_number", "function_start_line", "cwe", "cve", "status", "verification_status", "missing_evidence", "finding_metadata", "evidence_json", "tags"} {
		if !strings.Contains(joined, ","+requiredCol+",") {
			t.Fatalf("scanEvaluationFindingColumns missing required column %q", requiredCol)
		}
	}

	// Verify finalizeScanEvaluation issues narrow SELECT (never SELECT * FROM "findings").
	db, mock := deletedTaskTestDB(t)
	task := &models.ScanTask{Base: models.Base{ID: "task-narrow"}, ProjectID: "proj-narrow", ScanType: "full"}
	mock.ExpectQuery(`^SELECT "id","created_at","updated_at","project_id","scan_task_id",.*"tags" FROM "findings" WHERE \(project_id = \$1 AND scan_task_id = \$2\) AND "findings"\."deleted_at" IS NULL$`).
		WithArgs("proj-narrow", "task-narrow").
		WillReturnRows(sqlmock.NewRows([]string{"id", "project_id", "scan_task_id", "file_path", "line_number", "cwe", "status", "verification_status"}).
			AddRow("f-1", "proj-narrow", "task-narrow", "src/a.js", 12, "CWE-89", "confirmed", "confirmed"))
	mock.ExpectExec(`UPDATE "scan_tasks"`).WillReturnResult(sqlmock.NewResult(1, 1))
	mock.ExpectQuery(`SELECT \* FROM "projects"`).WillReturnError(fmt.Errorf("not found"))
	mock.ExpectQuery(`SELECT \* FROM "benchmark_cases"`).WillReturnRows(sqlmock.NewRows([]string{"id"}))
	mock.ExpectQuery(`SELECT .* FROM "llm_usage_events"`).WillReturnError(fmt.Errorf("no meter"))
	mock.ExpectBegin()
	mock.ExpectExec(`INSERT INTO "benchmark_runs"`).WillReturnResult(sqlmock.NewResult(1, 1))
	mock.ExpectExec(`UPDATE "scan_tasks"`).WillReturnResult(sqlmock.NewResult(1, 1))
	mock.ExpectCommit()

	finalizeScanEvaluation(db, task)
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("finalizeScanEvaluation narrow projection expectations failed: %v", err)
	}

	// 2. Verify EvaluateBenchmarkOffline & EvaluateBenchmarkGate enforce MaxHighHealthAlerts=0,
	// MaxMediumHealthAlerts=0, MaxSecretContractMisapplications=0.
	cases := []models.BenchmarkCase{
		funnelCase("pos-1", "backend/src/controllers/payment.js", 29, "business_logic", "report"),
	}
	cleanFindings := []models.Finding{
		{
			FilePath:           "backend/src/controllers/payment.js",
			LineNumber:         29,
			CWE:                "CWE-840",
			Title:              "业务逻辑与金额完整性校验缺陷",
			Status:             "confirmed",
			VerificationStatus: "confirmed",
		},
		// Legitimate CWE-798 secret rejection MUST NOT count as secret contract misapplication.
		{
			FilePath:           "backend/src/config/dev.js",
			LineNumber:         5,
			CWE:                "CWE-798",
			Title:              "硬编码密钥或凭据暴露",
			Status:             "false_positive",
			VerificationStatus: "rejected",
			VerificationReason: "仅发现运行时敏感键名读取，未发现硬编码凭据或将敏感值输出到外部的泄露点",
		},
	}
	cleanHealth := ScanHealthReport{
		Version: ScanHealthVersion,
		TaskID:  "task-1204-clean",
		Chains:  ScanHealthChains{Total: 88, Completed: 88, ClosureRate: 1.0},
		Alerts: []ScanHealthAlert{
			{Level: "info", Kind: "chain_external_evidence", Title: "2 个业务链检查依赖外部或部署证据"},
		},
	}
	cleanQM, _ := json.Marshal(map[string]interface{}{"scan_health": cleanHealth})
	cleanTask := &models.ScanTask{Base: models.Base{ID: "task-1204-clean"}, QualityMetricsJSON: string(cleanQM)}

	baseline := EvaluateBenchmarkOffline(cleanTask, cases, cleanFindings)
	currentClean := EvaluateBenchmarkOffline(cleanTask, cases, cleanFindings)

	strictThresholds := DefaultBenchmarkGateThresholds()
	strictThresholds.MaxHighHealthAlerts = 0
	strictThresholds.MaxMediumHealthAlerts = 0
	strictThresholds.MaxSecretContractMisapplications = 0

	if gate := EvaluateBenchmarkGate(currentClean, baseline, strictThresholds); !gate.Passed {
		t.Fatalf("clean 1204 run must pass strict health & secret-contract gate, got violations: %v", gate.Violations)
	}

	// Inject high + medium health alerts and 2 non-secret CWEs (CWE-204, CWE-613) rejected by hardcoded-secret contract.
	regressedFindings := append([]models.Finding{}, cleanFindings...)
	for _, cwe := range []string{"CWE-204", "CWE-613"} {
		regressedFindings = append(regressedFindings, models.Finding{
			FilePath:           "backend/src/controllers/auth/login.js",
			LineNumber:         44,
			CWE:                cwe,
			Status:             "false_positive",
			VerificationStatus: "rejected",
			VerificationReason: "仅发现运行时敏感键名读取，未发现硬编码凭据或将敏感值输出到外部的泄露点",
			MissingEvidence:    `["硬编码敏感值或明确的敏感信息泄露点"]`,
		})
	}
	regressedHealth := ScanHealthReport{
		Version: ScanHealthVersion,
		TaskID:  "task-1204-regressed",
		Chains:  ScanHealthChains{Total: 88, Completed: 88, ClosureRate: 1.0},
		Alerts: []ScanHealthAlert{
			{Level: "high", Kind: "verdict_drift", Title: "与上次扫描相比，结论分布明显变化"},
			{Level: "medium", Kind: "recovery_incomplete", Title: "自动补证未完成 1 个"},
		},
	}
	regressedQM, _ := json.Marshal(map[string]interface{}{"scan_health": regressedHealth})
	regressedTask := &models.ScanTask{Base: models.Base{ID: "task-1204-regressed"}, QualityMetricsJSON: string(regressedQM)}

	currentRegressed := EvaluateBenchmarkOffline(regressedTask, cases, regressedFindings)
	gate := EvaluateBenchmarkGate(currentRegressed, baseline, strictThresholds)
	if gate.Passed || len(gate.Violations) != 3 {
		t.Fatalf("expected 3 violations (high alerts, medium alerts, secret misapplications), got %+v", gate)
	}
	joinedViolations := strings.Join(gate.Violations, " | ")
	for _, want := range []string{"自检高危告警数 1 超过门禁上限 0", "自检中危告警数 1 超过门禁上限 0", "非密钥漏洞误套密钥合同数 2 超过门禁上限 0"} {
		if !strings.Contains(joinedViolations, want) {
			t.Fatalf("missing expected violation %q in %q", want, joinedViolations)
		}
	}
}
