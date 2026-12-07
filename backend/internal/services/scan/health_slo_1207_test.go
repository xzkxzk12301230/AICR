package scan

import (
	"fmt"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func TestHealthSLO1207RelocationDoesNotMaskVanishedConfirmedFindings(t *testing.T) {
	const sameModelSnap = `{"llm":{"model":"deepseek-v4.1-flash","analyzer_model":"deepseek-v4.1-flash","confirmer_model":"deepseek-v4.1-flash"}}`

	t.Run("rejected CORS or unrelated class within +-20 lines never masks vanished confirmed CWE-306 or CWE-915", func(t *testing.T) {
		previous := ScanHealthInput{
			Task: models.ScanTask{Base: models.Base{ID: "prev-1207"}, Status: "completed", SnapshotJSON: sameModelSnap},
			Findings: []models.Finding{
				healthFinding("backend/src/app.js", 30, "CWE-306", "confirmed", "confirmed", nil, nil),
				healthFinding("backend/src/controllers/invoiceController/update.js", 25, "CWE-915", "confirmed", "confirmed", nil, nil),
				// Genuine relocation: CWE-306 moved from :50 to :64 (14 lines <= 20, confirmed same family)
				healthFinding("backend/src/routes/authApi.js", 50, "CWE-306", "confirmed", "confirmed", nil, nil),
			},
		}
		current := ScanHealthInput{
			Task: models.ScanTask{Base: models.Base{ID: "cur-1207"}, Status: "completed", SnapshotJSON: sameModelSnap},
			Findings: []models.Finding{
				// Rejected CORS finding 8 lines away from app.js:30 (CWE-306): MUST NOT mask!
				healthFinding("backend/src/app.js", 22, "CWE-942", "false_positive", "rejected", nil, nil),
				// Rejected same-CWE finding 4 lines away from app.js:30: MUST NOT mask!
				healthFinding("backend/src/app.js", 26, "CWE-306", "false_positive", "rejected", nil, nil),
				// Confirmed different-class (CWE-840 business_logic / CWE-79 XSS) 5 lines away from update.js:25 (CWE-915): MUST NOT mask!
				healthFinding("backend/src/controllers/invoiceController/update.js", 20, "CWE-840", "confirmed", "confirmed", nil, nil),
				healthFinding("backend/src/controllers/invoiceController/update.js", 28, "CWE-79", "open", "needs_review", nil, nil),
				// Genuine confirmed same-class CWE-306 shifted by 14 lines (:50 -> :64): MUST match relocation!
				healthFinding("backend/src/routes/authApi.js", 64, "CWE-306", "confirmed", "confirmed", nil, nil),
			},
		}

		nowFacts := collectScanHealthFacts(current)
		if hasRelocatedHealthFinding(nowFacts.activeFileFindings, "backend/src/app.js", 30, healthClass(previous.Findings[0]), 20) {
			t.Fatal("expected hasRelocatedHealthFinding=false when only rejected findings exist within +-20 lines of app.js:30")
		}
		if hasRelocatedHealthFinding(nowFacts.activeFileFindings, "backend/src/controllers/invoiceController/update.js", 25, healthClass(previous.Findings[1]), 20) {
			t.Fatal("expected hasRelocatedHealthFinding=false when only unrelated classes (CWE-840/CWE-79) exist within +-20 lines of CWE-915")
		}
		if !hasRelocatedHealthFinding(nowFacts.activeFileFindings, "backend/src/routes/authApi.js", 50, healthClass(previous.Findings[2]), 20) {
			t.Fatal("expected hasRelocatedHealthFinding=true when confirmed CWE-306 shifted by 14 lines (:50 -> :64)")
		}

		report := BuildScanHealthReport(current, &previous)
		var disappeared *ScanHealthAlert
		for i := range report.Alerts {
			if report.Alerts[i].Kind == "confirmed_disappeared" {
				disappeared = &report.Alerts[i]
			}
		}
		if disappeared == nil {
			t.Fatalf("expected confirmed_disappeared alert for vanished CWE-306 and CWE-915, got %+v", report.Alerts)
		}
		if disappeared.Level != "high" || disappeared.Tier != "blocking" {
			t.Fatalf("expected Level=high Tier=blocking on confirmed_disappeared, got %+v", *disappeared)
		}
		joined := strings.Join(disappeared.Examples, "\n")
		if !strings.Contains(joined, "app.js:30") || !strings.Contains(joined, "update.js:25") {
			t.Fatalf("expected both app.js:30 and update.js:25 in disappeared examples, got %q", joined)
		}
		if strings.Contains(joined, "authApi.js:50") {
			t.Fatalf("relocated authApi.js:50 -> :64 must not appear in disappeared examples, got %q", joined)
		}
	})
}

func TestHealthSLO1207ThreeTierAlertClassification(t *testing.T) {
	const sameModelSnap = `{"llm":{"model":"deepseek-v4.1-flash"}}`

	t.Run("2324-like 92-chain cohort with 0 execution_failed, 1 bounded inconclusive (<3%), and 2 external gets Tier=note and Level=info", func(t *testing.T) {
		previous := ScanHealthInput{
			Task: models.ScanTask{Base: models.Base{ID: "prev-92"}, Status: "completed", SnapshotJSON: sameModelSnap},
			Findings: []models.Finding{
				healthFinding("backend/src/cweSwap.js", 15, "CWE-639", "confirmed", "confirmed", nil, nil),
			},
		}
		current := ScanHealthInput{
			Task: models.ScanTask{Base: models.Base{ID: "cur-92"}, Status: "completed", SnapshotJSON: sameModelSnap},
			Findings: []models.Finding{
				// Cross-family CWE swap without losing confirmed count (1 -> 1): Tier="note", Level="info"
				healthFinding("backend/src/cweSwap.js", 15, "CWE-89", "confirmed", "confirmed", nil, nil),
			},
		}
		for i := 0; i < 89; i++ {
			current.Checkpoints = append(current.Checkpoints, healthCheckpoint("Independent Business Chain Audit", map[string]interface{}{
				"result": ai.BusinessChainResult{JobID: fmt.Sprintf("ok-%02d", i), Status: "completed", Calls: 2},
			}))
		}
		for i := 0; i < 2; i++ {
			current.Checkpoints = append(current.Checkpoints, healthCheckpoint("Independent Business Chain Audit", map[string]interface{}{
				"result": ai.BusinessChainResult{
					JobID:                 fmt.Sprintf("ext-%02d", i),
					Status:                "incomplete",
					Calls:                 2,
					ExternalUnknownChecks: 1,
					Gaps:                  []string{"chain_external_evidence_required"},
					Checks:                []ai.BusinessChainCheck{{Dimension: "tenant_isolation", Status: "unknown", GapScope: "external_or_deployment"}},
				},
			}))
		}
		current.Checkpoints = append(current.Checkpoints, healthCheckpoint("Independent Business Chain Audit", map[string]interface{}{
			"result": ai.BusinessChainResult{
				JobID:  "inc-quote",
				Status: "incomplete",
				Calls:  10,
				Gaps:   []string{"chain_repair_chain_token_budget"},
				Checks: []ai.BusinessChainCheck{{Dimension: "input_boundary", Status: "unknown"}},
			},
		}))

		report := BuildScanHealthReport(current, &previous)
		if report.Chains.Total != 92 || report.Chains.Completed != 89 || report.Chains.ExternalOnlyIncomplete != 2 ||
			report.Chains.Inconclusive != 1 || report.Chains.ExecutionFailed != 0 {
			t.Fatalf("unexpected 92-chain counts: %+v", report.Chains)
		}

		byKind := map[string]ScanHealthAlert{}
		for _, alert := range report.Alerts {
			byKind[alert.Kind] = alert
			if alert.Tier != "note" || alert.Level != "info" {
				t.Fatalf("expected all alerts in clean 2324-like run to be Tier=note Level=info, got %+v", alert)
			}
		}
		for _, wantKind := range []string{"chain_incomplete", "chain_external_evidence", "cwe_label_change"} {
			if _, ok := byKind[wantKind]; !ok {
				t.Fatalf("expected %s note alert, got %+v", wantKind, report.Alerts)
			}
		}
	})

	t.Run("lookup_violation, recovery_incomplete, confirmed_disappeared, and >3% or failed chains get Tier=blocking while drift/surge/repeated get Tier=trend", func(t *testing.T) {
		previous := ScanHealthInput{
			Task: models.ScanTask{Base: models.Base{ID: "prev-defects"}, Status: "completed", SnapshotJSON: sameModelSnap},
			Findings: []models.Finding{
				healthFinding("backend/src/vanished.js", 12, "CWE-306", "confirmed", "confirmed", nil, nil),
			},
		}
		current := ScanHealthInput{
			Task: models.ScanTask{Base: models.Base{ID: "cur-defects"}, Status: "completed_with_warnings", SnapshotJSON: sameModelSnap},
		}
		repeatedMeta := map[string]interface{}{
			"evidence_recovery": ai.EvidenceRecoveryTrace{
				StopReason: "external_evidence_required",
				Steps: []ai.EvidenceRecoveryStep{
					{Round: 1, Requests: []ai.EvidenceRequest{{Kind: "source", FilePath: "src/x.js", Symbol: "fn"}}},
					{Round: 2, Requests: []ai.EvidenceRequest{{Kind: "source", FilePath: "src/x.js", Symbol: "fn"}}},
				},
			},
		}
		for i := 0; i < 6; i++ {
			previous.Findings = append(previous.Findings, healthFinding(fmt.Sprintf("src/d%d.js", i), 10, "CWE-639", "false_positive", "rejected", nil, nil))
			f := healthFinding(fmt.Sprintf("src/d%d.js", i), 10, "CWE-639", "open", "needs_review",
				[]string{"business_rule: 租户隔离规则待确认"}, repeatedMeta)
			f.FunctionStartLine = 5
			current.Findings = append(current.Findings, f)
		}
		current.Findings = append(current.Findings, healthFinding(
			"src/unfinished.js", 44, "CWE-840", "open", "needs_review",
			[]string{"evidence_closure_incomplete:round_limit"},
			map[string]interface{}{"evidence_recovery": ai.EvidenceRecoveryTrace{StopReason: "round_limit", Blocked: true}},
		))
		current.Checkpoints = []models.AgentCheckpoint{
			healthCheckpoint(lookupAuditAgent, map[string]interface{}{
				"violation": LookupViolation{Kind: LookupLinesNotDelivered, Anchor: "src/a.js:10", Detail: "missing line"},
			}),
			healthCheckpoint("Independent Business Chain Audit", map[string]interface{}{
				"result": ai.BusinessChainResult{
					JobID:  "fail-1",
					Status: "incomplete",
					Calls:  4,
					Gaps:   []string{"provider_timeout"},
					Checks: []ai.BusinessChainCheck{{Dimension: "object_ownership", Status: "unknown"}},
				},
			}),
		}

		report := BuildScanHealthReport(current, &previous)
		byKind := map[string]ScanHealthAlert{}
		for _, a := range report.Alerts {
			byKind[a.Kind] = a
		}
		for _, blockingKind := range []string{"lookup_violation", "confirmed_disappeared", "recovery_incomplete", "chain_incomplete"} {
			got, ok := byKind[blockingKind]
			if !ok || got.Tier != "blocking" {
				t.Fatalf("expected %s with Tier=blocking, got %+v (all=%+v)", blockingKind, got, report.Alerts)
			}
		}
		for _, trendKind := range []string{"verdict_drift", "open_gap_surge", "repeated_lookup"} {
			got, ok := byKind[trendKind]
			if !ok || got.Tier != "trend" {
				t.Fatalf("expected %s with Tier=trend, got %+v (all=%+v)", trendKind, got, report.Alerts)
			}
		}
	})
}

func TestHealthSLO1207StageTimingDiscountsQueueWaitAndNormalizesThroughput(t *testing.T) {
	base := time.Date(2026, 12, 6, 23, 24, 0, 0, time.UTC)
	var events []models.AgentEvent

	events = append(events, models.AgentEvent{
		Base:      models.Base{CreatedAt: base},
		AgentName: "Analyzer Agent",
		EventType: "agent_start",
		Status:    "running",
	})

	// Phase 1 (0..30m): 6 active Analyzer batches (5m each = 30m active, 0 queue).
	for i := 0; i < 6; i++ {
		t0 := base.Add(time.Duration(i*5) * time.Minute)
		t1 := t0.Add(5 * time.Minute)
		events = append(events,
			models.AgentEvent{
				Base:         models.Base{CreatedAt: t0},
				AgentName:    "Analyzer Agent",
				EventType:    "analyzer_progress",
				Status:       "running",
				MetadataJSON: `{"active_units":2,"provider_active":2,"provider_queued":0,"completed_inputs":10}`,
			},
			models.AgentEvent{
				Base:         models.Base{CreatedAt: t1},
				AgentName:    "Analyzer Agent",
				EventType:    "analyzer_progress",
				Status:       "completed",
				MetadataJSON: `{"active_units":0,"provider_active":0,"provider_queued":0,"completed_inputs":12}`,
			},
		)
	}

	// Phase 2 (30m..130m = 100m): Business Chain holds all 4 concurrency slots while Analyzer trickles/queues:
	// - 10 trickle cycles x 10m: Analyzer queued/executing for 2m with provider_queued=3 behind 4 Business Chain units,
	//   then idle for 4m + 4m (active_units=0, <=5m gaps that previously inflated activeDur by 80m!).
	chainBase := base.Add(30 * time.Minute)
	for i := 0; i < 10; i++ {
		c0 := chainBase.Add(time.Duration(i*10) * time.Minute)
		events = append(events,
			models.AgentEvent{
				Base:         models.Base{CreatedAt: c0},
				AgentName:    "Business Chain Audit",
				EventType:    "business_chain_audit",
				Status:       "completed",
				MetadataJSON: `{"active_units":4,"provider_active":4,"provider_queued":3}`,
			},
			models.AgentEvent{
				Base:         models.Base{CreatedAt: c0.Add(5 * time.Minute)},
				AgentName:    "Business Chain Audit",
				EventType:    "business_chain_audit",
				Status:       "completed",
				MetadataJSON: `{"active_units":4,"provider_active":4,"provider_queued":0}`,
			},
			models.AgentEvent{
				Base:         models.Base{CreatedAt: c0},
				AgentName:    "Analyzer Agent",
				EventType:    "analyzer_progress",
				Status:       "running",
				MetadataJSON: `{"active_units":1,"provider_active":4,"provider_queued":3,"completed_inputs":20}`,
			},
			models.AgentEvent{
				Base:         models.Base{CreatedAt: c0.Add(2 * time.Minute)},
				AgentName:    "Analyzer Agent",
				EventType:    "analyzer_progress",
				Status:       "completed",
				MetadataJSON: `{"active_units":0,"provider_active":4,"provider_queued":0,"completed_inputs":22}`,
			},
			// Pure provider_active == 0 queued span (2m -> 6m) that must contribute 0 active minutes:
			models.AgentEvent{
				Base:         models.Base{CreatedAt: c0.Add(2 * time.Minute)},
				AgentName:    "Analyzer Agent",
				EventType:    "analyzer_progress",
				Status:       "running",
				MetadataJSON: `{"active_units":1,"provider_active":0,"provider_queued":1,"completed_inputs":22}`,
			},
			models.AgentEvent{
				Base:         models.Base{CreatedAt: c0.Add(6 * time.Minute)},
				AgentName:    "Analyzer Agent",
				EventType:    "analyzer_progress",
				Status:       "completed",
				MetadataJSON: `{"active_units":0,"provider_active":4,"provider_queued":0,"completed_inputs":22}`,
			},
		)
	}

	// Phase 3 (130m..155m = 25m): 5 post-chain Analyzer batches (5m each = 25m active).
	tailBase := base.Add(130 * time.Minute)
	for i := 0; i < 5; i++ {
		t0 := tailBase.Add(time.Duration(i*5) * time.Minute)
		t1 := t0.Add(5 * time.Minute)
		events = append(events,
			models.AgentEvent{
				Base:         models.Base{CreatedAt: t0},
				AgentName:    "Analyzer Agent",
				EventType:    "analyzer_progress",
				Status:       "running",
				MetadataJSON: fmt.Sprintf(`{"active_units":2,"provider_active":2,"provider_queued":0,"completed_inputs":%d}`, 50+i*10),
			},
			models.AgentEvent{
				Base:         models.Base{CreatedAt: t1},
				AgentName:    "Analyzer Agent",
				EventType:    "analyzer_progress",
				Status:       "completed",
				MetadataJSON: fmt.Sprintf(`{"active_units":0,"provider_active":0,"provider_queued":0,"completed_inputs":%d}`, 60+i*10),
			},
		)
	}
	endAt := base.Add(155 * time.Minute)
	events = append(events, models.AgentEvent{
		Base:      models.Base{CreatedAt: endAt},
		AgentName: "Analyzer Agent",
		EventType: "agent_complete",
		Status:    "completed",
	})

	previous := ScanHealthInput{
		Task:   models.ScanTask{Base: models.Base{ID: "prev-timing"}, Status: "completed"},
		Events: healthEvents("Analyzer Agent", base.Add(-12*time.Hour), 55),
	}
	current := ScanHealthInput{
		Task:   models.ScanTask{Base: models.Base{ID: "cur-timing"}, Status: "completed", StartedAt: &base, CompletedAt: &endAt},
		Events: events,
	}

	report := BuildScanHealthReport(current, &previous)
	var analyzer ScanHealthStage
	for _, st := range report.Stages {
		if st.Name == "Analyzer Agent" {
			analyzer = st
		}
	}
	// 30m (phase 1) + 10 * (2m * 1/(1+4) = 0.4m) + 0m (provider_active=0) + 0m (4m idle gaps) + 25m (phase 3) = 59.0m!
	if math.Abs(analyzer.ActiveMinutes-59.0) > 1.0 {
		t.Fatalf("expected Analyzer ActiveMinutes ~59.0m after discounting queue/idle spans (not 155m!), got %+v", analyzer)
	}
	for _, alert := range report.Alerts {
		if alert.Kind == "slower_stage" {
			t.Fatalf("expected no false slower_stage alert after queue wait calibration, got %+v", alert)
		}
	}
}

func TestHealthSLO1207SingleRowSnapshotFetchAndSmallToastBatches(t *testing.T) {
	if auditInfoInsertBatchSize != 15 || chainGraphNodeInsertBatchSize != 15 || chainGraphEdgeInsertBatchSize != 15 {
		t.Fatalf("expected TOAST insert batch sizes reduced to 15, got audit=%d node=%d edge=%d",
			auditInfoInsertBatchSize, chainGraphNodeInsertBatchSize, chainGraphEdgeInsertBatchSize)
	}

	var queries []string
	sqlDB, mock, err := sqlmock.New(sqlmock.QueryMatcherOption(sqlmock.QueryMatcherFunc(func(expected, actual string) error {
		queries = append(queries, actual)
		return sqlmock.QueryMatcherRegexp.Match(expected, actual)
	})))
	if err != nil {
		t.Fatalf("sqlmock.New: %v", err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	db, err := gorm.Open(postgres.New(postgres.Config{Conn: sqlDB}), &gorm.Config{
		SkipDefaultTransaction: true,
		Logger:                 logger.Default.LogMode(logger.Silent),
	})
	if err != nil {
		t.Fatalf("gorm.Open: %v", err)
	}

	now := time.Date(2026, 12, 7, 2, 0, 0, 0, time.UTC)
	cur := &models.ScanTask{Base: models.Base{ID: "cur-1207", CreatedAt: now}, ProjectID: "proj-1", ScanType: "agent"}
	badMetrics := `{"scan_health":{"business_chains":{"total":92,"completed":40,"incomplete":52,"local_incomplete":52,"execution_failed":52,"closure_rate":0.4348}}}`
	goodMetrics := `{"scan_health":{"business_chains":{"total":92,"completed":90,"incomplete":2,"local_incomplete":0,"execution_failed":0,"closure_rate":1.0}}}`

	mock.ExpectQuery(`^SELECT "id","project_id","scan_type","status","phase","error_msg","created_at","updated_at","started_at","completed_at","deleted_at","quality_metrics_json" FROM "scan_tasks"`).
		WithArgs("proj-1", "agent", "cur-1207", now, "completed", "completed_with_warnings", 10).
		WillReturnRows(sqlmock.NewRows([]string{"id", "project_id", "scan_type", "status", "quality_metrics_json", "created_at", "completed_at"}).
			AddRow("scan-unhealthy", "proj-1", "agent", "completed_with_warnings", badMetrics, now.Add(-2*time.Hour), now.Add(-1*time.Hour)).
			AddRow("scan-healthy", "proj-1", "agent", "completed", goodMetrics, now.Add(-5*time.Hour), now.Add(-4*time.Hour)))
	mock.ExpectQuery(`^SELECT .* FROM "findings"`).
		WithArgs("proj-1", "scan-healthy").
		WillReturnRows(sqlmock.NewRows([]string{"id"}))
	mock.ExpectQuery(`^SELECT \* FROM "agent_checkpoints"`).
		WillReturnRows(sqlmock.NewRows([]string{"id"}))
	mock.ExpectQuery(`^SELECT "agent_name","event_type","status","metadata_json","created_at" FROM "agent_events"`).
		WillReturnRows(sqlmock.NewRows([]string{"agent_name", "event_type", "status", "metadata_json", "created_at"}))
	mock.ExpectQuery(`^SELECT "snapshot_json" FROM "scan_tasks" WHERE id = \$1 LIMIT \$2$`).
		WithArgs("scan-healthy", 1).
		WillReturnRows(sqlmock.NewRows([]string{"snapshot_json"}).AddRow(`{"llm":{"model":"deepseek-v4.1-flash"}}`))

	got := previousScanHealthInput(db, cur)
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("sqlmock expectations failed: %v", err)
	}
	if got == nil || got.Task.ID != "scan-healthy" || !strings.Contains(got.Task.SnapshotJSON, "deepseek-v4.1-flash") {
		t.Fatalf("expected scan-healthy with populated SnapshotJSON, got %+v", got)
	}
	if strings.Contains(queries[0], "snapshot_json") {
		t.Fatalf("expected candidate LIMIT 10 query to omit snapshot_json, got: %s", queries[0])
	}
}
