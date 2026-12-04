package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"testing"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
)

func TestResolveNodeModuleIndexWithExplicitExtension(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"backend/src/controllers/coreControllers/adminAuth/index.js": "const login = (req, res) => { return res.json({ ok: true }); };\nmodule.exports = { login };\n",
		"frontend/src/components/AuthForm/index.tsx":                 "export function AuthForm() { return <form />; }\n",
		"frontend/src/widgets/Chart/index.jsx":                       "export function Chart() { return <div />; }\n",
	})
	resolver := newRepositoryEvidenceResolver(root, files, index)

	for _, tc := range []struct {
		name       string
		reqPath    string
		wantFile   string
		wantSubstr string
	}{
		{
			name:       "explicit .js resolves to directory index.js",
			reqPath:    "backend/src/controllers/coreControllers/adminAuth.js",
			wantFile:   "backend/src/controllers/coreControllers/adminAuth/index.js",
			wantSubstr: "login",
		},
		{
			name:       "explicit .ts resolves to directory index.tsx",
			reqPath:    "frontend/src/components/AuthForm.ts",
			wantFile:   "frontend/src/components/AuthForm/index.tsx",
			wantSubstr: "AuthForm",
		},
		{
			name:       "bare directory path resolves to index.jsx",
			reqPath:    "frontend/src/widgets/Chart",
			wantFile:   "frontend/src/widgets/Chart/index.jsx",
			wantSubstr: "Chart",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := resolver.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{
				{Kind: "source", FilePath: tc.reqPath, Line: 1},
			})
			if !got.Complete || len(got.References) != 1 {
				t.Fatalf("expected resolved reference for %s, got %#v", tc.reqPath, got)
			}
			if got.References[0].FilePath != tc.wantFile || !strings.Contains(got.References[0].Code, tc.wantSubstr) {
				t.Fatalf("resolved file=%q code=%q, want file=%q containing %q", got.References[0].FilePath, got.References[0].Code, tc.wantFile, tc.wantSubstr)
			}
		})
	}
}

func TestMergeFindingVerificationTieredTieBreak(t *testing.T) {
	tier3Confirmed := models.Finding{
		FilePath:           "src/order.js",
		LineNumber:         42,
		EndLine:            44,
		Severity:           "high",
		CWE:                "CWE-89",
		Category:           "SQL 注入",
		Title:              "SQL 注入",
		Scanner:            "ai_llm",
		Status:             "confirmed",
		VerificationStatus: "confirmed",
		VerificationMethod: "independent_blind_review",
		VerificationReason: "Confirmer blind review verified taint from req.query.id to raw SQL.",
		CodeSnippet:        "42 | db.query('SELECT * FROM orders WHERE id=' + req.query.id)",
		ChainNodes:         `[{"role":"source","name":"req.query.id","line":40},{"role":"sink","name":"db.query","line":42}]`,
		FindingMetadata:    `{"deterministic_proof":{"status":"verified"}}`,
	}
	tier1SinkRejected := models.Finding{
		FilePath:           "src/order.js",
		LineNumber:         42,
		EndLine:            44,
		Severity:           "high",
		CWE:                "CWE-89",
		Category:           "SQL 注入",
		Title:              "[Sink] SQL 注入",
		Scanner:            "sink_discovery",
		Status:             "false_positive",
		VerificationStatus: "rejected",
		VerificationReason: "sink discovery candidate was not proven by a source-backed confirmed flow",
		MissingEvidence:    `["source-backed confirmed flow"]`,
	}

	for name, merged := range map[string]models.Finding{
		"tier3_base":    mergeFinding(tier3Confirmed, tier1SinkRejected),
		"tier1_base":    mergeFinding(tier1SinkRejected, tier3Confirmed),
		"full_scan_a_b": mergeScanFindings([]models.Finding{tier3Confirmed, tier1SinkRejected})[0],
		"full_scan_b_a": mergeScanFindings([]models.Finding{tier1SinkRejected, tier3Confirmed})[0],
	} {
		if merged.VerificationStatus != "confirmed" || merged.Status != "confirmed" {
			t.Fatalf("%s: expected Tier 3 confirmed to prevail over Tier 1 sink rejection, got status=%q verif=%q reason=%q",
				name, merged.Status, merged.VerificationStatus, merged.VerificationReason)
		}
		if strings.Contains(merged.VerificationReason, "Conflicting verification evidence") {
			t.Fatalf("%s: Tier 3 vs Tier 1 should not downgrade to conflicting evidence: %q", name, merged.VerificationReason)
		}
		meta := findingMetadataObject(merged.FindingMetadata)
		superseded, ok := meta["superseded_conflict"].(map[string]interface{})
		if !ok || superseded["winning_status"] != "confirmed" || superseded["superseded_status"] != "rejected" {
			t.Fatalf("%s: expected superseded_conflict metadata, got %#v", name, meta)
		}
	}

	// Symmetric asymmetry: Tier 3 blind-reviewed rejection vs Tier 1 rule-only confirmation.
	tier3Rejected := models.Finding{
		FilePath:           "src/safe.js",
		LineNumber:         15,
		CWE:                "CWE-89",
		Scanner:            "ai_llm",
		Status:             "false_positive",
		VerificationStatus: "rejected",
		VerificationMethod: "independent_blind_review",
		VerificationReason: "Confirmer verified parameterized placeholder binding.",
		CodeSnippet:        "15 | db.query('SELECT * FROM t WHERE id = ?', [id])",
	}
	tier1Confirmed := models.Finding{
		FilePath:           "src/safe.js",
		LineNumber:         15,
		CWE:                "CWE-89",
		Scanner:            "rule",
		Status:             "confirmed",
		VerificationStatus: "confirmed",
		VerificationReason: "heuristic regex match",
	}
	mergedRej := mergeFinding(tier1Confirmed, tier3Rejected)
	if mergedRej.VerificationStatus != "rejected" || mergedRej.Status != "false_positive" {
		t.Fatalf("expected Tier 3 rejected to prevail over Tier 1 heuristic confirmed, got status=%q verif=%q", mergedRej.Status, mergedRej.VerificationStatus)
	}

	// Substantive AI conflict (Tier 2 Analyzer vs Tier 3 Confirmer) MUST remain needs_review.
	tier2Confirmed := models.Finding{
		FilePath:           "src/disputed.js",
		LineNumber:         30,
		CWE:                "CWE-639",
		Scanner:            "ai_llm",
		Status:             "confirmed",
		VerificationStatus: "confirmed",
		VerificationReason: "Analyzer confirmed missing tenant filter in controller.",
		CodeSnippet:        "30 | Model.findById(req.params.id)",
	}
	tier3OtherRejected := tier3Rejected
	tier3OtherRejected.FilePath = "src/disputed.js"
	tier3OtherRejected.LineNumber = 30
	tier3OtherRejected.CWE = "CWE-639"
	disputed := mergeFindingVerification(tier2Confirmed, tier3OtherRejected)
	if disputed.VerificationStatus != "needs_review" || !strings.Contains(disputed.VerificationReason, "Conflicting verification evidence") {
		t.Fatalf("substantive Tier 2 vs Tier 3 conflict must remain needs_review, got verif=%q reason=%q", disputed.VerificationStatus, disputed.VerificationReason)
	}
}

func TestQualityScoreExcludesNotRequiredDependencyFromReviewDenominator(t *testing.T) {
	var findings []models.Finding
	// 102 deterministic trivy dependency findings (51 high, 51 medium) with verification_status="not_required".
	for i := 0; i < 102; i++ {
		sev := "medium"
		if i < 51 {
			sev = "high"
		}
		findings = append(findings, models.Finding{
			FilePath:           "backend/package-lock.json",
			LineNumber:         i + 1,
			Severity:           sev,
			Scanner:            "trivy",
			CVE:                fmt.Sprintf("CVE-2026-%04d", 1000+i),
			Title:              fmt.Sprintf("pkg-%d：已知组件漏洞", i),
			Description:        "锁文件固定版本命中已知漏洞。",
			Status:             "open",
			VerificationStatus: "not_required",
			EvidenceJSON:       fmt.Sprintf(`{"tool":"trivy","finding_type":"dependency","rule_id":"CVE-2026-%04d","package_name":"pkg-%d","installed_version":"1.0.0"}`, 1000+i, i),
		})
	}
	// 184 AI-auditable source findings (109 high, 75 medium), all reviewed by AI:
	// 36 confirmed, 130 rejected, 18 needs_review.
	for i := 0; i < 184; i++ {
		sev := "medium"
		if i < 109 {
			sev = "high"
		}
		status, verif := "false_positive", "rejected"
		switch {
		case i < 36:
			status, verif = "confirmed", "confirmed"
		case i < 54:
			status, verif = "open", "needs_review"
		}
		findings = append(findings, models.Finding{
			FilePath:           fmt.Sprintf("backend/src/ctrl_%d.js", i),
			LineNumber:         10,
			Severity:           sev,
			Scanner:            "ai_llm",
			CWE:                "CWE-639",
			Title:              "对象级授权缺失（IDOR/BOLA）",
			Status:             status,
			VerificationStatus: verif,
		})
	}

	quality, _, metrics := computeScanQualityMetrics(findings)
	if metrics["total_findings"] != 286 || metrics["deterministic_tool_findings"] != 102 || metrics["ai_auditable_findings"] != 184 || metrics["ai_auditable_high_risk"] != 109 {
		t.Fatalf("unexpected auditable counts: %#v", metrics)
	}
	if metrics["high_risk_findings"] != 160 || metrics["high_risk_reviewed"] != 109 {
		t.Fatalf("backward-compatible high_risk keys changed: %#v", metrics)
	}
	if cov, _ := metrics["review_coverage"].(float64); math.Abs(cov-1.0) > 1e-9 {
		t.Fatalf("review_coverage = %v, want 1.0", cov)
	}
	if rate, _ := metrics["ai_review_rate"].(float64); math.Abs(rate-1.0) > 1e-9 {
		t.Fatalf("ai_review_rate = %v, want 1.0", rate)
	}
	breakdown, ok := metrics["reportable_breakdown"].(map[string]int)
	if !ok || breakdown["ai_confirmed"] != 36 || breakdown["deterministic_dependency"] != 102 || breakdown["needs_review_queue"] != 18 || breakdown["rejected_false_positive"] != 130 {
		t.Fatalf("unexpected reportable_breakdown: %#v", metrics["reportable_breakdown"])
	}
	if quality < 85.0 {
		t.Fatalf("quality_score = %.2f, expected > 85 after excluding not_required dependencies from denominators", quality)
	}
}

func TestScanHealthLocationPrecedenceAndMultiCategoryCoexistence(t *testing.T) {
	fConfirmed := healthFinding("src/order.js", 42, "CWE-639", "confirmed", "confirmed", nil, nil)
	fRejectedSameClass := healthFinding("src/order.js", 42, "CWE-639", "false_positive", "rejected", nil, nil)
	fRejectedOtherClass := healthFinding("src/order.js", 42, "CWE-89", "false_positive", "rejected", nil, nil)

	for _, order := range [][]models.Finding{
		{fConfirmed, fRejectedSameClass, fRejectedOtherClass},
		{fRejectedSameClass, fRejectedOtherClass, fConfirmed},
	} {
		input := ScanHealthInput{Task: models.ScanTask{Base: models.Base{ID: "cur"}}, Findings: order}
		facts := collectScanHealthFacts(input)
		if got := facts.locations["src/order.js:42|object_authorization"]; got != "confirmed" {
			t.Fatalf("same location|class must keep highest precedence 'confirmed', got %q", got)
		}
		report := BuildScanHealthReport(input, nil)
		if report.MultiCategoryCoexistence.Count != 1 || len(report.MultiCategoryCoexistence.Examples) != 1 {
			t.Fatalf("expected multi_category_coexistence=1, got %+v", report.MultiCategoryCoexistence)
		}
	}
}

func TestScanHealthVerdictDriftBaselineComparabilityAndCWEOffset(t *testing.T) {
	const sameModel = `{"llm":{"model":"deepseek-v4.1-flash"}}`

	t.Run("incomplete prior baseline downgrades verdict_drift to info", func(t *testing.T) {
		previous := ScanHealthInput{Task: models.ScanTask{Base: models.Base{ID: "prev-1202"}, Status: "completed_with_warnings", SnapshotJSON: sameModel}}
		current := ScanHealthInput{Task: models.ScanTask{Base: models.Base{ID: "cur-1203"}, Status: "completed", SnapshotJSON: sameModel}}
		// 88 local chains, 73 completed -> closure rate 82.95% (< 95%).
		for i := 0; i < 73; i++ {
			previous.Checkpoints = append(previous.Checkpoints, healthCheckpoint("Independent Business Chain Audit", map[string]interface{}{
				"result": ai.BusinessChainResult{JobID: fmt.Sprintf("c-%d", i), Status: "completed", Calls: 2},
			}))
		}
		for i := 73; i < 88; i++ {
			previous.Checkpoints = append(previous.Checkpoints, healthCheckpoint("Independent Business Chain Audit", map[string]interface{}{
				"result": ai.BusinessChainResult{JobID: fmt.Sprintf("c-%d", i), Status: "incomplete", Calls: 4, Gaps: []string{"chain_output_truncated"},
					Checks: []ai.BusinessChainCheck{{Dimension: "object_ownership", Status: "unknown"}}},
			}))
		}
		for i := 0; i < 8; i++ {
			file := fmt.Sprintf("src/item%d.js", i)
			if i < 6 {
				previous.Findings = append(previous.Findings, healthFinding(file, 10, "CWE-639", "confirmed", "confirmed", nil, nil))
			} else {
				previous.Findings = append(previous.Findings, healthFinding(file, 10, "CWE-639", "false_positive", "rejected", nil, nil))
			}
			if i < 2 {
				current.Findings = append(current.Findings, healthFinding(file, 10, "CWE-639", "confirmed", "confirmed", nil, nil))
			} else {
				current.Findings = append(current.Findings, healthFinding(file, 10, "CWE-639", "false_positive", "rejected", nil, nil))
			}
		}

		report := BuildScanHealthReport(current, &previous)
		var drift *ScanHealthAlert
		for i := range report.Alerts {
			if report.Alerts[i].Kind == "verdict_drift" {
				drift = &report.Alerts[i]
			}
		}
		if drift == nil || drift.Level != "info" || !strings.Contains(drift.Title, "闭合率 83.0%") {
			t.Fatalf("expected info verdict_drift noting 83.0%% closure baseline, got %+v", report.Alerts)
		}
	})

	t.Run("cross-class same-location CWE relocation downgrades verdict_drift to info", func(t *testing.T) {
		previous := ScanHealthInput{Task: models.ScanTask{Base: models.Base{ID: "prev-complete"}, Status: "completed", SnapshotJSON: sameModel}}
		current := ScanHealthInput{Task: models.ScanTask{Base: models.Base{ID: "cur-relocated"}, Status: "completed", SnapshotJSON: sameModel}}

		// Locations pay0..pay3 were confirmed CWE-841 (workflow) in previous; pay0 stays CWE-841, pay1..pay3 become confirmed CWE-799 in current.
		for i := 0; i < 4; i++ {
			loc := fmt.Sprintf("src/pay%d.js", i)
			previous.Findings = append(previous.Findings, healthFinding(loc, 20, "CWE-841", "confirmed", "confirmed", nil, nil))
			if i == 0 {
				current.Findings = append(current.Findings, healthFinding(loc, 20, "CWE-841", "confirmed", "confirmed", nil, nil))
			} else {
				current.Findings = append(current.Findings, healthFinding(loc, 20, "CWE-799", "confirmed", "confirmed", nil, nil))
			}
		}
		// Keep 2 stable CWE-799 confirmed and 4 stable rejected in each bucket so totals >= 5 and shares shift >= 25%.
		for i := 0; i < 2; i++ {
			loc := fmt.Sprintf("src/idem%d.js", i)
			previous.Findings = append(previous.Findings, healthFinding(loc, 30, "CWE-799", "confirmed", "confirmed", nil, nil))
			current.Findings = append(current.Findings, healthFinding(loc, 30, "CWE-799", "confirmed", "confirmed", nil, nil))
		}
		for i := 0; i < 4; i++ {
			previous.Findings = append(previous.Findings,
				healthFinding(fmt.Sprintf("src/wf_rej%d.js", i), 11, "CWE-841", "false_positive", "rejected", nil, nil),
				healthFinding(fmt.Sprintf("src/su_rej%d.js", i), 12, "CWE-799", "false_positive", "rejected", nil, nil),
			)
			current.Findings = append(current.Findings,
				healthFinding(fmt.Sprintf("src/wf_rej%d.js", i), 11, "CWE-841", "false_positive", "rejected", nil, nil),
				healthFinding(fmt.Sprintf("src/su_rej%d.js", i), 12, "CWE-799", "false_positive", "rejected", nil, nil),
			)
		}

		report := BuildScanHealthReport(current, &previous)
		var drift *ScanHealthAlert
		for i := range report.Alerts {
			if report.Alerts[i].Kind == "verdict_drift" {
				drift = &report.Alerts[i]
			}
		}
		if drift == nil || drift.Level != "info" || !strings.Contains(drift.Title, "跨类别 CWE") {
			t.Fatalf("expected info verdict_drift for cross-class CWE relocation, got %+v", report.Alerts)
		}
	})

	t.Run("deployment facts checklist aggregates external chain checks and open gaps", func(t *testing.T) {
		current := ScanHealthInput{
			Task: models.ScanTask{Base: models.Base{ID: "cur-facts"}},
			Findings: []models.Finding{
				healthFinding("src/a.js", 10, "CWE-639", "open", "needs_review", []string{"business_rule: 同一公司内多管理员是否共享客户记录"}, nil),
				healthFinding("src/b.js", 12, "CWE-639", "open", "needs_review", []string{"business_rule: 同一公司内多管理员是否共享客户记录"}, nil),
				healthFinding("src/c.js", 15, "CWE-16", "open", "needs_review", []string{"runtime_configuration: 反向代理是否强制剥离 X-Forwarded-User"}, nil),
			},
			Checkpoints: []models.AgentCheckpoint{
				healthCheckpoint("Independent Business Chain Audit", map[string]interface{}{
					"result": ai.BusinessChainResult{
						JobID:                 "chain-ext-1",
						Status:                "incomplete",
						Calls:                 3,
						ExternalUnknownChecks: 1,
						Gaps:                  []string{"chain_external_evidence_required"},
						Checks: []ai.BusinessChainCheck{{
							Dimension:   "tenant_isolation",
							Status:      "unknown",
							GapScope:    "external_or_deployment",
							MissingFact: "API 网关是否注入可信租户头",
						}},
					},
				}),
			},
		}
		report := BuildScanHealthReport(current, nil)
		if len(report.DeploymentFactsChecklist) != 3 {
			t.Fatalf("expected 3 deduplicated checklist items, got %+v", report.DeploymentFactsChecklist)
		}
		if report.DeploymentFactsChecklist[0].Category != "business_rule" || report.DeploymentFactsChecklist[0].AffectedCount != 2 || report.DeploymentFactsChecklist[0].SuggestedInvariant == "" {
			t.Fatalf("unexpected top checklist item: %+v", report.DeploymentFactsChecklist[0])
		}
	})
}

func TestHumanReviewKnowledgeCrossCWESemanticFamilyReuse(t *testing.T) {
	db, mock := deletedTaskTestDB(t)
	task := &models.ScanTask{Base: models.Base{ID: "task-1203"}, ProjectID: "proj-1"}

	cols := []string{"id", "signature", "verdict", "title", "category", "cwe", "source", "file_path", "line_number", "content"}
	mock.ExpectQuery(`SELECT "id","signature","verdict","title","category","cwe","source","file_path","line_number","content" FROM "finding_review_knowledge"`).
		WillReturnRows(sqlmock.NewRows(cols).
			AddRow("k-auth", "class:object_authorization|loc:src/order.js:40|cwe:cwe_639", "false_positive", "管理员同租户可见", "对象级授权缺失", "CWE-639", "manual_review", "src/order.js", 40, "业务确认允许同租户管理员查看").
			AddRow("k-wf", "class:workflow|loc:src/pay.js:18|cwe:cwe_841", "confirmed", "重复支付", "业务流程缺陷", "CWE-841", "manual_review", "src/pay.js", 18, "人工确认缺少幂等锁"))
	mock.ExpectQuery(`SELECT "id","file_path","line_number","severity","category","title","description","expected" FROM "benchmark_cases"`).
		WillReturnRows(sqlmock.NewRows([]string{"id", "file_path", "line_number", "severity", "category", "title", "description", "expected"}))

	input := []models.Finding{
		{
			ProjectID:          "proj-1",
			FilePath:           "src/order.js",
			LineNumber:         42, // within <= 3 lines of 40, CWE-862 in same authorization_ownership family as CWE-639
			CWE:                "CWE-862",
			Category:           "访问控制缺陷",
			Title:              "访问控制缺陷",
			Status:             "confirmed",
			VerificationStatus: "confirmed",
			Confidence:         0.9,
		},
		{
			ProjectID:          "proj-1",
			FilePath:           "src/pay.js",
			LineNumber:         20, // within <= 3 lines of 18, CWE-799 in same workflow_state_concurrency family as CWE-841
			CWE:                "CWE-799",
			Category:           "单次业务操作可被重复执行",
			Title:              "单次业务操作可被重复执行",
			Status:             "open",
			VerificationStatus: "needs_review",
			Confidence:         0.6,
		},
		{
			ProjectID:          "proj-1",
			FilePath:           "src/order.js",
			LineNumber:         41, // close line, but CWE-89 (SQLi) is NOT in authorization_ownership family
			CWE:                "CWE-89",
			Category:           "SQL 注入",
			Title:              "SQL 注入",
			Status:             "confirmed",
			VerificationStatus: "confirmed",
			Confidence:         0.9,
		},
	}

	got, err := applyFindingReviewKnowledge(db, task, input)
	if err != nil {
		t.Fatalf("applyFindingReviewKnowledge failed: %v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("sqlmock expectations: %v", err)
	}

	if got[0].Status != "false_positive" || got[0].VerificationStatus != "rejected" {
		t.Fatalf("expected CWE-862 finding to reuse CWE-639 manual false_positive, got %+v", got[0])
	}
	if !strings.Contains(got[0].CWE, "CWE-862") || !strings.Contains(got[0].CWE, "CWE-639") {
		t.Fatalf("expected both new and prior CWE labels preserved, got CWE=%q tags=%q", got[0].CWE, got[0].Tags)
	}

	if got[1].Status != "confirmed" || got[1].VerificationStatus != "confirmed" {
		t.Fatalf("expected CWE-799 finding to reuse CWE-841 manual confirmation, got %+v", got[1])
	}
	if !strings.Contains(got[1].CWE, "CWE-799") || !strings.Contains(got[1].CWE, "CWE-841") {
		t.Fatalf("expected both CWE-799 and CWE-841 preserved, got CWE=%q", got[1].CWE)
	}

	if got[2].Status != "confirmed" || got[2].VerificationStatus != "confirmed" || got[2].CWE != "CWE-89" {
		t.Fatalf("unrelated CWE-89 must not match authorization review knowledge: %+v", got[2])
	}
}

func TestBenchmarkRegressionWithFindingsSkipsDuplicateFindingsSelect(t *testing.T) {
	db, mock := deletedTaskTestDB(t)
	task := &models.ScanTask{Base: models.Base{ID: "task-bench"}, ProjectID: "proj-bench"}

	mock.ExpectQuery(`SELECT \* FROM "projects"`).WillReturnError(fmt.Errorf("not found"))
	mock.ExpectQuery(`SELECT \* FROM "benchmark_cases"`).
		WillReturnRows(sqlmock.NewRows([]string{"id", "project_id", "title", "file_path", "line_number", "taxonomy", "expected", "is_active"}).
			AddRow("c1", "proj-bench", "SQL 注入", "src/Dao.java", 10, "sql_injection", `{"expectation":"report"}`, true))
	// Notice: NO SELECT FROM "findings" is expected here because findings are passed in memory!
	mock.ExpectQuery(`SELECT .* FROM "llm_usage_events"`).WillReturnError(fmt.Errorf("no meter"))
	mock.ExpectBegin()
	mock.ExpectExec(`INSERT INTO "benchmark_runs"`).WillReturnResult(sqlmock.NewResult(1, 1))
	mock.ExpectExec(`UPDATE "scan_tasks"`).WillReturnResult(sqlmock.NewResult(1, 1))
	mock.ExpectCommit()

	inMemoryFindings := []models.Finding{{
		Base:               models.Base{ID: "f-mem-1"},
		ProjectID:          "proj-bench",
		ScanTaskID:         "task-bench",
		FilePath:           "src/Dao.java",
		LineNumber:         10,
		CWE:                "CWE-89",
		Title:              "SQL 注入",
		Status:             "confirmed",
		VerificationStatus: "confirmed",
	}}

	run, metrics, err := runBenchmarkRegressionWithFindings(db, task, inMemoryFindings)
	if err != nil {
		t.Fatalf("runBenchmarkRegressionWithFindings failed: %v", err)
	}
	if run == nil || run.ConfirmedMatchedCases != 1 || metrics["confirmed_recall"] != 1.0 {
		t.Fatalf("unexpected benchmark run result: run=%+v metrics=%+v", run, metrics)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("sqlmock expectations failed (duplicate findings query executed?): %v", err)
	}

	// Verify scanHealthFindingColumns excludes heavy TOAST columns.
	joinedCols := "," + strings.Join(scanHealthFindingColumns, ",") + ","
	for _, forbidden := range []string{"code_snippet", "function_code", "fix_code", "poc", "data_flow", "evidence_json", "chain_nodes"} {
		if strings.Contains(joinedCols, ","+forbidden+",") {
			t.Fatalf("scanHealthFindingColumns must not select heavy TOAST column %q", forbidden)
		}
	}
}

func TestEvalgateOperationalHealthThresholds(t *testing.T) {
	cases := []models.BenchmarkCase{
		funnelCase("a", "src/A.java", 10, "sql_injection", "report"),
	}
	findings := []models.Finding{
		{FilePath: "src/A.java", LineNumber: 10, CWE: "CWE-89", Title: "SQL 注入", VerificationStatus: "confirmed"},
	}

	makeTask := func(total int, closure float64, execFailed, recoveryIncomplete int) *models.ScanTask {
		qm := map[string]interface{}{
			"scan_health": map[string]interface{}{
				"business_chains": map[string]interface{}{
					"total":            total,
					"closure_rate":     closure,
					"execution_failed": execFailed,
				},
				"recovery_stops": []map[string]interface{}{
					{"key": "round_limit（未完成）", "count": recoveryIncomplete},
					{"key": "round_limit（后续已关闭）", "count": 4},
				},
			},
		}
		raw, _ := json.Marshal(qm)
		return &models.ScanTask{QualityMetricsJSON: string(raw)}
	}

	baseline := EvaluateBenchmarkOffline(makeTask(91, 0.9888, 0, 0), cases, findings)
	healthy := EvaluateBenchmarkOffline(makeTask(91, 0.9888, 0, 0), cases, findings)
	if gate := EvaluateBenchmarkGate(healthy, baseline, DefaultBenchmarkGateThresholds()); !gate.Passed {
		t.Fatalf("healthy operational run must pass gate, violations=%v", gate.Violations)
	}

	lowClosure := EvaluateBenchmarkOffline(makeTask(91, 0.8295, 0, 0), cases, findings)
	if gate := EvaluateBenchmarkGate(lowClosure, baseline, DefaultBenchmarkGateThresholds()); gate.Passed || len(gate.Violations) != 1 || !strings.Contains(gate.Violations[0], "闭合率") {
		t.Fatalf("closure_rate < 0.95 must fail gate, got %+v", gate)
	}

	execFailAndRecovery := EvaluateBenchmarkOffline(makeTask(91, 0.97, 2, 1), cases, findings)
	if gate := EvaluateBenchmarkGate(execFailAndRecovery, baseline, DefaultBenchmarkGateThresholds()); gate.Passed || len(gate.Violations) != 2 {
		t.Fatalf("execution_failed > 0 and recovery_incomplete > 0 must fail gate, got %+v", gate)
	}

	// Zero business chains must NOT fail MinChainClosureRate even if closure_rate is 0.
	noChains := EvaluateBenchmarkOffline(makeTask(0, 0, 0, 0), cases, findings)
	if gate := EvaluateBenchmarkGate(noChains, baseline, DefaultBenchmarkGateThresholds()); !gate.Passed {
		t.Fatalf("zero-chain task must not fail MinChainClosureRate, violations=%v", gate.Violations)
	}
}
