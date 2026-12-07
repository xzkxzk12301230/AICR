package scan

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
	"github.com/aicr/platform/internal/services/sandbox"
)

func TestGolden1205PreviousScanHealthSelectsHealthyBaselineOverCrashedPrior(t *testing.T) {
	created := time.Date(2026, 12, 5, 18, 0, 0, 0, time.UTC)
	crashedFinished := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	healthyFinished := time.Date(2026, 12, 4, 20, 0, 0, 0, time.UTC)
	curTask := &models.ScanTask{
		Base:      models.Base{ID: "cur-1205", CreatedAt: created},
		ProjectID: "proj-idurar",
		ScanType:  "agent",
	}

	crashedMetrics := `{"scan_health":{"business_chains":{"total":83,"completed":31,"incomplete":52,"local_incomplete":52,"execution_failed":52,"closure_rate":0.374}}}`
	healthyMetrics := `{"scan_health":{"business_chains":{"total":83,"completed":83,"incomplete":0,"local_incomplete":0,"execution_failed":0,"closure_rate":1.0}}}`

	t.Run("skips 37.4%-closure crashed b43d0996 and selects healthy 6cc0fc9b", func(t *testing.T) {
		db, mock := deletedTaskTestDB(t)
		mock.ExpectQuery(`^SELECT "id","project_id","scan_type","status","phase","error_msg","created_at","updated_at","started_at","completed_at","deleted_at","quality_metrics_json" FROM "scan_tasks" WHERE [^"]*ORDER BY created_at DESC LIMIT \$7$`).
			WithArgs("proj-idurar", "agent", "cur-1205", created, "completed", "completed_with_warnings", 10).
			WillReturnRows(sqlmock.NewRows([]string{"id", "project_id", "scan_type", "status", "quality_metrics_json", "created_at", "completed_at", "deleted_at"}).
				AddRow("b43d0996", "proj-idurar", "agent", "completed_with_warnings", crashedMetrics, crashedFinished.Add(-2*time.Hour), crashedFinished, nil).
				AddRow("6cc0fc9b", "proj-idurar", "agent", "completed", healthyMetrics, healthyFinished.Add(-4*time.Hour), healthyFinished, nil))

		mock.ExpectQuery(`^SELECT "id","project_id","scan_task_id","file_path","line_number","end_line","function_start_line","severity","dimension","scanner","cwe","category","title","vulnerability_type","description","status","verification_status","verification_reason","confidence_tier","missing_evidence","finding_metadata" FROM "findings" WHERE \(?project_id = \$1 AND scan_task_id = \$2\)? AND "findings"\."deleted_at" IS NULL$`).
			WithArgs("proj-idurar", "6cc0fc9b").
			WillReturnRows(sqlmock.NewRows([]string{"id", "scan_task_id", "file_path", "line_number", "cwe", "status", "verification_status"}).
				AddRow("f-healthy-1", "6cc0fc9b", "backend/src/controllers/paymentController/update.js", 10, "CWE-840", "confirmed", "confirmed"))
		mock.ExpectQuery(`^SELECT \* FROM "agent_checkpoints" WHERE \(?task_id = \$1 AND agent_name IN \(\$2,\$3,\$4\)\)? AND "agent_checkpoints"\."deleted_at" IS NULL ORDER BY created_at ASC$`).
			WillReturnRows(sqlmock.NewRows([]string{"id"}))
		mock.ExpectQuery(`^SELECT "agent_name","event_type","status","metadata_json","created_at" FROM "agent_events" WHERE \(?task_id = \$1\)? AND "agent_events"\."deleted_at" IS NULL$`).
			WillReturnRows(sqlmock.NewRows([]string{"agent_name", "event_type", "status", "metadata_json", "created_at"}))
		mock.ExpectQuery(`^SELECT "snapshot_json" FROM "scan_tasks" WHERE id = \$1 LIMIT \$2$`).
			WithArgs("6cc0fc9b", 1).
			WillReturnRows(sqlmock.NewRows([]string{"snapshot_json"}).AddRow("{}"))

		previous := previousScanHealthInput(db, curTask)
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatalf("sqlmock expectations failed: %v", err)
		}
		if previous == nil || previous.Task.ID != "6cc0fc9b" {
			t.Fatalf("expected healthy baseline 6cc0fc9b, got %+v", previous)
		}
	})

	t.Run("falls back to most recent prior scan when no healthy candidate exists", func(t *testing.T) {
		db, mock := deletedTaskTestDB(t)
		olderCrashedMetrics := `{"scan_health":{"business_chains":{"total":80,"completed":20,"incomplete":60,"local_incomplete":60,"execution_failed":60,"closure_rate":0.25}}}`
		mock.ExpectQuery(`^SELECT "id","project_id","scan_type","status","phase","error_msg","created_at","updated_at","started_at","completed_at","deleted_at","quality_metrics_json" FROM "scan_tasks" WHERE [^"]*ORDER BY created_at DESC LIMIT \$7$`).
			WithArgs("proj-idurar", "agent", "cur-1205", created, "completed", "completed_with_warnings", 10).
			WillReturnRows(sqlmock.NewRows([]string{"id", "project_id", "scan_type", "status", "quality_metrics_json", "created_at", "completed_at", "deleted_at"}).
				AddRow("b43d0996", "proj-idurar", "agent", "completed_with_warnings", crashedMetrics, crashedFinished.Add(-2*time.Hour), crashedFinished, nil).
				AddRow("a1122334", "proj-idurar", "agent", "completed_with_warnings", olderCrashedMetrics, healthyFinished.Add(-4*time.Hour), healthyFinished, nil))

		mock.ExpectQuery(`^SELECT "id","project_id","scan_task_id","file_path","line_number","end_line","function_start_line","severity","dimension","scanner","cwe","category","title","vulnerability_type","description","status","verification_status","verification_reason","confidence_tier","missing_evidence","finding_metadata" FROM "findings" WHERE \(?project_id = \$1 AND scan_task_id = \$2\)? AND "findings"\."deleted_at" IS NULL$`).
			WithArgs("proj-idurar", "b43d0996").
			WillReturnRows(sqlmock.NewRows([]string{"id", "scan_task_id", "file_path", "line_number", "cwe", "status", "verification_status"}))
		mock.ExpectQuery(`^SELECT \* FROM "agent_checkpoints" WHERE \(?task_id = \$1 AND agent_name IN \(\$2,\$3,\$4\)\)? AND "agent_checkpoints"\."deleted_at" IS NULL ORDER BY created_at ASC$`).
			WillReturnRows(sqlmock.NewRows([]string{"id"}))
		mock.ExpectQuery(`^SELECT "agent_name","event_type","status","metadata_json","created_at" FROM "agent_events" WHERE \(?task_id = \$1\)? AND "agent_events"\."deleted_at" IS NULL$`).
			WillReturnRows(sqlmock.NewRows([]string{"agent_name", "event_type", "status", "metadata_json", "created_at"}))
		mock.ExpectQuery(`^SELECT "snapshot_json" FROM "scan_tasks" WHERE id = \$1 LIMIT \$2$`).
			WithArgs("b43d0996", 1).
			WillReturnRows(sqlmock.NewRows([]string{"snapshot_json"}).AddRow("{}"))

		previous := previousScanHealthInput(db, curTask)
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatalf("fallback sqlmock expectations failed: %v", err)
		}
		if previous == nil || previous.Task.ID != "b43d0996" {
			t.Fatalf("expected fallback to priors[0] b43d0996, got %+v", previous)
		}
	})
}

func TestGolden1205IncompleteBaselineSuppressesRepeatedLookupAndSlowerStageWhileKeepingMediumRecovery(t *testing.T) {
	start := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)

	previous := ScanHealthInput{
		Task: models.ScanTask{Base: models.Base{ID: "b43d0996"}, Status: "completed_with_warnings"},
	}
	// 83 chains: 31 completed, 52 execution_failed -> 37.35% (~37.4%) closure.
	for i := 0; i < 31; i++ {
		previous.Checkpoints = append(previous.Checkpoints, healthCheckpoint("Independent Business Chain Audit", map[string]interface{}{
			"result": ai.BusinessChainResult{JobID: fmt.Sprintf("prev-ok-%d", i), Status: "completed", Calls: 2},
		}))
	}
	for i := 0; i < 52; i++ {
		previous.Checkpoints = append(previous.Checkpoints, healthCheckpoint("Independent Business Chain Audit", map[string]interface{}{
			"result": ai.BusinessChainResult{
				JobID:  fmt.Sprintf("prev-fail-%d", i),
				Status: "incomplete",
				Calls:  3,
				Gaps:   []string{"chain_request_failed:429"},
				Checks: []ai.BusinessChainCheck{{Dimension: "object_ownership", Status: "unknown"}},
			},
		}))
	}
	repeatedMeta := map[string]interface{}{
		"evidence_recovery": ai.EvidenceRecoveryTrace{
			StopReason: "external_evidence_required",
			Steps: []ai.EvidenceRecoveryStep{
				{Round: 1, Requests: []ai.EvidenceRequest{{Kind: "source", FilePath: "backend/src/a.js", Symbol: "check"}}},
				{Round: 2, Requests: []ai.EvidenceRequest{{Kind: "source", FilePath: "backend/src/a.js", Symbol: "check"}}},
			},
		},
	}
	for i := 0; i < 9; i++ {
		previous.Findings = append(previous.Findings, healthFinding(fmt.Sprintf("backend/src/p%d.js", i), 10, "CWE-639", "false_positive", "rejected", nil, repeatedMeta))
	}
	previous.Events = healthEvents("Business Chain Audit", start.Add(-12*time.Hour), 155)

	current := ScanHealthInput{
		Task: models.ScanTask{Base: models.Base{ID: "cur-1205"}, Status: "completed_with_warnings"},
	}
	for i := 0; i < 83; i++ {
		current.Checkpoints = append(current.Checkpoints, healthCheckpoint("Independent Business Chain Audit", map[string]interface{}{
			"result": ai.BusinessChainResult{JobID: fmt.Sprintf("cur-ok-%d", i), Status: "completed", Calls: 3},
		}))
	}
	// 31 repeated lookups in current vs 9 in aborted baseline.
	for i := 0; i < 31; i++ {
		current.Findings = append(current.Findings, healthFinding(fmt.Sprintf("backend/src/c%d.js", i), 10, "CWE-639", "false_positive", "rejected", nil, repeatedMeta))
	}
	// 1 unfinished evidence recovery finding that MUST keep emitting medium recovery_incomplete.
	current.Findings = append(current.Findings, healthFinding(
		"backend/src/controllers/quoteController/update.js", 34, "CWE-840", "open", "needs_review",
		[]string{"evidence_closure_incomplete:round_limit"},
		map[string]interface{}{"evidence_recovery": ai.EvidenceRecoveryTrace{StopReason: "round_limit", Blocked: true}},
	))
	// Business Chain Audit took 249m in full run vs 155m in aborted run.
	current.Events = healthEvents("Business Chain Audit", start, 249)

	report := BuildScanHealthReport(current, &previous)
	if report.RepeatedLookups.Count != 31 || report.RepeatedLookups.Previous != 9 {
		t.Fatalf("unexpected repeated lookup counts: %+v", report.RepeatedLookups)
	}

	byKind := map[string]ScanHealthAlert{}
	for _, alert := range report.Alerts {
		byKind[alert.Kind] = alert
		if alert.Kind == "repeated_lookup" {
			t.Fatalf("incomplete baseline must not emit repeated_lookup alert (31 vs 9): %+v", alert)
		}
		if alert.Kind == "slower_stage" {
			t.Fatalf("incomplete baseline must not emit slower_stage alert (249m vs 155m): %+v", alert)
		}
	}

	baseAlert, ok := byKind["baseline_not_comparable"]
	if !ok || baseAlert.Level != "info" || !strings.Contains(baseAlert.Title, "上次基线未完整闭合（闭合率 37.4%），跨轮次对比仅作参考") {
		t.Fatalf("expected info baseline_not_comparable alert with closure rate, got %+v (all=%+v)", baseAlert, report.Alerts)
	}

	recAlert, ok := byKind["recovery_incomplete"]
	if !ok || recAlert.Level != "medium" || recAlert.Title != "自动补证未完成 1 个" {
		t.Fatalf("recovery_incomplete must remain medium, got %+v (all=%+v)", recAlert, report.Alerts)
	}
}

func TestGolden1205PaymentUpdateBlindReviewedLogicFindingRemainsConfirmed(t *testing.T) {
	updateCode := `const update = async (req, res) => {
  if (req.body.amount === 0) {
    return res.status(202).json({ success: false, message: 'The Minimum Amount couldn\'t be 0' });
  }
  const previousPayment = await Payment.findOne({ _id: req.params.id, removed: false });
  const { amount } = req.body;
  await Invoice.findOneAndUpdate({ _id: previousPayment.invoice }, { $inc: { credit: amount - previousPayment.amount } });
  const updated = await Payment.findOneAndUpdate({ _id: req.params.id, removed: false }, req.body, { new: true });
  return res.status(200).json({ success: true, result: updated });
};`

	nodesJSON := agentChainNodesJSON([]ai.FindingChainNode{
		{
			Role:         "entry",
			Name:         "req.body.amount",
			FilePath:     "backend/src/controllers/appControllers/paymentController/update.js",
			Line:         2,
			Evidence:     "if (req.body.amount === 0) {",
			FunctionCode: updateCode,
		},
		{
			Role:         "state_check",
			Name:         "amount === 0",
			FilePath:     "backend/src/controllers/appControllers/paymentController/update.js",
			Line:         2,
			Evidence:     "if (req.body.amount === 0) {",
			FunctionCode: updateCode,
		},
		{
			Role:         "commit",
			Name:         "Invoice.findOneAndUpdate",
			FilePath:     "backend/src/controllers/appControllers/paymentController/update.js",
			Line:         7,
			Evidence:     "await Invoice.findOneAndUpdate({ _id: previousPayment.invoice }, { $inc: { credit: amount - previousPayment.amount } });",
			FunctionCode: updateCode,
		},
	})

	t.Run("confirmed by blind review with schema and negative amount inspection", func(t *testing.T) {
		finding := models.Finding{
			FilePath:           "backend/src/controllers/appControllers/paymentController/update.js",
			LineNumber:         10,
			Scanner:            "ai_llm",
			CWE:                "CWE-840",
			Title:              "业务逻辑与金额完整性校验缺陷",
			Category:           "业务逻辑与金额完整性校验缺陷",
			Description:        "update.js 仅检查 req.body.amount === 0，Payment Mongoose schema 未限制负数下界，传入负数金额可减少发票已收款额度。",
			FunctionCode:       updateCode,
			CodeSnippet:        "if (req.body.amount === 0) {",
			Status:             "confirmed",
			VerificationStatus: "confirmed",
			VerificationMethod: "independent_blind_review",
			VerificationReason: "Confirmed: controller only checks amount === 0 and Payment schema has no min validator, allowing negative amount credit manipulation.",
			Confidence:         0.93,
			ChainNodes:         nodesJSON,
		}
		got := applyFindingEvidenceContractWithPolicy([]models.Finding{finding}, findingEvidencePolicy{AutoRejectUnproven: true, SourceScopeComplete: true})[0]
		if got.VerificationStatus != "confirmed" || got.Status != "confirmed" {
			t.Fatalf("expected paymentController/update.js:10 CWE-840 to remain confirmed, got status=%q verification=%q reason=%q missing=%s",
				got.Status, got.VerificationStatus, got.VerificationReason, got.MissingEvidence)
		}
	})

	t.Run("confirmed by independent blind review without middleware keywords", func(t *testing.T) {
		finding := models.Finding{
			FilePath:           "backend/src/controllers/appControllers/paymentController/update.js",
			LineNumber:         10,
			Scanner:            "ai_llm",
			CWE:                "CWE-840",
			Title:              "业务逻辑与金额完整性校验缺陷",
			Category:           "业务逻辑与金额完整性校验缺陷",
			Description:        "Only zero is blocked; signed arithmetic updates invoice credit directly.",
			FunctionCode:       updateCode,
			CodeSnippet:        "if (req.body.amount === 0) {",
			Status:             "confirmed",
			VerificationStatus: "confirmed",
			VerificationMethod: "independent_blind_review",
			VerificationReason: "Independent blind review verified req.body.amount === 0 check permits negative delta into Invoice.findOneAndUpdate.",
			Confidence:         0.91,
			ChainNodes:         nodesJSON,
		}
		got := applyFindingEvidenceContractWithPolicy([]models.Finding{finding}, findingEvidencePolicy{AutoRejectUnproven: true, SourceScopeComplete: true})[0]
		if got.VerificationStatus != "confirmed" || got.Status != "confirmed" {
			t.Fatalf("blind-reviewed logic finding with verified chain was downgraded: status=%q verification=%q missing=%s",
				got.Status, got.VerificationStatus, got.MissingEvidence)
		}
	})
}

func TestGolden1205PaymentCreateSiblingAbsorptionAndWeakRandomCWEBackfill(t *testing.T) {
	createCode := `const create = async (req, res) => {
  if (req.body.amount === 0) {
    return res.status(202).json({ success: false, message: 'The Minimum Amount couldn\'t be 0' });
  }
  const currentInvoice = await Invoice.findOne({ _id: req.body.invoice, removed: false });
  const result = await new Payment(req.body).save();
  await Invoice.findOneAndUpdate({ _id: req.body.invoice }, { $inc: { credit: req.body.amount } });
  return res.status(200).json({ success: true, result });
};`

	cwe840Confirmed := models.Finding{
		FilePath:           "backend/src/controllers/appControllers/paymentController/create.js",
		LineNumber:         11,
		Scanner:            "ai_llm",
		Severity:           "high",
		CWE:                "CWE-840",
		Title:              "业务逻辑与金额完整性校验缺陷",
		Category:           "业务逻辑与金额完整性校验缺陷",
		Description:        "create.js 仅校验 amount === 0，传入负数金额可冲减账单已付金额。",
		FunctionCode:       createCode,
		CodeSnippet:        "if (req.body.amount === 0) {",
		Status:             "confirmed",
		VerificationStatus: "confirmed",
		VerificationMethod: "independent_blind_review",
		VerificationReason: "Confirmed negative amount bypass at paymentController/create.js:11.",
		Confidence:         0.94,
	}
	cwe841NeedsReview := models.Finding{
		FilePath:           "backend/src/controllers/appControllers/paymentController/create.js",
		LineNumber:         11,
		Scanner:            "business_chain",
		Severity:           "medium",
		CWE:                "CWE-841",
		Title:              "业务流程状态跳转校验缺失",
		Category:           "业务流程状态跳转校验缺失",
		Description:        "需确认已作废或草稿状态发票是否允许继续登记收款。",
		FunctionCode:       createCode,
		CodeSnippet:        "const currentInvoice = await Invoice.findOne({ _id: req.body.invoice, removed: false });",
		Status:             "open",
		VerificationStatus: "needs_review",
		MissingEvidence:    `["business_rule:draft_invoice_payment_policy"]`,
		Confidence:         0.62,
	}

	for _, order := range [][]models.Finding{
		{cwe840Confirmed, cwe841NeedsReview},
		{cwe841NeedsReview, cwe840Confirmed},
	} {
		merged := mergeScanFindings(order)
		if len(merged) != 1 {
			t.Fatalf("expected paymentController/create.js:11 CWE-840 confirmed + CWE-841 needs_review to merge into 1 finding, got %d: %+v", len(merged), merged)
		}
		got := merged[0]
		if got.VerificationStatus != "confirmed" || got.Status != "confirmed" {
			t.Fatalf("expected merged finding to stay confirmed, got status=%q verification=%q", got.Status, got.VerificationStatus)
		}
		if got.CWE != "CWE-840" {
			t.Fatalf("expected winning confirmed CWE-840 preserved, got %q", got.CWE)
		}
		meta := parseFindingObject(got.FindingMetadata)
		rawCWEs, _ := json.Marshal(meta["merged_cwes"])
		if !strings.Contains(string(rawCWEs), "CWE-840") || !strings.Contains(string(rawCWEs), "CWE-841") {
			t.Fatalf("expected merged_cwes to record both CWE-840 and CWE-841, got %s", string(rawCWEs))
		}
	}

	// Negative control: two distinct confirmed findings at far-apart lines in separate handlers must NOT merge.
	farConfirmedA := cwe840Confirmed
	farConfirmedA.FunctionCode = "function createPayment(req) { save(req.body.amount); }"
	farConfirmedA.FunctionName = "createPayment"
	farConfirmedA.FunctionStartLine = 1
	farConfirmedA.FunctionEndLine = 20
	farConfirmedB := cwe840Confirmed
	farConfirmedB.CWE = "CWE-841"
	farConfirmedB.Title = "业务流程状态跳转校验缺失"
	farConfirmedB.Category = "业务流程状态跳转校验缺失"
	farConfirmedB.LineNumber = 55
	farConfirmedB.FunctionCode = "function refundPayment(req) { refund(req.body.id); }"
	farConfirmedB.FunctionName = "refundPayment"
	farConfirmedB.FunctionStartLine = 45
	farConfirmedB.FunctionEndLine = 70
	if separate := mergeScanFindings([]models.Finding{farConfirmedA, farConfirmedB}); len(separate) != 2 {
		t.Fatalf("distinct confirmed vulnerabilities at far-apart lines were wrongly merged: %d", len(separate))
	}

	// Empty-CWE "随机数安全性不足" deterministically maps to CWE-338 and class:weak_random.
	weakRand := models.Finding{
		FilePath:           "backend/src/controllers/coreControllers/adminAuth/forgetPassword.js",
		LineNumber:         28,
		Scanner:            "ai_llm",
		CWE:                "",
		Title:              "随机数安全性不足",
		Category:           "随机数安全性不足",
		Description:        "身份认证密码重置流程使用 shortid 生成重置 token，熵值不足。",
		CodeSnippet:        "const resetToken = shortid.generate();",
		Status:             "confirmed",
		VerificationStatus: "confirmed",
		Confidence:         0.9,
	}
	key, _ := findingTaxonomy(weakRand)
	if key != "class:weak_random" {
		t.Fatalf("expected class:weak_random for '随机数安全性不足' with empty CWE, got %q", key)
	}
	prepared := PrepareFindingForDetail(weakRand)
	if prepared.CWE != "CWE-338" {
		t.Fatalf("expected PrepareFindingForDetail to backfill CWE-338, got %q", prepared.CWE)
	}
}

func TestGolden1205OSVDependencyRawOutputSlimming(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "package-lock.json"), []byte("{\n  \"name\": \"idurar\",\n  \"lockfileVersion\": 2\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	hugeLockfileJSON := `{"results":[{"source":{"path":"package-lock.json"},"packages":[` + strings.Repeat(`{"package":{"name":"lodash","version":"4.17.20"}},`, 200) + `{}]}`
	task := &models.ScanTask{Base: models.Base{ID: "task-osv"}, ProjectID: "proj-osv"}

	osvFinding := modelFindingFromExternalTool(task, root, sandbox.ToolScanResult{
		Tool:      "osv-scanner",
		Success:   true,
		RawOutput: hugeLockfileJSON,
	}, sandbox.ToolFinding{
		Tool:             "osv-scanner",
		FindingType:      "dependency",
		RuleID:           "GHSA-35jh-r3h4-6jhm",
		PackageName:      "lodash",
		InstalledVersion: "4.17.20",
		FixedVersion:     "4.17.21",
		Severity:         "high",
		FilePath:         "package-lock.json",
		LineNumber:       2,
	})

	if strings.Contains(osvFinding.EvidenceJSON, "raw_output") {
		t.Fatalf("modelFindingFromExternalTool retained raw_output on structured dependency finding: %s", osvFinding.EvidenceJSON)
	}
	pkg, installed, fixed := toolDependencyMetadataFromEvidence(osvFinding.EvidenceJSON)
	ruleID := ToolRuleIDFromEvidence(osvFinding.EvidenceJSON)
	if pkg != "lodash" || installed != "4.17.20" || fixed != "4.17.21" || ruleID != "GHSA-35jh-r3h4-6jhm" {
		t.Fatalf("structured dependency fields were not preserved: pkg=%q installed=%q fixed=%q rule=%q", pkg, installed, fixed, ruleID)
	}

	// Verify mergeEvidenceJSON also strips legacy/multi-KB raw_output on dependency & oversized entries.
	legacyOSV := fmt.Sprintf(`{"tool":"osv-scanner","finding_type":"dependency","rule_id":"GHSA-35jh-r3h4-6jhm","package_name":"lodash","installed_version":"4.17.20","fixed_version":"4.17.21","raw_output":%q}`, hugeLockfileJSON)
	legacyTrivy := fmt.Sprintf(`{"tool":"trivy","finding_type":"dependency","rule_id":"CVE-2021-23337","package_name":"lodash","installed_version":"4.17.20","fixed_version":"4.17.21","raw_output":%q}`, hugeLockfileJSON)

	mergedJSON := mergeEvidenceJSON(legacyOSV, legacyTrivy)
	if strings.Contains(mergedJSON, "raw_output") {
		t.Fatalf("mergeEvidenceJSON failed to strip raw_output: len=%d json=%s", len(mergedJSON), mergedJSON)
	}
	if len(mergedJSON) > 2048 {
		t.Fatalf("merged dependency EvidenceJSON remained bloated (%d bytes): %s", len(mergedJSON), mergedJSON)
	}
	mPkg, mInstalled, mFixed := toolDependencyMetadataFromEvidence(mergedJSON)
	mRule := ToolRuleIDFromEvidence(mergedJSON)
	if mPkg != "lodash" || mInstalled != "4.17.20" || mFixed != "4.17.21" || mRule != "GHSA-35jh-r3h4-6jhm" {
		t.Fatalf("mergeEvidenceJSON lost structured dependency metadata: pkg=%q installed=%q fixed=%q rule=%q", mPkg, mInstalled, mFixed, mRule)
	}
}
