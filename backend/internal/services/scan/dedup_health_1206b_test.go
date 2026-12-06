package scan

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
	"github.com/aicr/platform/internal/services/sandbox"
)

func Test1206bScanHealthConfirmedDisappearedBidirectionalMonitoring(t *testing.T) {
	const sameModelSnap = `{"llm":{"model":"deepseek-v4.1-flash","analyzer_model":"deepseek-v4.1-flash","confirmer_model":"deepseek-v4.1-flash"}}`

	t.Run("fires high confirmed_disappeared when >=2 prior confirmed findings vanish and skips +-20 relocated", func(t *testing.T) {
		previous := ScanHealthInput{
			Task: models.ScanTask{Base: models.Base{ID: "scan-1205"}, Status: "completed", SnapshotJSON: sameModelSnap},
			Findings: []models.Finding{
				healthFinding("backend/src/controllers/middlewaresControllers/createCRUDController/summary.js", 10, "CWE-943", "confirmed", "confirmed", nil, nil),
				healthFinding("backend/src/controllers/middlewaresControllers/createAuthMiddleware/login.js", 34, "CWE-204", "confirmed", "confirmed", nil, nil),
				healthFinding("backend/src/controllers/middlewaresControllers/createUserController/updateProfilePassword.js", 42, "CWE-620", "confirmed", "confirmed", nil, nil),
				// Relocated within +-20 lines (45 -> 29, delta=16 <= 20): must NOT fire confirmed_disappeared!
				healthFinding("backend/src/controllers/appControllers/paymentController/remove.js", 45, "CWE-841", "confirmed", "confirmed", nil, nil),
				// Stable confirmed finding:
				healthFinding("backend/src/setup/setup.js", 18, "CWE-798", "confirmed", "confirmed", nil, nil),
			},
		}
		current := ScanHealthInput{
			Task: models.ScanTask{Base: models.Base{ID: "scan-1206"}, Status: "completed", SnapshotJSON: sameModelSnap},
			Findings: []models.Finding{
				// remove.js relocated from :45 CWE-841 to :29 CWE-362 (16 lines away):
				healthFinding("backend/src/controllers/appControllers/paymentController/remove.js", 29, "CWE-362", "confirmed", "confirmed", nil, nil),
				healthFinding("backend/src/setup/setup.js", 18, "CWE-798", "confirmed", "confirmed", nil, nil),
			},
		}

		report := BuildScanHealthReport(current, &previous)
		var disappearedAlert *ScanHealthAlert
		for i := range report.Alerts {
			if report.Alerts[i].Kind == "confirmed_disappeared" {
				disappearedAlert = &report.Alerts[i]
			}
		}
		if disappearedAlert == nil {
			t.Fatalf("expected confirmed_disappeared alert when 3 confirmed findings vanished, got alerts=%+v", report.Alerts)
		}
		if disappearedAlert.Level != "high" || !strings.Contains(disappearedAlert.Title, "3 处") {
			t.Fatalf("expected high confirmed_disappeared for 3 vanished findings, got %+v", *disappearedAlert)
		}
		joinedExamples := strings.Join(disappearedAlert.Examples, "\n")
		for _, want := range []string{"summary.js:10", "login.js:34", "updateProfilePassword.js:42"} {
			if !strings.Contains(joinedExamples, want) {
				t.Fatalf("expected vanished example %q in %q", want, joinedExamples)
			}
		}
		if strings.Contains(joinedExamples, "remove.js:45") {
			t.Fatalf("remove.js:45 relocated to remove.js:29 (within +-20 lines) must not trigger confirmed_disappeared: %q", joinedExamples)
		}

		missingCount := 0
		for _, ch := range report.Changes {
			if ch.From == "confirmed" && ch.To == "missing" {
				missingCount++
				if strings.Contains(ch.Location, "remove.js:45") {
					t.Fatalf("relocated remove.js:45 must not be recorded as missing: %+v", ch)
				}
			}
		}
		if missingCount != 3 || report.ChangeCount != 3 {
			t.Fatalf("expected 3 confirmed->missing changes, got missingCount=%d ChangeCount=%d Changes=%+v", missingCount, report.ChangeCount, report.Changes)
		}
	})

	t.Run("emits medium level when exactly 1 confirmed finding disappears", func(t *testing.T) {
		previous := ScanHealthInput{
			Task: models.ScanTask{Base: models.Base{ID: "prev-1"}, Status: "completed", SnapshotJSON: sameModelSnap},
			Findings: []models.Finding{
				healthFinding("backend/src/summary.js", 10, "CWE-943", "confirmed", "confirmed", nil, nil),
			},
		}
		current := ScanHealthInput{
			Task: models.ScanTask{Base: models.Base{ID: "cur-1"}, Status: "completed", SnapshotJSON: sameModelSnap},
		}
		report := BuildScanHealthReport(current, &previous)
		var disappearedAlert *ScanHealthAlert
		for i := range report.Alerts {
			if report.Alerts[i].Kind == "confirmed_disappeared" {
				disappearedAlert = &report.Alerts[i]
			}
		}
		if disappearedAlert == nil || disappearedAlert.Level != "medium" {
			t.Fatalf("expected medium confirmed_disappeared for 1 vanished finding, got %+v", report.Alerts)
		}
	})

	t.Run("suppresses on executionDegradedBaseline and downgrades to info on crossModel", func(t *testing.T) {
		degradedPrev := ScanHealthInput{
			Task: models.ScanTask{
				Base:     models.Base{ID: "prev-degraded"},
				Status:   "completed_with_warnings",
				Phase:    "provider_rate_limited",
				ErrorMsg: "Analyzer 请求失败：429 Too Many Requests",
			},
			Findings: []models.Finding{
				healthFinding("backend/src/summary.js", 10, "CWE-943", "confirmed", "confirmed", nil, nil),
				healthFinding("backend/src/login.js", 34, "CWE-204", "confirmed", "confirmed", nil, nil),
			},
		}
		cleanCurr := ScanHealthInput{
			Task: models.ScanTask{Base: models.Base{ID: "cur-clean"}, Status: "completed", SnapshotJSON: sameModelSnap},
		}
		degradedReport := BuildScanHealthReport(cleanCurr, &degradedPrev)
		for _, a := range degradedReport.Alerts {
			if a.Kind == "confirmed_disappeared" {
				t.Fatalf("executionDegradedBaseline must suppress confirmed_disappeared: %+v", a)
			}
		}

		crossPrev := ScanHealthInput{
			Task: models.ScanTask{
				Base:         models.Base{ID: "prev-v3"},
				Status:       "completed",
				SnapshotJSON: `{"llm":{"model":"deepseek-v3.2"}}`,
			},
			Findings: []models.Finding{
				healthFinding("backend/src/summary.js", 10, "CWE-943", "confirmed", "confirmed", nil, nil),
				healthFinding("backend/src/login.js", 34, "CWE-204", "confirmed", "confirmed", nil, nil),
			},
		}
		crossReport := BuildScanHealthReport(cleanCurr, &crossPrev)
		var crossAlert *ScanHealthAlert
		for i := range crossReport.Alerts {
			if crossReport.Alerts[i].Kind == "confirmed_disappeared" {
				crossAlert = &crossReport.Alerts[i]
			}
		}
		if crossAlert == nil || crossAlert.Level != "info" {
			t.Fatalf("crossModel must downgrade confirmed_disappeared to info, got %+v", crossReport.Alerts)
		}
	})
}

func Test1206bSameFunctionCredentialTokenAndAmountBypassClustering(t *testing.T) {
	t.Run("forgetPassword.js:46/49 merges CWE-613 + CWE-640 + CWE-338 into 1 confirmed while keeping :36 CWE-476 separate", func(t *testing.T) {
		forgetFn := `const forgetPassword = async (req, res) => {
  const user = await User.findOne({ email: req.body.email, removed: false });
  const databasePassword = await UserPassword.findOne({ user: user._id, removed: false });
  if (!user.enabled) return res.status(409).json({ success: false });
  const resetToken = shortid.generate();
  await UserPassword.findOneAndUpdate({ user: user._id }, { resetToken }).exec();
  return res.status(200).json({ success: true });
};`
		findings := []models.Finding{
			{
				FilePath:           "backend/src/controllers/middlewaresControllers/createAuthMiddleware/forgetPassword.js",
				LineNumber:         36,
				FunctionName:       "forgetPassword",
				FunctionStartLine:  12,
				FunctionEndLine:    70,
				FunctionCode:       forgetFn,
				CodeSnippet:        "if (!user.enabled) return res.status(409).json({ success: false });",
				Scanner:            "ai_llm",
				Severity:           "medium",
				CWE:                "CWE-476",
				Title:              "异常清理或空值解引用处理不当",
				Category:           "异常清理或空值解引用处理不当",
				Description:        "user 为 null 时解引用 user._id 触发 TypeError。",
				Status:             "confirmed",
				VerificationStatus: "confirmed",
				Confidence:         0.90,
			},
			{
				FilePath:           "backend/src/controllers/middlewaresControllers/createAuthMiddleware/forgetPassword.js",
				LineNumber:         46,
				FunctionName:       "forgetPassword",
				FunctionStartLine:  12,
				FunctionEndLine:    70,
				FunctionCode:       forgetFn,
				CodeSnippet:        "const resetToken = shortid.generate();",
				Scanner:            "rule",
				Severity:           "high",
				CWE:                "CWE-338",
				Title:              "随机数安全性不足",
				Category:           "随机数安全性不足",
				Description:        "shortid.generate() 熵值不足，不适合生成重置令牌。",
				Status:             "open",
				VerificationStatus: "needs_review",
				MissingEvidence:    `["automated_verification_incomplete"]`,
				Confidence:         0.65,
			},
			{
				FilePath:           "backend/src/controllers/middlewaresControllers/createAuthMiddleware/forgetPassword.js",
				LineNumber:         46,
				FunctionName:       "forgetPassword",
				FunctionStartLine:  12,
				FunctionEndLine:    70,
				FunctionCode:       forgetFn,
				CodeSnippet:        "const resetToken = shortid.generate();",
				Scanner:            "ai_llm",
				Severity:           "high",
				CWE:                "CWE-613",
				Title:              "会话与凭证生命周期控制不当",
				Category:           "会话与凭证生命周期控制不当",
				Description:        "resetToken 未记录过期时间戳，长期有效。",
				Status:             "confirmed",
				VerificationStatus: "confirmed",
				VerificationMethod: "independent_blind_review",
				Confidence:         0.92,
			},
			{
				FilePath:           "backend/src/controllers/middlewaresControllers/createAuthMiddleware/forgetPassword.js",
				LineNumber:         49,
				FunctionName:       "forgetPassword",
				FunctionStartLine:  12,
				FunctionEndLine:    70,
				FunctionCode:       forgetFn,
				CodeSnippet:        "await UserPassword.findOneAndUpdate({ user: user._id }, { resetToken }).exec();",
				Scanner:            "ai_llm",
				Severity:           "high",
				CWE:                "CWE-640",
				Title:              "会话与凭证生命周期控制不当",
				Category:           "会话与凭证生命周期控制不当",
				Description:        "弱密码恢复机制：shortid 令牌写入 resetToken 且无有效期限制。",
				Status:             "confirmed",
				VerificationStatus: "confirmed",
				VerificationMethod: "independent_blind_review",
				Confidence:         0.94,
			},
		}

		merged := mergeScanFindings(findings)
		if len(merged) != 2 {
			t.Fatalf("expected 2 findings (:36 CWE-476 + merged :46/:49 token finding), got %d: %+v", len(merged), merged)
		}
		var tokenFinding *models.Finding
		for i := range merged {
			if merged[i].CWE != "CWE-476" {
				tokenFinding = &merged[i]
			}
		}
		if tokenFinding == nil || tokenFinding.VerificationStatus != "confirmed" || tokenFinding.Status != "confirmed" {
			t.Fatalf("expected merged token finding to be confirmed, got %+v", tokenFinding)
		}
		if tokenFinding.MissingEvidence != "[]" {
			t.Fatalf("expected winning confirmed finding to clear duplicate MissingEvidence, got %s", tokenFinding.MissingEvidence)
		}
		meta := parseFindingObject(tokenFinding.FindingMetadata)
		rawCWEs, _ := json.Marshal(meta["merged_cwes"])
		for _, wantCWE := range []string{"CWE-338", "CWE-613", "CWE-640"} {
			if !strings.Contains(string(rawCWEs), wantCWE) {
				t.Fatalf("expected merged_cwes to contain %s, got %s", wantCWE, string(rawCWEs))
			}
		}
	})

	t.Run("resetPassword.js:30 merges CWE-640 + CWE-330 into 1 while keeping :71 CWE-613 strictly separate", func(t *testing.T) {
		resetFn := `const resetPassword = async (req, res) => {
  const databasePassword = await UserPassword.findOne({ user: req.body.userId, removed: false });
  if (req.body.resetToken !== databasePassword.resetToken) return res.status(403).json({ success: false });
  const newToken = shortid.generate();
  await UserPassword.findOneAndUpdate({ user: req.body.userId }, { password: hash, resetToken: newToken });
  return res.status(200).json({ success: true });
};`
		findings := []models.Finding{
			{
				FilePath:           "backend/src/controllers/middlewaresControllers/createAuthMiddleware/resetPassword.js",
				LineNumber:         30,
				FunctionName:       "resetPassword",
				FunctionStartLine:  8,
				FunctionEndLine:    85,
				FunctionCode:       resetFn,
				CodeSnippet:        "if (req.body.resetToken !== databasePassword.resetToken)",
				Scanner:            "ai_llm",
				Severity:           "high",
				CWE:                "CWE-640",
				Title:              "会话与凭证生命周期控制不当",
				Category:           "会话与凭证生命周期控制不当",
				Description:        "resetPassword 校验未校验令牌过期且使用可预测 shortid。",
				Status:             "confirmed",
				VerificationStatus: "confirmed",
				Confidence:         0.93,
			},
			{
				FilePath:           "backend/src/controllers/middlewaresControllers/createAuthMiddleware/resetPassword.js",
				LineNumber:         30,
				FunctionName:       "resetPassword",
				FunctionStartLine:  8,
				FunctionEndLine:    85,
				FunctionCode:       resetFn,
				CodeSnippet:        "const newToken = shortid.generate();",
				Scanner:            "ai_llm",
				Severity:           "high",
				CWE:                "CWE-330",
				Title:              "随机数安全性不足",
				Category:           "随机数安全性不足",
				Description:        "密码重置后轮换令牌继续使用 shortid.generate()。",
				Status:             "confirmed",
				VerificationStatus: "confirmed",
				Confidence:         0.91,
			},
			{
				FilePath:           "backend/src/controllers/middlewaresControllers/createAuthMiddleware/resetPassword.js",
				LineNumber:         71,
				FunctionName:       "resetPassword",
				FunctionStartLine:  8,
				FunctionEndLine:    85,
				FunctionCode:       resetFn,
				CodeSnippet:        "await UserPassword.findOneAndUpdate({ user: user._id }, { password: hashedPassword });",
				Scanner:            "ai_llm",
				Severity:           "high",
				CWE:                "CWE-613",
				Title:              "会话与凭证生命周期控制不当",
				Category:           "会话与凭证生命周期控制不当",
				Description:        "重置密码后未清空 loggedSessions，旧会话 JWT 仍然有效。",
				Status:             "confirmed",
				VerificationStatus: "confirmed",
				Confidence:         0.90,
			},
		}

		merged := mergeScanFindings(findings)
		if len(merged) != 2 {
			t.Fatalf("expected 2 distinct confirmed findings (:30 token + :71 loggedSessions), got %d: %+v", len(merged), merged)
		}
		hasLine30, hasLine71 := false, false
		for _, f := range merged {
			if f.LineNumber == 30 {
				hasLine30 = true
				meta := parseFindingObject(f.FindingMetadata)
				rawCWEs, _ := json.Marshal(meta["merged_cwes"])
				if !strings.Contains(string(rawCWEs), "CWE-640") || !strings.Contains(string(rawCWEs), "CWE-330") {
					t.Fatalf("expected line 30 finding to record CWE-640 & CWE-330 in merged_cwes, got %s", string(rawCWEs))
				}
			}
			if f.LineNumber == 71 && f.CWE == "CWE-613" {
				hasLine71 = true
			}
		}
		if !hasLine30 || !hasLine71 {
			t.Fatalf("expected both line 30 and line 71 confirmed findings preserved, got %+v", merged)
		}
	})

	t.Run("paymentController/update.js:31 CWE-840 and :69 CWE-837 remain separate while create.js:11 absorbs CWE-20", func(t *testing.T) {
		updateFn := `const update = async (req, res) => {
  if (req.body.amount === 0) return res.status(202).json({ success: false });
  await Invoice.findOneAndUpdate({ _id: prev.invoice }, { $inc: { credit: req.body.amount - prev.amount } });
  return res.status(200).json({ success: true });
};`
		updateFindings := []models.Finding{
			{
				FilePath:           "backend/src/controllers/appControllers/paymentController/update.js",
				LineNumber:         31,
				FunctionName:       "update",
				FunctionStartLine:  9,
				FunctionEndLine:    80,
				FunctionCode:       updateFn,
				CodeSnippet:        "if (req.body.amount === 0)",
				Scanner:            "ai_llm",
				Severity:           "high",
				CWE:                "CWE-840",
				Title:              "业务逻辑与金额完整性校验缺陷",
				Category:           "业务逻辑与金额完整性校验缺陷",
				Description:        "负数金额冲减发票 credit。",
				Status:             "confirmed",
				VerificationStatus: "confirmed",
				Confidence:         0.93,
			},
			{
				FilePath:           "backend/src/controllers/appControllers/paymentController/update.js",
				LineNumber:         69,
				FunctionName:       "update",
				FunctionStartLine:  9,
				FunctionEndLine:    80,
				FunctionCode:       updateFn,
				CodeSnippet:        "paymentStatus = credit >= total ? 'paid' : 'partially';",
				Scanner:            "ai_llm",
				Severity:           "high",
				CWE:                "CWE-837",
				Title:              "单次业务操作可被重复执行",
				Category:           "单次业务操作可被重复执行",
				Description:        "使用旧快照计算 paymentStatus 导致状态不一致。",
				Status:             "confirmed",
				VerificationStatus: "confirmed",
				Confidence:         0.91,
			},
		}
		if gotUpdate := mergeScanFindings(updateFindings); len(gotUpdate) != 2 {
			t.Fatalf("update.js:31 CWE-840 and :69 CWE-837 (38 lines apart) must NOT merge, got %d", len(gotUpdate))
		}

		createFn := `const create = async (req, res) => {
  if (req.body.amount === 0) return res.status(202).json({ success: false });
  const result = await new Payment(req.body).save();
  return res.status(200).json({ success: true, result });
};`
		createFindings := []models.Finding{
			{
				FilePath:           "backend/src/controllers/appControllers/paymentController/create.js",
				LineNumber:         11,
				FunctionName:       "create",
				FunctionStartLine:  9,
				FunctionEndLine:    70,
				FunctionCode:       createFn,
				CodeSnippet:        "if (req.body.amount === 0)",
				Scanner:            "ai_llm",
				Severity:           "high",
				CWE:                "CWE-841",
				Title:              "业务流程状态跳转校验缺失",
				Category:           "业务流程状态跳转校验缺失",
				Description:        "仅校验 amount === 0，未限制负数与超额支付。",
				Status:             "confirmed",
				VerificationStatus: "confirmed",
				Confidence:         0.92,
			},
			{
				FilePath:           "backend/src/controllers/appControllers/paymentController/create.js",
				LineNumber:         11,
				FunctionName:       "create",
				FunctionStartLine:  9,
				FunctionEndLine:    70,
				FunctionCode:       createFn,
				CodeSnippet:        "if (req.body.amount === 0)",
				Scanner:            "business_chain",
				Severity:           "medium",
				CWE:                "CWE-20",
				Title:              "输入验证不当",
				Category:           "输入验证不当",
				Description:        "amount 参数缺少正数上界与类型校验。",
				Status:             "open",
				VerificationStatus: "needs_review",
				Confidence:         0.62,
			},
			{
				FilePath:           "backend/src/controllers/appControllers/paymentController/create.js",
				LineNumber:         11,
				FunctionName:       "create",
				FunctionStartLine:  9,
				FunctionEndLine:    70,
				FunctionCode:       createFn,
				CodeSnippet:        "if (req.body.amount === 0)",
				Scanner:            "ai_llm",
				Severity:           "high",
				CWE:                "CWE-367",
				Title:              "竞态条件",
				Category:           "竞态条件",
				Description:        "并发收款写入竞态条件。",
				Status:             "confirmed",
				VerificationStatus: "confirmed",
				Confidence:         0.90,
			},
		}
		gotCreate := mergeScanFindings(createFindings)
		if len(gotCreate) != 2 {
			t.Fatalf("expected create.js:11 CWE-841 + CWE-20 to merge into 1 while keeping CWE-367 separate (total 2), got %d: %+v", len(gotCreate), gotCreate)
		}
		for _, f := range gotCreate {
			if f.CWE == "CWE-841" {
				meta := parseFindingObject(f.FindingMetadata)
				rawCWEs, _ := json.Marshal(meta["merged_cwes"])
				if !strings.Contains(string(rawCWEs), "CWE-20") || !strings.Contains(string(rawCWEs), "CWE-841") {
					t.Fatalf("expected CWE-841 + CWE-20 in merged_cwes, got %s", string(rawCWEs))
				}
			}
		}
	})
}

func Test1206bMountPointAndSubRouterCWE306ChainDeduplication(t *testing.T) {
	sharedNodes := agentChainNodesJSON([]ai.FindingChainNode{
		{
			Role:     "entry",
			Name:     "router.route('/:directory/:file').get",
			FilePath: "idurar-erp-crm-master/backend/src/routes/coreRoutes/coreDownloadRouter.js",
			Line:     6,
			Evidence: "router.route('/:directory/:file').get(function (req, res) {",
		},
		{
			Role:     "entry",
			Name:     "app.use('/download', coreDownloadRouter)",
			FilePath: "idurar-erp-crm-master/backend/src/app.js",
			Line:     42,
			Evidence: "app.use('/download', coreDownloadRouter);",
		},
		{
			Role:     "effect",
			Name:     "res.download",
			FilePath: "idurar-erp-crm-master/backend/src/handlers/downloadHandler/downloadPdf.js",
			Line:     28,
			Evidence: "return res.download(targetLocation, (error) => {",
		},
	})

	subRouterFinding := models.Finding{
		FilePath:           "idurar-erp-crm-master/backend/src/routes/coreRoutes/coreDownloadRouter.js",
		LineNumber:         6,
		Scanner:            "ai_llm",
		Severity:           "high",
		CWE:                "CWE-306",
		Title:              "身份认证缺陷",
		Category:           "身份认证缺陷",
		Description:        "coreDownloadRouter 的 GET /:directory/:file 未挂载认证中间件即可下载任意 PDF。",
		CodeSnippet:        "router.route('/:directory/:file').get(function (req, res) {",
		ChainNodes:         sharedNodes,
		Status:             "confirmed",
		VerificationStatus: "confirmed",
		VerificationMethod: "independent_blind_review",
		Confidence:         0.95,
	}
	appMountFinding := models.Finding{
		FilePath:           "idurar-erp-crm-master/backend/src/app.js",
		LineNumber:         42,
		Scanner:            "logic_semantic",
		Severity:           "high",
		CWE:                "CWE-306",
		Title:              "身份认证缺陷",
		Category:           "身份认证缺陷",
		Description:        "app.use('/download', coreDownloadRouter) 未附加认证中间件。",
		CodeSnippet:        "app.use('/download', coreDownloadRouter);",
		ChainNodes:         sharedNodes,
		Status:             "confirmed",
		VerificationStatus: "confirmed",
		Confidence:         0.90,
	}
	unrelatedRouteFinding := models.Finding{
		FilePath:    "idurar-erp-crm-master/backend/src/routes/coreRoutes/legacyWebhookRouter.js",
		LineNumber:  14,
		Scanner:     "ai_llm",
		Severity:    "high",
		CWE:         "CWE-306",
		Title:       "身份认证缺陷",
		Category:    "身份认证缺陷",
		Description: "独立的未认证 webhook 路由。",
		CodeSnippet: "router.post('/webhook/sync', syncHandler);",
		ChainNodes: agentChainNodesJSON([]ai.FindingChainNode{
			{Role: "entry", FilePath: "idurar-erp-crm-master/backend/src/app.js", Line: 88, Evidence: "app.use('/webhook', legacyWebhookRouter);"},
			{Role: "entry", FilePath: "idurar-erp-crm-master/backend/src/routes/coreRoutes/legacyWebhookRouter.js", Line: 14, Evidence: "router.post('/webhook/sync', syncHandler);"},
		}),
		Status:             "confirmed",
		VerificationStatus: "confirmed",
		Confidence:         0.91,
	}

	// (a) Adjacent mount line app.js:43 (corePublicRouter.js:10) must NOT merge with app.js:42 + coreDownloadRouter.js:6!
	adjacentPublicRouterFinding := models.Finding{
		FilePath:    "idurar-erp-crm-master/backend/src/routes/coreRoutes/corePublicRouter.js",
		LineNumber:  10,
		Scanner:     "ai_llm",
		Severity:    "high",
		CWE:         "CWE-306",
		Title:       "身份认证缺陷",
		Category:    "身份认证缺陷",
		Description: "corePublicRouter 静态文件访问未认证。",
		CodeSnippet: "router.route('/:subPath/:directory/:file').get(function (req, res) {",
		ChainNodes: agentChainNodesJSON([]ai.FindingChainNode{
			{Role: "entry", FilePath: "idurar-erp-crm-master/backend/src/app.js", Line: 43, Evidence: "app.use('/public', corePublicRouter);"},
			{Role: "entry", FilePath: "idurar-erp-crm-master/backend/src/routes/coreRoutes/corePublicRouter.js", Line: 10, Evidence: "router.route('/:subPath/:directory/:file').get(function (req, res) {"},
		}),
		Status:             "confirmed",
		VerificationStatus: "confirmed",
		Confidence:         0.92,
	}

	// (b) Two distinct controllers (setup.js:49 and register.js:20) sharing app.js:39 (coreAuthRouter)
	// and adjacent coreAuth.js:12 vs :13 route lines (even with a bare app.js:39 mount finding present) must stay separate!
	setupControllerFinding := models.Finding{
		FilePath:    "idurar-erp-crm-master/backend/src/controllers/coreControllers/setup.js",
		LineNumber:  49,
		Scanner:     "ai_llm",
		Severity:    "critical",
		CWE:         "CWE-306",
		Title:       "身份认证缺陷",
		Category:    "身份认证缺陷",
		Description: "setup 控制器未认证创建 owner。",
		CodeSnippet: "const result = await new Admin(accountOwnner).save();",
		ChainNodes: agentChainNodesJSON([]ai.FindingChainNode{
			{Role: "entry", FilePath: "idurar-erp-crm-master/backend/src/app.js", Line: 39, Evidence: "app.use('/api', coreAuthRouter);"},
			{Role: "entry", FilePath: "idurar-erp-crm-master/backend/src/routes/coreRoutes/coreAuth.js", Line: 12, Evidence: "router.route('/setup').post(setup);"},
			{Role: "effect", FilePath: "idurar-erp-crm-master/backend/src/controllers/coreControllers/setup.js", Line: 49, Evidence: "const result = await new Admin(accountOwnner).save();"},
		}),
		Status:             "confirmed",
		VerificationStatus: "confirmed",
		Confidence:         0.94,
	}
	registerControllerFinding := models.Finding{
		FilePath:    "idurar-erp-crm-master/backend/src/controllers/coreControllers/register.js",
		LineNumber:  20,
		Scanner:     "ai_llm",
		Severity:    "high",
		CWE:         "CWE-306",
		Title:       "身份认证缺陷",
		Category:    "身份认证缺陷",
		Description: "register 控制器允许匿名注册管理员。",
		CodeSnippet: "const result = await new Admin(req.body).save();",
		ChainNodes: agentChainNodesJSON([]ai.FindingChainNode{
			{Role: "entry", FilePath: "idurar-erp-crm-master/backend/src/app.js", Line: 39, Evidence: "app.use('/api', coreAuthRouter);"},
			{Role: "entry", FilePath: "idurar-erp-crm-master/backend/src/routes/coreRoutes/coreAuth.js", Line: 13, Evidence: "router.route('/register').post(register);"},
			{Role: "effect", FilePath: "idurar-erp-crm-master/backend/src/controllers/coreControllers/register.js", Line: 20, Evidence: "const result = await new Admin(req.body).save();"},
		}),
		Status:             "confirmed",
		VerificationStatus: "confirmed",
		Confidence:         0.91,
	}

	merged := mergeScanFindings([]models.Finding{
		appMountFinding,
		subRouterFinding,
		adjacentPublicRouterFinding,
		setupControllerFinding,
		registerControllerFinding,
		unrelatedRouteFinding,
	})
	if len(merged) != 5 {
		t.Fatalf("expected only app.js:42 + coreDownloadRouter.js:6 to merge while keeping corePublicRouter:10, setup:49, register:20, and legacyWebhookRouter:14 separate (total 5), got %d: %+v", len(merged), merged)
	}

	var downloadMerged *models.Finding
	seenFiles := map[string]bool{}
	for i := range merged {
		seenFiles[merged[i].FilePath] = true
		if strings.Contains(merged[i].FilePath, "coreDownloadRouter.js") || strings.Contains(merged[i].FilePath, "app.js") {
			downloadMerged = &merged[i]
		}
	}
	for _, mustKeep := range []string{
		"idurar-erp-crm-master/backend/src/routes/coreRoutes/corePublicRouter.js",
		"idurar-erp-crm-master/backend/src/controllers/coreControllers/setup.js",
		"idurar-erp-crm-master/backend/src/controllers/coreControllers/register.js",
		"idurar-erp-crm-master/backend/src/routes/coreRoutes/legacyWebhookRouter.js",
	} {
		if !seenFiles[mustKeep] {
			t.Fatalf("expected distinct route finding %s to remain separate, got seen=%v", mustKeep, seenFiles)
		}
	}
	if downloadMerged == nil || !strings.Contains(downloadMerged.FilePath, "coreDownloadRouter.js") {
		t.Fatalf("expected sub-router finding coreDownloadRouter.js:6 to be selected as primary, got %+v", downloadMerged)
	}
	meta := parseFindingObject(downloadMerged.FindingMetadata)
	locs := findingMetadataLocations(meta)
	if len(locs) != 2 {
		t.Fatalf("expected both coreDownloadRouter.js:6 and app.js:42 preserved in merged_locations, got %+v", locs)
	}

	// Verify a bare app.js:39 (coreAuthRouter) mount finding never bridges two distinct routes (:12 vs :13) in coreAuthRouter.js!
	authMountOnly := models.Finding{
		FilePath:           "idurar-erp-crm-master/backend/src/app.js",
		LineNumber:         39,
		Scanner:            "logic_semantic",
		Severity:           "high",
		CWE:                "CWE-306",
		Title:              "身份认证缺陷",
		Category:           "身份认证缺陷",
		Description:        "app.use('/api', coreAuthRouter) 未附加认证中间件。",
		CodeSnippet:        "app.use('/api', coreAuthRouter);",
		ChainNodes:         agentChainNodesJSON([]ai.FindingChainNode{{Role: "entry", FilePath: "idurar-erp-crm-master/backend/src/app.js", Line: 39, Evidence: "app.use('/api', coreAuthRouter);"}}),
		Status:             "confirmed",
		VerificationStatus: "confirmed",
		Confidence:         0.88,
	}
	authRoute12 := models.Finding{
		FilePath:           "idurar-erp-crm-master/backend/src/routes/coreRoutes/coreAuthRouter.js",
		LineNumber:         12,
		Scanner:            "ai_llm",
		Severity:           "high",
		CWE:                "CWE-306",
		Title:              "身份认证缺陷",
		Category:           "身份认证缺陷",
		Description:        "未认证 /setup 路由。",
		CodeSnippet:        "router.route('/setup').post(setup);",
		ChainNodes:         agentChainNodesJSON([]ai.FindingChainNode{{Role: "entry", FilePath: "idurar-erp-crm-master/backend/src/app.js", Line: 39, Evidence: "app.use('/api', coreAuthRouter);"}, {Role: "entry", FilePath: "idurar-erp-crm-master/backend/src/routes/coreRoutes/coreAuthRouter.js", Line: 12, Evidence: "router.route('/setup').post(setup);"}}),
		Status:             "confirmed",
		VerificationStatus: "confirmed",
		Confidence:         0.93,
	}
	authRoute13 := models.Finding{
		FilePath:           "idurar-erp-crm-master/backend/src/routes/coreRoutes/coreAuthRouter.js",
		LineNumber:         13,
		Scanner:            "ai_llm",
		Severity:           "high",
		CWE:                "CWE-306",
		Title:              "身份认证缺陷",
		Category:           "身份认证缺陷",
		Description:        "未认证 /register 路由。",
		CodeSnippet:        "router.route('/register').post(register);",
		ChainNodes:         agentChainNodesJSON([]ai.FindingChainNode{{Role: "entry", FilePath: "idurar-erp-crm-master/backend/src/app.js", Line: 39, Evidence: "app.use('/api', coreAuthRouter);"}, {Role: "entry", FilePath: "idurar-erp-crm-master/backend/src/routes/coreRoutes/coreAuthRouter.js", Line: 13, Evidence: "router.route('/register').post(register);"}}),
		Status:             "confirmed",
		VerificationStatus: "confirmed",
		Confidence:         0.92,
	}
	if gotAuth := mergeScanFindings([]models.Finding{authMountOnly, authRoute12, authRoute13}); len(gotAuth) != 3 {
		t.Fatalf("bare app.js:39 mount must not bridge distinct coreAuthRouter.js:12 and :13 routes, got %d: %+v", len(gotAuth), gotAuth)
	}
}

func Test1206bTrivyNestedManifestAndLockfileDeduplication(t *testing.T) {
	task := &models.ScanTask{Base: models.Base{ID: "task-trivy-1206b"}, ProjectID: "proj-idurar"}
	res := sandbox.ToolScanResult{Tool: "trivy", Success: true}
	root := t.TempDir()

	inputs := []models.Finding{
		// Same CVE + package across nested node_modules and two lockfiles + two transitive versions (114 -> 102 pattern):
		modelFindingFromExternalTool(task, root, res, sandbox.ToolFinding{
			Tool: "trivy", FindingType: "dependency", RuleID: "CVE-2025-7783",
			Severity: "critical", FilePath: "backend/package-lock.json", LineNumber: 1640, EndLine: 1644,
			CWE: "CWE-330", PackageName: "form-data", InstalledVersion: "4.0.0", FixedVersion: "4.0.4",
		}),
		modelFindingFromExternalTool(task, root, res, sandbox.ToolFinding{
			Tool: "trivy", FindingType: "dependency", RuleID: "CVE-2025-7783",
			Severity: "critical", FilePath: "frontend/package-lock.json", LineNumber: 1741, EndLine: 1745,
			CWE: "CWE-330", PackageName: "node_modules/axios/node_modules/form-data", InstalledVersion: "4.0.0", FixedVersion: "4.0.4",
		}),
		modelFindingFromExternalTool(task, root, res, sandbox.ToolFinding{
			Tool: "trivy", FindingType: "dependency", RuleID: "CVE-2025-7783",
			Severity: "critical", FilePath: "backend/package-lock.json", LineNumber: 4640, EndLine: 4644,
			CWE: "CWE-330", PackageName: "form-data", InstalledVersion: "2.3.3", FixedVersion: "2.5.4",
		}),
		// Different CVE on the same package must remain a separate finding:
		modelFindingFromExternalTool(task, root, res, sandbox.ToolFinding{
			Tool: "trivy", FindingType: "dependency", RuleID: "CVE-2026-12143",
			Severity: "high", FilePath: "backend/package-lock.json", LineNumber: 1640, EndLine: 1644,
			CWE: "CWE-400", PackageName: "form-data", InstalledVersion: "4.0.0", FixedVersion: "4.0.5",
		}),
	}

	merged := mergeScanFindings(inputs)
	if len(merged) != 2 {
		t.Fatalf("expected 3 CVE-2025-7783 form-data lockfile occurrences to merge into 1 and CVE-2026-12143 to stay separate (total 2), got %d: %+v", len(merged), merged)
	}

	var cve7783 *models.Finding
	for i := range merged {
		if merged[i].CVE == "CVE-2025-7783" {
			cve7783 = &merged[i]
		}
	}
	if cve7783 == nil {
		t.Fatalf("missing merged CVE-2025-7783 finding in %+v", merged)
	}
	if cve7783.LineNumber != 1640 || cve7783.EndLine != 1644 {
		t.Fatalf("expected primary lockfile span 1640-1644 preserved without cross-block EndLine corruption, got %d-%d", cve7783.LineNumber, cve7783.EndLine)
	}
	var ev map[string]interface{}
	if err := json.Unmarshal([]byte(cve7783.EvidenceJSON), &ev); err != nil {
		t.Fatalf("unmarshal EvidenceJSON: %v", err)
	}
	rawLocs, _ := json.Marshal(ev["affected_locations"])
	rawManifests, _ := json.Marshal(ev["manifest_paths"])
	rawVersions, _ := json.Marshal(ev["installed_versions"])
	for _, wantLoc := range []string{"backend/package-lock.json:1640-1644", "backend/package-lock.json:4640-4644", "frontend/package-lock.json:1741-1745"} {
		if !strings.Contains(string(rawLocs), wantLoc) {
			t.Fatalf("expected affected_locations to contain %q, got %s", wantLoc, string(rawLocs))
		}
	}
	for _, wantManifest := range []string{"backend/package-lock.json", "frontend/package-lock.json"} {
		if !strings.Contains(string(rawManifests), wantManifest) {
			t.Fatalf("expected manifest_paths to contain %q, got %s", wantManifest, string(rawManifests))
		}
	}
	for _, wantVer := range []string{"2.3.3", "4.0.0"} {
		if !strings.Contains(string(rawVersions), wantVer) {
			t.Fatalf("expected installed_versions to contain %q, got %s", wantVer, string(rawVersions))
		}
	}
}

func Test1206bBusinessInvariantsResolutionLoopAndIncompleteRecoveryGuard(t *testing.T) {
	invariants := []string{
		"client_create_duplicate_tolerance: 允许重复创建同名客户",
		"storePersist localStorage: 同源无第三方不可信脚本，接受 localStorage 存储令牌",
		"invoice_paid_immutable: 禁止下调已支付发票金额，支付状态只能由服务端支付流水推导",
	}

	storePersistGap := models.Finding{
		FilePath:           "idurar-erp-crm-master/frontend/src/redux/storePersist.js",
		LineNumber:         32,
		FunctionName:       "storePersist",
		CodeSnippet:        "window.localStorage.setItem(key, JSON.stringify(state));",
		Scanner:            "ai_llm",
		Severity:           "medium",
		CWE:                "CWE-922",
		Title:              "敏感信息存储不安全",
		Category:           "敏感信息存储不安全",
		Description:        "前端使用 localStorage 持久化认证状态。",
		Status:             "open",
		VerificationStatus: "needs_review",
		MissingEvidence:    `["runtime_configuration:部署前端是否在同源加载可被攻击者影响的第三方脚本或存在可利用的_xss_汇点，从而使_localstorage_中的_bearer_token_被非预期读取；该读取者_接收方事实不在本次源码范围内"]`,
		Confidence:         0.60,
	}
	clientCreateGap := models.Finding{
		FilePath:           "idurar-erp-crm-master/backend/src/controllers/appControllers/clientController/create.js",
		LineNumber:         18,
		FunctionName:       "create",
		CodeSnippet:        "const result = await new Model(req.body).save();",
		Scanner:            "ai_llm",
		Severity:           "medium",
		CWE:                "CWE-837",
		Title:              "单次业务操作可被重复执行",
		Category:           "单次业务操作可被重复执行",
		Description:        "客户创建接口未限制同名客户重复提交。",
		Status:             "open",
		VerificationStatus: "needs_review",
		MissingEvidence:    `["business_rule:client_create_duplicate_tolerance: 客户创建接口是否允许重复创建同名客户","global control and counterexample inspection"]`,
		Confidence:         0.62,
	}
	invoiceStrictViolationGap := models.Finding{
		FilePath:           "idurar-erp-crm-master/backend/src/controllers/appControllers/invoiceController/update.js",
		LineNumber:         67,
		FunctionName:       "update",
		CodeSnippet:        "let paymentStatus = calculate.sub(total, discount) === credit ? 'paid' : 'unpaid';",
		Scanner:            "ai_llm",
		Severity:           "high",
		CWE:                "CWE-840",
		Title:              "业务逻辑与金额完整性校验缺陷",
		Category:           "业务逻辑与金额完整性校验缺陷",
		Description:        "客户端下调 discount 可直接将已部分支付发票标记为 paid。",
		Status:             "open",
		VerificationStatus: "needs_review",
		MissingEvidence:    `["business_rule:部分支付或已支付发票的_total_discount_是否允许被客户端下调至等于_credit_从而把_paymentstatus_置为_paid；产品是否要求已支付发票金额不可变或支付状态只能由服务端支付流水推导","global control and counterexample inspection"]`,
		Confidence:         0.68,
	}
	invoiceUnmatchedCreateGap := models.Finding{
		FilePath:           "idurar-erp-crm-master/backend/src/controllers/appControllers/invoiceController/create.js",
		LineNumber:         51,
		FunctionName:       "create",
		CodeSnippet:        "const result = await new Model(body).save();",
		Scanner:            "ai_llm",
		Severity:           "medium",
		CWE:                "CWE-837",
		Title:              "单次业务操作可被重复执行",
		Category:           "单次业务操作可被重复执行",
		Description:        "发票创建幂等性待确认。",
		Status:             "open",
		VerificationStatus: "needs_review",
		MissingEvidence:    `["business_rule:发票创建是否要求同一客户端提交至多生成一张发票","global control and counterexample inspection"]`,
		Confidence:         0.61,
	}
	unfinishedAutomatedRecovery := models.Finding{
		FilePath:           "idurar-erp-crm-master/frontend/src/redux/storePersist.js",
		LineNumber:         45,
		FunctionName:       "storePersist",
		CodeSnippet:        "window.localStorage.getItem(key);",
		Scanner:            "ai_llm",
		Severity:           "medium",
		CWE:                "CWE-922",
		Title:              "敏感信息存储不安全",
		Category:           "敏感信息存储不安全",
		Description:        "自动补证在轮次上限处中断。",
		Status:             "open",
		VerificationStatus: "needs_review",
		MissingEvidence:    `["automated_verification_incomplete","runtime_configuration:localstorage_token_policy"]`,
		FindingMetadata:    `{"evidence_recovery":{"stop_reason":"round_limit","blocked":true}}`,
		Confidence:         0.60,
	}

	resolved := applyFindingEvidenceContractWithPolicy(
		[]models.Finding{storePersistGap, clientCreateGap, invoiceStrictViolationGap, invoiceUnmatchedCreateGap, unfinishedAutomatedRecovery},
		findingEvidencePolicy{AutoRejectUnproven: true, SourceScopeComplete: true, BusinessInvariants: invariants},
	)

	if resolved[0].VerificationStatus != "rejected" || resolved[0].Status != "false_positive" || resolved[0].MissingEvidence != "[]" {
		t.Fatalf("expected storePersist localStorage gap to resolve to rejected/false_positive, got status=%q verif=%q missing=%s",
			resolved[0].Status, resolved[0].VerificationStatus, resolved[0].MissingEvidence)
	}
	if resolved[1].VerificationStatus != "rejected" || resolved[1].Status != "false_positive" || resolved[1].MissingEvidence != "[]" {
		t.Fatalf("expected client_create_duplicate_tolerance gap to resolve to rejected/false_positive, got status=%q verif=%q missing=%s",
			resolved[1].Status, resolved[1].VerificationStatus, resolved[1].MissingEvidence)
	}
	if resolved[2].VerificationStatus != "confirmed" || resolved[2].Status != "confirmed" || resolved[2].MissingEvidence != "[]" {
		t.Fatalf("expected strict prohibition invariant on invoiceController/update.js:67 to resolve to confirmed, got status=%q verif=%q missing=%s",
			resolved[2].Status, resolved[2].VerificationStatus, resolved[2].MissingEvidence)
	}
	if resolved[3].VerificationStatus != "needs_review" || resolved[3].Status != "open" {
		t.Fatalf("expected unmatched invoiceController/create.js:51 business_rule gap to stay needs_review, got status=%q verif=%q",
			resolved[3].Status, resolved[3].VerificationStatus)
	}
	if resolved[4].VerificationStatus != "needs_review" || resolved[4].Status != "open" || !automatedEvidenceUnfinished(resolved[4]) {
		t.Fatalf("automated_verification_incomplete MUST NOT be weakened by business_invariants: got status=%q verif=%q missing=%s",
			resolved[4].Status, resolved[4].VerificationStatus, resolved[4].MissingEvidence)
	}

	// Verify ScanHealth resolves matching BusinessChain external MissingFact while still emitting medium recovery_incomplete!
	cfgJSON, _ := json.Marshal(map[string]interface{}{"business_invariants": invariants})
	healthReport := BuildScanHealthReport(ScanHealthInput{
		Task:     models.ScanTask{Base: models.Base{ID: "task-inv-health"}, Status: "completed_with_warnings", Config: string(cfgJSON)},
		Findings: resolved,
		Checkpoints: []models.AgentCheckpoint{
			healthCheckpoint("Independent Business Chain Audit", map[string]interface{}{
				"result": ai.BusinessChainResult{
					JobID:                 "chain-client-create",
					Status:                "incomplete",
					Calls:                 3,
					ExternalUnknownChecks: 1,
					Gaps:                  []string{"chain_external_evidence_required"},
					Checks: []ai.BusinessChainCheck{
						{
							Dimension:   "idempotency",
							Status:      "unknown",
							GapScope:    "external_or_deployment",
							MissingFact: "client_create_duplicate_tolerance",
						},
					},
				},
			}),
		},
	}, nil)

	if healthReport.Chains.ExternalUnknownChecks != 0 || healthReport.Chains.ExternalOnlyIncomplete != 0 || healthReport.Chains.Completed != 1 {
		t.Fatalf("expected client_create_duplicate_tolerance invariant to close external business chain check, got %+v", healthReport.Chains)
	}
	hasRecoveryAlert := false
	for _, a := range healthReport.Alerts {
		if a.Kind == "chain_external_evidence" {
			t.Fatalf("resolved external chain check must not emit chain_external_evidence alert: %+v", a)
		}
		if a.Kind == "recovery_incomplete" && a.Level == "medium" {
			hasRecoveryAlert = true
		}
	}
	if !hasRecoveryAlert {
		t.Fatalf("expected medium recovery_incomplete alert preserved for unfinishedAutomatedRecovery, got %+v", healthReport.Alerts)
	}

	// Verify agentAutomatedEvidenceReviewPolicy loads project-persisted invariants when task.Config has none.
	db, mock := openMockPostgresDB(t)
	projKey := ProjectBusinessInvariantsSettingKey("proj-inv-db")
	storedInvJSON, _ := json.Marshal(invariants[:2])
	mock.ExpectQuery(`SELECT \* FROM "system_settings" WHERE key = \$1`).
		WithArgs(projKey, 1).
		WillReturnRows(sqlmock.NewRows([]string{"key", "value", "category"}).AddRow(projKey, string(storedInvJSON), projectBusinessInvariantsCategory))
	policy := agentAutomatedEvidenceReviewPolicy(db, &models.ScanTask{ProjectID: "proj-inv-db", ScanType: "quick"})
	if len(policy.BusinessInvariants) != 2 {
		t.Fatalf("expected agentAutomatedEvidenceReviewPolicy to load 2 persisted project invariants, got %v", policy.BusinessInvariants)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("sqlmock expectations failed: %v", err)
	}
}
