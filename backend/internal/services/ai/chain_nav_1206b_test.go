package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestChainNav1206bRepoWideTenantPruningSafety(t *testing.T) {
	zeroTenantFact := "主机检索：本次选定 367 个文件，已读取 367 个（全部选定文件均已读取）。全部 367 个已读取文件中未发现租户/组织/公司/工作区作用域标识（如 tenantId、organizationId、companyId、workspaceId）或 ORM 租户插件（0 处命中）。若当前链路查询与模型仅按主键或单用户 ID 过滤，请结合已提供的查询/模型源码评估 tenant_isolation（单租户源码范围可标为 not_applicable，勿因猜测不存在的全局租户插件而重复检索或停留在 unknown；标识缺失本身不证明安全）。"
	multiTenantFact := "主机检索：扫描源码中存在租户/组织作用域标识（共 3 处），tenant_isolation 需按其实际执行情况审计：app/models/Invoice.js:4（tenantId）。"
	partialReadFact := "主机检索：本次选定 50 个文件，已读取 45 个（另有 5 个文件未读取）。已读取文件中未发现租户/组织/公司/工作区作用域标识（如 tenantId、organizationId、companyId、workspaceId）或 ORM 租户插件；由于存在未读文件，不可据此排除租户作用域。"

	entryRef := RepositorySourceReference{
		Kind:     "business_chain_source",
		FilePath: "controllers/appControllers/invoiceController/read.js",
		Line:     1,
		EndLine:  4,
		Code:     "const read = async (Model, req, res) => {\n  const result = await Model.findOne({ _id: req.params.id, removed: false });\n  return res.status(200).json({ success: true, result });\n};",
	}

	t.Run("zero-tenant repo omits tenant_isolation from prompt and completes all 6 dimensions", func(t *testing.T) {
		var seenRequested []string
		llm := &chainContractLLM{reply: func(_ context.Context, messages []Message, _ int) string {
			var payload struct {
				JobID      string                `json:"job_id"`
				Dimensions []string              `json:"requested_dimensions"`
				Contract   businessChainDecision `json:"output_contract"`
				Packet     BusinessChainPacket   `json:"packet"`
			}
			if err := json.Unmarshal([]byte(messages[1].Content), &payload); err != nil {
				t.Fatalf("unmarshal prompt payload: %v", err)
			}
			seenRequested = append([]string(nil), payload.Dimensions...)
			for _, d := range payload.Dimensions {
				if d == "tenant_isolation" {
					t.Fatalf("expected tenant_isolation pruned from requested_dimensions, got %v", payload.Dimensions)
				}
			}
			if len(payload.Contract.Checks) != 5 {
				t.Fatalf("expected 5 checks in output_contract, got %d", len(payload.Contract.Checks))
			}
			eid := payload.Packet.References[0].EvidenceID
			checks := make([]BusinessChainCheck, 0, len(payload.Dimensions))
			for _, dim := range payload.Dimensions {
				checks = append(checks, BusinessChainCheck{
					Dimension: dim,
					Status:    "no_issue_observed",
					Reason:    "已核对当前单租户控制器查询逻辑",
					Evidence:  []FindingChainNode{{EvidenceID: eid, EvidenceLine: 2}},
				})
			}
			raw, _ := json.Marshal(businessChainDecision{
				JobID:    payload.JobID,
				Checks:   checks,
				Findings: []FindingInput{},
				Requests: []EvidenceRequest{},
			})
			return string(raw)
		}}

		input := AgentInput{
			WorkerLimit: 1,
			BusinessChainJobs: []BusinessChainJob{{
				ID:    "idurar-invoice-read",
				Entry: FunctionSecuritySummary{ID: "read", FilePath: entryRef.FilePath, Name: "read", Line: 1, EndLine: 4},
			}},
			PrepareBusinessChain: func(context.Context, BusinessChainJob, int) BusinessChainPacket {
				return BusinessChainPacket{
					RepositoryFacts: []string{zeroTenantFact},
					References:      []RepositorySourceReference{entryRef},
				}
			},
		}

		results := RunBusinessChainAudits(context.Background(), llm, input)
		if len(results) != 1 {
			t.Fatalf("expected 1 result, got %d", len(results))
		}
		got := results[0]
		if got.Status != "completed" || got.Calls != 1 || got.Repairs != 0 {
			t.Fatalf("expected 1-call clean completion, got %+v", got)
		}
		if len(seenRequested) != 5 {
			t.Fatalf("expected 5 requested_dimensions, got %v", seenRequested)
		}
		if len(got.Checks) != 6 {
			t.Fatalf("expected all 6 dimensions in completed result.Checks, got %d: %+v", len(got.Checks), got.Checks)
		}
		foundTenantNA := false
		for _, c := range got.Checks {
			if c.Dimension == "tenant_isolation" {
				foundTenantNA = c.Status == "not_applicable" && len(c.Evidence) == 1 && c.Evidence[0].Line >= 1
			}
		}
		if !foundTenantNA {
			t.Fatalf("expected deterministic host-anchored tenant_isolation=not_applicable in Checks: %+v", got.Checks)
		}
	})

	t.Run("multi-tenant repo, partial read, and tenant business_invariants keep tenant_isolation", func(t *testing.T) {
		cases := []struct {
			name       string
			facts      []string
			invariants []string
			code       string
		}{
			{
				name:  "multi_tenant_repo_fact",
				facts: []string{multiTenantFact},
				code:  entryRef.Code,
			},
			{
				name:  "partial_source_read",
				facts: []string{partialReadFact},
				code:  entryRef.Code,
			},
			{
				name:       "business_invariant_declares_tenancy",
				facts:      []string{zeroTenantFact},
				invariants: []string{"必须严格校验多租户隔离边界，禁止跨租户读取账单"},
				code:       entryRef.Code,
			},
			{
				name:  "reference_code_contains_tenant_id",
				facts: []string{zeroTenantFact},
				code:  "const result = await Model.findOne({ _id: req.params.id, tenant_id: req.user.tenant_id });",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				var requested []string
				llm := &chainContractLLM{reply: func(_ context.Context, messages []Message, _ int) string {
					d, dims := incrementalReply(messages)
					requested = append([]string(nil), dims...)
					return encodedChain(d)
				}}
				ref := entryRef
				ref.EndLine = len(strings.Split(tc.code, "\n"))
				ref.Code = tc.code
				input := AgentInput{
					WorkerLimit:        1,
					BusinessInvariants: tc.invariants,
					BusinessChainJobs: []BusinessChainJob{{
						ID:    "chain-" + tc.name,
						Entry: FunctionSecuritySummary{ID: "read", FilePath: ref.FilePath, Name: "read", Line: 1, EndLine: ref.EndLine},
					}},
					PrepareBusinessChain: func(context.Context, BusinessChainJob, int) BusinessChainPacket {
						return BusinessChainPacket{
							RepositoryFacts: tc.facts,
							References:      []RepositorySourceReference{ref},
						}
					},
				}
				res := RunBusinessChainAudits(context.Background(), llm, input)[0]
				if res.Status != "completed" || !containsChainString(requested, "tenant_isolation") || len(requested) != 6 {
					t.Fatalf("%s: expected all 6 dimensions including tenant_isolation, got dims=%v res=%+v", tc.name, requested, res)
				}
			})
		}
	})
}

type compactionBudgetTestLLM struct {
	*chainContractLLM
}

func (a *compactionBudgetTestLLM) PromptBudget() PromptBudget {
	return PromptBudget{ContextWindow: 50000, MaxOutput: 2048, SafetyMargin: 4000, MaxInput: 20000}
}

func padCodeToTargetTokens(prefix string, targetTokens int) string {
	unit := " identifierToken123"
	var sb strings.Builder
	sb.WriteString(prefix)
	for EstimateTextTokens(sb.String()) < targetTokens {
		sb.WriteString(unit)
	}
	return sb.String()
}

func TestChainNav1206bCrossRoundCompactedEvidenceIDResolution(t *testing.T) {
	entryRef := RepositorySourceReference{
		Kind:          "business_chain_source",
		FilePath:      "routes/paymentRoutes.js",
		Line:          1,
		EndLine:       2,
		Applicability: "entry",
		Code:          "router.post('/payment/create', paymentController.create);\nmodule.exports = router;",
	}
	// packRecoveryEvidence budget = MaxInput/2 = 10000; single-ref truncation threshold = 5000.
	// Two 3800-token refs fit in Round 1 (~7700 <= 10000), while adding a third 3800-token
	// ref in Round 2 (~11500 > 10000) evicts round1Ref without truncating any ref.
	round1ExtraRef := RepositorySourceReference{
		Kind:     "requested_source",
		FilePath: "controllers/paymentController/validate.js",
		Line:     1,
		EndLine:  2,
		Code:     padCodeToTargetTokens("const validate = (req) => Boolean(req.body);\n//", 3800),
	}
	round1Ref := RepositorySourceReference{
		Kind:     "requested_source",
		FilePath: "controllers/paymentController/create.js",
		Line:     10,
		EndLine:  12,
		Code:     padCodeToTargetTokens("const create = async (Model, req, res) => {\n  const result = await new Model(req.body).save();\n  return res.status(200).json({ result }); //", 3800),
	}
	round2LargeRef := RepositorySourceReference{
		Kind:     "requested_source",
		FilePath: "services/paymentHelper.js",
		Line:     1,
		EndLine:  2,
		Code:     padCodeToTargetTokens("const helper = validateMetadataField(payload);\n//", 3800),
	}

	round1ID := sourceEvidenceID(round1Ref)
	entryID := sourceEvidenceID(entryRef)

	baseLLM := &chainContractLLM{}
	tightAdapter := &compactionBudgetTestLLM{chainContractLLM: baseLLM}

	compactedOutObserved := false
	baseLLM.reply = func(_ context.Context, messages []Message, call int) string {
		var payload struct {
			JobID  string              `json:"job_id"`
			Packet BusinessChainPacket `json:"packet"`
		}
		if err := json.Unmarshal([]byte(messages[1].Content), &payload); err != nil {
			t.Fatalf("unmarshal payload: %v", err)
		}
		switch call {
		case 1:
			checks := make([]BusinessChainCheck, 0, len(businessChainDimensions))
			for _, dim := range businessChainDimensions {
				checks = append(checks, BusinessChainCheck{Dimension: dim, Status: "unknown", Reason: "需读取控制器实现"})
			}
			raw, _ := json.Marshal(businessChainDecision{
				JobID:    payload.JobID,
				Checks:   checks,
				Requests: []EvidenceRequest{{Kind: "source", FilePath: round1Ref.FilePath, Line: 10, EndLine: 12}},
			})
			return string(raw)
		case 2:
			checks := make([]BusinessChainCheck, 0, len(businessChainDimensions))
			for _, dim := range businessChainDimensions {
				checks = append(checks, BusinessChainCheck{Dimension: dim, Status: "unknown", Reason: "需继续核对辅助服务"})
			}
			raw, _ := json.Marshal(businessChainDecision{
				JobID:    payload.JobID,
				Checks:   checks,
				Requests: []EvidenceRequest{{Kind: "source", FilePath: round2LargeRef.FilePath, Line: 1, EndLine: 2}},
			})
			return string(raw)
		default:
			for _, r := range payload.Packet.References {
				if r.FilePath == round1Ref.FilePath {
					t.Fatalf("expected round1Ref to be compacted out of current packet.References, but still present")
				}
			}
			compactedOutObserved = true
			if !strings.Contains(messages[1].Content, round1ID) || strings.Contains(messages[0].Content, round1ID) {
				t.Fatalf("expected cumulative ALREADY SUPPLIED SOURCE MANIFEST in user payload (not invariant system prompt) to retain compacted %s", round1ID)
			}
			checks := make([]BusinessChainCheck, 0, len(businessChainDimensions))
			for _, dim := range businessChainDimensions {
				if dim == "amount_integrity" {
					checks = append(checks, BusinessChainCheck{
						Dimension: dim,
						Status:    "candidate",
						Reason:    "直接将客户端请求体写入支付模型而未在服务端重算金额",
						Evidence:  []FindingChainNode{{EvidenceID: round1ID, EvidenceLine: 11, Role: "effect"}},
					})
					continue
				}
				checks = append(checks, BusinessChainCheck{
					Dimension: dim,
					Status:    "no_issue_observed",
					Reason:    "已在当前链路核对",
					Evidence:  []FindingChainNode{{EvidenceID: entryID, EvidenceLine: 1}},
				})
			}
			// Also exercise mistyped job_id rebinding against compacted round1ID.
			raw, _ := json.Marshal(businessChainDecision{
				JobID:  payload.JobID + "-typo",
				Checks: checks,
				Findings: []FindingInput{{
					EvidenceID:   round1ID,
					EvidenceLine: 11,
					Title:        "支付金额篡改风险",
					Description:  "控制器直接持久化未经服务端校验的请求体字段",
					Dimension:    "amount_integrity",
					CWE:          "CWE-840",
					Severity:     "high",
				}},
			})
			return string(raw)
		}
	}

	input := AgentInput{
		WorkerLimit: 1,
		BusinessChainJobs: []BusinessChainJob{{
			ID:    "86a367c6-payment-chain",
			Entry: FunctionSecuritySummary{ID: "paymentRoute", FilePath: entryRef.FilePath, Name: "post", Line: 1, EndLine: 2},
		}},
		PrepareBusinessChain: func(context.Context, BusinessChainJob, int) BusinessChainPacket {
			return BusinessChainPacket{References: []RepositorySourceReference{entryRef}}
		},
		ResolveFindingEvidence: func(_ context.Context, _ FindingInput, reqs []EvidenceRequest) EvidenceLookupResult {
			if len(reqs) > 0 && reqs[0].FilePath == round1Ref.FilePath {
				return EvidenceLookupResult{Complete: true, References: []RepositorySourceReference{round1ExtraRef, round1Ref}}
			}
			return EvidenceLookupResult{Complete: true, References: []RepositorySourceReference{round2LargeRef}}
		},
	}

	res := RunBusinessChainAudits(context.Background(), tightAdapter, input)[0]
	if !compactedOutObserved {
		t.Fatal("compaction round was never reached")
	}
	if res.Status != "completed" || res.Repairs != 0 {
		t.Fatalf("expected compacted round-1 evidence_id to resolve cleanly with 0 repairs, got %+v", res)
	}
	if len(res.Findings) != 1 || res.Findings[0].FilePath != round1Ref.FilePath || res.Findings[0].LineNumber != 11 {
		t.Fatalf("expected candidate bound to round-1 compacted source coordinates, got %+v", res.Findings)
	}
	if res.Findings[0].RepositoryEvidence == nil || !businessChainReferencePresent(round1Ref, res.Findings[0].RepositoryEvidence.References) {
		t.Fatalf("expected retained finding RepositoryEvidence to include compacted round1Ref for Analyzer")
	}

	// Cross-job isolation: a foreign evidence_id never supplied to this chain must still fail validation.
	foreignRef := RepositorySourceReference{FilePath: "other/secret.js", Line: 1, EndLine: 1, Code: "const secret = 1;"}
	foreignDecision := businessChainDecision{
		JobID: "86a367c6-payment-chain",
		Checks: []BusinessChainCheck{{
			Dimension: "object_ownership",
			Status:    "no_issue_observed",
			Reason:    "foreign",
			Evidence:  []FindingChainNode{{EvidenceID: sourceEvidenceID(foreignRef), EvidenceLine: 1}},
		}},
	}
	if errs := businessChainContractErrors(foreignDecision, []RepositorySourceReference{entryRef, round1Ref}); len(errs) == 0 {
		t.Fatal("foreign unsupplied evidence_id must be rejected")
	}
}

func TestChainNav1206bSuppliedManifestAlreadySuppliedAndFuzzyNavigation(t *testing.T) {
	t.Run("supplied manifest and already_supplied pointer skip redundant source lookup", func(t *testing.T) {
		suppliedRef := RepositorySourceReference{
			Kind:     "primary_function",
			FilePath: "controllers/paymentController/create.js",
			Line:     1,
			EndLine:  6,
			Code: strings.Join([]string{
				"const create = async (Model, req, res) => {",
				"  const amount = Number(req.body.amount);",
				"  if (amount <= 0) return res.status(400).end();",
				"  const doc = await Model.create(req.body);",
				"  return res.status(200).json({ result: doc });",
				"};",
			}, "\n"),
		}
		eid := sourceEvidenceID(suppliedRef)
		manifest := formatSuppliedSourceManifest([]RepositorySourceReference{suppliedRef})
		if !strings.Contains(manifest, "ALREADY SUPPLIED SOURCE MANIFEST (DO NOT RE-REQUEST):") ||
			!strings.Contains(manifest, eid+" | controllers/paymentController/create.js:1-6") {
			t.Fatalf("unexpected manifest format:\n%s", manifest)
		}

		f := FindingInput{
			CandidateID:        "cand-already-supplied",
			FilePath:           suppliedRef.FilePath,
			LineNumber:         4,
			CWE:                "CWE-20",
			Severity:           "high",
			Title:              "输入校验不足",
			RepositoryEvidence: &RepositoryEvidence{Complete: true, References: []RepositorySourceReference{suppliedRef}},
		}
		initialDecision := findingVerificationDecision{
			VerificationStatus: "needs_review",
			VerificationReason: "需查看第 2-5 行实现",
			MissingEvidence:    []string{"source:controllers/paymentController/create.js"},
			EvidenceRequests:   []EvidenceRequest{{Kind: "source", FilePath: suppliedRef.FilePath, Line: 2, EndLine: 5}},
		}
		resolverCalls := 0
		llm := &recoveryLLM{replies: []string{
			fmt.Sprintf(`{"verification_status":"rejected","verification_reason":"已核对完整源码区间","external_controllability":"proven","variable_connectivity":"proven","dangerous_call":"disproven","defense_effectiveness":"effective","chain_nodes":[{"role":"defense","evidence_id":%q,"evidence_line":3}]}`, eid),
		}}
		input := AgentInput{
			EvidenceRecoveryBudget: NewCandidateEvidenceRecoveryBudget(6),
			ResolveFindingEvidence: func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult {
				resolverCalls++
				return EvidenceLookupResult{Complete: true}
			},
		}
		gotF, gotD, _, err := recoverVerificationEvidence(context.Background(), recoveryAdapter(llm), input, f, initialDecision, AgentAnalyzer, f)
		if err != nil {
			t.Fatalf("recoverVerificationEvidence failed: %v", err)
		}
		if resolverCalls != 0 {
			t.Fatalf("expected 0 ResolveFindingEvidence calls for 100%% covered source range, got %d", resolverCalls)
		}
		if gotD.VerificationStatus != "rejected" || gotF.EvidenceRecovery == nil || len(gotF.EvidenceRecovery.Steps) != 1 {
			t.Fatalf("expected 1-step clean resolution without redundant rounds, got decision=%+v trace=%+v", gotD, gotF.EvidenceRecovery)
		}
		step := gotF.EvidenceRecovery.Steps[0]
		if len(step.RequestStatuses) != 1 || step.RequestStatuses[0].Status != "already_supplied" ||
			step.RequestStatuses[0].EvidenceID != eid || step.RequestStatuses[0].SuppliedLines != "lines 1-6" {
			t.Fatalf("expected already_supplied pointer status with evidence_id=%s and lines 1-6, got %+v", eid, step.RequestStatuses)
		}
		if len(llm.prompts) != 1 || !strings.Contains(llm.prompts[0], "ALREADY SUPPLIED SOURCE MANIFEST (DO NOT RE-REQUEST):") {
			t.Fatalf("expected supplied source manifest in recovery prompt")
		}

		// Also verify Business Chain Audit short-circuits covered source sub-range without calling ResolveFindingEvidence.
		chainResolverCalls := 0
		chainLLM := &chainContractLLM{reply: func(_ context.Context, messages []Message, _ int) string {
			d, _ := incrementalReply(messages)
			d.Requests = []EvidenceRequest{{Kind: "source", FilePath: suppliedRef.FilePath, Line: 2, EndLine: 5}}
			return encodedChain(d)
		}}
		chainOut := RunBusinessChainAudits(context.Background(), chainLLM, AgentInput{
			WorkerLimit: 1,
			BusinessChainJobs: []BusinessChainJob{{
				ID:    "chain-already-supplied",
				Entry: FunctionSecuritySummary{ID: "create", FilePath: suppliedRef.FilePath, Name: "create", Line: 1, EndLine: 6},
			}},
			PrepareBusinessChain: func(context.Context, BusinessChainJob, int) BusinessChainPacket {
				return BusinessChainPacket{References: []RepositorySourceReference{suppliedRef}}
			},
			ResolveFindingEvidence: func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult {
				chainResolverCalls++
				return EvidenceLookupResult{Complete: true}
			},
		})[0]
		if chainResolverCalls != 0 || chainOut.Status != "completed" || chainOut.Calls != 1 || chainOut.CompletionBasis != "requested_source_already_supplied" {
			t.Fatalf("expected 1-call business chain completion via already_supplied pointer (0 resolver calls), got calls=%d resolver=%d out=%+v",
				chainOut.Calls, chainResolverCalls, chainOut)
		}
		if len(chainOut.LookupReviews) != 1 || len(chainOut.LookupReviews[0].RequestStatuses) != 1 ||
			chainOut.LookupReviews[0].RequestStatuses[0].Status != "already_supplied" ||
			chainOut.LookupReviews[0].RequestStatuses[0].EvidenceID != eid {
			t.Fatalf("expected already_supplied pointer status in LookupReviews, got %+v", chainOut.LookupReviews)
		}
	})

	t.Run("fuzzy symbol and file suggestions populate alternative_targets and inventory_feedback", func(t *testing.T) {
		input := AgentInput{
			FilePaths: []string{
				"backend/src/controllers/middlewaresControllers/createAuthMiddleware/emailVerfication.js",
				"backend/src/controllers/middlewaresControllers/createAuthMiddleware/forgetPassword.js",
				"backend/src/controllers/middlewaresControllers/createAuthMiddleware/resetPassword.js",
				"backend/src/middlewares/settings/listBySettingKey.js",
				"backend/src/middlewares/settings/readBySettingKey.js",
				"backend/src/middlewares/settings/updateBySettingKey.js",
				"backend/src/controllers/appControllers/paymentController/create.js",
				"backend/src/models/appModels/Payment.js",
			},
			BusinessChainJobs: []BusinessChainJob{
				{
					ID:    "j1",
					Entry: FunctionSecuritySummary{ID: "e1", FilePath: "backend/src/middlewares/settings/listBySettingKey.js", Name: "listBySettingKey", Line: 5, EndLine: 28},
					FunctionIDs: []string{
						"backend/src/controllers/middlewaresControllers/createAuthMiddleware/emailVerfication.js:12:emailVerfication",
						"backend/src/middlewares/settings/readBySettingKey.js:4:readBySettingKey",
					},
				},
			},
		}
		idx := buildLocalNavigationIndex(input, nil)

		fileMissReq := EvidenceRequest{Kind: "search_files", FilePath: "backend/src/controllers/createAuthMiddleware/emailVerification.js", Symbol: "emailVerification"}
		declMissReq := EvidenceRequest{Kind: "search_declarations", Symbol: "listBySettingKeys"}
		lookup := EvidenceLookupResult{
			Missing: []string{"inventory_not_found"},
			RequestStatuses: []EvidenceRequestStatus{
				{DiagnosticCode: "inventory_not_found", Request: fileMissReq, Status: "not_found", Missing: []string{"inventory_not_found"}},
				{DiagnosticCode: "inventory_not_found", Request: declMissReq, Status: "not_found", Missing: []string{"inventory_not_found"}},
			},
		}
		enrichInventoryNotFoundSuggestions(&lookup, []EvidenceRequest{fileMissReq, declMissReq}, idx)

		fileAlts := lookup.RequestStatuses[0].Alternatives
		if len(fileAlts) == 0 || len(fileAlts) > 5 {
			t.Fatalf("expected 1..5 fuzzy file alternatives, got %d: %+v", len(fileAlts), fileAlts)
		}
		if !strings.HasSuffix(fileAlts[0].FilePath, "emailVerfication.js") {
			t.Fatalf("expected top fuzzy match to locate misspelled emailVerfication.js, got %+v", fileAlts)
		}

		declAlts := lookup.RequestStatuses[1].Alternatives
		if len(declAlts) == 0 || len(declAlts) > 5 {
			t.Fatalf("expected 1..5 fuzzy declaration alternatives, got %d: %+v", len(declAlts), declAlts)
		}
		if declAlts[0].Symbol != "listBySettingKey" || !strings.HasSuffix(declAlts[0].FilePath, "listBySettingKey.js") {
			t.Fatalf("expected top fuzzy declaration match listBySettingKey, got %+v", declAlts)
		}

		joinedFeedback := strings.Join(lookup.Feedback, "\n")
		if !strings.Contains(joinedFeedback, "emailVerfication.js") || !strings.Contains(joinedFeedback, "listBySettingKey") || !strings.Contains(joinedFeedback, "alternative_targets") {
			t.Fatalf("expected fuzzy matches in inventory_feedback, got:\n%s", joinedFeedback)
		}
	})
}

func TestChainNav1206bStreamingChainToAnalyzerHandoff(t *testing.T) {
	var analyzedWhileLongTailActive atomic.Int32
	allFastAnalyzed := make(chan struct{})
	var fastDoneOnce sync.Once
	var checkpointOrderMu sync.Mutex
	checkpointedJobs := map[string]bool{}

	refFast1 := RepositorySourceReference{Kind: "business_chain_source", FilePath: "controllers/invoice/create.js", Line: 10, EndLine: 11, Code: "const doc = await Invoice.create(req.body);\nreturn res.json(doc);"}
	refFast2 := RepositorySourceReference{Kind: "business_chain_source", FilePath: "controllers/payment/create.js", Line: 20, EndLine: 21, Code: "const pay = await Payment.create(req.body);\nreturn res.json(pay);"}
	refSlow := RepositorySourceReference{Kind: "business_chain_source", FilePath: "controllers/quote/update.js", Line: 30, EndLine: 31, Code: "const q = await Quote.findById(req.params.id);\nreturn res.json(q);"}

	chainLLM := &chainContractLLM{reply: func(ctx context.Context, messages []Message, _ int) string {
		var payload struct {
			JobID  string              `json:"job_id"`
			Packet BusinessChainPacket `json:"packet"`
		}
		_ = json.Unmarshal([]byte(messages[1].Content), &payload)
		ref := payload.Packet.References[0]
		eid := ref.EvidenceID

		if payload.JobID == "chain-3-long-tail" {
			select {
			case <-allFastAnalyzed:
			case <-ctx.Done():
				return ""
			case <-time.After(3 * time.Second):
				t.Errorf("Analyzer did not finish streamed fast-chain candidates while long-tail chain was still running")
			}
			checks := make([]BusinessChainCheck, 0, len(businessChainDimensions))
			for _, dim := range businessChainDimensions {
				checks = append(checks, BusinessChainCheck{
					Dimension: dim,
					Status:    "no_issue_observed",
					Reason:    "长尾链路审计完成",
					Evidence:  []FindingChainNode{{EvidenceID: eid, EvidenceLine: ref.Line}},
				})
			}
			raw, _ := json.Marshal(businessChainDecision{JobID: payload.JobID, Checks: checks})
			return string(raw)
		}

		// Make chain-2 finish slightly after or before chain-1 to verify canonical ordering.
		if payload.JobID == "chain-1-fast" {
			time.Sleep(15 * time.Millisecond)
		}
		checks := make([]BusinessChainCheck, 0, len(businessChainDimensions))
		for _, dim := range businessChainDimensions {
			if dim == "amount_integrity" {
				checks = append(checks, BusinessChainCheck{
					Dimension: dim,
					Status:    "candidate",
					Reason:    "直接写入未经服务端重算的请求体",
					Evidence:  []FindingChainNode{{EvidenceID: eid, EvidenceLine: ref.Line, Role: "effect"}},
				})
				continue
			}
			checks = append(checks, BusinessChainCheck{
				Dimension: dim,
				Status:    "no_issue_observed",
				Reason:    "已核验",
				Evidence:  []FindingChainNode{{EvidenceID: eid, EvidenceLine: ref.Line}},
			})
		}
		raw, _ := json.Marshal(businessChainDecision{
			JobID:  payload.JobID,
			Checks: checks,
			Findings: []FindingInput{{
				EvidenceID:   eid,
				EvidenceLine: ref.Line,
				Title:        "金额完整性缺失-" + payload.JobID,
				Description:  "客户端可控字段直接入库",
				Dimension:    "amount_integrity",
				CWE:          "CWE-840",
				Severity:     "high",
			}},
		})
		return string(raw)
	}}

	orchestrator := &Orchestrator{agents: make(map[AgentType]Agent), maxIter: 8}
	orchestrator.agents[AgentRecon] = pipelineTestAgent{typeValue: AgentRecon, execute: func(context.Context, AgentInput) (*AgentOutput, error) {
		return &AgentOutput{NextAgent: AgentScanner, Summary: "recon"}, nil
	}}
	orchestrator.agents[AgentScanner] = &ScannerAgent{llm: chainLLM}
	orchestrator.agents[AgentAnalyzer] = pipelineTestAgent{typeValue: AgentAnalyzer, execute: func(_ context.Context, in AgentInput) (*AgentOutput, error) {
		out := append([]FindingInput(nil), in.Findings...)
		for i := range out {
			checkpointOrderMu.Lock()
			hasChain1 := checkpointedJobs["chain-1-fast"]
			hasChain2 := checkpointedJobs["chain-2-fast"]
			checkpointOrderMu.Unlock()
			if strings.Contains(out[i].FilePath, "invoice") && !hasChain1 {
				t.Errorf("Analyzer received chain-1 candidate before chain-1 progress checkpoint fired")
			}
			if strings.Contains(out[i].FilePath, "payment") && !hasChain2 {
				t.Errorf("Analyzer received chain-2 candidate before chain-2 progress checkpoint fired")
			}
			out[i].VerificationStatus = "confirmed"
			out[i].Status = "confirmed"
			out[i].ExternalControllability = "proven"
			out[i].VariableConnectivity = "proven"
			out[i].DangerousCall = "proven"
			out[i].DefenseEffectiveness = "absent"
			if analyzedWhileLongTailActive.Add(1) >= 2 {
				fastDoneOnce.Do(func() { close(allFastAnalyzed) })
			}
		}
		return &AgentOutput{Findings: out, NextAgent: AgentConfirmer, Summary: "analyzer"}, nil
	}}
	orchestrator.agents[AgentConfirmer] = pipelineTestAgent{typeValue: AgentConfirmer, execute: func(_ context.Context, in AgentInput) (*AgentOutput, error) {
		return &AgentOutput{Findings: in.Findings, NextAgent: AgentReporter, Summary: "confirmer"}, nil
	}}
	orchestrator.agents[AgentReporter] = pipelineTestAgent{typeValue: AgentReporter, execute: func(_ context.Context, in AgentInput) (*AgentOutput, error) {
		return &AgentOutput{Findings: in.Findings, NextAgent: "done", Summary: "reporter"}, nil
	}}

	jobs := []BusinessChainJob{
		{ID: "chain-1-fast", Entry: FunctionSecuritySummary{ID: "e1", FilePath: refFast1.FilePath, Name: "create", Line: refFast1.Line, EndLine: refFast1.EndLine}},
		{ID: "chain-2-fast", Entry: FunctionSecuritySummary{ID: "e2", FilePath: refFast2.FilePath, Name: "create", Line: refFast2.Line, EndLine: refFast2.EndLine}},
		{ID: "chain-3-long-tail", Entry: FunctionSecuritySummary{ID: "e3", FilePath: refSlow.FilePath, Name: "update", Line: refSlow.Line, EndLine: refSlow.EndLine}},
	}
	findings, err := orchestrator.Run(context.Background(), AgentInput{
		WorkerLimit:       4,
		Context:           map[string]string{"agent_source_scope_complete": "true"},
		BusinessChainJobs: jobs,
		PrepareBusinessChain: func(_ context.Context, job BusinessChainJob, _ int) BusinessChainPacket {
			switch job.ID {
			case "chain-1-fast":
				return BusinessChainPacket{References: []RepositorySourceReference{refFast1}}
			case "chain-2-fast":
				return BusinessChainPacket{References: []RepositorySourceReference{refFast2}}
			default:
				return BusinessChainPacket{References: []RepositorySourceReference{refSlow}}
			}
		},
		BusinessChainProgress: func(p BusinessChainProgress) {
			if p.Result.Status == "completed" || p.Result.Status == "incomplete" {
				checkpointOrderMu.Lock()
				checkpointedJobs[p.Result.JobID] = true
				checkpointOrderMu.Unlock()
			}
		},
	}, nil)
	if err != nil {
		t.Fatalf("Orchestrator.Run failed: %v", err)
	}
	if len(findings) != 2 {
		t.Fatalf("expected 2 deduplicated findings, got %d: %+v", len(findings), findings)
	}
	// Verify canonical deterministic job order (chain-1 invoice before chain-2 payment) even though chain-2 finished first.
	if findings[0].FilePath != refFast1.FilePath || findings[1].FilePath != refFast2.FilePath {
		t.Fatalf("expected canonical deterministic order [%s, %s], got [%s, %s]",
			refFast1.FilePath, refFast2.FilePath, findings[0].FilePath, findings[1].FilePath)
	}
}

type normalBudgetTestAdapter struct{}

func (a *normalBudgetTestAdapter) Name() string { return "openai" }
func (a *normalBudgetTestAdapter) ChatStream(context.Context, []Message, func(string)) error {
	return nil
}
func (a *normalBudgetTestAdapter) Chat(context.Context, []Message) (string, error) {
	return `{"ok":true}`, nil
}

func TestChainNav1206bInitialBudgetLogsOncePerTaskStageWithoutRecoverySpam(t *testing.T) {
	t.Setenv("AICR_VERIFICATION_INITIAL_OUTPUT_TOKENS", "16384")

	var logBuf bytes.Buffer
	var logMu sync.Mutex
	origWriter := log.Writer()
	origFlags := log.Flags()
	log.SetOutput(&lockedTestBuffer{mu: &logMu, buf: &logBuf})
	log.SetFlags(0)
	defer func() {
		log.SetOutput(origWriter)
		log.SetFlags(origFlags)
	}()

	adapter := &budgetedAdapter{
		base:   &normalBudgetTestAdapter{},
		budget: NewPromptBudget(128000, 8192),
	}
	largeMessages := []Message{{Role: "user", Content: strings.Repeat("source line for token threshold\n", 400)}}
	smallMessages := []Message{{Role: "user", Content: "short follow-up"}}

	taskA := "task-1206b-alpha-" + fmt.Sprintf("%d", time.Now().UnixNano())
	taskB := "task-1206b-beta-" + fmt.Sprintf("%d", time.Now().UnixNano())

	calls := []struct {
		task  string
		stage string
		unit  string
		msgs  []Message
	}{
		{taskA, "business_chain_audit", "chain-1", largeMessages},
		{taskA, "business_chain_audit", "chain-2", largeMessages},
		{taskA, "business_chain_audit", "chain-1", smallMessages}, // smaller follow-up on same unit must NOT emit budget_inherited
		{taskA, "analyzer", "cand-1", largeMessages},
		{taskA, "analyzer", "cand-2", largeMessages},
		{taskB, "business_chain_audit", "chain-1", largeMessages},
	}

	for _, c := range calls {
		ctx := WithLLMRequestMetadata(WithLLMTaskID(context.Background(), c.task), LLMRequestMetadata{
			Stage:      c.stage,
			UnitID:     c.unit,
			InputCount: 1,
		})
		resp, err, trunc := chatWithCompletionRecoveryObserved(ctx, adapter, c.msgs, func(callCtx context.Context, llm LLMAdapter, msgs []Message) (string, error) {
			return llm.Chat(callCtx, msgs)
		})
		if err != nil || trunc || resp != `{"ok":true}` {
			t.Fatalf("unexpected call result for %+v: resp=%q err=%v trunc=%t", c, resp, err, trunc)
		}
	}

	logMu.Lock()
	logs := logBuf.String()
	logMu.Unlock()

	if strings.Contains(logs, "[LLM completion recovery]") {
		t.Fatalf("expected 0 [LLM completion recovery] lines on normal non-truncated requests, got:\n%s", logs)
	}
	if strings.Contains(logs, "initial_budget_experiment") {
		t.Fatalf("legacy initial_budget_experiment spam still present:\n%s", logs)
	}

	countTaskAChain := strings.Count(logs, fmt.Sprintf("[LLM budget] task=%s stage=business_chain_audit event=initial_output_budget output_tokens_before=8192 output_tokens_after=16384", taskA))
	countTaskAAnalyzer := strings.Count(logs, fmt.Sprintf("[LLM budget] task=%s stage=analyzer event=initial_output_budget output_tokens_before=8192 output_tokens_after=16384", taskA))
	countTaskBChain := strings.Count(logs, fmt.Sprintf("[LLM budget] task=%s stage=business_chain_audit event=initial_output_budget output_tokens_before=8192 output_tokens_after=16384", taskB))
	if countTaskAChain != 1 || countTaskAAnalyzer != 1 || countTaskBChain != 1 {
		t.Fatalf("expected exactly 1 [LLM budget] summary per (task, stage), got A/chain=%d A/analyzer=%d B/chain=%d\nlogs:\n%s",
			countTaskAChain, countTaskAAnalyzer, countTaskBChain, logs)
	}
}

type lockedTestBuffer struct {
	mu  *sync.Mutex
	buf *bytes.Buffer
}

func (w *lockedTestBuffer) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}
