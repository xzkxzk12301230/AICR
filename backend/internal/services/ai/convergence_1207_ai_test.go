package ai

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type prefixMetadataCaptureAdapter struct {
	mu      sync.Mutex
	metas   []LLMRequestMetadata
	msgs    [][]Message
	replyFn func(ctx context.Context, messages []Message, call int) (string, error)
	calls   int
}

func (a *prefixMetadataCaptureAdapter) Name() string { return "openai" }
func (a *prefixMetadataCaptureAdapter) ChatStream(context.Context, []Message, func(string)) error {
	return nil
}
func (a *prefixMetadataCaptureAdapter) Chat(ctx context.Context, messages []Message) (string, error) {
	a.mu.Lock()
	a.calls++
	call := a.calls
	a.metas = append(a.metas, llmRequestMetadata(ctx))
	copied := make([]Message, len(messages))
	copy(copied, messages)
	a.msgs = append(a.msgs, copied)
	fn := a.replyFn
	a.mu.Unlock()
	if fn != nil {
		return fn(ctx, messages, call)
	}
	return "{}", nil
}

func TestConvergence1207AdaptiveThinkingCumulativeTrigger(t *testing.T) {
	adapter := &OpenAIAdapter{
		baseURL: "https://api.example.invalid/v1",
		model:   "sec-reasoning-model",
		apiKey:  "test-key",
	}
	taskID := fmt.Sprintf("task-1207-adaptive-%d", time.Now().UnixNano())
	ctx := WithLLMRequestMetadata(WithLLMTaskID(context.Background(), taskID), LLMRequestMetadata{
		Stage:      "business_chain_audit",
		UnitID:     "chain-adaptive-1",
		InputCount: 1,
	})
	scope := adaptiveThinkingScope(ctx, adapter)
	if scope == "" {
		t.Fatal("expected non-empty adaptiveThinkingScope")
	}
	route := completionRecoveryAdapterIdentity(ctx, adapter)
	defer resetAdaptiveThinkingExhaustion(scope, true)

	// Step 0: initial state -> 0
	if pre, count := shouldAdaptivePreDisableThinking(ctx, adapter, scope, route); pre || count != 0 {
		t.Fatalf("step 0: got pre=%v count=%d, want false/0", pre, count)
	}

	// Step 1: first empty_truncated -> count=1 (below threshold 2)
	if c := recordAdaptiveThinkingExhaustion(scope); c != 1 {
		t.Fatalf("step 1 record: got %d, want 1", c)
	}
	if pre, count := shouldAdaptivePreDisableThinking(ctx, adapter, scope, route); pre || count != 1 {
		t.Fatalf("step 1 check: got pre=%v count=%d, want false/1", pre, count)
	}

	// Interleaved normal response (force=false) MUST NOT wipe cumulative count!
	resetAdaptiveThinkingExhaustion(scope, false)
	if pre, count := shouldAdaptivePreDisableThinking(ctx, adapter, scope, route); pre || count != 1 {
		t.Fatalf("after normal response (force=false): got pre=%v count=%d, want false/1", pre, count)
	}

	// Step 2: second empty_truncated -> count=2, triggers shouldAdaptivePreDisableThinking!
	if c := recordAdaptiveThinkingExhaustion(scope); c != 2 {
		t.Fatalf("step 2 record: got %d, want 2", c)
	}
	if pre, count := shouldAdaptivePreDisableThinking(ctx, adapter, scope, route); !pre || count != 2 {
		t.Fatalf("step 2 check: got pre=%v count=%d, want true/2", pre, count)
	}

	// Subsequent normal responses keep pre-disable active; only force=true resets.
	resetAdaptiveThinkingExhaustion(scope, false)
	if pre, _ := shouldAdaptivePreDisableThinking(ctx, adapter, scope, route); !pre {
		t.Fatal("expected pre-disable to stay active across normal responses within TTL")
	}
	resetAdaptiveThinkingExhaustion(scope, true)
	if pre, count := shouldAdaptivePreDisableThinking(ctx, adapter, scope, route); pre || count != 0 {
		t.Fatalf("after force=true reset: got pre=%v count=%d, want false/0", pre, count)
	}
}

func TestConvergence1207PromptPrefixStabilityAcrossStages(t *testing.T) {
	repoFacts := []string{
		"主机检索：在全部 42 个扫描源码文件中未发现多租户插件，存在 Express 路由鉴权中间件。",
	}
	depFacts := []RepositoryDependencyFact{
		{Manifest: "backend/package.json", Scope: "backend", Package: "mongoose", Version: "^7.0.0", VersionKind: "declared_constraint"},
	}
	taskCtx := WithLLMTaskID(context.Background(), "task-1207-prefix")

	t.Run("Analyzer shares non-zero PromptPrefixTokens and identical PromptPrefixHash across distinct findings", func(t *testing.T) {
		capture := &prefixMetadataCaptureAdapter{
			replyFn: func(_ context.Context, messages []Message, _ int) (string, error) {
				user := messages[len(messages)-1].Content
				if !strings.Contains(user, "\n\nFinding:\n") && !strings.Contains(user, "\n\n发现列表:\n") {
					t.Fatalf("expected dynamic finding payload at end of Analyzer user prompt")
				}
				return `{"verification_status":"rejected","verification_reason":"源码中已做严格参数校验","external_controllability":"proven","variable_connectivity":"disproven","dangerous_call":"disproven","defense_effectiveness":"effective","chain_nodes":[{"role":"defense","name":"validate","file_path":"backend/a.js","line":2,"evidence":"if (!isValid(id)) return;"}]}`, nil
			},
		}
		analyzer := &AnalyzerAgent{llm: capture}
		refA := RepositorySourceReference{FilePath: "backend/a.js", Line: 1, EndLine: 3, Code: "function a(req) {\n  if (!isValid(id)) return;\n  Model.find(id);\n}"}
		refB := RepositorySourceReference{FilePath: "backend/b.js", Line: 10, EndLine: 12, Code: "function b(req) {\n  if (!checkAuth(req)) return;\n  Order.remove(req.params.id);\n}"}

		f1 := FindingInput{
			CandidateID: "aicr-a1111111111111111111", FilePath: "backend/a.js", LineNumber: 3,
			Severity: "high", Category: "NoSQL 注入", CWE: "CWE-943", Title: "NoSQL 注入",
			RepositoryEvidence: &RepositoryEvidence{Complete: true, References: []RepositorySourceReference{refA}},
		}
		f2 := FindingInput{
			CandidateID: "aicr-b2222222222222222222", FilePath: "backend/b.js", LineNumber: 12,
			Severity: "high", Category: "对象级授权缺陷", CWE: "CWE-639", Title: "对象级授权缺陷",
			RepositoryEvidence: &RepositoryEvidence{Complete: true, References: []RepositorySourceReference{refB}},
		}

		baseInput := AgentInput{
			ProjectPath:     "demo-repo",
			RepositoryFacts: repoFacts,
			DependencyFacts: depFacts,
			Context:         map[string]string{"audit_info": "Express + Mongoose backend"},
		}
		in1 := baseInput
		in1.Findings = []FindingInput{f1}
		in2 := baseInput
		in2.Findings = []FindingInput{f2}

		if _, err := analyzer.Execute(taskCtx, in1); err != nil {
			t.Fatalf("analyzer f1 failed: %v", err)
		}
		if _, err := analyzer.Execute(taskCtx, in2); err != nil {
			t.Fatalf("analyzer f2 failed: %v", err)
		}
		if len(capture.metas) < 2 {
			t.Fatalf("expected >= 2 Analyzer LLM calls, got %d", len(capture.metas))
		}
		m1, m2 := capture.metas[0], capture.metas[1]
		if m1.PromptPrefixTokens <= 0 || m2.PromptPrefixTokens <= 0 {
			t.Fatalf("expected PromptPrefixTokens > 0, got %d and %d", m1.PromptPrefixTokens, m2.PromptPrefixTokens)
		}
		if m1.PromptPrefixHash == "" || m1.PromptPrefixHash != m2.PromptPrefixHash {
			t.Fatalf("Analyzer PromptPrefixHash mismatch across findings: %q vs %q", m1.PromptPrefixHash, m2.PromptPrefixHash)
		}
		for i, msgs := range capture.msgs[:2] {
			trimmed := strings.TrimSpace(msgs[1].Content)
			idx := strings.LastIndex(trimmed, "\nFinding:\n")
			if idx < 0 || idx < len(trimmed)/2 {
				t.Fatalf("call %d: Finding JSON not placed at the end of Analyzer user message (idx=%d len=%d)", i+1, idx, len(trimmed))
			}
		}
	})

	t.Run("Confirmer shares non-zero PromptPrefixTokens and identical PromptPrefixHash across distinct candidates", func(t *testing.T) {
		capture := &prefixMetadataCaptureAdapter{
			replyFn: func(_ context.Context, messages []Message, call int) (string, error) {
				file := "backend/a.js"
				line := 2
				stmt := "if (!isValid(id)) return;"
				if call == 2 {
					file = "backend/b.js"
					line = 11
					stmt = "if (!checkOwner(req.user, id)) return;"
				}
				raw, _ := json.Marshal(findingVerificationDecision{
					VerificationStatus:      "rejected",
					VerificationReason:      "源码中存在有效前置校验",
					ExternalControllability: "proven",
					VariableConnectivity:    "disproven",
					DangerousCall:           "disproven",
					DefenseEffectiveness:    "effective",
					ChainNodes:              []FindingChainNode{{Role: "defense", Name: "guard", FilePath: file, Line: line, Evidence: stmt}},
				})
				return string(raw), nil
			},
		}
		confirmer := &ConfirmerAgent{llm: capture}
		refA := RepositorySourceReference{FilePath: "backend/a.js", Line: 1, EndLine: 3, Code: "function a(req) {\n  if (!isValid(id)) return;\n  Model.find(id);\n}"}
		refB := RepositorySourceReference{FilePath: "backend/b.js", Line: 10, EndLine: 12, Code: "function b(req) {\n  if (!checkOwner(req.user, id)) return;\n  Order.remove(id);\n}"}

		c1 := FindingInput{
			CandidateID: "aicr-c1111111111111111111", FilePath: "backend/a.js", LineNumber: 3,
			Severity: "high", Category: "NoSQL 注入", CWE: "CWE-943", Title: "NoSQL 注入",
			VerificationStatus: "confirmed", Status: "confirmed",
			RepositoryEvidence: &RepositoryEvidence{Complete: true, References: []RepositorySourceReference{refA}},
		}
		c2 := FindingInput{
			CandidateID: "aicr-c2222222222222222222", FilePath: "backend/b.js", LineNumber: 12,
			Severity: "critical", Category: "对象级授权缺陷", CWE: "CWE-639", Title: "对象级授权缺陷",
			VerificationStatus: "confirmed", Status: "confirmed",
			RepositoryEvidence: &RepositoryEvidence{Complete: true, References: []RepositorySourceReference{refB}},
		}

		out, err := confirmer.Execute(taskCtx, AgentInput{
			WorkerLimit:        1,
			RepositoryFacts:    repoFacts,
			DependencyFacts:    depFacts,
			BusinessInvariants: []string{"管理员与普通员工共享报价单读取权限"},
			Findings:           []FindingInput{c1, c2},
			Context:            map[string]string{},
		})
		if err != nil || out == nil || len(out.Findings) != 2 {
			t.Fatalf("confirmer failed: out=%+v err=%v", out, err)
		}
		if len(capture.metas) < 2 {
			t.Fatalf("expected 2 Confirmer calls, got %d", len(capture.metas))
		}
		m1, m2 := capture.metas[0], capture.metas[1]
		if m1.PromptPrefixTokens <= 0 || m2.PromptPrefixTokens <= 0 {
			t.Fatalf("expected Confirmer PromptPrefixTokens > 0, got %d and %d", m1.PromptPrefixTokens, m2.PromptPrefixTokens)
		}
		if m1.PromptPrefixHash == "" || m1.PromptPrefixHash != m2.PromptPrefixHash {
			t.Fatalf("Confirmer PromptPrefixHash mismatch: %q vs %q", m1.PromptPrefixHash, m2.PromptPrefixHash)
		}
		for i, msgs := range capture.msgs[:2] {
			trimmed := strings.TrimSpace(msgs[1].Content)
			idx := strings.LastIndex(trimmed, "\nFinding:\n")
			if idx < 0 || idx < len(trimmed)/2 {
				t.Fatalf("call %d: Finding JSON not placed at the end of Confirmer user message (idx=%d len=%d)", i+1, idx, len(trimmed))
			}
		}
	})

	t.Run("BusinessChain shares invariant system prompt, PromptPrefixTokens > 0 and identical PromptPrefixHash across jobs", func(t *testing.T) {
		ref1 := RepositorySourceReference{FilePath: "controllers/invoice/create.js", Line: 1, EndLine: 2, Code: "const doc = await Invoice.create(req.body);\nreturn res.json(doc);"}
		ref2 := RepositorySourceReference{FilePath: "controllers/payment/update.js", Line: 5, EndLine: 6, Code: "const pay = await Payment.findOneAndUpdate({_id: id}, req.body);\nreturn res.json(pay);"}

		capture := &prefixMetadataCaptureAdapter{
			replyFn: func(_ context.Context, messages []Message, _ int) (string, error) {
				var p struct {
					JobID  string              `json:"job_id"`
					Packet BusinessChainPacket `json:"packet"`
				}
				_ = json.Unmarshal([]byte(messages[1].Content), &p)
				ref := p.Packet.References[0]
				var checks []BusinessChainCheck
				for _, dim := range businessChainDimensions {
					checks = append(checks, BusinessChainCheck{
						Dimension: dim,
						Status:    "no_issue_observed",
						Reason:    "已核对源码实现",
						Evidence:  []FindingChainNode{{EvidenceID: ref.EvidenceID, EvidenceLine: ref.Line}},
					})
				}
				raw, _ := json.Marshal(businessChainDecision{JobID: p.JobID, Checks: checks})
				return string(raw), nil
			},
		}

		jobs := []BusinessChainJob{
			{ID: "job-invoice", Entry: FunctionSecuritySummary{ID: "e1", FilePath: ref1.FilePath, Line: 1}},
			{ID: "job-payment", Entry: FunctionSecuritySummary{ID: "e2", FilePath: ref2.FilePath, Line: 5}},
		}
		results := RunBusinessChainAudits(taskCtx, capture, AgentInput{
			WorkerLimit:        1,
			RepositoryFacts:    repoFacts,
			DependencyFacts:    depFacts,
			BusinessInvariants: []string{"单组织部署，无跨租户要求"},
			BusinessChainJobs:  jobs,
			PrepareBusinessChain: func(_ context.Context, job BusinessChainJob, _ int) BusinessChainPacket {
				if job.ID == "job-invoice" {
					return BusinessChainPacket{DependencyFacts: depFacts, References: []RepositorySourceReference{ref1}}
				}
				return BusinessChainPacket{DependencyFacts: depFacts, References: []RepositorySourceReference{ref2}}
			},
		})
		if len(results) != 2 || results[0].Status != "completed" || results[1].Status != "completed" {
			t.Fatalf("expected 2 completed chain audits, got %+v", results)
		}
		if len(capture.metas) != 2 {
			t.Fatalf("expected 2 BusinessChain calls, got %d", len(capture.metas))
		}
		if capture.msgs[0][0].Content != capture.msgs[1][0].Content {
			t.Fatal("BusinessChain system message varied across jobs (supplied manifest leaked into system)")
		}
		m1, m2 := capture.metas[0], capture.metas[1]
		if m1.PromptPrefixTokens <= 0 || m2.PromptPrefixTokens <= 0 {
			t.Fatalf("expected BusinessChain PromptPrefixTokens > 0, got %d and %d", m1.PromptPrefixTokens, m2.PromptPrefixTokens)
		}
		if m1.PromptPrefixHash == "" || m1.PromptPrefixHash != m2.PromptPrefixHash {
			t.Fatalf("BusinessChain PromptPrefixHash mismatch across jobs: %q vs %q", m1.PromptPrefixHash, m2.PromptPrefixHash)
		}
	})
}

func TestConvergence1207LightweightSyntaxRepairAndBoundsAndBlankLineSnap(t *testing.T) {
	t.Run("businessChainSyntaxRepairMessages stays < 5000 tokens even with huge source packet and repairs malformed JSON", func(t *testing.T) {
		hugeRef1 := RepositorySourceReference{
			FilePath: "frontend/src/modules/ErpPanelModule/UpdateItem.jsx",
			Line:     1,
			EndLine:  3,
			Code:     "export default function UpdateItem({ config }) {\n  return <div>{config.entity}</div>;\n// " + strings.Repeat("largeSourcePayloadToken ", 18000),
		}
		hugeRef2 := RepositorySourceReference{
			FilePath: "frontend/src/redux/erp/actions.js",
			Line:     10,
			EndLine:  12,
			Code:     "export const update = ({ entity, id, jsonData }) => async (dispatch) => {\n  return request.patch({ entity, id, jsonData });\n// " + strings.Repeat("reduxActionPayloadToken ", 18000),
		}
		eid := sourceEvidenceID(hugeRef1)
		brokenRaw := fmt.Sprintf(`{"job_id":"quote-chain","checks":[{"dimension":"object_ownership","status":"not_applicable","reason":"前端模块无本地对象越权逻辑","evidence":[{"evidence_id":%q,"evidence_line":1`, eid)

		repairMsgs := businessChainSyntaxRepairMessages(
			"quote-chain",
			businessChainDimensions,
			brokenRaw,
			[]string{"invalid_chain_response: json_decode_error"},
			hugeRef1, hugeRef2,
		)
		tokens := EstimateMessageTokens(repairMsgs)
		if tokens >= 5000 {
			t.Fatalf("expected lightweight syntax repair prompt < 5000 tokens, got %d", tokens)
		}

		// Also verify end-to-end RunBusinessChainAudits uses lightweight syntax repair without blowing tight token budget!
		// Build two multi-line ~7k-token references (~17k input tokens on Call 1, within default 25.3k MaxInput)
		// with MaxReservedTokens=32000: Call 1 consumes ~21k reserved tokens, leaving ~11k remaining — a full-packet
		// resend (~21k) would blow chain_repair_chain_token_budget, whereas 3KB lightweight syntax repair (< 5k) succeeds.
		e2eRef1 := RepositorySourceReference{
			FilePath: "frontend/src/modules/ErpPanelModule/UpdateItem.jsx",
			Line:     1,
			EndLine:  162,
			Code:     "export default function UpdateItem({ config }) {\n  return <div>{config.entity}</div>;\n" + strings.Repeat("  const fieldConfigPaddingLine = config?.fields?.description || 'default-erp-panel-label-value';\n", 160),
		}
		e2eRef2 := RepositorySourceReference{
			FilePath: "frontend/src/redux/erp/actions.js",
			Line:     10,
			EndLine:  171,
			Code:     "export const update = ({ entity, id, jsonData }) => async (dispatch) => {\n  return request.patch({ entity, id, jsonData });\n" + strings.Repeat("  const actionPaddingLine = entity + ':' + String(id) + ':redux-dispatch-transition';\n", 160),
		}
		e2eEid := sourceEvidenceID(e2eRef1)
		e2eBrokenRaw := fmt.Sprintf(`{"job_id":"quote-chain","checks":[{"dimension":"object_ownership","status":"not_applicable","reason":"前端模块无本地对象越权逻辑","evidence":[{"evidence_id":%q,"evidence_line":1`, e2eEid)

		var call1Tokens, call2Tokens int
		adapter := &chainContractLLM{reply: func(_ context.Context, messages []Message, call int) string {
			if call == 1 {
				call1Tokens = EstimateMessageTokens(messages)
				return e2eBrokenRaw
			}
			call2Tokens = EstimateMessageTokens(messages)
			var checks []BusinessChainCheck
			for _, dim := range businessChainDimensions {
				checks = append(checks, BusinessChainCheck{
					Dimension: dim,
					Status:    "not_applicable",
					Reason:    "纯前端展示组件且后端无对应 quote 路由",
					Evidence:  []FindingChainNode{{EvidenceID: e2eEid, EvidenceLine: 1}},
				})
			}
			raw, _ := json.Marshal(businessChainDecision{JobID: "quote-chain", Checks: checks})
			return string(raw)
		}}
		res := RunBusinessChainAudits(context.Background(), adapter, AgentInput{
			WorkerLimit:         1,
			BusinessChainLimits: BusinessChainLimits{MaxRounds: 4, MaxCalls: 6, MaxProviderCalls: 10, MaxReservedTokens: 32000},
			BusinessChainJobs: []BusinessChainJob{{
				ID:              "quote-chain",
				Entry:           FunctionSecuritySummary{ID: "UpdateQuoteModule", FilePath: e2eRef1.FilePath, Line: 1, EntryKind: "frontend_component"},
				RepositoryFacts: []string{"backend_route_absent_in_repo:quote"},
			}},
			PrepareBusinessChain: func(context.Context, BusinessChainJob, int) BusinessChainPacket {
				return BusinessChainPacket{References: []RepositorySourceReference{e2eRef1, e2eRef2}}
			},
		})[0]
		if res.Status != "completed" || res.Calls != 2 || res.Repairs != 1 {
			t.Fatalf("expected 1 lightweight syntax repair to complete cleanly, got %+v", res)
		}
		if call1Tokens < 10000 {
			t.Fatalf("expected call 1 full packet tokens >= 10000, got %d", call1Tokens)
		}
		if call2Tokens <= 0 || call2Tokens >= 5000 {
			t.Fatalf("expected repair call tokens < 5000, got %d", call2Tokens)
		}
	})

	t.Run("adjacent blank-line citation snaps automatically without repair andprogress counters split 3 ways", func(t *testing.T) {
		blankMidRef := RepositorySourceReference{
			FilePath: "backend/controllers/quote.js",
			Line:     10,
			EndLine:  12,
			Code:     "const updateQuote = async (req, res) => {\n   \n  const doc = await Quote.findOneAndUpdate({ _id: req.params.id }, req.body);",
		}
		eid := sourceEvidenceID(blankMidRef)

		var lastProgress BusinessChainProgress
		jobs := []BusinessChainJob{
			{ID: "done-blank-snap", Entry: FunctionSecuritySummary{ID: "e1", FilePath: blankMidRef.FilePath, Line: 10}},
			{ID: "ext-blocked", Entry: FunctionSecuritySummary{ID: "e2", FilePath: blankMidRef.FilePath, Line: 10}},
			{ID: "inconclusive-cap", Entry: FunctionSecuritySummary{ID: "e3", FilePath: blankMidRef.FilePath, Line: 10, EntryKind: "frontend_component"}, RepositoryFacts: []string{"backend_route_absent_in_repo:quote"}},
		}
		adapter := &prefixMetadataCaptureAdapter{
			replyFn: func(_ context.Context, messages []Message, _ int) (string, error) {
				var p struct {
					JobID string `json:"job_id"`
				}
				_ = json.Unmarshal([]byte(messages[1].Content), &p)
				switch p.JobID {
				case "done-blank-snap":
					// Cite line 11 (whitespace-only line!) with evidence matching line 12 -> must snap to line 12 with 0 repairs!
					var checks []BusinessChainCheck
					for _, dim := range businessChainDimensions {
						checks = append(checks, BusinessChainCheck{
							Dimension: dim,
							Status:    "no_issue_observed",
							Reason:    "已核对 findOneAndUpdate 调用",
							Evidence: []FindingChainNode{{
								EvidenceID:   eid,
								EvidenceLine: 11,
								Evidence:     "const doc = await Quote.findOneAndUpdate({ _id: req.params.id }, req.body);",
							}},
						})
					}
					raw, _ := json.Marshal(businessChainDecision{JobID: p.JobID, Checks: checks})
					return string(raw), nil
				case "ext-blocked":
					var checks []BusinessChainCheck
					for i, dim := range businessChainDimensions {
						if i == 0 {
							checks = append(checks, BusinessChainCheck{
								Dimension:   dim,
								Status:      "unknown",
								GapScope:    "external_or_deployment",
								MissingFact: "business_rule:organization quote sharing policy",
								Reason:      "需确认业务归属规则",
								Evidence:    []FindingChainNode{{EvidenceID: eid, EvidenceLine: 12}},
							})
						} else {
							checks = append(checks, BusinessChainCheck{
								Dimension: dim,
								Status:    "not_applicable",
								Reason:    "不适用",
								Evidence:  []FindingChainNode{{EvidenceID: eid, EvidenceLine: 12}},
							})
						}
					}
					raw, _ := json.Marshal(businessChainDecision{JobID: p.JobID, Checks: checks})
					return string(raw), nil
				default:
					// Requests another local file even though backend_route_absent_in_repo caps MaxRounds=1 -> stops in 1 round as inconclusive!
					var checks []BusinessChainCheck
					for _, dim := range businessChainDimensions {
						checks = append(checks, BusinessChainCheck{Dimension: dim, Status: "unknown", Reason: "尝试继续搜索"})
					}
					raw, _ := json.Marshal(businessChainDecision{
						JobID:    p.JobID,
						Checks:   checks,
						Requests: []EvidenceRequest{{Kind: "source", FilePath: "other.js", Line: 1}},
					})
					return string(raw), nil
				}
			},
		}

		results := RunBusinessChainAudits(context.Background(), adapter, AgentInput{
			WorkerLimit:       1,
			BusinessChainJobs: jobs,
			PrepareBusinessChain: func(context.Context, BusinessChainJob, int) BusinessChainPacket {
				return BusinessChainPacket{References: []RepositorySourceReference{blankMidRef}}
			},
			ResolveFindingEvidence: func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult {
				return EvidenceLookupResult{Complete: true}
			},
			BusinessChainProgress: func(p BusinessChainProgress) {
				lastProgress = p
			},
		})
		if results[0].Status != "completed" || results[0].Repairs != 0 || results[0].Checks[0].Evidence[0].Line != 12 {
			t.Fatalf("expected blank-line citation to snap to line 12 with 0 repairs, got %+v", results[0])
		}
		if results[2].Calls != 1 {
			t.Fatalf("expected backend_route_absent_in_repo chain capped at 1 round (1 call), got %d calls", results[2].Calls)
		}
		if lastProgress.Completed != 1 || lastProgress.ExternalBlocked != 1 || lastProgress.Inconclusive != 1 || lastProgress.ExecutionFailed != 0 {
			t.Fatalf("expected progress breakdown Completed=1 ExternalBlocked=1 Inconclusive=1 ExecutionFailed=0, got %+v", lastProgress)
		}
	})
}

func TestConvergence1207DiscoveryFilterEmptyPathAndHistoricalSuppliedRefs(t *testing.T) {
	evictedEarlierRef := RepositorySourceReference{
		FilePath: "backend/src/controllers/invoiceController/summary.js",
		Line:     1,
		EndLine:  4,
		Code:     "const summary = async (req, res) => {\n  return res.json({ ok: true });\n};\nmodule.exports = summary;",
	}
	currentRef := RepositorySourceReference{
		FilePath: "backend/src/routes/appRoutes.js",
		Line:     1,
		EndLine:  2,
		Code:     "router.get('/invoice/summary', summary);\nmodule.exports = router;",
	}
	freshSiblingRef := RepositorySourceReference{
		FilePath: "backend/src/controllers/invoiceController/create.js",
		Line:     1,
		EndLine:  2,
		Code:     "const create = async (req, res) => res.json({});\nmodule.exports = create;",
	}
	allSupplied := []RepositorySourceReference{evictedEarlierRef, currentRef}

	// Model issued a symbol-only callers query (FilePath == "") PLUS a directory search_files query.
	explicitReqs := []EvidenceRequest{
		{Kind: "callers", Symbol: "summary", FilePath: ""},
		{Kind: "search_files", Symbol: "invoiceController", FilePath: "backend/src/controllers"},
	}
	discoveredReturned := []RepositorySourceReference{evictedEarlierRef, currentRef, freshSiblingRef}

	filtered := filterDiscoverySuppliedRequestedReferences(discoveredReturned, nil, explicitReqs, allSupplied)
	if len(filtered) != 1 || filtered[0].FilePath != freshSiblingRef.FilePath {
		t.Fatalf("expected qPath==\"\" and allSuppliedRefs to drop evicted+current refs, got %+v", filtered)
	}

	repeatedAgain := explicitlyRepeatedSourceRefs(discoveredReturned, explicitReqs, allSupplied)
	if len(repeatedAgain) != 0 {
		t.Fatalf("expected 0 RequestedAgain for non-source discovery/callers requests, got %+v", repeatedAgain)
	}

	// Conversely, an explicit kind=="source" request for an already-supplied file IS recorded in RequestedAgain.
	sourceReqs := []EvidenceRequest{{Kind: "source", FilePath: evictedEarlierRef.FilePath, Line: 1, EndLine: 4}}
	explicitSourceRepeated := explicitlyRepeatedSourceRefs([]RepositorySourceReference{evictedEarlierRef}, sourceReqs, allSupplied)
	if len(explicitSourceRepeated) != 1 || explicitSourceRepeated[0].FilePath != evictedEarlierRef.FilePath {
		t.Fatalf("expected explicit kind==source re-request to be recorded in RequestedAgain, got %+v", explicitSourceRepeated)
	}
}

func TestConvergence1207CrossStreamEnqueueDedupAndStreamingPreConfirmAndArbitration(t *testing.T) {
	t.Run("cross-stream enqueue merges summary.js:11 (rule:NoSQL query injection) and summary.js:10 (ai_llm) into 1 Analyzer call", func(t *testing.T) {
		var analyzerCalls atomic.Int32
		var confirmerLLMCalls atomic.Int32
		var savedVerdicts atomic.Int32

		summaryRef := RepositorySourceReference{
			FilePath: "backend/src/controllers/appControllers/invoiceController/summary.js",
			Line:     8,
			EndLine:  14,
			Code: strings.Join([]string{
				"const summary = async (Model, req, res) => {",
				"  const { type } = req.query;",
				"  let defaultType = type;",
				"  const result = await Model.aggregate([{ $match: { status: defaultType } }]);",
				"  return res.status(200).json({ result });",
				"};",
				"module.exports = summary;",
			}, "\n"),
		}

		seedRuleFinding := FindingInput{
			FilePath:           summaryRef.FilePath,
			LineNumber:         11,
			EndLine:            11,
			FunctionName:       "summary",
			Severity:           "high",
			Category:           "NoSQL query injection",
			Title:              "NoSQL query injection",
			Description:        "req.query flows into aggregate match",
			CWE:                "CWE-943",
			Scanner:            "rule",
			RepositoryEvidence: &RepositoryEvidence{Complete: true, References: []RepositorySourceReference{summaryRef}},
		}
		streamedAIFinding := FindingInput{
			FilePath:           summaryRef.FilePath,
			LineNumber:         10,
			EndLine:            11,
			FunctionName:       "summary",
			Severity:           "high",
			Category:           "NoSQL 注入",
			Title:              "NoSQL 注入",
			Description:        "用户输入进入聚合查询条件",
			CWE:                "CWE-943",
			Scanner:            "ai_llm",
			RepositoryEvidence: &RepositoryEvidence{Complete: true, References: []RepositorySourceReference{summaryRef}},
		}

		confirmerMock := &prefixMetadataCaptureAdapter{
			replyFn: func(_ context.Context, _ []Message, _ int) (string, error) {
				confirmerLLMCalls.Add(1)
				raw, _ := json.Marshal(findingVerificationDecision{
					VerificationStatus:      "confirmed",
					VerificationReason:      "req.query.type 未经类型转换直接进入 aggregate $match 查询对象，可注入运算符对象",
					ExternalControllability: "proven",
					VariableConnectivity:    "proven",
					DangerousCall:           "proven",
					DefenseEffectiveness:    "absent",
					ChainNodes: []FindingChainNode{
						{Role: "source", Name: "req.query", FilePath: summaryRef.FilePath, Line: 9, Evidence: "const { type } = req.query;"},
						{Role: "sink", Name: "Model.aggregate", FilePath: summaryRef.FilePath, Line: 11, Evidence: "const result = await Model.aggregate([{ $match: { status: defaultType } }]);"},
					},
				})
				return string(raw), nil
			},
		}

		orch := &Orchestrator{agents: make(map[AgentType]Agent), maxIter: 8}
		orch.agents[AgentRecon] = pipelineTestAgent{typeValue: AgentRecon, execute: func(context.Context, AgentInput) (*AgentOutput, error) {
			return &AgentOutput{NextAgent: AgentScanner, Summary: "recon"}, nil
		}}
		orch.agents[AgentScanner] = pipelineTestAgent{typeValue: AgentScanner, execute: func(_ context.Context, in AgentInput) (*AgentOutput, error) {
			if in.Progress != nil {
				in.Progress(AgentProgress{
					Agent:           AgentScanner,
					Status:          "completed",
					PlannedInputs:   1,
					CompletedInputs: 1,
					Findings:        []FindingInput{streamedAIFinding},
				})
			}
			// Give Analyzer + background pre-Confirmer 30ms while Scanner/BusinessChain tail is "running"
			time.Sleep(40 * time.Millisecond)
			return &AgentOutput{
				Findings:  []FindingInput{streamedAIFinding},
				NextAgent: AgentAnalyzer,
				Summary:   "scanner",
				Metadata:  map[string]interface{}{"coverage_complete": true, "source_scope_complete": true},
			}, nil
		}}
		orch.agents[AgentAnalyzer] = pipelineTestAgent{typeValue: AgentAnalyzer, execute: func(_ context.Context, in AgentInput) (*AgentOutput, error) {
			analyzerCalls.Add(1)
			out := append([]FindingInput(nil), in.Findings...)
			for i := range out {
				out[i].VerificationStatus = "confirmed"
				out[i].Status = "confirmed"
				out[i].ExternalControllability = "proven"
				out[i].VariableConnectivity = "proven"
				out[i].DangerousCall = "proven"
				out[i].DefenseEffectiveness = "absent"
			}
			return &AgentOutput{Findings: out, NextAgent: AgentConfirmer, Summary: "analyzer"}, nil
		}}
		orch.agents[AgentConfirmer] = &ConfirmerAgent{llm: confirmerMock}
		orch.agents[AgentReporter] = pipelineTestAgent{typeValue: AgentReporter, execute: func(_ context.Context, in AgentInput) (*AgentOutput, error) {
			return &AgentOutput{Findings: in.Findings, NextAgent: "done", Summary: "reporter"}, nil
		}}

		preCompleted := map[string]FindingInput{}
		findings, err := orch.Run(context.Background(), AgentInput{
			WorkerLimit:                  4,
			Findings:                     []FindingInput{seedRuleFinding},
			Files:                        []string{"File: " + summaryRef.FilePath + "\nLine 9 | const { type } = req.query;\nLine 11 | const result = await Model.aggregate([{ $match: { status: defaultType } }]);"},
			Context:                      map[string]string{"agent_source_scope_complete": "true"},
			ConfirmerCompletedCandidates: preCompleted,
			SaveConfirmerVerdict: func(f FindingInput) {
				if agentVerdictIsDecisive(f.VerificationStatus) {
					savedVerdicts.Add(1)
				}
			},
		}, nil)
		if err != nil {
			t.Fatalf("Orchestrator.Run failed: %v", err)
		}
		if got := analyzerCalls.Load(); got != 1 {
			t.Fatalf("expected cross-stream dedup to run Analyzer exactly 1 time, got %d", got)
		}
		if len(findings) != 1 || findings[0].VerificationStatus != "confirmed" {
			t.Fatalf("expected 1 confirmed merged finding, got %+v", findings)
		}
		scanners := strings.Join(findings[0].EvidenceScanners, ",")
		if !strings.Contains(scanners, "rule") || !strings.Contains(scanners, "ai_llm") {
			t.Fatalf("expected merged EvidenceScanners to retain both rule and ai_llm, got %v", findings[0].EvidenceScanners)
		}
		if got := confirmerLLMCalls.Load(); got != 1 {
			t.Fatalf("expected streaming pre-confirmation to run 1 Confirmer LLM call and skip duplicate stage call, got %d", got)
		}
		if savedVerdicts.Load() < 1 || len(preCompleted) != 1 {
			t.Fatalf("expected streaming pre-confirmation to populate ConfirmerCompletedCandidates and call SaveConfirmerVerdict, got map=%d saved=%d", len(preCompleted), savedVerdicts.Load())
		}
	})

	t.Run("ConfirmerAgent.ArbitrateConflict returns single-round decisive verdict", func(t *testing.T) {
		ref := RepositorySourceReference{
			FilePath: "backend/controllers/invoice/remove.js",
			Line:     1,
			EndLine:  4,
			Code:     "const remove = async (Model, req, res) => {\n  const updates = { removed: true };\n  const result = await Model.findOneAndUpdate({ _id: req.params.id }, { $set: updates }).exec();\n  return res.json(result);\n};",
		}
		cand := FindingInput{
			CandidateID:        "aicr-conflict1234567890",
			FilePath:           ref.FilePath,
			LineNumber:         3,
			Severity:           "high",
			Category:           "批量赋值",
			Title:              "批量赋值",
			CWE:                "CWE-915",
			MissingEvidence:    []string{"conflict_arbitration_required"},
			RepositoryEvidence: &RepositoryEvidence{Complete: true, References: []RepositorySourceReference{ref}},
		}
		llm := &prefixMetadataCaptureAdapter{
			replyFn: func(_ context.Context, _ []Message, _ int) (string, error) {
				raw, _ := json.Marshal(findingVerificationDecision{
					VerificationStatus:      "rejected",
					VerificationReason:      "源码第 2-3 行仅写入固定常量 { removed: true }，未使用 req.body，不存在批量赋值",
					ExternalControllability: "disproven",
					VariableConnectivity:    "disproven",
					DangerousCall:           "disproven",
					DefenseEffectiveness:    "effective",
					ChainNodes:              []FindingChainNode{{Role: "defense", Name: "updates", FilePath: ref.FilePath, Line: 2, Evidence: "const updates = { removed: true };"}},
				})
				return string(raw), nil
			},
		}
		confirmer := &ConfirmerAgent{llm: llm}
		arbitrated, err := confirmer.ArbitrateConflict(
			context.Background(),
			AgentInput{},
			cand,
			"传入参数更新模型字段存在批量赋值风险",
			"updates 固定为 { removed: true } 软删除常量，完全未读取 req.body",
		)
		if err != nil {
			t.Fatalf("ArbitrateConflict failed: %v", err)
		}
		if arbitrated.VerificationStatus != "rejected" || arbitrated.Status != "false_positive" {
			t.Fatalf("expected decisive rejected/false_positive verdict, got status=%q vstatus=%q", arbitrated.Status, arbitrated.VerificationStatus)
		}
		if containsChainString(arbitrated.MissingEvidence, "conflict_arbitration_required") {
			t.Fatalf("expected conflict_arbitration_required cleared, got %v", arbitrated.MissingEvidence)
		}
		if llm.calls != 1 {
			t.Fatalf("expected single-round arbitration (1 LLM call), got %d", llm.calls)
		}
	})

	// Silence unused errors import guard if needed
	_ = errors.New
}
