package ai

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestScan1122FinalDrainTurnAndEarlyNoFreshStop(t *testing.T) {
	entryRef := RepositorySourceReference{FilePath: "entry.java", Line: 1, EndLine: 2, Code: "return service.read(key);\n}"}
	helperRef := RepositorySourceReference{FilePath: "Helper.java", Line: 10, EndLine: 11, Code: "return db.findByOwner(key, actor);\n}"}

	t.Run("round limit resumed with fresh source runs one drain turn and completes", func(t *testing.T) {
		job := BusinessChainJob{ID: "drain-round-chain", Entry: FunctionSecuritySummary{ID: "entry", FilePath: "entry.java", Line: 1}}
		limits := BusinessChainLimits{MaxRounds: 2, MaxCalls: 6, MaxProviderCalls: 12, MaxReservedTokens: 100000}
		input := AgentInput{
			WorkerLimit:         1,
			BusinessChainJobs:   []BusinessChainJob{job},
			BusinessChainLimits: limits,
			PrepareBusinessChain: func(context.Context, BusinessChainJob, int) BusinessChainPacket {
				return BusinessChainPacket{References: []RepositorySourceReference{entryRef}}
			},
			ResolveFindingEvidence: func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult {
				t.Fatal("drain turn must not launch a fresh evidence lookup")
				return EvidenceLookupResult{}
			},
			BusinessChainStates: map[string]BusinessChainState{
				job.ID: {
					Limits:        limits,
					Policy:        BusinessChainPolicy,
					Round:         2,
					DecisionReady: false,
					Packet:        BusinessChainPacket{References: []RepositorySourceReference{entryRef, helperRef}},
					Working:       businessChainDecision{JobID: job.ID},
					Result: BusinessChainResult{
						JobID:         job.ID,
						Status:        "incomplete",
						Calls:         2,
						Gaps:          []string{"stage_interrupted"},
						Failure:       &AuditFailure{Kind: "interrupted", Retryable: true},
						RecoverySteps: []EvidenceRecoveryStep{{Round: 2, AddedReferences: 1}},
					},
				},
			},
		}
		adapter := &chainProgressFixture{}
		adapter.respond = func(id string, _ BusinessChainPacket) string {
			var checks []BusinessChainCheck
			helperID := sourceEvidenceID(helperRef)
			for i, dim := range businessChainDimensions {
				node := FindingChainNode{EvidenceID: helperID, EvidenceLine: 10}
				status := "not_applicable"
				if i == 0 {
					status = "no_issue_observed"
				}
				checks = append(checks, BusinessChainCheck{Dimension: dim, Status: status, Reason: "已结合新召回源码完成收敛判定", Evidence: []FindingChainNode{node}})
			}
			raw, _ := json.Marshal(map[string]interface{}{"job_id": id, "checks": checks, "findings": []FindingInput{}})
			return string(raw)
		}
		res := RunBusinessChainAudits(context.Background(), adapter, input)[0]
		if res.Status != "completed" || adapter.calls != 1 || res.Calls != 3 {
			t.Fatalf("expected round-limit drain turn to complete cleanly, got status=%q calls=%d adapterCalls=%d gaps=%v", res.Status, res.Calls, adapter.calls, res.Gaps)
		}
		if len(adapter.messages) != 1 || !strings.Contains(adapter.messages[0][0].Content, "FINAL AUDIT ROUND") {
			t.Fatalf("expected FINAL AUDIT ROUND prompt on drain turn: %+v", adapter.messages)
		}
	})

	t.Run("call budget resumed with restored source converges candidate_verification_deferred", func(t *testing.T) {
		job := BusinessChainJob{ID: "drain-budget-chain", Entry: FunctionSecuritySummary{ID: "entry", FilePath: "entry.java", Line: 1}}
		limits := BusinessChainLimits{MaxRounds: 4, MaxCalls: 2, MaxProviderCalls: 12, MaxReservedTokens: 100000}
		input := AgentInput{
			WorkerLimit:         1,
			BusinessChainJobs:   []BusinessChainJob{job},
			BusinessChainLimits: limits,
			PrepareBusinessChain: func(context.Context, BusinessChainJob, int) BusinessChainPacket {
				return BusinessChainPacket{References: []RepositorySourceReference{entryRef}}
			},
			ResolveFindingEvidence: func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult {
				t.Fatal("drain turn must not launch a fresh evidence lookup")
				return EvidenceLookupResult{}
			},
			BusinessChainStates: map[string]BusinessChainState{
				job.ID: {
					Limits:        limits,
					Policy:        BusinessChainPolicy,
					Round:         1,
					DecisionReady: false,
					Packet:        BusinessChainPacket{References: []RepositorySourceReference{entryRef, helperRef}},
					Working:       businessChainDecision{JobID: job.ID},
					Result: BusinessChainResult{
						JobID:         job.ID,
						Status:        "incomplete",
						Calls:         2,
						Gaps:          []string{"stage_interrupted"},
						Failure:       &AuditFailure{Kind: "interrupted", Retryable: true},
						RecoverySteps: []EvidenceRecoveryStep{{Round: 1, RestoredReferences: 1}},
					},
				},
			},
		}
		adapter := &chainAuditFixture{respond: func(id string, _ BusinessChainPacket) string {
			var checks []BusinessChainCheck
			helperID := sourceEvidenceID(helperRef)
			for i, dim := range businessChainDimensions {
				status := "not_applicable"
				if i == 0 {
					status = "candidate"
				}
				checks = append(checks, BusinessChainCheck{Dimension: dim, Status: status, Reason: "已确认候选入口风险", Evidence: []FindingChainNode{{EvidenceID: helperID, EvidenceLine: 10}}})
			}
			raw, _ := json.Marshal(map[string]interface{}{
				"job_id":            id,
				"checks":            checks,
				"findings":          []FindingInput{{Title: "对象越权读取", Description: "缺少归属隔离", FilePath: "Helper.java", LineNumber: 10, CodeSnippet: "return db.findByOwner(key, actor);", CWE: "CWE-639"}},
				"evidence_requests": []EvidenceRequest{{Kind: "source", FilePath: "Next.java", Line: 1}},
			})
			return string(raw)
		}}
		res := RunBusinessChainAudits(context.Background(), adapter, input)[0]
		if res.Status != "completed" || res.CompletionBasis != "candidate_verification_deferred" || adapter.calls != 1 {
			t.Fatalf("expected call-budget drain turn candidate deferral, got %+v calls=%d", res, adapter.calls)
		}
	})

	t.Run("unclosed drain turn finishes with budget gap without extra lookup", func(t *testing.T) {
		job := BusinessChainJob{ID: "drain-stop-chain", Entry: FunctionSecuritySummary{ID: "entry", FilePath: "entry.java", Line: 1}}
		limits := BusinessChainLimits{MaxRounds: 4, MaxCalls: 2, MaxProviderCalls: 12, MaxReservedTokens: 100000}
		input := AgentInput{
			WorkerLimit:         1,
			BusinessChainJobs:   []BusinessChainJob{job},
			BusinessChainLimits: limits,
			PrepareBusinessChain: func(context.Context, BusinessChainJob, int) BusinessChainPacket {
				return BusinessChainPacket{References: []RepositorySourceReference{entryRef}}
			},
			ResolveFindingEvidence: func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult {
				t.Fatal("drain turn must not launch a fresh evidence lookup")
				return EvidenceLookupResult{}
			},
			BusinessChainStates: map[string]BusinessChainState{
				job.ID: {
					Limits:        limits,
					Policy:        BusinessChainPolicy,
					Round:         1,
					DecisionReady: false,
					Packet:        BusinessChainPacket{References: []RepositorySourceReference{entryRef, helperRef}},
					Working:       businessChainDecision{JobID: job.ID},
					Result: BusinessChainResult{
						JobID:         job.ID,
						Status:        "incomplete",
						Calls:         2,
						Gaps:          []string{"stage_interrupted"},
						Failure:       &AuditFailure{Kind: "interrupted", Retryable: true},
						RecoverySteps: []EvidenceRecoveryStep{{Round: 1, AddedReferences: 1}},
					},
				},
			},
		}
		adapter := &chainAuditFixture{respond: func(id string, _ BusinessChainPacket) string {
			return chainProgressReply(id, "unknown", EvidenceRequest{Kind: "source", FilePath: "Next.java", Line: 1})
		}}
		res := RunBusinessChainAudits(context.Background(), adapter, input)[0]
		if res.Status == "completed" || adapter.calls != 1 || !containsChainString(res.Gaps, "chain_request_budget") {
			t.Fatalf("expected unclosed drain turn to stop with chain_request_budget, got %+v calls=%d", res, adapter.calls)
		}
	})

	t.Run("two consecutive no-fresh lookups stop early despite varying feedback", func(t *testing.T) {
		input := chainFixtureInput()
		input.BusinessChainLimits = BusinessChainLimits{MaxRounds: 6, MaxCalls: 12, MaxProviderCalls: 24, MaxReservedTokens: 100000}
		lookups := 0
		input.ResolveFindingEvidence = func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult {
			lookups++
			return EvidenceLookupResult{
				Complete: false,
				Missing:  []string{fmt.Sprintf("inventory_not_found:guess%d.java", lookups)},
				Feedback: []string{fmt.Sprintf("distinct_feedback_round_%d", lookups)},
			}
		}
		adapter := &chainAuditFixture{respond: func(id string, _ BusinessChainPacket) string {
			return chainProgressReply(id, "unknown", EvidenceRequest{Kind: "source", FilePath: fmt.Sprintf("guess%d.java", adapter.calls), Line: 1})
		}}
		res := RunBusinessChainAudits(context.Background(), adapter, input)[0]
		if res.Status == "completed" || adapter.calls != 2 || lookups != 2 || !containsChainString(res.Gaps, "no_new_chain_source") {
			t.Fatalf("expected early stop on 2nd consecutive no-fresh lookup, got calls=%d lookups=%d res=%+v", adapter.calls, lookups, res)
		}
	})
}

func TestScan1122SingleJobIDMismatchSourceBoundRecovery(t *testing.T) {
	entryRef := RepositorySourceReference{FilePath: "entry.java", Line: 1, EndLine: 2, Code: "return service.read(key);\n}"}
	entryID := sourceEvidenceID(entryRef)

	buildReply := func(jobID string, dims []string, evidenceID, filePath string) string {
		checks := make([]BusinessChainCheck, 0, len(dims))
		for i, dim := range dims {
			status := "not_applicable"
			if i == 0 {
				status = "no_issue_observed"
			}
			node := FindingChainNode{EvidenceID: evidenceID, FilePath: filePath, EvidenceLine: 1}
			if filePath != "" && evidenceID == "" {
				node = FindingChainNode{FilePath: filePath, Line: 1, Evidence: "return service.read(key);"}
			}
			checks = append(checks, BusinessChainCheck{
				Dimension: dim,
				Status:    status,
				Reason:    "基于当前切片完成核查",
				Evidence:  []FindingChainNode{node},
			})
		}
		raw, _ := json.Marshal(map[string]interface{}{"job_id": jobID, "checks": checks, "findings": []FindingInput{}})
		return string(raw)
	}

	t.Run("strict decoder continues returning job_id_mismatch", func(t *testing.T) {
		raw := buildReply("wrong-hash-999", businessChainDimensions, entryID, "")
		_, ok, reason := decodeBusinessChainDecisionWithReason(raw, "target-chain")
		if ok || reason != "job_id_mismatch" {
			t.Fatalf("expected strict job_id_mismatch, got ok=%v reason=%q", ok, reason)
		}
	})

	t.Run("source-bound single job rebinds to target job ID in RunBusinessChainAudits", func(t *testing.T) {
		raw := buildReply("wrong-hash-999", businessChainDimensions, entryID, "")
		rebound, ok := rebindSingleJobDecisionIfSourceBound(raw, "target-chain", []RepositorySourceReference{entryRef})
		if !ok || rebound.JobID != "target-chain" {
			t.Fatalf("expected source-bound rebind, got ok=%v jobID=%q", ok, rebound.JobID)
		}

		input := chainFixtureInput()
		input.BusinessChainJobs[0].ID = "target-chain"
		adapter := &chainAuditFixture{respond: func(_ string, _ BusinessChainPacket) string {
			return raw
		}}
		res := RunBusinessChainAudits(context.Background(), adapter, input)[0]
		if res.Status != "completed" || res.JobID != "target-chain" || res.Calls != 1 {
			t.Fatalf("expected rebind completion in 1 call, got %+v", res)
		}
		if res.CompletionBasis != "rebound_single_job_id_mismatch" || !containsChainString(res.ValidationErrors, "rebound_single_job_id_mismatch") {
			t.Fatalf("expected rebound audit markers, got basis=%q validationErrors=%v", res.CompletionBasis, res.ValidationErrors)
		}
	})

	t.Run("rejects file_path-only, fabricated ID, incomplete checks, and competing roots", func(t *testing.T) {
		refs := []RepositorySourceReference{entryRef}
		if _, ok := rebindSingleJobDecisionIfSourceBound(buildReply("other-chain", businessChainDimensions, "", "entry.java"), "target-chain", refs); ok {
			t.Fatal("rebind accepted file_path-only response without valid src evidence_id")
		}
		if _, ok := rebindSingleJobDecisionIfSourceBound(buildReply("wrong-hash", businessChainDimensions, "src_deadbeef", ""), "target-chain", refs); ok {
			t.Fatal("rebind accepted fabricated evidence_id")
		}
		if _, ok := rebindSingleJobDecisionIfSourceBound(buildReply("wrong-hash", businessChainDimensions[:5], entryID, ""), "target-chain", refs); ok {
			t.Fatal("rebind accepted incomplete checks")
		}
		multi := buildReply("wrong-1", businessChainDimensions, entryID, "") + "\n" + buildReply("wrong-2", businessChainDimensions, entryID, "")
		if _, ok := rebindSingleJobDecisionIfSourceBound(multi, "target-chain", refs); ok {
			t.Fatal("rebind accepted competing multiple JSON roots")
		}
	})
}

func TestScan1122ResolveEvidenceNodeRebuildsUnmatchedID(t *testing.T) {
	ref1 := RepositorySourceReference{
		FilePath: "app/Http/Controllers/OrderController.php",
		Line:     20,
		EndLine:  23,
		Code:     "public function update(Request $req) {\n    $order = Order::findOrFail($req->id);\n    $order->total = $req->total;\n    $order->save();",
	}
	ref2 := RepositorySourceReference{
		FilePath: "app/Services/OrderService.php",
		Line:     21,
		EndLine:  23,
		Code:     "public function syncOrder($order) {\n    $order->touched = true;\n    $order->save();",
	}
	refs := []RepositorySourceReference{ref1, ref2}

	t.Run("rebuilds unmatched ID from file_path suffix and evidence_line", func(t *testing.T) {
		node := FindingChainNode{
			EvidenceID:   "src_stale_wrong_id",
			FilePath:     "Controllers/OrderController.php",
			EvidenceLine: 22,
			Evidence:     "$order->total = $req->total;",
		}
		if !resolveEvidenceNode(&node, refs) {
			t.Fatalf("expected deterministic rebuild, got false: %+v", node)
		}
		if node.EvidenceID != sourceEvidenceID(ref1) || node.FilePath != ref1.FilePath || node.Line != 22 || node.EvidenceOffset != 2 {
			t.Fatalf("rebuilt node fields incorrect: %+v", node)
		}
	})

	t.Run("rebuilds unmatched ID from file_path and Line with empty Evidence", func(t *testing.T) {
		node := FindingChainNode{
			EvidenceID: "src_stale_wrong_id",
			FilePath:   ref1.FilePath,
			Line:       21,
		}
		if !resolveEvidenceNode(&node, refs) {
			t.Fatalf("expected rebuild with omitted Evidence, got false")
		}
		if node.EvidenceID != sourceEvidenceID(ref1) || node.Line != 21 || node.EvidenceOffset != 1 || strings.TrimSpace(node.Evidence) != "$order = Order::findOrFail($req->id);" {
			t.Fatalf("unexpected rebuilt fields: %+v", node)
		}
	})

	t.Run("rebuilds without file_path when unique snippet len >= 12 matches target line", func(t *testing.T) {
		node := FindingChainNode{
			EvidenceID:   "src_stale_wrong_id",
			EvidenceLine: 21,
			Evidence:     "$order = Order::findOrFail($req->id);",
		}
		if !resolveEvidenceNode(&node, refs) {
			t.Fatalf("expected unique >=12-char snippet rebuild, got false")
		}
		if node.EvidenceID != sourceEvidenceID(ref1) || node.FilePath != ref1.FilePath || node.Line != 21 || node.EvidenceOffset != 1 {
			t.Fatalf("unexpected snippet-rebuilt node: %+v", node)
		}
	})

	t.Run("rejects ambiguous, short, conflicting, and truncated rebuild attempts", func(t *testing.T) {
		ambig := FindingChainNode{EvidenceID: "src_wrong", EvidenceLine: 23, Evidence: "$order->save();"}
		if resolveEvidenceNode(&ambig, refs) {
			t.Fatal("rebuilt ambiguous snippet present across two files on line 23")
		}

		shortRef := RepositorySourceReference{FilePath: "short.go", Line: 1, EndLine: 1, Code: "$x = 1;"}
		shortNode := FindingChainNode{EvidenceID: "src_wrong", Line: 1, Evidence: "$x = 1;"}
		if resolveEvidenceNode(&shortNode, []RepositorySourceReference{shortRef}) {
			t.Fatal("rebuilt <12-char snippet without file_path")
		}

		conflictLine := FindingChainNode{EvidenceID: "src_wrong", FilePath: ref1.FilePath, EvidenceLine: 21, Line: 22}
		if resolveEvidenceNode(&conflictLine, refs) {
			t.Fatal("rebuilt node with conflicting EvidenceLine and Line")
		}

		conflictQuote := FindingChainNode{EvidenceID: "src_wrong", FilePath: ref1.FilePath, Line: 21, Evidence: "otherStatement();"}
		if resolveEvidenceNode(&conflictQuote, refs) {
			t.Fatal("rebuilt node with conflicting source snippet")
		}

		trunc := ref1
		trunc.Truncated = true
		truncNode := FindingChainNode{EvidenceID: "src_wrong", FilePath: ref1.FilePath, Line: 21}
		if resolveEvidenceNode(&truncNode, []RepositorySourceReference{trunc}) {
			t.Fatal("rebuilt node from truncated reference")
		}
	})
}

func TestScan1122EvidenceRecoveryNonBlockingArchival(t *testing.T) {
	controllerRef := RepositorySourceReference{
		FilePath: "Controller.java",
		Line:     1,
		EndLine:  5,
		Code:     "class Controller {\n  String helper;\n  String run(String name) { return service.search(name); }\n  void end() {}\n}",
	}
	workflowRef := RepositorySourceReference{
		FilePath: "update.js",
		Line:     68,
		EndLine:  72,
		Code:     "const update = async (Model, req, res) => {\n  const body = req.body;\n  const result = await Model.findOneAndUpdate({ _id: req.params.id }, body, { new: true });\n  return result;\n};",
	}

	t.Run("unmounted_dead_code archives non-blocking on declared_no_bound_callers with full own file", func(t *testing.T) {
		f := recoveryCandidate()
		f.RepositoryEvidence = &RepositoryEvidence{References: []RepositorySourceReference{controllerRef}}
		d := findingVerificationDecision{
			VerificationStatus: "needs_review",
			VerificationReason: "需检查是否存在入口调用",
			EvidenceRequests:   []EvidenceRequest{{Kind: "callers", Symbol: "Controller#run", FilePath: "Controller.java", Line: 3}},
		}
		llm := &recoveryLLM{replies: []string{
			`{"verification_status":"needs_review","verification_reason":"仍需确认调用方","missing_evidence":["callers_missing"],"evidence_requests":[{"kind":"callers","symbol":"Controller#run","file_path":"Controller.java","line":3}]}`,
		}}
		input := AgentInput{ResolveFindingEvidence: func(_ context.Context, _ FindingInput, reqs []EvidenceRequest) EvidenceLookupResult {
			return EvidenceLookupResult{
				RequestStatuses: []EvidenceRequestStatus{{
					Request:        reqs[0],
					Status:         "not_found",
					DiagnosticCode: "declared_no_bound_callers",
					Missing:        []string{"reference_not_found:Controller#run"},
				}},
				Missing: []string{"reference_not_found:Controller#run"},
			}
		}}
		gotF, gotD, _, err := recoverVerificationEvidence(context.Background(), recoveryAdapter(llm), input, f, d, AgentAnalyzer, f)
		if err != nil || gotF.EvidenceRecovery == nil {
			t.Fatalf("unexpected recovery error: err=%v trace=%+v", err, gotF.EvidenceRecovery)
		}
		if gotF.EvidenceRecovery.Blocked || gotF.EvidenceRecovery.StopReason != "unmounted_dead_code" || gotD.VerificationStatus != "needs_review" {
			t.Fatalf("expected non-blocking unmounted_dead_code, got trace=%+v decision=%+v", gotF.EvidenceRecovery, gotD)
		}
		if !containsChainString(gotD.MissingEvidence, "runtime_configuration:unmounted_entrypoint") || !containsChainString(gotF.EvidenceRecovery.RemainingGaps, "runtime_configuration:unmounted_entrypoint") {
			t.Fatalf("missing normalized unmounted_entrypoint gap: decision=%v remaining=%v", gotD.MissingEvidence, gotF.EvidenceRecovery.RemainingGaps)
		}
		if containsChainString(gotD.MissingEvidence, "evidence_closure_incomplete:unmounted_dead_code") {
			t.Fatalf("non-blocking archival must not emit blocked incomplete marker: %v", gotD.MissingEvidence)
		}
	})

	t.Run("declaration_not_located_or_unindexed or truncated own file stays blocked", func(t *testing.T) {
		for _, tc := range []struct {
			name      string
			code      string
			truncated bool
		}{
			{name: "unindexed_declaration", code: "declaration_not_located_or_unindexed", truncated: false},
			{name: "truncated_own_file", code: "declared_no_bound_callers", truncated: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				f := recoveryCandidate()
				ref := controllerRef
				ref.Truncated = tc.truncated
				f.RepositoryEvidence = &RepositoryEvidence{References: []RepositorySourceReference{ref}}
				d := findingVerificationDecision{
					VerificationStatus: "needs_review",
					VerificationReason: "需检查调用方",
					EvidenceRequests:   []EvidenceRequest{{Kind: "callers", Symbol: "Controller#run", FilePath: "Controller.java", Line: 3}},
				}
				llm := &recoveryLLM{replies: []string{
					`{"verification_status":"needs_review","verification_reason":"仍需确认调用方","missing_evidence":["callers_missing"],"evidence_requests":[{"kind":"callers","symbol":"Controller#run","file_path":"Controller.java","line":3}]}`,
				}}
				input := AgentInput{ResolveFindingEvidence: func(_ context.Context, _ FindingInput, reqs []EvidenceRequest) EvidenceLookupResult {
					return EvidenceLookupResult{
						RequestStatuses: []EvidenceRequestStatus{{
							Request:        reqs[0],
							Status:         "not_found",
							DiagnosticCode: tc.code,
							Missing:        []string{"reference_not_found:Controller#run"},
						}},
						Missing: []string{"reference_not_found:Controller#run"},
					}
				}}
				gotF, _, _, err := recoverVerificationEvidence(context.Background(), recoveryAdapter(llm), input, f, d, AgentAnalyzer, f)
				if err != nil || gotF.EvidenceRecovery == nil || !gotF.EvidenceRecovery.Blocked || gotF.EvidenceRecovery.StopReason != "no_new_evidence" {
					t.Fatalf("%s should stay blocked no_new_evidence, got %+v err=%v", tc.name, gotF.EvidenceRecovery, err)
				}
			})
		}
	})

	t.Run("external_or_business_rule_gap archives non-blocking without local retrieval miss", func(t *testing.T) {
		t.Run("logic finding with explicit business_rule gap", func(t *testing.T) {
			f := workflowCandidate()
			f.RepositoryEvidence = &RepositoryEvidence{References: []RepositorySourceReference{workflowRef}}
			d := findingVerificationDecision{
				VerificationStatus: "needs_review",
				VerificationReason: "需确认允许的发票状态迁移规则",
				MissingEvidence:    []string{"business_rule:paid_invoice_edit_allowed"},
				EvidenceRequests:   []EvidenceRequest{{Kind: "source", FilePath: "update.js", Line: 70}},
			}
			llm := &recoveryLLM{replies: []string{
				`{"verification_status":"needs_review","verification_reason":"需确认业务规则","missing_evidence":["business_rule:paid_invoice_edit_allowed"],"evidence_requests":[{"kind":"source","file_path":"update.js","line":70}]}`,
			}}
			input := AgentInput{ResolveFindingEvidence: func(_ context.Context, _ FindingInput, reqs []EvidenceRequest) EvidenceLookupResult {
				return EvidenceLookupResult{
					Complete:        true,
					References:      []RepositorySourceReference{workflowRef},
					RequestStatuses: []EvidenceRequestStatus{{Request: reqs[0], Status: "already_supplied"}},
				}
			}}
			gotF, gotD, _, err := recoverVerificationEvidence(context.Background(), recoveryAdapter(llm), input, f, d, AgentAnalyzer, f)
			if err != nil || gotF.EvidenceRecovery == nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if gotF.EvidenceRecovery.Blocked || gotF.EvidenceRecovery.StopReason != "external_or_business_rule_gap" || gotD.VerificationStatus != "needs_review" {
				t.Fatalf("expected non-blocking external_or_business_rule_gap, got trace=%+v decision=%+v", gotF.EvidenceRecovery, gotD)
			}
		})

		t.Run("runtime_configuration and cross_repository gaps archive cleanly", func(t *testing.T) {
			f := recoveryCandidate()
			f.RepositoryEvidence = &RepositoryEvidence{References: []RepositorySourceReference{controllerRef}}
			d := findingVerificationDecision{
				VerificationStatus: "needs_review",
				VerificationReason: "需确认外部网关与跨仓消毒实现",
				MissingEvidence:    []string{"runtime_configuration:waf_policy", "cross_repository:shared_sanitizer"},
				EvidenceRequests:   []EvidenceRequest{{Kind: "source", FilePath: "Controller.java", Line: 3}},
			}
			llm := &recoveryLLM{replies: []string{
				`{"verification_status":"needs_review","verification_reason":"需外部运行时和跨仓库实现","missing_evidence":["runtime_configuration:waf_policy","cross_repository:shared_sanitizer"],"evidence_requests":[{"kind":"source","file_path":"Controller.java","line":3}]}`,
			}}
			input := AgentInput{ResolveFindingEvidence: func(_ context.Context, _ FindingInput, reqs []EvidenceRequest) EvidenceLookupResult {
				return EvidenceLookupResult{
					Complete:        true,
					References:      []RepositorySourceReference{controllerRef},
					RequestStatuses: []EvidenceRequestStatus{{Request: reqs[0], Status: "supplied"}},
				}
			}}
			gotF, gotD, _, err := recoverVerificationEvidence(context.Background(), recoveryAdapter(llm), input, f, d, AgentAnalyzer, f)
			if err != nil || gotF.EvidenceRecovery == nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if gotF.EvidenceRecovery.Blocked || gotF.EvidenceRecovery.StopReason != "external_or_business_rule_gap" || gotD.VerificationStatus != "needs_review" {
				t.Fatalf("expected external_or_business_rule_gap, got trace=%+v decision=%+v", gotF.EvidenceRecovery, gotD)
			}
		})

		t.Run("taint business_rule or local miss or prose gap stays blocked", func(t *testing.T) {
			t.Run("taint with business_rule", func(t *testing.T) {
				f := recoveryCandidate()
				f.RepositoryEvidence = &RepositoryEvidence{References: []RepositorySourceReference{controllerRef}}
				d := findingVerificationDecision{
					VerificationStatus: "needs_review",
					VerificationReason: "需要业务规则",
					MissingEvidence:    []string{"business_rule:sql_rule"},
					EvidenceRequests:   []EvidenceRequest{{Kind: "source", FilePath: "Controller.java", Line: 3}},
				}
				llm := &recoveryLLM{replies: []string{
					`{"verification_status":"needs_review","verification_reason":"需要业务规则","missing_evidence":["business_rule:sql_rule"],"evidence_requests":[{"kind":"source","file_path":"Controller.java","line":3}]}`,
				}}
				input := AgentInput{ResolveFindingEvidence: func(_ context.Context, _ FindingInput, reqs []EvidenceRequest) EvidenceLookupResult {
					return EvidenceLookupResult{Complete: true, References: []RepositorySourceReference{controllerRef}, RequestStatuses: []EvidenceRequestStatus{{Request: reqs[0], Status: "already_supplied"}}}
				}}
				gotF, _, _, _ := recoverVerificationEvidence(context.Background(), recoveryAdapter(llm), input, f, d, AgentAnalyzer, f)
				if !gotF.EvidenceRecovery.Blocked || gotF.EvidenceRecovery.StopReason != "no_new_evidence" {
					t.Fatalf("taint candidate escaped via business_rule: %+v", gotF.EvidenceRecovery)
				}
			})

			t.Run("local retrieval miss prevents non-blocking archival", func(t *testing.T) {
				f := workflowCandidate()
				f.RepositoryEvidence = &RepositoryEvidence{References: []RepositorySourceReference{workflowRef}}
				d := findingVerificationDecision{
					VerificationStatus: "needs_review",
					VerificationReason: "需规则但本地文件亦未找到",
					MissingEvidence:    []string{"business_rule:paid_invoice_edit_allowed"},
					EvidenceRequests:   []EvidenceRequest{{Kind: "source", FilePath: "LocalGuard.js"}},
				}
				llm := &recoveryLLM{replies: []string{
					`{"verification_status":"needs_review","verification_reason":"需规则但本地文件亦未找到","missing_evidence":["business_rule:paid_invoice_edit_allowed"],"evidence_requests":[{"kind":"source","file_path":"LocalGuard.js"}]}`,
				}}
				input := AgentInput{ResolveFindingEvidence: func(_ context.Context, _ FindingInput, reqs []EvidenceRequest) EvidenceLookupResult {
					return EvidenceLookupResult{
						Missing:         []string{"outside_scan_selection:LocalGuard.js"},
						RequestStatuses: []EvidenceRequestStatus{{Request: reqs[0], Status: "not_found", Missing: []string{"outside_scan_selection:LocalGuard.js"}}},
					}
				}}
				gotF, _, _, _ := recoverVerificationEvidence(context.Background(), recoveryAdapter(llm), input, f, d, AgentAnalyzer, f)
				if !gotF.EvidenceRecovery.Blocked || gotF.EvidenceRecovery.StopReason != "no_new_evidence" {
					t.Fatalf("local miss was masked as external_or_business_rule_gap: %+v", gotF.EvidenceRecovery)
				}
			})

			t.Run("mixed business_rule and prose gap stays blocked", func(t *testing.T) {
				f := workflowCandidate()
				f.RepositoryEvidence = &RepositoryEvidence{References: []RepositorySourceReference{workflowRef}}
				d := findingVerificationDecision{
					VerificationStatus: "needs_review",
					VerificationReason: "混有本地说明缺失",
					MissingEvidence:    []string{"business_rule:paid_invoice_edit_allowed", "free_form_local_gap"},
					EvidenceRequests:   []EvidenceRequest{{Kind: "source", FilePath: "update.js", Line: 70}},
				}
				llm := &recoveryLLM{replies: []string{
					`{"verification_status":"needs_review","verification_reason":"混有本地说明缺失","missing_evidence":["business_rule:paid_invoice_edit_allowed","free_form_local_gap"],"evidence_requests":[{"kind":"source","file_path":"update.js","line":70}]}`,
				}}
				input := AgentInput{ResolveFindingEvidence: func(_ context.Context, _ FindingInput, reqs []EvidenceRequest) EvidenceLookupResult {
					return EvidenceLookupResult{Complete: true, References: []RepositorySourceReference{workflowRef}, RequestStatuses: []EvidenceRequestStatus{{Request: reqs[0], Status: "already_supplied"}}}
				}}
				gotF, _, _, _ := recoverVerificationEvidence(context.Background(), recoveryAdapter(llm), input, f, d, AgentAnalyzer, f)
				if !gotF.EvidenceRecovery.Blocked || gotF.EvidenceRecovery.StopReason != "no_new_evidence" {
					t.Fatalf("prose gap escaped as external_or_business_rule_gap: %+v", gotF.EvidenceRecovery)
				}
			})
		})
	})
}
