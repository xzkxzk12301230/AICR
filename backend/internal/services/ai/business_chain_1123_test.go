package ai

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestBusinessChainHistoricalNavigationMissesDoNotMaskExternalOnlyIncomplete(t *testing.T) {
	input := chainFixtureInput()
	lookups := 0
	input.ResolveFindingEvidence = func(_ context.Context, _ FindingInput, requests []EvidenceRequest) EvidenceLookupResult {
		lookups++
		return EvidenceLookupResult{
			Complete: false,
			Missing:  []string{"reference_not_found:entry:entry.java", "inventory_not_found:OrgaUserRelController.java"},
			Feedback: []string{"未找到 OrgaUserRelController.java，请勿猜测不存在的路径"},
			RequestStatuses: []EvidenceRequestStatus{
				{
					Request: requests[0],
					Status:  "not_found",
					Missing: []string{"reference_not_found:entry:entry.java", "inventory_not_found:OrgaUserRelController.java"},
				},
			},
		}
	}
	adapter := &chainAuditFixture{}
	adapter.respond = func(id string, _ BusinessChainPacket) string {
		if adapter.calls == 1 {
			return chainProgressReply(id, "unknown", EvidenceRequest{Kind: "source", FilePath: "OrgaUserRelController.java"})
		}
		return chainExternalDatabaseConstraintReply(id, "runtime_configuration:production_gateway_auth_policy")
	}

	out, err := (&ScannerAgent{llm: adapter}).Execute(context.Background(), input)
	if err != nil || out == nil {
		t.Fatalf("Execute failed: %v", err)
	}
	if lookups != 1 || adapter.calls != 2 {
		t.Fatalf("expected 1 lookup and 2 LLM calls, got lookups=%d calls=%d", lookups, adapter.calls)
	}
	audit := out.Metadata["business_chain_audit"].(map[string]interface{})
	if audit["external_only_incomplete"] != 1 || audit["local_incomplete"] != 0 {
		t.Fatalf("historical navigation misses masked external_only_incomplete: %+v", audit)
	}
	if partial, _ := agentOutputPartial(out); partial {
		t.Fatalf("external-only chain with historical misses should not set partial=true: %+v", out.Metadata)
	}

	// Direct check on audit result & classifyAuditFailure.
	adapter2 := &chainAuditFixture{}
	adapter2.respond = func(id string, _ BusinessChainPacket) string {
		if adapter2.calls == 1 {
			return chainProgressReply(id, "unknown", EvidenceRequest{Kind: "source", FilePath: "OrgaUserRelController.java"})
		}
		return chainExternalDatabaseConstraintReply(id, "runtime_configuration:production_gateway_auth_policy")
	}
	res := RunBusinessChainAudits(context.Background(), adapter2, input)[0]
	if res.NextAction != "supply_external_evidence" || businessChainPrimaryReason(res) != "external_evidence" {
		t.Fatalf("expected external_evidence primary reason, got next=%q reason=%q gaps=%v", res.NextAction, businessChainPrimaryReason(res), res.Gaps)
	}
	for _, gap := range res.Gaps {
		if strings.HasPrefix(gap, "reference_not_found") || strings.HasPrefix(gap, "inventory_not_found") {
			t.Fatalf("historical navigation miss leaked into terminal result.Gaps: %v", res.Gaps)
		}
	}
	if res.Failure == nil || res.Failure.Kind != "external_evidence" {
		t.Fatalf("unexpected failure classification: %+v", res.Failure)
	}

	// classifyAuditFailure edge cases.
	if f := classifyAuditFailure([]string{"reference_not_found:Svc#run", "inventory_not_found:Missing.java", "external_evidence_required:database_constraint:orders"}); f == nil || f.Kind != "external_evidence" {
		t.Fatalf("historical misses alongside external fact should classify as external_evidence: %+v", f)
	}
	if f := classifyAuditFailure([]string{"reference_not_found:Svc#run"}); f == nil || f.Kind != "source_gap" {
		t.Fatalf("pure reference_not_found without external fact must remain source_gap: %+v", f)
	}
	if f := classifyAuditFailure([]string{"outside_scan_selection:app/Local.java", "runtime_configuration:gateway_policy"}); f == nil || f.Kind != "source_gap" {
		t.Fatalf("local outside_scan_selection must block external_evidence: %+v", f)
	}
	if f := classifyAuditFailure([]string{"outside_scan_selection:monica/vendor/laravel/foo.php", "source_not_in_scan:monica/vendor/laravel/foo.php"}); f == nil || f.Kind != "external_evidence" {
		t.Fatalf("vendor source_not_in_scan should route to external_evidence: %+v", f)
	}
	if f := classifyAuditFailure([]string{"source_not_in_scan:app/node_modules/pkg/index.js"}); f == nil || f.Kind != "external_evidence" {
		t.Fatalf("node_modules source_not_in_scan should route to external_evidence: %+v", f)
	}
	if f := classifyAuditFailure([]string{"source_not_in_scan:vendor/../app/Service.php"}); f == nil || f.Kind != "source_gap" {
		t.Fatalf("path traversal out of vendor must not be classified as external_evidence: %+v", f)
	}
}

func TestBusinessChainZeroCallerNonHTTPServiceConvergence(t *testing.T) {
	t.Run("injects structured host fact and converges via runtime_configuration:unmounted_entrypoint", func(t *testing.T) {
		input := chainFixtureInput()
		input.BusinessChainJobs[0].Entry = FunctionSecuritySummary{
			ID:        "DepotItemService.java:1:insertDepotItem",
			FilePath:  "entry.java",
			Name:      "insertDepotItem",
			Line:      1,
			EndLine:   2,
			Entry:     false,
			EntryKind: "internal_or_unresolved_entry",
		}
		input.ResolveFindingEvidence = func(_ context.Context, _ FindingInput, reqs []EvidenceRequest) EvidenceLookupResult {
			return EvidenceLookupResult{
				Complete: false,
				Missing:  []string{"reference_not_found:insertDepotItem:entry.java"},
				Feedback: []string{"未找到静态调用方"},
				RequestStatuses: []EvidenceRequestStatus{{
					Request:        reqs[0],
					Status:         "not_found",
					DiagnosticCode: "declared_no_bound_callers",
					Missing:        []string{"reference_not_found:insertDepotItem:entry.java"},
				}},
			}
		}
		adapter := &chainProgressFixture{}
		adapter.respond = func(id string, packet BusinessChainPacket) string {
			if adapter.calls == 1 {
				return chainProgressReply(id, "unknown", EvidenceRequest{Kind: "callers", FilePath: "entry.java", Symbol: "insertDepotItem"})
			}
			joinedFacts := strings.Join(packet.RepositoryFacts, "\n")
			if !strings.Contains(joinedFacts, "declared_no_bound_callers") || !strings.Contains(joinedFacts, "runtime_configuration:unmounted_entrypoint") {
				t.Fatalf("round 2 missing injected zero-caller host fact: %v", packet.RepositoryFacts)
			}
			sysPrompt := adapter.messages[len(adapter.messages)-1][0].Content
			if !strings.Contains(sysPrompt, "ZERO-CALLER NON-HTTP ENTRY") {
				t.Fatalf("round 2 missing zero-caller prompt guidance")
			}
			return chainExternalDatabaseConstraintReply(id, "runtime_configuration:unmounted_entrypoint")
		}
		out, err := (&ScannerAgent{llm: adapter}).Execute(context.Background(), input)
		if err != nil {
			t.Fatal(err)
		}
		audit := out.Metadata["business_chain_audit"].(map[string]interface{})
		if audit["external_only_incomplete"] != 1 || audit["local_incomplete"] != 0 {
			t.Fatalf("zero-caller non-HTTP service did not converge as external_only_incomplete: %+v", audit)
		}
	})

	t.Run("host safety net converges stalled declaration_contract on repeated declared_no_bound_callers", func(t *testing.T) {
		input := chainFixtureInput()
		input.BusinessChainJobs[0].Entry = FunctionSecuritySummary{
			ID:        "DepotHeadService.java:1:updateDepotHead",
			FilePath:  "entry.java",
			Name:      "updateDepotHead",
			Line:      1,
			EndLine:   2,
			Entry:     false,
			EntryKind: "declaration_contract",
		}
		input.ResolveFindingEvidence = func(_ context.Context, _ FindingInput, reqs []EvidenceRequest) EvidenceLookupResult {
			return EvidenceLookupResult{
				Complete: false,
				Missing:  []string{"reference_not_found:updateDepotHead:entry.java"},
				RequestStatuses: []EvidenceRequestStatus{{
					Request:        reqs[0],
					Status:         "not_found",
					DiagnosticCode: "declared_no_bound_callers",
					Missing:        []string{"reference_not_found:updateDepotHead:entry.java"},
				}},
			}
		}
		adapter := &chainAuditFixture{respond: func(id string, _ BusinessChainPacket) string {
			return chainProgressReply(id, "unknown", EvidenceRequest{Kind: "callers", FilePath: "entry.java", Symbol: "updateDepotHead"})
		}}
		res := RunBusinessChainAudits(context.Background(), adapter, input)[0]
		if res.NextAction != "supply_external_evidence" || businessChainPrimaryReason(res) != "external_evidence" {
			t.Fatalf("stalled zero-caller declaration_contract did not converge: %+v", res)
		}
		if !containsChainString(res.Gaps, "runtime_configuration:unmounted_entrypoint") || !containsChainString(res.Gaps, "chain_external_evidence_required") {
			t.Fatalf("missing unmounted_entrypoint / chain_external_evidence_required gaps: %v", res.Gaps)
		}
		if res.ExternalUnknownChecks != businessChainUnknownCount(res.Checks) || res.ExternalUnknownChecks == 0 {
			t.Fatalf("external unknown count mismatch: ext=%d total=%d checks=%+v", res.ExternalUnknownChecks, businessChainUnknownCount(res.Checks), res.Checks)
		}
		if res.RecoverySteps[len(res.RecoverySteps)-1].Outcome != "unmounted_dead_code" {
			t.Fatalf("expected unmounted_dead_code outcome, got %+v", res.RecoverySteps[len(res.RecoverySteps)-1])
		}
	})

	t.Run("HTTP route entry and unindexed declaration never trigger zero-caller convergence", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			isHTTP   bool
			kind     string
			diagCode string
		}{
			{"http_entry", true, "http_or_registered_entry", "declared_no_bound_callers"},
			{"unindexed_decl", false, "internal_or_unresolved_entry", "declaration_not_located_or_unindexed"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				input := chainFixtureInput()
				input.BusinessChainJobs[0].Entry.Entry = tc.isHTTP
				input.BusinessChainJobs[0].Entry.EntryKind = tc.kind
				input.ResolveFindingEvidence = func(_ context.Context, _ FindingInput, reqs []EvidenceRequest) EvidenceLookupResult {
					return EvidenceLookupResult{
						Complete: false,
						Missing:  []string{"reference_not_found:entry:entry.java"},
						RequestStatuses: []EvidenceRequestStatus{{
							Request:        reqs[0],
							Status:         "not_found",
							DiagnosticCode: tc.diagCode,
							Missing:        []string{"reference_not_found:entry:entry.java"},
						}},
					}
				}
				adapter := &chainAuditFixture{respond: func(id string, _ BusinessChainPacket) string {
					return chainProgressReply(id, "unknown", EvidenceRequest{Kind: "callers", FilePath: "entry.java", Symbol: "entry"})
				}}
				res := RunBusinessChainAudits(context.Background(), adapter, input)[0]
				if businessChainPrimaryReason(res) == "external_evidence" || containsChainString(res.Gaps, "runtime_configuration:unmounted_entrypoint") {
					t.Fatalf("%s must NOT converge via unmounted_entrypoint: %+v", tc.name, res)
				}
			})
		}
	})
}

func TestBusinessChainExtractDatabaseConstraintTablesDotQualified(t *testing.T) {
	cases := []struct {
		fact string
		want []string
	}{
		{
			"database_constraint:user_notification_channels.content 上的唯一索引/约束 DDL",
			[]string{"user_notification_channels"},
		},
		{
			"database_constraint:user_notification_channels.user_id, user_notification_channels.content 唯一约束 DDL",
			[]string{"user_notification_channels"},
		},
		{
			"database_constraint:public.invoices unique constraint",
			[]string{"invoices"},
		},
		{
			"database_constraint:dbo.orders.order_no 唯一约束",
			[]string{"orders"},
		},
		{
			"database_constraint:pg_catalog.pg_class.relname constraint",
			[]string{"pg_class"},
		},
		{
			"database_constraint:main.users.email unique index",
			[]string{"users"},
		},
		{
			"database_constraint:mysql.user.host unique key",
			[]string{"user"},
		},
		{
			"database_constraint:table `jsh_depot_head.number` unique constraint",
			[]string{"jsh_depot_head"},
		},
		{
			"database_constraint:user.php 唯一约束配置",
			nil,
		},
	}
	for _, tc := range cases {
		got := extractDatabaseConstraintTables(tc.fact)
		if !reflect.DeepEqual(got, tc.want) {
			t.Fatalf("extractDatabaseConstraintTables(%q) = %v, want %v", tc.fact, got, tc.want)
		}
	}
}

func TestBusinessChainPageCapTargetedMethodSliceFallback(t *testing.T) {
	input := chainFixtureInput()
	var seenReqs [][]EvidenceRequest
	input.ResolveFindingEvidence = func(_ context.Context, _ FindingInput, reqs []EvidenceRequest) EvidenceLookupResult {
		seenReqs = append(seenReqs, append([]EvidenceRequest(nil), reqs...))
		if len(seenReqs) == 1 {
			return EvidenceLookupResult{
				Complete: false,
				Missing:  []string{"lookup_page_cap:DepotHeadService.java"},
				Feedback: []string{"大文件分页已达上限：DepotHeadService.java ... 已索引方法区间目录（可直接按 line..end_line 请求）：DepotHeadService#list(10..60), DepotHeadService#updateDepotHead(410..465)"},
				RequestStatuses: []EvidenceRequestStatus{{
					Request: reqs[0],
					Status:  "partial",
					Missing: []string{"lookup_page_cap:DepotHeadService.java"},
				}},
			}
		}
		return EvidenceLookupResult{
			Complete: true,
			References: []RepositorySourceReference{{
				Kind:     "requested_symbol",
				Symbol:   "DepotHeadService#updateDepotHead",
				FilePath: "DepotHeadService.java",
				Line:     410,
				EndLine:  412,
				Code:     "@Transactional\npublic int updateDepotHead(Long id) {\n  return mapper.update(id);\n}",
			}},
		}
	}
	adapter := &chainAuditFixture{}
	adapter.respond = func(id string, packet BusinessChainPacket) string {
		if adapter.calls == 1 {
			var reply map[string]interface{}
			_ = json.Unmarshal([]byte(chainProgressReply(id, "unknown", EvidenceRequest{Kind: "source", FilePath: "DepotHeadService.java", Line: 1, EndLine: 1000})), &reply)
			checks := reply["checks"].([]interface{})
			checks[0].(map[string]interface{})["reason"] = "需要查看 DepotHeadService#updateDepotHead 是否带事务与校验"
			raw, _ := json.Marshal(reply)
			return string(raw)
		}
		foundSlice := false
		for _, ref := range packet.References {
			if ref.FilePath == "DepotHeadService.java" && strings.Contains(ref.Code, "updateDepotHead") {
				foundSlice = true
			}
		}
		if !foundSlice {
			t.Fatalf("round 2 missing targeted method slice after lookup_page_cap: %+v", packet.References)
		}
		return chainFixtureReply(id, "no_issue_observed", nil)
	}
	res := RunBusinessChainAudits(context.Background(), adapter, input)[0]
	if res.Status != "completed" || len(seenReqs) != 2 {
		t.Fatalf("page_cap targeted method slice fallback did not close chain: status=%s calls=%d reqs=%+v", res.Status, adapter.calls, seenReqs)
	}
	sliceReq := seenReqs[1][0]
	if sliceReq.FilePath != "DepotHeadService.java" || sliceReq.Symbol != "updateDepotHead" || sliceReq.Line != 410 || sliceReq.EndLine != 465 {
		t.Fatalf("unexpected targeted slice request: %+v", sliceReq)
	}
}

func TestBusinessChainNoNewSourceAutoPrefetchesServiceCalleeOnce(t *testing.T) {
	for _, dim := range []string{"transaction_boundary", "idempotency"} {
		t.Run(dim, func(t *testing.T) {
			input := chainFixtureInput()
			input.BusinessChainJobs[0].Entry.Calls = []FunctionSecurityCall{{
				Name:       "saveDetails",
				Line:       1,
				Receiver:   "depotItemService",
				Resolution: "resolved_receiver_and_signature",
				Targets:    []string{"service/DepotItemService.java:142:saveDetails"},
			}}
			var lookupCalls [][]EvidenceRequest
			input.ResolveFindingEvidence = func(_ context.Context, _ FindingInput, reqs []EvidenceRequest) EvidenceLookupResult {
				lookupCalls = append(lookupCalls, append([]EvidenceRequest(nil), reqs...))
				if len(lookupCalls) == 1 {
					return EvidenceLookupResult{
						Complete: false,
						Missing:  []string{"local_lookup_unresolved:source:UnknownHelper:entry.java"},
					}
				}
				return EvidenceLookupResult{
					Complete: true,
					References: []RepositorySourceReference{{
						Kind:     "requested_symbol",
						Symbol:   "DepotItemService#saveDetails",
						FilePath: "service/DepotItemService.java",
						Line:     142,
						EndLine:  144,
						Code:     "@Transactional\npublic void saveDetails() {\n  repo.save();\n}",
					}},
				}
			}
			adapter := &chainAuditFixture{}
			adapter.respond = func(id string, packet BusinessChainPacket) string {
				if adapter.calls == 1 {
					var reply map[string]interface{}
					_ = json.Unmarshal([]byte(chainProgressReply(id, "no_issue_observed", EvidenceRequest{Kind: "source", FilePath: "entry.java", Symbol: "UnknownHelper"})), &reply)
					for _, rawCheck := range reply["checks"].([]interface{}) {
						c := rawCheck.(map[string]interface{})
						if c["dimension"] == dim {
							c["status"] = "unknown"
							c["reason"] = "缺少下游服务事务与幂等实现"
						}
					}
					raw, _ := json.Marshal(reply)
					return string(raw)
				}
				foundCallee := false
				for _, ref := range packet.References {
					if ref.FilePath == "service/DepotItemService.java" && ref.Line == 142 {
						foundCallee = true
					}
				}
				if !foundCallee {
					t.Fatalf("prefetched service callee not delivered to round 2: %+v", packet.References)
				}
				return chainFixtureReply(id, "no_issue_observed", nil)
			}
			res := RunBusinessChainAudits(context.Background(), adapter, input)[0]
			if res.Status != "completed" || len(lookupCalls) != 2 || adapter.calls != 2 {
				t.Fatalf("callee prefetch did not recover %s: status=%s lookups=%+v calls=%d", dim, res.Status, lookupCalls, adapter.calls)
			}
			if lookupCalls[1][0].Kind != "service_callee" || lookupCalls[1][0].FilePath != "service/DepotItemService.java" || lookupCalls[1][0].Symbol != "saveDetails" {
				t.Fatalf("unexpected callee prefetch request: %+v", lookupCalls[1])
			}
		})
	}
}

func TestBusinessChainVendorSourceNotInScanRoutesExternalAndFrameworkGuardrailBudget(t *testing.T) {
	// 1. /vendor/ source_not_in_scan + outside_scan_selection routes to external_evidence, not chain_source_not_in_scan.
	input := chainFixtureInput()
	vendorPath := "monica/vendor/laravel/jetstream/src/Http/Controllers/CurrentUserPhotoController.php"
	req := EvidenceRequest{Kind: "source", FilePath: vendorPath}
	input.ResolveFindingEvidence = func(_ context.Context, _ FindingInput, reqs []EvidenceRequest) EvidenceLookupResult {
		missing := []string{"outside_scan_selection:" + vendorPath, "source_not_in_scan:" + vendorPath}
		return EvidenceLookupResult{
			Complete: false,
			Missing:  missing,
			RequestStatuses: []EvidenceRequestStatus{{
				Request: reqs[0],
				Status:  "not_found",
				Missing: missing,
			}},
		}
	}
	adapter := &chainAuditFixture{respond: func(id string, _ BusinessChainPacket) string {
		return chainProgressReply(id, "unknown", req)
	}}
	res := RunBusinessChainAudits(context.Background(), adapter, input)[0]
	if res.NextAction != "supply_external_evidence" || businessChainPrimaryReason(res) != "external_evidence" || containsChainString(res.Gaps, "chain_source_not_in_scan") {
		t.Fatalf("vendor source_not_in_scan should route to external boundary, got: %+v", res)
	}

	// 2. Verify concise standard framework primitive guardrail in businessChainEntryContractInstruction
	//    and confirm 20,000-token budget stays intact.
	for _, want := range []string{"standard framework primitives", "Eloquent", "$emit", "React Hooks", "cross_repository:"} {
		if !strings.Contains(businessChainEntryContractInstruction, want) {
			t.Fatalf("businessChainEntryContractInstruction missing %q", want)
		}
	}
	job := BusinessChainJob{ID: "budget-chain", Entry: FunctionSecuritySummary{ID: "entry", FilePath: "entry.java", Line: 1}}
	packet := BusinessChainPacket{
		References: []RepositorySourceReference{
			{FilePath: "entry.java", Line: 1, EndLine: 2, Code: "return service.read(key);\n}"},
			{FilePath: "policy.java", Line: 1, EndLine: 2, Code: "requireOwner(actor, object);\n// " + strings.Repeat("x", 32000)},
		},
	}
	msgs := businessChainMessagesWithLookupReview(job, packet, nil, nil, nil, 20000, nil, false)
	if tokens := EstimateMessageTokens(msgs); tokens > 20000 {
		t.Fatalf("business chain prompt exceeded 20000-token budget: %d", tokens)
	}
}
