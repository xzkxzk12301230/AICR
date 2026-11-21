package ai

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestBusinessChainInstructionBoundedClosureAndBudget(t *testing.T) {
	for _, want := range []string{
		"absence in repository_facts never proves safety",
		"tenant_isolation",
		"not_applicable",
		"single-tenant source scope",
		"transaction_boundary",
		"PlatformTransactionManager",
		"DB::transaction/@Transactional",
	} {
		if !strings.Contains(businessChainInstruction, want) {
			t.Fatalf("businessChainInstruction missing %q", want)
		}
	}
	// Verify prompt stays compact under the 20000-token reconciliation budget
	// even with a 32KB source file like TestBusinessChainRestoresEvictedSourceAfterEarlierReconciliation.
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

func TestBusinessChainDecodeFailureReasons(t *testing.T) {
	good := chainFixtureReply("test-chain", "no_issue_observed", nil)

	t.Run("parseBusinessChainDecisionFromRawWithReason distinguishes all failure classes", func(t *testing.T) {
		cases := []struct {
			name       string
			raw        string
			wantPrefix string
		}{
			{"json_decode_error syntax", `{broken`, "json_decode_error"},
			{"json_decode_error duplicate key", `{"job_id":"a","job_id":"b","checks":[]}`, "json_decode_error"},
			{"non_object_root array", `[1, 2]`, "non_object_root"},
			{"non_object_root string", `"plain text"`, "non_object_root"},
			{"missing_checks_field known keys", `{"job_id":"test-chain","findings":[]}`, "missing_checks_field"},
			{"missing_checks_field empty object", `{}`, "missing_checks_field"},
			{"missing_checks_field with unknown", `{"job_id":"test-chain","my_checks":[]}`, "missing_checks_field"},
			{"invalid_job_id_type number", `{"job_id":123,"checks":[]}`, "invalid_job_id_type"},
			{"invalid_job_id_type object", `{"job_id":{},"checks":[]}`, "invalid_job_id_type"},
			{"invalid_checks_shape string", `{"job_id":"test-chain","checks":"no_issue_observed"}`, "invalid_checks_shape"},
			{"invalid_checks_shape non-object item", `{"job_id":"test-chain","checks":["bad"]}`, "invalid_checks_shape"},
			{"invalid_checks_shape bad evidence", `{"job_id":"test-chain","checks":[{"dimension":"object_ownership","evidence":123}]}`, "invalid_checks_shape"},
			{"invalid_checks_shape bad status type", `{"job_id":"test-chain","checks":[{"dimension":"object_ownership","status":123}]}`, "invalid_checks_shape"},
			{"invalid_checks_shape map dimension mismatch", `{"job_id":"test-chain","checks":{"object_ownership":{"dimension":"idempotency","status":"unknown"}}}`, "invalid_checks_shape"},
			{"unknown_field root", `{"unexpected_only":123}`, "unknown_field"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, ok, reason := parseBusinessChainDecisionFromRawWithReason(json.RawMessage(tc.raw), "test-chain")
				if ok {
					t.Fatalf("expected parse failure for %s", tc.raw)
				}
				if !strings.HasPrefix(reason, tc.wantPrefix) {
					t.Fatalf("reason = %q, want prefix %q", reason, tc.wantPrefix)
				}
			})
		}

		// Preserve existing compatible formats (including harmless extra metadata keys).
		withExtra := strings.TrimSuffix(good, "}") + `,"notes":"harmless extra metadata"}`
		if d, ok, reason := parseBusinessChainDecisionFromRawWithReason(json.RawMessage(withExtra), "test-chain"); !ok || reason != "" || d.JobID != "test-chain" {
			t.Fatalf("compatible decision with extra metadata rejected: ok=%v reason=%q", ok, reason)
		}
	})

	t.Run("decodeBusinessChainDecisionWithReason handles wrapper and competing roots", func(t *testing.T) {
		directAndWrapped := strings.TrimSuffix(good, "}") + `,"result":` + strings.ReplaceAll(good, "test-chain", "other-chain") + `}`
		if _, ok, reason := decodeBusinessChainDecisionWithReason(directAndWrapped, "test-chain"); ok || !strings.HasPrefix(reason, "unknown_field:result") {
			t.Fatalf("direct-and-wrapped reason = %q (ok=%v), want unknown_field:result", reason, ok)
		}
		if _, ok, reason := decodeBusinessChainDecisionWithReason("no json here", "test-chain"); ok || reason != "json_decode_error" {
			t.Fatalf("plain prose reason = %q (ok=%v), want json_decode_error", reason, ok)
		}
		if _, ok, reason := decodeBusinessChainDecisionWithReason(`[1, 2]`, "test-chain"); ok || reason != "non_object_root" {
			t.Fatalf("array root reason = %q (ok=%v), want non_object_root", reason, ok)
		}
	})

	t.Run("audit surfaces exact decode reason in ValidationErrors", func(t *testing.T) {
		cases := []struct {
			name     string
			response string
			want     string
		}{
			{"json_decode_error", "not json at all", "json_decode_error"},
			{"non_object_root", "[1, 2]", "non_object_root"},
			{"missing_checks_field", `{"job_id":"test-chain","findings":[]}`, "missing_checks_field"},
			{"invalid_job_id_type", `{"job_id":42,"checks":[]}`, "invalid_job_id_type"},
			{"invalid_checks_shape", `{"job_id":"test-chain","checks":"bad"}`, "invalid_checks_shape"},
			{"unknown_field", `{"foo":"bar"}`, "unknown_field:foo"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				adapter := &chainAuditFixture{respond: func(string, BusinessChainPacket) string { return tc.response }}
				res := RunBusinessChainAudits(context.Background(), adapter, chainFixtureInput())[0]
				if res.Status == "completed" || !containsChainString(res.Gaps, "invalid_chain_response") {
					t.Fatalf("expected invalid_chain_response failure: %+v", res)
				}
				if len(res.ValidationErrors) != 1 || !strings.HasPrefix(res.ValidationErrors[0], "invalid_chain_response:") || !strings.Contains(res.ValidationErrors[0], tc.want) {
					t.Fatalf("ValidationErrors = %v, want prefix invalid_chain_response: and detail %q", res.ValidationErrors, tc.want)
				}
			})
		}
	})
}

func TestBusinessChainExtractDatabaseConstraintTables(t *testing.T) {
	cases := []struct {
		fact string
		want []string
	}{
		{
			"database_constraint:contact_feed_items 表是否存在针对 (contact_id, action, feedable_id) 的唯一约束以阻止重复 feed 记录",
			[]string{"contact_feed_items"},
		},
		{
			"database_constraint:jsh_user_business 表 (type, key_id) 及 jsh_orga_user_rel 表的唯一约束 DDL",
			[]string{"jsh_user_business", "jsh_orga_user_rel"},
		},
		{
			"database_constraint:jsh_service 表的唯一键/主键 DDL 及 /api/service 后端重复提交处理逻辑",
			[]string{"jsh_service"},
		},
		{
			"database_constraint:eb_store_order unique index on order_id and uid",
			[]string{"eb_store_order"},
		},
		{
			"database_constraint: public.invoices unique constraint",
			[]string{"invoices"},
		},
		{
			"database_constraint: table `orders` and table `order_items` foreign key",
			[]string{"orders", "order_items"},
		},
		{
			"database_constraint: 生产库唯一索引配置",
			nil,
		},
		{
			"runtime_configuration: deployed reverse proxy authentication policy",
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

func chainExternalDatabaseConstraintReply(id, missingFact string) string {
	var reply map[string]interface{}
	_ = json.Unmarshal([]byte(chainFixtureReply(id, "unknown", nil)), &reply)
	checks := reply["checks"].([]interface{})
	check := checks[0].(map[string]interface{})
	check["gap_scope"] = "external_or_deployment"
	check["missing_fact"] = missingFact
	raw, _ := json.Marshal(reply)
	return string(raw)
}

func TestBusinessChainAutoDDLFallbackGate(t *testing.T) {
	const fact = "database_constraint:contact_feed_items 表是否存在针对 (contact_id, action, feedable_id) 的唯一约束"

	t.Run("auto-issues database_constraint lookup and closes when local migration exists", func(t *testing.T) {
		input := chainFixtureInput()
		var gotRequests []EvidenceRequest
		input.ResolveFindingEvidence = func(_ context.Context, _ FindingInput, requests []EvidenceRequest) EvidenceLookupResult {
			gotRequests = append(gotRequests, requests...)
			return EvidenceLookupResult{
				Complete: true,
				References: []RepositorySourceReference{{
					Kind:     "database_table_definition",
					Symbol:   "contact_feed_items",
					FilePath: "database/migrations/2023_01_01_create_contact_feed_items_table.php",
					Line:     10,
					EndLine:  12,
					Code:     "Schema::create('contact_feed_items', function (Blueprint $table) {\n    $table->unique(['contact_id', 'action', 'feedable_id']);\n});",
				}},
			}
		}
		adapter := &chainAuditFixture{}
		adapter.respond = func(id string, packet BusinessChainPacket) string {
			if adapter.calls == 1 {
				return chainExternalDatabaseConstraintReply(id, fact)
			}
			hasMigration := false
			for _, ref := range packet.References {
				if strings.Contains(ref.FilePath, "create_contact_feed_items_table.php") {
					hasMigration = true
				}
			}
			if !hasMigration {
				t.Fatalf("second round missing auto-fetched migration DDL: %+v", packet.References)
			}
			return chainFixtureReply(id, "no_issue_observed", nil)
		}
		res := RunBusinessChainAudits(context.Background(), adapter, input)[0]
		if res.Status != "completed" || adapter.calls != 2 || len(gotRequests) != 1 || gotRequests[0].Kind != "database_constraint" || gotRequests[0].Symbol != "contact_feed_items" {
			t.Fatalf("auto DDL lookup did not recover migration: calls=%d reqs=%+v res=%+v", adapter.calls, gotRequests, res)
		}
	})

	t.Run("routes cleanly to external_evidence when auto DDL lookup confirms DDL absent", func(t *testing.T) {
		input := chainFixtureInput()
		lookups := 0
		input.ResolveFindingEvidence = func(_ context.Context, _ FindingInput, requests []EvidenceRequest) EvidenceLookupResult {
			lookups++
			if len(requests) != 1 || requests[0].Kind != "database_constraint" || requests[0].Symbol != "contact_feed_items" {
				t.Fatalf("unexpected auto DDL request: %+v", requests)
			}
			missing := "external_evidence_required:database_constraint:contact_feed_items"
			return EvidenceLookupResult{
				Complete: false,
				Missing:  []string{missing},
				Feedback: []string{"未解析到请求的精确声明/配置项：contact_feed_items"},
				RequestStatuses: []EvidenceRequestStatus{{
					Request: requests[0],
					Status:  "external",
					Missing: []string{missing},
				}},
			}
		}
		adapter := &chainAuditFixture{respond: func(id string, _ BusinessChainPacket) string {
			return chainExternalDatabaseConstraintReply(id, fact)
		}}
		res := RunBusinessChainAudits(context.Background(), adapter, input)[0]
		if res.Status == "completed" || adapter.calls != 1 || lookups != 1 {
			t.Fatalf("expected 1 LLM call and 1 bounded auto DDL lookup: calls=%d lookups=%d res=%+v", adapter.calls, lookups, res)
		}
		if res.NextAction != "supply_external_evidence" || !containsChainString(res.Gaps, "chain_external_evidence_required") || !containsChainString(res.Gaps, "external_evidence_required:database_constraint:contact_feed_items") || containsChainString(res.Gaps, "no_new_chain_source") {
			t.Fatalf("absent DDL did not route cleanly to external evidence: %+v", res)
		}
		if businessChainPrimaryReason(res) != "external_evidence" {
			t.Fatalf("primary reason = %q, want external_evidence", businessChainPrimaryReason(res))
		}
	})

	t.Run("skips auto DDL lookup when migration or sql is already in packet", func(t *testing.T) {
		input := chainFixtureInput()
		prepare := input.PrepareBusinessChain
		input.PrepareBusinessChain = func(ctx context.Context, job BusinessChainJob, budget int) BusinessChainPacket {
			p := prepare(ctx, job, budget)
			p.References = append(p.References, RepositorySourceReference{
				FilePath: "database/migrations/2023_create_tables.php",
				Line:     1,
				EndLine:  1,
				Code:     "Schema::create('other', fn() => null);",
			})
			return p
		}
		lookups := 0
		input.ResolveFindingEvidence = func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult {
			lookups++
			return EvidenceLookupResult{}
		}
		adapter := &chainAuditFixture{respond: func(id string, _ BusinessChainPacket) string {
			return chainExternalDatabaseConstraintReply(id, fact)
		}}
		res := RunBusinessChainAudits(context.Background(), adapter, input)[0]
		if lookups != 0 || adapter.calls != 1 || res.NextAction != "supply_external_evidence" || !containsChainString(res.Gaps, "chain_external_evidence_required") {
			t.Fatalf("auto DDL lookup fired despite migration already in packet: lookups=%d calls=%d res=%+v", lookups, adapter.calls, res)
		}
	})

	t.Run("bounded to once per chain even if model keeps external_or_deployment after DDL delivery", func(t *testing.T) {
		input := chainFixtureInput()
		lookups := 0
		input.ResolveFindingEvidence = func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult {
			lookups++
			return EvidenceLookupResult{
				Complete: true,
				References: []RepositorySourceReference{{
					FilePath: "schema/app.sql",
					Line:     1,
					EndLine:  1,
					Code:     "CREATE TABLE contact_feed_items (id INT PRIMARY KEY);",
				}},
			}
		}
		adapter := &chainAuditFixture{respond: func(id string, _ BusinessChainPacket) string {
			return chainExternalDatabaseConstraintReply(id, fact)
		}}
		res := RunBusinessChainAudits(context.Background(), adapter, input)[0]
		if lookups != 1 || adapter.calls != 2 || res.NextAction != "supply_external_evidence" || !containsChainString(res.Gaps, "chain_external_evidence_required") {
			t.Fatalf("auto DDL lookup was not bounded to once: lookups=%d calls=%d res=%+v", lookups, adapter.calls, res)
		}
	})

	t.Run("skips auto DDL lookup when search_schema was already attempted or MaxCalls exhausted", func(t *testing.T) {
		input := chainFixtureInput()
		lookups := 0
		input.ResolveFindingEvidence = func(_ context.Context, _ FindingInput, requests []EvidenceRequest) EvidenceLookupResult {
			lookups++
			return EvidenceLookupResult{
				Complete:   true,
				References: []RepositorySourceReference{{FilePath: "models/Feed.php", Line: 1, EndLine: 1, Code: "class Feed {}"}},
			}
		}
		adapter := &chainAuditFixture{}
		adapter.respond = func(id string, _ BusinessChainPacket) string {
			if adapter.calls == 1 {
				return chainProgressReply(id, "unknown", EvidenceRequest{Kind: "search_schema", Symbol: "contact_feed_items"})
			}
			return chainExternalDatabaseConstraintReply(id, fact)
		}
		res := RunBusinessChainAudits(context.Background(), adapter, input)[0]
		if lookups != 1 || adapter.calls != 2 || res.NextAction != "supply_external_evidence" || !containsChainString(res.Gaps, "chain_external_evidence_required") {
			t.Fatalf("auto DDL lookup fired after prior search_schema attempt: lookups=%d calls=%d res=%+v", lookups, adapter.calls, res)
		}

		// MaxCalls == 1 -> no budget for another round, immediately accept external routing.
		budgetInput := chainFixtureInput()
		budgetInput.BusinessChainLimits = BusinessChainLimits{MaxCalls: 1, MaxRounds: 2}
		budgetLookups := 0
		budgetInput.ResolveFindingEvidence = func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult {
			budgetLookups++
			return EvidenceLookupResult{}
		}
		budgetAdapter := &chainAuditFixture{respond: func(id string, _ BusinessChainPacket) string {
			return chainExternalDatabaseConstraintReply(id, fact)
		}}
		budgetRes := RunBusinessChainAudits(context.Background(), budgetAdapter, budgetInput)[0]
		if budgetLookups != 0 || budgetAdapter.calls != 1 || budgetRes.NextAction != "supply_external_evidence" || !containsChainString(budgetRes.Gaps, "chain_external_evidence_required") {
			t.Fatalf("auto DDL lookup ignored MaxCalls budget: lookups=%d calls=%d res=%+v", budgetLookups, budgetAdapter.calls, budgetRes)
		}
	})
}
