package ai

import (
	"context"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestBusinessChainPrimaryReasonIsStableAndExclusive(t *testing.T) {
	for _, gaps := range [][]string{
		{"outside_scan_selection:a.java", "no_new_chain_source", "chain_token_budget"},
		{"chain_token_budget", "no_new_chain_source", "outside_scan_selection:a.java"},
		{"no_new_chain_source", "chain_token_budget", "outside_scan_selection:a.java"},
	} {
		counts, _ := businessChainIncompleteSummary([]BusinessChainResult{{Status: "incomplete", Gaps: gaps}, {Status: "completed", Gaps: gaps}})
		if !reflect.DeepEqual(counts, map[string]int{"request_budget": 1}) {
			t.Fatalf("order-dependent or overlapping primary count: %v", counts)
		}
	}
	for _, gap := range []string{"chain_repair_input_limit", "chain_plan_input_limit", "chain_plan_chain_repair_chain_input_limit"} {
		if kind := businessChainPrimaryReason(BusinessChainResult{Gaps: []string{gap}}); kind != "input" {
			t.Fatalf("wrapped input failure misclassified: %s: %s", gap, kind)
		}
	}
}

func TestBusinessChainDetailReasonsDeduplicateJobsAndKeepOverlappingCauses(t *testing.T) {
	results := []BusinessChainResult{
		{Status: "incomplete", Gaps: []string{"outside_scan_selection:a.java", "outside_scan_selection:b.java", "source_not_in_scan:a.java", "local_lookup_unresolved:source:read:b.java", "no_new_chain_source"}, LookupReviews: []BusinessChainLookupReview{
			{Missing: []string{"inventory_not_found"}},
			{Missing: []string{"outside_scan_selection:a.java"}, RequestStatuses: []EvidenceRequestStatus{{Missing: []string{"source_not_in_scan:a.java"}}}},
		}},
		{Status: "incomplete", Gaps: []string{"chain_token_budget"}, RecoverySteps: []EvidenceRecoveryStep{{Missing: []string{"unsupported_request:invented_kind", "inventory_not_found", "inventory_not_found"}, InputGaps: []string{"lookup_reference_window"}}}},
		{Status: "completed", Gaps: []string{"source_not_in_scan:a.java"}},
	}
	want := map[string]int{"outside_scan_selection": 1, "source_not_in_scan": 1, "local_lookup_unresolved": 1, "unsupported_request": 1, "inventory_not_found": 1, "lookup_reference_window": 1}
	counts, summary := businessChainIncompleteDetails(results)
	if !reflect.DeepEqual(counts, want) || !strings.Contains(summary, "宿主已核验所需源码缺失=1") || strings.Contains(summary, "业务链模型") {
		t.Fatalf("incorrect detail membership counts: %v %s", counts, summary)
	}
	primary, _ := businessChainIncompleteSummary(results)
	if primary["no_new"] != 1 || primary["request_budget"] != 1 || len(primary) != 2 {
		t.Fatal("detail memberships changed failed-job count", primary)
	}
}

func TestBusinessChainDetailReasonsNeverUseSourcePathsAsCategories(t *testing.T) {
	var gaps []string
	for i := 0; i < 200; i++ {
		gaps = append(gaps, fmt.Sprintf("src/controller%d.php:update:route_unresolved", i), fmt.Sprintf("src/model%d.php:unknown_host_reason_%d", i, i))
	}
	gaps = append(gaps, "local_lookup_unresolved:source:read:src/local.php", "unsupported_request:custom_kind")
	counts, summary := businessChainIncompleteDetails([]BusinessChainResult{{Status: "incomplete", RecoverySteps: []EvidenceRecoveryStep{{InputGaps: gaps}}}})
	want := map[string]int{"route_unresolved": 1, "other_source_gap": 1, "local_lookup_unresolved": 1, "unsupported_request": 1}
	if !reflect.DeepEqual(counts, want) || len(summary) > 400 || strings.Contains(summary, "src/") {
		t.Fatalf("path cardinality leaked into warning: %+v %s", counts, summary)
	}
}

func TestBusinessChainAbsentSourceHasTerminalFailureWithoutCompletingChecks(t *testing.T) {
	input := chainFixtureInput()
	input.BusinessChainJobs[0].SourceFingerprint = "missing-upload"
	request := EvidenceRequest{Kind: "source", FilePath: absentServlet, Symbol: "OrderServlet"}
	var saved BusinessChainState
	input.SaveBusinessChainState = func(state BusinessChainState) error { saved = cloneChainState(t, state); return nil }
	lookups := 0
	input.ResolveFindingEvidence = func(_ context.Context, _ FindingInput, requests []EvidenceRequest) EvidenceLookupResult {
		lookups++
		lookup := chainAbsentLookup(requests)
		lookup.Feedback = []string{"Host checked the selected upload: this source is absent."}
		return lookup
	}
	llm := &chainAuditFixture{respond: func(id string, _ BusinessChainPacket) string {
		return chainProgressReply(id, "unknown", request)
	}}
	result := RunBusinessChainAudits(context.Background(), llm, input)[0]
	if result.Status != "incomplete" || !businessChainHasUnknown(result.Checks) || result.Failure == nil || result.Failure.Kind != "source_not_in_scan" || result.Failure.NextAction != "provide_missing_source" || result.Failure.Retryable || lookups != 1 || len(result.Findings) != 0 {
		t.Fatalf("absent source mislabeled or promoted to a verdict: %+v; lookups=%d", result, lookups)
	}
	if !containsChainString(result.Gaps, "source_not_in_scan:"+absentServlet) || result.RecoverySteps[len(result.RecoverySteps)-1].Outcome != EvidenceStopSourceNotInScan || len(result.RemainingRequests) != 1 {
		t.Fatalf("terminal evidence diagnostics lost: %+v", result)
	}
	input.BusinessChainStates = map[string]BusinessChainState{result.JobID: saved}
	input.PrepareBusinessChain = func(context.Context, BusinessChainJob, int) BusinessChainPacket {
		t.Fatal("terminal checkpoint reloaded source")
		return BusinessChainPacket{}
	}
	input.ResolveFindingEvidence = func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult {
		t.Fatal("terminal checkpoint repeated absent lookup")
		return EvidenceLookupResult{}
	}
	llm.respond = func(string, BusinessChainPacket) string {
		t.Fatal("terminal checkpoint repeated model call")
		return ""
	}
	resumed := RunBusinessChainAudits(context.Background(), llm, input)[0]
	if !reflect.DeepEqual(saved.Result, resumed) {
		t.Fatalf("terminal checkpoint changed on resume: %+v", resumed)
	}
	// Adding/changing source creates a new snapshot and must reopen the audit.
	input.BusinessChainJobs[0].SourceFingerprint = "upload-with-missing-source-added"
	input.PrepareBusinessChain = chainFixtureInput().PrepareBusinessChain
	input.ResolveFindingEvidence = nil
	llm.respond = func(id string, _ BusinessChainPacket) string { return chainFixtureReply(id, "no_issue_observed", nil) }
	changed := RunBusinessChainAudits(context.Background(), llm, input)[0]
	if changed.Status != "completed" || changed.Failure != nil || changed.Calls != 1 {
		t.Fatalf("new source snapshot reused absent-source terminal state: %+v", changed)
	}
}

func TestBusinessChainAbsentSourceDoesNotCompleteDeferredCandidate(t *testing.T) {
	input := chainFixtureInput()
	request := EvidenceRequest{Kind: "source", FilePath: absentServlet}
	input.ResolveFindingEvidence = func(_ context.Context, _ FindingInput, requests []EvidenceRequest) EvidenceLookupResult {
		return chainAbsentLookup(requests)
	}
	llm := &chainAuditFixture{respond: func(id string, _ BusinessChainPacket) string { return chainProgressReply(id, "candidate", request) }}
	result := RunBusinessChainAudits(context.Background(), llm, input)[0]
	if result.Status != "incomplete" || result.Failure == nil || result.Failure.Kind != "source_not_in_scan" || result.CompletionBasis != "" || len(result.RemainingRequests) == 0 {
		t.Fatalf("missing source silently deferred into completed audit: %+v", result)
	}
	for _, finding := range result.Findings {
		if finding.VerificationStatus != "needs_review" {
			t.Fatalf("absent source confirmed a candidate: %+v", finding)
		}
	}
}

func TestBusinessChainAbsentSourceDoesNotHideOtherRetrievalGaps(t *testing.T) {
	request := EvidenceRequest{Kind: "source", FilePath: absentServlet}
	for _, mode := range []string{"mixed_gap", "mixed_request", "continuation", "packet_gap", "truncated", "unverified", "status_failure", "no_status", "wrong_status_request", "status_without_proof", "status_supplied", "status_with_targets", "extra_status", "complete_lookup"} {
		t.Run(mode, func(t *testing.T) {
			requests := []EvidenceRequest{request}
			packet := BusinessChainPacket{References: []RepositorySourceReference{{FilePath: "entry.java", Line: 1, EndLine: 1, Code: "read();"}}}
			lookup := chainAbsentLookup(requests)
			switch mode {
			case "mixed_gap":
				lookup.Missing = append(lookup.Missing, "local_lookup_unresolved:source:Policy:policy.java")
			case "mixed_request":
				requests = append(requests, EvidenceRequest{Kind: "source", FilePath: "policy.java"})
			case "continuation":
				lookup.Continuations = []EvidenceRequest{{Kind: "source", FilePath: "entry.java", Line: 2, EndLine: 20}}
			case "packet_gap":
				packet.Gaps = []string{"local_lookup_unresolved:source:Policy:policy.java"}
			case "truncated":
				packet.References[0].Truncated = true
			case "unverified":
				lookup.Missing = []string{"outside_scan_selection:" + absentServlet}
				lookup.RequestStatuses[0].Missing = lookup.Missing
			case "status_failure":
				lookup.RequestStatuses = []EvidenceRequestStatus{{Status: "failed", Missing: []string{"source_unavailable:policy.java"}}}
			case "no_status":
				lookup.RequestStatuses = nil
			case "wrong_status_request":
				lookup.RequestStatuses[0].Request.Symbol = "anotherFunction"
			case "status_without_proof":
				lookup.RequestStatuses[0].Missing = nil
			case "status_supplied":
				lookup.RequestStatuses[0].Status = "supplied"
			case "status_with_targets":
				lookup.RequestStatuses[0].Targets = []EvidenceRequest{request}
			case "extra_status":
				lookup.RequestStatuses = append(lookup.RequestStatuses, lookup.RequestStatuses[0])
			case "complete_lookup":
				lookup.Complete = true
			}
			if businessChainSourceNotInScanOnly(requests, lookup, packet, "entry.java") {
				t.Fatal("partial or mixed retrieval incorrectly terminalized as absent upload")
			}
			failure := classifyAuditFailure(append(lookup.Missing, "no_new_chain_source"))
			if failure != nil && failure.Kind == "source_not_in_scan" {
				t.Fatal("one absent path implicitly classified the entire job")
			}
		})
	}
}

func TestBusinessChainAbsentSourceAcceptsOnlyFullyReadContextTargets(t *testing.T) {
	request := EvidenceRequest{Kind: "source", FilePath: absentServlet}
	lookup := chainAbsentLookup([]EvidenceRequest{request})
	lookup.RequestStatuses[0].Targets = []EvidenceRequest{{Kind: "source", FilePath: "app/pom.xml", Line: 1, EndLine: 2}}
	packet := BusinessChainPacket{References: []RepositorySourceReference{{FilePath: "app/pom.xml", Line: 1, EndLine: 2, Code: "<project>\n</project>"}}}
	if !businessChainSourceNotInScanOnly([]EvidenceRequest{request}, lookup, packet, "entry.java") {
		t.Fatal("already supplied project context blocked an actual missing-source diagnosis")
	}
	packet.References[0].EndLine = 1
	if businessChainSourceNotInScanOnly([]EvidenceRequest{request}, lookup, packet, "entry.java") {
		t.Fatal("unread project context was silently terminalized")
	}
	packet.References[0].EndLine, packet.References[0].Truncated = 2, true
	if businessChainSourceNotInScanOnly([]EvidenceRequest{request}, lookup, packet, "entry.java") {
		t.Fatal("truncated project context was silently terminalized")
	}
}

func TestBusinessChainMetadataSeparatesPrimaryAndDetailCounts(t *testing.T) {
	input := chainFixtureInput()
	request := EvidenceRequest{Kind: "source", FilePath: absentServlet}
	input.ResolveFindingEvidence = func(_ context.Context, _ FindingInput, requests []EvidenceRequest) EvidenceLookupResult {
		return chainAbsentLookup(requests)
	}
	llm := &chainAuditFixture{respond: func(id string, _ BusinessChainPacket) string { return chainProgressReply(id, "unknown", request) }}
	out, err := (&ScannerAgent{llm: llm}).Execute(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	meta := out.Metadata["business_chain_audit"].(map[string]interface{})
	if meta["incomplete"] != 1 || meta["completed"] != 0 || meta["detail_reason_scope"] != "terminal_gaps_and_last_lookup" || meta["detail_reason_counting"] != "distinct_jobs_per_reason; reasons_overlap" {
		t.Fatalf("unclear count semantics: %+v", meta)
	}
	if meta["incomplete_reason_counts"].(map[string]int)["source_not_in_scan"] != 1 || meta["detail_reason_counts"].(map[string]int)["source_not_in_scan"] != 1 {
		t.Fatalf("absent-source diagnosis missing from distinct summaries: %+v", meta)
	}
	reasons := strings.Join(agentOutputPartialReasons(out), " ")
	if !strings.Contains(reasons, "每任务一类") || !strings.Contains(reasons, "各类可重叠") || !strings.Contains(reasons, "不能与主原因相加") {
		t.Fatal("summary encourages double counting", reasons)
	}
}

func chainAbsentLookup(requests []EvidenceRequest) EvidenceLookupResult {
	lookup := EvidenceLookupResult{}
	for _, request := range requests {
		missing := []string{"outside_scan_selection:" + request.FilePath, "source_not_in_scan:" + request.FilePath}
		lookup.Missing = mergeUniqueFindingStrings(lookup.Missing, missing)
		lookup.RequestStatuses = append(lookup.RequestStatuses, EvidenceRequestStatus{Request: request, Status: "not_found", Missing: missing, NextAction: "select_actual_declaration"})
	}
	return lookup
}

func TestBusinessChainDoesNotReuseUnprovenAbsentSourceCheckpoint(t *testing.T) {
	input := chainFixtureInput()
	request := EvidenceRequest{Kind: "source", FilePath: absentServlet}
	var saved BusinessChainState
	input.SaveBusinessChainState = func(state BusinessChainState) error { saved = cloneChainState(t, state); return nil }
	input.ResolveFindingEvidence = func(_ context.Context, _ FindingInput, requests []EvidenceRequest) EvidenceLookupResult {
		return chainAbsentLookup(requests)
	}
	llm := &chainAuditFixture{respond: func(id string, _ BusinessChainPacket) string { return chainProgressReply(id, "unknown", request) }}
	first := RunBusinessChainAudits(context.Background(), llm, input)[0]
	if first.Failure == nil || first.Failure.Kind != "source_not_in_scan" || !reusableBusinessChainAbsentSource(saved, "entry.java") {
		t.Fatalf("missing valid terminal fixture: %+v", first)
	}
	for _, mode := range []string{"no_lookup_review", "no_host_status", "changed_pending", "changed_working", "completed_status", "source_page_pending", "wrong_stop_outcome"} {
		t.Run(mode, func(t *testing.T) {
			state := cloneChainState(t, saved)
			switch mode {
			case "no_lookup_review":
				state.Result.LookupReviews = nil
			case "no_host_status":
				state.Result.LookupReviews[0].RequestStatuses = nil
			case "changed_pending":
				state.Result.RemainingRequests = append(state.Result.RemainingRequests, EvidenceRequest{Kind: "source", FilePath: "policy.java"})
			case "changed_working":
				state.Working.Requests = append(state.Working.Requests, EvidenceRequest{Kind: "source", FilePath: "policy.java"})
			case "completed_status":
				state.Result.Status = "completed"
			case "source_page_pending":
				state.Continuations = []EvidenceRequest{{Kind: "source", FilePath: "entry.java", Line: 3, EndLine: 20}}
			case "wrong_stop_outcome":
				state.Result.RecoverySteps[0].Outcome = "no_new_chain_source"
			}
			if reusableBusinessChainAbsentSource(state, "entry.java") {
				t.Fatal("unproven absent-source checkpoint reused")
			}
			retry := chainFixtureInput()
			retry.BusinessChainStates = map[string]BusinessChainState{first.JobID: state}
			lookups := 0
			retry.ResolveFindingEvidence = func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult {
				lookups++
				return EvidenceLookupResult{Complete: true, References: []RepositorySourceReference{{FilePath: absentServlet, Line: 1, EndLine: 1, Code: "requireOwner();"}, {FilePath: "entry.java", Line: 3, EndLine: 20, Code: strings.Repeat("read();\n", 17) + "read();"}}}
			}
			adapter := &chainAuditFixture{respond: func(id string, _ BusinessChainPacket) string { return chainFixtureReply(id, "no_issue_observed", nil) }}
			got := RunBusinessChainAudits(context.Background(), adapter, retry)[0]
			if lookups != 1 || adapter.calls != 1 || got.Status != "completed" || got.Calls != first.Calls+1 {
				t.Fatalf("invalid terminal stop was reused or spent budget reset: %+v lookups=%d model=%d", got, lookups, adapter.calls)
			}
		})
	}
}
