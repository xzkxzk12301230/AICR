package ai

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

type chainProgressFixture struct {
	chainAuditFixture
	messages [][]Message
}

func (a *chainProgressFixture) Chat(ctx context.Context, messages []Message) (string, error) {
	a.messages = append(a.messages, append([]Message(nil), messages...))
	return a.chainAuditFixture.Chat(ctx, messages)
}

func chainProgressReply(id, status string, requests ...EvidenceRequest) string {
	var response map[string]interface{}
	_ = json.Unmarshal([]byte(chainFixtureReply(id, status, nil)), &response)
	response["evidence_requests"] = requests
	raw, _ := json.Marshal(response)
	return string(raw)
}

func TestBusinessChainProgressClosesThirdLocalLookup(t *testing.T) {
	input := chainFixtureInput()
	lookups := 0
	input.ResolveFindingEvidence = func(_ context.Context, f FindingInput, requests []EvidenceRequest) EvidenceLookupResult {
		lookups++
		if len(requests) != 1 || requests[0].FilePath != fmt.Sprintf("layer%d.java", lookups) || len(f.EvidenceRecovery.Seen) != lookups+1 {
			t.Fatalf("lost staged retrieval or Seen: %+v seen=%v", requests, f.EvidenceRecovery.Seen)
		}
		return EvidenceLookupResult{Complete: true, References: []RepositorySourceReference{{FilePath: requests[0].FilePath, Line: 1, EndLine: 1, Code: "requireOwner(actor, object);"}}}
	}
	adapter := &chainAuditFixture{respond: func(id string, packet BusinessChainPacket) string {
		if len(packet.References) < 5 {
			return chainProgressReply(id, "unknown", EvidenceRequest{Kind: "source", FilePath: fmt.Sprintf("layer%d.java", len(packet.References)-1), Line: 1, EndLine: 1})
		}
		return chainFixtureReply(id, "no_issue_observed", nil)
	}}
	result := RunBusinessChainAudits(context.Background(), adapter, input)[0]
	if result.Status != "completed" || adapter.calls != 4 || lookups != 3 || len(result.RemainingRequests) != 0 || len(result.Findings) != 0 {
		t.Fatalf("productive third lookup did not close: %+v calls=%d lookups=%d", result, adapter.calls, lookups)
	}
}

func TestBusinessChainUnknownReceivesOneActionablePlanRepair(t *testing.T) {
	input := chainFixtureInput()
	lookups := 0
	input.ResolveFindingEvidence = func(_ context.Context, _ FindingInput, requests []EvidenceRequest) EvidenceLookupResult {
		lookups++
		if len(requests) != 1 || requests[0].FilePath != "policy.java" {
			t.Fatal(requests)
		}
		return EvidenceLookupResult{Complete: true, References: []RepositorySourceReference{{FilePath: "policy.java", Line: 1, EndLine: 1, Code: "requireOwner(actor, object);"}}}
	}
	adapter := &chainProgressFixture{}
	adapter.respond = func(id string, packet BusinessChainPacket) string {
		if adapter.calls == 1 {
			return chainFixtureReply(id, "unknown", nil)
		}
		if len(packet.References) == 2 {
			if !strings.Contains(adapter.messages[len(adapter.messages)-1][1].Content, "unknown_evidence_plan") {
				t.Fatal("missing-source unknown was not repaired as a retrieval plan")
			}
			return chainProgressReply(id, "unknown", EvidenceRequest{Kind: "policy", FilePath: "policy.java", Line: 1})
		}
		return chainFixtureReply(id, "no_issue_observed", nil)
	}
	result := RunBusinessChainAudits(context.Background(), adapter, input)[0]
	if result.Status != "completed" || result.PlanRepairs != 1 || result.Repairs != 0 || adapter.calls != 3 || lookups != 1 {
		t.Fatalf("local unknown exited before plan repair: %+v calls=%d lookups=%d", result, adapter.calls, lookups)
	}
}

func TestBusinessChainExternalUnknownRemainsIncompleteAfterPlanRepair(t *testing.T) {
	input := chainFixtureInput()
	lookups := 0
	input.ResolveFindingEvidence = func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult {
		lookups++
		return EvidenceLookupResult{Complete: true}
	}
	adapter := &chainAuditFixture{respond: func(id string, _ BusinessChainPacket) string {
		return strings.ReplaceAll(chainFixtureReply(id, "unknown", nil), "已核对测试源码范围", "运行时租户数据库连接配置未包含在扫描源码中")
	}}
	result := RunBusinessChainAudits(context.Background(), adapter, input)[0]
	if result.Status == "completed" || result.PlanRepairs != 1 || adapter.calls != 2 || lookups != 0 || len(result.Findings) != 0 || !containsChainString(result.Gaps, "unclosed_business_checks") {
		t.Fatalf("external unknown coerced into a verdict or retried unboundedly: %+v calls=%d lookups=%d", result, adapter.calls, lookups)
	}
}

func TestBusinessChainFailedPlanRepairPreservesValidUnknownChecks(t *testing.T) {
	input := chainFixtureInput()
	input.ResolveFindingEvidence = func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult {
		t.Fatal("invalid plan must not reach retrieval")
		return EvidenceLookupResult{}
	}
	adapter := &chainAuditFixture{}
	adapter.respond = func(id string, _ BusinessChainPacket) string {
		if adapter.calls == 1 {
			return chainFixtureReply(id, "unknown", nil)
		}
		return `{"job_id":"wrong-job","checks":[]}`
	}
	result := RunBusinessChainAudits(context.Background(), adapter, input)[0]
	if result.Status == "completed" || adapter.calls != 2 || !businessChainHasUnknown(result.Checks) || !containsChainString(result.Gaps, "invalid_chain_response") {
		t.Fatalf("failed retrieval plan erased the last valid unknown checks: %+v", result)
	}
}

func TestBusinessChainDuplicateSourceStopsWithoutSpendingRoundBudget(t *testing.T) {
	input := chainFixtureInput()
	lookups := 0
	input.ResolveFindingEvidence = func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult {
		lookups++
		return EvidenceLookupResult{Complete: true, References: []RepositorySourceReference{{FilePath: "entry.java", Line: 1, EndLine: 2, Code: "return service.read(key);\n}"}}}
	}
	adapter := &chainAuditFixture{respond: func(id string, _ BusinessChainPacket) string {
		return chainProgressReply(id, "unknown", EvidenceRequest{Kind: "source", FilePath: "entry.java", Line: 1, EndLine: 2})
	}}
	result := RunBusinessChainAudits(context.Background(), adapter, input)[0]
	if adapter.calls != 1 || lookups != 1 || result.Status == "completed" || !containsChainString(result.Gaps, "no_new_chain_source") || result.RecoverySteps[0].AddedReferences != 0 || len(result.RemainingRequests) != 1 {
		t.Fatalf("duplicate source counted as progress: %+v calls=%d lookups=%d", result, adapter.calls, lookups)
	}
}

func TestBusinessChainRoundBudgetKeepsFinalRetrievalTargets(t *testing.T) {
	input := chainFixtureInput()
	lookups := 0
	input.ResolveFindingEvidence = func(_ context.Context, _ FindingInput, requests []EvidenceRequest) EvidenceLookupResult {
		lookups++
		return EvidenceLookupResult{Complete: true, References: []RepositorySourceReference{{FilePath: requests[0].FilePath, Line: 1, EndLine: 1, Code: "requireOwner(actor, object);"}}}
	}
	adapter := &chainProgressFixture{}
	adapter.respond = func(id string, _ BusinessChainPacket) string {
		return chainProgressReply(id, "unknown", EvidenceRequest{Kind: "source", FilePath: fmt.Sprintf("layer%d.java", adapter.calls), Line: 1})
	}
	result := RunBusinessChainAudits(context.Background(), adapter, input)[0]
	if adapter.calls != businessChainMaxRounds || lookups != businessChainMaxRounds-1 || result.Status == "completed" || !containsChainString(result.Gaps, "chain_round_limit") || len(result.RemainingRequests) != 1 || result.RemainingRequests[0].FilePath != fmt.Sprintf("layer%d.java", businessChainMaxRounds) {
		t.Fatalf("productive lookup exceeded budget or lost remaining source: %+v calls=%d lookups=%d", result, adapter.calls, lookups)
	}
	instruction := adapter.messages[len(adapter.messages)-1][0].Content
	if !strings.Contains(instruction, "FINAL AUDIT ROUND") || strings.Contains(instruction, "Do not return evidence_requests") {
		t.Fatal("final round suppressed missing-source diagnostics")
	}
}

func TestBusinessChainRepairCallsShareTotalRequestBudget(t *testing.T) {
	input := chainFixtureInput()
	lookups := 0
	input.ResolveFindingEvidence = func(_ context.Context, _ FindingInput, requests []EvidenceRequest) EvidenceLookupResult {
		lookups++
		return EvidenceLookupResult{Complete: true, References: []RepositorySourceReference{{FilePath: requests[0].FilePath, Line: 1, EndLine: 1, Code: "requireOwner(actor, object);"}}}
	}
	adapter := &chainAuditFixture{}
	adapter.respond = func(id string, _ BusinessChainPacket) string {
		if adapter.calls%2 != 0 {
			return `{"job_id":"wrong-job","checks":[]}`
		}
		return chainProgressReply(id, "unknown", EvidenceRequest{Kind: "source", FilePath: fmt.Sprintf("layer%d.java", adapter.calls), Line: 1})
	}
	result := RunBusinessChainAudits(context.Background(), adapter, input)[0]
	// Every round spends one invalid answer and one repair from the shared budget.
	rounds := businessChainMaxCalls / 2
	if adapter.calls != businessChainMaxCalls || lookups != rounds-1 || result.Repairs != rounds || result.Status == "completed" || !containsChainString(result.Gaps, "chain_request_budget") || len(result.RemainingRequests) != 1 {
		t.Fatalf("repairs escaped the shared request budget: %+v calls=%d lookups=%d", result, adapter.calls, lookups)
	}
}

func TestBusinessChainWarningSeparatesActualIncompleteReasons(t *testing.T) {
	var results []BusinessChainResult
	for _, gap := range []string{"chain_round_limit", "chain_request_budget", "unclosed_business_checks", "no_new_chain_source", "chain_output_truncated", "invalid_chain_response", "chain_plan_provider_timeout"} {
		results = append(results, BusinessChainResult{Status: "incomplete", Gaps: []string{"outside_scan_selection:absent.java", gap}})
	}
	results = append(results, BusinessChainResult{Status: "completed", Gaps: []string{"provider_error"}})
	counts, summary := businessChainIncompleteSummary(results)
	for _, kind := range []string{"round_limit", "request_budget", "unclosed", "no_new", "output", "contract", "request"} {
		if counts[kind] != 1 {
			t.Fatalf("actual incomplete reasons were conflated: %+v %s", counts, summary)
		}
	}
	adapter := &chainAuditFixture{respond: func(id string, _ BusinessChainPacket) string { return chainFixtureReply(id, "unknown", nil) }}
	output, err := (&ScannerAgent{llm: adapter}).Execute(context.Background(), chainFixtureInput())
	if err != nil || output == nil {
		t.Fatal(err)
	}
	reasons := strings.Join(agentOutputPartialReasons(output), "；")
	if !strings.Contains(reasons, "补证计划或外部事实尚未闭合=1") || !strings.Contains(reasons, "未知检查=1") || strings.Contains(reasons, "模型请求执行失败") {
		t.Fatalf("warning misreported a source unknown as a request failure: %s", reasons)
	}
}
