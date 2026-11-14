package ai

import (
	"context"
	"fmt"
	"testing"
)

func TestDiscoveryReadsActualSourceBeforeBusinessChainReevaluation(t *testing.T) {
	input := chainFixtureInput()
	discovery := EvidenceRequest{Kind: "search_schema", Symbol: "eb_activity_style"}
	target := EvidenceRequest{Kind: "source", FilePath: "schema.sql", Symbol: "eb_activity_style", Line: 28, EndLine: 28}
	lookups := 0
	input.ResolveFindingEvidence = func(_ context.Context, _ FindingInput, requests []EvidenceRequest) EvidenceLookupResult {
		lookups++
		if len(requests) != 1 {
			t.Fatal(requests)
		}
		switch lookups {
		case 1:
			if requests[0] != discovery {
				t.Fatal(requests)
			}
			return EvidenceLookupResult{RequestStatuses: []EvidenceRequestStatus{{Request: discovery, Status: "inventoried", Targets: []EvidenceRequest{target}}}}
		case 2:
			if requests[0] != target {
				t.Fatalf("host source coordinates lost: %+v", requests)
			}
			return EvidenceLookupResult{Complete: true, References: []RepositorySourceReference{{FilePath: target.FilePath, Line: 28, EndLine: 28, Code: "CREATE UNIQUE INDEX activity_key ON eb_activity_style(activity_id);"}}, RequestStatuses: []EvidenceRequestStatus{{Request: target, Status: "supplied"}}}
		default:
			t.Fatal("inventory caused another round of retrieval")
			return EvidenceLookupResult{}
		}
	}
	llm := &chainContractLLM{reply: func(_ context.Context, messages []Message, call int) string {
		d, _ := incrementalReply(messages)
		if call == 1 {
			d.Checks[0].Status = "unknown"
			d.Requests = []EvidenceRequest{discovery}
		} else if lookups != 2 {
			t.Fatal("model called with inventory instead of source")
		}
		return encodedChain(d)
	}}
	result := RunBusinessChainAudits(context.Background(), llm, input)[0]
	if result.Status != "completed" || result.Calls != 2 || lookups != 2 || len(result.RecoverySteps) != 1 || len(result.RecoverySteps[0].Requests) != 2 || len(result.RecoverySteps[0].RequestStatuses) != 2 {
		t.Fatalf("discovery handoff failed: %+v", result)
	}
}

func TestDiscoveryDoesNotFollowAlternativeOrInventSource(t *testing.T) {
	target := EvidenceRequest{Kind: "source", FilePath: "policy.java", Line: 1, EndLine: 2}
	for _, status := range []EvidenceRequestStatus{
		{Status: "not_found", Alternatives: []EvidenceRequest{target}, Targets: []EvidenceRequest{target}},
		{Status: "inventoried", Targets: []EvidenceRequest{{Kind: "search_files", FilePath: target.FilePath}}},
		{Status: "inventoried", Targets: []EvidenceRequest{{Kind: "source", FilePath: target.FilePath, Line: 8, EndLine: 2}}},
		{Status: "inventoried", Targets: []EvidenceRequest{{Kind: "source", FilePath: target.FilePath, EndLine: 2}}},
	} {
		lookup := EvidenceLookupResult{RequestStatuses: []EvidenceRequestStatus{status}}
		out, requests := resolveDiscoveredEvidence(context.Background(), FindingInput{}, lookup, func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult {
			t.Fatal("non-exact source was followed")
			return EvidenceLookupResult{}
		})
		if len(requests) != 0 || out.Complete {
			t.Fatalf("inventory treated as source: %+v", out)
		}
	}
}

func TestDiscoverySourceDoesNotCloseUnknownBusinessChecks(t *testing.T) {
	input := chainFixtureInput()
	discovery := EvidenceRequest{Kind: "search_files", Symbol: "policy"}
	target := EvidenceRequest{Kind: "source", FilePath: "policy.java", Line: 1, EndLine: 1}
	input.ResolveFindingEvidence = func(_ context.Context, _ FindingInput, requests []EvidenceRequest) EvidenceLookupResult {
		if requests[0] == discovery {
			return EvidenceLookupResult{RequestStatuses: []EvidenceRequestStatus{{Request: discovery, Status: "inventoried", Targets: []EvidenceRequest{target}}}}
		}
		return EvidenceLookupResult{Complete: true, References: []RepositorySourceReference{{FilePath: target.FilePath, Line: 1, EndLine: 1, Code: "return runtimePolicy();"}}}
	}
	llm := &chainContractLLM{reply: func(_ context.Context, messages []Message, call int) string {
		d, _ := incrementalReply(messages)
		for i := range d.Checks {
			d.Checks[i].Status = "unknown"
			d.Checks[i].Reason = "runtime policy remains unavailable"
		}
		if call == 1 {
			d.Requests = []EvidenceRequest{discovery}
		}
		return encodedChain(d)
	}}
	result := RunBusinessChainAudits(context.Background(), llm, input)[0]
	if result.Status != "incomplete" || !businessChainHasUnknown(result.Checks) || len(result.Findings) != 0 || !containsChainString(result.Gaps, "unclosed_business_checks") {
		t.Fatalf("retrieval success manufactured an audit conclusion: %+v", result)
	}
}

func TestDiscoveryPreservesPartialInventoriesAndLookupFailures(t *testing.T) {
	target := EvidenceRequest{Kind: "source", FilePath: "schema.sql", Line: 1, EndLine: 2}
	for _, mode := range []string{"partial_inventory", "source_failure", "independent_failure", "continuation"} {
		t.Run(mode, func(t *testing.T) {
			lookup := EvidenceLookupResult{RequestStatuses: []EvidenceRequestStatus{{Status: "inventoried", Targets: []EvidenceRequest{target}}}}
			follow := EvidenceLookupResult{Complete: true}
			switch mode {
			case "partial_inventory":
				lookup.Missing = []string{"inventory_partial"}
				lookup.RequestStatuses[0].Status = "partial"
			case "source_failure":
				follow.Complete = false
				follow.Missing = []string{"source_not_in_scan:schema.sql"}
			case "independent_failure":
				lookup.RequestStatuses = append(lookup.RequestStatuses, EvidenceRequestStatus{Status: "external"})
			case "continuation":
				follow.Complete = false
				follow.Continuations = []EvidenceRequest{target}
			}
			out, requests := resolveDiscoveredEvidence(context.Background(), FindingInput{}, lookup, func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult { return follow })
			if len(requests) != 1 || out.Complete || len(out.Missing) != len(lookup.Missing)+len(follow.Missing) || len(out.Continuations) != len(follow.Continuations) {
				t.Fatalf("unresolved source gap erased: %+v", out)
			}
		})
	}
}

func TestDiscoveryBoundsSourceReadsAndRetainsRemainder(t *testing.T) {
	var targets []EvidenceRequest
	for i := 0; i < 30; i++ {
		targets = append(targets, EvidenceRequest{Kind: "source", FilePath: fmt.Sprintf("%d.java", i), Line: 1, EndLine: 2})
	}
	lookup := EvidenceLookupResult{RequestStatuses: []EvidenceRequestStatus{{Status: "inventoried", Targets: targets}}}
	calls := 0
	out, requests := resolveDiscoveredEvidence(context.Background(), FindingInput{}, lookup, func(_ context.Context, _ FindingInput, requests []EvidenceRequest) EvidenceLookupResult {
		calls++
		if len(requests) != 24 {
			t.Fatal("unbounded discovery source request")
		}
		return EvidenceLookupResult{Complete: true}
	})
	if calls != 1 || len(requests) != 24 || out.Complete || len(out.Continuations) != 6 || out.Continuations[0] != targets[24] {
		t.Fatalf("unbounded or lost discovery targets: %+v", out)
	}
}
