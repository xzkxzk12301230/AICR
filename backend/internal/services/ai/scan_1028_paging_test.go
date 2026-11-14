package ai

import (
	"context"
	"strings"
	"testing"
)

func TestScan1028PartialSourceDrainsOnlyUnreadPages(t *testing.T) {
	first := RepositorySourceReference{FilePath: "Invoice.vue", Line: 1, EndLine: 1, Code: "known();"}
	old := EvidenceRequest{Kind: "source", FilePath: first.FilePath, Line: 1, EndLine: 1}
	next := EvidenceRequest{Kind: "source", FilePath: first.FilePath, Line: 2, EndLine: 2}
	lookup := EvidenceLookupResult{References: []RepositorySourceReference{first}, Continuations: []EvidenceRequest{next}, Missing: []string{"lookup_reference_window"},
		RequestStatuses: []EvidenceRequestStatus{{Request: EvidenceRequest{Kind: "source", FilePath: first.FilePath}, Status: "partial", Targets: []EvidenceRequest{old, next}, Missing: []string{"lookup_reference_window"}}}}
	calls := 0
	out, requests := resolveDiscoveredEvidence(context.Background(), FindingInput{}, lookup, func(_ context.Context, _ FindingInput, queries []EvidenceRequest) EvidenceLookupResult {
		calls++
		if len(queries) != 1 || queries[0] != next {
			t.Fatalf("re-read delivered source instead of continuation: %+v", queries)
		}
		return EvidenceLookupResult{Complete: true, References: []RepositorySourceReference{{FilePath: first.FilePath, Line: 2, EndLine: 2, Code: "newSource();"}}, RequestStatuses: []EvidenceRequestStatus{{Request: next, Status: "supplied", Targets: []EvidenceRequest{next}}}}
	})
	if calls != 1 || len(requests) != 1 || !out.Complete || len(out.Missing) != 0 {
		t.Fatalf("continuation not closed: %+v", out)
	}
}

func TestScan1028RepeatedReferencesDoNotExhaustLocalReadBudget(t *testing.T) {
	code := strings.Repeat("source_value ", 8000)
	for EstimateTextTokens(code) < 25000 {
		code += code
	}
	if EstimateTextTokens(code) >= 48000 {
		t.Fatal("test source exceeds budget")
	}
	ref := RepositorySourceReference{FilePath: "Service.java", Line: 1, EndLine: 1, Code: code}
	next := EvidenceRequest{Kind: "source", FilePath: ref.FilePath, Line: 2, EndLine: 2}
	lookup := EvidenceLookupResult{References: []RepositorySourceReference{ref}, RequestedReferences: []RepositorySourceReference{ref}, Continuations: []EvidenceRequest{next}}
	calls := 0
	_, _ = drainEvidencePages(context.Background(), FindingInput{}, lookup, nil, func(_ context.Context, _ FindingInput, requests []EvidenceRequest) EvidenceLookupResult {
		calls++
		return EvidenceLookupResult{Complete: true, References: []RepositorySourceReference{{FilePath: ref.FilePath, Line: 2, EndLine: 2, Code: "newSource();"}}}
	})
	if calls != 1 {
		t.Fatalf("duplicate source spent local token window: %d reads", calls)
	}
}

func TestScan1028PartialInventoryStillFollowsDiscoveredTargets(t *testing.T) {
	target := EvidenceRequest{Kind: "source", FilePath: "schema.sql", Line: 10, EndLine: 12}
	statuses := []EvidenceRequestStatus{{Request: EvidenceRequest{Kind: "search_schema", Symbol: "invoice"}, Status: "partial", Targets: []EvidenceRequest{target}, Missing: []string{"inventory_partial"}}}
	if got := discoveredEvidenceSourceRequests(statuses); len(got) != 1 || got[0] != target {
		t.Fatal("partial inventory lost exact source target", got)
	}
	lookup := EvidenceLookupResult{References: []RepositorySourceReference{{FilePath: target.FilePath, Line: 10, EndLine: 12, Code: "CREATE TABLE invoice (\nid int\n);"}}, RequestStatuses: statuses, Missing: []string{"inventory_partial"}}
	out, _ := resolveDiscoveredEvidence(context.Background(), FindingInput{}, lookup, func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult {
		t.Fatal("already delivered discovery target re-read")
		return EvidenceLookupResult{}
	})
	if out.Complete || len(out.Missing) == 0 {
		t.Fatal("partial inventory was promoted to complete")
	}
}
