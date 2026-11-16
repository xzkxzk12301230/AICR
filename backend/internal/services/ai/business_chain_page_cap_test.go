package ai

import (
	"context"
	"testing"
)

func TestDropPageCappedChainSourceEndsOutstandingWindowsForCappedFile(t *testing.T) {
	gaps := []string{"source_window:big.php|61|120", "source_window:big.php|121|180", "source_window:other.php|1|60", "chain_navigation_window"}
	continuations := []EvidenceRequest{{Kind: "source", FilePath: "big.php", Line: 181, EndLine: 240}, {Kind: "source", FilePath: "other.php", Line: 61, EndLine: 120}}
	gotGaps, gotContinuations := dropPageCappedChainSource([]string{"lookup_page_cap:big.php"}, gaps, continuations)
	want := []string{"source_window:other.php|1|60", "chain_navigation_window", BusinessChainPageCapPrefix + "big.php"}
	if len(gotGaps) != len(want) {
		t.Fatalf("gaps = %v, want %v", gotGaps, want)
	}
	for i := range want {
		if gotGaps[i] != want[i] {
			t.Fatalf("gaps = %v, want %v", gotGaps, want)
		}
	}
	if len(gotContinuations) != 1 || gotContinuations[0].FilePath != "other.php" {
		t.Fatalf("capped continuations survived: %+v", gotContinuations)
	}
	if hasOutstandingChainSource(BusinessChainPacket{Gaps: []string{BusinessChainPageCapPrefix + "big.php"}}) {
		t.Fatal("a capped file must not be treated as forever-outstanding source")
	}
	if g, c := dropPageCappedChainSource(nil, gaps, continuations); len(g) != len(gaps) || len(c) != len(continuations) {
		t.Fatal("no cap must leave source windows untouched")
	}
	if code := businessChainDetailKind(BusinessChainPageCapPrefix + "big.php"); code != "source_window_capped" {
		t.Fatalf("capped marker classified as %q", code)
	}
	if code := businessChainDetailKind("lookup_page_cap:big.php"); code != "lookup_page_cap" {
		t.Fatalf("page cap classified as %q", code)
	}
}

func TestExternalDDLMissingIsExternalEvidenceNotNoNewSource(t *testing.T) {
	missing := "external_evidence_required:database_constraint:eb_store_order"
	if code := businessChainDetailKind(missing); code != "external_evidence_required" {
		t.Fatalf("external DDL miss classified as %q", code)
	}
	if !businessChainMissingAllExternal([]string{missing}) || businessChainMissingAllExternal([]string{missing, "local_lookup_unresolved:x"}) || businessChainMissingAllExternal(nil) {
		t.Fatal("external-only detection is wrong")
	}
	if failure := classifyAuditFailure([]string{missing}); failure == nil || failure.Kind != "external_evidence" {
		t.Fatalf("external DDL miss failure = %+v", failure)
	}

	input := chainFixtureInput()
	lookups := 0
	input.ResolveFindingEvidence = func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult {
		lookups++
		return EvidenceLookupResult{Complete: false, Missing: []string{missing}}
	}
	llm := &chainAuditFixture{respond: func(id string, _ BusinessChainPacket) string {
		return chainProgressReply(id, "unknown", EvidenceRequest{Kind: "database_constraint", Symbol: "eb_store_order"})
	}}
	got := RunBusinessChainAudits(context.Background(), llm, input)[0]
	if got.Status == "completed" || containsChainString(got.Gaps, "no_new_chain_source") || !containsChainString(got.Gaps, "chain_external_evidence_required") || got.NextAction != "supply_external_evidence" {
		t.Fatalf("external DDL miss counted as no new local source: lookups=%d %+v", lookups, got)
	}
	if reason := businessChainPrimaryReason(got); reason != "external_evidence" {
		t.Fatalf("primary reason = %q", reason)
	}
}
