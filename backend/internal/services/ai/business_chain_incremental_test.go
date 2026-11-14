package ai

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func incrementalReply(messages []Message) (businessChainDecision, []string) {
	var p struct {
		Contract   businessChainDecision `json:"output_contract"`
		Dimensions []string              `json:"requested_dimensions"`
		Packet     BusinessChainPacket   `json:"packet"`
	}
	_ = json.Unmarshal([]byte(messages[1].Content), &p)
	for i := range p.Contract.Checks {
		p.Contract.Checks[i].Status = "no_issue_observed"
		p.Contract.Checks[i].Reason = "bounded observation from supplied operation"
		p.Contract.Checks[i].Evidence = []FindingChainNode{{EvidenceID: p.Packet.References[0].EvidenceID}}
	}
	return p.Contract, p.Dimensions
}

func encodedChain(d businessChainDecision) string { raw, _ := json.Marshal(d); return string(raw) }

func TestEvidenceIDsBindExactImmutableSourceAndRejectConflicts(t *testing.T) {
	ref := RepositorySourceReference{FilePath: "a.java", Line: 20, EndLine: 21, Code: "checkOwner();\nwrite();"}
	refs := []RepositorySourceReference{ref}
	view := numberedSourceReferences(refs)
	if view[0].EvidenceID == "" || refs[0].EvidenceID != "" || refs[0].Code != ref.Code {
		t.Fatal("presentation mutated source")
	}
	n := FindingChainNode{EvidenceID: view[0].EvidenceID, EvidenceOffset: 1, Role: "effect"}
	if !resolveEvidenceNode(&n, refs) || n.FilePath != ref.FilePath || n.Line != 21 || n.Evidence != "write();" {
		t.Fatalf("ID did not reconstruct source: %+v", n)
	}
	for _, bad := range []FindingChainNode{
		{EvidenceID: "invented"}, {EvidenceID: n.EvidenceID, EvidenceOffset: 2},
		{EvidenceID: n.EvidenceID, EvidenceOffset: -1}, {EvidenceID: n.EvidenceID, FilePath: "b.java"},
		{EvidenceID: n.EvidenceID, Line: 999}, {EvidenceID: n.EvidenceID, Evidence: "fake();"},
	} {
		if resolveEvidenceNode(&bad, refs) {
			t.Fatalf("invalid ID accepted: %+v", bad)
		}
	}
	changed := ref
	changed.Code = "changed();"
	if resolveEvidenceNode(&n, []RepositorySourceReference{changed}) {
		t.Fatal("stale ID accepted")
	}
	d := findingVerificationDecision{VerificationStatus: "confirmed", ChainNodes: []FindingChainNode{{EvidenceID: "invented", FilePath: ref.FilePath, Line: 20, Evidence: "checkOwner();"}}}
	if len(confirmationContractErrors(FindingInput{RepositoryEvidence: &RepositoryEvidence{References: refs}}, d)) == 0 {
		t.Fatal("invalid ID bypassed independent verification")
	}
}

func TestIncrementalRepairOnlyRequestsFailedDimension(t *testing.T) {
	l := &chainContractLLM{reply: func(_ context.Context, messages []Message, call int) string {
		d, dims := incrementalReply(messages)
		if call == 1 {
			d.Checks[2].Evidence[0].EvidenceID = "unknown"
		} else if len(dims) != 1 || dims[0] != "amount_integrity" {
			t.Fatalf("repeated valid checks: %v", dims)
		}
		return encodedChain(d)
	}}
	got := RunBusinessChainAudits(context.Background(), l, chainFixtureInput())[0]
	if got.Status != "completed" || got.Calls != 2 || len(got.Checks) != 6 {
		t.Fatalf("incremental repair failed: %+v", got)
	}
}

func TestIncrementalUnknownAnswerDoesNotCreateFalseContradiction(t *testing.T) {
	var unknown BusinessChainCheck
	l := &chainContractLLM{reply: func(_ context.Context, messages []Message, call int) string {
		d, _ := incrementalReply(messages)
		switch call {
		case 1:
			unknown = d.Checks[0]
			d.Checks[0].Status = "unknown"
			d.Checks[5].Evidence[0].EvidenceID = "invalid"
		case 2:
			// Models sometimes repeat a prior unknown alongside the requested
			// failed dimension. It now has an exact source-backed answer.
			d.Checks = append(d.Checks, unknown)
		default:
			t.Fatal("unknown-to-decided transition consumed an extra model call")
		}
		return encodedChain(d)
	}}
	got := RunBusinessChainAudits(context.Background(), l, chainFixtureInput())[0]
	if got.Status != "completed" || got.Calls != 2 || businessChainHasUnknown(got.Checks) {
		t.Fatalf("resolved uncertainty treated as contradictory: %+v", got)
	}
}

func TestIncrementalNewUnknownReopensPriorObservation(t *testing.T) {
	refs := []RepositorySourceReference{{FilePath: "a.java", Line: 1, EndLine: 1, Code: "read();"}}
	prior := businessChainDecision{JobID: "job", Checks: []BusinessChainCheck{{Dimension: "object_ownership", Status: "no_issue_observed", Reason: "bounded observation", Evidence: []FindingChainNode{{FilePath: "a.java", Line: 1, Evidence: "read();"}}}}}
	next := businessChainDecision{JobID: "job", Checks: []BusinessChainCheck{{Dimension: "object_ownership", Status: "unknown", Reason: "caller missing"}}}
	got := mergeValidBusinessChecks(prior, next, refs)
	if len(got.Checks) != 1 || got.Checks[0].Status != "unknown" || got.Checks[0].Reason != "caller missing" {
		t.Fatalf("new uncertainty lost: %+v", got)
	}
}

func TestStalledPairedContractRepairNarrowsToOneDimension(t *testing.T) {
	l := &chainContractLLM{reply: func(_ context.Context, messages []Message, call int) string {
		d, dims := incrementalReply(messages)
		if call <= 2 {
			for i := 0; i < 2; i++ {
				d.Checks[i].Evidence[0].EvidenceID = "invalid"
			}
		} else if len(dims) != 1 {
			t.Fatalf("stalled paired repair did not narrow: %v", dims)
		}
		return encodedChain(d)
	}}
	got := RunBusinessChainAudits(context.Background(), l, chainFixtureInput())[0]
	if got.Status != "completed" || got.Calls != 4 || got.Repairs != 3 {
		t.Fatalf("single-dimension repair was starved: %+v", got)
	}
}

func TestTruncationSplitsWithoutTrustingPartialReply(t *testing.T) {
	l := &chainContractLLM{reply: func(ctx context.Context, messages []Message, call int) string {
		d, dims := incrementalReply(messages)
		if call <= 2 {
			if call == 2 && len(dims) != 2 {
				t.Fatal("truncation did not split")
			}
			markCompletionTruncated(ctx)
			return encodedChain(d) // even syntactically valid truncated output is unusable
		}
		if len(dims) != 1 {
			t.Fatalf("repeated truncation did not split to one: %v", dims)
		}
		return encodedChain(d)
	}}
	got := RunBusinessChainAudits(context.Background(), l, chainFixtureInput())[0]
	if got.Status != "completed" || got.Calls != 8 || got.ProviderCalls != 8 {
		t.Fatalf("split failed/unbounded: %+v", got)
	}
}

func cloneChainState(t *testing.T, s BusinessChainState) BusinessChainState {
	t.Helper()
	raw, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	var out BusinessChainState
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestBusinessChainResumesPartialChecksAndSpentBudget(t *testing.T) {
	input := chainFixtureInput()
	input.BusinessChainJobs[0].SourceFingerprint = "snapshot-A"
	ctx, cancel := context.WithCancel(context.Background())
	var saved BusinessChainState
	input.SaveBusinessChainState = func(s BusinessChainState) error { saved = cloneChainState(t, s); return nil }
	l := &chainContractLLM{reply: func(_ context.Context, messages []Message, _ int) string {
		d, _ := incrementalReply(messages)
		d.Checks = d.Checks[:4]
		cancel()
		return encodedChain(d)
	}}
	first := RunBusinessChainAudits(ctx, l, input)[0]
	if first.Status == "completed" || len(saved.Working.Checks) != 4 || saved.Result.Calls != 1 {
		t.Fatalf("partial progress lost: %+v", saved)
	}
	input.BusinessChainStates = map[string]BusinessChainState{"test-chain": saved}
	l = &chainContractLLM{reply: func(_ context.Context, messages []Message, _ int) string {
		d, dims := incrementalReply(messages)
		if len(dims) != 2 {
			t.Fatalf("resume repeated completed dimensions: %v", dims)
		}
		return encodedChain(d)
	}}
	got := RunBusinessChainAudits(context.Background(), l, input)[0]
	if got.Status != "completed" || l.calls != 1 || got.Calls != 2 || got.ProviderCalls != 2 {
		t.Fatalf("resume reset budget: %+v", got)
	}
	// Changed policy/source cannot reuse even completed checkpoints.
	for _, change := range []string{"source", "policy"} {
		stale := saved
		if change == "source" {
			stale.SourceFingerprint = "other"
		} else {
			stale.Policy = "old"
		}
		input.BusinessChainStates["test-chain"] = stale
		l = &chainContractLLM{reply: func(_ context.Context, messages []Message, _ int) string {
			d, dims := incrementalReply(messages)
			if len(dims) != 6 {
				t.Fatal("stale checks reused")
			}
			return encodedChain(d)
		}}
		got = RunBusinessChainAudits(context.Background(), l, input)[0]
		if got.Calls != 1 || got.Status != "completed" {
			t.Fatal(got)
		}
	}
}

func TestBusinessChainCheckpointFailurePreventsSendingAndBudgetReset(t *testing.T) {
	input := chainFixtureInput()
	l := &chainContractLLM{reply: func(context.Context, []Message, int) string {
		t.Fatal("request sent without durable budget")
		return ""
	}}
	input.SaveBusinessChainState = func(BusinessChainState) error { return errors.New("disk unavailable") }
	got := RunBusinessChainAudits(context.Background(), l, input)[0]
	if got.Status != "incomplete" || got.Failure == nil || got.Failure.Kind != "checkpoint" || l.calls != 0 {
		t.Fatal(got)
	}
	input.SaveBusinessChainState = nil
	input.BusinessChainStates = map[string]BusinessChainState{"test-chain": {Policy: BusinessChainPolicy, Result: BusinessChainResult{JobID: "test-chain", Status: "incomplete", Calls: businessChainMaxCalls}}}
	got = RunBusinessChainAudits(context.Background(), l, input)[0]
	if got.Failure == nil || got.Failure.Kind != "budget_exhausted" || l.calls != 0 {
		t.Fatal(got)
	}
}

func TestBusinessChainProviderAttemptsHaveIndependentHardLimit(t *testing.T) {
	result := BusinessChainResult{ProviderCalls: businessChainMaxProviderCalls - 1}
	l := &chainContractLLM{reply: func(context.Context, []Message, int) string { return "ok" }}
	saves := 0
	a := &businessChainBudgetAdapter{LLMAdapter: l, result: &result, save: func() error { saves++; return nil }}
	if _, err := a.Chat(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Chat(context.Background(), nil); !errors.Is(err, errBusinessChainProviderBudget) || l.calls != 1 || saves != 1 {
		t.Fatal("physical attempt budget bypassed")
	}
}

func TestFreshSourceReopensPreviouslyDecidedDimensions(t *testing.T) {
	input := chainFixtureInput()
	lookups := 0
	input.ResolveFindingEvidence = func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult {
		lookups++
		return EvidenceLookupResult{Complete: true, References: []RepositorySourceReference{{FilePath: "policy.java", Line: 1, EndLine: 1, Code: "requireOwner();"}}}
	}
	l := &chainContractLLM{reply: func(_ context.Context, messages []Message, call int) string {
		d, dims := incrementalReply(messages)
		if call == 1 {
			d.Checks[0].Status = "unknown"
			d.Requests = []EvidenceRequest{{Kind: "source", FilePath: "policy.java"}}
		} else if len(dims) != 6 {
			t.Fatalf("new source did not invalidate observations: %v", dims)
		}
		return encodedChain(d)
	}}
	got := RunBusinessChainAudits(context.Background(), l, input)[0]
	if got.Status != "completed" || lookups != 1 || got.Calls != 2 {
		t.Fatal(got)
	}
}

func TestFailureClassificationDoesNotTreatMissingEvidenceAsSafe(t *testing.T) {
	for gap, kind := range map[string]string{"chain_output_truncated": "output_truncated", "invalid_check_contract": "contract", "runtime_configuration:actor": "external_evidence", "gateway_or_transport": "transport", "no_new_chain_source": "retrieval_stalled"} {
		f := classifyAuditFailure([]string{gap})
		if f == nil || f.Kind != kind || strings.Contains(f.NextAction, "safe") {
			t.Fatalf("%s: %+v", gap, f)
		}
	}
}

func TestBusinessChainResumesAfterLookupWithoutRepeatingIt(t *testing.T) {
	input := chainFixtureInput()
	ctx, cancel := context.WithCancel(context.Background())
	var saved BusinessChainState
	input.SaveBusinessChainState = func(s BusinessChainState) error {
		saved = cloneChainState(t, s)
		if s.Round == 1 {
			cancel()
		}
		return nil
	}
	lookups := 0
	input.ResolveFindingEvidence = func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult {
		lookups++
		return EvidenceLookupResult{Complete: true, References: []RepositorySourceReference{{FilePath: "extra.java", Line: 1, EndLine: 1, Code: "actualPolicy();"}}}
	}
	l := &chainContractLLM{reply: func(_ context.Context, messages []Message, _ int) string {
		d, _ := incrementalReply(messages)
		d.Checks[0].Status = "unknown"
		d.Requests = []EvidenceRequest{{Kind: "source", FilePath: "extra.java"}}
		return encodedChain(d)
	}}
	RunBusinessChainAudits(ctx, l, input)
	if lookups != 1 || saved.Round != 1 || len(saved.Packet.References) != 3 {
		t.Fatalf("retrieval checkpoint missing: %+v", saved)
	}
	input.BusinessChainStates = map[string]BusinessChainState{"test-chain": saved}
	input.SaveBusinessChainState = nil
	input.ResolveFindingEvidence = func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult {
		t.Fatal("completed lookup repeated")
		return EvidenceLookupResult{}
	}
	l = &chainContractLLM{reply: func(_ context.Context, messages []Message, _ int) string {
		if !strings.Contains(messages[1].Content, "actualPolicy();") {
			t.Fatal("checkpoint source not restored")
		}
		d, _ := incrementalReply(messages)
		return encodedChain(d)
	}}
	got := RunBusinessChainAudits(context.Background(), l, input)[0]
	if got.Status != "completed" || got.Calls != 2 {
		t.Fatal(got)
	}
}

func TestConflictingObservationReopensValidatedDimension(t *testing.T) {
	var prior BusinessChainCheck
	l := &chainContractLLM{reply: func(_ context.Context, messages []Message, call int) string {
		d, dims := incrementalReply(messages)
		switch call {
		case 1:
			prior = d.Checks[0]
			d.Checks = d.Checks[:5]
		case 2:
			prior.Status = "candidate"
			d.Checks = append(d.Checks, prior)
		case 3:
			if len(dims) != 1 || dims[0] != "object_ownership" {
				t.Fatal(dims)
			}
			d.Checks[0].Status = "candidate"
		default:
			t.Fatal("unbounded contradiction loop")
		}
		return encodedChain(d)
	}}
	got := RunBusinessChainAudits(context.Background(), l, chainFixtureInput())[0]
	if got.Status != "completed" || got.Calls != 3 || len(got.Findings) == 0 {
		t.Fatalf("contradiction was ignored: %+v", got)
	}
}

func TestBusinessChainTokenReservationIsAHardBound(t *testing.T) {
	result := BusinessChainResult{ReservedTokens: businessChainMaxReservedTokens}
	l := &chainContractLLM{reply: func(context.Context, []Message, int) string { t.Fatal("token bound ignored"); return "" }}
	a := &businessChainBudgetAdapter{LLMAdapter: l, result: &result, save: func() error { return nil }}
	if _, err := a.Chat(context.Background(), []Message{{Role: "user", Content: "audit"}}); !errors.Is(err, errBusinessChainTokenBudget) || result.ProviderCalls != 0 {
		t.Fatal(err)
	}
	if isTransientLLMError(errors.New("checkpoint_write_failed: database connection reset")) {
		t.Fatal("checkpoint error retried as provider failure")
	}
}

func TestIDOnlyCandidateRetainsHostCoordinatesAndRemainsUnconfirmed(t *testing.T) {
	for _, bad := range []bool{false, true} {
		l := &chainContractLLM{reply: func(_ context.Context, messages []Message, _ int) string {
			d, _ := incrementalReply(messages)
			d.Checks[0].Status = "candidate"
			d.Findings = []FindingInput{{EvidenceID: d.Checks[0].Evidence[0].EvidenceID, Title: "candidate", Description: "source-backed hypothesis", Dimension: d.Checks[0].Dimension}}
			if bad {
				d.Findings[0].EvidenceID = "invented"
				d.Findings[0].FilePath = "entry.java"
				d.Findings[0].LineNumber = 1
				d.Findings[0].CodeSnippet = "return service.read(key);"
			}
			return encodedChain(d)
		}}
		got := RunBusinessChainAudits(context.Background(), l, chainFixtureInput())[0]
		if bad {
			if got.Status == "completed" || len(got.Findings) != 0 {
				t.Fatal("invalid finding ID accepted")
			}
		} else if got.Status != "completed" || len(got.Findings) != 1 || got.Findings[0].FilePath != "entry.java" || got.Findings[0].LineNumber != 1 || got.Findings[0].VerificationStatus != "needs_review" {
			t.Fatal(got)
		}
	}
}

func TestEmptyTruncatedReplySplitsBeforeTransportRetry(t *testing.T) {
	l := &chainContractLLM{reply: func(ctx context.Context, messages []Message, call int) string {
		d, dims := incrementalReply(messages)
		if call == 1 {
			markCompletionTruncated(ctx)
			return ""
		}
		if len(dims) > 2 {
			t.Fatal("empty truncation replayed full request")
		}
		return encodedChain(d)
	}}
	got := RunBusinessChainAudits(context.Background(), l, chainFixtureInput())[0]
	if got.Status != "completed" || got.Calls != 4 || got.ProviderCalls != 4 {
		t.Fatal(got)
	}
}

func TestRepairBudgetAndCheckpointFailuresRemainVisibleInSummary(t *testing.T) {
	for gap, expected := range map[string]string{"chain_repair_chain_token_budget": "request_budget", "chain_plan_chain_provider_request_budget": "request_budget", "chain_repair_checkpoint_write_failed": "checkpoint"} {
		counts, _ := businessChainIncompleteSummary([]BusinessChainResult{{Status: "incomplete", Gaps: []string{gap}}})
		if counts[expected] != 1 {
			t.Fatalf("%s misclassified: %v", gap, counts)
		}
	}
}
