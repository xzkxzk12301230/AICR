package ai

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestScan1026OriginalLineCitationIsExactAndRoundTrips(t *testing.T) {
	ref := RepositorySourceReference{FilePath: "ExportVCalendar.php", Line: 54, EndLine: 57, Code: "function execute() {\n\n    $resource->save();\n}"}
	refs := []RepositorySourceReference{ref}
	var node FindingChainNode
	raw := `{"evidence_id":"` + sourceEvidenceID(ref) + `","evidence_line":56,"role":"effect"}`
	if err := json.Unmarshal([]byte(raw), &node); err != nil {
		t.Fatal(err)
	}
	if !resolveEvidenceNode(&node, refs) || node.Line != 56 || node.EvidenceOffset != 2 || node.Evidence != "    $resource->save();" {
		t.Fatalf("original-line citation not resolved: %+v", node)
	}
	saved, _ := json.Marshal(node)
	var restored FindingChainNode
	_ = json.Unmarshal(saved, &restored)
	if !resolveEvidenceNode(&restored, refs) || !reflect.DeepEqual(node, restored) {
		t.Fatal("checkpoint round trip changed the citation")
	}
	f := FindingInput{EvidenceID: node.EvidenceID, EvidenceLine: 56}
	if !resolveFindingEvidenceID(&f, refs) || f.LineNumber != 56 || f.EvidenceOffset != 2 || f.CodeSnippet != node.Evidence {
		t.Fatalf("finding uses different source coordinates: %+v", f)
	}
	for _, bad := range []FindingChainNode{
		{EvidenceLine: 56},
		{EvidenceID: "invented", EvidenceLine: 56},
		{EvidenceID: node.EvidenceID, EvidenceLine: 53},
		{EvidenceID: node.EvidenceID, EvidenceLine: 58},
		{EvidenceID: node.EvidenceID, EvidenceLine: 56, EvidenceOffset: 1},
		{EvidenceID: node.EvidenceID, EvidenceLine: 56, FilePath: "Other.php"},
		{EvidenceID: node.EvidenceID, EvidenceLine: 56, Line: 57},
		{EvidenceID: node.EvidenceID, EvidenceLine: 56, Evidence: "authorize();"},
		// The logged legacy offset=63 must not be guessed to mean line 63.
		{EvidenceID: node.EvidenceID, EvidenceOffset: 63},
	} {
		if resolveEvidenceNode(&bad, refs) {
			t.Fatalf("conflicting/invalid citation accepted: %+v", bad)
		}
	}
	ref.Truncated = true
	if resolveEvidenceNode(&node, []RepositorySourceReference{ref}) {
		t.Fatal("truncated reference accepted")
	}
}

func TestScan1026IDOnlyRepairLocatesRangeWithoutInventingEvidence(t *testing.T) {
	ref := RepositorySourceReference{FilePath: "Service.php", Line: 54, EndLine: 57, Code: "execute();\n\nwrite();\nreturn;"}
	node := FindingChainNode{EvidenceID: sourceEvidenceID(ref), EvidenceOffset: 63}
	packet := &RepositoryEvidence{References: []RepositorySourceReference{ref}}
	hint := verificationSourceRepairInstruction(packet, findingVerificationDecision{ChainNodes: []FindingChainNode{node}})
	for _, expected := range []string{"evidence_line=54..57", "evidence_offset=0..3", "received evidence_line=0 evidence_offset=63", "not validated proof"} {
		if !strings.Contains(hint, expected) {
			t.Fatalf("ID-only repair omitted %q: %s", expected, hint)
		}
	}
	for _, citation := range []FindingChainNode{node, {EvidenceID: node.EvidenceID, EvidenceLine: 55}} {
		d := businessChainDecision{Checks: []BusinessChainCheck{{Dimension: "transaction_boundary", Status: "no_issue_observed", Reason: "model claim", Evidence: []FindingChainNode{citation}}}}
		normalizeBusinessChainDecision(&d, packet.References)
		issues := strings.Join(businessChainContractErrors(d, packet.References), "\n")
		if !strings.Contains(issues, "host_id_interval") || d.Checks[0].Status != "no_issue_observed" {
			t.Fatal("missing diagnostic or host rewrote the verdict", issues)
		}
		if strings.Contains(issues, "transaction_boundary:") == false {
			t.Fatal("blank or invalid source was accepted")
		}
	}
}

func TestScan1026SingleVerificationRecoversWithinOneInvocation(t *testing.T) {
	for _, stage := range []string{"analyzer", "confirmer"} {
		t.Run(stage, func(t *testing.T) {
			base := &greedyRunawayFixture{}
			adapter := &budgetedAdapter{base: base, budget: NewPromptBudget(250000, 8192)}
			ctx := WithLLMRequestMetadata(WithLLMTaskID(context.Background(), t.Name()), LLMRequestMetadata{Stage: stage, UnitID: "candidate", InputCount: 1})
			got, err, truncated := chatWithTransientRetryObserved(ctx, adapter, []Message{{Role: "user", Content: "unchanged source"}})
			if got != "complete" || err != nil || truncated || len(base.calls) != 4 || base.calls[3][1] != runawayResampleTemperature {
				t.Fatalf("verifier still requires an extra evidence round: %q %v %t %v", got, err, truncated, base.calls)
			}
		})
	}
}

func TestScan1026ImmediateRecoveryIsBoundedAndPreservesHostFailures(t *testing.T) {
	for _, abort := range []bool{false, true} {
		ctx := WithLLMRequestMetadata(WithLLMTaskID(context.Background(), t.Name()+map[bool]string{true: "abort", false: "exhaust"}[abort]), LLMRequestMetadata{Stage: "confirmer", UnitID: "candidate", InputCount: 1})
		adapter := &budgetedAdapter{base: &budgetRecoveryFixture{}, budget: NewPromptBudget(250000, 8192)}
		calls := 0
		_, err, truncated := chatWithCompletionRecoveryObserved(ctx, adapter, nil, func(ctx context.Context, _ LLMAdapter, _ []Message) (string, error) {
			calls++
			if abort && runawayResampleRequested(ctx) {
				return "", errBusinessChainTokenBudget
			}
			return "", errEmptyCompletionTruncated
		})
		if abort {
			if calls != 4 || !errors.Is(err, errBusinessChainTokenBudget) {
				t.Fatal("host failure was retried or hidden", calls, err)
			}
		} else if calls != 5 || err != nil || !truncated {
			t.Fatal("exhaustion became a conclusion or retries were unbounded", calls, err, truncated)
		}
	}
}

func TestScan1026BatchStillSplitsBeforeResampling(t *testing.T) {
	base := &greedyRunawayFixture{}
	adapter := &budgetedAdapter{base: base, budget: NewPromptBudget(250000, 8192)}
	ctx := WithLLMRequestMetadata(WithLLMTaskID(context.Background(), t.Name()), LLMRequestMetadata{Stage: "analyzer", UnitID: "batch", InputCount: 2})
	_, _, truncated := chatWithTransientRetryObserved(ctx, adapter, nil)
	if !truncated || len(base.calls) != 3 {
		t.Fatal("batch splitting replaced by resampling", base.calls)
	}
}

func TestScan1026ReportedInputSettlesReservationWithoutRefundingCache(t *testing.T) {
	for _, failSave := range []bool{false, true} {
		result := BusinessChainResult{}
		messages := []Message{{Role: "user", Content: strings.Repeat("source and instructions ", 1000)}}
		reserved := EstimateMessageTokens(messages) + AdapterPromptBudget(nil).MaxOutput
		var saves []int
		llm := &chainContractLLM{reply: func(ctx context.Context, _ []Message, _ int) string {
			if len(saves) != 1 || result.ReservedTokens != reserved || result.ProviderCalls != 1 {
				t.Fatal("full reservation was not persisted before sending")
			}
			noteBusinessChainUsage(ctx, LLMTokenUsage{InputTokens: 1000, OutputTokens: 100, CachedInputTokens: 900})
			return "{}"
		}}
		adapter := &businessChainBudgetAdapter{LLMAdapter: llm, result: &result, save: func() error {
			saves = append(saves, result.ReservedTokens)
			if failSave && len(saves) == 2 {
				return errors.New("checkpoint_write_failed")
			}
			return nil
		}}
		_, err := adapter.Chat(context.Background(), messages)
		if failSave {
			if err == nil || result.ReservedTokens != reserved {
				t.Fatal("failed settlement released reusable credit", err, result.ReservedTokens)
			}
		} else if err != nil || result.ReservedTokens != 1100 || len(saves) != 2 {
			t.Fatal("input estimate stayed charged or cache was incorrectly refunded", err, result.ReservedTokens, saves)
		}
	}
}
