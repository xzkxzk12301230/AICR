package ai

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func chainReplyWithAdditionalContext(id, status string, required, additional []EvidenceRequest) string {
	var response map[string]interface{}
	_ = json.Unmarshal([]byte(chainFixtureReply(id, status, nil)), &response)
	response["evidence_requests"] = required
	response["additional_context_requests"] = additional
	raw, _ := json.Marshal(response)
	return string(raw)
}

func TestBusinessChainReconcilesSuppliedSourceAndKeepsOptionalContext(t *testing.T) {
	input := chainFixtureInput()
	requested := RepositorySourceReference{FilePath: "repo.java", Line: 7, EndLine: 7, Code: "return database.read(key);"}
	target := EvidenceRequest{Kind: "source", FilePath: requested.FilePath, Line: 7, EndLine: 7}
	lookups := 0
	input.ResolveFindingEvidence = func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult {
		lookups++
		return EvidenceLookupResult{Complete: true, RequestedReferences: []RepositorySourceReference{requested}}
	}
	adapter := &chainProgressFixture{}
	adapter.respond = func(id string, _ BusinessChainPacket) string {
		if adapter.calls == 1 {
			return chainProgressReply(id, "no_issue_observed", target)
		}
		var payload struct {
			Review BusinessChainLookupReview `json:"source_lookup_review"`
		}
		if json.Unmarshal([]byte(adapter.messages[len(adapter.messages)-1][1].Content), &payload) != nil || !payload.Review.Reconcile || len(payload.Review.RequestedAgain) != 1 || len(payload.Review.CurrentSource) != 2 || !strings.Contains(adapter.messages[len(adapter.messages)-1][0].Content, "FINAL SOURCE RECONCILIATION") {
			t.Fatal("already supplied declaration was not explicitly reconciled")
		}
		return chainReplyWithAdditionalContext(id, "no_issue_observed", nil, []EvidenceRequest{{Kind: "source", FilePath: "other-module.java"}})
	}
	result := RunBusinessChainAudits(context.Background(), adapter, input)[0]
	if result.Status != "completed" || adapter.calls != 2 || lookups != 1 || len(result.RemainingRequests) != 0 || len(result.AdditionalContextRequests) != 1 || len(result.LookupReviews) != 1 {
		t.Fatalf("explicit nonblocking context kept a bounded source-backed audit open: %+v calls=%d lookups=%d", result, adapter.calls, lookups)
	}
	raw, _ := json.Marshal(result.LookupReviews)
	if strings.Contains(string(raw), requested.Code) || strings.Contains(string(raw), `"code"`) || result.LookupReviews[0].RequestedAgain[0].SourceFingerprint != EvidenceReferenceFingerprint(requested) {
		t.Fatal("checkpoint telemetry retained source or lost its identity")
	}
}

func TestBusinessChainNecessaryRepeatedSourceRemainsIncompleteAndBounded(t *testing.T) {
	input := chainFixtureInput()
	ref := RepositorySourceReference{FilePath: "repo.java", Line: 7, EndLine: 7, Code: "return database.read(key);"}
	input.ResolveFindingEvidence = func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult {
		return EvidenceLookupResult{Complete: true, RequestedReferences: []RepositorySourceReference{ref}}
	}
	adapter := &chainAuditFixture{respond: func(id string, _ BusinessChainPacket) string {
		return chainProgressReply(id, "unknown", EvidenceRequest{Kind: "source", FilePath: ref.FilePath, Line: 7})
	}}
	result := RunBusinessChainAudits(context.Background(), adapter, input)[0]
	if adapter.calls != 2 || result.Status != "incomplete" || !businessChainHasUnknown(result.Checks) || !containsChainString(result.Gaps, "no_new_chain_source") || len(result.RemainingRequests) != 1 || len(result.LookupReviews) != 2 || !result.LookupReviews[0].Reconcile || result.LookupReviews[1].Reconcile {
		t.Fatalf("necessary repeated source became optional or consumed unbounded calls: %+v calls=%d", result, adapter.calls)
	}
}

func TestBusinessChainOptionalContextCannotEraseUnknownOrBadSource(t *testing.T) {
	for _, mode := range []string{"unknown", "wrong-line", "omitted-source"} {
		t.Run(mode, func(t *testing.T) {
			input := chainFixtureInput()
			if mode == "omitted-source" {
				prepare := input.PrepareBusinessChain
				input.PrepareBusinessChain = func(ctx context.Context, job BusinessChainJob, budget int) BusinessChainPacket {
					packet := prepare(ctx, job, budget)
					packet.Gaps = []string{"source_window:required-policy.java|20|30"}
					return packet
				}
			}
			adapter := &chainAuditFixture{respond: func(id string, _ BusinessChainPacket) string {
				status := "no_issue_observed"
				if mode == "unknown" {
					status = "unknown"
				}
				raw := chainReplyWithAdditionalContext(id, status, nil, []EvidenceRequest{{Kind: "source", FilePath: "needed-policy.java"}})
				if mode == "wrong-line" {
					raw = strings.ReplaceAll(raw, `"line":1`, `"line":999`)
				}
				return raw
			}}
			result := RunBusinessChainAudits(context.Background(), adapter, input)[0]
			if result.Status == "completed" || len(result.Findings) != 0 {
				t.Fatalf("optional context bypassed proof/source closure: %+v", result)
			}
		})
	}
}

func TestBusinessChainRestorationRecognizesExactPagesAndChangedSource(t *testing.T) {
	whole := RepositorySourceReference{FilePath: "Policy.java", Line: 10, EndLine: 12, Code: "requireActor();\nrequireOwner();\nreadObject();"}
	pages := []RepositorySourceReference{{FilePath: whole.FilePath, Line: 10, EndLine: 11, Code: "requireActor();\nrequireOwner();"}, {FilePath: whole.FilePath, Line: 12, EndLine: 12, Code: "readObject();"}}
	if !businessChainReferencePresent(whole, pages) || businessChainRestoredSource([]RepositorySourceReference{whole}, pages, []RepositorySourceReference{whole}) {
		t.Fatal("same immutable source in exact pages falsely counted as restored")
	}
	changed := append([]RepositorySourceReference(nil), pages...)
	changed[1].Code = "differentObject();"
	if businessChainReferencePresent(whole, changed) || !businessChainRestoredSource([]RepositorySourceReference{whole}, changed, []RepositorySourceReference{whole}) {
		t.Fatal("source presence was established from path/range without exact line bytes")
	}
}

type chainReconciliationBudgetFixture struct{ chainProgressFixture }

func (a *chainReconciliationBudgetFixture) PromptBudget() PromptBudget {
	return PromptBudget{ContextWindow: 50000, MaxOutput: 1024, SafetyMargin: 5000, MaxInput: 20000}
}

func TestBusinessChainRestoresEvictedSourceAfterEarlierReconciliation(t *testing.T) {
	input := chainFixtureInput()
	repo := RepositorySourceReference{FilePath: "repo.java", Line: 7, EndLine: 7, Code: "return database.read(key);"}
	makeLarge := func(path string) RepositorySourceReference {
		return RepositorySourceReference{FilePath: path, Line: 1, EndLine: 2, Code: "requireOwner(actor, object);\n// " + strings.Repeat("x", 32000)}
	}
	policy, other := makeLarge("policy.java"), makeLarge("other.java")
	lookups := 0
	input.ResolveFindingEvidence = func(_ context.Context, _ FindingInput, requests []EvidenceRequest) EvidenceLookupResult {
		lookups++
		switch lookups {
		case 1:
			return EvidenceLookupResult{Complete: true, RequestedReferences: []RepositorySourceReference{repo}}
		case 2:
			return EvidenceLookupResult{Complete: true, References: []RepositorySourceReference{policy}}
		case 3:
			return EvidenceLookupResult{Complete: true, References: []RepositorySourceReference{other}}
		case 4:
			return EvidenceLookupResult{Complete: true, RequestedReferences: []RepositorySourceReference{policy}}
		default:
			return EvidenceLookupResult{Complete: false, Missing: []string{"outside_scan_selection:missing.java"}}
		}
	}
	adapter := &chainReconciliationBudgetFixture{}
	adapter.respond = func(id string, packet BusinessChainPacket) string {
		if adapter.calls == 5 {
			var payload struct {
				Review BusinessChainLookupReview `json:"source_lookup_review"`
			}
			_ = json.Unmarshal([]byte(adapter.messages[len(adapter.messages)-1][1].Content), &payload)
			presented := false
			for _, ref := range packet.References {
				if ref.FilePath == policy.FilePath && (ref.Code == policy.Code || ref.Code == numberedSourceReferences([]RepositorySourceReference{policy})[0].Code) {
					presented = true
				}
			}
			if !presented || payload.Review.Reconcile || len(payload.Review.RequestedAgain) != 1 {
				t.Fatal("previously delivered policy was not restored after the one reconciliation was used")
			}
		}
		target := "missing.java"
		switch adapter.calls {
		case 1:
			target = repo.FilePath
		case 2:
			target = policy.FilePath
		case 3:
			target = other.FilePath
		case 4:
			target = policy.FilePath
		}
		checks := make([]BusinessChainCheck, 0, 6)
		for _, dimension := range businessChainDimensions {
			checks = append(checks, BusinessChainCheck{Dimension: dimension, Status: "unknown", Reason: "必要源码及当前窗口仍未完整核实"})
		}
		raw, _ := json.Marshal(businessChainDecision{JobID: id, Checks: checks, Requests: []EvidenceRequest{{Kind: "source", FilePath: target}}})
		return string(raw)
	}
	result := RunBusinessChainAudits(context.Background(), adapter, input)[0]
	if adapter.calls != 5 || lookups != 5 || result.Status != "incomplete" || len(result.LookupReviews) != 5 || result.RecoverySteps[3].AddedReferences != 0 {
		t.Fatalf("historical Seen suppressed a genuinely restored current source window: calls=%d lookups=%d result=%+v", adapter.calls, lookups, result)
	}
	for _, review := range result.LookupReviews {
		if review.Round > businessChainMaxRounds {
			t.Fatal(fmt.Sprintf("lookup escaped round limit: %d", review.Round))
		}
	}
}
