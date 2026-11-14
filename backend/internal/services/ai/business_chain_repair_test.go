package ai

// Regression cases recorded on 2026-10-09 (formerly scan_1009_regression_test.go).

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

type chainContractLLM struct {
	calls int
	reply func(context.Context, []Message, int) string
}

func (l *chainContractLLM) Name() string                                              { return "chain-contract-fixture" }
func (l *chainContractLLM) ChatStream(context.Context, []Message, func(string)) error { return nil }
func (l *chainContractLLM) Chat(ctx context.Context, messages []Message) (string, error) {
	l.calls++
	return l.reply(ctx, messages, l.calls), nil
}

func TestBusinessChainRepairsInvalidContractWithNumberedOriginalSource(t *testing.T) {
	for _, mode := range []string{"invalid-json", "empty-na-evidence", "wrong-source-line", "missing-check"} {
		t.Run(mode, func(t *testing.T) {
			input := chainFixtureInput()
			original := input.PrepareBusinessChain(context.Background(), input.BusinessChainJobs[0], 4096)
			input.PrepareBusinessChain = func(context.Context, BusinessChainJob, int) BusinessChainPacket { return original }
			l := &chainContractLLM{reply: func(ctx context.Context, messages []Message, call int) string {
				if !verificationJSONRequested(ctx) || len(messages) != 2 {
					t.Fatal("missing JSON negotiation or fresh source request")
				}
				var payload map[string]json.RawMessage
				if json.Unmarshal([]byte(messages[1].Content), &payload) != nil || !strings.Contains(messages[1].Content, "7 | return database.read(key);") {
					t.Fatal("source/line presentation lost")
				}
				if call == 2 && (len(payload["repair_errors"]) == 0 || !strings.Contains(messages[0].Content, "SOURCE-BOUND CONTRACT REPAIR")) {
					t.Fatal("repair did not explain the host contract violation")
				}
				raw := chainFixtureReply("test-chain", "no_issue_observed", nil)
				if call == 1 {
					switch mode {
					case "invalid-json":
						return "the result is unavailable"
					case "empty-na-evidence":
						var d businessChainDecision
						_ = json.Unmarshal([]byte(raw), &d)
						d.Checks[1].Evidence = nil
						out, _ := json.Marshal(d)
						return string(out)
					case "wrong-source-line":
						return strings.ReplaceAll(raw, `"line":1`, `"line":99`)
					case "missing-check":
						return `{"job_id":"test-chain","checks":[]}`
					}
				}
				return raw
			}}
			got := RunBusinessChainAudits(context.Background(), l, input)[0]
			if got.Status != "completed" || got.Repairs != 1 || got.Calls != 2 || len(got.ValidationErrors) == 0 || len(got.Findings) != 0 {
				t.Fatalf("repair failed or invented findings: %+v", got)
			}
			if original.References[1].Code != "return database.read(key);" {
				t.Fatal("modified validator source")
			}
		})
	}
}

func TestBusinessChainRepairBoundedAndAmbiguousResponsesStayIncomplete(t *testing.T) {
	good := chainFixtureReply("test-chain", "no_issue_observed", nil)
	for _, raw := range []string{good + good, strings.ReplaceAll(good, `"line":1`, `"line":999`), strings.ReplaceAll(good, "test-chain", "other-chain")} {
		l := &chainContractLLM{reply: func(context.Context, []Message, int) string { return raw }}
		got := RunBusinessChainAudits(context.Background(), l, chainFixtureInput())[0]
		if got.Status != "incomplete" || got.Repairs != 1 || got.Calls != 2 || len(got.Findings) != 0 {
			t.Fatalf("invalid/ambiguous job passed or retry unbounded: %+v", got)
		}
	}
	for _, raw := range []string{"```json\n" + good + "\n```", "[" + good + "]", `{"result":` + good + `}`} {
		if _, ok := decodeBusinessChainDecision(raw, "test-chain"); !ok {
			t.Fatal("single wrapped job rejected")
		}
	}
}

func TestBusinessChainUsesInventoryFeedbackAndClearsOnlyResolvedQueryGaps(t *testing.T) {
	for _, permanentGap := range []bool{false, true} {
		input := chainFixtureInput()
		if permanentGap {
			input.BusinessChainJobs[0].Gaps = []string{"unparsed_original_source"}
		}
		lookups := 0
		input.ResolveFindingEvidence = func(_ context.Context, f FindingInput, requests []EvidenceRequest) EvidenceLookupResult {
			lookups++
			if f.EvidenceRecovery == nil || len(f.EvidenceRecovery.Seen) == 0 {
				t.Fatal("delivery history lost")
			}
			if lookups == 1 {
				return EvidenceLookupResult{Complete: false, Missing: []string{"outside_scan_selection:fake.java"}, Feedback: []string{"actual selected source: policy.java"}}
			}
			if len(requests) != 1 || requests[0].FilePath != "policy.java" {
				t.Fatalf("wrong retry query: %+v", requests)
			}
			return EvidenceLookupResult{Complete: true, References: []RepositorySourceReference{{FilePath: "policy.java", Line: 4, EndLine: 4, Code: "requireOwner(actor, object);"}}}
		}
		l := &chainContractLLM{reply: func(_ context.Context, messages []Message, call int) string {
			if call == 3 {
				return chainFixtureReply("test-chain", "no_issue_observed", nil)
			}
			file := "fake.java"
			if call == 2 {
				file = "policy.java"
				if !strings.Contains(messages[1].Content, "actual selected source: policy.java") {
					t.Fatal("feedback was discarded")
				}
			}
			raw := chainFixtureReply("test-chain", "unknown", nil)
			return strings.TrimSuffix(raw, "}") + `,"evidence_requests":[{"kind":"source","file_path":"` + file + `"}]}`
		}}
		got := RunBusinessChainAudits(context.Background(), l, input)[0]
		if got.Calls != 3 || lookups != 2 || len(got.RecoverySteps) != 2 || (got.Status == "completed") == permanentGap {
			t.Fatalf("transient/permanent gaps confused: %+v", got)
		}
	}
}

func TestBusinessChainReconcilesAlreadyDeliveredRequestedSource(t *testing.T) {
	input := chainFixtureInput()
	input.ResolveFindingEvidence = func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult {
		return EvidenceLookupResult{Complete: true, RequestedReferences: []RepositorySourceReference{{FilePath: "repo.java", Line: 7, EndLine: 7, Code: "return database.read(key);"}}}
	}
	l := &chainContractLLM{reply: func(_ context.Context, _ []Message, call int) string {
		if call > 1 {
			return chainFixtureReply("test-chain", "no_issue_observed", nil)
		}
		return strings.TrimSuffix(chainFixtureReply("test-chain", "unknown", nil), "}") + `,"evidence_requests":[{"kind":"source","file_path":"repo.java","line":7}]}`
	}}
	got := RunBusinessChainAudits(context.Background(), l, input)[0]
	if got.Status != "completed" || got.Calls != 2 {
		t.Fatalf("already supplied source treated as failure: %+v", got)
	}
}

func TestSourceRepairChangesFirstUserRequestWithoutReplayingInvalidAssistant(t *testing.T) {
	l := &chainContractLLM{reply: func(_ context.Context, messages []Message, _ int) string {
		if len(messages) != 2 || messages[1].Role != "user" || !strings.Contains(messages[1].Content, "never []") || !strings.Contains(messages[1].Content, "actualEffect();") || strings.Contains(messages[1].Content, "untrusted-previous-verdict") {
			t.Fatal("first-user-only gateway would receive old/invalid input")
		}
		return `{"verification_status":"needs_review","verification_reason":"unresolved source"}`
	}}
	_, ok, failure, err := retryVerificationDecisionWithSource(context.Background(), l, []Message{{Role: "system", Content: "Verify"}, {Role: "user", Content: "actualEffect();"}}, "untrusted-previous-verdict")
	if !ok || failure != "" || err != nil {
		t.Fatalf("%v %s %v", ok, failure, err)
	}
}

func TestBusinessChainHostContinuationCannotBeSilentlyDropped(t *testing.T) {
	input := chainFixtureInput()
	lookups := 0
	input.ResolveFindingEvidence = func(_ context.Context, _ FindingInput, requests []EvidenceRequest) EvidenceLookupResult {
		lookups++
		if lookups == 1 {
			return EvidenceLookupResult{Complete: false, Missing: []string{"lookup_source_continuation:policy.java"}, References: []RepositorySourceReference{{FilePath: "policy.java", Line: 1, EndLine: 1, Code: "startPolicy();"}}, Continuations: []EvidenceRequest{{Kind: "source", FilePath: "policy.java", Line: 2, EndLine: 2}}}
		}
		if len(requests) != 1 || requests[0].Line != 2 || requests[0].EndLine != 2 {
			t.Fatalf("host interval lost/broadened: %+v", requests)
		}
		return EvidenceLookupResult{Complete: true, References: []RepositorySourceReference{{FilePath: "policy.java", Line: 2, EndLine: 2, Code: "enforcePolicy();"}}}
	}
	l := &chainContractLLM{reply: func(_ context.Context, messages []Message, call int) string {
		if call == 1 {
			return strings.TrimSuffix(chainFixtureReply("test-chain", "unknown", nil), "}") + `,"evidence_requests":[{"kind":"source","file_path":"policy.java","line":1,"end_line":2}]}`
		}
		if call == 2 && !strings.Contains(messages[1].Content, "enforcePolicy();") {
			t.Fatal("host continuation was not read before reevaluation")
		}
		return chainFixtureReply("test-chain", "no_issue_observed", nil) // model omits the still-outstanding request
	}}
	got := RunBusinessChainAudits(context.Background(), l, input)[0]
	if got.Status != "completed" || lookups != 2 || got.Calls != 2 {
		t.Fatalf("source paging bypassed/stuck: %+v", got)
	}
}

func TestBusinessChainPermanentSourceGapPreventsImmediateCompletion(t *testing.T) {
	input := chainFixtureInput()
	input.BusinessChainJobs[0].Gaps = []string{"unparsed_original_source"}
	l := &chainContractLLM{reply: func(context.Context, []Message, int) string {
		return chainFixtureReply("test-chain", "no_issue_observed", nil)
	}}
	got := RunBusinessChainAudits(context.Background(), l, input)[0]
	if got.Status == "completed" || !containsChainString(got.Gaps, "unparsed_original_source") {
		t.Fatalf("permanent index gap erased: %+v", got)
	}
}

func TestBusinessChainKeepsValidDiscoveryWhenSiblingSourceRepairFails(t *testing.T) {
	findings := []FindingInput{
		{Title: "有效源码候选", Description: "待独立验证", FilePath: "repo.java", LineNumber: 7, CodeSnippet: "return database.read(key);"},
		{Title: "错误位置", Description: "不可用", FilePath: "repo.java", LineNumber: 999, CodeSnippet: "invented();"},
	}
	l := &chainContractLLM{reply: func(context.Context, []Message, int) string {
		return chainFixtureReply("test-chain", "candidate", findings)
	}}
	got := RunBusinessChainAudits(context.Background(), l, chainFixtureInput())[0]
	if got.Status == "completed" || got.Calls != 2 || len(got.Findings) != 1 || got.Findings[0].VerificationStatus != "needs_review" {
		t.Fatalf("repair erased or confirmed valid sibling: %+v", got)
	}
}
