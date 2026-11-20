package ai

import (
	"context"
	"strings"
	"testing"
)

func TestFailedLookupIdentityNormalizesSymbolAndFileButNotLine(t *testing.T) {
	a := failedLookupIdentity(EvidenceRequest{Kind: "callers", Symbol: ` \App\Order::pay `, FilePath: "./app/Order.php", Line: 4})
	b := failedLookupIdentity(EvidenceRequest{Kind: "CALLERS", Symbol: `App\Order::pay`, FilePath: "app//Order.php", Line: 90, EndLine: 120})
	if a == "" || a != b {
		t.Fatalf("same failed target must share identity: %q vs %q", a, b)
	}
	if failedLookupIdentity(EvidenceRequest{Kind: "callers"}) != "" {
		t.Fatal("target-less request must not get an identity")
	}
	w1 := failedLookupIdentity(EvidenceRequest{Kind: "source", FilePath: "a.java", Line: 1, EndLine: 20})
	w2 := failedLookupIdentity(EvidenceRequest{Kind: "source", FilePath: "a.java", Line: 21, EndLine: 40})
	if w1 == w2 {
		t.Fatal("distinct exact source windows must stay distinct")
	}
}

func TestRecordFailedLookupsOnlyKeepsTerminalMisses(t *testing.T) {
	statuses := []EvidenceRequestStatus{
		{Request: EvidenceRequest{Kind: "callers", Symbol: "pay"}, Status: "not_found", Missing: []string{"reference_not_found:pay"}},
		{Request: EvidenceRequest{Kind: "database_constraint", Symbol: "orders"}, Status: "partial", Missing: []string{"lookup_source_continuation"}},
		{Request: EvidenceRequest{Kind: "source", FilePath: "x.java"}, Status: "failed", Missing: []string{"lookup_cancelled"}},
	}
	got := recordFailedLookups(nil, statuses)
	if len(got) != 1 || !strings.HasPrefix(got[0], "callers|pay|") {
		t.Fatalf("only terminal misses may be remembered: %v", got)
	}
	fresh, repeated := splitRepeatedFailedLookups([]EvidenceRequest{{Kind: "callers", Symbol: "pay", Line: 7}, {Kind: "callers", Symbol: "refund"}}, got)
	if len(fresh) != 1 || fresh[0].Symbol != "refund" || len(repeated) != 1 {
		t.Fatalf("split wrong: fresh=%v repeated=%v", fresh, repeated)
	}
	feedback := withFailedLookupFeedback([]string{"inventory"}, got)
	if len(feedback) != 2 || !strings.Contains(feedback[1], "do NOT request these again") || !strings.Contains(feedback[1], "callers pay") {
		t.Fatalf("prompt hint missing: %v", feedback)
	}
}

type repeatedLookupAdapter struct {
	calls    int
	prompts  []string
	requests [][]EvidenceRequest
}

func (a *repeatedLookupAdapter) Name() string { return "fixture" }
func (a *repeatedLookupAdapter) ChatStream(context.Context, []Message, func(string)) error {
	return nil
}
func (a *repeatedLookupAdapter) Chat(_ context.Context, messages []Message) (string, error) {
	a.prompts = append(a.prompts, messages[len(messages)-1].Content)
	reqs := a.requests[min(a.calls, len(a.requests)-1)]
	a.calls++
	raw := chainFixtureReply("test-chain", "unknown", nil)
	body := "["
	for i, r := range reqs {
		if i > 0 {
			body += ","
		}
		body += `{"kind":"` + r.Kind + `","symbol":"` + r.Symbol + `","file_path":"` + r.FilePath + `","line":` + itoaForTest(r.Line) + `}`
	}
	body += "]"
	return strings.TrimSuffix(raw, "}") + `,"evidence_requests":` + body + `}`, nil
}

func itoaForTest(n int) string {
	if n == 0 {
		return "0"
	}
	digits := ""
	for n > 0 {
		digits = string(rune('0'+n%10)) + digits
		n /= 10
	}
	return digits
}

func callersMiss(r EvidenceRequest) EvidenceRequestStatus {
	return EvidenceRequestStatus{Request: r, Status: "not_found", Missing: []string{"reference_not_found:" + r.Symbol}}
}

func TestBusinessChainDoesNotLookUpRepeatedFailedCallerAgain(t *testing.T) {
	input := chainFixtureInput()
	var looked [][]EvidenceRequest
	input.ResolveFindingEvidence = func(_ context.Context, _ FindingInput, requests []EvidenceRequest) EvidenceLookupResult {
		looked = append(looked, requests)
		var statuses []EvidenceRequestStatus
		for _, r := range requests {
			statuses = append(statuses, callersMiss(r))
		}
		return EvidenceLookupResult{RequestStatuses: statuses, Missing: []string{"reference_not_found:OrderService#pay"}, Feedback: []string{"no bound callers for OrderService#pay"}}
	}
	adapter := &repeatedLookupAdapter{requests: [][]EvidenceRequest{
		{{Kind: "callers", Symbol: "OrderService#pay", FilePath: "OrderService.java", Line: 12}},
		// Same failed identity, only the guessed line changes.
		{{Kind: "callers", Symbol: "OrderService#pay", FilePath: "./OrderService.java", Line: 40}},
	}}
	got := RunBusinessChainAudits(context.Background(), adapter, input)[0]
	if len(looked) != 1 {
		t.Fatalf("repeated failed caller was looked up again: %v", looked)
	}
	if got.Status == "completed" || !containsChainString(got.Gaps, failedLookupGap) || !containsChainString(got.Gaps, "no_new_chain_source") {
		t.Fatalf("repeat must end through the no-new terminal with a clear marker: %+v", got.Gaps)
	}
	last := got.RecoverySteps[len(got.RecoverySteps)-1]
	if last.Outcome != EvidenceStopRepeatedFailedLookup || len(last.RepeatedFailedRequests) != 1 {
		t.Fatalf("repeat outcome not recorded: %+v", last)
	}
	if got.Failure == nil || got.Failure.Kind != "retrieval_stalled" || businessChainPrimaryReason(got) != "no_new" {
		t.Fatalf("stop-reason semantics changed: %+v %s", got.Failure, businessChainPrimaryReason(got))
	}
	if len(adapter.prompts) < 2 || !strings.Contains(adapter.prompts[1], "already_failed_requests") || !strings.Contains(adapter.prompts[1], "OrderService#pay") {
		t.Fatal("next round prompt does not list the already failed request")
	}
}

func TestBusinessChainLooksUpOnlyNewTargetsInMixedRound(t *testing.T) {
	input := chainFixtureInput()
	var looked [][]EvidenceRequest
	input.ResolveFindingEvidence = func(_ context.Context, _ FindingInput, requests []EvidenceRequest) EvidenceLookupResult {
		looked = append(looked, append([]EvidenceRequest(nil), requests...))
		var statuses []EvidenceRequestStatus
		for _, r := range requests {
			statuses = append(statuses, callersMiss(r))
		}
		return EvidenceLookupResult{RequestStatuses: statuses, Feedback: []string{"miss " + requests[0].Symbol}}
	}
	adapter := &repeatedLookupAdapter{requests: [][]EvidenceRequest{
		{{Kind: "callers", Symbol: "pay", FilePath: "A.java", Line: 1}},
		{{Kind: "callers", Symbol: "pay", FilePath: "A.java", Line: 2}, {Kind: "callers", Symbol: "refund", FilePath: "A.java", Line: 3}},
	}}
	got := RunBusinessChainAudits(context.Background(), adapter, input)[0]
	if len(looked) < 2 || len(looked[1]) != 1 || looked[1][0].Symbol != "refund" {
		t.Fatalf("mixed round must look up only the new target: %v", looked)
	}
	if len(got.RecoverySteps) < 2 || len(got.RecoverySteps[1].RepeatedFailedRequests) != 1 {
		t.Fatalf("skipped repeat not recorded: %+v", got.RecoverySteps)
	}
}

func TestMixedRoundRetainsSkippedLocalMissAlongsideExternalFact(t *testing.T) {
	input := chainFixtureInput()
	local := EvidenceRequest{Kind: "callers", Symbol: "run", FilePath: "A.java"}
	external := EvidenceRequest{Kind: "database_constraint", Symbol: "orders"}
	const externalGap = "external_evidence_required:database_constraint:orders"
	calls := 0
	input.ResolveFindingEvidence = func(_ context.Context, _ FindingInput, requests []EvidenceRequest) EvidenceLookupResult {
		calls++
		if len(requests) == 1 && requests[0].Kind == "callers" {
			return EvidenceLookupResult{RequestStatuses: []EvidenceRequestStatus{callersMiss(local)}, Feedback: []string{"local target missing"}}
		}
		return EvidenceLookupResult{Missing: []string{externalGap}}
	}
	adapter := &repeatedLookupAdapter{requests: [][]EvidenceRequest{{local}, {local, external}}}
	got := RunBusinessChainAudits(context.Background(), adapter, input)[0]
	if calls != 2 || got.Failure == nil || got.Failure.Kind != "retrieval_stalled" || got.Status != "incomplete" || !containsChainString(got.Gaps, failedLookupMissing([]EvidenceRequest{local})[0]) {
		t.Fatalf("mixed request classified using only the fresh target: calls=%d result=%+v", calls, got)
	}
	mixed := EvidenceLookupResult{Missing: []string{externalGap}, RequestStatuses: []EvidenceRequestStatus{callersMiss(local)}}
	if lookupOnlyNeedsExternalEvidence(mixed) {
		t.Fatal("request-level local miss was hidden by the aggregate external gap")
	}
}

func TestBusinessChainFailedLookupsPersistInCheckpoint(t *testing.T) {
	input := chainFixtureInput()
	var last BusinessChainState
	input.SaveBusinessChainState = func(state BusinessChainState) error { last = state; return nil }
	input.ResolveFindingEvidence = func(_ context.Context, _ FindingInput, requests []EvidenceRequest) EvidenceLookupResult {
		return EvidenceLookupResult{RequestStatuses: []EvidenceRequestStatus{callersMiss(requests[0])}}
	}
	adapter := &repeatedLookupAdapter{requests: [][]EvidenceRequest{{{Kind: "callers", Symbol: "pay", FilePath: "A.java", Line: 1}}}}
	RunBusinessChainAudits(context.Background(), adapter, input)
	if len(last.FailedLookups) != 1 || !strings.HasPrefix(last.FailedLookups[0], "callers|pay|A.java") {
		t.Fatalf("failed lookup identities not checkpointed: %+v", last.FailedLookups)
	}
}

func TestEvidenceRecoverySkipsLookupOfRepeatedTerminalMiss(t *testing.T) {
	llm := &recoveryLLM{replies: []string{`{"verification_status":"needs_review","verification_reason":"需要真实配置证据","evidence_requests":[{"kind":"global_auth_config","file_path":"H2ConsoleController.java","line":9}]}`}}
	calls := 0
	input := AgentInput{ResolveFindingEvidence: func(_ context.Context, _ FindingInput, r []EvidenceRequest) EvidenceLookupResult {
		calls++
		return EvidenceLookupResult{Missing: []string{"outside_scan_selection:H2ConsoleController.java"}, Feedback: []string{"路径不在扫描清单"},
			RequestStatuses: []EvidenceRequestStatus{{Request: r[0], Status: "not_found", Missing: []string{"outside_scan_selection:H2ConsoleController.java"}}}}
	}}
	first := findingVerificationDecision{VerificationStatus: "needs_review", EvidenceRequests: []EvidenceRequest{{Kind: "global_auth_config", FilePath: "H2ConsoleController.java"}}}
	f, _, _, err := recoverVerificationEvidence(context.Background(), recoveryAdapter(llm), input, recoveryCandidate(), first, AgentAnalyzer)
	if err != nil || calls != 1 || f.EvidenceRecovery == nil || f.EvidenceRecovery.StopReason != "no_new_evidence" {
		t.Fatalf("repeated terminal miss looked up again: err=%v calls=%d trace=%+v", err, calls, f.EvidenceRecovery)
	}
	last := f.EvidenceRecovery.Steps[len(f.EvidenceRecovery.Steps)-1]
	if len(last.RepeatedFailedRequests) != 1 || !strings.HasPrefix(last.Missing[0], failedLookupGap+":") {
		t.Fatalf("skipped repeat not recorded: %+v", last)
	}
}
