package ai

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
)

type scan1027FinishLLM struct {
	LLMAdapter
	calls  int
	reason string
}

func (l *scan1027FinishLLM) Chat(context.Context, []Message) (string, error) {
	l.calls++
	return "", abnormalCompletionFinish(l.reason)
}
func (l *scan1027FinishLLM) Name() string { return "finish-fixture" }

func TestScan1027FinishRetriesStayBoundedAndDurablyCharged(t *testing.T) {
	previous := llmTransientRetryDelays
	llmTransientRetryDelays = []time.Duration{0, 0}
	t.Cleanup(func() { llmTransientRetryDelays = previous })
	for _, reason := range []string{"tool_calls", "content_filter", "unknown-private"} {
		base := &scan1027FinishLLM{reason: reason}
		state := BusinessChainResult{}
		saves := 0
		adapter := &businessChainBudgetAdapter{LLMAdapter: base, result: &state, save: func() error { saves++; return nil }}
		_, err := ChatWithTransientRetry(context.Background(), adapter, []Message{{Role: "user", Content: "audit"}})
		want := 3
		if reason == "content_filter" {
			want = 1
		}
		if err == nil || base.calls != want || state.ProviderCalls != want || saves != want || state.ReservedTokens <= 0 {
			t.Fatal("finish retry escaped durable bounds", reason, base.calls, state, saves, err)
		}
		code := recoveryRequestFailureKind(err)
		if code != "provider_finish_"+completionFinishReasonForLog(reason) || businessChainStopKind(code) != "request" {
			t.Fatal("typed diagnostic collapsed or counted as source gap", code)
		}
		if reason == "content_filter" && classifyAuditFailure([]string{code}).Retryable {
			t.Fatal("filtered response marked retryable")
		}
	}
}

func TestScan1027CrossPageCitationRepairKeepsValidationStrict(t *testing.T) {
	first := RepositorySourceReference{FilePath: "BaseService.php", Line: 1, EndLine: 60, Code: strings.Repeat("header\n", 59) + "header"}
	page := RepositorySourceReference{FilePath: first.FilePath, Line: 121, EndLine: 180, Code: strings.Repeat("statement();\n", 59) + "statement();"}
	refs := []RepositorySourceReference{first, page}
	rebound := FindingChainNode{EvidenceID: sourceEvidenceID(first), EvidenceLine: 161}
	if !resolveEvidenceNode(&rebound, refs) || rebound.EvidenceID != sourceEvidenceID(page) || rebound.FilePath != first.FilePath || rebound.Line != 161 || rebound.EvidenceOffset != 40 || rebound.Evidence != "statement();" {
		t.Fatalf("same-file sibling page was not uniquely rebound: %+v", rebound)
	}
	// Conflicting or ambiguous cross-page citations must still fail and emit hints.
	overlap := RepositorySourceReference{FilePath: first.FilePath, Line: 150, EndLine: 170, Code: strings.Repeat("statement();\n", 20) + "statement();"}
	bad := FindingChainNode{EvidenceID: sourceEvidenceID(first), EvidenceLine: 161}
	before := bad
	if resolveEvidenceNode(&bad, []RepositorySourceReference{first, page, overlap}) {
		t.Fatal("ambiguous overlapping sibling pages accepted")
	}
	hint := evidenceNodeCoordinateHint(bad, refs)
	if !strings.Contains(hint, sourceEvidenceID(page)) || !strings.Contains(hint, `"evidence_line":161`) || bad != before {
		t.Fatal("missing exact alternate page or mutated evidence", hint)
	}
	otherFile := RepositorySourceReference{FilePath: "OtherService.php", Line: 1, EndLine: 60, Code: first.Code}
	crossFile := FindingChainNode{EvidenceID: sourceEvidenceID(otherFile), EvidenceLine: 161}
	if resolveEvidenceNode(&crossFile, []RepositorySourceReference{otherFile, page}) {
		t.Fatal("cross-file page accepted")
	}
	bad.EvidenceLine = 181
	hint = evidenceNodeCoordinateHint(bad, refs)
	if !strings.Contains(hint, "host_missing_source_coordinate") || !strings.Contains(hint, `"line":181`) {
		t.Fatal("missing source line not actionable", hint)
	}
	bad.EvidenceLine, bad.EvidenceOffset = 0, 161
	if strings.Contains(evidenceNodeCoordinateHint(bad, refs), "host_source_coordinates") {
		t.Fatal("legacy offset guessed as original line")
	}
	page.Truncated = true
	if len(sourceCitationIndex([]RepositorySourceReference{page})) != 0 {
		t.Fatal("truncated page advertised as citable")
	}
}

func TestScan1027AbnormalFinishRetainsSanitizedReasonAndRetryClass(t *testing.T) {
	for _, reason := range []string{"tool_calls", "function_call", "content_filter", "private-source-secret"} {
		t.Run(reason, func(t *testing.T) {
			log := captureCompletionDiagnostics(t)
			wire := fmt.Sprintf("data: {\"choices\":[{\"delta\":{\"content\":\"partial private body\"},\"finish_reason\":%q}]}\n\ndata: [DONE]\n\n", reason)
			got, err := readCompletionStream(context.Background(), strings.NewReader(wire))
			var finish *completionFinishError
			if got != "" || !errors.As(err, &finish) || isTransientLLMError(fmt.Errorf("wrapped: %w", err)) != (reason != "content_filter") {
				t.Fatal(got, err)
			}
			if !strings.Contains(log.String(), `finish_reason="`+completionFinishReasonForLog(reason)+`"`) || strings.Contains(log.String()+err.Error(), "private") {
				t.Fatal("reason lost or sensitive reason/content leaked", log.String(), err)
			}
			body := fmt.Sprintf(`{"choices":[{"message":{"content":"partial"},"finish_reason":%q}]}`, reason)
			adapter := &OpenAIAdapter{}
			got, err = adapter.readCompletionBody(context.Background(), strings.NewReader(body), nil)
			if got != "" || !errors.As(err, &finish) || isTransientLLMError(err) != (reason != "content_filter") {
				t.Fatal("body/stream classifications diverged", err)
			}
		})
	}
}

func TestScan1027DrainsExactPagesWithoutModelRounds(t *testing.T) {
	var targets []EvidenceRequest
	for i := 0; i < 30; i++ {
		targets = append(targets, EvidenceRequest{Kind: "source", FilePath: fmt.Sprintf("file%d.java", i), Line: 1, EndLine: 2})
	}
	initial := EvidenceLookupResult{RequestStatuses: []EvidenceRequestStatus{{Status: "inventoried", Targets: targets}}}
	calls := 0
	finding := FindingInput{EvidenceRecovery: &EvidenceRecoveryTrace{Seen: []string{"original"}}}
	out, requests := resolveDiscoveredEvidence(context.Background(), finding, initial, func(_ context.Context, _ FindingInput, batch []EvidenceRequest) EvidenceLookupResult {
		calls++
		if len(batch) > 24 {
			t.Fatal("unbounded local batch")
		}
		out := EvidenceLookupResult{Complete: true}
		for _, q := range batch {
			out.References = append(out.References, RepositorySourceReference{FilePath: q.FilePath, Line: 1, EndLine: 2, Code: "first\nsecond"})
			out.RequestStatuses = append(out.RequestStatuses, EvidenceRequestStatus{Request: q, Status: "supplied"})
		}
		return out
	})
	if calls != 2 || len(requests) != 30 || len(out.References) != 30 || len(out.Continuations) != 0 || !out.Complete || len(finding.EvidenceRecovery.Seen) != 1 {
		t.Fatalf("bounded drain failed: calls=%d %+v", calls, out)
	}
}

func TestScan1027PageDrainNeverErasesMissingOrInventsCoverage(t *testing.T) {
	q := EvidenceRequest{Kind: "source", FilePath: "File.php", Line: 61, EndLine: 120}
	initial := EvidenceLookupResult{References: []RepositorySourceReference{{FilePath: q.FilePath, Line: 1, EndLine: 1, Code: "first"}}, Continuations: []EvidenceRequest{q}, Missing: []string{"lookup_reference_window", "inventory_not_found:guard"}, RequestStatuses: []EvidenceRequestStatus{{Status: "not_found", Missing: []string{"inventory_not_found:guard"}}}}
	calls := 0
	out, _ := drainEvidencePages(context.Background(), FindingInput{}, initial, nil, func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult {
		calls++
		return EvidenceLookupResult{Complete: true}
	})
	if calls != 1 || out.Complete || len(out.Continuations) != 1 || !containsChainString(out.Missing, "inventory_not_found:guard") {
		t.Fatal("no progress was retried or missing fact disappeared", out)
	}
	if sourceRequestCovered(q, []RepositorySourceReference{{FilePath: q.FilePath, Line: 61, EndLine: 120, Code: "only one line"}}) {
		t.Fatal("declared end line substituted for actual source")
	}
}

func TestScan1027RemainingBudgetCompactsOnlyNavigation(t *testing.T) {
	ref := RepositorySourceReference{FilePath: "Service.php", Line: 1, EndLine: 1, Code: "authorize($user); debit($amount);"}
	packet := BusinessChainPacket{References: []RepositorySourceReference{ref}, Gaps: []string{"missing_runtime_fact"}, Summaries: []FunctionSecuritySummary{{ID: "service", Facts: []FunctionSecurityFact{{Kind: "navigation", Expression: strings.Repeat("syntactic navigation ", 5000)}}}}}
	before, _ := json.Marshal(packet)
	wide := businessChainMessages(BusinessChainJob{ID: "job"}, packet, nil, nil, nil, 1000000)
	compact := businessChainMessages(BusinessChainJob{ID: "job"}, packet, nil, nil, nil, 1)
	after, _ := json.Marshal(packet)
	if EstimateMessageTokens(compact) >= EstimateMessageTokens(wide)/2 || !reflect.DeepEqual(before, after) {
		t.Fatal("navigation not reduced or source packet mutated")
	}
	var payload struct {
		Packet BusinessChainPacket `json:"packet"`
	}
	if json.Unmarshal([]byte(compact[1].Content), &payload) != nil || len(payload.Packet.References) != 1 || payload.Packet.References[0].Code != ref.Code || payload.Packet.References[0].EvidenceID != sourceEvidenceID(ref) || len(payload.Packet.Gaps) != 1 {
		t.Fatal("budget compaction dropped source or gap")
	}
	result := BusinessChainResult{ReservedTokens: 500000}
	a := &businessChainBudgetAdapter{LLMAdapter: &chainContractLLM{}, result: &result}
	if a.remainingInputBudget() != max(0, min(AdapterPromptBudget(a.LLMAdapter).MaxInput, 12000-AdapterPromptBudget(a.LLMAdapter).MaxOutput)) {
		t.Fatal("planner ignored remaining durable reservation")
	}
}
