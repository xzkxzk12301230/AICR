package ai

// Regression cases recorded on 2026-10-13 (formerly gateway_outage_chain_1013_test.go).

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// 2026-10-12 17:13 idurar scan: a 2.6 minute 502 window (19:04:15-19:06:51)
// failed 55 analyzer and 24 confirmer units because 502 used the 2/5/10s
// transient retries; afterwards concurrency stayed at 1-3 for an hour.
func TestGateway5xxUsesOutageBackoffAndRecovers(t *testing.T) {
	for _, code := range []int{502, 503, 504} {
		err := fmt.Errorf("LLM error %d: { \"message\":\"An invalid response was received from the upstream server\" }", code)
		if !IsRetryableGatewayError(err) || !isTransientLLMError(err) || IsFatalLLMProviderError(err) || !limiterPressureError(err) {
			t.Fatalf("%d not classified as a retryable gateway outage", code)
		}
	}
	oldTransient, oldGateway := llmTransientRetryDelays, llmGatewayRetryDelays
	llmTransientRetryDelays, llmGatewayRetryDelays = []time.Duration{0}, []time.Duration{0, 0, 0}
	defer func() { llmTransientRetryDelays, llmGatewayRetryDelays = oldTransient, oldGateway }()
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls <= 3 {
			http.Error(w, `{"message":"An invalid response was received from the upstream server"}`, http.StatusBadGateway)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "data: {\"choices\":[{\"delta\":{\"content\":\"ok\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n")
	}))
	defer server.Close()
	base := &OpenAIAdapter{provider: SECLLMProvider, baseURL: server.URL, apiKey: secFixtureKey, model: SECLLMDefaultModel, params: llmParams{MaxTokens: 8192, TopP: 1}, timeout: time.Second, streamResponses: true}
	got, err := ChatWithTransientRetry(context.Background(), base, []Message{{Role: "user", Content: "fixture"}})
	if err != nil || got != "ok" || calls != 4 {
		t.Fatalf("502 outage used the short transient schedule: calls=%d got=%q err=%v", calls, got, err)
	}
}

func TestLimiterRecoversThroughBudgetExhaustedCompletions(t *testing.T) {
	l := &sharedLLMLimiter{activeByTask: map[string]int{}, globalLimit: 12, effectiveLimit: 2, perTaskLimit: 5, perTaskBurst: 12}
	l.pressureUntil = time.Now().Add(-time.Second)
	for i := 0; i < 3; i++ {
		l.releaseWithOutcome("task", nil, 30*time.Second)
		l.releaseWithOutcome("task", errEmptyCompletionTruncated, 45*time.Second)
	}
	if l.effectiveLimit != 3 {
		t.Fatalf("reasoning budget exhaustion reset recovery: limit=%d streak=%d", l.effectiveLimit, l.successStreak)
	}
	l.releaseWithOutcome("task", errors.New("LLM SSE 读取中断: unexpected EOF"), time.Second)
	if l.successStreak != 0 {
		t.Fatal("a transport failure must still reset the healthy streak")
	}
	l.releaseWithOutcome("task", errors.New("LLM error 502: upstream"), time.Second)
	if l.effectiveLimit != 1 {
		t.Fatalf("gateway outage no longer applies pressure: %d", l.effectiveLimit)
	}
}

type deferredChainFixture struct {
	calls int
	reply func(call int) string
}

func (f *deferredChainFixture) Name() string                                              { return "fixture" }
func (f *deferredChainFixture) ChatStream(context.Context, []Message, func(string)) error { return nil }
func (f *deferredChainFixture) Chat(context.Context, []Message) (string, error) {
	f.calls++
	return f.reply(f.calls), nil
}

func decidedChainReply(first string, requests []EvidenceRequest, findings []FindingInput) string {
	checks := []BusinessChainCheck{}
	for _, d := range businessChainDimensions {
		checks = append(checks, BusinessChainCheck{Dimension: d, Status: "not_applicable", Reason: "已核对测试源码范围", Evidence: []FindingChainNode{{FilePath: "entry.java", Line: 1, Evidence: "return service.read(key);"}}})
	}
	checks[0].Status = first
	raw, _ := json.Marshal(map[string]interface{}{"job_id": "test-chain", "checks": checks, "findings": findings, "evidence_requests": requests})
	return string(raw)
}

func TestDecidedCandidateChainCompletesWhenRoundsRunOut(t *testing.T) {
	candidate := []FindingInput{{Title: "对象归属校验缺失", Description: "入口参数跨层进入对象读取", FilePath: "repo.java", LineNumber: 7, CodeSnippet: "return database.read(key);", CWE: "CWE-639"}}
	modelRequest := []EvidenceRequest{{Kind: "source", FilePath: "Model.java", Symbol: "Admin schema"}}
	growingSource := func() AgentInput {
		input := chainFixtureInput()
		lookups := 0
		input.ResolveFindingEvidence = func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult {
			lookups++
			return EvidenceLookupResult{Complete: true, References: []RepositorySourceReference{{FilePath: fmt.Sprintf("extra%d.java", lookups), Line: 1, EndLine: 1, Code: "int x = 1;"}}}
		}
		return input
	}
	llm := &deferredChainFixture{reply: func(int) string { return decidedChainReply("candidate", modelRequest, candidate) }}
	results := RunBusinessChainAudits(context.Background(), llm, growingSource())
	r := results[0]
	if r.Status != "completed" || r.CompletionBasis != "candidate_verification_deferred" || len(r.DeferredRequests) != 1 || len(r.RemainingRequests) != 0 || len(r.Findings) != 1 || len(r.Gaps) != 0 {
		t.Fatalf("decided candidate chain still failed on its verification requests: %+v", r)
	}
	if r.Findings[0].VerificationStatus != "needs_review" || r.Findings[0].VerificationMethod != "business_chain_discovery" {
		t.Fatalf("deferred completion confirmed the discovery: %+v", r.Findings[0])
	}

	llm = &deferredChainFixture{reply: func(int) string { return decidedChainReply("unknown", modelRequest, nil) }}
	r = RunBusinessChainAudits(context.Background(), llm, growingSource())[0]
	if r.Status == "completed" || r.CompletionBasis != "" || len(r.Gaps) == 0 || r.Gaps[len(r.Gaps)-1] != "chain_round_limit" {
		t.Fatalf("an unknown check was closed by deferral: %+v", r)
	}
}

func TestChainReRequestingSuppliedSourceClosesAfterReconciliation(t *testing.T) {
	supplied := chainFixtureInput().PrepareBusinessChain(context.Background(), BusinessChainJob{}, 0).References[0]
	request := []EvidenceRequest{{Kind: "source", FilePath: "entry.java", Line: 1, EndLine: 2}}
	run := func(missing []string) BusinessChainResult {
		input := chainFixtureInput()
		input.ResolveFindingEvidence = func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult {
			return EvidenceLookupResult{Complete: len(missing) == 0, Missing: missing, RequestedReferences: []RepositorySourceReference{supplied}}
		}
		llm := &deferredChainFixture{reply: func(int) string { return decidedChainReply("no_issue_observed", request, nil) }}
		return RunBusinessChainAudits(context.Background(), llm, input)[0]
	}
	if r := run(nil); r.Status != "completed" || r.CompletionBasis != "requested_source_already_supplied" || len(r.LookupReviews) != 2 || !r.LookupReviews[0].Reconcile {
		t.Fatalf("re-request of already supplied source kept a decided chain open: %+v", r)
	}
	if r := run([]string{"outside_scan_selection:Missing.java"}); r.Status == "completed" {
		t.Fatalf("a genuinely missing source was treated as supplied: %+v", r)
	}
}

func TestStreamCountsGatewayReasoningFieldWithoutReturningIt(t *testing.T) {
	body := strings.Join([]string{
		`data: {"choices":[{"delta":{"role":"assistant","reasoning":"internal thinking"}}]}`, "",
		`data: {"choices":[{"delta":{"reasoning":{"tokens":3}}}]}`, "",
		`data: {"choices":[{"delta":{"content":"{\"ok\":true}"},"finish_reason":"stop"}]}`, "",
		"data: [DONE]", "", "",
	}, "\n")
	got, err := readCompletionStreamObserved(context.Background(), io.NopCloser(strings.NewReader(body)), nil)
	if err != nil || got != `{"ok":true}` {
		t.Fatalf("reasoning field changed content or broke decoding: %q %v", got, err)
	}
	if text := (completionMessage{Reasoning: json.RawMessage(`"abc"`)}).reasoningText(); text != "abc" {
		t.Fatalf("string reasoning not counted: %q", text)
	}
}
