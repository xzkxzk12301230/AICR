package ai

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

type modelAwareSequenceLLM struct {
	provider  string
	model     string
	mu        sync.Mutex
	calls     int
	errs      []error
	responses []string
}

func (m *modelAwareSequenceLLM) Name() string  { return m.provider }
func (m *modelAwareSequenceLLM) Model() string { return m.model }
func (m *modelAwareSequenceLLM) ChatStream(context.Context, []Message, func(string)) error {
	return nil
}
func (m *modelAwareSequenceLLM) Chat(_ context.Context, _ []Message) (string, error) {
	m.mu.Lock()
	idx := m.calls
	m.calls++
	var err error
	if idx < len(m.errs) {
		err = m.errs[idx]
	}
	resp := "ok"
	if idx < len(m.responses) && m.responses[idx] != "" {
		resp = m.responses[idx]
	}
	m.mu.Unlock()
	if err != nil {
		return "", err
	}
	return resp, nil
}

func (m *modelAwareSequenceLLM) CallCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.calls
}

func TestBreaker1205LongCooldown429TripsImmediatelyOnAttemptOne(t *testing.T) {
	ResetProviderCircuitBreakersForTest()
	t.Cleanup(ResetProviderCircuitBreakersForTest)

	adapter := &modelAwareSequenceLLM{
		provider: "gemini",
		model:    "gemini-2.5-pro",
		errs: []error{
			errors.New(`LLM error 429: {"error":{"code":429,"message":"Resource has been exhausted (e.g. check quota). Please retry in 43954s."}}`),
		},
	}
	tracked := NewFatalLLMTrackingAdapter(adapter)

	start := time.Now()
	_, err := ChatWithTransientRetry(context.Background(), tracked, []Message{{Role: "user", Content: "audit"}})
	elapsed := time.Since(start)

	if adapter.CallCount() != 1 {
		t.Fatalf("expected 0 retries (1 physical attempt total), got %d calls", adapter.CallCount())
	}
	if elapsed > time.Second {
		t.Fatalf("expected immediate fast-stop without backoff sleep, elapsed=%s", elapsed)
	}
	var cooldownErr *ProviderCooldownError
	if !errors.As(err, &cooldownErr) {
		t.Fatalf("expected *ProviderCooldownError, got %T: %v", err, err)
	}
	if cooldownErr.Provider != "gemini" || cooldownErr.Model != "gemini-2.5-pro" {
		t.Fatalf("unexpected provider/model on cooldown error: %+v", cooldownErr)
	}
	if cooldownErr.ReportedSeconds != 43954 {
		t.Fatalf("expected ReportedSeconds=43954, got %d", cooldownErr.ReportedSeconds)
	}
	if cooldownErr.Cooldown != 15*time.Minute {
		t.Fatalf("expected in-memory breaker TTL capped at 15m, got %s", cooldownErr.Cooldown)
	}
	if !IsFatalLLMProviderError(err) || isTransientLLMError(err) {
		t.Fatalf("expected cooldown error to be fatal and non-transient: fatal=%t transient=%t", IsFatalLLMProviderError(err), isTransientLLMError(err))
	}
	if !IsFatalLLMProviderError(tracked.FatalError()) {
		t.Fatalf("expected FatalLLMTrackingAdapter to latch cooldown error, got %v", tracked.FatalError())
	}

	// Subsequent call on another adapter instance with the same (provider, model)
	// must be short-circuited before hitting the network.
	secondInstance := &modelAwareSequenceLLM{
		provider: "gemini",
		model:    "gemini-2.5-pro",
	}
	_, err2 := ChatWithTransientRetry(context.Background(), secondInstance, []Message{{Role: "user", Content: "audit-2"}})
	if secondInstance.CallCount() != 0 {
		t.Fatalf("open circuit breaker allowed %d physical calls", secondInstance.CallCount())
	}
	if !errors.As(err2, &cooldownErr) || cooldownErr.ReportedSeconds != 43954 {
		t.Fatalf("expected open breaker to return preserved ReportedSeconds=43954, got %v", err2)
	}

	// Also verify HTTP Retry-After header plumbing through OpenAIAdapter.
	httpCalls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		httpCalls++
		w.Header().Set("Retry-After", "3600")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"error":{"message":"rate limited"}}`))
	}))
	defer server.Close()

	httpAdapter := &OpenAIAdapter{
		provider: "openai",
		baseURL:  server.URL,
		apiKey:   "test-key",
		model:    "gpt-5-header-check",
		params:   llmParams{MaxTokens: 256, TopP: 1},
		timeout:  time.Second,
	}
	_, headerErr := ChatWithTransientRetry(context.Background(), httpAdapter, []Message{{Role: "user", Content: "ping"}})
	if httpCalls != 1 || !errors.As(headerErr, &cooldownErr) || cooldownErr.ReportedSeconds != 3600 {
		t.Fatalf("Retry-After HTTP header did not trip breaker on attempt 1: calls=%d err=%v", httpCalls, headerErr)
	}
}

func TestBreaker1205ConsecutiveRealmCoolingTripsAtTwelveWhileShort429RetriesNormally(t *testing.T) {
	ResetProviderCircuitBreakersForTest()
	t.Cleanup(ResetProviderCircuitBreakersForTest)

	origDelays := llmTransientRetryDelays
	llmTransientRetryDelays = []time.Duration{0, 0, 0}
	defer func() { llmTransientRetryDelays = origDelays }()

	// 1. Generic 2-attempt transient 429s must still retry normally and succeed,
	// resetting the consecutive-429 counter on success.
	transientAdapter := &modelAwareSequenceLLM{
		provider: "openai",
		model:    "gpt-5-transient",
		errs: []error{
			errors.New("LLM error 429: rate limit exceeded"),
			errors.New("LLM error 429: rate limit exceeded"),
			nil,
		},
		responses: []string{"", "", "recovered-ok"},
	}
	resp, err := ChatWithTransientRetry(context.Background(), transientAdapter, []Message{{Role: "user", Content: "hi"}})
	if err != nil || resp != "recovered-ok" || transientAdapter.CallCount() != 3 {
		t.Fatalf("generic 2-attempt transient 429 failed to retry normally: resp=%q calls=%d err=%v", resp, transientAdapter.CallCount(), err)
	}

	// 2. Short "retry in 4s" (1 <= N < 120) honors max(delay, 4s) without tripping breaker.
	synctest.Test(t, func(t *testing.T) {
		ResetProviderCircuitBreakersForTest()
		llmTransientRetryDelays = []time.Duration{2 * time.Second, 5 * time.Second, 10 * time.Second}
		shortHintAdapter := &modelAwareSequenceLLM{
			provider: "openai",
			model:    "gpt-5-short-hint",
			errs: []error{
				errors.New("LLM error 429: rate limit, retry in 4s"),
				nil,
			},
			responses: []string{"", "after-4s"},
		}
		t0 := time.Now()
		got, shortErr := ChatWithTransientRetry(context.Background(), shortHintAdapter, []Message{{Role: "user", Content: "hi"}})
		waited := time.Since(t0)
		if shortErr != nil || got != "after-4s" || waited < 4*time.Second || waited >= 10*time.Second {
			t.Fatalf("short retry-in hint not honored: got=%q waited=%s err=%v", got, waited, shortErr)
		}
	})
	llmTransientRetryDelays = []time.Duration{0, 0, 0}

	// 3. Twelve consecutive "every usable account in realm 'intl' is cooling" 429s
	// with 0 successes within 60s trip the circuit breaker on the 12th failure.
	coolingErr := errors.New("LLM error 429: every usable account in realm 'intl' is cooling")
	coolingSeq := make([]error, 20)
	for i := range coolingSeq {
		coolingSeq[i] = coolingErr
	}
	coolingAdapter := &modelAwareSequenceLLM{
		provider: "sec",
		model:    "realm-intl-model",
		errs:     coolingSeq,
	}

	// Calls 1..4 (first ChatWithTransientRetry: 1 initial + 3 retries = 4 failures -> still transient).
	_, err1 := ChatWithTransientRetry(context.Background(), coolingAdapter, []Message{{Role: "user", Content: "w1"}})
	if err1 == nil || IsFatalLLMProviderError(err1) || coolingAdapter.CallCount() != 4 {
		t.Fatalf("after 4 cooling 429s expected non-fatal retry exhaustion: calls=%d err=%v", coolingAdapter.CallCount(), err1)
	}
	// Calls 5..8 (second ChatWithTransientRetry: 8 failures -> still transient).
	_, err2 := ChatWithTransientRetry(context.Background(), coolingAdapter, []Message{{Role: "user", Content: "w2"}})
	if err2 == nil || IsFatalLLMProviderError(err2) || coolingAdapter.CallCount() != 8 {
		t.Fatalf("after 8 cooling 429s expected non-fatal retry exhaustion: calls=%d err=%v", coolingAdapter.CallCount(), err2)
	}
	// Calls 9..12 (third ChatWithTransientRetry: 12th consecutive 429 trips breaker immediately!).
	_, err3 := ChatWithTransientRetry(context.Background(), coolingAdapter, []Message{{Role: "user", Content: "w3"}})
	var cooldownErr *ProviderCooldownError
	if !errors.As(err3, &cooldownErr) || !IsFatalLLMProviderError(err3) || coolingAdapter.CallCount() != 12 {
		t.Fatalf("expected 12th consecutive cooling 429 to trip breaker: calls=%d err=%v", coolingAdapter.CallCount(), err3)
	}
	if cooldownErr.Cooldown != 5*time.Minute || cooldownErr.ReportedSeconds != 0 {
		t.Fatalf("expected default 5m breaker TTL with ReportedSeconds=0, got cooldown=%s reported=%d", cooldownErr.Cooldown, cooldownErr.ReportedSeconds)
	}

	// Call 13 is blocked preflight with 0 additional adapter calls.
	_, err4 := ChatWithTransientRetry(context.Background(), coolingAdapter, []Message{{Role: "user", Content: "w4"}})
	if !errors.As(err4, &cooldownErr) || coolingAdapter.CallCount() != 12 {
		t.Fatalf("expected open breaker to block call 13 with 0 physical calls, got calls=%d err=%v", coolingAdapter.CallCount(), err4)
	}
}

type chainCooldownAbortLLM struct {
	provider string
	model    string
	calls    atomic.Int32
}

func (a *chainCooldownAbortLLM) Name() string  { return a.provider }
func (a *chainCooldownAbortLLM) Model() string { return a.model }
func (a *chainCooldownAbortLLM) ChatStream(context.Context, []Message, func(string)) error {
	return nil
}
func (a *chainCooldownAbortLLM) Chat(_ context.Context, messages []Message) (string, error) {
	n := a.calls.Add(1)
	var p struct {
		ID string `json:"job_id"`
	}
	_ = json.Unmarshal([]byte(messages[len(messages)-1].Content), &p)
	if n == 1 {
		return chainFixtureReply(p.ID, "no_issue_observed", nil), nil
	}
	return "", errors.New("LLM error 429: Quota exceeded for metric, please retry in 43954s")
}

func TestBreaker1205FatalCooldownAbortsExecuteWithBusinessChainsInsteadOfPartial(t *testing.T) {
	ResetProviderCircuitBreakersForTest()
	t.Cleanup(ResetProviderCircuitBreakersForTest)

	jobs := make([]BusinessChainJob, 12)
	for i := range jobs {
		jobs[i] = BusinessChainJob{
			ID:                fmt.Sprintf("chain-%02d", i+1),
			SourceFingerprint: "fp-1",
			Entry:             FunctionSecuritySummary{ID: fmt.Sprintf("entry-%02d", i+1), FilePath: "entry.java", Line: 1},
		}
	}

	var savedMu sync.Mutex
	savedStates := map[string]BusinessChainState{}
	input := AgentInput{
		Context:     map[string]string{},
		WorkerLimit: 2,
		// Scanner source files empty -> source pass completes cleanly, then runs chains.
		BusinessChainJobs: jobs,
		PrepareBusinessChain: func(context.Context, BusinessChainJob, int) BusinessChainPacket {
			return BusinessChainPacket{
				References: []RepositorySourceReference{
					{FilePath: "entry.java", Line: 1, EndLine: 2, Code: "return service.read(key);\n}"},
				},
			}
		},
		SaveBusinessChainState: func(state BusinessChainState) error {
			savedMu.Lock()
			savedStates[state.Result.JobID] = state
			savedMu.Unlock()
			return nil
		},
	}

	llm := &chainCooldownAbortLLM{provider: "gemini", model: "gemini-2.5-chain-abort"}
	output, err := (&ScannerAgent{llm: llm}).executeWithBusinessChains(context.Background(), input)
	if err == nil {
		t.Fatalf("expected executeWithBusinessChains to abort with fatal error, got output=%+v", output)
	}
	if output != nil {
		t.Fatalf("expected nil output on fatal cooldown abort rather than partial output: %+v", output)
	}
	var cooldownErr *ProviderCooldownError
	if !errors.As(err, &cooldownErr) || !IsFatalLLMProviderError(err) {
		t.Fatalf("expected wrapped *ProviderCooldownError, got %T: %v", err, err)
	}
	if gotCalls := llm.calls.Load(); gotCalls > 3 {
		t.Fatalf("expected remaining chains to abort immediately without draining 12 chains, physical calls=%d", gotCalls)
	}
	savedMu.Lock()
	defer savedMu.Unlock()
	if st, ok := savedStates["chain-01"]; ok && st.Result.Status == "completed" {
		if !BusinessChainStateTerminal(st, jobs[0]) {
			t.Fatalf("completed chain checkpoint before cooldown should remain reusable/terminal")
		}
	}
	for id, st := range savedStates {
		if st.Result.Status != "completed" && BusinessChainStateTerminal(st, BusinessChainJob{ID: id, SourceFingerprint: "fp-1", Entry: FunctionSecuritySummary{FilePath: "entry.java"}}) {
			t.Fatalf("aborted chain %s must remain retryable on resume, got failure=%+v", id, st.Result.Failure)
		}
	}
}

type concurrencyTrackingScannerLLM struct {
	sourceActive      atomic.Int32
	maxSourceActive   atomic.Int32
	chainActive       atomic.Int32
	maxChainActive    atomic.Int32
	chainBarrierCount int32
	chainArrived      atomic.Int32
	chainRelease      chan struct{}
	releaseOnce       sync.Once
}

func (a *concurrencyTrackingScannerLLM) Name() string { return "concurrency-fixture" }
func (a *concurrencyTrackingScannerLLM) ChatStream(context.Context, []Message, func(string)) error {
	return nil
}
func (a *concurrencyTrackingScannerLLM) Chat(_ context.Context, messages []Message) (string, error) {
	userContent := messages[len(messages)-1].Content
	var chainPayload struct {
		JobID string `json:"job_id"`
	}
	if json.Unmarshal([]byte(userContent), &chainPayload) == nil && strings.HasPrefix(chainPayload.JobID, "chain-") {
		cur := a.chainActive.Add(1)
		for {
			prev := a.maxChainActive.Load()
			if cur <= prev || a.maxChainActive.CompareAndSwap(prev, cur) {
				break
			}
		}
		if a.chainArrived.Add(1) >= a.chainBarrierCount {
			a.releaseOnce.Do(func() { close(a.chainRelease) })
		}
		select {
		case <-a.chainRelease:
		case <-time.After(2 * time.Second):
		}
		a.chainActive.Add(-1)
		return chainFixtureReply(chainPayload.JobID, "no_issue_observed", nil), nil
	}

	cur := a.sourceActive.Add(1)
	for {
		prev := a.maxSourceActive.Load()
		if cur <= prev || a.maxSourceActive.CompareAndSwap(prev, cur) {
			break
		}
	}
	time.Sleep(30 * time.Millisecond)
	a.sourceActive.Add(-1)
	return "[]", nil
}

func TestBreaker1205ExecuteWithBusinessChainsUpgradesWorkerLimitToFullWorkerLimit(t *testing.T) {
	for _, fullWorkers := range []int{3, 4} {
		t.Run(fmt.Sprintf("full_workers_%d", fullWorkers), func(t *testing.T) {
			llm := &concurrencyTrackingScannerLLM{
				chainBarrierCount: int32(fullWorkers),
				chainRelease:      make(chan struct{}),
			}
			jobs := make([]BusinessChainJob, fullWorkers)
			for i := range jobs {
				jobs[i] = BusinessChainJob{
					ID:    fmt.Sprintf("chain-%d", i+1),
					Entry: FunctionSecuritySummary{ID: fmt.Sprintf("entry-%d", i+1), FilePath: "entry.java", Line: 1},
				}
			}
			files := make([]string, fullWorkers)
			for i := range files {
				files[i] = fmt.Sprintf("File: f%d.java\n```java\n1 | class F%d {}\n```", i+1, i+1)
			}

			// Scanner starts capped at scannerWorkerLimit=2 during source discovery,
			// then upgrades to FullWorkerLimit (3 or 4) for Business Chain Audit.
			input := AgentInput{
				Context:           map[string]string{},
				Files:             files,
				WorkerLimit:       2,
				FullWorkerLimit:   fullWorkers,
				BusinessChainJobs: jobs,
				PrepareBusinessChain: func(context.Context, BusinessChainJob, int) BusinessChainPacket {
					return BusinessChainPacket{
						References: []RepositorySourceReference{
							{FilePath: "entry.java", Line: 1, EndLine: 2, Code: "return service.read(key);\n}"},
						},
					}
				},
			}

			out, err := (&ScannerAgent{llm: llm}).executeWithBusinessChains(context.Background(), input)
			if err != nil || out == nil {
				t.Fatalf("executeWithBusinessChains failed: out=%+v err=%v", out, err)
			}
			if gotSourceMax := int(llm.maxSourceActive.Load()); gotSourceMax > 2 {
				t.Fatalf("expected source discovery concurrency <= 2, got %d", gotSourceMax)
			}
			if gotChainMax := int(llm.maxChainActive.Load()); gotChainMax != fullWorkers {
				t.Fatalf("expected business chain audit concurrency to upgrade to %d, got %d", fullWorkers, gotChainMax)
			}
		})
	}

	// Also verify Orchestrator.runScannerAnalyzerPipeline wires FullWorkerLimit=3 when WorkerLimit=3 (scannerWorkerLimit=2).
	pipelineLLM := &concurrencyTrackingScannerLLM{
		chainBarrierCount: 3,
		chainRelease:      make(chan struct{}),
	}
	orch := NewOrchestrator(pipelineLLM)
	jobs := []BusinessChainJob{
		{ID: "chain-1", Entry: FunctionSecuritySummary{ID: "e1", FilePath: "entry.java", Line: 1}},
		{ID: "chain-2", Entry: FunctionSecuritySummary{ID: "e2", FilePath: "entry.java", Line: 1}},
		{ID: "chain-3", Entry: FunctionSecuritySummary{ID: "e3", FilePath: "entry.java", Line: 1}},
	}
	orchInput := AgentInput{
		Context: map[string]string{"resume_agent": string(AgentScanner)},
		Files: []string{
			"File: a.java\n```java\n1 | class A {}\n```",
			"File: b.java\n```java\n1 | class B {}\n```",
			"File: c.java\n```java\n1 | class C {}\n```",
		},
		WorkerLimit:       3,
		BusinessChainJobs: jobs,
		PrepareBusinessChain: func(context.Context, BusinessChainJob, int) BusinessChainPacket {
			return BusinessChainPacket{
				References: []RepositorySourceReference{
					{FilePath: "entry.java", Line: 1, EndLine: 2, Code: "return service.read(key);\n}"},
				},
			}
		},
	}
	if _, err := orch.Run(context.Background(), orchInput, nil); err != nil {
		t.Fatalf("orchestrator pipeline run failed: %v", err)
	}
	if gotSourceMax := int(pipelineLLM.maxSourceActive.Load()); gotSourceMax > 2 {
		t.Fatalf("pipeline scannerWorkerLimit exceeded 2 during source pass: got %d", gotSourceMax)
	}
	if gotChainMax := int(pipelineLLM.maxChainActive.Load()); gotChainMax != 3 {
		t.Fatalf("pipeline did not release FullWorkerLimit=3 to business chains: got %d", gotChainMax)
	}
}

func TestBreaker1205DiscoveryExpansionDoesNotPolluteRequestedAgainAndShowsSuppliedIntervals(t *testing.T) {
	createRef := RepositorySourceReference{
		FilePath: "controllers/paymentController/create.js",
		Line:     1,
		EndLine:  4,
		Code:     "const create = async (req, res) => {\n  const amount = req.body.amount;\n  return Payment.create({ amount });\n};",
	}
	// Longer already-supplied file so 1..2 sub-interval hits businessChainSourceIntervalSupplied too.
	helperRef := RepositorySourceReference{
		FilePath: "controllers/paymentController/helper.js",
		Line:     1,
		EndLine:  4,
		Code:     "const normalize = (v) => v;\nconst format = (v) => String(v);\nmodule.exports = { normalize, format };\n// end",
	}
	updateRef := RepositorySourceReference{
		FilePath: "controllers/paymentController/update.js",
		Line:     1,
		EndLine:  3,
		Code:     "const update = async (req, res) => {\n  return Payment.findOneAndUpdate({ _id: req.params.id }, req.body);\n};",
	}

	input := AgentInput{
		WorkerLimit: 1,
		BusinessChainJobs: []BusinessChainJob{
			{
				ID:    "payment-chain",
				Entry: FunctionSecuritySummary{ID: "create", FilePath: createRef.FilePath, Line: 1},
			},
		},
		PrepareBusinessChain: func(context.Context, BusinessChainJob, int) BusinessChainPacket {
			return BusinessChainPacket{
				References: []RepositorySourceReference{createRef, helperRef},
			}
		},
	}

	input.ResolveFindingEvidence = func(_ context.Context, anchor FindingInput, reqs []EvidenceRequest) EvidenceLookupResult {
		// Step 1: initial search_files inventory call returns directory targets
		// including already-supplied create.js + helper.js alongside fresh update.js.
		if len(reqs) == 1 && reqs[0].Kind == "search_files" {
			targets := []EvidenceRequest{
				{Kind: "source", FilePath: createRef.FilePath, Line: 1, EndLine: 4},
				{Kind: "source", FilePath: helperRef.FilePath, Line: 1, EndLine: 2},
				{Kind: "source", FilePath: updateRef.FilePath, Line: 1, EndLine: 3},
			}
			return EvidenceLookupResult{
				Complete: false,
				Feedback: []string{`Local inventory: ["controllers/paymentController/create.js","controllers/paymentController/helper.js","controllers/paymentController/update.js"]`},
				RequestStatuses: []EvidenceRequestStatus{
					{
						Request: reqs[0],
						Status:  "inventoried",
						Targets: targets,
					},
				},
			}
		}

		// Step 2: discovery-to-source expansion follow-up.
		seenSet := map[string]bool{}
		if anchor.EvidenceRecovery != nil {
			for _, k := range anchor.EvidenceRecovery.Seen {
				seenSet[k] = true
			}
		}
		var out EvidenceLookupResult
		out.Complete = true
		for _, q := range reqs {
			switch q.FilePath {
			case createRef.FilePath:
				// Exact fingerprint match in Seen -> resolver puts it in RequestedReferences.
				if seenSet[EvidenceReferenceFingerprint(createRef)] {
					out.RequestedReferences = append(out.RequestedReferences, createRef)
				} else {
					out.References = append(out.References, createRef)
				}
			case helperRef.FilePath:
				// Narrower sub-interval -> different fingerprint, lands in References and
				// hits businessChainSourceIntervalSupplied in business_chain_audit.go.
				sub := RepositorySourceReference{
					FilePath: helperRef.FilePath,
					Line:     1,
					EndLine:  2,
					Code:     "const normalize = (v) => v;\nconst format = (v) => String(v);",
				}
				out.References = append(out.References, sub)
			case updateRef.FilePath:
				out.References = append(out.References, updateRef)
			}
		}
		return out
	}

	var prompts []string
	adapter := &chainProgressFixture{}
	adapter.respond = func(id string, _ BusinessChainPacket) string {
		userPayload := adapter.messages[len(adapter.messages)-1][1].Content
		prompts = append(prompts, userPayload)
		checks := make([]BusinessChainCheck, 0, len(businessChainDimensions))
		for _, dim := range businessChainDimensions {
			checks = append(checks, BusinessChainCheck{
				Dimension: dim,
				Status:    "no_issue_observed",
				Reason:    "已结合目录内所有控制器源码完成核验",
				Evidence: []FindingChainNode{
					{FilePath: createRef.FilePath, Line: 1, Evidence: "const create = async (req, res) => {"},
				},
			})
		}
		decision := businessChainDecision{JobID: id, Checks: checks}
		if adapter.calls == 1 {
			decision.Requests = []EvidenceRequest{
				{
					Kind:     "search_files",
					FilePath: "controllers/paymentController",
				},
			}
		}
		raw, _ := json.Marshal(decision)
		return string(raw)
	}

	results := RunBusinessChainAudits(context.Background(), adapter, input)
	if len(results) != 1 || results[0].Status != "completed" {
		t.Fatalf("expected completed chain audit, got %+v", results)
	}
	res := results[0]
	if len(res.LookupReviews) != 1 {
		t.Fatalf("expected 1 lookup review, got %d: %+v", len(res.LookupReviews), res.LookupReviews)
	}
	review := res.LookupReviews[0]
	if len(review.RequestedAgain) != 0 {
		t.Fatalf("discovery expansion polluted LookupReviews.RequestedAgain with already-supplied files: %+v", review.RequestedAgain)
	}
	if len(review.Provided) != 1 || review.Provided[0].FilePath != updateRef.FilePath {
		t.Fatalf("expected only fresh sibling %s in Provided, got %+v", updateRef.FilePath, review.Provided)
	}
	if len(prompts) < 2 {
		t.Fatalf("expected 2 prompt rounds, got %d", len(prompts))
	}
	if !strings.Contains(prompts[0], "controllers/paymentController/create.js:1-4") ||
		!strings.Contains(prompts[0], "controllers/paymentController/helper.js:1-4") {
		t.Fatalf("round 1 prompt missing compact supplied_current_source summary: %s", prompts[0])
	}
	if !strings.Contains(prompts[1], "controllers/paymentController/update.js:1-3") {
		t.Fatalf("round 2 prompt missing newly supplied update.js interval in supplied_current_source: %s", prompts[1])
	}
}

func TestBreaker1205ShortRetryHintsAndBareQuotaExceededNeverTripFatalCooldown(t *testing.T) {
	ResetProviderCircuitBreakersForTest()
	t.Cleanup(ResetProviderCircuitBreakersForTest)

	origDelays := llmTransientRetryDelays
	llmTransientRetryDelays = []time.Duration{0, 0, 0}
	defer func() { llmTransientRetryDelays = origDelays }()

	// 1. Bare "429: quota exceeded" without long cooldown is treated as transient RPM throttling, not instant hardQuota.
	bareQuotaAdapter := &modelAwareSequenceLLM{
		provider: "openai",
		model:    "gpt-5-bare-quota",
		errs: []error{
			errors.New("LLM error 429: quota exceeded"),
			errors.New("LLM error 429: quota exceeded"),
			nil,
		},
		responses: []string{"", "", "bare-quota-recovered"},
	}
	got, err := ChatWithTransientRetry(context.Background(), bareQuotaAdapter, []Message{{Role: "user", Content: "hi"}})
	if err != nil || got != "bare-quota-recovered" || bareQuotaAdapter.CallCount() != 3 {
		t.Fatalf("bare quota exceeded without duration should retry transiently: got=%q calls=%d err=%v", got, bareQuotaAdapter.CallCount(), err)
	}

	// 2. Explicit billing exhaustion without duration STILL trips hardQuota on attempt 1 with 5m TTL.
	billingAdapter := &modelAwareSequenceLLM{
		provider: "openai",
		model:    "gpt-5-billing-dead",
		errs: []error{
			errors.New("LLM error 429: insufficient_quota (billing_hard_limit_reached)"),
		},
	}
	_, billingErr := ChatWithTransientRetry(context.Background(), billingAdapter, []Message{{Role: "user", Content: "hi"}})
	var cooldownErr *ProviderCooldownError
	if !errors.As(billingErr, &cooldownErr) || billingAdapter.CallCount() != 1 || cooldownErr.Cooldown != 5*time.Minute {
		t.Fatalf("explicit insufficient_quota should trip on attempt 1 with 5m TTL: calls=%d err=%v", billingAdapter.CallCount(), billingErr)
	}

	// 3. Twenty short "retry in 1s" 429s (5 outer calls * 4 attempts = 20 physical 429s) NEVER trip fatal cooldown.
	synctest.Test(t, func(t *testing.T) {
		ResetProviderCircuitBreakersForTest()
		llmTransientRetryDelays = []time.Duration{0, 0, 0}
		shortErrs := make([]error, 24)
		for i := range shortErrs {
			shortErrs[i] = errors.New("LLM error 429: per-minute rate limit, retry in 1s")
		}
		shortBurstAdapter := &modelAwareSequenceLLM{
			provider: "openai",
			model:    "deepseek-v4.1-flash",
			errs:     shortErrs,
		}
		for call := 1; call <= 5; call++ {
			_, burstErr := ChatWithTransientRetry(context.Background(), shortBurstAdapter, []Message{{Role: "user", Content: "burst"}})
			if burstErr == nil || IsFatalLLMProviderError(burstErr) {
				t.Fatalf("outer call %d (physical=%d) with short retry-in hint falsely tripped fatal breaker: %v", call, shortBurstAdapter.CallCount(), burstErr)
			}
		}
		if shortBurstAdapter.CallCount() != 20 {
			t.Fatalf("expected all 20 physical short-hint attempts to execute without breaker short-circuit, got %d", shortBurstAdapter.CallCount())
		}
	})
	llmTransientRetryDelays = []time.Duration{0, 0, 0}

	// 4. Four concurrent workers exhausting generic unannotated 429s (4 * 4 = 16 physical 429s, 4 outer exhaustions)
	// must NOT trip the fatal breaker, whereas 12 full outer exhaustions DO trip with 5m TTL.
	genericErrs := make([]error, 60)
	for i := range genericErrs {
		genericErrs[i] = errors.New("LLM error 429: Too Many Requests")
	}
	genericAdapter := &modelAwareSequenceLLM{
		provider: "openai",
		model:    "gpt-5-generic-burst",
		errs:     genericErrs,
	}
	for outer := 1; outer <= 11; outer++ {
		_, gErr := ChatWithTransientRetry(context.Background(), genericAdapter, []Message{{Role: "user", Content: "u"}})
		if gErr == nil || IsFatalLLMProviderError(gErr) {
			t.Fatalf("outer call %d (physical=%d) should remain non-fatal transient exhaustion, got %v", outer, genericAdapter.CallCount(), gErr)
		}
	}
	if genericAdapter.CallCount() != 44 {
		t.Fatalf("expected 11 * 4 = 44 physical calls before 12th outer exhaustion, got %d", genericAdapter.CallCount())
	}
	_, twelfthErr := ChatWithTransientRetry(context.Background(), genericAdapter, []Message{{Role: "user", Content: "u12"}})
	if !errors.As(twelfthErr, &cooldownErr) || !IsFatalLLMProviderError(twelfthErr) || cooldownErr.Cooldown != 5*time.Minute {
		t.Fatalf("12th consecutive outer exhaustion should trip breaker with 5m TTL, got %v", twelfthErr)
	}
}

func TestRouteCapability1205NonLoopbackDialectPersistsAcrossSimulatedRestart(t *testing.T) {
	cacheFile := filepath.Join(t.TempDir(), "aicr_route_caps_test.json")
	t.Setenv(routeCapabilityCacheEnvVar, cacheFile)
	ResetRouteCapabilityMemoryForTest()
	t.Cleanup(ResetRouteCapabilityMemoryForTest)

	prodAdapter := &OpenAIAdapter{
		provider: "deepseek",
		baseURL:  "https://llm-gateway.corp.example/v1",
		apiKey:   "super-secret-api-key-never-persist",
		model:    "deepseek-v4.1-flash",
	}
	markRouteJSONObjectSupport(prodAdapter, true)
	recordRouteAcceptedMaxTokens(prodAdapter, 32768)
	markRouteEmitsReasoning(prodAdapter)
	_, ok := advanceRouteThinkingDialect(prodAdapter, ThinkingDialectChatTemplateKwargs, true)
	if !ok {
		t.Fatal("expected advanceRouteThinkingDialect to advance to ThinkingDialectThinkingDisabled")
	}
	markRouteThinkingDialectVerified(prodAdapter, ThinkingDialectThinkingDisabled)

	// Loopback httptest route must NOT be written to the persistent cache file.
	loopbackAdapter := &OpenAIAdapter{
		provider: "openai",
		baseURL:  "http://127.0.0.1:19999/v1",
		apiKey:   "test-key",
		model:    "loopback-ephemeral-model",
	}
	markRouteThinkingDialectVerified(loopbackAdapter, ThinkingDialectReasoningEffortLow)

	rawDisk, err := os.ReadFile(cacheFile)
	if err != nil {
		t.Fatalf("expected persistent route capability cache file to be written: %v", err)
	}
	if strings.Contains(string(rawDisk), prodAdapter.apiKey) || strings.Contains(string(rawDisk), "llm-gateway.corp.example") || strings.Contains(string(rawDisk), "loopback-ephemeral-model") {
		t.Fatalf("persistent route cache leaked secret, raw URL, or loopback route: %s", string(rawDisk))
	}

	// Simulate backend restart by wiping all in-memory state.
	ResetRouteCapabilityMemoryForTest()

	if _, loopbackOK := GetRouteCapabilitySnapshot("openai", loopbackAdapter.baseURL, loopbackAdapter.model); loopbackOK {
		t.Fatal("loopback route should not reload from persistent disk cache")
	}

	snap, loaded := GetRouteCapabilitySnapshot("deepseek", prodAdapter.baseURL, prodAdapter.model)
	if !loaded {
		t.Fatal("expected non-loopback route capability snapshot to reload from disk after simulated restart")
	}
	if !snap.ThinkingDialectVerified || snap.ThinkingDialect != ThinkingDialectThinkingDisabled || !snap.JSONObjectSupported || snap.MaxAcceptedOutputTokens != 32768 {
		t.Fatalf("unexpected reloaded capability snapshot: %+v", snap)
	}
	dialect, usable := currentRouteThinkingDialect(prodAdapter)
	if !usable || dialect != ThinkingDialectThinkingDisabled {
		t.Fatalf("expected restarted adapter to immediately select thinking.disabled, got usable=%t dialect=%s", usable, dialect.String())
	}
}
