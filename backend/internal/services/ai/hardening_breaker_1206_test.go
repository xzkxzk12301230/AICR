package ai

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

type gatewayStubLLM struct {
	provider string
	model    string
	baseURL  string
	calls    atomic.Int32
	chatFn   func(ctx context.Context, call int32) (string, error)
}

func (g *gatewayStubLLM) Name() string    { return g.provider }
func (g *gatewayStubLLM) Model() string   { return g.model }
func (g *gatewayStubLLM) BaseURL() string { return g.baseURL }
func (g *gatewayStubLLM) ChatStream(context.Context, []Message, func(string)) error {
	return nil
}
func (g *gatewayStubLLM) Chat(ctx context.Context, _ []Message) (string, error) {
	n := g.calls.Add(1)
	if g.chatFn != nil {
		return g.chatFn(ctx, n)
	}
	return "ok", nil
}

func TestHardeningBreaker1206SameGatewayBaseURLSharesRealmCoolingAcrossModels(t *testing.T) {
	ResetProviderCircuitBreakersForTest()
	t.Cleanup(ResetProviderCircuitBreakersForTest)

	origDelays := llmTransientRetryDelays
	llmTransientRetryDelays = []time.Duration{0, 0, 0}
	defer func() { llmTransientRetryDelays = origDelays }()

	var serverHits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		serverHits.Add(1)
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"error":{"message":"every usable account in realm 'intl' is cooling"}}`))
	}))
	defer server.Close()

	upperURL := strings.Replace(server.URL, "http://127.0.0.1", "HTTP://127.0.0.1", 1)
	scannerAdapter := &OpenAIAdapter{
		provider: "sec",
		baseURL:  server.URL + "/v1/",
		apiKey:   "test-key",
		model:    "deepseek-v3.1-scanner",
		params:   llmParams{MaxTokens: 256, TopP: 1},
		timeout:  time.Second,
	}
	analyzerAdapter := &OpenAIAdapter{
		provider: "sec",
		baseURL:  upperURL + "/v1",
		apiKey:   "test-key",
		model:    "qwen3-235b-analyzer",
		params:   llmParams{MaxTokens: 256, TopP: 1},
		timeout:  time.Second,
	}
	confirmerAdapter := &OpenAIAdapter{
		provider: "sec",
		baseURL:  server.URL + "/v1",
		apiKey:   "test-key",
		model:    "glm-4.6-confirmer",
		params:   llmParams{MaxTokens: 256, TopP: 1},
		timeout:  time.Second,
	}

	// Verify normalized scopeKey matches across trailing slash & uppercase scheme/host.
	_, _, scopeScanner := adapterCircuitBreakerIdentity(scannerAdapter)
	_, _, scopeAnalyzer := adapterCircuitBreakerIdentity(analyzerAdapter)
	if scopeScanner != scopeAnalyzer || !strings.Contains(scopeScanner, "|url:") {
		t.Fatalf("expected identical gateway URL scopeKey, got %q vs %q", scopeScanner, scopeAnalyzer)
	}

	// Empty-baseURL OpenAIAdapter stays model-scoped for unit test isolation.
	emptyBaseAdapter := &OpenAIAdapter{provider: "sec", model: "isolated-unit-model"}
	_, _, scopeEmpty := adapterCircuitBreakerIdentity(emptyBaseAdapter)
	if scopeEmpty != "sec|isolated-unit-model" {
		t.Fatalf("expected empty-baseURL adapter to stay model-scoped, got %q", scopeEmpty)
	}

	// 2 outer calls on scannerAdapter -> 8 physical cooling 429s on shared gateway.
	for i := 0; i < 2; i++ {
		_, err := ChatWithTransientRetry(context.Background(), scannerAdapter, []Message{{Role: "user", Content: "scan"}})
		if err == nil || IsFatalLLMProviderError(err) {
			t.Fatalf("call %d expected non-fatal retry exhaustion, got %v", i+1, err)
		}
	}
	if serverHits.Load() != 8 {
		t.Fatalf("expected 8 server hits from scannerAdapter, got %d", serverHits.Load())
	}

	// 1 outer call on analyzerAdapter (different model, same gateway!) hits 9..12 and trips on 12th!
	_, errTrip := ChatWithTransientRetry(context.Background(), analyzerAdapter, []Message{{Role: "user", Content: "analyze"}})
	var cooldownErr *ProviderCooldownError
	if !errors.As(errTrip, &cooldownErr) || cooldownErr.Kind != "rate_limit" || serverHits.Load() != 12 {
		t.Fatalf("expected 12th cross-model cooling 429 to trip gateway breaker: hits=%d err=%v", serverHits.Load(), errTrip)
	}

	// confirmerAdapter (3rd model on same gateway) is blocked preflight with 0 extra network hits.
	_, errPreflight := ChatWithTransientRetry(context.Background(), confirmerAdapter, []Message{{Role: "user", Content: "confirm"}})
	if !errors.As(errPreflight, &cooldownErr) || serverHits.Load() != 12 {
		t.Fatalf("expected confirmerAdapter to be blocked preflight at 12 hits: hits=%d err=%v", serverHits.Load(), errPreflight)
	}

	// Unrelated empty-baseURL stub with same provider does NOT share the open gateway breaker.
	isolatedStub := &modelAwareSequenceLLM{provider: "sec", model: "isolated-unit-model", responses: []string{"isolated-ok"}}
	gotIsolated, isoErr := ChatWithTransientRetry(context.Background(), isolatedStub, []Message{{Role: "user", Content: "ping"}})
	if isoErr != nil || gotIsolated != "isolated-ok" {
		t.Fatalf("empty-baseURL stub leaked gateway breaker state: got=%q err=%v", gotIsolated, isoErr)
	}
}

func TestHardeningBreaker1206SuccessDecaysTwoFailuresSoNineFailOnePassStillTrips(t *testing.T) {
	ResetProviderCircuitBreakersForTest()
	t.Cleanup(ResetProviderCircuitBreakersForTest)

	origDelays := llmTransientRetryDelays
	llmTransientRetryDelays = []time.Duration{0, 0, 0}
	defer func() { llmTransientRetryDelays = origDelays }()

	coolingErr := errors.New("LLM error 429: every usable account in realm 'intl' is cooling")

	// Sequence:
	// - Outer 1: 4 cooling fails (count = 4)
	// - Outer 2: 4 cooling fails (count = 8)
	// - Outer 3: 1 cooling fail (count = 9), then 1 success -> decays by 2 (9 -> 7), NOT 0!
	// - Outer 4: 4 cooling fails (count = 7 + 4 = 11 -> still non-fatal)
	// - Outer 5: 1st attempt is 12th active failure -> TRIPS breaker immediately!
	errs := []error{
		coolingErr, coolingErr, coolingErr, coolingErr, // calls 1..4 (count=4)
		coolingErr, coolingErr, coolingErr, coolingErr, // calls 5..8 (count=8)
		coolingErr, nil, // call 9 (count=9), call 10 succeeds (decays 9 -> 7)
		coolingErr, coolingErr, coolingErr, coolingErr, // calls 11..14 (count=11)
		coolingErr, coolingErr, // call 15 (count=12 -> trips!)
	}
	adapter := &modelAwareSequenceLLM{
		provider: "sec",
		model:    "decay-check-model",
		errs:     errs,
	}

	_, err1 := ChatWithTransientRetry(context.Background(), adapter, []Message{{Role: "user", Content: "u1"}})
	_, err2 := ChatWithTransientRetry(context.Background(), adapter, []Message{{Role: "user", Content: "u2"}})
	if IsFatalLLMProviderError(err1) || IsFatalLLMProviderError(err2) || adapter.CallCount() != 8 {
		t.Fatalf("unexpected state after 8 failures: calls=%d err1=%v err2=%v", adapter.CallCount(), err1, err2)
	}

	// 9th fail + 1 pass -> should succeed and decay failure slice from 9 down to 7.
	got, err3 := ChatWithTransientRetry(context.Background(), adapter, []Message{{Role: "user", Content: "u3"}})
	if err3 != nil || got != "ok" || adapter.CallCount() != 10 {
		t.Fatalf("expected 9th fail + 10th pass to succeed: got=%q calls=%d err=%v", got, adapter.CallCount(), err3)
	}

	// Next 4 failures bring count from 7 to 11 (still non-fatal).
	_, err4 := ChatWithTransientRetry(context.Background(), adapter, []Message{{Role: "user", Content: "u4"}})
	if err4 == nil || IsFatalLLMProviderError(err4) || adapter.CallCount() != 14 {
		t.Fatalf("expected calls 11..14 to reach count=11 without tripping yet: calls=%d err=%v", adapter.CallCount(), err4)
	}

	// Call 15 reaches count=12 and MUST trip immediately on attempt 1 of u5!
	_, err5 := ChatWithTransientRetry(context.Background(), adapter, []Message{{Role: "user", Content: "u5"}})
	var cooldownErr *ProviderCooldownError
	if !errors.As(err5, &cooldownErr) || adapter.CallCount() != 15 {
		t.Fatalf("expected 9-fail-1-pass + 5 fails to trip on call 15: calls=%d err=%v", adapter.CallCount(), err5)
	}

	// Also verify 2 transient failures + 1 success completely clears the slice (2 - 2 = 0).
	ResetProviderCircuitBreakersForTest()
	hiccupErrs := []error{
		coolingErr, coolingErr, nil, // 2 fails + 1 pass -> decays to 0
	}
	for i := 0; i < 11; i++ {
		hiccupErrs = append(hiccupErrs, coolingErr)
	}
	hiccupAdapter := &modelAwareSequenceLLM{
		provider: "sec",
		model:    "hiccup-clear-model",
		errs:     hiccupErrs,
	}
	if _, err := ChatWithTransientRetry(context.Background(), hiccupAdapter, []Message{{Role: "user", Content: "h0"}}); err != nil {
		t.Fatalf("expected 2-fail-1-pass hiccup to recover: %v", err)
	}
	// 11 subsequent cooling failures should NOT trip because the 2 hiccups decayed to 0.
	for w := 0; w < 2; w++ {
		_, wErr := ChatWithTransientRetry(context.Background(), hiccupAdapter, []Message{{Role: "user", Content: "hw"}})
		if IsFatalLLMProviderError(wErr) {
			t.Fatalf("unexpected fatal trip after cleared hiccups on wave %d: %v", w+1, wErr)
		}
	}
}

func TestHardeningBreaker1206Gateway5xxOutageTripsWhileTimeoutsAndContentResetsNeverTrip(t *testing.T) {
	ResetProviderCircuitBreakersForTest()
	t.Cleanup(ResetProviderCircuitBreakersForTest)

	origTransient, origGateway := llmTransientRetryDelays, llmGatewayRetryDelays
	llmTransientRetryDelays = []time.Duration{0, 0, 0}
	llmGatewayRetryDelays = []time.Duration{0, 0, 0}
	defer func() {
		llmTransientRetryDelays = origTransient
		llmGatewayRetryDelays = origGateway
	}()

	// 1. Single-request reasoning timeouts (context.DeadlineExceeded / Client.Timeout)
	// and WAF gateway_content_reset errors MUST NEVER trip the circuit breaker even after 20+ calls.
	timeoutAdapter := &gatewayStubLLM{
		provider: "sec",
		model:    "reasoning-heavy-model",
		baseURL:  "https://gateway-timeout-check.corp.example/v1",
		chatFn: func(_ context.Context, call int32) (string, error) {
			switch call % 3 {
			case 1:
				return "", fmt.Errorf("LLM request failed: %w", context.DeadlineExceeded)
			case 2:
				return "", errors.New("LLM request failed: Post \"https://gateway-timeout-check.corp.example/v1/chat/completions\": net/http: request canceled (Client.Timeout exceeded while awaiting headers)")
			default:
				return "", errors.New("connection reset by peer [gateway_content_reset: WAF reset]")
			}
		},
	}
	for i := 0; i < 20; i++ {
		_, tErr := ChatWithTransientRetry(context.Background(), timeoutAdapter, []Message{{Role: "user", Content: "deep-audit"}})
		var cooldownErr *ProviderCooldownError
		if errors.As(tErr, &cooldownErr) || IsFatalLLMProviderError(tErr) {
			t.Fatalf("timeout/content-reset iteration %d falsely tripped global breaker: %v", i+1, tErr)
		}
	}

	// 2. Sustained 502/503/522 gateway outages: 11 outer exhaustions stay non-fatal,
	// 12th outer exhaustion within 180s trips Kind=="gateway_outage" for 5m across the gateway!
	outageScanner := &gatewayStubLLM{
		provider: "sec",
		model:    "scanner-stage-model",
		baseURL:  "https://dying-gateway.corp.example/v1",
		chatFn: func(_ context.Context, call int32) (string, error) {
			if call%2 == 0 {
				return "", errors.New("LLM error 502: Bad Gateway")
			}
			return "", errors.New("LLM error 503: Service Unavailable")
		},
	}
	for outer := 1; outer <= 11; outer++ {
		_, gErr := ChatWithTransientRetry(context.Background(), outageScanner, []Message{{Role: "user", Content: "batch"}})
		if gErr == nil || IsFatalLLMProviderError(gErr) {
			t.Fatalf("outer exhaustion %d should not trip breaker before 12th failure: %v", outer, gErr)
		}
	}
	if outageScanner.calls.Load() != 44 {
		t.Fatalf("expected 11 * 4 = 44 physical attempts across 11 outer exhaustions, got %d", outageScanner.calls.Load())
	}

	// 12th outer exhaustion on a sibling stage model sharing the same gateway URL trips Kind=="gateway_outage"!
	outageAnalyzer := &gatewayStubLLM{
		provider: "sec",
		model:    "analyzer-stage-model",
		baseURL:  "https://dying-gateway.corp.example/v1/",
		chatFn: func(_ context.Context, _ int32) (string, error) {
			return "", errors.New("LLM error 522: Origin Connection Time-out")
		},
	}
	_, tripErr := ChatWithTransientRetry(context.Background(), outageAnalyzer, []Message{{Role: "user", Content: "verify"}})
	var cooldownErr *ProviderCooldownError
	if !errors.As(tripErr, &cooldownErr) {
		t.Fatalf("expected 12th outer 5xx exhaustion to return *ProviderCooldownError, got %T: %v", tripErr, tripErr)
	}
	if cooldownErr.Kind != "gateway_outage" || cooldownErr.Cooldown != 5*time.Minute || cooldownErr.OpenUntil.IsZero() {
		t.Fatalf("unexpected gateway_outage cooldown fields: %+v", cooldownErr)
	}

	// Subsequent call is blocked preflight with 0 physical attempts.
	beforeCalls := outageAnalyzer.calls.Load()
	_, blockedErr := ChatWithTransientRetry(context.Background(), outageAnalyzer, []Message{{Role: "user", Content: "verify-2"}})
	if !errors.As(blockedErr, &cooldownErr) || cooldownErr.Kind != "gateway_outage" || outageAnalyzer.calls.Load() != beforeCalls {
		t.Fatalf("expected open gateway_outage breaker to short-circuit preflight: calls=%d->%d err=%v", beforeCalls, outageAnalyzer.calls.Load(), blockedErr)
	}
}

func TestHardeningBreaker1206InPlaceCooldownWaitSharesEpochAcrossWorkersAndAbortsOnThirdEpoch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ResetProviderCircuitBreakersForTest()
		origTransient := llmTransientRetryDelays
		llmTransientRetryDelays = []time.Duration{0, 0, 0}
		defer func() { llmTransientRetryDelays = origTransient }()

		const gatewayURL = "https://shared-wait-gateway.corp.example/v1"
		t0 := time.Now()
		epoch1End := t0.Add(5 * time.Minute)

		type workerIdxKey struct{}
		var phase atomic.Int32 // 1 = epoch1 300s 429, 2 = epoch2 300s 429, 3 = epoch3 300s 429
		phase.Store(1)
		var epoch2End atomic.Int64

		sharedGateway := &gatewayStubLLM{
			provider: "sec",
			model:    "qwen3-235b",
			baseURL:  gatewayURL,
			chatFn: func(reqCtx context.Context, _ int32) (string, error) {
				idx, _ := reqCtx.Value(workerIdxKey{}).(int)
				switch phase.Load() {
				case 1:
					if time.Now().Before(epoch1End) {
						// Stagger in-flight worker RTTs by 1.2s each (1.2s, 2.4s, 3.6s, 4.8s)
						// so all 4 pass checkBeforeAttempt concurrently and finish >1s apart
						// with "retry in 300s", proving they share 1 open-generation epoch!
						time.Sleep(time.Duration(idx+1) * 1200 * time.Millisecond)
						if time.Now().Before(epoch1End) {
							return "", errors.New("LLM error 429: realm rate limit, retry in 300s")
						}
					}
					return "epoch1-recovered", nil
				case 2:
					end := time.Unix(0, epoch2End.Load())
					if time.Now().Before(end) {
						time.Sleep(time.Duration(idx+1) * 1200 * time.Millisecond)
						if time.Now().Before(end) {
							return "", errors.New("LLM error 429: realm rate limit, retry in 300s")
						}
					}
					return "epoch2-recovered", nil
				default:
					return "", errors.New("LLM error 429: realm rate limit, retry in 300s")
				}
			},
		}
		tracked := NewFatalLLMTrackingAdapter(sharedGateway)
		taskCtx := WithInPlaceCooldownWait(WithLLMTaskID(context.Background(), "scan-task-1206"), true)

		// Epoch 1: 4 staggered concurrent workers finish 1.2s apart with "retry in 300s",
		// share 1 open-generation wait epoch, sleep ~5m in-place, and ALL 4 succeed cleanly!
		const workerCount = 4
		var wg sync.WaitGroup
		errs := make([]error, workerCount)
		resps := make([]string, workerCount)
		wg.Add(workerCount)
		for w := 0; w < workerCount; w++ {
			go func(idx int) {
				defer wg.Done()
				wCtx := context.WithValue(taskCtx, workerIdxKey{}, idx)
				resps[idx], errs[idx] = ChatWithTransientRetry(wCtx, tracked, []Message{{Role: "user", Content: fmt.Sprintf("w-%d", idx)}})
			}(w)
		}
		wg.Wait()

		elapsed1 := time.Since(t0)
		if elapsed1 < 5*time.Minute || elapsed1 >= 6*time.Minute {
			t.Fatalf("expected 4 staggered concurrent workers to wait ~5m in-place once, elapsed=%s", elapsed1)
		}
		for w := 0; w < workerCount; w++ {
			if errs[w] != nil || resps[w] != "epoch1-recovered" {
				t.Fatalf("worker %d failed after epoch 1 cooldown wait: resp=%q err=%v", w, resps[w], errs[w])
			}
		}
		if tracked.FatalError() != nil {
			t.Fatalf("FatalLLMTrackingAdapter must not latch transient waited-out cooldown: %v", tracked.FatalError())
		}

		// Epoch 2 (distinct openSeq 10s later): allowed (2nd of max 2 task waits), staggered workers wait ~5m and succeed!
		time.Sleep(10 * time.Second)
		t2 := time.Now()
		epoch2End.Store(t2.Add(5 * time.Minute).UnixNano())
		phase.Store(2)

		var wg2 sync.WaitGroup
		errs2 := make([]error, 2)
		resps2 := make([]string, 2)
		wg2.Add(2)
		for w := 0; w < 2; w++ {
			go func(idx int) {
				defer wg2.Done()
				wCtx := context.WithValue(taskCtx, workerIdxKey{}, idx)
				resps2[idx], errs2[idx] = ChatWithTransientRetry(wCtx, tracked, []Message{{Role: "user", Content: "epoch2"}})
			}(w)
		}
		wg2.Wait()
		for w := 0; w < 2; w++ {
			if errs2[w] != nil || resps2[w] != "epoch2-recovered" {
				t.Fatalf("epoch 2 worker %d should succeed after 2nd 5m wait: resp=%q err=%v", w, resps2[w], errs2[w])
			}
		}

		// Epoch 3 (3rd distinct cooldown epoch on same task+gateway): MUST abort immediately without sleeping!
		time.Sleep(10 * time.Second)
		t3 := time.Now()
		phase.Store(3)
		_, err3 := ChatWithTransientRetry(taskCtx, tracked, []Message{{Role: "user", Content: "epoch3"}})
		elapsed3 := time.Since(t3)
		var cooldownErr *ProviderCooldownError
		if !errors.As(err3, &cooldownErr) {
			t.Fatalf("expected 3rd distinct cooldown epoch to abort with *ProviderCooldownError, got %v", err3)
		}
		if elapsed3 >= time.Second {
			t.Fatalf("expected 3rd epoch to abort immediately without waiting 5m, elapsed=%s", elapsed3)
		}
		if !errors.As(tracked.FatalError(), &cooldownErr) {
			t.Fatalf("expected FatalLLMTrackingAdapter to latch fatal cooldown on 3rd epoch abort, got %v", tracked.FatalError())
		}

		// Verify hard_quota and >15m ReportedSeconds NEVER wait in-place even on a brand-new task!
		freshTaskCtx := WithLLMTaskID(context.Background(), "scan-task-no-wait-guards")
		hardQuotaStub := &gatewayStubLLM{
			provider: "openai",
			model:    "gpt-5",
			baseURL:  "https://billing-dead.example/v1",
			chatFn: func(context.Context, int32) (string, error) {
				return "", errors.New("LLM error 429: insufficient_quota (billing_hard_limit_reached)")
			},
		}
		tHard := time.Now()
		_, hardErr := ChatWithTransientRetry(freshTaskCtx, hardQuotaStub, []Message{{Role: "user", Content: "q"}})
		if !errors.As(hardErr, &cooldownErr) || cooldownErr.Kind != "hard_quota" || time.Since(tHard) >= time.Second {
			t.Fatalf("hard_quota must never wait in-place: elapsed=%s err=%v", time.Since(tHard), hardErr)
		}

		longHorizonStub := &gatewayStubLLM{
			provider: "gemini",
			model:    "gemini-2.5-pro",
			baseURL:  "https://long-horizon.example/v1beta",
			chatFn: func(context.Context, int32) (string, error) {
				return "", errors.New("Gemini error 429: Resource exhausted, retry in 3600s")
			},
		}
		tLong := time.Now()
		_, longErr := ChatWithTransientRetry(freshTaskCtx, longHorizonStub, []Message{{Role: "user", Content: "q"}})
		if !errors.As(longErr, &cooldownErr) || cooldownErr.ReportedSeconds != 3600 || time.Since(tLong) >= time.Second {
			t.Fatalf(">15m ReportedSeconds must never wait in-place: elapsed=%s err=%v", time.Since(tLong), longErr)
		}
	})
}
