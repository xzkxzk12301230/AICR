package ai

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type auditFixLimiterTestAdapter struct {
	name      string
	started   chan struct{}
	release   chan struct{}
	inFlight  atomic.Int32
	maxActive atomic.Int32
	chatFn    func(context.Context, []Message) (string, error)
}

func (a *auditFixLimiterTestAdapter) Chat(ctx context.Context, messages []Message) (string, error) {
	if a.chatFn != nil {
		return a.chatFn(ctx, messages)
	}
	cur := a.inFlight.Add(1)
	for {
		prev := a.maxActive.Load()
		if cur <= prev || a.maxActive.CompareAndSwap(prev, cur) {
			break
		}
	}
	if a.started != nil {
		a.started <- struct{}{}
	}
	if a.release != nil {
		select {
		case <-a.release:
		case <-ctx.Done():
			a.inFlight.Add(-1)
			return "", ctx.Err()
		}
	}
	a.inFlight.Add(-1)
	return "ok", nil
}

func (a *auditFixLimiterTestAdapter) ChatStream(context.Context, []Message, func(string)) error {
	return nil
}

func (a *auditFixLimiterTestAdapter) Name() string {
	if a.name != "" {
		return a.name
	}
	return "audit-fix-limiter-adapter"
}

func TestAuditFix_SharedLLMLimiterAllowsRaisingLimitsAndClearsRate(t *testing.T) {
	uniqueURL := fmt.Sprintf("https://example.invalid/audit-fix-raise-%d", time.Now().UnixNano())
	apiKey := "audit-fix-shared-key-raise"

	// First caller sets conservative limits (concurrency=1, slow RPS=0.5 => 2s interval).
	userA := &auditFixLimiterTestAdapter{}
	cfgLow := RuntimeConfig{
		Provider:          "openai",
		BaseURL:           uniqueURL,
		APIKey:            apiKey,
		Concurrent:        1,
		PerTaskConcurrent: 1,
		PerTaskBurst:      1,
		RequestsPerSecond: 0.5,
	}
	adaptedA := withRuntimeConcurrencyLimit(userA, cfgLow)
	if _, err := adaptedA.Chat(context.Background(), []Message{{Role: "user", Content: "warmup"}}); err != nil {
		t.Fatalf("initial userA call failed: %v", err)
	}

	// Second caller / updated DB config raises concurrency to 3 and clears RPS limit (0).
	userB := &auditFixLimiterTestAdapter{
		started: make(chan struct{}, 3),
		release: make(chan struct{}),
	}
	cfgHigh := RuntimeConfig{
		Provider:          "openai",
		BaseURL:           uniqueURL,
		APIKey:            apiKey,
		Concurrent:        3,
		PerTaskConcurrent: 3,
		PerTaskBurst:      3,
		RequestsPerSecond: 0,
	}
	adaptedB := withRuntimeConcurrencyLimit(userB, cfgHigh)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	start := time.Now()
	var wg sync.WaitGroup
	errs := make(chan error, 3)
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			reqCtx := WithLLMTaskID(ctx, fmt.Sprintf("task-%d", idx))
			_, err := adaptedB.Chat(reqCtx, []Message{{Role: "user", Content: "ping"}})
			errs <- err
		}(i)
	}

	// All 3 requests must enter concurrently quickly (without 2s RPS delay or cap=1).
	for i := 0; i < 3; i++ {
		select {
		case <-userB.started:
		case <-ctx.Done():
			close(userB.release)
			t.Fatalf("timed out waiting for raised concurrent request %d/3 to start", i+1)
		}
	}
	elapsed := time.Since(start)
	close(userB.release)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("raised call failed: %v", err)
		}
	}
	if userB.maxActive.Load() != 3 {
		t.Fatalf("max concurrent active calls = %d, want 3 after raising limit", userB.maxActive.Load())
	}
	if elapsed > 500*time.Millisecond {
		t.Fatalf("cleared rateInterval still delayed requests (%v)", elapsed)
	}
}

func TestAuditFix_SharedLLMLimiterLowersRateIntervalAndClampsNextRequest(t *testing.T) {
	uniqueURL := fmt.Sprintf("https://example.invalid/audit-fix-rate-%d", time.Now().UnixNano())
	apiKey := "audit-fix-shared-key-rate"

	base := &auditFixLimiterTestAdapter{}
	slow := withRuntimeConcurrencyLimit(base, RuntimeConfig{
		Provider:          "openai",
		BaseURL:           uniqueURL,
		APIKey:            apiKey,
		Concurrent:        2,
		RequestsPerSecond: 0.5, // 2s rateInterval
	})
	if _, err := slow.Chat(context.Background(), []Message{{Role: "user", Content: "one"}}); err != nil {
		t.Fatalf("slow call failed: %v", err)
	}

	// Raising RPS to 100 reduces rateInterval to 10ms and should clamp stale nextRequest.
	fast := withRuntimeConcurrencyLimit(base, RuntimeConfig{
		Provider:          "openai",
		BaseURL:           uniqueURL,
		APIKey:            apiKey,
		Concurrent:        2,
		RequestsPerSecond: 100,
	})
	start := time.Now()
	if _, err := fast.Chat(context.Background(), []Message{{Role: "user", Content: "two"}}); err != nil {
		t.Fatalf("fast call failed: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 400*time.Millisecond {
		t.Fatalf("lowering rateInterval took %v, expected < 400ms", elapsed)
	}
}

func TestAuditFix_SharedLLMLimiterPreserves429BackoffAcrossConfigUpdate(t *testing.T) {
	uniqueURL := fmt.Sprintf("https://example.invalid/audit-fix-backoff-%d", time.Now().UnixNano())
	apiKey := "audit-fix-shared-key-backoff"

	throttle := true
	base := &auditFixLimiterTestAdapter{
		chatFn: func(_ context.Context, _ []Message) (string, error) {
			if throttle {
				return "", errors.New("http status 429 too many requests")
			}
			// recordSuccess requires elapsed > 0 before counting healthy recovery streaks.
			time.Sleep(time.Millisecond)
			return "ok", nil
		},
	}

	adapted := withRuntimeConcurrencyLimit(base, RuntimeConfig{
		Provider:          "openai",
		BaseURL:           uniqueURL,
		APIKey:            apiKey,
		Concurrent:        4,
		PerTaskConcurrent: 4,
		PerTaskBurst:      4,
	})
	if _, err := adapted.Chat(context.Background(), []Message{{Role: "user", Content: "hit-429"}}); err == nil {
		t.Fatalf("expected 429 error")
	}

	wrapped, ok := adapted.(*concurrencyLimitedAdapter)
	if !ok || wrapped.limiter == nil {
		t.Fatalf("expected *concurrencyLimitedAdapter, got %T", adapted)
	}
	limiter := wrapped.limiter

	limiter.mu.Lock()
	throttledLimit := limiter.effectiveLimit
	limiter.mu.Unlock()
	if throttledLimit >= 4 {
		t.Fatalf("expected 429 to reduce effectiveLimit below 4, got %d", throttledLimit)
	}

	// Calling withRuntimeConcurrencyLimit with a higher configured cap during backoff
	// must raise globalLimit to 6 while preserving active 429 throttling.
	_ = withRuntimeConcurrencyLimit(base, RuntimeConfig{
		Provider:          "openai",
		BaseURL:           uniqueURL,
		APIKey:            apiKey,
		Concurrent:        6,
		PerTaskConcurrent: 6,
		PerTaskBurst:      6,
	})

	limiter.mu.Lock()
	gotGlobal := limiter.globalLimit
	gotEffective := limiter.effectiveLimit
	// Expire backoff window so AIMD success ticks can recover to the new globalLimit=6.
	limiter.pressureUntil = time.Now().Add(-time.Second)
	limiter.mu.Unlock()

	if gotGlobal != 6 {
		t.Fatalf("globalLimit = %d, want 6", gotGlobal)
	}
	if gotEffective != throttledLimit {
		t.Fatalf("effectiveLimit = %d during active backoff, want preserved %d", gotEffective, throttledLimit)
	}

	throttle = false
	for i := 0; i < 64; i++ {
		if _, err := adapted.Chat(context.Background(), []Message{{Role: "user", Content: "recover"}}); err != nil {
			t.Fatalf("recovery call %d failed: %v", i, err)
		}
	}

	limiter.mu.Lock()
	recovered := limiter.effectiveLimit
	limiter.mu.Unlock()
	if recovered != 6 {
		t.Fatalf("recovered effectiveLimit = %d, want recovery up to raised globalLimit 6", recovered)
	}
}

type auditFixSplitLLM struct {
	calls     atomic.Int32
	overflow  bool
	onCombine func(messages []Message) bool
}

func (l *auditFixSplitLLM) Chat(_ context.Context, messages []Message) (string, error) {
	l.calls.Add(1)
	if l.overflow && l.onCombine != nil && l.onCombine(messages) {
		return "", errors.New("maximum context length exceeded")
	}
	prompt := ""
	for _, m := range messages {
		prompt += m.Content + "\n"
	}
	var ids []string
	for _, cid := range []string{"aicr-r1", "aicr-r2", "aicr-r3", "aicr-r4"} {
		if strings.Contains(prompt, cid) {
			ids = append(ids, cid)
		}
	}
	var items []string
	for _, cid := range ids {
		items = append(items, fmt.Sprintf(`{"finding_id":%q,"status":"false_positive","verification_status":"rejected","verification_reason":"verified safe %s","confidence":0.95}`, cid, cid))
	}
	if len(items) == 0 {
		return `[]`, nil
	}
	return `[` + strings.Join(items, ",") + `]`, nil
}

func (l *auditFixSplitLLM) ChatStream(context.Context, []Message, func(string)) error { return nil }
func (l *auditFixSplitLLM) Name() string                                              { return "audit-fix-split-llm" }

type auditFixBudgetSplitLLM struct {
	*auditFixSplitLLM
	budget PromptBudget
}

func (l *auditFixBudgetSplitLLM) PromptBudget() PromptBudget { return l.budget }

func TestAuditFix_AnalyzerExecuteNoNestedCheckpointsOnSplitsAndBypass(t *testing.T) {
	makeFinding := func(id string, line int, filler string) FindingInput {
		return FindingInput{
			CandidateID:        id,
			FilePath:           "internal/handler.go",
			LineNumber:         line,
			Severity:           "high",
			Dimension:          "security",
			Category:           "sqli",
			Title:              "SQL injection " + id,
			Description:        "User input reaches SQL query " + filler,
			FunctionCode:       fmt.Sprintf("func f_%s() { db.Query(req) // %s }", id, filler),
			Scanner:            "ai_llm",
			Status:             "open",
			VerificationStatus: "needs_review",
		}
	}

	t.Run("overflow split calls PrepareEvidence and SaveVerdict once", func(t *testing.T) {
		llm := &auditFixSplitLLM{
			overflow: true,
			onCombine: func(messages []Message) bool {
				joined := ""
				for _, m := range messages {
					joined += m.Content
				}
				return strings.Contains(joined, "aicr-r1") && strings.Contains(joined, "aicr-r2")
			},
		}

		var prepareCalls atomic.Int32
		var mu sync.Mutex
		savedIDs := map[string]int{}

		resumed := FindingInput{
			CandidateID:        "aicr-resumed",
			FilePath:           "internal/resumed.go",
			LineNumber:         5,
			Severity:           "high",
			Dimension:          "security",
			Category:           "xss",
			Title:              "Resumed finding",
			Scanner:            "ai_llm",
			Status:             "confirmed",
			VerificationStatus: "confirmed",
			VerificationReason: "already verified in checkpoint",
		}

		input := AgentInput{
			Context: map[string]string{"output_language": "zh-CN"},
			AnalyzerCompletedCandidates: map[string]FindingInput{
				resumed.CandidateID: resumed,
			},
			Findings: []FindingInput{
				resumed,
				makeFinding("aicr-r1", 10, "a"),
				makeFinding("aicr-r2", 20, "b"),
			},
			PrepareFindingEvidence: func(_ context.Context, findings []FindingInput) []FindingInput {
				prepareCalls.Add(1)
				return findings
			},
			SaveAnalyzerVerdict: func(f FindingInput) {
				mu.Lock()
				savedIDs[f.CandidateID]++
				mu.Unlock()
			},
		}

		output, err := (&AnalyzerAgent{llm: llm}).Execute(context.Background(), input)
		if err != nil {
			t.Fatalf("Execute failed: %v", err)
		}
		if llm.calls.Load() != 3 {
			t.Fatalf("expected 3 LLM calls (1 overflow + 2 split leaves), got %d", llm.calls.Load())
		}
		if prepareCalls.Load() != 1 {
			t.Fatalf("PrepareFindingEvidence calls = %d, want 1", prepareCalls.Load())
		}
		if len(output.Findings) != 3 {
			t.Fatalf("output findings count = %d, want 3", len(output.Findings))
		}
		if output.NextAgent != AgentConfirmer {
			t.Fatalf("NextAgent = %q, want %q", output.NextAgent, AgentConfirmer)
		}
		if got, ok := output.Metadata["resumed_candidates"].(int); !ok || got != 1 {
			t.Fatalf("Metadata[resumed_candidates] = %v, want 1", output.Metadata["resumed_candidates"])
		}
		for _, id := range []string{"aicr-r1", "aicr-r2"} {
			if savedIDs[id] != 1 {
				t.Fatalf("SaveAnalyzerVerdict(%s) count = %d, want 1", id, savedIDs[id])
			}
		}
		if savedIDs[resumed.CandidateID] != 0 {
			t.Fatalf("resumed candidate saved unexpectedly %d times", savedIDs[resumed.CandidateID])
		}
	})

	t.Run("precheck token budget split calls PrepareEvidence and SaveVerdict once", func(t *testing.T) {
		rawLLM := &auditFixSplitLLM{}
		// MaxOutput=3600 keeps 2 non-static findings in 1 batch (maxBatchItems=2);
		// MaxInput=11340 sits between 1 finding (~10.5k) and 2 findings (~11.5k) so precheck splits without compaction.
		budgeted := &auditFixBudgetSplitLLM{
			auditFixSplitLLM: rawLLM,
			budget:           NewPromptBudget(16600, 3600),
		}

		var prepareCalls atomic.Int32
		var mu sync.Mutex
		savedIDs := map[string]int{}

		filler := strings.Repeat("sql_sink_trace_flow ", 150)
		input := AgentInput{
			Context: map[string]string{"output_language": "zh-CN"},
			Findings: []FindingInput{
				makeFinding("aicr-r1", 10, filler),
				makeFinding("aicr-r2", 20, filler),
			},
			PrepareFindingEvidence: func(_ context.Context, findings []FindingInput) []FindingInput {
				prepareCalls.Add(1)
				return findings
			},
			SaveAnalyzerVerdict: func(f FindingInput) {
				mu.Lock()
				savedIDs[f.CandidateID]++
				mu.Unlock()
			},
		}

		output, err := (&AnalyzerAgent{llm: budgeted}).Execute(context.Background(), input)
		if err != nil {
			t.Fatalf("Execute failed: %v", err)
		}
		if rawLLM.calls.Load() != 2 {
			t.Fatalf("expected 2 LLM calls after precheck split, got %d", rawLLM.calls.Load())
		}
		if prepareCalls.Load() != 1 {
			t.Fatalf("PrepareFindingEvidence calls = %d, want 1", prepareCalls.Load())
		}
		if len(output.Findings) != 2 {
			t.Fatalf("output findings count = %d, want 2", len(output.Findings))
		}
		if output.NextAgent != AgentConfirmer {
			t.Fatalf("NextAgent = %q, want %q", output.NextAgent, AgentConfirmer)
		}
		for _, id := range []string{"aicr-r1", "aicr-r2"} {
			if savedIDs[id] != 1 {
				t.Fatalf("SaveAnalyzerVerdict(%s) count = %d, want 1", id, savedIDs[id])
			}
		}
	})

	t.Run("bypassed dependency plus reviewable finding does not double prepare or resume", func(t *testing.T) {
		llm := &auditFixSplitLLM{}
		var prepareCalls atomic.Int32
		var mu sync.Mutex
		savedIDs := map[string]int{}

		bypassed := FindingInput{
			CandidateID:        "aicr-dep",
			FilePath:           "go.mod",
			LineNumber:         12,
			Severity:           "high",
			Dimension:          "security",
			Category:           "dependency_vulnerability",
			Title:              "Known CVE in dependency",
			Description:        "trivy lockfile match CVE-2025-9999",
			Scanner:            "trivy",
			ToolRuleID:         "CVE-2025-9999",
			CWE:                "CWE-1104",
			Status:             "open",
			VerificationStatus: "needs_review",
		}
		resumed := FindingInput{
			CandidateID:        "aicr-resumed-2",
			FilePath:           "internal/resumed.go",
			LineNumber:         8,
			Severity:           "medium",
			Dimension:          "security",
			Category:           "ssrf",
			Title:              "Resumed SSRF",
			Scanner:            "semgrep",
			ToolRuleID:         "go-ssrf",
			Status:             "confirmed",
			VerificationStatus: "confirmed",
		}

		input := AgentInput{
			Context: map[string]string{"output_language": "zh-CN"},
			AnalyzerCompletedCandidates: map[string]FindingInput{
				resumed.CandidateID: resumed,
			},
			Findings: []FindingInput{
				resumed,
				bypassed,
				makeFinding("aicr-r1", 10, "c"),
			},
			PrepareFindingEvidence: func(_ context.Context, findings []FindingInput) []FindingInput {
				prepareCalls.Add(1)
				return findings
			},
			SaveAnalyzerVerdict: func(f FindingInput) {
				mu.Lock()
				savedIDs[f.CandidateID]++
				mu.Unlock()
			},
		}

		output, err := (&AnalyzerAgent{llm: llm}).Execute(context.Background(), input)
		if err != nil {
			t.Fatalf("Execute failed: %v", err)
		}
		if prepareCalls.Load() != 1 {
			t.Fatalf("PrepareFindingEvidence calls = %d, want 1", prepareCalls.Load())
		}
		if len(output.Findings) != 3 {
			t.Fatalf("output findings count = %d, want 3", len(output.Findings))
		}
		if output.NextAgent != AgentConfirmer {
			t.Fatalf("NextAgent = %q, want %q", output.NextAgent, AgentConfirmer)
		}
		if got, ok := output.Metadata["dependency_findings_bypassed"].(int); !ok || got != 1 {
			t.Fatalf("Metadata[dependency_findings_bypassed] = %v, want 1", output.Metadata["dependency_findings_bypassed"])
		}
		if got, ok := output.Metadata["resumed_candidates"].(int); !ok || got != 1 {
			t.Fatalf("Metadata[resumed_candidates] = %v, want 1", output.Metadata["resumed_candidates"])
		}
		if savedIDs["aicr-r1"] != 1 {
			t.Fatalf("SaveAnalyzerVerdict(aicr-r1) count = %d, want 1", savedIDs["aicr-r1"])
		}
	})
}
