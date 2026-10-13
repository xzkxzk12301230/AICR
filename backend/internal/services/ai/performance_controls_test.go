package ai

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

type deadlineAwareTestAdapter struct{}

func (deadlineAwareTestAdapter) Chat(ctx context.Context, _ []Message) (string, error) {
	<-ctx.Done()
	return "", ctx.Err()
}
func (deadlineAwareTestAdapter) ChatStream(ctx context.Context, _ []Message, _ func(string)) error {
	<-ctx.Done()
	return ctx.Err()
}
func (deadlineAwareTestAdapter) Name() string { return "deadline-test" }

type retryMetadataTestAdapter struct {
	mu       sync.Mutex
	attempts []int
}

func (a *retryMetadataTestAdapter) Chat(ctx context.Context, _ []Message) (string, error) {
	a.mu.Lock()
	a.attempts = append(a.attempts, llmRetryAttempt(ctx))
	count := len(a.attempts)
	a.mu.Unlock()
	if count == 1 {
		return "", errors.New("LLM error 503: temporary overload")
	}
	return "[]", nil
}
func (a *retryMetadataTestAdapter) ChatStream(context.Context, []Message, func(string)) error {
	return nil
}
func (a *retryMetadataTestAdapter) Name() string { return "retry-metadata-test" }

type scannerPromptCaptureAdapter struct {
	mu       sync.Mutex
	messages [][]Message
}

func (a *scannerPromptCaptureAdapter) Chat(_ context.Context, messages []Message) (string, error) {
	a.mu.Lock()
	a.messages = append(a.messages, append([]Message(nil), messages...))
	a.mu.Unlock()
	return "[]", nil
}
func (a *scannerPromptCaptureAdapter) ChatStream(context.Context, []Message, func(string)) error {
	return nil
}
func (a *scannerPromptCaptureAdapter) Name() string { return "scanner-prompt-capture" }

func TestScannerAdaptiveBatchSizerShrinksAndRecoversWithoutDroppingCoverage(t *testing.T) {
	sizer := newScannerAdaptiveBatchSizer(AgentInput{Context: map[string]string{"scanner_batch_max_items": "16"}})
	if got := sizer.limit(); got != 16 {
		t.Fatalf("initial scanner batch limit = %d, want 16", got)
	}
	sizer.observe(2*time.Second, errors.New("provider timeout"), false)
	if got := sizer.limit(); got != 8 {
		t.Fatalf("batch limit after provider pressure = %d, want 8", got)
	}
	sizer.observe(2*time.Second, errors.New("provider timeout"), false)
	if got := sizer.limit(); got != 4 {
		t.Fatalf("batch limit after repeated pressure = %d, want safe floor 4", got)
	}
	sizer.observe(10*time.Second, nil, false)
	sizer.observe(10*time.Second, nil, false)
	if got := sizer.limit(); got != 6 {
		t.Fatalf("batch limit did not recover additively after healthy responses: %d", got)
	}
}

func TestScannerPromptContextIsStageScopedWithoutMutatingAnalyzerContext(t *testing.T) {
	adapter := NewBudgetedAdapter(&budgetTestLLM{response: "[]"}, RuntimeConfig{ContextWindow: 32768, MaxTokens: 8192})
	input := AgentInput{Context: map[string]string{
		"custom_rules":        strings.Repeat("custom-rule ", 800),
		"audit_info":          strings.Repeat("audit-info ", 800),
		"framework_profile":   strings.Repeat("framework ", 800),
		"recon_plan":          strings.Repeat("recon ", 800),
		"knowledge_context":   strings.Repeat("knowledge ", 800),
		"change_risk_profile": strings.Repeat("change ", 800),
		"rag_context":         strings.Repeat("duplicate source excerpt ", 800),
		"logic_context":       strings.Repeat("logic graph ", 800),
	}}
	scoped := scannerScopedPromptInput(adapter, input)
	if scoped.Context["logic_context"] != "" {
		t.Fatal("Scanner retained the Analyzer-only logic context")
	}
	if scoped.Context["rag_context"] == "" || EstimateTextTokens(scoped.Context["rag_context"]) >= EstimateTextTokens(input.Context["rag_context"]) {
		t.Fatal("Scanner did not retain a compact RAG hint")
	}
	if input.Context["rag_context"] == "" || input.Context["logic_context"] == "" {
		t.Fatal("Scanner stage scoping mutated the shared Analyzer context")
	}
	for _, key := range []string{"custom_rules", "audit_info", "framework_profile", "recon_plan", "knowledge_context", "change_risk_profile", "rag_context"} {
		if strings.TrimSpace(scoped.Context[key]) == "" {
			t.Fatalf("required Scanner context %q was dropped", key)
		}
	}
	contextTokens := 0
	for _, key := range []string{"custom_rules", "audit_info", "framework_profile", "recon_plan", "knowledge_context", "change_risk_profile", "rag_context"} {
		contextTokens += EstimateTextTokens(scoped.Context[key])
	}
	if limit := max(768, AdapterPromptBudget(adapter).MaxInput/8); contextTokens > limit+32 {
		t.Fatalf("Scanner context tokens = %d, exceeds stage budget %d", contextTokens, limit)
	}
}

func TestScannerPromptKeepsStablePrefixBeforeCompleteSourceBatch(t *testing.T) {
	base := &scannerPromptCaptureAdapter{}
	adapter := NewBudgetedAdapter(base, RuntimeConfig{ContextWindow: 32768, MaxTokens: 8192})
	source := "File: src/example.go\n```go\nLine 1 | package example\nLine 2 | func safe() {}\n```"
	agent := &ScannerAgent{llm: adapter}
	output, err := agent.Execute(context.Background(), AgentInput{
		ProjectPath: ".", FilePaths: []string{"src/example.go"}, Files: []string{source},
		Context: map[string]string{"custom_rules": "check project authorization boundaries", "framework_profile": "Go HTTP service"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if output == nil {
		t.Fatal("Scanner returned no output")
	}
	base.mu.Lock()
	defer base.mu.Unlock()
	if len(base.messages) != 1 || len(base.messages[0]) < 2 {
		t.Fatalf("Scanner provider calls = %d, want one complete request", len(base.messages))
	}
	prompt := base.messages[0][1].Content
	sourceIndex := strings.Index(prompt, source)
	contractIndex := strings.Index(prompt, "AICR scanner discovery output contract")
	rulesIndex := strings.Index(prompt, "check project authorization boundaries")
	if sourceIndex < 0 {
		t.Fatal("complete source batch was not sent")
	}
	if contractIndex < 0 || rulesIndex < 0 || contractIndex > sourceIndex || rulesIndex > sourceIndex {
		t.Fatalf("changing source payload was not placed after the stable prompt prefix: contract=%d rules=%d source=%d", contractIndex, rulesIndex, sourceIndex)
	}
	if strings.Count(prompt, source) != 1 {
		t.Fatal("source batch was duplicated in the Scanner prompt")
	}
}

func TestScannerBatchPlannerPreservesEveryInputWithScopedContext(t *testing.T) {
	adapter := NewBudgetedAdapter(&budgetTestLLM{response: "[]"}, RuntimeConfig{ContextWindow: 32768, MaxTokens: 8192})
	input := AgentInput{Context: map[string]string{
		"rag_context":       strings.Repeat("duplicate source ", 3000),
		"logic_context":     strings.Repeat("logic graph ", 3000),
		"knowledge_context": strings.Repeat("knowledge ", 1000),
	}}
	for index := 0; index < 24; index++ {
		input.Files = append(input.Files, "File: src/file.go\n```go\n"+strings.Repeat("Line 1 | value := input\n", 180)+"```")
	}
	covered := 0
	batches := 0
	for start := 0; start < len(input.Files); {
		end := scannerBatchEnd(adapter, input, start, 16)
		if end <= start || end > len(input.Files) {
			t.Fatalf("invalid Scanner batch range %d-%d", start, end)
		}
		covered += end - start
		batches++
		start = end
	}
	if covered != len(input.Files) {
		t.Fatalf("Scanner planner covered %d/%d source inputs", covered, len(input.Files))
	}
	if batches >= len(input.Files) {
		t.Fatalf("Scanner scoped context did not permit any source batching: %d batches", batches)
	}
}

func TestOrchestratorRoutesConfiguredStageAdapters(t *testing.T) {
	defaultLLM := &budgetTestLLM{response: "[]"}
	scannerLLM := &budgetTestLLM{response: "[]"}
	analyzerLLM := &budgetTestLLM{response: "[]"}
	confirmerLLM := &budgetTestLLM{response: "[]"}
	orchestrator := NewOrchestratorWithStageAdapters(defaultLLM, scannerLLM, analyzerLLM, confirmerLLM, time.Minute)

	if got := orchestrator.agents[AgentScanner].(*ScannerAgent).llm; got != scannerLLM {
		t.Fatal("Scanner did not receive its configured stage model")
	}
	if got := orchestrator.agents[AgentAnalyzer].(*AnalyzerAgent).llm; got != analyzerLLM {
		t.Fatal("Analyzer did not receive its configured stage model")
	}
	if got := orchestrator.agents[AgentConfirmer].(*ConfirmerAgent).llm; got != confirmerLLM {
		t.Fatal("Confirmer did not receive its configured stage model")
	}
	if got := orchestrator.agents[AgentRecon].(*ReconAgent).llm; got != defaultLLM {
		t.Fatal("Recon must retain the default model")
	}
}

func TestPipelineReservesSourceCapacityThenCanExpandAnalyzer(t *testing.T) {
	for _, test := range []struct {
		total, scanner, analyzer int
	}{{2, 1, 1}, {4, 3, 1}, {6, 5, 1}, {8, 6, 2}} {
		scanner, analyzer := pipelineStageWorkerAllocation(test.total)
		if scanner != test.scanner || analyzer != test.analyzer || scanner+analyzer != test.total {
			t.Fatalf("worker allocation total=%d got scanner/analyzer=%d/%d, want %d/%d", test.total, scanner, analyzer, test.scanner, test.analyzer)
		}
	}
}

func TestProviderConcurrencyBacksOffAndRecovers(t *testing.T) {
	limiter := &sharedLLMLimiter{
		activeByTask:   map[string]int{"task": 1},
		activeTotal:    1,
		globalLimit:    12,
		effectiveLimit: 12,
		perTaskLimit:   3,
		perTaskBurst:   6,
	}
	limiter.releaseWithOutcome("task", errors.New("LLM error 429: rate limit"), time.Second)
	if limiter.effectiveLimit != 6 {
		t.Fatalf("effective concurrency after pressure = %d, want 6", limiter.effectiveLimit)
	}
	limiter.pressureUntil = time.Now().Add(-time.Second)
	for index := 0; index < 6; index++ {
		limiter.releaseWithOutcome("task", nil, time.Second)
	}
	if limiter.effectiveLimit != 7 {
		t.Fatalf("effective concurrency after stable recovery = %d, want 7", limiter.effectiveLimit)
	}
}

func TestProviderAdmissionPressureCanBackOffBelowPerTaskLimit(t *testing.T) {
	limiter := &sharedLLMLimiter{
		activeByTask: map[string]int{"task": 1}, activeTotal: 1,
		globalLimit: 5, effectiveLimit: 5, perTaskLimit: 5, perTaskBurst: 5,
	}
	err := errors.New("LLM error 400: admission_rejected: no endpoint satisfies capacity limits")
	limiter.releaseWithOutcome("task", err, time.Second)
	if limiter.effectiveLimit != 2 {
		t.Fatalf("admission pressure did not halve below per-task ceiling: %d", limiter.effectiveLimit)
	}
	limiter.releaseWithOutcome("task", err, time.Second)
	if limiter.effectiveLimit != 1 {
		t.Fatalf("repeated admission pressure did not drain to one request: %d", limiter.effectiveLimit)
	}
}

func TestConcurrencyLimitedAdapterEnforcesProviderHardTimeout(t *testing.T) {
	limiter := &sharedLLMLimiter{
		activeByTask: make(map[string]int), globalLimit: 1, effectiveLimit: 1,
		perTaskLimit: 1, perTaskBurst: 1,
	}
	adapter := &concurrencyLimitedAdapter{
		base: deadlineAwareTestAdapter{}, limiter: limiter,
		requestTimeout: 25 * time.Millisecond, queueTimeout: time.Second,
	}
	started := time.Now()
	_, err := adapter.Chat(WithLLMTaskID(context.Background(), "hard-timeout-test"), []Message{{Role: "user", Content: "test"}})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("hard timeout error = %v, want context deadline exceeded", err)
	}
	if elapsed := time.Since(started); elapsed > 500*time.Millisecond {
		t.Fatalf("hard timeout did not release the stuck provider call promptly: %v", elapsed)
	}
	if snapshot := limiter.taskSnapshot("hard-timeout-test"); snapshot.Active != 0 || snapshot.Queued != 0 {
		t.Fatalf("provider slot leaked after timeout: %+v", snapshot)
	}
}

func TestConcurrencyLimitedAdapterBoundsQueueWait(t *testing.T) {
	limiter := &sharedLLMLimiter{
		activeByTask: map[string]int{"occupying-task": 1}, activeTotal: 1,
		globalLimit: 1, effectiveLimit: 1, perTaskLimit: 1, perTaskBurst: 1,
	}
	adapter := &concurrencyLimitedAdapter{
		base: deadlineAwareTestAdapter{}, limiter: limiter,
		requestTimeout: time.Second, queueTimeout: 25 * time.Millisecond,
	}
	started := time.Now()
	_, err := adapter.Chat(WithLLMTaskID(context.Background(), "queued-task"), nil)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("queue timeout error = %v, want context deadline exceeded", err)
	}
	if elapsed := time.Since(started); elapsed > 500*time.Millisecond {
		t.Fatalf("queue wait was not bounded: %v", elapsed)
	}
	if snapshot := limiter.taskSnapshot("queued-task"); snapshot.Active != 0 || snapshot.Queued != 0 {
		t.Fatalf("cancelled queue request leaked: %+v", snapshot)
	}
}

func TestTransientRetryPropagatesAttemptMetadata(t *testing.T) {
	oldDelays, oldGatewayDelays := llmTransientRetryDelays, llmGatewayRetryDelays
	llmTransientRetryDelays, llmGatewayRetryDelays = []time.Duration{time.Millisecond}, []time.Duration{time.Millisecond}
	defer func() { llmTransientRetryDelays, llmGatewayRetryDelays = oldDelays, oldGatewayDelays }()
	adapter := &retryMetadataTestAdapter{}
	if _, err := ChatWithTransientRetry(context.Background(), adapter, nil); err != nil {
		t.Fatal(err)
	}
	adapter.mu.Lock()
	defer adapter.mu.Unlock()
	if len(adapter.attempts) != 2 || adapter.attempts[0] != 1 || adapter.attempts[1] != 2 {
		t.Fatalf("retry attempts = %v, want [1 2]", adapter.attempts)
	}
}

func TestScannerProgressWatchdogEmitsStalledHeartbeat(t *testing.T) {
	oldWarningAfter := scannerStallWarningAfter
	oldHeartbeat := scannerStallHeartbeatInterval
	scannerStallWarningAfter = 20 * time.Millisecond
	scannerStallHeartbeatInterval = 5 * time.Millisecond
	defer func() {
		scannerStallWarningAfter = oldWarningAfter
		scannerStallHeartbeatInterval = oldHeartbeat
	}()

	progressEvents := make(chan AgentProgress, 8)
	ctx, watchedInput, stop := attachScannerProgressWatchdog(context.Background(), AgentInput{
		Files: []string{"one"},
		Progress: func(progress AgentProgress) {
			progressEvents <- progress
		},
	})
	defer stop()
	if !scannerProgressWatchdogAttached(ctx) {
		t.Fatal("watchdog marker was not attached")
	}
	watchedInput.Progress(AgentProgress{Agent: AgentScanner, Status: "running", PlannedInputs: 1, ActiveUnits: 1})
	deadline := time.After(time.Second)
	for {
		select {
		case progress := <-progressEvents:
			if progress.Status == "stalled" {
				if progress.StalledSeconds < 0 || progress.Message == "" {
					t.Fatalf("invalid stalled progress: %+v", progress)
				}
				return
			}
		case <-deadline:
			t.Fatal("watchdog did not emit a stalled heartbeat")
		}
	}
}
