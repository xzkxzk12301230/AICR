package ai

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

type budgetTestLLM struct {
	calls    int
	messages []Message
	response string
	err      error
}

type transientSequenceLLM struct {
	calls     int
	errs      []error
	responses []string
}

func (l *transientSequenceLLM) Chat(context.Context, []Message) (string, error) {
	index := l.calls
	l.calls++
	if index < len(l.errs) && l.errs[index] != nil {
		return "", l.errs[index]
	}
	if index < len(l.responses) {
		return l.responses[index], nil
	}
	return "ok", nil
}
func (l *transientSequenceLLM) ChatStream(context.Context, []Message, func(string)) error { return nil }
func (l *transientSequenceLLM) Name() string                                              { return "transient-test" }

func (l *budgetTestLLM) Chat(_ context.Context, messages []Message) (string, error) {
	l.calls++
	l.messages = append([]Message(nil), messages...)
	return l.response, l.err
}

func (l *budgetTestLLM) ChatStream(context.Context, []Message, func(string)) error { return l.err }
func (l *budgetTestLLM) Name() string                                              { return "budget-test" }

func TestPromptBudgetReservesOutputAndSafety(t *testing.T) {
	budget := NewPromptBudget(32768, 4096)
	if budget.SafetyMargin != 3276 || budget.MaxInput != 25396 {
		t.Fatalf("unexpected budget: %#v", budget)
	}
}

func TestEstimateTextTokensChargesCJKAndCode(t *testing.T) {
	if tokens := EstimateTextTokens("中文测试"); tokens < 4 {
		t.Fatalf("CJK estimate too small: %d", tokens)
	}
	if tokens := EstimateTextTokens(`func audit(input string) { return input + "!" }`); tokens < 10 {
		t.Fatalf("code estimate too small: %d", tokens)
	}
}

func TestBudgetedAdapterRejectsOversizedPromptBeforeProvider(t *testing.T) {
	base := &budgetTestLLM{response: "ok"}
	adapter := NewBudgetedAdapter(base, RuntimeConfig{ContextWindow: 4096, MaxTokens: 1024})
	_, err := adapter.Chat(context.Background(), []Message{{Role: "user", Content: strings.Repeat("漏", 4000)}})
	if !IsContextOverflow(err) {
		t.Fatalf("expected context overflow, got %v", err)
	}
	if base.calls != 0 {
		t.Fatalf("provider was called despite failed preflight: %d", base.calls)
	}
	var limitErr *PromptLimitError
	if !errors.As(err, &limitErr) || limitErr.EstimatedInput <= limitErr.Budget.MaxInput {
		t.Fatalf("missing overflow metrics: %#v", limitErr)
	}
}

func TestChatWithOverflowRetryCompactsOnce(t *testing.T) {
	base := &budgetTestLLM{response: "ok"}
	adapter := NewBudgetedAdapter(base, RuntimeConfig{ContextWindow: 4096, MaxTokens: 512})
	messages := []Message{{Role: "system", Content: "return JSON"}, {Role: "user", Content: strings.Repeat("代码", 2200)}}
	response, err := ChatWithOverflowRetry(context.Background(), adapter, messages)
	if err != nil || response != "ok" {
		t.Fatalf("compacted retry failed: response=%q err=%v", response, err)
	}
	if base.calls != 1 {
		t.Fatalf("expected exactly one provider call after preflight compaction, got %d", base.calls)
	}
	if EstimateMessageTokens(base.messages) > AdapterPromptBudget(adapter).MaxInput {
		t.Fatalf("compacted request still exceeds budget")
	}
}

func TestChatWithTransientRetryRecoversEOFAndDNSFailure(t *testing.T) {
	original := llmTransientRetryDelays
	llmTransientRetryDelays = []time.Duration{0, 0}
	defer func() { llmTransientRetryDelays = original }()

	adapter := &transientSequenceLLM{errs: []error{
		errors.New(`LLM request failed: Post "https://provider.invalid": EOF`),
		errors.New(`LLM request failed: dial tcp: lookup provider.invalid: server misbehaving`),
		nil,
	}}
	response, err := ChatWithTransientRetry(context.Background(), adapter, []Message{{Role: "user", Content: "scan"}})
	if err != nil || response != "ok" || adapter.calls != 3 {
		t.Fatalf("transient provider failures were not retried: response=%q calls=%d err=%v", response, adapter.calls, err)
	}
}

func TestChatWithTransientRetryDoesNotRetryPermanentError(t *testing.T) {
	adapter := &transientSequenceLLM{errs: []error{errors.New("LLM error 401: invalid API key")}}
	_, err := ChatWithTransientRetry(context.Background(), adapter, nil)
	if err == nil || adapter.calls != 1 {
		t.Fatalf("permanent provider error was retried: calls=%d err=%v", adapter.calls, err)
	}
}

func TestChatWithTransientRetryRecoversProviderAdmissionAndEmptyResponse(t *testing.T) {
	original := llmTransientRetryDelays
	llmTransientRetryDelays = []time.Duration{0, 0}
	defer func() { llmTransientRetryDelays = original }()

	adapter := &transientSequenceLLM{
		errs: []error{
			errors.New(`LLM error 400: {"error":{"message":"admission_rejected: no endpoint satisfies capacity limits"}}`),
			nil,
			nil,
		},
		responses: []string{"", "", `[{"verification_status":"rejected"}]`},
	}
	response, err := ChatWithTransientRetry(context.Background(), adapter, nil)
	if err != nil || !strings.Contains(response, "rejected") || adapter.calls != 3 {
		t.Fatalf("capacity/empty responses were not recovered: response=%q calls=%d err=%v", response, adapter.calls, err)
	}
}

func TestFatalLLMProviderErrorDistinguishesAuthFailureFromXFYunThrottle(t *testing.T) {
	authErr := errors.New(`LLM error 401: {"error":{"code":11200,"message":"authorization failed"}}`)
	if !IsFatalLLMProviderError(authErr) {
		t.Fatalf("authorization failure was not classified as fatal: %v", authErr)
	}
	throttleErr := openAIProviderError(429, []byte(`{"error":{"code":11203,"message":"authorization failed"}}`))
	if IsFatalLLMProviderError(throttleErr) {
		t.Fatalf("XFYun concurrency throttle was misclassified as fatal: %v", throttleErr)
	}
}

func TestFatalLLMTrackingAdapterOpensCircuitAfterFirstAuthFailure(t *testing.T) {
	base := &transientSequenceLLM{errs: []error{errors.New("LLM error 401: invalid API key")}}
	tracked := NewFatalLLMTrackingAdapter(base)
	for call := 0; call < 2; call++ {
		if _, err := tracked.Chat(context.Background(), nil); !IsFatalLLMProviderError(err) {
			t.Fatalf("call %d did not return fatal provider error: %v", call+1, err)
		}
	}
	if base.calls != 1 {
		t.Fatalf("fatal circuit made %d provider calls, want exactly 1", base.calls)
	}
	if tracked.FatalError() == nil {
		t.Fatal("fatal provider error was not retained")
	}
}

func TestBudgetAgentContextCapsOptionalPayload(t *testing.T) {
	values := map[string]string{
		"prompt.scanner":    "keep this template intact",
		"knowledge_context": strings.Repeat("知识", 1000),
		"rag_context":       strings.Repeat("检索", 1000),
	}
	result := BudgetAgentContext(values, 500)
	if result["prompt.scanner"] != values["prompt.scanner"] {
		t.Fatal("prompt template was unexpectedly modified")
	}
	if EstimateTextTokens(result["knowledge_context"])+EstimateTextTokens(result["rag_context"]) > 550 {
		t.Fatalf("optional context was not capped")
	}
}

func TestScannerAndAnalyzerBatchByTokenBudget(t *testing.T) {
	adapter := NewBudgetedAdapter(&budgetTestLLM{response: "[]"}, RuntimeConfig{ContextWindow: 8192, MaxTokens: 1024})
	input := AgentInput{Context: map[string]string{}, Files: []string{
		strings.Repeat("代码", 1200), strings.Repeat("代码", 1200), strings.Repeat("代码", 1200),
	}}
	end := scannerBatchEnd(adapter, input, 0, 5)
	if end <= 0 || end >= len(input.Files) {
		t.Fatalf("scanner did not reduce batch by token budget: end=%d", end)
	}
	input.Findings = []FindingInput{
		{FilePath: "a.go", FunctionCode: strings.Repeat("代码", 1800)},
		{FilePath: "b.go", FunctionCode: strings.Repeat("代码", 1800)},
		{FilePath: "c.go", FunctionCode: strings.Repeat("代码", 1800)},
	}
	if batches := analyzerFindingBatches(adapter, input); len(batches) < 2 {
		t.Fatalf("analyzer did not split oversized findings: %d batch(es)", len(batches))
	}
}

func TestAnalyzerReviewsHeuristicStaticToolFindingsIndividually(t *testing.T) {
	adapter := NewBudgetedAdapter(&budgetTestLLM{response: "[]"}, RuntimeConfig{ContextWindow: 32000, MaxTokens: 4096})
	input := AgentInput{Context: map[string]string{}, Findings: []FindingInput{
		{FilePath: "ordinary-a.go", Scanner: "rule", FunctionCode: "func a() {}"},
		{FilePath: "semgrep.go", Scanner: "semgrep", FunctionCode: "func flagged() {}"},
		{FilePath: "ordinary-b.go", Scanner: "rule", FunctionCode: "func b() {}"},
		{FilePath: "bandit.py", Scanner: "bandit", FunctionCode: "def flagged(): pass"},
		{FilePath: "gosec.go", Scanner: "verified_merged", EvidenceScanners: []string{"gosec", "rule"}, FunctionCode: "func flaggedAgain() {}"},
	}}

	batches := analyzerFindingBatches(adapter, input)
	staticSeen := map[string]bool{}
	for _, batch := range batches {
		for _, finding := range batch {
			if !isHeuristicStaticToolFinding(finding) {
				continue
			}
			if len(batch) != 1 {
				t.Fatalf("static-tool finding %s shared an analyzer batch: %#v", finding.FilePath, batch)
			}
			for _, scanner := range append([]string{finding.Scanner}, finding.EvidenceScanners...) {
				if scanner == "semgrep" || scanner == "bandit" || scanner == "gosec" {
					staticSeen[scanner] = true
				}
			}
		}
	}
	for _, scanner := range []string{"semgrep", "bandit", "gosec"} {
		if !staticSeen[scanner] {
			t.Fatalf("%s was not isolated for focused LLM verification: %#v", scanner, batches)
		}
	}
}

func TestAnalyzerBatchCardinalityReservesOutputBudget(t *testing.T) {
	adapter := NewBudgetedAdapter(&budgetTestLLM{response: "[]"}, RuntimeConfig{ContextWindow: 666666, MaxTokens: 8192})
	findings := make([]FindingInput, 10)
	for index := range findings {
		findings[index] = FindingInput{FilePath: fmt.Sprintf("src/%d.go", index), FunctionCode: "dangerous(input)"}
	}
	batches := analyzerFindingBatches(adapter, AgentInput{Context: map[string]string{}, Findings: findings})
	for _, batch := range batches {
		if len(batch) > 4 {
			t.Fatalf("analyzer batch can exceed output cardinality budget: %d", len(batch))
		}
	}
}

func TestAgentBatchFailuresPreserveScanResults(t *testing.T) {
	llm := &budgetTestLLM{err: errors.New("provider 500")}
	scanner := ScannerAgent{llm: llm}
	scanOutput, err := scanner.Execute(context.Background(), AgentInput{Context: map[string]string{}, Files: []string{"File: app.go\n```go\nLine 1 | package app\n```"}})
	if err != nil || scanOutput == nil || scanOutput.NextAgent != AgentAnalyzer {
		t.Fatalf("scanner batch failure remained fatal: output=%#v err=%v", scanOutput, err)
	}
	if partial, _ := scanOutput.Metadata["partial"].(bool); !partial {
		t.Fatalf("scanner partial result was not marked: %#v", scanOutput.Metadata)
	}

	analyzer := AnalyzerAgent{llm: llm}
	analyzeOutput, err := analyzer.Execute(context.Background(), AgentInput{Context: map[string]string{}, Findings: []FindingInput{{FilePath: "app.go", LineNumber: 1, Severity: "high", Category: "security", Title: "candidate"}}})
	if err != nil || analyzeOutput == nil || len(analyzeOutput.Findings) != 1 {
		t.Fatalf("analyzer failure discarded candidates: output=%#v err=%v", analyzeOutput, err)
	}
	if analyzeOutput.Findings[0].VerificationStatus != "needs_review" {
		t.Fatalf("analyzer fallback status=%q", analyzeOutput.Findings[0].VerificationStatus)
	}
}
