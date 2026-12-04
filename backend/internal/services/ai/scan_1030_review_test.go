package ai

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestScan1030ExternalRoutingRetainsIncompleteCoverage(t *testing.T) {
	for _, localGap := range []bool{false, true} {
		input := chainFixtureInput()
		if localGap {
			prepare := input.PrepareBusinessChain
			input.PrepareBusinessChain = func(ctx context.Context, j BusinessChainJob, n int) BusinessChainPacket {
				p := prepare(ctx, j, n)
				p.Gaps = []string{"source_missing:config.java"}
				return p
			}
		}
		adapter := &chainAuditFixture{respond: func(id string, _ BusinessChainPacket) string {
			var reply map[string]interface{}
			_ = json.Unmarshal([]byte(chainFixtureReply(id, "unknown", nil)), &reply)
			checks := reply["checks"].([]interface{})
			check := checks[0].(map[string]interface{})
			check["gap_scope"] = "external_or_deployment"
			check["missing_fact"] = "runtime_configuration: deployed reverse proxy authentication policy"
			raw, _ := json.Marshal(reply)
			return string(raw)
		}}
		result := RunBusinessChainAudits(context.Background(), adapter, input)[0]
		if result.Status == "completed" || !businessChainHasUnknown(result.Checks) || len(result.Findings) > 0 {
			t.Fatal("external unknown became completed/safe", result)
		}
		if !localGap && (result.NextAction != "supply_external_evidence" || result.ExternalUnknownChecks != 1 || result.Failure.Retryable) {
			t.Fatal("external routing lost", result)
		}
		if !localGap && (result.PlanRepairs != 0 || adapter.calls != 1) {
			t.Fatal("validated external gap triggered another local planning call", result, adapter.calls)
		}
		if localGap && result.NextAction == "supply_external_evidence" {
			t.Fatal("pending local source hidden by external routing", result)
		}
	}
	checks := []BusinessChainCheck{{Status: "unknown", Reason: "missing config", GapScope: "external_or_deployment", MissingFact: "runtime_configuration: tenant deployment policy"}, {Status: "unknown", Reason: "local validation missing"}}
	if businessChainExternalUnknowns(checks) != 0 {
		t.Fatal("mixed local unknowns classified entirely external")
	}
}

func TestScan1030OutputExperimentIsOptInBoundedAndStageSpecific(t *testing.T) {
	a := &needsBudgetFixture{}
	ctx := stageBudgetContext(t.Name(), "analyzer", 1)
	large := []Message{{Role: "user", Content: strings.Repeat("long source evidence ", 12000)}}
	t.Setenv("AICR_VERIFICATION_INITIAL_OUTPUT_TOKENS", "")
	if got := verificationInitialOutput(ctx, a, large, 8192, 32768); got != 8192 {
		t.Fatal("default changed", got)
	}
	t.Setenv("AICR_VERIFICATION_INITIAL_OUTPUT_TOKENS", "32768")
	if got := verificationInitialOutput(ctx, a, large, 8192, 16384); got != 16384 {
		t.Fatal("context/timeout ceiling bypassed", got)
	}
	if got := verificationInitialOutput(stageBudgetContext(t.Name(), "scanner", 1), a, large, 8192, 32768); got != 32768 {
		t.Fatal("multi-token scanner did not receive initial 32768", got)
	}
	if got := verificationInitialOutput(stageBudgetContext(t.Name(), "reporter", 1), a, large, 8192, 32768); got != 8192 {
		t.Fatal("reporter changed", got)
	}
	if got := verificationInitialOutput(ctx, a, nil, 8192, 32768); got != 8192 {
		t.Fatal("small input changed", got)
	}
	t.Setenv("AICR_VERIFICATION_INITIAL_OUTPUT_TOKENS", "9999999")
	if RecoveryExperimentSettings()["verification_initial_output_tokens"] != 0 {
		t.Fatal("invalid setting entered fingerprint")
	}
	t.Setenv("AICR_ANALYZER_GATEWAY_SPLIT_RETRY", "true")
	t.Setenv("AICR_ANALYZER_GATEWAY_TAIL_RETRY", "false")
	if !analyzerGatewaySplitEnabled() || analyzerGatewayExperimentEnabled() {
		t.Fatal("two experiments coupled")
	}
}

type scan1030GatewayLLM struct {
	laterError error
	LLMAdapter
	calls, failures int
	err             error
	response        string
}

func (l *scan1030GatewayLLM) Name() string { return "gateway-fixture" }
func (l *scan1030GatewayLLM) Chat(context.Context, []Message) (string, error) {
	l.calls++
	if l.calls <= l.failures {
		return "", l.err
	}
	return l.response, l.laterError
}

func scan1030GatewayInput() AgentInput {
	return AgentInput{Files: []string{"File: cmd/app.go\nLine 42 | exec.Command(\"fixed\")"}, Findings: []FindingInput{{FilePath: "cmd/app.go", LineNumber: 42, Scanner: "semgrep", Category: "Command injection", Title: "Command injection", Description: "A static tool flagged a command execution call; verify its actual arguments.", Dimension: "security", Severity: "high", FunctionCode: `exec.Command("fixed")`, Status: "open", VerificationStatus: "needs_review"}}}
}

func TestScan1030GatewayTailRetriesSameStageAndNeverHidesFailure(t *testing.T) {
	oldDelay, oldRetry := analyzerGatewayTailDelay, llmGatewayRetryDelays
	analyzerGatewayTailDelay = 0
	llmGatewayRetryDelays = []time.Duration{0, 0, 0}
	t.Cleanup(func() { analyzerGatewayTailDelay = oldDelay; llmGatewayRetryDelays = oldRetry })
	t.Setenv("AICR_ANALYZER_GATEWAY_TAIL_RETRY", "true")
	t.Setenv("AICR_ANALYZER_GATEWAY_SPLIT_RETRY", "")
	response := `[{"file_path":"cmd/app.go","line_number":42,"title":"Command injection","category":"Command injection","dimension":"security","severity":"high","verification_status":"rejected","status":"false_positive","verification_reason":"No attacker-controlled input reaches the command.","confidence":0.95}]`
	for _, recover := range []bool{true, false} {
		failures := 4
		if !recover {
			failures = 100
		}
		llm := &scan1030GatewayLLM{failures: failures, err: errors.New("LLM error 502: upstream unavailable"), response: response}
		out, err := (&AnalyzerAgent{llm: llm}).Execute(context.Background(), scan1030GatewayInput())
		if err != nil {
			t.Fatal(err)
		}
		partial, _ := agentOutputPartial(out)
		if partial == recover || out.Metadata["gateway_tail_retry_attempted"] != 1 || out.Metadata["gateway_tail_original_failure"] == nil || llm.calls > 8 {
			t.Fatal("unbounded retry or lost stage failure", recover, llm.calls, out)
		}
		if !recover && out.Findings[0].VerificationStatus != "needs_review" {
			t.Fatal("transport error changed verdict", out)
		}
	}
	llm := &scan1030GatewayLLM{failures: 100, err: errors.New("LLM error 401: unauthorized")}
	if _, err := (&AnalyzerAgent{llm: llm}).Execute(context.Background(), scan1030GatewayInput()); err == nil || llm.calls != 1 {
		t.Fatal("authentication error tail-retried", llm.calls, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	before := llm.calls
	if _, err := (&AnalyzerAgent{llm: llm}).gatewayTailExecute(ctx, scan1030GatewayInput(), "failed"); !errors.Is(err, context.Canceled) || llm.calls != before {
		t.Fatal("cancelled tail executed", err)
	}
}

func TestScan1030OnlyExactTerminalMissesReuseHostLookup(t *testing.T) {
	q := EvidenceRequest{Kind: "source", FilePath: "Absent.java", Symbol: "run"}
	miss := EvidenceRequestStatus{Request: q, Status: "not_found", Missing: []string{"outside_scan_selection:Absent.java"}}
	reviews := []BusinessChainLookupReview{{RequestStatuses: []EvidenceRequestStatus{miss}}}
	calls := 0
	resolve := func(_ context.Context, _ FindingInput, qs []EvidenceRequest) EvidenceLookupResult {
		calls++
		return EvidenceLookupResult{Complete: true}
	}
	out := resolveBusinessChainEvidence(context.Background(), FindingInput{}, []EvidenceRequest{q}, reviews, resolve)
	if calls != 0 || out.Complete || len(out.RequestStatuses) != 1 || len(out.Feedback) == 0 {
		t.Fatal("terminal miss queried again or silently closed", out, calls)
	}
	out.RequestStatuses[0].Missing[0] = "mutated"
	if reviews[0].RequestStatuses[0].Missing[0] == "mutated" {
		t.Fatal("reused diagnostics alias checkpoint")
	}
	for _, status := range []string{"already_supplied", "partial", "failed"} {
		reviews[0].RequestStatuses[0].Status = status
		before := calls
		resolveBusinessChainEvidence(context.Background(), FindingInput{}, []EvidenceRequest{q}, reviews, resolve)
		if calls != before+1 {
			t.Fatal("source/cancellation retry suppressed", status)
		}
	}
	reviews[0].RequestStatuses[0] = miss
	q.Line, q.EndLine = 1, 1
	before := calls
	resolveBusinessChainEvidence(context.Background(), FindingInput{}, []EvidenceRequest{q}, reviews, resolve)
	if calls != before+1 {
		t.Fatal("changed request hidden by older miss")
	}
}

func TestScan1030TailBudgetSharedAcrossNestedSplits(t *testing.T) {
	old := analyzerGatewayTailDelay
	analyzerGatewayTailDelay = 0
	t.Cleanup(func() { analyzerGatewayTailDelay = old })
	ctx := withAnalyzerTailBudget(context.Background())
	a := &AnalyzerAgent{}
	// Empty inputs avoid LLM calls; the fifth logical tail must preserve the
	// failed-stage flag even when recursive splits share the same invocation.
	for i := 0; i < 5; i++ {
		out, err := a.gatewayTailExecute(ctx, AgentInput{}, "original gateway failure")
		if err != nil {
			t.Fatal(err)
		}
		partial, _ := agentOutputPartial(out)
		if partial != (i == 4) {
			t.Fatal("shared maximum not enforced", i, out)
		}
	}
}

func TestScan1030BatchedTailPropagatesFatalErrorsAndCounters(t *testing.T) {
	oldDelay, oldRetry := analyzerGatewayTailDelay, llmGatewayRetryDelays
	analyzerGatewayTailDelay = 0
	llmGatewayRetryDelays = []time.Duration{0, 0, 0}
	t.Cleanup(func() { analyzerGatewayTailDelay = oldDelay; llmGatewayRetryDelays = oldRetry })
	t.Setenv("AICR_ANALYZER_GATEWAY_TAIL_RETRY", "true")
	llm := &scan1030GatewayLLM{failures: 4, err: errors.New("LLM error 502: upstream unavailable"), laterError: errors.New("LLM error 401: unauthorized")}
	input := scan1030GatewayInput()
	_, err := (&AnalyzerAgent{llm: llm}).executeBatches(withAnalyzerTailBudget(context.Background()), input, [][]FindingInput{input.Findings})
	if err == nil || !IsFatalLLMProviderError(err) || llm.calls != 5 {
		t.Fatal("tail swallowed fatal authentication failure", err, llm.calls)
	}
	merged := mergedAnalyzerSplitMetadata(&AgentOutput{Metadata: map[string]interface{}{"gateway_tail_retry_attempted": 1, "gateway_tail_retry_recovered": 1}}, &AgentOutput{Metadata: map[string]interface{}{"partial": true, "failed_batches": 1, "gateway_retryable": true}})
	if merged["gateway_tail_retry_attempted"] != 1 || merged["gateway_retryable"] != true || merged["partial"] != true {
		t.Fatal("split lost recovery telemetry", merged)
	}
}
