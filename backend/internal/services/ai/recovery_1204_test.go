package ai

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestCWE1104AndLockfileDependencyUseIntrinsicVerificationWithoutDeadlock(t *testing.T) {
	input := AgentInput{
		Context: map[string]string{
			"scanner_coverage_complete":    "true",
			"source_scope_complete":        "true",
			"verification_source_complete": "true",
		},
	}

	cases := []struct {
		name    string
		finding FindingInput
	}{
		{
			name: "cwe_1104_confirmed_without_variable_connectivity",
			finding: FindingInput{
				CandidateID:  "aicr-lock-1104",
				FilePath:     "backend/package-lock.json",
				LineNumber:   3917,
				Severity:     "high",
				Dimension:    "security",
				Category:     "第三方依赖组件安全风险",
				Title:        " vulnerable dependency in lockfile",
				CWE:          "CWE-1104",
				Scanner:      "ai_llm",
				CodeSnippet:  `"version": "0.21.1"`,
				FunctionCode: `"axios": { "version": "0.21.1" }`,
				Status:       "open",
			},
		},
		{
			name: "cwe_1395_confirmed_without_taint_facets",
			finding: FindingInput{
				CandidateID:  "aicr-dep-1395",
				FilePath:     "package.json",
				LineNumber:   14,
				Severity:     "medium",
				Dimension:    "security",
				Category:     "第三方依赖组件安全风险",
				Title:        "Dependency on vulnerable third-party component",
				CWE:          "CWE-1395",
				Scanner:      "ai_llm",
				CodeSnippet:  `"lodash": "4.17.15"`,
				FunctionCode: `"lodash": "4.17.15"`,
				Status:       "open",
			},
		},
		{
			name: "lockfile_dependency_without_cwe_uses_intrinsic_contract",
			finding: FindingInput{
				CandidateID:  "aicr-pnpm-lock",
				FilePath:     "pnpm-lock.yaml",
				LineNumber:   120,
				Severity:     "medium",
				Dimension:    "security",
				Category:     "dependency",
				Title:        "Outdated transitive dependency",
				Scanner:      "ai_llm",
				CodeSnippet:  "tar@6.1.11:",
				FunctionCode: "tar@6.1.11:",
				Status:       "open",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if !findingUsesIntrinsicEvidence(tc.finding) {
				t.Fatalf("findingUsesIntrinsicEvidence(%s) = false, want true", tc.name)
			}
			decision := findingVerificationDecision{
				VerificationStatus:      "confirmed",
				VerificationReason:      "锁文件明确固定了受漏洞影响的历史组件版本且无本地缓解措施。",
				ExternalControllability: "unknown",
				VariableConnectivity:    "unknown",
				DangerousCall:           "proven",
				DefenseEffectiveness:    "absent",
			}
			if evidenceRecoveryNeeded(tc.finding, decision) {
				t.Fatalf("evidenceRecoveryNeeded(%s) = true, want false", tc.name)
			}
			if errs := verificationRepairErrors(tc.finding, decision); len(errs) != 0 {
				t.Fatalf("verificationRepairErrors(%s) = %v, want empty", tc.name, errs)
			}
			tightened, outcome := tightenVerificationDecisionForCoverage(tc.finding, decision, input)
			if tightened.VerificationStatus != "confirmed" || outcome != "intrinsic_confirmation_preserved" {
				t.Fatalf("expected confirmed intrinsic_confirmation_preserved, got status=%q outcome=%q missing=%v",
					tightened.VerificationStatus, outcome, tightened.MissingEvidence)
			}
			for _, gap := range tightened.MissingEvidence {
				if gap == "automated_verification_incomplete" {
					t.Fatalf("CWE-1104/1395 finding falsely received automated_verification_incomplete: %+v", tightened)
				}
			}
		})
	}
}

type flakyStreamTransportAdapter struct {
	mu       sync.Mutex
	calls    int
	failOnce error
	reply    string
}

func (a *flakyStreamTransportAdapter) Name() string { return "openai" }

func (a *flakyStreamTransportAdapter) Chat(_ context.Context, _ []Message) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.calls++
	if a.calls == 1 {
		return "", a.failOnce
	}
	return a.reply, nil
}

func (a *flakyStreamTransportAdapter) ChatStream(_ context.Context, _ []Message, _ func(string)) error {
	return nil
}

func TestMidStreamSocketErrorsRetriedInTransientObserved(t *testing.T) {
	oldDelays := llmTransientRetryDelays
	llmTransientRetryDelays = []time.Duration{0, 0}
	t.Cleanup(func() { llmTransientRetryDelays = oldDelays })

	errs := []error{
		errors.New("read tcp 10.0.0.2:54321->10.0.0.1:443: wsarecv: An existing connection was forcibly closed by the remote host."),
		errors.New("read tcp 10.0.0.2:54321->10.0.0.1:443: read: connection reset by peer"),
		errors.New("unexpected EOF"),
		errors.New("http2: server sent GOAWAY and closed the connection; LastStreamID=7, ErrCode=NO_ERROR"),
	}

	for _, sampleErr := range errs {
		t.Run(sampleErr.Error()[:min(28, len(sampleErr.Error()))], func(t *testing.T) {
			if !isTransientStreamTransportError(sampleErr) {
				t.Fatalf("expected isTransientStreamTransportError=true for %v", sampleErr)
			}
			if kind := recoveryRequestFailureKind(sampleErr); kind != "gateway_or_transport" {
				t.Fatalf("recoveryRequestFailureKind(%v) = %q, want gateway_or_transport", sampleErr, kind)
			}
			base := &flakyStreamTransportAdapter{
				failOnce: sampleErr,
				reply:    `[{"file_path":"src/App.js","line_number":2,"severity":"high","dimension":"security","category":"SQL注入","title":"SQL 注入","description":"sqli","cwe":"CWE-89","confidence":0.8}]`,
			}
			adapter := &budgetedAdapter{base: base, budget: NewPromptBudget(131072, 16384)}
			ctx := WithLLMRequestMetadata(WithLLMTaskID(context.Background(), t.Name()), LLMRequestMetadata{
				Stage: string(AgentScanner), UnitID: "perspective/query_injection/1", InputCount: 1,
			})
			got, err, truncated := chatWithTransientRetryObserved(ctx, adapter, []Message{{Role: "user", Content: "audit"}})
			if err != nil || truncated || !strings.Contains(got, "CWE-89") {
				t.Fatalf("expected transient stream retry to recover: got=%q err=%v trunc=%t", got, err, truncated)
			}
			if base.calls != 2 {
				t.Fatalf("expected exactly 2 physical calls (1 fail + 1 retry), got %d", base.calls)
			}
		})
	}
}

func TestPerspectiveRedundantSampleFailureDegradesGracefullyWithoutPartialFlag(t *testing.T) {
	oldDelays := llmTransientRetryDelays
	llmTransientRetryDelays = nil
	t.Cleanup(func() { llmTransientRetryDelays = oldDelays })

	fileOK := "File: src/Dao.java\n```java\nLine 1 | class Dao {\nLine 2 | List q(String n) { return jdbc.query(\"select * from t where n='\" + n + \"'\"); }\nLine 3 | }\n```"
	fileFailPrimary := "File: src/FailPrimary.java\n```java\nLine 1 | class FailPrimary { void run() {} }\n```"

	t.Run("redundant_sample_transient_failure_keeps_partial_false_and_records_degraded_stat", func(t *testing.T) {
		planRaw, _ := json.Marshal(ScannerPerspectivePlan{
			Samples:     2,
			Temperature: 0.4,
			MaxRequests: 10,
			Inputs: []ScannerPerspectiveInput{
				{Fingerprint: scannerInputFingerprint(fileOK), Categories: []string{"sql_injection"}, Reason: "sink_model"},
			},
		})
		input := AgentInput{
			Files:   []string{fileOK},
			Context: map[string]string{ScannerPerspectivePlanContextKey: string(planRaw)},
		}
		llm := &perspectiveFailureLLM{
			failPerspectiveIdx: map[string]error{
				"第 2/2 视角": errors.New("read tcp 10.0.0.2:50000->10.0.0.1:443: wsarecv: An existing connection was forcibly closed by the remote host."),
			},
		}
		out, err := (&ScannerAgent{llm: llm}).Execute(context.Background(), input)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if partial, failedBatches := agentOutputPartial(out); partial || failedBatches != 0 {
			t.Fatalf("redundant sample transient failure must not set partial=true: partial=%v failedBatches=%d meta=%+v", partial, failedBatches, out.Metadata)
		}
		stats := out.Metadata["perspective_passes"].(map[string]interface{})
		if stats["degraded_redundant_samples"] != 1 || stats["completed_requests"] != 1 || stats["failed_requests"] != 1 {
			t.Fatalf("unexpected perspective stats: %+v", stats)
		}
	})

	t.Run("all_samples_failing_for_perspective_unit_still_sets_partial_true", func(t *testing.T) {
		planRaw, _ := json.Marshal(ScannerPerspectivePlan{
			Samples:     2,
			Temperature: 0.4,
			MaxRequests: 10,
			Inputs: []ScannerPerspectiveInput{
				{Fingerprint: scannerInputFingerprint(fileOK), Categories: []string{"sql_injection"}, Reason: "sink_model"},
			},
		})
		input := AgentInput{
			Files:   []string{fileOK},
			Context: map[string]string{ScannerPerspectivePlanContextKey: string(planRaw)},
		}
		llm := &perspectiveFailureLLM{
			failPerspectiveIdx: map[string]error{
				"第 1/2 视角": errors.New("unexpected EOF"),
				"第 2/2 视角": errors.New("http2: server sent GOAWAY"),
			},
		}
		out, err := (&ScannerAgent{llm: llm}).Execute(context.Background(), input)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if partial, failedBatches := agentOutputPartial(out); !partial || failedBatches != 2 {
			t.Fatalf("all samples failing must set partial=true failed_batches=2: partial=%v failedBatches=%d meta=%+v", partial, failedBatches, out.Metadata)
		}
	})

	t.Run("prior_primary_partial_preserves_partial_true_even_on_single_sample_failure", func(t *testing.T) {
		planRaw, _ := json.Marshal(ScannerPerspectivePlan{
			Samples:     2,
			Temperature: 0.4,
			MaxRequests: 10,
			Inputs: []ScannerPerspectiveInput{
				{Fingerprint: scannerInputFingerprint(fileOK), Categories: []string{"sql_injection"}, Reason: "sink_model"},
			},
		})
		input := AgentInput{
			Files: []string{fileOK, fileFailPrimary},
			Context: map[string]string{
				ScannerPerspectivePlanContextKey: string(planRaw),
				"scanner_batch_max_items":        "1",
			},
		}
		llm := &perspectiveFailureLLM{
			failPrimaryBatch: true,
			failPerspectiveIdx: map[string]error{
				"第 2/2 视角": errors.New("unexpected EOF"),
			},
		}
		out, err := (&ScannerAgent{llm: llm}).Execute(context.Background(), input)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if partial, failedBatches := agentOutputPartial(out); !partial || failedBatches != 2 {
			t.Fatalf("prior primary partial must remain partial=true failed_batches=2: partial=%v failedBatches=%d", partial, failedBatches)
		}
	})
}

func TestAdaptivePreDisableThinkingAfterTwoConsecutiveBusinessChainExhaustions(t *testing.T) {
	isolateRouteCapabilitiesForTest(t)

	t.Run("two_consecutive_attempt1_empty_exhaustions_predisable_subsequent_business_chains", func(t *testing.T) {
		var mu sync.Mutex
		var thinkingEnabledSeq []bool
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var body map[string]interface{}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Error(err)
			}
			thinkingEnabled := true
			if kwargs, ok := body["chat_template_kwargs"].(map[string]interface{}); ok {
				if enabled, exists := kwargs["enable_thinking"].(bool); exists && !enabled {
					thinkingEnabled = false
				}
			}
			mu.Lock()
			thinkingEnabledSeq = append(thinkingEnabledSeq, thinkingEnabled)
			mu.Unlock()

			w.Header().Set("Content-Type", "application/json")
			if thinkingEnabled {
				_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"","reasoning_content":"exhausted 32k reasoning budget"},"finish_reason":"length"}]}`))
				return
			}
			_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"status\":\"completed\",\"checks\":[]}"},"finish_reason":"stop"}]}`))
		}))
		defer server.Close()

		base := &OpenAIAdapter{
			provider: "openai",
			baseURL:  server.URL,
			apiKey:   "test-key",
			model:    "reasoning-heavy-v1",
			params:   llmParams{MaxTokens: 32768, TopP: 1},
			timeout:  2 * time.Second,
		}
		adapter := &budgetedAdapter{base: base, budget: NewPromptBudget(131072, 32768)}
		taskID := t.Name() + "-task-1"

		// Unit 1: thinking=true exhausts -> thinking_disabled_first recovers (2 calls).
		thinkingEnabledSeq = nil
		got1, err1, trunc1 := chatWithTransientRetryObserved(stageBudgetContext(taskID, "business_chain_audit", 1), adapter, []Message{{Role: "user", Content: "chain 1"}})
		if err1 != nil || trunc1 || !strings.Contains(got1, "completed") {
			t.Fatalf("unit 1 failed: got=%q err=%v trunc=%t", got1, err1, trunc1)
		}
		if !reflect.DeepEqual(thinkingEnabledSeq, []bool{true, false}) {
			t.Fatalf("unit 1 expected [true, false], got %v", thinkingEnabledSeq)
		}

		// Unit 2: thinking=true exhausts -> thinking_disabled_first recovers (2 calls, consecutive=2).
		thinkingEnabledSeq = nil
		got2, err2, trunc2 := chatWithTransientRetryObserved(stageBudgetContext(taskID, "business_chain_audit", 2), adapter, []Message{{Role: "user", Content: "chain 2"}})
		if err2 != nil || trunc2 || !strings.Contains(got2, "completed") {
			t.Fatalf("unit 2 failed: got=%q err=%v trunc=%t", got2, err2, trunc2)
		}
		if !reflect.DeepEqual(thinkingEnabledSeq, []bool{true, false}) {
			t.Fatalf("unit 2 expected [true, false], got %v", thinkingEnabledSeq)
		}

		// Unit 3 & Unit 4 in the same task & stage: proactively pre-disables thinking on attempt 1 (1 call each!).
		for _, u := range []int{3, 4} {
			thinkingEnabledSeq = nil
			got, err, trunc := chatWithTransientRetryObserved(stageBudgetContext(taskID, "business_chain_audit", u), adapter, []Message{{Role: "user", Content: "chain next"}})
			if err != nil || trunc || !strings.Contains(got, "completed") {
				t.Fatalf("unit %d failed: got=%q err=%v trunc=%t", u, got, err, trunc)
			}
			if !reflect.DeepEqual(thinkingEnabledSeq, []bool{false}) {
				t.Fatalf("unit %d expected single pre-disabled call [false], got %v", u, thinkingEnabledSeq)
			}
		}

		// Different task or different stage remains unaffected (starts with thinking=true).
		thinkingEnabledSeq = nil
		_, _, _ = chatWithTransientRetryObserved(stageBudgetContext(t.Name()+"-other-task", "business_chain_audit", 1), adapter, []Message{{Role: "user", Content: "other task"}})
		if len(thinkingEnabledSeq) == 0 || !thinkingEnabledSeq[0] {
			t.Fatalf("other task should still start with thinking=true, got %v", thinkingEnabledSeq)
		}
		thinkingEnabledSeq = nil
		_, _, _ = chatWithTransientRetryObserved(stageBudgetContext(taskID, "analyzer", 1), adapter, []Message{{Role: "user", Content: "analyzer unit"}})
		if len(thinkingEnabledSeq) == 0 || !thinkingEnabledSeq[0] {
			t.Fatalf("analyzer stage should still start with thinking=true, got %v", thinkingEnabledSeq)
		}
	})

	t.Run("intervening_successful_thinking_attempt_preserves_cumulative_window_count", func(t *testing.T) {
		var mu sync.Mutex
		unitMode := "exhaust"
		var thinkingEnabledSeq []bool
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var body map[string]interface{}
			_ = json.NewDecoder(r.Body).Decode(&body)
			thinkingEnabled := true
			if kwargs, ok := body["chat_template_kwargs"].(map[string]interface{}); ok {
				if enabled, exists := kwargs["enable_thinking"].(bool); exists && !enabled {
					thinkingEnabled = false
				}
			}
			if _, ok := body["thinking"]; ok {
				thinkingEnabled = false
			}
			mu.Lock()
			mode := unitMode
			thinkingEnabledSeq = append(thinkingEnabledSeq, thinkingEnabled)
			mu.Unlock()

			w.Header().Set("Content-Type", "application/json")
			if !thinkingEnabled {
				_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"status\":\"completed\"}"},"finish_reason":"stop"}]}`))
				return
			}
			if mode == "exhaust" {
				_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"","reasoning_content":"exhausted"},"finish_reason":"length"}]}`))
				return
			}
			_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"status\":\"completed\"}","reasoning_content":"short"},"finish_reason":"stop"}]}`))
		}))
		defer server.Close()

		base := &OpenAIAdapter{
			provider: "openai",
			baseURL:  server.URL,
			apiKey:   "test-key",
			model:    "reasoning-heavy-v2",
			params:   llmParams{MaxTokens: 32768, TopP: 1},
			timeout:  2 * time.Second,
		}
		adapter := &budgetedAdapter{base: base, budget: NewPromptBudget(131072, 32768)}
		taskID := t.Name() + "-cumulative-window"

		// Unit 1 exhausts -> cumulative = 1.
		_, _, _ = chatWithTransientRetryObserved(stageBudgetContext(taskID, "business_chain_audit", 1), adapter, []Message{{Role: "user", Content: "c1"}})
		// Unit 2 succeeds with thinking -> cumulative stays 1 within TTL (not wiped).
		mu.Lock()
		unitMode = "answer"
		mu.Unlock()
		_, _, _ = chatWithTransientRetryObserved(stageBudgetContext(taskID, "business_chain_audit", 2), adapter, []Message{{Role: "user", Content: "c2"}})
		// Unit 3 still starts with thinking=true (cumulative is 1 < threshold 2), then exhausts -> cumulative = 2!
		mu.Lock()
		unitMode = "exhaust"
		thinkingEnabledSeq = nil
		mu.Unlock()
		_, _, _ = chatWithTransientRetryObserved(stageBudgetContext(taskID, "business_chain_audit", 3), adapter, []Message{{Role: "user", Content: "c3"}})
		if !reflect.DeepEqual(thinkingEnabledSeq, []bool{true, false}) {
			t.Fatalf("expected unit 3 (at cumulative=1) to try thinking=true before fallback, got %v", thinkingEnabledSeq)
		}
		// Unit 4 pre-disables thinking immediately because cumulative count within TTL reached 2!
		mu.Lock()
		thinkingEnabledSeq = nil
		mu.Unlock()
		_, _, _ = chatWithTransientRetryObserved(stageBudgetContext(taskID, "business_chain_audit", 4), adapter, []Message{{Role: "user", Content: "c4"}})
		if !reflect.DeepEqual(thinkingEnabledSeq, []bool{false}) {
			t.Fatalf("expected cumulative exhaustion (0->1->normal->2) to pre-disable thinking on unit 4, got %v", thinkingEnabledSeq)
		}
	})
}
