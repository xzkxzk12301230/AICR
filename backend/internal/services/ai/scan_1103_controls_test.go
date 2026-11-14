package ai

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestScan1103ChainLimitsAreIndependentBoundedAndTaskScoped(t *testing.T) {
	for _, name := range []string{"MAX_ROUNDS", "MAX_CALLS", "MAX_PROVIDER_CALLS", "MAX_RESERVED_TOKENS"} {
		t.Setenv("AICR_BUSINESS_CHAIN_"+name, "")
	}
	want := BusinessChainLimits{12, 14, 42, 512000}
	got, notes := ConfiguredBusinessChainLimits("")
	if got != want || len(notes) != 0 {
		t.Fatal(got, notes)
	}
	t.Setenv("AICR_BUSINESS_CHAIN_MAX_ROUNDS", "18")
	t.Setenv("AICR_BUSINESS_CHAIN_MAX_CALLS", "20")
	got, notes = ConfiguredBusinessChainLimits(`{"business_chain_limits":{"max_calls":22}}`)
	if got != (BusinessChainLimits{18, 22, 42, 512000}) || len(notes) != 0 {
		t.Fatal("task precedence or independent spend limit broken", got, notes)
	}
	got, notes = ConfiguredBusinessChainLimits(`{"business_chain_limits":{"max_rounds":25,"max_calls":"unbounded","max_provider_calls":null,"max_reserved_tokens":2048001,"typo":1}}`)
	if got != want || len(notes) != 5 {
		t.Fatal("invalid settings must retain bounded defaults with diagnostics", got, notes)
	}
}

func TestScan1103SavedLimitsAndSpentCountersSurviveResume(t *testing.T) {
	for _, axis := range []string{"calls", "rounds"} {
		t.Run(axis, func(t *testing.T) {
			input := chainFixtureInput()
			input.BusinessChainJobs[0].Entry.Name = "read"
			input.BusinessChainJobs[0].Entry.SourceHash = "hash"
			input.BusinessChainLimits = BusinessChainLimits{24, 28, 84, 2048000}
			limits := DefaultBusinessChainLimits()
			saved := BusinessChainState{Policy: BusinessChainPolicy, Result: BusinessChainResult{JobID: "test-chain", Status: "incomplete", Calls: 2, ProviderCalls: 3, ReservedTokens: 4000}}
			if axis == "calls" {
				limits.MaxCalls = 2
			} else {
				limits.MaxRounds = 2
				saved.Round = 2
			}
			saved.Limits = limits
			input.BusinessChainStates = map[string]BusinessChainState{"test-chain": saved}
			var latest BusinessChainState
			input.SaveBusinessChainState = func(s BusinessChainState) error { latest = cloneChainState(t, s); return nil }
			llm := &chainAuditFixture{respond: func(string, BusinessChainPacket) string { t.Fatal("resume reset frozen budget"); return "" }}
			result := RunBusinessChainAudits(context.Background(), llm, input)[0]
			if result.Calls != 2 || result.ProviderCalls != 3 || result.ReservedTokens != 4000 || result.Status == "completed" || latest.Limits != limits {
				t.Fatal(result, latest.Limits)
			}
			if result.Entry == nil || result.Entry.Name != "read" || result.Entry.SourceHash != "hash" {
				t.Fatal("entry identity missing after resume", result.Entry)
			}
		})
	}
}

func TestScan1103PhysicalAndTokenLimitsReserveBeforeProvider(t *testing.T) {
	llm := &chainAuditFixture{respond: func(string, BusinessChainPacket) string { return "ok" }}
	limits := DefaultBusinessChainLimits()
	limits.MaxProviderCalls = 1
	result := BusinessChainResult{}
	saves := 0
	adapter := &businessChainBudgetAdapter{LLMAdapter: llm, limits: limits, result: &result, save: func() error {
		saves++
		if result.ProviderCalls != 1 || result.ReservedTokens == 0 || llm.calls != 0 {
			t.Fatal("reservation not durable before provider", result)
		}
		return nil
	}}
	if _, err := adapter.Chat(context.Background(), []Message{{Role: "user", Content: "{}"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := adapter.Chat(context.Background(), nil); !errors.Is(err, errBusinessChainProviderBudget) || llm.calls != 1 || saves != 1 {
		t.Fatal("physical ceiling ignored", err, llm.calls, saves)
	}
	adapter.limits.MaxProviderCalls = 2
	adapter.limits.MaxReservedTokens = result.ReservedTokens + 1
	if _, err := adapter.Chat(context.Background(), nil); !errors.Is(err, errBusinessChainTokenBudget) || llm.calls != 1 || saves != 1 {
		t.Fatal("token ceiling ignored", err, llm.calls, saves)
	}
}

func TestScan1103ModelProbeChangesOnlyOutputAndReportsActualUsage(t *testing.T) {
	plan := probeTestPlan()
	plan.Axis, plan.BaselineModel, plan.TreatmentModel = "output", "agent", "agent"
	plan.BaselineOutput, plan.TreatmentOutput = 8192, 16384
	prepared, err := PrepareModelProbe(plan)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Cases[0].Finding.Description != "DO_NOT_LEAK_PRIOR_VERDICT" {
		t.Fatal("preparation mutated input")
	}
	var bodies []map[string]interface{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		bodies = append(bodies, body)
		if len(bodies) == 1 {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write([]byte("data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"thinking\"},\"finish_reason\":\"length\"}],\"usage\":{\"prompt_tokens\":100,\"completion_tokens\":8192,\"completion_tokens_details\":{\"reasoning_tokens\":8192}}}\n\ndata: [DONE]\n\n"))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"verification_status\":\"needs_review\"}"},"finish_reason":"stop"}],"usage":{"prompt_tokens":100,"completion_tokens":200}}`))
	}))
	defer server.Close()
	var results []ModelProbeObservation
	err = RunModelProbe(context.Background(), prepared, RuntimeConfig{Provider: "openai", BaseURL: server.URL, APIKey: "fixture", Timeout: 5}, func(o ModelProbeObservation) error { results = append(results, o); return nil })
	if err != nil || len(bodies) != 4 || len(results) != 4 {
		t.Fatal(err, len(bodies), len(results))
	}
	for i, output := range []int{8192, 16384, 16384, 8192} {
		if bodies[i]["model"] != "agent" || bodies[i]["max_tokens"] != float64(output) || results[i].OutputTokens != output || probeHash(bodies[i]["messages"]) != probeHash(bodies[0]["messages"]) || bodies[i]["temperature"] != bodies[0]["temperature"] {
			t.Fatal("not a single output axis", i, results[i])
		}
		if results[i].ReportedInputTokens == nil || *results[i].ReportedInputTokens != 100 {
			t.Fatal("usage lost", results[i])
		}
	}
	if results[0].Outcome != "empty_truncated" || results[0].ReportedReasoningTokens == nil || *results[0].ReportedReasoningTokens != 8192 {
		t.Fatal("SSE reasoning usage lost", results[0])
	}
	if results[1].ReportedReasoningTokens != nil || results[1].ReportedOutputTokens == nil || *results[1].ReportedOutputTokens != 200 {
		t.Fatal("missing reasoning must remain unknown", results[1])
	}
	plan.TreatmentModel = "other"
	if _, err := PrepareModelProbe(plan); err == nil {
		t.Fatal("two changed variables accepted")
	}
	plan.TreatmentModel, plan.TreatmentOutput = "agent", 8192
	if _, err := PrepareModelProbe(plan); err == nil {
		t.Fatal("identical arms accepted")
	}
	ctx, observed := observeCompletion(context.Background())
	noteCompletionReportedUsage(ctx, 100, 200, true, 201, true)
	if observed.reportedReasoningTokens != nil {
		t.Fatal("invalid reasoning total accepted")
	}
}

func TestScan1103LookupReusePreservesOnlyFreshBatchMetrics(t *testing.T) {
	q := EvidenceRequest{Kind: "callers", Symbol: "App#run"}
	old := EvidenceRequestStatus{Request: q, Status: "not_found", Missing: []string{"reference_not_found:App#run"}, DiagnosticCode: "declared_no_bound_callers"}
	old.DeclarationTargets = []EvidenceRequest{{Kind: "source", FilePath: "App.java", Symbol: "App#run"}}
	newQ := EvidenceRequest{Kind: "source", FilePath: "Config.java"}
	got := resolveBusinessChainEvidence(context.Background(), FindingInput{}, []EvidenceRequest{q, newQ}, []BusinessChainLookupReview{{RequestStatuses: []EvidenceRequestStatus{old}}}, func(_ context.Context, _ FindingInput, pending []EvidenceRequest) EvidenceLookupResult {
		if len(pending) != 1 || pending[0] != newQ {
			t.Fatal(pending)
		}
		return EvidenceLookupResult{Batches: []EvidenceLookupBatch{{Requested: 1, Processed: 1}}, Complete: true}
	})
	if got.Complete || len(got.Batches) != 1 || got.Batches[0].Requested != 1 || got.RequestStatuses[0].DiagnosticCode != old.DiagnosticCode || len(got.RequestStatuses[0].DeclarationTargets) != 1 || !strings.Contains(got.Feedback[0], businessLookupReusedFeedbackPrefix) {
		t.Fatal(got)
	}
}

func TestScan1103ProbeNeverRetriesOptionalParameterRejection(t *testing.T) {
	prepared, err := PrepareModelProbe(probeTestPlan())
	if err != nil {
		t.Fatal(err)
	}
	calls, observations := 0, 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		var body map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		if body["max_tokens"] != float64(8192) {
			t.Error("inherited output override confounded experiment", body["max_tokens"])
		}
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":{"message":"unsupported stream_options"}}`))
	}))
	defer server.Close()
	ctx := context.WithValue(context.Background(), completionTokensContextKey{}, 65536)
	_ = RunModelProbe(ctx, prepared, RuntimeConfig{Provider: "openai", BaseURL: server.URL, APIKey: "fixture", Timeout: 5}, func(o ModelProbeObservation) error { observations++; return nil })
	if calls == 0 || calls != observations || calls > prepared.Requests {
		t.Fatal("hidden resend in one-request probe", calls, observations)
	}
}
