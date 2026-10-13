package ai

// Regression cases recorded on 2026-09-26 (formerly evidence_closure_0926_test.go).

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestSECVerificationJSONNegotiatesOnceWithoutChangingScannerRequests(t *testing.T) {
	calls, requested := 0, 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		var body map[string]interface{}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["max_tokens"] != float64(8192) || body["stream"] != false {
			t.Error("request budget/transport changed")
		}
		if _, ok := body["response_format"]; ok {
			requested++
			w.WriteHeader(400)
			_, _ = w.Write([]byte(`{"error":"response_format unsupported"}`))
			return
		}
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"verification_status\":\"rejected\",\"verification_reason\":\"source disproves operation\"}"},"finish_reason":"stop"}]}`))
	}))
	defer server.Close()
	a := &OpenAIAdapter{provider: SECLLMProvider, baseURL: server.URL, apiKey: secFixtureKey, model: SECLLMDefaultModel, params: llmParams{MaxTokens: 8192}, timeout: time.Second}
	for _, ctx := range []context.Context{context.Background(), withVerificationJSON(context.Background()), withVerificationJSON(context.Background())} {
		if _, err := a.Chat(ctx, []Message{{Role: "user", Content: "Return JSON decision"}}); err != nil {
			t.Fatal(err)
		}
	}
	if calls != 4 || requested != 1 {
		t.Fatalf("negotiation repeated or scanner forced JSON: %d/%d", calls, requested)
	}
}

func TestSECVerificationJSONKeepsStreamingAndDoesNotRetryAuthErrors(t *testing.T) {
	for _, status := range []int{200, 403, 500} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			calls := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				var body map[string]interface{}
				_ = json.NewDecoder(r.Body).Decode(&body)
				if body["stream"] != true || body["response_format"] == nil {
					t.Error("lost streaming or JSON request")
				}
				if status != 200 {
					w.WriteHeader(status)
					_, _ = w.Write([]byte(`{"error":"response_format route failed"}`))
					return
				}
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = w.Write([]byte("data: {\"choices\":[{\"delta\":{\"content\":\"{}\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n"))
			}))
			defer server.Close()
			a := &OpenAIAdapter{provider: SECLLMProvider, baseURL: server.URL, apiKey: secFixtureKey, model: SECLLMDefaultModel, streamResponses: true, params: llmParams{MaxTokens: 8192}, timeout: time.Second}
			_, err := a.Chat(withVerificationJSON(context.Background()), []Message{{Role: "user", Content: "JSON"}})
			if calls != 1 || (err != nil) != (status != 200) || a.verificationJSONUnsupported.Load() {
				t.Fatalf("optional parameter negotiation swallowed transport error: %d %v", calls, err)
			}
		})
	}
}

func TestVerificationWorkflowOpenDoesNotContradictExplicitVerdict(t *testing.T) {
	d, ok := parseFindingVerificationDecision(`{"status":"open","verification_status":"rejected","verification_reason":"source is parameterized","dangerous_call":"disproven"}`)
	if !ok || d.VerificationStatus != "rejected" {
		t.Fatalf("workflow state confused with verdict: %+v", d)
	}
	if _, ok := parseFindingVerificationDecision(`{"status":"confirmed","verification_status":"rejected","verification_reason":"conflict"}`); ok {
		t.Fatal("contradictory actual verdict accepted")
	}
}

func TestWrappedAndInvalidResponseDiagnosticsNeverIncludeSource(t *testing.T) {
	for _, raw := range []string{"```json\n{\"verification_status\":\"secret\"}\n```", `{"private_secret":"sensitive"`, "secret prose"} {
		shape := verificationResponseShape(raw)
		if strings.Contains(shape, "secret") || strings.Contains(shape, "sensitive") || shape == "non_json_or_wrapped" {
			t.Fatalf("unsafe or unhelpful shape: %s", shape)
		}
	}
}

func TestRecoveryPrioritizesRequestedRetainedGuardAndRemainsBounded(t *testing.T) {
	f := recoveryCandidate()
	guard := recoveryRef("NeededGuard")
	guard.Code = "boolean allowed() { return PRECISE_REQUIRED_GUARD; }"
	var unrelated []RepositorySourceReference
	for i := 0; i < 15; i++ {
		ref := recoveryRef(strings.Repeat("X", i+1))
		ref.Code = strings.Repeat("unrelated(); ", 400)
		unrelated = append(unrelated, ref)
	}
	f.RepositoryEvidence = &RepositoryEvidence{References: append(unrelated, guard)}
	initial := findingVerificationDecision{VerificationStatus: "needs_review", EvidenceRequests: []EvidenceRequest{{Kind: "service_callee", Symbol: "NeededGuard"}}}
	for _, closeDecision := range []bool{false, true} {
		reply := `{"verification_status":"needs_review","verification_reason":"still missing","evidence_requests":[{"kind":"service_callee","symbol":"NeededGuard"}]}`
		if closeDecision {
			reply = `{"verification_status":"rejected","verification_reason":"actual guard disproves claim","dangerous_call":"disproven"}`
		}
		llm := &recoveryLLM{replies: []string{reply}}
		input := AgentInput{ResolveFindingEvidence: func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult {
			return EvidenceLookupResult{Complete: true, RequestedReferences: []RepositorySourceReference{guard}}
		}}
		got, _, _, err := recoverVerificationEvidence(context.Background(), recoveryAdapter(llm), input, f, initial, AgentAnalyzer, f)
		if err != nil || len(llm.prompts) != 1 || !strings.Contains(llm.prompts[0], "PRECISE_REQUIRED_GUARD") {
			t.Fatalf("requested guard starved: calls=%d error=%v", len(llm.prompts), err)
		}
		if got.EvidenceRecovery.Blocked == closeDecision {
			t.Fatalf("duplicate lookup fabricated closure: %+v", got.EvidenceRecovery)
		}
		if got.EvidenceRecovery.Steps[0].AddedReferences != 0 {
			t.Fatal("old evidence inflated progress")
		}
	}
}
