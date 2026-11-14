package ai

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func probeTestPlan() ModelProbePlan {
	return ModelProbePlan{Policy: "frozen-verification-model-probe-v1", BaselineModel: "fast", TreatmentModel: "agent", MaxOutput: 8192, ContextWindow: 390000, Repeats: 2, MaxRequests: 8,
		Cases: []ModelProbeCase{{ID: "candidate:analyzer", Stage: "analyzer", Finding: FindingInput{CandidateID: "candidate", FilePath: "a.java", LineNumber: 1, CWE: "CWE-89", Severity: "high",
			VerificationStatus: "confirmed", VerificationReason: "DO_NOT_LEAK_PRIOR_VERDICT", Description: "DO_NOT_LEAK_PRIOR_VERDICT",
			RepositoryEvidence: &RepositoryEvidence{References: []RepositorySourceReference{{FilePath: "a.java", Line: 1, EndLine: 1, Code: "query(userInput);"}}}}}}}
}

func TestModelProbeUsesProductionPromptsWithoutOldVerdicts(t *testing.T) {
	p := probeTestPlan()
	c := p.Cases[0]
	c.ID, c.Stage = "candidate:confirmer", "confirmer"
	p.Cases = append(p.Cases, c)
	prepared, err := PrepareModelProbe(p)
	if err != nil {
		t.Fatal(err)
	}
	if prepared.Requests != 8 || len(prepared.Messages) != 2 {
		t.Fatalf("bad prepared plan: %+v", prepared)
	}
	for _, messages := range prepared.Messages {
		raw, _ := json.Marshal(messages)
		if strings.Contains(string(raw), "DO_NOT_LEAK_PRIOR_VERDICT") || !strings.Contains(string(raw), "query(userInput)") {
			t.Fatalf("invalid frozen source prompt: %s", raw)
		}
	}
	if prepared.PromptSHA256[0] == prepared.PromptSHA256[1] {
		t.Fatal("stage prompts unexpectedly identical")
	}
}

func TestModelProbeAlternatesArmsWithoutRetryOrBudgetChanges(t *testing.T) {
	p := probeTestPlan()
	prepared, err := PrepareModelProbe(p)
	if err != nil {
		t.Fatal(err)
	}
	var bodies []map[string]interface{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]interface{}
		if e := json.NewDecoder(r.Body).Decode(&body); e != nil {
			t.Error(e)
		}
		bodies = append(bodies, body)
		w.Header().Set("Content-Type", "application/json")
		if body["model"] == "agent" {
			_, _ = w.Write([]byte(`{"choices":[{"message":{"content":""},"finish_reason":"length"}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"verification_status\":\"needs_review\",\"verification_reason\":\"caller missing\",\"missing_evidence\":[\"caller\"]}"},"finish_reason":"stop"}]}`))
	}))
	defer server.Close()
	var results []ModelProbeObservation
	err = RunModelProbe(context.Background(), prepared, RuntimeConfig{Provider: "openai", BaseURL: server.URL, APIKey: "test", Timeout: 5}, func(r ModelProbeObservation) error { results = append(results, r); return nil })
	if err != nil {
		t.Fatal(err)
	}
	if len(bodies) != 4 || len(results) != 4 {
		t.Fatalf("unexpected retry: bodies=%d observations=%d", len(bodies), len(results))
	}
	for i, model := range []string{"fast", "agent", "agent", "fast"} {
		if bodies[i]["model"] != model || bodies[i]["max_tokens"] != float64(8192) {
			t.Fatalf("confounded arm: %+v", bodies[i])
		}
		if probeHash(bodies[i]["messages"]) != probeHash(bodies[0]["messages"]) {
			t.Fatal("arm prompts differ")
		}
		if model == "agent" && results[i].Outcome != "empty_truncated" {
			t.Fatalf("empty output misclassified: %+v", results[i])
		}
	}
}

func TestModelProbeRejectsOverBudgetAndChangedPrompts(t *testing.T) {
	p := probeTestPlan()
	p.MaxRequests = 3
	if _, err := PrepareModelProbe(p); err == nil {
		t.Fatal("request limit not enforced before calls")
	}
	p = probeTestPlan()
	prepared, err := PrepareModelProbe(p)
	if err != nil {
		t.Fatal(err)
	}
	prepared.Messages[0][0].Content += "changed"
	err = runModelProbe(context.Background(), prepared, func(string, int) LLMAdapter { t.Fatal("called provider with changed prompt"); return nil }, nil)
	if err == nil {
		t.Fatal("changed prompt accepted")
	}
}
