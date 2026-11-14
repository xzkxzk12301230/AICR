package scan

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/aicr/platform/internal/services/ai"
)

type candidateAbsentSourceAdapter struct {
	request ai.EvidenceRequest
	calls   int
}

func (a *candidateAbsentSourceAdapter) Name() string { return "candidate-absent-source-fixture" }
func (a *candidateAbsentSourceAdapter) ChatStream(context.Context, []ai.Message, func(string)) error {
	return nil
}
func (a *candidateAbsentSourceAdapter) Chat(context.Context, []ai.Message) (string, error) {
	a.calls++
	raw, err := json.Marshal(map[string]interface{}{
		"verification_status": "needs_review", "verification_reason": "The requested server-side source is missing; no verdict can be established.",
		"missing_evidence": []string{"server-side operation"}, "evidence_requests": []ai.EvidenceRequest{a.request},
	})
	return string(raw), err
}

func TestScan1024CandidateConsumesRealAbsentSourceLookup(t *testing.T) {
	const entry = "app/csrf/src/main/webapp/index.jsp"
	const code = "<form method='post' action='OrderServlet'></form>"
	for _, request := range []ai.EvidenceRequest{
		{Kind: "source", FilePath: "app/csrf/src/main/java/x/OrderServlet.java", Symbol: "OrderServlet", Line: 1},
		{Kind: "search_files", FilePath: "app/csrf/src/main/java", Symbol: "OrderServlet"},
	} {
		t.Run(request.Kind, func(t *testing.T) {
			root, files, index := semanticFixture(t, map[string]string{
				"app/csrf/pom.xml": "<project/>", entry: code,
				"app/csrf/src/main/webapp/WEB-INF/web.xml": "<web-app/>",
				"app/other/src/main/java/a/Other.java":     "class Other { void run() {} }",
			})
			resolver := newRepositoryEvidenceResolver(root, files, index)
			llm := &candidateAbsentSourceAdapter{request: request}
			var trace ai.EvidenceRecoveryTrace
			findings, err := ai.NewOrchestrator(ai.NewBudgetedAdapter(llm, ai.RuntimeConfig{ContextWindow: 32768, MaxTokens: 8192})).Run(context.Background(), ai.AgentInput{
				WorkerLimit: 1, Context: map[string]string{"resume_agent": string(ai.AgentConfirmer)},
				Findings:               []ai.FindingInput{{CandidateID: "absent-candidate", FilePath: entry, LineNumber: 1, Title: "CSRF", CWE: "CWE-352", Scanner: "ai_llm", Severity: "high", VerificationStatus: "confirmed", RepositoryEvidence: &ai.RepositoryEvidence{References: []ai.RepositorySourceReference{{FilePath: entry, Line: 1, EndLine: 1, Code: code}}}}},
				ResolveFindingEvidence: resolver.resolve,
				EvidenceRecoveryProgress: func(event ai.EvidenceRecoveryEvent) {
					trace = event.Trace
				},
			}, nil)
			if err != nil || trace.StopReason != ai.EvidenceStopSourceNotInScan || trace.Blocked || len(trace.Steps) == 0 {
				t.Fatalf("actual resolver's absent-source proof was not consumed: err=%v calls=%d trace=%+v", err, llm.calls, trace)
			}
			last := trace.Steps[len(trace.Steps)-1]
			if len(last.RequestStatuses) != 1 || last.RequestStatuses[0].Status != "not_found" {
				t.Fatal("terminal lost request-scoped host provenance")
			}
			if len(findings) != 1 || findings[0].VerificationStatus != "needs_review" {
				t.Fatalf("missing-source candidate was dropped or given a verdict: %+v", findings)
			}
			for _, finding := range findings {
				if finding.VerificationStatus == "confirmed" || finding.VerificationStatus == "rejected" {
					t.Fatal("missing source became a security verdict")
				}
			}
		})
	}
}
