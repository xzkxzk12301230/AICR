package scan

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/aicr/platform/internal/services/ai"
)

type absentBusinessChainAdapter struct{ request ai.EvidenceRequest }

func (a *absentBusinessChainAdapter) Name() string { return "absent-source-offline-fixture" }
func (a *absentBusinessChainAdapter) ChatStream(context.Context, []ai.Message, func(string)) error {
	return nil
}
func (a *absentBusinessChainAdapter) Chat(_ context.Context, messages []ai.Message) (string, error) {
	var input struct {
		ID       string `json:"job_id"`
		Contract struct {
			Checks []ai.BusinessChainCheck `json:"checks"`
		} `json:"output_contract"`
	}
	if err := json.Unmarshal([]byte(messages[len(messages)-1].Content), &input); err != nil {
		return "", err
	}
	for i := range input.Contract.Checks {
		input.Contract.Checks[i].Status = "unknown"
		input.Contract.Checks[i].Reason = "requested server-side source is missing"
	}
	data, err := json.Marshal(map[string]interface{}{"job_id": input.ID, "checks": input.Contract.Checks, "findings": []ai.FindingInput{}, "evidence_requests": []ai.EvidenceRequest{a.request}})
	return string(data), err
}

func TestBusinessChainConsumesResolverAbsentSourceProvenance(t *testing.T) {
	const entry = "app/csrf/src/main/webapp/index.jsp"
	const code = "<form method='post' action='OrderServlet'></form>"
	root, files, index := semanticFixture(t, map[string]string{
		"app/csrf/pom.xml": "<project/>",
		entry:              code,
		"app/csrf/src/main/webapp/WEB-INF/web.xml": "<web-app/>",
		"app/other/src/main/java/a/Other.java":     "class Other { void run() {} }",
	})
	resolver := newRepositoryEvidenceResolver(root, files, index)
	request := ai.EvidenceRequest{Kind: "source", FilePath: "app/csrf/src/main/java/x/OrderServlet.java", Symbol: "OrderServlet", Line: 1}
	result := ai.RunBusinessChainAudits(context.Background(), &absentBusinessChainAdapter{request: request}, ai.AgentInput{
		WorkerLimit:       1,
		BusinessChainJobs: []ai.BusinessChainJob{{ID: "absent-source-chain", SourceFingerprint: "same-upload", Entry: ai.FunctionSecuritySummary{ID: "form", FilePath: entry, Line: 1}}},
		PrepareBusinessChain: func(context.Context, ai.BusinessChainJob, int) ai.BusinessChainPacket {
			return ai.BusinessChainPacket{References: []ai.RepositorySourceReference{{FilePath: entry, Line: 1, EndLine: 1, Code: code}}}
		},
		ResolveFindingEvidence: resolver.resolve,
	})[0]
	if result.Status != "incomplete" || result.Failure == nil || result.Failure.Kind != "source_not_in_scan" || result.Failure.Retryable || result.Failure.NextAction != "provide_missing_source" || len(result.Findings) > 0 {
		t.Fatalf("actual host absent-source lookup did not produce an incomplete coverage diagnosis: %+v", result)
	}
	if len(result.LookupReviews) == 0 || len(result.LookupReviews[len(result.LookupReviews)-1].RequestStatuses) == 0 {
		t.Fatal("host request provenance was lost")
	}
}
