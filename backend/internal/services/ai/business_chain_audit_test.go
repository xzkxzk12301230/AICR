package ai

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

type chainAuditFixture struct {
	calls   int
	respond func(string, BusinessChainPacket) string
}

func (a *chainAuditFixture) Name() string                                              { return "fixture" }
func (a *chainAuditFixture) ChatStream(context.Context, []Message, func(string)) error { return nil }
func (a *chainAuditFixture) Chat(ctx context.Context, messages []Message) (string, error) {
	a.calls++
	var p struct {
		ID     string              `json:"job_id"`
		Packet BusinessChainPacket `json:"packet"`
	}
	_ = json.Unmarshal([]byte(messages[len(messages)-1].Content), &p)
	return a.respond(p.ID, p.Packet), nil
}
func chainFixtureInput() AgentInput {
	return AgentInput{WorkerLimit: 1, BusinessChainJobs: []BusinessChainJob{{ID: "test-chain", Entry: FunctionSecuritySummary{ID: "entry", FilePath: "entry.java", Line: 1}}}, PrepareBusinessChain: func(context.Context, BusinessChainJob, int) BusinessChainPacket {
		return BusinessChainPacket{References: []RepositorySourceReference{{FilePath: "entry.java", Line: 1, EndLine: 2, Code: "return service.read(key);\n}"}, {FilePath: "repo.java", Line: 7, EndLine: 7, Code: "return database.read(key);"}}}
	}}
}
func chainFixtureReply(id, status string, findings []FindingInput) string {
	checks := []BusinessChainCheck{}
	for _, d := range businessChainDimensions {
		checks = append(checks, BusinessChainCheck{Dimension: d, Status: "not_applicable", Reason: "已核对测试源码范围", Evidence: []FindingChainNode{{FilePath: "entry.java", Line: 1, Evidence: "return service.read(key);"}}})
	}
	checks[0].Status = status
	raw, _ := json.Marshal(map[string]interface{}{"job_id": id, "checks": checks, "findings": findings})
	return string(raw)
}

func TestBusinessChainRunsWithoutAnyCandidateAndDoesNotConfirmDiscovery(t *testing.T) {
	adapter := &chainAuditFixture{respond: func(id string, p BusinessChainPacket) string {
		if len(p.References) != 2 {
			t.Fatal("missing cross-file source")
		}
		return chainFixtureReply(id, "candidate", []FindingInput{{Title: "对象归属校验缺失", Description: "入口参数跨层进入对象读取", FilePath: "repo.java", LineNumber: 7, CodeSnippet: "return database.read(key);", CWE: "CWE-639", Status: "confirmed", VerificationStatus: "confirmed"}})
	}}
	input := chainFixtureInput()
	output, err := (&ScannerAgent{llm: adapter}).Execute(context.Background(), input)
	if err != nil || len(output.Findings) != 1 || adapter.calls != 1 {
		t.Fatalf("empty-seed audit not executed: %+v %v calls=%d", output, err, adapter.calls)
	}
	f := output.Findings[0]
	if f.VerificationStatus != "needs_review" || f.Status != "open" || f.VerificationMethod != "business_chain_discovery" {
		t.Fatalf("discovery bypassed confirmation: %+v", f)
	}
	if partial, _ := agentOutputPartial(output); partial {
		t.Fatalf("completed independent job marked failed: %+v", output.Metadata)
	}
}

func TestBusinessChainUnknownDoesNotCreateFakeFindingOrCompleteCoverage(t *testing.T) {
	adapter := &chainAuditFixture{respond: func(id string, _ BusinessChainPacket) string { return chainFixtureReply(id, "unknown", nil) }}
	output, err := (&ScannerAgent{llm: adapter}).Execute(context.Background(), chainFixtureInput())
	if err != nil || len(output.Findings) != 0 {
		t.Fatalf("unknown became finding: %+v %v", output, err)
	}
	if partial, n := agentOutputPartial(output); !partial || n != 1 {
		t.Fatalf("incomplete check silently passed: %+v", output.Metadata)
	}
}

func TestBusinessChainRejectsSummaryAsProofAndWrongSourceLocation(t *testing.T) {
	for _, mode := range []string{"wrong-line", "summary-only", "missing-check", "wrong-job"} {
		t.Run(mode, func(t *testing.T) {
			adapter := &chainAuditFixture{respond: func(id string, _ BusinessChainPacket) string {
				raw := chainFixtureReply(id, "no_issue_observed", nil)
				switch mode {
				case "wrong-line":
					return strings.ReplaceAll(raw, `"line":1`, `"line":999`)
				case "summary-only":
					return strings.ReplaceAll(raw, "return service.read(key);", "guard exists in summary")
				case "missing-check":
					return `{"job_id":"test-chain","checks":[],"findings":[]}`
				case "wrong-job":
					return strings.ReplaceAll(raw, id, "other-chain")
				}
				return raw
			}}
			result := RunBusinessChainAudits(context.Background(), adapter, chainFixtureInput())[0]
			if result.Status == "completed" || len(result.Findings) > 0 {
				t.Fatalf("invalid evidence accepted: %+v", result)
			}
		})
	}
}

func TestBusinessChainSafeCheckAndResumeNeverProduceSafetyFinding(t *testing.T) {
	adapter := &chainAuditFixture{respond: func(id string, _ BusinessChainPacket) string { return chainFixtureReply(id, "no_issue_observed", nil) }}
	input := chainFixtureInput()
	got := RunBusinessChainAudits(context.Background(), adapter, input)[0]
	if got.Status != "completed" || len(got.Findings) != 0 {
		t.Fatalf("safe observation became finding: %+v", got)
	}
	input.CompletedBusinessChains = map[string]BusinessChainResult{got.JobID: got}
	RunBusinessChainAudits(context.Background(), adapter, input)
	if adapter.calls != 1 {
		t.Fatal("same snapshot repeated completed chain")
	}
	input.BusinessChainJobs[0].ID = "new-source-chain"
	RunBusinessChainAudits(context.Background(), adapter, input)
	if adapter.calls != 2 {
		t.Fatal("changed source reused stale chain result")
	}
}

func TestBusinessChainRetrievesMissingSourceWithoutCandidate(t *testing.T) {
	input := chainFixtureInput()
	lookups := 0
	input.ResolveFindingEvidence = func(_ context.Context, _ FindingInput, requests []EvidenceRequest) EvidenceLookupResult {
		lookups++
		if len(requests) != 1 || requests[0].FilePath != "policy.java" {
			t.Fatal(requests)
		}
		return EvidenceLookupResult{Complete: true, References: []RepositorySourceReference{{FilePath: "policy.java", Line: 4, EndLine: 4, Code: "requireOwner(actor, object);"}}}
	}
	adapter := &chainAuditFixture{respond: func(id string, p BusinessChainPacket) string {
		if len(p.References) == 2 {
			raw := chainFixtureReply(id, "unknown", nil)
			return strings.TrimSuffix(raw, "}") + `,"evidence_requests":[{"kind":"policy","file_path":"policy.java","line":4}]}`
		}
		return chainFixtureReply(id, "no_issue_observed", nil)
	}}
	got := RunBusinessChainAudits(context.Background(), adapter, input)[0]
	if got.Status != "completed" || adapter.calls != 2 || lookups != 1 || len(got.Findings) != 0 {
		t.Fatalf("seedless recovery failed: %+v calls=%d", got, adapter.calls)
	}
}

func TestBusinessChainSourceWindowRequiresExactIntervals(t *testing.T) {
	gap := "source_window:service.java|40|50"
	for _, refs := range [][]RepositorySourceReference{{{FilePath: "service.java", Line: 1, EndLine: 20}}, {{FilePath: "service.java", Line: 40, EndLine: 50, Truncated: true}}, {{FilePath: "service.java", Line: 40, EndLine: 44}, {FilePath: "service.java", Line: 46, EndLine: 50}}} {
		if chainSourceWindowCovered(gap, refs) {
			t.Fatal("unrelated/partial source erased missing method")
		}
	}
	if !chainSourceWindowCovered(gap, []RepositorySourceReference{{FilePath: "service.java", Line: 40, EndLine: 44}, {FilePath: "service.java", Line: 45, EndLine: 50}}) {
		t.Fatal("complete continuation not recognized")
	}
}

func TestBusinessChainPreservesCandidateWhenLaterRoundFails(t *testing.T) {
	input := chainFixtureInput()
	input.ResolveFindingEvidence = func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult {
		return EvidenceLookupResult{Complete: true, References: []RepositorySourceReference{{FilePath: "policy.java", Line: 1, EndLine: 1, Code: "checkPolicy();"}}}
	}
	rounds := 0
	adapter := &chainAuditFixture{respond: func(id string, _ BusinessChainPacket) string {
		rounds++
		if rounds > 1 {
			return `{"job_id":"wrong-job","checks":[]}`
		}
		raw := chainFixtureReply(id, "candidate", []FindingInput{{Title: "对象归属校验缺失", Description: "源码候选", FilePath: "repo.java", LineNumber: 7, CodeSnippet: "return database.read(key);"}})
		return strings.TrimSuffix(raw, "}") + `,"evidence_requests":[{"kind":"policy","file_path":"policy.java","line":1}]}`
	}}
	r := RunBusinessChainAudits(context.Background(), adapter, input)[0]
	if r.Status == "completed" || len(r.Findings) != 1 || r.Findings[0].VerificationStatus != "needs_review" {
		t.Fatalf("later failure erased/unjustifiably confirmed discovery: %+v", r)
	}
}

func TestBusinessChainProvenanceSurvivesIndependentVerification(t *testing.T) {
	base := FindingInput{FilePath: "repo.java", LineNumber: 7, Tags: []string{"business_chain_audit", "chain:source-bound-job"}, VerificationStatus: "needs_review"}
	merged := mergeVerificationUpdate(base, FindingInput{Tags: []string{"authorization"}, VerificationStatus: "needs_review"})
	if !containsChainString(merged.Tags, "business_chain_audit") || !containsChainString(merged.Tags, "chain:source-bound-job") {
		t.Fatal("verifier erased host discovery provenance")
	}
}
