package scan

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
)

// This fake validates pipeline wiring, not LLM detection ability. It uses only
// supplied source, never the held-out expectation or case ID. Real model recall
// must be measured by feeding actual scan findings into the same evaluator.
type crossFileContractAdapter struct {
	t        *testing.T
	requests int
}

func (a *crossFileContractAdapter) Name() string { return "offline-contract-fixture" }
func (a *crossFileContractAdapter) ChatStream(context.Context, []ai.Message, func(string)) error {
	return nil
}
func (a *crossFileContractAdapter) Chat(_ context.Context, messages []ai.Message) (string, error) {
	a.requests++
	var request struct {
		ID     string                 `json:"job_id"`
		Packet ai.BusinessChainPacket `json:"packet"`
	}
	content := messages[len(messages)-1].Content
	if strings.Contains(content, `"expectation"`) || strings.Contains(content, `"seedless"`) || strings.Contains(content, `case01`) {
		a.t.Error("held-out answer leaked into request")
	}
	if err := json.Unmarshal([]byte(content), &request); err != nil {
		return "", err
	}
	sources := map[string]string{}
	var effect ai.RepositorySourceReference
	for _, r := range request.Packet.References {
		sources[r.FilePath] += r.Code + "\n"
		if r.FilePath == "Repository.java" {
			effect = r
		}
	}
	if sources["Entry.java"] == "" || sources["Service.java"] == "" || effect.Code == "" {
		a.t.Error("not a cross-file evidence packet")
	}
	dimension, taxonomy, cwe, safe := "object_ownership", "object_authorization", "CWE-639", false
	switch {
	case strings.Contains(sources["Entry.java"], `/document`):
		safe = strings.Contains(effect.Code, "owner_id = ?")
	case strings.Contains(sources["Entry.java"], `/invoice`):
		dimension, safe = "tenant_isolation", strings.Contains(effect.Code, "tenant_id = ?")
	case strings.Contains(sources["Entry.java"], `/purchase`):
		dimension, taxonomy, cwe, safe = "amount_integrity", "price_tampering", "CWE-840", strings.Contains(effect.Code, "catalog.amountFor(key)") && sources["Catalog.java"] != ""
	case strings.Contains(sources["Entry.java"], `/shipment`):
		dimension, taxonomy, cwe, safe = "state_transition", "workflow", "CWE-841", strings.Contains(effect.Code, "state = 'paid'")
	case strings.Contains(sources["Entry.java"], `/settlement`):
		dimension, taxonomy, cwe, safe = "idempotency", "single_use", "CWE-837", strings.Contains(effect.Code, "ON CONFLICT DO NOTHING")
	case strings.Contains(sources["Entry.java"], `/transfer`):
		dimension, taxonomy, cwe, safe = "transaction_boundary", "race_condition", "CWE-362", strings.Contains(effect.Code, "database.beginTransaction()") && strings.Contains(effect.Code, "database.rollback()")
	default:
		a.t.Error("unexpected source scenario")
	}
	lines := strings.Split(effect.Code, "\n")
	quote := strings.TrimSpace(lines[5-effect.Line])
	// The prompt now displays original line numbers; the contract requires
	// the unnumbered source statement, not the presentation prefix.
	quote = strings.TrimSpace(strings.TrimPrefix(quote, "5 | "))
	evidence := []ai.FindingChainNode{{FilePath: effect.FilePath, Line: 5, Evidence: quote}}
	var checks []ai.BusinessChainCheck
	for _, d := range []string{"object_ownership", "tenant_isolation", "amount_integrity", "state_transition", "idempotency", "transaction_boundary"} {
		status := "unknown" // The mock does not assess unrelated invariants.
		if d == dimension {
			if safe {
				status = "no_issue_observed"
			} else {
				status = "candidate"
			}
		}
		checks = append(checks, ai.BusinessChainCheck{Dimension: d, Status: status, Reason: "离线契约测试，不代表真实模型审计结论", Evidence: evidence})
	}
	var findings []ai.FindingInput
	if !safe {
		findings = []ai.FindingInput{{Title: "跨文件业务约束缺失", Description: "入口参数跨服务层到达执行点；离线测试样例", FilePath: effect.FilePath, LineNumber: 5, CodeSnippet: quote, Category: taxonomy, CWE: cwe}}
	}
	raw, _ := json.Marshal(map[string]interface{}{"job_id": request.ID, "checks": checks, "findings": findings})
	return string(raw), nil
}

func TestBusinessChainHeldOutDiscoveryAndSafeControls(t *testing.T) {
	task := qualityTask("offline-business-chain-contract")
	var cases []models.BenchmarkCase
	var findings []models.Finding
	for _, c := range loadCrossFileBusinessCases(t) {
		x, job, _ := fixtureBusinessChain(t, c)
		adapter := &crossFileContractAdapter{t: t}
		results := ai.RunBusinessChainAudits(context.Background(), adapter, ai.AgentInput{BusinessChainJobs: []ai.BusinessChainJob{job}, PrepareBusinessChain: x.prepare, ResolveFindingEvidence: x.resolver.resolve, WorkerLimit: 1})
		if adapter.requests == 0 {
			t.Fatal("zero-candidate audit skipped model")
		}
		for _, f := range results[0].Findings {
			tags, _ := json.Marshal(f.Tags)
			findings = append(findings, models.Finding{Base: models.Base{ID: c.ID}, FilePath: c.ID + "/" + f.FilePath, LineNumber: f.LineNumber, CodeSnippet: f.CodeSnippet, Title: f.Title, Category: f.Category, CWE: f.CWE, Tags: string(tags), Scanner: f.Scanner, VerificationStatus: f.VerificationStatus})
		}
		expected, _ := json.Marshal(map[string]interface{}{"expectation": c.Expectation, "seedless": true, "dimension": c.Dimension, "evaluation_only": true})
		item := models.BenchmarkCase{Base: models.Base{ID: c.ID}, Title: c.Dimension, FilePath: c.ID + "/" + c.Effect, LineNumber: c.EffectLine, Taxonomy: c.Taxonomy, SourceRevision: "source-sha256:" + scanTaskSourceFingerprint(task), Expected: string(expected)}
		if err := PrepareEvaluationBenchmark(&item); err != nil {
			t.Fatal(err)
		}
		cases = append(cases, item)
	}
	_, metrics := evaluateBenchmarkCases(task, cases, findings)
	group := metrics["seedless_business_chains"].(map[string]interface{})
	if group["positive_cases"] != 6 || group["safe_controls"] != 6 || group["discovered_cases"] != 6 || group["chain_origin_cases"] != 6 || group["candidate_false_positives"] != 0 || group["confirmed_cases"] != 0 {
		t.Fatalf("wrong fixture subgroup metrics: %+v findings=%+v", group, findings)
	}
	// Losing a previously seedless positive lowers recall. Inflating findings
	// with a safe-control report lowers precision, never improves acceptance.
	falsePositive := findings[0]
	falsePositive.ID, falsePositive.FilePath = "safe-regression", "case02/Repository.java"
	regressed := append(append([]models.Finding(nil), findings[1:]...), falsePositive)
	_, metrics = evaluateBenchmarkCases(task, cases, regressed)
	group = metrics["seedless_business_chains"].(map[string]interface{})
	if group["discovery_recall"] != 5.0/6 || group["discovery_precision"] != 5.0/6 || group["candidate_false_positives"] != 1 {
		t.Fatalf("regression was hidden: %+v", group)
	}
	task.SnapshotJSON = `{"source":{"fingerprint":"changed"}}`
	_, metrics = evaluateBenchmarkCases(task, cases, findings)
	if metrics["seedless_business_chains"].(map[string]interface{})["available"] != false {
		t.Fatal("wrong snapshot accepted as recall")
	}
}
