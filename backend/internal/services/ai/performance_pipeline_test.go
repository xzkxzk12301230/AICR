package ai

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"
)

type pipelineTestAgent struct {
	typeValue AgentType
	execute   func(context.Context, AgentInput) (*AgentOutput, error)
}

func (a pipelineTestAgent) Type() AgentType { return a.typeValue }
func (a pipelineTestAgent) Execute(ctx context.Context, input AgentInput) (*AgentOutput, error) {
	return a.execute(ctx, input)
}

func TestOrchestratorPipelinesCompletedScannerBatchIntoAnalyzer(t *testing.T) {
	analyzerStarted := make(chan struct{})
	var analyzerOnce sync.Once
	var progressMu sync.Mutex
	var progress []AgentProgress
	finding := FindingInput{
		FilePath: "src/User.java", LineNumber: 10, EndLine: 10, Severity: "high",
		Category: "SQL注入", CWE: "CWE-89", Title: "SQL注入", Scanner: "ai_llm",
		CodeSnippet: "query(userInput)", Source: "userInput", Sink: "query(userInput)",
		ExternalControllability: "proven", VariableConnectivity: "proven",
		DangerousCall: "proven", DefenseEffectiveness: "absent",
	}
	orchestrator := &Orchestrator{agents: make(map[AgentType]Agent), maxIter: 8}
	orchestrator.agents[AgentRecon] = pipelineTestAgent{typeValue: AgentRecon, execute: func(context.Context, AgentInput) (*AgentOutput, error) {
		return &AgentOutput{NextAgent: AgentScanner, Summary: "recon"}, nil
	}}
	orchestrator.agents[AgentScanner] = pipelineTestAgent{typeValue: AgentScanner, execute: func(ctx context.Context, input AgentInput) (*AgentOutput, error) {
		input.Progress(AgentProgress{Agent: AgentScanner, Status: "completed", Findings: []FindingInput{finding}})
		select {
		case <-analyzerStarted:
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(time.Second):
			return nil, fmt.Errorf("Analyzer did not start before Scanner returned")
		}
		return &AgentOutput{
			Findings: []FindingInput{finding}, NextAgent: AgentAnalyzer, Summary: "scanner",
			Metadata: map[string]interface{}{"coverage_complete": true, "source_scope_complete": true},
		}, nil
	}}
	orchestrator.agents[AgentAnalyzer] = pipelineTestAgent{typeValue: AgentAnalyzer, execute: func(_ context.Context, input AgentInput) (*AgentOutput, error) {
		analyzerOnce.Do(func() { close(analyzerStarted) })
		result := append([]FindingInput(nil), input.Findings...)
		for index := range result {
			result[index].VerificationStatus = "confirmed"
			result[index].Status = "confirmed"
		}
		return &AgentOutput{Findings: result, NextAgent: AgentConfirmer, Summary: "analyzer"}, nil
	}}
	orchestrator.agents[AgentConfirmer] = pipelineTestAgent{typeValue: AgentConfirmer, execute: func(_ context.Context, input AgentInput) (*AgentOutput, error) {
		return &AgentOutput{Findings: input.Findings, NextAgent: AgentReporter, Summary: "confirmer"}, nil
	}}
	orchestrator.agents[AgentReporter] = pipelineTestAgent{typeValue: AgentReporter, execute: func(_ context.Context, input AgentInput) (*AgentOutput, error) {
		return &AgentOutput{Findings: input.Findings, NextAgent: "done", Summary: "reporter"}, nil
	}}

	result, err := orchestrator.Run(context.Background(), AgentInput{
		Files: []string{"File: src/User.java\nLine 10 | query(userInput)"}, WorkerLimit: 2,
		Context: map[string]string{"agent_source_scope_complete": "true"},
		Progress: func(item AgentProgress) {
			progressMu.Lock()
			progress = append(progress, item)
			progressMu.Unlock()
		},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(result) != 1 || result[0].FilePath != finding.FilePath {
		t.Fatalf("unexpected pipeline result: %#v", result)
	}
	progressMu.Lock()
	defer progressMu.Unlock()
	foundAnalyzerFinal := false
	for _, item := range progress {
		if item.Agent == AgentAnalyzer && item.Status == "completed" && item.PlannedInputs == 1 && item.CompletedInputs == 1 {
			foundAnalyzerFinal = true
		}
	}
	if !foundAnalyzerFinal {
		t.Fatalf("pipeline did not emit Analyzer counters: %#v", progress)
	}
}

func TestClusterAnalyzerCandidatesMergesOnlySameNearbySink(t *testing.T) {
	base := FindingInput{
		FilePath: "src/User.java", LineNumber: 10, EndLine: 12, FunctionName: "loadUser",
		CWE: "CWE-89", Category: "SQL注入", Sink: "db.query(sql)", Scanner: "semgrep",
	}
	duplicate := base
	duplicate.LineNumber = 11
	duplicate.Scanner = "ai_llm"
	clusters := clusterAnalyzerCandidates([]FindingInput{base, duplicate})
	if len(clusters) != 1 {
		t.Fatalf("same evidence was not clustered: %d", len(clusters))
	}
	if len(clusters[0].EvidenceScanners) != 2 {
		t.Fatalf("cluster lost scanner provenance: %#v", clusters[0].EvidenceScanners)
	}

	distinct := base
	distinct.LineNumber = 20
	distinct.EndLine = 20
	distinct.Sink = "statement.execute(otherSql)"
	clusters = clusterAnalyzerCandidates([]FindingInput{base, distinct})
	if len(clusters) != 2 {
		t.Fatalf("distinct sinks were incorrectly clustered: %#v", clusters)
	}
}

func TestExactVerdictCacheBypassKeepsAnalyzerResultsAligned(t *testing.T) {
	cached := FindingInput{
		FilePath: "src/Cached.java", LineNumber: 8, CWE: "CWE-89", Title: "cached",
		VerificationMethod: "exact_verdict_cache", VerificationStatus: "confirmed", Status: "confirmed",
	}
	live := FindingInput{FilePath: "src/Live.java", LineNumber: 20, CWE: "CWE-79", Title: "live"}
	reviewable, bypassed := partitionLLMChainAnalysisFindings([]FindingInput{cached, live})
	if len(reviewable) != 1 || len(bypassed) != 1 || bypassed[0].FilePath != cached.FilePath {
		t.Fatalf("unexpected cache partition: reviewable=%#v bypassed=%#v", reviewable, bypassed)
	}
	analyzedLive := live
	analyzedLive.VerificationStatus = "rejected"
	merged := mergeAnalyzedAndBypassedFindings([]FindingInput{cached, live}, []FindingInput{analyzedLive})
	if len(merged) != 2 || merged[0].FilePath != cached.FilePath || merged[1].FilePath != live.FilePath || merged[1].VerificationStatus != "rejected" {
		t.Fatalf("cache bypass shifted Analyzer decisions: %#v", merged)
	}
}
