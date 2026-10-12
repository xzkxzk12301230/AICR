package ai

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestRepositoryEvidenceCallbackSurvivesStreamingPipeline(t *testing.T) {
	prepared := make(chan struct{}, 1)
	llm := &repositoryCaptureLLM{}
	orchestrator := &Orchestrator{agents: map[AgentType]Agent{}, maxIter: 8}
	finding := FindingInput{FilePath: "Dao.java", LineNumber: 5, EndLine: 5, Title: "SQL注入", Category: "SQL注入", CWE: "CWE-89", Severity: "high", Scanner: "ai_llm", CodeSnippet: "return jdbc.query(sql);", Source: "name", Sink: "jdbc.query"}
	orchestrator.agents[AgentRecon] = pipelineTestAgent{typeValue: AgentRecon, execute: func(context.Context, AgentInput) (*AgentOutput, error) {
		return &AgentOutput{NextAgent: AgentScanner}, nil
	}}
	orchestrator.agents[AgentScanner] = pipelineTestAgent{typeValue: AgentScanner, execute: func(ctx context.Context, input AgentInput) (*AgentOutput, error) {
		input.Progress(AgentProgress{Agent: AgentScanner, Status: "completed", Findings: []FindingInput{finding}})
		select {
		case <-prepared:
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(3 * time.Second):
			t.Error("streamed candidate did not get repository evidence before Scanner ended")
		}
		return &AgentOutput{NextAgent: AgentAnalyzer, Findings: []FindingInput{finding}, Metadata: map[string]interface{}{"coverage_complete": true, "source_scope_complete": true}}, nil
	}}
	orchestrator.agents[AgentAnalyzer] = &AnalyzerAgent{llm: NewBudgetedAdapter(llm, RuntimeConfig{ContextWindow: 32768, MaxTokens: 8192})}
	for _, role := range []AgentType{AgentConfirmer, AgentReporter} {
		next := AgentReporter
		if role == AgentReporter {
			next = "done"
		}
		orchestrator.agents[role] = pipelineTestAgent{typeValue: role, execute: func(_ context.Context, input AgentInput) (*AgentOutput, error) {
			return &AgentOutput{Findings: input.Findings, NextAgent: next}, nil
		}}
	}
	_, err := orchestrator.Run(context.Background(), AgentInput{WorkerLimit: 2, Files: []string{"File: Dao.java\nLine 5 | return jdbc.query(sql);"}, PrepareFindingEvidence: func(_ context.Context, findings []FindingInput) []FindingInput {
		for i := range findings {
			findings[i].RepositoryEvidence = &RepositoryEvidence{Version: "streamed-repository-v1", Complete: true, References: []RepositorySourceReference{{Kind: "method_source", FilePath: "Controller.java", Line: 3, EndLine: 3, Code: "return service.search(name);"}}}
		}
		select {
		case prepared <- struct{}{}:
		default:
		}
		return findings
	}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	llm.mu.Lock()
	defer llm.mu.Unlock()
	if len(llm.prompts) == 0 || !strings.Contains(llm.prompts[0], "streamed-repository-v1") {
		t.Fatal("streaming pipeline lost prepared evidence")
	}
}
