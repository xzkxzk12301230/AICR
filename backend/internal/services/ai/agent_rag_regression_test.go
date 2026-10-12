package ai

import (
	"context"
	"errors"
	"testing"
)

type orchestratorStubAgent struct {
	typeName AgentType
	execute  func(context.Context, AgentInput) (*AgentOutput, error)
}

func (a orchestratorStubAgent) Type() AgentType { return a.typeName }
func (a orchestratorStubAgent) Execute(ctx context.Context, input AgentInput) (*AgentOutput, error) {
	return a.execute(ctx, input)
}

func TestOrchestratorReplacesRefinedStagesWithoutDuplicates(t *testing.T) {
	base := FindingInput{FilePath: "src/app.go", LineNumber: 10, CWE: "CWE-89", Title: "SQL injection", Description: "seed"}
	second := FindingInput{FilePath: "src/app.go", LineNumber: 20, CWE: "CWE-79", Title: "XSS"}
	o := NewOrchestrator(nil)
	o.maxIter = 8
	o.agents[AgentRecon] = orchestratorStubAgent{AgentRecon, func(context.Context, AgentInput) (*AgentOutput, error) {
		return &AgentOutput{Summary: "Go HTTP service", NextAgent: AgentScanner}, nil
	}}
	o.agents[AgentScanner] = orchestratorStubAgent{AgentScanner, func(_ context.Context, input AgentInput) (*AgentOutput, error) {
		if input.Context["recon_summary"] != "Go HTTP service" {
			t.Fatalf("recon summary was not propagated: %#v", input.Context)
		}
		refined := base
		refined.Description = "scanner refined evidence"
		return &AgentOutput{Findings: []FindingInput{refined, second}, NextAgent: AgentAnalyzer}, nil
	}}
	o.agents[AgentAnalyzer] = orchestratorStubAgent{AgentAnalyzer, func(_ context.Context, input AgentInput) (*AgentOutput, error) {
		if len(input.Findings) != 2 {
			t.Fatalf("analyzer received %d findings", len(input.Findings))
		}
		output := append([]FindingInput(nil), input.Findings...)
		output[0].VerificationStatus = "needs_review"
		return &AgentOutput{Findings: output, NextAgent: AgentConfirmer}, nil
	}}
	o.agents[AgentConfirmer] = orchestratorStubAgent{AgentConfirmer, func(_ context.Context, input AgentInput) (*AgentOutput, error) {
		return &AgentOutput{Findings: input.Findings, NextAgent: AgentReporter}, nil
	}}
	o.agents[AgentReporter] = orchestratorStubAgent{AgentReporter, func(context.Context, AgentInput) (*AgentOutput, error) {
		return &AgentOutput{}, nil
	}}

	findings, err := o.Run(context.Background(), AgentInput{Findings: []FindingInput{base}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 2 {
		t.Fatalf("expected 2 deduplicated findings, got %d: %#v", len(findings), findings)
	}
	if findings[0].Description != "scanner refined evidence" {
		t.Fatalf("refinement was lost: %#v", findings[0])
	}
}

func TestOrchestratorPropagatesAgentErrors(t *testing.T) {
	o := NewOrchestrator(nil)
	o.agents[AgentRecon] = orchestratorStubAgent{AgentRecon, func(context.Context, AgentInput) (*AgentOutput, error) {
		return nil, errors.New("provider unavailable")
	}}
	if _, err := o.Run(context.Background(), AgentInput{}, nil); err == nil {
		t.Fatal("expected agent error to be returned")
	}
}

func TestMemoryVectorStoreSearchIsProjectScoped(t *testing.T) {
	store := NewMemoryVectorStore()
	ctx := context.Background()
	if err := store.Store(ctx, "one", []float32{1, 0}, map[string]interface{}{"project_id": "p1"}); err != nil {
		t.Fatal(err)
	}
	if err := store.Store(ctx, "two", []float32{1, 0}, map[string]interface{}{"project_id": "p2"}); err != nil {
		t.Fatal(err)
	}
	results, err := store.Search(ctx, "p1", []float32{1, 0}, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 || results[0].ID != "one" {
		t.Fatalf("cross-project result leaked: %#v", results)
	}
}

func TestMemoryVectorStoreSearchUsesStableTieBreak(t *testing.T) {
	store := NewMemoryVectorStore()
	ctx := context.Background()
	for _, id := range []string{"z-last", "a-first", "m-middle"} {
		if err := store.Store(ctx, id, []float32{1, 0}, map[string]interface{}{"project_id": "p1"}); err != nil {
			t.Fatal(err)
		}
	}
	results, err := store.Search(ctx, "p1", []float32{1, 0}, 10)
	if err != nil {
		t.Fatal(err)
	}
	got := []string{results[0].ID, results[1].ID, results[2].ID}
	want := []string{"a-first", "m-middle", "z-last"}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("equal-score RAG order = %v, want %v", got, want)
		}
	}
}
