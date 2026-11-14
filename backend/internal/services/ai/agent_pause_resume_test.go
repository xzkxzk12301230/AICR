package ai

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"
)

type mockStepAgent struct {
	agentType AgentType
	executeFn func(ctx context.Context, input AgentInput) (*AgentOutput, error)
}

func (m *mockStepAgent) Type() AgentType { return m.agentType }
func (m *mockStepAgent) Execute(ctx context.Context, input AgentInput) (*AgentOutput, error) {
	if m.executeFn != nil {
		return m.executeFn(ctx, input)
	}
	return &AgentOutput{NextAgent: "done"}, nil
}

type pauseResumeMockLLM struct {
	response string
}

func (l *pauseResumeMockLLM) Chat(context.Context, []Message) (string, error) {
	if l.response != "" {
		return l.response, nil
	}
	return "[]", nil
}

func (l *pauseResumeMockLLM) ChatStream(context.Context, []Message, func(string)) error {
	return nil
}

func (l *pauseResumeMockLLM) Name() string { return "pause-resume-mock-llm" }

func TestOrchestratorStageCheckpointReconAndPipeline(t *testing.T) {
	ctx := context.Background()
	llm := &pauseResumeMockLLM{}
	o := &Orchestrator{
		llm:     llm,
		agents:  make(map[AgentType]Agent),
		maxIter: 8,
		timeout: 5 * time.Second,
	}

	seedFindings := []FindingInput{
		{FilePath: "cmd/main.go", LineNumber: 1, Title: "Hardcoded secret", Severity: "high"},
	}

	o.agents[AgentRecon] = &mockStepAgent{
		agentType: AgentRecon,
		executeFn: func(_ context.Context, _ AgentInput) (*AgentOutput, error) {
			return &AgentOutput{
				NextAgent: AgentScanner,
				Summary:   "Recon complete: standard web app",
			}, nil
		},
	}
	o.agents[AgentScanner] = &mockStepAgent{
		agentType: AgentScanner,
		executeFn: func(_ context.Context, _ AgentInput) (*AgentOutput, error) {
			return &AgentOutput{
				NextAgent: AgentAnalyzer,
				Findings: []FindingInput{
					{FilePath: "cmd/main.go", LineNumber: 10, Title: "SQL injection", Severity: "critical"},
				},
				Summary: "Scanner complete",
			}, nil
		},
	}
	o.agents[AgentAnalyzer] = &mockStepAgent{
		agentType: AgentAnalyzer,
		executeFn: func(_ context.Context, input AgentInput) (*AgentOutput, error) {
			findings := append([]FindingInput(nil), input.Findings...)
			for i := range findings {
				findings[i].VerificationStatus = "confirmed"
			}
			return &AgentOutput{
				NextAgent: AgentConfirmer,
				Findings:  findings,
				Summary:   "Analyzer complete",
			}, nil
		},
	}
	o.agents[AgentConfirmer] = &mockStepAgent{
		agentType: AgentConfirmer,
		executeFn: func(_ context.Context, input AgentInput) (*AgentOutput, error) {
			return &AgentOutput{
				NextAgent: "done",
				Findings:  input.Findings,
				Summary:   "Confirmer complete",
			}, nil
		},
	}

	var events []Event
	var mu sync.Mutex
	onEvent := func(e Event) {
		mu.Lock()
		events = append(events, e)
		mu.Unlock()
	}

	input := AgentInput{
		Findings: seedFindings,
		Context: map[string]string{
			"disable_stage_pipeline": "true", // test sequential recon -> scanner transition first
		},
	}

	_, err := o.Run(ctx, input, onEvent)
	if err != nil {
		t.Fatalf("orchestrator run failed: %v", err)
	}

	// Verify Recon emitted stage checkpoint with Snapshot and NextAgent
	var reconCheckpointFound bool
	for _, e := range events {
		if e.Agent == string(AgentRecon) && e.NextAgent == AgentScanner && len(e.Snapshot) > 0 {
			reconCheckpointFound = true
			if e.Snapshot[0].FilePath != "cmd/main.go" {
				t.Errorf("expected snapshot to carry seed findings, got %v", e.Snapshot)
			}
			break
		}
	}
	if !reconCheckpointFound {
		t.Fatalf("expected orchestrator stage checkpoint for Recon with NextAgent=scanner and non-empty Snapshot")
	}

	// Now test pipeline execution with WorkerLimit > 1
	events = nil
	pipelineScanner := &ScannerAgent{llm: llm}
	pipelineAnalyzer := &AnalyzerAgent{llm: llm}
	pipelineOrchestrator := &Orchestrator{
		llm:     llm,
		agents:  make(map[AgentType]Agent),
		maxIter: 8,
		timeout: 5 * time.Second,
	}
	pipelineOrchestrator.agents[AgentRecon] = &mockStepAgent{
		agentType: AgentRecon,
		executeFn: func(_ context.Context, _ AgentInput) (*AgentOutput, error) {
			return &AgentOutput{NextAgent: AgentScanner}, nil
		},
	}
	pipelineOrchestrator.agents[AgentScanner] = pipelineScanner
	pipelineOrchestrator.agents[AgentAnalyzer] = pipelineAnalyzer
	pipelineOrchestrator.agents[AgentConfirmer] = &mockStepAgent{
		agentType: AgentConfirmer,
		executeFn: func(_ context.Context, input AgentInput) (*AgentOutput, error) {
			return &AgentOutput{NextAgent: "done", Findings: input.Findings}, nil
		},
	}

	pipelineInput := AgentInput{
		WorkerLimit: 2,
		Files: []string{
			"File: a.go\nLine 1 | package main\nfunc A() {}",
			"File: b.go\nLine 1 | package main\nfunc B() {}",
		},
		Findings: seedFindings,
		Context:  map[string]string{},
	}

	_, err = pipelineOrchestrator.Run(ctx, pipelineInput, onEvent)
	if err != nil {
		t.Fatalf("pipeline orchestrator run failed: %v", err)
	}

	var pipelineCheckpointFound bool
	for _, e := range events {
		if e.Type == "orchestrator_stage_checkpoint" && e.NextAgent == AgentConfirmer && len(e.Snapshot) > 0 {
			pipelineCheckpointFound = true
			if !strings.Contains(e.Message, "Scanner/Analyzer 流水线完成") {
				t.Errorf("unexpected checkpoint message: %q", e.Message)
			}
			break
		}
	}
	if !pipelineCheckpointFound {
		t.Fatalf("expected orchestrator_stage_checkpoint with NextAgent=confirmer and non-empty Snapshot after pipeline completion")
	}
}

func TestScannerExecuteParallelResumeAndNoDuplicateCompletedEvents(t *testing.T) {
	llm := &pauseResumeMockLLM{
		response: `[{"file_path":"b.go","line_number":1,"title":"SQL injection","category":"SQL injection","severity":"critical","cwe":"CWE-89","description":"User input directly concatenated into SQL query"}]`,
	}
	scanner := &ScannerAgent{llm: llm}

	fileA := "File: a.go\nLine 1 | func HandleA() {}"
	fileB := "File: b.go\nLine 1 | func HandleB() {}"
	fpA := scannerInputFingerprint(fileA)

	var progressEvents []AgentProgress
	var mu sync.Mutex
	progressFn := func(p AgentProgress) {
		mu.Lock()
		progressEvents = append(progressEvents, p)
		mu.Unlock()
	}

	input := AgentInput{
		WorkerLimit: 2,
		Files:       []string{fileA, fileB},
		ScannerCompletedInputs: map[string]bool{
			fpA: true,
		},
		ScannerResumeFindings: []FindingInput{
			{FilePath: "a.go", LineNumber: 2, Title: "Hardcoded key", Severity: "high"},
		},
		Context: map[string]string{
			"disable_perspectives": "true",
		},
		Progress: progressFn,
	}

	output, err := scanner.Execute(context.Background(), input)
	if err != nil {
		t.Fatalf("scanner execute failed: %v", err)
	}
	if output == nil {
		t.Fatal("expected non-nil output")
	}

	for i, p := range progressEvents {
		t.Logf("Event %d: Agent=%s, UnitID=%s, Status=%s, Findings=%d, Msg=%s", i, p.Agent, p.UnitID, p.Status, len(p.Findings), p.Message)
	}

	// 1. Verify resume_notice progress event at start
	if len(progressEvents) == 0 {
		t.Fatal("expected progress events, got none")
	}
	firstEvent := progressEvents[0]
	if firstEvent.UnitID != "resume_notice" {
		t.Errorf("expected first event UnitID='resume_notice', got %q", firstEvent.UnitID)
	}
	if firstEvent.Status != "running" {
		t.Errorf("expected first event Status='running', got %q", firstEvent.Status)
	}
	if firstEvent.CompletedInputs != 1 || firstEvent.PlannedInputs != 2 {
		t.Errorf("expected 1/2 inputs in resume notice, got %d/%d", firstEvent.CompletedInputs, firstEvent.PlannedInputs)
	}
	if firstEvent.FindingsTotal != 1 {
		t.Errorf("expected FindingsTotal=1 in resume notice, got %d", firstEvent.FindingsTotal)
	}
	if !strings.Contains(firstEvent.Message, "已从检查点恢复 1/2 个源码分片") {
		t.Errorf("unexpected resume notice message: %q", firstEvent.Message)
	}

	// 2. Verify no duplicate completed events for the batch
	var completedCount int
	var completedWithNilFindings int
	for _, p := range progressEvents {
		if p.Status == "completed" {
			completedCount++
			if len(p.Findings) == 0 {
				completedWithNilFindings++
			}
			if p.UnitIndex <= 0 || p.UnitTotal <= 0 {
				t.Errorf("unit counting not accurate: UnitIndex=%d UnitTotal=%d", p.UnitIndex, p.UnitTotal)
			}
		}
	}

	if completedCount != 1 {
		t.Fatalf("expected exactly 1 completed progress event for the single pending batch, got %d", completedCount)
	}
	if completedWithNilFindings > 0 {
		t.Fatalf("detected redundant completed progress event with nil findings: count=%d", completedWithNilFindings)
	}
}
