// Package ai - Agent 系统
// 多 Agent 协作进行深度代码审计
package ai

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// ==================== Agent 定义 ====================

// AgentType Agent 类型
type AgentType string

const (
	AgentRecon     AgentType = "recon"     // 侦察 Agent：分析项目结构
	AgentScanner   AgentType = "scanner"   // 扫描 Agent：执行具体扫描
	AgentAnalyzer  AgentType = "analyzer"  // 分析 Agent：深度分析漏洞
	AgentConfirmer AgentType = "confirmer" // 确认 Agent：独立盲审所有级别的拟确认发现
	AgentReporter  AgentType = "reporter"  // 报告 Agent：生成报告
)

// Agent 接口
type Agent interface {
	Type() AgentType
	Execute(ctx context.Context, input AgentInput) (*AgentOutput, error)
}

// AgentInput Agent 输入
type AgentInput struct {
	ProjectPath               string                                                                      `json:"project_path"`
	WorkspacePath             string                                                                      `json:"-"`          // local scan root, never sent to the model
	FilePaths                 []string                                                                    `json:"file_paths"` // 仅包含相对路径，供 Recon 和 Prompt 文件列表使用
	Files                     []string                                                                    `json:"files"`      // 按 token 预算分块后的代码内容
	Context                   map[string]string                                                           `json:"context"`    // 上下文信息
	Findings                  []FindingInput                                                              `json:"findings"`   // 已有发现
	ScannerCompletedInputs    map[string]bool                                                             `json:"-"`
	ScannerResumeFindings     []FindingInput                                                              `json:"-"`
	Progress                  func(AgentProgress)                                                         `json:"-"`
	PrepareFindingEvidence    func(context.Context, []FindingInput) []FindingInput                        `json:"-"`
	ResolveFindingEvidence    func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult `json:"-"`
	EvidenceRecoveryBudget    *EvidenceRecoveryBudget                                                     `json:"-"`
	EvidenceRecoveryProgress  func(EvidenceRecoveryEvent)                                                 `json:"-"`
	BusinessChainJobs         []BusinessChainJob                                                          `json:"-"`
	PrepareBusinessChain      func(context.Context, BusinessChainJob, int) BusinessChainPacket            `json:"-"`
	BusinessChainProgress     func(BusinessChainProgress)                                                 `json:"-"`
	CompletedBusinessChains   map[string]BusinessChainResult                                              `json:"-"`
	confirmationSourceBatches map[string][]string
	// WorkerLimit bounds parallel LLM work inside one scan task. Provider-wide
	// fairness is enforced independently by the shared scheduler.
	WorkerLimit int `json:"-"`
}

type AgentProgress struct {
	Agent             AgentType
	UnitID            string
	UnitIndex         int
	UnitTotal         int
	Status            string
	InputFingerprints []string
	Findings          []FindingInput
	PlannedInputs     int
	CompletedInputs   int
	FailedInputs      int
	ActiveUnits       int
	ProviderActive    int
	ProviderQueued    int
	ProviderLimit     int
	FindingsTotal     int
	TotalDynamic      bool
	StalledSeconds    int
	Message           string
}

// FindingInput 发现输入
type FindingInput struct {
	RepositoryEvidence      *RepositoryEvidence    `json:"repository_evidence,omitempty"`
	EvidenceRecovery        *EvidenceRecoveryTrace `json:"evidence_recovery,omitempty"`
	CandidateID             string                 `json:"finding_id,omitempty"`
	FilePath                string                 `json:"file_path"`
	LineNumber              int                    `json:"line_number"`
	EndLine                 int                    `json:"line_end,omitempty"`
	Severity                string                 `json:"severity"`
	Dimension               string                 `json:"dimension,omitempty"`
	Category                string                 `json:"category"`
	VulnerabilityType       string                 `json:"vulnerability_type,omitempty"`
	Title                   string                 `json:"title"`
	Description             string                 `json:"description"`
	DataFlow                string                 `json:"data_flow,omitempty"`
	Source                  string                 `json:"source,omitempty"`
	Sink                    string                 `json:"sink,omitempty"`
	SourceVariable          string                 `json:"source_variable,omitempty"`
	FunctionName            string                 `json:"function_name,omitempty"`
	ClassName               string                 `json:"class_name,omitempty"`
	CodeSnippet             string                 `json:"code_snippet,omitempty"`
	CodeContext             string                 `json:"code_context,omitempty"`
	FunctionCode            string                 `json:"function_code,omitempty"`
	Suggestion              string                 `json:"suggestion"`
	FixCode                 string                 `json:"fix_code,omitempty"`
	FixDescription          string                 `json:"fix_description,omitempty"`
	POC                     string                 `json:"poc,omitempty"`
	POCCode                 string                 `json:"poc_code,omitempty"`
	POCDescription          string                 `json:"poc_description,omitempty"`
	POCSteps                []string               `json:"poc_steps,omitempty"`
	CWE                     string                 `json:"cwe,omitempty"`
	CVE                     string                 `json:"cve,omitempty"`
	Scanner                 string                 `json:"scanner,omitempty"`
	EvidenceScanners        []string               `json:"evidence_scanners,omitempty"`
	ToolRuleID              string                 `json:"tool_rule_id,omitempty"`
	ToolFindingType         string                 `json:"tool_finding_type,omitempty"`
	Confidence              float64                `json:"confidence,omitempty"`
	Status                  string                 `json:"status,omitempty"`
	VerificationStatus      string                 `json:"verification_status,omitempty"`
	VerificationReason      string                 `json:"verification_reason,omitempty"`
	VerificationMethod      string                 `json:"verification_method,omitempty"`
	AIExplanation           string                 `json:"ai_explanation,omitempty"`
	References              []string               `json:"references,omitempty"`
	CVSSScore               float64                `json:"cvss_score,omitempty"`
	CVSSVector              string                 `json:"cvss_vector,omitempty"`
	Tags                    []string               `json:"tags,omitempty"`
	ChainNodes              []FindingChainNode     `json:"chain_nodes,omitempty"`
	MissingEvidence         []string               `json:"missing_evidence,omitempty"`
	ExternalControllability string                 `json:"external_controllability,omitempty"`
	VariableConnectivity    string                 `json:"variable_connectivity,omitempty"`
	DangerousCall           string                 `json:"dangerous_call,omitempty"`
	DefenseEffectiveness    string                 `json:"defense_effectiveness,omitempty"`
}

type FindingChainNode struct {
	Role              string `json:"role,omitempty"`
	Name              string `json:"name,omitempty"`
	FilePath          string `json:"file_path,omitempty"`
	Line              int    `json:"line,omitempty"`
	Evidence          string `json:"evidence,omitempty"`
	FunctionCode      string `json:"function_code,omitempty"`
	FunctionStartLine int    `json:"function_start_line,omitempty"`
}

// findingVerificationDecision is the mutable part of an existing finding.
// Analyzer/confirmer prompts should not ask a model to echo immutable identity
// fields or large source/remediation blocks merely to return a verdict.
type findingVerificationDecision struct {
	EvidenceRequests        []EvidenceRequest  `json:"evidence_requests,omitempty"`
	CandidateID             string             `json:"finding_id,omitempty"`
	VerificationStatus      string             `json:"verification_status"`
	VerificationReason      string             `json:"verification_reason"`
	DataFlow                string             `json:"data_flow,omitempty"`
	Suggestion              string             `json:"suggestion,omitempty"`
	FixCode                 string             `json:"fix_code,omitempty"`
	POC                     string             `json:"poc,omitempty"`
	Confidence              *float64           `json:"confidence,omitempty"`
	ChainNodes              []FindingChainNode `json:"chain_nodes,omitempty"`
	MissingEvidence         []string           `json:"missing_evidence,omitempty"`
	ExternalControllability string             `json:"external_controllability,omitempty"`
	VariableConnectivity    string             `json:"variable_connectivity,omitempty"`
	DangerousCall           string             `json:"dangerous_call,omitempty"`
	DefenseEffectiveness    string             `json:"defense_effectiveness,omitempty"`
}

// AgentOutput Agent 输出
type AgentOutput struct {
	Findings  []FindingInput         `json:"findings"`
	Summary   string                 `json:"summary"`
	NextAgent AgentType              `json:"next_agent"` // 建议的下一个 Agent
	Metadata  map[string]interface{} `json:"metadata"`
}

// ReconPlan is the machine-readable contract passed from reconnaissance to
// scanning, verification, and reporting. It intentionally contains planning
// evidence rather than vulnerability conclusions.
type ReconPlan struct {
	Technologies            []string             `json:"technologies"`
	Frameworks              []string             `json:"frameworks"`
	EntryPoints             []string             `json:"entry_points"`
	TrustBoundaries         []string             `json:"trust_boundaries"`
	HighRiskFiles           []string             `json:"high_risk_files"`
	SecurityControls        []string             `json:"security_controls"`
	PriorityChecks          []string             `json:"priority_checks"`
	KnowledgePackHints      []string             `json:"knowledge_pack_hints"`
	PotentialFalsePositives []string             `json:"potential_false_positives"`
	RepositoryFiles         int                  `json:"repository_files"`
	PathBatches             int                  `json:"path_batches"`
	PathCoverageComplete    bool                 `json:"path_coverage_complete"`
	Modules                 []ReconModuleSummary `json:"modules,omitempty"`
}

type ReconModuleSummary struct {
	Name          string `json:"name"`
	Files         int    `json:"files"`
	HighRiskFiles int    `json:"high_risk_files"`
}

type reconPathShard struct {
	modules []string
	paths   []string
}

// ==================== Agent 编排器 ====================

// Orchestrator Agent 编排器
type Orchestrator struct {
	llm     LLMAdapter
	agents  map[AgentType]Agent
	maxIter int
	timeout time.Duration
}

// NewOrchestrator 创建编排器
func NewOrchestrator(llm LLMAdapter) *Orchestrator {
	return NewOrchestratorWithTimeout(llm, 30*time.Minute)
}

// NewOrchestratorWithTimeout creates an orchestrator with a caller-provided
// total budget. The scan service sizes this budget from the effective request
// timeout and number of LLM batches so a per-user timeout is not undercut by a
// shorter global deadline.
func NewOrchestratorWithTimeout(llm LLMAdapter, timeout time.Duration) *Orchestrator {
	return NewOrchestratorWithStageAdapters(llm, nil, nil, nil, timeout)
}

// NewOrchestratorWithStageAdapters routes high-volume discovery and strict
// verification to independently selected models while retaining one default
// model for Recon, planning and reporting. Nil stage adapters inherit default.
func NewOrchestratorWithStageAdapters(llm, scannerLLM, analyzerLLM, confirmerLLM LLMAdapter, timeout time.Duration) *Orchestrator {
	if scannerLLM == nil {
		scannerLLM = llm
	}
	if analyzerLLM == nil {
		analyzerLLM = llm
	}
	if confirmerLLM == nil {
		confirmerLLM = analyzerLLM
	}
	o := &Orchestrator{
		llm:     llm,
		agents:  make(map[AgentType]Agent),
		maxIter: 8,
		timeout: timeout,
	}

	// 注册 Agent
	o.agents[AgentRecon] = &ReconAgent{llm: llm}
	o.agents[AgentScanner] = &ScannerAgent{llm: scannerLLM}
	o.agents[AgentAnalyzer] = &AnalyzerAgent{llm: analyzerLLM}
	o.agents[AgentConfirmer] = &ConfirmerAgent{llm: confirmerLLM}
	o.agents[AgentReporter] = &ReporterAgent{llm: llm}

	return o
}

// Run 运行 Agent 编排
func (o *Orchestrator) Run(ctx context.Context, input AgentInput, onEvent func(Event)) ([]FindingInput, error) {
	if o.timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, o.timeout)
		defer cancel()
	}

	allFindings := append([]FindingInput(nil), input.Findings...)
	if input.Context == nil {
		input.Context = map[string]string{}
	}
	currentAgent := AgentRecon
	if resumed := AgentType(strings.TrimSpace(input.Context["resume_agent"])); resumed != "" {
		if _, ok := o.agents[resumed]; ok {
			currentAgent = resumed
		}
	}
	iteration := 0
	visits := map[AgentType]int{}

	for iteration < o.maxIter {
		agent, ok := o.agents[currentAgent]
		if !ok {
			return nil, fmt.Errorf("agent orchestrator: agent %q is not registered", currentAgent)
		}

		if onEvent != nil {
			onEvent(Event{
				Type:    "agent_start",
				Agent:   string(currentAgent),
				Iter:    iteration,
				Message: fmt.Sprintf("Agent %s 开始执行", currentAgent),
			})
		}
		if currentAgent == AgentScanner && input.WorkerLimit > 1 && !strings.EqualFold(strings.TrimSpace(input.Context["disable_stage_pipeline"]), "true") {
			pipelined, pipelineErr := o.runScannerAnalyzerPipeline(ctx, input, allFindings, onEvent, iteration)
			if pipelineErr != nil {
				if onEvent != nil {
					onEvent(Event{Type: "agent_error", Agent: string(currentAgent), Message: pipelineErr.Error()})
				}
				return nil, pipelineErr
			}
			allFindings = pipelined
			visits[AgentScanner]++
			visits[AgentAnalyzer]++
			currentAgent = AgentConfirmer
			iteration += 2
			continue
		}

		// 执行 Agent
		if currentAgent == AgentAnalyzer {
			before := len(allFindings)
			allFindings = clusterAnalyzerCandidates(allFindings)
			input.Context["analyzer_candidates_before_clustering"] = strconv.Itoa(before)
			input.Context["analyzer_candidates_after_clustering"] = strconv.Itoa(len(allFindings))
		}
		input.Findings = allFindings
		if input.Progress != nil && (currentAgent == AgentAnalyzer || currentAgent == AgentConfirmer) {
			input.Progress(AgentProgress{
				Agent: currentAgent, UnitID: string(currentAgent) + "-plan", Status: "running",
				PlannedInputs: len(input.Findings), ActiveUnits: min(1, len(input.Findings)),
				Message: string(currentAgent) + " work plan started",
			})
		}
		output, err := agent.Execute(ctx, input)
		if err != nil {
			if onEvent != nil {
				onEvent(Event{Type: "agent_error", Agent: string(currentAgent), Message: err.Error()})
			}
			return nil, fmt.Errorf("agent %s failed: %w", currentAgent, err)
		}
		if output == nil {
			return nil, fmt.Errorf("agent %s returned no output", currentAgent)
		}
		if input.Progress != nil && (currentAgent == AgentAnalyzer || currentAgent == AgentConfirmer) {
			failedInputs := 0
			if partial, failed := agentOutputPartial(output); partial {
				failedInputs = max(1, failed)
			}
			completedInputs := max(0, len(input.Findings)-failedInputs)
			input.Progress(AgentProgress{
				Agent: currentAgent, UnitID: string(currentAgent) + "-final", Status: "completed",
				PlannedInputs: len(input.Findings), CompletedInputs: completedInputs, FailedInputs: failedInputs,
				FindingsTotal: len(output.Findings), Message: string(currentAgent) + " work plan completed",
			})
		}

		// 收集发现
		switch currentAgent {
		case AgentScanner:
			allFindings = mergeAgentFindingSets(allFindings, output.Findings)
			propagateVerificationCoverageContext(input.Context, output.Metadata)
		case AgentAnalyzer, AgentConfirmer:
			allFindings = append([]FindingInput(nil), output.Findings...)
		case AgentRecon:
			if summary := downstreamReconPlan(output); summary != "" {
				input.Context["recon_summary"] = summary
				input.Context["recon_plan"] = summary
			}
		case AgentReporter:
			// Reporting must not mutate the verified finding set.
		}

		if onEvent != nil {
			partial, failed := agentOutputPartial(output)
			onEvent(Event{
				Type:     "agent_complete",
				Agent:    string(currentAgent),
				Message:  output.Summary,
				Findings: len(output.Findings),
				Partial:  partial,
				Failed:   failed,
				Metadata: output.Metadata,
			})
		}

		// 决定下一步
		visits[currentAgent]++
		nextAgent := output.NextAgent
		if strings.EqualFold(input.Context["autonomous"], "true") && o.llm != nil && currentAgent != AgentReporter && currentAgent != AgentRecon {
			planned, reason, planErr := o.planNextAgent(ctx, currentAgent, nextAgent, allFindings, output.Summary, visits)
			if planErr == nil && planned != "" {
				nextAgent = planned
				if onEvent != nil {
					onEvent(Event{Type: "orchestrator_plan", Agent: string(currentAgent), Iter: iteration, Message: reason, Findings: len(allFindings), NextAgent: planned, Snapshot: append([]FindingInput(nil), allFindings...)})
				}
			} else if planErr != nil && onEvent != nil {
				onEvent(Event{Type: "orchestrator_fallback", Agent: string(currentAgent), Iter: iteration, Message: planErr.Error(), Findings: len(allFindings)})
			}
		}
		if nextAgent == "" || nextAgent == "done" {
			return allFindings, nil
		}
		currentAgent = nextAgent
		iteration++
	}

	return nil, fmt.Errorf("agent orchestrator exceeded maximum iterations (%d)", o.maxIter)
}

type analyzerPipelineJob struct {
	sequence int
	findings []FindingInput
}

type analyzerPipelineResult struct {
	sequence int
	findings []FindingInput
	metadata map[string]interface{}
	err      error
}

func pipelineStageWorkerAllocation(total int) (scannerWorkers, analyzerWorkers int) {
	total = max(2, total)
	analyzerWorkers = max(1, total/4)
	scannerWorkers = max(1, total-analyzerWorkers)
	return scannerWorkers, analyzerWorkers
}

// runScannerAnalyzerPipeline starts Analyzer workers as soon as a Scanner
// source batch completes. The scanner's final coverage contract remains the
// authority: after all workers finish, every decision is tightened again
// against the actual (not anticipated) coverage metadata.
func (o *Orchestrator) runScannerAnalyzerPipeline(ctx context.Context, input AgentInput, seed []FindingInput, onEvent func(Event), iteration int) ([]FindingInput, error) {
	pipelineCtx, cancelPipeline := context.WithCancel(ctx)
	defer cancelPipeline()
	scanner, scannerOK := o.agents[AgentScanner]
	analyzer, analyzerOK := o.agents[AgentAnalyzer]
	if !scannerOK || !analyzerOK {
		return nil, fmt.Errorf("scanner/analyzer pipeline agents are not registered")
	}
	if onEvent != nil {
		onEvent(Event{Type: "agent_start", Agent: string(AgentAnalyzer), Iter: iteration + 1, Message: "Analyzer 流水线已启动，等待 Scanner 批次"})
	}
	analysisContext := cloneAgentContext(input.Context)
	if strings.EqualFold(strings.TrimSpace(analysisContext["agent_source_scope_complete"]), "true") {
		analysisContext["source_scope_complete"] = "true"
		analysisContext["verification_source_complete"] = "true"
	}
	scannerInput := input
	scannerInput.Context = cloneAgentContext(input.Context)

	totalWorkerLimit := min(max(1, input.WorkerLimit), max(1, len(input.Files)))
	// While source discovery is active, reserve roughly 75% of the task's LLM
	// workers for Scanner and let Analyzer consume the remaining 25%. Previously
	// both stages each spawned WorkerLimit workers and reported eight "running"
	// requests while they were actually queued behind a four-slot task gate.
	scannerWorkerLimit, initialAnalyzerWorkers := pipelineStageWorkerAllocation(totalWorkerLimit)
	scannerInput.WorkerLimit = scannerWorkerLimit
	workerCount := initialAnalyzerWorkers
	jobs := make(chan analyzerPipelineJob, len(input.Files)+len(seed)+len(input.ScannerResumeFindings)+16)
	results := make([]analyzerPipelineResult, 0)
	var resultsMu sync.Mutex
	var analyzerProgressMu sync.Mutex
	plannedAnalyzerInputs := 0
	completedAnalyzerInputs := 0
	failedAnalyzerInputs := 0
	activeAnalyzerUnits := 0
	analyzerFindingsTotal := 0
	plannedAnalyzerUnits := 0
	analyzerPlanDynamic := true
	var workers sync.WaitGroup
	workerLoop := func() {
		defer workers.Done()
		for job := range jobs {
			if input.Progress != nil {
				analyzerProgressMu.Lock()
				activeAnalyzerUnits++
				input.Progress(AgentProgress{
					Agent: AgentAnalyzer, UnitID: fmt.Sprintf("pa%03d", job.sequence+1), UnitIndex: job.sequence + 1, UnitTotal: plannedAnalyzerUnits,
					Status: "running", PlannedInputs: plannedAnalyzerInputs, CompletedInputs: completedAnalyzerInputs,
					FailedInputs: failedAnalyzerInputs, ActiveUnits: activeAnalyzerUnits, FindingsTotal: analyzerFindingsTotal,
					TotalDynamic: analyzerPlanDynamic, Message: "pipeline analyzer candidate batch started",
				})
				analyzerProgressMu.Unlock()
			}
			jobInput := input
			jobInput.Context = cloneAgentContext(analysisContext)
			jobInput.WorkerLimit = 1
			jobInput.Findings = job.findings
			jobInput.ScannerCompletedInputs = nil
			jobInput.ScannerResumeFindings = nil
			jobInput.Progress = nil
			jobCtx := WithLLMRequestMetadata(pipelineCtx, LLMRequestMetadata{Stage: string(AgentAnalyzer), UnitID: fmt.Sprintf("pa%03d", job.sequence+1), InputCount: len(job.findings)})
			output, err := analyzer.Execute(jobCtx, jobInput)
			if IsFatalLLMProviderError(err) {
				cancelPipeline()
			}
			result := analyzerPipelineResult{sequence: job.sequence, err: err}
			if output != nil {
				result.findings = output.Findings
				result.metadata = output.Metadata
			}
			if err != nil && ctx.Err() == nil {
				result.findings = findingsNeedingReview(job.findings, "Analyzer 流水线批次执行失败："+err.Error())
			}
			if input.Progress != nil {
				analyzerProgressMu.Lock()
				activeAnalyzerUnits--
				status := "completed"
				message := "pipeline analyzer candidate batch completed"
				if err != nil || output == nil {
					status = "failed"
					message = "pipeline analyzer candidate batch failed"
					failedAnalyzerInputs += len(job.findings)
				} else {
					completedAnalyzerInputs += len(job.findings)
					analyzerFindingsTotal += len(output.Findings)
				}
				input.Progress(AgentProgress{
					Agent: AgentAnalyzer, UnitID: fmt.Sprintf("pa%03d", job.sequence+1), UnitIndex: job.sequence + 1, UnitTotal: plannedAnalyzerUnits,
					Status: status, PlannedInputs: plannedAnalyzerInputs, CompletedInputs: completedAnalyzerInputs,
					FailedInputs: failedAnalyzerInputs, ActiveUnits: activeAnalyzerUnits, FindingsTotal: analyzerFindingsTotal,
					TotalDynamic: analyzerPlanDynamic, Message: message,
				})
				analyzerProgressMu.Unlock()
			}
			resultsMu.Lock()
			results = append(results, result)
			resultsMu.Unlock()
		}
	}
	startAnalyzerWorkers := func(count int) {
		for worker := 0; worker < count; worker++ {
			workers.Add(1)
			go workerLoop()
		}
	}
	startAnalyzerWorkers(initialAnalyzerWorkers)

	var enqueueMu sync.Mutex
	seen := make(map[string]bool)
	sequence := 0
	enqueue := func(candidates []FindingInput) {
		candidates = clusterAnalyzerCandidates(candidates)
		fresh := make([]FindingInput, 0, len(candidates))
		enqueueMu.Lock()
		for _, finding := range candidates {
			identity := agentFindingIdentity(finding)
			if seen[identity] {
				continue
			}
			seen[identity] = true
			fresh = append(fresh, finding)
		}
		if len(fresh) == 0 {
			enqueueMu.Unlock()
			return
		}
		batchInput := input
		batchInput.Context = analysisContext
		batchInput.Findings = fresh
		analyzerLLM := o.llm
		if typed, ok := analyzer.(*AnalyzerAgent); ok && typed.llm != nil {
			analyzerLLM = typed.llm
		}
		for _, batch := range analyzerFindingBatches(analyzerLLM, batchInput) {
			analyzerProgressMu.Lock()
			plannedAnalyzerInputs += len(batch)
			plannedAnalyzerUnits++
			analyzerProgressMu.Unlock()
			jobs <- analyzerPipelineJob{sequence: sequence, findings: append([]FindingInput(nil), batch...)}
			sequence++
		}
		enqueueMu.Unlock()
	}

	// Source selection is already deterministic before the Scanner starts. It
	// is safe to let early Analyzer jobs use that scope, but not to assume the
	// Scanner itself will finish; actual scanner coverage is applied below.
	enqueue(mergeAgentFindingSets(seed, input.ScannerResumeFindings))
	originalProgress := scannerInput.Progress
	scannerInput.Progress = func(progress AgentProgress) {
		if originalProgress != nil {
			originalProgress(progress)
		}
		if progress.Agent == AgentScanner && progress.Status == "completed" && len(progress.Findings) > 0 {
			enqueue(progress.Findings)
		}
	}
	scannerInput.Findings = seed
	scannerOutput, scannerErr := scanner.Execute(pipelineCtx, scannerInput)
	if scannerErr != nil {
		cancelPipeline()
		close(jobs)
		workers.Wait()
		return nil, fmt.Errorf("agent scanner failed: %w", scannerErr)
	}
	if scannerOutput == nil {
		close(jobs)
		workers.Wait()
		return nil, fmt.Errorf("agent scanner returned no output")
	}
	// Scanner no longer occupies provider slots. Expand Analyzer to the full
	// per-task worker budget so the reserved source capacity is immediately
	// reused instead of remaining idle during post-discovery analysis.
	if additional := totalWorkerLimit - initialAnalyzerWorkers; additional > 0 {
		startAnalyzerWorkers(additional)
		workerCount = totalWorkerLimit
	}
	// Checkpoint-restored findings and custom Scanner implementations may not
	// emit progress callbacks. This final enqueue is identity-deduplicated.
	enqueue(scannerOutput.Findings)
	if input.Progress != nil {
		analyzerProgressMu.Lock()
		analyzerPlanDynamic = false
		input.Progress(AgentProgress{
			Agent: AgentAnalyzer, UnitID: "analyzer-plan-final", UnitTotal: plannedAnalyzerUnits,
			Status: "running", PlannedInputs: plannedAnalyzerInputs, CompletedInputs: completedAnalyzerInputs,
			FailedInputs: failedAnalyzerInputs, ActiveUnits: activeAnalyzerUnits, FindingsTotal: analyzerFindingsTotal,
			Message: "analyzer candidate plan finalized",
		})
		analyzerProgressMu.Unlock()
	}
	finalContext := cloneAgentContext(scannerInput.Context)
	propagateVerificationCoverageContext(finalContext, scannerOutput.Metadata)
	if onEvent != nil {
		partial, failed := agentOutputPartial(scannerOutput)
		onEvent(Event{Type: "agent_complete", Agent: string(AgentScanner), Message: scannerOutput.Summary, Findings: len(scannerOutput.Findings), Partial: partial, Failed: failed, Metadata: scannerOutput.Metadata})
	}
	close(jobs)
	workers.Wait()
	if input.Progress != nil {
		analyzerProgressMu.Lock()
		input.Progress(AgentProgress{
			Agent: AgentAnalyzer, UnitID: "analyzer-pipeline-final", UnitTotal: plannedAnalyzerUnits,
			Status: "completed", PlannedInputs: plannedAnalyzerInputs, CompletedInputs: completedAnalyzerInputs,
			FailedInputs: failedAnalyzerInputs, FindingsTotal: analyzerFindingsTotal,
			Message: "pipeline analyzer work completed",
		})
		analyzerProgressMu.Unlock()
	}
	for key, value := range finalContext {
		input.Context[key] = value
	}
	input.Context = finalContext

	sort.SliceStable(results, func(i, j int) bool { return results[i].sequence < results[j].sequence })
	analyzed := make([]FindingInput, 0)
	partialReasons := make([]string, 0)
	failedBatches := 0
	for _, result := range results {
		if result.err != nil {
			if IsFatalLLMProviderError(result.err) || ctx.Err() != nil {
				return nil, result.err
			}
			failedBatches++
			partialReasons = append(partialReasons, result.err.Error())
		}
		analyzed = mergeAgentFindingSets(analyzed, result.findings)
		if result.metadata != nil {
			if partial, failed := agentOutputPartial(&AgentOutput{Metadata: result.metadata}); partial {
				failedBatches += max(1, failed)
				partialReasons = append(partialReasons, agentOutputPartialReasons(&AgentOutput{Metadata: result.metadata})...)
			}
		}
	}
	analyzed = clusterAnalyzerCandidates(analyzed)
	analyzed, tighteningCounts := tightenFindingInputsForCoverage(analyzed, input)
	metadata := attachVerificationTighteningMetadata(map[string]interface{}{
		"pipeline": "scanner_to_analyzer", "pipeline_workers": workerCount,
		"pipeline_batches": len(results), "candidates_after_clustering": len(analyzed),
	}, tighteningCounts, input)
	if failedBatches > 0 {
		metadata["partial"] = true
		metadata["failed_batches"] = failedBatches
		metadata["partial_reasons"] = append([]string(nil), partialReasons...)
	}
	summary := fmt.Sprintf("Analyzer 流水线完成：%d 个批次验证 %d 个候选（%s）", len(results), len(analyzed), agentVerificationSummary(analyzed))
	if len(partialReasons) > 0 {
		summary += "；" + summarizeAgentBatchErrors("analyzer", partialReasons)
	}
	if onEvent != nil {
		onEvent(Event{Type: "agent_complete", Agent: string(AgentAnalyzer), Message: summary, Findings: len(analyzed), Partial: failedBatches > 0, Failed: failedBatches, Metadata: metadata})
	}
	return analyzed, nil
}

func cloneAgentContext(source map[string]string) map[string]string {
	cloned := make(map[string]string, len(source))
	for key, value := range source {
		cloned[key] = value
	}
	return cloned
}

func propagateVerificationCoverageContext(contextValues map[string]string, metadata map[string]interface{}) {
	if contextValues == nil || metadata == nil {
		return
	}
	for sourceKey, targetKey := range map[string]string{
		"coverage_complete":        "scanner_coverage_complete",
		"source_scope_complete":    "source_scope_complete",
		"source_scope_percent":     "source_scope_percent",
		"source_uncovered_files":   "verification_source_uncovered_files",
		"source_uncovered_reasons": "verification_source_uncovered_reasons",
	} {
		if value, ok := metadata[sourceKey]; ok {
			contextValues[targetKey] = fmt.Sprint(value)
		}
	}
	if strings.EqualFold(strings.TrimSpace(contextValues["scanner_coverage_complete"]), "true") &&
		strings.EqualFold(strings.TrimSpace(contextValues["source_scope_complete"]), "true") {
		contextValues["verification_source_complete"] = "true"
	} else {
		contextValues["verification_source_complete"] = "false"
	}
}

func (o *Orchestrator) planNextAgent(ctx context.Context, current, suggested AgentType, findings []FindingInput, summary string, visits map[AgentType]int) (AgentType, string, error) {
	allowed := map[AgentType][]AgentType{
		AgentRecon:     {AgentScanner},
		AgentScanner:   {AgentAnalyzer},
		AgentAnalyzer:  {AgentConfirmer, AgentReporter},
		AgentConfirmer: {AgentReporter},
	}[current]
	if len(allowed) == 0 {
		return suggested, "", nil
	}
	if current == AgentAnalyzer && visits[AgentConfirmer] == 0 {
		for _, finding := range findings {
			if needsIndependentConfirmation(finding) {
				return AgentConfirmer, "proposed confirmations at every severity require independent confirmation", nil
			}
		}
	}
	labels := make([]string, 0, len(allowed))
	for _, item := range allowed {
		if visits[item] == 0 {
			labels = append(labels, string(item))
		}
	}
	if len(labels) == 0 {
		return AgentReporter, "iteration guard selected reporter", nil
	}
	if len(labels) == 1 {
		// Do not ask the model to choose when the lifecycle policy permits only
		// one transition. Besides wasting a request, this produced hallucinated
		// agent names such as "scaler" in production audit events.
		return AgentType(labels[0]), fmt.Sprintf("workflow policy selected the only allowed transition %q", labels[0]), nil
	}
	prompt := fmt.Sprintf("Choose the next audit agent based on evidence, not a fixed sequence. Current=%s; suggested=%s; findings=%d; visits=%v; allowed=%s; summary=%s. Return JSON only: {\"next_agent\":\"...\",\"reason\":\"...\"}", current, suggested, len(findings), visits, strings.Join(labels, ","), summary)
	plannerCtx := WithLLMRequestMetadata(ctx, LLMRequestMetadata{Stage: "orchestrator", UnitID: string(current), InputCount: len(findings)})
	response, err := ChatWithOverflowRetry(plannerCtx, o.llm, []Message{{Role: "system", Content: "You are an audit workflow planner. Re-run recon/scanner only when evidence is incomplete; otherwise progress toward verification and reporting."}, {Role: "user", Content: prompt}})
	if err != nil {
		return suggested, "", err
	}
	var decision struct {
		Next   AgentType `json:"next_agent"`
		Reason string    `json:"reason"`
	}
	// Planner responses are objects, but some providers wrap the object in an
	// array or prefix it with prose such as "Allowed [confirmer, reporter]".
	// extractJSON prefers the first bracketed fragment and therefore used to
	// parse that prose (or the outer array) instead of the decision object.
	decisionJSON := extractJSONObject(response)
	if decisionJSON == "" {
		return suggested, "", fmt.Errorf("planner response invalid: JSON object not found")
	}
	if err := json.Unmarshal([]byte(decisionJSON), &decision); err != nil {
		return suggested, "", fmt.Errorf("planner response invalid: %w", err)
	}
	for _, candidate := range allowed {
		if decision.Next == candidate && visits[candidate] == 0 {
			return decision.Next, decision.Reason, nil
		}
	}
	for _, candidate := range allowed {
		if suggested == candidate && visits[candidate] == 0 {
			return suggested, fmt.Sprintf("planner selected disallowed agent %q; using agent transition %q", decision.Next, suggested), nil
		}
	}
	return AgentType(labels[0]), fmt.Sprintf("planner selected disallowed agent %q; using allowed transition %q", decision.Next, labels[0]), nil
}
func mergeAgentFindingSets(base, incoming []FindingInput) []FindingInput {
	merged := append([]FindingInput(nil), base...)
	positions := make(map[string]int, len(merged)+len(incoming))
	for i := range merged {
		positions[agentFindingIdentity(merged[i])] = i
	}
	for _, finding := range incoming {
		key := agentFindingIdentity(finding)
		if index, ok := positions[key]; ok {
			merged[index] = mergeFindingInput(merged[index], finding)
			continue
		}
		positions[key] = len(merged)
		merged = append(merged, finding)
	}
	return merged
}

// clusterAnalyzerCandidates collapses scanner/tool descriptions of the same
// code evidence before an expensive Analyzer call. It deliberately requires
// matching file and taxonomy plus overlapping/nearby locations; distinct
// sinks in the same function are never merged merely because their CWE is the
// same.
func clusterAnalyzerCandidates(findings []FindingInput) []FindingInput {
	clusters := make([]FindingInput, 0, len(findings))
	for _, finding := range findings {
		merged := false
		for index := range clusters {
			if !sameAnalyzerEvidenceCluster(clusters[index], finding) {
				continue
			}
			clusters[index] = mergeFindingInput(clusters[index], finding)
			clusters[index].EvidenceScanners = mergeUniqueFindingStrings(
				append([]string{clusters[index].Scanner}, clusters[index].EvidenceScanners...),
				append([]string{finding.Scanner}, finding.EvidenceScanners...),
			)
			merged = true
			break
		}
		if !merged {
			finding.EvidenceScanners = mergeUniqueFindingStrings([]string{finding.Scanner}, finding.EvidenceScanners)
			clusters = append(clusters, finding)
		}
	}
	return clusters
}

func sameAnalyzerEvidenceCluster(left, right FindingInput) bool {
	leftPath := strings.ToLower(path.Clean(strings.ReplaceAll(left.FilePath, "\\", "/")))
	rightPath := strings.ToLower(path.Clean(strings.ReplaceAll(right.FilePath, "\\", "/")))
	if leftPath == "" || leftPath != rightPath {
		return false
	}
	leftTaxonomy := strings.ToLower(strings.TrimSpace(firstNonEmpty(left.CWE, left.VulnerabilityType, left.Category)))
	rightTaxonomy := strings.ToLower(strings.TrimSpace(firstNonEmpty(right.CWE, right.VulnerabilityType, right.Category)))
	if leftTaxonomy == "" || leftTaxonomy != rightTaxonomy {
		return false
	}
	leftScope := strings.ToLower(strings.TrimSpace(firstNonEmpty(left.FunctionName, left.ClassName)))
	rightScope := strings.ToLower(strings.TrimSpace(firstNonEmpty(right.FunctionName, right.ClassName)))
	if leftScope != "" && rightScope != "" && leftScope != rightScope {
		return false
	}
	if left.LineNumber < 1 || right.LineNumber < 1 {
		return left.LineNumber == right.LineNumber &&
			strings.EqualFold(strings.TrimSpace(left.Title), strings.TrimSpace(right.Title))
	}
	leftEnd := max(left.LineNumber, left.EndLine)
	rightEnd := max(right.LineNumber, right.EndLine)
	distance := max(0, max(left.LineNumber, right.LineNumber)-min(leftEnd, rightEnd))
	if distance <= 2 {
		return true
	}
	leftSink := analyzerSinkSignature(left)
	rightSink := analyzerSinkSignature(right)
	return distance <= 8 && leftSink != "" && leftSink == rightSink
}

func analyzerSinkSignature(finding FindingInput) string {
	value := strings.TrimSpace(finding.Sink)
	if value == "" {
		for index := len(finding.ChainNodes) - 1; index >= 0; index-- {
			if strings.EqualFold(strings.TrimSpace(finding.ChainNodes[index].Role), "sink") {
				value = firstNonEmpty(finding.ChainNodes[index].Name, finding.ChainNodes[index].Evidence)
				break
			}
		}
	}
	value = strings.ToLower(strings.TrimSpace(value))
	value = regexp.MustCompile(`\s+`).ReplaceAllString(value, " ")
	if len(value) > 160 {
		value = value[:160]
	}
	return value
}

func mergeUniqueFindingStrings(groups ...[]string) []string {
	result := make([]string, 0)
	seen := make(map[string]bool)
	for _, group := range groups {
		for _, value := range group {
			value = strings.TrimSpace(value)
			key := strings.ToLower(value)
			if value == "" || seen[key] {
				continue
			}
			seen[key] = true
			result = append(result, value)
		}
	}
	return result
}

func agentFindingIdentity(finding FindingInput) string {
	taxonomy := firstNonEmpty(finding.CWE, finding.Category, finding.Title)
	filePath := strings.ToLower(path.Clean(strings.ReplaceAll(finding.FilePath, "\\", "/")))
	return fmt.Sprintf("%s|%d|%s", filePath, finding.LineNumber, strings.ToLower(strings.TrimSpace(taxonomy)))
}

func agentFindingCandidateID(finding FindingInput) string {
	identity := strings.Join([]string{
		agentFindingIdentity(finding),
		strconv.Itoa(finding.EndLine),
		strings.ToLower(strings.TrimSpace(finding.Scanner)),
		strings.ToLower(strings.TrimSpace(finding.ToolRuleID)),
		strings.ToLower(strings.TrimSpace(finding.ToolFindingType)),
	}, "|")
	digest := sha256.Sum256([]byte(identity))
	return fmt.Sprintf("aicr-%x", digest[:10])
}

func ensureFindingCandidateIDs(findings []FindingInput) []FindingInput {
	result := append([]FindingInput(nil), findings...)
	used := make(map[string]int, len(result))
	for index := range result {
		candidateID := strings.ToLower(strings.TrimSpace(result[index].CandidateID))
		if candidateID == "" || !strings.HasPrefix(candidateID, "aicr-") || len(candidateID) > 64 {
			candidateID = agentFindingCandidateID(result[index])
		}
		used[candidateID]++
		if used[candidateID] > 1 {
			candidateID = fmt.Sprintf("%s-%d", candidateID, used[candidateID])
		}
		result[index].CandidateID = candidateID
	}
	return result
}

func agentReportableFindings(findings []FindingInput) []FindingInput {
	reportable := make([]FindingInput, 0, len(findings))
	for _, finding := range findings {
		if normalizeVerificationStatus(finding.VerificationStatus) != "confirmed" {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(finding.Status)) {
		case "false_positive", "ignored":
			continue
		}
		reportable = append(reportable, finding)
	}
	return reportable
}

func agentReviewCandidateFindings(findings []FindingInput) []FindingInput {
	candidates := make([]FindingInput, 0, len(findings))
	for _, finding := range findings {
		switch strings.ToLower(strings.TrimSpace(finding.Status)) {
		case "false_positive", "ignored":
			continue
		}
		switch normalizeVerificationStatus(finding.VerificationStatus) {
		case "confirmed", "rejected":
			continue
		}
		candidates = append(candidates, finding)
	}
	return candidates
}

func agentVerificationSummary(findings []FindingInput) string {
	confirmed, rejected, review, other := 0, 0, 0, 0
	for _, finding := range findings {
		switch normalizeVerificationStatus(finding.VerificationStatus) {
		case "confirmed":
			confirmed++
		case "rejected":
			rejected++
		case "needs_review":
			review++
		default:
			other++
		}
	}
	return fmt.Sprintf("已确认=%d，已驳回=%d，待复核=%d，其他=%d", confirmed, rejected, review, other)
}

func formatAgentFailureCategories(categories map[string]int) string {
	parts := make([]string, 0, len(categories))
	for _, category := range []string{"request_error", "truncated", "invalid_decision", "invalid_evidence"} {
		if count := categories[category]; count > 0 {
			label := map[string]string{
				"request_error":    "请求错误",
				"truncated":        "输出截断",
				"invalid_decision": "判定无效",
				"invalid_evidence": "证据无效",
			}[category]
			parts = append(parts, fmt.Sprintf("%s=%d", label, count))
		}
	}
	return strings.Join(parts, ", ")
}

type verificationReconcileResult struct {
	Findings []FindingInput
	Missing  []FindingInput
	Updated  int
}

func reconcileVerificationFindingsDetailed(base, incoming []FindingInput) verificationReconcileResult {
	result := append([]FindingInput(nil), base...)
	updated := make([]bool, len(base))
	for _, candidate := range incoming {
		match := -1
		candidateID := strings.ToLower(strings.TrimSpace(candidate.CandidateID))
		if candidateID != "" {
			for i := range base {
				if !updated[i] && strings.EqualFold(strings.TrimSpace(base[i].CandidateID), candidateID) {
					match = i
					break
				}
			}
		} else {
			for i := range base {
				if !updated[i] && agentFindingIdentity(base[i]) == agentFindingIdentity(candidate) {
					match = i
					break
				}
			}
		}
		if match < 0 && candidateID == "" {
			locationMatch := -1
			for i := range base {
				if updated[i] || !sameAgentFindingLocation(base[i], candidate) {
					continue
				}
				if locationMatch >= 0 {
					locationMatch = -1
					break
				}
				locationMatch = i
			}
			match = locationMatch
		}
		if match < 0 {
			continue
		}
		result[match] = mergeVerificationUpdate(base[match], candidate)
		updated[match] = true
	}
	missing := make([]FindingInput, 0)
	for i := range result {
		if updated[i] {
			continue
		}
		missing = append(missing, base[i])
		status := normalizeVerificationStatus(result[i].VerificationStatus)
		if status != "confirmed" && status != "rejected" {
			result[i].VerificationStatus = "needs_review"
			result[i].Status = "open"
			appendFindingMissingEvidenceKey(&result[i], "analyzer_output_missing")
			if strings.TrimSpace(result[i].VerificationReason) == "" {
				result[i].VerificationReason = "Analyzer 未返回该候选项，或返回了无法使用的验证结果。"
			}
		}
	}
	return verificationReconcileResult{Findings: result, Missing: missing, Updated: len(base) - len(missing)}
}

func reconcileVerificationFindings(base, incoming []FindingInput) []FindingInput {
	return reconcileVerificationFindingsDetailed(base, incoming).Findings
}

func sameAgentFindingLocation(left, right FindingInput) bool {
	leftPath := strings.ToLower(path.Clean(strings.ReplaceAll(left.FilePath, "\\", "/")))
	rightPath := strings.ToLower(path.Clean(strings.ReplaceAll(right.FilePath, "\\", "/")))
	return leftPath != "" && leftPath == rightPath && left.LineNumber > 0 && left.LineNumber == right.LineNumber
}

// Only call for a host-validated single-candidate result, never for raw model
// output. Its source bundle and recovery trace supersede the pre-retry state.
func mergeTrustedVerificationResult(base, incoming FindingInput) FindingInput {
	merged := mergeVerificationUpdate(base, incoming)
	merged.RepositoryEvidence = incoming.RepositoryEvidence
	merged.EvidenceRecovery = incoming.EvidenceRecovery
	merged.MissingEvidence = append([]string(nil), incoming.MissingEvidence...)
	merged.ExternalControllability = incoming.ExternalControllability
	merged.VariableConnectivity = incoming.VariableConnectivity
	merged.DangerousCall = incoming.DangerousCall
	merged.DefenseEffectiveness = incoming.DefenseEffectiveness
	return merged
}

func mergeVerificationUpdate(base, incoming FindingInput) FindingInput {
	candidateID := base.CandidateID
	filePath, lineNumber := base.FilePath, base.LineNumber
	severity, dimension := base.Severity, base.Dimension
	category, title, cwe, cve := base.Category, base.Title, base.CWE, base.CVE
	scanner, toolRuleID, toolFindingType := base.Scanner, base.ToolRuleID, base.ToolFindingType
	description, suggestion := base.Description, base.Suggestion
	merged := mergeFindingInput(base, incoming)
	merged.RepositoryEvidence = base.RepositoryEvidence
	merged.EvidenceRecovery = base.EvidenceRecovery
	merged.CandidateID = candidateID
	merged.FilePath, merged.LineNumber = filePath, lineNumber
	merged.Severity, merged.Dimension = severity, dimension
	merged.Category, merged.Title, merged.CWE = category, title, cwe
	merged.CVE = cve
	merged.Scanner, merged.ToolRuleID = scanner, toolRuleID
	merged.ToolFindingType = toolFindingType
	if isProtectedToolFindingInput(base) {
		merged.Description, merged.Suggestion = description, suggestion
	}
	verification := normalizeVerificationStatus(incoming.VerificationStatus)
	if verification == "" || verification == "unverified" || verification == "not_required" {
		verification = "needs_review"
	}
	merged.VerificationStatus = verification
	switch verification {
	case "confirmed":
		merged.Status = "confirmed"
	case "rejected":
		merged.Status = "false_positive"
	default:
		merged.Status = "open"
		if strings.TrimSpace(merged.VerificationReason) == "" {
			merged.VerificationReason = "Verification evidence is incomplete."
		}
	}
	return merged
}

// Event Agent 事件（用于流式输出）
type Event struct {
	Type      string                 `json:"type"` // agent_start, agent_complete, agent_error, finding
	Agent     string                 `json:"agent"`
	Iter      int                    `json:"iteration"`
	Message   string                 `json:"message"`
	Findings  int                    `json:"findings_count"`
	Partial   bool                   `json:"partial,omitempty"`
	Failed    int                    `json:"failed_batches,omitempty"`
	NextAgent AgentType              `json:"next_agent,omitempty"`
	Snapshot  []FindingInput         `json:"snapshot,omitempty"`
	Metadata  map[string]interface{} `json:"metadata,omitempty"`
}

func agentOutputPartial(output *AgentOutput) (bool, int) {
	if output == nil || output.Metadata == nil {
		return false, 0
	}
	partial, _ := output.Metadata["partial"].(bool)
	failed := 0
	switch value := output.Metadata["failed_batches"].(type) {
	case int:
		failed = value
	case float64:
		failed = int(value)
	}
	if partial && failed < 1 {
		failed = 1
	}
	return partial, failed
}

func agentOutputPartialReasons(output *AgentOutput) []string {
	if output == nil {
		return nil
	}
	reasons := make([]string, 0)
	if output.Metadata != nil {
		switch values := output.Metadata["partial_reasons"].(type) {
		case []string:
			for _, value := range values {
				if value = strings.TrimSpace(value); value != "" {
					reasons = append(reasons, value)
				}
			}
		case []interface{}:
			for _, raw := range values {
				if value, ok := raw.(string); ok {
					if value = strings.TrimSpace(value); value != "" {
						reasons = append(reasons, value)
					}
				}
			}
		}
	}
	if len(reasons) == 0 {
		if partial, _ := agentOutputPartial(output); partial {
			if summary := strings.TrimSpace(output.Summary); summary != "" {
				reasons = append(reasons, summary)
			}
		}
	}
	return reasons
}

func mergedAgentPartialMetadata(outputs ...*AgentOutput) map[string]interface{} {
	failed := 0
	var reasons []string
	for _, output := range outputs {
		if partial, count := agentOutputPartial(output); partial {
			failed += count
			reasons = append(reasons, agentOutputPartialReasons(output)...)
		}
	}
	if failed == 0 {
		return nil
	}
	metadata := map[string]interface{}{"partial": true, "failed_batches": failed}
	if len(reasons) > 0 {
		metadata["partial_reasons"] = reasons
	}
	return metadata
}

func agentPartialSummary(base, agent string, metadata map[string]interface{}) string {
	output := &AgentOutput{Summary: base, Metadata: metadata}
	if partial, _ := agentOutputPartial(output); !partial {
		return base
	}
	reasons := agentOutputPartialReasons(output)
	if len(reasons) == 0 {
		return base
	}
	return base + "；" + summarizeAgentBatchErrors(agent, reasons)
}

// ==================== 具体 Agent 实现 ====================

// ReconAgent 侦察 Agent
type ReconAgent struct {
	llm LLMAdapter
}

func (a *ReconAgent) Type() AgentType { return AgentRecon }

func (a *ReconAgent) Execute(ctx context.Context, input AgentInput) (*AgentOutput, error) {
	ctx = WithLLMRequestMetadata(ctx, LLMRequestMetadata{Stage: string(AgentRecon), InputCount: len(input.FilePaths)})
	paths := agentReconFileList(input, 0)
	pathBudget := max(512, AdapterPromptBudget(a.llm).MaxInput/3)
	shards := buildReconPathShards(paths, pathBudget)
	if len(shards) == 0 {
		shards = []reconPathShard{{modules: []string{"root"}}}
	}
	manifest, modules := reconRepositoryManifest(paths, len(shards))
	// Downstream prompts already use ONLY the deterministic plan below. For
	// large repositories, serial model commentary over thousands of paths can
	// delay actual source scanning for hours without changing that plan.
	// Enumerate every path locally; this is not source/code audit coverage and
	// does not remove any Scanner input or Analyzer candidate.
	if len(paths) > 2048 && !strings.EqualFold(input.Context["recon_mode"], "llm") {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		plan := fallbackReconPlan(input)
		plan.RepositoryFiles = len(paths)
		plan.PathBatches = len(shards)
		plan.PathCoverageComplete = true
		plan.Modules = modules
		raw, err := json.Marshal(plan)
		if err != nil {
			return nil, err
		}
		return &AgentOutput{Summary: string(raw), NextAgent: AgentScanner, Metadata: map[string]interface{}{
			"recon_plan": plan, "stable_recon_plan": string(raw), "planning_mode": "deterministic_full_inventory",
			"repository_files": len(paths), "path_batches": len(shards), "path_coverage_complete": true,
			"model_reviewed_paths": 0, "locally_planned_paths": len(paths), "model_planning_skipped": true,
			"model_path_coverage_complete": false, "fallback": false,
		}}, nil
	}
	plan := ReconPlan{}
	usedFallback := false
	modelReviewedPaths := 0
	failedBatches := 0
	partialReasons := make([]string, 0)
	rawResponses := make([]string, 0, len(shards))
	for index, shard := range shards {
		shardPlan, raw, fallback, shardErr := a.executeReconShard(ctx, input, shard, manifest, index+1, len(shards))
		if shardErr != nil {
			if IsFatalLLMProviderError(shardErr) {
				return nil, fmt.Errorf("Recon Agent 检测到 LLM 认证或授权失败，已终止扫描：%w", shardErr)
			}
			if ctx.Err() != nil {
				return nil, shardErr
			}
			fallback = true
			failedBatches++
			partialReasons = append(partialReasons, fmt.Sprintf("recon path batch %d/%d: %v", index+1, len(shards), shardErr))
			scoped := input
			scoped.FilePaths = shard.paths
			shardPlan = fallbackReconPlan(scoped)
		}
		if fallback {
			usedFallback = true
		} else {
			modelReviewedPaths += len(shard.paths)
		}
		if strings.TrimSpace(raw) != "" {
			rawResponses = append(rawResponses, TruncateTextToTokens(raw, 1200))
		}
		plan = mergeReconPlans(plan, shardPlan)
	}
	plan.RepositoryFiles = len(paths)
	plan.PathBatches = len(shards)
	plan.PathCoverageComplete = true
	plan.Modules = modules
	summaryJSON, err := json.Marshal(plan)
	if err != nil {
		return nil, fmt.Errorf("recon plan serialization failed: %w", err)
	}
	stablePlan := fallbackReconPlan(input)
	stablePlan.RepositoryFiles = len(paths)
	stablePlan.PathBatches = len(shards)
	stablePlan.PathCoverageComplete = true
	stablePlan.Modules = modules
	stablePlanJSON, err := json.Marshal(stablePlan)
	if err != nil {
		return nil, fmt.Errorf("stable recon plan serialization failed: %w", err)
	}
	metadata := map[string]interface{}{
		"raw_response": TruncateTextToTokens(strings.Join(rawResponses, "\n---\n"), 8000), "recon_plan": plan, "fallback": usedFallback,
		"repository_files": len(paths), "path_batches": len(shards), "path_coverage_complete": true,
		"model_reviewed_paths": modelReviewedPaths, "fallback_reviewed_paths": len(paths) - modelReviewedPaths,
		"model_path_coverage_complete": modelReviewedPaths == len(paths),
		// Keep the model plan visible for auditability, but make downstream
		// prompts depend only on source-derived facts. Otherwise harmless
		// wording drift in recon changes every scanner/analyzer request.
		"stable_recon_plan": string(stablePlanJSON),
	}
	if failedBatches > 0 {
		metadata["model_failed_batches"] = failedBatches
		metadata["partial_reasons"] = partialReasons
	}
	if usedFallback {
		metadata["degraded"] = true
		metadata["degraded_reason"] = "模型侦察未完整返回，已使用确定性备用计划；不代表模型侦察成功"
	}
	return &AgentOutput{
		Summary:   string(summaryJSON),
		NextAgent: AgentScanner,
		Metadata:  metadata,
	}, nil
}

func (a *ReconAgent) executeReconShard(ctx context.Context, input AgentInput, shard reconPathShard, manifest string, batch, total int) (ReconPlan, string, bool, error) {
	fileList := reconPathsWithinBudget(shard.paths, max(512, AdapterPromptBudget(a.llm).MaxInput/3))
	prompt := fmt.Sprintf(`You are a code-security reconnaissance specialist. Analyze this repository path batch and return an audit plan for downstream agents.
Return exactly one JSON object. Every field must be an array of strings: technologies, frameworks, entry_points, trust_boundaries, high_risk_files, security_controls, priority_checks, knowledge_pack_hints, potential_false_positives.
Use only visible paths and supplied context. Do not claim that a vulnerability has been found. Prioritize Web/RPC/message entries, authentication and authorization controls, external calls, database boundaries, configuration, migrations, dependencies, and false-positive sources.
Repository display path: %s
Path batch: %d/%d
Modules in this batch: %s
File paths (paths only, no source code):
%s`, input.ProjectPath, batch, total, strings.Join(shard.modules, ", "), strings.Join(fileList, "\n"))
	prompt = renderAgentPrompt(input, "prompt.recon", prompt, map[string]string{
		"project_path":        input.ProjectPath,
		"files":               strings.Join(fileList, "\n"),
		"repository_manifest": manifest,
		"framework_profile":   strings.TrimSpace(input.Context["framework_profile"]),
		"change_risk_profile": strings.TrimSpace(input.Context["change_risk_profile"]),
		"knowledge_pack_ids":  strings.TrimSpace(input.Context["knowledge_pack_ids"]),
	})
	prompt = appendAgentContextBlock(prompt, "Deterministic repository manifest (all path batches):", manifest)
	prompt = appendAgentContextBlock(prompt, fmt.Sprintf("Repository paths assigned to reconnaissance batch %d/%d:", batch, total), strings.Join(fileList, "\n"))
	prompt = appendReconPlanningContext(prompt, input)
	messages := []Message{
		{Role: "system", Content: "You are AICR's security reconnaissance agent. Return a structured repository audit plan."},
		{Role: "user", Content: prompt},
	}
	resp, err := ChatWithOverflowRetry(ctx, a.llm, messages)
	if err != nil {
		return ReconPlan{}, "", true, err
	}
	plan, ok := parseReconPlan(resp)
	if ok {
		return plan, resp, false, nil
	}
	repairMessages := append([]Message(nil), messages...)
	repairMessages = append(repairMessages,
		Message{Role: "assistant", Content: TruncateTextToTokens(resp, AdapterPromptBudget(a.llm).MaxInput/4)},
		Message{Role: "user", Content: `The previous response was not a valid reconnaissance plan. Return one JSON object only. Every field must be an array of strings: technologies, frameworks, entry_points, trust_boundaries, high_risk_files, security_controls, priority_checks, knowledge_pack_hints, potential_false_positives. Do not use markdown fences and do not claim vulnerabilities.`},
	)
	repaired, repairErr := ChatWithOverflowRetry(ctx, a.llm, repairMessages)
	if repairErr != nil {
		return ReconPlan{}, resp, true, repairErr
	}
	if repairedPlan, repairedOK := parseReconPlan(repaired); repairedOK {
		return repairedPlan, repaired, false, nil
	}
	scoped := input
	scoped.FilePaths = shard.paths
	return fallbackReconPlan(scoped), repaired, true, nil
}

func downstreamReconPlan(output *AgentOutput) string {
	if output == nil {
		return ""
	}
	if output.Metadata != nil {
		if stable, ok := output.Metadata["stable_recon_plan"].(string); ok && strings.TrimSpace(stable) != "" {
			return strings.TrimSpace(stable)
		}
	}
	return strings.TrimSpace(output.Summary)
}

// ScannerAgent 扫描 Agent
type ScannerAgent struct {
	llm        LLMAdapter
	sizerMu    sync.Mutex
	batchSizer *scannerAdaptiveBatchSizer
}

type scannerAdaptiveBatchSizer struct {
	mu            sync.Mutex
	current       int
	minimum       int
	maximum       int
	fastSuccesses int
}

func newScannerAdaptiveBatchSizer(input AgentInput) *scannerAdaptiveBatchSizer {
	maximum := 16
	if input.Context != nil {
		if configured, err := strconv.Atoi(strings.TrimSpace(input.Context["scanner_batch_max_items"])); err == nil && configured > 0 {
			maximum = configured
		}
	}
	maximum = min(32, max(1, maximum))
	minimum := min(4, maximum)
	return &scannerAdaptiveBatchSizer{current: maximum, minimum: minimum, maximum: maximum}
}

func (s *scannerAdaptiveBatchSizer) limit() int {
	if s == nil {
		return 5
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.current
}

// observe applies an additive-increase/multiplicative-decrease policy. It
// changes request cardinality, never source coverage: overflow and truncation
// are still retried by the Scanner's existing lossless split path.
func (s *scannerAdaptiveBatchSizer) observe(elapsed time.Duration, err error, truncated bool) (int, int) {
	if s == nil {
		return 0, 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	previous := s.current
	if err != nil || truncated || elapsed >= 90*time.Second {
		s.current = max(s.minimum, s.current/2)
		s.fastSuccesses = 0
		return previous, s.current
	}
	if elapsed <= 45*time.Second {
		s.fastSuccesses++
		if s.fastSuccesses >= 2 && s.current < s.maximum {
			s.current = min(s.maximum, s.current+2)
			s.fastSuccesses = 0
		}
		return previous, s.current
	}
	s.fastSuccesses = 0
	return previous, s.current
}

func (a *ScannerAgent) scannerBatchSizer(input AgentInput) *scannerAdaptiveBatchSizer {
	a.sizerMu.Lock()
	defer a.sizerMu.Unlock()
	if a.batchSizer == nil {
		a.batchSizer = newScannerAdaptiveBatchSizer(input)
	}
	return a.batchSizer
}

type scannerDeferredBatch struct {
	files []string
	label string
}

type scannerProgressWatchdogContextKey struct{}

var (
	scannerStallWarningAfter      = 10 * time.Minute
	scannerStallHeartbeatInterval = time.Minute
)

func scannerProgressWatchdogAttached(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	attached, _ := ctx.Value(scannerProgressWatchdogContextKey{}).(bool)
	return attached
}

// attachScannerProgressWatchdog reports a live, user-visible stalled state
// when workers are alive but no source input has completed or failed for a
// prolonged period. It does not cancel useful work; the independent provider
// request deadline is responsible for releasing a genuinely stuck call.
func attachScannerProgressWatchdog(ctx context.Context, input AgentInput) (context.Context, AgentInput, func()) {
	if ctx == nil {
		ctx = context.Background()
	}
	ctx = context.WithValue(ctx, scannerProgressWatchdogContextKey{}, true)
	originalProgress := input.Progress
	done := make(chan struct{})
	finished := make(chan struct{})
	var stopOnce sync.Once
	var mu sync.Mutex
	lastAdvance := time.Now()
	lastProcessed := 0
	lastWarning := time.Time{}
	latest := AgentProgress{Agent: AgentScanner, Status: "running", PlannedInputs: len(input.Files), TotalDynamic: true}

	input.Progress = func(progress AgentProgress) {
		mu.Lock()
		processed := progress.CompletedInputs + progress.FailedInputs
		if processed > lastProcessed {
			lastProcessed = processed
			lastAdvance = time.Now()
			lastWarning = time.Time{}
		}
		latest = progress
		mu.Unlock()
		if originalProgress != nil {
			originalProgress(progress)
		}
	}

	go func() {
		defer close(finished)
		interval := scannerStallHeartbeatInterval
		if interval <= 0 {
			interval = time.Minute
		}
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				mu.Lock()
				stalledFor := now.Sub(lastAdvance)
				warningDue := stalledFor >= scannerStallWarningAfter && (lastWarning.IsZero() || now.Sub(lastWarning) >= interval)
				progress := latest
				if warningDue {
					lastWarning = now
				}
				mu.Unlock()
				if !warningDue {
					continue
				}
				progress.Agent = AgentScanner
				progress.Status = "stalled"
				progress.StalledSeconds = int(stalledFor.Seconds())
				progress.Message = fmt.Sprintf("LLM 源码扫描已 %s 没有新的完成或失败结果，正在等待模型请求返回", stalledFor.Round(time.Second))
				log.Printf("[LLM watchdog] stage=scanner status=stalled unit=%s stalled_seconds=%d completed=%d failed=%d active_units=%d",
					progress.UnitID, progress.StalledSeconds, progress.CompletedInputs, progress.FailedInputs, progress.ActiveUnits)
				if originalProgress != nil {
					originalProgress(progress)
				}
			}
		}
	}()

	stop := func() {
		stopOnce.Do(func() { close(done) })
		<-finished
	}
	return ctx, input, stop
}

func (a *ScannerAgent) Type() AgentType { return AgentScanner }

func (a *ScannerAgent) Execute(ctx context.Context, input AgentInput) (*AgentOutput, error) {
	if len(input.BusinessChainJobs) > 0 {
		return a.executeWithBusinessChains(ctx, input)
	}
	if !perspectivePassWrapped(ctx) {
		if plan, ok := scannerPerspectivePlanFromInput(input); ok {
			return a.executeWithPerspectives(ctx, input, plan)
		}
	}
	if !scannerProgressWatchdogAttached(ctx) {
		watchedCtx, watchedInput, stopWatchdog := attachScannerProgressWatchdog(ctx, input)
		defer stopWatchdog()
		return a.Execute(watchedCtx, watchedInput)
	}
	ctx = WithLLMRequestMetadata(ctx, LLMRequestMetadata{Stage: string(AgentScanner)})
	batchSizer := a.scannerBatchSizer(input)
	if input.WorkerLimit > 1 && len(input.Files) > 1 {
		return a.executeParallel(ctx, input)
	}
	findings := append([]FindingInput(nil), input.ScannerResumeFindings...)
	var batchErrors []string
	var deferredBatches []scannerDeferredBatch
	scopedInput := scannerScopedPromptInput(a.llm, input)
	workingInput := scopedInput
	workingInput.Files = make([]string, 0, len(input.Files))
	recoveryMode := false
	recoveryLabel := ""
	recoveryErrorsAtStart := 0
	deferredAttempts := 0
	deferredRecovered := 0
	plannedInputs := make(map[string]bool, len(input.Files))
	completedInputs := make(map[string]bool, len(input.Files))
	failedInputs := make(map[string]bool)
	for _, fileInput := range input.Files {
		fingerprint := scannerInputFingerprint(fileInput)
		plannedInputs[fingerprint] = true
		if input.ScannerCompletedInputs[fingerprint] {
			completedInputs[fingerprint] = true
			continue
		}
		workingInput.Files = append(workingInput.Files, fileInput)
	}
	estimatedUnits := scannerPlannedBatchCount(a.llm, workingInput, batchSizer.limit())
	unitSequence := 0

	// 按最终 Prompt token 预算动态组批；供应商仍报溢出时对半缩小。
	forcedBatchSize := 0
	for i := 0; ; {
		if i >= len(workingInput.Files) {
			if recoveryMode {
				if len(batchErrors) == recoveryErrorsAtStart {
					deferredRecovered++
				}
				recoveryMode = false
			}
			if len(deferredBatches) == 0 {
				break
			}
			next := deferredBatches[0]
			deferredBatches = deferredBatches[1:]
			workingInput = scopedInput
			workingInput.Files = append([]string(nil), next.files...)
			i = 0
			forcedBatchSize = 0
			recoveryMode = true
			recoveryLabel = next.label
			recoveryErrorsAtStart = len(batchErrors)
			deferredAttempts++
			continue
		}
		end := scannerBatchEnd(a.llm, workingInput, i, batchSizer.limit())
		if forcedBatchSize > 0 && end > i+forcedBatchSize {
			end = i + forcedBatchSize
		}
		batch := workingInput.Files[i:end]
		batchLabel := fmt.Sprintf("%d-%d", i+1, end)
		if recoveryMode {
			batchLabel = recoveryLabel
		}
		batchFingerprints := scannerInputFingerprints(batch)
		unitSequence++
		unitTotal := max(estimatedUnits, unitSequence)
		emitScannerProgress(input, AgentProgress{
			Agent: AgentScanner, UnitID: batchLabel, UnitIndex: unitSequence, UnitTotal: unitTotal,
			Status: "running", InputFingerprints: batchFingerprints, ActiveUnits: 1,
			Message: "scanner source batch started",
		}, plannedInputs, completedInputs, failedInputs, len(findings))

		prompt := `你是代码安全扫描专家。请分析本批次文件是否存在安全漏洞。

重要规则：
1. 根据代码的实际职责、执行环境和框架选择检查项；文件扩展名仅作线索，不能限制漏洞类型。混合文件同时检查各个执行部分及配置部分。
2. 仅报告有具体代码证据的候选，不可臆测。注入类追踪真实外部输入及传播；配置、密码学等固有弱点检查危险语句；逻辑漏洞检查授权和状态约束。
3. 如果文件中没有安全漏洞，返回空数组 []。
4. 不要将框架的静态文本（如欢迎页面、说明文档、CSS 引用）误报为漏洞。

检查以下漏洞类型（仅在对应的文件类型中检查）：
- SQL 注入 (CWE-89)：数据库调用、ORM 原生查询、Mapper XML 和动态 SQL 中的可控拼接
- XSS 跨站脚本 (CWE-79)：动态输出、不安全模板渲染，以及跨存储读写的输出链路
- 命令注入 (CWE-78)：仅限可执行代码中存在命令执行的场景
- 路径遍历 (CWE-22)：文件路径操作场景
- 硬编码密钥 (CWE-798)：任何文件中的硬编码密码、API Key、Token
- 不安全反序列化 (CWE-502)：仅限可执行代码
- SSRF (CWE-918)：仅限可执行代码中存在 HTTP 请求的场景
- XXE (CWE-611)：仅限 XML 解析场景

还必须检查跨文件业务逻辑风险：对象 ID 是否绑定当前用户/租户，支付成功是否仅由验签回调推进，金额是否由服务端重算，验证码/重置令牌是否泄露并一次性消费，评论删除/库存锁/角色/后台注册是否有功能级授权，状态迁移/支付/退款/库存扣减是否校验前态、幂等和原子性，上传是否校验身份、大小、类型、魔数、对象名和存储策略。若当前批次缺少调用方、被调方或全局配置，只返回具有具体跨层代码证据的候选并明确缺失证据，不得凭名称确认漏洞。
PHP/Laravel 项目还需核对 resource 的 destroy 与 middleware only/except、用户权限与 API token scope 两层边界、验证 UUID 是否真正比较签发 token、redirect 是否只是 startsWith Origin、客户端 UUID/size/cdn_url 到配额/下载链接/云文件删除的路径。追踪 Vue :href 的持久化 URL 来源与协议白名单，HTML 转义不等于 URL 协议校验；API account 级查询是否绕过 Web 的对象成员授权。不要只凭 v-html、Model::create、缺失 trustHosts 或一个 URL 字段确认漏洞：必须检查 Markdown 防护、Model 加密 setter/casts、实际入口及部署条件。

输入代码每行带有 Line N | 前缀；line_number 必须使用原始文件行号，跨分块时不要从 1 重新计数。请以 JSON 数组格式返回发现的问题，每个问题包含: file_path, line_number, severity, dimension, category, title, description, data_flow, function_code, suggestion, cwe, confidence, chain_nodes。
confidence 使用 0 到 1 的数字。

data_flow 必须按以下格式描述完整的数据流传播路径，每步必须包含实际代码语句，不可只写中文描述：
  Source(污点参数): 外部输入来源，必须包含实际代码语句和行号，如 req.Query("id") in getUser (line 45)
  → Propagation(传播函数): 中间传播步骤，必须包含实际代码语句和行号，如 id := req.Query("id") in getUser (line 46)
  → Sink(执行函数): 危险函数或操作，必须包含实际代码语句和行号，如 db.Query("SELECT * FROM users WHERE id=" + id) in getUser (line 48)
  示例: Source: req.Query("id") in getUser (line 45) → Propagation: id := req.Query("id") in getUser (line 46) → Sink: db.Query("SELECT * FROM users WHERE id=" + id) in getUser (line 48)
  注意：每步必须包含源码中的实际代码语句（函数调用、变量赋值等），不可只写 "HTTP 请求参数" 之类的纯文字描述。

function_code 返回包含问题的完整函数或方法。
扫描阶段不要生成 fix_code、poc、poc_code、poc_description 或 poc_steps；这些内容由后续逐条分析阶段生成。`
		dimensions := strings.TrimSpace(scopedInput.Context["dimensions"])
		if dimensions != "" {
			prompt += "\n\nAudit only these dimensions: " + dimensions + ". Do not report findings outside the selected dimensions. Every result must include the selected dimension as one of security, bug, performance, style, maintainability. Non-security findings do not require a CWE or exploit PoC, but still require exact code evidence and a concrete fix.\n"
		}
		customRules := strings.TrimSpace(scopedInput.Context["custom_rules"])
		if customRules != "" {
			prompt += "\n\nProject custom LLM/hybrid audit rules:\n" + customRules + "\n"
		}
		prompt = renderAgentPrompt(scopedInput, "prompt.scanner", prompt, map[string]string{
			"project_path":        scopedInput.ProjectPath,
			"file_batch":          strings.Join(batch, "\n"),
			"files":               scannerBatchPathText(batch),
			"custom_rules":        customRules,
			"audit_info":          strings.TrimSpace(scopedInput.Context["audit_info"]),
			"framework_profile":   strings.TrimSpace(scopedInput.Context["framework_profile"]),
			"recon_plan":          strings.TrimSpace(scopedInput.Context["recon_plan"]),
			"knowledge_context":   strings.TrimSpace(scopedInput.Context["knowledge_context"]),
			"change_risk_profile": strings.TrimSpace(scopedInput.Context["change_risk_profile"]),
		})
		prompt = appendAgentContextBlock(prompt, "Project custom LLM/hybrid audit rules:", customRules)
		prompt = appendScannerAuditInfo(prompt, scopedInput)
		specializedAudit := scannerBatchSpecializedAudit(scopedInput, batch)
		if specializedAudit != "" {
			prompt = appendAgentContextBlock(prompt, "Batch specialized audit focus (本批次代码安全特征与专项审计重点):", specializedAudit)
		}
		defenseInventory := buildDynamicDefenseInventoryPrompt(scopedInput.Context, batch)
		if defenseInventory != "" {
			prompt = appendAgentContextBlock(prompt, "Project global defense inventory & entrypoint mapping (项目全局防御基线与入口定位):", defenseInventory)
		}
		// Keep the stable instructions and project policy before the changing
		// source payload. OpenAI-compatible providers can reuse this common
		// prefix, while every source byte is still sent and validated.
		sourcePayload := strings.Join(batch, "\n")
		prompt = appendAgentContextBlock(prompt, "Source batch to audit (complete numbered source fragments):", sourcePayload)

		messages := []Message{
			{Role: "system", Content: "你是 AICR 安全审计系统的扫描 Agent。只返回 JSON 格式结果。"},
			{Role: "user", Content: prompt},
		}
		promptBudget := AdapterPromptBudget(a.llm)
		if EstimateMessageTokens(messages) > promptBudget.MaxInput {
			if len(batch) > 1 {
				// The budgeted adapter would reject this request before it reaches
				// the provider. Split it here so an expected local preflight does
				// not become a noisy failed request and retry cycle.
				forcedBatchSize = max(1, len(batch)/2)
				continue
			}
			messages = CompactMessagesToBudget(messages, promptBudget.MaxInput*8/10)
		}
		prefix := prompt
		if sourceIndex := strings.Index(prompt, sourcePayload); sourceIndex >= 0 {
			prefix = prompt[:sourceIndex]
		}
		prefixHash := sha256.Sum256([]byte(prefix))
		requestCtx := WithLLMRequestMetadata(ctx, LLMRequestMetadata{
			Stage: string(AgentScanner), UnitID: batchLabel, InputCount: len(batch), BatchLimit: batchSizer.limit(),
			SourceTokens: EstimateTextTokens(sourcePayload), PromptPrefixTokens: EstimateTextTokens(prefix),
			PromptPrefixHash: fmt.Sprintf("%x", prefixHash[:6]),
		})
		requestStarted := time.Now()
		resp, err, truncated := chatWithTransientRetryObserved(requestCtx, a.llm, messages)
		requestElapsed := time.Since(requestStarted)
		previousLimit, currentLimit := batchSizer.observe(requestElapsed, err, truncated)
		if previousLimit != currentLimit {
			reason := "fast_success"
			if err != nil {
				reason = "request_error"
			} else if truncated {
				reason = "truncated_response"
			} else if requestElapsed >= 90*time.Second {
				reason = "slow_response"
			}
			log.Printf("[LLM batch] stage=scanner unit=%s previous_limit=%d new_limit=%d elapsed_ms=%d reason=%s", batchLabel, previousLimit, currentLimit, requestElapsed.Milliseconds(), reason)
		}
		if errors.Is(err, errEmptyCompletion) && len(batch) > 1 {
			forcedBatchSize = max(1, len(batch)/2)
			continue
		}
		if err != nil {
			if IsFatalLLMProviderError(err) {
				return nil, fmt.Errorf("扫描 Agent 检测到 LLM 认证或授权失败，已终止扫描：%w", err)
			}
			if ctx.Err() != nil {
				return nil, fmt.Errorf("扫描 Agent 在文件批次 %d-%d 处停止：%w", i+1, end, ctx.Err())
			}
			if IsContextOverflow(err) && len(batch) > 1 {
				forcedBatchSize = max(1, len(batch)/2)
				continue
			}
			if IsContextOverflow(err) {
				compacted := CompactMessagesToBudget(messages, AdapterPromptBudget(a.llm).MaxInput*8/10)
				resp, err, truncated = chatWithTransientRetryObserved(requestCtx, a.llm, compacted)
				messages = compacted
			}
			if err != nil && isProviderRequestTimeout(err) && len(batch) > 1 {
				// A provider-side HTTP timeout is commonly caused by one oversized
				// generation even when the prompt fits the advertised context. Retry
				// the same source range as smaller deterministic batches instead of
				// losing all five files from coverage.
				forcedBatchSize = max(1, len(batch)/2)
				continue
			}
		}
		if err != nil {
			if IsFatalLLMProviderError(err) {
				return nil, fmt.Errorf("扫描 Agent 检测到 LLM 认证或授权失败，已终止扫描：%w", err)
			}
			if !recoveryMode && (isTransientLLMError(err) || isProviderRequestTimeout(err)) {
				deferredBatches = append(deferredBatches, scannerDeferredBatch{
					files: append([]string(nil), batch...),
					label: batchLabel,
				})
			} else {
				batchErrors = append(batchErrors, fmt.Sprintf("文件批次 %s：%v", batchLabel, err))
				for _, fileInput := range batch {
					failedInputs[scannerInputFingerprint(fileInput)] = true
				}
				emitScannerProgress(input, AgentProgress{
					Agent: AgentScanner, UnitID: batchLabel, UnitIndex: unitSequence, UnitTotal: unitTotal,
					Status: "failed", InputFingerprints: batchFingerprints, Message: err.Error(),
				}, plannedInputs, completedInputs, failedInputs, len(findings))
			}
			i = end
			forcedBatchSize = 0
			continue
		}
		if truncated && len(batch) > 1 {
			// A truncated JSON array preserves an unpredictable prefix. Retrying
			// smaller deterministic batches is slower, but avoids accepting a
			// different subset on each scan.
			forcedBatchSize = max(1, len(batch)/2)
			continue
		}
		if truncated {
			if left, right, ok := splitScannerFileInput(batch[0]); ok {
				delete(plannedInputs, scannerInputFingerprint(batch[0]))
				plannedInputs[scannerInputFingerprint(left)] = true
				plannedInputs[scannerInputFingerprint(right)] = true
				replacement := make([]string, 0, len(workingInput.Files)+1)
				replacement = append(replacement, workingInput.Files[:i]...)
				replacement = append(replacement, left, right)
				replacement = append(replacement, workingInput.Files[end:]...)
				workingInput.Files = replacement
				forcedBatchSize = 1
				continue
			}
			// Never accept a truncated JSON prefix. Which prefix happens to fit
			// changes between otherwise identical generations and was a direct
			// source of paired-scan drift.
			if !recoveryMode {
				deferredBatches = append(deferredBatches, scannerDeferredBatch{
					files: append([]string(nil), batch...),
					label: batchLabel,
				})
			} else {
				batchErrors = append(batchErrors, fmt.Sprintf("文件批次 %s：LLM 服务商截断了已缩减到最小范围的源码片段", batchLabel))
				for _, fileInput := range batch {
					failedInputs[scannerInputFingerprint(fileInput)] = true
				}
				emitScannerProgress(input, AgentProgress{
					Agent: AgentScanner, UnitID: batchLabel, UnitIndex: unitSequence, UnitTotal: unitTotal,
					Status: "failed", InputFingerprints: batchFingerprints, Message: "provider truncated the smallest source batch",
				}, plannedInputs, completedInputs, failedInputs, len(findings))
			}
			i = end
			forcedBatchSize = 0
			continue
		}

		// 解析结果
		batchInput := workingInput
		batchInput.Files = batch
		batchFindings := parseValidatedFindings(ctx, a.llm, messages, resp, batchInput)
		findings = append(findings, batchFindings...)
		for _, fileInput := range batch {
			fingerprint := scannerInputFingerprint(fileInput)
			completedInputs[fingerprint] = true
			delete(failedInputs, fingerprint)
		}
		emitScannerProgress(input, AgentProgress{
			Agent: AgentScanner, UnitID: batchLabel, UnitIndex: unitSequence, UnitTotal: unitTotal,
			Status: "completed", InputFingerprints: batchFingerprints,
			Findings: append([]FindingInput(nil), batchFindings...), Message: "scanner source batch completed",
		}, plannedInputs, completedInputs, failedInputs, len(findings))
		i = end
		forcedBatchSize = 0
	}

	summary := fmt.Sprintf("扫描完成，发现 %d 个潜在问题", len(findings))
	metadata := map[string]interface{}{}
	for key, value := range scannerCoverageMetadata(plannedInputs, completedInputs, failedInputs) {
		metadata[key] = value
	}
	repositoryFiles := len(agentReconFileList(input, 0))
	sourceInputFiles := len(agentAllowedFilePaths(input))
	sourceScopeTotal := repositoryFiles
	sourceScopeComplete := sourceInputFiles == repositoryFiles
	sourceScopePercent := 100.0
	if repositoryFiles > 0 {
		sourceScopePercent = float64(sourceInputFiles) * 100 / float64(repositoryFiles)
	}
	if input.Context != nil && strings.TrimSpace(input.Context["agent_source_scope_complete"]) != "" {
		sourceScopeComplete = strings.EqualFold(strings.TrimSpace(input.Context["agent_source_scope_complete"]), "true")
		if value, parseErr := strconv.ParseFloat(strings.TrimSpace(input.Context["agent_source_scope_percent"]), 64); parseErr == nil {
			sourceScopePercent = value
		}
		if value, parseErr := strconv.Atoi(strings.TrimSpace(input.Context["agent_source_files_selected"])); parseErr == nil {
			sourceInputFiles = value
		}
		if value, parseErr := strconv.Atoi(strings.TrimSpace(input.Context["agent_source_files_total"])); parseErr == nil {
			sourceScopeTotal = value
		}
		for _, key := range []string{"agent_source_files_total", "agent_source_chunks_selected", "agent_source_chunks_total", "agent_source_policy_excluded_count"} {
			if value, parseErr := strconv.Atoi(strings.TrimSpace(input.Context[key])); parseErr == nil {
				metadata[strings.TrimPrefix(key, "agent_")] = value
			}
		}
		for _, key := range []string{"agent_source_uncovered_files", "agent_source_uncovered_reasons", "agent_source_skip_reason_counts", "agent_source_policy_excluded_sample"} {
			if value := strings.TrimSpace(input.Context[key]); value != "" {
				metadata[strings.TrimPrefix(key, "agent_")] = value
			}
		}
		if value, parseErr := strconv.Atoi(strings.TrimSpace(input.Context["agent_source_empty_files"])); parseErr == nil {
			metadata["source_empty_files"] = value
		}
	}
	// source_scope_complete describes whether every auditable repository file
	// was selected and supplied. Model request failures are reported separately
	// by coverage_complete/failed_inputs. Conflating the two produced impossible
	// telemetry (0 uncovered files but source_scope_complete=false) and disabled
	// candidate-scoped verdicts for the whole task.
	metadata["repository_files"] = repositoryFiles
	metadata["source_input_files"] = sourceInputFiles
	metadata["source_scope_complete"] = sourceScopeComplete
	metadata["source_scope_percent"] = sourceScopePercent
	summary += fmt.Sprintf("；可审计源码覆盖 %d/%d（%.2f%%）", sourceInputFiles, sourceScopeTotal, sourceScopePercent)
	if deferredAttempts > 0 {
		metadata["deferred_retry_batches"] = deferredAttempts
		metadata["recovered_batches"] = deferredRecovered
		if deferredRecovered > 0 {
			summary += fmt.Sprintf("；延后补扫恢复了 %d 个瞬时失败批次", deferredRecovered)
		}
	}
	if len(batchErrors) > 0 {
		summary += "；" + summarizeAgentBatchErrors("scanner", batchErrors)
		metadata["partial"] = true
		metadata["failed_batches"] = len(batchErrors)
		metadata["partial_reasons"] = append([]string(nil), batchErrors...)
	}
	return &AgentOutput{
		Findings:  findings,
		NextAgent: AgentAnalyzer,
		Summary:   summary,
		Metadata:  metadata,
	}, nil
}

type scannerParallelBatchResult struct {
	output *AgentOutput
	err    error
}

// executeParallel runs independent source batches concurrently, then folds
// their results back in the original batch order. Each worker retains the
// Scanner's existing overflow splitting, truncation recovery and full-output
// contract, so concurrency changes latency rather than coverage.
func (a *ScannerAgent) executeParallel(ctx context.Context, input AgentInput) (*AgentOutput, error) {
	pending := make([]string, 0, len(input.Files))
	planned := make(map[string]bool, len(input.Files))
	completed := make(map[string]bool, len(input.Files))
	for _, fileInput := range input.Files {
		fingerprint := scannerInputFingerprint(fileInput)
		planned[fingerprint] = true
		if input.ScannerCompletedInputs[fingerprint] {
			completed[fingerprint] = true
			continue
		}
		pending = append(pending, fileInput)
	}
	if len(pending) == 0 {
		metadata := scannerCoverageMetadata(planned, completed, nil)
		metadata["parallel_workers"] = 0
		return &AgentOutput{
			Findings: append([]FindingInput(nil), input.ScannerResumeFindings...), NextAgent: AgentAnalyzer,
			Summary: "扫描恢复完成；所有源码批次均已存在可靠检查点", Metadata: metadata,
		}, nil
	}

	planningInput := input
	planningInput.Files = pending
	batches := make([][]string, 0, (len(pending)+4)/5)
	for start := 0; start < len(pending); {
		end := scannerBatchEnd(a.llm, planningInput, start, a.scannerBatchSizer(input).limit())
		batches = append(batches, append([]string(nil), pending[start:end]...))
		start = end
	}
	workers := min(max(1, input.WorkerLimit), len(batches))
	results := make([]scannerParallelBatchResult, len(batches))
	jobs := make(chan int)
	var progressMu sync.Mutex
	liveCompleted := make(map[string]bool, len(completed))
	for fingerprint := range completed {
		liveCompleted[fingerprint] = true
	}
	liveFailed := make(map[string]bool)
	activeBatches := make(map[int]bool)
	liveFindingsTotal := len(input.ScannerResumeFindings)
	var wait sync.WaitGroup
	wait.Add(workers)
	for worker := 0; worker < workers; worker++ {
		go func() {
			defer wait.Done()
			for index := range jobs {
				batchInput := input
				batchInput.Files = batches[index]
				batchInput.WorkerLimit = 1
				batchInput.ScannerCompletedInputs = nil
				batchInput.ScannerResumeFindings = nil
				if input.Progress != nil {
					batchInput.Progress = func(progress AgentProgress) {
						progress.UnitID = fmt.Sprintf("p%03d/%s", index+1, progress.UnitID)
						progressMu.Lock()
						if progress.Status == "running" {
							activeBatches[index] = true
						}
						for _, fingerprint := range progress.InputFingerprints {
							if !planned[fingerprint] {
								continue
							}
							if progress.Status == "completed" {
								liveCompleted[fingerprint] = true
								delete(liveFailed, fingerprint)
							} else if progress.Status == "failed" {
								liveFailed[fingerprint] = true
							}
						}
						progress.UnitIndex = index + 1
						progress.UnitTotal = len(batches)
						progress.PlannedInputs = len(planned)
						progress.CompletedInputs = len(liveCompleted)
						progress.FailedInputs = len(liveFailed)
						progress.ActiveUnits = len(activeBatches)
						progress.FindingsTotal = liveFindingsTotal
						input.Progress(progress)
						progressMu.Unlock()
					}
				}
				results[index].output, results[index].err = a.Execute(ctx, batchInput)
				if input.Progress != nil {
					progressMu.Lock()
					delete(activeBatches, index)
					status := "completed"
					message := "parallel scanner source batch completed"
					if results[index].err != nil || results[index].output == nil {
						status = "failed"
						message = "parallel scanner source batch failed"
					}
					if results[index].output != nil {
						liveFindingsTotal += len(results[index].output.Findings)
						if complete, _ := results[index].output.Metadata["coverage_complete"].(bool); !complete {
							status = "failed"
							message = "parallel scanner source batch completed partially"
						}
					}
					for _, fingerprint := range scannerInputFingerprints(batches[index]) {
						switch {
						case status == "completed":
							liveCompleted[fingerprint] = true
							delete(liveFailed, fingerprint)
						case results[index].err != nil || results[index].output == nil:
							// A hard worker failure has no child progress with which to
							// classify the original inputs.
							delete(liveCompleted, fingerprint)
							liveFailed[fingerprint] = true
							// For a partial child output, its inner progress callback already
							// recorded the exact completed/failed fingerprints. Do not mark
							// every item failed as well: that made completed+failed exceed the
							// planned denominator (for example 2315/2000).
						}
					}
					input.Progress(AgentProgress{
						Agent: AgentScanner, UnitID: fmt.Sprintf("p%03d", index+1), UnitIndex: index + 1, UnitTotal: len(batches),
						Status: status, InputFingerprints: scannerInputFingerprints(batches[index]),
						PlannedInputs: len(planned), CompletedInputs: len(liveCompleted), FailedInputs: len(liveFailed),
						ActiveUnits: len(activeBatches), FindingsTotal: liveFindingsTotal, Message: message,
					})
					progressMu.Unlock()
				}
			}
		}()
	}
	for index := range batches {
		select {
		case jobs <- index:
		case <-ctx.Done():
			close(jobs)
			wait.Wait()
			return nil, ctx.Err()
		}
	}
	close(jobs)
	wait.Wait()

	findings := append([]FindingInput(nil), input.ScannerResumeFindings...)
	failed := make(map[string]bool)
	metadata := map[string]interface{}{"parallel_workers": workers, "parallel_batches": len(batches)}
	var batchErrors []string
	for index, result := range results {
		fingerprints := scannerInputFingerprints(batches[index])
		if result.err != nil {
			if IsFatalLLMProviderError(result.err) || ctx.Err() != nil {
				return nil, result.err
			}
			batchErrors = append(batchErrors, fmt.Sprintf("并行批次 %d：%v", index+1, result.err))
			for _, fingerprint := range fingerprints {
				failed[fingerprint] = true
			}
			continue
		}
		if result.output == nil {
			batchErrors = append(batchErrors, fmt.Sprintf("并行批次 %d：未返回结果", index+1))
			for _, fingerprint := range fingerprints {
				failed[fingerprint] = true
			}
			continue
		}
		findings = mergeAgentFindingSets(findings, result.output.Findings)
		if complete, _ := result.output.Metadata["coverage_complete"].(bool); complete {
			for _, fingerprint := range fingerprints {
				completed[fingerprint] = true
			}
		} else {
			for _, fingerprint := range fingerprints {
				failed[fingerprint] = true
			}
		}
		for _, key := range []string{
			"repository_files", "source_input_files", "source_scope_complete", "source_scope_percent",
			"source_files_total", "source_chunks_selected", "source_chunks_total", "source_uncovered_files",
			"source_uncovered_reasons", "source_skip_reason_counts", "source_empty_files",
		} {
			if value, ok := result.output.Metadata[key]; ok {
				metadata[key] = value
			}
		}
		if partial, _ := agentOutputPartial(result.output); partial {
			batchErrors = append(batchErrors, agentOutputPartialReasons(result.output)...)
		}
	}
	for key, value := range scannerCoverageMetadata(planned, completed, failed) {
		metadata[key] = value
	}
	summary := fmt.Sprintf("扫描完成，%d 个并行批次发现 %d 个潜在问题", len(batches), len(findings))
	if len(batchErrors) > 0 {
		metadata["partial"] = true
		metadata["failed_batches"] = len(batchErrors)
		metadata["partial_reasons"] = append([]string(nil), batchErrors...)
		summary += "；" + summarizeAgentBatchErrors("scanner", batchErrors)
	}
	return &AgentOutput{Findings: findings, NextAgent: AgentAnalyzer, Summary: summary, Metadata: metadata}, nil
}

func isProviderRequestTimeout(err error) bool {
	if err == nil {
		return false
	}
	var queueErr *llmQueueTimeoutError
	if errors.As(err, &queueErr) {
		return false // no provider call occurred; splitting would amplify backlog
	}
	// The caller checks its parent context before recovery. A child HTTP
	// deadline must still trigger smaller batches when that parent is alive.
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	message := strings.ToLower(err.Error())
	for _, marker := range []string{
		"client.timeout exceeded", "awaiting headers", "timeout awaiting response headers",
		"request timeout", "request timed out", "upstream request timeout",
	} {
		if strings.Contains(message, marker) {
			return true
		}
	}
	return false
}

func scannerInputFingerprints(values []string) []string {
	result := make([]string, 0, len(values))
	for _, value := range values {
		result = append(result, scannerInputFingerprint(value))
	}
	return result
}

func emitAgentProgress(input AgentInput, progress AgentProgress) {
	if input.Progress != nil {
		input.Progress(progress)
	}
}

func emitScannerProgress(input AgentInput, progress AgentProgress, planned, completed, failed map[string]bool, findingsTotal int) {
	progress.PlannedInputs = len(planned)
	progress.CompletedInputs = len(completed)
	progress.FailedInputs = len(failed)
	progress.FindingsTotal = findingsTotal
	emitAgentProgress(input, progress)
}

func scannerInputFingerprint(value string) string {
	sum := sha256.Sum256([]byte(strings.ReplaceAll(value, "\r\n", "\n")))
	return fmt.Sprintf("%x", sum)
}

func scannerCoverageMetadata(planned, completed, failed map[string]bool) map[string]interface{} {
	plannedValues := sortedScannerFingerprintKeys(planned)
	completedValues := sortedScannerFingerprintKeys(completed)
	failedValues := sortedScannerFingerprintKeys(failed)
	complete := len(failedValues) == 0 && len(plannedValues) == len(completedValues)
	metadata := map[string]interface{}{
		"planned_inputs": len(plannedValues), "completed_inputs": len(completedValues), "failed_inputs": len(failedValues),
		"plan_fingerprint":     stableScannerFingerprintHash(plannedValues),
		"coverage_fingerprint": stableScannerFingerprintHash(completedValues),
		"coverage_complete":    complete,
	}
	if len(failedValues) > 0 {
		if len(failedValues) > 20 {
			failedValues = failedValues[:20]
		}
		metadata["failed_input_fingerprints"] = failedValues
	}
	return metadata
}

func sortedScannerFingerprintKeys(values map[string]bool) []string {
	result := make([]string, 0, len(values))
	for value := range values {
		result = append(result, value)
	}
	sort.Strings(result)
	return result
}

func stableScannerFingerprintHash(values []string) string {
	sum := sha256.Sum256([]byte(strings.Join(values, "\n")))
	return fmt.Sprintf("%x", sum)
}

func splitScannerFileInput(value string) (string, string, bool) {
	lines := strings.Split(strings.ReplaceAll(value, "\r\n", "\n"), "\n")
	numbered := make([]int, 0, len(lines))
	for index, line := range lines {
		if strings.HasPrefix(strings.TrimSpace(line), "Line ") && strings.Contains(line, " | ") {
			numbered = append(numbered, index)
		}
	}
	// Very small chunks are more likely to reflect a provider runaway than too
	// much source evidence. Bound recursive splitting so it always terminates.
	if len(numbered) < 32 {
		return "", "", false
	}
	mid := len(numbered) / 2
	firstCode := numbered[0]
	lastCode := numbered[len(numbered)-1]
	prefix := append([]string(nil), lines[:firstCode]...)
	suffix := append([]string(nil), lines[lastCode+1:]...)
	build := func(indices []int) string {
		result := make([]string, 0, len(prefix)+len(indices)+len(suffix))
		result = append(result, prefix...)
		for _, index := range indices {
			result = append(result, lines[index])
		}
		result = append(result, suffix...)
		return strings.Join(result, "\n")
	}
	return build(numbered[:mid]), build(numbered[mid:]), true
}

func scannerBatchEnd(llm LLMAdapter, input AgentInput, start, maxItems int) int {
	if start >= len(input.Files) {
		return len(input.Files)
	}
	input = scannerScopedPromptInput(llm, input)
	budget := AdapterPromptBudget(llm)
	baseTokens := 4200
	if template := strings.TrimSpace(input.Context["prompt.scanner"]); template != "" {
		baseTokens = EstimateTextTokens(template) + 800
	}
	baseTokens += EstimateTextTokens(scannerSourceRoleInstruction)
	for _, key := range []string{"custom_rules", "audit_info", "framework_profile", "recon_plan", "knowledge_context", "rag_context", "change_risk_profile"} {
		baseTokens += EstimateTextTokens(input.Context[key])
	}
	available := budget.MaxInput - baseTokens
	if available < 256 {
		available = 256
	}
	end := start
	used := 0
	for end < len(input.Files) && end-start < maxItems {
		itemTokens := EstimateTextTokens(input.Files[end]) + 16
		if end > start && used+itemTokens > available {
			break
		}
		used += itemTokens
		end++
	}
	if end == start {
		end++
	}
	return end
}

func scannerPlannedBatchCount(llm LLMAdapter, input AgentInput, maxItems int) int {
	count := 0
	for start := 0; start < len(input.Files); {
		end := scannerBatchEnd(llm, input, start, max(1, maxItems))
		if end <= start {
			break
		}
		count++
		start = end
	}
	return count
}

// ScannerPlannedBatchCount exposes the Scanner's token-aware, lossless batch
// planner to the scan coordinator so its aggregate deadline is based on the
// work that will actually be scheduled rather than a historical fixed batch
// size of five.
func ScannerPlannedBatchCount(llm LLMAdapter, input AgentInput, maxItems int) int {
	return scannerPlannedBatchCount(llm, input, maxItems)
}

// AnalyzerAgent 分析 Agent
type AnalyzerAgent struct {
	llm LLMAdapter
}

type analyzerParallelBatchResult struct {
	output *AgentOutput
	err    error
}

func (a *AnalyzerAgent) Type() AgentType { return AgentAnalyzer }

func (a *AnalyzerAgent) Execute(ctx context.Context, input AgentInput) (*AgentOutput, error) {
	input = prepareRepositoryFindingEvidence(ctx, input)
	requestMetadata := llmRequestMetadata(ctx)
	requestMetadata.Stage = string(AgentAnalyzer)
	requestMetadata.InputCount = len(input.Findings)
	ctx = WithLLMRequestMetadata(ctx, requestMetadata)
	if len(input.Findings) == 0 {
		return &AgentOutput{NextAgent: AgentReporter, Summary: "无发现需要分析"}, nil
	}
	input.Findings = ensureFindingCandidateIDs(input.Findings)
	reviewable, bypassed := partitionLLMChainAnalysisFindings(input.Findings)
	if len(bypassed) > 0 {
		if len(reviewable) == 0 {
			return &AgentOutput{
				Findings:  bypassed,
				NextAgent: AgentConfirmer,
				Summary:   fmt.Sprintf("分析完成，保留 %d 个确定性工具结果，跳过不适用的源码传播链复核", len(bypassed)),
				Metadata: map[string]interface{}{
					"dependency_findings_bypassed":         len(bypassed),
					"deterministic_tool_findings_bypassed": len(bypassed),
				},
			}, nil
		}
		reviewInput := input
		reviewInput.Findings = reviewable
		output, err := a.Execute(ctx, reviewInput)
		if err != nil {
			return nil, err
		}
		output.Findings = mergeAnalyzedAndBypassedFindings(input.Findings, output.Findings)
		if output.Metadata == nil {
			output.Metadata = map[string]interface{}{}
		}
		output.Metadata["dependency_findings_bypassed"] = len(bypassed)
		output.Metadata["deterministic_tool_findings_bypassed"] = len(bypassed)
		output.Summary = fmt.Sprintf("%s；保留 %d 个确定性工具结果，未执行不适用的源码传播链复核", output.Summary, len(bypassed))
		return output, nil
	}
	batches := analyzerFindingBatches(a.llm, input)
	if len(batches) > 1 {
		confirmed := make([]FindingInput, 0, len(input.Findings))
		tighteningCounts := map[string]int{}
		recoveryCounts := map[string]int{}
		var batchErrors []string
		failedBatches := 0
		results, parallelErr := a.executeBatches(ctx, input, batches)
		if parallelErr != nil {
			return nil, parallelErr
		}
		for index, result := range results {
			batch := batches[index]
			output, err := result.output, result.err
			if err != nil {
				if ctx.Err() != nil {
					return nil, err
				}
				batchErrors = append(batchErrors, err.Error())
				failedBatches++
				confirmed = append(confirmed, findingsNeedingReview(batch, "Analyzer 批次执行失败："+err.Error())...)
				continue
			}
			if partial, failed := agentOutputPartial(output); partial {
				failedBatches += failed
				batchErrors = append(batchErrors, agentOutputPartialReasons(output)...)
			}
			mergeVerificationTighteningCounts(tighteningCounts, output.Metadata)
			mergeAnalyzerRecoveryCounts(recoveryCounts, output.Metadata)
			confirmed = append(confirmed, output.Findings...)
		}
		summary := fmt.Sprintf("分析完成，分批验证 %d 个发现（%s）", len(confirmed), agentVerificationSummary(confirmed))
		if tightened := formatVerificationTighteningCounts(tighteningCounts); tightened != "" {
			summary += "；P2 判定收紧：" + tightened
		}
		metadata := attachVerificationTighteningMetadata(nil, tighteningCounts, input)
		metadata = attachAnalyzerRecoveryMetadata(metadata, recoveryCounts)
		if len(batchErrors) > 0 {
			summary += "；" + summarizeAgentBatchErrors("analyzer", batchErrors)
			metadata["partial"] = true
			metadata["failed_batches"] = failedBatches
			metadata["partial_reasons"] = append([]string(nil), batchErrors...)
		}
		return &AgentOutput{Findings: confirmed, NextAgent: AgentConfirmer, Summary: summary, Metadata: metadata}, nil
	}
	candidateFindings := append([]FindingInput(nil), input.Findings...)
	if len(input.Findings) == 1 {
		return a.executeSingleFindingAnalysis(ctx, input, candidateFindings[0])
	}

	// 深度分析每个发现，减少误报
	// Analyzer responses are bounded by the provider's output budget, not only
	// by its (often much larger) context window.  Sending ten evidence-heavy
	// findings to models with an 8K output ceiling repeatedly produced a single
	// decision and then forced one slow retry per omitted candidate.  The batch
	// builder below caps cardinality from MaxOutput; compact the prompt copy as
	// well while retaining candidateFindings as the immutable evidence source.
	promptFindings := make([]FindingInput, len(input.Findings))
	perFindingBudget := max(1200, min(6000, AdapterPromptBudget(a.llm).MaxInput/max(2, len(input.Findings)*2)))
	for index := range input.Findings {
		promptFindings[index] = compactFindingForBudget(input.Findings[index], perFindingBudget)
	}
	findingsJSON, _ := json.Marshal(promptFindings)
	prompt := fmt.Sprintf(`You are a strict code security chain analyzer.
Use a SAFE-first triad rule for every finding:
1. Reachability: the reported source can reach the reported sink on a real execution path.
2. Controllability: attacker/user-controlled input influences the dangerous value.
3. Missing defense: sanitization, validation, authorization, framework defaults, or other global defenses are absent or bypassable.

Additional rejection rules for false positives:
- Determine actual execution role before rejecting: mixed templates, Mapper XML and active configuration may affect SQL/commands/security.
- Any vulnerability where the "source" is not actual external user input (e.g., static HTML text, CSS class names) → reject
- Any vulnerability where the "sink" is not an actual dangerous function (e.g., CSS file reference, HTML tag) → reject
- If the file is a static template with no server-side code execution, only XSS/template injection is valid
- Semgrep, Bandit, and gosec findings are heuristic static-tool candidates. Inspect the named rule and exact function code independently; do not trust the tool verdict by default.
- For those static-tool candidates, return confirmed or rejected whenever the supplied function code proves or disproves reachability, controllability, and defenses. Use needs_review only when a required caller, callee, configuration, or framework defense is genuinely absent from the supplied evidence, and name that missing evidence precisely.

Only mark verification_status as "confirmed" when all three points are supported by concrete evidence.
If any point is disproven, set verification_status to "rejected".
If evidence is incomplete, keep the finding but set verification_status to "needs_review"; do not invent missing facts.

	Return JSON only. For each existing finding return a compact verification update with:
	finding_id, verification_status, verification_reason, missing_evidence, external_controllability, variable_connectivity, dangerous_call, defense_effectiveness, data_flow, suggestion, confidence, chain_nodes.
	Return exactly one result for every input finding_id, in any order. Copy finding_id exactly; never omit, duplicate, invent, split, or merge candidate IDs.
	Do not return description, function_code, fix_code, poc, or full source functions in this verification stage. AICR generates remediation and verification material after the candidate survives evidence validation.
chain_nodes must be an array of {role,name,file_path,line,evidence}; use roles such as source, propagation, sink, defense.

data_flow must follow this exact format describing the complete taint propagation path, each step MUST include actual code statement, not just text descriptions:
  Source(污点参数): external input source with actual code statement and line number, e.g. req.Query("id") in getUser (line 45)
  → Propagation(传播函数): intermediate steps with actual code statement and line number, e.g. id := req.Query("id") in getUser (line 46)
  → Sink(执行函数): dangerous function with actual code statement and line number, e.g. db.Query("SELECT * FROM users WHERE id=" + id) in getUser (line 48)
  Example: Source: req.Query("id") in getUser (line 45) → Propagation: id := req.Query("id") in getUser (line 46) → Sink: db.Query("SELECT * FROM users WHERE id=" + id) in getUser (line 48)
  IMPORTANT: Each step MUST include the actual code statement from the source code (function calls, variable assignments, etc.). Do NOT write pure text descriptions like "HTTP request parameter" without code.

	发现列表:
%s

Return a JSON array.`, string(findingsJSON))
	if findingsUseLogicEvidence(input.Findings) {
		prompt += "\n\n" + businessLogicVerificationInstruction()
	}
	if findingsUseIntrinsicEvidence(input.Findings) {
		prompt += "\n\n" + intrinsicVerificationInstruction()
	}
	prompt = renderAgentPrompt(input, "prompt.analyzer", prompt, map[string]string{
		"project_path":        input.ProjectPath,
		"findings_json":       string(findingsJSON),
		"audit_info":          strings.TrimSpace(input.Context["audit_info"]),
		"framework_profile":   strings.TrimSpace(input.Context["framework_profile"]),
		"recon_plan":          strings.TrimSpace(input.Context["recon_plan"]),
		"knowledge_context":   strings.TrimSpace(input.Context["knowledge_context"]),
		"change_risk_profile": strings.TrimSpace(input.Context["change_risk_profile"]),
	})
	prompt += fmt.Sprintf("\n\nAICR BATCH OUTPUT CONTRACT: return exactly %d JSON array items, one for each supplied finding_id. Each item must copy its finding_id exactly and contain only the mutable verification fields. Missing, duplicate, unknown, or invalid IDs are treated as incomplete and automatically re-verified one candidate at a time.", len(candidateFindings))
	prompt += "\n" + verificationDecisionFieldContract
	for _, finding := range input.Findings {
		if findingUsesDisclosureReview(finding) {
			prompt += "\n" + disclosureVerificationInstruction
			break
		}
	}
	if findingsUseLogicEvidence(input.Findings) && !strings.Contains(prompt, businessLogicVerificationInstruction()) {
		prompt += "\n" + businessLogicVerificationInstruction()
	}
	if findingsUseIntrinsicEvidence(input.Findings) && !strings.Contains(prompt, intrinsicVerificationInstruction()) {
		prompt += "\n" + intrinsicVerificationInstruction()
	}
	prompt = appendAgentAuditInfo(prompt, input)
	prompt = appendAgentContextBlock(prompt, "", renderDefenseProfileContext(input, input.Findings))

	messages := []Message{
		{Role: "system", Content: "你是 AICR 安全审计系统的分析 Agent，负责验证和深度分析漏洞。"},
		{Role: "user", Content: prompt},
	}
	promptBudget := AdapterPromptBudget(a.llm)
	if EstimateMessageTokens(messages) > promptBudget.MaxInput {
		if len(input.Findings) > 1 {
			mid := len(input.Findings) / 2
			leftInput, rightInput := input, input
			leftInput.Findings = append([]FindingInput(nil), input.Findings[:mid]...)
			rightInput.Findings = append([]FindingInput(nil), input.Findings[mid:]...)
			left, leftErr := a.Execute(ctx, leftInput)
			if leftErr != nil {
				return nil, leftErr
			}
			right, rightErr := a.Execute(ctx, rightInput)
			if rightErr != nil {
				return nil, rightErr
			}
			confirmed := append(left.Findings, right.Findings...)
			metadata := mergedAgentPartialMetadata(left, right)
			baseSummary := fmt.Sprintf("分析完成，预检后自动分批验证 %d 个发现", len(confirmed))
			return &AgentOutput{
				Findings: confirmed, NextAgent: AgentConfirmer,
				Summary:  agentPartialSummary(baseSummary, "analyzer", metadata),
				Metadata: metadata,
			}, nil
		}
		messages = CompactMessagesToBudget(messages, promptBudget.MaxInput*8/10)
	}
	resp, err, truncated := chatWithTransientRetryObserved(ctx, a.llm, messages)
	if (IsContextOverflow(err) || truncated) && len(input.Findings) > 1 {
		mid := len(input.Findings) / 2
		leftInput, rightInput := input, input
		leftInput.Findings = append([]FindingInput(nil), input.Findings[:mid]...)
		rightInput.Findings = append([]FindingInput(nil), input.Findings[mid:]...)
		left, leftErr := a.Execute(ctx, leftInput)
		if leftErr != nil {
			return nil, leftErr
		}
		right, rightErr := a.Execute(ctx, rightInput)
		if rightErr != nil {
			return nil, rightErr
		}
		confirmed := append(left.Findings, right.Findings...)
		metadata := mergedAgentPartialMetadata(left, right)
		baseSummary := fmt.Sprintf("分析完成，溢出后自动分批验证 %d 个发现", len(confirmed))
		return &AgentOutput{
			Findings: confirmed, NextAgent: AgentConfirmer,
			Summary:  agentPartialSummary(baseSummary, "analyzer", metadata),
			Metadata: metadata,
		}, nil
	}
	if IsContextOverflow(err) {
		messages = CompactMessagesToBudget(messages, AdapterPromptBudget(a.llm).MaxInput*8/10)
		resp, err, truncated = chatWithTransientRetryObserved(ctx, a.llm, messages)
	}
	if err != nil {
		if IsFatalLLMProviderError(err) {
			return nil, fmt.Errorf("Analyzer Agent 检测到 LLM 认证或授权失败，已终止扫描：%w", err)
		}
		if ctx.Err() != nil {
			return nil, fmt.Errorf("analyzer LLM request failed: %w", err)
		}
		reason := "Analyzer LLM 请求失败：" + err.Error()
		return &AgentOutput{
			Findings: markAnalyzerRequestFailed(findingsNeedingReview(candidateFindings, reason)), NextAgent: AgentConfirmer,
			Summary:  reason + "；已保留候选项等待人工复核。",
			Metadata: map[string]interface{}{"partial": true, "failed_batches": 1, "partial_reasons": []string{reason}},
		}, nil
	}
	if truncated {
		reason := "Analyzer LLM 输出被截断；未采纳不完整结论，已保留原始候选项等待人工复核。"
		return &AgentOutput{
			Findings: findingsNeedingReview(candidateFindings, reason), NextAgent: AgentConfirmer,
			Summary:  reason,
			Metadata: map[string]interface{}{"partial": true, "failed_batches": 1, "partial_reasons": []string{reason}},
		}, nil
	}

	// Analyzer may refine candidates, but it must never add, split, or relocate them.
	validationInput := withImmutableFindingEvidence(input, candidateFindings)
	decisions := parseBatchFindingVerificationDecisions(resp)
	if input.ResolveFindingEvidence != nil {
		positions := map[string]int{}
		for i, f := range candidateFindings {
			positions[strings.ToLower(f.CandidateID)] = i
		}
		seenDecisions := map[string]bool{}
		for i := range decisions {
			key := strings.ToLower(decisions[i].CandidateID)
			pos, exists := positions[key]
			if !exists || seenDecisions[key] {
				continue
			}
			seenDecisions[key] = true
			updated, decision, _, recoveryErr := recoverVerificationEvidence(ctx, a.llm, input, candidateFindings[pos], decisions[i], AgentAnalyzer, promptFindings[pos])
			if recoveryErr != nil {
				return nil, recoveryErr
			}
			decision.CandidateID = candidateFindings[pos].CandidateID
			candidateFindings[pos] = updated
			decisions[i] = decision
		}
		validationInput = withImmutableFindingEvidence(input, candidateFindings)
	}
	incoming := validatedBatchVerificationUpdates(candidateFindings, decisions, validationInput)
	if len(decisions) == 0 {
		// Backward compatibility for custom Analyzer templates which still return
		// complete finding objects. New prompts use the finding_id decision contract.
		incoming = parseValidatedFindings(ctx, a.llm, messages, resp, validationInput)
	}
	reconciled := reconcileVerificationFindingsDetailed(candidateFindings, incoming)
	confirmed, recoveryCounts, retryErr := a.retryIncompleteBatchFindings(ctx, validationInput, reconciled)
	if retryErr != nil {
		return nil, retryErr
	}
	validationInput = withImmutableFindingEvidence(validationInput, confirmed)
	confirmed, tighteningCounts := tightenFindingInputsForCoverage(confirmed, validationInput)

	summary := fmt.Sprintf("分析完成，验证 %d 个发现（%s）", len(confirmed), agentVerificationSummary(confirmed))
	if tightened := formatVerificationTighteningCounts(tighteningCounts); tightened != "" {
		summary += "；P2 判定收紧：" + tightened
	}
	if recovered := recoveryCounts["batch_retry_recovered"]; recovered > 0 {
		summary += fmt.Sprintf("；P1 单候选补审恢复 %d 个批量漏项/不完整结论", recovered)
	}
	return &AgentOutput{
		Findings:  confirmed,
		NextAgent: AgentConfirmer,
		Summary:   summary,
		Metadata:  attachAnalyzerRecoveryMetadata(attachVerificationTighteningMetadata(nil, tighteningCounts, validationInput), recoveryCounts),
	}, nil
}

func (a *AnalyzerAgent) executeBatches(ctx context.Context, input AgentInput, batches [][]FindingInput) ([]analyzerParallelBatchResult, error) {
	results := make([]analyzerParallelBatchResult, len(batches))
	workers := min(max(1, input.WorkerLimit), len(batches))
	// A WorkerLimit of zero is the compatibility mode used by existing callers
	// and tests; it intentionally preserves the original serial execution.
	if input.WorkerLimit <= 1 {
		workers = 1
	}
	jobs := make(chan int)
	var progressMu sync.Mutex
	completedInputs := 0
	failedInputs := 0
	activeUnits := 0
	findingsTotal := 0
	var wait sync.WaitGroup
	wait.Add(workers)
	for worker := 0; worker < workers; worker++ {
		go func() {
			defer wait.Done()
			for index := range jobs {
				if input.Progress != nil {
					progressMu.Lock()
					activeUnits++
					input.Progress(AgentProgress{
						Agent: AgentAnalyzer, UnitID: fmt.Sprintf("a%03d", index+1), UnitIndex: index + 1, UnitTotal: len(batches),
						Status: "running", PlannedInputs: len(input.Findings), CompletedInputs: completedInputs,
						FailedInputs: failedInputs, ActiveUnits: activeUnits, FindingsTotal: findingsTotal,
						Message: "analyzer candidate batch started",
					})
					progressMu.Unlock()
				}
				batchInput := input
				batchInput.Findings = batches[index]
				batchInput.WorkerLimit = 1
				batchCtx := WithLLMRequestMetadata(ctx, LLMRequestMetadata{Stage: string(AgentAnalyzer), UnitID: fmt.Sprintf("a%03d", index+1), InputCount: len(batches[index])})
				results[index].output, results[index].err = a.Execute(batchCtx, batchInput)
				if input.Progress != nil {
					progressMu.Lock()
					activeUnits--
					status := "completed"
					message := "analyzer candidate batch completed"
					if results[index].err != nil || results[index].output == nil {
						status = "failed"
						message = "analyzer candidate batch failed"
						failedInputs += len(batches[index])
					} else {
						completedInputs += len(batches[index])
						findingsTotal += len(results[index].output.Findings)
					}
					input.Progress(AgentProgress{
						Agent: AgentAnalyzer, UnitID: fmt.Sprintf("a%03d", index+1), UnitIndex: index + 1, UnitTotal: len(batches),
						Status: status, PlannedInputs: len(input.Findings), CompletedInputs: completedInputs,
						FailedInputs: failedInputs, ActiveUnits: activeUnits, FindingsTotal: findingsTotal, Message: message,
					})
					progressMu.Unlock()
				}
			}
		}()
	}
	for index := range batches {
		select {
		case jobs <- index:
		case <-ctx.Done():
			close(jobs)
			wait.Wait()
			return nil, ctx.Err()
		}
	}
	close(jobs)
	wait.Wait()
	return results, nil
}

var analyzerRecoveryMetadataKeys = []string{
	"batch_contract_expected",
	"batch_contract_returned",
	"batch_contract_missing",
	"batch_retry_attempted",
	"batch_retry_recovered",
	"batch_retry_failed",
	"batch_retry_external_preserved",
}

func findingInputHasExternalEvidenceGap(finding FindingInput) bool {
	return verificationDecisionHasExternalGap(findingVerificationDecision{MissingEvidence: finding.MissingEvidence})
}

func (a *AnalyzerAgent) retryIncompleteBatchFindings(ctx context.Context, input AgentInput, reconciled verificationReconcileResult) ([]FindingInput, map[string]int, error) {
	result := append([]FindingInput(nil), reconciled.Findings...)
	counts := map[string]int{
		"batch_contract_expected": len(result),
		"batch_contract_returned": reconciled.Updated,
		"batch_contract_missing":  len(reconciled.Missing),
	}
	missingIDs := make(map[string]bool, len(reconciled.Missing))
	for _, finding := range reconciled.Missing {
		missingIDs[strings.ToLower(strings.TrimSpace(finding.CandidateID))] = true
	}
	for index := range result {
		candidateID := strings.ToLower(strings.TrimSpace(result[index].CandidateID))
		status := normalizeVerificationStatus(result[index].VerificationStatus)
		incomplete := missingIDs[candidateID] || (status != "confirmed" && status != "rejected")
		if !incomplete {
			continue
		}
		if findingInputHasExternalEvidenceGap(result[index]) {
			counts["batch_retry_external_preserved"]++
			continue
		}
		counts["batch_retry_attempted"]++
		retryInput := input
		retryInput.Findings = []FindingInput{result[index]}
		output, err := a.executeSingleFindingAnalysis(ctx, retryInput, result[index])
		if err != nil {
			return nil, counts, err
		}
		if output == nil || len(output.Findings) != 1 {
			counts["batch_retry_failed"]++
			continue
		}
		result[index] = mergeTrustedVerificationResult(result[index], output.Findings[0])
		switch normalizeVerificationStatus(result[index].VerificationStatus) {
		case "confirmed", "rejected":
			counts["batch_retry_recovered"]++
		case "needs_review":
			if findingInputHasExternalEvidenceGap(result[index]) {
				counts["batch_retry_external_preserved"]++
			} else {
				counts["batch_retry_failed"]++
			}
		default:
			counts["batch_retry_failed"]++
		}
	}
	return result, counts, nil
}

func attachAnalyzerRecoveryMetadata(metadata map[string]interface{}, counts map[string]int) map[string]interface{} {
	if metadata == nil {
		metadata = map[string]interface{}{}
	}
	for _, key := range analyzerRecoveryMetadataKeys {
		if count := counts[key]; count > 0 {
			metadata[key] = count
		}
	}
	return metadata
}

func mergeAnalyzerRecoveryCounts(target map[string]int, metadata map[string]interface{}) {
	if target == nil || metadata == nil {
		return
	}
	for _, key := range analyzerRecoveryMetadataKeys {
		switch value := metadata[key].(type) {
		case int:
			target[key] += value
		case float64:
			target[key] += int(value)
		}
	}
}

func (a *AnalyzerAgent) executeSingleFindingAnalysis(ctx context.Context, input AgentInput, finding FindingInput) (*AgentOutput, error) {
	unitID := firstNonEmpty(finding.CandidateID, fmt.Sprintf("%s:%d", finding.FilePath, finding.LineNumber))
	ctx = WithLLMRequestMetadata(ctx, LLMRequestMetadata{Stage: string(AgentAnalyzer), UnitID: unitID, InputCount: 1, BatchLimit: 1})
	promptFinding := compactFindingForBudget(finding, AdapterPromptBudget(a.llm).MaxInput/2)
	findingJSON, _ := json.Marshal(promptFinding)
	prompt := fmt.Sprintf(`You are a strict code-security verifier. Review exactly one existing candidate with the SAFE-first triad:
1. Reachability: the reported source reaches the sink on a real execution path.
2. Controllability: attacker/user input influences the dangerous value.
3. Missing defense: validation, sanitization, authorization, framework defaults, or global defenses are absent or bypassable.

Semgrep, Bandit, and gosec results are heuristic candidates. Independently inspect the exact rule and supplied code. Return "confirmed" or "rejected" when the supplied evidence proves or disproves the triad. Use "needs_review" only when required evidence is genuinely absent, and name the missing caller, callee, configuration, or defense precisely.

Return one JSON object only. Do not repeat file_path, line_number, title, description, function_code, or other immutable input fields. The only permitted keys are:
	{"verification_status":"confirmed|rejected|needs_review","verification_reason":"concise reason","missing_evidence":["exact unresolved local gap or concrete external boundary"],"evidence_requests":[{"kind":"service_callee|mapper_query|policy|global_auth_config|model_scope|database_constraint|source","symbol":"exact local identifier","file_path":"selected repository path","line":1}],"external_controllability":"proven|disproven|unknown","variable_connectivity":"proven|disproven|unknown","dangerous_call":"proven|disproven|unknown","defense_effectiveness":"absent|bypassable|effective|unknown","data_flow":"source-to-sink statements with original line numbers","suggestion":"concise remediation","confidence":0.0,"chain_nodes":[{"role":"source|propagation|sink|defense","name":"identifier","file_path":"relative path","line":1,"evidence":"exact supplied statement"}]}

	Keep verification_reason under 400 characters, data_flow under 1200 characters, suggestion under 500 characters, and chain_nodes to at most 12 nodes. Do not return fix_code, poc, or full source functions. Never invent missing code. %s

Finding:
%s`, findingLanguageInstruction(input), string(findingJSON))
	if findingUsesLogicEvidence(finding) {
		prompt += "\n\n" + businessLogicVerificationInstruction()
	}
	if findingUsesIntrinsicEvidence(finding) {
		prompt += "\n\n" + intrinsicVerificationInstruction()
	}
	if input.Context != nil {
		if template := strings.TrimSpace(input.Context["prompt.analyzer"]); template != "" {
			prompt = renderPromptTemplate(template, map[string]string{
				"project_path":        input.ProjectPath,
				"findings_json":       string(findingJSON),
				"audit_info":          strings.TrimSpace(input.Context["audit_info"]),
				"framework_profile":   strings.TrimSpace(input.Context["framework_profile"]),
				"recon_plan":          strings.TrimSpace(input.Context["recon_plan"]),
				"knowledge_context":   strings.TrimSpace(input.Context["knowledge_context"]),
				"change_risk_profile": strings.TrimSpace(input.Context["change_risk_profile"]),
			})
			prompt += "\n\nAICR FINAL OUTPUT CONTRACT: return exactly one JSON object containing only verification_status, verification_reason, missing_evidence, evidence_requests, external_controllability, variable_connectivity, dangerous_call, defense_effectiveness, data_flow, suggestion, confidence, and chain_nodes. For missing local source, use an exact evidence_requests entry; do not relabel it as cross_repository or runtime_configuration. Do not return fix_code, poc, full source functions, or echo the original finding. " + findingLanguageInstruction(input)
		}
	}
	if !strings.Contains(prompt, string(findingJSON)) {
		prompt += "\n\nImmutable candidate and repository evidence:\n" + string(findingJSON)
	}
	prompt += "\n\n" + strictTaintVerificationInstruction() + "\n\n" + repositoryReviewInstruction(input)
	prompt = appendAgentAuditInfo(prompt, input)
	prompt = appendAgentContextBlock(prompt, "", renderDefenseProfileContext(input, []FindingInput{finding}))
	messages := []Message{
		{Role: "system", Content: "You are AICR's strict security verification Agent. Return exactly one concise JSON object."},
		{Role: "user", Content: verificationPromptForFinding(prompt, finding)},
	}
	ctx = withVerificationJSON(ctx)
	promptBudget := AdapterPromptBudget(a.llm)
	if EstimateMessageTokens(messages) > promptBudget.MaxInput {
		messages = CompactMessagesToBudget(messages, promptBudget.MaxInput*8/10)
	}
	resp, err, truncated := chatWithTransientRetryObserved(ctx, a.llm, messages)
	if err != nil {
		if IsFatalLLMProviderError(err) {
			return nil, fmt.Errorf("Analyzer Agent 检测到 LLM 认证或授权失败，已终止扫描：%w", err)
		}
		if ctx.Err() != nil {
			return nil, fmt.Errorf("analyzer LLM request failed: %w", err)
		}
		reason := "Analyzer LLM 请求失败：" + err.Error()
		return singleFindingAnalysisFailure(finding, reason, "request_error"), nil
	}
	decision, ok := parseFindingVerificationDecision(resp)
	decisionRepaired := false
	decisionTruncationRecovered := truncated && ok
	if !ok {
		var repairFailure string
		var repairErr error
		decision, ok, repairFailure, repairErr = retryVerificationDecisionWithSource(ctx, a.llm, messages, resp)
		if repairErr != nil {
			return nil, repairErr
		}
		if !ok {
			return singleFindingAnalysisFailure(
				finding,
				"Analyzer LLM 判定输出无效；"+verificationRepairFailureDescription(repairFailure)+"；已保留原始候选项，需重跑未完成的自动验证阶段。",
				firstNonEmpty(repairFailure, "invalid_decision"),
			), nil
		}
		decisionRepaired = true
		decisionTruncationRecovered = truncated
	}
	// Do not manufacture a framework-specific missing-evidence checklist when
	// the model supplied none. Recovery starts from the actual candidate source.
	// Legacy callers without the local resolver still use supplied-input lookup.
	if input.ResolveFindingEvidence == nil && decision.VerificationStatus == "needs_review" && len(decision.MissingEvidence) == 0 && findingUsesLogicEvidence(finding) {
		decision.MissingEvidence = defaultLogicMissingEvidence(finding)
	}
	evidenceClosureAttempted := false
	evidenceClosureInputs := 0
	evidenceClosureFailure := ""
	validationInput := withImmutableFindingEvidence(input, []FindingInput{finding})
	if input.ResolveFindingEvidence != nil {
		var recoveryErr error
		finding, decision, validationInput, recoveryErr = recoverVerificationEvidence(ctx, a.llm, input, finding, decision, AgentAnalyzer)
		if recoveryErr != nil {
			return nil, recoveryErr
		}
	} else if decision.VerificationStatus == "needs_review" && len(decision.MissingEvidence) > 0 {
		targeted := targetedMissingEvidenceInputs(input, finding, decision.MissingEvidence, AdapterPromptBudget(a.llm).MaxInput/3)
		if len(targeted) > 0 {
			evidenceClosureAttempted = true
			evidenceClosureInputs = len(targeted)
			validationInput.Files = append(validationInput.Files, targeted...)
			if second, ok, failure := executeMissingEvidenceReverification(ctx, a.llm, input, finding, decision, targeted); ok {
				decision = mergeFindingVerificationDecisions(decision, second)
			} else {
				evidenceClosureFailure = failure
			}
		}
	}
	var tighteningOutcome string
	decision, tighteningOutcome = tightenVerificationDecisionForCoverage(finding, decision, validationInput)
	verified := applyFindingVerificationDecision(finding, decision, validationInput, true)
	normalized, validationErrors := validateFindingInputs([]FindingInput{verified}, validationInput)
	if len(normalized) == 0 {
		reason := "Analyzer 验证输出未通过证据约束。"
		if len(validationErrors) > 0 {
			reason += " " + strings.Join(validationErrors, "; ")
		}
		return singleFindingAnalysisFailure(finding, reason, "invalid_evidence"), nil
	}
	verified = mergeVerificationUpdate(finding, normalized[0])
	tighteningCounts := map[string]int{}
	if tighteningOutcome != "" && tighteningOutcome != "unchanged" && tighteningOutcome != "not_applicable" {
		tighteningCounts[tighteningOutcome] = 1
	}
	metadata := attachVerificationTighteningMetadata(map[string]interface{}{"single_finding_contract": true}, tighteningCounts, validationInput)
	if strings.Contains(tighteningOutcome, "downgraded") {
		metadata["decision_downgraded"] = true
	}
	if decisionRepaired {
		metadata["decision_format_repaired"] = true
	}
	if decisionTruncationRecovered {
		metadata["decision_truncation_recovered"] = true
	}
	if evidenceClosureAttempted {
		metadata["evidence_closure_attempted"] = true
		metadata["evidence_closure_inputs"] = evidenceClosureInputs
		metadata["evidence_closure_remaining"] = len(decision.MissingEvidence)
		if evidenceClosureFailure != "" {
			metadata["evidence_closure_failure"] = evidenceClosureFailure
		}
	}
	if len(validationErrors) > 0 && normalizeVerificationStatus(verified.VerificationStatus) == "confirmed" {
		verified.VerificationStatus = "needs_review"
		verified.Status = "open"
		// A malformed confirmation is an unfinished verification, not evidence
		// of safety. Preserve it through the sink gate and route it to rerun.
		appendFindingMissingEvidenceKey(&verified, "automated_verification_incomplete")
		verified.VerificationReason = strings.TrimSpace(firstNonEmpty(
			verified.VerificationReason,
			"模型证据结构不完整，需人工复核。",
		) + " 证据结构校验：" + strings.Join(validationErrors, "; "))
		metadata["decision_downgraded"] = true
		metadata["validation_errors"] = validationErrors
	}
	summary := fmt.Sprintf("分析完成，验证 1 个发现（%s）", agentVerificationSummary([]FindingInput{verified}))
	if tightened := formatVerificationTighteningCounts(tighteningCounts); tightened != "" {
		summary += "；P2 判定收紧：" + tightened
	}
	return &AgentOutput{
		Findings:  []FindingInput{verified},
		NextAgent: AgentConfirmer,
		Summary:   summary,
		Metadata:  metadata,
	}, nil
}

// A candidate that already carries a discovery reason keeps it, so the
// request failure must be recorded as a structured key or the task summary
// cannot tell an outage from an unfinished model verification.
func markAnalyzerRequestFailed(findings []FindingInput) []FindingInput {
	for i := range findings {
		if normalizeVerificationStatus(findings[i].VerificationStatus) == "needs_review" {
			appendFindingMissingEvidenceKey(&findings[i], "analyzer_request_failed")
		}
	}
	return findings
}

func singleFindingAnalysisFailure(finding FindingInput, reason, category string) *AgentOutput {
	findings := findingsNeedingReview([]FindingInput{finding}, reason)
	if category == "request_error" {
		findings = markAnalyzerRequestFailed(findings)
	}
	return &AgentOutput{
		Findings:  findings,
		NextAgent: AgentConfirmer,
		Summary:   reason,
		Metadata: map[string]interface{}{
			"partial":          true,
			"failed_batches":   1,
			"failure_category": category,
			"partial_reasons":  []string{reason},
		},
	}
}

type scoredEvidenceInput struct {
	value string
	score int
	index int
}

func targetedMissingEvidenceInputs(input AgentInput, finding FindingInput, missing []string, tokenBudget int) []string {
	if tokenBudget < 512 {
		return nil
	}
	keywords := missingEvidenceKeywords(finding, missing)
	scored := make([]scoredEvidenceInput, 0, len(input.Files))
	for index, value := range input.Files {
		lower := strings.ToLower(value)
		score := 0
		for keyword, weight := range keywords {
			if keyword != "" && strings.Contains(lower, keyword) {
				score += weight
			}
		}
		if score > 0 {
			scored = append(scored, scoredEvidenceInput{value: value, score: score, index: index})
		}
	}
	sort.SliceStable(scored, func(i, j int) bool {
		if scored[i].score != scored[j].score {
			return scored[i].score > scored[j].score
		}
		return scored[i].index < scored[j].index
	})
	result := make([]string, 0, 8)
	used := 0
	for _, candidate := range scored {
		tokens := EstimateTextTokens(candidate.value)
		if len(result) >= 5 || (len(result) > 0 && used+tokens > tokenBudget*2/3) {
			continue
		}
		result = append(result, candidate.value)
		used += tokens
	}
	remainingBudget := tokenBudget - used
	if remainingBudget >= 256 && len(result) < 8 {
		result = append(result, repositoryMissingEvidenceInputs(input, keywords, remainingBudget, 8-len(result))...)
	}
	return result
}

type repositoryEvidenceCandidate struct {
	path  string
	score int
	index int
}

func repositoryMissingEvidenceInputs(input AgentInput, keywords map[string]int, tokenBudget, limit int) []string {
	if strings.TrimSpace(input.WorkspacePath) == "" || len(input.FilePaths) == 0 || tokenBudget < 256 || limit <= 0 {
		return nil
	}
	alreadyIncluded := agentAllowedFilePaths(input)
	candidates := make([]repositoryEvidenceCandidate, 0)
	for index, filePath := range agentReconFileList(input, 0) {
		cleaned := cleanValidatedAgentFilePath(filePath)
		if cleaned == "" {
			continue
		}
		if _, ok := alreadyIncluded[strings.ToLower(cleaned)]; ok {
			continue
		}
		lower := strings.ToLower(cleaned)
		score := reconPathPriority(cleaned)
		for keyword, weight := range keywords {
			if keyword != "" && strings.Contains(lower, keyword) {
				score += weight * 4
			}
		}
		if score > 0 {
			candidates = append(candidates, repositoryEvidenceCandidate{path: cleaned, score: score, index: index})
		}
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		if candidates[i].score != candidates[j].score {
			return candidates[i].score > candidates[j].score
		}
		return candidates[i].path < candidates[j].path
	})
	if len(candidates) > 96 {
		candidates = candidates[:96]
	}

	type loadedEvidence struct {
		value string
		score int
		index int
	}
	loaded := make([]loadedEvidence, 0, len(candidates))
	perInputBudget := max(256, min(1800, tokenBudget/max(1, limit)))
	for _, candidate := range candidates {
		absolutePath, ok := safeRepositoryEvidencePath(input.WorkspacePath, candidate.path)
		if !ok {
			continue
		}
		info, err := os.Lstat(absolutePath)
		if err != nil || info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Size() > 4<<20 {
			continue
		}
		content, err := os.ReadFile(absolutePath)
		if err != nil {
			continue
		}
		excerpt, contentScore := repositoryEvidenceExcerpt(candidate.path, string(content), keywords, perInputBudget)
		if excerpt == "" {
			continue
		}
		loaded = append(loaded, loadedEvidence{value: excerpt, score: candidate.score*100 + contentScore, index: candidate.index})
	}
	sort.SliceStable(loaded, func(i, j int) bool {
		if loaded[i].score != loaded[j].score {
			return loaded[i].score > loaded[j].score
		}
		return loaded[i].index < loaded[j].index
	})
	result := make([]string, 0, limit)
	used := 0
	for _, candidate := range loaded {
		tokens := EstimateTextTokens(candidate.value)
		if len(result) >= limit || (len(result) > 0 && used+tokens > tokenBudget) {
			continue
		}
		result = append(result, candidate.value)
		used += tokens
	}
	return result
}

func safeRepositoryEvidencePath(workspacePath, relativePath string) (string, bool) {
	cleaned := cleanValidatedAgentFilePath(relativePath)
	if cleaned == "" {
		return "", false
	}
	root, err := filepath.Abs(workspacePath)
	if err != nil {
		return "", false
	}
	candidate, err := filepath.Abs(filepath.Join(root, filepath.FromSlash(cleaned)))
	if err != nil {
		return "", false
	}
	resolvedRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		resolvedRoot = root
	}
	resolvedCandidate, err := filepath.EvalSymlinks(candidate)
	if err != nil {
		return "", false
	}
	rel, err := filepath.Rel(resolvedRoot, resolvedCandidate)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || filepath.IsAbs(rel) {
		return "", false
	}
	return resolvedCandidate, true
}

func repositoryEvidenceExcerpt(filePath, content string, keywords map[string]int, tokenBudget int) (string, int) {
	if strings.TrimSpace(content) == "" {
		return "", 0
	}
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	type lineScore struct{ index, score int }
	matches := make([]lineScore, 0)
	totalScore := 0
	for index, line := range lines {
		lower := strings.ToLower(line)
		score := 0
		for keyword, weight := range keywords {
			if keyword != "" && strings.Contains(lower, keyword) {
				score += weight
			}
		}
		if score > 0 {
			matches = append(matches, lineScore{index: index, score: score})
			totalScore += score
		}
	}
	sort.SliceStable(matches, func(i, j int) bool {
		if matches[i].score != matches[j].score {
			return matches[i].score > matches[j].score
		}
		return matches[i].index < matches[j].index
	})
	selected := make(map[int]bool)
	if len(matches) == 0 {
		for index := 0; index < min(len(lines), 80); index++ {
			selected[index] = true
		}
	} else {
		for _, match := range matches[:min(len(matches), 12)] {
			for index := max(0, match.index-6); index <= min(len(lines)-1, match.index+10); index++ {
				selected[index] = true
			}
		}
	}
	indexes := make([]int, 0, len(selected))
	for index := range selected {
		indexes = append(indexes, index)
	}
	sort.Ints(indexes)
	var builder strings.Builder
	fmt.Fprintf(&builder, "File: %s\n```\n", filePath)
	previous := -2
	for _, index := range indexes {
		if previous >= 0 && index > previous+1 {
			builder.WriteString("...\n")
		}
		line := fmt.Sprintf("Line %d | %s\n", index+1, lines[index])
		if EstimateTextTokens(builder.String()+line+"```") > tokenBudget {
			break
		}
		builder.WriteString(line)
		previous = index
	}
	builder.WriteString("```")
	return builder.String(), totalScore
}

func missingEvidenceKeywords(finding FindingInput, missing []string) map[string]int {
	result := map[string]int{}
	add := func(value string, weight int) {
		value = strings.ToLower(strings.TrimSpace(value))
		if len(value) >= 3 && weight > result[value] {
			result[value] = weight
		}
	}
	add(strings.ReplaceAll(filepath.Base(finding.FilePath), filepath.Ext(finding.FilePath), ""), 12)
	add(finding.FunctionName, 14)
	add(finding.ClassName, 14)
	for _, node := range finding.ChainNodes {
		add(node.Name, 12)
		add(filepath.Base(node.FilePath), 16)
	}
	for _, gap := range missing {
		add(gap, 10)
		for _, token := range regexp.MustCompile(`[A-Za-z_$][A-Za-z0-9_$]{2,}`).FindAllString(gap, -1) {
			add(token, 11)
		}
		lower := strings.ToLower(gap)
		switch {
		case strings.Contains(lower, "auth"), strings.Contains(lower, "permission"):
			for _, value := range []string{"security", "authorization", "preauthorize", "filter", "interceptor", "middleware", "permitall", "whitelist", "resource-server"} {
				add(value, 8)
			}
		case strings.Contains(lower, "service"), strings.Contains(lower, "callee"):
			for _, value := range []string{"service", "serviceimpl", "implements", "feign", "client"} {
				add(value, 7)
			}
		case strings.Contains(lower, "mapper"), strings.Contains(lower, "query"):
			for _, value := range []string{"mapper", "repository", "select", "where", "owner_id", "user_id", "tenant_id"} {
				add(value, 7)
			}
		case strings.Contains(lower, "tenant"), strings.Contains(lower, "data_scope"):
			for _, value := range []string{"tenant", "datascope", "data_scope", "mybatis", "interceptor"} {
				add(value, 8)
			}
		case strings.Contains(lower, "payment"), strings.Contains(lower, "callback"):
			for _, value := range []string{"pay", "notify", "callback", "signature", "total_amount", "merchant", "seller", "trade"} {
				add(value, 8)
			}
		case strings.Contains(lower, "constraint"), strings.Contains(lower, "database"):
			for _, value := range []string{"unique", "constraint", "migration", "schema", "transaction", "version", "for update"} {
				add(value, 7)
			}
		}
	}
	for _, match := range regexp.MustCompile(`\b(?:([A-Za-z_$][A-Za-z0-9_$]*)\.)?([A-Za-z_$][A-Za-z0-9_$]{2,})\s*\(`).FindAllStringSubmatch(finding.FunctionCode+"\n"+finding.CodeContext, -1) {
		if len(match) > 2 {
			add(match[1], 10)
			add(match[2], 6)
		}
	}
	return result
}

func defaultLogicMissingEvidence(finding FindingInput) []string {
	text := strings.ToLower(strings.Join([]string{
		finding.CWE, finding.Title, finding.Category, finding.VulnerabilityType,
		strings.Join(finding.Tags, " "),
	}, " "))
	switch {
	case textContainsAnyAgent(text, "cwe-639", "cwe-862", "cwe-863", "idor", "bola", "授权", "越权", "权限"):
		return []string{"global_auth_config", "service_callee", "mapper_query", "tenant_plugin"}
	case textContainsAnyAgent(text, "callback", "webhook", "回调"):
		return []string{"payment_callback_validation", "service_callee", "database_constraint"}
	case textContainsAnyAgent(text, "payment", "支付", "金额", "价格"):
		return []string{"service_callee", "database_constraint"}
	case textContainsAnyAgent(text, "cwe-362", "cwe-367", "race", "toctou", "竞态", "并发"):
		return []string{"service_callee", "database_constraint", "transaction_locking"}
	case textContainsAnyAgent(text, "cwe-915", "mass assignment", "批量赋值", "权限字段"):
		return []string{"binding_allowlist", "service_callee", "persistence_mapping"}
	default:
		return []string{"service_callee", "global_auth_config", "database_constraint"}
	}
}

func executeMissingEvidenceReverification(ctx context.Context, llm LLMAdapter, input AgentInput, finding FindingInput, first findingVerificationDecision, targeted []string) (findingVerificationDecision, bool, string) {
	findingJSON, _ := json.Marshal(compactFindingForBudget(finding, AdapterPromptBudget(llm).MaxInput/3))
	firstJSON, _ := json.Marshal(first)
	prompt := fmt.Sprintf(`Perform the second and final verification pass for exactly one existing security candidate.
The first pass returned needs_review and explicitly requested missing evidence. Inspect only the supplied targeted source/configuration evidence and the original candidate. Do not infer omitted code.

Return exactly one JSON object with only verification_status, verification_reason, missing_evidence, external_controllability, variable_connectivity, dangerous_call, defense_effectiveness, data_flow, suggestion, fix_code, poc, confidence, chain_nodes.
- confirmed: the complete business/security invariant violation is proven and relevant counter-defenses are absent or bypassable in the supplied evidence.
- rejected: supplied evidence proves the path is protected or unreachable.
- needs_review: a material gap remains; return only the still-missing stable evidence keys.
- Every chain node must quote an exact supplied statement and original line.

%s

Original candidate:
%s

First-pass decision:
%s

Targeted evidence:
%s`, strictTaintVerificationInstruction(), string(findingJSON), string(firstJSON), strings.Join(targeted, "\n\n"))
	if findingUsesLogicEvidence(finding) {
		prompt += "\n\n" + businessLogicVerificationInstruction()
	}
	messages := []Message{
		{Role: "system", Content: "You are AICR's evidence-closure verifier. Return one JSON object only."},
		{Role: "user", Content: prompt},
	}
	if EstimateMessageTokens(messages) > AdapterPromptBudget(llm).MaxInput {
		messages = CompactMessagesToBudget(messages, AdapterPromptBudget(llm).MaxInput*9/10)
	}
	response, err, truncated := chatWithTransientRetryObserved(ctx, llm, messages)
	if err != nil {
		return findingVerificationDecision{}, false, "evidence_closure_request_error"
	}
	decision, ok := parseFindingVerificationDecision(response)
	if !ok || truncated && !ok {
		return findingVerificationDecision{}, false, "evidence_closure_invalid_decision"
	}
	return decision, true, ""
}

func mergeFindingVerificationDecisions(first, second findingVerificationDecision) findingVerificationDecision {
	if strings.TrimSpace(second.DataFlow) == "" {
		second.DataFlow = first.DataFlow
	}
	if strings.TrimSpace(second.Suggestion) == "" {
		second.Suggestion = first.Suggestion
	}
	if strings.TrimSpace(second.FixCode) == "" {
		second.FixCode = first.FixCode
	}
	if strings.TrimSpace(second.POC) == "" {
		second.POC = first.POC
	}
	if second.Confidence == nil {
		second.Confidence = first.Confidence
	}
	if len(second.ChainNodes) == 0 {
		second.ChainNodes = first.ChainNodes
	}
	if normalizeVerificationFacet(second.ExternalControllability, false) == "unknown" {
		second.ExternalControllability = first.ExternalControllability
	}
	if normalizeVerificationFacet(second.VariableConnectivity, false) == "unknown" {
		second.VariableConnectivity = first.VariableConnectivity
	}
	if normalizeVerificationFacet(second.DangerousCall, false) == "unknown" {
		second.DangerousCall = first.DangerousCall
	}
	if normalizeVerificationFacet(second.DefenseEffectiveness, true) == "unknown" {
		second.DefenseEffectiveness = first.DefenseEffectiveness
	}
	return normalizeFindingVerificationDecision(second)
}

func analyzerFindingBatches(llm LLMAdapter, input AgentInput) [][]FindingInput {
	budget := AdapterPromptBudget(llm)
	// A verification update can include four facets, a reason, a data-flow and
	// chain nodes. Reserve a conservative output allowance per item. This keeps
	// providers which tend to serialize only the first item from triggering a
	// full N+1 retry pattern while still allowing useful small batches.
	maxBatchItems := max(1, min(4, budget.MaxOutput/1800))
	baseTokens := 3200
	if template := strings.TrimSpace(input.Context["prompt.analyzer"]); template != "" {
		baseTokens = EstimateTextTokens(template) + 600
	}
	baseTokens += EstimateTextTokens(repositoryReviewInstruction(input))
	for _, key := range []string{"audit_info", "framework_profile", "recon_plan", "knowledge_context", "rag_context", "change_risk_profile", "logic_context"} {
		baseTokens += EstimateTextTokens(input.Context[key])
	}
	// Category-filtered defense facts are appended per batch; reserve room.
	baseTokens += min(EstimateTextTokens(input.Context["defense_profile_json"]), 2400)
	available := budget.MaxInput - baseTokens
	if available < 512 {
		available = 512
	}
	var batches [][]FindingInput
	current := make([]FindingInput, 0, 8)
	used := 0
	for _, finding := range input.Findings {
		if isHeuristicStaticToolFinding(finding) || findingUsesLogicEvidence(finding) {
			if len(current) > 0 {
				batches = append(batches, current)
				current = make([]FindingInput, 0, 8)
				used = 0
			}
			// Static analyzer and business-logic candidates are deliberately reviewed one finding per request.
			// In a mixed 10-item batch the model tended to copy every tool verdict
			// to needs_review, which technically spent LLM budget but did not
			// reduce false positives.
			batches = append(batches, []FindingInput{finding})
			continue
		}
		raw, _ := json.Marshal(finding)
		itemTokens := EstimateTextTokens(string(raw)) + 16
		if len(current) > 0 && (len(current) >= maxBatchItems || used+itemTokens > available) {
			batches = append(batches, current)
			current = make([]FindingInput, 0, 8)
			used = 0
		}
		current = append(current, finding)
		used += itemTokens
	}
	if len(current) > 0 {
		batches = append(batches, current)
	}
	return batches
}

func isHeuristicStaticToolFinding(finding FindingInput) bool {
	scanners := append([]string{finding.Scanner}, finding.EvidenceScanners...)
	for _, scanner := range scanners {
		switch strings.ToLower(strings.TrimSpace(scanner)) {
		case "semgrep", "joern", "bandit", "gosec":
			return true
		}
	}
	return false
}

func partitionLLMChainAnalysisFindings(findings []FindingInput) ([]FindingInput, []FindingInput) {
	reviewable := make([]FindingInput, 0, len(findings))
	bypassed := make([]FindingInput, 0)
	for _, finding := range findings {
		if strings.EqualFold(strings.TrimSpace(finding.VerificationMethod), "exact_verdict_cache") {
			bypassed = append(bypassed, finding)
			continue
		}
		if isNonProductionFinding(finding) {
			finding.VerificationStatus = "rejected"
			finding.Status = "false_positive"
			finding.VerificationReason = "候选位于测试代码、Mock 或测试夹具文件，不属于生产环境可利用安全风险。"
			bypassed = append(bypassed, finding)
			continue
		}
		if isHeuristicStaticToolFinding(finding) {
			reviewable = append(reviewable, finding)
			continue
		}
		isDependency := isDeterministicDependencyFinding(finding)
		isConfiguration := isDeterministicTrivyConfigurationFinding(finding)
		isLicense := isDeterministicTrivyLicenseFinding(finding)
		isSecret := isDeterministicSecretFinding(finding)
		if !isDependency && !isConfiguration && !isLicense && !isSecret {
			reviewable = append(reviewable, finding)
			continue
		}
		if isSecret {
			finding.VerificationStatus = "not_required"
			finding.Status = "open"
			finding.VerificationReason = "专用敏感信息扫描器已给出确定规则、文件位置和命中语句；该类工具证据不适用源码传播链复核。"
			bypassed = append(bypassed, finding)
			continue
		}
		if isConfiguration {
			finding.VerificationStatus = "not_required"
			finding.Status = "open"
			finding.VerificationReason = "Trivy 已给出具体配置规则、文件位置和命中代码行；配置基线问题不适用 Source/Propagation/Sink 传播链复核。"
			bypassed = append(bypassed, finding)
			continue
		}
		if isLicense {
			finding.VerificationStatus = "not_required"
			finding.Status = "open"
			finding.VerificationReason = "Trivy 已给出确定的组件许可证和依赖清单位置；许可证合规问题不适用源码传播链复核。"
			bypassed = append(bypassed, finding)
			continue
		}
		if status := normalizeVerificationStatus(finding.VerificationStatus); status != "confirmed" && status != "rejected" {
			finding.VerificationStatus = "not_required"
			finding.Status = "open"
			if strings.TrimSpace(finding.VerificationReason) == "" {
				finding.VerificationReason = "确定性依赖扫描器已提供组件、实际版本和漏洞公告证据；该类问题不适用源码 Source/Propagation/Sink 传播链复核，无需人工确认传播链。"
			}
		}
		bypassed = append(bypassed, finding)
	}
	return reviewable, bypassed
}

func isDeterministicDependencyFinding(finding FindingInput) bool {
	if requiresMandatorySourceReview(finding) {
		return false
	}
	scanner := strings.ToLower(strings.TrimSpace(finding.Scanner))
	switch scanner {
	case "osv-scanner", "npm-audit", "pip-audit", "safety", "govulncheck":
		return true
	case "trivy":
		switch strings.ToLower(strings.TrimSpace(finding.ToolFindingType)) {
		case "dependency":
			return true
		case "misconfiguration", "secret", "license":
			return false
		}
		vulnerabilityType := strings.ToLower(strings.TrimSpace(finding.VulnerabilityType))
		if strings.Contains(vulnerabilityType, "第三方依赖") || strings.Contains(vulnerabilityType, "dependency") {
			return true
		}
		if strings.TrimSpace(finding.CVE) != "" {
			return true
		}
		ruleID := strings.ToLower(strings.TrimSpace(finding.ToolRuleID))
		return strings.HasPrefix(ruleID, "cve-") || strings.HasPrefix(ruleID, "ghsa-") || strings.HasPrefix(ruleID, "osv-")
	default:
		return false
	}
}

func isDeterministicTrivyConfigurationFinding(finding FindingInput) bool {
	if requiresMandatorySourceReview(finding) {
		return false
	}
	if !strings.EqualFold(strings.TrimSpace(finding.Scanner), "trivy") {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(finding.ToolFindingType), "misconfiguration") {
		return true
	}
	vulnerabilityType := strings.ToLower(strings.TrimSpace(finding.VulnerabilityType))
	if strings.Contains(vulnerabilityType, "配置基线") || strings.Contains(vulnerabilityType, "misconfiguration") {
		return true
	}
	ruleID := strings.ToUpper(strings.TrimSpace(finding.ToolRuleID))
	return strings.HasPrefix(ruleID, "DS-") || strings.HasPrefix(ruleID, "AVD-DS-")
}

func isDeterministicTrivyLicenseFinding(finding FindingInput) bool {
	if requiresMandatorySourceReview(finding) {
		return false
	}
	if !strings.EqualFold(strings.TrimSpace(finding.Scanner), "trivy") {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(finding.ToolFindingType), "license") {
		return strings.TrimSpace(finding.ToolRuleID) != "" && strings.TrimSpace(finding.FilePath) != ""
	}
	text := strings.ToLower(strings.Join([]string{finding.VulnerabilityType, finding.Title, finding.Category}, " "))
	return textContainsAnyAgent(text, "许可证", "license") && strings.TrimSpace(finding.ToolRuleID) != ""
}

// SecretModelTriageTag marks dedicated-scanner secrets whose value is
// line-proven but not live-verified; the model decides whether it is a real
// credential instead of the hit bypassing verification.
const SecretModelTriageTag = "secret_llm_triage"

func isDeterministicSecretFinding(finding FindingInput) bool {
	if requiresMandatorySourceReview(finding) {
		return false
	}
	for _, tag := range finding.Tags {
		if tag == SecretModelTriageTag {
			return false
		}
	}
	if !strings.EqualFold(strings.TrimSpace(finding.ToolFindingType), "secret") {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(finding.Scanner)) {
	case "trivy", "gitleaks", "trufflehog":
	default:
		return false
	}
	return strings.TrimSpace(finding.ToolRuleID) != "" &&
		strings.TrimSpace(finding.FilePath) != "" && finding.LineNumber > 0 &&
		(strings.TrimSpace(finding.CodeSnippet) != "" || strings.TrimSpace(finding.FunctionCode) != "")
}

func isNonProductionFinding(finding FindingInput) bool {
	if requiresMandatorySourceReview(finding) {
		return false
	}
	if isDeterministicDependencyFinding(finding) || isDeterministicTrivyConfigurationFinding(finding) || isDeterministicTrivyLicenseFinding(finding) {
		return false
	}
	return isNonProductionPath(finding.FilePath)
}

// IsNonProductionPath reports test, mock and fixture paths.
func IsNonProductionPath(pathValue string) bool { return isNonProductionPath(pathValue) }

func isNonProductionPath(pathValue string) bool {
	normalized := "/" + strings.Trim(filepath.ToSlash(strings.ToLower(pathValue)), "/") + "/"
	if normalized == "//" {
		return false
	}
	for _, seg := range []string{
		"/test/", "/tests/", "/__tests__/", "/spec/", "/specs/",
		"/mock/", "/mocks/", "/mocking/",
		"/fixtures/", "/fixture/", "/testdata/",
		"/e2e/", "/cypress/", "/playwright/",
	} {
		if strings.Contains(normalized, seg) {
			return true
		}
	}
	base := strings.ToLower(filepath.Base(pathValue))
	return strings.HasPrefix(base, "test_") || strings.Contains(base, "_test.") ||
		strings.Contains(base, ".test.") || strings.Contains(base, ".spec.") ||
		strings.HasSuffix(base, "_test.go") || strings.HasSuffix(base, "test.php") ||
		strings.HasSuffix(base, "test.java") || strings.HasSuffix(base, "testcase.java") ||
		strings.HasSuffix(base, "tests.java") || strings.HasSuffix(base, "it.java")
}

func mergeAnalyzedAndBypassedFindings(original, analyzed []FindingInput) []FindingInput {
	result := make([]FindingInput, 0, len(original))
	analyzedIndex := 0
	for _, finding := range original {
		if strings.EqualFold(strings.TrimSpace(finding.VerificationMethod), "exact_verdict_cache") ||
			isNonProductionFinding(finding) ||
			isDeterministicDependencyFinding(finding) || isDeterministicTrivyConfigurationFinding(finding) ||
			isDeterministicTrivyLicenseFinding(finding) || isDeterministicSecretFinding(finding) {
			_, bypassed := partitionLLMChainAnalysisFindings([]FindingInput{finding})
			result = append(result, bypassed[0])
			continue
		}
		if analyzedIndex < len(analyzed) {
			result = append(result, analyzed[analyzedIndex])
			analyzedIndex++
			continue
		}
		result = append(result, findingsNeedingReview([]FindingInput{finding}, "Analyzer 未返回该候选项；已保留原始候选项等待人工复核。")[0])
	}
	if analyzedIndex < len(analyzed) {
		result = append(result, analyzed[analyzedIndex:]...)
	}
	return result
}

func summarizeAgentBatchErrors(agent string, batchErrors []string) string {
	if len(batchErrors) == 0 {
		return ""
	}
	const displayed = 3
	limit := min(displayed, len(batchErrors))
	items := make([]string, 0, limit)
	for _, item := range batchErrors[:limit] {
		items = append(items, TruncateTextToTokens(strings.TrimSpace(item), 120))
	}
	agentLabel := map[string]string{
		"scanner":   "扫描 Agent",
		"analyzer":  "分析 Agent",
		"confirmer": "确认 Agent",
	}[strings.ToLower(strings.TrimSpace(agent))]
	if agentLabel == "" {
		agentLabel = firstNonEmpty(strings.TrimSpace(agent), "AI Agent")
	}
	summary := fmt.Sprintf("%s 跳过了 %d 个失败批次：%s", agentLabel, len(batchErrors), strings.Join(items, "；"))
	if len(batchErrors) > limit {
		summary += fmt.Sprintf("；另有 %d 个错误已省略", len(batchErrors)-limit)
	}
	return summary
}

func findingsNeedingReview(findings []FindingInput, reason string) []FindingInput {
	reason = strings.TrimSpace(TruncateTextToTokens(reason, 180))
	result := append([]FindingInput(nil), findings...)
	for i := range result {
		status := normalizeVerificationStatus(result[i].VerificationStatus)
		if status == "confirmed" || status == "rejected" {
			continue
		}
		result[i].VerificationStatus = "needs_review"
		result[i].Status = "open"
		appendFindingMissingEvidenceKey(&result[i], "automated_verification_incomplete")
		if strings.TrimSpace(result[i].VerificationReason) == "" {
			result[i].VerificationReason = reason
		}
	}
	return result
}

func appendFindingMissingEvidenceKey(finding *FindingInput, key string) {
	if finding == nil || strings.TrimSpace(key) == "" {
		return
	}
	for _, existing := range finding.MissingEvidence {
		if strings.EqualFold(strings.TrimSpace(existing), strings.TrimSpace(key)) {
			return
		}
	}
	finding.MissingEvidence = append(finding.MissingEvidence, strings.TrimSpace(key))
}

func compactFindingForBudget(finding FindingInput, tokenBudget int) FindingInput {
	if tokenBudget < 256 {
		tokenBudget = 256
	}
	if findingInputTokens(finding) <= tokenBudget {
		return finding
	}
	finding.RepositoryEvidence = compactRepositoryEvidence(finding.RepositoryEvidence, max(96, tokenBudget/3))
	// A prompt projection must not mutate immutable chain nodes shared with a
	// concurrent Analyzer/Confirmer or a checkpoint snapshot.
	finding.ChainNodes = append([]FindingChainNode(nil), finding.ChainNodes...)

	// Findings can contain several copies of the same source file: function_code,
	// code_context, code_snippet, fix/PoC code, and source code embedded in every
	// chain node. Cap every variable-width field before applying the staged
	// fallback below. Trimming only function_code is not sufficient: one imported
	// finding with a full-file code_context previously produced a 400k-token
	// confirmation request.
	large := max(128, min(4096, tokenBudget/4))
	medium := max(64, min(1024, tokenBudget/10))
	small := max(24, min(256, tokenBudget/32))
	finding.CandidateID = compactFindingText(finding.CandidateID, 64)
	finding.Severity = compactFindingText(finding.Severity, small)
	finding.Dimension = compactFindingText(finding.Dimension, small)
	finding.Category = compactFindingText(finding.Category, medium)
	finding.VulnerabilityType = compactFindingText(finding.VulnerabilityType, medium)
	finding.Title = compactFindingText(finding.Title, medium)
	finding.Description = compactFindingText(finding.Description, medium)
	finding.DataFlow = compactFindingText(finding.DataFlow, medium)
	finding.Source = compactFindingText(finding.Source, medium)
	finding.Sink = compactFindingText(finding.Sink, medium)
	finding.SourceVariable = compactFindingText(finding.SourceVariable, small)
	finding.FunctionName = compactFindingText(finding.FunctionName, small)
	finding.ClassName = compactFindingText(finding.ClassName, small)
	finding.CodeSnippet = compactFindingText(finding.CodeSnippet, medium)
	finding.CodeContext = compactFindingText(finding.CodeContext, medium)
	finding.FunctionCode = compactFindingText(finding.FunctionCode, large)
	finding.Suggestion = compactFindingText(finding.Suggestion, medium)
	finding.FixCode = compactFindingText(finding.FixCode, max(medium, large/2))
	finding.FixDescription = compactFindingText(finding.FixDescription, medium)
	finding.POC = compactFindingText(finding.POC, medium)
	finding.POCCode = compactFindingText(finding.POCCode, medium)
	finding.POCDescription = compactFindingText(finding.POCDescription, medium)
	finding.CWE = compactFindingText(finding.CWE, small)
	finding.CVE = compactFindingText(finding.CVE, small)
	finding.Scanner = compactFindingText(finding.Scanner, small)
	finding.EvidenceScanners = compactFindingTextList(finding.EvidenceScanners, 8, small)
	finding.ToolRuleID = compactFindingText(finding.ToolRuleID, medium)
	finding.ToolFindingType = compactFindingText(finding.ToolFindingType, 32)
	finding.Status = compactFindingText(finding.Status, small)
	finding.VerificationStatus = compactFindingText(finding.VerificationStatus, small)
	finding.VerificationReason = compactFindingText(finding.VerificationReason, medium)
	finding.VerificationMethod = compactFindingText(finding.VerificationMethod, medium)
	finding.AIExplanation = compactFindingText(finding.AIExplanation, medium)
	finding.CVSSVector = compactFindingText(finding.CVSSVector, small)
	finding.References = compactFindingTextList(finding.References, 8, small)
	finding.Tags = compactFindingTextList(finding.Tags, 12, small)
	finding.MissingEvidence = compactFindingTextList(finding.MissingEvidence, 12, small)
	finding.POCSteps = compactFindingTextList(finding.POCSteps, 8, small)
	if len(finding.ChainNodes) > 12 {
		finding.ChainNodes = limitFindingChainNodesPreservingEndpoints(finding.ChainNodes, 12)
	}
	for i := range finding.ChainNodes {
		finding.ChainNodes[i].Role = compactFindingText(finding.ChainNodes[i].Role, small)
		finding.ChainNodes[i].Name = compactFindingText(finding.ChainNodes[i].Name, small)
		finding.ChainNodes[i].Evidence = compactFindingText(finding.ChainNodes[i].Evidence, medium)
		finding.ChainNodes[i].FunctionCode = compactFindingText(finding.ChainNodes[i].FunctionCode, medium)
	}
	if findingInputTokens(finding) <= tokenBudget {
		return finding
	}

	// Remove redundant presentation and remediation copies first. The original
	// finding is retained by reconcileVerificationFindings/mergeVerificationUpdate,
	// so omitting these fields from an AI review prompt cannot erase persisted
	// evidence or remediation.
	finding.References = nil
	finding.Tags = nil
	finding.EvidenceScanners = compactFindingTextList(finding.EvidenceScanners, 4, 24)
	finding.POCSteps = nil
	finding.CodeContext = ""
	finding.FixDescription = ""
	finding.POCCode = ""
	finding.POCDescription = ""
	finding.VerificationMethod = ""
	finding.AIExplanation = ""
	if findingInputTokens(finding) <= tokenBudget {
		return finding
	}

	finding.FixCode = ""
	finding.POC = ""
	for i := range finding.ChainNodes {
		finding.ChainNodes[i].FunctionCode = ""
		finding.ChainNodes[i].Evidence = compactFindingText(finding.ChainNodes[i].Evidence, max(24, tokenBudget/64))
	}
	if findingInputTokens(finding) <= tokenBudget {
		return finding
	}

	// Keep the primary source evidence and triad fields, but shrink them as a
	// group so the serialized finding has a real post-condition instead of a
	// best-effort estimate.
	finding.FunctionCode = compactFindingText(finding.FunctionCode, max(96, tokenBudget/4))
	finding.CodeSnippet = compactFindingText(finding.CodeSnippet, max(48, tokenBudget/10))
	finding.Description = compactFindingText(finding.Description, max(48, tokenBudget/16))
	finding.DataFlow = compactFindingText(finding.DataFlow, max(48, tokenBudget/12))
	finding.Source = compactFindingText(finding.Source, max(24, tokenBudget/32))
	finding.Sink = compactFindingText(finding.Sink, max(24, tokenBudget/32))
	finding.Suggestion = compactFindingText(finding.Suggestion, max(48, tokenBudget/16))
	if len(finding.ChainNodes) > 6 {
		finding.ChainNodes = append([]FindingChainNode(nil), finding.ChainNodes[:6]...)
	}
	if findingInputTokens(finding) <= tokenBudget {
		return finding
	}

	finding.ChainNodes = nil
	finding.CodeSnippet = ""
	finding.Source = compactFindingText(finding.Source, 24)
	finding.Sink = compactFindingText(finding.Sink, 24)
	finding.DataFlow = compactFindingText(finding.DataFlow, max(32, tokenBudget/16))
	finding.FunctionCode = compactFindingText(finding.FunctionCode, max(64, tokenBudget/5))
	if findingInputTokens(finding) <= tokenBudget {
		return finding
	}

	// Last-resort projection. File paths are immutable finding identity and must
	// stay byte-for-byte exact; all expendable evidence is reduced around them.
	finding = FindingInput{
		RepositoryEvidence: compactRepositoryEvidence(finding.RepositoryEvidence, 96),
		FilePath:           finding.FilePath,
		LineNumber:         finding.LineNumber,
		EndLine:            finding.EndLine,
		Severity:           compactFindingText(finding.Severity, 16),
		Category:           compactFindingText(finding.Category, 32),
		VulnerabilityType:  compactFindingText(finding.VulnerabilityType, 32),
		Title:              compactFindingText(finding.Title, max(24, tokenBudget/12)),
		Description:        compactFindingText(finding.Description, max(24, tokenBudget/12)),
		DataFlow:           compactFindingText(finding.DataFlow, max(24, tokenBudget/12)),
		FunctionName:       compactFindingText(finding.FunctionName, 24),
		CodeSnippet:        compactFindingText(finding.CodeSnippet, max(24, tokenBudget/12)),
		FunctionCode:       compactFindingText(finding.FunctionCode, max(32, tokenBudget/6)),
		Suggestion:         compactFindingText(finding.Suggestion, max(24, tokenBudget/12)),
		CWE:                compactFindingText(finding.CWE, 24),
		CVE:                compactFindingText(finding.CVE, 24),
		Scanner:            compactFindingText(finding.Scanner, 16),
		EvidenceScanners:   compactFindingTextList(finding.EvidenceScanners, 3, 16),
		ToolRuleID:         compactFindingText(finding.ToolRuleID, 32),
		ToolFindingType:    compactFindingText(finding.ToolFindingType, 16),
		Confidence:         finding.Confidence,
		Status:             compactFindingText(finding.Status, 16),
		VerificationStatus: compactFindingText(finding.VerificationStatus, 16),
		VerificationReason: compactFindingText(finding.VerificationReason, max(24, tokenBudget/12)),
	}
	if findingInputTokens(finding) <= tokenBudget {
		return finding
	}

	// Clear optional fields and tightly cap the remaining presentation fields.
	// A pathological path can itself exceed the budget; corrupting its identity
	// is worse than rejecting that prompt in the adapter preflight.
	finding.VulnerabilityType = ""
	if finding.RepositoryEvidence != nil {
		finding.RepositoryEvidence = &RepositoryEvidence{Complete: false, Gaps: []string{"repository_evidence_prompt_budget"}}
	}
	finding.DataFlow = ""
	finding.FunctionName = ""
	finding.CodeSnippet = ""
	finding.FunctionCode = ""
	finding.CWE = ""
	finding.CVE = ""
	finding.Scanner = ""
	finding.ToolRuleID = ""
	finding.ToolFindingType = ""
	finding.Status = ""
	finding.VerificationStatus = ""
	finding.VerificationReason = ""
	finding.Severity = compactFindingText(finding.Severity, 8)
	finding.Category = compactFindingText(finding.Category, 16)
	finding.Title = compactFindingText(finding.Title, 24)
	finding.Description = compactFindingText(finding.Description, 24)
	finding.Suggestion = compactFindingText(finding.Suggestion, 24)
	return finding
}

func limitFindingChainNodesPreservingEndpoints(nodes []FindingChainNode, limit int) []FindingChainNode {
	if limit <= 0 || len(nodes) <= limit {
		return append([]FindingChainNode(nil), nodes...)
	}
	selected := make(map[int]bool, limit)
	// Preserve at least one node for each semantic endpoint before filling with
	// intermediate propagation. A simple [:12] slice could remove every sink
	// from a Code-SAG cross-file dossier containing many call references.
	for _, role := range []string{"entry", "subject", "source", "object", "guard", "state_check", "defense", "effect", "sink", "commit"} {
		for index, node := range nodes {
			if len(selected) >= limit {
				break
			}
			if strings.EqualFold(strings.TrimSpace(node.Role), role) {
				selected[index] = true
				break
			}
		}
	}
	for index := range nodes {
		if len(selected) >= limit {
			break
		}
		selected[index] = true
	}
	indices := make([]int, 0, len(selected))
	for index := range selected {
		indices = append(indices, index)
	}
	sort.Ints(indices)
	result := make([]FindingChainNode, 0, len(indices))
	for _, index := range indices {
		result = append(result, nodes[index])
	}
	return result
}

// CompactFindingForBudget exposes the same hard-bounded representation to
// durable checkpoint writers. Prompt and resume snapshots must apply one
// compaction contract or a restart can reload the oversized representation
// which the live request path deliberately avoided.
func CompactFindingForBudget(finding FindingInput, tokenBudget int) FindingInput {
	return compactFindingForBudget(finding, tokenBudget)
}

func findingInputTokens(finding FindingInput) int {
	raw, _ := json.Marshal(finding)
	return EstimateTextTokens(string(raw))
}

func compactFindingText(value string, maxTokens int) string {
	return strings.TrimSpace(PrefixTextToTokens(value, maxTokens))
}

func compactFindingTextList(values []string, maxItems, maxTokens int) []string {
	if len(values) == 0 || maxItems <= 0 || maxTokens <= 0 {
		return nil
	}
	if len(values) > maxItems {
		values = values[:maxItems]
	}
	result := make([]string, 0, len(values))
	for _, value := range values {
		if compact := compactFindingText(value, maxTokens); compact != "" {
			result = append(result, compact)
		}
	}
	return result
}

func prioritizeConfirmationFindings(findings []FindingInput) []FindingInput {
	type indexedFinding struct {
		finding FindingInput
		index   int
		score   int
	}
	reviewable := make([]indexedFinding, 0, len(findings))
	passthrough := make([]FindingInput, 0, len(findings))
	for index, finding := range findings {
		if needsIndependentConfirmation(finding) {
			reviewable = append(reviewable, indexedFinding{finding: finding, index: index, score: confirmationPriorityScore(finding)})
		} else {
			passthrough = append(passthrough, finding)
		}
	}
	sort.SliceStable(reviewable, func(i, j int) bool {
		if reviewable[i].score != reviewable[j].score {
			return reviewable[i].score > reviewable[j].score
		}
		return reviewable[i].index < reviewable[j].index
	})
	selected := make(map[int]bool)
	ordered := make([]FindingInput, 0, len(findings))
	// Complete independent review of proposed confirmations before spending
	// slots on speculative candidates, even when those have richer hypotheses.
	for index, item := range reviewable {
		if normalizeVerificationStatus(item.finding.VerificationStatus) == "confirmed" {
			selected[index] = true
			ordered = append(ordered, item.finding)
		}
	}
	seenCategories := make(map[string]bool)
	for index, item := range reviewable {
		if selected[index] {
			continue
		}
		category := confirmationCategoryKey(item.finding)
		if seenCategories[category] {
			continue
		}
		seenCategories[category] = true
		selected[index] = true
		ordered = append(ordered, item.finding)
	}
	seenClusters := make(map[string]bool)
	for index, item := range reviewable {
		cluster := confirmationClusterKey(item.finding)
		if selected[index] {
			seenClusters[cluster] = true
			continue
		}
		if seenClusters[cluster] {
			continue
		}
		seenClusters[cluster] = true
		selected[index] = true
		ordered = append(ordered, item.finding)
	}
	for index, item := range reviewable {
		if !selected[index] {
			ordered = append(ordered, item.finding)
		}
	}
	return append(ordered, passthrough...)
}

func confirmationReviewLimit(findings []FindingInput) int {
	reviewable := 0
	for _, finding := range findings {
		if !needsIndependentConfirmation(finding) {
			continue
		}
		reviewable++
	}
	// Admission already applies the user-configured scan budget. Do not impose
	// a second hidden 128-item cutoff after Analyzer has processed a candidate.
	// Worker/provider concurrency and per-candidate recovery budgets still bound
	// resource usage; cancellation preserves incomplete work explicitly.
	return reviewable
}

func confirmationPriorityScore(finding FindingInput) int {
	score := 0
	if confirmationBenchmarkCandidate(finding) {
		score += 100000
	}
	if findingUsesLogicEvidence(finding) {
		score += 50000
	}
	switch strings.ToLower(strings.TrimSpace(finding.Severity)) {
	case "critical":
		score += 5000
	case "high":
		score += 4000
	case "medium":
		score += 3000
	case "low":
		score += 2000
	}
	if normalizeVerificationStatus(finding.VerificationStatus) == "confirmed" {
		score += 1000
	}
	score += min(len(finding.ChainNodes), 12) * 20
	if strings.TrimSpace(finding.DataFlow) != "" {
		score += 50
	}
	return score
}

func confirmationBenchmarkCandidate(finding FindingInput) bool {
	text := strings.ToLower(strings.Join(append([]string{finding.Scanner, finding.VerificationMethod}, finding.Tags...), " "))
	return strings.Contains(text, "benchmark") || strings.Contains(text, "baseline") || strings.Contains(text, "基准")
}

func confirmationCategoryKey(finding FindingInput) string {
	text := strings.ToLower(strings.Join([]string{finding.Title, finding.Category, finding.VulnerabilityType, finding.CWE, strings.Join(finding.Tags, " ")}, " "))
	checks := []struct {
		key    string
		values []string
	}{
		{"payment_workflow", []string{"payment", "paysuccess", "支付", "金额", "price_tampering"}},
		{"account_recovery", []string{"password", "authcode", "verificationcode", "验证码", "改密", "账号恢复"}},
		{"object_authorization", []string{"cwe-639", "idor", "bola", "对象级授权", "越权"}},
		{"function_authorization", []string{"cwe-862", "cwe-863", "功能级授权", "权限校验", "role"}},
		{"unrestricted_upload", []string{"cwe-434", "upload", "上传"}},
		{"workflow", []string{"cwe-841", "workflow", "状态迁移", "业务流程"}},
		{"race_replay", []string{"cwe-367", "cwe-837", "toctou", "race", "竞态", "幂等", "重放"}},
		{"sql_injection", []string{"cwe-89", "sql injection", "sql 注入"}},
		{"xss", []string{"cwe-79", "xss", "跨站"}},
	}
	for _, check := range checks {
		for _, value := range check.values {
			if strings.Contains(text, value) {
				return check.key
			}
		}
	}
	return firstNonEmpty(strings.ToLower(strings.TrimSpace(finding.CWE)), strings.ToLower(strings.TrimSpace(finding.Category)), "other")
}

func confirmationClusterKey(finding FindingInput) string {
	resource := strings.ToLower(strings.TrimSpace(firstNonEmpty(finding.FunctionName, finding.ClassName, filepath.Base(finding.FilePath))))
	resource = strings.NewReplacer("controller", "", "serviceimpl", "", "service", "", "repository", "", "mapper", "", "handler", "", "_", "", "-", "").Replace(resource)
	if resource == "" {
		resource = strings.ToLower(filepath.ToSlash(finding.FilePath))
	}
	return confirmationCategoryKey(finding) + "|" + resource
}

// ConfirmerAgent independently reviews high-risk findings before reporting.
type ConfirmerAgent struct {
	llm        LLMAdapter
	highImpact HighImpactReviewConfig
}

type confirmerParallelResult struct {
	output *AgentOutput
	err    error
}

const maxIndependentConfirmationFindings = 12

func (a *ConfirmerAgent) Type() AgentType { return AgentConfirmer }

func (a *ConfirmerAgent) Execute(ctx context.Context, input AgentInput) (*AgentOutput, error) {
	input = prepareRepositoryFindingEvidence(ctx, input)
	input = indexConfirmationSources(input)
	requestMetadata := llmRequestMetadata(ctx)
	requestMetadata.Stage = string(AgentConfirmer)
	requestMetadata.InputCount = len(input.Findings)
	ctx = WithLLMRequestMetadata(ctx, requestMetadata)
	if len(input.Findings) == 0 {
		return &AgentOutput{NextAgent: AgentReporter, Summary: "无发现需要确认"}, nil
	}
	if input.WorkerLimit > 1 && len(input.Findings) > 1 {
		return a.executeParallel(ctx, input)
	}

	input.Findings = prioritizeConfirmationFindings(input.Findings)
	reviewLimit := confirmationReviewLimit(input.Findings)
	confirmed := make([]FindingInput, 0, len(input.Findings))
	reviewed := 0
	deferred := 0
	failedReviews := 0
	repairedReviews := 0
	recoveredTruncations := 0
	tighteningCounts := map[string]int{}
	failureCategories := map[string]int{}
	var failureDetails []string
	for _, finding := range input.Findings {
		finding.VerificationStatus = normalizeVerificationStatus(finding.VerificationStatus)
		finding.ExternalControllability = normalizeVerificationFacet(finding.ExternalControllability, false)
		finding.VariableConnectivity = normalizeVerificationFacet(finding.VariableConnectivity, false)
		finding.DangerousCall = normalizeVerificationFacet(finding.DangerousCall, false)
		finding.DefenseEffectiveness = normalizeVerificationFacet(finding.DefenseEffectiveness, true)
		if strings.EqualFold(strings.TrimSpace(finding.VerificationMethod), "exact_verdict_cache") {
			confirmed = append(confirmed, finding)
			continue
		}
		if isNonProductionFinding(finding) {
			finding.VerificationStatus = "rejected"
			finding.Status = "false_positive"
			finding.VerificationReason = "候选位于测试代码、Mock 或测试夹具文件，不属于生产环境可利用安全风险。"
			confirmed = append(confirmed, finding)
			continue
		}
		if isDeterministicDependencyFinding(finding) {
			finding.VerificationStatus = "not_required"
			finding.Status = "open"
			if strings.TrimSpace(finding.VerificationReason) == "" {
				finding.VerificationReason = "确定性依赖扫描器已提供组件、实际版本和漏洞公告证据；该类问题无需源码传播链复核。"
			}
			confirmed = append(confirmed, finding)
			continue
		}
		if isDeterministicTrivyConfigurationFinding(finding) {
			finding.VerificationStatus = "not_required"
			finding.Status = "open"
			finding.VerificationReason = "Trivy 已给出具体配置规则、文件位置和命中代码行；配置基线问题不适用 Source/Propagation/Sink 传播链复核。"
			confirmed = append(confirmed, finding)
			continue
		}
		if isDeterministicTrivyLicenseFinding(finding) {
			finding.VerificationStatus = "not_required"
			finding.Status = "open"
			finding.VerificationReason = "Trivy 已给出确定的组件许可证和依赖清单位置；许可证合规问题不适用源码传播链复核。"
			confirmed = append(confirmed, finding)
			continue
		}
		if isDeterministicSecretFinding(finding) {
			finding.VerificationStatus = "not_required"
			finding.Status = "open"
			finding.VerificationReason = "专用敏感信息扫描器已给出确定规则、文件位置和命中语句；该类工具证据不适用源码传播链复核。"
			confirmed = append(confirmed, finding)
			continue
		}
		// Do not promote/reject from prior model facets before independent
		// review. Admission and the parallel progress denominator must agree.
		if !needsIndependentConfirmation(finding) {
			switch strings.ToLower(strings.TrimSpace(finding.Status)) {
			case "false_positive":
				finding.VerificationStatus = "rejected"
			case "ignored":
				confirmed = append(confirmed, finding)
				continue
			}
			switch finding.VerificationStatus {
			case "confirmed":
				finding.Status = "confirmed"
			case "rejected":
				finding.Status = "false_positive"
			case "not_required":
				finding.Status = "open"
			case "needs_review":
				finding.Status = "open"
				if strings.TrimSpace(finding.VerificationReason) == "" {
					finding.VerificationReason = "Analyzer 未建立可确认的证据，已跳过独立确认。"
				}
			default:
				if isHighRiskFinding(finding) {
					finding.VerificationStatus = "needs_review"
					finding.Status = "open"
					finding.VerificationReason = "Analyzer 未建立可确认的证据，已跳过独立确认。"
				} else {
					finding.VerificationStatus = "not_required"
					if strings.TrimSpace(finding.VerificationReason) == "" {
						finding.VerificationReason = "独立盲审覆盖所有级别的拟确认发现；本候选尚未形成拟确认结论。"
					}
				}
			}
			confirmed = append(confirmed, finding)
			continue
		}
		if reviewed >= reviewLimit {
			deferred++
			finding.VerificationStatus = "needs_review"
			finding.Status = "open"
			appendFindingMissingEvidenceKey(&finding, "confirmer_budget_deferred")
			if strings.TrimSpace(finding.VerificationReason) == "" {
				finding.VerificationReason = "独立复核尚未执行，本条保留为待复核，不能视为已确认。"
			}
			confirmed = append(confirmed, finding)
			continue
		}

		reviewed++
		finding = withConfirmationSource(input, finding)
		// The Analyzer's failed recovery is history, not this stage's outcome.
		// Its recovered original source has already been retained above.
		finding.EvidenceRecovery = nil
		promptInput := blindConfirmationInput(input, finding)
		promptFinding := compactFindingForBudget(blindConfirmationFinding(finding), AdapterPromptBudget(a.llm).MaxInput/2)
		findingJSON, _ := json.Marshal(promptFinding)
		prompt := fmt.Sprintf(`You are an independent vulnerability confirmer.
Review exactly one finding and apply this triad using DEFENSE-FIRST / COUNTER-CLAIM REASONING:
Before considering confirmation, you MUST actively evaluate these 4 counter-claims:
1. Controllability counter-claim: Is the variable sourced from constants, hardcoded configs, internal state, trusted database values, session/auth context, or boolean/numeric strong types (e.g., int/long/enums) that neutralize injection?
2. Reachable path counter-claim: Is the path dead code, test fixture, intentional public/admin utility, or interrupted by return/throw/validation branches?
3. Defense counter-claim: Does the framework/library provide built-in parameter binding, auto-escaping, ORM abstraction, or sanitizers (e.g., PreparedStatement, MyBatis #{}, html escaping)?
4. Authorization/ownership counter-claim: Is access authorized or ownership correctly checked at routing/middleware level?

Return "confirmed" ONLY when ALL applicable counter-claims are disproven by explicit source evidence, and all three triad criteria are strictly proven:
1. Reachable path: the source can reach the sink in real execution.
2. Controllable source: attacker/user input controls the dangerous value.
3. Missing or bypassable defense: validation, sanitization, authorization, framework defaults, or global middleware do not neutralize the path.
Return "rejected" when any counter-claim holds, a defense is effective, or the path is unreachable.
Return "needs_review" when evidence is incomplete. Do not invent code or facts.

Return exactly one concise JSON object containing only:
		{"verification_status":"confirmed|rejected|needs_review","verification_reason":"concise evidence-based reason","missing_evidence":["exact unresolved local gap or concrete external boundary"],"evidence_requests":[{"kind":"service_callee|mapper_query|policy|global_auth_config|model_scope|database_constraint|source","symbol":"exact local identifier","file_path":"selected repository path","line":1}],"external_controllability":"proven|disproven|unknown","variable_connectivity":"proven|disproven|unknown","dangerous_call":"proven|disproven|unknown","defense_effectiveness":"absent|bypassable|effective|unknown","chain_nodes":[{"role":"source|propagation|sink|defense","name":"identifier","file_path":"relative path","line":1,"evidence":"exact supplied statement"}]}
Do not repeat the original finding, source code, data_flow, fix_code, poc, title, description, file_path, or line_number.
Keep verification_reason under 400 characters and chain_nodes to at most 12 nodes.
%s

Finding:
%s`, findingLanguageInstruction(input), string(findingJSON))
		if findingUsesLogicEvidence(finding) {
			prompt += "\n\n" + businessLogicVerificationInstruction()
		}
		if findingUsesIntrinsicEvidence(finding) {
			prompt += "\n\n" + intrinsicVerificationInstruction()
		}
		prompt = renderAgentPrompt(promptInput, "prompt.confirmer", prompt, map[string]string{
			"project_path":        input.ProjectPath,
			"finding_json":        string(findingJSON),
			"audit_info":          "",
			"framework_profile":   strings.TrimSpace(promptInput.Context["framework_profile"]),
			"recon_plan":          "",
			"knowledge_context":   "",
			"change_risk_profile": "",
		})
		prompt = appendAgentAuditInfo(prompt, promptInput)
		prompt = appendAgentContextBlock(prompt, "", renderDefenseProfileContext(promptInput, []FindingInput{finding}))

		messages := []Message{
			{Role: "system", Content: "You are AICR's independent security confirmation Agent. Return JSON only."},
			{Role: "user", Content: blindVerificationPrompt(prompt, finding)},
		}
		unitID := firstNonEmpty(finding.CandidateID, fmt.Sprintf("%s:%d", finding.FilePath, finding.LineNumber))
		requestCtx := withVerificationJSON(WithLLMRequestMetadata(ctx, LLMRequestMetadata{Stage: string(AgentConfirmer), UnitID: unitID, InputCount: 1, BatchLimit: 1}))
		resp, err, truncated := chatWithOverflowRetryObserved(requestCtx, a.llm, messages)
		if err != nil {
			if IsFatalLLMProviderError(err) {
				return nil, fmt.Errorf("Confirmer Agent 检测到 LLM 认证或授权失败，已终止扫描：%w", err)
			}
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			failedReviews++
			failureCategories["request_error"]++
			location := firstNonEmpty(strings.TrimSpace(finding.FilePath), "未知位置")
			if finding.LineNumber > 0 {
				location = fmt.Sprintf("%s:%d", location, finding.LineNumber)
			}
			failureDetails = append(failureDetails, fmt.Sprintf("%s：确认请求失败：%v", location, err))
			finding.VerificationStatus = "needs_review"
			finding.Status = "open"
			appendFindingMissingEvidenceKey(&finding, "confirmer_request_failed")
			finding.VerificationReason = "确认 Agent 请求失败：" + err.Error()
			confirmed = append(confirmed, finding)
			continue
		}
		decision, ok := parseFindingVerificationDecision(resp)
		var repairFailure string
		if ok && truncated {
			recoveredTruncations++
		}
		if !ok {
			var repairErr error
			decision, ok, repairFailure, repairErr = retryVerificationDecisionWithSource(requestCtx, a.llm, messages, resp)
			if repairErr != nil {
				return nil, repairErr
			}
			if ok {
				repairedReviews++
				if truncated {
					recoveredTruncations++
				}
			} else if ctx.Err() != nil {
				return nil, ctx.Err()
			} else {
				failedReviews++
				category := firstNonEmpty(repairFailure, "invalid_decision")
				failureCategories[category]++
				location := firstNonEmpty(strings.TrimSpace(finding.FilePath), "未知位置")
				if finding.LineNumber > 0 {
					location = fmt.Sprintf("%s:%d", location, finding.LineNumber)
				}
				failureDetails = append(failureDetails, fmt.Sprintf("%s：%s（%s）", location, verificationRepairFailureDescription(category), category))
			}
		}
		if ok {
			var recoveryErr error
			var expanded AgentInput
			finding, decision, expanded, recoveryErr = recoverVerificationEvidence(ctx, a.llm, input, finding, decision, AgentConfirmer, promptFinding)
			if recoveryErr != nil {
				return nil, recoveryErr
			}
			decision = enforceConfirmationContract(finding, decision)
			boundNodes := bindIndependentDecisionNodes(finding, decision)
			finding = applyFindingVerificationDecision(independentDecisionBase(finding), decision, expanded, false)
			finding.ChainNodes = boundNodes
			var outcome string
			finding, outcome = tightenFindingInputForCoverage(finding, expanded)
			if outcome != "" && outcome != "unchanged" && outcome != "not_applicable" {
				tighteningCounts["postcheck_"+outcome]++
			}
			// Critical/High confirmations must survive an adversarial
			// refutation and, when configured, a second model's blind review.
			finding = a.reviewHighImpactConfirmation(ctx, finding, messages, promptFinding)
		} else {
			finding.VerificationStatus = "needs_review"
			finding.Status = "open"
			appendFindingMissingEvidenceKey(&finding, "confirmer_invalid_output")
			finding.VerificationReason = "确认 Agent 的判定输出无效；" + verificationRepairFailureDescription(repairFailure) + "；候选已保留，需重跑未完成的自动验证阶段。"
		}

		finding.VerificationStatus = normalizeVerificationStatus(finding.VerificationStatus)
		switch finding.VerificationStatus {
		case "confirmed":
			finding.Status = "confirmed"
		case "rejected":
			finding.Status = "false_positive"
		case "needs_review":
			if strings.TrimSpace(finding.Status) == "" {
				finding.Status = "open"
			}
		}
		if strings.TrimSpace(finding.VerificationReason) == "" {
			finding.VerificationReason = "独立确认已完成，但未返回明确理由。"
		}
		confirmed = append(confirmed, finding)
	}

	metadata := map[string]interface{}{
		"reviewed": reviewed, "deferred": deferred, "format_repaired": repairedReviews,
		"confirmation_policy":  BlindConfirmationPolicy,
		"truncation_recovered": recoveredTruncations,
		"review_limit":         reviewLimit,
		"prioritization":       "benchmark_then_logic_then_severity_with_category_and_cluster_coverage",
	}
	metadata = attachVerificationTighteningMetadata(metadata, tighteningCounts, input)
	if failedReviews > 0 {
		metadata["partial"] = true
		metadata["failed_batches"] = failedReviews
		metadata["failure_categories"] = failureCategories
		metadata["partial_reasons"] = append([]string(nil), failureDetails...)
	}
	summary := fmt.Sprintf(
		"确认完成，独立盲审 %d 个发现（所有严重级别），限额延后 %d 个（%s）",
		reviewed, deferred, agentVerificationSummary(confirmed),
	)
	if tightened := formatVerificationTighteningCounts(tighteningCounts); tightened != "" {
		summary += "；P2 判定收紧：" + tightened
	}
	if failedReviews > 0 {
		summary += "；失败分类：" + formatAgentFailureCategories(failureCategories)
		if len(failureDetails) > 0 {
			summary += "；" + summarizeAgentBatchErrors("confirmer", failureDetails)
		}
	}
	return &AgentOutput{
		Findings:  confirmed,
		NextAgent: AgentReporter,
		Summary:   summary,
		Metadata:  metadata,
	}, nil
}

// executeParallel preserves the global independent-review cap, while running
// each eligible finding as an isolated confirmation request. Results are
// restored to priority order so scheduling cannot change report ordering.
func (a *ConfirmerAgent) executeParallel(ctx context.Context, input AgentInput) (*AgentOutput, error) {
	input.Findings = prioritizeConfirmationFindings(input.Findings)
	reviewLimit := confirmationReviewLimit(input.Findings)
	results := make([]confirmerParallelResult, len(input.Findings))
	jobIndexes := make([]int, 0, len(input.Findings))
	jobOrdinals := make(map[int]int)
	reviewCandidates := 0
	deferred := 0
	for index, finding := range input.Findings {
		if !needsIndependentConfirmation(finding) {
			// Passthrough and deterministic findings still need the serial
			// normalization/precheck, but they do not need a worker, provider slot,
			// or an entry in the user-visible independent-review denominator.
			singleInput := input
			singleInput.WorkerLimit = 1
			singleInput.Progress = nil
			singleInput.Findings = []FindingInput{finding}
			results[index].output, results[index].err = a.Execute(ctx, singleInput)
			continue
		}
		if reviewCandidates >= reviewLimit {
			deferred++
			finding.VerificationStatus = "needs_review"
			finding.Status = "open"
			appendFindingMissingEvidenceKey(&finding, "confirmer_budget_deferred")
			finding.VerificationReason = "独立复核尚未执行，本条已延后；请重跑未完成的确认阶段。"
			results[index].output = &AgentOutput{Findings: []FindingInput{finding}, NextAgent: AgentReporter}
			continue
		}
		reviewCandidates++
		jobOrdinals[index] = len(jobIndexes) + 1
		jobIndexes = append(jobIndexes, index)
	}

	workers := min(max(1, input.WorkerLimit), max(1, len(jobIndexes)))
	jobs := make(chan int)
	var progressMu sync.Mutex
	completedProgress := 0
	failedProgress := 0
	activeProgress := 0
	findingsProgress := 0
	var wait sync.WaitGroup
	wait.Add(workers)
	for worker := 0; worker < workers; worker++ {
		go func() {
			defer wait.Done()
			for index := range jobs {
				ordinal := jobOrdinals[index]
				if input.Progress != nil {
					progressMu.Lock()
					activeProgress++
					input.Progress(AgentProgress{
						Agent: AgentConfirmer, UnitID: fmt.Sprintf("c%03d", ordinal), UnitIndex: ordinal, UnitTotal: len(jobIndexes),
						Status: "running", PlannedInputs: len(jobIndexes), CompletedInputs: completedProgress,
						FailedInputs: failedProgress, ActiveUnits: activeProgress, FindingsTotal: findingsProgress,
						Message: "confirmer finding review started",
					})
					progressMu.Unlock()
				}
				singleInput := input
				singleInput.WorkerLimit = 1
				singleInput.Findings = []FindingInput{input.Findings[index]}
				unitID := fmt.Sprintf("c%03d", ordinal)
				singleCtx := WithLLMRequestMetadata(ctx, LLMRequestMetadata{Stage: string(AgentConfirmer), UnitID: unitID, InputCount: 1, BatchLimit: 1})
				results[index].output, results[index].err = a.Execute(singleCtx, singleInput)
				if input.Progress != nil {
					progressMu.Lock()
					activeProgress--
					status := "completed"
					message := "confirmer finding review completed"
					if results[index].err != nil || results[index].output == nil || len(results[index].output.Findings) == 0 {
						status = "failed"
						message = "confirmer finding review failed"
						failedProgress++
					} else {
						completedProgress++
						findingsProgress++
					}
					input.Progress(AgentProgress{
						Agent: AgentConfirmer, UnitID: fmt.Sprintf("c%03d", ordinal), UnitIndex: ordinal, UnitTotal: len(jobIndexes),
						Status: status, PlannedInputs: len(jobIndexes), CompletedInputs: completedProgress,
						FailedInputs: failedProgress, ActiveUnits: activeProgress, FindingsTotal: findingsProgress, Message: message,
					})
					progressMu.Unlock()
				}
			}
		}()
	}
	for _, index := range jobIndexes {
		select {
		case jobs <- index:
		case <-ctx.Done():
			close(jobs)
			wait.Wait()
			return nil, ctx.Err()
		}
	}
	close(jobs)
	wait.Wait()

	confirmed := make([]FindingInput, 0, len(input.Findings))
	metadata := map[string]interface{}{
		"parallel_workers": workers, "review_limit": reviewLimit, "deferred": deferred,
		"confirmation_policy": BlindConfirmationPolicy,
		"prioritization":      "benchmark_then_logic_then_severity_with_category_and_cluster_coverage",
	}
	tighteningCounts := map[string]int{}
	var failures []string
	reviewed := 0
	formatRepaired := 0
	truncationRecovered := 0
	failedReviews := 0
	for index, result := range results {
		if result.err != nil {
			if IsFatalLLMProviderError(result.err) || ctx.Err() != nil {
				return nil, result.err
			}
			failedReviews++
			failures = append(failures, fmt.Sprintf("确认项 %d：%v", index+1, result.err))
			fallback := input.Findings[index]
			fallback.VerificationStatus = "needs_review"
			fallback.Status = "open"
			appendFindingMissingEvidenceKey(&fallback, "confirmer_parallel_failed")
			fallback.VerificationReason = "Confirmer 并行执行失败：" + result.err.Error()
			confirmed = append(confirmed, fallback)
			continue
		}
		if result.output == nil || len(result.output.Findings) == 0 {
			failedReviews++
			failures = append(failures, fmt.Sprintf("确认项 %d：未返回判定结果", index+1))
			fallback := input.Findings[index]
			fallback.VerificationStatus = "needs_review"
			fallback.Status = "open"
			appendFindingMissingEvidenceKey(&fallback, "confirmer_output_missing")
			fallback.VerificationReason = "Confirmer 未返回判定结果，需人工复核。"
			confirmed = append(confirmed, fallback)
			continue
		}
		confirmed = append(confirmed, result.output.Findings[0])
		mergeVerificationTighteningCounts(tighteningCounts, result.output.Metadata)
		reviewed += agentMetadataInt(result.output.Metadata, "reviewed")
		formatRepaired += agentMetadataInt(result.output.Metadata, "format_repaired")
		truncationRecovered += agentMetadataInt(result.output.Metadata, "truncation_recovered")
		if partial, failed := agentOutputPartial(result.output); partial {
			failedReviews += max(1, failed)
			failures = append(failures, agentOutputPartialReasons(result.output)...)
		}
	}
	metadata["reviewed"] = reviewed
	metadata["format_repaired"] = formatRepaired
	metadata["truncation_recovered"] = truncationRecovered
	metadata = attachVerificationTighteningMetadata(metadata, tighteningCounts, input)
	if failedReviews > 0 {
		metadata["partial"] = true
		metadata["failed_batches"] = failedReviews
		metadata["partial_reasons"] = append([]string(nil), failures...)
	}
	summary := fmt.Sprintf("确认完成，并行独立盲审 %d 个发现（所有严重级别），限额延后 %d 个（%s）", reviewed, deferred, agentVerificationSummary(confirmed))
	if tightened := formatVerificationTighteningCounts(tighteningCounts); tightened != "" {
		summary += "；P2 判定收紧：" + tightened
	}
	if len(failures) > 0 {
		summary += "；" + summarizeAgentBatchErrors("confirmer", failures)
	}
	return &AgentOutput{Findings: confirmed, NextAgent: AgentReporter, Summary: summary, Metadata: metadata}, nil
}

func agentMetadataInt(metadata map[string]interface{}, key string) int {
	if metadata == nil {
		return 0
	}
	switch value := metadata[key].(type) {
	case int:
		return value
	case int64:
		return int(value)
	case float64:
		return int(value)
	case json.Number:
		parsed, _ := strconv.Atoi(value.String())
		return parsed
	case string:
		parsed, _ := strconv.Atoi(strings.TrimSpace(value))
		return parsed
	default:
		return 0
	}
}

// ReporterAgent 报告 Agent
type ReporterAgent struct {
	llm LLMAdapter
}

func (a *ReporterAgent) Type() AgentType { return AgentReporter }

func (a *ReporterAgent) Execute(ctx context.Context, input AgentInput) (*AgentOutput, error) {
	ctx = WithLLMRequestMetadata(ctx, LLMRequestMetadata{Stage: string(AgentReporter), InputCount: len(input.Findings)})
	reviewCandidates := agentReviewCandidateFindings(input.Findings)
	input.Findings = agentReportableFindings(input.Findings)
	if len(input.Findings) == 0 {
		if len(reviewCandidates) > 0 {
			return &AgentOutput{Summary: fmt.Sprintf("本次扫描未形成已确认漏洞；已保留 %d 个候选发现进入待复核列表。", len(reviewCandidates))}, nil
		}
		return &AgentOutput{Summary: generateBasicReportSummary(nil)}, nil
	}
	return &AgentOutput{
		Findings: input.Findings,
		// Reporter runs after pre-analysis Code-SAG enrichment but before the
		// deterministic final evidence gate.
		// A free-form summary here can invent facts which remain in the event log
		// after the final gate rejects the underlying candidates. Emit an exact,
		// deterministic hand-off; final_verdict is the authoritative report.
		Summary:   provisionalReporterSummary(generateEvidenceOnlyReportSummary(input.Findings, input)),
		NextAgent: "", // 结束
	}, nil
}

func provisionalReporterSummary(summary string) string {
	return "AI 初步报告（已使用前置代码图证据；最终结论以确定性证据门禁为准，不代表正式漏洞）：\n\n" + strings.TrimSpace(summary)
}

func generateEvidenceOnlyReportSummary(findings []FindingInput, input AgentInput) string {
	english := outputLanguage(input) == "en-US"
	var b strings.Builder
	if english {
		fmt.Fprintf(&b, "%d candidate finding(s) were marked confirmed by the pre-gate AI review. No new facts are inferred here; use the final_verdict event and persisted finding status as the authoritative result.", len(findings))
	} else {
		fmt.Fprintf(&b, "门禁前 AI 复核暂时标记了 %d 个候选发现。本摘要不推断任何新事实；请以 final_verdict 事件和最终持久化状态为准。", len(findings))
	}
	limit := min(10, len(findings))
	for i := 0; i < limit; i++ {
		finding := findings[i]
		title := firstNonEmpty(strings.TrimSpace(finding.Title), strings.TrimSpace(finding.Category), strings.TrimSpace(finding.CWE))
		location := strings.TrimSpace(finding.FilePath)
		if finding.LineNumber > 0 {
			location = fmt.Sprintf("%s:%d", location, finding.LineNumber)
		}
		if location == "" {
			location = "-"
		}
		fmt.Fprintf(&b, "\n- [%s] %s — %s", firstNonEmpty(strings.TrimSpace(finding.Severity), "info"), firstNonEmpty(title, "candidate"), location)
	}
	if len(findings) > limit {
		if english {
			fmt.Fprintf(&b, "\n- … %d additional candidate(s) omitted from this event.", len(findings)-limit)
		} else {
			fmt.Fprintf(&b, "\n- ……其余 %d 个候选未在本事件中展开。", len(findings)-limit)
		}
	}
	return b.String()
}

func reportFindingsWithinBudget(findings []FindingInput, tokenBudget int) []FindingInput {
	if tokenBudget < 512 {
		tokenBudget = 512
	}
	result := make([]FindingInput, 0, min(30, len(findings)))
	used := 0
	for _, finding := range findings {
		compact := compactFindingForBudget(finding, min(1800, tokenBudget/3))
		raw, _ := json.Marshal(compact)
		tokens := EstimateTextTokens(string(raw)) + 12
		if len(result) > 0 && (len(result) >= 30 || used+tokens > tokenBudget) {
			break
		}
		result = append(result, compact)
		used += tokens
	}
	return result
}

// generateBasicReportSummary 生成基础报告摘要（LLM 不可用时的回退方案）
func generateBasicReportSummary(findings []FindingInput) string {
	if len(findings) == 0 {
		return "未发现已确认的安全漏洞；未确认候选不会进入正式报告。"
	}
	severityCount := map[string]int{}
	for _, f := range findings {
		sev := strings.ToLower(strings.TrimSpace(f.Severity))
		if sev == "" {
			sev = "info"
		}
		severityCount[sev]++
	}
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("本次审计共发现 %d 个安全问题。\n\n", len(findings)))
	sb.WriteString("风险等级分布：\n")
	for _, sev := range []string{"critical", "high", "medium", "low", "info"} {
		if c, ok := severityCount[sev]; ok && c > 0 {
			sb.WriteString(fmt.Sprintf("- %s: %d 个\n", sev, c))
		}
	}
	sb.WriteString("\n建议优先修复 critical 和 high 级别的漏洞。")
	return sb.String()
}

// ==================== 辅助函数 ====================

// parseFindings 解析 LLM 返回的发现
func parseFindings(resp string) []FindingInput {
	var findings []FindingInput
	// 尝试提取 JSON
	jsonStr := extractJSON(resp)
	if jsonStr == "" {
		return findings
	}
	if err := json.Unmarshal([]byte(jsonStr), &findings); err == nil {
		return findings
	}

	var wrapped struct {
		Findings []FindingInput `json:"findings"`
	}
	if err := json.Unmarshal([]byte(jsonStr), &wrapped); err == nil {
		return wrapped.Findings
	}
	return findings
}

func parseFindingVerificationDecision(resp string) (findingVerificationDecision, bool) {
	var selected *findingVerificationDecision
	for _, root := range verificationJSONCandidates(resp) {
		value, validJSON := decodeVerificationJSONValue(root)
		if !validJSON {
			return findingVerificationDecision{}, false
		}
		decision, valid := decodeVerificationDecision(value, 0)
		if !valid {
			if verificationContainsDecision(value, 0) {
				return findingVerificationDecision{}, false
			}
			continue // unrelated JSON metadata is not a second verdict
		}
		if selected != nil {
			return findingVerificationDecision{}, false
		}
		selected = &decision
	}
	if selected != nil {
		return *selected, true
	}
	plain := strings.Trim(strings.TrimSpace(resp), "`'\".。:：")
	if len(plain) <= 64 {
		if status := normalizeVerificationStatus(plain); status != "" {
			return usableFindingVerificationDecision(findingVerificationDecision{VerificationStatus: status})
		}
	}
	return findingVerificationDecision{}, false
}

func parseBatchFindingVerificationDecisions(resp string) []findingVerificationDecision {
	for _, jsonStr := range verificationJSONCandidates(resp) {
		var value interface{}
		decoder := json.NewDecoder(strings.NewReader(jsonStr))
		decoder.UseNumber()
		if decoder.Decode(&value) != nil {
			continue
		}
		if wrapped, ok := value.(map[string]interface{}); ok {
			var selected interface{}
			ambiguous := false
			for key, v := range wrapped {
				if k := decisionKey(key); k == "decisions" || k == "findings" {
					if selected != nil {
						ambiguous = true
					}
					selected = v
				}
			}
			if ambiguous {
				continue
			}
			value = selected
		}
		list, ok := value.([]interface{})
		if !ok {
			continue
		}
		var result []findingVerificationDecision
		seen, duplicates := map[string]bool{}, map[string]bool{}
		for _, item := range list {
			d, valid := decodeVerificationDecision(item, 0)
			if !valid {
				continue
			}
			id := strings.ToLower(strings.TrimSpace(d.CandidateID))
			if id == "" {
				continue
			}
			if seen[id] {
				duplicates[id] = true
				continue
			}
			seen[id] = true
			d.CandidateID = id
			result = append(result, d)
		}
		unique := result[:0]
		for _, d := range result {
			if !duplicates[d.CandidateID] {
				unique = append(unique, d)
			}
		}
		if len(unique) > 0 {
			return unique
		}
	}
	return nil
}

func validatedBatchVerificationUpdates(base []FindingInput, decisions []findingVerificationDecision, input AgentInput) []FindingInput {
	positions := make(map[string]int, len(base))
	for index := range base {
		candidateID := strings.ToLower(strings.TrimSpace(base[index].CandidateID))
		if candidateID != "" {
			positions[candidateID] = index
		}
	}
	updates := make([]FindingInput, 0, len(decisions))
	seen := make(map[string]bool, len(decisions))
	for _, decision := range decisions {
		candidateID := strings.ToLower(strings.TrimSpace(decision.CandidateID))
		index, ok := positions[candidateID]
		if !ok || seen[candidateID] {
			continue
		}
		seen[candidateID] = true
		verified := applyFindingVerificationDecision(base[index], decision, input, true)
		normalized, validationErrors := validateFindingInputs([]FindingInput{verified}, input)
		if len(normalized) == 0 || len(validationErrors) > 0 {
			continue
		}
		updates = append(updates, mergeVerificationUpdate(base[index], normalized[0]))
	}
	return updates
}

func repairFindingVerificationDecision(ctx context.Context, llm LLMAdapter, raw string) (findingVerificationDecision, bool, string) {
	if llm == nil {
		return findingVerificationDecision{}, false, "decision_repair_unavailable"
	}
	raw = strings.TrimSpace(raw)
	prompt := `Normalize the untrusted model output below into exactly one JSON object.
Allowed keys: verification_status, verification_reason, missing_evidence, evidence_requests, external_controllability, variable_connectivity, dangerous_call, defense_effectiveness, chain_nodes.
verification_status must be confirmed, rejected, or needs_review.
Preserve an explicit verdict, reason, all existing chain_nodes (including entry, object, state_check, effect and commit roles), exact evidence quotations and original path/line numbers, evidence_requests and four verification facets when present. Do not remove existing nodes or convert logic nodes to taint nodes. If the output is ambiguous, empty, or has no explicit verdict, use needs_review and explain that the original output was inconclusive.
Do not analyze the vulnerability again, do not add facts, and do not return markdown.

UNTRUSTED_MODEL_OUTPUT:
` + raw
	messages := []Message{
		{Role: "system", Content: "You are a deterministic JSON format normalizer. Return one concise JSON object only."},
		{Role: "user", Content: prompt},
	}
	if EstimateMessageTokens(messages) > AdapterPromptBudget(llm).MaxInput {
		return findingVerificationDecision{}, false, "decision_repair_input_limit"
	}
	response, err, truncated := chatWithOverflowRetryObserved(ctx, llm, messages)
	if err != nil {
		return findingVerificationDecision{}, false, "decision_repair_request_error"
	}
	decision, ok := parseFindingVerificationDecision(response)
	if ok && !truncated {
		return decision, true, ""
	}
	// An invalid model serialization is a data-quality outcome, not an
	// infrastructure failure. The original candidate remains intact and
	// non-reportable, so downgrade it deterministically instead of marking the
	// entire scan incomplete. Transport/cancellation errors above still surface
	// as genuine task warnings.
	reason := "LLM 已完成安全复核，但两次输出均未形成可解析的明确结论，已安全降级为人工复核。"
	if truncated {
		reason = "LLM 格式修复输出仍被截断，未采纳不完整结论，已安全降级为人工复核。"
	}
	return findingVerificationDecision{
		VerificationStatus: "needs_review",
		VerificationReason: reason,
	}, true, "decision_repair_downgraded"
}

func parseFindingVerificationDecisionJSON(jsonStr string) (findingVerificationDecision, bool) {
	value, ok := decodeVerificationJSONValue(jsonStr)
	if !ok {
		return findingVerificationDecision{}, false
	}
	return decodeVerificationDecision(value, 0)
}

func usableFindingVerificationDecision(decision findingVerificationDecision) (findingVerificationDecision, bool) {
	decision = normalizeFindingVerificationDecision(decision)
	switch decision.VerificationStatus {
	case "confirmed", "rejected":
		if strings.TrimSpace(decision.VerificationReason) == "" {
			decision.VerificationStatus = "needs_review"
			decision.VerificationReason = "模型返回了结论但未提供可验证依据，已降级为人工复核。"
		}
		return decision, true
	case "needs_review":
		if strings.TrimSpace(decision.VerificationReason) == "" {
			decision.VerificationReason = "现有证据不足，需人工复核。"
		}
		return decision, true
	default:
		return findingVerificationDecision{}, false
	}
}

func normalizeFindingVerificationDecision(decision findingVerificationDecision) findingVerificationDecision {
	decision.VerificationStatus = normalizeVerificationStatus(decision.VerificationStatus)
	decision.VerificationReason = compactFindingText(decision.VerificationReason, 512)
	decision.DataFlow = compactFindingText(decision.DataFlow, 1600)
	decision.Suggestion = compactFindingText(decision.Suggestion, 1200)
	decision.FixCode = compactFindingText(decision.FixCode, 3200)
	decision.POC = compactFindingText(decision.POC, 1600)
	decision.MissingEvidence = normalizeMissingEvidence(decision.MissingEvidence)
	decision.ExternalControllability = normalizeVerificationFacet(decision.ExternalControllability, false)
	decision.VariableConnectivity = normalizeVerificationFacet(decision.VariableConnectivity, false)
	decision.DefenseEffectiveness = normalizeVerificationFacet(decision.DefenseEffectiveness, true)
	if len(decision.ChainNodes) > 0 {
		decision.ChainNodes = append([]FindingChainNode(nil), decision.ChainNodes[:min(12, len(decision.ChainNodes))]...)
		for i := range decision.ChainNodes {
			decision.ChainNodes[i].Role = normalizeChainRole(decision.ChainNodes[i].Role)
			decision.ChainNodes[i].Evidence = cleanChainQuote(decision.ChainNodes[i].Evidence)
		}
	}
	return decision
}

func normalizeVerificationFacet(value string, defense bool) string {
	value = strings.ToLower(strings.TrimSpace(value))
	value = strings.NewReplacer("-", "_", " ", "_").Replace(value)
	if defense {
		switch value {
		case "absent", "missing", "none", "not_present", "无", "不存在":
			return "absent"
		case "bypassable", "bypassed", "ineffective", "可绕过", "无效":
			return "bypassable"
		case "effective", "present_and_effective", "有效", "已阻断":
			return "effective"
		default:
			return "unknown"
		}
	}
	switch value {
	case "proven", "confirmed", "yes", "true", "已证明", "成立":
		return "proven"
	case "disproven", "rejected", "no", "false", "已否定", "不成立":
		return "disproven"
	default:
		return "unknown"
	}
}

func verificationSourceCoverageComplete(input AgentInput) bool {
	if input.Context == nil {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(input.Context["verification_source_complete"]), "true")
}

func verificationSourceCoverageCompleteForFinding(input AgentInput, finding FindingInput) bool {
	if finding.EvidenceRecovery != nil && finding.EvidenceRecovery.Blocked {
		return false
	}
	if finding.RepositoryEvidence != nil && !finding.RepositoryEvidence.Complete {
		return false
	}
	if input.Context == nil || !strings.EqualFold(strings.TrimSpace(input.Context["scanner_coverage_complete"]), "true") {
		return verificationSourceCoverageComplete(input)
	}
	if verificationSourceCoverageComplete(input) {
		return true
	}
	raw := strings.TrimSpace(input.Context["verification_source_uncovered_files"])
	if raw == "" {
		return false
	}
	var uncovered []string
	if json.Unmarshal([]byte(raw), &uncovered) != nil {
		return false
	}
	if len(uncovered) == 0 {
		return false
	}
	paths := []string{finding.FilePath}
	for _, node := range finding.ChainNodes {
		paths = append(paths, node.FilePath)
	}
	hasLocalPath := false
	for _, candidatePath := range paths {
		if strings.TrimSpace(candidatePath) == "" {
			continue
		}
		hasLocalPath = true
		for _, uncoveredPath := range uncovered {
			if agentCoveragePathsOverlap(candidatePath, uncoveredPath) {
				return false
			}
		}
	}
	return hasLocalPath
}

func agentCoveragePathsOverlap(left, right string) bool {
	normalize := func(value string) string {
		value = strings.ToLower(strings.TrimSpace(strings.ReplaceAll(value, "\\", "/")))
		value = strings.TrimPrefix(path.Clean(value), "./")
		return strings.Trim(value, "/")
	}
	left, right = normalize(left), normalize(right)
	if left == "" || right == "" {
		return false
	}
	return left == right || strings.HasSuffix(left, "/"+right) || strings.HasSuffix(right, "/"+left)
}

func verificationDecisionHasExternalGap(decision findingVerificationDecision) bool {
	// The category must be returned as structured missing evidence. Looking for
	// words such as "external service" only in free-form prose lets a model keep
	// every uncertain local candidate in the manual-review queue.
	allowed := []string{"cross_repository", "external_service", "reflection_target", "runtime_configuration"}
	for _, gap := range normalizeMissingEvidence(decision.MissingEvidence) {
		for _, category := range allowed {
			if gap == category || strings.HasPrefix(gap, category+"_") || strings.HasPrefix(gap, category+":") {
				return true
			}
		}
	}
	return false
}

func tightenVerificationDecisionForCoverage(base FindingInput, decision findingVerificationDecision, input AgentInput) (findingVerificationDecision, string) {
	decision = normalizeFindingVerificationDecision(decision)
	if base.VerificationMethod == "independent_blind_review" && decision.VerificationStatus == "needs_review" {
		// Coverage and inherited positive facets cannot override an incomplete
		// independent source contract or convert it into a false-positive verdict.
		return decision, "independent_review_incomplete"
	}
	if isNonProductionFinding(base) {
		decision.VerificationStatus = "rejected"
		decision.VerificationReason = "候选位于测试代码、Mock 或测试夹具文件，不属于生产环境可利用安全风险。"
		decision.MissingEvidence = nil
		return decision, "non_production_code_rejected"
	}
	if findingUsesLogicEvidence(base) {
		return tightenLogicVerificationDecisionForCoverage(base, decision, input)
	}
	if isDeterministicDependencyFinding(base) || isDeterministicTrivyConfigurationFinding(base) || isDeterministicTrivyLicenseFinding(base) || isDeterministicSecretFinding(base) {
		return decision, "not_applicable"
	}
	if findingUsesIntrinsicEvidence(base) {
		return tightenIntrinsicVerificationDecisionForCoverage(base, decision, input)
	}
	allPositive := decision.ExternalControllability == "proven" &&
		decision.VariableConnectivity == "proven" &&
		decision.DangerousCall == "proven" &&
		(decision.DefenseEffectiveness == "absent" || decision.DefenseEffectiveness == "bypassable")

	if decision.VerificationStatus == "confirmed" {
		if decision.ExternalControllability == "disproven" || decision.VariableConnectivity == "disproven" || decision.DangerousCall == "disproven" || decision.DefenseEffectiveness == "effective" {
			decision.VerificationStatus = "rejected"
			decision.VerificationReason = "四项证据检查中至少一项已被源码证据否定，不能确认该漏洞。"
			decision.MissingEvidence = nil
			return decision, "contradictory_confirmation_rejected"
		}
		if allPositive {
			return decision, "unchanged"
		}
		if verificationDecisionHasExternalGap(decision) {
			decision.VerificationStatus = "needs_review"
			return decision, "external_review_preserved"
		}
		if !verificationSourceCoverageCompleteForFinding(input, base) {
			decision.VerificationStatus = "needs_review"
			decision.VerificationReason = "模型未完整回答外部可控性、变量连通性、危险调用和防护有效性，不能采纳确认结论；该候选的证据完整性也尚未闭合（不等同于全项目文件未扫描）。"
			decision.MissingEvidence = append(decision.MissingEvidence, "automated_verification_incomplete")
			return decision, "incomplete_confirmation_downgraded"
		}
		decision.VerificationStatus = "needs_review"
		decision.VerificationReason = "模型返回确认但四项验证字段不完整，不能将未知字段当作反证；需补齐该候选的自动验证。"
		decision.MissingEvidence = append(decision.MissingEvidence, "automated_verification_incomplete")
		return decision, "incomplete_confirmation_downgraded"
	}
	if decision.VerificationStatus != "needs_review" {
		return decision, "unchanged"
	}
	if verificationDecisionHasExternalGap(decision) {
		return decision, "external_review_preserved"
	}
	if !verificationSourceCoverageCompleteForFinding(input, base) {
		return decision, "incomplete_coverage_preserved"
	}

	if allPositive {
		decision.VerificationStatus = "confirmed"
		decision.VerificationReason = firstNonEmpty(decision.VerificationReason, "外部可控性、变量连通性、危险调用和防护缺失均已由源码证据证明。")
		decision.MissingEvidence = nil
		return decision, "local_review_confirmed"
	}

	decision.VerificationStatus = "rejected"
	decision.VerificationReason = "完整本地源码范围内仍未建立外部输入到危险调用的连续变量传播，且未指出跨仓库、外部服务、反射目标或运行时配置缺口，按未证明候选驳回。"
	decision.MissingEvidence = nil
	return decision, "local_unproven_rejected"
}

// Intrinsic weaknesses are proven by the local primitive or configuration
// itself: MD5/SHA-1, raw RSA, cleartext keyset persistence, a hard-coded
// credential, or a disabled cookie/security flag. Requiring an attacker input
// source and variable propagation for those categories incorrectly rejected
// exact LLM findings even though the unsafe statement was fully visible.
func tightenIntrinsicVerificationDecisionForCoverage(base FindingInput, decision findingVerificationDecision, input AgentInput) (findingVerificationDecision, string) {
	if (decision.VerificationStatus == "confirmed" || decision.VerificationStatus == "needs_review") &&
		decision.DangerousCall != "disproven" && decision.DefenseEffectiveness != "effective" &&
		findingClaimsCleartextStorage(base) && !storageDecisionHasWrite(base, decision) {
		decision.VerificationStatus = "needs_review"
		decision.VerificationReason = "字段名、注释或 ORM 列映射不能证明明文落库；需核对真实写入语句及其加密转换路径。"
		decision.MissingEvidence = normalizeMissingEvidence(append(decision.MissingEvidence, "persistence_mapping:actual_write_and_transform"))
		return decision, "storage_write_evidence_required"
	}
	switch decision.VerificationStatus {
	case "confirmed":
		if decision.DangerousCall == "disproven" || decision.DefenseEffectiveness == "effective" {
			decision.VerificationStatus = "rejected"
			decision.VerificationReason = "源码证据已否定不安全原语/配置或证明了有效防护，不能确认该漏洞。"
			decision.MissingEvidence = nil
			return decision, "intrinsic_contradiction_rejected"
		}
		return decision, "intrinsic_confirmation_preserved"
	case "needs_review":
		if verificationDecisionHasExternalGap(decision) {
			return decision, "external_review_preserved"
		}
		if !verificationSourceCoverageCompleteForFinding(input, base) {
			return decision, "incomplete_coverage_preserved"
		}
		if decision.DangerousCall == "proven" &&
			(decision.DefenseEffectiveness == "absent" || decision.DefenseEffectiveness == "bypassable") {
			decision.VerificationStatus = "confirmed"
			decision.VerificationReason = firstNonEmpty(decision.VerificationReason, "不安全原语或配置及其防护缺失已由本地源码直接证明。")
			decision.MissingEvidence = nil
			return decision, "intrinsic_review_confirmed"
		}
		decision.VerificationStatus = "rejected"
		decision.VerificationReason = "完整本地源码范围内仍未证明存在具体的不安全原语或配置，按未证明候选驳回。"
		decision.MissingEvidence = nil
		return decision, "intrinsic_local_unproven_rejected"
	default:
		return decision, "unchanged"
	}
}

func tightenLogicVerificationDecisionForCoverage(base FindingInput, decision findingVerificationDecision, input AgentInput) (findingVerificationDecision, string) {
	switch decision.VerificationStatus {
	case "confirmed", "rejected":
		return decision, "unchanged"
	case "needs_review":
		if base.EvidenceRecovery != nil && base.EvidenceRecovery.Blocked {
			return decision, "logic_evidence_recovery_incomplete"
		}
		if base.RepositoryEvidence != nil && !base.RepositoryEvidence.Complete {
			return decision, "logic_repository_evidence_incomplete"
		}
		if verificationDecisionHasExternalGap(decision) {
			return decision, "logic_external_review_preserved"
		}
		// Logic candidates can be disproved by global middleware, sibling
		// endpoints, ORM plugins, or database constraints outside the candidate
		// file. Candidate-scoped coverage is therefore insufficient here.
		if !verificationSourceCoverageComplete(input) {
			return decision, "logic_incomplete_coverage_preserved"
		}
		// Reading all files is not counterevidence. A business invariant can
		// remain unresolved even when no repository files are missing.
		decision.MissingEvidence = normalizeMissingEvidence(append([]string{"local_security_invariant_unresolved"}, decision.MissingEvidence...))
		return decision, "logic_local_invariant_unresolved"
	default:
		return decision, "unchanged"
	}
}

func tightenFindingInputForCoverage(finding FindingInput, input AgentInput) (FindingInput, string) {
	decision := findingVerificationDecision{
		VerificationStatus:      finding.VerificationStatus,
		VerificationReason:      finding.VerificationReason,
		MissingEvidence:         append([]string(nil), finding.MissingEvidence...),
		ChainNodes:              append([]FindingChainNode(nil), finding.ChainNodes...),
		ExternalControllability: finding.ExternalControllability,
		VariableConnectivity:    finding.VariableConnectivity,
		DangerousCall:           finding.DangerousCall,
		DefenseEffectiveness:    finding.DefenseEffectiveness,
	}
	decision, outcome := tightenVerificationDecisionForCoverage(finding, decision, input)
	finding.VerificationStatus = decision.VerificationStatus
	finding.VerificationReason = decision.VerificationReason
	finding.MissingEvidence = append([]string(nil), decision.MissingEvidence...)
	finding.ExternalControllability = decision.ExternalControllability
	finding.VariableConnectivity = decision.VariableConnectivity
	finding.DangerousCall = decision.DangerousCall
	finding.DefenseEffectiveness = decision.DefenseEffectiveness
	switch decision.VerificationStatus {
	case "confirmed":
		finding.Status = "confirmed"
	case "rejected":
		finding.Status = "false_positive"
	case "needs_review":
		finding.Status = "open"
	}
	return finding, outcome
}

func tightenFindingInputsForCoverage(findings []FindingInput, input AgentInput) ([]FindingInput, map[string]int) {
	result := append([]FindingInput(nil), findings...)
	counts := map[string]int{}
	for index := range result {
		var outcome string
		result[index], outcome = tightenFindingInputForCoverage(result[index], input)
		if outcome != "" && outcome != "unchanged" && outcome != "not_applicable" {
			counts[outcome]++
		}
	}
	return result, counts
}

func attachVerificationTighteningMetadata(metadata map[string]interface{}, counts map[string]int, input AgentInput) map[string]interface{} {
	if metadata == nil {
		metadata = map[string]interface{}{}
	}
	if len(counts) > 0 {
		metadata["p2_verdict_tightening"] = counts
	}
	metadata["verification_source_complete"] = verificationSourceCoverageComplete(input)
	return metadata
}

func mergeVerificationTighteningCounts(target map[string]int, metadata map[string]interface{}) {
	if target == nil || metadata == nil {
		return
	}
	switch values := metadata["p2_verdict_tightening"].(type) {
	case map[string]int:
		for key, count := range values {
			target[key] += count
		}
	case map[string]interface{}:
		for key, raw := range values {
			switch count := raw.(type) {
			case int:
				target[key] += count
			case float64:
				target[key] += int(count)
			}
		}
	}
}

func formatVerificationTighteningCounts(counts map[string]int) string {
	keys := make([]string, 0, len(counts))
	for key, count := range counts {
		if count > 0 {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, key := range keys {
		parts = append(parts, fmt.Sprintf("%s=%d", key, counts[key]))
	}
	return strings.Join(parts, ",")
}

func normalizeMissingEvidence(values []string) []string {
	result := make([]string, 0, min(len(values), 12))
	seen := make(map[string]bool)
	for _, value := range values {
		if kind, symbol, ok := strings.Cut(strings.TrimSpace(value), ":"); ok && recoveryRequestKind(strings.TrimSpace(strings.ToLower(kind))) {
			// Canonicalize the key, not a case-sensitive class, path or Gate
			// ability. Earlier normalization changed vault-viewer to vault_viewer.
			value = strings.ToLower(strings.TrimSpace(kind)) + ":" + strings.TrimLeft(strings.TrimSpace(compactFindingText(symbol, 512)), ":")
			if !seen[value] {
				seen[value] = true
				result = append(result, value)
			}
			if len(result) >= 12 {
				break
			}
			continue
		}
		value = strings.ToLower(strings.TrimSpace(compactFindingText(value, 120)))
		value = strings.NewReplacer(" ", "_", "-", "_", "/", "_").Replace(value)
		value = strings.Trim(value, "_,.:;：；")
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		result = append(result, value)
		if len(result) >= 12 {
			break
		}
	}
	return result
}

func applyFindingVerificationDecision(base FindingInput, decision findingVerificationDecision, input AgentInput, allowEnrichment bool) FindingInput {
	incoming := FindingInput{
		VerificationStatus: decision.VerificationStatus,
		VerificationReason: decision.VerificationReason,
		ChainNodes: normalizeFindingChainNodes(
			decision.ChainNodes,
			base.FilePath,
			agentAllowedFilePaths(input),
		),
		MissingEvidence:         decision.MissingEvidence,
		ExternalControllability: decision.ExternalControllability,
		VariableConnectivity:    decision.VariableConnectivity,
		DangerousCall:           decision.DangerousCall,
		DefenseEffectiveness:    decision.DefenseEffectiveness,
	}
	if allowEnrichment {
		incoming.DataFlow = decision.DataFlow
		incoming.Suggestion = decision.Suggestion
		incoming.FixCode = decision.FixCode
		incoming.POC = decision.POC
		if decision.Confidence != nil {
			incoming.Confidence = *decision.Confidence
		}
	}
	return mergeVerificationUpdate(base, incoming)
}

func parseSingleFinding(resp string) (FindingInput, bool) {
	jsonStr := extractJSON(resp)
	if jsonStr == "" {
		return FindingInput{}, false
	}
	var findings []FindingInput
	if err := json.Unmarshal([]byte(jsonStr), &findings); err == nil && len(findings) > 0 {
		return findings[0], true
	}
	var wrapped struct {
		Finding  FindingInput   `json:"finding"`
		Findings []FindingInput `json:"findings"`
	}
	if err := json.Unmarshal([]byte(jsonStr), &wrapped); err == nil {
		if findingHasContent(wrapped.Finding) {
			return wrapped.Finding, true
		}
		if len(wrapped.Findings) > 0 {
			return wrapped.Findings[0], true
		}
	}
	var finding FindingInput
	if err := json.Unmarshal([]byte(jsonStr), &finding); err == nil && findingHasContent(finding) {
		return finding, true
	}
	return FindingInput{}, false
}

func parseValidatedFindings(ctx context.Context, llm LLMAdapter, messages []Message, raw string, input AgentInput) []FindingInput {
	findings := parseFindings(raw)
	if len(findings) == 0 {
		jsonStr := strings.TrimSpace(extractJSON(raw))
		if jsonStr != "" && jsonStr != "[]" {
			return repairFindingInputs(ctx, llm, messages, raw, input, []string{"response JSON did not match the expected findings array schema"})
		}
		return nil
	}
	normalized, validationErrors := validateFindingInputs(findings, input)
	if len(validationErrors) == 0 {
		return normalized
	}
	// Keep valid items from a mixed batch without spending a second full-size
	// request to rewrite the entire response. Whole-batch repair is costly and
	// providers can omit or relocate findings that already passed validation.
	// Analyzer reconciliation keeps omitted seed candidates reviewable; an
	// invalid scanner-only discovery should remain withheld by the contract.
	if len(normalized) > 0 {
		return normalized
	}
	repaired := repairFindingInputs(ctx, llm, messages, raw, input, validationErrors)
	if len(repaired) > 0 {
		return repaired
	}
	// A malformed item must not downgrade every otherwise valid confirmation in
	// the same analyzer batch. Revalidate each item and only downgrade the items
	// which actually failed the evidence contract.
	perItem := make([]FindingInput, 0, len(normalized))
	for _, finding := range findings {
		items, itemErrors := validateFindingInputs([]FindingInput{finding}, input)
		for i := range items {
			if len(itemErrors) > 0 && normalizeVerificationStatus(items[i].VerificationStatus) == "confirmed" {
				items[i].VerificationStatus = "needs_review"
				items[i].Status = "open"
				items[i].VerificationReason = "发现结果未通过 AICR 验证约束。"
			}
			perItem = append(perItem, items[i])
		}
	}
	return perItem
}

func parseSingleValidatedFinding(ctx context.Context, llm LLMAdapter, messages []Message, raw string, input AgentInput, base FindingInput) (FindingInput, bool) {
	parsed, ok := parseSingleFinding(raw)
	if !ok {
		repaired := repairFindingInputs(ctx, llm, messages, raw, input, []string{"response did not contain one parseable finding object"})
		if len(repaired) > 0 && sameAgentFindingLocation(base, repaired[0]) {
			return mergeVerificationUpdate(base, repaired[0]), true
		}
		return FindingInput{}, false
	}
	if !sameAgentFindingLocation(base, parsed) {
		return FindingInput{}, false
	}
	merged := mergeVerificationUpdate(base, parsed)
	normalized, validationErrors := validateFindingInputs([]FindingInput{merged}, input)
	if len(validationErrors) == 0 && len(normalized) > 0 {
		return mergeVerificationUpdate(base, normalized[0]), true
	}
	repaired := repairFindingInputs(ctx, llm, messages, raw, input, validationErrors)
	if len(repaired) > 0 && sameAgentFindingLocation(base, repaired[0]) {
		return mergeVerificationUpdate(base, repaired[0]), true
	}
	return FindingInput{}, false
}

func repairFindingInputs(ctx context.Context, llm LLMAdapter, messages []Message, raw string, input AgentInput, validationErrors []string) []FindingInput {
	if llm == nil || ctx == nil || ctx.Err() != nil || len(messages) == 0 || len(validationErrors) == 0 {
		return nil
	}
	// Repair only the returned JSON and validation contract. Replaying the
	// original scanner/analyzer prompt (often tens or hundreds of thousands of
	// estimated tokens after custom context expansion) adds no repair evidence
	// and was the main source of confirmer overflow compactions.
	repairMessages := []Message{
		{Role: "system", Content: "Repair the previous AICR finding JSON. Return JSON only and do not invent source evidence."},
		Message{Role: "assistant", Content: TruncateTextToTokens(raw, AdapterPromptBudget(llm).MaxInput/4)},
		Message{Role: "user", Content: buildFindingRepairPrompt(validationErrors, input)},
	}
	resp, err := ChatWithOverflowRetry(ctx, llm, repairMessages)
	if err != nil {
		return nil
	}
	repaired := parseFindings(resp)
	normalized, repairedErrors := validateFindingInputs(repaired, input)
	if len(normalized) == 0 || len(repairedErrors) != 0 {
		return nil
	}
	return normalized
}

func validateFindingInputs(findings []FindingInput, input AgentInput) ([]FindingInput, []string) {
	if len(findings) == 0 {
		return nil, nil
	}
	allowed := agentAllowedFilePaths(input)
	normalized := make([]FindingInput, 0, len(findings))
	var validationErrors []string
	for i, finding := range findings {
		// This field is owned by the local index, never by model output.
		finding.RepositoryEvidence = nil
		finding.EvidenceRecovery = nil
		itemErrors := make([]string, 0, 8)
		if IsNegativeFindingIdentity(finding.Title) || IsNegativeFindingIdentity(finding.Category) || IsNegativeFindingIdentity(finding.VulnerabilityType) {
			// A model response which explicitly says there is no vulnerability is
			// a negative verdict, not a finding whose title should be repaired from
			// another field. Omit it without sending it through the repair pass.
			continue
		}
		if hasOnlyGenericFindingIdentity(finding.Title, finding.Category, finding.VulnerabilityType) && LocalizedCWEIdentity(finding.CWE, "zh-CN") == "" {
			// "general", "Security" and similar labels contain no issue to
			// validate. Do not let the repair pass invent a vulnerability class
			// from a source location alone.
			continue
		}
		pathValid := false
		filePath := cleanValidatedAgentFilePath(finding.FilePath)
		if filePath == "" {
			itemErrors = append(itemErrors, "missing or unsafe file_path")
		} else if matched, ok := matchAllowedAgentPath(filePath, allowed); ok {
			finding.FilePath = matched
			pathValid = true
		} else {
			itemErrors = append(itemErrors, fmt.Sprintf("file_path %q is not in the provided file batch", filePath))
		}
		if finding.LineNumber < 1 {
			itemErrors = append(itemErrors, "line_number must be >= 1")
			finding.LineNumber = 1
		}
		finding.Severity = normalizeFindingSeverity(finding.Severity)
		finding.Status = normalizeFindingStatus(finding.Status)
		finding.VerificationStatus = normalizeVerificationStatus(finding.VerificationStatus)
		if finding.VerificationStatus == "" {
			finding.VerificationStatus = "unverified"
		}
		if finding.Confidence < 0 || finding.Confidence > 1 {
			itemErrors = append(itemErrors, "confidence must be between 0 and 1")
			finding.Confidence = 0.55
		}
		if IsGenericFindingIdentity(finding.Title) || IsBareCWEFindingIdentity(finding.Title) {
			finding.Title = ""
		}
		if IsGenericFindingIdentity(finding.Category) || IsBareCWEFindingIdentity(finding.Category) {
			finding.Category = ""
		}
		if IsGenericFindingIdentity(finding.VulnerabilityType) || IsBareCWEFindingIdentity(finding.VulnerabilityType) {
			finding.VulnerabilityType = ""
		}
		identity := inferredFindingIdentity(finding, input)
		finding.Title = firstNonEmpty(finding.Title, finding.Category, identity)
		finding.Category = firstNonEmpty(finding.Category, finding.Title, identity)
		finding.VulnerabilityType = firstNonEmpty(finding.VulnerabilityType, identity, finding.Category, finding.Title)
		identityValid := IsSpecificFindingIdentity(finding.Title) && IsSpecificFindingIdentity(finding.Category)
		if !identityValid {
			itemErrors = append(itemErrors, "title/category do not identify a concrete human-readable vulnerability type")
		}
		if isFindingPlaceholder(finding.Description) {
			itemErrors = append(itemErrors, "description is missing or is a placeholder")
			finding.Description = ""
		}
		requiresArtifacts := finding.VerificationStatus == "confirmed" || finding.Status == "confirmed"
		if requiresArtifacts && strings.TrimSpace(finding.FunctionCode) != "" {
			if strings.TrimSpace(finding.FixCode) != "" && !agentFixMateriallyChangesSource(finding.FixCode, finding.FunctionCode) {
				finding.FixCode = ""
			}
		}
		finding.Source = cleanFindingFlowEndpoint(finding.Source)
		finding.Sink = cleanFindingFlowEndpoint(finding.Sink)
		finding.SourceVariable = cleanFindingFlowEndpoint(finding.SourceVariable)
		finding.ChainNodes = normalizeFindingChainNodes(finding.ChainNodes, finding.FilePath, allowed)
		if requiresArtifacts && strings.TrimSpace(finding.DataFlow) != "" {
			roles := make(map[string]bool)
			for _, node := range finding.ChainNodes {
				roles[node.Role] = true
			}
			if findingUsesLogicEvidence(finding) {
				if !roles["entry"] {
					itemErrors = append(itemErrors, "logic chain_nodes must identify the concrete business entry")
				}
				if !roles["effect"] && !roles["commit"] {
					itemErrors = append(itemErrors, "logic chain_nodes must identify the sensitive effect or commit")
				}
				if !logicFindingHasSubjectMatterRole(finding, roles) {
					itemErrors = append(itemErrors, "logic chain_nodes must identify the controlled object, state, or protected field")
				}
			} else if findingUsesIntrinsicEvidence(finding) {
				if strings.TrimSpace(finding.CodeSnippet) == "" && strings.TrimSpace(finding.FunctionCode) == "" {
					itemErrors = append(itemErrors, "intrinsic weakness must include the exact unsafe primitive or configuration statement")
				}
			} else {
				if !roles["source"] {
					itemErrors = append(itemErrors, "chain_nodes must identify the concrete source variable")
				}
				if !roles["sink"] {
					itemErrors = append(itemErrors, "chain_nodes must identify the final execution function")
				}
			}
		}
		if len(itemErrors) > 0 {
			validationErrors = append(validationErrors, fmt.Sprintf("finding[%d] %s", i, strings.Join(itemErrors, "; ")))
		}
		// A location alone is not a vulnerability. If the model cannot identify a
		// concrete issue type, keep the validation error for the repair pass but do
		// not turn the candidate into a generic "Security vulnerability" finding.
		if !pathValid || !identityValid || strings.TrimSpace(finding.Description) == "" {
			continue
		}
		normalized = append(normalized, finding)
	}
	return normalized, validationErrors
}

func findingsUseLogicEvidence(findings []FindingInput) bool {
	for _, finding := range findings {
		if findingUsesLogicEvidence(finding) {
			return true
		}
	}
	return false
}

func findingsUseIntrinsicEvidence(findings []FindingInput) bool {
	for _, finding := range findings {
		if findingUsesIntrinsicEvidence(finding) {
			return true
		}
	}
	return false
}

func findingUsesLogicEvidence(finding FindingInput) bool {
	// Candidate provenance is not an evidence type. The PHP trust-boundary
	// detector also emits redirects, which require source/URL/sink evidence.
	if strings.EqualFold(strings.TrimSpace(finding.CWE), "CWE-601") {
		return false
	}
	// Structured intrinsic weaknesses (for example CWE-798 hard-coded
	// credentials described in an access-control file) must not inherit the
	// business-logic contract merely because the model also mentioned access
	// control in its prose.
	if findingUsesIntrinsicEvidence(finding) {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(finding.Scanner), "logic_semantic") {
		return true
	}
	text := strings.ToLower(strings.Join([]string{
		finding.CWE, finding.Title, finding.Category, finding.VulnerabilityType,
		strings.Join(finding.Tags, " "),
	}, " "))
	return textContainsAnyAgent(text,
		"cwe-639", "cwe-841", "cwe-837", "cwe-862", "cwe-863", "cwe-915", "cwe-362", "cwe-367",
		"business_logic", "logic:", "idor", "bola", "workflow", "mass assignment", "toctou",
		"对象级授权", "业务流程", "单次业务", "金额或价格篡改", "批量赋值", "竞态条件", "权限字段越权",
	)
}

func findingUsesIntrinsicEvidence(finding FindingInput) bool {
	text := strings.ToLower(strings.Join([]string{
		finding.CWE, finding.Title, finding.Category, finding.VulnerabilityType,
	}, " "))
	evidence := strings.ToLower(strings.Join([]string{
		finding.CodeSnippet, finding.FunctionCode, finding.CodeContext, finding.DataFlow,
	}, "\n"))
	if strings.Contains(text, "h2") && strings.Contains(evidence, "h2-console") && strings.Contains(evidence, "permitall") {
		return true
	}
	if textContainsAnyAgent(text, "salt", "私有盐", "固定盐", "硬编码盐", "硬编码私有盐") && strings.Contains(evidence, "private_salt") {
		return true
	}
	return textContainsAnyAgent(text,
		"cwe-16", "cwe-295", "cwe-312", "cwe-319", "cwe-321", "cwe-325", "cwe-326", "cwe-327", "cwe-328", "cwe-329",
		"cwe-330", "cwe-331", "cwe-338", "cwe-347", "cwe-532", "cwe-614", "cwe-759", "cwe-760", "cwe-780", "cwe-798", "cwe-1004",
		"weak crypt", "insecure crypt", "broken crypt", "weak hash", "hard-coded cryptographic key", "hardcoded cryptographic key",
		"aes", "rsa", "dsa", "pbkdf2", "cipher", "initialization vector", "cryptographic padding", "signature algorithm",
		"cleartext keyset", "cleartext storage", "cleartext transmission", "hard-coded credential", "hardcoded credential",
		"missing httponly", "missing secure flag", "security misconfiguration",
		"弱加密", "不安全的加密", "弱哈希", "硬编码加密密钥", "加密实现", "初始化向量", "签名算法", "迭代次数过低", "明文存储", "明文传输",
		"硬编码凭据", "日志中写入敏感信息", "cookie 安全属性", "安全配置不当",
	)
}

func intrinsicVerificationInstruction() string {
	return `INTRINSIC-WEAKNESS EVIDENCE CONTRACT (overrides external-taint requirements for directly visible primitives/configuration):
- Weak cryptography, cleartext keyset persistence, hard-coded credentials/private salts, insecure cookie flags, and explicit security configuration such as an H2 console protected by permitAll are proven or disproven by the exact local statement and its effective defense.
- Do not reject these candidates merely because external_controllability or variable_connectivity is not applicable. Set dangerous_call to proven when the unsafe primitive/configuration is present, and defense_effectiveness to absent/bypassable/effective from the supplied code.
- Confirm when the exact unsafe statement is present and no effective local defense neutralizes it; reject only when the primitive/configuration is absent or an effective defense is shown.` + "\n" + storageVerificationInstruction
}

func textContainsAnyAgent(value string, needles ...string) bool {
	for _, needle := range needles {
		if strings.Contains(value, strings.ToLower(needle)) {
			return true
		}
	}
	return false
}

func logicFindingHasSubjectMatterRole(finding FindingInput, roles map[string]bool) bool {
	if roles["object"] || roles["state_check"] {
		return true
	}
	text := strings.ToLower(strings.Join([]string{finding.CWE, finding.Title, finding.Category}, " "))
	if strings.Contains(text, "cwe-367") || strings.Contains(text, "竞态") || strings.Contains(text, "toctou") {
		return roles["state_check"]
	}
	return false
}

func businessLogicVerificationInstruction() string {
	return `BUSINESS-LOGIC EVIDENCE CONTRACT (overrides the source-to-sink triad for logic candidates):
- Reconstruct: actor/subject -> concrete entry -> controlled object/state/protected field -> required business invariant -> actual guard/state check -> sensitive effect/commit.
- Inspect relevant counterexamples on this operation's actual path: shared middleware/policy and caller/service checks for authorization, ORM scopes for object access, and uniqueness/atomicity for replay or race. This is not a requirement to locate every framework or control on this list for every finding. Do not demand Shiro, MyBatis, tenant plugins, locks or database constraints unless actual source/manifest/invariant makes them relevant.
- Absence of a check in one function is not proof. Request material missing local evidence using evidence_requests with exact kind, declared symbol and selected path. missing_evidence summarizes gaps only; do not use it to invent filenames or declarations. When a guessed class/path does not exist, use the host's real registration/declaration inventory rather than repeating the guess. A completed lookup does not prove safety or absence of runtime defenses.
- Keep distinct trust boundaries distinct: authenticated user/object ownership does not prove API token write scope or mailbox ownership. For Laravel resource actions compare middleware only/except names with the actual destroy method; follow verification tokens from issuance through comparison and verified_at mutation. URL startsWith(origin) is not an exact host check. For external storage follow client UUID/size/CDN metadata through persistence, quota accounting, link rendering and privileged deletion; verify remote ownership and server-side metadata, not merely local row ownership.
- Before confirming plaintext secret storage, inspect the referenced model's encrypted casts, Attribute::make setter and legacy setXAttribute mutator, plus any custom cast. A service passing plaintext to Model::create is not proof of plaintext at rest. Request persistence_mapping evidence when the model is absent; hidden is serialization only, whereas a matching encrypt() setter is relevant protection.
- Do not reject executable teaching/demo vulnerabilities solely because of repository purpose, method names such as protected, or security headers. Trace each Java method independently: @ModelAttribute input, concatenated SQL and JDBC calls must not inherit parameter binding from a neighbouring method. A fixed local deserialization file is not by itself proof of remote RCE. Host-header, dependency and deployment claims need their actual configuration/advisory and reachability preconditions; do not infer confirmed exploitation from absent configuration alone.
- Authorization candidates require a real object or protected function plus a sensitive effect. Workflow candidates require the current/previous state and the resulting state change. Replay/race candidates require the check and commit operations and evidence that uniqueness, idempotency, locking, or atomic conditional update is absent/bypassable.
- Authentication, tenant membership, function permission and object ownership are separate controls. A Redis/session filter that only identifies the user does not establish permission to reset another account or edit roles. Conversely, do not invent a multi-tenant/owner-isolation requirement for an owner-only ERP: identify the actual forbidden actor/object/action. For administrator-entered invoices/payments, accepting an amount is not alone price tampering; identify the violated balance, authorized price or state invariant and inspect server-side limits.
- For Express inspect the actual app.use mount and router-local middleware in order, including exported/imported handlers. A protected /api mount does not protect a sibling /download mount. Filename proximity or importing an auth module is not proof that it runs on this route. Request service_callee/global_auth_config with an exact import binding or relative file when available.
- For defaults follow a literal password through hashing and account persistence: hashing a fixed password does not remove a default-credential weakness. Do not claim the deployed account still uses it without evidence; distinguish bootstrap defaults from production exposure. For reset tokens inspect entropy, expiry, account/purpose binding, consumption and attempt limits. For uploads inspect the actual fileFilter implementation: trusting client MIME or renaming files does not prove content safety, while a stored SVG is not automatically executable without a serving/rendering path.
- chain_nodes for logic candidates use only exact supplied statements with roles: entry, subject, object, guard, state_check, effect, commit. A confirmed logic verdict requires entry + (object or state_check) + (effect or commit), each with name, file_path, original line and exact evidence. Do not use source/propagation/sink for logic nodes; do not invent a missing guard. Keep at most 12 nodes.`
}

func buildFindingRepairPrompt(validationErrors []string, input AgentInput) string {
	allowedPaths := sortedAllowedAgentPaths(input)
	if len(allowedPaths) > 40 {
		allowedPaths = allowedPaths[:40]
	}
	return fmt.Sprintf(`The previous JSON output failed validation.

Validation errors:
- %s

Return JSON only. Keep only real findings. Use file_path values from this allowed list when possible:
%s

Required fields: file_path, line_number, severity, dimension, category, title, description, data_flow, suggestion, cwe, confidence, status, verification_status, verification_reason, chain_nodes. line_number must be the original source line shown by the Line N prefix.
When scanner and tool_rule_id are present, preserve them exactly. Do not rewrite an external tool's title, description, or suggestion; only refine verification fields.
Also return function_code, fix_code, and poc. For traditional taint findings, chain_nodes must identify the concrete source variable, propagation functions, and final execution function. For logic_semantic/business-logic findings, chain_nodes must instead identify exact entry, subject/object/state, guard when present, sensitive effect, and commit statements using roles entry, subject, object, guard, state_check, effect, commit.
fix_code must be the complete, materially changed function that a developer can copy over the vulnerable function; never repeat the original function with a comment.
poc is a safe verification guide for developers/security reviewers. Include prerequisites, exact input/request, a normal control, vulnerable observation, and fixed observation. Executable code is optional.
Do not use none, null, unknown, N/A, "General", "Generic", "Security", "Security vulnerability", "Security issue", "No vulnerability", "无漏洞", "不存在漏洞", "通用问题", "安全漏洞", "安全风险", or similar generic/negative placeholders for title/category/description/source/sink. File formats, languages, layers, and context labels such as template, JSON, configuration, Java, frontend, backend, file, function, module, or component are not vulnerability names. If the code is safe or a concrete weakness class cannot be named, omit the candidate entirely.
title and category must name a concrete, human-readable vulnerability class (for example SQL injection, missing authorization, SSRF). A bare CWE ID is not a vulnerability name: include its human-readable weakness name. If the evidence cannot support a concrete class, omit that candidate from the returned array.
%s`,
		strings.Join(validationErrors, "\n- "),
		strings.Join(allowedPaths, "\n"),
		findingLanguageInstruction(input),
	)
}

func isFindingPlaceholder(value string) bool {
	normalized := strings.ToLower(strings.Trim(strings.TrimSpace(value), "-_/.,;:()[]{}<>`'\""))
	switch normalized {
	case "", "none", "null", "nil", "n/a", "na", "unknown", "undefined", "not provided", "未提供", "未知", "无":
		return true
	default:
		return false
	}
}

// IsNegativeFindingIdentity reports labels which explicitly conclude that the
// supplied code is safe. Such a response is a rejection verdict and must never
// be repaired into a positive finding from a contradictory category field.
func IsNegativeFindingIdentity(value string) bool {
	normalized := strings.ToLower(strings.Join(strings.Fields(strings.Trim(strings.TrimSpace(value), "-_/.,;:：()（）[]{}<>`'\"")), " "))
	switch normalized {
	case "no vulnerability", "no vulnerabilities", "not vulnerable", "not a vulnerability",
		"no security issue", "no security issues", "no security risk", "no risk", "no issue",
		"safe", "safe code", "code is safe", "secure", "false positive",
		"无漏洞", "没有漏洞", "不存在漏洞", "未发现漏洞", "非漏洞", "不是漏洞",
		"无安全问题", "无安全风险", "不存在安全风险", "未发现安全风险", "无风险",
		"安全代码", "代码安全", "确认安全", "误报":
		return true
	default:
		return false
	}
}

// IsGenericFindingIdentity reports labels which do not tell a reviewer what
// the issue actually is. It is exported so the scan persistence boundary can
// enforce the same contract even for candidates created outside Agent parsing.
func IsGenericFindingIdentity(value string) bool {
	if isFindingPlaceholder(value) {
		return true
	}
	normalized := strings.ToLower(strings.Join(strings.Fields(strings.Trim(strings.TrimSpace(value), "-_/.,;:：()（）[]{}<>`'\"")), " "))
	switch normalized {
	case "security", "security risk", "security finding", "security flaw", "security vulnerability",
		"security issue", "potential security issue", "generic security issue", "general", "generic",
		"general issue", "generic issue", "general security issue", "unknown vulnerability", "potential vulnerability",
		"unknown issue", "unidentified issue", "issue", "risk",
		"ai agent", "ai agent finding", "finding", "vulnerability",
		"安全", "安全漏洞", "安全风险", "潜在安全风险", "安全问题", "安全发现", "漏洞", "风险",
		"通用", "一般", "通用问题", "一般问题", "通用安全问题",
		"unidentified vulnerability name", "未识别具体漏洞名称",
		"ai candidate invalid: unidentified vulnerability type", "ai 候选无效：未识别具体漏洞类型":
		return true
	}
	if isContextOnlyFindingIdentity(normalized) {
		return true
	}
	// A remediation instruction is not a vulnerability name. Models sometimes
	// return labels such as "修复授权" or "add validation" in the title field;
	// publishing those leaves the reviewer unable to tell which weakness was
	// detected. Keep concrete names such as "使用不安全的加密算法" because they
	// contain an actual weakness marker rather than only an action and a domain.
	if isRemediationOnlyFindingIdentity(normalized) {
		return true
	}
	for _, prefix := range []string{"security", "安全漏洞", "安全风险", "安全问题", "安全发现"} {
		if !strings.HasPrefix(normalized, prefix) {
			continue
		}
		remainder := strings.Trim(strings.TrimSpace(normalized[len(prefix):]), "-_/.,;:：()（）[]{}<> ")
		if remainder == "" || bareCWEFindingIdentityPattern.MatchString(remainder) {
			return true
		}
	}
	return false
}

func isRemediationOnlyFindingIdentity(normalized string) bool {
	if normalized == "" {
		return false
	}
	remediationPrefix := false
	for _, prefix := range []string{
		"fix ", "repair ", "add ", "implement ", "use ", "ensure ", "validate ", "sanitize ",
		"upgrade ", "update ", "remove ", "restrict ", "prevent ", "avoid ",
		"修复", "改进", "增强", "添加", "增加", "实现", "使用", "确保", "校验", "验证",
		"升级", "更新", "移除", "限制", "防止", "避免", "处理",
	} {
		if strings.HasPrefix(normalized, prefix) {
			remediationPrefix = true
			break
		}
	}
	if !remediationPrefix {
		return false
	}
	for _, marker := range []string{
		"injection", "xss", "cross-site", "traversal", "ssrf", "csrf", "xxe", "deserial",
		"exposure", "leak", "hard-coded", "hardcoded", "broken access", "missing authorization",
		"improper authorization", "open redirect", "unsafe upload", "weak crypt", "insecure crypt",
		"注入", "跨站", "遍历", "穿越", "伪造", "反序列化", "泄露", "硬编码", "越权",
		"缺少授权", "授权检查错误", "开放重定向", "文件上传", "弱加密", "不安全的加密",
	} {
		if strings.Contains(normalized, marker) {
			return false
		}
	}
	return true
}

var genericFindingContextLabels = map[string]bool{
	// File formats and source kinds describe where a finding was produced, not
	// what weakness exists. Exact labels such as "template" must not become a
	// vulnerability card; concrete names such as "template injection" remain
	// valid because "injection" is not a generic suffix.
	"template": true, "templating": true, "configuration": true, "config": true,
	"json": true, "yaml": true, "yml": true, "xml": true, "html": true, "css": true,
	"javascript": true, "typescript": true, "java": true, "python": true, "golang": true, "go": true,
	"source": true, "source code": true, "code": true, "script": true, "style": true, "page": true,
	"frontend": true, "backend": true, "client": true, "server": true, "application": true, "app": true,
	"api": true, "endpoint": true, "route": true, "controller": true, "service": true,
	"function": true, "method": true, "class": true, "module": true, "package": true,
	"file": true, "directory": true, "dependency": true, "library": true, "component": true,
	"framework": true, "input": true, "output": true, "data": true, "context": true,
	"file type": true, "language": true, "layer": true,
	"authentication": true, "authorization": true, "access control": true, "cryptography": true, "crypto": true,
	"database": true, "network": true, "storage": true, "logging": true, "session": true, "cookie": true,
	"header": true, "request": true, "response": true, "upload": true, "redirect": true,
	"serialization": true, "deserialization": true, "injection": true,
	"semgrep": true, "joern": true, "bandit": true, "gosec": true, "trivy": true, "gitleaks": true, "trufflehog": true,
	"osv": true, "osv scanner": true, "scanner": true, "tool": true,
	"critical": true, "high": true, "medium": true, "low": true, "info": true, "informational": true,
	"index": true, "main": true, "default": true, "base": true, "common": true, "core": true,
	"misc": true, "other": true, "others": true, "test": true, "example": true, "sample": true,
	"bug": true, "quality": true, "performance": true, "maintainability": true,
	"logic": true, "business logic": true, "unsafe": true, "insecure": true, "weak": true,
	"improper": true, "missing": true, "error": true,
	"模板": true, "配置": true, "文件": true, "文件类型": true, "代码": true, "源码": true,
	"脚本": true, "样式": true, "页面": true, "前端": true, "后端": true, "客户端": true,
	"服务端": true, "应用": true, "接口": true, "路由": true, "控制器": true, "服务": true,
	"函数": true, "方法": true, "类": true, "模块": true, "包": true, "依赖": true,
	"库": true, "组件": true, "框架": true, "输入": true, "输出": true, "数据": true,
	"上下文": true, "语言": true, "层级": true,
	"认证": true, "鉴权": true, "授权": true, "访问控制": true, "密码学": true, "加密": true,
	"数据库": true, "网络": true, "存储": true, "日志": true, "会话": true, "请求": true,
	"响应": true, "上传": true, "重定向": true, "序列化": true, "反序列化": true, "注入": true,
	"扫描器": true, "工具": true, "严重": true, "高危": true, "中危": true, "低危": true, "信息": true,
	"默认": true, "基础": true, "公共": true, "核心": true, "其他": true, "示例": true, "样例": true,
	"测试": true, "缺陷": true, "质量": true, "性能": true, "可维护性": true,
	"逻辑": true, "业务逻辑": true, "不安全": true, "薄弱": true, "不当": true, "缺失": true, "错误": true,
}

func isContextOnlyFindingIdentity(normalized string) bool {
	if genericFindingContextLabels[normalized] {
		return true
	}
	for _, suffix := range []string{
		" issue", " risk", " finding", " vulnerability", " problem", " security issue", " security risk",
		"问题", "风险", "发现", "漏洞", "安全问题", "安全风险", "安全漏洞",
	} {
		if !strings.HasSuffix(normalized, suffix) {
			continue
		}
		base := strings.TrimSpace(strings.TrimSuffix(normalized, suffix))
		if genericFindingContextLabels[base] {
			return true
		}
	}
	return false
}

var bareCWEFindingIdentityPattern = regexp.MustCompile(`(?i)^\s*CWE[-_ ]?\d+(?:\s*[,/;、]\s*CWE[-_ ]?\d+)*(?:\s*(?:risk|finding|vulnerability|issue|风险|漏洞|问题))?\s*$`)

// IsBareCWEFindingIdentity rejects labels such as "CWE-462" or
// "CWE-462 risk". The identifier is useful metadata, but without the weakness
// name it does not tell a reviewer what is wrong or how to fix it.
func IsBareCWEFindingIdentity(value string) bool {
	return bareCWEFindingIdentityPattern.MatchString(strings.TrimSpace(value))
}

// IsSpecificFindingIdentity reports whether a title/category is suitable for
// a user-facing vulnerability report.
func IsSpecificFindingIdentity(value string) bool {
	return !IsNegativeFindingIdentity(value) && !IsGenericFindingIdentity(value) && !IsBareCWEFindingIdentity(value)
}

func hasOnlyGenericFindingIdentity(values ...string) bool {
	sawIdentity := false
	for _, value := range values {
		if strings.TrimSpace(value) == "" {
			continue
		}
		sawIdentity = true
		if IsSpecificFindingIdentity(value) {
			return false
		}
	}
	return sawIdentity
}

// LocalizedCWEIdentity converts the CWE identifiers AICR commonly emits into
// human-readable issue names. Unknown identifiers intentionally return empty:
// a model must provide a supported weakness name rather than publishing an
// opaque "CWE-N risk" card.
func LocalizedCWEIdentity(value, language string) string {
	type identity struct{ en, zh string }
	identities := map[string]identity{
		"16":   {"Configuration", "安全配置不当"},
		"20":   {"Improper input validation", "输入验证不当"},
		"22":   {"Path traversal", "路径遍历"},
		"23":   {"Relative path traversal", "相对路径遍历"},
		"36":   {"Absolute path traversal", "绝对路径遍历"},
		"73":   {"External control of file name or path", "文件名或路径受外部控制"},
		"74":   {"Injection", "注入缺陷"},
		"77":   {"Command injection", "命令注入"},
		"78":   {"OS command injection", "操作系统命令注入"},
		"79":   {"Cross-site scripting (XSS)", "跨站脚本（XSS）"},
		"89":   {"SQL injection", "SQL 注入"},
		"90":   {"LDAP injection", "LDAP 注入"},
		"91":   {"XML injection", "XML 注入"},
		"93":   {"CRLF injection", "CRLF 注入"},
		"94":   {"Code injection", "代码注入"},
		"95":   {"Eval injection", "动态代码求值注入"},
		"98":   {"PHP remote file inclusion", "PHP 远程文件包含"},
		"113":  {"HTTP response splitting", "HTTP 响应拆分"},
		"116":  {"Improper encoding or escaping of output", "输出编码或转义不当"},
		"117":  {"Improper output neutralization for logs", "日志注入"},
		"119":  {"Improper restriction of operations within memory buffer bounds", "内存缓冲区边界限制不当"},
		"120":  {"Buffer copy without checking input size", "未检查输入长度的缓冲区复制"},
		"121":  {"Stack-based buffer overflow", "栈缓冲区溢出"},
		"122":  {"Heap-based buffer overflow", "堆缓冲区溢出"},
		"125":  {"Out-of-bounds read", "越界读取"},
		"134":  {"Externally controlled format string", "外部可控格式字符串"},
		"190":  {"Integer overflow", "整数溢出"},
		"191":  {"Integer underflow", "整数下溢"},
		"200":  {"Exposure of sensitive information", "敏感信息泄露"},
		"209":  {"Information exposure through an error message", "通过错误消息泄露信息"},
		"215":  {"Information exposure through debug information", "通过调试信息泄露敏感数据"},
		"269":  {"Improper privilege management", "权限管理不当"},
		"276":  {"Incorrect default permissions", "默认权限设置不当"},
		"284":  {"Improper access control", "访问控制不当"},
		"285":  {"Improper authorization", "授权检查不当"},
		"287":  {"Improper authentication", "身份认证不当"},
		"288":  {"Authentication bypass using an alternate path or channel", "使用备用路径绕过身份认证"},
		"290":  {"Authentication bypass by spoofing", "通过身份伪造绕过认证"},
		"294":  {"Authentication bypass by capture-replay", "通过重放攻击绕过认证"},
		"295":  {"Improper certificate validation", "证书验证不当"},
		"306":  {"Missing authentication for critical function", "关键功能缺少身份认证"},
		"307":  {"Improper restriction of excessive authentication attempts", "身份认证尝试次数限制不当"},
		"311":  {"Missing encryption of sensitive data", "敏感数据缺少加密"},
		"312":  {"Cleartext storage of sensitive information", "敏感信息明文存储"},
		"319":  {"Cleartext transmission of sensitive information", "敏感信息明文传输"},
		"321":  {"Use of hard-coded cryptographic key", "使用硬编码加密密钥"},
		"325":  {"Missing cryptographic step", "缺少必要的密码学步骤"},
		"326":  {"Inadequate encryption strength", "加密强度不足"},
		"327":  {"Use of a broken or risky cryptographic algorithm", "使用不安全的加密算法"},
		"328":  {"Use of weak hash", "使用弱哈希算法"},
		"329":  {"Generation of predictable IV with CBC mode", "CBC 模式使用可预测初始化向量"},
		"330":  {"Use of insufficiently random values", "随机值强度不足"},
		"331":  {"Insufficient entropy", "熵值不足"},
		"338":  {"Use of cryptographically weak pseudo-random number generator", "使用不安全的伪随机数生成器"},
		"345":  {"Insufficient verification of data authenticity", "数据真实性验证不足"},
		"347":  {"Improper verification of cryptographic signature", "加密签名验证不当"},
		"352":  {"Cross-site request forgery (CSRF)", "跨站请求伪造（CSRF）"},
		"362":  {"Race condition", "竞态条件"},
		"367":  {"Time-of-check time-of-use race condition", "检查时与使用时竞态条件（TOCTOU）"},
		"377":  {"Insecure temporary file", "临时文件使用不安全"},
		"384":  {"Session fixation", "会话固定"},
		"400":  {"Uncontrolled resource consumption", "资源消耗未受限制"},
		"416":  {"Use after free", "释放后使用"},
		"425":  {"Direct request", "直接请求导致访问控制绕过"},
		"426":  {"Untrusted search path", "使用不可信搜索路径"},
		"427":  {"Uncontrolled search path element", "搜索路径元素未受控制"},
		"434":  {"Unrestricted upload of dangerous file", "危险文件上传限制不当"},
		"462":  {"Duplicate key in associative list", "关联列表重复键风险"},
		"476":  {"NULL pointer dereference", "空指针解引用"},
		"494":  {"Download of code without integrity check", "下载代码时缺少完整性校验"},
		"497":  {"Exposure of sensitive system information", "敏感系统信息泄露"},
		"502":  {"Deserialization of untrusted data", "不安全反序列化"},
		"521":  {"Weak password requirements", "密码强度要求不足"},
		"522":  {"Insufficiently protected credentials", "凭据保护不足"},
		"532":  {"Insertion of sensitive information into log file", "日志中写入敏感信息"},
		"538":  {"Insertion of sensitive information into externally accessible file", "敏感信息写入外部可访问文件"},
		"601":  {"Open redirect", "开放重定向"},
		"611":  {"XML external entity injection (XXE)", "XML 外部实体注入（XXE）"},
		"613":  {"Insufficient session expiration", "会话过期控制不足"},
		"614":  {"Sensitive cookie without Secure attribute", "敏感 Cookie 缺少 Secure 属性"},
		"639":  {"Insecure direct object reference (IDOR)", "不安全的直接对象引用（IDOR）"},
		"643":  {"XPath injection", "XPath 注入"},
		"668":  {"Exposure of resource to wrong sphere", "资源暴露范围不当"},
		"732":  {"Incorrect permission assignment for critical resource", "关键资源权限分配不当"},
		"754":  {"Improper check for unusual or exceptional conditions", "异常条件检查不当"},
		"770":  {"Allocation of resources without limits or throttling", "资源分配缺少限制"},
		"772":  {"Missing release of resource after effective lifetime", "资源使用后未及时释放"},
		"780":  {"Use of RSA algorithm without OAEP", "RSA 加密未使用 OAEP 填充"},
		"776":  {"Improper restriction of recursive entity references in DTDs", "XML 实体递归扩展限制不当"},
		"778":  {"Insufficient logging", "安全日志记录不足"},
		"787":  {"Out-of-bounds write", "越界写入"},
		"798":  {"Hard-coded credentials", "硬编码凭据"},
		"829":  {"Inclusion of functionality from untrusted control sphere", "引入不可信来源的功能"},
		"837":  {"Improper enforcement of a single, unique action", "单次唯一操作约束执行不当"},
		"841":  {"Improper enforcement of behavioral workflow", "业务行为工作流约束执行不当"},
		"862":  {"Missing authorization", "缺少授权检查"},
		"863":  {"Incorrect authorization", "授权检查错误"},
		"915":  {"Improperly controlled modification of dynamically determined object attributes", "批量赋值控制不当"},
		"918":  {"Server-side request forgery (SSRF)", "服务端请求伪造（SSRF）"},
		"922":  {"Insecure storage of sensitive information", "敏感信息存储不安全"},
		"942":  {"Permissive cross-domain policy with untrusted domains", "跨域资源共享配置过宽（CORS）"},
		"943":  {"Improper neutralization in data query logic", "数据查询注入"},
		"1004": {"Sensitive cookie without HttpOnly flag", "敏感 Cookie 缺少 HttpOnly 属性"},
		"1275": {"Sensitive cookie with improper SameSite attribute", "敏感 Cookie 的 SameSite 属性设置不当"},
		"1333": {"Inefficient regular expression complexity", "低效正则表达式导致拒绝服务（ReDoS）"},
		"1336": {"Improper neutralization of special elements used in a template engine", "服务端模板注入（SSTI）"},
	}
	for _, match := range regexp.MustCompile(`(?i)\bCWE[-_ ]?(\d+)\b`).FindAllStringSubmatch(value, -1) {
		item, ok := identities[match[1]]
		if !ok {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(language), "en-US") {
			return item.en
		}
		return item.zh
	}
	return ""
}

func inferredFindingIdentity(finding FindingInput, input AgentInput) string {
	for _, value := range []string{finding.Title, finding.Category} {
		if IsSpecificFindingIdentity(value) {
			return strings.TrimSpace(value)
		}
	}
	if identity := LocalizedCWEIdentity(finding.CWE, outputLanguage(input)); identity != "" {
		return identity
	}
	text := strings.ToLower(strings.Join([]string{
		finding.CWE,
		finding.Description,
		finding.DataFlow,
		finding.Suggestion,
	}, " "))
	english := outputLanguage(input) == "en-US"
	type identity struct{ en, zh string }
	checks := []struct {
		needles  []string
		identity identity
	}{
		{[]string{"cwe-89", "sql injection", "sql 注入", "sql注入"}, identity{"SQL injection", "SQL 注入"}},
		{[]string{"cwe-78", "command injection", "os command injection", "命令注入", "命令执行"}, identity{"OS command injection", "命令注入"}},
		{[]string{"cwe-79", "cross-site scripting", " xss", "xss ", "跨站脚本"}, identity{"Cross-site scripting (XSS)", "跨站脚本（XSS）"}},
		{[]string{"cwe-22", "path traversal", "directory traversal", "路径遍历", "路径穿越"}, identity{"Path traversal", "路径穿越"}},
		{[]string{"cwe-918", "server-side request forgery", "ssrf"}, identity{"Server-side request forgery (SSRF)", "服务端请求伪造（SSRF）"}},
		{[]string{"cwe-611", "xml external entity", "xxe", "外部实体"}, identity{"XML external entity injection (XXE)", "XML 外部实体注入（XXE）"}},
		{[]string{"cwe-502", "unsafe deserialization", "insecure deserialization", "反序列化"}, identity{"Unsafe deserialization", "不安全反序列化"}},
		{[]string{"cwe-798", "hard-coded credential", "hardcoded credential", "硬编码凭据", "硬编码密码"}, identity{"Hard-coded credentials", "硬编码凭据"}},
		{[]string{"cwe-862", "cwe-863", "cwe-639", "broken access control", "missing authorization", "improper authorization", "越权", "权限校验", "访问控制"}, identity{"Broken access control", "访问控制缺陷"}},
	}
	for _, check := range checks {
		for _, needle := range check.needles {
			if strings.Contains(text, needle) {
				if english {
					return check.identity.en
				}
				return check.identity.zh
			}
		}
	}
	return ""
}

func cleanFindingFlowEndpoint(value string) string {
	value = strings.TrimSpace(value)
	if IsGenericFindingIdentity(value) || IsBareCWEFindingIdentity(value) {
		return ""
	}
	normalized := strings.ToLower(strings.Join(strings.Fields(value), " "))
	switch normalized {
	case "source", "sink", "propagation", "dangerous function", "dangerous call", "entry point",
		"源头", "污点源头", "危险函数", "危险调用", "传播函数", "执行函数":
		return ""
	default:
		return value
	}
}

func outputLanguage(input AgentInput) string {
	if input.Context != nil && strings.EqualFold(strings.TrimSpace(input.Context["output_language"]), "en-US") {
		return "en-US"
	}
	return "zh-CN"
}

func containsHanText(value string) bool {
	for _, r := range value {
		if r >= '\u3400' && r <= '\u9fff' {
			return true
		}
	}
	return false
}

func agentFixMateriallyChangesSource(fixCode, functionCode string) bool {
	normalize := func(value string) string {
		lines := strings.Split(strings.ReplaceAll(value, "\r\n", "\n"), "\n")
		kept := make([]string, 0, len(lines))
		for _, line := range lines {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "```") || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "# ") || strings.HasPrefix(trimmed, "-- ") {
				continue
			}
			kept = append(kept, trimmed)
		}
		return strings.Join(strings.Fields(strings.Join(kept, " ")), " ")
	}
	fix := normalize(fixCode)
	source := normalize(functionCode)
	return fix != "" && source != "" && fix != source
}

func agentAllowedFilePaths(input AgentInput) map[string]string {
	allowed := make(map[string]string)
	for _, item := range input.Files {
		for _, line := range strings.Split(item, "\n") {
			trimmed := strings.TrimSpace(line)
			if !strings.HasPrefix(strings.ToLower(trimmed), "file:") {
				continue
			}
			cleaned := cleanValidatedAgentFilePath(strings.TrimSpace(trimmed[len("File:"):]))
			if cleaned != "" {
				allowed[strings.ToLower(cleaned)] = cleaned
			}
			break
		}
	}
	return allowed
}

// withImmutableFindingEvidence extends Analyzer/Confirmer validation with the
// source locations already attached to seed candidates. Scanner discovery is
// intentionally not changed: a model still cannot introduce a new path outside
// its source batch. Analyzer candidates, however, are selected independently
// from the capped code batch, so rejecting their immutable source path turns a
// valid verdict into a false partial-stage warning.
func withImmutableFindingEvidence(input AgentInput, findings []FindingInput) AgentInput {
	result := input
	result.Files = append([]string(nil), input.Files...)
	allowed := agentAllowedFilePaths(input)
	// An empty allowlist deliberately means unrestricted validation for callers
	// without source batches. Do not accidentally make it restrictive here.
	if len(allowed) == 0 {
		return result
	}
	appendEvidence := func(filePath, evidence string, line int) {
		cleaned := cleanValidatedAgentFilePath(filePath)
		if cleaned == "" {
			return
		}
		if _, ok := matchAllowedAgentPath(cleaned, allowed); ok {
			return
		}
		if strings.TrimSpace(evidence) == "" {
			evidence = "immutable candidate location; source body was not retained"
		}
		var block strings.Builder
		fmt.Fprintf(&block, "File: %s\n", cleaned)
		if line > 0 {
			fmt.Fprintf(&block, "Line %d | ", line)
		}
		block.WriteString(evidence)
		result.Files = append(result.Files, block.String())
		allowed[strings.ToLower(cleaned)] = cleaned
	}
	for _, finding := range findings {
		appendEvidence(finding.FilePath, firstNonEmpty(finding.FunctionCode, finding.CodeContext, finding.CodeSnippet), finding.LineNumber)
		if finding.RepositoryEvidence != nil {
			for _, ref := range finding.RepositoryEvidence.References {
				appendEvidence(ref.FilePath, ref.Code, ref.Line)
			}
		}
		for _, node := range finding.ChainNodes {
			appendEvidence(node.FilePath, firstNonEmpty(node.FunctionCode, node.Evidence), node.Line)
		}
	}
	return result
}

func sortedAllowedAgentPaths(input AgentInput) []string {
	allowed := agentAllowedFilePaths(input)
	paths := make([]string, 0, len(allowed))
	for _, value := range allowed {
		paths = append(paths, value)
	}
	sort.Strings(paths)
	return paths
}

func matchAllowedAgentPath(filePath string, allowed map[string]string) (string, bool) {
	if len(allowed) == 0 {
		return filePath, true
	}
	key := strings.ToLower(filePath)
	if value, ok := allowed[key]; ok {
		return value, true
	}
	var matched string
	for allowedKey, value := range allowed {
		if strings.HasSuffix(allowedKey, "/"+key) || strings.HasSuffix(key, "/"+allowedKey) {
			if matched != "" && matched != value {
				return "", false
			}
			matched = value
		}
	}
	if matched != "" {
		return matched, true
	}
	return "", false
}

func cleanValidatedAgentFilePath(filePath string) string {
	cleaned := strings.TrimSpace(filePath)
	cleaned = strings.TrimPrefix(cleaned, "File:")
	cleaned = strings.TrimPrefix(cleaned, "file:")
	cleaned = strings.Trim(cleaned, "`'\" ")
	if marker := strings.LastIndex(cleaned, " (part "); marker > 0 && strings.HasSuffix(cleaned, ")") {
		cleaned = cleaned[:marker]
	}
	if idx := strings.IndexAny(cleaned, "\r\n\t"); idx >= 0 {
		cleaned = strings.TrimSpace(cleaned[:idx])
	}
	cleaned = strings.ReplaceAll(cleaned, "\\", "/")
	if len(cleaned) >= 2 && cleaned[1] == ':' {
		return ""
	}
	if strings.HasPrefix(cleaned, "/") {
		return ""
	}
	cleaned = path.Clean(cleaned)
	cleaned = strings.TrimPrefix(cleaned, "./")
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return ""
	}
	return cleaned
}

func normalizeFindingSeverity(severity string) string {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "critical", "crit":
		return "critical"
	case "high":
		return "high"
	case "medium", "moderate":
		return "medium"
	case "low":
		return "low"
	case "info", "informational":
		return "info"
	default:
		return "medium"
	}
}

func normalizeFindingStatus(status string) string {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "open", "":
		return "open"
	case "confirmed":
		return "confirmed"
	case "fixed":
		return "fixed"
	case "false_positive", "false-positive", "rejected":
		return "false_positive"
	case "ignored", "ignore":
		return "ignored"
	default:
		return "open"
	}
}

func normalizeFindingChainNodes(nodes []FindingChainNode, fallbackPath string, allowed map[string]string) []FindingChainNode {
	if len(nodes) == 0 {
		return nil
	}
	normalized := make([]FindingChainNode, 0, len(nodes))
	for _, node := range nodes {
		node.Role = normalizeChainRole(node.Role)
		node.Name = cleanFindingFlowEndpoint(node.Name)
		if IsGenericFindingIdentity(node.Evidence) || IsBareCWEFindingIdentity(node.Evidence) {
			node.Evidence = ""
		}
		if strings.TrimSpace(node.Name) == "" && strings.TrimSpace(node.Evidence) == "" {
			continue
		}
		node.FilePath = cleanValidatedAgentFilePath(firstNonEmpty(node.FilePath, fallbackPath))
		if matched, ok := matchAllowedAgentPath(node.FilePath, allowed); ok {
			node.FilePath = matched
		} else {
			node.FilePath = fallbackPath
		}
		if node.Line < 0 {
			node.Line = 0
		}
		normalized = append(normalized, node)
	}
	return normalized
}

func normalizeChainRole(role string) string {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case "source", "input", "param", "parameter", "query", "body", "argument", "arg", "request", "user_input":
		return "source"
	case "entry":
		return "entry"
	case "subject", "actor", "principal":
		return "subject"
	case "object", "resource", "protected_field":
		return "object"
	case "propagation", "flow", "transform", "assignment":
		return "propagation"
	case "sink", "dangerous_call":
		return "sink"
	case "defense", "sanitizer", "validation":
		return "defense"
	case "guard", "authorization":
		return "guard"
	case "state_check", "precondition", "invariant_check":
		return "state_check"
	case "effect", "sensitive_effect":
		return "effect"
	case "commit", "persistence":
		return "commit"
	default:
		return "propagation"
	}
}

func findingHasContent(finding FindingInput) bool {
	return strings.TrimSpace(finding.FilePath) != "" ||
		strings.TrimSpace(finding.Title) != "" ||
		strings.TrimSpace(finding.VerificationStatus) != "" ||
		strings.TrimSpace(finding.VerificationReason) != ""
}

func mergeFindingInput(base, incoming FindingInput) FindingInput {
	protectedToolFinding := isProtectedToolFindingInput(base)
	category, title, description := base.Category, base.Title, base.Description
	suggestion, scanner, toolRuleID, toolFindingType := base.Suggestion, base.Scanner, base.ToolRuleID, base.ToolFindingType
	cwe, cve := base.CWE, base.CVE
	if strings.TrimSpace(incoming.CandidateID) != "" {
		base.CandidateID = strings.ToLower(strings.TrimSpace(incoming.CandidateID))
	}
	if strings.TrimSpace(incoming.FilePath) != "" {
		base.FilePath = incoming.FilePath
	}
	if incoming.LineNumber > 0 {
		base.LineNumber = incoming.LineNumber
	}
	if incoming.EndLine >= incoming.LineNumber && incoming.EndLine > 0 {
		base.EndLine = incoming.EndLine
	}
	if strings.TrimSpace(incoming.Severity) != "" {
		base.Severity = incoming.Severity
	}
	if strings.TrimSpace(incoming.Category) != "" {
		base.Category = incoming.Category
	}
	if strings.TrimSpace(incoming.VulnerabilityType) != "" {
		base.VulnerabilityType = incoming.VulnerabilityType
	}
	if strings.TrimSpace(incoming.Title) != "" {
		base.Title = incoming.Title
	}
	if len(strings.TrimSpace(incoming.Description)) > len(strings.TrimSpace(base.Description)) {
		base.Description = incoming.Description
	}
	if len(strings.TrimSpace(incoming.DataFlow)) > len(strings.TrimSpace(base.DataFlow)) {
		base.DataFlow = incoming.DataFlow
	}
	if len(strings.TrimSpace(incoming.Source)) > len(strings.TrimSpace(base.Source)) {
		base.Source = incoming.Source
	}
	if len(strings.TrimSpace(incoming.Sink)) > len(strings.TrimSpace(base.Sink)) {
		base.Sink = incoming.Sink
	}
	if strings.TrimSpace(incoming.SourceVariable) != "" {
		base.SourceVariable = incoming.SourceVariable
	}
	if strings.TrimSpace(incoming.FunctionName) != "" {
		base.FunctionName = incoming.FunctionName
	}
	if strings.TrimSpace(incoming.ClassName) != "" {
		base.ClassName = incoming.ClassName
	}
	if len(strings.TrimSpace(incoming.CodeSnippet)) > len(strings.TrimSpace(base.CodeSnippet)) {
		base.CodeSnippet = incoming.CodeSnippet
	}
	if len(strings.TrimSpace(incoming.CodeContext)) > len(strings.TrimSpace(base.CodeContext)) {
		base.CodeContext = incoming.CodeContext
	}
	if len(strings.TrimSpace(incoming.FunctionCode)) > len(strings.TrimSpace(base.FunctionCode)) {
		base.FunctionCode = incoming.FunctionCode
	}
	if len(strings.TrimSpace(incoming.Suggestion)) > len(strings.TrimSpace(base.Suggestion)) {
		base.Suggestion = incoming.Suggestion
	}
	if len(strings.TrimSpace(incoming.FixCode)) > len(strings.TrimSpace(base.FixCode)) {
		base.FixCode = incoming.FixCode
	}
	if len(strings.TrimSpace(incoming.FixDescription)) > len(strings.TrimSpace(base.FixDescription)) {
		base.FixDescription = incoming.FixDescription
	}
	if len(strings.TrimSpace(incoming.POC)) > len(strings.TrimSpace(base.POC)) {
		base.POC = incoming.POC
	}
	if len(strings.TrimSpace(incoming.POCCode)) > len(strings.TrimSpace(base.POCCode)) {
		base.POCCode = incoming.POCCode
	}
	if len(strings.TrimSpace(incoming.POCDescription)) > len(strings.TrimSpace(base.POCDescription)) {
		base.POCDescription = incoming.POCDescription
	}
	if len(incoming.POCSteps) > len(base.POCSteps) {
		base.POCSteps = incoming.POCSteps
	}
	if strings.TrimSpace(incoming.CWE) != "" {
		base.CWE = incoming.CWE
	}
	if strings.TrimSpace(incoming.CVE) != "" {
		base.CVE = incoming.CVE
	}
	if strings.TrimSpace(incoming.Scanner) != "" {
		base.Scanner = incoming.Scanner
	}
	if strings.TrimSpace(incoming.ToolRuleID) != "" {
		base.ToolRuleID = incoming.ToolRuleID
	}
	if strings.TrimSpace(incoming.ToolFindingType) != "" {
		base.ToolFindingType = incoming.ToolFindingType
	}
	if incoming.Confidence > 0 {
		base.Confidence = incoming.Confidence
	}
	if strings.TrimSpace(incoming.Status) != "" {
		base.Status = incoming.Status
	}
	if strings.TrimSpace(incoming.VerificationStatus) != "" {
		base.VerificationStatus = incoming.VerificationStatus
	}
	if strings.TrimSpace(incoming.VerificationReason) != "" {
		base.VerificationReason = incoming.VerificationReason
	}
	if strings.TrimSpace(incoming.VerificationMethod) != "" {
		base.VerificationMethod = incoming.VerificationMethod
	}
	if len(strings.TrimSpace(incoming.AIExplanation)) > len(strings.TrimSpace(base.AIExplanation)) {
		base.AIExplanation = incoming.AIExplanation
	}
	if len(incoming.References) > 0 {
		base.References = incoming.References
	}
	if incoming.CVSSScore > 0 {
		base.CVSSScore = incoming.CVSSScore
		base.CVSSVector = incoming.CVSSVector
	}
	if len(incoming.Tags) > 0 {
		// Discovery provenance must survive presentation tags returned by the
		// verifier, otherwise the held-out chain recall attribution is lost.
		var provenance []string
		for _, tag := range base.Tags {
			if tag == "business_chain_audit" || strings.HasPrefix(tag, "chain:") {
				provenance = append(provenance, tag)
			}
		}
		base.Tags = mergeUniqueFindingStrings(provenance, incoming.Tags)
	}
	if len(incoming.MissingEvidence) > 0 || normalizeVerificationStatus(incoming.VerificationStatus) != "needs_review" {
		base.MissingEvidence = append([]string(nil), incoming.MissingEvidence...)
	}
	if len(incoming.ChainNodes) > 0 {
		base.ChainNodes = incoming.ChainNodes
	}
	if strings.TrimSpace(incoming.ExternalControllability) != "" {
		base.ExternalControllability = incoming.ExternalControllability
	}
	if strings.TrimSpace(incoming.VariableConnectivity) != "" {
		base.VariableConnectivity = incoming.VariableConnectivity
	}
	if strings.TrimSpace(incoming.DangerousCall) != "" {
		base.DangerousCall = incoming.DangerousCall
	}
	if strings.TrimSpace(incoming.DefenseEffectiveness) != "" {
		base.DefenseEffectiveness = incoming.DefenseEffectiveness
	}
	if protectedToolFinding {
		base.Category, base.Title, base.Description = category, title, description
		base.Suggestion, base.Scanner, base.ToolRuleID = suggestion, scanner, toolRuleID
		base.ToolFindingType = toolFindingType
		base.CWE, base.CVE = cwe, cve
	}
	return base
}

func isProtectedToolFindingInput(finding FindingInput) bool {
	scanners := append([]string{finding.Scanner}, finding.EvidenceScanners...)
	for _, scanner := range scanners {
		switch strings.ToLower(strings.TrimSpace(scanner)) {
		case "trivy", "osv-scanner", "npm-audit", "pip-audit", "semgrep", "joern", "bandit", "gosec", "gitleaks", "trufflehog":
			return true
		}
	}
	return false
}

func needsIndependentConfirmation(finding FindingInput) bool {
	if strings.EqualFold(strings.TrimSpace(finding.VerificationMethod), "exact_verdict_cache") {
		return false // source + rule contract version already matched by the host
	}
	switch strings.ToLower(strings.TrimSpace(finding.Status)) {
	case "false_positive", "ignored":
		return false
	}
	if isDeterministicDependencyFinding(finding) || isDeterministicTrivyConfigurationFinding(finding) || isDeterministicTrivyLicenseFinding(finding) || isDeterministicSecretFinding(finding) {
		return false
	}
	switch normalizeVerificationStatus(finding.VerificationStatus) {
	case "confirmed":
		return true
	case "", "unverified", "needs_review":
		return isHighRiskFinding(finding) && findingHasIndependentReviewEvidence(finding)
	default:
		return false
	}
}

func findingHasIndependentReviewEvidence(finding FindingInput) bool {
	if strings.TrimSpace(finding.FilePath) == "" || finding.LineNumber < 1 {
		return false
	}
	if strings.TrimSpace(finding.CodeSnippet) == "" && strings.TrimSpace(finding.FunctionCode) == "" {
		return false
	}
	if len(finding.ChainNodes) >= 2 {
		return true
	}
	if strings.TrimSpace(finding.Source) != "" && strings.TrimSpace(finding.Sink) != "" {
		return true
	}
	dataFlow := strings.ToLower(strings.TrimSpace(finding.DataFlow))
	return dataFlow != "" &&
		(strings.Contains(dataFlow, "->") || strings.Contains(dataFlow, "→")) &&
		(strings.Contains(dataFlow, "source") || strings.Contains(dataFlow, "源")) &&
		(strings.Contains(dataFlow, "sink") || strings.Contains(dataFlow, "汇"))
}

func isHighRiskFinding(finding FindingInput) bool {
	switch strings.ToLower(strings.TrimSpace(finding.Severity)) {
	case "critical", "high":
		return true
	default:
		return false
	}
}

func normalizeVerificationStatus(status string) string {
	normalized := strings.ToLower(strings.TrimSpace(status))
	normalized = strings.ReplaceAll(normalized, "-", "_")
	normalized = strings.ReplaceAll(normalized, " ", "_")
	switch normalized {
	case "confirmed", "true_positive", "vulnerable", "likely_vulnerable", "已确认", "确认", "存在漏洞", "真实漏洞", "true", "yes", "1":
		return "confirmed"
	case "rejected", "false_positive", "safe", "not_vulnerable", "已拒绝", "拒绝", "误报", "不存在漏洞", "安全", "false", "no", "0":
		return "rejected"
	case "needs_review", "needs_manual_review", "review", "uncertain", "unknown", "inconclusive", "待复核", "需复核", "需要人工复核", "不确定", "证据不足":
		return "needs_review"
	case "not_required", "skipped":
		return "not_required"
	case "unverified":
		return "unverified"
	default:
		return ""
	}
}

// extractJSON 从文本中提取 JSON
func extractJSON(s string) string {
	if object, ok := recoverBracelessJSONObject(s); ok {
		return object
	}
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "\ufeff")
	if strings.HasPrefix(s, "```") {
		lines := strings.Split(s, "\n")
		if len(lines) >= 2 {
			lines = lines[1:]
			if strings.TrimSpace(lines[len(lines)-1]) == "```" {
				lines = lines[:len(lines)-1]
			}
			s = strings.TrimSpace(strings.Join(lines, "\n"))
		}
	}
	arrayStart := strings.Index(s, "[")
	objectStart := strings.Index(s, "{")
	start := -1
	switch {
	case arrayStart >= 0 && objectStart >= 0:
		start = min(arrayStart, objectStart)
	case arrayStart >= 0:
		start = arrayStart
	case objectStart >= 0:
		start = objectStart
	}
	if start < 0 {
		return ""
	}
	open := s[start]
	close := byte('}')
	if open == '[' {
		close = ']'
	}
	depth := 0
	inString := false
	escaped := false
	for index := start; index < len(s); index++ {
		char := s[index]
		if inString {
			if escaped {
				escaped = false
				continue
			}
			if char == '\\' {
				escaped = true
				continue
			}
			if char == '"' {
				inString = false
			}
			continue
		}
		if char == '"' {
			inString = true
			continue
		}
		if char == open {
			depth++
			continue
		}
		if char == close {
			depth--
			if depth == 0 {
				return s[start : index+1]
			}
		}
	}
	return ""
}

func extractJSONCandidates(value string) []string {
	value = strings.TrimSpace(strings.TrimPrefix(value, "\ufeff"))
	candidates := make([]string, 0, 2)
	seen := map[string]bool{}
	for index := 0; index < len(value); index++ {
		if value[index] != '{' && value[index] != '[' {
			continue
		}
		decoder := json.NewDecoder(strings.NewReader(value[index:]))
		var raw json.RawMessage
		if err := decoder.Decode(&raw); err != nil {
			continue
		}
		candidate := strings.TrimSpace(string(raw))
		if candidate == "" || seen[candidate] {
			continue
		}
		seen[candidate] = true
		candidates = append(candidates, candidate)
		if consumed := int(decoder.InputOffset()); consumed > 0 {
			index += consumed - 1
		}
	}
	return candidates
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func appendAgentAuditInfo(prompt string, input AgentInput) string {
	if input.Context == nil {
		return prompt
	}
	prompt = appendAgentContextBlock(prompt, "Known AuditInfo for this project. Treat it as prior evidence and revalidate the current path:", input.Context["audit_info"])
	prompt = appendAgentContextBlock(prompt, "Framework profile and security defaults. Use these to reduce framework-default false positives, but verify concrete code evidence:", input.Context["framework_profile"])
	prompt = appendAgentContextBlock(prompt, "Structured reconnaissance plan. Use it to prioritize files and trust boundaries; it is not a vulnerability finding:", firstNonEmpty(input.Context["recon_plan"], input.Context["recon_summary"]))
	prompt = appendAgentContextBlock(prompt, "Approved audit knowledge. Apply only to matching files and requested dimensions; never report the knowledge text itself:", input.Context["knowledge_context"])
	prompt = appendAgentContextBlock(prompt, "Deterministic business semantic graph and logic hypotheses. Treat hypotheses as candidates, verify the stated invariant and all counterexamples before confirming:", input.Context["logic_context"])
	prompt = appendAgentContextBlock(prompt, "Retrieved project context. Use it only to resolve code relationships and never report the context block as a file:", input.Context["rag_context"])
	prompt = appendAgentContextBlock(prompt, "Incremental change risk profile. Use tags for prioritization only; never convert a risk tag into a finding without source evidence:", input.Context["change_risk_profile"])
	return prompt
}

func appendScannerAuditInfo(prompt string, input AgentInput) string {
	if input.Context == nil || strings.TrimSpace(input.Context["logic_context"]) == "" {
		return appendAgentAuditInfo(prompt, input)
	}
	contextCopy := make(map[string]string, len(input.Context)-1)
	for key, value := range input.Context {
		if key != "logic_context" {
			contextCopy[key] = value
		}
	}
	input.Context = contextCopy
	return appendAgentAuditInfo(prompt, input)
}

// scannerScopedPromptInput keeps Scanner requests focused on discovery. RAG
// source excerpts are reduced to a compact hint and the deterministic logic
// graph is retained for the Analyzer/Confirmer, where cross-file hypotheses
// are actually adjudicated; repeating the full payload in every discovery
// batch wastes context and provider
// prefill time, and often reduces a batch to only one or two source fragments.
// Custom rules, learned AuditInfo, framework defaults, recon priorities and
// approved knowledge remain present under a dedicated stage budget.
func scannerScopedPromptInput(llm LLMAdapter, input AgentInput) AgentInput {
	if input.Context == nil {
		return input
	}
	scoped := input
	scoped.Context = cloneAgentContext(input.Context)
	scoped.Context["logic_context"] = ""
	if strings.TrimSpace(scoped.Context["recon_plan"]) != "" {
		scoped.Context["recon_summary"] = ""
	}
	totalBudget := max(768, AdapterPromptBudget(llm).MaxInput/8)
	remaining := totalBudget
	allocations := []struct {
		key     string
		percent int
	}{
		{"custom_rules", 28},
		{"audit_info", 18},
		{"framework_profile", 10},
		{"recon_plan", 18},
		{"knowledge_context", 14},
		{"change_risk_profile", 5},
		{"rag_context", 7},
	}
	for _, allocation := range allocations {
		value := strings.TrimSpace(scoped.Context[allocation.key])
		if value == "" {
			continue
		}
		limit := min(remaining, max(64, totalBudget*allocation.percent/100))
		scoped.Context[allocation.key] = TruncateTextToTokens(value, limit)
		remaining = max(0, remaining-EstimateTextTokens(scoped.Context[allocation.key]))
	}
	return scoped
}

// ScannerPromptContextTokenCounts returns the repeatable project-context cost
// before and after Scanner stage scoping. Source batch tokens are deliberately
// excluded so callers can measure prompt overhead without reading source text.
func ScannerPromptContextTokenCounts(llm LLMAdapter, input AgentInput) (original, scoped int) {
	scopedInput := scannerScopedPromptInput(llm, input)
	keys := []string{"custom_rules", "audit_info", "framework_profile", "recon_plan", "recon_summary", "knowledge_context", "rag_context", "change_risk_profile"}
	for _, key := range keys {
		original += EstimateTextTokens(input.Context[key])
		scoped += EstimateTextTokens(scopedInput.Context[key])
	}
	return original, scoped
}

func scannerBatchPathText(batch []string) string {
	paths := make([]string, 0, len(batch))
	seen := make(map[string]bool, len(batch))
	for _, source := range batch {
		firstLine := source
		if index := strings.IndexByte(firstLine, '\n'); index >= 0 {
			firstLine = firstLine[:index]
		}
		filePath := scannerInputPrimaryPath(firstLine)
		if filePath == "" || seen[filePath] {
			continue
		}
		seen[filePath] = true
		paths = append(paths, filePath)
	}
	return strings.Join(paths, "\n")
}

// scannerInputPrimaryPath returns the file a Scanner input is about: the
// "File:" header of a chunk, or the handler file of an entry slice.
func scannerInputPrimaryPath(firstLine string) string {
	firstLine = strings.TrimSpace(firstLine)
	if strings.HasPrefix(firstLine, "Entry slice:") {
		if index := strings.LastIndex(firstLine, "handler at "); index >= 0 {
			location := strings.TrimSpace(firstLine[index+len("handler at "):])
			if colon := strings.LastIndex(location, ":"); colon > 0 {
				location = location[:colon]
			}
			return location
		}
		return ""
	}
	return strings.TrimSpace(strings.TrimPrefix(firstLine, "File:"))
}

// ScannerInputFingerprint identifies a Scanner input in batch checkpoints.
func ScannerInputFingerprint(value string) string { return scannerInputFingerprint(value) }

func scannerBatchPathList(batch []string) []string {
	paths := make([]string, 0, len(batch))
	seen := make(map[string]bool, len(batch))
	for _, source := range batch {
		firstLine := source
		if index := strings.IndexByte(firstLine, '\n'); index >= 0 {
			firstLine = firstLine[:index]
		}
		filePath := scannerInputPrimaryPath(firstLine)
		if filePath == "" || seen[filePath] {
			continue
		}
		seen[filePath] = true
		paths = append(paths, filePath)
	}
	return paths
}

func uniqueStrings(items []string) []string {
	seen := make(map[string]bool, len(items))
	result := make([]string, 0, len(items))
	for _, item := range items {
		item = strings.TrimSpace(item)
		if item == "" || seen[item] {
			continue
		}
		seen[item] = true
		result = append(result, item)
	}
	return result
}

func detectBatchSpecializedAuditInstructions(batch []string) string {
	joined := strings.ToLower(strings.Join(batch, "\n"))
	var sections []string

	// 1. 数据库/SQL 与持久化操作专项
	hasSQL := strings.Contains(joined, "select ") || strings.Contains(joined, "insert ") ||
		strings.Contains(joined, "update ") || strings.Contains(joined, "delete ") ||
		strings.Contains(joined, "db.") || strings.Contains(joined, "query") ||
		strings.Contains(joined, "sql") || strings.Contains(joined, "jdbctemplate") ||
		strings.Contains(joined, "mybatis") || strings.Contains(joined, "whereraw") ||
		strings.Contains(joined, "findby") || strings.Contains(joined, "gorm")
	if hasSQL {
		sections = append(sections, "【SQL 注入与 ORM 专项审计】\n"+
			"- 重点排查：字符串拼接 SQL、未参数化的动态条件（如 ORDER BY/GROUP BY/表名列名动态拼接）、MyBatis ${} 符号使用、Hibernate/JPA 原生 SQL 执行。\n"+
			"- 识别防御：检查是否使用了 PreparedStatement、参数化绑定（如 ?、#{param}）、ORM 强类型条件构造器；如已使用参数化绑定，严禁误报为 SQL 注入。")
	}

	// 2. 外部 HTTP/网络请求专项 (SSRF)
	hasNet := strings.Contains(joined, "http.") || strings.Contains(joined, "url") ||
		strings.Contains(joined, "fetch(") || strings.Contains(joined, "axios") ||
		strings.Contains(joined, "curl") || strings.Contains(joined, "requests.") ||
		strings.Contains(joined, "resttemplate") || strings.Contains(joined, "webclient") ||
		strings.Contains(joined, "httpclient") || strings.Contains(joined, "getforobject")
	if hasNet {
		sections = append(sections, "【SSRF 与外部请求专项审计】\n"+
			"- 重点排查：用户传入的 URL/IP/域名直接作为外部 HTTP 请求的目标；检查重定向时是否二次校验目标地址。\n"+
			"- 识别防御：检查是否存在内网私有地址（127.0.0.1, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, link-local）阻断、严格的合法协议/域名白名单或安全反向代理。")
	}

	// 3. 系统命令与文件操作专项 (RCE & Path Traversal)
	hasExec := strings.Contains(joined, "exec") || strings.Contains(joined, "command") ||
		strings.Contains(joined, "process") || strings.Contains(joined, "system(") ||
		strings.Contains(joined, "popen") || strings.Contains(joined, "child_process") ||
		strings.Contains(joined, "runtime.getruntime")
	hasFile := strings.Contains(joined, "open(") || strings.Contains(joined, "readfile") ||
		strings.Contains(joined, "writefile") || strings.Contains(joined, "fileinputstream") ||
		strings.Contains(joined, "filepath") || strings.Contains(joined, "path.join")
	if hasExec || hasFile {
		sections = append(sections, "【命令执行与路径穿越专项审计】\n"+
			"- 命令执行重点：用户输入是否流入 bash -c/sh -c/cmd.exe，或参数未做分割直接拼接；固定可执行程序且参数列表形式传参（argv array）为安全实现。\n"+
			"- 路径穿越重点：文件读写/下载/解压时，是否使用用户可控路径；校验是否对规范化路径（clean/resolve）强制限制在根目录白名单内，单纯的 basename/前缀判断不足以防御。")
	}

	// 4. API 路由与业务逻辑/越权专项 (BOLA / IDOR / 业务状态机)
	hasLogic := strings.Contains(joined, "controller") || strings.Contains(joined, "service") ||
		strings.Contains(joined, "requestmapping") || strings.Contains(joined, "getmapping") ||
		strings.Contains(joined, "postmapping") || strings.Contains(joined, "router") ||
		strings.Contains(joined, "order") || strings.Contains(joined, "pay") ||
		strings.Contains(joined, "user") || strings.Contains(joined, "role") ||
		strings.Contains(joined, "token") || strings.Contains(joined, "auth")
	if hasLogic {
		sections = append(sections, "【对象级授权（IDOR/BOLA）与业务逻辑专项审计】\n"+
			"- 水平/垂直越权：增删改查资源时，资源 ID 是否直接信任客户端传参，是否在数据库查询或切面中强制绑定当前登录用户上下文（如 userId/tenantId）。\n"+
			"- 关键业务状态：支付/退款/状态迁移是否严格依赖服务端当前状态校验和幂等锁，禁止前端驱动敏感状态跃迁；金额与折扣必须由服务端闭环计算。")
	}

	if len(sections) == 0 {
		return ""
	}
	return "本批次代码命中特定安全特征，请重点执行以下专项审计：\n" + strings.Join(sections, "\n\n")
}

func buildDynamicDefenseInventoryPrompt(context map[string]string, batch []string) string {
	if context == nil {
		return ""
	}
	reconRaw := firstNonEmpty(context["recon_plan"], context["recon_summary"])
	if strings.TrimSpace(reconRaw) == "" {
		return ""
	}
	var plan ReconPlan
	if err := json.Unmarshal([]byte(reconRaw), &plan); err != nil {
		return ""
	}
	var b strings.Builder
	// 1. 全局防御基线事实
	if len(plan.SecurityControls) > 0 || len(plan.TrustBoundaries) > 0 || len(plan.Frameworks) > 0 {
		b.WriteString("【全局防御基线清单（由前期侦查确认，作为分析事实先验）】\n")
		if len(plan.Frameworks) > 0 {
			b.WriteString(fmt.Sprintf("- 识别框架体系: %s\n", strings.Join(plan.Frameworks, ", ")))
		}
		if len(plan.SecurityControls) > 0 {
			b.WriteString(fmt.Sprintf("- 已识别全局安全机制/过滤器: %s\n", strings.Join(plan.SecurityControls, "; ")))
		}
		if len(plan.TrustBoundaries) > 0 {
			b.WriteString(fmt.Sprintf("- 信任边界与隔离策略: %s\n", strings.Join(plan.TrustBoundaries, "; ")))
		}
		b.WriteString("审计提示：若上述机制已全局覆盖本批次路由或操作，请优先核实防护有效性，勿盲目报告基础注入漏洞；仅在发现明确绕过点或配置排除分支时上报。\n")
	}

	// 2. 检查本批次是否命中对外入口（Entrypoint）
	batchPaths := scannerBatchPathList(batch)
	var matchedEntrypoints []string
	for _, path := range batchPaths {
		lowerPath := strings.ToLower(path)
		for _, ep := range plan.EntryPoints {
			if strings.Contains(lowerPath, strings.ToLower(ep)) || strings.Contains(strings.ToLower(ep), lowerPath) {
				matchedEntrypoints = append(matchedEntrypoints, ep)
			}
		}
		if strings.Contains(lowerPath, "controller") || strings.Contains(lowerPath, "router") || strings.Contains(lowerPath, "api") || strings.Contains(lowerPath, "handler") {
			matchedEntrypoints = append(matchedEntrypoints, path)
		}
	}
	if len(matchedEntrypoints) > 0 {
		matchedEntrypoints = uniqueStrings(matchedEntrypoints)
		if len(matchedEntrypoints) > 5 {
			matchedEntrypoints = matchedEntrypoints[:5]
		}
		b.WriteString(fmt.Sprintf("\n【对外入口端点定位（Source 追踪起点）】\n本批次代码包含工程对外交互入口：%s\n请将该入口接收的外部入参作为污点源（Source），主动向内追踪数据流，排查输入验证与权限边界。\n", strings.Join(matchedEntrypoints, ", ")))
	}

	return strings.TrimSpace(b.String())
}

func appendAgentReportContext(prompt string, input AgentInput) string {
	if input.Context == nil {
		return prompt
	}
	prompt = appendAgentContextBlock(prompt, "Structured reconnaissance plan for report scope:", firstNonEmpty(input.Context["recon_plan"], input.Context["recon_summary"]))
	prompt = appendAgentContextBlock(prompt, "Incremental change risk profile for report prioritization only:", input.Context["change_risk_profile"])
	return prompt
}

func appendReconPlanningContext(prompt string, input AgentInput) string {
	if input.Context == nil {
		return prompt
	}
	prompt = appendAgentContextBlock(prompt, "Detected framework profile:", input.Context["framework_profile"])
	prompt = appendAgentContextBlock(prompt, "Incremental change risk profile:", input.Context["change_risk_profile"])
	prompt = appendAgentContextBlock(prompt, "Knowledge packs already admitted for this scan. Return relevant IDs in knowledge_pack_hints:", input.Context["knowledge_pack_ids"])
	return prompt
}

func appendAgentContextBlock(prompt, heading, value string) string {
	value = strings.TrimSpace(value)
	if value == "" || strings.Contains(prompt, value) {
		return prompt
	}
	return strings.TrimSpace(prompt) + "\n\n" + heading + "\n" + value + "\n"
}

func parseReconPlan(response string) (ReconPlan, bool) {
	raw := extractJSONObject(response)
	if raw == "" {
		return ReconPlan{}, false
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw), &fields); err != nil {
		return ReconPlan{}, false
	}
	normalized := make(map[string]json.RawMessage, len(fields))
	for key, value := range fields {
		key = strings.ToLower(strings.TrimSpace(key))
		key = strings.ReplaceAll(strings.ReplaceAll(key, "-", "_"), " ", "_")
		normalized[key] = value
	}
	plan := ReconPlan{
		Technologies:            decodeReconItems(normalized["technologies"]),
		Frameworks:              decodeReconItems(normalized["frameworks"]),
		EntryPoints:             decodeReconItems(normalized["entry_points"]),
		TrustBoundaries:         decodeReconItems(normalized["trust_boundaries"]),
		HighRiskFiles:           decodeReconItems(normalized["high_risk_files"]),
		SecurityControls:        decodeReconItems(normalized["security_controls"]),
		PriorityChecks:          decodeReconItems(normalized["priority_checks"]),
		KnowledgePackHints:      decodeReconItems(normalized["knowledge_pack_hints"]),
		PotentialFalsePositives: decodeReconItems(normalized["potential_false_positives"]),
	}
	plan.Technologies = compactReconItems(plan.Technologies)
	plan.Frameworks = compactReconItems(plan.Frameworks)
	plan.EntryPoints = compactReconItems(plan.EntryPoints)
	plan.TrustBoundaries = compactReconItems(plan.TrustBoundaries)
	plan.HighRiskFiles = compactReconItems(plan.HighRiskFiles)
	plan.SecurityControls = compactReconItems(plan.SecurityControls)
	plan.PriorityChecks = compactReconItems(plan.PriorityChecks)
	plan.KnowledgePackHints = compactReconItems(plan.KnowledgePackHints)
	plan.PotentialFalsePositives = compactReconItems(plan.PotentialFalsePositives)
	meaningful := len(plan.Technologies)+len(plan.Frameworks)+len(plan.EntryPoints)+len(plan.HighRiskFiles)+len(plan.PriorityChecks) > 0
	return plan, meaningful
}

func extractJSONObject(value string) string {
	value = strings.TrimSpace(strings.TrimPrefix(value, "\ufeff"))
	if strings.HasPrefix(value, "```") {
		lines := strings.Split(value, "\n")
		if len(lines) >= 2 {
			lines = lines[1:]
			if strings.TrimSpace(lines[len(lines)-1]) == "```" {
				lines = lines[:len(lines)-1]
			}
			value = strings.TrimSpace(strings.Join(lines, "\n"))
		}
	}
	start, depth := -1, 0
	inString, escaped := false, false
	for index := 0; index < len(value); index++ {
		char := value[index]
		if inString {
			if escaped {
				escaped = false
				continue
			}
			if char == '\\' {
				escaped = true
				continue
			}
			if char == '"' {
				inString = false
			}
			continue
		}
		if char == '"' {
			inString = true
			continue
		}
		switch char {
		case '{':
			if depth == 0 {
				start = index
			}
			depth++
		case '}':
			if depth == 0 {
				continue
			}
			depth--
			if depth == 0 && start >= 0 {
				return value[start : index+1]
			}
		}
	}
	return ""
}

func decodeReconItems(raw json.RawMessage) []string {
	if len(raw) == 0 || strings.EqualFold(strings.TrimSpace(string(raw)), "null") {
		return nil
	}
	var values []interface{}
	if json.Unmarshal(raw, &values) == nil {
		result := make([]string, 0, len(values))
		for _, value := range values {
			switch item := value.(type) {
			case string:
				result = append(result, item)
			case map[string]interface{}:
				for _, key := range []string{"name", "path", "value", "check", "description"} {
					if text, ok := item[key].(string); ok && strings.TrimSpace(text) != "" {
						result = append(result, text)
						break
					}
				}
			}
		}
		return result
	}
	var single string
	if json.Unmarshal(raw, &single) != nil {
		return nil
	}
	return strings.FieldsFunc(single, func(r rune) bool {
		return r == '\n' || r == '\r' || r == ';' || r == '；' || r == ',' || r == '，'
	})
}

func buildReconPathShards(paths []string, tokenBudget int) []reconPathShard {
	if len(paths) == 0 {
		return nil
	}
	if tokenBudget < 128 {
		tokenBudget = 128
	}
	grouped := make(map[string][]string)
	for _, filePath := range paths {
		module := reconModuleForPath(filePath)
		grouped[module] = append(grouped[module], filePath)
	}
	modules := make([]string, 0, len(grouped))
	for module := range grouped {
		modules = append(modules, module)
		sort.SliceStable(grouped[module], func(i, j int) bool {
			left, right := reconPathPriority(grouped[module][i]), reconPathPriority(grouped[module][j])
			if left != right {
				return left > right
			}
			return grouped[module][i] < grouped[module][j]
		})
	}
	sort.Strings(modules)

	result := make([]reconPathShard, 0)
	current := reconPathShard{}
	used := 0
	flush := func() {
		if len(current.paths) == 0 {
			return
		}
		result = append(result, current)
		current = reconPathShard{}
		used = 0
	}
	for _, module := range modules {
		moduleAdded := false
		for _, filePath := range grouped[module] {
			tokens := EstimateTextTokens(filePath) + 2
			// Bound the plan's output complexity as well as input tokens. This
			// partitions ALL paths; it never truncates repository coverage.
			if len(current.paths) >= 256 || len(current.paths) > 0 && used+tokens > tokenBudget {
				flush()
				moduleAdded = false
			}
			if !moduleAdded {
				current.modules = append(current.modules, module)
				moduleAdded = true
			}
			current.paths = append(current.paths, filePath)
			used += tokens
		}
	}
	flush()
	return result
}

func reconRepositoryManifest(paths []string, batches int) (string, []ReconModuleSummary) {
	modules := make(map[string]*ReconModuleSummary)
	extensions := make(map[string]int)
	for _, filePath := range paths {
		moduleName := reconModuleForPath(filePath)
		module := modules[moduleName]
		if module == nil {
			module = &ReconModuleSummary{Name: moduleName}
			modules[moduleName] = module
		}
		module.Files++
		if reconPathPriority(filePath) > 0 {
			module.HighRiskFiles++
		}
		ext := strings.ToLower(filepath.Ext(strings.Split(filePath, " (part ")[0]))
		if ext == "" {
			ext = "[no extension]"
		}
		extensions[ext]++
	}
	moduleList := make([]ReconModuleSummary, 0, len(modules))
	for _, module := range modules {
		moduleList = append(moduleList, *module)
	}
	sort.SliceStable(moduleList, func(i, j int) bool { return moduleList[i].Name < moduleList[j].Name })
	extensionNames := make([]string, 0, len(extensions))
	for extension := range extensions {
		extensionNames = append(extensionNames, extension)
	}
	sort.Strings(extensionNames)
	var builder strings.Builder
	fmt.Fprintf(&builder, "repository_files=%d; path_batches=%d; modules=%d\n", len(paths), batches, len(moduleList))
	builder.WriteString("module_coverage:\n")
	for _, module := range moduleList {
		fmt.Fprintf(&builder, "- %s: files=%d, high_risk_paths=%d\n", module.Name, module.Files, module.HighRiskFiles)
	}
	builder.WriteString("extensions:")
	for _, extension := range extensionNames {
		fmt.Fprintf(&builder, " %s=%d", extension, extensions[extension])
	}
	return strings.TrimSpace(builder.String()), moduleList
}

func reconRepositoryManifestText(input AgentInput, tokenBudget int) string {
	paths := agentReconFileList(input, 0)
	shards := buildReconPathShards(paths, max(128, tokenBudget))
	manifest, _ := reconRepositoryManifest(paths, len(shards))
	return TruncateTextToTokens(manifest, tokenBudget)
}

func reconModuleForPath(filePath string) string {
	cleaned := strings.Trim(filepath.ToSlash(cleanValidatedAgentFilePath(filePath)), "/")
	parts := strings.Split(cleaned, "/")
	if cleaned == "" || len(parts) <= 1 {
		return "root"
	}
	for index, part := range parts {
		if strings.EqualFold(part, "src") {
			if index == 0 {
				return "root"
			}
			return strings.Join(parts[:index], "/")
		}
	}
	return parts[0]
}

func reconPathPriority(filePath string) int {
	lower := strings.ToLower(filepath.ToSlash(filePath))
	score := 0
	if containsAnyReconPath(lower, "route", "router", "controller", "handler", "auth", "security", "permission", "policy", "repository", "mapper", "service", "database", "migration", "config", "upload", "webhook", "payment", "order") {
		score += 10
	}
	if containsAnyReconPath(lower, "/test/", "/tests/", "fixture", "example", "demo", "vendor/", "node_modules/", "miniprogram_npm/", "generated", ".lock") {
		score -= 20
	}
	return score
}

func mergeReconPlans(left, right ReconPlan) ReconPlan {
	left.Technologies = compactReconItems(append(left.Technologies, right.Technologies...))
	left.Frameworks = compactReconItems(append(left.Frameworks, right.Frameworks...))
	left.EntryPoints = compactReconItems(append(left.EntryPoints, right.EntryPoints...))
	left.TrustBoundaries = compactReconItems(append(left.TrustBoundaries, right.TrustBoundaries...))
	left.HighRiskFiles = compactReconPathItems(append(left.HighRiskFiles, right.HighRiskFiles...))
	left.SecurityControls = compactReconPathItems(append(left.SecurityControls, right.SecurityControls...))
	left.PriorityChecks = compactReconItems(append(left.PriorityChecks, right.PriorityChecks...))
	left.KnowledgePackHints = compactReconItems(append(left.KnowledgePackHints, right.KnowledgePackHints...))
	left.PotentialFalsePositives = compactReconPathItems(append(left.PotentialFalsePositives, right.PotentialFalsePositives...))
	return left
}

func compactReconPathItems(values []string) []string {
	seen := make(map[string]bool)
	groups := make(map[string][]string)
	moduleOrder := make([]string, 0)
	for _, value := range values {
		value = strings.Join(strings.Fields(strings.TrimSpace(value)), " ")
		key := strings.ToLower(value)
		if value == "" || seen[key] {
			continue
		}
		seen[key] = true
		module := reconModuleForPath(value)
		if _, exists := groups[module]; !exists {
			moduleOrder = append(moduleOrder, module)
		}
		groups[module] = append(groups[module], value)
	}
	sort.Strings(moduleOrder)
	result := make([]string, 0, min(40, len(values)))
	for depth := 0; len(result) < 40; depth++ {
		added := false
		for _, module := range moduleOrder {
			if depth >= len(groups[module]) {
				continue
			}
			result = append(result, groups[module][depth])
			added = true
			if len(result) >= 40 {
				break
			}
		}
		if !added {
			break
		}
	}
	return compactReconItems(result)
}

func fallbackReconPlan(input AgentInput) ReconPlan {
	paths := agentReconFileList(input, 0)
	technologies := make([]string, 0, 8)
	entryPoints := make([]string, 0, 20)
	highRiskFiles := make([]string, 0, 40)
	securityControls := make([]string, 0, 20)
	falsePositives := make([]string, 0, 20)
	for _, filePath := range paths {
		cleaned := strings.TrimSpace(filePath)
		lower := strings.ToLower(filepath.ToSlash(cleaned))
		switch strings.ToLower(filepath.Ext(strings.Split(lower, " (part ")[0])) {
		case ".go":
			technologies = append(technologies, "Go")
		case ".java", ".kt":
			technologies = append(technologies, "Java/JVM")
		case ".js", ".jsx", ".mjs", ".cjs":
			technologies = append(technologies, "JavaScript")
		case ".ts", ".tsx":
			technologies = append(technologies, "TypeScript")
		case ".php":
			technologies = append(technologies, "PHP")
		case ".py":
			technologies = append(technologies, "Python")
		case ".rb":
			technologies = append(technologies, "Ruby")
		case ".cs":
			technologies = append(technologies, ".NET")
		}
		if containsAnyReconPath(lower, "route", "router", "controller", "handler", "servlet", "/api/", "graphql", "rpc") {
			entryPoints = append(entryPoints, cleaned)
		}
		if containsAnyReconPath(lower, "route", "controller", "handler", "auth", "security", "permission", "repository", "service", "database", "migration", "config") {
			highRiskFiles = append(highRiskFiles, cleaned)
		}
		if containsAnyReconPath(lower, "auth", "security", "middleware", "guard", "permission", "policy", "csrf", "cors") {
			securityControls = append(securityControls, cleaned)
		}
		if containsAnyReconPath(lower, "/test/", "/tests/", "fixture", "example", "demo", "vendor/", "node_modules/", "miniprogram_npm/", "generated", ".lock") {
			falsePositives = append(falsePositives, cleaned)
		}
	}
	if len(highRiskFiles) == 0 {
		highRiskFiles = append(highRiskFiles, paths[:min(20, len(paths))]...)
	}
	if len(technologies) == 0 && len(paths) > 0 {
		technologies = append(technologies, "Unknown/mixed")
	}
	_, modules := reconRepositoryManifest(paths, 1)
	return ReconPlan{
		Technologies:            compactReconItems(technologies),
		EntryPoints:             compactReconItems(entryPoints),
		HighRiskFiles:           compactReconPathItems(highRiskFiles),
		SecurityControls:        compactReconPathItems(securityControls),
		PriorityChecks:          []string{"Verify externally controlled input reaches dangerous sinks", "Review authentication and object-level authorization boundaries", "Review secrets, dependency, and deployment configuration findings"},
		PotentialFalsePositives: compactReconPathItems(falsePositives),
		RepositoryFiles:         len(paths), PathBatches: 1, PathCoverageComplete: true, Modules: modules,
	}
}

func containsAnyReconPath(value string, fragments ...string) bool {
	for _, fragment := range fragments {
		if strings.Contains(value, fragment) {
			return true
		}
	}
	return false
}

func compactReconItems(values []string) []string {
	seen := map[string]bool{}
	result := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.Join(strings.Fields(strings.TrimSpace(value)), " ")
		key := strings.ToLower(value)
		if value == "" || seen[key] {
			continue
		}
		seen[key] = true
		if len([]rune(value)) > 500 {
			value = string([]rune(value)[:500])
		}
		result = append(result, value)
		if len(result) >= 40 {
			break
		}
	}
	return result
}

func renderAgentPrompt(input AgentInput, key, fallback string, values map[string]string) string {
	prompt := fallback
	if input.Context != nil {
		if template := strings.TrimSpace(input.Context[key]); template != "" {
			prompt = renderPromptTemplate(template, values)
		}
	}
	if key == "prompt.analyzer" || key == "prompt.confirmer" {
		for _, field := range []string{"finding_json", "findings_json"} {
			if value := values[field]; value != "" && !strings.Contains(prompt, value) {
				prompt += "\n\nImmutable candidate and repository evidence:\n" + value
			}
		}
	}
	return appendAgentOutputContract(prompt, key, input)
}

func findingLanguageInstruction(input AgentInput) string {
	if outputLanguage(input) == "en-US" {
		return "Write the vulnerability title, category, description, remediation suggestion, verification method, and verification reason in English. Keep code, identifiers, paths, CWE/CVE IDs, and API names unchanged."
	}
	return "漏洞名称、分类、漏洞描述、修复建议、验证方式和验证结论的说明文字必须使用简体中文。JSON 字段名和枚举值（如 verification_status、confirmed、rejected、needs_review、proven、effective）严格遵守输出契约，不翻译。代码、变量名、函数名、路径以及 CWE/CVE 编号保持原样。"
}

func strictTaintVerificationInstruction() string {
	return `AICR strict traditional-taint verification rules (mandatory):
- These four-field Source/Propagation/Sink rules apply to traditional taint candidates, including CWE-601 redirects even when discovered by logic_semantic. For actual business-logic candidates follow the BUSINESS-LOGIC EVIDENCE CONTRACT and do not force a synthetic taint chain. A URL prefix bypass requires a concrete destination that satisfies the supplied check but changes the effective origin; an arbitrary external URL is not a valid counterexample to startsWith(origin).
- Intrinsic weaknesses such as weak/broken cryptography, hard-coded credentials or keys, cleartext keyset/storage, sensitive logging, disabled certificate/cookie/security flags, and other directly visible unsafe configuration do not require attacker-controlled input or variable propagation. For those candidates, prove or disprove the exact unsafe primitive/configuration and any effective defense; external_controllability and variable_connectivity may be unknown without preventing confirmation.
- Code-SAG data is a candidate graph slice, not proof of a vulnerability.
- For plaintext-at-rest claims inspect the exact Eloquent model encrypted casts, Attribute::make set callback and setXAttribute mutators (request persistence_mapping evidence if missing). Passing a plaintext field into Model::create is not itself proof of plaintext storage; hidden is not encryption, a matching encrypt() setter is a defense, and raw writes may bypass it.
- Keep source evidence scoped to the exact method: a neighbouring JDBC parameterized method or encoder cannot protect a different concatenating method. Demo/test intent and a method named protected do not neutralize an executable flaw; report deployment preconditions separately.
- Merely finding both a Source and a Sink does not prove that the source variable reaches the sink.
- Answer the four fields independently: external_controllability, variable_connectivity, dangerous_call, and defense_effectiveness. Each answer must be supported by exact supplied statements.
- confirmed requires external_controllability=proven, variable_connectivity=proven, dangerous_call=proven, and defense_effectiveness=absent or bypassable.
- rejected is required when any of the first three points is disproven, when defense_effectiveness=effective, or when complete local repository evidence still does not establish propagation.
- needs_review is required when material LOCAL source/configuration is still missing or the selected source was not fully covered. Supply evidence_requests with the exact caller, callee, mapper, policy, configuration or source path/line to inspect. A failed or incomplete lookup is unknown, not proof of safety.
- Use cross_repository, external_service, reflection_target, or runtime_configuration in missing_evidence only for a concrete boundary genuinely outside the selected repository. A local caller or local configuration class is never cross_repository or runtime_configuration merely because it was absent from one excerpt.
- Do not use generic reasons such as "cannot confirm", "insufficient evidence", or "manual review required". Name the exact local request or concrete external gap; reject only when supplied source-backed evidence disproves the path or defense.`
}

func appendAgentOutputContract(prompt, key string, input AgentInput) string {
	prompt = strings.TrimSpace(prompt)
	language := findingLanguageInstruction(input)
	switch key {
	case "prompt.scanner":
		return prompt + "\n\n" + scannerSourceRoleInstruction + `

AICR scanner discovery output contract (mandatory and higher priority than earlier formatting examples):
- ` + language + `
- This stage only discovers evidence-backed candidates. Prioritize exact file_path, original line_number, concrete vulnerability identity, description, data_flow, function_code, CWE, confidence, scanner, and tool_rule_id.
- Keep suggestion concise. Leave fix_code, poc, poc_code, poc_description, and poc_steps empty in scanner output; the analyzer and confirmer generate remediation and verification material only after the candidate survives chain validation.
- Never use none, null, nil, unknown, undefined, N/A, General, Generic, Security, Security issue, Security vulnerability, No vulnerability, 无漏洞, 不存在漏洞, 通用问题, 安全漏洞, 安全风险, or similar placeholders as title, category, description, source, or sink. If code is safe, return no candidate.
- title/category must contain a human-readable weakness name; a bare CWE ID is metadata, not a vulnerability name.
- title, category, and vulnerability_type must use the standardized Simplified Chinese weakness name even when the surrounding task language is English. Keep technical acronyms such as SQL, XSS, SSRF, XXE, NoSQL, and LDAP, but pair them with a Chinese weakness term.
- title/category must name the weakness itself (for example SQL 注入、访问控制缺陷、敏感信息泄露). Never use a remediation action such as 修复授权/add validation, a scanner name, or a long scenario sentence as the vulnerability name. The scanner field is provenance supplied by AICR and must not be invented or renamed.
- For traditional taint candidates, chain_nodes must identify only concrete source, propagation, and sink statements present in the supplied code. Intrinsic weak-cryptography, hard-coded-secret, cleartext-storage, cookie/security-flag, and directly visible configuration candidates instead require the exact unsafe statement in code_snippet/function_code and must not invent a source/sink chain. Node names must be real variables or callable functions, never Security/source/sink placeholders. Do not invent a source, sink, repair, or proof.`
	case "prompt.analyzer":
		return prompt + `

AICR finding output contract (mandatory and higher priority than earlier formatting examples):
- ` + language + `
- Never use none, null, nil, unknown, undefined, N/A, General, Generic, Security, Security issue, Security vulnerability, No vulnerability, 无漏洞, 不存在漏洞, 通用问题, 安全漏洞, 安全风险, or similar placeholders as title, category, description, source, or sink. A safe-code conclusion must be returned as rejected verification, never as a finding title.
- title/category must contain a human-readable weakness name in the requested language; a bare CWE ID is metadata, not a vulnerability name.
- Regardless of the surrounding response language, title, category, and vulnerability_type must use the standardized Simplified Chinese weakness name. Technical acronyms may remain only as part of a Chinese name, for example SQL 注入 or 跨站脚本（XSS）.
- Preserve the supplied scanner provenance. Never invent scanner labels such as AICR_Scan. Keep title/category as the weakness name itself, not a remediation action or a narrative scenario.
- Return the structured detail fields when evidence exists: vulnerability_type, source, sink, source_variable, function_name, class_name, code_snippet, code_context, verification_method, ai_explanation, poc_code, poc_description, poc_steps, references, cvss_score, cvss_vector, and tags. Preserve identifiers exactly and leave unsupported optional fields empty instead of inventing them.
- For traditional taint findings, chain_nodes must identify the concrete source variable (role=source), each real propagation/transform function (role=propagation), and the final dangerous execution function (role=sink). For intrinsic weak-cryptography, hard-coded-secret, cleartext-storage, cookie/security-flag, and directly visible configuration findings, prove the exact unsafe statement in code_snippet/function_code and do not manufacture a source/sink chain. For logic_semantic/business-logic candidates, use the logic contract roles entry, subject, object, guard, state_check, effect, commit; do not force an artificial source/sink chain. Every returned node needs its real variable/function name, file_path, line, and source statement in evidence. Never use Security/source/sink as a node name and do not invent a source, sink, guard, or effect.
- poc is a safe and reproducible verification method for developers and security reviewers, not merely an exploit script. Include prerequisites, exact request/input or test call, a normal safe-control input, the expected vulnerable observation, and the expected observation after the fix. An executable fenced block is optional. Do not perform destructive operations or access external networks.
- fix_code must be based on function_code and contain the complete fixed function/method/configuration block. It must materially change the vulnerable statement, preserve the original signature and surrounding behavior, and be directly copyable. Return code only: never repeat the original source with an AICR comment, never return pseudocode, and never provide only advice.` + "\n\n" + strictTaintVerificationInstruction() + "\n\n" + repositoryReviewInstruction(input)
	case "prompt.confirmer":
		return prompt + `

AICR confirmation output contract (mandatory and higher priority than earlier formatting examples):
- ` + language + `
- Return exactly one concise JSON object containing only verification_status, verification_reason, missing_evidence, evidence_requests, external_controllability, variable_connectivity, dangerous_call, defense_effectiveness, and chain_nodes.
- Do not echo or rewrite the original finding, source code, data_flow, fix_code, poc, title, description, file_path, or line_number.
- verification_status must be confirmed, rejected, or needs_review. verification_reason must state the concrete supplied evidence or the exact missing evidence.
- Traditional taint chain_nodes may only identify supplied source, propagation, sink, defense statements. Logic candidates may only use supplied entry, subject, object, guard, state_check, effect, commit statements. Keep at most 12 nodes and never invent code.` + "\n\n" + strictTaintVerificationInstruction() + "\n\n" + repositoryReviewInstruction(input)
	case "prompt.reporter", "prompt.recon":
		return prompt + "\n\nOutput language requirement: " + language
	default:
		return prompt
	}
}

func agentReconFileList(input AgentInput, limit int) []string {
	paths := append([]string(nil), input.FilePaths...)
	if len(paths) == 0 {
		// Backward-compatible fallback for callers that only provide code blocks.
		for _, item := range input.Files {
			for _, line := range strings.Split(item, "\n") {
				line = strings.TrimSpace(line)
				if strings.HasPrefix(strings.ToLower(line), "file:") {
					paths = append(paths, strings.TrimSpace(line[len("File:"):]))
					break
				}
			}
		}
	}
	seen := make(map[string]bool, len(paths))
	result := make([]string, 0, len(paths))
	for _, value := range paths {
		value = cleanValidatedAgentFilePath(value)
		key := strings.ToLower(value)
		if value == "" || seen[key] {
			continue
		}
		seen[key] = true
		result = append(result, value)
	}
	sort.Strings(result)
	if limit > 0 && len(result) > limit {
		result = result[:limit]
	}
	return result
}

func reconPathsWithinBudget(paths []string, tokenBudget int) []string {
	if tokenBudget <= 0 {
		return nil
	}
	result := make([]string, 0, len(paths))
	used := 0
	for _, filePath := range paths {
		tokens := EstimateTextTokens(filePath) + 2
		if len(result) > 0 && used+tokens > tokenBudget {
			break
		}
		result = append(result, filePath)
		used += tokens
	}
	return result
}

func renderPromptTemplate(template string, values map[string]string) string {
	rendered := template
	for key, value := range values {
		rendered = strings.ReplaceAll(rendered, "{{"+key+"}}", value)
		rendered = strings.ReplaceAll(rendered, "{"+key+"}", value)
	}
	return rendered
}
