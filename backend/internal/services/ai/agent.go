// Package ai - Agent 系统
// 多 Agent 协作进行深度代码审计
package ai

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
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
	BusinessInvariants     []string                   `json:"business_invariants,omitempty"`
	DependencyFacts        []RepositoryDependencyFact `json:"dependency_facts,omitempty"`
	RepositoryFacts        []string                   `json:"repository_facts,omitempty"`
	ProjectPath            string                     `json:"project_path"`
	WorkspacePath          string                     `json:"-"`          // local scan root, never sent to the model
	FilePaths              []string                   `json:"file_paths"` // 仅包含相对路径，供 Recon 和 Prompt 文件列表使用
	Files                  []string                   `json:"files"`      // 按 token 预算分块后的代码内容
	Context                map[string]string          `json:"context"`    // 上下文信息
	Findings               []FindingInput             `json:"findings"`   // 已有发现
	ScannerCompletedInputs map[string]bool            `json:"-"`
	ScannerResumeFindings  []FindingInput             `json:"-"`
	// Candidate-level verdict resume: decisive Analyzer/Confirmer verdicts of
	// a paused scan are restored instead of re-spending model calls.
	AnalyzerCompletedCandidates  map[string]FindingInput                                                     `json:"-"`
	SaveAnalyzerVerdict          func(FindingInput)                                                          `json:"-"`
	ConfirmerCompletedCandidates map[string]FindingInput                                                     `json:"-"`
	SaveConfirmerVerdict         func(FindingInput)                                                          `json:"-"`
	Progress                     func(AgentProgress)                                                         `json:"-"`
	PrepareFindingEvidence       func(context.Context, []FindingInput) []FindingInput                        `json:"-"`
	ResolveFindingEvidence       func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult `json:"-"`
	EvidenceRecoveryBudget       *EvidenceRecoveryBudget                                                     `json:"-"`
	EvidenceRecoveryProgress     func(EvidenceRecoveryEvent)                                                 `json:"-"`
	BusinessChainLimits          BusinessChainLimits                                                         `json:"-"`
	BusinessChainJobs            []BusinessChainJob                                                          `json:"-"`
	PrepareBusinessChain         func(context.Context, BusinessChainJob, int) BusinessChainPacket            `json:"-"`
	BusinessChainProgress        func(BusinessChainProgress)                                                 `json:"-"`
	CompletedBusinessChains      map[string]BusinessChainResult                                              `json:"-"`
	BusinessChainStates          map[string]BusinessChainState                                               `json:"-"`
	SaveBusinessChainState       func(BusinessChainState) error                                              `json:"-"`
	confirmationSourceBatches    map[string][]string
	// WorkerLimit bounds parallel LLM work inside one scan task. Provider-wide
	// fairness is enforced independently by the shared scheduler.
	WorkerLimit     int `json:"-"`
	FullWorkerLimit int `json:"-"`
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
	EvidenceID              string                 `json:"evidence_id,omitempty"`
	EvidenceOffset          int                    `json:"evidence_offset,omitempty"`
	EvidenceLine            int                    `json:"evidence_line,omitempty"`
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
	ToolPackageName         string                 `json:"tool_package_name,omitempty"`
	ToolInstalledVersion    string                 `json:"tool_installed_version,omitempty"`
	ToolFixedVersion        string                 `json:"tool_fixed_version,omitempty"`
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
	EvidenceID        string `json:"evidence_id,omitempty"`
	EvidenceOffset    int    `json:"evidence_offset,omitempty"` // zero-based line within the host snippet
	EvidenceLine      int    `json:"evidence_line,omitempty"`   // original source line within the identified snippet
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
			if input.ConfirmerCompletedCandidates == nil {
				input.ConfirmerCompletedCandidates = make(map[string]FindingInput)
			}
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
			if onEvent != nil {
				onEvent(Event{
					Type:      "orchestrator_stage_checkpoint",
					Agent:     string(AgentAnalyzer),
					NextAgent: AgentConfirmer,
					Snapshot:  append([]FindingInput(nil), allFindings...),
					Findings:  len(allFindings),
					Message:   "Scanner/Analyzer 流水线完成，准备进入独立复核",
				})
			}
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
			if onEvent != nil {
				onEvent(Event{
					Type:      "orchestrator_stage_checkpoint",
					Agent:     string(AgentRecon),
					NextAgent: AgentScanner,
					Snapshot:  append([]FindingInput(nil), allFindings...),
					Findings:  len(allFindings),
					Message:   "Recon 完成，准备进入 LLM 源码扫描",
				})
			}
		case AgentReporter:
			// Reporting must not mutate the verified finding set.
		}

		if onEvent != nil {
			partial, failed := agentOutputPartial(output)
			onEvent(Event{
				Type:      "agent_complete",
				Agent:     string(currentAgent),
				Message:   output.Summary,
				Findings:  len(output.Findings),
				Partial:   partial,
				Failed:    failed,
				NextAgent: output.NextAgent,
				Snapshot:  append([]FindingInput(nil), allFindings...),
				Metadata:  output.Metadata,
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
				onEvent(Event{Type: "orchestrator_fallback", Agent: string(currentAgent), Iter: iteration, Message: planErr.Error(), Findings: len(allFindings), NextAgent: nextAgent, Snapshot: append([]FindingInput(nil), allFindings...)})
			}
		}
		if nextAgent == "" || nextAgent == "done" {
			return allFindings, nil
		}
		if onEvent != nil && nextAgent != currentAgent {
			onEvent(Event{
				Type:      "orchestrator_stage_checkpoint",
				Agent:     string(currentAgent),
				NextAgent: nextAgent,
				Iter:      iteration,
				Findings:  len(allFindings),
				Snapshot:  append([]FindingInput(nil), allFindings...),
				Message:   fmt.Sprintf("阶段流转：%s -> %s", currentAgent, nextAgent),
			})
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

	totalUnits := max(1, max(len(input.Files), len(input.BusinessChainJobs)))
	totalWorkerLimit := min(max(1, input.WorkerLimit), totalUnits)
	// While source discovery is active, reserve roughly 75% of the task's LLM
	// workers for Scanner and let Analyzer consume the remaining 25%. Previously
	// both stages each spawned WorkerLimit workers and reported eight "running"
	// requests while they were actually queued behind a four-slot task gate.
	scannerWorkerLimit, initialAnalyzerWorkers := pipelineStageWorkerAllocation(totalWorkerLimit)
	scannerInput.WorkerLimit = scannerWorkerLimit
	scannerInput.FullWorkerLimit = totalWorkerLimit
	workerCount := initialAnalyzerWorkers

	var queueMu sync.Mutex
	queueCond := sync.NewCond(&queueMu)
	jobQueue := make([]analyzerPipelineJob, 0, len(input.Files)+len(input.BusinessChainJobs)+len(seed)+16)
	queueClosed := false
	pushJob := func(job analyzerPipelineJob) {
		queueMu.Lock()
		if !queueClosed {
			jobQueue = append(jobQueue, job)
			queueCond.Signal()
		}
		queueMu.Unlock()
	}
	closeQueue := func() {
		queueMu.Lock()
		if !queueClosed {
			queueClosed = true
			queueCond.Broadcast()
		}
		queueMu.Unlock()
	}
	popJob := func() (analyzerPipelineJob, bool) {
		queueMu.Lock()
		defer queueMu.Unlock()
		for len(jobQueue) == 0 && !queueClosed {
			queueCond.Wait()
		}
		if len(jobQueue) == 0 {
			return analyzerPipelineJob{}, false
		}
		job := jobQueue[0]
		jobQueue[0] = analyzerPipelineJob{}
		jobQueue = jobQueue[1:]
		if len(jobQueue) == 0 {
			jobQueue = jobQueue[:0]
		}
		return job, true
	}

	results := make([]analyzerPipelineResult, 0)
	var resultsMu sync.Mutex
	var analyzerProgressMu sync.Mutex
	var activeAnalyzerAtomic atomic.Int32
	var spawnedWorkersAtomic atomic.Int32
	spawnedWorkersAtomic.Store(int32(workerCount))
	plannedAnalyzerInputs := 0
	completedAnalyzerInputs := 0
	failedAnalyzerInputs := 0
	activeAnalyzerUnits := 0
	analyzerFindingsTotal := 0
	plannedAnalyzerUnits := 0
	analyzerPlanDynamic := true
	var flushPendingChainFindings func(force bool)

	confirmerAgent, canPreConfirm := o.agents[AgentConfirmer].(*ConfirmerAgent)
	canPreConfirm = canPreConfirm && confirmerAgent != nil && confirmerAgent.llm != nil &&
		!strings.EqualFold(strings.TrimSpace(input.Context["disable_streaming_preconfirm"]), "true")
	var preConfirmMu sync.Mutex
	preConfirmedInitial := make(map[string]bool, len(input.ConfirmerCompletedCandidates))
	preConfirmedLocal := make(map[string]FindingInput, len(input.ConfirmerCompletedCandidates))
	for k, v := range input.ConfirmerCompletedCandidates {
		normKey := strings.ToLower(strings.TrimSpace(k))
		if normKey != "" {
			preConfirmedInitial[normKey] = true
			preConfirmedLocal[normKey] = v
		}
	}
	var preConfirmQueueMu sync.Mutex
	preConfirmCond := sync.NewCond(&preConfirmQueueMu)
	var preConfirmQueue []FindingInput
	preConfirmQueued := make(map[string]bool)
	preConfirmClosed := false
	var preConfirmStarted atomic.Bool
	var preConfirmWG sync.WaitGroup
	stopPreConfirmQueue := func() {
		preConfirmQueueMu.Lock()
		if !preConfirmClosed {
			preConfirmClosed = true
			preConfirmQueue = nil
			preConfirmCond.Broadcast()
		}
		preConfirmQueueMu.Unlock()
	}
	popPreConfirm := func() (FindingInput, bool) {
		preConfirmQueueMu.Lock()
		defer preConfirmQueueMu.Unlock()
		for len(preConfirmQueue) == 0 && !preConfirmClosed {
			preConfirmCond.Wait()
		}
		if preConfirmClosed || len(preConfirmQueue) == 0 {
			return FindingInput{}, false
		}
		item := preConfirmQueue[0]
		preConfirmQueue[0] = FindingInput{}
		preConfirmQueue = preConfirmQueue[1:]
		return item, true
	}
	preConfirmLoop := func() {
		defer preConfirmWG.Done()
		baseInput := indexConfirmationSources(input)
		for {
			cand, ok := popPreConfirm()
			if !ok || pipelineCtx.Err() != nil {
				return
			}
			cid := strings.ToLower(strings.TrimSpace(cand.CandidateID))
			if cid == "" {
				continue
			}
			preConfirmMu.Lock()
			_, alreadyDone := preConfirmedLocal[cid]
			preConfirmMu.Unlock()
			if alreadyDone {
				continue
			}
			singleInput := baseInput
			singleInput.Context = cloneAgentContext(analysisContext)
			singleInput.WorkerLimit = 1
			singleInput.Progress = nil
			singleInput.ConfirmerCompletedCandidates = nil
			singleInput.SaveConfirmerVerdict = nil
			singleInput.Findings = []FindingInput{cand}
			unitID := "pre-" + firstNonEmpty(cand.CandidateID, fmt.Sprintf("%s:%d", cand.FilePath, cand.LineNumber))
			preCtx := WithLLMRequestMetadata(pipelineCtx, LLMRequestMetadata{
				Stage:      string(AgentConfirmer),
				UnitID:     unitID,
				InputCount: 1,
				BatchLimit: 1,
			})
			cOut, cErr := confirmerAgent.executeConfirmer(preCtx, singleInput)
			if IsFatalLLMProviderError(cErr) {
				cancelPipeline()
				return
			}
			if cErr != nil || cOut == nil || len(cOut.Findings) != 1 {
				continue
			}
			decided := cOut.Findings[0]
			decided.CandidateID = cand.CandidateID
			if agentVerdictIsDecisive(decided.VerificationStatus) {
				preConfirmMu.Lock()
				preConfirmedLocal[cid] = decided
				preConfirmMu.Unlock()
			}
		}
	}
	pushPreConfirm := func(findings []FindingInput) {
		if !canPreConfirm || len(findings) == 0 || pipelineCtx.Err() != nil {
			return
		}
		var eligible []FindingInput
		for _, f := range findings {
			cid := strings.ToLower(strings.TrimSpace(f.CandidateID))
			if cid == "" || !agentVerdictIsDecisive(f.VerificationStatus) || !needsIndependentConfirmation(f) {
				continue
			}
			preConfirmMu.Lock()
			_, alreadyDone := preConfirmedLocal[cid]
			preConfirmMu.Unlock()
			if alreadyDone {
				continue
			}
			eligible = append(eligible, f)
		}
		if len(eligible) == 0 {
			return
		}
		if preConfirmStarted.CompareAndSwap(false, true) {
			preConfirmWG.Add(1)
			go preConfirmLoop()
		}
		preConfirmQueueMu.Lock()
		if !preConfirmClosed {
			for _, f := range eligible {
				cid := strings.ToLower(strings.TrimSpace(f.CandidateID))
				if !preConfirmQueued[cid] {
					preConfirmQueued[cid] = true
					preConfirmQueue = append(preConfirmQueue, f)
					preConfirmCond.Signal()
				}
			}
		}
		preConfirmQueueMu.Unlock()
	}

	var workers sync.WaitGroup
	workerLoop := func() {
		defer workers.Done()
		for {
			job, ok := popJob()
			if !ok {
				return
			}
			activeAnalyzerAtomic.Add(1)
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
				result.findings = ensureFindingCandidateIDs(output.Findings)
				result.metadata = output.Metadata
				if err == nil {
					pushPreConfirm(result.findings)
				}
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
					failedInputs := 0
					if partial, units := agentOutputPartial(output); partial {
						for _, finding := range output.Findings {
							if containsChainString(finding.MissingEvidence, "analyzer_request_failed") {
								failedInputs++
							}
						}
						failedInputs = min(len(job.findings), max(units, failedInputs))
						status, message = "failed", "pipeline analyzer batch returned incomplete decisions"
					}
					failedAnalyzerInputs += failedInputs
					completedAnalyzerInputs += len(job.findings) - failedInputs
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
			activeAnalyzerAtomic.Add(-1)
			resultsMu.Lock()
			results = append(results, result)
			resultsMu.Unlock()
			if flushPendingChainFindings != nil {
				flushPendingChainFindings(true)
			}
		}
	}
	var workerScaleMu sync.Mutex
	startAnalyzerWorkers := func(count int) {
		for worker := 0; worker < count; worker++ {
			workers.Add(1)
			go workerLoop()
		}
	}
	scaleAnalyzerWorkersTo := func(target int) {
		workerScaleMu.Lock()
		defer workerScaleMu.Unlock()
		if target > workerCount {
			delta := target - workerCount
			workerCount = target
			spawnedWorkersAtomic.Store(int32(workerCount))
			startAnalyzerWorkers(delta)
		}
	}
	startAnalyzerWorkers(initialAnalyzerWorkers)

	var sourceBatchesFinished atomic.Bool
	if len(input.Files) == 0 {
		sourceBatchesFinished.Store(true)
	}
	waitingQueueLen := func() int {
		queueMu.Lock()
		n := len(jobQueue)
		queueMu.Unlock()
		return n
	}
	maybeScaleAnalyzerForQueueOrChains := func() {
		if totalWorkerLimit < 3 {
			return
		}
		qLen := waitingQueueLen()
		if !sourceBatchesFinished.Load() && qLen < 2 {
			return
		}
		analyzerProgressMu.Lock()
		curPlanned := plannedAnalyzerUnits
		analyzerProgressMu.Unlock()
		if curPlanned < 2 && qLen < 2 {
			return
		}
		target := min(max(2, totalWorkerLimit-1), max(2, curPlanned))
		scaleAnalyzerWorkersTo(target)
	}

	var enqueueMu sync.Mutex
	seen := make(map[string]bool)
	enqueuedClusters := make([]FindingInput, 0)
	extraScanners := make(map[string][]string)
	sequence := 0
	enqueue := func(candidates []FindingInput) {
		candidates = clusterAnalyzerCandidates(candidates)
		fresh := make([]FindingInput, 0, len(candidates))
		enqueueMu.Lock()
		for _, finding := range candidates {
			finding.EvidenceScanners = mergeUniqueFindingStrings([]string{finding.Scanner}, finding.EvidenceScanners)
			identity := agentFindingIdentity(finding)
			matchedClusterID := ""
			for i := range enqueuedClusters {
				if sameAnalyzerEvidenceCluster(enqueuedClusters[i], finding) || agentFindingIdentity(enqueuedClusters[i]) == identity {
					matchedClusterID = strings.ToLower(strings.TrimSpace(enqueuedClusters[i].CandidateID))
					break
				}
			}
			if matchedClusterID != "" {
				extraScanners[matchedClusterID] = mergeUniqueFindingStrings(
					extraScanners[matchedClusterID],
					[]string{finding.Scanner},
					finding.EvidenceScanners,
				)
				seen[identity] = true
				continue
			}
			if seen[identity] {
				continue
			}
			seen[identity] = true
			if strings.TrimSpace(finding.CandidateID) == "" || !strings.HasPrefix(strings.ToLower(strings.TrimSpace(finding.CandidateID)), "aicr-") {
				finding.CandidateID = agentFindingCandidateID(finding)
			}
			cid := strings.ToLower(strings.TrimSpace(finding.CandidateID))
			enqueuedClusters = append(enqueuedClusters, finding)
			extraScanners[cid] = mergeUniqueFindingStrings([]string{finding.Scanner}, finding.EvidenceScanners)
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
			pushJob(analyzerPipelineJob{sequence: sequence, findings: append([]FindingInput(nil), batch...)})
			sequence++
		}
		enqueueMu.Unlock()
		maybeScaleAnalyzerForQueueOrChains()
	}

	const chainStreamMicroBatchSize = 4
	var chainBufferMu sync.Mutex
	var pendingChainFindings []FindingInput
	flushPendingChainFindings = func(force bool) {
		chainBufferMu.Lock()
		if len(pendingChainFindings) == 0 {
			chainBufferMu.Unlock()
			return
		}
		if !force && len(pendingChainFindings) < chainStreamMicroBatchSize && activeAnalyzerAtomic.Load() >= spawnedWorkersAtomic.Load() {
			chainBufferMu.Unlock()
			return
		}
		batch := pendingChainFindings
		pendingChainFindings = nil
		chainBufferMu.Unlock()
		enqueue(batch)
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
		if progress.Agent == AgentScanner {
			if progress.PlannedInputs > 0 && progress.CompletedInputs+progress.FailedInputs >= progress.PlannedInputs {
				sourceBatchesFinished.Store(true)
			}
			if progress.Status == "completed" && len(progress.Findings) > 0 {
				enqueue(progress.Findings)
			}
			if sourceBatchesFinished.Load() {
				maybeScaleAnalyzerForQueueOrChains()
			}
		}
	}
	originalChainProgress := scannerInput.BusinessChainProgress
	scannerInput.BusinessChainProgress = func(progress BusinessChainProgress) {
		sourceBatchesFinished.Store(true)
		if originalChainProgress != nil {
			originalChainProgress(progress)
		}
		if (progress.Result.Status == "completed" || progress.Result.Status == "incomplete") && len(progress.Result.Findings) > 0 {
			chainBufferMu.Lock()
			pendingChainFindings = append(pendingChainFindings, progress.Result.Findings...)
			buffered := len(pendingChainFindings)
			chainBufferMu.Unlock()
			tailPhase := progress.Planned > 0 && (progress.Active <= 2 || progress.Completed+progress.Failed >= progress.Planned || progress.Active < totalWorkerLimit)
			workerIdle := activeAnalyzerAtomic.Load() < spawnedWorkersAtomic.Load()
			if buffered >= chainStreamMicroBatchSize || workerIdle || tailPhase {
				flushPendingChainFindings(true)
			}
		}
		maybeScaleAnalyzerForQueueOrChains()
		if progress.Planned > 0 && (progress.Completed+progress.Failed) > 0 && progress.Active < max(1, input.WorkerLimit) {
			analyzerProgressMu.Lock()
			curPlannedUnits := plannedAnalyzerUnits
			analyzerProgressMu.Unlock()
			capWorkers := min(max(1, input.WorkerLimit), max(totalWorkerLimit, curPlannedUnits))
			freeTailSlots := max(1, input.WorkerLimit) - progress.Active
			desired := min(capWorkers, max(initialAnalyzerWorkers, freeTailSlots))
			scaleAnalyzerWorkersTo(desired)
		}
	}
	scannerInput.Findings = seed
	scannerOutput, scannerErr := scanner.Execute(pipelineCtx, scannerInput)
	if scannerErr != nil {
		cancelPipeline()
		stopPreConfirmQueue()
		closeQueue()
		workers.Wait()
		preConfirmWG.Wait()
		return nil, fmt.Errorf("agent scanner failed: %w", scannerErr)
	}
	if scannerOutput == nil {
		stopPreConfirmQueue()
		closeQueue()
		workers.Wait()
		preConfirmWG.Wait()
		return nil, fmt.Errorf("agent scanner returned no output")
	}
	flushPendingChainFindings(true)
	// Checkpoint-restored findings and custom Scanner implementations may not
	// emit progress callbacks. This final enqueue is identity-deduplicated.
	enqueue(scannerOutput.Findings)
	// Scanner no longer occupies provider slots. Expand Analyzer to the full
	// per-task worker budget so the reserved source capacity is immediately
	// reused instead of remaining idle during post-discovery analysis.
	analyzerProgressMu.Lock()
	totalPlannedUnits := plannedAnalyzerUnits
	analyzerProgressMu.Unlock()
	finalWorkerTarget := min(max(1, input.WorkerLimit), max(totalWorkerLimit, totalPlannedUnits))
	scaleAnalyzerWorkersTo(finalWorkerTarget)
	workerScaleMu.Lock()
	finalWorkerCount := workerCount
	workerScaleMu.Unlock()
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
	closeQueue()
	workers.Wait()
	stopPreConfirmQueue()
	preConfirmWG.Wait()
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
	enqueueMu.Lock()
	snapshotClusters := append([]FindingInput(nil), enqueuedClusters...)
	snapshotExtraScanners := make(map[string][]string, len(extraScanners))
	for k, v := range extraScanners {
		snapshotExtraScanners[k] = append([]string(nil), v...)
	}
	enqueueMu.Unlock()
	for i := range analyzed {
		cid := strings.ToLower(strings.TrimSpace(analyzed[i].CandidateID))
		if scanners := snapshotExtraScanners[cid]; len(scanners) > 0 {
			analyzed[i].EvidenceScanners = mergeUniqueFindingStrings([]string{analyzed[i].Scanner}, analyzed[i].EvidenceScanners, scanners)
			continue
		}
		for _, cl := range snapshotClusters {
			if sameAnalyzerEvidenceCluster(cl, analyzed[i]) || agentFindingIdentity(cl) == agentFindingIdentity(analyzed[i]) {
				clID := strings.ToLower(strings.TrimSpace(cl.CandidateID))
				analyzed[i].EvidenceScanners = mergeUniqueFindingStrings([]string{analyzed[i].Scanner}, analyzed[i].EvidenceScanners, snapshotExtraScanners[clID])
			}
		}
	}
	analyzed = canonicalizeAnalyzedFindingOrder(analyzed, seed, input.ScannerResumeFindings, scannerOutput.Findings)
	analyzed = clusterAnalyzerCandidates(analyzed)
	analyzed = ensureFindingCandidateIDs(analyzed)
	analyzed, tighteningCounts := tightenFindingInputsForCoverage(analyzed, input)

	scannersByCandidate := make(map[string][]string, len(analyzed))
	for _, f := range analyzed {
		cid := strings.ToLower(strings.TrimSpace(f.CandidateID))
		if cid != "" && len(f.EvidenceScanners) > 0 {
			scannersByCandidate[cid] = f.EvidenceScanners
		}
	}
	preConfirmedCount := 0
	preConfirmMu.Lock()
	for cid, decided := range preConfirmedLocal {
		if preConfirmedInitial[cid] {
			continue
		}
		if extra := scannersByCandidate[cid]; len(extra) > 0 {
			decided.EvidenceScanners = mergeUniqueFindingStrings([]string{decided.Scanner}, decided.EvidenceScanners, extra)
		}
		decided, _ = tightenFindingInputForCoverage(decided, input)
		if !agentVerdictIsDecisive(decided.VerificationStatus) {
			continue
		}
		preConfirmedCount++
		if input.ConfirmerCompletedCandidates != nil {
			input.ConfirmerCompletedCandidates[cid] = decided
		}
		if input.SaveConfirmerVerdict != nil {
			input.SaveConfirmerVerdict(decided)
		}
	}
	preConfirmMu.Unlock()

	metadata := attachVerificationTighteningMetadata(map[string]interface{}{
		"pipeline": "scanner_to_analyzer", "pipeline_workers": finalWorkerCount,
		"pipeline_batches": len(results), "candidates_after_clustering": len(analyzed),
	}, tighteningCounts, input)
	if preConfirmedCount > 0 {
		metadata["streaming_preconfirmed_candidates"] = preConfirmedCount
	}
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
		onEvent(Event{
			Type:      "agent_complete",
			Agent:     string(AgentAnalyzer),
			NextAgent: AgentConfirmer,
			Snapshot:  append([]FindingInput(nil), analyzed...),
			Message:   summary,
			Findings:  len(analyzed),
			Partial:   failedBatches > 0,
			Failed:    failedBatches,
			Metadata:  metadata,
		})
	}
	return analyzed, nil
}

func canonicalizeAnalyzedFindingOrder(analyzed []FindingInput, canonicalGroups ...[]FindingInput) []FindingInput {
	if len(analyzed) <= 1 {
		return analyzed
	}
	rankByIdentity := make(map[string]int)
	nextRank := 0
	for _, group := range canonicalGroups {
		for _, f := range group {
			id := agentFindingIdentity(f)
			if _, exists := rankByIdentity[id]; !exists {
				rankByIdentity[id] = nextRank
				nextRank++
			}
		}
	}
	if len(rankByIdentity) == 0 {
		return analyzed
	}
	ordered := append([]FindingInput(nil), analyzed...)
	sort.SliceStable(ordered, func(i, j int) bool {
		ri, oki := rankByIdentity[agentFindingIdentity(ordered[i])]
		rj, okj := rankByIdentity[agentFindingIdentity(ordered[j])]
		if oki && okj && ri != rj {
			return ri < rj
		}
		if oki != okj {
			return oki
		}
		if ordered[i].FilePath != ordered[j].FilePath {
			return ordered[i].FilePath < ordered[j].FilePath
		}
		if ordered[i].LineNumber != ordered[j].LineNumber {
			return ordered[i].LineNumber < ordered[j].LineNumber
		}
		if ordered[i].CWE != ordered[j].CWE {
			return ordered[i].CWE < ordered[j].CWE
		}
		return ordered[i].Title < ordered[j].Title
	})
	return ordered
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
