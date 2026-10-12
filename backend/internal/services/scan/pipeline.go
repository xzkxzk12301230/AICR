package scan

import (
	"context"
	"fmt"
	"log"
	"time"

	"github.com/aicr/platform/internal/database"
	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
	"gorm.io/gorm"
)

// PipelineOrchestrator 负责编排各个审计阶段
type PipelineOrchestrator struct {
	DB      *gorm.DB
	Task    *models.ScanTask
	Project *models.Project
	Ctx     *ai.BrainContext
}

func NewPipelineOrchestrator(db *gorm.DB, task *models.ScanTask, project *models.Project, root string, files []string) *PipelineOrchestrator {
	return &PipelineOrchestrator{
		DB:      db,
		Task:    task,
		Project: project,
		Ctx:     ai.NewBrainContext(task.ID, project.ID, project.Language, root, files),
	}
}

// Run 依次执行所有阶段
func (o *PipelineOrchestrator) Run(ctx context.Context) error {
	GlobalEventBus.Publish(TaskStatusEvent{
		TaskID: o.Task.ID,
		Status: "running",
		Phase:  "planning",
	})
	log.Printf("[Pipeline] Task %s started", o.Task.ID)

	// 1. 制定计划阶段
	if err := o.runStage(ctx, &ai.PlanAgent{Ctx: o.Ctx}, "plan"); err != nil {
		return err
	}

	// （可选）在这里可以抛出事件，等待人工审批，这里默认直接跳过
	// GlobalEventBus.Publish(...)

	// 2. 发现 Sink 阶段 (AST / 启发式粗筛)
	GlobalEventBus.Publish(TaskStatusEvent{
		TaskID: o.Task.ID,
		Status: "running",
		Phase:  "sink_discovery",
	})
	if err := o.runStage(ctx, &ai.SinkFinderAgent{Ctx: o.Ctx}, "sink"); err != nil {
		return err
	}

	// 2.5 P2 混合漏斗与上下文补全 (Hybrid Funnel & Context Closure)
	// 将粗筛候选与防御基线/非生产过滤/调用拓扑结合，完成闭环过滤分流
	o.enrichAndFilterSinkCandidates(ctx)

	// 3. 链路分析阶段 (精准判定与落库)
	GlobalEventBus.Publish(TaskStatusEvent{
		TaskID: o.Task.ID,
		Status: "running",
		Phase:  "chain_analysis",
	})
	if err := o.runStage(ctx, &ai.ChainAnalyzerAgent{Ctx: o.Ctx}, "chain"); err != nil {
		return err
	}

	GlobalEventBus.Publish(TaskStatusEvent{
		TaskID: o.Task.ID,
		Status: "completed",
		Phase:  "completed",
	})
	log.Printf("[Pipeline] Task %s completed", o.Task.ID)

	return nil
}

// enrichAndFilterSinkCandidates 执行混合漏斗初筛，将粗筛候选过滤并分类为确认与驳回列表
func (o *PipelineOrchestrator) enrichAndFilterSinkCandidates(ctx context.Context) {
	if o.Ctx == nil {
		return
	}
	candidates, ok := o.Ctx.SharedKV["sink_candidates"].([]map[string]interface{})
	if !ok || len(candidates) == 0 {
		o.Ctx.SharedKV["confirmed_sink_ids"] = []string{}
		o.Ctx.SharedKV["rejected_sink_ids"] = []string{}
		return
	}

	var confirmedIDs []string
	var rejectedIDs []string

	for _, cand := range candidates {
		nodeID, _ := cand["node_id"].(string)
		filePath, _ := cand["file_path"].(string)
		evidence, _ := cand["evidence"].(string)
		line, _ := cand["line"].(int)
		category, _ := cand["category"].(string)
		if nodeID == "" {
			continue
		}

		// 1. P0 规则继承：排除测试代码、Mock 代码及非生产环境文件
		if isChangeRiskTestPath(filePath) {
			rejectedIDs = append(rejectedIDs, nodeID)
			continue
		}

		// 2. 防御基线前置检查 (Defense Baseline Pre-Filtering)
		// 如果 Sink 周边代码包含有效的参数化绑定、编码或过滤，则直接在漏斗粗筛层驳回
		if sinkDefenseCuePattern.MatchString(evidence) {
			rejectedIDs = append(rejectedIDs, nodeID)
			continue
		}

		// 3. 检查是否有用户受控输入迹象 (Taint / Source reachability)
		hasSourceCue := sinkSourceCuePattern.MatchString(evidence)

		// 4. 跨文件或调用拓扑记录（若存在 Neo4j 图数据库，则保存关联边）
		if database.Neo4jDB != nil {
			targetNode := database.CallChainNode{
				TaskID:      o.Ctx.TaskID,
				NodeID:      fmt.Sprintf("chain_%s_%d", nodeID, line),
				FilePath:    filePath,
				LineNum:     line,
				FuncName:    firstNonEmpty(category, "sink_call"),
				CodeSnippet: evidence,
			}
			_ = database.SaveCallChainEdge(ctx, nodeID, targetNode)
		}

		// 5. 漏斗判定分流：具有明确受控源线索且无防御者，进入确认漏洞名单；
		// 对于纯静态无数据流的 Sink，若未观察到传播且为低风险，则标记驳回
		if hasSourceCue {
			confirmedIDs = append(confirmedIDs, nodeID)
		} else {
			// 若无外部输入线索，且属于高危注入类型（如 SQL/Command/SSRF），保留为待审确认候选；其他作为噪音剔除
			switch category {
			case "SQL Injection", "Command Injection", "SSRF":
				confirmedIDs = append(confirmedIDs, nodeID)
			default:
				rejectedIDs = append(rejectedIDs, nodeID)
			}
		}
	}

	o.Ctx.SharedKV["confirmed_sink_ids"] = confirmedIDs
	o.Ctx.SharedKV["rejected_sink_ids"] = rejectedIDs
	GlobalEventBus.Publish(LogEvent{
		TaskID:  o.Task.ID,
		Message: fmt.Sprintf("[Pipeline Funnel] 混合漏斗初筛完成：总候选=%d，初筛确认=%d，防御/测试过滤=%d", len(candidates), len(confirmedIDs), len(rejectedIDs)),
	})
}

func (o *PipelineOrchestrator) runStage(ctx context.Context, agent ai.BaseAgent, inputKey string) error {
	startTime := time.Now()
	GlobalEventBus.Publish(LogEvent{
		TaskID:  o.Task.ID,
		Message: fmt.Sprintf("Starting %s", agent.Name()),
	})

	input := map[string]interface{}{}
	output, err := agent.Run(ctx, input)
	if err != nil {
		GlobalEventBus.Publish(LogEvent{
			TaskID:  o.Task.ID,
			Message: fmt.Sprintf("%s 执行失败：%v", agent.Name(), err),
		})
		return fmt.Errorf("agent %s failed: %w", agent.Name(), err)
	}

	duration := time.Since(startTime)
	GlobalEventBus.Publish(LogEvent{
		TaskID:  o.Task.ID,
		Message: fmt.Sprintf("%s completed in %v, Output: %v", agent.Name(), duration, output),
	})

	return nil
}
