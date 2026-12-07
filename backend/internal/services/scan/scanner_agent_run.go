package scan

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math"
	"path"
	goruntime "runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

func preAnalysisSeedScopeWithSource(task *models.ScanTask, rootPath, sourceScope string) string {
	base := preAnalysisSeedScope(task, rootPath)
	sourceScope = strings.TrimSpace(sourceScope)
	if base == "" || sourceScope == "" {
		return base
	}
	digest := sha256.Sum256([]byte(base + "\x00" + sourceScope))
	return fmt.Sprintf("%x", digest)
}

func scopedPreparedSeedsAgentID(sourceScope string) string {
	if tag := shortCheckpointScopeTag(sourceScope); tag != "" {
		return "pre_analysis_prepared_seeds:" + tag
	}
	return "pre_analysis_prepared_seeds"
}

func saveScopedPreAnalysisPreparedSeedsCheckpoint(db *gorm.DB, task *models.ScanTask, scope, sourceScope string, findings []models.Finding) {
	sourceScope = strings.TrimSpace(sourceScope)
	if sourceScope == "" {
		savePreAnalysisPreparedSeedsCheckpoint(db, task, scope, findings)
		return
	}
	if db == nil || task == nil || scope == "" || strings.TrimSpace(task.ID) == "" {
		return
	}
	state := map[string]interface{}{
		"version":      deterministicSeedCheckpointVersion,
		"scope":        scope,
		"source_scope": sourceScope,
		"findings":     findings,
	}
	raw, err := json.Marshal(state)
	if err != nil {
		return
	}
	row := models.AgentCheckpoint{
		Base:      models.Base{ID: uuid.NewSHA1(uuid.NameSpaceOID, []byte(task.ID+":"+sourceScope+":"+preAnalysisPreparedSeedsPhase)).String()},
		TaskID:    task.ID,
		AgentID:   scopedPreparedSeedsAgentID(sourceScope),
		AgentName: "Pre-Analysis Prepared Seeds",
		Phase:     preAnalysisPreparedSeedsPhase,
		Iteration: 1,
		StateJSON: string(raw),
	}
	_ = db.Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "id"}},
		DoUpdates: clause.AssignmentColumns([]string{"state_json", "iteration", "updated_at"}),
	}).Create(&row).Error
}

func restoreScopedPreAnalysisPreparedSeedsCheckpoint(db *gorm.DB, task *models.ScanTask, scope, sourceScope string) ([]models.Finding, bool) {
	sourceScope = strings.TrimSpace(sourceScope)
	if sourceScope == "" {
		return restorePreAnalysisPreparedSeedsCheckpoint(db, task, scope)
	}
	if db == nil || task == nil || scope == "" || strings.TrimSpace(task.ID) == "" {
		return nil, false
	}
	var checkpoints []models.AgentCheckpoint
	if db.Where("task_id = ? AND phase = ? AND agent_id = ?", task.ID, preAnalysisPreparedSeedsPhase, scopedPreparedSeedsAgentID(sourceScope)).
		Order("created_at DESC, id DESC").Find(&checkpoints).Error != nil || len(checkpoints) == 0 {
		return nil, false
	}
	var state struct {
		Version     string           `json:"version"`
		Scope       string           `json:"scope"`
		SourceScope string           `json:"source_scope"`
		Findings    []models.Finding `json:"findings"`
	}
	if json.Unmarshal([]byte(checkpoints[0].StateJSON), &state) != nil {
		return nil, false
	}
	if state.Scope != scope || state.SourceScope != sourceScope || len(state.Findings) == 0 {
		return nil, false
	}
	restored := make([]models.Finding, 0, len(state.Findings))
	for _, finding := range state.Findings {
		finding.ScanTaskID = task.ID
		finding.ProjectID = task.ProjectID
		restored = append(restored, finding)
	}
	return restored, true
}

func runAIAgentScan(db *gorm.DB, task *models.ScanTask, rootPath string, files []string, seedFindings []models.Finding, sourceScopes ...string) ([]models.Finding, error) {
	llmRuntime := ai.EffectiveRuntimeConfig(db, task.UserID)
	if !ai.RuntimeConfigAvailable(llmRuntime) {
		return nil, fmt.Errorf("LLM is not configured")
	}

	agentRuntime := ai.AgentRuntimeConfig(llmRuntime)
	adapter := ai.NewAdapterWithRuntimeConfig(agentRuntime)
	return runAIAgentScanWithActiveConfig(db, task, rootPath, files, seedFindings, adapter, agentRuntime, sourceScopes...)
}

func runAIAgentScanWithActiveConfig(db *gorm.DB, task *models.ScanTask, rootPath string, files []string, seedFindings []models.Finding, adapter ai.LLMAdapter, runtime ai.RuntimeConfig, sourceScopes ...string) ([]models.Finding, error) {
	baseCtx, stop := scanExecutionContext(db, task.ID)
	defer stop()
	runtime = ai.AgentRuntimeConfig(runtime)
	executionMode := scanLLMExecutionMode(task)
	srcScope := resolveCheckpointSourceScope(task, sourceScopes...)
	resumeAgent, resumeFindings, resumeErr := restoreAgentCheckpoint(db.WithContext(baseCtx), task.ID, srcScope)
	if resumeErr != nil {
		return nil, fmt.Errorf("读取 Agent 续扫检查点失败: %w", resumeErr)
	}
	semanticCtx, stopSemanticIndex := context.WithTimeout(baseCtx, codeSagTimeout())
	_, finishIndex := startPreparationProgress(db, task, "semantic_index", "跨文件语义索引", -1)
	semanticIndex := buildRepositorySemanticIndex(semanticCtx, rootPath, files)
	finishIndex()
	stopSemanticIndex()
	semanticAgentID := "repository_semantics"
	semanticStats := semanticIndex.stats()
	if srcScope != "" {
		semanticAgentID = "repository_semantics:" + shortCheckpointScopeTag(srcScope)
		semanticStats["source_scope"] = srcScope
	}
	recordAgentCheckpoint(db, task.ID, semanticAgentID, "Java/PHP Cross-File Evidence", "repository_semantic_index", len(semanticIndex.methods), semanticStats)
	if !semanticIndex.coverage.complete() {
		recordScanNotice(db, task, fmt.Sprintf("Java/PHP 跨文件索引覆盖不完整：文件=%d/%d，原因=%v；未知调用或未覆盖路径不能视为安全", semanticIndex.coverage.ProcessedFiles, semanticIndex.coverage.EligibleFiles, semanticIndex.coverage.SkipReasons))
	}
	if !semanticIndex.resolutionComplete {
		recordScanNotice(db, task, "Java/PHP 跨文件调用或框架绑定未完成；已保留部分源码证据及具体缺口，文件读取完成不代表关系分析完成。")
	}
	var chainIndex *businessChainIndex
	chainCompleted := restoreBusinessChainResults(db, task.ID, srcScope)
	var chainStates map[string]ai.BusinessChainState
	if selectedScanDimensions(task.Config)["security"] && parseScanSelection(task.Config).LogicScanMode != "off" {
		var stateErr error
		chainStates, stateErr = restoreBusinessChainStates(db, task.ID, srcScope)
		if stateErr != nil {
			return nil, stateErr
		}
		chainCtx, stopChainIndex := context.WithTimeout(baseCtx, codeSagTimeout())
		_, finishChains := startPreparationProgress(db, task, "business_chain_index", "独立业务链与函数安全摘要", -1)
		chainIndex = buildBusinessChainIndex(chainCtx, rootPath, files, semanticIndex)
		finishChains()
		stopChainIndex()
		if err := persistBusinessChainIndex(db, task, chainIndex, srcScope); err != nil {
			recordScanWarning(db, task, fmt.Sprintf("函数安全摘要外部持久化失败：%v；本次仍使用本地索引审计，重启后需要重建", err))
		}
		if len(chainIndex.gaps) > 0 {
			recordScanWarning(db, task, fmt.Sprintf("独立业务链清点存在 %d 个源码缺口；摘要不是安全结论，请查看 business_chain_plan 检查点", len(chainIndex.gaps)))
		}
	}
	var logicContext string
	seedScope := preAnalysisSeedScopeWithSource(task, rootPath, srcScope)
	preparedSeeds, preparedRestored := restoreScopedPreAnalysisPreparedSeedsCheckpoint(db, task, seedScope, srcScope)
	if preparedRestored {
		if resumeAgent != "" {
			seedFindings = resumeFindings
		} else {
			seedFindings = preparedSeeds
		}
		recordAgentToolEvent(db, task, "verification", "code_sag", "resumed", len(seedFindings), "已从检查点恢复前置图谱与逻辑候选，跳过重复 Code-SAG 图构建")
	} else if resumeAgent != "" {
		seedFindings = resumeFindings
	} else {
		_, finishLogic := startPreparationProgress(db, task, "logic_discovery", "逻辑候选与业务关系分析", -1)
		var logicFindings []models.Finding
		var logicGraph businessSemanticGraph
		logicFindings, logicContext, logicGraph = discoverBusinessLogicCandidates(rootPath, files, task, semanticIndex)
		finishLogic()
		if len(logicFindings) > 0 {
			seedFindings = mergeScanFindings(append(seedFindings, logicFindings...))
		}
		if logicContext != "" {
			recordAgentCheckpoint(db, task.ID, "logic_discovery", "Business Logic Graph", "logic_semantic_graph", len(logicFindings), map[string]interface{}{
				"candidates":         len(logicFindings),
				"mode":               parseScanSelection(task.Config).LogicScanMode,
				"source_fingerprint": logicGraph.SourceFingerprint,
				"eligible_files":     logicGraph.EligibleFiles,
				"processed_files":    logicGraph.Files,
				"skipped_files":      logicGraph.SkippedFiles,
				"coverage_complete":  logicGraph.CoverageComplete,
				"coverage_percent":   logicGraph.CoveragePercent,
				"source_shards":      logicGraph.SourceShards,
				"processed_bytes":    logicGraph.ProcessedBytes,
				"module_coverage":    logicGraph.ModuleCoverage,
				"skip_reasons":       logicGraph.SkipReasons,
			})
			if !logicGraph.CoverageComplete {
				recordScanNotice(db, task, fmt.Sprintf(
					"逻辑语义分析覆盖不完整：已处理 %d/%d 个候选源码或配置文件（%.2f%%），跳过原因=%v。未处理文件中的逻辑漏洞不能视为已覆盖。",
					logicGraph.Files, logicGraph.EligibleFiles, logicGraph.CoveragePercent, logicGraph.SkipReasons,
				))
			}
		}
		log.Printf("[Scan %s] deterministic business-logic discovery generated %d hypotheses; source coverage=%d/%d (%.2f%%), shards=%d, skipped=%v",
			task.ID, len(logicFindings), logicGraph.Files, logicGraph.EligibleFiles, logicGraph.CoveragePercent, logicGraph.SourceShards, logicGraph.SkipReasons)

		// Build deterministic repository graph evidence before selecting or
		// invoking the Analyzer. Previously Code-SAG ran only during finalization,
		// so Analyzer/Confirmer could not use its cross-file call references and
		// downgraded most otherwise decidable findings to manual review.
		seedFindings = mergeScanFindings(seedFindings)
		beforeNodes := findingChainNodeTotal(seedFindings)
		_, finishGraph := startPreparationProgress(db, task, "graph_evidence", "候选图谱补证", -1)
		seedFindings = enrichFindingsWithCodeSAG(db, task, rootPath, seedFindings, semanticIndex)
		finishGraph()
		seedFindings = mergeScanFindings(seedFindings)
		afterNodes := findingChainNodeTotal(seedFindings)
		recordAgentCheckpoint(db, task.ID, "code_sag_pre_analysis", "Code-SAG Pre-Analysis", "verification", len(seedFindings), map[string]interface{}{
			"candidate_findings": len(seedFindings),
			"chain_nodes_before": beforeNodes,
			"chain_nodes_after":  afterNodes,
			"completed":          true,
		})
		recordAgentFindingSetCheckpoint(db, task, "verification", "pre_analysis_code_sag", seedFindings)
		saveScopedPreAnalysisPreparedSeedsCheckpoint(db, task, seedScope, srcScope, seedFindings)
	}
	if executionMode != "stability" {
		if cachedSeeds, cacheStats, cacheErr := applyExactAutomatedVerdictKnowledge(db, task, seedFindings); cacheErr != nil {
			log.Printf("[Scan %s] pre-analysis exact verdict cache unavailable; continuing with live verification: %v", task.ID, cacheErr)
		} else {
			seedFindings = cachedSeeds
			if cacheStats.Matched > 0 {
				recordAgentCheckpoint(db, task.ID, "verdict_cache", "Pre-Analysis Exact Verdict Cache", "verification", cacheStats.Matched, map[string]interface{}{
					"execution_mode": executionMode, "eligible": cacheStats.Eligible, "matched": cacheStats.Matched,
					"confirmed": cacheStats.Confirmed, "rejected": cacheStats.Rejected,
				})
			}
		}
	}
	if resumeAgent == "" {
		seedFindings = injectBaselineConfirmedRegressionSeeds(db, task, rootPath, files, seedFindings, semanticIndex)
	}
	// Tool triage: unverified secrets go to model review, unreachable/dev-only
	// dependency advisories become component risks, Trivy lines are folded.
	var toolTriageCounts map[string]int
	seedFindings, toolTriageCounts = triageDeterministicToolFindings(rootPath, files, seedFindings, toolTriageOptions{RouteSecretsToModel: true})
	if len(toolTriageCounts) > 0 {
		recordAgentCheckpoint(db, task.ID, "tool_triage", "Deterministic Tool Triage", "verification", len(seedFindings), map[string]interface{}{"version": toolTriageVersion, "counts": toolTriageCounts})
	}
	// Project defense profile: located global defenses, template escaping and
	// raw interpolation facts shared by every verification stage.
	_, finishDefense := startPreparationProgress(db, task, "defense_profile", "项目级防御画像", -1)
	securityModels := loadSecurityModelLibrary(db, task.ProjectID, rootPath)
	defenseProfile := buildDefenseProfile(rootPath, files, securityModels)
	if coverage, notice := languageCoverage(rootPath, files); len(coverage) > 0 {
		recordAgentCheckpoint(db, task.ID, "language_coverage", "Language Support Coverage", "preparation", len(coverage), map[string]interface{}{"languages": coverage})
		if notice != "" {
			recordScanNotice(db, task, notice)
		}
	}
	var defenseTriageCounts, pathRuleCounts map[string]int
	seedFindings, defenseTriageCounts = applyDefenseProfileTriage(rootPath, files, seedFindings, securityModels)
	seedFindings, pathRuleCounts = applyAnalystPathRules(seedFindings, securityModels)
	for key, value := range pathRuleCounts {
		defenseTriageCounts["path_rule_"+key] = value
	}
	finishDefense()
	recordAgentCheckpoint(db, task.ID, "defense_profile", "Project Defense Profile", "verification", len(defenseProfile.Facts), map[string]interface{}{
		"policy": defenseProfile.Version, "facts": defenseProfile.Facts, "triage": defenseTriageCounts, "security_models": securityModels.Fingerprint(), "model_errors": securityModels.Errors,
	})
	// Review all candidates. The pipeline already has bounded per-request
	// batches and provider/task concurrency. A top-N selection left the tail
	// permanently unverified; it was never actually scheduled for another pass.
	selectedFindings, deferredFindings := selectAIAgentFindings(seedFindings, 0)
	selectedReviewFindings, totalReviewFindings := aiAgentReviewCoverage(selectedFindings, deferredFindings)
	// AIAgentMaxFileInputs is a scheduling window, not a repository coverage
	// limit. ScannerAgent already bounds each provider request by token budget,
	// batch cardinality and worker concurrency. Truncating the repository here
	// silently skipped the tail chunks of large files (for example routes/web.php)
	// even though those chunks could have been processed by later batches.
	inputSchedulingWindow := maxAIAgentFileInputs()
	agentSourceFiles := prioritizeAIAgentSourceFiles(rootPath, files, selectedFindings, 0)
	// Entry slices: one Scanner input per externally reachable entry point
	// with its call closure; entry-reachable files are read first under the
	// aggregate source budget.
	var entrySlices []string
	var entryReport entrySliceReport
	if scanEntrySlicesEnabled(task) {
		_, finishEntries := startPreparationProgress(db, task, "entry_slices", "入口切片与调用闭包", -1)
		var reachableFiles map[string]bool
		entrySlices, reachableFiles, entryReport = buildEntrySlices(rootPath, files, semanticIndex, defenseProfile)
		agentSourceFiles = prioritizeReachableSourceFiles(rootPath, agentSourceFiles, reachableFiles)
		finishEntries()
	}
	_, finishInputs := startPreparationProgress(db, task, "model_input", "模型输入分片准备", -1)
	uncappedAgentFiles, inputBuildReport := buildAgentFileInputsWithReport(rootPath, agentSourceFiles, agentCodeChunkTokenLimit(runtime), semanticIndex)
	finishInputs()
	uncappedInputs := len(uncappedAgentFiles)
	agentFiles := scheduleAllAIAgentFileInputs(uncappedAgentFiles, inputSchedulingWindow)
	if inputSchedulingWindow > 0 && uncappedInputs > inputSchedulingWindow {
		log.Printf("[Scan %s] AI source scheduling window=%d inputs=%d continuation_inputs=%d; full source coverage retained",
			task.ID, inputSchedulingWindow, uncappedInputs, uncappedInputs-inputSchedulingWindow)
	}
	sourceCoverage := aiAgentAuditableInputCoverageReport(
		rootPath, files, uncappedAgentFiles, agentFiles, inputBuildReport,
	)
	uncappedAgentFiles = nil
	sourceFilesSelected, sourceFilesTotal := sourceCoverage.SelectedFiles, sourceCoverage.TotalFiles
	sourceChunksSelected, sourceChunksTotal := sourceCoverage.SelectedChunks, sourceCoverage.TotalChunks
	sourceScopeComplete := sourceCoverage.Complete
	if len(sourceCoverage.PolicyExcludedFiles) > 0 {
		recordScanNotice(db, task, fmt.Sprintf("AI 业务源码范围：按策略排除 %d 个依赖分发/生成文件（包括浏览器库和生成文档）；这些文件不计入业务源码覆盖率，不代表已完成安全审查。依赖与密钥工具扫描仍独立执行。", len(sourceCoverage.PolicyExcludedFiles)))
	}
	if len(agentFiles) == 0 && (chainIndex == nil || len(chainIndex.jobs) == 0) {
		log.Printf("[Scan %s] AI agent scan skipped: no eligible files", task.ID)
		return append([]models.Finding(nil), seedFindings...), nil
	}
	if message := aiDeepReviewBudgetMessage(
		len(agentSourceFiles), len(files),
		len(agentFiles), uncappedInputs,
		selectedReviewFindings, totalReviewFindings,
	); message != "" {
		recordScanNotice(db, task, message)
	}
	log.Printf(
		"[Scan %s] AI review selection reviewable=%d/%d deterministic_bypassed=%d deferred=%d",
		task.ID, selectedReviewFindings, totalReviewFindings,
		len(selectedFindings)-selectedReviewFindings, len(deferredFindings),
	)
	_, finishContext := startPreparationProgress(db, task, "evidence_context", "检索与证据上下文准备", -1)
	ragContext := buildAgentEvidenceContext(rootPath, agentSourceFiles, selectedFindings, runtime)
	finishContext()

	agentContext := baseAIAgentPromptContext(task)
	agentContext["llm_execution_mode"] = executionMode
	agentContext["scanner_batch_max_items"] = strconv.Itoa(runtime.ScannerBatchMax)
	agentContext["scanner_model"] = firstNonEmpty(runtime.ScannerModel, runtime.Model)
	agentContext["analyzer_model"] = firstNonEmpty(runtime.AnalyzerModel, runtime.Model)
	agentContext["confirmer_model"] = firstNonEmpty(runtime.ConfirmerModel, runtime.AnalyzerModel, runtime.Model)
	if logicContext != "" {
		agentContext["logic_context"] = logicContext
	}
	if ragContext != "" {
		agentContext["rag_context"] = ragContext
		log.Printf("[Scan %s] AI agent deterministic source context enabled", task.ID)
	}
	_, finishProfile := startPreparationProgress(db, task, "framework_profile", "框架与增量影响范围分析", -1)
	profile := detectFrameworkProfile(rootPath, files)
	if len(profile.Frameworks) > 0 || len(profile.Languages) > 0 {
		agentContext["framework_profile"] = frameworkProfileJSON(profile)
	}
	changeProfile := buildIncrementalChangeRiskProfile(rootPath, task, files)
	finishProfile()
	if changeContext := changeRiskProfileJSON(changeProfile); changeContext != "" {
		agentContext["change_risk_profile"] = changeContext
		log.Printf("[Scan %s] incremental change risk profile tags=%s changed=%d impact=%d", task.ID, strings.Join(changeProfile.Tags, ","), changeProfile.ChangedFiles, changeProfile.SelectedImpactFiles)
	}
	knowledgePacks := ai.SelectAuditKnowledgePacks(ai.AuditKnowledgeSelection{
		Languages:  profile.Languages,
		Frameworks: profile.Frameworks,
		Dimensions: parseScanSelection(task.Config).Dimensions,
		Files:      files,
		RiskTags:   changeProfile.Tags,
		Limit:      8,
	})
	if knowledgeContext := ai.RenderAuditKnowledgeContext(knowledgePacks); knowledgeContext != "" {
		agentContext["knowledge_context"] = knowledgeContext
		knowledgeIDs := make([]string, 0, len(knowledgePacks))
		for _, pack := range knowledgePacks {
			knowledgeIDs = append(knowledgeIDs, pack.ID+"@"+pack.Version)
		}
		agentContext["knowledge_pack_ids"] = strings.Join(knowledgeIDs, ", ")
		log.Printf("[Scan %s] approved knowledge packs=%s", task.ID, agentContext["knowledge_pack_ids"])
	}
	for key, value := range loadAgentPromptContext(db) {
		agentContext[key] = value
	}
	if customRules := buildAgentCustomRuleContext(loadLLMScanRules(db, scanProjectForRules(db, task), files)); customRules != "" {
		agentContext["custom_rules"] = customRules
	}
	if auditInfo := buildAuditInfoContext(db, task); auditInfo != "" {
		agentContext["audit_info"] = auditInfo
	}
	promptBudget := ai.PromptBudgetForRuntime(runtime)
	agentContext = ai.BudgetAgentContext(agentContext, promptBudget.MaxInput*35/100)
	// Rendered per finding/batch by category, so it is kept outside the
	// shared context budget; the Analyzer reserves room for it.
	if profileJSON := defenseProfileJSON(defenseProfile); profileJSON != "" {
		agentContext["defense_profile_json"] = profileJSON
	}
	agentContext["agent_source_scope_complete"] = strconv.FormatBool(sourceScopeComplete)
	sourceScopePercent := percentage(sourceFilesSelected, sourceFilesTotal)
	if chunkPercent := percentage(sourceChunksSelected, sourceChunksTotal); chunkPercent < sourceScopePercent {
		sourceScopePercent = chunkPercent
	}
	agentContext["agent_source_scope_percent"] = strconv.FormatFloat(sourceScopePercent, 'f', 2, 64)
	agentContext["agent_source_files_selected"] = strconv.Itoa(sourceFilesSelected)
	agentContext["agent_source_files_total"] = strconv.Itoa(sourceFilesTotal)
	agentContext["agent_source_chunks_selected"] = strconv.Itoa(sourceChunksSelected)
	agentContext["agent_source_chunks_total"] = strconv.Itoa(sourceChunksTotal)
	agentContext["agent_source_policy_excluded_count"] = strconv.Itoa(len(sourceCoverage.PolicyExcludedFiles))
	if raw, marshalErr := json.Marshal(sourceCoverage.PolicyExcludedFiles[:min(20, len(sourceCoverage.PolicyExcludedFiles))]); marshalErr == nil {
		agentContext["agent_source_policy_excluded_sample"] = string(raw)
	}
	if raw, marshalErr := json.Marshal(sourceCoverage.UncoveredFiles); marshalErr == nil {
		agentContext["agent_source_uncovered_files"] = string(raw)
	}
	if raw, marshalErr := json.Marshal(sourceCoverage.UncoveredReasons); marshalErr == nil {
		agentContext["agent_source_uncovered_reasons"] = string(raw)
	}
	if raw, marshalErr := json.Marshal(sourceCoverage.SkipReasonCounts); marshalErr == nil {
		agentContext["agent_source_skip_reason_counts"] = string(raw)
	}
	agentContext["agent_source_empty_files"] = strconv.Itoa(sourceCoverage.EmptyFiles)
	if len(sourceCoverage.UncoveredFiles) > 0 {
		displayedUncovered := sourceCoverage.UncoveredFiles[:min(len(sourceCoverage.UncoveredFiles), 20)]
		log.Printf("[Scan %s] AI auditable source coverage incomplete: files=%d/%d chunks=%d/%d uncovered=%v reasons=%v",
			task.ID, sourceFilesSelected, sourceFilesTotal, sourceChunksSelected, sourceChunksTotal,
			displayedUncovered, sourceCoverage.SkipReasonCounts)
		notice := fmt.Sprintf("AI 可审计源码覆盖不完整：文件=%d/%d，分片=%d/%d，未覆盖=%s，原因=%v。最终证据门禁只会将涉及这些路径的候选保留待复核。",
			sourceFilesSelected, sourceFilesTotal, sourceChunksSelected, sourceChunksTotal,
			strings.Join(displayedUncovered, ", "), sourceCoverage.SkipReasonCounts)
		if len(displayedUncovered) < len(sourceCoverage.UncoveredFiles) {
			notice += fmt.Sprintf("（另有 %d 个未展开路径）", len(sourceCoverage.UncoveredFiles)-len(displayedUncovered))
		}
		recordScanNotice(db, task, notice)
	}
	if len(entrySlices) > 0 {
		agentFiles = append(append([]string(nil), entrySlices...), agentFiles...)
		entrySlices = nil
	}
	perspectivePlan := buildScannerPerspectivePlan(task, agentFiles, securityModels, executionMode)
	if perspectivePlan != nil {
		agentContext[ai.ScannerPerspectivePlanContextKey] = scannerPerspectivePlanJSON(perspectivePlan)
		recordAgentCheckpoint(db, task.ID, "perspective_plan", "Perspective Plan", "analysis_telemetry", len(perspectivePlan.Inputs), perspectivePlanSummary(perspectivePlan))
	}
	if entryReport.Entries > 0 {
		recordAgentCheckpoint(db, task.ID, "entry_slices", "Entry Slices", "analysis_telemetry", entryReport.Sliced, map[string]interface{}{"report": entryReport, "entry_ids": firstStrings(entryReport.EntryIDs, 200)})
		if entryReport.SkippedBudget > 0 || entryReport.Unresolved > 0 {
			recordScanNotice(db, task, fmt.Sprintf("入口切片：共 %d 个入口，已打包 %d 个；超出切片预算 %d 个、处理函数未解析 %d 个（这些入口仍通过文件分片审计）。", entryReport.Entries, entryReport.Sliced, entryReport.SkippedBudget, entryReport.Unresolved))
		}
	}
	trackedAdapter := ai.NewFatalLLMTrackingAdapter(adapter)
	stageAdapter := func(model string) *ai.FatalLLMTrackingAdapter {
		model = strings.TrimSpace(model)
		if model == "" || strings.EqualFold(model, runtime.Model) {
			return trackedAdapter
		}
		stageRuntime := runtime
		stageRuntime.Model = model
		return ai.NewFatalLLMTrackingAdapter(ai.NewAdapterWithRuntimeConfig(stageRuntime))
	}
	scannerRuntime := runtime
	scannerModel := strings.TrimSpace(runtime.ScannerModel)
	scannerBase := adapter
	scannerUsesDefaultAdapter := true
	if scannerModel != "" && !strings.EqualFold(scannerModel, runtime.Model) {
		scannerRuntime.Model = scannerModel
		scannerBase = ai.NewAdapterWithRuntimeConfig(scannerRuntime)
		scannerUsesDefaultAdapter = false
	}
	responseReuseEnabled := scannerResponseReuseEnabled(executionMode)
	var trackedScanner *ai.FatalLLMTrackingAdapter
	if responseReuseEnabled {
		scannerBase = ai.WithDeterministicResponseCache(scannerBase, scannerRuntime, "scanner-discovery-v5-url-protocol-evidence")
		trackedScanner = ai.NewFatalLLMTrackingAdapter(scannerBase)
	} else if scannerUsesDefaultAdapter {
		trackedScanner = trackedAdapter
	} else {
		trackedScanner = ai.NewFatalLLMTrackingAdapter(scannerBase)
	}
	trackedAnalyzer := stageAdapter(runtime.AnalyzerModel)
	trackedConfirmer := stageAdapter(firstNonEmpty(runtime.ConfirmerModel, runtime.AnalyzerModel))
	businessChainRerun := chainIndex != nil && businessChainsNeedScannerRerun(chainIndex.jobs, chainCompleted, chainStates)
	if resumeAgent != "" {
		if businessChainRerun {
			resumeAgent = string(ai.AgentScanner)
		}
		agentContext["resume_agent"] = resumeAgent
	}
	scannerCompletedInputs, scannerResumeFindings := restoreScannerBatchCheckpoints(db, task.ID, srcScope)

	_, finishPlan := startPreparationProgress(db, task, "model_plan", "模型批次与证据输入编排", -1)
	evidenceResolver := newRepositoryEvidenceResolver(rootPath, files, semanticIndex)
	evidenceResolver.selectionConfig = task.Config
	evidenceResolver.promptBudget = ai.PromptBudgetForRuntime(runtime).MaxInput
	selectionInventory := buildSourceSelectionInventory(baseCtx, rootPath, files, task.Config)
	recordAgentCheckpoint(db, task.ID, "source_selection", "Source Selection Inventory", "preparation", 0, map[string]interface{}{"selection": selectionInventory, "semantic_read_coverage": semanticIndex.coverage})
	lookups := newLookupAudit(evidenceResolver, func(violation LookupViolation) {
		recordAgentCheckpoint(db, task.ID, "verification", lookupAuditAgent, "lookup_audit", 0, map[string]interface{}{"violation": violation})
	})
	defer recordLookupAuditTotals(db, task, lookups)
	prefetcher := newEvidencePrefetcher(rootPath, files, evidenceResolver, defenseProfile).withCalleeSummaries(securityModels)
	chainLimits, _ := businessChainLimitsForTask(task)
	if !taskHasFrozenBusinessChainLimits(task) {
		chainLimits = ai.AdaptiveBusinessChainLimits(chainLimits, task.Config, runtime.ContextWindow)
	} else if !taskHasExplicitBusinessChainBudget(task.Config) && runtime.ContextWindow > 32768 && chainLimits.MaxReservedTokens < 2048000 {
		chainLimits.MaxReservedTokens = 2048000
	}
	var repoFacts []string
	if tenantFact := evidenceResolver.tenantScopeFact(baseCtx); tenantFact != "" {
		repoFacts = append(repoFacts, tenantFact)
	}
	repoFacts = append(repoFacts, evidenceResolver.repositoryArchitectureFacts(baseCtx)...)
	input := ai.AgentInput{
		BusinessChainLimits: chainLimits,
		BusinessInvariants:  parseScanSelection(task.Config).BusinessInvariants,
		DependencyFacts:     evidenceResolver.dependencyFacts(""),
		RepositoryFacts:     repoFacts,
		// The physical workspace contains the task UUID. It is not usable by the
		// remote model and made otherwise identical paired scans receive
		// different prompts (and therefore different seeded generations).
		ProjectPath:            ".",
		WorkspacePath:          rootPath,
		FilePaths:              relativeAgentFilePaths(rootPath, files),
		Files:                  agentFiles,
		Context:                agentContext,
		Findings:               modelFindingsToAgentInputs(selectedFindings),
		ScannerCompletedInputs: scannerCompletedInputs,
		ScannerResumeFindings:  scannerResumeFindings,
		WorkerLimit:            runtime.PerTaskBurst,
		// Index-owned evidence first (it rebuilds RepositoryEvidence), then the
		// deterministic prefetch merges predictable references on top.
		PrepareFindingEvidence: composeFindingEvidencePreparers(semanticIndex.prepareFindingsObserved(db, task), prefetcher.prefetch, evidenceResolver.prepareDependencyFacts),
		ResolveFindingEvidence: lookups.resolve,
		EvidenceRecoveryBudget: ai.NewCandidateEvidenceRecoveryBudget(10),
		EvidenceRecoveryProgress: func(event ai.EvidenceRecoveryEvent) {
			recordAgentCheckpoint(db, task.ID, "verification", "Evidence Recovery", "evidence_recovery", len(event.Trace.Steps), map[string]interface{}{"finding_id": event.CandidateID, "file_path": event.FilePath, "trace": event.Trace})
		},
	}
	if chainIndex != nil {
		input.BusinessChainJobs = chainIndex.jobs
		input.PrepareBusinessChain = chainIndex.prepare
		input.CompletedBusinessChains = chainCompleted
		input.BusinessChainStates = chainStates
		input.SaveBusinessChainState = func(state ai.BusinessChainState) error {
			return persistBusinessChainState(db, task.ID, state, srcScope)
		}
		input.BusinessChainProgress = func(progress ai.BusinessChainProgress) {
			recordBusinessChainProgress(db, task, progress, srcScope)
		}
		if len(chainIndex.jobs) > 0 {
			recordBusinessChainProgress(db, task, ai.BusinessChainProgress{Planned: len(chainIndex.jobs), Result: ai.BusinessChainResult{Status: "planned"}}, srcScope)
		}
	}
	// Candidate-level verdict resume: decisive Analyzer/Confirmer verdicts and
	// step-level evidence_recovery progress of a paused/warning scan are restored
	// instead of re-spending model calls or re-fetching repository files.
	wireAgentVerdictResumeWithResolver(db, task, &input, evidenceResolver, srcScope)
	if resumeAgent != "" {
		resumeAgent = resolveResumedAgentStage(resumeAgent, agentFiles, perspectivePlan, scannerCompletedInputs, businessChainRerun, input)
		agentContext["resume_agent"] = resumeAgent
		if input.Context != nil {
			input.Context["resume_agent"] = resumeAgent
		}
		if strings.EqualFold(resumeAgent, string(ai.AgentConfirmer)) {
			input.Findings = restoreAnalyzerVerdictsForFailedConfirmer(input.Findings, input.AnalyzerCompletedCandidates)
		}
	}
	originalScannerContextTokens, scopedScannerContextTokens := ai.ScannerPromptContextTokenCounts(trackedScanner, input)
	plannedScannerBatches := ai.ScannerPlannedBatchCount(trackedScanner, input, runtime.ScannerBatchMax)
	agentTimeoutSecondsValue := agentTimeoutSeconds(runtime.Timeout, plannedScannerBatches+len(input.BusinessChainJobs)*3, selectedReviewFindings, input.WorkerLimit)
	agentTimeout := time.Duration(agentTimeoutSecondsValue) * time.Second
	log.Printf("[Scan %s] AI agent execution plan source_inputs=%d scanner_batches=%d review_findings=%d worker_limit=%d request_timeout_seconds=%d aggregate_timeout_seconds=%d scanner_context_tokens_before=%d scanner_context_tokens_after=%d scanner_context_tokens_saved=%d scanner_response_reuse_enabled=%t execution_mode=%s",
		task.ID, len(agentFiles), plannedScannerBatches, selectedReviewFindings, input.WorkerLimit, runtime.Timeout, agentTimeoutSecondsValue,
		originalScannerContextTokens, scopedScannerContextTokens, max(0, originalScannerContextTokens-scopedScannerContextTokens), responseReuseEnabled, executionMode)
	ctx, cancel := context.WithTimeout(baseCtx, agentTimeout)
	defer cancel()
	ctx = ai.WithLLMTaskID(ctx, task.ID)
	ctx, responseReuseObserver := ai.ObserveDeterministicResponseReuse(ctx)
	orchestrator := ai.NewOrchestratorWithStageAdapters(trackedAdapter, trackedScanner, trackedAnalyzer, trackedConfirmer, agentTimeout)
	// High-impact review. The second model is deliberately not wrapped in the
	// fatal-error tracker: its unavailability withholds nothing and must never
	// abort the scan.
	highImpact := ai.HighImpactReviewConfig{Adversarial: runtime.AdversarialReview}
	if secondRuntime, ok := ai.SecondOpinionRuntimeConfig(runtime); ok {
		highImpact.SecondOpinion = ai.NewAdapterWithRuntimeConfig(secondRuntime)
		agentContext["second_opinion_model"] = secondRuntime.Provider + "/" + secondRuntime.Model
	}
	orchestrator.ConfigureHighImpactReview(highImpact)
	recordAgentCheckpoint(db, task.ID, "high_impact_review", "High-Impact Review", "verification", 0, map[string]interface{}{
		"policy": ai.HighImpactReviewPolicy, "adversarial": highImpact.Adversarial, "second_opinion": agentContext["second_opinion_model"],
	})
	var agentProgressMu sync.Mutex
	input.Progress = func(progress ai.AgentProgress) {
		agentProgressMu.Lock()
		recordAgentWorkProgress(db, task, progress, srcScope)
		agentProgressMu.Unlock()
	}

	finishPlan()
	var stageDegradedMu sync.Mutex
	var stageDegradedErr *StageGatewayDegradedError
	agentOutputs, err := orchestrator.Run(ctx, input, func(event ai.Event) {
		eventMessage := compactAIEventMessage(event)
		if notice, ok := event.Metadata["business_chain_external_notice"].(string); ok && strings.TrimSpace(notice) != "" {
			recordScanNotice(db, task, strings.TrimSpace(notice))
		}
		if notice, ok := event.Metadata["business_chain_inconclusive_notice"].(string); ok && strings.TrimSpace(notice) != "" {
			recordScanNotice(db, task, strings.TrimSpace(notice))
		}
		if event.Partial {
			recordScanWarning(db, task, partialAIStageWarning(event, eventMessage))
		}
		log.Printf("[Scan %s] AI agent event type=%s agent=%s findings=%d message=%s",
			task.ID, event.Type, event.Agent, event.Findings, trimCommandOutput(eventMessage))
		recordAgentEvent(db, task.ID, event.Type, firstNonEmpty(event.Agent, "analysis"), firstNonEmpty(event.Agent, "Analysis Agent"),
			"analysis", "", agentEventStatus(event.Type), eventMessage, mergeAgentEventMetadata(event.Metadata, map[string]interface{}{"findings": event.Findings}))
		if shouldRecordAgentResumeCheckpoint(event) {
			snapshot := compactAgentCheckpointSnapshot(event.Snapshot)
			resumeState := map[string]interface{}{"event_type": event.Type, "message": eventMessage, "findings": event.Findings, "agent_iteration": event.Iter, "next_agent": event.NextAgent, "snapshot": snapshot}
			if srcScope != "" {
				resumeState["source_scope"] = srcScope
			}
			recordAgentCheckpoint(db, task.ID, firstNonEmpty(event.Agent, "orchestrator"), firstNonEmpty(event.Agent, "Agent Orchestrator"), "agent_stage_resume", event.Iter, resumeState)
		}
		if event.Partial {
			if degraded := detectStageGatewayDegradation(event); degraded != nil {
				stageDegradedMu.Lock()
				if stageDegradedErr == nil {
					stageDegradedErr = degraded
					log.Printf("[Scan %s] AI stage gateway failure-rate guard triggered (%s failed=%d/%d): %s",
						task.ID, degraded.Stage, degraded.Failed, degraded.Planned, degraded.Detail)
					cancel()
				}
				stageDegradedMu.Unlock()
			}
		}
	})
	recordAgentCheckpoint(db, task.ID, "evidence_prefetch", "Deterministic Evidence Prefetch", "verification", prefetcher.Stats()["findings_enriched"], map[string]interface{}{"version": evidencePrefetchVersion, "stats": prefetcher.Stats()})
	// Release large repository indexes and source chunk slices before finalization.
	input.Files = nil
	agentFiles = nil
	chainIndex = nil
	semanticIndex = nil
	prefetcher = nil
	goruntime.GC()
	stageDegradedMu.Lock()
	latchedStageDegraded := stageDegradedErr
	stageDegradedMu.Unlock()
	if err == nil && latchedStageDegraded == nil {
		recordEntryCoverage(db, task, entryReport)
		if continuation := scheduleCoverageContinuation(db, task, sourceCoverage.UncoveredFiles, sourceCoverage.UncoveredReasons); continuation.Files > 0 {
			recordAgentCheckpoint(db, task.ID, "coverage_continuation", "Coverage Continuation", "analysis_telemetry", continuation.Files, map[string]interface{}{"decision": continuation})
		}
	}
	responseReuse := responseReuseObserver.Snapshot()
	log.Printf("[Scan %s] Scanner exact-response reuse enabled=%t cache_hits=%d coalesced_waiters=%d truncated_reuses=%d",
		task.ID, responseReuseEnabled, responseReuse.CacheHits, responseReuse.CoalescedWaiters, responseReuse.TruncatedReuses)
	recordAgentCheckpoint(db, task.ID, "scanner_response_reuse", "Scanner Exact Response Reuse", "analysis_telemetry", int(responseReuse.CacheHits+responseReuse.CoalescedWaiters), map[string]interface{}{
		"enabled": responseReuseEnabled, "execution_mode": executionMode,
		"cache_hits": responseReuse.CacheHits, "coalesced_waiters": responseReuse.CoalescedWaiters,
		"truncated_reuses": responseReuse.TruncatedReuses,
	})
	var fatalErr error
	seenTrackers := map[*ai.FatalLLMTrackingAdapter]bool{}
	for _, tracker := range []*ai.FatalLLMTrackingAdapter{trackedAdapter, trackedScanner, trackedAnalyzer, trackedConfirmer} {
		if tracker == nil || seenTrackers[tracker] {
			continue
		}
		seenTrackers[tracker] = true
		if fatalErr = tracker.FatalError(); fatalErr != nil {
			break
		}
	}
	if fatalErr != nil {
		var cooldownErr *ai.ProviderCooldownError
		if errors.As(fatalErr, &cooldownErr) {
			log.Printf("[Scan %s] AI agent provider circuit breaker open (%s): %v", task.ID, firstNonEmpty(cooldownErr.Kind, "rate_limit"), fatalErr)
			return nil, fatalErr
		}
		log.Printf("[Scan %s] AI agent provider authentication/authorization failed: %v", task.ID, fatalErr)
		return nil, fmt.Errorf("LLM provider request denied：请结合原始状态码检查凭据、账号额度、网关策略及上游响应后重新扫描：%w", fatalErr)
	}
	if latchedStageDegraded != nil && !activeScanCancelled(task) && !isScanCancelled(db, task.ID) {
		log.Printf("[Scan %s] AI agent stage gateway degraded (%s %d/%d): %v", task.ID, latchedStageDegraded.Stage, latchedStageDegraded.Failed, latchedStageDegraded.Planned, latchedStageDegraded)
		return nil, latchedStageDegraded
	}
	if err != nil {
		var cooldownErr *ai.ProviderCooldownError
		if errors.As(err, &cooldownErr) {
			log.Printf("[Scan %s] AI agent provider circuit breaker open (%s): %v", task.ID, firstNonEmpty(cooldownErr.Kind, "rate_limit"), err)
			return nil, cooldownErr
		}
		log.Printf("[Scan %s] AI agent scan failed: %v", task.ID, err)
		return nil, err
	}

	mergedByKey := make(map[string]models.Finding, len(agentOutputs)+len(deferredFindings))
	order := make([]string, 0, len(agentOutputs)+len(deferredFindings))
	for _, output := range agentOutputs {
		finding, ok := agentInputToModelFinding(task, rootPath, output)
		if !ok {
			continue
		}

		key := agentModelFindingKey(finding)
		if existing, exists := mergedByKey[key]; exists {
			mergedByKey[key] = mergeFinding(existing, finding)
			continue
		}
		mergedByKey[key] = finding
		order = append(order, key)
	}
	for _, finding := range deferredFindings {
		key := agentModelFindingKey(finding)
		if _, exists := mergedByKey[key]; exists {
			continue
		}
		order = append(order, key)
		mergedByKey[key] = finding
	}

	findings := make([]models.Finding, 0, len(order))
	for _, key := range order {
		findings = append(findings, mergedByKey[key])
	}

	log.Printf("[Scan %s] AI agent scan completed: %d findings", task.ID, len(findings))
	return findings, nil
}

func scannerResponseReuseEnabled(executionMode string) bool {
	return !strings.EqualFold(strings.TrimSpace(executionMode), "stability")
}

func taskHasFrozenBusinessChainLimits(task *models.ScanTask) bool {
	if task == nil || strings.TrimSpace(task.SnapshotJSON) == "" {
		return false
	}
	var snapshot struct {
		Limits struct {
			BusinessChain *ai.BusinessChainLimits `json:"business_chain"`
		} `json:"limits"`
	}
	return json.Unmarshal([]byte(task.SnapshotJSON), &snapshot) == nil && snapshot.Limits.BusinessChain != nil
}

func recordAgentWorkProgress(db *gorm.DB, task *models.ScanTask, progress ai.AgentProgress, sourceScopes ...string) {
	if db == nil || task == nil || strings.TrimSpace(string(progress.Agent)) == "" || strings.TrimSpace(progress.Status) == "" {
		return
	}
	srcScope := resolveCheckpointSourceScope(task, sourceScopes...)
	processed := progress.CompletedInputs + progress.FailedInputs
	provider := ai.CurrentLLMTaskConcurrency(task.ID)
	progress.ProviderActive = provider.Active
	progress.ProviderQueued = provider.Queued
	progress.ProviderLimit = provider.Limit
	progressPercent := 0.0
	if progress.PlannedInputs > 0 {
		progressPercent = math.Min(100, float64(processed)*100/float64(progress.PlannedInputs))
	}
	metadata := map[string]interface{}{
		"unit_id": progress.UnitID, "input_fingerprints": progress.InputFingerprints,
		"unit_index": progress.UnitIndex, "unit_total": progress.UnitTotal,
		"input_count": len(progress.InputFingerprints), "finding_count": len(progress.Findings),
		"planned_inputs": progress.PlannedInputs, "completed_inputs": progress.CompletedInputs,
		"failed_inputs": progress.FailedInputs, "processed_inputs": processed,
		"active_units": progress.ActiveUnits, "findings_total": progress.FindingsTotal,
		"provider_active": progress.ProviderActive, "provider_queued": progress.ProviderQueued,
		"provider_limit":   progress.ProviderLimit,
		"progress_percent": progressPercent, "total_dynamic": progress.TotalDynamic,
		"stalled_seconds": progress.StalledSeconds,
	}
	log.Printf("[Scan %s] AI work progress agent=%s status=%s unit=%s processed=%d/%d failed=%d active=%d provider_active=%d provider_queued=%d provider_limit=%d stalled_seconds=%d message=%s",
		task.ID, progress.Agent, progress.Status, progress.UnitID, processed, progress.PlannedInputs, progress.FailedInputs,
		progress.ActiveUnits, progress.ProviderActive, progress.ProviderQueued, progress.ProviderLimit, progress.StalledSeconds, trimCommandOutput(progress.Message))
	if progress.Agent == ai.AgentScanner && progress.Status == "completed" {
		state := map[string]interface{}{
			"unit_id": progress.UnitID, "completed_inputs": progress.InputFingerprints,
			"findings": progress.Findings, "completed_at": time.Now().UTC(),
		}
		if srcScope != "" {
			state["source_scope"] = srcScope
		}
		recordAgentCheckpoint(db, task.ID, "scanner", "Scan Agent", "scanner_batch", len(progress.InputFingerprints), state)
	}
	eventType, agentName, toolName := agentProgressEventIdentity(progress)
	if perspectiveProgress(progress) {
		metadata["pass"] = "perspective"
	}
	recordAgentEvent(
		db, task.ID, eventType, string(progress.Agent), agentName, "analysis", toolName,
		progress.Status, agentWorkProgressMessage(progress), metadata,
	)
}

func agentWorkProgressMessage(progress ai.AgentProgress) string {
	if progress.Status == "stalled" {
		return fmt.Sprintf("LLM %s 阶段已 %s 无新的完成或失败结果；当前模型执行中 %d，排队 %d。%s",
			progress.Agent, (time.Duration(progress.StalledSeconds) * time.Second).Round(time.Second), progress.ProviderActive, progress.ProviderQueued, progress.Message)
	}
	processed := progress.CompletedInputs + progress.FailedInputs
	total := strconv.Itoa(progress.PlannedInputs)
	if progress.TotalDynamic {
		total = "动态规划中"
	}
	unit := ""
	if progress.UnitIndex > 0 {
		unit = fmt.Sprintf("，当前工作单元 %d", progress.UnitIndex)
		if progress.UnitTotal > 0 {
			unit += fmt.Sprintf("/%d", progress.UnitTotal)
		}
	}
	failures := ""
	if progress.FailedInputs > 0 {
		failures = fmt.Sprintf("，失败 %d", progress.FailedInputs)
	}
	active := fmt.Sprintf("，活跃工作线程 %d，模型执行中 %d，排队 %d", progress.ActiveUnits, progress.ProviderActive, progress.ProviderQueued)
	switch progress.Agent {
	case ai.AgentScanner:
		if perspectiveProgress(progress) {
			return fmt.Sprintf("LLM 专项视角补扫：已完成 %d/%s 个请求%s%s%s", processed, total, failures, active, unit)
		}
		return fmt.Sprintf("LLM 源码扫描：已处理 %d/%s 个源码分片%s%s%s，累计候选 %d", processed, total, failures, active, unit, progress.FindingsTotal)
	case ai.AgentAnalyzer:
		return fmt.Sprintf("LLM 候选分析：已分析 %d/%s 个候选%s%s%s，已形成判定 %d", processed, total, failures, active, unit, progress.FindingsTotal)
	case ai.AgentConfirmer:
		return fmt.Sprintf("LLM 独立复核：已复核 %d/%s 个候选%s%s%s", processed, total, failures, active, unit)
	default:
		return firstNonEmpty(strings.TrimSpace(progress.Message), string(progress.Agent)+" progress "+progress.Status)
	}
}

func agentProgressEventIdentity(progress ai.AgentProgress) (eventType, agentName, toolName string) {
	eventType = string(progress.Agent) + "_progress"
	agentName = string(progress.Agent) + " Agent"
	toolName = "llm_" + string(progress.Agent)
	switch progress.Agent {
	case ai.AgentScanner:
		if perspectiveProgress(progress) {
			// The perspective re-audit runs after the source chunks with its own
			// request count; sharing scanner_batch replaced 232/232 source
			// chunks with x/64 requests on the progress page until completion.
			return "scanner_perspective", "Scan Agent", "llm_perspective_pass"
		}
		return "scanner_batch", "Scan Agent", "llm_source_batch"
	case ai.AgentAnalyzer:
		agentName, toolName = "Analyzer Agent", "llm_candidate_analysis"
	case ai.AgentConfirmer:
		agentName, toolName = "Confirmer Agent", "llm_independent_confirmation"
	}
	return eventType, agentName, toolName
}

func perspectiveProgress(progress ai.AgentProgress) bool {
	return progress.Agent == ai.AgentScanner && strings.HasPrefix(progress.UnitID, ai.PerspectiveUnitPrefix)
}

func restoreScannerBatchCheckpoints(db *gorm.DB, taskID string, sourceScopes ...string) (map[string]bool, []ai.FindingInput) {
	completed := make(map[string]bool)
	if db == nil || strings.TrimSpace(taskID) == "" {
		return completed, nil
	}
	srcScope := resolveCheckpointSourceScope(nil, sourceScopes...)
	var checkpoints []models.AgentCheckpoint
	if db.Where("task_id = ? AND phase = ?", taskID, "scanner_batch").Order("created_at ASC, id ASC").Find(&checkpoints).Error != nil {
		return completed, nil
	}
	findings := make([]ai.FindingInput, 0)
	seenFindings := make(map[string]bool)
	for _, checkpoint := range checkpoints {
		var state struct {
			SourceScope     string            `json:"source_scope"`
			CompletedInputs []string          `json:"completed_inputs"`
			Findings        []ai.FindingInput `json:"findings"`
		}
		if json.Unmarshal([]byte(checkpoint.StateJSON), &state) != nil {
			continue
		}
		if srcScope != "" && state.SourceScope != srcScope {
			continue
		}
		for _, fingerprint := range state.CompletedInputs {
			if fingerprint = strings.TrimSpace(fingerprint); fingerprint != "" {
				completed[fingerprint] = true
			}
		}
		for _, finding := range state.Findings {
			key := strings.ToLower(strings.Join([]string{
				cleanAgentFilePath(finding.FilePath), fmt.Sprintf("%d", finding.LineNumber),
				finding.Title, finding.Category, finding.CWE,
			}, "|"))
			if seenFindings[key] {
				continue
			}
			seenFindings[key] = true
			findings = append(findings, finding)
		}
	}
	return completed, findings
}

func mergeAgentEventMetadata(primary, extra map[string]interface{}) map[string]interface{} {
	result := make(map[string]interface{}, len(primary)+len(extra))
	for key, value := range primary {
		result[key] = value
	}
	for key, value := range extra {
		result[key] = value
	}
	return result
}

// baseAIAgentPromptContext contains only source- and configuration-stable
// values. A scan task ID is operational metadata, not audit evidence; exposing
// it to the model makes otherwise identical scans produce different prompts
// and bypass the deterministic response cache.
func baseAIAgentPromptContext(task *models.ScanTask) map[string]string {
	contextValues := map[string]string{
		"mode": "scan",
	}
	if task == nil {
		return contextValues
	}
	contextValues["autonomous"] = fmt.Sprintf("%t", task.ScanType == "agent")
	contextValues["dimensions"] = scanDimensionsContext(task.Config)
	contextValues["output_language"] = scanOutputLanguage(task)
	contextValues["llm_execution_mode"] = scanLLMExecutionMode(task)
	return contextValues
}

func agentStageChineseName(agent string) string {
	switch strings.ToLower(strings.TrimSpace(agent)) {
	case "recon":
		return "侦察阶段"
	case "scanner":
		return "扫描阶段"
	case "business_chain_audit", "business_chain":
		return "独立业务链审计阶段"
	case "scanner_perspective", "perspective":
		return "专项视角扫描阶段"
	case "analyzer":
		return "分析阶段"
	case "confirmer":
		return "确认阶段"
	case "reporter":
		return "报告阶段"
	default:
		return "Agent 阶段"
	}
}

const (
	stageGatewayDegradedMinPlanned   = 10
	stageGatewayDegradedMinFailed    = 4
	stageGatewayDegradedMaxFailRatio = 0.15
)

func exceedsStageGatewayDegradedThreshold(requestFailed, planned int) bool {
	return planned >= stageGatewayDegradedMinPlanned &&
		requestFailed >= stageGatewayDegradedMinFailed &&
		float64(requestFailed)/float64(planned) > stageGatewayDegradedMaxFailRatio
}

func extractStageMetaInt(meta map[string]interface{}, keys ...string) int {
	if meta == nil {
		return 0
	}
	for _, key := range keys {
		raw, exists := meta[key]
		if !exists || raw == nil {
			continue
		}
		switch v := raw.(type) {
		case int:
			if v > 0 {
				return v
			}
		case int64:
			if v > 0 {
				return int(v)
			}
		case float64:
			if int(v) > 0 {
				return int(v)
			}
		case json.Number:
			if parsed, err := strconv.Atoi(v.String()); err == nil && parsed > 0 {
				return parsed
			}
		case string:
			if parsed, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && parsed > 0 {
				return parsed
			}
		}
	}
	return 0
}

func extractStageSubMap(meta map[string]interface{}, key string) map[string]interface{} {
	if meta == nil {
		return nil
	}
	if sub, ok := meta[key].(map[string]interface{}); ok {
		return sub
	}
	return nil
}

func extractStageIntMap(meta map[string]interface{}, key string) (map[string]int, bool) {
	if meta == nil {
		return nil, false
	}
	raw, exists := meta[key]
	if !exists || raw == nil {
		return nil, false
	}
	switch typed := raw.(type) {
	case map[string]int:
		return typed, true
	case map[string]interface{}:
		converted := make(map[string]int, len(typed))
		for k, v := range typed {
			converted[k] = extractStageMetaInt(map[string]interface{}{"v": v}, "v")
		}
		return converted, true
	default:
		return nil, false
	}
}

func extractStagePartialReasons(meta map[string]interface{}) []string {
	if meta == nil {
		return nil
	}
	var out []string
	switch values := meta["partial_reasons"].(type) {
	case []string:
		for _, v := range values {
			if trimmed := strings.TrimSpace(v); trimmed != "" {
				out = append(out, trimmed)
			}
		}
	case []interface{}:
		for _, raw := range values {
			if v, ok := raw.(string); ok {
				if trimmed := strings.TrimSpace(v); trimmed != "" {
					out = append(out, trimmed)
				}
			}
		}
	}
	return out
}

func isStageRequestFailureReason(reason string) bool {
	trimmed := strings.TrimSpace(reason)
	if trimmed == "" {
		return false
	}
	lower := strings.ToLower(trimmed)
	for _, nonTransport := range []string{
		"截断了已缩减到最小范围",
		"输出被截断",
		"判定输出无效",
		"未通过证据约束",
		"invalid_decision",
		"invalid_evidence",
		"perspective response truncated",
		"missing chain role",
	} {
		if strings.Contains(lower, nonTransport) {
			return false
		}
	}
	if strings.Contains(trimmed, "独立业务链审计任务未完成") {
		return false
	}
	for _, marker := range []string{
		"请求失败",
		"请求执行失败",
		"批次执行失败",
		"并行执行失败",
		"文件批次 ",
		"并行批次 ",
		"request failed",
		"request_error",
		"request_failed",
		"gateway_or_transport",
		"provider_timeout",
		"provider_error",
		"queue_stalled",
		"llm_provider_cooldown",
		"llm error ",
		"claude error ",
		"gemini error ",
		"api 错误 ",
		"http 50",
		"http 52",
		"http error 5",
		"status=5",
		"类别=gateway",
		"类别=rate_limit",
		"类别=timeout",
		"bad gateway",
		"service unavailable",
		"gateway timeout",
		"connection reset",
		"connection refused",
		"no such host",
		"tls handshake timeout",
		"unexpected eof",
		"broken pipe",
		"client.timeout",
		"context deadline exceeded",
		"awaiting headers",
		"read timeout",
		"sse 读取中断",
		"无可用渠道",
		"负载已饱和",
		"no available channel",
		"too many requests",
		"rate limit",
		"empty response",
	} {
		if strings.Contains(lower, strings.ToLower(marker)) {
			return true
		}
	}
	return false
}

func countStageRequestFailuresFromMeta(meta map[string]interface{}) int {
	if fc, hasFC := extractStageIntMap(meta, "failure_categories"); hasFC {
		return fc["request_error"]
	}
	if cat, ok := meta["failure_category"].(string); ok && strings.TrimSpace(cat) != "" {
		if strings.EqualFold(strings.TrimSpace(cat), "request_error") {
			return max(1, extractStageMetaInt(meta, "failed_batches", "failed_inputs"))
		}
		return 0
	}
	if reasons := extractStagePartialReasons(meta); len(reasons) > 0 {
		count := 0
		for _, r := range reasons {
			if isStageRequestFailureReason(r) {
				count++
			}
		}
		return count
	}
	return extractStageMetaInt(meta, "failed_batches", "failed_inputs")
}

func allScannerSourceReasonsPureTruncation(reasons []string) bool {
	sourceReasons := 0
	truncReasons := 0
	for _, r := range reasons {
		if strings.Contains(r, "独立业务链审计任务未完成") || strings.Contains(r, "专项视角补扫") {
			continue
		}
		sourceReasons++
		if strings.Contains(r, "截断了已缩减到最小范围") {
			truncReasons++
		}
	}
	return sourceReasons > 0 && sourceReasons == truncReasons
}

func allPerspectiveErrorSamplesTruncated(perspMap map[string]interface{}) bool {
	if perspMap == nil {
		return false
	}
	var samples []string
	switch v := perspMap["error_sample"].(type) {
	case []string:
		samples = v
	case []interface{}:
		for _, item := range v {
			if s, ok := item.(string); ok {
				samples = append(samples, s)
			}
		}
	}
	if len(samples) == 0 {
		return false
	}
	for _, s := range samples {
		if !strings.Contains(strings.ToLower(s), "perspective response truncated") {
			return false
		}
	}
	return true
}

func summarizeDegradedStageDetail(event ai.Event) string {
	reasons := extractStagePartialReasons(event.Metadata)
	if len(reasons) > 0 {
		limit := min(2, len(reasons))
		return truncateUTF8Text(strings.Join(reasons[:limit], "；"), 400, "...")
	}
	if msg := strings.TrimSpace(event.Message); msg != "" {
		return truncateUTF8Text(msg, 400, "...")
	}
	return ""
}

// detectStageGatewayDegradation inspects partial stage completion events and
// triggers a fast scan abort ONLY when genuine transport/gateway/request
// failures exceed 15% (with planned >= 10 and failed >= 4). Semantic
// needs_review, inconclusive, source_not_in_scan, and invalid JSON/evidence
// outcomes never trigger this guard.
func detectStageGatewayDegradation(event ai.Event) *StageGatewayDegradedError {
	if !event.Partial {
		return nil
	}
	meta := event.Metadata
	agent := strings.ToLower(strings.TrimSpace(event.Agent))

	// 1. Business Chain Audit (nested in scanner metadata or flat keys).
	if bcMap := extractStageSubMap(meta, "business_chain_audit"); bcMap != nil {
		bcPlanned := extractStageMetaInt(bcMap, "planned")
		bcReqFailed := 0
		if incCounts, hasInc := extractStageIntMap(bcMap, "incomplete_reason_counts"); hasInc {
			bcReqFailed = incCounts["request"]
		} else {
			bcReqFailed = extractStageMetaInt(bcMap, "execution_failed_count")
		}
		if exceedsStageGatewayDegradedThreshold(bcReqFailed, bcPlanned) {
			return &StageGatewayDegradedError{
				Stage:   "business_chain_audit",
				Failed:  bcReqFailed,
				Planned: bcPlanned,
				Detail:  summarizeDegradedStageDetail(event),
			}
		}
	} else if bcPlanned := extractStageMetaInt(meta, "business_chain_planned"); bcPlanned > 0 {
		bcReqFailed := extractStageMetaInt(meta, "business_chain_request_failed", "business_chain_execution_failed")
		if exceedsStageGatewayDegradedThreshold(bcReqFailed, bcPlanned) {
			return &StageGatewayDegradedError{
				Stage:   "business_chain_audit",
				Failed:  bcReqFailed,
				Planned: bcPlanned,
				Detail:  summarizeDegradedStageDetail(event),
			}
		}
	}

	switch agent {
	case "scanner":
		plannedInputs := extractStageMetaInt(meta, "planned_inputs")
		failedInputs := extractStageMetaInt(meta, "failed_inputs")
		reasons := extractStagePartialReasons(meta)
		if plannedInputs > 0 && failedInputs > 0 && !allScannerSourceReasonsPureTruncation(reasons) {
			if exceedsStageGatewayDegradedThreshold(failedInputs, plannedInputs) {
				return &StageGatewayDegradedError{
					Stage:   "scanner",
					Failed:  failedInputs,
					Planned: plannedInputs,
					Detail:  summarizeDegradedStageDetail(event),
				}
			}
		}
		if totalBatches := extractStageMetaInt(meta, "total_batches", "parallel_batches"); totalBatches > 0 {
			reqFailed := countStageRequestFailuresFromMeta(meta)
			if exceedsStageGatewayDegradedThreshold(reqFailed, totalBatches) {
				return &StageGatewayDegradedError{
					Stage:   "scanner",
					Failed:  reqFailed,
					Planned: totalBatches,
					Detail:  summarizeDegradedStageDetail(event),
				}
			}
		}
		if perspMap := extractStageSubMap(meta, "perspective_passes"); perspMap != nil {
			pPlanned := extractStageMetaInt(perspMap, "planned_requests")
			pFailed := extractStageMetaInt(perspMap, "failed_requests")
			pRedundant := extractStageMetaInt(perspMap, "degraded_redundant_samples")
			if pRedundant == 0 && !allPerspectiveErrorSamplesTruncated(perspMap) && exceedsStageGatewayDegradedThreshold(pFailed, pPlanned) {
				return &StageGatewayDegradedError{
					Stage:   "scanner_perspective",
					Failed:  pFailed,
					Planned: pPlanned,
					Detail:  summarizeDegradedStageDetail(event),
				}
			}
		}
		return nil

	case "analyzer":
		if len(event.Snapshot) > 0 {
			candPlanned := extractStageMetaInt(meta, "candidates_after_clustering")
			if candPlanned <= 0 {
				bypassed := extractStageMetaInt(meta, "deterministic_tool_findings_bypassed") + extractStageMetaInt(meta, "resumed_candidates")
				candPlanned = max(0, len(event.Snapshot)-bypassed)
			}
			candReqFailed := 0
			for _, f := range event.Snapshot {
				if containsAnyString(f.MissingEvidence, "analyzer_request_failed", "evidence_closure_incomplete:request_failed") {
					candReqFailed++
				}
			}
			if exceedsStageGatewayDegradedThreshold(candReqFailed, candPlanned) {
				return &StageGatewayDegradedError{
					Stage:   "analyzer",
					Failed:  candReqFailed,
					Planned: candPlanned,
					Detail:  summarizeDegradedStageDetail(event),
				}
			}
		}
		if plannedBatches := extractStageMetaInt(meta, "total_batches", "pipeline_batches", "planned_inputs"); plannedBatches > 0 {
			batchReqFailed := countStageRequestFailuresFromMeta(meta)
			if exceedsStageGatewayDegradedThreshold(batchReqFailed, plannedBatches) {
				return &StageGatewayDegradedError{
					Stage:   "analyzer",
					Failed:  batchReqFailed,
					Planned: plannedBatches,
					Detail:  summarizeDegradedStageDetail(event),
				}
			}
		}
		return nil

	case "confirmer":
		reviewed := extractStageMetaInt(meta, "reviewed", "total_batches", "planned_inputs")
		reqFailed := 0
		if fc, hasFC := extractStageIntMap(meta, "failure_categories"); hasFC {
			reqFailed = fc["request_error"]
		} else {
			snapReqFailed := 0
			snapParallelErr := 0
			for _, f := range event.Snapshot {
				if containsAnyString(f.MissingEvidence, "confirmer_request_failed", "confirmer_parallel_failed", "evidence_closure_incomplete:request_failed") {
					snapReqFailed++
				}
				if containsAnyString(f.MissingEvidence, "confirmer_parallel_failed") {
					snapParallelErr++
				}
			}
			reviewed += snapParallelErr
			reqFailed = max(snapReqFailed, countStageRequestFailuresFromMeta(meta))
		}
		if exceedsStageGatewayDegradedThreshold(reqFailed, reviewed) {
			return &StageGatewayDegradedError{
				Stage:   "confirmer",
				Failed:  reqFailed,
				Planned: reviewed,
				Detail:  summarizeDegradedStageDetail(event),
			}
		}
		return nil

	default:
		planned := extractStageMetaInt(meta, "total_batches", "planned_inputs")
		reqFailed := countStageRequestFailuresFromMeta(meta)
		if exceedsStageGatewayDegradedThreshold(reqFailed, planned) {
			return &StageGatewayDegradedError{
				Stage:   firstNonEmpty(agent, "analysis"),
				Failed:  reqFailed,
				Planned: planned,
				Detail:  summarizeDegradedStageDetail(event),
			}
		}
		return nil
	}
}

func restoreAgentCheckpoint(db *gorm.DB, taskID string, sourceScopes ...string) (string, []models.Finding, error) {
	if db == nil || strings.TrimSpace(taskID) == "" {
		return "", nil, nil
	}
	srcScope := resolveCheckpointSourceScope(nil, sourceScopes...)
	type agentResumeCheckpointState struct {
		SourceScope string            `json:"source_scope"`
		NextAgent   string            `json:"next_agent"`
		Snapshot    []ai.FindingInput `json:"snapshot"`
	}
	pickState := func(checkpoints []models.AgentCheckpoint) (agentResumeCheckpointState, bool) {
		for _, cp := range checkpoints {
			var candidate agentResumeCheckpointState
			if json.Unmarshal([]byte(cp.StateJSON), &candidate) != nil || candidate.NextAgent == "" || len(candidate.Snapshot) == 0 {
				continue
			}
			if srcScope != "" && candidate.SourceScope != srcScope {
				continue
			}
			return candidate, true
		}
		return agentResumeCheckpointState{}, false
	}

	var checkpoints []models.AgentCheckpoint
	stageQuery := db.Where("task_id = ? AND phase = ?", taskID, "agent_stage_resume").Order("created_at DESC, id DESC")
	if srcScope == "" {
		stageQuery = db.Where("task_id = ? AND phase = ?", taskID, "agent_stage_resume").Order("created_at DESC").Limit(1)
	}
	if err := stageQuery.Find(&checkpoints).Error; err != nil {
		return "", nil, err
	}
	state, matched := pickState(checkpoints)
	if !matched {
		checkpoints = nil
		analysisQuery := db.Where("task_id = ? AND phase = ? AND jsonb_exists(state_json, 'next_agent') AND jsonb_exists(state_json, 'snapshot')", taskID, "analysis").Order("created_at DESC, id DESC")
		if srcScope == "" {
			analysisQuery = analysisQuery.Limit(1)
		}
		if err := analysisQuery.Find(&checkpoints).Error; err != nil {
			return "", nil, err
		}
		state, matched = pickState(checkpoints)
		if !matched {
			return "", nil, nil
		}
	}
	var task models.ScanTask
	if err := db.Select("id", "project_id").First(&task, "id = ?", taskID).Error; err != nil {
		return "", nil, err
	}
	result := make([]models.Finding, 0, len(state.Snapshot))
	for _, item := range state.Snapshot {
		evidenceJSON := restoredToolEvidenceJSONWithPackage(
			item.Scanner,
			item.ToolFindingType,
			item.ToolRuleID,
			item.ToolPackageName,
			item.ToolInstalledVersion,
			item.ToolFixedVersion,
			item.Title,
			item.Description,
			item.Suggestion,
		)
		evidenceJSON = withEvidenceScanners(evidenceJSON, item.EvidenceScanners)
		result = append(result, models.Finding{
			ScanTaskID: task.ID, ProjectID: task.ProjectID,
			FilePath: item.FilePath, LineNumber: item.LineNumber, EndLine: item.EndLine,
			Severity: item.Severity, Dimension: item.Dimension, Category: item.Category,
			VulnerabilityType: item.VulnerabilityType, Title: item.Title, Scanner: item.Scanner,
			Description: item.Description, DataFlow: item.DataFlow, Source: item.Source, Sink: item.Sink,
			SourceVariable: item.SourceVariable, FunctionName: item.FunctionName, ClassName: item.ClassName,
			CodeSnippet: item.CodeSnippet, CodeContext: item.CodeContext, FunctionCode: item.FunctionCode,
			Suggestion: item.Suggestion, FixCode: item.FixCode, FixDescription: item.FixDescription,
			POC: item.POC, POCCode: item.POCCode, POCDescription: item.POCDescription, POCSteps: marshalFindingList(item.POCSteps),
			CWE: item.CWE, CVE: item.CVE, Confidence: item.Confidence, Status: item.Status,
			EvidenceJSON:       evidenceJSON,
			FindingMetadata:    recoveryTraceMetadata(repositoryEvidenceMetadata("", item.RepositoryEvidence), item.EvidenceRecovery),
			VerificationStatus: item.VerificationStatus, VerificationReason: item.VerificationReason,
			VerificationMethod: item.VerificationMethod, AIExplanation: item.AIExplanation,
			References: marshalFindingList(item.References), CVSSScore: item.CVSSScore, CVSSVector: item.CVSSVector,
			Tags: marshalFindingList(item.Tags), MissingEvidence: marshalFindingList(item.MissingEvidence),
			ChainNodes: agentChainNodesJSON(item.ChainNodes),
		})
	}
	return state.NextAgent, result, nil
}
func compactAIEventMessage(event ai.Event) string {
	if event.Type == "agent_complete" && event.Agent == "recon" && event.Metadata["planning_mode"] == "deterministic_full_inventory" {
		return fmt.Sprintf("侦察规划已完成：本地遍历 %v 个文件路径；大项目不等待模型逐批解释路径，继续全量源码扫描与候选验证。本阶段未执行模型源码审计。", event.Metadata["locally_planned_paths"])
	}
	if event.Type == "agent_complete" && event.Agent == "recon" && event.Metadata["fallback"] == true {
		return fmt.Sprintf("AI 侦察阶段降级完成：模型已覆盖路径=%v，备用计划覆盖路径=%v；模型侦察未完整成功，已使用确定性备用计划继续扫描。", event.Metadata["model_reviewed_paths"], event.Metadata["fallback_reviewed_paths"])
	}
	message := strings.TrimSpace(event.Message)
	agent := firstNonEmpty(event.Agent, "analysis")
	stage := agentStageChineseName(agent)
	if message == "" {
		return fmt.Sprintf("AI %s事件=%s，发现数=%d", stage, event.Type, event.Findings)
	}
	lower := strings.ToLower(message)
	looksStructured := strings.HasPrefix(lower, "```json") || strings.HasPrefix(lower, "{") || strings.HasPrefix(lower, "[")
	if event.Type == "agent_complete" && looksStructured {
		return fmt.Sprintf("AI %s已完成，发现数=%d；结构化摘要已从任务日志中省略。", stage, event.Findings)
	}
	runes := []rune(message)
	if len(runes) > 1200 {
		return fmt.Sprintf("%s\n\n[日志已截断：省略 %d 个字符]", string(runes[:1200]), len(runes)-1200)
	}
	return message
}

func partialAIStageWarning(event ai.Event, eventMessage string) string {
	message := fmt.Sprintf(
		"AI %s仅部分完成（%d 个审计单元的结论或证据尚未闭合）；请按原因补齐源码/外部证据或修复执行失败后重新扫描，再比较扫描结果。",
		agentStageChineseName(event.Agent), max(1, event.Failed),
	)
	var reasons []string
	switch values := event.Metadata["partial_reasons"].(type) {
	case []string:
		reasons = values
	case []interface{}:
		for _, value := range values {
			if reason, ok := value.(string); ok && strings.TrimSpace(reason) != "" {
				reasons = append(reasons, reason)
			}
		}
	}
	if len(reasons) > 0 {
		eventMessage = strings.Join(reasons[:min(3, len(reasons))], "; ")
	}
	detail := strings.Join(strings.Fields(strings.TrimSpace(eventMessage)), " ")
	if detail == "" {
		return message
	}
	return message + " 具体原因：" + truncateUTF8Text(detail, 1500, "...")
}

func shouldRecordAgentResumeCheckpoint(event ai.Event) bool {
	next := strings.TrimSpace(string(event.NextAgent))
	return next != "" && !strings.EqualFold(next, "done") && len(event.Snapshot) > 0
}

func compactAgentCheckpointSnapshot(snapshot []ai.FindingInput) []ai.FindingInput {
	if len(snapshot) == 0 {
		return nil
	}
	// Keep every candidate so resume semantics are lossless at the finding
	// level, while bounding the complete snapshot to roughly 120k estimated
	// tokens. Per-item compaction preserves immutable identity/location/status
	// fields and removes redundant full-file/remediation copies first.
	const (
		maxSnapshotTokens = 120000
		maxFindingTokens  = 1800
		minFindingTokens  = 256
	)
	perFinding := maxFindingTokens
	if budget := maxSnapshotTokens / len(snapshot); budget < perFinding {
		perFinding = max(minFindingTokens, budget)
	}
	result := make([]ai.FindingInput, len(snapshot))
	for i := range snapshot {
		compacted := ai.CompactFindingForBudget(snapshot[i], perFinding)
		if compacted.ToolPackageName == "" {
			compacted.ToolPackageName = snapshot[i].ToolPackageName
		}
		if compacted.ToolInstalledVersion == "" {
			compacted.ToolInstalledVersion = snapshot[i].ToolInstalledVersion
		}
		if compacted.ToolFixedVersion == "" {
			compacted.ToolFixedVersion = snapshot[i].ToolFixedVersion
		}
		result[i] = compacted
	}
	return result
}

func enrichExistingFindingFromAgent(db *gorm.DB, id string, input ai.FindingInput, modelFinding models.Finding) {
	updates := map[string]interface{}{}
	if value := strings.TrimSpace(input.Description); value != "" {
		updates["description"] = value
	}
	if value := strings.TrimSpace(input.VulnerabilityType); value != "" {
		updates["vulnerability_type"] = value
	}
	if value := strings.TrimSpace(input.DataFlow); value != "" {
		updates["data_flow"] = value
	}
	if value := strings.TrimSpace(input.Source); value != "" {
		updates["source"] = value
	}
	if value := strings.TrimSpace(input.Sink); value != "" {
		updates["sink"] = value
	}
	if value := strings.TrimSpace(input.SourceVariable); value != "" {
		updates["source_variable"] = value
	}
	if value := strings.TrimSpace(input.FunctionName); value != "" {
		updates["function_name"] = value
	}
	if value := strings.TrimSpace(input.ClassName); value != "" {
		updates["class_name"] = value
	}
	if value := strings.TrimSpace(input.Suggestion); value != "" {
		updates["suggestion"] = value
	}
	if value := strings.TrimSpace(input.FixCode); value != "" {
		updates["fix_code"] = value
	}
	if value := strings.TrimSpace(input.POC); value != "" {
		updates["poc"] = value
	}
	if value := strings.TrimSpace(input.POCCode); value != "" {
		updates["poc_code"] = value
	}
	if value := strings.TrimSpace(input.POCDescription); value != "" {
		updates["poc_description"] = value
	}
	if len(input.POCSteps) > 0 {
		updates["poc_steps"] = marshalFindingList(input.POCSteps)
	}
	if value := strings.TrimSpace(input.FunctionCode); value != "" {
		updates["function_code"] = value
	} else if strings.TrimSpace(modelFinding.FunctionCode) != "" {
		updates["function_code"] = modelFinding.FunctionCode
	}
	if value := strings.TrimSpace(input.CodeContext); value != "" {
		updates["code_context"] = value
	}
	if value := strings.TrimSpace(input.FixDescription); value != "" {
		updates["fix_description"] = value
	}
	if modelFinding.Confidence > 0 {
		updates["confidence"] = modelFinding.Confidence
	}
	if status := normalizeAgentFindingStatus(modelFinding.Status); status != "" {
		updates["status"] = status
	}
	if status := normalizeAgentVerificationStatus(input.VerificationStatus); status != "" {
		updates["verification_status"] = status
		if derived := statusFromAgentVerification(modelFinding.Status, status); derived != "" {
			updates["status"] = derived
		}
	}
	if value := strings.TrimSpace(input.VerificationReason); value != "" {
		updates["verification_reason"] = value
	}
	if value := strings.TrimSpace(input.VerificationMethod); value != "" {
		updates["verification_method"] = value
	}
	if value := strings.TrimSpace(input.AIExplanation); value != "" {
		updates["ai_explanation"] = value
	}
	if len(input.ChainNodes) > 0 {
		chainNodes := agentChainNodesJSON(input.ChainNodes)
		updates["chain_nodes"] = chainNodes
		updates["data_flow_path"] = chainNodes
	}
	if len(input.References) > 0 {
		updates["references"] = marshalFindingList(input.References)
	}
	if len(input.Tags) > 0 {
		updates["tags"] = marshalFindingList(input.Tags)
	}
	if input.CVSSScore > 0 {
		updates["cvss_score"] = input.CVSSScore
	}
	if value := strings.TrimSpace(input.CVSSVector); value != "" {
		updates["cvss_vector"] = value
	}
	if len(updates) == 0 {
		return
	}
	if err := db.Model(&models.Finding{}).Where("id = ?", id).Updates(updates).Error; err != nil {
		log.Printf("AI enrichment update failed for finding %s: %v", id, err)
	}
}

func loadAgentPromptContext(db *gorm.DB) map[string]string {
	context := make(map[string]string)
	if db == nil {
		return context
	}

	var templates []models.PromptTemplate
	if err := db.Where("is_active = ? AND is_default = ?", true, true).
		Order("updated_at DESC, id ASC").
		Find(&templates).Error; err != nil {
		return context
	}

	for _, template := range templates {
		key := agentPromptContextKey(template.Category)
		if key == "" || strings.TrimSpace(template.Content) == "" {
			continue
		}
		if _, exists := context[key]; !exists {
			context[key] = template.Content
		}
	}
	return context
}

func scanProjectForRules(db *gorm.DB, task *models.ScanTask) *models.Project {
	if task == nil {
		return nil
	}
	if task.Project != nil {
		return task.Project
	}
	if db == nil || strings.TrimSpace(task.ProjectID) == "" {
		return nil
	}
	var project models.Project
	if err := db.First(&project, "id = ?", task.ProjectID).Error; err != nil {
		return nil
	}
	return &project
}

func buildAgentCustomRuleContext(rules []models.AuditRule) string {
	if len(rules) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("Apply these project custom LLM/hybrid audit rules in addition to the built-in checks. Return findings that match them with the most specific category, CWE and severity.\n")
	limit := len(rules)
	if limit > 30 {
		limit = 30
	}
	for i := 0; i < limit; i++ {
		rule := rules[i]
		fmt.Fprintf(&b, "- %s [%s/%s]", firstNonEmpty(rule.Name, rule.ID), firstNonEmpty(rule.RuleType, "llm"), firstNonEmpty(rule.Severity, "medium"))
		if strings.TrimSpace(rule.Category) != "" {
			fmt.Fprintf(&b, " category=%s", strings.TrimSpace(rule.Category))
		}
		if strings.TrimSpace(rule.CWE) != "" {
			fmt.Fprintf(&b, " cwe=%s", strings.TrimSpace(rule.CWE))
		}
		b.WriteString("\n")
		if strings.TrimSpace(rule.Description) != "" {
			fmt.Fprintf(&b, "  description: %s\n", strings.TrimSpace(rule.Description))
		}
		if strings.TrimSpace(rule.Pattern) != "" {
			fmt.Fprintf(&b, "  detection guidance: %s\n", strings.TrimSpace(rule.Pattern))
		}
	}
	return strings.TrimSpace(b.String())
}

func agentPromptContextKey(category string) string {
	switch strings.ToLower(strings.TrimSpace(category)) {
	case "recon", "agent_recon", "recon_agent":
		return "prompt.recon"
	case "scanner", "scan", "agent_scanner", "scanner_agent":
		return "prompt.scanner"
	case "analyzer", "analysis", "agent_analyzer", "analyzer_agent":
		return "prompt.analyzer"
	case "reporter", "report", "agent_reporter", "reporter_agent":
		return "prompt.reporter"
	default:
		return ""
	}
}

func agentTimeoutSeconds(requestTimeout, scannerBatches, reviewFindings, workerLimit int) int {
	if requestTimeout <= 0 {
		requestTimeout = 150
	}
	scannerBatches = max(0, scannerBatches)
	reviewFindings = max(0, reviewFindings)
	workerLimit = max(1, workerLimit)
	analyzerWorkers := max(1, workerLimit/4)
	scannerWorkers := max(1, workerLimit-analyzerWorkers)
	scannerWaves := (scannerBatches + scannerWorkers - 1) / scannerWorkers
	// Use one finding per Analyzer wave as the conservative bound. The real
	// Analyzer may batch several compact findings, so this protects coverage
	// without assuming a fixed cardinality that differs by model context size.
	analyzerWaves := (reviewFindings + analyzerWorkers - 1) / analyzerWorkers
	pipelineWaves := max(scannerWaves, analyzerWaves)
	// Independent confirmation is capped at forty findings by the Agent and can
	// use all task workers after source scanning has completed.
	confirmationInputs := min(40, reviewFindings)
	confirmationWaves := (confirmationInputs + workerLimit - 1) / workerLimit
	// Ten waves cover recon/report/repair overhead. A two-times multiplier keeps
	// bounded transient retries and adaptive split retries inside the aggregate
	// deadline while each individual provider call retains its own hard timeout.
	requestWaves := pipelineWaves + confirmationWaves + 10
	seconds := requestTimeout * requestWaves * 2
	if seconds < 30*60 {
		return 30 * 60
	}
	return seconds
}

// businessChainsNeedScannerRerun reports whether a resumed scan must go back to
// the Scanner stage because some business-chain job can still make progress.
// A job whose checkpoint is terminal (completed, or stopped by a
// non-retryable failure such as no_new_chain_source / round or budget limit)
// would be returned unchanged by the audit without any model call. Forcing a
// Scanner rerun for such jobs discarded the later-stage resume point and
// re-ran the Scanner/Analyzer pipeline after every manual pause+resume.
func businessChainsNeedScannerRerun(jobs []ai.BusinessChainJob, completed map[string]ai.BusinessChainResult, states map[string]ai.BusinessChainState) bool {
	for _, job := range jobs {
		if result, ok := completed[job.ID]; ok && result.Status == "completed" && result.JobID == job.ID {
			continue
		}
		if state, ok := states[job.ID]; ok && ai.BusinessChainStateTerminal(state, job) {
			continue
		}
		return true
	}
	return false
}

// resolveResumedAgentStage prevents a resumed scan from jumping past incomplete
// Scanner chunks/perspective units or unanalyzed candidates, while still reusing
// every completed unit/verdict checkpoint.
func resolveResumedAgentStage(
	resumeAgent string,
	agentFiles []string,
	perspectivePlan *ai.ScannerPerspectivePlan,
	scannerCompletedInputs map[string]bool,
	businessChainRerun bool,
	input ai.AgentInput,
) string {
	resumeAgent = strings.TrimSpace(resumeAgent)
	if resumeAgent == "" || strings.EqualFold(resumeAgent, string(ai.AgentRecon)) {
		return resumeAgent
	}
	if businessChainRerun || scannerPlanHasIncompleteUnits(agentFiles, perspectivePlan, scannerCompletedInputs) {
		return string(ai.AgentScanner)
	}
	if strings.EqualFold(resumeAgent, string(ai.AgentConfirmer)) || strings.EqualFold(resumeAgent, string(ai.AgentReporter)) {
		if agentInputsNeedAnalyzerResume(input.Findings, input.AnalyzerCompletedCandidates) {
			return string(ai.AgentAnalyzer)
		}
		if strings.EqualFold(resumeAgent, string(ai.AgentReporter)) && agentInputsNeedConfirmerResume(input.Findings) {
			return string(ai.AgentConfirmer)
		}
	}
	return resumeAgent
}

func scannerPlanHasIncompleteUnits(agentFiles []string, plan *ai.ScannerPerspectivePlan, completed map[string]bool) bool {
	for _, fileInput := range agentFiles {
		if !completed[ai.ScannerInputFingerprint(fileInput)] {
			return true
		}
	}
	for _, fp := range plannedPerspectiveUnitFingerprints(agentFiles, plan) {
		if !completed[fp] {
			return true
		}
	}
	return false
}

func plannedPerspectiveUnitFingerprints(agentFiles []string, plan *ai.ScannerPerspectivePlan) []string {
	if plan == nil || len(plan.Inputs) == 0 || len(agentFiles) == 0 {
		return nil
	}
	byFingerprint := make(map[string]bool, len(agentFiles))
	for _, fileInput := range agentFiles {
		byFingerprint[ai.ScannerInputFingerprint(fileInput)] = true
	}
	samples := plan.Samples
	if samples < 1 {
		samples = 1
	}
	if samples > 3 {
		samples = 3
	}
	maxRequests := plan.MaxRequests
	if maxRequests <= 0 {
		maxRequests = defaultPerspectiveMaxRequests
	}
	units := make([]string, 0)
	for sample := 0; sample < samples; sample++ {
		for _, planned := range plan.Inputs {
			if !byFingerprint[planned.Fingerprint] {
				continue
			}
			seen := map[string]bool{}
			for _, category := range planned.Categories {
				perspectiveID := scannerPerspectiveIDForCategory(category)
				if perspectiveID == "" || seen[perspectiveID] {
					continue
				}
				seen[perspectiveID] = true
				if len(units) >= maxRequests {
					continue
				}
				units = append(units, ai.ScannerInputFingerprint(fmt.Sprintf("perspective-v1|%s|%s|%d", planned.Fingerprint, perspectiveID, sample)))
			}
		}
	}
	return units
}

func scannerPerspectiveIDForCategory(category string) string {
	switch strings.ToLower(strings.TrimSpace(category)) {
	case "sql_injection", "nosql_injection", "ldap_injection", "xpath_injection":
		return "query_injection"
	case "command_injection", "code_injection", "template_injection", "expression_injection":
		return "code_execution"
	case "path_traversal", "file_upload", "zip_slip", "arbitrary_file":
		return "file_access"
	case "ssrf", "open_redirect":
		return "outbound_request"
	case "xss", "response_splitting", "log_injection":
		return "output_injection"
	case "deserialization", "xxe":
		return "parser_trust"
	case "authorization", "object_authorization", "authentication":
		return "access_control"
	default:
		return ""
	}
}

func agentInputsNeedAnalyzerResume(findings []ai.FindingInput, completed map[string]ai.FindingInput) bool {
	if len(findings) == 0 {
		return false
	}
	normalizedCompleted := make(map[string]ai.FindingInput, len(completed))
	for id, verdict := range completed {
		if key := strings.ToLower(strings.TrimSpace(id)); key != "" {
			normalizedCompleted[key] = verdict
		}
	}
	computedIDs := agentInputCandidateIDs(findings)
	for i, finding := range findings {
		if containsAnyString(finding.MissingEvidence, "analyzer_request_failed") {
			return true
		}
		if isAnalyzerBypassedInput(finding) || hasTerminalNonBlockedRecoveryStop(finding) {
			continue
		}
		rawID := strings.ToLower(strings.TrimSpace(finding.CandidateID))
		if rawID != "" {
			if verdict, ok := normalizedCompleted[rawID]; ok && ai.AgentVerdictIsDecisive(verdict.VerificationStatus) {
				continue
			}
		}
		if verdict, ok := normalizedCompleted[computedIDs[i]]; ok && ai.AgentVerdictIsDecisive(verdict.VerificationStatus) {
			continue
		}
		return true
	}
	return false
}

func findingNeedsConfirmerResume(finding ai.FindingInput) bool {
	if containsAnyString(finding.MissingEvidence,
		"confirmer_request_failed", "confirmer_parallel_failed",
		"confirmer_invalid_output", "confirmer_output_missing",
	) {
		return true
	}
	stage := ""
	if finding.EvidenceRecovery != nil {
		stage = strings.ToLower(strings.TrimSpace(finding.EvidenceRecovery.Stage))
		if stage == string(ai.AgentConfirmer) && finding.EvidenceRecovery.Blocked &&
			(isRetryableEvidenceRecoveryStop(finding.EvidenceRecovery.StopReason) ||
				(strings.TrimSpace(finding.EvidenceRecovery.StopReason) == "" &&
					(len(finding.EvidenceRecovery.Steps) > 0 || len(finding.EvidenceRecovery.PendingRequests) > 0))) {
			return true
		}
	}
	if (stage == "" || stage == string(ai.AgentConfirmer)) && containsAnyString(finding.MissingEvidence,
		"evidence_closure_incomplete:request_failed",
		"evidence_closure_incomplete:queue_retry_exhausted",
		"evidence_closure_incomplete:invalid_output",
	) {
		return true
	}
	return false
}

func agentInputsNeedConfirmerResume(findings []ai.FindingInput) bool {
	for _, finding := range findings {
		if findingNeedsConfirmerResume(finding) {
			return true
		}
	}
	return false
}

func restoreAnalyzerVerdictsForFailedConfirmer(findings []ai.FindingInput, analyzerCompleted map[string]ai.FindingInput) []ai.FindingInput {
	if len(findings) == 0 || len(analyzerCompleted) == 0 {
		return findings
	}
	normalizedCompleted := make(map[string]ai.FindingInput, len(analyzerCompleted))
	for id, verdict := range analyzerCompleted {
		if key := strings.ToLower(strings.TrimSpace(id)); key != "" {
			normalizedCompleted[key] = verdict
		}
	}
	computedIDs := agentInputCandidateIDs(findings)
	updated := append([]ai.FindingInput(nil), findings...)
	mergeForConfirmerRetry := func(verdict, failed ai.FindingInput) ai.FindingInput {
		restored := verdict
		restored.RepositoryEvidence = mergeRecoveredRepositoryEvidence(restored.RepositoryEvidence, failed.RepositoryEvidence)
		if failed.EvidenceRecovery != nil &&
			(restored.EvidenceRecovery == nil || strings.EqualFold(strings.TrimSpace(failed.EvidenceRecovery.Stage), string(ai.AgentConfirmer))) {
			restored.EvidenceRecovery = cloneEvidenceRecoveryTrace(failed.EvidenceRecovery)
		}
		return restored
	}
	for i, finding := range updated {
		if !findingNeedsConfirmerResume(finding) {
			continue
		}
		rawID := strings.ToLower(strings.TrimSpace(finding.CandidateID))
		if rawID != "" {
			if verdict, ok := normalizedCompleted[rawID]; ok && ai.AgentVerdictIsDecisive(verdict.VerificationStatus) {
				updated[i] = mergeForConfirmerRetry(verdict, finding)
				continue
			}
		}
		if verdict, ok := normalizedCompleted[computedIDs[i]]; ok && ai.AgentVerdictIsDecisive(verdict.VerificationStatus) {
			updated[i] = mergeForConfirmerRetry(verdict, finding)
		}
	}
	return updated
}

func isAnalyzerBypassedInput(finding ai.FindingInput) bool {
	if strings.EqualFold(strings.TrimSpace(finding.VerificationMethod), "exact_verdict_cache") {
		return true
	}
	if strings.EqualFold(strings.TrimSpace(finding.VerificationStatus), "not_required") {
		return true
	}
	if strings.EqualFold(strings.TrimSpace(finding.VerificationMethod), "defense_profile") &&
		strings.EqualFold(strings.TrimSpace(finding.VerificationStatus), "rejected") {
		return true
	}
	if strings.EqualFold(strings.TrimSpace(finding.VerificationStatus), "rejected") &&
		strings.Contains(finding.VerificationReason, "测试") {
		return true
	}
	toolType := strings.ToLower(strings.TrimSpace(finding.ToolFindingType))
	scanner := strings.ToLower(strings.TrimSpace(finding.Scanner))
	switch toolType {
	case "dependency":
		return true
	case "misconfiguration", "license":
		return scanner == "trivy"
	}
	switch scanner {
	case "osv-scanner", "npm-audit", "pip-audit", "safety", "govulncheck":
		return true
	case "trivy":
		if strings.TrimSpace(finding.CVE) != "" {
			return true
		}
		ruleID := strings.ToLower(strings.TrimSpace(finding.ToolRuleID))
		return strings.HasPrefix(ruleID, "cve-") || strings.HasPrefix(ruleID, "ghsa-") ||
			strings.HasPrefix(ruleID, "osv-") || strings.HasPrefix(ruleID, "ds-") ||
			strings.HasPrefix(ruleID, "avd-ds-")
	}
	return false
}

func hasTerminalNonBlockedRecoveryStop(finding ai.FindingInput) bool {
	trace := finding.EvidenceRecovery
	if trace == nil || trace.Blocked {
		return false
	}
	switch strings.TrimSpace(trace.StopReason) {
	case ai.EvidenceStopSourceNotInScan, "external_evidence_required", "unmounted_dead_code", "external_or_business_rule_gap":
		return true
	default:
		return false
	}
}

func agentInputCandidateIDs(findings []ai.FindingInput) []string {
	ids := make([]string, len(findings))
	assigned := make(map[string]bool, len(findings))
	nextSuffix := make(map[string]int, len(findings))
	for index, finding := range findings {
		candidateID := strings.ToLower(strings.TrimSpace(finding.CandidateID))
		if candidateID == "" || !strings.HasPrefix(candidateID, "aicr-") || len(candidateID) > 64 {
			candidateID = computedAgentFindingCandidateID(finding)
		}
		finalID := candidateID
		if assigned[finalID] {
			suffix := nextSuffix[candidateID]
			if suffix < 2 {
				suffix = 2
			}
			for {
				finalID = fmt.Sprintf("%s-%d", candidateID, suffix)
				if !assigned[finalID] {
					break
				}
				suffix++
			}
			nextSuffix[candidateID] = suffix + 1
		}
		assigned[finalID] = true
		ids[index] = finalID
	}
	return ids
}

func computedAgentFindingCandidateID(finding ai.FindingInput) string {
	taxonomy := firstNonEmpty(finding.CWE, finding.Category, finding.Title)
	filePath := strings.ToLower(path.Clean(strings.ReplaceAll(finding.FilePath, "\\", "/")))
	findingIdentity := fmt.Sprintf("%s|%d|%s", filePath, finding.LineNumber, strings.ToLower(strings.TrimSpace(taxonomy)))
	identity := strings.Join([]string{
		findingIdentity,
		strconv.Itoa(finding.EndLine),
		strings.ToLower(strings.TrimSpace(finding.Scanner)),
		strings.ToLower(strings.TrimSpace(finding.ToolRuleID)),
		strings.ToLower(strings.TrimSpace(finding.ToolFindingType)),
	}, "|")
	digest := sha256.Sum256([]byte(identity))
	return fmt.Sprintf("aicr-%x", digest[:10])
}

func sameBaselineVulnerabilityFamily(a, b models.Finding) bool {
	keyA, _ := findingTaxonomy(a)
	keyB, _ := findingTaxonomy(b)
	if keyA != "" && keyA == keyB {
		return true
	}
	cwesA := extractReviewKnowledgeCWEs(a.CWE, a.Title, a.Category, a.FindingMetadata)
	cwesB := extractReviewKnowledgeCWEs(b.CWE, b.Title, b.Category, b.FindingMetadata)
	_, ok := reviewKnowledgeSameCWEFamily(cwesA, cwesB)
	return ok
}

func loadHealthyBaselineConfirmedFindings(db *gorm.DB, task *models.ScanTask) (string, []models.Finding) {
	if db == nil || task == nil || strings.TrimSpace(task.ProjectID) == "" {
		return "", nil
	}
	query := db.Select(scanHealthPriorTaskColumns).
		Where("project_id = ? AND scan_type = ? AND id <> ? AND status IN ?",
			task.ProjectID, firstNonEmpty(task.ScanType, "agent"), task.ID, []string{"completed", "completed_with_warnings"})
	if !task.CreatedAt.IsZero() {
		query = query.Where("created_at < ?", task.CreatedAt)
	}
	var priors []models.ScanTask
	if err := query.Order("created_at DESC").Limit(10).Find(&priors).Error; err != nil || len(priors) == 0 {
		return "", nil
	}
	var chosen *models.ScanTask
	for i := range priors {
		prior := &priors[i]
		if healthy, decided := priorTaskHealthyFromMetrics(*prior); decided {
			if healthy {
				chosen = prior
				break
			}
			continue
		}
		if strings.EqualFold(strings.TrimSpace(prior.Status), "completed") && !taskHasBaselineExecutionDegradation(*prior) {
			chosen = prior
			break
		}
	}
	if chosen == nil {
		return "", nil
	}
	var baselineFindings []models.Finding
	if err := db.Select(scanHealthFindingColumns).
		Where("project_id = ? AND scan_task_id = ? AND (verification_status = ? OR status = ?)",
			chosen.ProjectID, chosen.ID, "confirmed", "confirmed").
		Find(&baselineFindings).Error; err != nil {
		return "", nil
	}
	return chosen.ID, baselineFindings
}

func buildBaselineConfirmedRegressionSeeds(
	task *models.ScanTask,
	rootPath string,
	files []string,
	existingSeeds []models.Finding,
	baselineFindings []models.Finding,
) []models.Finding {
	if task == nil || strings.TrimSpace(rootPath) == "" || len(files) == 0 || len(baselineFindings) == 0 {
		return nil
	}
	type resolvedFileEntry struct {
		displayPath string
		absPath     string
	}
	byExact := make(map[string]resolvedFileEntry, len(files))
	byStrippedTop := make(map[string][]resolvedFileEntry, len(files))
	for _, absFile := range files {
		disp := relativeDisplayPath(rootPath, absFile)
		norm := normalizeRelativePath(disp)
		if norm == "" {
			continue
		}
		entry := resolvedFileEntry{displayPath: disp, absPath: absFile}
		byExact[strings.ToLower(norm)] = entry
		if slash := strings.IndexByte(norm, '/'); slash > 0 && slash+1 < len(norm) {
			sub := strings.ToLower(norm[slash+1:])
			byStrippedTop[sub] = append(byStrippedTop[sub], entry)
		}
	}
	resolveBaselineFile := func(fp string) (resolvedFileEntry, bool) {
		norm := normalizeRelativePath(fp)
		if norm == "" {
			return resolvedFileEntry{}, false
		}
		lower := strings.ToLower(norm)
		if entry, ok := byExact[lower]; ok {
			return entry, true
		}
		if slash := strings.IndexByte(lower, '/'); slash > 0 && slash+1 < len(lower) {
			sub := lower[slash+1:]
			if entry, ok := byExact[sub]; ok {
				return entry, true
			}
			if list := byStrippedTop[sub]; len(list) == 1 {
				return list[0], true
			}
		}
		if list := byStrippedTop[lower]; len(list) == 1 {
			return list[0], true
		}
		return resolvedFileEntry{}, false
	}

	var injected []models.Finding
	allExisting := append([]models.Finding(nil), existingSeeds...)
	for _, bf := range baselineFindings {
		if normalizeAgentVerificationStatus(bf.VerificationStatus) == "rejected" ||
			strings.EqualFold(strings.TrimSpace(bf.Status), "false_positive") ||
			strings.EqualFold(strings.TrimSpace(bf.Status), "ignored") {
			continue
		}
		if normalizeAgentVerificationStatus(bf.VerificationStatus) != "confirmed" &&
			!strings.EqualFold(strings.TrimSpace(bf.Status), "confirmed") {
			continue
		}
		if bf.LineNumber <= 0 || isPersistenceLockfileOrManifestPath(bf.FilePath) || isExternalToolScanner(bf.Scanner) {
			continue
		}
		targetFile, ok := resolveBaselineFile(bf.FilePath)
		if !ok {
			continue
		}
		targetNorm := strings.ToLower(normalizeRelativePath(targetFile.displayPath))
		alreadyCovered := false
		for _, seed := range allExisting {
			seedNorm := strings.ToLower(normalizeRelativePath(seed.FilePath))
			if seedNorm != targetNorm && !coveragePathsOverlap(seedNorm, targetNorm) {
				continue
			}
			if absHealthDelta(seed.LineNumber-bf.LineNumber) <= 15 && sameBaselineVulnerabilityFamily(seed, bf) {
				alreadyCovered = true
				break
			}
		}
		if alreadyCovered {
			continue
		}
		raw, reason := readAuditableSource(targetFile.absPath)
		if reason != "" {
			continue
		}
		content := string(raw)
		lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
		if bf.LineNumber > len(lines) {
			continue
		}
		snippet, snippetEnd := codeSnippet(lines, bf.LineNumber, 3)
		functionCode := hydratedSinkFunctionCode(targetFile.displayPath, targetFile.absPath, content, lines, bf.LineNumber)
		metaJSON, _ := json.Marshal(map[string]interface{}{
			"baseline_regression_seed": map[string]interface{}{
				"prior_task_id": bf.ScanTaskID,
				"prior_line":    bf.LineNumber,
				"prior_cwe":     normalizeCWEValue(bf.CWE),
			},
		})
		candidate := models.Finding{
			ScanTaskID:         task.ID,
			ProjectID:          task.ProjectID,
			FilePath:           targetFile.displayPath,
			LineNumber:         bf.LineNumber,
			EndLine:            max(bf.LineNumber, snippetEnd),
			Severity:           normalizeRuleSeverity(bf.Severity),
			Dimension:          firstNonEmpty(bf.Dimension, "security"),
			Category:           firstNonEmpty(bf.Category, bf.Title),
			Title:              firstNonEmpty(bf.Title, bf.Category),
			VulnerabilityType:  bf.VulnerabilityType,
			CWE:                normalizeCWEValue(bf.CWE),
			Scanner:            "baseline_regression_seed",
			Description:        fmt.Sprintf("历史健康基线曾在 %s:%d 确认同类问题（%s）。本候选作为未验证回归种子送审，请仅依据当前真实源码独立验证可达性、可控性与防护有效性；若代码已修复或存在确凿反例请直接判为 rejected。", targetFile.displayPath, bf.LineNumber, firstNonEmpty(normalizeCWEValue(bf.CWE), bf.Title)),
			CodeSnippet:        snippet,
			FunctionCode:       functionCode,
			FindingMetadata:    string(metaJSON),
			Status:             "open",
			Confidence:         0.58,
			VerificationStatus: "unverified",
			VerificationReason: "Baseline confirmed regression seed; Analyzer/Confirmer must independently re-verify or refute against current source.",
		}
		candidate.ChainNodes = ensureFindingChainNodes(candidate)
		injected = append(injected, candidate)
		allExisting = append(allExisting, candidate)
	}
	return injected
}

func injectBaselineConfirmedRegressionSeeds(
	db *gorm.DB,
	task *models.ScanTask,
	rootPath string,
	files []string,
	seedFindings []models.Finding,
	semanticIndex *repositorySemanticIndex,
) []models.Finding {
	priorTaskID, baselineFindings := loadHealthyBaselineConfirmedFindings(db, task)
	if len(baselineFindings) == 0 {
		return seedFindings
	}
	injected := buildBaselineConfirmedRegressionSeeds(task, rootPath, files, seedFindings, baselineFindings)
	if len(injected) == 0 {
		return seedFindings
	}
	injected = enrichFindingsWithCodeSAG(db, task, rootPath, injected, semanticIndex)
	log.Printf("[Scan %s] injected %d baseline confirmed regression seed(s) from healthy baseline %s", task.ID, len(injected), priorTaskID)
	recordAgentCheckpoint(db, task.ID, "baseline_regression_seed", "Baseline Confirmed Regression Seeds", "preparation", len(injected), map[string]interface{}{
		"prior_task_id":  priorTaskID,
		"injected_seeds": len(injected),
	})
	return append(seedFindings, injected...)
}
