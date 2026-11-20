package scan

import (
	"fmt"
	"log"
	"strings"

	"github.com/aicr/platform/internal/database"
	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
	"gorm.io/gorm"
)

func multiRepoCheckpointScope(totalSources, sourceIdx int, source scanSource) string {
	if totalSources <= 1 {
		return ""
	}
	return fmt.Sprintf("repo-%d:%s", sourceIdx, agentSourceCheckpointID(source))
}

func agentSinkNodeID(taskID string, sourceIdx int, sourceScope string, sinkIdx int) string {
	if strings.TrimSpace(sourceScope) == "" {
		return fmt.Sprintf("sink_%s_%d", taskID, sinkIdx)
	}
	return fmt.Sprintf("sink_%s_%d_%d", taskID, sourceIdx, sinkIdx)
}

func runFullScan(db *gorm.DB, task *models.ScanTask, project *models.Project) error {
	recordScanPhase(db, task, "indexing", "正在收集项目文件")
	// 1. 获取源代码
	sources, cleanup, err := prepareScanSources(db, task, project)
	if err != nil {
		return fmt.Errorf("获取源代码失败: %w", err)
	}
	defer cleanup()

	if err := checkScanCancelled(db, task.ID); err != nil {
		return err
	}

	// 2. 收集待扫描文件
	totalFiles := 0
	for i := range sources {
		files, err := collectFiles(sources[i].Root, project.Language, task.Config)
		if err != nil {
			return fmt.Errorf("收集文件失败: %w", err)
		}
		sources[i].Files = files
		totalFiles += len(files)
	}

	collectScanSBOM(db, task, sources)
	task.TotalFiles = totalFiles
	db.Model(task).Update("total_files", task.TotalFiles)
	recordScanSourceSnapshot(db, task, sources)

	// 3. 获取审计规则
	rules := loadScanRules(db, project, "")
	recordScanPhase(db, task, "scanning", "正在运行确定性规则和沙箱扫描器")

	// 4. 执行规则扫描
	var findings []models.Finding
	completedSources := loadCompletedAgentSources(db, task.ID)
	scannedBaseline := 0
	for sourceIdx, source := range sources {
		sourceCheckpointID := agentSourceCheckpointID(source)
		sourceScope := multiRepoCheckpointScope(len(sources), sourceIdx, source)
		if checkpointFindingIDs, ok := completedSources[sourceCheckpointID]; ok {
			restored := loadCheckpointFindings(db, task.ID, checkpointFindingIDs)
			findings = append(findings, restored...)
			scannedBaseline += len(source.Files)
			resetScanScannedFiles(db, task, scannedBaseline)
			recordScanPhase(db, task, "verification", fmt.Sprintf("已从检查点恢复完成的代码库 %s", source.Name))
			continue
		}
		// A resumed repository restarts its own rule scan from zero, so the
		// stale partial counter of the interrupted run must not inflate the
		// resumed progress past the total.
		resetScanScannedFiles(db, task, scannedBaseline)
		seedScope := deterministicSeedScope(task, source, project.Language, rules)
		sourceFindings, prestageRestored := restoreDeterministicSeedCheckpoint(db, task, source, seedScope)
		if prestageRestored {
			scannedBaseline += len(source.Files)
			resetScanScannedFiles(db, task, scannedBaseline)
			recordDeterministicSeedRestored(db, task, source, len(sourceFindings))
		} else {
			sourceFindings = scanFiles(db, task, source.Root, source.Files, rules)
			if err := checkScanCancelled(db, task.ID); err != nil {
				updateScanStats(db, task, findings)
				return err
			}

			// 5. 沙箱工具扫描（如果 Docker 可用）
			recordScanPhase(db, task, "sandbox", fmt.Sprintf("正在对 %s 运行沙箱工具", source.Name))
			sandboxFindings := runSandboxToolsScanSelected(db, task, source.Root, project.Language, source.Files, sourceScope)
			if err := checkScanCancelled(db, task.ID); err != nil {
				updateScanStats(db, task, findings)
				return err
			}
			recordScanPhase(db, task, "verification", fmt.Sprintf("正在校验 %s 的扫描发现", source.Name))
			sourceFindings = append(sourceFindings, sandboxFindings...)
			sourceFindings = append(sourceFindings, discoverSinkCandidates(db, task, source.Root, source.Files)...)
			if err := checkScanCancelled(db, task.ID); err != nil {
				updateScanStats(db, task, findings)
				return err
			}
			normalizeProgress, finishNormalize := startPreparationProgress(db, task, "candidate_normalization", "候选标准化", len(sourceFindings))
			normalizedSeeds, normalizeErr := normalizeCandidateFindingsResumable(db, task, sourceFindings, normalizeProgress)
			finishNormalize()
			if normalizeErr != nil {
				return normalizeErr
			}
			_, finishMerge := startPreparationProgress(db, task, "candidate_merge", "候选整理与去重", -1)
			seedFindings := mergeScanFindingsObserved(normalizedSeeds, db, task)
			finishMerge()
			sourceFindings = seedFindings
			// Every deterministic pre-stage of this repository is complete: the
			// merged seeds are reusable as long as the tree, config and rules are
			// unchanged, so a paused scan does not repeat them on resume.
			saveDeterministicSeedCheckpoint(db, task, source, seedScope, seedFindings)
			scannedBaseline = task.ScannedFiles
		}
		agentFindings, aiErr := runAIAgentScan(db, task, source.Root, source.Files, sourceFindings, sourceScope)
		if err := checkScanCancelled(db, task.ID); err != nil {
			updateScanStats(db, task, findings)
			return err
		}
		if aiErr != nil {
			recordScanWarning(db, task, fmt.Sprintf("AI Agent 分析 %s 失败：%v", source.Name, aiErr))
		} else {
			sourceFindings = agentFindings
		}
		sourceFindings, err = finalizeCandidateFindings(db, task, source.Root, source.Prefix, sourceFindings)
		if err != nil {
			return fmt.Errorf("finalize findings for %s: %w", source.Name, err)
		}
		findings = append(findings, sourceFindings...)
		recordAgentCheckpoint(db, task.ID, sourceCheckpointID, "Repository Verification", "verification_complete", 1, map[string]interface{}{
			"source_name": source.Name,
			"prefix":      source.Prefix,
			"finding_ids": findingIDs(sourceFindings),
		})
	}
	recordScanPhase(db, task, "reporting", "正在汇总扫描发现")

	// 6. 统计结果
	updateScanStats(db, task, findings)

	return nil
}

// runQuickScan 快速扫描（规则匹配 + 配置可用时的轻量 LLM 分析）
func runQuickScan(db *gorm.DB, task *models.ScanTask, project *models.Project) error {
	recordScanPhase(db, task, "indexing", "正在收集项目文件")
	sources, cleanup, err := prepareScanSources(db, task, project)
	if err != nil {
		return err
	}
	defer cleanup()

	totalFiles := 0
	for i := range sources {
		files, err := collectFiles(sources[i].Root, project.Language, task.Config)
		if err != nil {
			return err
		}
		sources[i].Files = files
		totalFiles += len(files)
	}

	collectScanSBOM(db, task, sources)
	task.TotalFiles = totalFiles
	db.Model(task).Update("total_files", task.TotalFiles)

	rules := loadScanRules(db, project, "regex")
	recordScanPhase(db, task, "scanning", "正在运行快速规则扫描")

	var findings []models.Finding
	for _, source := range sources {
		sourceFindings := scanFiles(db, task, source.Root, source.Files, rules)
		if err := checkScanCancelled(db, task.ID); err != nil {
			updateScanStats(db, task, findings)
			return err
		}
		for index := range sourceFindings {
			sourceFindings[index] = archiveFindingRepairSource(source.Root, sourceFindings[index])
		}
		sourceFindings, err = finalizeQuickCandidateFindings(db, task, source.Prefix, sourceFindings)
		if err != nil {
			return fmt.Errorf("finalize findings for %s: %w", source.Name, err)
		}
		findings = append(findings, sourceFindings...)
	}
	recordScanPhase(db, task, "reporting", "正在汇总快速扫描发现")

	updateScanStats(db, task, findings)
	return nil
}

func runAgentScan(db *gorm.DB, task *models.ScanTask, project *models.Project) error {
	recordAgentPhase(db, task, "source", "started", "正在准备源代码", nil)
	sources, cleanup, err := prepareScanSources(db, task, project)
	if err != nil {
		recordAgentPhase(db, task, "source", "failed", err.Error(), nil)
		return fmt.Errorf("fetch source code failed: %w", err)
	}
	defer cleanup()
	recordAgentPhase(db, task, "source", "completed", "源代码已准备完成", map[string]interface{}{"repositories": len(sources)})

	if err := checkScanCancelled(db, task.ID); err != nil {
		return err
	}

	recordAgentPhase(db, task, "indexing", "started", "正在收集项目文件", nil)
	totalFiles := 0
	for i := range sources {
		files, err := collectFiles(sources[i].Root, project.Language, task.Config)
		if err != nil {
			recordAgentPhase(db, task, "indexing", "failed", err.Error(), nil)
			return fmt.Errorf("collect source files failed: %w", err)
		}
		sources[i].Files = files
		totalFiles += len(files)
	}

	collectScanSBOM(db, task, sources)
	task.TotalFiles = totalFiles
	db.Model(task).Update("total_files", task.TotalFiles)
	recordScanSourceSnapshot(db, task, sources)
	recordAgentCheckpoint(db, task.ID, "indexer", "Index Agent", "indexing", 1, map[string]interface{}{
		"total_files":  task.TotalFiles,
		"language":     project.Language,
		"repositories": len(sources),
	})
	recordAgentPhase(db, task, "indexing", "completed", "项目文件索引已完成", map[string]interface{}{"total_files": task.TotalFiles})

	recordAgentPhase(db, task, "rules", "started", "正在加载项目规则", nil)
	rules := loadScanRules(db, project, "")
	recordAgentPhase(db, task, "rules", "completed", "项目规则已加载", map[string]interface{}{"rules": len(rules)})

	var findings []models.Finding
	completedSources := loadCompletedAgentSources(db, task.ID)
	scannedBaseline := 0
	for sourceIdx, source := range sources {
		sourceCheckpointID := agentSourceCheckpointID(source)
		sourceScope := multiRepoCheckpointScope(len(sources), sourceIdx, source)
		if checkpointFindingIDs, ok := completedSources[sourceCheckpointID]; ok {
			restored := loadCheckpointFindings(db, task.ID, checkpointFindingIDs)
			findings = append(findings, restored...)
			scannedBaseline += len(source.Files)
			resetScanScannedFiles(db, task, scannedBaseline)
			recordAgentPhase(db, task, "verification", "resumed", fmt.Sprintf("已从检查点恢复完成的代码库 %s", source.Name), map[string]interface{}{"findings": len(restored)})
			continue
		}
		// A resumed repository restarts its own rule scan from zero, so the
		// stale partial counter of the interrupted run must not inflate the
		// resumed progress past the total.
		resetScanScannedFiles(db, task, scannedBaseline)
		seedScope := deterministicSeedScope(task, source, project.Language, rules)
		sourceFindings, prestageRestored := restoreDeterministicSeedCheckpoint(db, task, source, seedScope)
		if prestageRestored {
			scannedBaseline += len(source.Files)
			resetScanScannedFiles(db, task, scannedBaseline)
			recordDeterministicSeedRestored(db, task, source, len(sourceFindings))
		} else {
			// 1. 计划阶段：使用真实项目清单。实际 LLM 多 Agent 编排在
			// runAIAgentScan 中统一执行实际项目分析。
			recordAgentPhase(db, task, "planning", "started", "正在构建基于项目特征的审计计划", nil)
			recordAgentPhase(db, task, "planning", "completed", "基于项目特征的审计计划已完成", map[string]interface{}{
				"language": project.Language,
				"files":    len(source.Files),
				"rules":    len(rules),
			})

			// 2. 规则与 Sink 发现阶段
			recordAgentToolEvent(db, task, "sandbox", "security_tools", "started", 0, fmt.Sprintf("%s 的沙箱工具已进入独立队列，与源码规则扫描并行", source.Name))
			joinSandbox := startSandboxScan(db, taskWithCheckpointSourceScope(task, sourceScope), source.Root, project.Language, source.Files)
			defer joinSandbox() // also join on cancellation before cleanup()
			recordAgentToolEvent(db, task, "analysis", "rule_scan", "started", 0, fmt.Sprintf("正在对 %s 运行确定性规则扫描", source.Name))
			sourceFindings = scanFiles(db, task, source.Root, source.Files, rules)
			recordAgentToolEvent(db, task, "analysis", "rule_scan", "completed", len(sourceFindings), fmt.Sprintf("%s 的确定性规则扫描已完成", source.Name))

			if err := checkScanCancelled(db, task.ID); err != nil {
				updateScanStats(db, task, findings)
				return err
			}

			recordAgentToolEvent(db, task, "analysis", "sink_discovery", "started", 0, fmt.Sprintf("正在发现 %s 的候选危险调用点", source.Name))
			sinkFindings := discoverSinkCandidates(db, task, source.Root, source.Files)
			if err := checkScanCancelled(db, task.ID); err != nil {
				updateScanStats(db, task, findings)
				return err
			}

			// 写入由真实源码命中产生的 Sink 到 Neo4j
			neo4jWriteFailures := 0
			sinkCtx := activeScanContext(task.ID)
			for i, sf := range sinkFindings {
				if sinkCtx.Err() != nil {
					break
				}
				if err := database.SaveSinkNode(sinkCtx, database.SinkNode{
					TaskID:       task.ID,
					NodeID:       agentSinkNodeID(task.ID, sourceIdx, sourceScope, i),
					FilePath:     sf.FilePath,
					LineNum:      sf.LineNumber,
					CodeSnippet:  sf.CodeSnippet,
					RiskCategory: sf.Category,
				}); err != nil {
					neo4jWriteFailures++
				}
			}
			if err := checkScanCancelled(db, task.ID); err != nil {
				updateScanStats(db, task, findings)
				return err
			}
			if neo4jWriteFailures > 0 {
				recordScanWarning(db, task, fmt.Sprintf("Neo4j 危险点图谱持久化失败：%d/%d 个候选项未写入", neo4jWriteFailures, len(sinkFindings)))
			}

			sourceFindings = append(sourceFindings, sinkFindings...)
			recordAgentToolEvent(db, task, "analysis", "sink_discovery", "completed", len(sinkFindings), fmt.Sprintf("%s 的危险调用点发现已完成", source.Name))

			// Join only at the evidence boundary, not before local source analysis.
			_, finishTools := startPreparationProgress(db, task, "tool_evidence_join", "等待剩余工具证据（源码扫描已完成）", -1)
			sandboxFindings := joinSandbox()
			finishTools()
			if err := checkScanCancelled(db, task.ID); err != nil {
				updateScanStats(db, task, findings)
				return err
			}
			sourceFindings = append(sourceFindings, sandboxFindings...)
			recordAgentToolEvent(db, task, "sandbox", "security_tools", "completed", len(sandboxFindings), fmt.Sprintf("%s 的沙箱安全工具已完成", source.Name))

			// 3. AI 调用链分析阶段
			normalizeProgress, finishNormalize := startPreparationProgress(db, task, "candidate_normalization", "候选标准化", len(sourceFindings))
			normalizedSeeds, normalizeErr := normalizeCandidateFindingsResumable(db, task, sourceFindings, normalizeProgress)
			finishNormalize()
			if normalizeErr != nil {
				return normalizeErr
			}
			_, finishMerge := startPreparationProgress(db, task, "candidate_merge", "候选整理与去重", -1)
			seedFindings := mergeScanFindingsObserved(normalizedSeeds, db, task)
			finishMerge()
			sourceFindings = seedFindings
			// Every deterministic pre-stage of this repository is complete: the
			// merged seeds are reusable as long as the tree, config and rules are
			// unchanged, so a paused scan does not repeat them on resume.
			saveDeterministicSeedCheckpoint(db, task, source, seedScope, seedFindings)
			scannedBaseline = task.ScannedFiles
		}
		recordAgentFindingSetCheckpoint(db, task, "analysis", "seed_findings", sourceFindings)
		recordAgentToolEvent(db, task, "analysis", "ai_agent", "started", len(sourceFindings), fmt.Sprintf("正在对 %s 运行 AI 验证编排", source.Name))
		agentFindings, aiErr := runAIAgentScan(db, task, source.Root, source.Files, sourceFindings, sourceScope)
		if err := checkScanCancelled(db, task.ID); err != nil {
			updateScanStats(db, task, findings)
			return err
		}
		if aiErr != nil {
			recordAgentToolEvent(db, task, "analysis", "ai_agent", "failed", 0, fmt.Sprintf("%s 的 AI Agent 分析失败：%v", source.Name, aiErr))
			if ai.IsFatalLLMProviderError(aiErr) {
				return fmt.Errorf("LLM provider request denied：模型服务返回不可自动恢复的认证或账户错误，已终止任务以避免生成未经 AI 复核的误导性结果；请检查凭据和账户状态：%w", aiErr)
			}
			recordScanWarning(db, task, fmt.Sprintf("AI Agent 分析 %s 失败；已保留确定性规则和沙箱工具结果：%v", source.Name, aiErr))
		} else {
			sourceFindings = agentFindings
			recordAgentToolEvent(db, task, "analysis", "ai_agent", "completed", len(agentFindings), fmt.Sprintf("%s 的 AI 验证编排已完成", source.Name))
			recordAgentFindingSetCheckpoint(db, task, "analysis", "agent_findings", agentFindings)
		}

		recordAgentPhase(db, task, "verification", "started", fmt.Sprintf("正在校验 %s 的扫描发现", source.Name), nil)
		sourceFindings, err = finalizeCandidateFindings(db, task, source.Root, source.Prefix, sourceFindings)
		if err != nil {
			return fmt.Errorf("finalize findings for %s: %w", source.Name, err)
		}
		findings = append(findings, sourceFindings...)
		recordAgentCheckpoint(db, task.ID, sourceCheckpointID, "Repository Verification", "verification_complete", 1, map[string]interface{}{
			"source_name": source.Name,
			"prefix":      source.Prefix,
			"finding_ids": findingIDs(sourceFindings),
		})
		recordAgentPhase(db, task, "verification", "completed", fmt.Sprintf("%s 的扫描发现校验已完成", source.Name), map[string]interface{}{"findings": len(sourceFindings)})
	}

	updateScanStats(db, task, findings)
	recordAgentFinalVerdict(db, task, findings)
	recordAgentCheckpoint(db, task.ID, "reporter", "Report Agent", "reporting", 1, map[string]interface{}{
		"findings": len(findings),
		"critical": task.Critical,
		"high":     task.High,
		"medium":   task.Medium,
		"low":      task.Low,
	})
	recordAgentPhase(db, task, "reporting", "completed", "AI Agent 扫描报告已生成", map[string]interface{}{"findings": len(findings)})
	return nil
}

// runIncrementalScan 增量扫描（仅扫描变更文件）
func runIncrementalScan(db *gorm.DB, task *models.ScanTask, project *models.Project) error {
	recordScanPhase(db, task, "indexing", "正在检测变更文件")
	if hasAdditionalScanSources(db, project.ID) {
		log.Printf("[Scan %s] using multi-repository incremental path", task.ID)
		return runIncrementalMultiScan(db, task, project)
	}

	codePath, cleanup, err := fetchSourceCode(db, task, project)
	if err != nil {
		return fmt.Errorf("获取源代码失败: %w", err)
	}
	defer cleanup()

	if err := checkScanCancelled(db, task.ID); err != nil {
		return err
	}

	allFiles, err := collectFiles(codePath, project.Language, task.Config)
	if err != nil {
		return fmt.Errorf("收集文件失败: %w", err)
	}

	collectScanSBOM(db, task, []scanSource{{Name: project.Name, Root: codePath, Branch: project.RepoBranch, Files: allFiles}})
	files, detected, err := collectIncrementalFiles(task, project, codePath, allFiles)
	if err != nil {
		log.Printf("[Scan %s] incremental file detection failed: %v", task.ID, err)
		return fmt.Errorf("incremental file detection failed: %w", err)
	}
	if !detected {
		return fmt.Errorf("incremental scan requires changed_files or a valid base_ref/head_ref baseline")
	}

	task.TotalFiles = len(files)
	db.Model(task).Update("total_files", task.TotalFiles)
	if len(files) == 0 {
		updateScanStats(db, task, nil)
		return nil
	}
	changedLines := collectIncrementalChangedLineMap(task, project, codePath, files)
	if note := describeChangedLineMap(changedLines); note != "" {
		recordScanWarning(db, task, note)
	}

	rules := loadScanRules(db, project, "")

	findings := scanFiles(db, task, codePath, files, rules)
	if err := checkScanCancelled(db, task.ID); err != nil {
		updateScanStats(db, task, findings)
		return err
	}

	recordScanPhase(db, task, "sandbox", "正在对变更文件运行沙箱工具")
	sandboxFindings := runSandboxToolsScanForFiles(db, task, codePath, project.Language, files)
	if err := checkScanCancelled(db, task.ID); err != nil {
		updateScanStats(db, task, findings)
		return err
	}
	recordScanPhase(db, task, "verification", "正在校验增量扫描发现")
	findings = append(findings, sandboxFindings...)
	findings = append(findings, discoverSinkCandidates(db, task, codePath, files)...)
	if err := checkScanCancelled(db, task.ID); err != nil {
		updateScanStats(db, task, findings)
		return err
	}
	seedFindings := prepareSeedFindings(task, findings)
	agentFindings, aiErr := runAIAgentScan(db, task, codePath, files, seedFindings)
	if err := checkScanCancelled(db, task.ID); err != nil {
		updateScanStats(db, task, findings)
		return err
	}
	if aiErr != nil {
		recordScanWarning(db, task, fmt.Sprintf("AI Agent 分析失败：%v", aiErr))
		findings = seedFindings
	} else {
		findings = agentFindings
	}
	findings = filterFindingsToChangedLines(findings, changedLines)
	findings, err = finalizeCandidateFindings(db, task, codePath, "", findings)
	if err != nil {
		return fmt.Errorf("finalize incremental findings: %w", err)
	}

	updateScanStats(db, task, findings)
	return nil
}

// runIncrementalMultiScan keeps repository boundaries and applies the same
// changed-file rules to every attached repository instead of silently turning
// the request into a full scan of only the primary repository.
func runIncrementalMultiScan(db *gorm.DB, task *models.ScanTask, project *models.Project) error {
	recordScanPhase(db, task, "indexing", "正在收集全部代码库的变更文件")
	sources, cleanup, err := prepareScanSources(db, task, project)
	if err != nil {
		return fmt.Errorf("prepare incremental repositories failed: %w", err)
	}
	defer cleanup()
	rules := loadScanRules(db, project, "")
	recordScanPhase(db, task, "scanning", "正在运行增量扫描器")
	var findings []models.Finding
	totalFiles := 0
	for i := range sources {
		files, collectErr := collectFiles(sources[i].Root, project.Language, task.Config)
		if collectErr != nil {
			return collectErr
		}
		sources[i].Files = files
		totalFiles += len(files)
	}
	collectScanSBOM(db, task, sources)
	task.TotalFiles = totalFiles
	db.Model(task).Update("total_files", task.TotalFiles)

	selectedTotal := 0
	for sourceIdx, source := range sources {
		sourceScope := multiRepoCheckpointScope(len(sources), sourceIdx, source)
		files, detected, detectErr := collectIncrementalFilesForSource(task, source, source.Files)
		if detectErr != nil {
			return fmt.Errorf("incremental change detection failed for %s: %w", source.Name, detectErr)
		}
		if !detected {
			return fmt.Errorf("no incremental baseline was available for %s", source.Name)
		}
		if len(files) == 0 {
			continue
		}
		selectedTotal += len(files)
		if err := checkScanCancelled(db, task.ID); err != nil {
			updateScanStats(db, task, findings)
			return err
		}

		changedLines := collectIncrementalChangedLineMapForSource(task, source, files)
		if note := describeChangedLineMap(changedLines); note != "" {
			recordScanWarning(db, task, fmt.Sprintf("%s: %s", source.Name, note))
		}
		sourceFindings := scanFiles(db, task, source.Root, files, rules)
		recordScanPhase(db, task, "sandbox", fmt.Sprintf("正在对 %s 运行沙箱工具", source.Name))
		sourceFindings = append(sourceFindings, runSandboxToolsScanForFiles(db, task, source.Root, project.Language, files, sourceScope)...)
		if err := checkScanCancelled(db, task.ID); err != nil {
			updateScanStats(db, task, findings)
			return err
		}
		recordScanPhase(db, task, "verification", fmt.Sprintf("正在校验 %s 的扫描发现", source.Name))
		sourceFindings = append(sourceFindings, discoverSinkCandidates(db, task, source.Root, files)...)
		if err := checkScanCancelled(db, task.ID); err != nil {
			updateScanStats(db, task, findings)
			return err
		}
		seedFindings := prepareSeedFindings(task, sourceFindings)
		sourceFindings = seedFindings
		agentFindings, aiErr := runAIAgentScan(db, task, source.Root, files, seedFindings, sourceScope)
		if err := checkScanCancelled(db, task.ID); err != nil {
			updateScanStats(db, task, findings)
			return err
		}
		if aiErr != nil {
			recordScanWarning(db, task, fmt.Sprintf("AI Agent 分析 %s 失败：%v", source.Name, aiErr))
		} else {
			sourceFindings = agentFindings
		}
		sourceFindings = filterFindingsToChangedLines(sourceFindings, changedLines)
		finalized, finalizeErr := finalizeCandidateFindings(db, task, source.Root, source.Prefix, sourceFindings)
		if finalizeErr != nil {
			return fmt.Errorf("finalize incremental findings for %s: %w", source.Name, finalizeErr)
		}
		findings = append(findings, finalized...)
	}
	if selectedTotal != task.TotalFiles {
		task.TotalFiles = selectedTotal
		_ = db.Model(task).Update("total_files", task.TotalFiles).Error
	}
	updateScanStats(db, task, findings)
	return nil
}
