package ai

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
)

// AnalyzerAgent 分析 Agent
type AnalyzerAgent struct {
	llm LLMAdapter
}

type analyzerParallelBatchResult struct {
	output *AgentOutput
	err    error
}

func (a *AnalyzerAgent) Type() AgentType { return AgentAnalyzer }

// Execute wraps the analyzer with candidate-level verdict resume: candidates
// with a persisted decisive verdict of this stage skip their model call, and
// every new decisive verdict is persisted for reuse by a resumed execution.
func (a *AnalyzerAgent) Execute(ctx context.Context, input AgentInput) (*AgentOutput, error) {
	if len(input.AnalyzerCompletedCandidates) == 0 && input.SaveAnalyzerVerdict == nil {
		return a.executeAnalyzer(ctx, input)
	}
	input.Findings = ensureFindingCandidateIDs(input.Findings)
	pending, restored := splitAgentResumedFindings(input.Findings, input.AnalyzerCompletedCandidates)
	if len(pending) == 0 && len(restored) > 0 {
		return &AgentOutput{
			Findings:  restored,
			NextAgent: AgentConfirmer,
			Summary:   fmt.Sprintf("分析完成，从检查点恢复 %d 个已判定候选（%s），未重复调用模型", len(restored), agentVerificationSummary(restored)),
			Metadata:  map[string]interface{}{"resumed_candidates": len(restored)},
		}, nil
	}
	if len(restored) > 0 {
		input.Findings = pending
	}
	output, err := a.executeAnalyzer(ctx, input)
	if err != nil {
		return nil, err
	}
	if input.SaveAnalyzerVerdict != nil {
		for _, finding := range output.Findings {
			if agentVerdictIsDecisive(finding.VerificationStatus) && strings.TrimSpace(finding.CandidateID) != "" {
				input.SaveAnalyzerVerdict(finding)
			}
		}
	}
	if len(restored) > 0 {
		output.Findings = append(output.Findings, restored...)
		output.Summary = fmt.Sprintf("%s；从检查点恢复 %d 个已判定候选", output.Summary, len(restored))
		if output.Metadata == nil {
			output.Metadata = map[string]interface{}{}
		}
		output.Metadata["resumed_candidates"] = len(restored)
	}
	return output, nil
}

func (a *AnalyzerAgent) executeAnalyzer(ctx context.Context, input AgentInput) (*AgentOutput, error) {
	ctx = withAnalyzerTailBudget(ctx)
	input = prepareRepositoryFindingEvidence(ctx, input)
	requestMetadata := llmRequestMetadata(ctx)
	requestMetadata.Stage = string(AgentAnalyzer)
	requestMetadata.InputCount = len(input.Findings)
	ctx = WithLLMRequestMetadata(ctx, requestMetadata)
	if len(input.Findings) == 0 {
		return &AgentOutput{NextAgent: AgentReporter, Summary: "无发现需要分析"}, nil
	}
	input.Findings = hydrateCandidateFindingSlice(input.Findings)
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
		output, err := a.executeAnalyzer(ctx, reviewInput)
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
		promptFindings[index] = findingEvidencePromptView(compactFindingForBudget(input.Findings[index], perFindingBudget), input.Findings[index])
	}
	findingsJSON, _ := json.Marshal(promptFindings)
	staticPrefix := buildAnalyzerStaticPrefix(input)
	var prompt string
	if template := strings.TrimSpace(input.Context["prompt.analyzer"]); template != "" {
		prompt = renderAgentPrompt(input, "prompt.analyzer", "", map[string]string{
			"project_path":        input.ProjectPath,
			"findings_json":       string(findingsJSON),
			"audit_info":          strings.TrimSpace(input.Context["audit_info"]),
			"framework_profile":   strings.TrimSpace(input.Context["framework_profile"]),
			"recon_plan":          strings.TrimSpace(input.Context["recon_plan"]),
			"knowledge_context":   strings.TrimSpace(input.Context["knowledge_context"]),
			"change_risk_profile": strings.TrimSpace(input.Context["change_risk_profile"]),
		})
		prompt += "\n" + verificationDecisionFieldContract
		prompt = appendAgentAuditInfo(prompt, input)
		prompt = appendAgentContextBlock(prompt, "", renderDefenseProfileContext(input, input.Findings))
		if factsBlock := renderRepositoryFactsInstruction(input.RepositoryFacts); factsBlock != "" {
			prompt += "\n" + factsBlock
		}
		prompt += "\n" + dependencyNavigationForInput(input)
		prompt += evidenceIDInstruction + structuredLookupInstruction
		prompt += fmt.Sprintf("\n\nAICR BATCH OUTPUT CONTRACT: return exactly %d JSON array items, one for each supplied finding_id. Each item must copy its finding_id exactly and contain only the mutable verification fields. Missing, duplicate, unknown, or invalid IDs are treated as incomplete and automatically re-verified one candidate at a time.", len(candidateFindings))
		staticPrefix = extractDynamicPayloadPrefix(prompt, string(findingsJSON))
	} else {
		dynamic := `Return JSON only. For each existing finding return a compact verification update with:
	finding_id, verification_status, verification_reason, missing_evidence, external_controllability, variable_connectivity, dangerous_call, defense_effectiveness, data_flow, suggestion, confidence, chain_nodes.
	Return exactly one result for every input finding_id, in any order. Copy finding_id exactly; never omit, duplicate, invent, split, or merge candidate IDs.
	Do not return description, function_code, fix_code, poc, or full source functions in this verification stage. AICR generates remediation and verification material after the candidate survives evidence validation.
chain_nodes must be an array of {role,name,file_path,line,evidence}; use roles such as source, propagation, sink, defense.

data_flow must follow this exact format describing the complete taint propagation path, each step MUST include actual code statement, not just text descriptions:
  Source(污点参数): external input source with actual code statement and line number, e.g. req.Query("id") in getUser (line 45)
  → Propagation(传播函数): intermediate steps with actual code statement and line number, e.g. id := req.Query("id") in getUser (line 46)
  → Sink(执行函数): dangerous function with actual code statement and line number, e.g. db.Query("SELECT * FROM users WHERE id=" + id) in getUser (line 48)
  Example: Source: req.Query("id") in getUser (line 45) → Propagation: id := req.Query("id") in getUser (line 46) → Sink: db.Query("SELECT * FROM users WHERE id=" + id) in getUser (line 48)
  IMPORTANT: Each step MUST include the actual code statement from the source code (function calls, variable assignments, etc.). Do NOT write pure text descriptions like "HTTP request parameter" without code.`
		if addenda := buildAnalyzerFindingsAddenda(input, input.Findings); addenda != "" {
			dynamic += "\n\n" + addenda
		}
		dynamic += fmt.Sprintf("\n\nAICR BATCH OUTPUT CONTRACT: return exactly %d JSON array items, one for each supplied finding_id. Each item must copy its finding_id exactly and contain only the mutable verification fields. Missing, duplicate, unknown, or invalid IDs are treated as incomplete and automatically re-verified one candidate at a time.", len(candidateFindings))
		dynamic += fmt.Sprintf("\n\n发现列表:\n%s\n\nReturn a JSON array.", string(findingsJSON))
		prompt = staticPrefix + "\n\n" + dynamic
	}
	messages := []Message{
		{Role: "system", Content: analyzerSystemPrompt},
		{Role: "user", Content: prompt},
	}
	promptBudget := AdapterPromptBudget(a.llm)
	if EstimateMessageTokens(messages) > promptBudget.MaxInput {
		if len(input.Findings) > 1 {
			mid := len(input.Findings) / 2
			leftInput, rightInput := input, input
			leftInput.Findings = append([]FindingInput(nil), input.Findings[:mid]...)
			rightInput.Findings = append([]FindingInput(nil), input.Findings[mid:]...)
			left, leftErr := a.executeAnalyzer(ctx, leftInput)
			if leftErr != nil {
				return nil, leftErr
			}
			right, rightErr := a.executeAnalyzer(ctx, rightInput)
			if rightErr != nil {
				return nil, rightErr
			}
			confirmed := append(left.Findings, right.Findings...)
			metadata := mergedAnalyzerSplitMetadata(left, right)
			baseSummary := fmt.Sprintf("分析完成，预检后自动分批验证 %d 个发现", len(confirmed))
			return &AgentOutput{
				Findings: confirmed, NextAgent: AgentConfirmer,
				Summary:  agentPartialSummary(baseSummary, "analyzer", metadata),
				Metadata: metadata,
			}, nil
		}
		messages = CompactMessagesToBudget(messages, promptBudget.MaxInput*8/10)
	}
	ctx = withPromptPrefixMetadata(ctx, string(AgentAnalyzer), messages, staticPrefix, EstimateTextTokens(string(findingsJSON)))
	resp, err, truncated := chatWithTransientRetryObserved(ctx, a.llm, messages)
	if (IsContextOverflow(err) || truncated || analyzerGatewaySplitEnabled() && IsRetryableGatewayError(err) && (EstimateMessageTokens(messages) > 8000 || len(input.Findings) > 2)) && len(input.Findings) > 1 {
		mid := len(input.Findings) / 2
		leftInput, rightInput := input, input
		leftInput.Findings = append([]FindingInput(nil), input.Findings[:mid]...)
		rightInput.Findings = append([]FindingInput(nil), input.Findings[mid:]...)
		left, leftErr := a.executeAnalyzer(ctx, leftInput)
		if leftErr != nil {
			return nil, leftErr
		}
		right, rightErr := a.executeAnalyzer(ctx, rightInput)
		if rightErr != nil {
			return nil, rightErr
		}
		confirmed := append(left.Findings, right.Findings...)
		metadata := mergedAnalyzerSplitMetadata(left, right)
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
		if IsRetryableGatewayError(err) && analyzerGatewayExperimentEnabled() && ctx.Value(analyzerBatchContextKey{}) != true && ctx.Value(analyzerTailContextKey{}) != true {
			return a.gatewayTailExecute(ctx, input, reason)
		}
		return &AgentOutput{
			Findings: markAnalyzerRequestFailed(findingsNeedingReview(candidateFindings, reason)), NextAgent: AgentConfirmer,
			Summary:  reason + "；已保留候选项等待人工复核。",
			Metadata: map[string]interface{}{"partial": true, "failed_batches": 1, "partial_reasons": []string{reason}, "gateway_retryable": IsRetryableGatewayError(err)},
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
	confirmed, tighteningCounts, tightenErr := a.tightenAndRepairBatchFindingsForCoverage(ctx, validationInput, confirmed, resp)
	if tightenErr != nil {
		return nil, tightenErr
	}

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
				batchCtx = context.WithValue(batchCtx, analyzerBatchContextKey{}, true)
				results[index].output, results[index].err = a.Execute(batchCtx, batchInput)
				if input.Progress != nil {
					progressMu.Lock()
					activeUnits--
					status := "completed"
					message := "analyzer candidate batch completed"
					partial, _ := agentOutputPartial(results[index].output)
					if results[index].err != nil || results[index].output == nil || partial {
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
	if analyzerGatewayExperimentEnabled() && ctx.Value(analyzerBatchContextKey{}) != true && ctx.Value(analyzerTailContextKey{}) != true {
		attempted := 0
		for i := range results {
			if attempted >= 4 || ctx.Err() != nil {
				break
			}
			out := results[i].output
			if out == nil || out.Metadata["gateway_retryable"] != true {
				continue
			}
			attempted++
			batchInput := input
			batchInput.Findings = batches[i]
			batchInput.WorkerLimit = 1
			batchCtx := WithLLMRequestMetadata(ctx, LLMRequestMetadata{Stage: string(AgentAnalyzer), UnitID: fmt.Sprintf("a%03d", i+1), InputCount: len(batches[i])})
			retry, err := a.gatewayTailExecute(batchCtx, batchInput, strings.Join(agentOutputPartialReasons(out), "; "))
			if err != nil {
				if ctx.Err() != nil || IsFatalLLMProviderError(err) {
					return nil, err
				}
				continue
			}
			results[i].output = retry
			if partial, _ := agentOutputPartial(retry); !partial && input.Progress != nil {
				failedInputs -= len(batches[i])
				completedInputs += len(batches[i])
				findingsTotal += len(retry.Findings)
				input.Progress(AgentProgress{Agent: AgentAnalyzer, UnitID: fmt.Sprintf("a%03d", i+1), UnitIndex: i + 1, UnitTotal: len(batches), Status: "completed", PlannedInputs: len(input.Findings), CompletedInputs: completedInputs, FailedInputs: failedInputs, FindingsTotal: findingsTotal, Message: "analyzer gateway tail retry completed"})
			}
		}
	}
	return results, nil
}

var analyzerRecoveryMetadataKeys = []string{
	"gateway_tail_retry_attempted",
	"gateway_tail_retry_recovered",
	"batch_contract_expected",
	"batch_contract_returned",
	"batch_contract_missing",
	"batch_retry_attempted",
	"batch_retry_recovered",
	"batch_retry_failed",
	"batch_retry_external_preserved",
}

func findingInputHasExternalEvidenceGap(finding FindingInput) bool {
	return findingDecisionHasExternalGap(finding, findingVerificationDecision{MissingEvidence: finding.MissingEvidence})
}

func stripAnalyzerBatchMissingMarker(finding FindingInput) FindingInput {
	if len(finding.MissingEvidence) == 0 {
		return finding
	}
	cleaned := make([]string, 0, len(finding.MissingEvidence))
	for _, gap := range finding.MissingEvidence {
		if strings.EqualFold(strings.TrimSpace(gap), "analyzer_output_missing") {
			continue
		}
		cleaned = append(cleaned, gap)
	}
	finding.MissingEvidence = cleaned
	if finding.VerificationReason == "Analyzer 未返回该候选项，或返回了无法使用的验证结果。" {
		finding.VerificationReason = ""
	}
	return finding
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
	var failedMissingIndices []int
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
		cleanCandidate := result[index]
		if missingIDs[candidateID] {
			cleanCandidate = stripAnalyzerBatchMissingMarker(cleanCandidate)
		}
		retryInput := input
		retryInput.Findings = []FindingInput{cleanCandidate}
		output, err := a.executeSingleFindingAnalysis(ctx, retryInput, cleanCandidate)
		if err != nil {
			return nil, counts, err
		}
		if output == nil || len(output.Findings) != 1 {
			counts["batch_retry_failed"]++
			if missingIDs[candidateID] {
				failedMissingIndices = append(failedMissingIndices, index)
			}
			continue
		}
		partial, _ := agentOutputPartial(output)
		result[index] = mergeTrustedVerificationResult(cleanCandidate, output.Findings[0])
		if partial {
			counts["batch_retry_failed"]++
			if missingIDs[candidateID] {
				failedMissingIndices = append(failedMissingIndices, index)
			}
			continue
		}
		switch normalizeVerificationStatus(result[index].VerificationStatus) {
		case "confirmed", "rejected":
			counts["batch_retry_recovered"]++
		case "needs_review":
			if findingInputHasExternalEvidenceGap(result[index]) {
				counts["batch_retry_external_preserved"]++
			} else {
				counts["batch_retry_recovered"]++
			}
		default:
			counts["batch_retry_failed"]++
			if missingIDs[candidateID] {
				failedMissingIndices = append(failedMissingIndices, index)
			}
		}
	}
	if counts["batch_contract_missing"] > 0 && len(failedMissingIndices) > 0 && len(failedMissingIndices) <= 3 && ctx.Err() == nil {
		for _, idx := range failedMissingIndices {
			if ctx.Err() != nil {
				break
			}
			cleanCandidate := stripAnalyzerBatchMissingMarker(reconciled.Findings[idx])
			retryInput := input
			retryInput.Findings = []FindingInput{cleanCandidate}
			fallbackCtx := ctx
			if !thinkingDisabledRequested(fallbackCtx) {
				fallbackCtx = withThinkingDisabled(fallbackCtx)
			}
			counts["batch_retry_attempted"]++
			fallbackOut, err := a.executeSingleFindingAnalysis(fallbackCtx, retryInput, cleanCandidate)
			if err != nil {
				return nil, counts, err
			}
			if fallbackOut == nil || len(fallbackOut.Findings) != 1 {
				continue
			}
			if partial, _ := agentOutputPartial(fallbackOut); partial {
				continue
			}
			result[idx] = mergeTrustedVerificationResult(cleanCandidate, fallbackOut.Findings[0])
			switch normalizeVerificationStatus(result[idx].VerificationStatus) {
			case "confirmed", "rejected":
				counts["batch_retry_failed"]--
				counts["batch_retry_recovered"]++
			case "needs_review":
				counts["batch_retry_failed"]--
				if findingInputHasExternalEvidenceGap(result[idx]) {
					counts["batch_retry_external_preserved"]++
				} else {
					counts["batch_retry_recovered"]++
				}
			}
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

const analyzerSystemPrompt = "You are AICR's strict security verification Agent. Return JSON only."

func buildAnalyzerStaticPrefix(input AgentInput) string {
	staticInput := input
	staticInput.Findings = nil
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
%s`, findingLanguageInstruction(staticInput))
	prompt += "\n\n" + verificationDecisionFieldContract
	prompt += "\n\n" + strictTaintVerificationInstruction()
	prompt += "\n\n" + repositoryReviewBaseInstruction()
	prompt += "\n" + frameworkDefenseContract
	prompt += "\n" + standardFrameworkPrimitiveGuardrail
	prompt += evidenceIDInstruction + structuredLookupInstruction
	prompt = appendAgentAuditInfo(prompt, staticInput)
	if profile, ok := ParseDefenseProfile(staticInput.Context["defense_profile_json"]); ok {
		if rendered := profile.Render(nil, 24); rendered != "" {
			prompt = appendAgentContextBlock(prompt, "", defenseProfileInstruction+"\n"+rendered)
		}
	}
	if factsBlock := renderRepositoryFactsInstruction(staticInput.RepositoryFacts); factsBlock != "" {
		prompt += "\n" + factsBlock
	}
	prompt += "\n" + dependencyNavigationForInput(staticInput)
	return prompt
}

func buildCandidateScopedExtraDependencies(taskFacts []RepositoryDependencyFact, findings []FindingInput) string {
	taskSeen := map[RepositoryDependencyFact]bool{}
	for _, fact := range taskFacts {
		taskSeen[fact] = true
	}
	var extra []RepositoryDependencyFact
	seenExtra := map[RepositoryDependencyFact]bool{}
	for _, f := range findings {
		if f.RepositoryEvidence == nil {
			continue
		}
		for _, fact := range f.RepositoryEvidence.DependencyFacts {
			if !taskSeen[fact] && !seenExtra[fact] && dependencyFactCovers(fact, f.FilePath) && len(extra) < 32 {
				seenExtra[fact] = true
				extra = append(extra, fact)
			}
		}
	}
	if len(extra) == 0 {
		return ""
	}
	raw, _ := json.Marshal(extra)
	out := "Candidate-scoped dependency manifest observations (navigation only):\n" + string(raw)
	if sec := deterministicDependencySecurityFacts(extra); sec != "" {
		out += "\n" + sec
	}
	return out
}

func buildAnalyzerFindingsAddenda(input AgentInput, findings []FindingInput) string {
	var parts []string
	if catAddenda := repositoryReviewCategoryAddenda(findings); catAddenda != "" {
		parts = append(parts, catAddenda)
	}
	if fwAddenda := frameworkDefenseSpecificAddenda(findings); fwAddenda != "" {
		parts = append(parts, fwAddenda)
	}
	for _, finding := range findings {
		if findingUsesDisclosureReview(finding) {
			parts = append(parts, disclosureVerificationInstruction)
			break
		}
	}
	for _, finding := range findings {
		if findingUsesCORSReview(finding) {
			parts = append(parts, corsVerificationInstruction)
			break
		}
	}
	for _, finding := range findings {
		if findingIsConcurrencyRace(finding) {
			parts = append(parts, backgroundScheduleRaceInstruction)
			break
		}
	}
	if findingsUseLogicEvidence(findings) {
		parts = append(parts, businessLogicVerificationInstruction())
	}
	if findingsUseIntrinsicEvidence(findings) {
		parts = append(parts, intrinsicVerificationInstruction())
	}
	if extraDeps := buildCandidateScopedExtraDependencies(input.DependencyFacts, findings); extraDeps != "" {
		parts = append(parts, extraDeps)
	}
	return strings.Join(parts, "\n\n")
}

func extractDynamicPayloadPrefix(prompt, dynamicJSON string) string {
	if dynamicJSON != "" {
		if idx := strings.Index(prompt, dynamicJSON); idx > 0 {
			return prompt[:idx]
		}
	}
	return prompt
}

func withPromptPrefixMetadata(ctx context.Context, stage string, messages []Message, staticPrefix string, sourceTokens int) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if len(messages) == 0 {
		return ctx
	}
	prefix := messages[0].Content
	if len(messages) > 1 && staticPrefix != "" {
		if strings.HasPrefix(messages[1].Content, staticPrefix) {
			prefix += "\n" + staticPrefix
		} else if idx := strings.Index(messages[1].Content, "\n[context compacted automatically]\n"); idx > 0 {
			prefix += "\n" + messages[1].Content[:idx]
		}
	}
	sum := sha256.Sum256([]byte(prefix))
	meta := llmRequestMetadata(ctx)
	if meta.Stage == "" && stage != "" {
		meta.Stage = stage
	}
	meta.PromptPrefixTokens = EstimateTextTokens(prefix)
	meta.PromptPrefixHash = fmt.Sprintf("%x", sum[:6])
	if sourceTokens > 0 && meta.SourceTokens == 0 {
		meta.SourceTokens = sourceTokens
	}
	return WithLLMRequestMetadata(ctx, meta)
}

func (a *AnalyzerAgent) executeSingleFindingAnalysis(ctx context.Context, input AgentInput, finding FindingInput) (*AgentOutput, error) {
	finding = hydrateImmutableCandidateSource(finding, finding)
	unitID := firstNonEmpty(finding.CandidateID, fmt.Sprintf("%s:%d", finding.FilePath, finding.LineNumber))
	ctx = WithLLMRequestMetadata(ctx, LLMRequestMetadata{Stage: string(AgentAnalyzer), UnitID: unitID, InputCount: 1, BatchLimit: 1})
	promptFinding := compactFindingForBudget(finding, AdapterPromptBudget(a.llm).MaxInput/2)
	findingJSON, _ := json.Marshal(findingEvidencePromptView(promptFinding, finding))
	staticPrefix := buildAnalyzerStaticPrefix(input)
	var userContent string
	if input.Context != nil && strings.TrimSpace(input.Context["prompt.analyzer"]) != "" {
		template := strings.TrimSpace(input.Context["prompt.analyzer"])
		customPrompt := renderPromptTemplate(template, map[string]string{
			"project_path":        input.ProjectPath,
			"findings_json":       string(findingJSON),
			"finding_json":        string(findingJSON),
			"audit_info":          strings.TrimSpace(input.Context["audit_info"]),
			"framework_profile":   strings.TrimSpace(input.Context["framework_profile"]),
			"recon_plan":          strings.TrimSpace(input.Context["recon_plan"]),
			"knowledge_context":   strings.TrimSpace(input.Context["knowledge_context"]),
			"change_risk_profile": strings.TrimSpace(input.Context["change_risk_profile"]),
		})
		customPrompt += "\n\nAICR FINAL OUTPUT CONTRACT: return exactly one JSON object containing only verification_status, verification_reason, missing_evidence, evidence_requests, external_controllability, variable_connectivity, dangerous_call, defense_effectiveness, data_flow, suggestion, confidence, and chain_nodes. For missing local source, use an exact evidence_requests entry; do not relabel it as cross_repository or runtime_configuration. Do not return fix_code, poc, full source functions, or echo the original finding. " + findingLanguageInstruction(input)
		if !strings.Contains(customPrompt, string(findingJSON)) {
			customPrompt += "\n\nImmutable candidate and repository evidence:\n" + string(findingJSON)
		}
		customPrompt += "\n\n" + strictTaintVerificationInstruction() + "\n\n" + repositoryReviewInstruction(AgentInput{Findings: []FindingInput{finding}, DependencyFacts: input.DependencyFacts, RepositoryFacts: input.RepositoryFacts})
		customPrompt = appendAgentAuditInfo(customPrompt, input)
		customPrompt = appendAgentContextBlock(customPrompt, "", renderDefenseProfileContext(input, []FindingInput{finding}))
		userContent = verificationPromptForFinding(customPrompt, finding)
		staticPrefix = extractDynamicPayloadPrefix(userContent, string(findingJSON))
	} else {
		dynamic := `Review exactly one existing candidate. Return one JSON object only. Do not repeat file_path, line_number, title, description, function_code, or other immutable input fields. The only permitted keys are:
	{"verification_status":"confirmed|rejected|needs_review","verification_reason":"concise reason","missing_evidence":["exact unresolved local gap or concrete external boundary"],"evidence_requests":[{"kind":"search_files|search_declarations|search_schema|callers|service_callee|mapper_query|policy|global_auth_config|model_scope|database_constraint|source","symbol":"exact local identifier","file_path":"selected repository path","line":1}],"external_controllability":"proven|disproven|unknown","variable_connectivity":"proven|disproven|unknown","dangerous_call":"proven|disproven|unknown","defense_effectiveness":"absent|bypassable|effective|unknown","data_flow":"source-to-sink statements with original line numbers","suggestion":"concise remediation","confidence":0.0,"chain_nodes":[{"role":"source|propagation|sink|defense","name":"identifier","file_path":"relative path","line":1,"evidence":"exact supplied statement"}]}

	Keep verification_reason under 400 characters, data_flow under 1200 characters, suggestion under 500 characters, and chain_nodes to at most 12 nodes. Do not return fix_code, poc, or full source functions. Never invent missing code.`
		dynamic += "\nHOST EVIDENCE CONTRACT: " + findingEvidenceContract(finding) + ". This determines which proof roles and facets apply, regardless of scanner provenance or prose labels.\n" + categoryConfirmationInstruction(finding)
		if addenda := buildAnalyzerFindingsAddenda(input, []FindingInput{finding}); addenda != "" {
			dynamic += "\n\n" + addenda
		}
		if findingUsesLogicEvidence(finding) {
			dynamic = strings.ReplaceAll(dynamic, `"role":"source|propagation|sink|defense"`, `"role":"entry|subject|object|guard|state_check|effect|commit"`)
			dynamic += "\nMANDATORY LOGIC OUTPUT: chain_nodes must contain source-backed entry, object/state_check and effect/commit for a confirmed result. Bind each node using host evidence_id and evidence_line (ORIGINAL_LINE), or file_path, original line and exact evidence when no ID is available. If unsupported, request exact missing evidence; never fabricate these nodes."
		}
		dynamic += fmt.Sprintf("\n\nFinding:\n%s", string(findingJSON))
		userContent = staticPrefix + "\n\n" + dynamic
	}
	messages := []Message{
		{Role: "system", Content: analyzerSystemPrompt},
		{Role: "user", Content: userContent},
	}
	ctx = withVerificationJSON(ctx)
	promptBudget := AdapterPromptBudget(a.llm)
	if EstimateMessageTokens(messages) > promptBudget.MaxInput {
		messages = CompactMessagesToBudget(messages, promptBudget.MaxInput*8/10)
	}
	ctx = withPromptPrefixMetadata(ctx, string(AgentAnalyzer), messages, staticPrefix, EstimateTextTokens(string(findingJSON)))
	resp, err, truncated := chatWithTransientRetryObserved(ctx, a.llm, messages)
	if err != nil {
		if IsFatalLLMProviderError(err) {
			return nil, fmt.Errorf("Analyzer Agent 检测到 LLM 认证或授权失败，已终止扫描：%w", err)
		}
		if ctx.Err() != nil {
			return nil, fmt.Errorf("analyzer LLM request failed: %w", err)
		}
		reason := "Analyzer LLM 请求失败：" + err.Error()
		if IsRetryableGatewayError(err) && analyzerGatewayExperimentEnabled() && ctx.Value(analyzerBatchContextKey{}) != true && ctx.Value(analyzerTailContextKey{}) != true {
			retryInput := input
			retryInput.Findings = []FindingInput{finding}
			return a.gatewayTailExecute(ctx, retryInput, reason)
		}
		out := singleFindingAnalysisFailure(finding, reason, "request_error")
		out.Metadata["gateway_retryable"] = IsRetryableGatewayError(err)
		return out, nil
	}
	decision, ok := parseFindingVerificationDecision(resp)
	decisionRepaired := false
	decisionTruncationRecovered := truncated && ok
	if !ok {
		if repairedJSON, fixed := repairMalformedJSONStrings(resp); fixed {
			if repairedDecision, repairedOK := parseFindingVerificationDecision(repairedJSON); repairedOK {
				decision, ok = repairedDecision, true
				decisionRepaired = true
				decisionTruncationRecovered = truncated
			}
		}
	}
	if !ok {
		var repairFailure string
		var repairErr error
		decision, ok, repairFailure, repairErr = retryVerificationDecisionWithSource(ctx, a.llm, messages, resp)
		if repairErr != nil {
			return nil, repairErr
		}
		recoveredFromTruncatedFallback := false
		if !ok && (truncated || repairFailure == "decision_repair_truncated_output" || repairFailure == "decision_repair_invalid_output") &&
			!thinkingDisabledRequested(ctx) && supportsCompatibleCompletionRecovery(a.llm) &&
			!adapterRouteThinkingSwitchUnusable(a.llm, completionRecoveryAdapterIdentity(ctx, a.llm)) {
			if fallbackDecision, fallbackOK, fallbackErr := retrySingleVerificationThinkingDisabled(ctx, a.llm, messages); fallbackErr != nil {
				return nil, fallbackErr
			} else if fallbackOK {
				decision, ok = fallbackDecision, true
				recoveredFromTruncatedFallback = truncated || repairFailure == "decision_repair_truncated_output"
				repairFailure = ""
			}
		}
		if !ok {
			return singleFindingAnalysisFailure(
				finding,
				"Analyzer LLM 判定输出无效；"+verificationRepairFailureDescription(repairFailure)+"；已保留原始候选项，需重跑未完成的自动验证阶段。",
				firstNonEmpty(repairFailure, "invalid_decision"),
			), nil
		}
		decisionRepaired = true
		decisionTruncationRecovered = truncated || recoveredFromTruncatedFallback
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
	preTightenFinding := finding
	preTightenDecision := decision
	var tighteningOutcome string
	decision, tighteningOutcome = tightenVerificationDecisionForCoverage(preTightenFinding, decision, validationInput)
	singleShotFieldRepairAttempted := false
	singleShotFieldRepairRecovered := false
	if shouldAttemptSingleShotConfirmationFieldRepair(preTightenFinding, preTightenDecision, tighteningOutcome, validationInput, resp) && ctx.Err() == nil {
		singleShotFieldRepairAttempted = true
		repairedFinding, repairedDecision, repairedOK, repairErr := a.executeSingleShotConfirmationFieldRepair(ctx, validationInput, messages, preTightenFinding, preTightenDecision)
		if repairErr != nil {
			return nil, repairErr
		}
		finding = repairedFinding
		if repairedOK {
			validationInput = withImmutableFindingEvidence(validationInput, []FindingInput{finding})
			preTightenFinding = finding
			decision, tighteningOutcome = tightenVerificationDecisionForCoverage(preTightenFinding, repairedDecision, validationInput)
			singleShotFieldRepairRecovered = tighteningOutcome != "incomplete_confirmation_downgraded"
		}
	}
	verified := hydrateImmutableCandidateSource(finding, applyFindingVerificationDecision(finding, decision, validationInput, true))
	normalized, validationErrors := validateFindingInputs([]FindingInput{verified}, validationInput)
	if len(normalized) == 0 && len(validationErrors) == 0 {
		// Generic upstream chain labels or explicit negative verdicts on an
		// already-rejected candidate must close cleanly as false_positive
		// instead of marking the Analyzer stage partially failed.
		if normalizeVerificationStatus(verified.VerificationStatus) == "rejected" {
			lang := outputLanguage(validationInput)
			fallbackName := firstNonEmpty(
				LocalizedCWEIdentity(verified.CWE, lang),
				inferredFindingIdentity(verified, validationInput),
				businessDimensionConcreteIdentity(findingToBusinessChainDimension(verified), lang),
			)
			verified.Title = fallbackName
			verified.Category = fallbackName
			verified.VulnerabilityType = fallbackName
			verified.VerificationStatus = "rejected"
			verified.Status = "false_positive"
			normalized, validationErrors = validateFindingInputs([]FindingInput{verified}, validationInput)
		} else if dim := findingToBusinessChainDimension(verified); dim != "" && !IsNegativeFindingIdentity(verified.Title) && !IsNegativeFindingIdentity(verified.Category) && !IsNegativeFindingIdentity(verified.VulnerabilityType) {
			lang := outputLanguage(validationInput)
			fallbackName := businessDimensionConcreteIdentity(dim, lang)
			if strings.TrimSpace(verified.CWE) == "" {
				verified.CWE = businessDimensionCWE(dim)
			}
			verified.Title = fallbackName
			verified.Category = fallbackName
			verified.VulnerabilityType = fallbackName
			normalized, validationErrors = validateFindingInputs([]FindingInput{verified}, validationInput)
		}
	}
	if len(normalized) == 0 {
		reason := "Analyzer 验证输出未通过证据约束。"
		if len(validationErrors) > 0 {
			reason += " " + strings.Join(validationErrors, "; ")
		} else {
			// Silent omissions (negative/generic identity) carry no error;
			// never emit the constraint failure without a concrete reason.
			reason += " " + findingValidationDropReason(verified, validationInput)
		}
		return singleFindingAnalysisFailure(finding, reason, "invalid_evidence"), nil
	}
	baseForMerge := finding
	baseForMerge.EvidenceRecovery = verified.EvidenceRecovery
	verified = hydrateImmutableCandidateSource(baseForMerge, mergeVerificationUpdate(baseForMerge, normalized[0]))
	tighteningCounts := map[string]int{}
	if tighteningOutcome != "" && tighteningOutcome != "unchanged" && tighteningOutcome != "not_applicable" {
		tighteningCounts[tighteningOutcome] = 1
	}
	metadata := attachVerificationTighteningMetadata(map[string]interface{}{"single_finding_contract": true}, tighteningCounts, validationInput)
	if strings.Contains(tighteningOutcome, "downgraded") {
		metadata["decision_downgraded"] = true
	}
	if singleShotFieldRepairAttempted {
		metadata["single_shot_field_repair_attempted"] = true
		if singleShotFieldRepairRecovered {
			metadata["single_shot_field_repair_recovered"] = true
		}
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
		if verified.EvidenceRecovery != nil {
			trace := cloneEvidenceRecoveryTrace(verified.EvidenceRecovery)
			if trace.StopReason == "decision_reached" {
				trace.StopReason = "incomplete_verification_fields"
			}
			verified.EvidenceRecovery = trace
		}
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
	findingJSON, _ := json.Marshal(findingEvidencePromptView(compactFindingForBudget(finding, AdapterPromptBudget(llm).MaxInput/3), finding))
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
		{Role: "user", Content: verificationPromptForFinding(appendProjectBusinessRules(prompt, input.BusinessInvariants), finding)},
	}
	if EstimateMessageTokens(messages) > AdapterPromptBudget(llm).MaxInput {
		messages = CompactMessagesToBudget(messages, AdapterPromptBudget(llm).MaxInput*9/10)
	}
	response, err, truncated := chatWithTransientRetryObserved(ctx, llm, messages)
	if err != nil {
		return findingVerificationDecision{}, false, "evidence_closure_request_error"
	}
	decision, ok := parseFindingVerificationDecision(response)
	if (!ok || truncated) && !thinkingDisabledRequested(ctx) && supportsCompatibleCompletionRecovery(llm) &&
		!adapterRouteThinkingSwitchUnusable(llm, completionRecoveryAdapterIdentity(ctx, llm)) {
		if retryResp, retryErr, retryTrunc := chatWithTransientRetryObserved(withThinkingDisabled(withVerificationJSON(ctx)), llm, messages); retryErr == nil && !retryTrunc {
			if retryDecision, retryOK := parseFindingVerificationDecision(retryResp); retryOK {
				decision, ok, truncated = retryDecision, true, false
			}
		}
	}
	if !ok || truncated && !ok {
		return findingVerificationDecision{}, false, "evidence_closure_invalid_decision"
	}
	return decision, true, ""
}

func retrySingleVerificationThinkingDisabled(ctx context.Context, llm LLMAdapter, original []Message) (findingVerificationDecision, bool, error) {
	instruction := "The prior verification attempt truncated or failed JSON serialization. Answer directly without extended thinking using the supplied original source. " + verificationDecisionOutputContract
	for _, message := range original {
		if strings.Contains(message.Content, "MANDATORY LOGIC OUTPUT:") || strings.Contains(message.Content, "AUTHORIZATION CONFIRMATION CONTRACT:") || strings.Contains(message.Content, "BUSINESS-STATE CONFIRMATION CONTRACT:") {
			instruction = strings.ReplaceAll(instruction, `"role":"source|propagation|sink|defense"`, `"role":"entry|subject|object|guard|state_check|effect|commit"`)
			instruction += "\nPreserve the original logic contract: confirmation needs entry, object/state_check and effect/commit nodes, with exact supplied statements and original lines."
			break
		}
	}
	repairMessages := sourceBoundRepairMessages(original, instruction)
	if EstimateMessageTokens(repairMessages) > AdapterPromptBudget(llm).MaxInput {
		return findingVerificationDecision{}, false, nil
	}
	fallbackCtx := withThinkingDisabled(withVerificationJSON(ctx))
	resp, err, truncated := chatWithTransientRetryObserved(fallbackCtx, llm, repairMessages)
	if err != nil {
		if ctx.Err() != nil || IsFatalLLMProviderError(err) {
			return findingVerificationDecision{}, false, err
		}
		return findingVerificationDecision{}, false, nil
	}
	if truncated {
		return findingVerificationDecision{}, false, nil
	}
	decision, ok := parseFindingVerificationDecision(resp)
	return decision, ok, nil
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

func hasOutputRepairStep(trace *EvidenceRecoveryTrace) bool {
	if trace == nil {
		return false
	}
	for _, step := range trace.Steps {
		if step.RepairKind == "output_repair" {
			return true
		}
	}
	return false
}

func hasAnyEvaluatedVerificationFacet(d findingVerificationDecision) bool {
	for _, v := range []string{
		normalizeVerificationFacet(d.ExternalControllability, false),
		normalizeVerificationFacet(d.VariableConnectivity, false),
		normalizeVerificationFacet(d.DangerousCall, false),
	} {
		if v != "" && v != "unknown" {
			return true
		}
	}
	def := normalizeVerificationFacet(d.DefenseEffectiveness, true)
	return def != "" && def != "unknown"
}

func rawResponseMentionsVerificationFacet(raw string) bool {
	lower := strings.ToLower(raw)
	for _, key := range []string{
		"external_controllability", "externalcontrollability",
		"variable_connectivity", "variableconnectivity",
		"dangerous_call", "dangerouscall",
		"defense_effectiveness", "defenseeffectiveness",
	} {
		if strings.Contains(lower, key) {
			return true
		}
	}
	return false
}

func shouldAttemptSingleShotConfirmationFieldRepair(
	finding FindingInput,
	preTightenDecision findingVerificationDecision,
	tighteningOutcome string,
	input AgentInput,
	rawResponse string,
) bool {
	if tighteningOutcome != "incomplete_confirmation_downgraded" {
		return false
	}
	if hasOutputRepairStep(finding.EvidenceRecovery) {
		return false
	}
	return finding.RepositoryEvidence != nil ||
		input.ResolveFindingEvidence != nil ||
		hasAnyEvaluatedVerificationFacet(preTightenDecision) ||
		rawResponseMentionsVerificationFacet(rawResponse)
}

func recordSingleShotOutputRepairStep(
	finding FindingInput,
	repairErrors []string,
	outcome string,
	truncated bool,
) FindingInput {
	trace := cloneEvidenceRecoveryTrace(finding.EvidenceRecovery)
	if trace == nil {
		trace = &EvidenceRecoveryTrace{
			Version:    EvidenceRecoveryPolicy,
			Stage:      string(AgentAnalyzer),
			Mode:       "confirmation_field_repair",
			StopReason: "decision_reached",
		}
	} else if !trace.Blocked && trace.StopReason == "" {
		trace.StopReason = "decision_reached"
	}
	trace.Steps = append(trace.Steps, EvidenceRecoveryStep{
		Round:            len(trace.Steps) + 1,
		RepairKind:       "output_repair",
		ValidationErrors: append([]string(nil), repairErrors...),
		Outcome:          outcome,
		OutputTruncated:  truncated,
	})
	finding.EvidenceRecovery = trace
	return finding
}

func (a *AnalyzerAgent) executeSingleShotConfirmationFieldRepair(
	ctx context.Context,
	input AgentInput,
	originalMessages []Message,
	finding FindingInput,
	preTightenDecision findingVerificationDecision,
) (FindingInput, findingVerificationDecision, bool, error) {
	if err := ctx.Err(); err != nil {
		return finding, findingVerificationDecision{}, false, err
	}
	findingForCheck := finding
	findingForCheck.CWE = InferFindingCWE(findingForCheck)
	repairErrors := verificationRepairErrors(findingForCheck, preTightenDecision)
	if len(repairErrors) == 0 {
		repairErrors = []string{"verification_facets: confirmation requires external_controllability=proven, variable_connectivity=proven, dangerous_call=proven, and defense_effectiveness=absent|bypassable"}
	}
	errorsJSON, _ := json.Marshal(repairErrors)
	prevSummary, _ := json.Marshal(findingVerificationDecision{
		VerificationStatus:      preTightenDecision.VerificationStatus,
		VerificationReason:      TruncateTextToTokens(preTightenDecision.VerificationReason, 400),
		MissingEvidence:         preTightenDecision.MissingEvidence,
		ExternalControllability: preTightenDecision.ExternalControllability,
		VariableConnectivity:    preTightenDecision.VariableConnectivity,
		DangerousCall:           preTightenDecision.DangerousCall,
		DefenseEffectiveness:    preTightenDecision.DefenseEffectiveness,
		DataFlow:                TruncateTextToTokens(preTightenDecision.DataFlow, 600),
		Suggestion:              TruncateTextToTokens(preTightenDecision.Suggestion, 300),
		ChainNodes:              preTightenDecision.ChainNodes[:min(12, len(preTightenDecision.ChainNodes))],
	})
	instruction := fmt.Sprintf(
		"SINGLE-SHOT VERIFICATION FIELD REPAIR (OUTPUT REPAIR):\n"+
			"The prior response returned verification_status=\"confirmed\" with incomplete verification facets/roles:\n%s\n\n"+
			"Prior incomplete decision (not proof):\n%s\n\n"+
			"Using ONLY the already-supplied source context below, re-evaluate this existing candidate and return ONE complete JSON object:\n"+
			"- If ALL required verification facets are strictly proven by the supplied source, return \"confirmed\" and populate all required verification facets (external_controllability=\"proven\", variable_connectivity=\"proven\", dangerous_call=\"proven\", defense_effectiveness=\"absent\" or \"bypassable\") along with exact source-bound chain_nodes.\n"+
			"- If any facet is disproven or an effective defense applies in the supplied source, return \"rejected\" with explicit disproven/effective facets.\n"+
			"- If the supplied source is insufficient to prove a required facet, return \"needs_review\" with concrete missing_evidence keys instead of \"confirmed\" with \"unknown\" facets.\n"+
			"Do not invent code or facts outside the supplied source.\n%s",
		string(errorsJSON),
		string(prevSummary),
		verificationDecisionOutputContract,
	)
	if findingForCheck.RepositoryEvidence != nil {
		instruction += verificationSourceRepairInstruction(findingForCheck.RepositoryEvidence, preTightenDecision)
	}
	if findingUsesLogicEvidence(findingForCheck) {
		instruction = strings.ReplaceAll(instruction, `"role":"source|propagation|sink|defense"`, `"role":"entry|subject|object|guard|state_check|effect|commit"`)
		instruction += "\nPreserve the logic contract: confirmation requires source-backed entry, object/state_check, and effect/commit chain_nodes."
	}
	baseMessages := originalMessages
	if len(baseMessages) == 0 {
		promptFinding := compactFindingForBudget(findingForCheck, AdapterPromptBudget(a.llm).MaxInput/2)
		findingJSON, _ := json.Marshal(findingEvidencePromptView(promptFinding, findingForCheck))
		var fileBlocks string
		if len(input.Files) > 0 {
			fileBlocks = "\n\nSupplied source files:\n" + TruncateTextToTokens(strings.Join(input.Files, "\n\n"), max(512, AdapterPromptBudget(a.llm).MaxInput/3))
		}
		userContent := verificationPromptForFinding("Candidate:\n"+string(findingJSON)+fileBlocks, findingForCheck)
		baseMessages = []Message{
			{Role: "system", Content: "You are AICR's strict security verification Agent. Return exactly one concise JSON object."},
			{Role: "user", Content: userContent},
		}
	}
	repairMessages := sourceBoundRepairMessages(baseMessages, instruction)
	if findingForCheck.RepositoryEvidence != nil && len(findingForCheck.RepositoryEvidence.References) > 0 && len(repairMessages) > 1 {
		packetJSON := string(recoveryEvidencePromptJSON(findingForCheck.RepositoryEvidence, max(256, AdapterPromptBudget(a.llm).MaxInput/3)))
		if packetJSON != "" && !strings.Contains(repairMessages[1].Content, packetJSON) {
			repairMessages[1].Content += "\n\nCurrent host repository evidence:\n" + packetJSON
		}
	}
	if len(input.Files) > 0 && len(repairMessages) > 1 {
		var extraFiles []string
		for _, fBlock := range input.Files {
			if strings.TrimSpace(fBlock) != "" && !strings.Contains(repairMessages[1].Content, fBlock) {
				extraFiles = append(extraFiles, fBlock)
			}
		}
		if len(extraFiles) > 0 {
			repairMessages[1].Content += "\n\nSupplied source files:\n" + TruncateTextToTokens(strings.Join(extraFiles, "\n\n"), max(256, AdapterPromptBudget(a.llm).MaxInput/3))
		}
	}
	promptBudget := AdapterPromptBudget(a.llm)
	if EstimateMessageTokens(repairMessages) > promptBudget.MaxInput {
		repairMessages = CompactMessagesToBudget(repairMessages, promptBudget.MaxInput*8/10)
	}
	unitID := firstNonEmpty(finding.CandidateID, fmt.Sprintf("%s:%d", finding.FilePath, finding.LineNumber)) + "-field-repair"
	repairCtx := withVerificationJSON(WithLLMRequestMetadata(ctx, LLMRequestMetadata{Stage: string(AgentAnalyzer), UnitID: unitID, InputCount: 1, BatchLimit: 1}))
	resp, err, truncated := chatWithTransientRetryObserved(repairCtx, a.llm, repairMessages)
	if err != nil {
		if IsFatalLLMProviderError(err) {
			return finding, findingVerificationDecision{}, false, fmt.Errorf("Analyzer Agent 检测到 LLM 认证或授权失败，已终止扫描：%w", err)
		}
		if ctx.Err() != nil {
			return finding, findingVerificationDecision{}, false, fmt.Errorf("analyzer field repair LLM request failed: %w", err)
		}
		finding = recordSingleShotOutputRepairStep(finding, repairErrors, "request_failed", truncated)
		return finding, findingVerificationDecision{}, false, nil
	}
	repaired, ok := parseFindingVerificationDecision(resp)
	if !ok && !truncated {
		if repairedJSON, fixed := repairMalformedJSONStrings(resp); fixed {
			repaired, ok = parseFindingVerificationDecision(repairedJSON)
		}
	}
	if !ok || truncated {
		finding = recordSingleShotOutputRepairStep(finding, repairErrors, "invalid_output", truncated)
		return finding, findingVerificationDecision{}, false, nil
	}
	if strings.TrimSpace(repaired.DataFlow) == "" {
		repaired.DataFlow = preTightenDecision.DataFlow
	}
	if strings.TrimSpace(repaired.Suggestion) == "" {
		repaired.Suggestion = preTightenDecision.Suggestion
	}
	if strings.TrimSpace(repaired.FixCode) == "" {
		repaired.FixCode = preTightenDecision.FixCode
	}
	if strings.TrimSpace(repaired.POC) == "" {
		repaired.POC = preTightenDecision.POC
	}
	if repaired.Confidence == nil {
		repaired.Confidence = preTightenDecision.Confidence
	}
	if len(repaired.ChainNodes) == 0 && normalizeVerificationStatus(repaired.VerificationStatus) == "confirmed" {
		repaired.ChainNodes = append([]FindingChainNode(nil), preTightenDecision.ChainNodes...)
	}
	repaired = normalizeFindingVerificationDecision(repaired)
	finding = recordSingleShotOutputRepairStep(finding, repairErrors, repaired.VerificationStatus, false)
	return finding, repaired, true, nil
}

func (a *AnalyzerAgent) tightenAndRepairBatchFindingsForCoverage(
	ctx context.Context,
	input AgentInput,
	findings []FindingInput,
	rawBatchResponse string,
) ([]FindingInput, map[string]int, error) {
	result := append([]FindingInput(nil), findings...)
	counts := map[string]int{}
	for index := range result {
		preTightenFinding := result[index]
		preTightenDecision := findingVerificationDecision{
			VerificationStatus:      preTightenFinding.VerificationStatus,
			VerificationReason:      preTightenFinding.VerificationReason,
			MissingEvidence:         append([]string(nil), preTightenFinding.MissingEvidence...),
			ChainNodes:              append([]FindingChainNode(nil), preTightenFinding.ChainNodes...),
			ExternalControllability: preTightenFinding.ExternalControllability,
			VariableConnectivity:    preTightenFinding.VariableConnectivity,
			DangerousCall:           preTightenFinding.DangerousCall,
			DefenseEffectiveness:    preTightenFinding.DefenseEffectiveness,
			DataFlow:                preTightenFinding.DataFlow,
			Suggestion:              preTightenFinding.Suggestion,
		}
		tightened, outcome := tightenFindingInputForCoverage(preTightenFinding, input)
		if shouldAttemptSingleShotConfirmationFieldRepair(preTightenFinding, preTightenDecision, outcome, input, rawBatchResponse) && ctx.Err() == nil {
			repairedFinding, repairedDecision, repairedOK, repairErr := a.executeSingleShotConfirmationFieldRepair(ctx, input, nil, preTightenFinding, preTightenDecision)
			if repairErr != nil {
				return nil, counts, repairErr
			}
			if repairedOK {
				itemInput := withImmutableFindingEvidence(input, []FindingInput{repairedFinding})
				applied := hydrateImmutableCandidateSource(repairedFinding, applyFindingVerificationDecision(repairedFinding, repairedDecision, itemInput, true))
				tightened, outcome = tightenFindingInputForCoverage(applied, itemInput)
			} else {
				tightened.EvidenceRecovery = repairedFinding.EvidenceRecovery
				if outcome == "incomplete_confirmation_downgraded" && tightened.EvidenceRecovery != nil && tightened.EvidenceRecovery.StopReason == "decision_reached" {
					tightened.EvidenceRecovery.StopReason = "incomplete_verification_fields"
				}
			}
		}
		result[index] = tightened
		if outcome != "" && outcome != "unchanged" && outcome != "not_applicable" {
			counts[outcome]++
		}
	}
	return result, counts, nil
}

func hydrateCandidateFindingSlice(findings []FindingInput) []FindingInput {
	if len(findings) == 0 {
		return nil
	}
	hydrated := make([]FindingInput, len(findings))
	for i := range findings {
		hydrated[i] = hydrateImmutableCandidateSource(findings[i], findings[i])
	}
	return hydrated
}

// hydrateImmutableCandidateSource preserves host-owned CodeSnippet, FunctionCode,
// and CodeContext from base across verification merges, and backfills an empty
// CodeSnippet from same-file ChainNodes, CodeContext, or RepositoryEvidence when
// the anchor statement is already present in host-supplied evidence.
func hydrateImmutableCandidateSource(base, target FindingInput) FindingInput {
	if strings.TrimSpace(base.FunctionCode) != "" {
		target.FunctionCode = base.FunctionCode
	}
	if strings.TrimSpace(base.CodeContext) != "" {
		target.CodeContext = base.CodeContext
	}
	if strings.TrimSpace(base.CodeSnippet) != "" {
		target.CodeSnippet = base.CodeSnippet
	}
	if target.RepositoryEvidence == nil && base.RepositoryEvidence != nil {
		target.RepositoryEvidence = base.RepositoryEvidence
	}

	targetPath := cleanValidatedAgentFilePath(firstNonEmpty(target.FilePath, base.FilePath))
	sameFile := func(nodePath string) bool {
		cleaned := cleanValidatedAgentFilePath(nodePath)
		return cleaned == "" || targetPath == "" || strings.EqualFold(cleaned, targetPath)
	}

	allNodes := make([]FindingChainNode, 0, len(target.ChainNodes)+len(base.ChainNodes))
	allNodes = append(allNodes, target.ChainNodes...)
	allNodes = append(allNodes, base.ChainNodes...)

	if strings.TrimSpace(target.FunctionCode) == "" {
		for _, node := range allNodes {
			if !sameFile(node.FilePath) || strings.TrimSpace(node.FunctionCode) == "" {
				continue
			}
			if node.FunctionStartLine > 0 && target.LineNumber >= node.FunctionStartLine {
				endLine := node.FunctionStartLine + strings.Count(node.FunctionCode, "\n")
				if target.LineNumber <= endLine {
					target.FunctionCode = node.FunctionCode
					break
				}
			}
		}
		if strings.TrimSpace(target.FunctionCode) == "" {
			for _, node := range allNodes {
				if sameFile(node.FilePath) && strings.TrimSpace(node.FunctionCode) != "" {
					target.FunctionCode = node.FunctionCode
					break
				}
			}
		}
	}

	if strings.TrimSpace(target.CodeSnippet) == "" {
		for _, node := range allNodes {
			if !sameFile(node.FilePath) {
				continue
			}
			if node.FunctionStartLine > 0 && strings.TrimSpace(node.FunctionCode) != "" && target.LineNumber >= node.FunctionStartLine {
				if win := snippetWindowFromNumberedCode(node.FunctionCode, node.FunctionStartLine, target.LineNumber, 2); win != "" {
					target.CodeSnippet = win
					break
				}
			}
			if target.LineNumber > 0 && node.Line == target.LineNumber {
				if ev := strings.TrimSpace(node.Evidence); ev != "" && !isNonExecutableIntrinsicEvidence(ev) {
					target.CodeSnippet = ev
					break
				}
			}
		}
	}
	if strings.TrimSpace(target.CodeSnippet) == "" {
		for _, node := range allNodes {
			if !sameFile(node.FilePath) {
				continue
			}
			if ev := strings.TrimSpace(node.Evidence); ev != "" && !isNonExecutableIntrinsicEvidence(ev) {
				target.CodeSnippet = ev
				break
			}
		}
	}
	if strings.TrimSpace(target.CodeSnippet) == "" && strings.TrimSpace(target.CodeContext) != "" {
		target.CodeSnippet = backfillAnchorSnippetFromCodeContext(target.CodeContext, targetPath, target.LineNumber)
	}
	if strings.TrimSpace(target.CodeSnippet) == "" && target.RepositoryEvidence != nil {
		for _, ref := range target.RepositoryEvidence.References {
			if !sameFile(ref.FilePath) || strings.TrimSpace(ref.Code) == "" {
				continue
			}
			if ref.Line > 0 && target.LineNumber >= ref.Line && (ref.EndLine == 0 || target.LineNumber <= ref.EndLine) {
				if win := snippetWindowFromNumberedCode(ref.Code, ref.Line, target.LineNumber, 2); win != "" {
					target.CodeSnippet = win
					break
				}
			}
		}
	}
	return target
}

func snippetWindowFromNumberedCode(code string, startLine, anchorLine, radius int) string {
	lines := strings.Split(strings.ReplaceAll(code, "\r\n", "\n"), "\n")
	if len(lines) == 0 || startLine < 1 || anchorLine < startLine || anchorLine >= startLine+len(lines) {
		return ""
	}
	idx := anchorLine - startLine
	lo := max(0, idx-radius)
	hi := min(len(lines)-1, idx+radius)
	out := make([]string, 0, hi-lo+1)
	for i := lo; i <= hi; i++ {
		if strings.TrimSpace(lines[i]) != "" || i == idx {
			out = append(out, lines[i])
		}
	}
	return strings.TrimSpace(strings.Join(out, "\n"))
}

var (
	codeContextNumberedLineRE     = regexp.MustCompile(`^\s*Line\s+(\d+)\s*\|\s*(.*)$`)
	codeContextHypothesisHeaderRE = regexp.MustCompile(`^EXACT HYPOTHESIS EVIDENCE\s+(.+):(\d+)\s+\([^)]+\):\s*$`)
)

func backfillAnchorSnippetFromCodeContext(codeContext, targetPath string, anchorLine int) string {
	lines := strings.Split(strings.ReplaceAll(codeContext, "\r\n", "\n"), "\n")
	if anchorLine > 0 {
		var numberedWindow []string
		foundExact := false
		for _, raw := range lines {
			m := codeContextNumberedLineRE.FindStringSubmatch(raw)
			if len(m) != 3 {
				if foundExact {
					break
				}
				numberedWindow = nil
				continue
			}
			var n int
			_, _ = fmt.Sscanf(m[1], "%d", &n)
			if n >= anchorLine-2 && n <= anchorLine+2 {
				numberedWindow = append(numberedWindow, m[2])
				if n == anchorLine && strings.TrimSpace(m[2]) != "" {
					foundExact = true
				}
			}
		}
		if foundExact && len(numberedWindow) > 0 {
			return strings.TrimSpace(strings.Join(numberedWindow, "\n"))
		}
		for i := 0; i < len(lines); i++ {
			m := codeContextHypothesisHeaderRE.FindStringSubmatch(strings.TrimSpace(lines[i]))
			if len(m) != 3 {
				continue
			}
			var n int
			_, _ = fmt.Sscanf(m[2], "%d", &n)
			headerPath := cleanValidatedAgentFilePath(m[1])
			if n == anchorLine && (targetPath == "" || headerPath == "" || strings.EqualFold(headerPath, targetPath)) {
				for j := i + 1; j < len(lines) && j <= i+3; j++ {
					stmt := strings.TrimSpace(lines[j])
					if stmt != "" && !isNonExecutableIntrinsicEvidence(stmt) {
						return stmt
					}
				}
			}
		}
	}
	return ""
}
