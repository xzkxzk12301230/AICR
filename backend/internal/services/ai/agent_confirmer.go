package ai

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
)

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

// Execute wraps the confirmer with candidate-level verdict resume: candidates
// with a persisted decisive verdict of this stage skip their blind review, and
// every new decisive verdict is persisted for reuse by a resumed execution.
func (a *ConfirmerAgent) Execute(ctx context.Context, input AgentInput) (*AgentOutput, error) {
	if len(input.ConfirmerCompletedCandidates) == 0 && input.SaveConfirmerVerdict == nil {
		return a.executeConfirmer(ctx, input)
	}
	input.Findings = ensureFindingCandidateIDs(input.Findings)
	pending, restored := splitAgentResumedFindings(input.Findings, input.ConfirmerCompletedCandidates)
	if len(pending) == 0 && len(restored) > 0 {
		return &AgentOutput{
			Findings:  restored,
			NextAgent: AgentReporter,
			Summary:   fmt.Sprintf("确认完成，从检查点恢复 %d 个已判定候选（%s），未重复调用模型", len(restored), agentVerificationSummary(restored)),
			Metadata:  map[string]interface{}{"resumed_candidates": len(restored), "confirmation_policy": BlindConfirmationPolicy},
		}, nil
	}
	if len(restored) > 0 {
		input.Findings = pending
	}
	output, err := a.executeConfirmer(ctx, input)
	if err != nil {
		return nil, err
	}
	if input.SaveConfirmerVerdict != nil {
		for _, finding := range output.Findings {
			if agentVerdictIsDecisive(finding.VerificationStatus) && strings.TrimSpace(finding.CandidateID) != "" {
				input.SaveConfirmerVerdict(finding)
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

func (a *ConfirmerAgent) executeConfirmer(ctx context.Context, input AgentInput) (*AgentOutput, error) {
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
	supplementedReReviews := 0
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
		priorAnalyzerConfirmed := normalizeVerificationStatus(finding.VerificationStatus) == "confirmed"
		priorAnalyzerNodes := extractBlindSourceCoordinates(finding.ChainNodes)
		finding = withConfirmationSource(input, finding)
		// The Analyzer's failed recovery is history, not this stage's outcome.
		// Its recovered original source has already been retained above.
		finding.EvidenceRecovery = nil
		blindCandidateSeed := independentDecisionBase(finding)
		messages, promptFinding, staticPrefix := a.buildBlindConfirmationMessagesWithPrefix(input, finding)
		unitID := firstNonEmpty(finding.CandidateID, fmt.Sprintf("%s:%d", finding.FilePath, finding.LineNumber))
		requestCtx := withVerificationJSON(WithLLMRequestMetadata(ctx, LLMRequestMetadata{Stage: string(AgentConfirmer), UnitID: unitID, InputCount: 1, BatchLimit: 1}))
		requestCtx = withPromptPrefixMetadata(requestCtx, string(AgentConfirmer), messages, staticPrefix, EstimateTextTokens(messages[len(messages)-1].Content)-EstimateTextTokens(staticPrefix))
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
			if priorAnalyzerConfirmed && normalizeVerificationStatus(finding.VerificationStatus) != "confirmed" && ctx.Err() == nil {
				reReviewed, reOutcome, reMessages, rePromptFinding, reRepaired, reTruncRecovered, didReReview, reErr := a.reReviewWithSupplementedHostSource(
					ctx,
					input,
					expanded,
					blindCandidateSeed,
					finding,
					priorAnalyzerNodes,
				)
				if reErr != nil {
					return nil, reErr
				}
				repairedReviews += reRepaired
				recoveredTruncations += reTruncRecovered
				if didReReview {
					supplementedReReviews++
					finding = reReviewed
					outcome = reOutcome
					messages = reMessages
					promptFinding = rePromptFinding
				}
			}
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
	if supplementedReReviews > 0 {
		metadata["host_source_supplemented_rereviews"] = supplementedReReviews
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
					partial, _ := agentOutputPartial(results[index].output)
					if results[index].err != nil || results[index].output == nil || len(results[index].output.Findings) == 0 || partial {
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
	supplementedReReviews := 0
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
		supplementedReReviews += agentMetadataInt(result.output.Metadata, "host_source_supplemented_rereviews")
		if partial, failed := agentOutputPartial(result.output); partial {
			failedReviews += max(1, failed)
			failures = append(failures, agentOutputPartialReasons(result.output)...)
		}
	}
	metadata["reviewed"] = reviewed
	metadata["format_repaired"] = formatRepaired
	metadata["truncation_recovered"] = truncationRecovered
	if supplementedReReviews > 0 {
		metadata["host_source_supplemented_rereviews"] = supplementedReReviews
	}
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

const confirmerSystemPrompt = "You are AICR's independent security confirmation Agent. Return JSON only."

func buildConfirmerStaticPrefix(promptInput AgentInput) string {
	staticInput := promptInput
	staticInput.Findings = nil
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

Do not repeat the original finding, source code, data_flow, fix_code, poc, title, description, file_path, or line_number.
Keep verification_reason under 400 characters and chain_nodes to at most 12 nodes.
%s`, findingLanguageInstruction(staticInput))
	prompt += `

AICR confirmation output contract (mandatory and higher priority than earlier formatting examples):
- ` + findingLanguageInstruction(staticInput) + `
- Return exactly one concise JSON object containing only verification_status, verification_reason, missing_evidence, evidence_requests, external_controllability, variable_connectivity, dangerous_call, defense_effectiveness, and chain_nodes.
- Do not echo or rewrite the original finding, source code, data_flow, fix_code, poc, title, description, file_path, or line_number.
- verification_status must be confirmed, rejected, or needs_review. verification_reason must state the concrete supplied evidence or the exact missing evidence.
- Traditional taint chain_nodes may only identify supplied source, propagation, sink, defense statements. Logic candidates may only use supplied entry, subject, object, guard, state_check, effect, commit statements. Keep at most 12 nodes and never invent code.`
	prompt += "\n\n" + strictTaintVerificationInstruction()
	prompt += "\n\n" + repositoryReviewBaseInstruction()
	prompt += "\n" + frameworkDefenseContract
	prompt += "\n" + standardFrameworkPrimitiveGuardrail
	prompt += evidenceIDInstruction + structuredLookupInstruction
	prompt += "\n" + blindConfirmationInstruction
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

func (a *ConfirmerAgent) buildBlindConfirmationMessages(input AgentInput, finding FindingInput) ([]Message, FindingInput) {
	messages, promptFinding, _ := a.buildBlindConfirmationMessagesWithPrefix(input, finding)
	return messages, promptFinding
}

func (a *ConfirmerAgent) buildBlindConfirmationMessagesWithPrefix(input AgentInput, finding FindingInput) ([]Message, FindingInput, string) {
	contractView := independentDecisionBase(finding)
	blindOnly := blindConfirmationFinding(contractView)
	promptInput := blindConfirmationInput(input, contractView)
	promptFinding := compactFindingForBudget(blindOnly, AdapterPromptBudget(a.llm).MaxInput/2)
	findingJSON, _ := json.Marshal(findingEvidencePromptView(promptFinding, blindOnly))
	if strings.TrimSpace(promptInput.Context["prompt.confirmer"]) != "" {
		customPrompt := renderAgentPrompt(promptInput, "prompt.confirmer", "", map[string]string{
			"project_path":        input.ProjectPath,
			"finding_json":        string(findingJSON),
			"audit_info":          "",
			"framework_profile":   strings.TrimSpace(promptInput.Context["framework_profile"]),
			"recon_plan":          "",
			"knowledge_context":   "",
			"change_risk_profile": "",
		})
		customPrompt = appendAgentAuditInfo(customPrompt, promptInput)
		customPrompt += "\n" + dependencyNavigationForInput(AgentInput{Findings: []FindingInput{contractView}, DependencyFacts: promptInput.DependencyFacts})
		if factsBlock := renderRepositoryFactsInstruction(promptInput.RepositoryFacts); factsBlock != "" {
			customPrompt += "\n" + factsBlock
		}
		customPrompt = appendAgentContextBlock(customPrompt, "", renderDefenseProfileContext(promptInput, []FindingInput{contractView}))
		userContent := blindVerificationPrompt(customPrompt, contractView)
		staticPrefix := extractDynamicPayloadPrefix(userContent, string(findingJSON))
		return []Message{
			{Role: "system", Content: confirmerSystemPrompt},
			{Role: "user", Content: userContent},
		}, promptFinding, staticPrefix
	}

	staticPrefix := buildConfirmerStaticPrefix(promptInput)
	dynamic := `Return exactly one concise JSON object containing only:
	{"verification_status":"confirmed|rejected|needs_review","verification_reason":"concise evidence-based reason","missing_evidence":["exact unresolved local gap or concrete external boundary"],"evidence_requests":[{"kind":"search_files|search_declarations|search_schema|callers|service_callee|mapper_query|policy|global_auth_config|model_scope|database_constraint|source","symbol":"exact local identifier","file_path":"selected repository path","line":1}],"external_controllability":"proven|disproven|unknown","variable_connectivity":"proven|disproven|unknown","dangerous_call":"proven|disproven|unknown","defense_effectiveness":"absent|bypassable|effective|unknown","chain_nodes":[{"role":"source|propagation|sink|defense","name":"identifier","file_path":"relative path","line":1,"evidence":"exact supplied statement"}]}`
	dynamic += "\nHOST EVIDENCE CONTRACT: " + findingEvidenceContract(contractView) + ". This determines which proof roles and facets apply, regardless of scanner provenance or prose labels.\n" + categoryConfirmationInstruction(contractView)
	if addenda := buildAnalyzerFindingsAddenda(promptInput, []FindingInput{contractView}); addenda != "" {
		dynamic += "\n\n" + addenda
	}
	if category := confirmationCategory(contractView); category == "authorization" || category == "business_state" || findingUsesLogicEvidence(contractView) {
		dynamic = strings.ReplaceAll(dynamic, `"role":"source|propagation|sink|defense"`, `"role":"entry|subject|object|guard|state_check|effect|commit"`)
		if findingUsesLogicEvidence(contractView) {
			dynamic += "\nMANDATORY LOGIC OUTPUT: chain_nodes must contain source-backed entry, object/state_check and effect/commit for a confirmed result. Bind each node using host evidence_id and evidence_line (ORIGINAL_LINE), or file_path, original line and exact evidence when no ID is available. If unsupported, request exact missing evidence; never fabricate these nodes."
		}
	}
	dynamic += fmt.Sprintf("\n\nFinding:\n%s", string(findingJSON))
	messages := []Message{
		{Role: "system", Content: confirmerSystemPrompt},
		{Role: "user", Content: staticPrefix + "\n\n" + dynamic},
	}
	return messages, promptFinding, staticPrefix
}

// extractBlindSourceCoordinates retains ONLY (FilePath, Line) coordinates from
// prior chain nodes. All prose, roles, symbol names, snippets, and verdicts are
// stripped immediately so Analyzer reasoning can never leak into Confirmer.
func extractBlindSourceCoordinates(nodes []FindingChainNode) []FindingChainNode {
	if len(nodes) == 0 {
		return nil
	}
	coords := make([]FindingChainNode, 0, len(nodes))
	seen := make(map[string]bool, len(nodes))
	for _, n := range nodes {
		filePath := cleanValidatedAgentFilePath(n.FilePath)
		line := n.Line
		if line <= 0 {
			line = n.EvidenceLine
		}
		if filePath == "" || line <= 0 {
			continue
		}
		key := fmt.Sprintf("%s:%d", strings.ToLower(filePath), line)
		if seen[key] {
			continue
		}
		seen[key] = true
		coords = append(coords, FindingChainNode{FilePath: filePath, Line: line})
	}
	return coords
}

func supplementMissingHostConfirmationEvidence(
	ctx context.Context,
	input AgentInput,
	current FindingInput,
	priorCoords []FindingChainNode,
) (*RepositoryEvidence, int) {
	if len(priorCoords) == 0 {
		return current.RepositoryEvidence, 0
	}
	var missingCoords []FindingChainNode
	for _, coord := range priorCoords {
		if coord.FilePath == "" || coord.Line <= 0 {
			continue
		}
		if !evidenceCoversLine(current, coord.FilePath, coord.Line) {
			missingCoords = append(missingCoords, FindingChainNode{FilePath: coord.FilePath, Line: coord.Line})
		}
	}
	if len(missingCoords) == 0 {
		return current.RepositoryEvidence, 0
	}

	input = indexConfirmationSources(input)
	coordProbe := blindConfirmationFinding(current)
	coordProbe.RepositoryEvidence = nil
	if current.RepositoryEvidence != nil {
		copied := *current.RepositoryEvidence
		copied.References = append([]RepositorySourceReference(nil), current.RepositoryEvidence.References...)
		coordProbe.RepositoryEvidence = &copied
	}

	// Expand overlapping host batch paths (e.g., src/foo.js vs backend/src/foo.js)
	// using coordinate-only nodes so withConfirmationSource can locate host blocks.
	probeNodes := make([]FindingChainNode, 0, len(missingCoords)*2)
	seenProbe := map[string]bool{}
	addProbeCoord := func(p string, line int) {
		p = cleanValidatedAgentFilePath(p)
		if p == "" || line <= 0 {
			return
		}
		k := fmt.Sprintf("%s:%d", strings.ToLower(p), line)
		if seenProbe[k] {
			return
		}
		seenProbe[k] = true
		probeNodes = append(probeNodes, FindingChainNode{FilePath: p, Line: line})
	}
	batchPaths := make([]string, 0, len(input.confirmationSourceBatches))
	for bp := range input.confirmationSourceBatches {
		batchPaths = append(batchPaths, bp)
	}
	sort.Strings(batchPaths)
	for _, coord := range missingCoords {
		addProbeCoord(coord.FilePath, coord.Line)
		for _, bp := range batchPaths {
			if bp != coord.FilePath && agentCoveragePathsOverlap(bp, coord.FilePath) {
				addProbeCoord(bp, coord.Line)
			}
		}
	}
	coordProbe.ChainNodes = probeNodes
	coordProbe = withConfirmationSource(input, coordProbe)
	coordProbe.ChainNodes = nil

	// Also support verbatim whole-file unnumbered blocks in input.Files when no
	// numberedStorageLine prefix was present in that host file batch.
	for _, coord := range missingCoords {
		if evidenceCoversLine(coordProbe, coord.FilePath, coord.Line) {
			continue
		}
		for _, bp := range batchPaths {
			if !agentCoveragePathsOverlap(bp, coord.FilePath) {
				continue
			}
			for _, ref := range extractUnnumberedHostFileReferences(bp, input.confirmationSourceBatches[bp], coord.Line) {
				if coordProbe.RepositoryEvidence == nil {
					coordProbe.RepositoryEvidence = &RepositoryEvidence{Version: BlindConfirmationPolicy}
				}
				coordProbe.RepositoryEvidence.References = append(coordProbe.RepositoryEvidence.References, ref)
			}
		}
	}

	// Query ResolveFindingEvidence for any coordinate still uncovered.
	var lookupRefs []RepositorySourceReference
	if input.ResolveFindingEvidence != nil && ctx.Err() == nil {
		var missingRequests []EvidenceRequest
		seenReq := map[string]bool{}
		for _, coord := range missingCoords {
			if evidenceCoversLine(coordProbe, coord.FilePath, coord.Line) {
				continue
			}
			req := EvidenceRequest{Kind: "source", FilePath: coord.FilePath, Line: coord.Line}
			id := recoveryRequestIdentity(req)
			if seenReq[id] {
				continue
			}
			seenReq[id] = true
			missingRequests = append(missingRequests, req)
		}
		if len(missingRequests) > 0 {
			lookup := input.ResolveFindingEvidence(ctx, blindConfirmationFinding(coordProbe), missingRequests)
			lookupRefs = append(lookupRefs, lookup.References...)
			lookupRefs = append(lookupRefs, lookup.RequestedReferences...)
		}
	}

	existing := map[string]bool{}
	var baseRefs []RepositorySourceReference
	if current.RepositoryEvidence != nil {
		for _, ref := range current.RepositoryEvidence.References {
			existing[EvidenceReferenceFingerprint(ref)] = true
			baseRefs = append(baseRefs, ref)
		}
	}

	var freshRefs []RepositorySourceReference
	seenFresh := map[string]bool{}
	collectFresh := func(ref RepositorySourceReference) {
		if strings.TrimSpace(ref.Code) == "" || ref.Line < 1 {
			return
		}
		if ref.EndLine < ref.Line {
			ref.EndLine = ref.Line + strings.Count(strings.ReplaceAll(ref.Code, "\r\n", "\n"), "\n")
		}
		fp := EvidenceReferenceFingerprint(ref)
		if existing[fp] || seenFresh[fp] {
			return
		}
		seenFresh[fp] = true
		freshRefs = append(freshRefs, ref)
	}
	if coordProbe.RepositoryEvidence != nil {
		for _, ref := range coordProbe.RepositoryEvidence.References {
			collectFresh(ref)
		}
	}
	for _, ref := range lookupRefs {
		collectFresh(ref)
	}
	if len(freshRefs) == 0 {
		return current.RepositoryEvidence, 0
	}

	merged := &RepositoryEvidence{Version: BlindConfirmationPolicy}
	if current.RepositoryEvidence != nil {
		*merged = *current.RepositoryEvidence
	}
	// Place candidate primary-file references and newly supplemented cross-file
	// references ahead of auxiliary references so budget compaction keeps both.
	var ownRefs, otherRefs []RepositorySourceReference
	for _, ref := range baseRefs {
		if agentCoveragePathsOverlap(ref.FilePath, current.FilePath) {
			ownRefs = append(ownRefs, ref)
		} else {
			otherRefs = append(otherRefs, ref)
		}
	}
	merged.References = make([]RepositorySourceReference, 0, len(baseRefs)+len(freshRefs))
	merged.References = append(merged.References, ownRefs...)
	merged.References = append(merged.References, freshRefs...)
	merged.References = append(merged.References, otherRefs...)
	return merged, len(freshRefs)
}

func extractUnnumberedHostFileReferences(filePath string, blocks []string, targetLine int) []RepositorySourceReference {
	var refs []RepositorySourceReference
	for _, block := range blocks {
		lines := strings.Split(strings.ReplaceAll(block, "\r\n", "\n"), "\n")
		if len(lines) < 2 || !strings.HasPrefix(strings.TrimSpace(lines[0]), "File:") {
			continue
		}
		body := lines[1:]
		if len(body) > 0 && strings.HasPrefix(strings.TrimSpace(body[0]), "```") {
			body = body[1:]
			if len(body) > 0 && strings.TrimSpace(body[len(body)-1]) == "```" {
				body = body[:len(body)-1]
			}
		}
		if len(body) == 0 {
			continue
		}
		hasNumberedOrEllipsis := false
		for _, line := range body {
			if numberedStorageLine.MatchString(line) || strings.TrimSpace(line) == "..." {
				hasNumberedOrEllipsis = true
				break
			}
		}
		if hasNumberedOrEllipsis || targetLine < 1 || targetLine > len(body) {
			continue
		}
		start := max(1, targetLine-24)
		end := min(len(body), targetLine+24)
		refs = append(refs, RepositorySourceReference{
			Kind:      "host_source_batch",
			FilePath:  filePath,
			Line:      start,
			EndLine:   end,
			FocusLine: targetLine,
			Code:      strings.Join(body[start-1:end], "\n"),
		})
	}
	return refs
}

func (a *ConfirmerAgent) reReviewWithSupplementedHostSource(
	ctx context.Context,
	input AgentInput,
	expanded AgentInput,
	blindCandidateSeed FindingInput,
	firstPassFinding FindingInput,
	priorAnalyzerNodes []FindingChainNode,
) (FindingInput, string, []Message, FindingInput, int, int, bool, error) {
	if err := ctx.Err(); err != nil {
		return firstPassFinding, "", nil, FindingInput{}, 0, 0, false, err
	}
	supplementedEvidence, addedCount := supplementMissingHostConfirmationEvidence(ctx, input, firstPassFinding, priorAnalyzerNodes)
	if addedCount == 0 || supplementedEvidence == nil {
		return firstPassFinding, "", nil, FindingInput{}, 0, 0, false, nil
	}

	reReviewSeed := independentDecisionBase(blindCandidateSeed)
	reReviewSeed.RepositoryEvidence = supplementedEvidence
	reReviewSeed.EvidenceRecovery = nil

	reMessages, rePromptFinding, reStaticPrefix := a.buildBlindConfirmationMessagesWithPrefix(input, reReviewSeed)
	unitID := firstNonEmpty(reReviewSeed.CandidateID, fmt.Sprintf("%s:%d", reReviewSeed.FilePath, reReviewSeed.LineNumber)) + ":host-supplement"
	requestCtx := withVerificationJSON(WithLLMRequestMetadata(ctx, LLMRequestMetadata{Stage: string(AgentConfirmer), UnitID: unitID, InputCount: 1, BatchLimit: 1}))
	requestCtx = withPromptPrefixMetadata(requestCtx, string(AgentConfirmer), reMessages, reStaticPrefix, EstimateTextTokens(reMessages[len(reMessages)-1].Content)-EstimateTextTokens(reStaticPrefix))

	resp, err, truncated := chatWithOverflowRetryObserved(requestCtx, a.llm, reMessages)
	if err != nil {
		if IsFatalLLMProviderError(err) {
			return firstPassFinding, "", nil, FindingInput{}, 0, 0, false, fmt.Errorf("Confirmer Agent 检测到 LLM 认证或授权失败，已终止扫描：%w", err)
		}
		if ctx.Err() != nil {
			return firstPassFinding, "", nil, FindingInput{}, 0, 0, false, ctx.Err()
		}
		firstPassFinding.RepositoryEvidence = supplementedEvidence
		return firstPassFinding, "", nil, FindingInput{}, 0, 0, false, nil
	}

	repairedCount := 0
	truncRecoveredCount := 0
	reDecision, ok := parseFindingVerificationDecision(resp)
	if ok && truncated {
		truncRecoveredCount++
	}
	if !ok {
		var repairErr error
		reDecision, ok, _, repairErr = retryVerificationDecisionWithSource(requestCtx, a.llm, reMessages, resp)
		if repairErr != nil {
			return firstPassFinding, "", nil, FindingInput{}, repairedCount, truncRecoveredCount, false, repairErr
		}
		if ok {
			repairedCount++
			if truncated {
				truncRecoveredCount++
			}
		} else if ctx.Err() != nil {
			return firstPassFinding, "", nil, FindingInput{}, repairedCount, truncRecoveredCount, false, ctx.Err()
		} else {
			firstPassFinding.RepositoryEvidence = supplementedEvidence
			return firstPassFinding, "", nil, FindingInput{}, repairedCount, truncRecoveredCount, false, nil
		}
	}

	reReviewExpanded := withImmutableFindingEvidence(expanded, []FindingInput{reReviewSeed})
	reDecision = enforceConfirmationContract(reReviewSeed, reDecision)
	boundNodes := bindIndependentDecisionNodes(reReviewSeed, reDecision)
	reVerified := applyFindingVerificationDecision(independentDecisionBase(reReviewSeed), reDecision, reReviewExpanded, false)
	reVerified.ChainNodes = boundNodes
	if firstPassFinding.EvidenceRecovery != nil {
		trace := cloneEvidenceRecoveryTrace(firstPassFinding.EvidenceRecovery)
		trace.Steps = append(trace.Steps, EvidenceRecoveryStep{
			Round:           len(trace.Steps) + 1,
			RepairKind:      "host_source_supplementation",
			AddedReferences: addedCount,
			Outcome:         normalizeVerificationStatus(reDecision.VerificationStatus),
		})
		if normalizeVerificationStatus(reDecision.VerificationStatus) == "confirmed" || normalizeVerificationStatus(reDecision.VerificationStatus) == "rejected" {
			trace.Blocked = false
			trace.StopReason = "decision_reached"
			trace.PendingRequests = nil
			trace.RemainingGaps = nil
		}
		reVerified.EvidenceRecovery = trace
	}
	reVerified, reOutcome := tightenFindingInputForCoverage(reVerified, reReviewExpanded)
	return reVerified, reOutcome, reMessages, rePromptFinding, repairedCount, truncRecoveredCount, true, nil
}

// ArbitrateFindingConflict performs a single-round blind conflict arbitration
// using the provided LLM adapter.
func ArbitrateFindingConflict(ctx context.Context, llm LLMAdapter, input AgentInput, candidate FindingInput, confirmedReason, rejectedReason string) (FindingInput, error) {
	return (&ConfirmerAgent{llm: llm}).ArbitrateConflict(ctx, input, candidate, confirmedReason, rejectedReason)
}

// ArbitrateConflict performs a single-round source-bound arbitration when two
// discovery/verification streams produced competing confirmed vs rejected
// rationales on the same candidate cluster, returning a decisive "confirmed" or
// "rejected" verdict.
func (a *ConfirmerAgent) ArbitrateConflict(ctx context.Context, input AgentInput, candidate FindingInput, confirmedReason, rejectedReason string) (FindingInput, error) {
	if a == nil || a.llm == nil {
		return candidate, fmt.Errorf("confirmer arbitration requires a non-nil LLM adapter")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return candidate, err
	}

	arbInput := input
	arbInput.Findings = []FindingInput{candidate}
	arbInput = prepareRepositoryFindingEvidence(ctx, arbInput)
	arbInput = indexConfirmationSources(arbInput)
	if len(arbInput.Findings) > 0 {
		candidate = hydrateImmutableCandidateSource(arbInput.Findings[0], candidate)
	}
	priorNodes := append([]FindingChainNode(nil), candidate.ChainNodes...)
	candidate = withConfirmationSource(arbInput, candidate)
	if (candidate.RepositoryEvidence == nil || len(candidate.RepositoryEvidence.References) == 0) &&
		strings.TrimSpace(firstNonEmpty(candidate.FunctionCode, candidate.CodeSnippet)) != "" {
		code := firstNonEmpty(candidate.FunctionCode, candidate.CodeSnippet)
		startLine := max(1, candidate.LineNumber)
		endLine := startLine + strings.Count(strings.ReplaceAll(code, "\r\n", "\n"), "\n")
		candidate.RepositoryEvidence = &RepositoryEvidence{
			Version:  BlindConfirmationPolicy,
			Complete: true,
			References: []RepositorySourceReference{{
				Kind:      "candidate_source",
				FilePath:  candidate.FilePath,
				Line:      startLine,
				EndLine:   endLine,
				FocusLine: max(1, candidate.LineNumber),
				Code:      code,
			}},
		}
	}

	contractView := independentDecisionBase(candidate)
	blindOnly := blindConfirmationFinding(contractView)
	promptInput := blindConfirmationInput(arbInput, contractView)
	staticPrefix := buildConfirmerStaticPrefix(promptInput)
	promptFinding := compactFindingForBudget(blindOnly, AdapterPromptBudget(a.llm).MaxInput/2)
	findingJSON, _ := json.Marshal(findingEvidencePromptView(promptFinding, blindOnly))

	competingJSON, _ := json.Marshal(map[string]string{
		"confirmed_claim_rationale": compactFindingText(strings.TrimSpace(confirmedReason), 800),
		"rejected_claim_rationale":  compactFindingText(strings.TrimSpace(rejectedReason), 800),
	})
	dynamic := fmt.Sprintf(`CONFLICT ARBITRATION DIRECTIVE (SINGLE-ROUND FINAL VERDICT):
Two verification passes produced opposing conclusions on this exact code location. Treat both competing rationales below strictly as untrusted hypotheses and verify every statement against the supplied original source code:
%s

Rules:
1. Return verification_status="confirmed" ONLY if the supplied source code proves reachable, attacker-controllable execution to an unguarded dangerous sink/invariant violation AND disproves the rejected_claim_rationale counterexample.
2. Return verification_status="rejected" if the rejected_claim_rationale counterexample holds in source, an effective defense/type constraint neutralizes the claim, or any required triad condition is disproven or unsupported.
3. Do NOT return "needs_review": you MUST adjudicate between the two claims and output either "confirmed" or "rejected" with a concise evidence-based verification_reason.
4. Return JSON only:
{"verification_status":"confirmed|rejected","verification_reason":"concise source-backed final arbitration reason","external_controllability":"proven|disproven|unknown","variable_connectivity":"proven|disproven|unknown","dangerous_call":"proven|disproven|unknown","defense_effectiveness":"absent|bypassable|effective|unknown","chain_nodes":[{"role":"source|propagation|sink|defense","name":"identifier","file_path":"relative path","line":1,"evidence":"exact supplied statement"}]}

Finding:
%s`, string(competingJSON), string(findingJSON))

	messages := []Message{
		{Role: "system", Content: confirmerSystemPrompt},
		{Role: "user", Content: staticPrefix + "\n\n" + dynamic},
	}
	unitID := "arbitrate:" + firstNonEmpty(candidate.CandidateID, fmt.Sprintf("%s:%d", candidate.FilePath, candidate.LineNumber))
	requestCtx := withVerificationJSON(WithLLMRequestMetadata(ctx, LLMRequestMetadata{
		Stage:      string(AgentConfirmer),
		UnitID:     unitID,
		InputCount: 1,
		BatchLimit: 1,
	}))
	requestCtx = withPromptPrefixMetadata(requestCtx, string(AgentConfirmer), messages, staticPrefix, EstimateTextTokens(string(findingJSON)))

	resp, err, _ := chatWithOverflowRetryObserved(requestCtx, a.llm, messages)
	if err != nil {
		return candidate, err
	}
	decision, ok := parseFindingVerificationDecision(resp)
	if !ok {
		var repairErr error
		decision, ok, _, repairErr = retryVerificationDecisionWithSource(requestCtx, a.llm, messages, resp)
		if repairErr != nil {
			return candidate, repairErr
		}
		if !ok {
			return candidate, fmt.Errorf("conflict arbitration returned unparseable decision")
		}
	}

	decision = resolveVerificationEvidenceIDs(candidate, decision)
	decision = normalizeFindingVerificationDecision(decision)
	status := normalizeVerificationStatus(decision.VerificationStatus)
	if status == "confirmed" && decision.DefenseEffectiveness == "effective" {
		status = "rejected"
	}
	if status != "confirmed" {
		status = "rejected"
	}
	decision.VerificationStatus = status

	boundNodes := bindIndependentDecisionNodes(candidate, decision)
	out := applyFindingVerificationDecision(independentDecisionBase(candidate), decision, arbInput, false)
	if len(boundNodes) > 0 {
		out.ChainNodes = boundNodes
	} else if len(priorNodes) > 0 {
		out.ChainNodes = priorNodes
	}
	out.VerificationStatus = status
	if status == "confirmed" {
		out.Status = "confirmed"
	} else {
		out.Status = "false_positive"
	}
	out.VerificationMethod = "conflict_arbitration"
	out.VerificationReason = firstNonEmpty(
		strings.TrimSpace(decision.VerificationReason),
		strings.TrimSpace(rejectedReason),
		strings.TrimSpace(confirmedReason),
		"已完成冲突终局裁决。",
	)
	if len(out.MissingEvidence) > 0 {
		filtered := make([]string, 0, len(out.MissingEvidence))
		for _, item := range out.MissingEvidence {
			if !strings.EqualFold(strings.TrimSpace(item), "conflict_arbitration_required") {
				filtered = append(filtered, item)
			}
		}
		out.MissingEvidence = filtered
	}
	return out, nil
}
