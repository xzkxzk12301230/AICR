package ai

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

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
		prompt += "\n" + dependencyNavigationForBatch(scopedInput, batch)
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
		requestCtx, attemptTiming := withLLMPhysicalAttemptTiming(requestCtx)
		requestStarted := time.Now()
		resp, err, truncated := chatWithTransientRetryObserved(requestCtx, a.llm, messages)
		requestElapsed := time.Since(requestStarted)
		effectiveElapsed := requestElapsed
		if err == nil && !truncated {
			if lastPhysical := attemptTiming.Get(); lastPhysical > 0 && lastPhysical < 90*time.Second && (attemptTiming.RecoveryAttempts() > 1 || lastPhysical < requestElapsed) {
				effectiveElapsed = lastPhysical
			}
		}
		previousLimit, currentLimit := batchSizer.observe(effectiveElapsed, err, truncated)
		if previousLimit != currentLimit {
			reason := "fast_success"
			if err != nil {
				reason = "request_error"
			} else if truncated {
				reason = "truncated_response"
			} else if effectiveElapsed >= 90*time.Second {
				reason = "slow_response"
			}
			log.Printf("[LLM batch] stage=scanner unit=%s previous_limit=%d new_limit=%d elapsed_ms=%d reason=%s", batchLabel, previousLimit, currentLimit, effectiveElapsed.Milliseconds(), reason)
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
			if err != nil && (isProviderRequestTimeout(err) || isPeerResetError(err)) && len(batch) > 1 {
				// A provider-side HTTP timeout or deterministic content-triggered
				// peer reset (e.g. WAF/IPS RST on one file's command snippet) must
				// not fail the whole batch. Retry as smaller deterministic batches
				// so sibling files keep coverage and only the offending file isolates.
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
		batchFindings := parseValidatedFindings(requestCtx, a.llm, messages, resp, batchInput)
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
	if input.Progress != nil && len(completed) > 0 && len(pending) > 0 {
		input.Progress(AgentProgress{
			Agent:           AgentScanner,
			UnitID:          "resume_notice",
			Status:          "running",
			PlannedInputs:   len(planned),
			CompletedInputs: len(completed),
			FindingsTotal:   liveFindingsTotal,
			Message:         fmt.Sprintf("LLM 源码扫描：已从检查点恢复 %d/%d 个源码分片（累计候选 %d），继续处理剩余 %d 个分片", len(completed), len(planned), liveFindingsTotal, len(pending)),
		})
	}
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
						if progress.Status == "completed" && len(progress.Findings) > 0 {
							liveFindingsTotal += len(progress.Findings)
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
					} else if complete, _ := results[index].output.Metadata["coverage_complete"].(bool); !complete {
						status = "failed"
						message = "parallel scanner source batch completed partially"
					}
					if status != "completed" {
						for _, fingerprint := range scannerInputFingerprints(batches[index]) {
							if results[index].err != nil || results[index].output == nil {
								delete(liveCompleted, fingerprint)
								liveFailed[fingerprint] = true
							}
						}
						input.Progress(AgentProgress{
							Agent:             AgentScanner,
							UnitID:            fmt.Sprintf("p%03d", index+1),
							UnitIndex:         index + 1,
							UnitTotal:         len(batches),
							Status:            status,
							InputFingerprints: scannerInputFingerprints(batches[index]),
							PlannedInputs:     len(planned),
							CompletedInputs:   len(liveCompleted),
							FailedInputs:      len(liveFailed),
							ActiveUnits:       len(activeBatches),
							FindingsTotal:     liveFindingsTotal,
							Message:           message,
						})
					}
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
