package ai

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
)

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
