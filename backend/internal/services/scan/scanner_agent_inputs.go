package scan

import (
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
)

type rankedAIAgentFinding struct {
	index int
	score int
	key   string
}

func selectAIAgentFindings(findings []models.Finding, limit int) ([]models.Finding, []models.Finding) {
	// Semgrep, Bandit and gosec are heuristic/static-analysis producers whose
	// findings require LLM reachability and defense validation before they can
	// be trusted. They are mandatory review inputs and therefore do not consume
	// the ordinary candidate budget; otherwise a large dependency scan can push
	// them out of the top-N selection and leave false positives unverified.
	//
	// Deterministic dependency advisories and Trivy configuration findings do
	// not use a source-to-sink LLM review at all. The analyzer preserves them and
	// validates their package/configuration evidence separately, so counting
	// them against this budget used to produce misleading 304/322 coverage
	// notices and could defer actual source-code candidates.
	required := make([]rankedAIAgentFinding, 0)
	bypassed := make([]rankedAIAgentFinding, 0)
	ranked := make([]rankedAIAgentFinding, 0, len(findings))
	for i := range findings {
		item := rankedAIAgentFinding{
			index: i,
			score: aiAgentFindingPriority(findings[i]),
			key:   aiAgentFindingStableKey(findings[i]),
		}
		if requiresLLMVerification(findings[i]) {
			required = append(required, item)
			continue
		}
		if bypassesLLMChainVerification(findings[i]) {
			bypassed = append(bypassed, item)
			continue
		}
		ranked = append(ranked, item)
	}
	sortRankedAIAgentFindings(required)
	sortRankedAIAgentFindings(bypassed)
	sortRankedAIAgentFindings(ranked)

	ordinaryLimit := len(ranked)
	if limit > 0 {
		ordinaryLimit = min(limit, len(ranked))
	}
	selected := make([]models.Finding, 0, len(required)+ordinaryLimit+len(bypassed))
	selectedIndexes := make(map[int]bool, len(required)+ordinaryLimit+len(bypassed))
	appendSelected := func(items []rankedAIAgentFinding) {
		for _, item := range items {
			selected = append(selected, findings[item.index])
			selectedIndexes[item.index] = true
		}
	}
	// Put real LLM inputs first so source-file prioritization is based on the
	// findings that the model will inspect. Bypassed evidence is appended only
	// for lossless pass-through by the analyzer.
	appendSelected(required)
	appendSelected(ranked[:ordinaryLimit])
	appendSelected(bypassed)

	deferred := make([]models.Finding, 0, len(findings)-len(selectedIndexes))
	for _, item := range ranked[ordinaryLimit:] {
		finding := findings[item.index]
		verification := strings.ToLower(strings.TrimSpace(finding.VerificationStatus))
		if verification != "confirmed" && verification != "rejected" {
			finding.VerificationStatus = "needs_review"
			finding.Status = "open"
			finding.MissingEvidence = marshalFindingList(appendUniqueFindingString(parseFindingStringList(finding.MissingEvidence), "analyzer_budget_deferred"))
			if strings.TrimSpace(finding.VerificationReason) == "" {
				finding.VerificationReason = "达到单次扫描的 AI 深度复核预算上限；候选未经过模型验证，需安排后续自动验证批次，不应直接进入人工漏洞复核。"
			}
		}
		deferred = append(deferred, finding)
	}
	return selected, deferred
}

func sortRankedAIAgentFindings(findings []rankedAIAgentFinding) {
	sort.Slice(findings, func(i, j int) bool {
		if findings[i].score != findings[j].score {
			return findings[i].score > findings[j].score
		}
		if findings[i].key != findings[j].key {
			return findings[i].key < findings[j].key
		}
		return findings[i].index < findings[j].index
	})
}

func aiAgentFindingStableKey(finding models.Finding) string {
	taxonomy, _ := findingTaxonomy(finding)
	return strings.Join([]string{
		firstNonEmpty(strings.TrimSpace(finding.Fingerprint), findingFingerprint(finding)),
		strings.ToLower(normalizeRelativePath(finding.FilePath)),
		fmt.Sprintf("%09d", finding.LineNumber),
		strings.ToLower(strings.TrimSpace(taxonomy)),
		strings.ToLower(strings.TrimSpace(finding.Scanner)),
		strings.ToLower(strings.TrimSpace(ToolRuleIDFromEvidence(finding.EvidenceJSON))),
	}, "|")
}

func bypassesLLMChainVerification(finding models.Finding) bool {
	switch ToolFindingTypeFromEvidence(finding.EvidenceJSON) {
	case "dependency":
		return true
	case "misconfiguration":
		return isTrivyFinding(finding)
	case "license":
		return isTrivyFinding(finding)
	case "secret":
		// Unverified hits are routed to the model by tool triage.
		return findingHasStableSecretToolEvidence(finding) && !findingHasTag(finding, secretModelTriageTag)
	}

	scanner := strings.ToLower(strings.TrimSpace(finding.Scanner))
	switch scanner {
	case "osv-scanner", "npm-audit", "pip-audit", "safety", "govulncheck":
		return true
	case "trivy":
		if strings.TrimSpace(finding.CVE) != "" {
			return true
		}
		ruleID := strings.ToLower(strings.TrimSpace(ToolRuleIDFromEvidence(finding.EvidenceJSON)))
		return strings.HasPrefix(ruleID, "cve-") || strings.HasPrefix(ruleID, "ghsa-") ||
			strings.HasPrefix(ruleID, "osv-") || strings.HasPrefix(strings.ToUpper(ruleID), "DS-") ||
			strings.HasPrefix(strings.ToUpper(ruleID), "AVD-DS-")
	default:
		return false
	}
}

func aiAgentReviewCoverage(selected, deferred []models.Finding) (int, int) {
	selectedReviewable := 0
	for _, finding := range selected {
		if requiresLLMVerification(finding) || !bypassesLLMChainVerification(finding) {
			selectedReviewable++
		}
	}
	deferredReviewable := 0
	for _, finding := range deferred {
		if requiresLLMVerification(finding) || !bypassesLLMChainVerification(finding) {
			deferredReviewable++
		}
	}
	return selectedReviewable, selectedReviewable + deferredReviewable
}

func requiresLLMVerification(finding models.Finding) bool {
	scanners := append([]string{finding.Scanner}, EvidenceScannersFromJSON(finding.EvidenceJSON)...)
	for _, scanner := range scanners {
		switch strings.ToLower(strings.TrimSpace(scanner)) {
		case "semgrep", "joern", "bandit", "gosec", "logic_semantic":
			return true
		}
	}
	return false
}

func aiAgentFindingPriority(finding models.Finding) int {
	score := 0
	switch strings.ToLower(strings.TrimSpace(finding.Severity)) {
	case "critical":
		score += 1000
	case "high":
		score += 700
	case "medium":
		score += 400
	case "low":
		score += 200
	default:
		score += 100
	}
	switch strings.ToLower(strings.TrimSpace(finding.VerificationStatus)) {
	case "confirmed":
		score += 2000
	case "rejected":
		score += 1800
	}
	scanner := strings.ToLower(strings.TrimSpace(finding.Scanner))
	switch {
	case scanner == "logic_semantic":
		score += 650
	case scanner == "sink_discovery":
		score += 600
	case scanner == "joern":
		// An interprocedural flow with both endpoints located.
		score += 550
	case strings.Contains(scanner, "semgrep"), strings.Contains(scanner, "gitleaks"), strings.Contains(scanner, "trufflehog"), strings.Contains(scanner, "bandit"), strings.Contains(scanner, "gosec"):
		score += 400
	case strings.Contains(scanner, "trivy"), strings.Contains(scanner, "osv"), strings.Contains(scanner, "npm-audit"):
		score += 100
	case strings.Contains(scanner, "rule"):
		score += 200
	}
	if finding.LineNumber > 0 {
		score += 50
	}
	if finding.Confidence > 0 {
		score += int(finding.Confidence * 100)
	}
	return score + defenseAssessmentPriorityDelta(finding)
}

func prioritizeAIAgentSourceFiles(rootPath string, files []string, findings []models.Finding, limit int) []string {
	if len(files) == 0 {
		return nil
	}
	candidateRank := make(map[string]int, len(findings))
	for index, finding := range findings {
		key := normalizedAIAgentPath(finding.FilePath)
		if key != "" {
			if _, exists := candidateRank[key]; !exists {
				candidateRank[key] = index
			}
		}
	}
	result := append([]string(nil), files...)
	sort.SliceStable(result, func(i, j int) bool {
		leftPath := relativeDisplayPath(rootPath, result[i])
		rightPath := relativeDisplayPath(rootPath, result[j])
		leftScore := aiAgentSourceFilePriority(leftPath, candidateRank)
		rightScore := aiAgentSourceFilePriority(rightPath, candidateRank)
		if leftScore != rightScore {
			return leftScore > rightScore
		}
		return normalizedAIAgentPath(leftPath) < normalizedAIAgentPath(rightPath)
	})
	if limit > 0 && len(result) > limit {
		result = moduleStratifiedAIAgentFiles(rootPath, result, candidateRank, limit)
	}
	return result
}

func moduleStratifiedAIAgentFiles(rootPath string, ordered []string, candidateRank map[string]int, limit int) []string {
	if limit <= 0 || len(ordered) <= limit {
		return append([]string(nil), ordered...)
	}
	result := make([]string, 0, limit)
	selected := make(map[string]bool, limit)
	for _, filePath := range ordered {
		key := normalizedAIAgentPath(relativeDisplayPath(rootPath, filePath))
		if _, isCandidate := candidateRank[key]; !isCandidate {
			continue
		}
		result = append(result, filePath)
		selected[key] = true
		if len(result) >= limit {
			return result
		}
	}
	groups := make(map[string][]string)
	moduleOrder := make([]string, 0)
	for _, filePath := range ordered {
		key := normalizedAIAgentPath(relativeDisplayPath(rootPath, filePath))
		if selected[key] {
			continue
		}
		module := logicModuleForPath(relativeDisplayPath(rootPath, filePath))
		if _, exists := groups[module]; !exists {
			moduleOrder = append(moduleOrder, module)
		}
		groups[module] = append(groups[module], filePath)
	}
	for depth := 0; len(result) < limit; depth++ {
		added := false
		for _, module := range moduleOrder {
			if depth >= len(groups[module]) {
				continue
			}
			result = append(result, groups[module][depth])
			added = true
			if len(result) >= limit {
				break
			}
		}
		if !added {
			break
		}
	}
	return result
}

func aiAgentSourceFilePriority(filePath string, candidateRank map[string]int) int {
	key := normalizedAIAgentPath(filePath)
	score := 0
	// Dumped HTML/JS and code generation examples must not consume the source
	// budget ahead of executable business handlers. They remain in inventory.
	if strings.HasSuffix(key, ".sql") || strings.Contains("/"+key, "/doc/") || strings.Contains("/"+key, "/docs/") {
		score -= 200000
	}
	if rank, ok := candidateRank[key]; ok {
		score += 100000 - min(rank, 10000)
	}
	switch strings.ToLower(filepath.Ext(key)) {
	case ".go", ".java", ".kt", ".js", ".jsx", ".ts", ".tsx", ".php", ".py", ".rb", ".cs", ".c", ".cpp", ".rs":
		score += 500
	case ".html", ".pug", ".vue", ".svelte", ".xml", ".yaml", ".yml", ".json", ".sql":
		score += 250
	}
	for _, keyword := range []string{"auth", "security", "route", "router", "controller", "handler", "middleware", "permission", "policy", "repository", "service", "database", "upload", "webhook", "graphql", "rpc"} {
		if strings.Contains(key, keyword) {
			score += 80
		}
	}
	if strings.Contains(key, "/test/") || strings.Contains(key, "/tests/") || strings.Contains(key, "fixture") || strings.Contains(key, "example") || strings.Contains(key, "demo") {
		score -= 300
	}
	if strings.Contains(key, "node_modules/") || strings.Contains(key, "miniprogram_npm/") || strings.Contains(key, "vendor/") || strings.Contains(key, "generated") || strings.HasSuffix(key, ".lock") {
		score -= 500
	}
	return score
}

func normalizedAIAgentPath(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	value = filepath.ToSlash(filepath.Clean(value))
	value = strings.TrimPrefix(value, "./")
	return strings.ToLower(value)
}

func limitAIAgentFileInputs(inputs []string, limit int) []string {
	if limit <= 0 || len(inputs) <= limit {
		return append([]string(nil), inputs...)
	}
	type inputGroup struct {
		items []string
	}
	groups := make([]inputGroup, 0)
	groupIndexes := make(map[string]int)
	for _, input := range inputs {
		key := aiAgentInputFileKey(input)
		index, exists := groupIndexes[key]
		if !exists {
			index = len(groups)
			groupIndexes[key] = index
			groups = append(groups, inputGroup{})
		}
		groups[index].items = append(groups[index].items, input)
	}
	result := make([]string, 0, limit)
	for depth := 0; len(result) < limit; depth++ {
		added := false
		for _, group := range groups {
			if depth >= len(group.items) {
				continue
			}
			result = append(result, group.items[depth])
			added = true
			if len(result) >= limit {
				break
			}
		}
		if !added {
			break
		}
	}
	return result
}

// scheduleAllAIAgentFileInputs uses the configured input limit only as an
// initial scheduling window. The first window is spread across files so an
// interrupted run obtains broad repository coverage early; every remaining
// chunk is then appended for lossless continuation. It must never reduce the
// source set supplied to ScannerAgent.
func scheduleAllAIAgentFileInputs(inputs []string, window int) []string {
	if window <= 0 || len(inputs) <= window {
		return append([]string(nil), inputs...)
	}
	primary := limitAIAgentFileInputs(inputs, window)
	remaining := make(map[string]int, len(primary))
	for _, input := range primary {
		remaining[input]++
	}
	result := make([]string, 0, len(inputs))
	result = append(result, primary...)
	for _, input := range inputs {
		if remaining[input] > 0 {
			remaining[input]--
			continue
		}
		result = append(result, input)
	}
	return result
}

func aiAgentInputFileKey(input string) string {
	firstLine := input
	if index := strings.IndexByte(firstLine, '\n'); index >= 0 {
		firstLine = firstLine[:index]
	}
	firstLine = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(firstLine), "File:"))
	if index := strings.LastIndex(firstLine, " (part "); index >= 0 {
		firstLine = firstLine[:index]
	}
	return normalizedAIAgentPath(firstLine)
}

type aiAgentInputBuildReport struct {
	EmptyFiles  map[string]bool
	SkipReasons map[string]string
}

type aiAgentSourceCoverageReport struct {
	PolicyExcludedFiles []string
	SelectedFiles       int
	TotalFiles          int
	SelectedChunks      int
	TotalChunks         int
	EmptyFiles          int
	Complete            bool
	UncoveredFiles      []string
	UncoveredReasons    map[string]string
	SkipReasonCounts    map[string]int
}

// aiAgentAuditableInputCoverage compares the source/configuration inventory
// used by deterministic semantic discovery with the actual chunks delivered to
// the Scanner Agent. It is kept as the compact compatibility surface used by
// existing callers and tests; the detailed report below drives candidate-level
// evidence gating and diagnostics.
func aiAgentAuditableInputCoverage(rootPath string, files, uncappedInputs, selectedInputs []string) (selectedFiles, totalFiles, selectedChunks, totalChunks int) {
	report := aiAgentAuditableInputCoverageReport(rootPath, files, uncappedInputs, selectedInputs, aiAgentInputBuildReport{})
	return report.SelectedFiles, report.TotalFiles, report.SelectedChunks, report.TotalChunks
}

func aiAgentAuditableInputCoverageReport(rootPath string, files, uncappedInputs, selectedInputs []string, buildReport aiAgentInputBuildReport) aiAgentSourceCoverageReport {
	eligible := make(map[string]bool)
	for _, entry := range logicSourceInventory(rootPath, files) {
		if isDependencyLockfilePath(entry.rel) {
			continue
		}
		if key := normalizedAIAgentPath(entry.rel); key != "" {
			eligible[key] = true
		}
	}
	report := aiAgentSourceCoverageReport{
		TotalFiles:       len(eligible),
		UncoveredReasons: make(map[string]string),
		SkipReasonCounts: make(map[string]int),
	}
	for p, reason := range buildReport.SkipReasons {
		if reason == "generated_or_bundled_source" {
			report.PolicyExcludedFiles = append(report.PolicyExcludedFiles, p)
		}
	}
	sort.Strings(report.PolicyExcludedFiles)
	availableChunks := make(map[string]int)
	for _, input := range uncappedInputs {
		key := aiAgentInputFileKey(input)
		if !eligible[key] {
			continue
		}
		availableChunks[key]++
		report.TotalChunks++
	}
	selectedChunksByFile := make(map[string]int)
	for _, input := range selectedInputs {
		key := aiAgentInputFileKey(input)
		if !eligible[key] {
			continue
		}
		selectedChunksByFile[key]++
		report.SelectedChunks++
	}
	for key := range eligible {
		available := availableChunks[key]
		selected := selectedChunksByFile[key]
		switch {
		case buildReport.EmptyFiles[key]:
			// An empty source/configuration file contains no statements the LLM
			// could inspect. Treat it as an auditable no-op rather than allowing it
			// to disable automatic verdicts for the entire repository.
			report.SelectedFiles++
			report.EmptyFiles++
		case available > 0 && selected == available:
			report.SelectedFiles++
		case available > 0 && selected < available:
			report.UncoveredReasons[key] = "input_limit"
		case buildReport.SkipReasons[key] != "":
			reason := buildReport.SkipReasons[key]
			report.UncoveredReasons[key] = reason
			report.TotalChunks++ // represent the unavailable file in the denominator
		default:
			report.UncoveredReasons[key] = "source_file_limit"
			report.TotalChunks++
		}
	}
	for filePath, reason := range report.UncoveredReasons {
		report.UncoveredFiles = append(report.UncoveredFiles, filePath)
		report.SkipReasonCounts[reason]++
	}
	sort.Strings(report.UncoveredFiles)
	report.Complete = len(report.UncoveredFiles) == 0 && report.SelectedChunks == report.TotalChunks
	return report
}

type agentSourceLine struct {
	number int
	text   string
}

type agentSourceChunk struct {
	startLine int
	endLine   int
	lines     []agentSourceLine
}

var agentDeclarationPattern = regexp.MustCompile(`(?i)^\s*(?:func\s+|def\s+|class\s+|interface\s+|type\s+\w+\s+(?:struct|interface)|(?:public|private|protected|internal|static|async|export|final|abstract|sealed|open)\s+.*(?:class|interface|function)|(?:export\s+)?(?:async\s+)?function\s+)`)

func agentCodeChunkTokenLimit(runtime ai.RuntimeConfig) int {
	budget := ai.PromptBudgetForRuntime(runtime)
	limit := budget.MaxInput / 6
	if limit > 3000 {
		limit = 3000
	}
	if limit < 800 {
		limit = 800
	}
	return limit
}

func buildAgentFileInputs(rootPath string, files []string, chunkTokenLimit int) []string {
	inputs, _ := buildAgentFileInputsWithReport(rootPath, files, chunkTokenLimit)
	return inputs
}

func isDependencyLockfilePath(relPath string) bool {
	trimmed := strings.TrimSpace(relPath)
	if trimmed == "" {
		return false
	}
	base := strings.ToLower(filepath.Base(filepath.FromSlash(trimmed)))
	switch base {
	case "package-lock.json",
		"npm-shrinkwrap.json",
		"yarn.lock",
		"pnpm-lock.yaml",
		"composer.lock",
		"cargo.lock",
		"poetry.lock",
		"pipfile.lock",
		"go.sum",
		"gemfile.lock",
		"gradle.lockfile",
		"packages.lock.json",
		"bun.lockb",
		"bun.lock":
		return true
	default:
		return false
	}
}

func buildAgentFileInputsWithReport(rootPath string, files []string, chunkTokenLimit int, indexes ...*repositorySemanticIndex) ([]string, aiAgentInputBuildReport) {
	maxAgentInputBytes := maxAIAgentSourceBytes()
	if chunkTokenLimit <= 0 {
		chunkTokenLimit = 2000
	}
	inputs := make([]string, 0, len(files))
	report := aiAgentInputBuildReport{EmptyFiles: make(map[string]bool), SkipReasons: make(map[string]string)}
	var totalBytes int64
	for _, file := range files {
		relPath := relativeDisplayPath(rootPath, file)
		key := normalizedAIAgentPath(relPath)
		if isGeneratedOrBundledSourcePath(relPath) || isDependencyLockfilePath(relPath) {
			report.SkipReasons[key] = "generated_or_bundled_source"
			continue
		}
		content, reason := readIndexedAuditableSource(rootPath, file, indexes...)
		if reason != "" {
			report.SkipReasons[key] = reason
			continue
		}
		// Source is split by tokens below, so the general 200 KiB scanner limit
		// must not silently discard a large source file. Single-file protection
		// and the configurable per-task aggregate memory budget are independent.
		if totalBytes+int64(len(content)) > maxAgentInputBytes {
			report.SkipReasons[key] = "aggregate_byte_budget"
			continue
		}
		if len(content) == 0 {
			report.EmptyFiles[key] = true
			continue
		}
		totalBytes += int64(len(content))
		chunks := splitAgentSourceByTokens(string(content), chunkTokenLimit, chunkTokenLimit/12)
		for part, chunk := range chunks {
			partPath := relPath
			if len(chunks) > 1 {
				partPath = fmt.Sprintf("%s (part %d, lines %d-%d)", relPath, part+1, chunk.startLine, chunk.endLine)
			}
			var numbered strings.Builder
			for lineOffset, line := range chunk.lines {
				fmt.Fprintf(&numbered, "Line %d | %s", line.number, line.text)
				if lineOffset < len(chunk.lines)-1 {
					numbered.WriteByte('\n')
				}
			}
			inputs = append(inputs, fmt.Sprintf("File: %s\n```%s\n%s\n```", partPath, languageFenceForFile(file), numbered.String()))
		}
	}
	return inputs, report
}

// splitAgentSourceByTokens prefers function/class boundaries, falls back to
// source lines, and preserves a small overlap with original line numbers.
func splitAgentSourceByTokens(content string, maxTokens, overlapTokens int) []agentSourceChunk {
	if strings.TrimSpace(content) == "" {
		return nil
	}
	if maxTokens < 128 {
		maxTokens = 128
	}
	lines := make([]agentSourceLine, 0, strings.Count(content, "\n")+1)
	for index, sourceLine := range strings.Split(content, "\n") {
		lineNumber := index + 1
		remaining := sourceLine
		for ai.EstimateTextTokens(remaining) > maxTokens {
			piece := ai.PrefixTextToTokens(remaining, maxTokens-16)
			if piece == "" || len(piece) >= len(remaining) {
				break
			}
			lines = append(lines, agentSourceLine{number: lineNumber, text: piece})
			remaining = remaining[len(piece):]
		}
		lines = append(lines, agentSourceLine{number: lineNumber, text: remaining})
	}

	chunks := make([]agentSourceChunk, 0)
	for start := 0; start < len(lines); {
		end := start
		tokens := 0
		for end < len(lines) {
			lineTokens := ai.EstimateTextTokens(lines[end].text) + 4
			isBoundary := agentDeclarationPattern.MatchString(lines[end].text)
			if end > start && isBoundary && tokens >= maxTokens/2 {
				break
			}
			if end > start && tokens+lineTokens > maxTokens {
				break
			}
			tokens += lineTokens
			end++
		}
		if end == start {
			end++
		}
		chunkLines := append([]agentSourceLine(nil), lines[start:end]...)
		chunks = append(chunks, agentSourceChunk{startLine: chunkLines[0].number, endLine: chunkLines[len(chunkLines)-1].number, lines: chunkLines})
		if end >= len(lines) {
			break
		}
		nextStart := end
		if overlapTokens > 0 {
			overlap := 0
			for candidate := end - 1; candidate > start; candidate-- {
				overlap += ai.EstimateTextTokens(lines[candidate].text) + 4
				if overlap > overlapTokens {
					break
				}
				nextStart = candidate
			}
		}
		if nextStart <= start {
			nextStart = end
		}
		start = nextStart
	}
	return chunks
}

func languageFenceForFile(filePath string) string {
	switch strings.ToLower(filepath.Ext(filePath)) {
	case ".py":
		return "python"
	case ".js", ".jsx":
		return "javascript"
	case ".ts", ".tsx":
		return "typescript"
	case ".java":
		return "java"
	case ".go":
		return "go"
	case ".c", ".h":
		return "c"
	case ".cpp", ".hpp":
		return "cpp"
	case ".cs":
		return "csharp"
	case ".php":
		return "php"
	case ".rb":
		return "ruby"
	case ".rs":
		return "rust"
	case ".kt":
		return "kotlin"
	case ".swift":
		return "swift"
	case ".sql":
		return "sql"
	case ".sh", ".bash":
		return "bash"
	case ".xml":
		return "xml"
	case ".yaml", ".yml":
		return "yaml"
	case ".json":
		return "json"
	case ".html":
		return "html"
	case ".pug":
		return "pug"
	case ".css", ".scss":
		return "css"
	default:
		return ""
	}
}

func truncateForAgent(content string, maxRunes int) string {
	if maxRunes <= 0 {
		return content
	}
	runes := []rune(content)
	if len(runes) <= maxRunes {
		return content
	}
	return string(runes[:maxRunes]) + "\n\n[truncated]"
}
