package scan

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
	"gorm.io/gorm"
)

type findingMergeGroup struct {
	finding           models.Finding
	label             string
	isDependency      bool
	count             int
	locations         map[string]bool
	detailedLocations map[string]bool
	manifests         map[string]bool
	versions          map[string]bool
	scanners          map[string]bool
	statuses          map[string]int
}

func normalizeDependencyPackageKey(pkg string) string {
	pkg = strings.ToLower(strings.TrimSpace(strings.ReplaceAll(pkg, "\\", "/")))
	if idx := strings.LastIndex(pkg, "node_modules/"); idx >= 0 {
		pkg = strings.TrimSpace(pkg[idx+len("node_modules/"):])
	}
	return strings.Trim(pkg, "/")
}

func dependencyFindingMergeKey(finding models.Finding) string {
	if findingType := ToolFindingTypeFromEvidence(finding.EvidenceJSON); findingType != "" && findingType != "dependency" {
		return ""
	}
	scanner := strings.ToLower(strings.TrimSpace(finding.Scanner))
	if ToolFindingTypeFromEvidence(finding.EvidenceJSON) != "dependency" {
		switch scanner {
		case "trivy", "osv-scanner", "npm-audit", "pip-audit", "safety", "govulncheck":
		default:
			return ""
		}
	}
	advisory := firstNonEmpty(strings.TrimSpace(finding.CVE), strings.TrimSpace(ToolRuleIDFromEvidence(finding.EvidenceJSON)))
	if externalAdvisoryID(advisory) == "" && !strings.HasPrefix(strings.ToLower(advisory), "go-") && !strings.HasPrefix(strings.ToLower(advisory), "pysec-") {
		return ""
	}
	packageName, _ := toolDependencyIdentityFromEvidence(finding.EvidenceJSON)
	if packageName == "" {
		packageName = dependencyPackageName(finding)
	}
	if packageName == "" {
		packageName = extractDependencyPackageFromTitle(finding.Title, scanner)
	}
	packageName = normalizeDependencyPackageKey(packageName)
	if packageName == "" {
		return ""
	}
	return strings.Join([]string{
		"dependency", strings.ToLower(advisory), packageName,
	}, "|")
}

func mergeScanFindings(findings []models.Finding) []models.Finding {
	return mergeScanFindingsObserved(findings, nil, nil)
}
func mergeScanFindingsObserved(findings []models.Finding, db *gorm.DB, task *models.ScanTask) []models.Finding {
	if len(findings) == 0 {
		return nil
	}
	// Rule scanning and some sandbox tools collect results concurrently. Sort
	// before grouping so equal findings always choose the same merge base and
	// downstream LLM review receives the same candidate order.
	findings = append([]models.Finding(nil), findings...)
	for i := range findings {
		findings[i] = RestoreToolFindingPresentation(findings[i])
		findings[i] = ensureDeterministicWeakRandomCWE(findings[i])
	}
	sort.SliceStable(findings, func(i, j int) bool {
		return stableFindingOrderKey(findings[i]) < stableFindingOrderKey(findings[j])
	})
	groups := map[string]*findingMergeGroup{}
	order := make([]string, 0, len(findings))
	for _, finding := range findings {
		key, label := "", ""
		dependencyKey := dependencyFindingMergeKey(finding)
		if dependencyKey != "" {
			key = dependencyKey
			label = firstNonEmpty(finding.Category, finding.Scanner, "第三方依赖已知漏洞")
		} else if isTrivyFinding(finding) {
			key = "tool:trivy:" + normalizeFindingText(firstNonEmpty(ToolRuleIDFromEvidence(finding.EvidenceJSON), finding.Title))
			label = "trivy"
		} else {
			key, label = findingTaxonomy(finding)
		}
		if strings.TrimSpace(key) == "" {
			key = findingIssueKey(finding)
			label = firstNonEmpty(finding.Category, finding.Title, "安全发现")
		}
		// Source findings at different locations remain distinct. The same
		// package/version/advisory reported from inherited multi-module manifests
		// is one component exposure and is grouped across those manifests.
		if dependencyKey == "" {
			fileKey := normalizeRelativePath(finding.FilePath)
			if finding.LineNumber > 0 {
				key = fmt.Sprintf("%s|line:%d:%d|%s", fileKey, finding.LineNumber, finding.EndLine, key)
			} else {
				key = fileKey + "|unlocated:" + normalizeFindingText(firstNonEmpty(finding.Title, finding.CodeSnippet, finding.Scanner)) + "|" + key
			}
		}
		group, exists := groups[key]
		if !exists {
			group = &findingMergeGroup{
				finding:           finding,
				label:             label,
				isDependency:      dependencyKey != "",
				locations:         map[string]bool{},
				detailedLocations: map[string]bool{},
				manifests:         map[string]bool{},
				versions:          map[string]bool{},
				scanners:          map[string]bool{},
				statuses:          map[string]int{},
			}
			groups[key] = group
			order = append(order, key)
		} else {
			group.finding = mergeFinding(group.finding, finding)
		}
		group.count++
		if location := findingLocationKey(finding); location != "" {
			group.locations[location] = true
		}
		if detailed := findingDetailedLocationKey(finding); detailed != "" {
			group.detailedLocations[detailed] = true
		}
		if manifest := strings.TrimSpace(normalizeRelativePath(finding.FilePath)); manifest != "" {
			group.manifests[manifest] = true
		}
		if _, ver := toolDependencyIdentityFromEvidence(finding.EvidenceJSON); ver != "" {
			group.versions[ver] = true
		}
		if scanner := strings.TrimSpace(finding.Scanner); scanner != "" {
			group.scanners[scanner] = true
		}
		group.statuses[strings.ToLower(firstNonEmpty(finding.Status, "open"))]++
	}

	merged := make([]models.Finding, 0, len(order))
	for _, key := range order {
		group := groups[key]
		finding := group.finding
		finding.Category = group.label
		finding.EvidenceJSON = withEvidenceScanners(finding.EvidenceJSON, sortedMapKeys(group.scanners, 0))
		if group.isDependency {
			finding.EvidenceJSON = withDependencyMergeLocations(finding.EvidenceJSON, group)
		}
		if len(group.scanners) > 1 {
			finding.Scanner = "verified_merged"
		}
		finding.Status = mergedFindingStatus(group.statuses, group.count)
		finding.Status = statusWithVerification(finding.Status, finding.VerificationStatus)
		displayCount := findingMergeDisplayCount(group)
		finding.Title = cleanScanMergeTitle(finding.Title, group.label)
		if displayCount > 1 {
			metadata := findingMetadataObject(finding.FindingMetadata)
			metadata["merged_count"] = displayCount
			finding.FindingMetadata = marshalFindingObject(metadata)
			finding.Description = prependMergeSummary(finding.Description, group)
			finding.DataFlow = appendTextBlock(finding.DataFlow, mergeEvidenceBlock(group))
		} else {
			finding.Description = cleanSingleScanMergeText(finding.Description)
			finding.DataFlow = cleanSingleScanMergeText(finding.DataFlow)
		}
		reportableStatus := finding.Status != "false_positive" && finding.Status != "ignored"
		if reportableStatus && finding.Confidence < 0.6 {
			finding.Confidence = 0.6
		}
		if reportableStatus && displayCount > 1 && finding.Confidence < 0.85 {
			finding.Confidence += 0.05
		}
		if finding.Confidence > 1 {
			finding.Confidence = 1
		}
		finding = RestoreToolFindingPresentation(finding)
		merged = append(merged, finding)
	}

	progress, finish := startPreparationProgress(db, task, "semantic_merge", "同文件同类型语义去重", len(merged))
	merged = mergeSemanticScanFindingsObserved(merged, progress)
	finish()
	merged = relateOverlappingAuthorizationCandidates(merged)
	sort.SliceStable(merged, func(i, j int) bool {
		left := scanSeverityRank(merged[i].Severity)
		right := scanSeverityRank(merged[j].Severity)
		if left != right {
			return left > right
		}
		return stableFindingOrderKey(merged[i]) < stableFindingOrderKey(merged[j])
	})
	return merged
}

func scannerPriorityRank(scanner string) int {
	switch strings.ToLower(strings.TrimSpace(scanner)) {
	case "semgrep", "gosec", "bandit", "trivy", "gitleaks", "trufflehog", "joern", "osv-scanner", "npm-audit", "pip-audit", "safety", "govulncheck":
		return 10
	case "rule", "regex":
		return 20
	case "verified_merged":
		return 25
	case "ai_agent", "logic_semantic", "business_chain":
		return 30
	case "ai_llm", "candidate":
		return 40
	default:
		return 50
	}
}

func stableFindingOrderKey(finding models.Finding) string {
	taxKey, _ := findingTaxonomy(finding)
	return strings.Join([]string{
		normalizeRelativePath(finding.FilePath),
		fmt.Sprintf("%010d", max(0, finding.LineNumber)),
		fmt.Sprintf("%010d", max(0, finding.EndLine)),
		taxKey,
		fmt.Sprintf("%02d", scannerPriorityRank(finding.Scanner)),
		strings.ToLower(strings.TrimSpace(finding.Scanner)),
		strings.ToLower(strings.TrimSpace(ToolRuleIDFromEvidence(finding.EvidenceJSON))),
		strings.ToLower(strings.TrimSpace(finding.Category)),
		strings.ToLower(strings.TrimSpace(finding.CWE)),
		strings.ToLower(strings.TrimSpace(finding.CVE)),
		strings.ToLower(strings.TrimSpace(finding.Description)),
		strings.ToLower(strings.TrimSpace(finding.DataFlow)),
		strings.ToLower(strings.TrimSpace(finding.CodeSnippet)),
		strings.ToLower(strings.TrimSpace(finding.FunctionCode)),
		strings.ToLower(strings.TrimSpace(finding.Suggestion)),
		strings.ToLower(strings.TrimSpace(finding.VerificationStatus)),
		strings.ToLower(strings.TrimSpace(finding.VerificationReason)),
		strings.TrimSpace(finding.ChainNodes),
		strings.ToLower(strings.TrimSpace(finding.Title)),
	}, "\x00")
}

func mergeFinding(base, incoming models.Finding) models.Finding {
	base = RestoreToolFindingPresentation(base)
	incoming = RestoreToolFindingPresentation(incoming)
	protectedTrivy := isTrivyFinding(base)
	title, category := base.Title, base.Category
	description, suggestion := base.Description, base.Suggestion
	scanner := base.Scanner
	if scanSeverityRank(incoming.Severity) > scanSeverityRank(base.Severity) {
		base.Severity = incoming.Severity
	}
	if incoming.Confidence > base.Confidence {
		base.Confidence = incoming.Confidence
	}
	// Preserve base's original location in merged_locations before any same-file
	// line span adjustment, and never mix line spans across distinct files or
	// separate dependency manifest blocks.
	baseMeta := parseFindingObject(base.FindingMetadata)
	baseLocations := findingMetadataLocations(baseMeta)
	if len(baseLocations) == 0 {
		baseLocations = appendUniqueFindingLocation(baseLocations, base)
		baseMeta["merged_locations"] = baseLocations
		base.FindingMetadata = marshalFindingObject(baseMeta)
	}
	sameFile := normalizeRelativePath(base.FilePath) != "" &&
		normalizeRelativePath(base.FilePath) == normalizeRelativePath(incoming.FilePath)
	isDepMerge := ToolFindingTypeFromEvidence(base.EvidenceJSON) == "dependency" ||
		ToolFindingTypeFromEvidence(incoming.EvidenceJSON) == "dependency"
	if sameFile && !isDepMerge {
		if incoming.LineNumber > 0 && (base.LineNumber == 0 || incoming.LineNumber < base.LineNumber) {
			base.LineNumber = incoming.LineNumber
		}
		if incoming.EndLine > base.EndLine {
			base.EndLine = incoming.EndLine
		}
	} else if base.LineNumber == 0 && sameFile && incoming.LineNumber > 0 {
		base.LineNumber = incoming.LineNumber
		base.EndLine = incoming.EndLine
	}
	if len(strings.TrimSpace(incoming.Description)) > len(strings.TrimSpace(base.Description)) {
		base.Description = incoming.Description
	}
	if len(strings.TrimSpace(incoming.DataFlow)) > len(strings.TrimSpace(base.DataFlow)) {
		base.DataFlow = incoming.DataFlow
	}
	if strings.TrimSpace(base.CodeSnippet) == "" {
		base.CodeSnippet = incoming.CodeSnippet
	}
	if len(strings.TrimSpace(incoming.FunctionCode)) > len(strings.TrimSpace(base.FunctionCode)) {
		base.FunctionCode = incoming.FunctionCode
	}
	if strings.TrimSpace(base.Suggestion) == "" || len(strings.TrimSpace(incoming.Suggestion)) > len(strings.TrimSpace(base.Suggestion)) {
		base.Suggestion = incoming.Suggestion
	}
	if strings.TrimSpace(base.FixCode) == "" || len(strings.TrimSpace(incoming.FixCode)) > len(strings.TrimSpace(base.FixCode)) {
		base.FixCode = incoming.FixCode
	}
	if strings.TrimSpace(base.POC) == "" || len(strings.TrimSpace(incoming.POC)) > len(strings.TrimSpace(base.POC)) {
		base.POC = incoming.POC
	}
	if strings.TrimSpace(base.CWE) == "" {
		base.CWE = incoming.CWE
	}
	if status := strongerFindingStatus(base.Status, incoming.Status); status != "" {
		base.Status = status
	}
	base = mergeFindingVerification(base, incoming)
	base.Status = statusWithVerification(base.Status, base.VerificationStatus)
	if protectedTrivy {
		base.Title, base.Category = title, category
		base.Description, base.Suggestion = description, suggestion
		base.Scanner = scanner
		base = RestoreToolFindingPresentation(base)
	}
	return mergeFindingDetailFields(base, incoming)
}

func mergeFindingVerification(base, incoming models.Finding) models.Finding {
	incomingStatus := normalizeAgentVerificationStatus(incoming.VerificationStatus)
	baseStatus := normalizeAgentVerificationStatus(base.VerificationStatus)
	tieredWinnerApplied := false
	// A rejected result must not silently outrank a confirmed result (and vice
	// versa). Conflicting independent evidence is explicitly reviewable unless
	// a Tier 3 blind-reviewed/proven verdict collides with a Tier 1 heuristic.
	if (baseStatus == "rejected" && incomingStatus == "confirmed") || (baseStatus == "confirmed" && incomingStatus == "rejected") {
		baseTier := verificationEvidenceTier(base)
		incomingTier := verificationEvidenceTier(incoming)
		switch {
		case baseTier == 3 && incomingTier == 1:
			base = applyTieredConflictWinner(base, base, baseStatus, incoming, incomingStatus)
			tieredWinnerApplied = true
		case incomingTier == 3 && baseTier == 1:
			base = applyTieredConflictWinner(base, incoming, incomingStatus, base, baseStatus)
			tieredWinnerApplied = true
		default:
			confirmedSide, rejectedSide := base, incoming
			confirmedTier, rejectedTier := baseTier, incomingTier
			if incomingStatus == "confirmed" {
				confirmedSide, rejectedSide = incoming, base
				confirmedTier, rejectedTier = incomingTier, baseTier
			}
			mergedNodes := mergeDistinctChainNodesJSON(base.ChainNodes, incoming.ChainNodes)
			base.ChainNodes = mergedNodes
			base.VerificationStatus = "needs_review"
			base.VerificationReason = "Conflicting verification evidence: confirmed and rejected results were returned by different scanners."
			base.Status = "open"
			if baseTier >= 2 && incomingTier >= 2 {
				meta := findingMetadataObject(base.FindingMetadata)
				meta["conflict_arbitration_required"] = true
				meta["conflict_confirmed_reason"] = strings.TrimSpace(confirmedSide.VerificationReason)
				meta["conflict_rejected_reason"] = strings.TrimSpace(rejectedSide.VerificationReason)
				meta["conflict_confirmed_scanner"] = strings.TrimSpace(confirmedSide.Scanner)
				meta["conflict_rejected_scanner"] = strings.TrimSpace(rejectedSide.Scanner)
				meta["conflict_confirmed_method"] = strings.TrimSpace(confirmedSide.VerificationMethod)
				meta["conflict_rejected_method"] = strings.TrimSpace(rejectedSide.VerificationMethod)
				meta["conflict_confirmed_tier"] = confirmedTier
				meta["conflict_rejected_tier"] = rejectedTier
				meta["conflict_confirmed_chain_nodes"] = confirmedSide.ChainNodes
				meta["conflict_rejected_chain_nodes"] = rejectedSide.ChainNodes
				meta["conflict_chain_nodes"] = mergedNodes
				meta["conflict_confirmed_unresolved_gaps"] = extractUnresolvedRecoveryGaps(confirmedSide.FindingMetadata)
				meta["conflict_rejected_unresolved_gaps"] = extractUnresolvedRecoveryGaps(rejectedSide.FindingMetadata)
				base.FindingMetadata = marshalFindingObject(meta)
			}
		}
	} else if verificationRank(incomingStatus) > verificationRank(baseStatus) {
		base.VerificationStatus = incomingStatus
		base.VerificationReason = incoming.VerificationReason
	} else if incomingStatus != "" && incomingStatus == baseStatus && len(strings.TrimSpace(incoming.VerificationReason)) > len(strings.TrimSpace(base.VerificationReason)) {
		base.VerificationReason = incoming.VerificationReason
	}
	if chainNodeCount(incoming.ChainNodes) > chainNodeCount(base.ChainNodes) {
		base.ChainNodes = incoming.ChainNodes
	}
	// Missing evidence follows the verification that won. On 2026-10-14 a
	// confirmed forgetPassword.js kept automated_verification_incomplete from
	// a merged duplicate whose recovery had not finished.
	finalStatus := normalizeAgentVerificationStatus(base.VerificationStatus)
	decided := finalStatus == "confirmed" || finalStatus == "rejected"
	if tieredWinnerApplied {
		if strings.TrimSpace(base.MissingEvidence) == "" {
			base.MissingEvidence = "[]"
		}
	} else if strings.TrimSpace(incoming.MissingEvidence) != "" && strings.TrimSpace(incoming.MissingEvidence) != "[]" {
		if !decided || incomingStatus == finalStatus {
			base.MissingEvidence = incoming.MissingEvidence
		}
	} else if normalizeAgentVerificationStatus(incoming.VerificationStatus) == "confirmed" || normalizeAgentVerificationStatus(incoming.VerificationStatus) == "rejected" {
		base.MissingEvidence = "[]"
	}
	base.EvidenceJSON = mergeEvidenceJSON(base.EvidenceJSON, incoming.EvidenceJSON)
	return base
}

func applyTieredConflictWinner(base, winner models.Finding, winnerStatus string, loser models.Finding, loserStatus string) models.Finding {
	base.VerificationStatus = winnerStatus
	base.VerificationReason = winner.VerificationReason
	if strings.TrimSpace(winner.VerificationMethod) != "" {
		base.VerificationMethod = winner.VerificationMethod
	}
	switch winnerStatus {
	case "confirmed":
		if strings.ToLower(strings.TrimSpace(winner.Status)) == "fixed" {
			base.Status = "fixed"
		} else {
			base.Status = "confirmed"
		}
	case "rejected":
		base.Status = "false_positive"
	}
	if strings.TrimSpace(winner.MissingEvidence) != "" {
		base.MissingEvidence = winner.MissingEvidence
	} else {
		base.MissingEvidence = "[]"
	}
	meta := findingMetadataObject(base.FindingMetadata)
	for key, value := range findingMetadataObject(winner.FindingMetadata) {
		meta[key] = value
	}
	meta["superseded_conflict"] = map[string]interface{}{
		"winning_status":     winnerStatus,
		"winning_tier":       3,
		"winning_scanner":    strings.TrimSpace(winner.Scanner),
		"superseded_status":  loserStatus,
		"superseded_tier":    1,
		"superseded_scanner": strings.TrimSpace(loser.Scanner),
		"superseded_reason":  strings.TrimSpace(loser.VerificationReason),
	}
	base.FindingMetadata = marshalFindingObject(meta)
	return base
}

func mergeDistinctChainNodesJSON(leftRaw, rightRaw string) string {
	leftNodes := modelChainNodesToAgent(leftRaw)
	rightNodes := modelChainNodesToAgent(rightRaw)
	if len(leftNodes) == 0 && len(rightNodes) == 0 {
		return firstNonEmpty(strings.TrimSpace(leftRaw), strings.TrimSpace(rightRaw), "[]")
	}
	if len(leftNodes) == 0 {
		return agentChainNodesJSON(rightNodes)
	}
	if len(rightNodes) == 0 {
		return agentChainNodesJSON(leftNodes)
	}
	combined := make([]ai.FindingChainNode, 0, len(leftNodes)+len(rightNodes))
	seen := make(map[string]bool, len(leftNodes)+len(rightNodes))
	for _, n := range append(leftNodes, rightNodes...) {
		key := fmt.Sprintf("%s|%s|%d|%s", strings.ToLower(strings.TrimSpace(n.Role)), normalizeRelativePath(n.FilePath), n.Line, strings.TrimSpace(n.Evidence))
		if seen[key] {
			continue
		}
		seen[key] = true
		combined = append(combined, n)
	}
	return agentChainNodesJSON(combined)
}

func extractUnresolvedRecoveryGaps(metadataRaw string) []string {
	trace := recoveryTraceFromMetadata(metadataRaw)
	if trace == nil {
		return nil
	}
	var gaps []string
	for _, g := range trace.RemainingGaps {
		if strings.TrimSpace(g) != "" {
			gaps = appendUniqueString(gaps, strings.TrimSpace(g))
		}
	}
	if len(trace.Steps) > 0 {
		for _, g := range trace.Steps[len(trace.Steps)-1].Missing {
			if strings.TrimSpace(g) != "" {
				gaps = appendUniqueString(gaps, strings.TrimSpace(g))
			}
		}
	}
	return gaps
}

func verificationEvidenceTier(f models.Finding) int {
	metadata := findingMetadataObject(f.FindingMetadata)
	method := strings.ToLower(strings.TrimSpace(f.VerificationMethod))
	scanner := strings.ToLower(strings.TrimSpace(f.Scanner))
	reason := strings.ToLower(strings.TrimSpace(f.VerificationReason))
	evidenceLower := strings.ToLower(strings.TrimSpace(f.EvidenceJSON))
	metaLower := strings.ToLower(strings.TrimSpace(f.FindingMetadata))

	hasConcreteSource := chainNodeCount(f.ChainNodes) > 0 ||
		strings.TrimSpace(f.CodeSnippet) != "" ||
		strings.TrimSpace(f.FunctionCode) != "" ||
		strings.TrimSpace(f.DataFlow) != "" ||
		findingHasDeterministicProof(f, metadata)

	hasChainProof := findingHasDeterministicProof(f, metadata)
	if !hasChainProof {
		if cp, ok := metadata["chain_proof"].(map[string]interface{}); ok {
			if st, _ := cp["status"].(string); strings.EqualFold(strings.TrimSpace(st), proofStatusVerified) {
				hasChainProof = true
			}
		}
		if strings.Contains(evidenceLower, `"chain_proof"`) && strings.Contains(evidenceLower, `"verified"`) {
			hasChainProof = true
		}
	}

	hasBlindReview := method == strings.ToLower(HumanReviewVerificationMethod) ||
		strings.Contains(method, "independent_blind_review") ||
		strings.Contains(method, "blind_review") ||
		strings.Contains(method, "confirmer") ||
		strings.Contains(method, "adversarial") ||
		strings.Contains(method, "second_opinion") ||
		strings.Contains(evidenceLower, "independent_blind_review") ||
		strings.Contains(evidenceLower, `"blind_review"`) ||
		strings.Contains(evidenceLower, `"confirmer"`) ||
		strings.Contains(metaLower, "independent_blind_review") ||
		strings.Contains(metaLower, `"blind_review"`)
	if !hasBlindReview {
		if trace := recoveryTraceFromMetadata(f.FindingMetadata); trace != nil && strings.EqualFold(strings.TrimSpace(trace.Stage), string(ai.AgentConfirmer)) {
			hasBlindReview = true
		}
		if stage, _ := metadata["verification_stage"].(string); strings.EqualFold(strings.TrimSpace(stage), string(ai.AgentConfirmer)) {
			hasBlindReview = true
		}
	}

	if (hasBlindReview || hasChainProof) && hasConcreteSource {
		return 3
	}

	isLowTierHeuristic := strings.Contains(reason, "sink discovery candidate was not proven") ||
		strings.Contains(reason, "sink discovery produced this as a candidate") ||
		strings.Contains(method, "heuristic") ||
		strings.Contains(method, "auto_reject") ||
		strings.Contains(method, "rule_only") ||
		strings.Contains(reason, "heuristic")
	if !isLowTierHeuristic {
		hasAIMarker := method != "" ||
			strings.Contains(reason, "analyzer") ||
			strings.Contains(reason, "confirmer") ||
			strings.Contains(reason, "blind") ||
			strings.Contains(evidenceLower, "ai_llm") ||
			strings.Contains(evidenceLower, "ai_agent") ||
			strings.Contains(evidenceLower, "logic_semantic") ||
			strings.Contains(evidenceLower, "business_chain") ||
			strings.Contains(metaLower, `"evidence_recovery"`)
		if !hasAIMarker {
			switch {
			case scanner == "sink_discovery" || scanner == "baseline_regression_seed" || scanner == "rule" || scanner == "regex" || scanner == "candidate" || strings.HasPrefix(scanner, "rule:"):
				isLowTierHeuristic = true
			case isExternalToolScanner(scanner) && normalizeAgentVerificationStatus(f.VerificationStatus) != "not_required":
				isLowTierHeuristic = true
			}
		}
	}
	if isLowTierHeuristic {
		return 1
	}
	return 2
}

func mergeEvidenceJSON(base, incoming string) string {
	base, incoming = strings.TrimSpace(base), strings.TrimSpace(incoming)
	if base == "" {
		return slimRawEvidenceJSON(incoming)
	}
	if incoming == "" || incoming == base {
		return slimRawEvidenceJSON(base)
	}
	var left, right map[string]interface{}
	if json.Unmarshal([]byte(base), &left) != nil || json.Unmarshal([]byte(incoming), &right) != nil {
		if len(incoming) > len(base) {
			return incoming
		}
		return base
	}
	result := evidenceMapWithoutSources(left)
	sources := deduplicateEvidenceSources(append(evidenceSourceEntries(left), evidenceSourceEntries(right)...))
	if len(sources) > 0 {
		result["evidence_sources"] = sources
	}
	scanners := append(EvidenceScannersFromJSON(base), EvidenceScannersFromJSON(incoming)...)
	resultJSON, err := json.Marshal(result)
	if err != nil {
		return slimRawEvidenceJSON(base)
	}
	return withEvidenceScanners(string(resultJSON), scanners)
}

func shouldStripEvidenceRawOutput(source map[string]interface{}) bool {
	if ft, _ := source["finding_type"].(string); strings.EqualFold(strings.TrimSpace(ft), "dependency") {
		return true
	}
	if rawOut, ok := source["raw_output"].(string); ok && len(rawOut) > 2048 {
		return true
	}
	return false
}

func slimRawEvidenceJSON(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || !strings.Contains(raw, "raw_output") {
		return raw
	}
	var payload map[string]interface{}
	if json.Unmarshal([]byte(raw), &payload) != nil {
		return raw
	}
	changed := false
	if _, hasRaw := payload["raw_output"]; hasRaw && shouldStripEvidenceRawOutput(payload) {
		delete(payload, "raw_output")
		changed = true
	}
	if existing, ok := payload["evidence_sources"].([]interface{}); ok {
		cleaned := make([]interface{}, 0, len(existing))
		for _, item := range existing {
			if child, ok := item.(map[string]interface{}); ok {
				if _, hasRaw := child["raw_output"]; hasRaw && shouldStripEvidenceRawOutput(child) {
					changed = true
				}
				cleaned = append(cleaned, evidenceMapWithoutSources(child))
			} else {
				cleaned = append(cleaned, item)
			}
		}
		if changed {
			payload["evidence_sources"] = deduplicateEvidenceSources(cleaned)
		}
	}
	if !changed {
		return raw
	}
	out, err := json.Marshal(payload)
	if err != nil {
		return raw
	}
	return string(out)
}

func evidenceMapWithoutSources(source map[string]interface{}) map[string]interface{} {
	stripRaw := shouldStripEvidenceRawOutput(source)
	result := make(map[string]interface{}, len(source))
	for key, value := range source {
		if key == "evidence_sources" {
			continue
		}
		if key == "raw_output" && stripRaw {
			continue
		}
		result[key] = value
	}
	return result
}

func evidenceSourceEntries(source map[string]interface{}) []interface{} {
	entries := []interface{}{evidenceMapWithoutSources(source)}
	if existing, ok := source["evidence_sources"].([]interface{}); ok {
		for _, item := range existing {
			if child, ok := item.(map[string]interface{}); ok {
				entries = append(entries, evidenceMapWithoutSources(child))
			} else {
				entries = append(entries, item)
			}
		}
	}
	return entries
}

func deduplicateEvidenceSources(values []interface{}) []interface{} {
	result := make([]interface{}, 0, len(values))
	seen := map[string]bool{}
	for _, value := range values {
		raw, err := json.Marshal(value)
		if err != nil || seen[string(raw)] {
			continue
		}
		seen[string(raw)] = true
		result = append(result, value)
	}
	return result
}

// EvidenceScannersFromJSON returns the durable scanner provenance attached to
// a finding, including provenance nested by repeated merge operations.
func EvidenceScannersFromJSON(raw string) []string {
	var payload map[string]interface{}
	if json.Unmarshal([]byte(strings.TrimSpace(raw)), &payload) != nil {
		return nil
	}
	seen := map[string]bool{}
	var collect func(map[string]interface{})
	collect = func(item map[string]interface{}) {
		for _, key := range []string{"tool", "scanner"} {
			if value, ok := item[key].(string); ok && strings.TrimSpace(value) != "" && value != "verified_merged" {
				seen[strings.TrimSpace(value)] = true
			}
		}
		if values, ok := item["evidence_scanners"].([]interface{}); ok {
			for _, value := range values {
				if name, ok := value.(string); ok && strings.TrimSpace(name) != "" && name != "verified_merged" {
					seen[strings.TrimSpace(name)] = true
				}
			}
		}
		if sources, ok := item["evidence_sources"].([]interface{}); ok {
			for _, source := range sources {
				if child, ok := source.(map[string]interface{}); ok {
					collect(child)
				}
			}
		}
	}
	collect(payload)
	return sortedMapKeys(seen, 0)
}

func withEvidenceScanners(raw string, scanners []string) string {
	raw = slimRawEvidenceJSON(raw)
	payload := map[string]interface{}{}
	_ = json.Unmarshal([]byte(strings.TrimSpace(raw)), &payload)
	seen := map[string]bool{}
	for _, scanner := range append(EvidenceScannersFromJSON(raw), scanners...) {
		scanner = strings.TrimSpace(scanner)
		if scanner != "" && scanner != "verified_merged" {
			seen[scanner] = true
		}
	}
	if len(seen) == 0 {
		return raw
	}
	payload["evidence_scanners"] = sortedMapKeys(seen, 0)
	result, err := json.Marshal(payload)
	if err != nil {
		return raw
	}
	return string(result)
}

func verificationRank(status string) int {
	switch normalizeAgentVerificationStatus(status) {
	case "rejected":
		return 5
	case "confirmed":
		return 4
	case "not_required":
		return 3
	case "needs_review":
		return 2
	case "unverified":
		return 1
	default:
		return 0
	}
}

func chainNodeCount(raw string) int {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "null" {
		return 0
	}
	var nodes []json.RawMessage
	if err := json.Unmarshal([]byte(raw), &nodes); err != nil {
		return 0
	}
	return len(nodes)
}

func strongerFindingStatus(base, incoming string) string {
	base = normalizeAgentFindingStatus(base)
	incoming = normalizeAgentFindingStatus(incoming)
	if findingStatusRank(incoming) > findingStatusRank(base) {
		return incoming
	}
	return base
}

func findingStatusRank(status string) int {
	switch normalizeAgentFindingStatus(status) {
	case "false_positive":
		return 5
	case "confirmed":
		return 4
	case "fixed":
		return 3
	case "ignored":
		return 2
	case "open":
		return 1
	default:
		return 0
	}
}

func statusWithVerification(status, verificationStatus string) string {
	status = normalizeAgentFindingStatus(status)
	switch normalizeAgentVerificationStatus(verificationStatus) {
	case "rejected":
		return "false_positive"
	case "confirmed":
		if status == "" || status == "open" || status == "false_positive" {
			return "confirmed"
		}
	case "needs_review", "unverified":
		// A review-only result is not a formal vulnerability even if an earlier
		// stage left Status=confirmed. Keep both persisted fields consistent.
		if status == "confirmed" {
			return "open"
		}
	}
	if status == "" {
		return "open"
	}
	return status
}

func findingTaxonomy(finding models.Finding) (string, string) {
	if findingHasExactCWE(finding, "862", "863", "284") {
		evidenceText := strings.ToLower(strings.Join([]string{
			finding.Title,
			finding.Category,
			finding.Dimension,
			finding.VulnerabilityType,
			finding.Description,
			finding.DataFlow,
			finding.EvidenceJSON,
			finding.CodeSnippet,
			finding.FunctionCode,
			finding.POC,
			finding.Suggestion,
		}, " "))
		for _, kw := range []string{"object_ownership", "idor", "bola", "对象级", "水平越权", "越权访问"} {
			if strings.Contains(evidenceText, kw) {
				return "class:object_authorization", "对象级授权缺失（IDOR/BOLA）"
			}
		}
	}
	// A structured CWE is stronger evidence than model-generated prose. The
	// previous mixed switch evaluated title text first, so CWE-1004 accompanied
	// by an XSS narrative became class:xss and CWE-798 accompanied by an access
	// control narrative became class:authorization. Both were then evaluated by
	// the wrong evidence contract and rejected despite exact local evidence.
	if key, label := findingExactCWETaxonomy(finding); key != "" {
		return key, label
	}
	// When an explicit valid CWE-\d+ is present and did not match the exact CWE
	// taxonomy table above, derive the taxonomy strictly from the CWE ID rather
	// than letting free-text keywords ("token", "password", "samesite", "xss")
	// override it into an unrelated class.
	if match := findingCWEIDPattern.FindStringSubmatch(finding.CWE); len(match) > 1 {
		canonicalCWE := "CWE-" + match[1]
		label := firstNonEmpty(ai.LocalizedCWEIdentity(canonicalCWE, "zh-CN"), canonicalCWE)
		return "cwe:" + strings.ToLower(canonicalCWE), label
	}
	identityText := strings.ToLower(strings.Join([]string{
		finding.Title,
		finding.Category,
		finding.VulnerabilityType,
	}, " "))
	if textContainsAny(identityText, "随机数安全性不足", "不安全的随机数", "弱随机数", "随机数熵值不足", "weak random", "weak_random", "weak_randomness", "predictable random", "insufficient entropy") {
		return "class:weak_random", "随机数安全性不足"
	}
	text := strings.ToLower(strings.Join([]string{
		finding.Title,
		finding.Category,
		finding.Dimension,
		finding.VulnerabilityType,
		finding.Description,
		finding.DataFlow,
		finding.CWE,
	}, " "))

	switch {
	case findingHasExactCWE(finding, "89") || strings.Contains(text, "sql injection") || strings.Contains(text, "sql 注入") || strings.Contains(text, "sql注入"):
		return "class:sql_injection", "SQL 注入"
	case findingHasExactCWE(finding, "94") || strings.Contains(text, "code injection") || strings.Contains(text, "eval injection") || strings.Contains(text, "代码注入") || strings.Contains(text, "动态代码求值注入"):
		return "class:code_injection", "代码注入"
	case findingHasExactCWE(finding, "78") || strings.Contains(text, "command injection") || strings.Contains(text, "os command injection") || strings.Contains(text, "命令注入") || strings.Contains(text, "命令执行"):
		return "class:command_injection", "命令注入"
	case findingHasExactCWE(finding, "611") || strings.Contains(text, "xml external entity") || strings.Contains(text, "xxe") || strings.Contains(text, "外部实体"):
		return "class:xxe", "XML 外部实体注入（XXE）"
	case findingHasExactCWE(finding, "79") || strings.Contains(text, "xss") || strings.Contains(text, "cross-site scripting") || strings.Contains(text, "跨站"):
		return "class:xss", "跨站脚本 XSS"
	case findingHasExactCWE(finding, "918") || strings.Contains(text, "ssrf") || strings.Contains(text, "server-side request forgery") || strings.Contains(text, "服务端请求伪造"):
		return "class:ssrf", "服务端请求伪造（SSRF）"
	case findingHasExactCWE(finding, "352") || strings.Contains(text, "csrf") || strings.Contains(text, "cross-site request forgery") || strings.Contains(text, "跨站请求伪造"):
		return "class:csrf", "跨站请求伪造（CSRF）"
	case findingHasExactCWE(finding, "1336") || strings.Contains(text, "server-side template injection") || strings.Contains(text, "template injection") || strings.Contains(text, "ssti") || strings.Contains(text, "模板注入"):
		return "class:template_injection", "服务端模板注入（SSTI）"
	case findingHasExactCWE(finding, "943") || strings.Contains(text, "nosql injection") || strings.Contains(text, "nosql 注入"):
		return "class:nosql_injection", "NoSQL 注入"
	case findingHasExactCWE(finding, "90") || strings.Contains(text, "ldap injection") || strings.Contains(text, "ldap 注入"):
		return "class:ldap_injection", "LDAP 注入"
	case findingHasExactCWE(finding, "643") || strings.Contains(text, "xpath injection") || strings.Contains(text, "xpath 注入"):
		return "class:xpath_injection", "XPath 注入"
	case findingHasExactCWE(finding, "93", "113") || strings.Contains(text, "crlf injection") || strings.Contains(text, "http response splitting") || strings.Contains(text, "header injection") || strings.Contains(text, "响应拆分") || strings.Contains(text, "crlf 注入"):
		return "class:response_splitting", "HTTP 响应拆分（CRLF 注入）"
	case findingHasExactCWE(finding, "117") || strings.Contains(text, "log injection") || strings.Contains(text, "log forging") || strings.Contains(text, "日志注入") || strings.Contains(text, "日志伪造"):
		return "class:log_injection", "日志注入"
	case findingHasExactCWE(finding, "434") || strings.Contains(text, "unrestricted upload") || strings.Contains(text, "unsafe file upload") || strings.Contains(text, "file upload") || strings.Contains(text, "文件上传") || strings.Contains(text, "上传文件"):
		return "class:file_upload", "危险文件上传限制不当"
	case findingHasExactCWE(finding, "22", "23", "36") || strings.Contains(text, "path traversal") || strings.Contains(text, "directory traversal") || strings.Contains(text, "路径遍历") || strings.Contains(text, "路径穿越"):
		return "class:path_traversal", "路径穿越"
	case findingHasExactCWE(finding, "601") || strings.Contains(text, "open redirect") || strings.Contains(text, "开放重定向"):
		return "class:open_redirect", "开放重定向"
	case strings.Contains(text, "idor") || strings.Contains(text, "bola") || strings.Contains(text, "对象级授权") || strings.Contains(text, "object_ownership") || strings.Contains(text, "对象级") || strings.Contains(text, "水平越权") || strings.Contains(text, "越权访问"):
		return "class:object_authorization", "对象级授权缺失（IDOR/BOLA）"
	case strings.Contains(text, "角色或权限字段越权修改") || strings.Contains(text, "role escalation") || strings.Contains(text, "permission modification"):
		return "class:role_escalation", "角色或权限字段越权修改"
	case strings.Contains(text, "关键功能缺少权限校验") || strings.Contains(text, "function-level authorization"):
		return "class:function_authorization", "关键功能缺少权限校验"
	case findingHasExactCWE(finding, "862", "863", "639") || strings.Contains(text, "broken access control") || strings.Contains(text, "missing authorization") || strings.Contains(text, "improper authorization") || strings.Contains(text, "authorization bypass") || strings.Contains(text, "越权") || strings.Contains(text, "权限校验") || strings.Contains(text, "访问控制") || strings.Contains(text, "缺少授权") || strings.Contains(text, "修复授权"):
		return "class:authorization", "访问控制缺陷"
	case findingHasExactCWE(finding, "287", "306") || strings.Contains(text, "authentication bypass") || strings.Contains(text, "missing authentication") || strings.Contains(text, "improper authentication") || strings.Contains(text, "身份认证") || strings.Contains(text, "认证绕过"):
		return "class:authentication", "身份认证缺陷"
	case findingHasExactCWE(finding, "521") || strings.Contains(text, "weak password") || strings.Contains(text, "password policy") || strings.Contains(text, "密码强度") || strings.Contains(text, "弱口令策略"):
		return "class:weak_password", "密码强度要求不足"
	case findingHasExactCWE(finding, "295") || strings.Contains(text, "certificate validation") || strings.Contains(text, "certificate verification") || strings.Contains(text, "证书验证"):
		return "class:certificate_validation", "证书验证不当"
	case findingHasExactCWE(finding, "312", "319") || strings.Contains(text, "cleartext storage") || strings.Contains(text, "cleartext transmission") || strings.Contains(text, "plaintext storage") || strings.Contains(text, "plaintext transmission") || strings.Contains(text, "明文存储") || strings.Contains(text, "明文传输"):
		return "class:cleartext_exposure", "敏感信息明文存储或传输"
	case findingHasExactCWE(finding, "209", "215") || strings.Contains(text, "error message information") || strings.Contains(text, "debug information") || strings.Contains(text, "stack trace exposure") || strings.Contains(text, "错误消息泄露") || strings.Contains(text, "调试信息泄露"):
		return "class:information_exposure", "敏感信息泄露"
	case findingHasExactCWE(finding, "614", "1004", "1275") || strings.Contains(text, "insecure cookie") || strings.Contains(text, "missing httponly") || strings.Contains(text, "missing secure flag") || strings.Contains(text, "samesite") || strings.Contains(text, "cookie 安全"):
		return "class:cookie_security", "Cookie 安全属性配置不当"
	case findingHasExactCWE(finding, "942") || strings.Contains(text, "permissive cors") || strings.Contains(text, "cors misconfiguration") || strings.Contains(text, "cross-origin resource sharing") || strings.Contains(text, "跨域资源共享"):
		return "class:cors", "跨域资源共享配置过宽（CORS）"
	case findingHasExactCWE(finding, "841") || strings.Contains(text, "workflow bypass") || strings.Contains(text, "业务流程状态跳转") || strings.Contains(text, "行为工作流"):
		return "class:workflow", "业务流程状态跳转校验缺失"
	case findingHasExactCWE(finding, "837") || strings.Contains(text, "single-use") || strings.Contains(text, "单次业务操作") || strings.Contains(text, "重复执行"):
		return "class:single_use", "单次业务操作可被重复执行"
	case strings.Contains(text, "客户端可控金额") || strings.Contains(text, "price tampering") || strings.Contains(text, "amount tampering"):
		return "class:price_tampering", "客户端可控金额或价格篡改"
	case findingHasExactCWE(finding, "362", "367") || strings.Contains(text, "race condition") || strings.Contains(text, "toctou") || strings.Contains(text, "竞态条件"):
		return "class:race_condition", "竞态条件"
	case findingHasExactCWE(finding, "400", "770", "1333") || strings.Contains(text, "resource consumption") || strings.Contains(text, "missing rate limit") || strings.Contains(text, "rate limiting") || strings.Contains(text, "regular expression denial") || strings.Contains(text, "redos") || strings.Contains(text, "资源消耗") || strings.Contains(text, "速率限制") || strings.Contains(text, "正则表达式拒绝服务"):
		return "class:resource_exhaustion", "资源耗尽型拒绝服务"
	case findingHasExactCWE(finding, "330", "331", "338") || strings.Contains(text, "insufficiently random") || strings.Contains(text, "predictable random") || strings.Contains(text, "weak random") || strings.Contains(text, "insufficient entropy") || strings.Contains(text, "随机数") || strings.Contains(text, "熵值不足"):
		return "class:weak_random", "随机数安全性不足"
	case findingHasExactCWE(finding, "384") || strings.Contains(text, "session fixation") || strings.Contains(text, "会话固定"):
		return "class:session_fixation", "会话固定"
	case findingHasExactCWE(finding, "16") || strings.Contains(text, "security misconfiguration") || strings.Contains(text, "insecure configuration") || strings.Contains(text, "debug mode enabled") || strings.Contains(text, "安全配置不当") || strings.Contains(text, "调试模式启用"):
		return "class:security_configuration", "安全配置不当"
	case findingHasExactCWE(finding, "20") || strings.Contains(text, "improper input validation") || strings.Contains(text, "insufficient input validation") || strings.Contains(text, "输入验证不当"):
		return "class:input_validation", "输入验证不当"
	case findingHasExactCWE(finding, "321"):
		return "class:hardcoded_crypto_key", "使用硬编码加密密钥"
	case findingHasExactCWE(finding, "325", "326", "327", "328", "329", "780") || strings.Contains(text, "cryptographic") || strings.Contains(text, "crypto") || strings.Contains(text, "weak cipher") || strings.Contains(text, "md5") || strings.Contains(text, "sha1") || strings.Contains(text, "sha1withdsa") || strings.Contains(text, "oaep") || strings.Contains(text, "弱加密") || strings.Contains(text, "不安全的加密") || strings.Contains(text, "密码学风险"):
		return "class:cryptography", "弱加密/密码学风险"
	case findingHasExactCWE(finding, "798") || strings.Contains(text, "hard-coded credential") || strings.Contains(text, "hardcoded credential") || strings.Contains(text, "secret exposure") || strings.Contains(text, "secret") || strings.Contains(text, "token") || strings.Contains(text, "password") || strings.Contains(text, "credential") || strings.Contains(text, "敏感信息泄露") || strings.Contains(text, "硬编码凭据") || strings.Contains(text, "密钥") || strings.Contains(text, "密码"):
		return "class:secret_exposure", "敏感信息泄露"
	case findingHasExactCWE(finding, "502") || strings.Contains(text, "deserial") || strings.Contains(text, "反序列化"):
		return "class:deserialization", "反序列化风险"
	case findingHasExactCWE(finding, "915") || strings.Contains(text, "mass assignment") || strings.Contains(text, "批量赋值"):
		return "class:mass_assignment", "批量赋值"
	}

	if cwe := strings.ToUpper(strings.TrimSpace(finding.CWE)); cwe != "" {
		return "cwe:" + strings.ToLower(cwe), cwe
	}
	category := strings.TrimSpace(finding.Category)
	if category != "" && !isToolCategory(category) && !ai.IsGenericFindingIdentity(category) {
		return "category:" + normalizeFindingText(category), category
	}
	title := strings.TrimSpace(stripToolTitle(finding.Title))
	if title != "" && !ai.IsGenericFindingIdentity(title) {
		return "title:" + normalizeFindingText(title), title
	}
	return "", ""
}

func ensureDeterministicWeakRandomCWE(finding models.Finding) models.Finding {
	if strings.TrimSpace(finding.CWE) != "" {
		return finding
	}
	switch ToolFindingTypeFromEvidence(finding.EvidenceJSON) {
	case "dependency", "misconfiguration", "license":
		return finding
	}
	identity := strings.ToLower(strings.Join([]string{finding.Title, finding.Category, finding.VulnerabilityType}, " "))
	if textContainsAny(identity, "随机数安全性不足", "不安全的随机数", "弱随机数", "随机数熵值不足", "weak random", "weak_random", "weak_randomness", "predictable random", "insufficient entropy") {
		finding.CWE = "CWE-338"
		return finding
	}
	if key, _ := findingTaxonomy(finding); key == "class:weak_random" || key == "class:weak_randomness" {
		finding.CWE = "CWE-338"
	}
	return finding
}

func findingExactCWETaxonomy(finding models.Finding) (string, string) {
	switch {
	case findingHasExactCWE(finding, "89"):
		return "class:sql_injection", "SQL 注入"
	case findingHasExactCWE(finding, "94"):
		return "class:code_injection", "代码注入"
	case findingHasExactCWE(finding, "78"):
		return "class:command_injection", "命令注入"
	case findingHasExactCWE(finding, "611"):
		return "class:xxe", "XML 外部实体注入（XXE）"
	case findingHasExactCWE(finding, "79"):
		return "class:xss", "跨站脚本 XSS"
	case findingHasExactCWE(finding, "918"):
		return "class:ssrf", "服务端请求伪造（SSRF）"
	case findingHasExactCWE(finding, "352"):
		return "class:csrf", "跨站请求伪造（CSRF）"
	case findingHasExactCWE(finding, "1336"):
		return "class:template_injection", "服务端模板注入（SSTI）"
	case findingHasExactCWE(finding, "943"):
		return "class:nosql_injection", "NoSQL 注入"
	case findingHasExactCWE(finding, "90"):
		return "class:ldap_injection", "LDAP 注入"
	case findingHasExactCWE(finding, "643"):
		return "class:xpath_injection", "XPath 注入"
	case findingHasExactCWE(finding, "93", "113"):
		return "class:response_splitting", "HTTP 响应拆分（CRLF 注入）"
	case findingHasExactCWE(finding, "117"):
		return "class:log_injection", "日志注入"
	case findingHasExactCWE(finding, "434"):
		return "class:file_upload", "危险文件上传限制不当"
	case findingHasExactCWE(finding, "22", "23", "36"):
		return "class:path_traversal", "路径穿越"
	case findingHasExactCWE(finding, "601"):
		return "class:open_redirect", "开放重定向"
	case findingHasExactCWE(finding, "639"):
		return "class:object_authorization", "对象级授权缺失（IDOR/BOLA）"
	case findingHasExactCWE(finding, "269", "284", "285", "862", "863"):
		return "class:authorization", "访问控制缺陷"
	case findingHasExactCWE(finding, "287", "306"):
		return "class:authentication", "身份认证缺陷"
	case findingHasExactCWE(finding, "521"):
		return "class:weak_password", "密码强度要求不足"
	case findingHasExactCWE(finding, "295"):
		return "class:certificate_validation", "证书验证不当"
	case findingHasExactCWE(finding, "312", "319"):
		return "class:cleartext_exposure", "敏感信息明文存储或传输"
	case findingHasExactCWE(finding, "613", "620", "640"):
		return "class:credential_lifecycle", "会话与凭证生命周期控制不当"
	case findingHasExactCWE(finding, "203", "204"):
		return "class:user_enumeration", "可观测响应差异导致账户枚举"
	case findingHasExactCWE(finding, "200", "359"):
		return "class:information_exposure", "未授权敏感配置或信息暴露"
	case findingHasExactCWE(finding, "209", "215"):
		return "class:information_exposure", "敏感信息泄露"
	case findingHasExactCWE(finding, "460", "476", "754", "755"):
		return "class:improper_exception_handling", "异常清理或空值解引用处理不当"
	case findingHasExactCWE(finding, "829", "494"):
		return "class:supply_chain_untrusted_inclusion", "不可信外部组件或工作流引用风险"
	case findingHasExactCWE(finding, "1104", "1395"):
		return "class:vulnerable_dependency", "第三方依赖组件安全风险"
	case findingHasExactCWE(finding, "614", "1004", "1275"):
		return "class:cookie_security", "Cookie 安全属性配置不当"
	case findingHasExactCWE(finding, "942"):
		return "class:cors", "跨域资源共享配置过宽（CORS）"
	case findingHasExactCWE(finding, "840"):
		titleCat := strings.ToLower(strings.Join([]string{finding.Title, finding.Category, finding.VulnerabilityType}, " "))
		if strings.Contains(titleCat, "客户端可控金额") || strings.Contains(titleCat, "价格篡改") ||
			strings.Contains(titleCat, "金额篡改") || strings.Contains(titleCat, "price tampering") ||
			strings.Contains(titleCat, "amount tampering") {
			return "class:price_tampering", "客户端可控金额或价格篡改"
		}
		return "class:business_logic", "业务逻辑与金额完整性校验缺陷"
	case findingHasExactCWE(finding, "841"):
		return "class:workflow", "业务流程状态跳转校验缺失"
	case findingHasExactCWE(finding, "837"):
		return "class:single_use", "单次业务操作可被重复执行"
	case findingHasExactCWE(finding, "662"):
		return "class:concurrency_sync", "并发同步与事务边界控制不当"
	case findingHasExactCWE(finding, "799"):
		return "class:interaction_frequency", "业务操作频率与幂等控制不当"
	case findingHasExactCWE(finding, "472", "602"):
		return "class:client_controlled_parameter", "客户端可控安全关键参数"
	case findingHasExactCWE(finding, "362", "367"):
		return "class:race_condition", "竞态条件"
	case findingHasExactCWE(finding, "400", "770", "1333"):
		return "class:resource_exhaustion", "资源耗尽型拒绝服务"
	case findingHasExactCWE(finding, "330", "331", "338"):
		return "class:weak_random", "随机数安全性不足"
	case findingHasExactCWE(finding, "384"):
		return "class:session_fixation", "会话固定"
	case findingHasExactCWE(finding, "16"):
		return "class:security_configuration", "安全配置不当"
	case findingHasExactCWE(finding, "20"):
		return "class:input_validation", "输入验证不当"
	case findingHasExactCWE(finding, "321"):
		return "class:hardcoded_crypto_key", "使用硬编码加密密钥"
	case findingHasExactCWE(finding, "325", "326", "327", "328", "329", "759", "760", "780", "916"):
		return "class:cryptography", "弱加密/密码学风险"
	case findingHasExactCWE(finding, "259", "522", "532", "798"):
		return "class:secret_exposure", "敏感信息泄露"
	case findingHasExactCWE(finding, "502"):
		return "class:deserialization", "反序列化风险"
	case findingHasExactCWE(finding, "915"):
		return "class:mass_assignment", "批量赋值"
	default:
		return "", ""
	}
}

func findingIssueKey(finding models.Finding) string {
	key, _ := findingTaxonomy(finding)
	return strings.Join([]string{
		normalizeRelativePath(finding.FilePath),
		fmt.Sprintf("%d", finding.LineNumber),
		key,
		normalizeFindingText(finding.Title),
	}, "|")
}

func findingLocationKey(finding models.Finding) string {
	pathValue := strings.TrimSpace(normalizeRelativePath(finding.FilePath))
	if pathValue == "" {
		return ""
	}
	if finding.LineNumber > 0 {
		return fmt.Sprintf("%s:%d", pathValue, finding.LineNumber)
	}
	return pathValue
}

func findingDetailedLocationKey(finding models.Finding) string {
	pathValue := strings.TrimSpace(normalizeRelativePath(finding.FilePath))
	if pathValue == "" {
		return ""
	}
	if finding.LineNumber > 0 {
		if finding.EndLine > finding.LineNumber {
			return fmt.Sprintf("%s:%d-%d", pathValue, finding.LineNumber, finding.EndLine)
		}
		return fmt.Sprintf("%s:%d", pathValue, finding.LineNumber)
	}
	return pathValue
}

func withDependencyMergeLocations(raw string, group *findingMergeGroup) string {
	if group == nil {
		return raw
	}
	payload := map[string]interface{}{}
	if json.Unmarshal([]byte(strings.TrimSpace(raw)), &payload) != nil {
		return raw
	}
	locations := sortedMapKeys(group.detailedLocations, 0)
	if len(locations) == 0 {
		locations = sortedMapKeys(group.locations, 0)
	}
	manifests := sortedMapKeys(group.manifests, 0)
	versions := sortedMapKeys(group.versions, 0)
	if len(locations) > 0 {
		payload["affected_locations"] = locations
	}
	if len(manifests) > 0 {
		payload["manifest_paths"] = manifests
	}
	if len(versions) > 0 {
		payload["installed_versions"] = versions
	}
	out, err := json.Marshal(payload)
	if err != nil {
		return raw
	}
	return string(out)
}

func findingMergeDisplayCount(group *findingMergeGroup) int {
	if group == nil {
		return 0
	}
	if len(group.locations) > 0 {
		return len(group.locations)
	}
	return group.count
}

func mergedFindingStatus(statuses map[string]int, total int) string {
	if len(statuses) == 0 {
		return "open"
	}
	if statuses["open"] > 0 {
		return "open"
	}
	if statuses["confirmed"] > 0 {
		return "confirmed"
	}
	if total > 0 && statuses["fixed"] == total {
		return "fixed"
	}
	if statuses["false_positive"] > 0 {
		return "false_positive"
	}
	if statuses["ignored"] > 0 {
		return "ignored"
	}
	return "open"
}

func cleanScanMergeTitle(title, label string) string {
	title = strings.TrimSpace(title)
	if title == "" {
		return strings.TrimSpace(label)
	}
	if strings.Contains(title, "归并") || strings.Contains(strings.ToLower(title), "merged") {
		return firstNonEmpty(label, title)
	}
	return title
}

func cleanSingleScanMergeText(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	replacements := []string{
		"已按漏洞类型和位置归并 1 处命中。",
		"已按漏洞类型和位置归并 1 处命中",
		"已通过验证流程归并 1 处命中，按同类漏洞合并为当前问题。",
		"已通过验证流程归并 1 处命中，按同类漏洞合并为当前问题",
	}
	for _, old := range replacements {
		value = strings.ReplaceAll(value, old, "")
	}
	value = strings.ReplaceAll(value, "归并位置：", "影响位置：")
	return strings.TrimSpace(value)
}

func findingReviewSignature(finding models.Finding) string {
	signatures := findingReviewSignatures(finding)
	if len(signatures) == 0 {
		return ""
	}
	return signatures[0]
}

func findingReviewSignatures(finding models.Finding) []string {
	key, _ := findingTaxonomy(finding)
	if strings.TrimSpace(key) == "" {
		key = findingIssueKey(finding)
	}
	if key == "" {
		return nil
	}
	cwe := normalizeFindingText(finding.CWE)
	path := strings.ToLower(strings.TrimSpace(normalizeRelativePath(finding.FilePath)))
	addCWE := func(parts []string) []string {
		if cwe != "" {
			parts = append(parts, "cwe:"+cwe)
		}
		return parts
	}
	seen := map[string]bool{}
	result := make([]string, 0, 4)
	add := func(parts []string) {
		signature := strings.Join(addCWE(parts), "|")
		if signature != "" && !seen[signature] {
			seen[signature] = true
			result = append(result, signature)
		}
	}
	if fingerprint := strings.TrimSpace(finding.Fingerprint); fingerprint != "" {
		add([]string{"fingerprint:" + fingerprint})
	}
	if path != "" && finding.LineNumber > 0 {
		add([]string{key, "loc:" + fmt.Sprintf("%s:%d", path, finding.LineNumber)})
	}
	if path != "" {
		add([]string{key, "file:" + path})
	}
	if path == "" {
		global := normalizeFindingText(firstNonEmpty(finding.Title, finding.Category, finding.Scanner))
		if global != "" {
			add([]string{key, "global:" + global})
		}
	}
	return result
}

func normalizeFindingText(value string) string {
	value = strings.ToLower(strings.TrimSpace(stripToolTitle(value)))
	value = findingNormalizePattern.ReplaceAllString(value, "_")
	return strings.Trim(value, "_")
}

func stripToolTitle(value string) string {
	value = strings.TrimSpace(value)
	if strings.HasPrefix(value, "[") {
		if idx := strings.Index(value, "]"); idx >= 0 && idx+1 < len(value) {
			value = strings.TrimSpace(value[idx+1:])
		}
	}
	value = strings.TrimPrefix(value, "rule:")
	return strings.TrimSpace(value)
}

func isToolCategory(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "semgrep", "joern", "bandit", "gitleaks", "trufflehog", "trivy", "osv-scanner", "npm-audit", "pip-audit", "gosec", "ai_llm", "rule", "regex":
		return true
	default:
		return false
	}
}

func prependMergeSummary(description string, group *findingMergeGroup) string {
	summary := fmt.Sprintf("已通过验证流程归并 %d 处命中，按同类漏洞合并为当前问题。", findingMergeDisplayCount(group))
	locations := sortedMapKeys(group.locations, 8)
	if len(locations) > 0 {
		summary += "\n影响位置：" + strings.Join(locations, "；")
	}
	scanners := sortedMapKeys(group.scanners, 6)
	if len(scanners) > 0 {
		summary += "\n证据来源：" + strings.Join(scanners, "、")
	}
	return appendTextBlock(summary, description)
}

func mergeEvidenceBlock(group *findingMergeGroup) string {
	locations := sortedMapKeys(group.locations, 12)
	if len(locations) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("影响位置：")
	for _, location := range locations {
		b.WriteString("\n- " + location)
	}
	return b.String()
}

func sortedMapKeys(values map[string]bool, limit int) []string {
	keys := make([]string, 0, len(values))
	for value := range values {
		if strings.TrimSpace(value) != "" {
			keys = append(keys, value)
		}
	}
	sort.Strings(keys)
	if limit > 0 && len(keys) > limit {
		keys = append(keys[:limit], fmt.Sprintf("等 %d 项", len(keys)))
	}
	return keys
}

func appendTextBlock(base, extra string) string {
	base = strings.TrimSpace(base)
	extra = strings.TrimSpace(extra)
	if extra == "" {
		return base
	}
	if base == "" {
		return extra
	}
	if strings.Contains(base, extra) {
		return base
	}
	return base + "\n\n" + extra
}

func scanSeverityRank(severity string) int {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "critical":
		return 5
	case "high":
		return 4
	case "medium":
		return 3
	case "low":
		return 2
	default:
		return 1
	}
}
