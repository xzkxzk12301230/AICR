package ai

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strings"
)

func parseSingleFinding(resp string) (FindingInput, bool) {
	jsonStr := extractJSON(resp)
	if jsonStr == "" {
		return FindingInput{}, false
	}
	var findings []FindingInput
	if err := json.Unmarshal([]byte(jsonStr), &findings); err == nil && len(findings) > 0 {
		return findings[0], true
	}
	var wrapped struct {
		Finding  FindingInput   `json:"finding"`
		Findings []FindingInput `json:"findings"`
	}
	if err := json.Unmarshal([]byte(jsonStr), &wrapped); err == nil {
		if findingHasContent(wrapped.Finding) {
			return wrapped.Finding, true
		}
		if len(wrapped.Findings) > 0 {
			return wrapped.Findings[0], true
		}
	}
	var finding FindingInput
	if err := json.Unmarshal([]byte(jsonStr), &finding); err == nil && findingHasContent(finding) {
		return finding, true
	}
	return FindingInput{}, false
}

func parseValidatedFindings(ctx context.Context, llm LLMAdapter, messages []Message, raw string, input AgentInput) []FindingInput {
	findings, ok := parseFindingsWithStatus(raw)
	if ok && len(findings) == 0 {
		return nil
	}
	if !ok {
		if strings.TrimSpace(extractJSON(raw)) != "" {
			return repairFindingInputs(ctx, llm, messages, raw, input, []string{"response JSON did not match the expected findings array schema"})
		}
		return nil
	}
	if len(input.Findings) > 0 {
		for i := range findings {
			if base, matched := matchBaseCandidateForHydration(input.Findings, findings[i]); matched {
				findings[i] = hydrateImmutableCandidateSource(base, findings[i])
			}
		}
	}
	normalized, validationErrors := validateFindingInputs(findings, input)
	if len(validationErrors) == 0 {
		return normalized
	}
	// Keep valid items from a mixed batch without spending a second full-size
	// request to rewrite the entire response. Whole-batch repair is costly and
	// providers can omit or relocate findings that already passed validation.
	// Analyzer reconciliation keeps omitted seed candidates reviewable; an
	// invalid scanner-only discovery should remain withheld by the contract.
	if len(normalized) > 0 {
		return normalized
	}
	repaired := repairFindingInputs(ctx, llm, messages, raw, input, validationErrors)
	if len(repaired) > 0 {
		return repaired
	}
	// A malformed item must not downgrade every otherwise valid confirmation in
	// the same analyzer batch. Revalidate each item and only downgrade the items
	// which actually failed the evidence contract.
	perItem := make([]FindingInput, 0, len(normalized))
	for _, finding := range findings {
		items, itemErrors := validateFindingInputs([]FindingInput{finding}, input)
		for i := range items {
			if len(itemErrors) > 0 && normalizeVerificationStatus(items[i].VerificationStatus) == "confirmed" {
				items[i].VerificationStatus = "needs_review"
				items[i].Status = "open"
				items[i].VerificationReason = "发现结果未通过 AICR 验证约束。"
			}
			perItem = append(perItem, items[i])
		}
	}
	return perItem
}

func parseSingleValidatedFinding(ctx context.Context, llm LLMAdapter, messages []Message, raw string, input AgentInput, base FindingInput) (FindingInput, bool) {
	base = hydrateImmutableCandidateSource(base, base)
	parsed, ok := parseSingleFinding(raw)
	if !ok {
		repaired := repairFindingInputs(ctx, llm, messages, raw, input, []string{"response did not contain one parseable finding object"})
		if len(repaired) > 0 && sameAgentFindingLocation(base, repaired[0]) {
			return hydrateImmutableCandidateSource(base, mergeVerificationUpdate(base, repaired[0])), true
		}
		return FindingInput{}, false
	}
	if !sameAgentFindingLocation(base, parsed) {
		return FindingInput{}, false
	}
	merged := hydrateImmutableCandidateSource(base, mergeVerificationUpdate(base, parsed))
	normalized, validationErrors := validateFindingInputs([]FindingInput{merged}, input)
	if len(validationErrors) == 0 && len(normalized) > 0 {
		return hydrateImmutableCandidateSource(base, mergeVerificationUpdate(base, normalized[0])), true
	}
	repaired := repairFindingInputs(ctx, llm, messages, raw, input, validationErrors)
	if len(repaired) > 0 && sameAgentFindingLocation(base, repaired[0]) {
		return hydrateImmutableCandidateSource(base, mergeVerificationUpdate(base, repaired[0])), true
	}
	return FindingInput{}, false
}

func repairFindingInputs(ctx context.Context, llm LLMAdapter, messages []Message, raw string, input AgentInput, validationErrors []string) []FindingInput {
	if llm == nil || ctx == nil || ctx.Err() != nil || len(messages) == 0 || len(validationErrors) == 0 {
		return nil
	}
	// Repair only the returned JSON and validation contract. Replaying the
	// original scanner/analyzer prompt (often tens or hundreds of thousands of
	// estimated tokens after custom context expansion) adds no repair evidence
	// and was the main source of confirmer overflow compactions.
	repairMessages := []Message{
		{Role: "system", Content: "Repair the previous AICR finding JSON. Return JSON only and do not invent source evidence."},
		Message{Role: "assistant", Content: TruncateTextToTokens(raw, AdapterPromptBudget(llm).MaxInput/4)},
		Message{Role: "user", Content: buildFindingRepairPrompt(validationErrors, input)},
	}
	resp, err, truncated := chatWithTransientRetryObserved(ctx, llm, repairMessages)
	if err != nil && IsContextOverflow(err) && !(requestCompletionTokens(ctx, 0) > 0 && completionLimitRejected(err)) {
		budget := AdapterPromptBudget(llm)
		compacted := CompactMessagesToBudget(repairMessages, budget.MaxInput*8/10)
		if EstimateMessageTokens(compacted) < EstimateMessageTokens(repairMessages) {
			log.Printf("[LLM budget] context overflow; retrying once after compaction old_tokens=%d new_tokens=%d", EstimateMessageTokens(repairMessages), EstimateMessageTokens(compacted))
			resp, err, truncated = chatWithTransientRetryObserved(ctx, llm, compacted)
		}
	}
	if err != nil || truncated {
		return nil
	}
	repaired := parseFindings(resp)
	normalized, repairedErrors := validateFindingInputs(repaired, input)
	if len(normalized) == 0 || len(repairedErrors) != 0 {
		return nil
	}
	return normalized
}

// findingValidationDropReason explains why validateFindingInputs omitted a
// finding WITHOUT a validation error (negative or generic identity). Those
// omissions deliberately stay out of validationErrors so they never trigger a
// repair pass; callers that must report a failure use this instead of an empty
// reason.
func findingValidationDropReason(finding FindingInput, input AgentInput) string {
	switch {
	case IsNegativeFindingIdentity(finding.Title) || IsNegativeFindingIdentity(finding.Category) || IsNegativeFindingIdentity(finding.VulnerabilityType):
		return "dropped: title/category/vulnerability_type states that no vulnerability exists (negative identity)"
	case hasOnlyGenericFindingIdentity(finding.Title, finding.Category, finding.VulnerabilityType) && LocalizedCWEIdentity(finding.CWE, "zh-CN") == "":
		return "dropped: only a generic title/category without a recognizable CWE; no concrete vulnerability type to validate"
	}
	if _, errs := validateFindingInputs([]FindingInput{finding}, input); len(errs) > 0 {
		return strings.Join(errs, "; ")
	}
	return "dropped: finding did not satisfy the evidence contract (no specific validation error reported)"
}

func validateFindingInputs(findings []FindingInput, input AgentInput) ([]FindingInput, []string) {
	if len(findings) == 0 {
		return nil, nil
	}
	allowed := agentAllowedFilePaths(input)
	normalized := make([]FindingInput, 0, len(findings))
	var validationErrors []string
	for i, finding := range findings {
		// This field is owned by the local index, never by model output.
		finding.RepositoryEvidence = nil
		finding.EvidenceRecovery = nil
		itemErrors := make([]string, 0, 8)
		if IsNegativeFindingIdentity(finding.Title) || IsNegativeFindingIdentity(finding.Category) || IsNegativeFindingIdentity(finding.VulnerabilityType) {
			// A model response which explicitly says there is no vulnerability is
			// a negative verdict, not a finding whose title should be repaired from
			// another field. Omit it without sending it through the repair pass.
			continue
		}
		if hasOnlyGenericFindingIdentity(finding.Title, finding.Category, finding.VulnerabilityType) && LocalizedCWEIdentity(finding.CWE, "zh-CN") == "" {
			// "general", "Security" and similar labels contain no issue to
			// validate. Do not let the repair pass invent a vulnerability class
			// from a source location alone.
			continue
		}
		pathValid := false
		filePath := cleanValidatedAgentFilePath(finding.FilePath)
		if filePath == "" {
			itemErrors = append(itemErrors, "missing or unsafe file_path")
		} else if matched, ok := matchAllowedAgentPath(filePath, allowed); ok {
			finding.FilePath = matched
			pathValid = true
		} else {
			itemErrors = append(itemErrors, fmt.Sprintf("file_path %q is not in the provided file batch", filePath))
		}
		if finding.LineNumber < 1 {
			itemErrors = append(itemErrors, "line_number must be >= 1")
			finding.LineNumber = 1
		}
		finding.Severity = normalizeFindingSeverity(finding.Severity)
		finding.Status = normalizeFindingStatus(finding.Status)
		finding.VerificationStatus = normalizeVerificationStatus(finding.VerificationStatus)
		if finding.VerificationStatus == "" {
			finding.VerificationStatus = "unverified"
		}
		if finding.Confidence < 0 || finding.Confidence > 1 {
			itemErrors = append(itemErrors, "confidence must be between 0 and 1")
			finding.Confidence = 0.55
		}
		if IsGenericFindingIdentity(finding.Title) || IsBareCWEFindingIdentity(finding.Title) {
			finding.Title = ""
		}
		if IsGenericFindingIdentity(finding.Category) || IsBareCWEFindingIdentity(finding.Category) {
			finding.Category = ""
		}
		if IsGenericFindingIdentity(finding.VulnerabilityType) || IsBareCWEFindingIdentity(finding.VulnerabilityType) {
			finding.VulnerabilityType = ""
		}
		identity := inferredFindingIdentity(finding, input)
		finding.Title = firstNonEmpty(finding.Title, finding.Category, identity)
		finding.Category = firstNonEmpty(finding.Category, finding.Title, identity)
		finding.VulnerabilityType = firstNonEmpty(finding.VulnerabilityType, identity, finding.Category, finding.Title)
		identityValid := IsSpecificFindingIdentity(finding.Title) && IsSpecificFindingIdentity(finding.Category)
		if !identityValid {
			itemErrors = append(itemErrors, "title/category do not identify a concrete human-readable vulnerability type")
		}
		if isFindingPlaceholder(finding.Description) {
			itemErrors = append(itemErrors, "description is missing or is a placeholder")
			finding.Description = ""
		}
		requiresArtifacts := finding.VerificationStatus == "confirmed" || finding.Status == "confirmed"
		if requiresArtifacts && strings.TrimSpace(finding.FunctionCode) != "" {
			if strings.TrimSpace(finding.FixCode) != "" && !agentFixMateriallyChangesSource(finding.FixCode, finding.FunctionCode) {
				finding.FixCode = ""
			}
		}
		finding.Source = cleanFindingFlowEndpoint(finding.Source)
		finding.Sink = cleanFindingFlowEndpoint(finding.Sink)
		finding.SourceVariable = cleanFindingFlowEndpoint(finding.SourceVariable)
		finding.ChainNodes = normalizeFindingChainNodes(finding.ChainNodes, finding.FilePath, allowed)
		if requiresArtifacts && strings.TrimSpace(finding.DataFlow) != "" {
			roles := make(map[string]bool)
			for _, node := range finding.ChainNodes {
				roles[node.Role] = true
			}
			if findingUsesLogicEvidence(finding) {
				if !roles["entry"] {
					itemErrors = append(itemErrors, "logic chain_nodes must identify the concrete business entry")
				}
				if !roles["effect"] && !roles["commit"] {
					itemErrors = append(itemErrors, "logic chain_nodes must identify the sensitive effect or commit")
				}
				if !LogicRolesSatisfySubjectMatter("", finding, roles) {
					itemErrors = append(itemErrors, "logic chain_nodes must identify the controlled object, state, or protected field")
				}
			} else if findingUsesIntrinsicEvidence(finding) {
				if !findingHasIntrinsicStatementEvidence(finding) {
					itemErrors = append(itemErrors, "intrinsic weakness must include the exact unsafe primitive or configuration statement")
				}
			} else {
				if !roles["source"] {
					itemErrors = append(itemErrors, "chain_nodes must identify the concrete source variable")
				}
				if !roles["sink"] {
					itemErrors = append(itemErrors, "chain_nodes must identify the final execution function")
				}
			}
		}
		if len(itemErrors) > 0 {
			validationErrors = append(validationErrors, fmt.Sprintf("finding[%d] %s", i, strings.Join(itemErrors, "; ")))
		}
		// A location alone is not a vulnerability. If the model cannot identify a
		// concrete issue type, keep the validation error for the repair pass but do
		// not turn the candidate into a generic "Security vulnerability" finding.
		if !pathValid || !identityValid || strings.TrimSpace(finding.Description) == "" {
			continue
		}
		normalized = append(normalized, finding)
	}
	return normalized, validationErrors
}

func findingHasIntrinsicStatementEvidence(finding FindingInput) bool {
	if strings.TrimSpace(finding.CodeSnippet) != "" ||
		strings.TrimSpace(finding.FunctionCode) != "" ||
		strings.TrimSpace(finding.CodeContext) != "" {
		return true
	}
	for _, node := range finding.ChainNodes {
		ev := strings.TrimSpace(node.Evidence)
		if ev != "" && !isNonExecutableIntrinsicEvidence(ev) {
			return true
		}
	}
	return false
}

func isNonExecutableIntrinsicEvidence(value string) bool {
	trimmed := strings.TrimSpace(value)
	return trimmed == "" ||
		strings.HasPrefix(trimmed, "//") ||
		strings.HasPrefix(trimmed, "#") ||
		strings.HasPrefix(trimmed, "/*") ||
		strings.HasPrefix(trimmed, "*") ||
		strings.HasPrefix(trimmed, "--") ||
		strings.HasPrefix(trimmed, "<!--")
}

func matchBaseCandidateForHydration(candidates []FindingInput, incoming FindingInput) (FindingInput, bool) {
	id := strings.ToLower(strings.TrimSpace(incoming.CandidateID))
	if id != "" {
		for _, candidate := range candidates {
			if strings.EqualFold(strings.TrimSpace(candidate.CandidateID), id) {
				return candidate, true
			}
		}
	}
	for _, candidate := range candidates {
		if sameAgentFindingLocation(candidate, incoming) {
			return candidate, true
		}
	}
	return FindingInput{}, false
}
