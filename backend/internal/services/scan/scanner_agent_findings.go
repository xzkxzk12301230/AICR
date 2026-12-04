package scan

import (
	"os"
	"regexp"
	"strings"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
)

func modelFindingsToAgentInputs(findings []models.Finding) []ai.FindingInput {
	inputs := make([]ai.FindingInput, 0, len(findings))
	for _, finding := range findings {
		pkgName, installedVer, fixedVer := toolDependencyMetadataFromEvidence(finding.EvidenceJSON)
		inputs = append(inputs, ai.FindingInput{
			RepositoryEvidence:   repositoryEvidenceFromMetadata(finding.FindingMetadata),
			EvidenceRecovery:     recoveryTraceFromMetadata(finding.FindingMetadata),
			FilePath:             finding.FilePath,
			LineNumber:           finding.LineNumber,
			EndLine:              finding.EndLine,
			Severity:             finding.Severity,
			Dimension:            normalizeFindingDimension(finding.Dimension, finding.Category),
			Category:             finding.Category,
			VulnerabilityType:    finding.VulnerabilityType,
			Title:                finding.Title,
			Description:          finding.Description,
			DataFlow:             appendTextBlock(appendTextBlock(finding.DataFlow, relatedCandidatePromptContext(finding.FindingMetadata)), defenseAssessmentPromptContext(finding.FindingMetadata)),
			Source:               finding.Source,
			Sink:                 finding.Sink,
			SourceVariable:       finding.SourceVariable,
			FunctionName:         finding.FunctionName,
			ClassName:            finding.ClassName,
			CodeSnippet:          finding.CodeSnippet,
			CodeContext:          finding.CodeContext,
			FunctionCode:         finding.FunctionCode,
			Suggestion:           finding.Suggestion,
			FixCode:              finding.FixCode,
			FixDescription:       finding.FixDescription,
			POC:                  finding.POC,
			POCCode:              finding.POCCode,
			POCDescription:       finding.POCDescription,
			POCSteps:             parseFindingStringList(finding.POCSteps),
			CWE:                  finding.CWE,
			CVE:                  finding.CVE,
			Scanner:              finding.Scanner,
			EvidenceScanners:     EvidenceScannersFromJSON(finding.EvidenceJSON),
			ToolRuleID:           ToolRuleIDFromEvidence(finding.EvidenceJSON),
			ToolFindingType:      ToolFindingTypeFromEvidence(finding.EvidenceJSON),
			ToolPackageName:      pkgName,
			ToolInstalledVersion: installedVer,
			ToolFixedVersion:     fixedVer,
			Confidence:           finding.Confidence,
			Status:               finding.Status,
			VerificationStatus:   finding.VerificationStatus,
			VerificationReason:   finding.VerificationReason,
			VerificationMethod:   finding.VerificationMethod,
			AIExplanation:        finding.AIExplanation,
			References:           parseFindingStringList(finding.References),
			CVSSScore:            finding.CVSSScore,
			CVSSVector:           finding.CVSSVector,
			Tags:                 parseFindingStringList(finding.Tags),
			ChainNodes:           modelChainNodesToAgent(finding.ChainNodes),
			MissingEvidence:      parseFindingStringList(finding.MissingEvidence),
		})
	}
	return inputs
}

func agentInputToModelFinding(task *models.ScanTask, rootPath string, input ai.FindingInput) (models.Finding, bool) {
	cleanPath := cleanAgentFilePath(input.FilePath)
	if cleanPath == "" {
		return models.Finding{}, false
	}

	resolvedPath, ok := resolveFindingPath(rootPath, cleanPath)
	if !ok {
		return models.Finding{}, false
	}

	line := input.LineNumber
	if line < 1 {
		line = 1
	}
	sourceBytes, _ := os.ReadFile(resolvedPath)
	sourceCode := string(sourceBytes)
	if line > sourceLineCount(sourceCode) {
		// A finding whose location is outside the source file cannot be made
		// reproducible. Do not clamp it to the last line and accidentally attach
		// unrelated code as evidence.
		return models.Finding{}, false
	}
	snippet, endLine := codeSnippetForFinding(resolvedPath, line)
	if endLine < line {
		endLine = line
	}
	if input.EndLine >= line && input.EndLine > endLine {
		endLine = input.EndLine
	}
	// Always prefer the function extracted from the file on disk. LLM-provided
	// function_code is useful only as a fallback when local extraction fails.
	functionCode, functionStartLine := functionCodeForFindingWithStart(resolvedPath, line)
	if strings.TrimSpace(functionCode) == "" {
		functionCode = strings.TrimSpace(input.FunctionCode)
		functionStartLine = line
	}
	dataFlow := strings.TrimSpace(input.DataFlow)
	if dataFlow == "" || !dataFlowHasSourceCode(dataFlow, sourceCode) {
		dataFlow = defaultDataFlowDetailed(input.Category, input.Title, relativeDisplayPath(rootPath, resolvedPath), line, sourceCode)
	}
	fixCode := sanitizeFixCode(input.FixCode, functionCode)
	if fixCode != "" && !fixCodeHasSourceEvidence(fixCode, functionCode, snippet) {
		fixCode = ""
	}

	description := strings.TrimSpace(input.Description)
	verificationStatus := normalizeAgentVerificationStatus(input.VerificationStatus)
	status := normalizeAgentFindingStatus(input.Status)
	if status == "" {
		status = "open"
	}
	status = statusFromAgentVerification(status, verificationStatus)

	scanner := normalizeAgentScannerAttribution(input.Scanner, input.ToolRuleID, input.EvidenceScanners)
	evidenceJSON := restoredToolEvidenceJSONWithPackage(
		scanner,
		input.ToolFindingType,
		input.ToolRuleID,
		input.ToolPackageName,
		input.ToolInstalledVersion,
		input.ToolFixedVersion,
		input.Title,
		input.Description,
		input.Suggestion,
	)
	evidenceJSON = withEvidenceScanners(evidenceJSON, input.EvidenceScanners)
	modelFinding := models.Finding{
		FindingMetadata:    recoveryTraceMetadata(repositoryEvidenceMetadata("", input.RepositoryEvidence), input.EvidenceRecovery),
		ScanTaskID:         task.ID,
		ProjectID:          task.ProjectID,
		FilePath:           relativeDisplayPath(rootPath, resolvedPath),
		LineNumber:         line,
		EndLine:            endLine,
		Severity:           normalizeRuleSeverity(input.Severity),
		Dimension:          normalizeFindingDimension(input.Dimension, input.Category),
		Category:           strings.TrimSpace(input.Category),
		VulnerabilityType:  strings.TrimSpace(input.VulnerabilityType),
		Title:              strings.TrimSpace(input.Title),
		Scanner:            scanner,
		Description:        description,
		DataFlow:           dataFlow,
		Source:             strings.TrimSpace(input.Source),
		Sink:               strings.TrimSpace(input.Sink),
		SourceVariable:     strings.TrimSpace(input.SourceVariable),
		FunctionName:       strings.TrimSpace(input.FunctionName),
		ClassName:          strings.TrimSpace(input.ClassName),
		CodeSnippet:        snippet,
		CodeContext:        strings.TrimSpace(input.CodeContext),
		FunctionCode:       functionCode,
		Suggestion:         strings.TrimSpace(input.Suggestion),
		FixCode:            fixCode,
		FixDescription:     strings.TrimSpace(input.FixDescription),
		POC:                strings.TrimSpace(input.POC),
		POCCode:            strings.TrimSpace(input.POCCode),
		POCDescription:     strings.TrimSpace(input.POCDescription),
		POCSteps:           marshalFindingList(input.POCSteps),
		CWE:                strings.TrimSpace(input.CWE),
		CVE:                strings.TrimSpace(input.CVE),
		Status:             status,
		EvidenceJSON:       evidenceJSON,
		Confidence:         agentConfidence(input.Confidence),
		VerificationStatus: firstNonEmpty(verificationStatus, "unverified"),
		VerificationReason: strings.TrimSpace(input.VerificationReason),
		VerificationMethod: strings.TrimSpace(input.VerificationMethod),
		AIExplanation:      strings.TrimSpace(input.AIExplanation),
		References:         marshalFindingList(input.References),
		CVSSScore:          input.CVSSScore,
		CVSSVector:         strings.TrimSpace(input.CVSSVector),
		Tags:               marshalFindingList(input.Tags),
		MissingEvidence:    marshalFindingList(input.MissingEvidence),
		ChainNodes:         agentChainNodesJSON(normalizeFindingChainNodes(rootPath, input.ChainNodes, dataFlow, relativeDisplayPath(rootPath, resolvedPath), line, functionCode, functionStartLine)),
	}
	modelFinding.DataFlowPath = modelFinding.ChainNodes
	modelFinding = ArchiveFindingFunctionSources(rootPath, modelFinding)
	return RestoreToolFindingPresentation(modelFinding), true
}

// normalizeAgentScannerAttribution prevents a model-created finding from
// escaping AI evidence rules by inventing a scanner name such as "AICR_Scan".
// Existing deterministic/external scanner names are preserved because the
// analyzer and confirmer receive them from the seed finding.
func normalizeAgentScannerAttribution(value, toolRuleID string, evidenceScanners []string) string {
	trimmed := strings.TrimSpace(value)
	lower := strings.ToLower(trimmed)
	switch lower {
	case "ai_llm", "ai_agent", "logic_semantic":
		return lower
	case "sink_discovery":
		return lower
	case "semgrep", "joern", "bandit", "gosec", "trivy", "osv-scanner", "npm-audit", "pip-audit", "gitleaks", "trufflehog", "verified_merged":
		if strings.TrimSpace(toolRuleID) != "" || stringSliceContainsFold(evidenceScanners, lower) {
			return lower
		}
	}
	if strings.HasPrefix(lower, "rule:") {
		return trimmed
	}
	return "ai_llm"
}

func stringSliceContainsFold(values []string, expected string) bool {
	for _, value := range values {
		if strings.EqualFold(strings.TrimSpace(value), strings.TrimSpace(expected)) {
			return true
		}
	}
	return false
}

func normalizeFindingChainNodes(rootPath string, nodes []ai.FindingChainNode, dataFlow, filePath string, findingLine int, fallbackCode string, fallbackStartLine int) []ai.FindingChainNode {
	if len(nodes) == 0 {
		nodes = chainNodesFromDataFlow(dataFlow, filePath, findingLine, fallbackCode, fallbackStartLine)
	}
	result := make([]ai.FindingChainNode, 0, len(nodes))
	for _, node := range nodes {
		node.FilePath = firstNonEmpty(cleanAgentFilePath(node.FilePath), filePath)
		if node.Line < 1 {
			node.Line = findingLine
		}
		if resolved, ok := resolveFindingPath(rootPath, node.FilePath); ok {
			if code, start := functionCodeForFindingWithStart(resolved, node.Line); strings.TrimSpace(code) != "" {
				node.FunctionCode = code
				node.FunctionStartLine = start
			}
		}
		if strings.TrimSpace(node.FunctionCode) == "" {
			node.FunctionCode = fallbackCode
			node.FunctionStartLine = fallbackStartLine
		}
		if strings.TrimSpace(node.Name) == "" && strings.TrimSpace(node.Evidence) == "" {
			continue
		}
		result = append(result, node)
	}
	completed := completeFindingChainNodes(result, inferFunctionChainNodes(fallbackCode, fallbackStartLine, filePath, findingLine))
	return validateFindingChainNodes(completed, fallbackCode, fallbackStartLine, filePath, findingLine)
}

var inferredSinkCallPattern = regexp.MustCompile(`(?i)(?:\b(queryForList|queryForObject|jdbcTemplate\.(?:query|update|execute|batchUpdate)|executeQuery|executeUpdate|execute\s*\(|db\.(?:Query|QueryContext|Exec|ExecContext)|cursor\.execute|connection\.execute|Runtime\.getRuntime|exec\.Command|ProcessBuilder|system\s*\(|popen\s*\(|eval\s*\(|render\s*\(|print(?:ln)?\s*\(|write\s*\(|sendRedirect|open\s*\(|readAll|Files\.(?:read|write|delete|move)|MessageDigest\.getInstance|Cipher\.getInstance|readObject|XMLReader|DocumentBuilder|URL\.openConnection|httpClient\.(?:send|execute)|fetch\s*\(|(?:logger|log)\.(?:trace|debug|info|warn|error|fatal)\s*\(|permitAll|hasRole|hasAuthority)|th:u?text\s*=)`)

var jspRawRequestOutputPattern = regexp.MustCompile(`(?i)<%=\s*(?:request\s*\.\s*)?getParameter\s*\(`)
