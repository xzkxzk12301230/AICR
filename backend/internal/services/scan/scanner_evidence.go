package scan

import (
	"encoding/json"
	"regexp"
	"strings"

	"github.com/aicr/platform/internal/models"
	"gorm.io/gorm"
)

func applyFindingEvidenceBreakdown(db *gorm.DB, task *models.ScanTask, findings []models.Finding) ([]models.Finding, error) {
	if len(findings) == 0 {
		return findings, nil
	}
	auditInfo, err := loadFindingAuditInfoIndex(db, task, findings)
	if err != nil {
		return nil, err
	}
	for i := range findings {
		findings[i].EvidenceGrade = evidenceGradeForFinding(findings[i])
		findings[i].EvidenceJSON = buildFindingEvidenceBreakdownJSONWithAuditInfo(findings[i], matchedAuditInfoEvidenceFromIndex(auditInfo, findings[i]))
	}
	return findings, nil
}

func buildFindingEvidenceBreakdownJSON(db *gorm.DB, task *models.ScanTask, finding models.Finding) string {
	return buildFindingEvidenceBreakdownJSONWithAuditInfo(finding, matchedAuditInfoEvidence(db, task, finding))
}

func buildFindingEvidenceBreakdownJSONWithAuditInfo(finding models.Finding, auditInfo []map[string]interface{}) string {
	chainNodes := normalizeRawJSONArray(finding.ChainNodes)
	grade := strings.TrimSpace(finding.EvidenceGrade)
	if grade == "" {
		grade = evidenceGradeForFinding(finding)
	}
	payload := map[string]interface{}{
		"evidence_grade": grade,
		"rule_static": map[string]interface{}{
			"scanner":           finding.Scanner,
			"category":          finding.Category,
			"cwe":               finding.CWE,
			"file_path":         finding.FilePath,
			"line_number":       finding.LineNumber,
			"has_code_snippet":  strings.TrimSpace(finding.CodeSnippet) != "",
			"has_function_code": strings.TrimSpace(finding.FunctionCode) != "",
		},
		"chain_graph": map[string]interface{}{
			"chain_nodes": json.RawMessage(chainNodes),
			"node_count":  countJSONList(chainNodes),
			"data_flow":   finding.DataFlow,
		},
		"ai_verification": map[string]interface{}{
			"status":     finding.VerificationStatus,
			"reason":     finding.VerificationReason,
			"confidence": finding.Confidence,
		},
		"dynamic_validation":      findingEvidenceSection(finding.EvidenceJSON, "dynamic_validation"),
		"logic_validation_plan":   findingEvidenceSection(finding.EvidenceJSON, "logic_validation_plan"),
		"audit_info":              auditInfo,
		"framework_awareness":     frameworkAwarenessEvidence(finding),
		"dependency_reachability": dependencyReachabilityEvidence(finding),
	}
	// Keep immutable external-tool identity and presentation metadata. The
	// evidence breakdown enriches the payload; it must not replace the original
	// Trivy title, description, resolution, or scanner provenance.
	var existing map[string]interface{}
	if json.Unmarshal([]byte(strings.TrimSpace(finding.EvidenceJSON)), &existing) == nil {
		for _, key := range []string{"tool", "finding_type", "rule_id", "original", "evidence_scanners", "evidence_sources"} {
			if value, ok := existing[key]; ok {
				payload[key] = value
			}
		}
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return "{}"
	}
	return string(raw)
}

func observedDynamicFlow(finding models.Finding) bool {
	var payload map[string]interface{}
	if json.Unmarshal([]byte(strings.TrimSpace(finding.EvidenceJSON)), &payload) != nil {
		return false
	}
	section, ok := payload["dynamic_validation"].(map[string]interface{})
	if !ok {
		return false
	}
	for _, key := range []string{"vulnerable", "confirmed", "exploited"} {
		if value, ok := section[key].(bool); ok && value {
			return true
		}
	}
	return false
}
func evidenceGradeForFinding(finding models.Finding) string {
	status := strings.ToLower(strings.TrimSpace(finding.Status))
	verification := strings.ToLower(strings.TrimSpace(finding.VerificationStatus))
	if status == "false_positive" || verification == "rejected" {
		return "D"
	}
	if !findingHasSpecificIssueIdentity(finding) {
		return "D"
	}

	chainNodes := countJSONList(normalizeRawJSONArray(finding.ChainNodes))
	hasLocation := strings.TrimSpace(finding.FilePath) != "" && finding.LineNumber > 0
	hasSnippet := strings.TrimSpace(finding.CodeSnippet) != "" || strings.TrimSpace(finding.FunctionCode) != ""
	hasFlow := chainNodes >= 2 || observedDynamicFlow(finding)
	hasTool := findingHasToolEvidence(finding)
	confidence := finding.Confidence

	if (verification == "confirmed" || status == "confirmed") && confidence >= 0.80 && hasSnippet && (chainNodes >= 2 || hasFlow) {
		return "A"
	}
	if confidence >= 0.70 && ((hasSnippet && hasFlow) || (hasTool && hasLocation)) {
		return "B"
	}
	if hasLocation && (hasSnippet || hasTool || hasFlow || chainNodes > 0) {
		return "C"
	}
	if hasTool && confidence >= 0.50 {
		return "C"
	}
	return "D"
}

func frameworkAwarenessEvidence(finding models.Finding) map[string]interface{} {
	text := findingEvidenceText(finding)
	path := strings.ToLower(strings.ReplaceAll(finding.FilePath, "\\", "/"))
	frameworkNotes := []struct {
		name string
		note string
	}{
		{"django", "Django auto-escapes templates by default; confirm mark_safe, safe filters, raw SQL, and custom middleware."},
		{"express", "Check middleware order, validators, template escaping, helmet, and route authorization."},
		{"flask", "Check route decorators, Jinja escaping, request parsing, and custom auth middleware."},
		{"gin", "Check binding/validation tags, middleware chain, and context-derived input."},
		{"laravel", "Blade escapes by default; confirm raw output, policies, route middleware, and query builder parameterization."},
		{"react", "React escapes text by default; XSS needs DOM sinks, dangerouslySetInnerHTML, or unsafe rendering."},
		{"spring", "Confirm Spring Security filter chain, annotations, CSRF posture, and parameter binding."},
		{"vue", vueURLReviewInstruction},
	}
	frameworks := make([]string, 0, len(frameworkNotes))
	notes := []string{}
	for _, framework := range frameworkNotes {
		// Substrings such as login/original are not evidence of the Go Gin
		// framework; these notes must not introduce unrelated security defaults.
		if regexp.MustCompile(`\b` + regexp.QuoteMeta(framework.name) + `\b`).MatchString(text + " " + path) {
			frameworks = append(frameworks, framework.name)
			notes = append(notes, framework.note)
		}
	}
	return map[string]interface{}{
		"frameworks":                   frameworks,
		"security_defaults_considered": len(frameworks) > 0,
		"notes":                        notes,
	}
}

func dependencyReachabilityEvidence(finding models.Finding) map[string]interface{} {
	text := findingEvidenceText(finding)
	applicable := findingLooksDependencyIssue(finding, text)
	result := map[string]interface{}{
		"applicable": applicable,
	}
	if !applicable {
		return result
	}

	hasAdvisory := strings.TrimSpace(finding.CVE) != "" || strings.Contains(text, "cve-") || strings.Contains(text, "ghsa-") || strings.Contains(text, "osv-")
	hasManifest := findingHasDependencyManifestEvidence(finding, text)
	hasStableTool := findingHasStableDependencyToolEvidence(finding)
	cues := dependencyReachabilityCues(text)

	status := "unknown"
	reason := "Dependency advisory or manifest evidence exists, but application reachability is not proven."
	if len(cues) > 0 {
		status = "potentially_reachable"
		reason = "Finding text includes import, dependency-tree, call-path, runtime, or reachability cues."
	}
	if !hasManifest {
		status = "insufficient_manifest_evidence"
		reason = "Dependency issue lacks manifest or lockfile evidence."
	}

	result["status"] = status
	result["reason"] = reason
	result["advisory_present"] = hasAdvisory
	result["manifest_present"] = hasManifest
	result["stable_tool_present"] = hasStableTool
	result["reachable_cues"] = cues
	return result
}

func dependencyReachabilityCues(text string) []string {
	candidates := []string{
		"import ", " from ", "require(", "runtime", "call graph", "call path", "reachable",
		"used by", "dependency tree", "mvn dependency:tree", "npm ls", "yarn why",
		"go list", "stack trace", "loaded module", "package usage",
	}
	result := []string{}
	for _, cue := range candidates {
		if strings.Contains(text, cue) {
			result = append(result, strings.TrimSpace(cue))
		}
	}
	return result
}

func matchedAuditInfoEvidence(db *gorm.DB, task *models.ScanTask, finding models.Finding) []map[string]interface{} {
	if db == nil || task == nil {
		return nil
	}
	signatures := findingReviewSignatures(finding)
	if len(signatures) == 0 {
		return nil
	}
	var knowledge []models.FindingReviewKnowledge
	if err := scanReviewKnowledgeQuery(db, task).
		Where("project_id = ? AND active = ? AND signature IN ?", task.ProjectID, true, signatures).
		Order("updated_at DESC, id ASC").
		Limit(4).
		Find(&knowledge).Error; err != nil {
		return nil
	}
	result := make([]map[string]interface{}, 0, len(knowledge))
	for _, item := range knowledge {
		result = append(result, map[string]interface{}{
			"signature": item.Signature,
			"verdict":   item.Verdict,
			"source":    item.Source,
			"title":     item.Title,
			"content":   item.Content,
		})
	}
	return result
}

func loadFindingAuditInfoIndex(db *gorm.DB, task *models.ScanTask, findings []models.Finding) (map[string][]models.FindingReviewKnowledge, error) {
	index := map[string][]models.FindingReviewKnowledge{}
	if db == nil || task == nil || len(findings) == 0 {
		return index, nil
	}
	seen := map[string]bool{}
	signatures := make([]string, 0, len(findings)*2)
	for _, finding := range findings {
		for _, signature := range findingReviewSignatures(finding) {
			signature = strings.TrimSpace(signature)
			if signature == "" || seen[signature] {
				continue
			}
			seen[signature] = true
			signatures = append(signatures, signature)
		}
	}
	if len(signatures) == 0 {
		return index, nil
	}
	var knowledge []models.FindingReviewKnowledge
	ctx := activeScanContext(task.ID)
	err := retryScanDatabaseOperation(ctx, task.ID, "load_finding_audit_info", func() error {
		knowledge = nil
		return scanReviewKnowledgeQuery(db.WithContext(ctx), task).
			Where("project_id = ? AND active = ? AND signature IN ?", task.ProjectID, true, signatures).
			Order("updated_at DESC, id ASC").
			Find(&knowledge).Error
	})
	if err != nil {
		return nil, err
	}
	for _, item := range knowledge {
		index[item.Signature] = append(index[item.Signature], item)
	}
	return index, nil
}

func matchedAuditInfoEvidenceFromIndex(index map[string][]models.FindingReviewKnowledge, finding models.Finding) []map[string]interface{} {
	if len(index) == 0 {
		return nil
	}
	seen := map[string]bool{}
	result := make([]map[string]interface{}, 0, 4)
	for _, signature := range findingReviewSignatures(finding) {
		for _, item := range index[signature] {
			key := item.ID
			if key == "" {
				key = item.Signature + "\x00" + item.Verdict + "\x00" + item.Source + "\x00" + item.Title
			}
			if seen[key] {
				continue
			}
			seen[key] = true
			result = append(result, map[string]interface{}{
				"signature": item.Signature,
				"verdict":   item.Verdict,
				"source":    item.Source,
				"title":     item.Title,
				"content":   item.Content,
			})
			if len(result) >= 4 {
				return result
			}
		}
	}
	return result
}

func normalizeRawJSONArray(value string) string {
	value = strings.TrimSpace(value)
	if value == "" || !json.Valid([]byte(value)) {
		return "[]"
	}
	var list []interface{}
	if json.Unmarshal([]byte(value), &list) != nil {
		return "[]"
	}
	return value
}

func countJSONList(value string) int {
	var list []interface{}
	if json.Unmarshal([]byte(value), &list) != nil {
		return 0
	}
	return len(list)
}

func findingEvidenceSection(raw, key string) interface{} {
	payload := map[string]interface{}{}
	if json.Unmarshal([]byte(strings.TrimSpace(raw)), &payload) != nil {
		return nil
	}
	value, ok := payload[key]
	if !ok {
		return nil
	}
	return value
}
