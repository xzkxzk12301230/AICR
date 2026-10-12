package handlers

import (
	"fmt"
	"strings"

	"gorm.io/gorm"
)

// applyFormalFindingScope keeps list/dashboard SQL aligned with
// scan.FindingIsFormal. Callers may pass either "" or the fixed "findings"
// table qualifier; accepting arbitrary identifiers here would be unsafe.
func applyFormalFindingScope(query *gorm.DB, qualifier string) *gorm.DB {
	return query.Where(formalFindingPredicate(qualifier))
}

func formalFindingPredicate(qualifier string) string {
	prefix := findingQueryQualifier(qualifier)
	status := prefix + "status"
	verification := prefix + "verification_status"
	reason := prefix + "verification_reason"
	scanner := prefix + "scanner"
	evidence := prefix + "evidence_json"
	cve := prefix + "cve"
	filePath := prefix + "file_path"
	line := prefix + "line_number"
	snippet := prefix + "code_snippet"
	functionCode := prefix + "function_code"
	isVerified := prefix + "is_verified"
	negativeReasonTerms := []string{
		"未发现对象级授权缺失", "未发现功能级授权缺失", "未发现授权缺失",
		"外部无法控制目标对象", "请求参数未被使用，外部无法控制",
		"不构成漏洞", "不存在该漏洞", "不是漏洞",
		"not vulnerable", "no vulnerability", "no authorization bypass",
		"target object is not externally controllable",
	}
	negativeReasonPredicates := make([]string, 0, len(negativeReasonTerms))
	for _, term := range negativeReasonTerms {
		negativeReasonPredicates = append(negativeReasonPredicates,
			"LOWER(COALESCE("+reason+", '')) LIKE '%"+term+"%'")
	}
	scannerExpr := "LOWER(COALESCE(" + scanner + ", ''))"
	contradictoryAIVerdict := "NOT ((" + scannerExpr + " IN ('ai_llm', 'ai_agent', 'candidate', 'logic_semantic')" +
		" OR " + scannerExpr + " LIKE 'ai_llm:%' OR " + scannerExpr + " LIKE 'ai_agent:%'" +
		" OR " + scannerExpr + " LIKE 'aicr%') AND (" + strings.Join(negativeReasonPredicates, " OR ") + "))"

	deterministic := fmt.Sprintf(`(
		LOWER(COALESCE(%s, '')) = 'not_required' AND (
			(
				LOWER(COALESCE(%s->>'finding_type', '')) = 'dependency'
				AND LOWER(COALESCE(%s, '')) IN ('trivy', 'osv-scanner', 'npm-audit', 'pip-audit', 'safety', 'govulncheck')
				AND (COALESCE(%s, '') <> '' OR LOWER(COALESCE(%s->>'rule_id', '')) ~ '^(cve-|ghsa-|osv-)')
				AND LOWER(COALESCE(%s, '')) ~ '(package(-lock)?\.json|yarn\.lock|pnpm-lock\.yaml|go\.(mod|sum)|pom\.xml|build\.gradle|gradle\.lockfile|requirements\.txt|poetry\.lock|pipfile\.lock|composer\.lock|gemfile\.lock)'
			)
			OR (
				LOWER(COALESCE(%s, '')) = 'trivy'
				AND LOWER(COALESCE(%s->>'finding_type', '')) = 'misconfiguration'
				AND COALESCE(%s->>'rule_id', '') <> ''
				AND COALESCE(%s, '') <> '' AND COALESCE(%s, 0) > 0
				AND (COALESCE(%s, '') <> '' OR COALESCE(%s, '') <> '')
			)
			OR (
				LOWER(COALESCE(%s, '')) = 'trivy'
				AND LOWER(COALESCE(%s->>'finding_type', '')) = 'license'
				AND COALESCE(%s->>'rule_id', '') <> '' AND COALESCE(%s, '') <> ''
			)
			OR (
				LOWER(COALESCE(%s, '')) IN ('trivy', 'gitleaks', 'trufflehog')
				AND LOWER(COALESCE(%s->>'finding_type', '')) = 'secret'
				AND LOWER(COALESCE(%s->>'secret_proof', 'false')) = 'true'
				AND COALESCE(%s->>'rule_id', '') <> ''
				AND COALESCE(%s, '') <> '' AND COALESCE(%s, 0) > 0
				AND (COALESCE(%s, '') <> '' OR COALESCE(%s, '') <> '')
			)
		)
	)`, verification, evidence, scanner, cve, evidence, filePath,
		scanner, evidence, evidence, filePath, line, snippet, functionCode,
		scanner, evidence, evidence, filePath,
		scanner, evidence, evidence, evidence, filePath, line, snippet, functionCode)

	// Informational component risks (unreachable / dev-only dependencies)
	// are formal evidence but not vulnerabilities; list them only on request.
	predicate := fmt.Sprintf(`
		LOWER(COALESCE(`+prefix+`confidence_tier, '')) <> 'informational' AND
		LOWER(COALESCE(%s, 'open')) NOT IN ('false_positive', 'ignored') AND %s AND (
			LOWER(COALESCE(%s, '')) = 'confirmed'
			OR %s
			OR (
				COALESCE(%s, '') = ''
				AND (COALESCE(%s, false) = true OR LOWER(COALESCE(%s, '')) IN ('confirmed', 'fixed'))
			)
		)`, status, contradictoryAIVerdict, verification, deterministic, verification, isVerified, status)
	return predicate
}

func applyActiveFindingScope(query *gorm.DB, qualifier string) *gorm.DB {
	prefix := findingQueryQualifier(qualifier)
	return query.Where(
		fmt.Sprintf("LOWER(COALESCE(%sstatus, 'open')) NOT IN ('false_positive', 'ignored') AND LOWER(COALESCE(%sverification_status, 'unverified')) <> 'rejected'", prefix, prefix),
	)
}

// applyFindingVisibilityScope establishes the evidence boundary before optional
// status filtering. In particular, status=open must not turn every unverified
// scanner candidate back into a user-facing vulnerability. Rejected/ignored
// rows remain explicitly queryable for review history and audit purposes.
func applyFindingVisibilityScope(query *gorm.DB, qualifier, status string, includeReview bool) *gorm.DB {
	return applyFindingVisibilityScopeWithTier(query, qualifier, status, includeReview, "")
}

// applyFindingVisibilityScopeWithTier adds the confidence-tier view:
// "reportable" = deterministic confirmations plus Critical/High model
// confirmations; a single tier name filters exactly; "informational" lists
// component risks that the formal scope hides.
func applyFindingVisibilityScopeWithTier(query *gorm.DB, qualifier, status string, includeReview bool, tier string) *gorm.DB {
	tier = strings.ToLower(strings.TrimSpace(tier))
	prefix := findingQueryQualifier(qualifier)
	switch tier {
	case "informational":
		query = applyActiveFindingScope(query, qualifier)
		return query.Where(fmt.Sprintf("LOWER(COALESCE(%sconfidence_tier, '')) = 'informational'", prefix))
	case "reportable":
		query = applyFindingVisibilityScopeWithoutTier(query, qualifier, status, includeReview)
		return query.Where(fmt.Sprintf("(LOWER(COALESCE(%[1]sconfidence_tier, '')) = 'confirmed' OR (LOWER(COALESCE(%[1]sconfidence_tier, '')) IN ('likely', '') AND LOWER(COALESCE(%[1]sseverity, '')) IN ('critical', 'high')))", prefix))
	case "confirmed", "likely", "needs_review", "rejected":
		if tier == "rejected" {
			return query.Where(fmt.Sprintf("LOWER(COALESCE(%sconfidence_tier, '')) = 'rejected'", prefix))
		}
		query = applyFindingVisibilityScopeWithoutTier(query, qualifier, status, includeReview || tier == "needs_review")
		return query.Where(fmt.Sprintf("LOWER(COALESCE(%sconfidence_tier, '')) = ?", prefix), tier)
	}
	return applyFindingVisibilityScopeWithoutTier(query, qualifier, status, includeReview)
}

func applyFindingVisibilityScopeWithoutTier(query *gorm.DB, qualifier, status string, includeReview bool) *gorm.DB {
	status = strings.ToLower(strings.TrimSpace(status))
	prefix := findingQueryQualifier(qualifier)
	if status == "false_positive" || status == "ignored" {
		return query.Where(fmt.Sprintf("LOWER(COALESCE(%sstatus, 'open')) = ?", prefix), status)
	}
	if includeReview {
		query = applyActiveFindingScope(query, qualifier)
	} else {
		query = applyFormalFindingScope(query, qualifier)
	}
	if status != "" {
		query = query.Where(fmt.Sprintf("LOWER(COALESCE(%sstatus, 'open')) = ?", prefix), status)
	}
	return query
}

func findingQueryQualifier(value string) string {
	if strings.EqualFold(strings.TrimSpace(value), "findings") {
		return "findings."
	}
	return ""
}
