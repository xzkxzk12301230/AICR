package scan

import (
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"strings"

	"github.com/aicr/platform/internal/models"
	"gorm.io/gorm"
)

// Triage feedback learns DEFENSES, not verdicts. An analyst marking a false
// positive may state why: an effective sanitizer, a global filter, a path
// that never ships, or an unreachable component. That reason becomes a
// pending project security-model entry; once approved it applies to every
// matching location in later scans instead of to one fingerprint.
const (
	FeedbackEffectiveSanitizer = "effective_sanitizer"
	FeedbackGlobalFilter       = "global_filter"
	FeedbackNotProduction      = "not_production"
	FeedbackUnreachable        = "unreachable"
	FeedbackIntendedBehavior   = "intended_behavior"
	FeedbackOther              = "other"
)

type FalsePositiveFeedback struct {
	Reason string   `json:"reason"`
	Detail string   `json:"detail"`
	Paths  []string `json:"paths"`
	Note   string   `json:"note"`
}

var qualifiedIdentifierPattern = regexp.MustCompile(`^[A-Za-z_$][\w$]*(?:(?:\.|::|->)[A-Za-z_$][\w$]*)*$`)

func validSecurityModelPath(value string) bool {
	value = strings.TrimSpace(value)
	return value != "" && len(value) <= 300 && !strings.HasPrefix(value, "/") && !strings.Contains(value, "..") && !strings.ContainsAny(value, "\x00\n\r")
}

func feedbackSlug(value string) string {
	slug := strings.ToLower(regexp.MustCompile(`[^A-Za-z0-9]+`).ReplaceAllString(value, "-"))
	slug = strings.Trim(slug, "-")
	if len(slug) > 60 {
		slug = slug[:60]
	}
	return firstNonEmpty(slug, "entry")
}

// SecurityModelEntryFromFeedback converts a structured false-positive reason
// into a pending entry. Reasons that describe intent rather than a reusable
// defense return nil (they remain ordinary review knowledge).
func SecurityModelEntryFromFeedback(finding models.Finding, feedback FalsePositiveFeedback) (*models.ProjectSecurityModel, error) {
	reason := strings.TrimSpace(feedback.Reason)
	detail := strings.TrimSpace(feedback.Detail)
	category := securityModelCategoryForFinding(finding)
	language := securityModelLanguage(finding.FilePath)
	var kind string
	var entry interface{}
	switch reason {
	case FeedbackEffectiveSanitizer, FeedbackGlobalFilter:
		if !qualifiedIdentifierPattern.MatchString(detail) || len(detail) > 120 {
			return nil, fmt.Errorf("请填写净化函数或过滤器的准确名称（如 HtmlUtils.htmlEscape、XssFilter）")
		}
		if category == "" {
			return nil, fmt.Errorf("该发现缺少可识别的漏洞类别，无法限定防御的适用范围")
		}
		var languages []string
		if language != "" {
			languages = []string{language}
		}
		if reason == FeedbackEffectiveSanitizer {
			kind = "sanitizer"
			entry = securityModelSanitizer{ID: feedbackSlug(detail), Languages: languages, Categories: []string{category}, Pattern: `\b` + regexp.QuoteMeta(detail) + `\s*\(`}
		} else {
			kind = "defense"
			var paths []string
			for _, item := range feedback.Paths {
				if validSecurityModelPath(item) {
					paths = append(paths, strings.TrimSpace(item))
				}
			}
			entry = securityModelDefense{ID: feedbackSlug(detail), Languages: languages, Categories: []string{category}, Scope: "global",
				Effect: firstNonEmpty(strings.TrimSpace(feedback.Note), "分析员确认的全局防护："+detail), Pattern: `\b` + regexp.QuoteMeta(detail) + `\b`, Paths: paths}
		}
	case FeedbackNotProduction, FeedbackUnreachable:
		paths := make([]string, 0, len(feedback.Paths))
		for _, item := range feedback.Paths {
			if !validSecurityModelPath(item) {
				return nil, fmt.Errorf("路径 %q 无效：需为仓库相对路径或 glob，不能包含 ..", item)
			}
			paths = append(paths, strings.TrimSpace(item))
		}
		if len(paths) == 0 {
			file := normalizeRelativePath(finding.FilePath)
			if file == "" {
				return nil, fmt.Errorf("该发现缺少文件路径，请指定适用路径")
			}
			if reason == FeedbackNotProduction {
				if dir := path.Dir(file); dir != "." && dir != "" {
					paths = []string{dir + "/**"}
				} else {
					paths = []string{file}
				}
			} else {
				paths = []string{file}
			}
		}
		kind = "path_rule"
		ruleKind := "not_production"
		if reason == FeedbackUnreachable {
			ruleKind = "unreachable"
		}
		entry = securityModelPathRule{ID: feedbackSlug(ruleKind + "-" + paths[0]), Kind: ruleKind, Paths: paths, Reason: strings.TrimSpace(feedback.Note)}
	case FeedbackIntendedBehavior, FeedbackOther, "":
		return nil, nil
	default:
		return nil, fmt.Errorf("未知的误报原因 %q", reason)
	}
	raw, _ := json.Marshal(entry)
	result := &models.ProjectSecurityModel{
		ProjectID: finding.ProjectID, Kind: kind, EntryJSON: string(raw), Status: "pending", Origin: "triage_feedback",
		SourceFindingID: finding.ID, Reason: strings.TrimSpace(firstNonEmpty(feedback.Note, reason+"："+detail)),
	}
	if err := ValidateProjectSecurityModelEntry(result.Kind, result.EntryJSON); err != nil {
		return nil, err
	}
	return result, nil
}

// ValidateProjectSecurityModelEntry checks a manual or learned entry compiles
// exactly as the scan-time library will load it.
func ValidateProjectSecurityModelEntry(kind, entryJSON string) error {
	library := &securityModelLibrary{}
	if err := library.mergeProjectEntry(models.ProjectSecurityModel{Base: models.Base{ID: "validation"}, Kind: kind, EntryJSON: entryJSON}); err != nil {
		return err
	}
	library.finish()
	if len(library.Errors) > 0 {
		return fmt.Errorf("%s", strings.Join(library.Errors, "; "))
	}
	switch kind {
	case "source":
		if len(library.Sources) == 0 {
			return fmt.Errorf("source 条目缺少有效 pattern")
		}
	case "sink":
		if len(library.Sinks) == 0 {
			return fmt.Errorf("sink 条目缺少有效 pattern 或 category")
		}
	case "sanitizer":
		if len(library.Sanitizers) == 0 || len(library.Sanitizers[0].Categories) == 0 {
			return fmt.Errorf("sanitizer 条目需要 pattern 和 categories")
		}
	case "defense":
		if len(library.Defenses) == 0 || len(library.Defenses[0].Categories) == 0 {
			return fmt.Errorf("defense 条目需要 pattern 和 categories")
		}
	case "auto_escape":
		if len(library.AutoEscape) == 0 {
			return fmt.Errorf("auto_escape 条目需要 files 与 safe pattern")
		}
	case "path_rule":
		rule := library.PathRules[0]
		if (rule.Kind != "not_production" && rule.Kind != "unreachable") || len(rule.Paths) == 0 {
			return fmt.Errorf("path_rule 需要 kind（not_production/unreachable）与 paths")
		}
		for _, item := range rule.Paths {
			if !validSecurityModelPath(item) {
				return fmt.Errorf("路径 %q 无效", item)
			}
		}
	}
	return nil
}

// InvalidateAutomatedVerdictCache drops exact automated verdicts for a project
// after its approved security model changed; they were decided without it.
func InvalidateAutomatedVerdictCache(db *gorm.DB, projectID string) error {
	if db == nil || strings.TrimSpace(projectID) == "" {
		return nil
	}
	return db.Model(&models.FindingReviewKnowledge{}).
		Where("project_id = ? AND source = ? AND active = ?", projectID, "ai_verification", true).
		Update("active", false).Error
}

// applyAnalystPathRules enforces approved path rules: not_production paths
// are rejected with the analyst's reason, unreachable paths become
// informational. Analyst verdicts on individual findings are untouched.
func applyAnalystPathRules(findings []models.Finding, library *securityModelLibrary) ([]models.Finding, map[string]int) {
	counts := map[string]int{}
	if library == nil || len(library.PathRules) == 0 {
		return findings, counts
	}
	for i := range findings {
		if strings.TrimSpace(findings[i].VerificationMethod) == HumanReviewVerificationMethod {
			continue
		}
		rule := library.pathRuleFor(findings[i].FilePath, securityModelCategoryForFinding(findings[i]))
		if rule == nil {
			continue
		}
		note := firstNonEmpty(rule.Reason, "已审批的项目路径规则")
		switch rule.Kind {
		case "not_production":
			if normalizeAgentVerificationStatus(findings[i].VerificationStatus) == "rejected" {
				continue
			}
			findings[i].VerificationStatus = "rejected"
			findings[i].Status = "false_positive"
			findings[i].VerificationMethod = "analyst_path_rule"
			findings[i].VerificationReason = appendTextBlock(findings[i].VerificationReason, "项目路径规则（"+rule.ID+"）：该路径不随生产发布——"+note)
			counts["not_production"]++
		case "unreachable":
			metadata := findingMetadataObject(findings[i].FindingMetadata)
			if _, exists := metadata["tier_override"]; exists {
				continue
			}
			metadata["tier_override"] = map[string]interface{}{"tier": ConfidenceTierInformational, "rule": rule.ID, "reason": note}
			findings[i].FindingMetadata = marshalFindingObject(metadata)
			findings[i].Tags = marshalFindingList(appendUniqueFindingString(parseFindingStringList(findings[i].Tags), "component_risk"))
			counts["unreachable"]++
		}
	}
	return findings, counts
}
