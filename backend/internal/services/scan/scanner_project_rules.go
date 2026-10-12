package scan

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"time"

	"github.com/aicr/platform/internal/models"
	"gorm.io/gorm"
)

const (
	scanProjectRulePrefix           = "project.rules."
	projectRuleLanguageScopeVersion = 2
)

type scanProjectRuleSelection struct {
	EnabledRuleIDs       []string `json:"enabled_rule_ids"`
	LanguageScopeVersion int      `json:"language_scope_version"`
}

func loadScanRules(db *gorm.DB, project *models.Project, ruleType string) []models.AuditRule {
	var rules []models.AuditRule
	if project == nil {
		return rules
	}
	query := applyScanProjectLanguageScope(db.Where("is_active = ?", true), project.Language)
	if normalizedRuleType := strings.ToLower(strings.TrimSpace(ruleType)); normalizedRuleType != "" {
		if normalizedRuleType == "regex" {
			query = query.Where("(rule_type IN ? OR rule_type = '')", []string{"regex", "hybrid"})
		} else {
			query = query.Where("rule_type = ?", normalizedRuleType)
		}
	}
	if enabledRuleIDs, selectionSavedAt, selectionVersion, hasSelection := loadProjectEnabledRuleIDs(db, project.ID); hasSelection {
		query = applyProjectRuleSelectionForProject(query, enabledRuleIDs, selectionSavedAt, selectionVersion, project.Language)
	}
	query.Order("severity DESC, created_at DESC, id ASC").Find(&rules)
	return rules
}

func loadLLMScanRules(db *gorm.DB, project *models.Project, files []string) []models.AuditRule {
	var rules []models.AuditRule
	if db == nil || project == nil {
		return rules
	}
	query := applyScanProjectLanguageScope(
		db.Where("is_active = ? AND rule_type IN ?", true, []string{"llm", "hybrid"}),
		project.Language,
	)
	if enabledRuleIDs, selectionSavedAt, selectionVersion, hasSelection := loadProjectEnabledRuleIDs(db, project.ID); hasSelection {
		query = applyProjectRuleSelectionForProject(query, enabledRuleIDs, selectionSavedAt, selectionVersion, project.Language)
	}
	query.Order("severity DESC, created_at DESC, id ASC").Find(&rules)
	return filterAuditRulesForFiles(rules, files)
}

func applyScanProjectLanguageScope(query *gorm.DB, language string) *gorm.DB {
	if query == nil || scanProjectUsesAllRuleLanguages(language) {
		return query
	}
	return query.Where("LOWER(language) = ? OR LOWER(language) = 'multi' OR language = ''", normalizeAuditRuleLanguage(language))
}

func scanProjectUsesAllRuleLanguages(language string) bool {
	switch normalizeAuditRuleLanguage(language) {
	case "", "multi", "mixed", "polyglot", "all":
		return true
	default:
		return false
	}
}

func normalizeAuditRuleLanguage(language string) string {
	switch strings.ToLower(strings.TrimSpace(language)) {
	case "jvm", "kotlin", "scala":
		return "java"
	case "js", "node", "nodejs":
		return "javascript"
	case "ts":
		return "typescript"
	case "c#", "dotnet", ".net":
		return "csharp"
	case "c++":
		return "cpp"
	default:
		return strings.ToLower(strings.TrimSpace(language))
	}
}

func auditRuleAppliesToFile(rule models.AuditRule, filePath string) bool {
	// A built-in server-side mass-assignment rule must not interpret Vue form
	// updates as ORM writes. Custom rules retain their explicit user scope.
	if rule.IsBuiltin && rule.Name == "Mass assignment from request" {
		switch strings.ToLower(filepath.Ext(filePath)) {
		case ".vue", ".svelte", ".html", ".jsx", ".tsx":
			return false
		}
	}
	language := normalizeAuditRuleLanguage(rule.Language)
	if language == "" || language == "multi" || language == "mixed" || language == "polyglot" || language == "all" {
		return true
	}
	extension := strings.ToLower(filepath.Ext(strings.TrimSpace(filePath)))
	if extension == "" {
		return false
	}
	allowed := map[string]map[string]bool{
		"java":       {".java": true, ".kt": true, ".kts": true, ".scala": true, ".jsp": true, ".jspx": true, ".xml": true, ".properties": true, ".yml": true, ".yaml": true, ".html": true, ".ftl": true, ".vm": true},
		"javascript": {".js": true, ".mjs": true, ".cjs": true, ".jsx": true, ".vue": true, ".svelte": true, ".html": true},
		"typescript": {".ts": true, ".tsx": true, ".vue": true, ".svelte": true, ".html": true},
		"python":     {".py": true, ".j2": true, ".jinja": true, ".jinja2": true},
		"go":         {".go": true},
		"php":        {".php": true, ".phtml": true},
		"ruby":       {".rb": true, ".erb": true},
		"csharp":     {".cs": true, ".cshtml": true},
		"c":          {".c": true, ".h": true},
		"cpp":        {".cc": true, ".cpp": true, ".cxx": true, ".h": true, ".hh": true, ".hpp": true},
		"rust":       {".rs": true},
	}
	extensions, known := allowed[language]
	return !known || extensions[extension]
}

func filterAuditRulesForFiles(rules []models.AuditRule, files []string) []models.AuditRule {
	if len(files) == 0 {
		return rules
	}
	filtered := make([]models.AuditRule, 0, len(rules))
	for _, rule := range rules {
		for _, filePath := range files {
			if auditRuleAppliesToFile(rule, filePath) {
				filtered = append(filtered, rule)
				break
			}
		}
	}
	return filtered
}

func loadProjectEnabledRuleIDs(db *gorm.DB, projectID string) ([]string, time.Time, int, bool) {
	var setting models.SystemSetting
	if err := db.First(&setting, "key = ?", scanProjectRulePrefix+projectID).Error; err != nil {
		return nil, time.Time{}, 0, false
	}
	var selection scanProjectRuleSelection
	if err := json.Unmarshal([]byte(setting.Value), &selection); err != nil {
		return nil, time.Time{}, 0, false
	}
	return compactStringList(selection.EnabledRuleIDs), setting.UpdatedAt, selection.LanguageScopeVersion, true
}

func applyProjectRuleSelectionForProject(query *gorm.DB, enabledRuleIDs []string, selectionSavedAt time.Time, selectionVersion int, projectLanguage string) *gorm.DB {
	if query == nil {
		return query
	}
	legacyMultiSelection := normalizeAuditRuleLanguage(projectLanguage) != "" && scanProjectUsesAllRuleLanguages(projectLanguage) && selectionVersion < projectRuleLanguageScopeVersion && !selectionSavedAt.IsZero()
	if !legacyMultiSelection {
		return applyProjectRuleSelection(query, enabledRuleIDs, selectionSavedAt)
	}
	// Before language-scope v2, a "multi" project UI only displayed rules whose
	// own language was "multi". Language-specific built-ins therefore could not
	// have been deliberately deselected. Admit them once for legacy selections;
	// the next UI save writes v2 and thereafter honours every explicit choice.
	if len(enabledRuleIDs) == 0 {
		return query.Where(
			"(is_builtin = ? AND created_at > ?) OR (is_builtin = ? AND language <> '' AND LOWER(language) <> 'multi')",
			true, selectionSavedAt, true,
		)
	}
	return query.Where(
		"id IN ? OR (is_builtin = ? AND created_at > ?) OR (is_builtin = ? AND language <> '' AND LOWER(language) <> 'multi')",
		enabledRuleIDs, true, selectionSavedAt, true,
	)
}

func applyProjectRuleSelection(query *gorm.DB, enabledRuleIDs []string, selectionSavedAt time.Time) *gorm.DB {
	if query == nil {
		return query
	}
	// Preserve every explicit user choice, but automatically admit a newly
	// shipped active built-in rule that did not exist when the selection was
	// saved. Otherwise every project that ever pressed “保存规则” permanently
	// misses future recall fixes until an administrator manually revisits it.
	if selectionSavedAt.IsZero() {
		if len(enabledRuleIDs) == 0 {
			return query.Where("1 = 0")
		}
		return query.Where("id IN ?", enabledRuleIDs)
	}
	if len(enabledRuleIDs) == 0 {
		return query.Where("is_builtin = ? AND created_at > ?", true, selectionSavedAt)
	}
	return query.Where("id IN ? OR (is_builtin = ? AND created_at > ?)", enabledRuleIDs, true, selectionSavedAt)
}

func compactStringList(values []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		out = append(out, value)
	}
	return out
}
