package scan

import (
	"crypto/sha256"
	"embed"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/aicr/platform/internal/models"
	"gopkg.in/yaml.v3"
	"gorm.io/gorm"
)

//go:embed security_models/*.yaml
var builtinSecurityModelFS embed.FS

const securityModelLibraryVersion = "security-models-v1"

// Repository-owned overrides. A project can ship its own sources, sinks,
// sanitizers and global defenses next to the code they describe.
var repositorySecurityModelFiles = []string{".aicr/security-models.yaml", ".aicr/security-models.yml"}

type securityModelSource struct {
	ID        string   `yaml:"id" json:"id"`
	Languages []string `yaml:"languages" json:"languages,omitempty"`
	Kind      string   `yaml:"kind" json:"kind,omitempty"`
	Pattern   string   `yaml:"pattern" json:"pattern"`

	re *regexp.Regexp
}

type securityModelSink struct {
	ID        string   `yaml:"id" json:"id"`
	Languages []string `yaml:"languages" json:"languages,omitempty"`
	Category  string   `yaml:"category" json:"category"`
	Pattern   string   `yaml:"pattern" json:"pattern"`
	Files     []string `yaml:"files" json:"files,omitempty"`

	re *regexp.Regexp
}

type securityModelSanitizer struct {
	ID         string   `yaml:"id" json:"id"`
	Languages  []string `yaml:"languages" json:"languages,omitempty"`
	Categories []string `yaml:"categories" json:"categories"`
	Pattern    string   `yaml:"pattern" json:"pattern"`

	re *regexp.Regexp
}

type securityModelDefense struct {
	ID              string   `yaml:"id" json:"id"`
	Languages       []string `yaml:"languages" json:"languages,omitempty"`
	Categories      []string `yaml:"categories" json:"categories"`
	Scope           string   `yaml:"scope" json:"scope,omitempty"`
	Effect          string   `yaml:"effect" json:"effect,omitempty"`
	Pattern         string   `yaml:"pattern" json:"pattern"`
	DisabledPattern string   `yaml:"disabled_pattern" json:"disabled_pattern,omitempty"`
	// Paths limits a learned global filter to the routes/files it covers.
	Paths []string `yaml:"paths" json:"paths,omitempty"`

	re, disabled *regexp.Regexp
}

type securityModelAutoEscape struct {
	ID     string   `yaml:"id" json:"id"`
	Engine string   `yaml:"engine" json:"engine"`
	Files  []string `yaml:"files" json:"files"`
	Detect string   `yaml:"detect" json:"detect,omitempty"`
	Safe   string   `yaml:"safe" json:"safe"`
	Unsafe string   `yaml:"unsafe" json:"unsafe"`

	detect, safe, unsafe *regexp.Regexp
}

// securityModelPathRule classifies paths learned from triage (for example a
// demo module that never ships). Matching paths are not dropped: findings are
// annotated so reviewers and the tier logic can see the analyst's reason.
type securityModelPathRule struct {
	ID         string   `yaml:"id" json:"id"`
	Kind       string   `yaml:"kind" json:"kind"` // not_production | unreachable
	Paths      []string `yaml:"paths" json:"paths"`
	Categories []string `yaml:"categories" json:"categories,omitempty"`
	Reason     string   `yaml:"reason" json:"reason,omitempty"`
}

type securityModelDocument struct {
	Version    int                       `yaml:"version"`
	Sources    []securityModelSource     `yaml:"sources"`
	Sinks      []securityModelSink       `yaml:"sinks"`
	Sanitizers []securityModelSanitizer  `yaml:"sanitizers"`
	Defenses   []securityModelDefense    `yaml:"defenses"`
	AutoEscape []securityModelAutoEscape `yaml:"auto_escape"`
	PathRules  []securityModelPathRule   `yaml:"path_rules"`
}

// securityModelLibrary is immutable after construction and safe for
// concurrent use by every scan stage.
type securityModelLibrary struct {
	Sources     []securityModelSource
	Sinks       []securityModelSink
	Sanitizers  []securityModelSanitizer
	Defenses    []securityModelDefense
	AutoEscape  []securityModelAutoEscape
	PathRules   []securityModelPathRule
	Origins     []string
	Errors      []string
	fingerprint string
}

var (
	builtinSecurityModelsOnce sync.Once
	builtinSecurityModels     *securityModelLibrary
)

// builtinSecurityModelLibrary parses the embedded defaults once.
func builtinSecurityModelLibrary() *securityModelLibrary {
	builtinSecurityModelsOnce.Do(func() {
		library := &securityModelLibrary{}
		entries, _ := builtinSecurityModelFS.ReadDir("security_models")
		names := make([]string, 0, len(entries))
		for _, entry := range entries {
			names = append(names, entry.Name())
		}
		sort.Strings(names)
		for _, name := range names {
			raw, err := builtinSecurityModelFS.ReadFile("security_models/" + name)
			if err != nil {
				library.Errors = append(library.Errors, fmt.Sprintf("builtin/%s: %v", name, err))
				continue
			}
			library.mergeYAML("builtin/"+name, raw)
		}
		library.finish()
		for _, problem := range library.Errors {
			log.Printf("[SecurityModels] builtin model error: %s", problem)
		}
		builtinSecurityModels = library
	})
	return builtinSecurityModels
}

// loadSecurityModelLibrary combines the built-in library, repository overrides
// and analyst-approved project entries.
func loadSecurityModelLibrary(db *gorm.DB, projectID, rootPath string) *securityModelLibrary {
	base := builtinSecurityModelLibrary()
	library := base.clone()
	if root := strings.TrimSpace(rootPath); root != "" {
		for _, name := range repositorySecurityModelFiles {
			candidate := filepath.Join(root, filepath.FromSlash(name))
			info, err := os.Stat(candidate)
			if err != nil || info.IsDir() || info.Size() > 1<<20 {
				continue
			}
			raw, err := os.ReadFile(candidate)
			if err != nil {
				library.Errors = append(library.Errors, fmt.Sprintf("%s: %v", name, err))
				continue
			}
			library.mergeYAML("repository/"+name, raw)
		}
	}
	if db != nil && strings.TrimSpace(projectID) != "" {
		var entries []models.ProjectSecurityModel
		if err := db.Where("project_id = ? AND status = ?", projectID, "approved").Order("created_at ASC, id ASC").Find(&entries).Error; err != nil {
			library.Errors = append(library.Errors, fmt.Sprintf("project entries: %v", err))
		} else {
			for _, entry := range entries {
				if err := library.mergeProjectEntry(entry); err != nil {
					library.Errors = append(library.Errors, fmt.Sprintf("project entry %s: %v", entry.ID, err))
				}
			}
		}
	}
	library.finish()
	return library
}

func (l *securityModelLibrary) clone() *securityModelLibrary {
	if l == nil {
		return &securityModelLibrary{}
	}
	return &securityModelLibrary{
		Sources:    append([]securityModelSource(nil), l.Sources...),
		Sinks:      append([]securityModelSink(nil), l.Sinks...),
		Sanitizers: append([]securityModelSanitizer(nil), l.Sanitizers...),
		Defenses:   append([]securityModelDefense(nil), l.Defenses...),
		AutoEscape: append([]securityModelAutoEscape(nil), l.AutoEscape...),
		PathRules:  append([]securityModelPathRule(nil), l.PathRules...),
		Origins:    append([]string(nil), l.Origins...),
		Errors:     append([]string(nil), l.Errors...),
	}
}

// mergeYAML appends a document; an entry with an existing id replaces it so a
// repository can redefine a built-in model.
func (l *securityModelLibrary) mergeYAML(origin string, raw []byte) {
	var document securityModelDocument
	if err := yaml.Unmarshal(raw, &document); err != nil {
		l.Errors = append(l.Errors, fmt.Sprintf("%s: %v", origin, err))
		return
	}
	l.Origins = append(l.Origins, origin)
	for _, item := range document.Sources {
		l.Sources = replaceOrAppendByID(l.Sources, item, func(v securityModelSource) string { return v.ID })
	}
	for _, item := range document.Sinks {
		l.Sinks = replaceOrAppendByID(l.Sinks, item, func(v securityModelSink) string { return v.ID })
	}
	for _, item := range document.Sanitizers {
		l.Sanitizers = replaceOrAppendByID(l.Sanitizers, item, func(v securityModelSanitizer) string { return v.ID })
	}
	for _, item := range document.Defenses {
		l.Defenses = replaceOrAppendByID(l.Defenses, item, func(v securityModelDefense) string { return v.ID })
	}
	for _, item := range document.AutoEscape {
		l.AutoEscape = replaceOrAppendByID(l.AutoEscape, item, func(v securityModelAutoEscape) string { return v.ID })
	}
	for _, item := range document.PathRules {
		l.PathRules = replaceOrAppendByID(l.PathRules, item, func(v securityModelPathRule) string { return v.ID })
	}
}

func (l *securityModelLibrary) mergeProjectEntry(entry models.ProjectSecurityModel) error {
	raw := []byte(strings.TrimSpace(entry.EntryJSON))
	if len(raw) == 0 {
		return fmt.Errorf("empty entry")
	}
	prefix := "project:" + entry.ID + ":"
	switch entry.Kind {
	case "source":
		var item securityModelSource
		if err := json.Unmarshal(raw, &item); err != nil {
			return err
		}
		item.ID = prefix + item.ID
		l.Sources = append(l.Sources, item)
	case "sink":
		var item securityModelSink
		if err := json.Unmarshal(raw, &item); err != nil {
			return err
		}
		item.ID = prefix + item.ID
		l.Sinks = append(l.Sinks, item)
	case "sanitizer":
		var item securityModelSanitizer
		if err := json.Unmarshal(raw, &item); err != nil {
			return err
		}
		item.ID = prefix + item.ID
		l.Sanitizers = append(l.Sanitizers, item)
	case "defense":
		var item securityModelDefense
		if err := json.Unmarshal(raw, &item); err != nil {
			return err
		}
		item.ID = prefix + item.ID
		l.Defenses = append(l.Defenses, item)
	case "auto_escape":
		var item securityModelAutoEscape
		if err := json.Unmarshal(raw, &item); err != nil {
			return err
		}
		item.ID = prefix + item.ID
		l.AutoEscape = append(l.AutoEscape, item)
	case "path_rule":
		var item securityModelPathRule
		if err := json.Unmarshal(raw, &item); err != nil {
			return err
		}
		item.ID = prefix + item.ID
		l.PathRules = append(l.PathRules, item)
	default:
		return fmt.Errorf("unknown kind %q", entry.Kind)
	}
	l.Origins = append(l.Origins, "project/"+entry.ID)
	return nil
}

func replaceOrAppendByID[T any](items []T, item T, id func(T) string) []T {
	key := strings.TrimSpace(id(item))
	if key != "" {
		for i := range items {
			if id(items[i]) == key {
				items[i] = item
				return items
			}
		}
	}
	return append(items, item)
}

// finish compiles patterns, drops invalid entries (recording why) and computes
// a fingerprint for cache invalidation.
func (l *securityModelLibrary) finish() {
	compile := func(kind, id, pattern string) *regexp.Regexp {
		pattern = strings.TrimSpace(pattern)
		if pattern == "" {
			return nil
		}
		re, err := regexp.Compile(pattern)
		if err != nil {
			l.Errors = append(l.Errors, fmt.Sprintf("%s %s: invalid pattern: %v", kind, id, err))
			return nil
		}
		return re
	}
	sources := l.Sources[:0]
	for _, item := range l.Sources {
		if item.re = compile("source", item.ID, item.Pattern); item.re != nil {
			sources = append(sources, item)
		}
	}
	l.Sources = sources
	sinks := l.Sinks[:0]
	for _, item := range l.Sinks {
		item.Category = normalizeSecurityModelCategory(item.Category)
		if item.Category == "" {
			l.Errors = append(l.Errors, fmt.Sprintf("sink %s: missing category", item.ID))
			continue
		}
		if item.re = compile("sink", item.ID, item.Pattern); item.re != nil {
			sinks = append(sinks, item)
		}
	}
	l.Sinks = sinks
	sanitizers := l.Sanitizers[:0]
	for _, item := range l.Sanitizers {
		item.Categories = normalizedSecurityModelCategories(item.Categories)
		if item.re = compile("sanitizer", item.ID, item.Pattern); item.re != nil {
			sanitizers = append(sanitizers, item)
		}
	}
	l.Sanitizers = sanitizers
	defenses := l.Defenses[:0]
	for _, item := range l.Defenses {
		item.Categories = normalizedSecurityModelCategories(item.Categories)
		item.re = compile("defense", item.ID, item.Pattern)
		item.disabled = compile("defense", item.ID+"/disabled", item.DisabledPattern)
		if item.re != nil {
			defenses = append(defenses, item)
		}
	}
	l.Defenses = defenses
	escapes := l.AutoEscape[:0]
	for _, item := range l.AutoEscape {
		item.detect = compile("auto_escape", item.ID+"/detect", item.Detect)
		item.safe = compile("auto_escape", item.ID+"/safe", item.Safe)
		item.unsafe = compile("auto_escape", item.ID+"/unsafe", item.Unsafe)
		if item.safe != nil && len(item.Files) > 0 {
			escapes = append(escapes, item)
		}
	}
	l.AutoEscape = escapes
	raw, _ := json.Marshal(struct {
		Version    string
		Sources    []securityModelSource
		Sinks      []securityModelSink
		Sanitizers []securityModelSanitizer
		Defenses   []securityModelDefense
		AutoEscape []securityModelAutoEscape
		PathRules  []securityModelPathRule
	}{securityModelLibraryVersion, l.Sources, l.Sinks, l.Sanitizers, l.Defenses, l.AutoEscape, l.PathRules})
	sum := sha256.Sum256(raw)
	l.fingerprint = fmt.Sprintf("%x", sum[:8])
}

func (l *securityModelLibrary) Fingerprint() string {
	if l == nil {
		return ""
	}
	return securityModelLibraryVersion + ":" + l.fingerprint
}

// securityModelLanguage maps a file to the language vocabulary of the library.
func securityModelLanguage(filePath string) string {
	lower := strings.ToLower(filePath)
	switch {
	case strings.HasSuffix(lower, ".blade.php"):
		return "template"
	}
	switch strings.ToLower(filepath.Ext(filePath)) {
	case ".java", ".jsp", ".jspx":
		return "java"
	case ".kt", ".kts":
		return "kotlin"
	case ".go":
		return "go"
	case ".py":
		return "python"
	case ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".vue":
		return "javascript"
	case ".php":
		return "php"
	case ".cs":
		return "csharp"
	case ".rb", ".erb", ".rake":
		return "ruby"
	case ".c", ".h":
		return "c"
	case ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".hxx":
		return "cpp"
	case ".rs":
		return "rust"
	case ".scala":
		return "scala"
	case ".swift":
		return "swift"
	case ".xml":
		return "xml"
	case ".html", ".htm", ".ftl", ".ftlh", ".twig", ".jinja", ".jinja2", ".j2", ".tmpl", ".gohtml":
		return "template"
	}
	return ""
}

func securityModelLanguageMatches(languages []string, language string) bool {
	if len(languages) == 0 {
		return true
	}
	for _, item := range languages {
		if strings.EqualFold(strings.TrimSpace(item), language) {
			return true
		}
	}
	return false
}

// securityModelFileMatches matches a basename or relative path against glob
// patterns such as "*Mapper.xml" or "views/**/*.html".
func securityModelFileMatches(patterns []string, filePath string) bool {
	if len(patterns) == 0 {
		return true
	}
	slashed := filepath.ToSlash(filePath)
	base := path.Base(slashed)
	for _, pattern := range patterns {
		pattern = strings.TrimSpace(filepath.ToSlash(pattern))
		if pattern == "" {
			continue
		}
		if ok, _ := path.Match(pattern, base); ok {
			return true
		}
		if ok, _ := path.Match(pattern, slashed); ok {
			return true
		}
		if strings.Contains(pattern, "**") {
			prefix := strings.SplitN(pattern, "**", 2)[0]
			suffix := strings.TrimPrefix(strings.SplitN(pattern, "**", 2)[1], "/")
			if strings.HasPrefix(slashed, prefix) {
				if suffix == "" {
					return true
				}
				if ok, _ := path.Match(suffix, base); ok {
					return true
				}
			}
		}
		if strings.HasSuffix(pattern, "/") && strings.HasPrefix(slashed, pattern) {
			return true
		}
	}
	return false
}

func (l *securityModelLibrary) sinksFor(filePath string) []securityModelSink {
	if l == nil {
		return nil
	}
	language := securityModelLanguage(filePath)
	var result []securityModelSink
	for _, sink := range l.Sinks {
		if len(sink.Files) > 0 {
			if !securityModelFileMatches(sink.Files, filePath) {
				continue
			}
		} else if !securityModelLanguageMatches(sink.Languages, language) {
			continue
		}
		result = append(result, sink)
	}
	return result
}

// matchingSources returns the ids of source models matching a statement.
func (l *securityModelLibrary) matchingSources(filePath, statement string) []string {
	if l == nil {
		return nil
	}
	language := securityModelLanguage(filePath)
	var ids []string
	for _, source := range l.Sources {
		if securityModelLanguageMatches(source.Languages, language) && source.re.MatchString(statement) {
			ids = append(ids, source.ID)
		}
	}
	return ids
}

// matchingSanitizers returns sanitizer ids neutralizing category in statement.
func (l *securityModelLibrary) matchingSanitizers(filePath, category, statement string) []string {
	if l == nil {
		return nil
	}
	language := securityModelLanguage(filePath)
	category = normalizeSecurityModelCategory(category)
	var ids []string
	for _, sanitizer := range l.Sanitizers {
		if !securityModelLanguageMatches(sanitizer.Languages, language) || !stringSliceContainsFold(sanitizer.Categories, category) {
			continue
		}
		if sanitizer.re.MatchString(statement) {
			ids = append(ids, sanitizer.ID)
		}
	}
	return ids
}

// matchingSinks returns the categories of sink models matching a statement.
func (l *securityModelLibrary) matchingSinks(filePath, statement string) []string {
	var categories []string
	for _, sink := range l.sinksFor(filePath) {
		if sink.re.MatchString(statement) && !stringSliceContainsFold(categories, sink.Category) {
			categories = append(categories, sink.Category)
		}
	}
	return categories
}

func (l *securityModelLibrary) pathRuleFor(filePath, category string) *securityModelPathRule {
	if l == nil {
		return nil
	}
	category = normalizeSecurityModelCategory(category)
	for i := range l.PathRules {
		rule := &l.PathRules[i]
		if !securityModelFileMatches(rule.Paths, filePath) {
			continue
		}
		if len(rule.Categories) > 0 && !stringSliceContainsFold(rule.Categories, category) {
			continue
		}
		return rule
	}
	return nil
}

// normalizeSecurityModelCategory aligns free-form categories with the
// taxonomy keys produced by findingTaxonomy (without the "class:" prefix).
func normalizeSecurityModelCategory(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	value = strings.TrimPrefix(value, "class:")
	value = strings.NewReplacer(" ", "_", "-", "_").Replace(value)
	switch value {
	case "sqli", "sql":
		return "sql_injection"
	case "cmdi", "command", "os_command_injection", "rce":
		return "command_injection"
	case "path", "pathtraver", "directory_traversal", "lfi":
		return "path_traversal"
	case "cross_site_scripting":
		return "xss"
	case "unsafe_deserialization", "insecure_deserialization":
		return "deserialization"
	case "redirect":
		return "open_redirect"
	case "ssti":
		return "template_injection"
	case "access_control", "broken_access_control", "authz":
		return "authorization"
	case "idor", "bola":
		return "object_authorization"
	}
	return value
}

// normalizedSecurityModelCategories returns a fresh slice: entries cloned from
// the shared built-in library must never be mutated in place.
func normalizedSecurityModelCategories(values []string) []string {
	result := make([]string, 0, len(values))
	for _, value := range values {
		if normalized := normalizeSecurityModelCategory(value); normalized != "" {
			result = append(result, normalized)
		}
	}
	return result
}

// securityModelCategoryForFinding maps a finding to a library category.
func securityModelCategoryForFinding(finding models.Finding) string {
	key, _ := findingTaxonomy(finding)
	return normalizeSecurityModelCategory(key)
}

// securityModelSinkPresentation gives the sink-discovery labels for a model
// category so model sinks merge with the built-in patterns' risks.
func securityModelSinkPresentation(category string) (risk, severity, cwe, title string) {
	switch category {
	case "sql_injection":
		return "SQL Injection", "high", "CWE-89", "SQL execution sink"
	case "nosql_injection":
		return "NoSQL Injection", "high", "CWE-943", "NoSQL query operator sink"
	case "command_injection":
		return "Command Injection", "critical", "CWE-78", "OS command execution sink"
	case "code_injection":
		return "Code Injection", "critical", "CWE-94", "Dynamic code evaluation sink"
	case "ssrf":
		return "SSRF", "high", "CWE-918", "Outbound request sink"
	case "path_traversal":
		return "Path Traversal", "high", "CWE-22", "Filesystem access sink"
	case "xss":
		return "XSS", "medium", "CWE-79", "HTML/script rendering sink"
	case "deserialization":
		return "Unsafe Deserialization", "critical", "CWE-502", "Deserialization sink"
	case "xxe":
		return "XXE", "high", "CWE-611", "XML parser sink"
	case "open_redirect":
		return "Open Redirect", "medium", "CWE-601", "Redirect sink"
	case "ldap_injection":
		return "LDAP Injection", "high", "CWE-90", "LDAP query sink"
	case "xpath_injection":
		return "XPath Injection", "high", "CWE-643", "XPath evaluation sink"
	case "template_injection":
		return "Template Injection", "critical", "CWE-1336", "Template evaluation sink"
	case "log_injection":
		return "Log Injection", "low", "CWE-117", "Log write sink"
	case "response_splitting":
		return "HTTP Response Splitting", "medium", "CWE-113", "Response header sink"
	case "buffer_overflow":
		return "Buffer Overflow", "high", "CWE-120", "Unbounded memory copy"
	case "format_string":
		return "Format String", "high", "CWE-134", "Non-literal format string"
	}
	return "", "", "", ""
}
