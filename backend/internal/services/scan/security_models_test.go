package scan

// Regression cases recorded on 2026-10-13 (formerly security_models_1013_test.go).

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/models"
)

func TestBuiltinSecurityModelLibraryCompilesCleanly(t *testing.T) {
	library := builtinSecurityModelLibrary()
	if len(library.Errors) > 0 {
		t.Fatalf("built-in model errors: %v", library.Errors)
	}
	if len(library.Sources) < 10 || len(library.Sinks) < 30 || len(library.Sanitizers) < 10 || len(library.Defenses) < 10 || len(library.AutoEscape) < 8 {
		t.Fatalf("library unexpectedly small: sources=%d sinks=%d sanitizers=%d defenses=%d escape=%d",
			len(library.Sources), len(library.Sinks), len(library.Sanitizers), len(library.Defenses), len(library.AutoEscape))
	}
	for _, sink := range library.Sinks {
		if risk, _, _, _ := securityModelSinkPresentation(sink.Category); risk == "" {
			t.Fatalf("sink %s has category %q without a discovery presentation", sink.ID, sink.Category)
		}
	}
	if library.Fingerprint() == "" || library.Fingerprint() != builtinSecurityModelLibrary().Fingerprint() {
		t.Fatal("fingerprint must be stable")
	}
}

func TestSecurityModelQueries(t *testing.T) {
	library := builtinSecurityModelLibrary()
	if ids := library.matchingSources("UserController.java", `public String find(@RequestParam String name) {`); len(ids) == 0 {
		t.Fatal("spring binding must be a source")
	}
	if ids := library.matchingSanitizers("View.java", "xss", `String safe = HtmlUtils.htmlEscape(name);`); len(ids) == 0 {
		t.Fatal("HtmlUtils.htmlEscape must sanitize xss")
	}
	if ids := library.matchingSanitizers("View.java", "sql_injection", `String safe = HtmlUtils.htmlEscape(name);`); len(ids) != 0 {
		t.Fatal("an HTML encoder must not count as an SQL sanitizer")
	}
	if categories := library.matchingSinks("UserMapper.xml", `select * from user order by ${sort}`); !stringSliceContainsFold(categories, "sql_injection") {
		t.Fatalf("mybatis ${} in a mapper must be an SQL sink, got %v", categories)
	}
	if categories := library.matchingSinks("notes.xml", `<value>${placeholder}</value>`); stringSliceContainsFold(categories, "sql_injection") {
		t.Fatal("file-scoped sink must not apply to unrelated xml")
	}
}

func TestRepositoryAndProjectSecurityModelsExtendLibrary(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, ".aicr"), 0o755); err != nil {
		t.Fatal(err)
	}
	override := `
sanitizers:
  - id: html-encoders
    categories: [xss]
    pattern: '\bcompanyEscape\s*\('
sinks:
  - id: company-raw-query
    languages: [java]
    category: sql
    pattern: '\bRawDao\.run\s*\('
  - id: broken
    category: sql_injection
    pattern: '('
`
	if err := os.WriteFile(filepath.Join(root, ".aicr", "security-models.yaml"), []byte(override), 0o644); err != nil {
		t.Fatal(err)
	}
	library := loadSecurityModelLibrary(nil, "", root)
	if len(library.Errors) != 1 || !strings.Contains(library.Errors[0], "broken") {
		t.Fatalf("invalid pattern must be reported and skipped: %v", library.Errors)
	}
	if ids := library.matchingSanitizers("A.java", "xss", "companyEscape(x)"); len(ids) != 1 {
		t.Fatal("repository sanitizer must replace the built-in entry with the same id")
	}
	if ids := library.matchingSanitizers("A.java", "xss", "HtmlUtils.htmlEscape(x)"); len(ids) != 0 {
		t.Fatal("replaced entry must no longer match its old pattern")
	}
	if categories := library.matchingSinks("A.java", "RawDao.run(sql)"); !stringSliceContainsFold(categories, "sql_injection") {
		t.Fatal("repository sink with alias category must normalize to sql_injection")
	}
	if builtinSecurityModelLibrary().matchingSinks("A.java", "RawDao.run(sql)") != nil {
		t.Fatal("repository overrides must not leak into the shared built-in library")
	}
	if err := library.mergeProjectEntry(models.ProjectSecurityModel{Base: models.Base{ID: "e1"}, Kind: "path_rule", EntryJSON: `{"id":"demo","kind":"not_production","paths":["demo/**"],"reason":"演示模块不发布"}`}); err != nil {
		t.Fatal(err)
	}
	library.finish()
	if rule := library.pathRuleFor("demo/web/Login.java", "xss"); rule == nil || rule.Kind != "not_production" {
		t.Fatalf("approved path rule must apply: %+v", rule)
	}
	if rule := library.pathRuleFor("src/web/Login.java", "xss"); rule != nil {
		t.Fatal("path rule must be scoped")
	}
}

func TestModelSinksAddDiscoveryCoverage(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "Directory.java")
	source := "class Directory {\n  Object find(String user) {\n    return ldapTemplate.search(\"ou=people\", \"(uid=\" + user + \")\", mapper);\n  }\n}\n"
	if err := os.WriteFile(path, []byte(source), 0o644); err != nil {
		t.Fatal(err)
	}
	builtinOnly, _ := discoverSinkCandidatesWithModels(context.Background(), &models.ScanTask{}, root, []string{path}, nil)
	withModels, _ := discoverSinkCandidatesWithReport(context.Background(), &models.ScanTask{}, root, []string{path})
	found := false
	for _, finding := range withModels {
		if finding.CWE == "CWE-90" && finding.LineNumber == 3 && strings.Contains(finding.FindingMetadata, "java-ldap") {
			found = true
		}
	}
	if !found {
		t.Fatalf("model library must discover the LDAP sink: %+v", withModels)
	}
	for _, finding := range builtinOnly {
		if finding.CWE == "CWE-90" {
			t.Fatal("built-in patterns have no LDAP sink; the model library adds it")
		}
	}
}
