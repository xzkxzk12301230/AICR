package scan

import (
	"strings"
	"testing"
	"time"

	"github.com/aicr/platform/internal/models"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

func TestSavedProjectRuleSelectionAdmitsOnlyNewBuiltinsInAdditionToExplicitIDs(t *testing.T) {
	db, err := gorm.Open(postgres.New(postgres.Config{
		DSN:                  "host=localhost user=test dbname=test",
		PreferSimpleProtocol: true,
	}), &gorm.Config{DryRun: true, DisableAutomaticPing: true})
	if err != nil {
		t.Fatal(err)
	}
	query := applyProjectRuleSelection(db.Model(&models.AuditRule{}), []string{"selected-rule"}, time.Now().Add(-time.Hour))
	statement := query.Find(&[]models.AuditRule{}).Statement
	sql := strings.ToLower(statement.SQL.String())
	for _, expected := range []string{"id in", "is_builtin", "created_at"} {
		if !strings.Contains(sql, expected) {
			t.Fatalf("project rule selection query omitted %q: %s", expected, statement.SQL.String())
		}
	}
}

func TestEmptyLegacyProjectRuleSelectionRemainsStrictWithoutTimestamp(t *testing.T) {
	db, err := gorm.Open(postgres.New(postgres.Config{
		DSN:                  "host=localhost user=test dbname=test",
		PreferSimpleProtocol: true,
	}), &gorm.Config{DryRun: true, DisableAutomaticPing: true})
	if err != nil {
		t.Fatal(err)
	}
	statement := applyProjectRuleSelection(db.Model(&models.AuditRule{}), nil, time.Time{}).Find(&[]models.AuditRule{}).Statement
	if !strings.Contains(statement.SQL.String(), "1 = 0") {
		t.Fatalf("legacy empty selection unexpectedly enabled rules: %s", statement.SQL.String())
	}
}

func TestMultiLanguageProjectDoesNotExcludeJavaRules(t *testing.T) {
	db, err := gorm.Open(postgres.New(postgres.Config{
		DSN:                  "host=localhost user=test dbname=test",
		PreferSimpleProtocol: true,
	}), &gorm.Config{DryRun: true, DisableAutomaticPing: true})
	if err != nil {
		t.Fatal(err)
	}
	statement := applyScanProjectLanguageScope(db.Model(&models.AuditRule{}), "multi").Find(&[]models.AuditRule{}).Statement
	if strings.Contains(strings.ToLower(statement.SQL.String()), "language") {
		t.Fatalf("multi-language project still filtered language-specific rules: %s", statement.SQL.String())
	}

	javaRule := models.AuditRule{Language: "java"}
	if !auditRuleAppliesToFile(javaRule, "src/App.java") || !auditRuleAppliesToFile(javaRule, "views/input.jsp") {
		t.Fatal("Java rule did not apply to Java/JSP source")
	}
	if auditRuleAppliesToFile(javaRule, "frontend/app.js") {
		t.Fatal("Java rule leaked into a JavaScript source file")
	}
}

func TestExactLanguageProjectKeepsLanguageFilter(t *testing.T) {
	db, err := gorm.Open(postgres.New(postgres.Config{
		DSN:                  "host=localhost user=test dbname=test",
		PreferSimpleProtocol: true,
	}), &gorm.Config{DryRun: true, DisableAutomaticPing: true})
	if err != nil {
		t.Fatal(err)
	}
	statement := applyScanProjectLanguageScope(db.Model(&models.AuditRule{}), "Java").Find(&[]models.AuditRule{}).Statement
	if !strings.Contains(strings.ToLower(statement.SQL.String()), "lower(language)") {
		t.Fatalf("exact-language project lost its language filter: %s", statement.SQL.String())
	}
}

func TestLegacyMultiProjectSelectionAdmitsPreviouslyInvisibleLanguageBuiltins(t *testing.T) {
	db, err := gorm.Open(postgres.New(postgres.Config{
		DSN:                  "host=localhost user=test dbname=test",
		PreferSimpleProtocol: true,
	}), &gorm.Config{DryRun: true, DisableAutomaticPing: true})
	if err != nil {
		t.Fatal(err)
	}
	statement := applyProjectRuleSelectionForProject(
		db.Model(&models.AuditRule{}), []string{"visible-multi-rule"}, time.Now().Add(-time.Hour), 0, "multi",
	).Find(&[]models.AuditRule{}).Statement
	sql := strings.ToLower(statement.SQL.String())
	if !strings.Contains(sql, "lower(language)") || !strings.Contains(sql, "is_builtin") {
		t.Fatalf("legacy multi-project selection still omits language built-ins: %s", statement.SQL.String())
	}

	versioned := applyProjectRuleSelectionForProject(
		db.Model(&models.AuditRule{}), []string{"visible-multi-rule"}, time.Now().Add(-time.Hour), projectRuleLanguageScopeVersion, "multi",
	).Find(&[]models.AuditRule{}).Statement
	if strings.Contains(strings.ToLower(versioned.SQL.String()), "lower(language)") {
		t.Fatalf("v2 selection did not honour explicit language-rule choices: %s", versioned.SQL.String())
	}
}
