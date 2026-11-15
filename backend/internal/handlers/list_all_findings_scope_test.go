package handlers

import (
	"strings"
	"testing"

	"github.com/aicr/platform/internal/models"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

func dryRunFindingScopeSQL(t *testing.T, role, deptID string) string {
	t.Helper()
	db, err := gorm.Open(postgres.New(postgres.Config{DSN: "host=localhost user=test dbname=test", PreferSimpleProtocol: true}), &gorm.Config{DryRun: true, DisableAutomaticPing: true})
	if err != nil {
		t.Fatal(err)
	}
	var out []models.Finding
	stmt := scopeAllFindingsToUser(db.Model(&models.Finding{}), role, "user-1", deptID).Find(&out).Statement
	return stmt.SQL.String()
}

func TestListAllFindingsScopesEveryNonGlobalRole(t *testing.T) {
	for _, role := range []string{models.RoleDeptAdmin, models.RoleMember, "", "unknown_role"} {
		sql := dryRunFindingScopeSQL(t, role, "")
		if !strings.Contains(sql, "sp.owner_id") || !strings.Contains(sql, "project_members") {
			t.Fatalf("role %q received unscoped findings query: %s", role, sql)
		}
	}
	for _, role := range []string{models.RoleSuperAdmin, models.RoleSecurityOfficer} {
		if sql := dryRunFindingScopeSQL(t, role, "dept-1"); strings.Contains(sql, "sp.owner_id") || strings.Contains(sql, "1 = 0") {
			t.Fatalf("%s should stay unscoped: %s", role, sql)
		}
	}
	if sql := dryRunFindingScopeSQL(t, models.RoleAuditor, "dept-1"); !strings.Contains(sql, "1 = 0") {
		t.Fatalf("auditor must not list findings: %s", sql)
	}
}

func TestListAllFindingsDeptAdminSeesOwnDepartmentOnly(t *testing.T) {
	sql := dryRunFindingScopeSQL(t, models.RoleDeptAdmin, "dept-1")
	if !strings.Contains(sql, "sp.department_id") {
		t.Fatalf("dept_admin should be scoped to its department: %s", sql)
	}
	if sql := dryRunFindingScopeSQL(t, models.RoleMember, "dept-1"); strings.Contains(sql, "department_id") {
		t.Fatalf("member scope must not be widened to department: %s", sql)
	}
}
