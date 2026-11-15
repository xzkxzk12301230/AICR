package handlers

// Role access matrix for the RBAC tightening (access_scope.go).
//
// The pure tests always run. The end-to-end matrix runs the real
// authenticated routes against PostgreSQL and only runs when
// AICR_TEST_DATABASE_URL is set, e.g.
//   AICR_TEST_DATABASE_URL='postgres://postgres@localhost:5432/aicr_test?sslmode=disable' go test ./internal/handlers -run RBAC

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/aicr/platform/internal/config"
	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/auth"
	"github.com/gin-gonic/gin"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

var allRoles = []string{models.RoleSuperAdmin, models.RoleDeptAdmin, models.RoleMember, models.RoleSecurityOfficer, models.RoleAuditor}

func TestRBACRoleCapabilityTable(t *testing.T) {
	type caps struct {
		seesAll, readsProjects, findingDetail, modifyProjects, auditFindings, auditLogs, globalStats bool
	}
	want := map[string]caps{
		models.RoleSuperAdmin:      {true, true, true, true, true, true, true},
		models.RoleDeptAdmin:       {false, true, true, true, true, false, false},
		models.RoleMember:          {false, true, true, true, true, false, false},
		models.RoleSecurityOfficer: {true, true, true, false, true, false, true},
		models.RoleAuditor:         {false, false, false, false, false, true, true},
		"unknown":                  {false, true, true, false, false, false, false},
	}
	for role, w := range want {
		got := caps{roleSeesAllProjects(role), roleCanReadProjectData(role), roleCanViewFindingDetail(role), roleCanModifyProjects(role), roleCanAuditFindings(role), roleCanReadAuditLogs(role), roleFindingStatsGlobal(role)}
		if got != w {
			t.Errorf("role %q capabilities = %+v, want %+v", role, got, w)
		}
	}
}

func TestRBACRoleGrantRules(t *testing.T) {
	for _, target := range allRoles {
		if !roleGrantableBy(models.RoleSuperAdmin, target) {
			t.Errorf("super_admin must be able to grant %s", target)
		}
		wantDept := target == models.RoleMember
		if got := roleGrantableBy(models.RoleDeptAdmin, target); got != wantDept {
			t.Errorf("dept_admin grant %s = %v, want %v", target, got, wantDept)
		}
		for _, actor := range []string{models.RoleMember, models.RoleSecurityOfficer, models.RoleAuditor} {
			if roleGrantableBy(actor, target) {
				t.Errorf("%s must not grant %s", actor, target)
			}
		}
	}
	if roleGrantableBy(models.RoleSuperAdmin, "root") {
		t.Error("unknown roles must never be grantable")
	}
}

func TestRBACSecurityOfficerAuditFields(t *testing.T) {
	if denied := restrictedAuditFields(models.RoleSecurityOfficer, []string{"status", "review_comment", "confidence"}); len(denied) != 0 {
		t.Fatalf("verdict fields must be allowed: %v", denied)
	}
	denied := restrictedAuditFields(models.RoleSecurityOfficer, []string{"status", "title", "code_snippet"})
	sort.Strings(denied)
	if strings.Join(denied, ",") != "code_snippet,title" {
		t.Fatalf("content fields must be denied: %v", denied)
	}
	if denied := restrictedAuditFields(models.RoleMember, []string{"title"}); len(denied) != 0 {
		t.Fatalf("project writers keep full edit: %v", denied)
	}
}

func TestRBACProjectScopeConditionPerRole(t *testing.T) {
	for _, role := range []string{models.RoleSuperAdmin, models.RoleSecurityOfficer} {
		if _, _, unrestricted := projectScopeCondition(role, "u", "d"); !unrestricted {
			t.Errorf("%s must be unrestricted", role)
		}
	}
	if cond, _, _ := projectScopeCondition(models.RoleAuditor, "u", "d"); cond != "1 = 0" {
		t.Errorf("auditor must see no projects, got %q", cond)
	}
	if cond, args, _ := projectScopeCondition(models.RoleMember, "u", "dept-1"); strings.Contains(cond, "department_id") || len(args) != 2 {
		t.Errorf("member must not get department scope: %q %v", cond, args)
	}
	if cond, args, _ := projectScopeCondition(models.RoleDeptAdmin, "u", "dept-1"); !strings.Contains(cond, "sp.department_id") || args[0] != "dept-1" {
		t.Errorf("dept_admin must get department scope: %q %v", cond, args)
	}
	if cond, _, _ := projectScopeCondition(models.RoleDeptAdmin, "u", ""); strings.Contains(cond, "department_id") {
		t.Errorf("dept_admin without department falls back to own/member: %q", cond)
	}
	if cond, _, _ := projectScopeCondition(models.RoleMember, "", ""); cond != "1 = 0" {
		t.Errorf("empty user id must see nothing, got %q", cond)
	}
}

func TestRBACCanUserAccessProjectWithoutDB(t *testing.T) {
	deptA, deptB := "dept-a", "dept-b"
	h := &Handler{}
	project := &models.Project{OwnerID: "owner", DepartmentID: &deptA}
	project.ID = "p1"
	user := func(id, role string, dept *string) *models.User {
		u := &models.User{Role: role, DepartmentID: dept}
		u.ID = id
		return u
	}
	cases := []struct {
		name string
		user *models.User
		want bool
	}{
		{"super_admin", user("x", models.RoleSuperAdmin, nil), true},
		{"security_officer other dept", user("x", models.RoleSecurityOfficer, &deptB), true},
		{"auditor even as owner", user("owner", models.RoleAuditor, &deptA), false},
		{"member owner", user("owner", models.RoleMember, &deptB), true},
		{"member same dept not owner", user("x", models.RoleMember, &deptA), false},
		{"dept_admin same dept", user("x", models.RoleDeptAdmin, &deptA), true},
		{"dept_admin other dept", user("x", models.RoleDeptAdmin, &deptB), false},
	}
	for _, tc := range cases {
		if got := h.canUserAccessProject(tc.user, project); got != tc.want {
			t.Errorf("%s: got %v want %v", tc.name, got, tc.want)
		}
	}
}

// ---- end-to-end matrix against PostgreSQL ----

type rbacFixture struct {
	t      *testing.T
	db     *gorm.DB
	router *gin.Engine
	users  map[string]models.User // by key
	tokens map[string]string
	// projects
	pOwn, pDeptA, pMember, pDeptB models.Project
	scans                         map[string]models.ScanTask // by project key
	findings                      map[string]models.Finding  // by project key
}

func newRBACFixture(t *testing.T) *rbacFixture {
	t.Helper()
	dsn := os.Getenv("AICR_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set AICR_TEST_DATABASE_URL to run the PostgreSQL RBAC matrix")
	}
	quiet := &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)}
	admin, err := gorm.Open(postgres.Open(dsn), quiet)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	schema := fmt.Sprintf("rbac_%d", time.Now().UnixNano())
	if err := admin.Exec("CREATE SCHEMA " + schema).Error; err != nil {
		t.Fatalf("create schema: %v", err)
	}
	separator := "?"
	if strings.Contains(dsn, "?") {
		separator = "&"
	}
	db, err := gorm.Open(postgres.Open(dsn+separator+"search_path="+schema), quiet)
	if err != nil {
		t.Fatalf("connect schema: %v", err)
	}
	if err := db.AutoMigrate(models.AllModels()...); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	previousConfig := config.Config
	config.Config = &config.AppConfig{JWTSecret: "rbac-test-secret", JWTExpireHours: 1, RefreshExpireHours: 1}
	t.Cleanup(func() {
		config.Config = previousConfig
		if sqlDB, err := db.DB(); err == nil {
			_ = sqlDB.Close()
		}
		admin.Exec("DROP SCHEMA " + schema + " CASCADE")
		if sqlDB, err := admin.DB(); err == nil {
			_ = sqlDB.Close()
		}
	})
	gin.SetMode(gin.TestMode)
	f := &rbacFixture{t: t, db: db, users: map[string]models.User{}, tokens: map[string]string{}, scans: map[string]models.ScanTask{}, findings: map[string]models.Finding{}}
	h := &Handler{DB: db}
	f.router = gin.New()
	h.registerAuthenticatedRoutes(f.router)
	h.registerCICDRoutes(f.router.Group("/api/v1/cicd"))

	deptA := models.Department{Name: "A"}
	deptB := models.Department{Name: "B"}
	f.mustCreate(&deptA)
	f.mustCreate(&deptB)
	addUser := func(key, role string, dept *models.Department) {
		u := models.User{Email: key + "@example.com", Username: key, Role: role, IsActive: true}
		if dept != nil {
			id := dept.ID
			u.DepartmentID = &id
		}
		f.mustCreate(&u)
		f.users[key] = u
		token, err := auth.GenerateToken(u.ID, u.Email, u.Role)
		if err != nil {
			t.Fatal(err)
		}
		f.tokens[key] = token
	}
	addUser("super", models.RoleSuperAdmin, nil)
	addUser("deptadminA", models.RoleDeptAdmin, &deptA)
	addUser("deptadminB", models.RoleDeptAdmin, &deptB)
	addUser("memberA", models.RoleMember, &deptA)
	addUser("security", models.RoleSecurityOfficer, &deptB)
	addUser("auditor", models.RoleAuditor, &deptB)

	project := func(name, owner string, dept *models.Department) models.Project {
		p := models.Project{Name: name, RepoType: "upload", RepoBranch: "main", OwnerID: f.users[owner].ID, Status: "active"}
		if dept != nil {
			id := dept.ID
			p.DepartmentID = &id
		}
		f.mustCreate(&p)
		return p
	}
	// memberA owns pOwn; pDeptA is in memberA's department but not theirs;
	// pMember is another department's project memberA joined; pDeptB is
	// purely department B.
	f.pOwn = project("own", "memberA", &deptA)
	f.pDeptA = project("dept-a", "super", &deptA)
	f.pMember = project("joined", "super", &deptB)
	f.pDeptB = project("dept-b", "deptadminB", &deptB)
	f.mustCreate(&models.ProjectMember{ProjectID: f.pMember.ID, UserID: f.users["memberA"].ID, Role: "editor", AddedBy: f.users["super"].ID})

	for key, p := range map[string]models.Project{"own": f.pOwn, "deptA": f.pDeptA, "member": f.pMember, "deptB": f.pDeptB} {
		completed := time.Now()
		task := models.ScanTask{ProjectID: p.ID, UserID: p.OwnerID, Status: "completed", ScanType: "full", Config: "{}", CompletedAt: &completed}
		f.mustCreate(&task)
		finding := models.Finding{
			ScanTaskID: task.ID, ProjectID: p.ID, FilePath: "app/db.go", LineNumber: 10, EndLine: 12,
			Severity: "high", Scanner: "semgrep", Title: "SQL 注入 " + key, Description: "拼接 SQL",
			CodeSnippet: "db.Query(\"SELECT \" + input)", Status: "open", VerificationStatus: "confirmed", Confidence: 0.9,
		}
		f.mustCreate(&finding)
		f.scans[key] = task
		f.findings[key] = finding
	}
	return f
}

func (f *rbacFixture) mustCreate(value interface{}) {
	f.t.Helper()
	if err := f.db.Create(value).Error; err != nil {
		f.t.Fatalf("create %T: %v", value, err)
	}
}

func (f *rbacFixture) call(user, method, path, body string) (int, map[string]interface{}) {
	f.t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+f.tokens[user])
	w := httptest.NewRecorder()
	f.router.ServeHTTP(w, req)
	payload := map[string]interface{}{}
	_ = json.Unmarshal(w.Body.Bytes(), &payload)
	return w.Code, payload
}

// projectIDsOf collects project ids from list items, reading key (a project
// id field) on each item.
func projectIDsOf(payload map[string]interface{}, key string) map[string]bool {
	out := map[string]bool{}
	raw, _ := payload["items"].([]interface{})
	for _, item := range raw {
		if typed, ok := item.(map[string]interface{}); ok {
			if id, ok := typed[key].(string); ok {
				out[id] = true
			}
		}
	}
	return out
}

func (f *rbacFixture) names(ids map[string]bool) string {
	byID := map[string]string{f.pOwn.ID: "own", f.pDeptA.ID: "deptA", f.pMember.ID: "member", f.pDeptB.ID: "deptB"}
	var out []string
	for id := range ids {
		if name, ok := byID[id]; ok {
			out = append(out, name)
		} else {
			out = append(out, "other")
		}
	}
	sort.Strings(out)
	return strings.Join(out, ",")
}

func TestRBACAccessMatrixPG(t *testing.T) {
	f := newRBACFixture(t)

	// Visible projects per role (list endpoints). "-" means 403.
	visible := map[string]string{
		"super":      "deptA,deptB,member,own",
		"deptadminA": "deptA,own",
		"deptadminB": "deptB,member",
		"memberA":    "member,own",
		"security":   "deptA,deptB,member,own",
		"auditor":    "-",
	}
	for user, want := range visible {
		t.Run("list/"+user, func(t *testing.T) {
			checks := []struct{ path, key string }{
				{"/api/v1/projects?page_size=100", "id"},
				{"/api/v1/scans?page_size=100", "project_id"},
				{"/api/v1/findings?page_size=100", "project_id"},
			}
			for _, check := range checks {
				code, payload := f.call(user, http.MethodGet, check.path, "")
				if want == "-" {
					if code != http.StatusForbidden {
						t.Errorf("%s %s: want 403, got %d", user, check.path, code)
					}
					continue
				}
				if code != http.StatusOK {
					t.Errorf("%s %s: want 200, got %d %v", user, check.path, code, payload)
					continue
				}
				if got := f.names(projectIDsOf(payload, check.key)); got != want {
					t.Errorf("%s %s: visible %q, want %q", user, check.path, got, want)
				}
			}
			code, _ := f.call(user, http.MethodGet, "/api/v1/findings/review-queue", "")
			if (want == "-") != (code == http.StatusForbidden) {
				t.Errorf("%s review-queue: got %d", user, code)
			}
		})
	}

	// Single-object reads on the cross-department project pDeptB and the
	// same-department project pDeptA.
	type readCase struct {
		user         string
		deptA, deptB int
	}
	reads := []readCase{
		{"super", 200, 200},
		{"deptadminA", 200, 403},
		{"memberA", 403, 403},
		{"security", 200, 200},
		{"auditor", 403, 403},
	}
	for _, rc := range reads {
		for key, want := range map[string]int{"deptA": rc.deptA, "deptB": rc.deptB} {
			project := f.pDeptA
			if key == "deptB" {
				project = f.pDeptB
			}
			scan := f.scans[key]
			finding := f.findings[key]
			for _, path := range []string{
				"/api/v1/projects/" + project.ID,
				"/api/v1/scans/" + scan.ID,
				"/api/v1/scans/" + scan.ID + "/findings",
				"/api/v1/scans/" + scan.ID + "/report",
				"/api/v1/scans/" + scan.ID + "/report/download?format=json",
				"/api/v1/scans/" + scan.ID + "/sarif",
				"/api/v1/findings/" + finding.ID,
				"/api/v1/findings/" + finding.ID + "/chain",
			} {
				code, payload := f.call(rc.user, http.MethodGet, path, "")
				if code != want {
					t.Errorf("%s GET %s (%s): got %d want %d %v", rc.user, path, key, code, want, payload)
				}
			}
		}
	}
	// member still reads the project it joined in another department.
	if code, _ := f.call("memberA", http.MethodGet, "/api/v1/findings/"+f.findings["member"].ID, ""); code != 200 {
		t.Errorf("memberA must read finding of joined project, got %d", code)
	}

	// Finding audit on the cross-department finding.
	audit := map[string]int{"super": 200, "deptadminA": 403, "memberA": 403, "security": 200, "auditor": 403}
	for user, want := range audit {
		code, payload := f.call(user, http.MethodPut, "/api/v1/findings/"+f.findings["deptB"].ID, `{"status":"confirmed","review_comment":"复核确认"}`)
		if code != want {
			t.Errorf("%s audit finding deptB: got %d want %d %v", user, code, want, payload)
		}
	}
	// security_officer closes a false positive on a project it has no other
	// relation to, but cannot rewrite the finding's content.
	if code, payload := f.call("security", http.MethodPut, "/api/v1/findings/"+f.findings["deptA"].ID, `{"status":"false_positive","review_comment":"误报：入参已白名单校验"}`); code != 200 {
		t.Errorf("security close false positive: %d %v", code, payload)
	}
	var closed models.Finding
	f.db.First(&closed, "id = ?", f.findings["deptA"].ID)
	if closed.Status != "false_positive" || closed.VerificationStatus != "rejected" {
		t.Errorf("false positive not recorded: %+v", closed.Status)
	}
	if code, _ := f.call("security", http.MethodPut, "/api/v1/findings/"+f.findings["deptB"].ID, `{"title":"改写标题"}`); code != 403 {
		t.Errorf("security must not edit finding content, got %d", code)
	}
	if code, _ := f.call("security", http.MethodPatch, "/api/v1/agent-tasks/"+f.scans["deptB"].ID+"/findings/"+f.findings["deptB"].ID, `{"status":"open"}`); code == 403 {
		t.Errorf("security must be able to set finding status via agent-task endpoint")
	}
	if code, _ := f.call("security", http.MethodPost, "/api/v1/findings/"+f.findings["deptB"].ID+"/false-positive-feedback", `{"reason":"business_intent"}`); code == 403 {
		t.Errorf("security must be able to submit false-positive feedback")
	}
	// Writes that are not finding audit stay closed to security_officer and auditor.
	for _, user := range []string{"security", "auditor"} {
		for _, call := range []struct{ method, path, body string }{
			{http.MethodPost, "/api/v1/projects", `{"name":"x","repo_type":"upload"}`},
			{http.MethodPut, "/api/v1/projects/" + f.pDeptB.ID, `{"name":"x","repo_type":"upload"}`},
			{http.MethodDelete, "/api/v1/projects/" + f.pDeptB.ID, ""},
			{http.MethodPost, "/api/v1/projects/" + f.pDeptB.ID + "/scan", `{"scan_type":"bogus"}`},
			{http.MethodPost, "/api/v1/scans", `{}`},
			{http.MethodPost, "/api/v1/projects/" + f.pDeptB.ID + "/members", `{}`},
			{http.MethodPost, "/api/v1/finding-suppressions", `{"finding_id":"` + f.findings["deptB"].ID + `"}`},
			{http.MethodPost, "/api/v1/findings/" + f.findings["deptB"].ID + "/fix-proposals", `{}`},
			{http.MethodPost, "/api/v1/scans/" + f.scans["deptB"].ID + "/findings/manual", `{}`},
			{http.MethodPost, "/api/v1/llm/config", `{}`},
			{http.MethodPost, "/api/v1/members", `{}`},
			{http.MethodPost, "/api/v1/departments", `{}`},
			{http.MethodPut, "/api/v1/settings", `{}`},
			{http.MethodPost, "/api/v1/prompt-templates", `{}`},
			{http.MethodPost, "/api/v1/license/upload", `{}`},
		} {
			if code, _ := f.call(user, call.method, call.path, call.body); code != http.StatusForbidden {
				t.Errorf("%s %s %s: want 403, got %d", user, call.method, call.path, code)
			}
		}
	}
	if code, _ := f.call("auditor", http.MethodPut, "/api/v1/findings/"+f.findings["deptB"].ID, `{"status":"confirmed"}`); code != 403 {
		t.Errorf("auditor must not audit findings, got %d", code)
	}

	// Create project / start scan for project writers (400 = past the role
	// gate with a deliberately invalid scan type).
	for _, user := range []string{"super", "deptadminA", "memberA"} {
		if code, payload := f.call(user, http.MethodPost, "/api/v1/projects", `{"name":"new-`+user+`","repo_type":"upload"}`); code != http.StatusCreated {
			t.Errorf("%s create project: %d %v", user, code, payload)
		}
	}
	if code, _ := f.call("memberA", http.MethodPost, "/api/v1/projects/"+f.pOwn.ID+"/scan", `{"scan_type":"bogus"}`); code != http.StatusBadRequest {
		t.Errorf("memberA start scan on own project should pass role gate, got %d", code)
	}
	if code, _ := f.call("memberA", http.MethodPost, "/api/v1/projects/"+f.pDeptA.ID+"/scan", `{"scan_type":"bogus"}`); code != http.StatusForbidden {
		t.Errorf("memberA must not scan a same-department project it does not own, got %d", code)
	}

	// Finding statistics: everyone gets counts; global for super_admin,
	// security_officer and auditor, scoped otherwise. No finding content.
	var formalTotal int64
	applyFormalFindingScope(f.db.Model(&models.Finding{}), "").Count(&formalTotal)
	for user, wantScope := range map[string]string{"super": "global", "security": "global", "auditor": "global", "memberA": "scoped", "deptadminA": "scoped"} {
		code, payload := f.call(user, http.MethodGet, "/api/v1/findings/stats", "")
		if code != 200 {
			t.Errorf("%s stats: %d %v", user, code, payload)
			continue
		}
		if payload["scope"] != wantScope {
			t.Errorf("%s stats scope %v want %s", user, payload["scope"], wantScope)
		}
		if wantScope == "global" && int64(payload["total"].(float64)) != formalTotal {
			t.Errorf("%s stats total %v want %d", user, payload["total"], formalTotal)
		}
		raw, _ := json.Marshal(payload)
		if strings.Contains(string(raw), "SQL 注入") || strings.Contains(string(raw), "db.Query") || strings.Contains(string(raw), f.findings["deptB"].ID) {
			t.Errorf("%s stats leaked finding content: %s", user, raw)
		}
	}
	// memberA sees own + joined (deptA's finding was closed above anyway).
	if _, payload := f.call("memberA", http.MethodGet, "/api/v1/findings/stats", ""); int64(payload["total"].(float64)) > 2 {
		t.Errorf("memberA stats must be scoped to own/joined projects: %v", payload["total"])
	}
	if code, payload := f.call("auditor", http.MethodGet, "/api/v1/dashboard/stats", ""); code != 200 {
		t.Errorf("auditor dashboard stats: %d %v", code, payload)
	}

	// Audit log: super_admin and auditor only.
	for user, want := range map[string]int{"super": 200, "auditor": 200, "deptadminA": 403, "memberA": 403, "security": 403} {
		if code, _ := f.call(user, http.MethodGet, "/api/v1/audit-logs", ""); code != want {
			t.Errorf("%s audit-logs: got %d want %d", user, code, want)
		}
	}
	if code, payload := f.call("auditor", http.MethodGet, "/api/v1/audit-logs", ""); code == 200 {
		if total, _ := payload["total"].(float64); total == 0 {
			t.Errorf("auditor must see the global operation log (expected entries from earlier writes)")
		}
	}
}

func TestRBACRoleGrantPG(t *testing.T) {
	f := newRBACFixture(t)
	create := func(actor, role, name string) int {
		body := fmt.Sprintf(`{"email":"%s@example.com","username":"%s","password":"Passw0rd!x","full_name":"N","role":"%s"}`, name, name, role)
		code, _ := f.call(actor, http.MethodPost, "/api/v1/members", body)
		return code
	}
	if code := create("deptadminA", models.RoleSecurityOfficer, "so1"); code != 403 {
		t.Errorf("dept_admin granted security_officer: %d", code)
	}
	if code := create("deptadminA", models.RoleAuditor, "au1"); code != 403 {
		t.Errorf("dept_admin granted auditor: %d", code)
	}
	if code := create("deptadminA", models.RoleMember, "mb1"); code != 201 {
		t.Errorf("dept_admin must create member: %d", code)
	}
	if code := create("super", models.RoleSecurityOfficer, "so2"); code != 201 {
		t.Errorf("super_admin must grant security_officer: %d", code)
	}
	if code := create("super", models.RoleAuditor, "au2"); code != 201 {
		t.Errorf("super_admin must grant auditor: %d", code)
	}
	member := f.users["memberA"]
	for _, role := range []string{models.RoleSecurityOfficer, models.RoleAuditor, models.RoleDeptAdmin} {
		if code, _ := f.call("deptadminA", http.MethodPut, "/api/v1/members/"+member.ID+"/role", `{"role":"`+role+`"}`); code != 403 {
			t.Errorf("dept_admin promoted member to %s: %d", role, code)
		}
	}
	if code, _ := f.call("super", http.MethodPut, "/api/v1/members/"+member.ID+"/role", `{"role":"security_officer"}`); code != 200 {
		t.Errorf("super_admin must promote to security_officer: %d", code)
	}
	// dept_admin can no longer manage a security_officer of its department.
	if code, _ := f.call("deptadminA", http.MethodPut, "/api/v1/members/"+member.ID+"/role", `{"role":"member"}`); code != 403 {
		t.Errorf("dept_admin must not manage a security_officer: %d", code)
	}
	if code, _ := f.call("security", http.MethodPost, "/api/v1/members", `{}`); code != 403 {
		t.Errorf("security_officer must not manage members: %d", code)
	}
}

func (f *rbacFixture) apiToken(user string, scopes ...string) string {
	f.t.Helper()
	plain := generateAPIToken()
	scopesRaw, _ := json.Marshal(scopes)
	token := models.APIToken{UserID: f.users[user].ID, Name: "t", TokenHash: hashToken(plain), TokenPrefix: plain[:12], Scopes: string(scopesRaw), ProjectIDs: "[]", IsActive: true}
	f.mustCreate(&token)
	f.db.Model(&token).UpdateColumn("lineage_id", token.ID)
	return plain
}

func (f *rbacFixture) cicd(token, method, path, body string) (int, map[string]interface{}) {
	f.t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-AICR-Token", token)
	w := httptest.NewRecorder()
	f.router.ServeHTTP(w, req)
	payload := map[string]interface{}{}
	_ = json.Unmarshal(w.Body.Bytes(), &payload)
	return w.Code, payload
}

// API tokens follow the owner's role: a token of a user who later became
// security_officer reads everything but cannot trigger scans; an auditor's
// token reads no project data; a member's token loses department scope.
func TestRBACAPITokenFollowsRolePG(t *testing.T) {
	f := newRBACFixture(t)
	scopes := []string{"scan:trigger", "scan:read", "scan:list", "project:read", "finding:read"}
	want := map[string]string{
		"security": "deptA,deptB,member,own",
		"auditor":  "",
		"memberA":  "member,own",
	}
	for user, visible := range want {
		token := f.apiToken(user, scopes...)
		code, payload := f.cicd(token, http.MethodGet, "/api/v1/cicd/projects", "")
		if code != http.StatusOK {
			t.Errorf("%s cicd projects: %d %v", user, code, payload)
			continue
		}
		if got := f.names(projectIDsOf(payload, "project_id")); got != visible {
			t.Errorf("%s cicd projects visible %q want %q", user, got, visible)
		}
		if code, _ := f.cicd(token, http.MethodGet, "/api/v1/cicd/scan/"+f.scans["deptB"].ID+"/findings", ""); (code == http.StatusOK) != (user == "security") {
			t.Errorf("%s cicd scan findings deptB: %d", user, code)
		}
	}
	for _, user := range []string{"security", "auditor"} {
		token := f.apiToken(user, scopes...)
		if code, payload := f.cicd(token, http.MethodPost, "/api/v1/cicd/scan", `{"project_id":"`+f.pDeptB.ID+`"}`); code != http.StatusForbidden {
			t.Errorf("%s cicd trigger scan: want 403, got %d %v", user, code, payload)
		}
	}
}
