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

func TestRBACRoleManageRules(t *testing.T) {
	for _, target := range allRoles {
		if !roleManageableBy(models.RoleSuperAdmin, target) {
			t.Errorf("super_admin must manage %s", target)
		}
		wantDept := target == models.RoleMember || target == models.RoleAuditor
		if got := roleManageableBy(models.RoleDeptAdmin, target); got != wantDept {
			t.Errorf("dept_admin manage %s = %v, want %v", target, got, wantDept)
		}
		for _, actor := range []string{models.RoleMember, models.RoleSecurityOfficer, models.RoleAuditor} {
			if roleManageableBy(actor, target) {
				t.Errorf("%s must not manage %s", actor, target)
			}
		}
	}
	// Managing an auditor does not mean granting it.
	if roleGrantableBy(models.RoleDeptAdmin, models.RoleAuditor) {
		t.Error("dept_admin must not grant auditor")
	}
}

// dept_admin creates auditors (in its own department, enforced by
// CreateMember) but never changes an auditor's role, never turns a member
// into an auditor and never deletes an auditor; super_admin is unaffected.
func TestRBACRoleCreateChangeDeleteRules(t *testing.T) {
	for _, target := range allRoles {
		if !roleCreatableBy(models.RoleSuperAdmin, target) || !roleDeletableBy(models.RoleSuperAdmin, target) {
			t.Errorf("super_admin must create and delete %s", target)
		}
		wantCreate := target == models.RoleMember || target == models.RoleAuditor
		if got := roleCreatableBy(models.RoleDeptAdmin, target); got != wantCreate {
			t.Errorf("dept_admin create %s = %v, want %v", target, got, wantCreate)
		}
		if got := roleDeletableBy(models.RoleDeptAdmin, target); got != (target == models.RoleMember) {
			t.Errorf("dept_admin delete %s = %v", target, got)
		}
		for _, current := range allRoles {
			if !roleChangeableBy(models.RoleSuperAdmin, current, target) {
				t.Errorf("super_admin must change %s to %s", current, target)
			}
			want := current == models.RoleMember && target == models.RoleMember
			if got := roleChangeableBy(models.RoleDeptAdmin, current, target); got != want {
				t.Errorf("dept_admin change %s to %s = %v, want %v", current, target, got, want)
			}
		}
		for _, actor := range []string{models.RoleMember, models.RoleSecurityOfficer, models.RoleAuditor} {
			if roleCreatableBy(actor, target) || roleDeletableBy(actor, target) || roleChangeableBy(actor, models.RoleMember, target) {
				t.Errorf("%s must not create, delete or change to %s", actor, target)
			}
		}
	}
	if roleCreatableBy(models.RoleSuperAdmin, "root") || roleChangeableBy(models.RoleSuperAdmin, models.RoleMember, "root") {
		t.Error("unknown roles must never be creatable or assignable")
	}
}

func TestRBACProjectNameListRole(t *testing.T) {
	for _, role := range append(allRoles, "unknown", "") {
		if got := roleListsProjectNamesOnly(role); got != (role == models.RoleAuditor) {
			t.Errorf("roleListsProjectNamesOnly(%q) = %v", role, got)
		}
	}
	// The minimal DTO must not grow sensitive fields.
	raw, _ := json.Marshal(projectNameItem{ID: "p", Name: "n", DepartmentName: "d", CreatedAt: time.Unix(0, 0)})
	var keys map[string]interface{}
	_ = json.Unmarshal(raw, &keys)
	var got []string
	for key := range keys {
		got = append(got, key)
	}
	sort.Strings(got)
	if strings.Join(got, ",") != "created_at,department_name,id,name" {
		t.Errorf("projectNameItem fields = %v", got)
	}
}

func TestRBACSecurityOfficerAuditFields(t *testing.T) {
	if denied := restrictedAuditFields(models.RoleSecurityOfficer, []string{"status", "review_comment", "confidence", "severity"}); len(denied) != 0 {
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
	addUser("auditorA", models.RoleAuditor, &deptA)
	// auditorGlobal has no department: only super_admin creates such an
	// auditor, and it reads the whole log, all counts and all project names.
	addUser("auditorGlobal", models.RoleAuditor, nil)

	project := func(name, owner string, dept *models.Department) models.Project {
		p := models.Project{Name: name, Description: "内部描述-" + name, RepoType: "upload", RepoURL: "https://git.example.com/secret/" + name + ".git", RepoBranch: "main", OwnerID: f.users[owner].ID, Status: "active", Language: "go"}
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
				if user == "auditor" && strings.HasPrefix(check.path, "/api/v1/projects") {
					continue // auditor gets the minimal name list, checked below
				}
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

	// department-less auditor: GET /projects is the global minimal name list
	// (id, name, department name, created time) and leaks nothing else.
	t.Run("list/auditor-project-names", func(t *testing.T) {
		code, payload := f.call("auditorGlobal", http.MethodGet, "/api/v1/projects?page_size=100", "")
		if code != http.StatusOK {
			t.Fatalf("auditor project names: want 200, got %d %v", code, payload)
		}
		if got := f.names(projectIDsOf(payload, "id")); got != "deptA,deptB,member,own" {
			t.Errorf("auditor project names must be global, got %q", got)
		}
		allowed := map[string]bool{"id": true, "name": true, "department_name": true, "created_at": true}
		items, _ := payload["items"].([]interface{})
		for _, item := range items {
			row, _ := item.(map[string]interface{})
			for key := range row {
				if !allowed[key] {
					t.Errorf("auditor project list leaked field %q", key)
				}
			}
			if row["id"] == f.pDeptA.ID && (row["name"] != "dept-a" || row["department_name"] != "A") {
				t.Errorf("auditor project row = %v", row)
			}
		}
		raw, _ := json.Marshal(payload)
		for _, secret := range []string{"git.example.com", "内部描述", "repo_url", "ssh_cred", "description", "owner", "\"go\"", "repo_branch"} {
			if strings.Contains(string(raw), secret) {
				t.Errorf("auditor project list leaked %q: %s", secret, raw)
			}
		}
		// search matches names only, include_deleted is ignored.
		if _, payload := f.call("auditorGlobal", http.MethodGet, "/api/v1/projects?search=dept-a", ""); f.names(projectIDsOf(payload, "id")) != "deptA" {
			t.Errorf("auditor name search: %v", payload)
		}
		if _, payload := f.call("auditorGlobal", http.MethodGet, "/api/v1/projects?search=内部描述", ""); len(projectIDsOf(payload, "id")) != 0 {
			t.Errorf("auditor search must not match descriptions: %v", payload)
		}
		gone := models.Project{Name: "gone", RepoType: "upload", RepoBranch: "main", OwnerID: f.users["super"].ID, Status: "active"}
		f.mustCreate(&gone)
		f.db.Delete(&gone)
		if _, payload := f.call("auditorGlobal", http.MethodGet, "/api/v1/projects?include_deleted=true&page_size=100", ""); projectIDsOf(payload, "id")[gone.ID] {
			t.Errorf("auditor must not see deleted projects")
		}
		// project-level members list is not part of the name list.
		if code, _ := f.call("auditor", http.MethodGet, "/api/v1/projects/"+f.pDeptB.ID+"/members", ""); code != http.StatusForbidden {
			t.Errorf("auditor project members: want 403, got %d", code)
		}
	})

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
	if code, _ := f.call("security", http.MethodPut, "/api/v1/findings/"+f.findings["deptB"].ID, `{"severity":"critical","title":"改写标题"}`); code != 403 {
		t.Errorf("security must not slip content edits in with severity, got %d", code)
	}
	// Agent-task finding endpoints only load scans of type "agent".
	agentDone := time.Now()
	agentTask := models.ScanTask{ProjectID: f.pDeptB.ID, UserID: f.pDeptB.OwnerID, Status: "completed", ScanType: "agent", Config: "{}", CompletedAt: &agentDone}
	f.mustCreate(&agentTask)
	agentFinding := models.Finding{
		ScanTaskID: agentTask.ID, ProjectID: f.pDeptB.ID, FilePath: "app/auth.go", LineNumber: 5, EndLine: 6,
		Severity: "high", Scanner: "agent", Title: "越权访问", Description: "缺少鉴权",
		Status: "open", VerificationStatus: "confirmed", Confidence: 0.8,
	}
	f.mustCreate(&agentFinding)
	agentPath := "/api/v1/agent-tasks/" + agentTask.ID + "/findings/" + agentFinding.ID
	if code, payload := f.call("security", http.MethodPatch, agentPath, `{"status":"open"}`); code != 200 {
		t.Errorf("security must be able to set finding status via agent-task endpoint: %d %v", code, payload)
	}
	// security_officer may re-rate severity through both audit endpoints.
	if code, payload := f.call("security", http.MethodPut, "/api/v1/findings/"+f.findings["deptB"].ID, `{"severity":"critical","review_comment":"影响面扩大"}`); code != 200 {
		t.Errorf("security change severity via PUT: %d %v", code, payload)
	}
	var rerated models.Finding
	f.db.First(&rerated, "id = ?", f.findings["deptB"].ID)
	if rerated.Severity != "critical" || rerated.Title != f.findings["deptB"].Title {
		t.Errorf("PUT severity not applied or content changed: %s %q", rerated.Severity, rerated.Title)
	}
	var rescan models.ScanTask
	f.db.First(&rescan, "id = ?", f.scans["deptB"].ID)
	if rescan.Critical != 1 {
		t.Errorf("scan severity counts must follow the new rating: critical=%d", rescan.Critical)
	}
	if code, payload := f.call("security", http.MethodPatch, agentPath, `{"severity":"low"}`); code != 200 {
		t.Errorf("security change severity via agent-task PATCH: %d %v", code, payload)
	}
	var patched models.Finding
	f.db.First(&patched, "id = ?", agentFinding.ID)
	if patched.Severity != "low" || patched.Title != agentFinding.Title {
		t.Errorf("PATCH severity not applied or content changed: %s %q", patched.Severity, patched.Title)
	}
	var rescanAgent models.ScanTask
	f.db.First(&rescanAgent, "id = ?", agentTask.ID)
	if rescanAgent.Low != 1 || rescanAgent.High != 0 {
		t.Errorf("agent scan severity counts must follow the new rating: low=%d high=%d", rescanAgent.Low, rescanAgent.High)
	}
	if code, _ := f.call("security", http.MethodPatch, agentPath+"/status", `{"severity":"medium","status":"confirmed"}`); code != 200 {
		t.Errorf("security change severity via agent-task status PATCH: %d", code)
	}
	f.db.First(&patched, "id = ?", agentFinding.ID)
	if patched.Severity != "medium" || patched.Status != "confirmed" {
		t.Errorf("status PATCH severity/status not applied: %s %s", patched.Severity, patched.Status)
	}
	if code, _ := f.call("security", http.MethodPatch, agentPath, `{"severity":"urgent"}`); code != 400 {
		t.Errorf("invalid severity must be 400, got %d", code)
	}
	if code, _ := f.call("security", http.MethodPatch, agentPath, `{"suggestion":"改写建议"}`); code != 403 {
		t.Errorf("security must not edit suggestion, got %d", code)
	}
	if code, _ := f.call("auditor", http.MethodPatch, agentPath, `{"severity":"low"}`); code != 403 {
		t.Errorf("auditor must not change severity, got %d", code)
	}
	if code, _ := f.call("memberA", http.MethodPatch, agentPath, `{"severity":"low"}`); code != 403 {
		t.Errorf("memberA must not change severity outside its projects, got %d", code)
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
	// security_officer and department-less auditors, the department for a
	// department-bound auditor, scoped otherwise. No finding content.
	var formalTotal int64
	applyFormalFindingScope(f.db.Model(&models.Finding{}), "").Count(&formalTotal)
	for user, wantScope := range map[string]string{"super": "global", "security": "global", "auditorGlobal": "global", "auditor": "department", "memberA": "scoped", "deptadminA": "scoped"} {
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
	for user, want := range map[string]int{"super": 200, "auditor": 200, "auditorGlobal": 200, "deptadminA": 403, "memberA": 403, "security": 403} {
		if code, _ := f.call(user, http.MethodGet, "/api/v1/audit-logs", ""); code != want {
			t.Errorf("%s audit-logs: got %d want %d", user, code, want)
		}
	}
	if code, payload := f.call("auditorGlobal", http.MethodGet, "/api/v1/audit-logs", ""); code == 200 {
		if total, _ := payload["total"].(float64); total == 0 {
			t.Errorf("department-less auditor must see the global operation log (expected entries from earlier writes)")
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
	if code := create("deptadminA", models.RoleAuditor, "au1"); code != 201 {
		t.Errorf("dept_admin must create an auditor in its department: %d", code)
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

// dept_admin manages the auditor accounts of its own department with the
// existing member operations and may create new auditors there, but cannot
// turn a member into an auditor, change an auditor's role (not even back to
// member) or delete an auditor; super_admin manages every auditor.
func TestRBACDeptAdminManagesAuditorsPG(t *testing.T) {
	f := newRBACFixture(t)
	own := f.users["auditorA"].ID  // department A
	other := f.users["auditor"].ID // department B
	deptA := *f.users["deptadminA"].DepartmentID
	deptB := *f.users["deptadminB"].DepartmentID
	ops := func(id string) []struct{ name, method, path, body string } {
		return []struct{ name, method, path, body string }{
			{"get", http.MethodGet, "/api/v1/members/" + id, ""},
			{"edit", http.MethodPut, "/api/v1/members/" + id, `{"full_name":"审计员甲"}`},
			{"reset-password", http.MethodPost, "/api/v1/members/" + id + "/reset-password", `{}`},
			{"disable", http.MethodPut, "/api/v1/members/" + id + "/status", `{"is_active":false}`},
			{"enable", http.MethodPut, "/api/v1/members/" + id + "/status", `{"is_active":true}`},
		}
	}
	for _, op := range ops(own) {
		if code, payload := f.call("deptadminA", op.method, op.path, op.body); code != 200 {
			t.Errorf("dept_admin %s own-department auditor: %d %v", op.name, code, payload)
		}
	}
	var stored models.User
	f.db.First(&stored, "id = ?", own)
	if stored.FullName != "审计员甲" || !stored.IsActive {
		t.Errorf("own-department auditor edits not applied: %+v", stored.FullName)
	}
	_, payload := f.call("deptadminA", http.MethodGet, "/api/v1/members?page_size=100", "")
	listed := projectIDsOf(payload, "id")
	if !listed[own] || listed[other] {
		t.Errorf("dept_admin member list must include own-department auditor only: %v", listed)
	}
	for _, op := range ops(other) {
		if code, _ := f.call("deptadminA", op.method, op.path, op.body); code != 403 {
			t.Errorf("dept_admin %s other-department auditor: want 403, got %d", op.name, code)
		}
	}
	for _, op := range ops(own) {
		if code, _ := f.call("deptadminB", op.method, op.path, op.body); code != 403 {
			t.Errorf("dept_admin B %s department-A auditor: want 403, got %d", op.name, code)
		}
	}
	if code, _ := f.call("deptadminA", http.MethodPut, "/api/v1/members/"+other+"/role", `{"role":"member"}`); code != 403 {
		t.Errorf("dept_admin changed other-department auditor role: %d", code)
	}
	// An auditor's role is not changeable by dept_admin, not even to member.
	for _, role := range []string{models.RoleMember, models.RoleSuperAdmin, models.RoleDeptAdmin, models.RoleSecurityOfficer, models.RoleAuditor} {
		if code, _ := f.call("deptadminA", http.MethodPut, "/api/v1/members/"+own+"/role", `{"role":"`+role+`"}`); code != 403 {
			t.Errorf("dept_admin set own-department auditor to %s: %d", role, code)
		}
	}
	// Setting the role an account already has is answered with 409 and a
	// message telling the dept_admin nothing changes.
	if code, payload := f.call("deptadminA", http.MethodPut, "/api/v1/members/"+f.users["memberA"].ID+"/role", `{"role":"member"}`); code != http.StatusConflict || payload["error"] != "role_unchanged" || payload["message"] != "该用户已经是普通成员了，无需修改" {
		t.Errorf("dept_admin member->member: want 409 role_unchanged, got %d %v", code, payload)
	}
	// Creating auditors is allowed; turning an existing member into one is not.
	if code, _ := f.call("deptadminA", http.MethodPut, "/api/v1/members/"+f.users["memberA"].ID+"/role", `{"role":"auditor"}`); code != 403 {
		t.Errorf("dept_admin promoted member to auditor: %d", code)
	}
	var memberA models.User
	f.db.First(&memberA, "id = ?", f.users["memberA"].ID)
	if memberA.Role != models.RoleMember {
		t.Errorf("memberA role changed to %s", memberA.Role)
	}
	// dept_admin creates an auditor in its own department; the department is
	// forced to the dept_admin's own even when omitted.
	created := func(name, extra string) (int, map[string]interface{}) {
		body := `{"email":"` + name + `@example.com","username":"` + name + `","password":"Passw0rd!x","full_name":"N","role":"auditor"` + extra + `}`
		return f.call("deptadminA", http.MethodPost, "/api/v1/members", body)
	}
	code, payload := created("au9", "")
	if code != 201 {
		t.Fatalf("dept_admin create own-department auditor: %d %v", code, payload)
	}
	var newAuditor models.User
	f.db.First(&newAuditor, "username = ?", "au9")
	if newAuditor.Role != models.RoleAuditor || newAuditor.DepartmentID == nil || *newAuditor.DepartmentID != deptA || !newAuditor.IsActive {
		t.Errorf("created auditor = role %s dept %v active %v, want auditor in department A", newAuditor.Role, newAuditor.DepartmentID, newAuditor.IsActive)
	}
	if code, _ := created("au10", `,"department_id":"`+deptA+`"`); code != 201 {
		t.Errorf("dept_admin create auditor with explicit own department: %d", code)
	}
	if code, _ := created("au11", `,"department_id":"`+deptB+`"`); code != 403 {
		t.Errorf("dept_admin created an auditor in another department: %d", code)
	}
	var leaked int64
	f.db.Model(&models.User{}).Where("username = ?", "au11").Count(&leaked)
	if leaked != 0 {
		t.Error("other-department auditor was persisted")
	}
	// dept_admin disables and enables the auditor it created.
	for _, active := range []bool{false, true} {
		body := fmt.Sprintf(`{"is_active":%v}`, active)
		if code, payload := f.call("deptadminA", http.MethodPut, "/api/v1/members/"+newAuditor.ID+"/status", body); code != 200 {
			t.Errorf("dept_admin set new auditor active=%v: %d %v", active, code, payload)
		}
		var current models.User
		f.db.First(&current, "id = ?", newAuditor.ID)
		if current.IsActive != active {
			t.Errorf("new auditor is_active = %v, want %v", current.IsActive, active)
		}
	}
	// dept_admin cannot move its auditor into another department.
	if code, _ := f.call("deptadminA", http.MethodPut, "/api/v1/members/"+own, `{"department_id":"`+deptB+`"}`); code != 403 {
		t.Errorf("dept_admin moved auditor to another department: %d", code)
	}
	f.db.First(&stored, "id = ?", own)
	if stored.Role != models.RoleAuditor {
		t.Errorf("own-department auditor role changed to %s", stored.Role)
	}
	// dept_admin cannot delete an auditor, in or out of its department.
	for _, id := range []string{own, newAuditor.ID} {
		if code, _ := f.call("deptadminA", http.MethodDelete, "/api/v1/members/"+id, ""); code != 403 {
			t.Errorf("dept_admin deleted own-department auditor %s: %d", id, code)
		}
		var count int64
		f.db.Model(&models.User{}).Where("id = ?", id).Count(&count)
		if count != 1 {
			t.Errorf("auditor %s was deleted", id)
		}
	}
	if code, _ := f.call("deptadminB", http.MethodDelete, "/api/v1/members/"+own, ""); code != 403 {
		t.Errorf("dept_admin B deleted department-A auditor: %d", code)
	}
	// dept_admin still deletes members of its department.
	spareMember := models.User{Email: "mb-spare@example.com", Username: "mb-spare", Role: models.RoleMember, IsActive: true, DepartmentID: &deptA}
	f.mustCreate(&spareMember)
	if code, _ := f.call("deptadminA", http.MethodDelete, "/api/v1/members/"+spareMember.ID, ""); code != 200 {
		t.Errorf("dept_admin delete own-department member: %d", code)
	}
	// super_admin manages, re-roles and deletes every auditor.
	for _, id := range []string{own, other} {
		for _, op := range ops(id) {
			if code, _ := f.call("super", op.method, op.path, op.body); code != 200 {
				t.Errorf("super_admin %s auditor %s: %d", op.name, id, code)
			}
		}
	}
	if code, _ := f.call("super", http.MethodPut, "/api/v1/members/"+own+"/role", `{"role":"member"}`); code != 200 {
		t.Errorf("super_admin demote auditor to member: %d", code)
	}
	if code, _ := f.call("super", http.MethodPut, "/api/v1/members/"+own+"/role", `{"role":"auditor"}`); code != 200 {
		t.Errorf("super_admin promote member to auditor: %d", code)
	}
	if code, _ := f.call("super", http.MethodDelete, "/api/v1/members/"+newAuditor.ID, ""); code != 200 {
		t.Errorf("super_admin delete auditor: %d", code)
	}
}

// Disabling an account invalidates its existing sessions: JWTAuth reloads
// the user on every request and rejects inactive accounts, so a token issued
// before the disable stops working at once and works again after enabling.
func TestRBACDisableInvalidatesSessionPG(t *testing.T) {
	f := newRBACFixture(t)
	target := f.users["auditorA"].ID
	if code, _ := f.call("auditorA", http.MethodGet, "/api/v1/audit-logs", ""); code != 200 {
		t.Fatalf("auditor session before disable: %d", code)
	}
	if code, _ := f.call("deptadminA", http.MethodPut, "/api/v1/members/"+target+"/status", `{"is_active":false}`); code != 200 {
		t.Fatalf("disable auditor: %d", code)
	}
	if code, payload := f.call("auditorA", http.MethodGet, "/api/v1/audit-logs", ""); code != 401 || payload["error"] != "account_disabled" {
		t.Errorf("disabled auditor session still accepted: %d %v", code, payload)
	}
	if code, _ := f.call("deptadminA", http.MethodPut, "/api/v1/members/"+f.users["deptadminA"].ID+"/status", `{"is_active":false}`); code != 400 {
		t.Errorf("dept_admin disabled itself: %d", code)
	}
	if code, _ := f.call("deptadminA", http.MethodPut, "/api/v1/members/"+target+"/status", `{"is_active":true}`); code != 200 {
		t.Fatalf("enable auditor: %d", code)
	}
	if code, _ := f.call("auditorA", http.MethodGet, "/api/v1/audit-logs", ""); code != 200 {
		t.Errorf("re-enabled auditor session: %d", code)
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

// An auditor bound to a department (every auditor a dept_admin creates) sees
// only that department: operation log entries of its users, finding counts,
// dashboard counts and project names of its projects. A department-less
// auditor keeps the global view.
func TestRBACAuditorDepartmentScopePG(t *testing.T) {
	f := newRBACFixture(t)
	for _, actor := range []string{"memberA", "deptadminB", "super"} {
		f.mustCreate(&models.AuditLog{UserID: f.users[actor].ID, Action: "probe_" + actor, Resource: "probe"})
	}
	logActions := func(user string) map[string]bool {
		code, payload := f.call(user, http.MethodGet, "/api/v1/audit-logs?resource=probe&page_size=100", "")
		if code != http.StatusOK {
			t.Fatalf("%s audit-logs: %d %v", user, code, payload)
		}
		out := map[string]bool{}
		items, _ := payload["items"].([]interface{})
		for _, item := range items {
			row, _ := item.(map[string]interface{})
			if action, ok := row["action"].(string); ok {
				out[action] = true
			}
		}
		return out
	}
	want := map[string][]string{
		"auditorA":      {"probe_memberA"},
		"auditor":       {"probe_deptadminB"},
		"auditorGlobal": {"probe_memberA", "probe_deptadminB", "probe_super"},
		"super":         {"probe_memberA", "probe_deptadminB", "probe_super"},
	}
	for user, actions := range want {
		got := logActions(user)
		if len(got) != len(actions) {
			t.Errorf("%s audit-log actions %v, want %v", user, got, actions)
		}
		for _, action := range actions {
			if !got[action] {
				t.Errorf("%s audit-log missing %s (got %v)", user, action, got)
			}
		}
	}
	// CSV export follows the same scope.
	req := httptest.NewRequest(http.MethodGet, "/api/v1/audit-logs?resource=probe&format=csv", nil)
	req.Header.Set("Authorization", "Bearer "+f.tokens["auditorA"])
	w := httptest.NewRecorder()
	f.router.ServeHTTP(w, req)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "probe_memberA") || strings.Contains(w.Body.String(), "probe_deptadminB") || strings.Contains(w.Body.String(), "probe_super") {
		t.Errorf("auditorA csv export not department scoped: %d %s", w.Code, w.Body.String())
	}

	// Project names: department projects only for a department-bound auditor.
	names := map[string]string{"auditorA": "deptA,own", "auditor": "deptB,member", "auditorGlobal": "deptA,deptB,member,own"}
	for user, wantNames := range names {
		code, payload := f.call(user, http.MethodGet, "/api/v1/projects?page_size=100", "")
		if code != http.StatusOK {
			t.Errorf("%s project names: %d %v", user, code, payload)
			continue
		}
		if got := f.names(projectIDsOf(payload, "id")); got != wantNames {
			t.Errorf("%s project names %q, want %q", user, got, wantNames)
		}
	}

	// Finding counts: the department's projects (two per department here).
	for user, wantTotal := range map[string]float64{"auditorA": 2, "auditor": 2, "auditorGlobal": 4} {
		code, payload := f.call(user, http.MethodGet, "/api/v1/findings/stats", "")
		if code != http.StatusOK {
			t.Errorf("%s stats: %d %v", user, code, payload)
			continue
		}
		if payload["total"] != wantTotal {
			t.Errorf("%s stats total %v, want %v", user, payload["total"], wantTotal)
		}
	}
	// A project of another department cannot be counted through project_id.
	if _, payload := f.call("auditorA", http.MethodGet, "/api/v1/findings/stats?project_id="+f.pDeptB.ID, ""); payload["total"] != float64(0) {
		t.Errorf("auditorA counted another department's project: %v", payload["total"])
	}

	// Dashboard counts: department projects and department users.
	var deptAUsers, allUsers int64
	f.db.Model(&models.User{}).Where("department_id = ?", *f.users["auditorA"].DepartmentID).Count(&deptAUsers)
	f.db.Model(&models.User{}).Count(&allUsers)
	dashboard := func(user string) map[string]interface{} {
		code, payload := f.call(user, http.MethodGet, "/api/v1/dashboard/stats", "")
		if code != http.StatusOK {
			t.Fatalf("%s dashboard: %d %v", user, code, payload)
		}
		stats, _ := payload["stats"].(map[string]interface{})
		return stats
	}
	if stats := dashboard("auditorA"); stats["total_projects"] != float64(2) || stats["total_users"] != float64(deptAUsers) {
		t.Errorf("auditorA dashboard = projects %v users %v, want 2 and %d", stats["total_projects"], stats["total_users"], deptAUsers)
	}
	if stats := dashboard("auditorGlobal"); stats["total_projects"] != float64(4) || stats["total_users"] != float64(allUsers) {
		t.Errorf("auditorGlobal dashboard = projects %v users %v, want 4 and %d", stats["total_projects"], stats["total_users"], allUsers)
	}

	// The auditor a dept_admin creates is bound to the dept_admin's
	// department and therefore department scoped.
	body := `{"email":"au-new@example.com","username":"au-new","password":"Passw0rd!x","full_name":"N","role":"auditor"}`
	if code, payload := f.call("deptadminA", http.MethodPost, "/api/v1/members", body); code != http.StatusCreated {
		t.Fatalf("dept_admin create auditor: %d %v", code, payload)
	}
	var created models.User
	f.db.First(&created, "username = ?", "au-new")
	token, err := auth.GenerateToken(created.ID, created.Email, created.Role)
	if err != nil {
		t.Fatal(err)
	}
	f.tokens["au-new"] = token
	if got := logActions("au-new"); len(got) != 1 || !got["probe_memberA"] {
		t.Errorf("dept_admin-created auditor audit-log actions %v, want only probe_memberA", got)
	}
}
