package handlers

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/aicr/platform/internal/config"
	"github.com/aicr/platform/internal/middleware"
	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/auth"
	"github.com/gin-gonic/gin"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

func securityDB(t *testing.T) (*gorm.DB, sqlmock.Sqlmock) {
	t.Helper()
	sqlDB, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	db, err := gorm.Open(postgres.New(postgres.Config{Conn: sqlDB}), &gorm.Config{SkipDefaultTransaction: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Error(err)
		}
		sqlDB.Close()
	})
	return db, mock
}
func securityRequest(r http.Handler, method, path, body string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)
	return w
}

func TestRegistrationPersistsInactiveMemberWithoutTokens(t *testing.T) {
	db, mock := securityDB(t)
	mock.ExpectQuery(`SELECT count\(\*\) FROM "departments"`).WithArgs("dept-1").WillReturnRows(sqlmock.NewRows([]string{"count"}).AddRow(1))
	mock.ExpectQuery(`SELECT .*users`).WillReturnRows(sqlmock.NewRows([]string{"id"}))
	mock.ExpectQuery(`SELECT .*users`).WillReturnRows(sqlmock.NewRows([]string{"id"}))
	mock.ExpectExec(`INSERT INTO "users"`).WillReturnResult(sqlmock.NewResult(1, 1))
	persisted := false
	department := ""
	db.Callback().Create().After("gorm:create").Register("capture-registration", func(tx *gorm.DB) {
		u, ok := tx.Statement.Dest.(*models.User)
		if !ok {
			return
		}
		if u.IsActive || u.Role != models.RoleMember {
			t.Error("registration escalated/activated user")
		}
		if u.DepartmentID != nil {
			department = *u.DepartmentID
		}
		sql := tx.Statement.SQL.String()
		start, end := strings.Index(sql, "("), strings.Index(sql, ")")
		for i, col := range strings.Split(sql[start+1:end], ",") {
			if col == `"is_active"` {
				persisted = tx.Statement.Vars[i] == false
			}
		}
	})
	r := gin.New()
	r.POST("/register", (&Handler{DB: db}).Register)
	w := securityRequest(r, "POST", "/register", `{"email":"new@test.local","username":"newuser","full_name":"New User","password":"Password123!","role":"super_admin","is_active":true,"department_id":"dept-1"}`)
	if department != "dept-1" {
		t.Errorf("registration department = %q, want dept-1", department)
	}
	if w.Code != 201 || !persisted || !strings.Contains(w.Body.String(), "pending_approval") || strings.Contains(w.Body.String(), "access_token") || strings.Contains(w.Body.String(), "refresh_token") {
		t.Fatalf("registration contract: %d %s persisted=%v", w.Code, w.Body.String(), persisted)
	}
}

// Self-registration requires an existing department; nothing is persisted
// without one.
func TestRegistrationRequiresDepartment(t *testing.T) {
	base := `"email":"new@test.local","username":"newuser","full_name":"New User","password":"Password123!"`
	t.Run("missing", func(t *testing.T) {
		db, _ := securityDB(t)
		r := gin.New()
		r.POST("/register", (&Handler{DB: db}).Register)
		for _, body := range []string{"{" + base + "}", "{" + base + `,"department_id":"  "}`} {
			if w := securityRequest(r, "POST", "/register", body); w.Code != http.StatusBadRequest {
				t.Errorf("register without department %s: want 400, got %d %s", body, w.Code, w.Body.String())
			}
		}
	})
	t.Run("unknown", func(t *testing.T) {
		db, mock := securityDB(t)
		mock.ExpectQuery(`SELECT count\(\*\) FROM "departments"`).WithArgs("nope").WillReturnRows(sqlmock.NewRows([]string{"count"}).AddRow(0))
		r := gin.New()
		r.POST("/register", (&Handler{DB: db}).Register)
		w := securityRequest(r, "POST", "/register", "{"+base+`,"department_id":"nope"}`)
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "invalid_department") {
			t.Errorf("register with unknown department: %d %s", w.Code, w.Body.String())
		}
	})
}

// The registration form's department list is public (id and name only) and
// closed when local accounts are disabled.
func TestRegistrationDepartmentsList(t *testing.T) {
	old := config.Config
	defer func() { config.Config = old }()

	config.Config = &config.AppConfig{AuthLocalEnabled: true}
	db, mock := securityDB(t)
	mock.ExpectQuery(`SELECT id, name FROM "departments"`).WillReturnRows(sqlmock.NewRows([]string{"id", "name"}).AddRow("d1", "研发部"))
	r := gin.New()
	r.GET("/departments", (&Handler{DB: db}).ListRegistrationDepartments)
	w := securityRequest(r, "GET", "/departments", "")
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"id":"d1"`) || !strings.Contains(w.Body.String(), "研发部") {
		t.Fatalf("departments list: %d %s", w.Code, w.Body.String())
	}

	config.Config = &config.AppConfig{AuthLocalEnabled: false}
	db2, _ := securityDB(t)
	r2 := gin.New()
	r2.GET("/departments", (&Handler{DB: db2}).ListRegistrationDepartments)
	if w := securityRequest(r2, "GET", "/departments", ""); w.Code != http.StatusForbidden {
		t.Errorf("departments list with local auth disabled: want 403, got %d", w.Code)
	}
}

func TestInactiveLoginAndRefreshAreRejected(t *testing.T) {
	old := config.Config
	config.Config = &config.AppConfig{AuthLocalEnabled: true, JWTSecret: "test-only-jwt-key", JWTExpireHours: 1, RefreshExpireHours: 1}
	defer func() { config.Config = old }()
	for _, route := range []string{"login", "refresh"} {
		t.Run(route, func(t *testing.T) {
			db, mock := securityDB(t)
			if route == "login" {
				expectLoginReservation(mock, 1)
				expectLoginReservation(mock, 1)
			}
			mock.ExpectQuery(`SELECT .*users`).WillReturnRows(sqlmock.NewRows([]string{"id", "is_active", "role"}).AddRow("user", false, "member"))
			if route == "login" {
				expectLoginReservation(mock, 1)
			}
			r := gin.New()
			h := &Handler{DB: db}
			body := `{"email":"new@test.local","password":"Password123!"}`
			if route == "login" {
				r.POST("/test", h.Login)
			} else {
				r.POST("/test", h.RefreshToken)
				token, err := auth.GenerateRefreshToken("user", "new@test.local", "member")
				if err != nil {
					t.Fatal(err)
				}
				body = `{"refresh_token":"` + token + `"}`
			}
			w := securityRequest(r, "POST", "/test", body)
			if w.Code != 401 && w.Code != 403 {
				t.Fatal("inactive session issued", w.Code, w.Body.String())
			}
		})
	}
}

func TestMemberActivationAuthority(t *testing.T) {
	for _, tc := range []struct {
		name, role, adminDept, targetDept, targetRole string
		allowed                                       bool
	}{
		{"member", "member", "a", "a", "member", false},
		{"auditor", "auditor", "a", "a", "member", false},
		{"super", "super_admin", "a", "b", "member", true},
		{"own-department", "dept_admin", "a", "a", "member", true},
		{"other-department", "dept_admin", "a", "b", "member", false},
		{"privileged-target", "dept_admin", "a", "a", "super_admin", false},
		{"own-department-auditor", "dept_admin", "a", "a", "auditor", true},
		{"other-department-auditor", "dept_admin", "a", "b", "auditor", false},
		{"security-officer-target", "dept_admin", "a", "a", "security_officer", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, mock := securityDB(t)
			mock.ExpectQuery(`SELECT .*users`).WillReturnRows(sqlmock.NewRows([]string{"id", "department_id", "role", "is_active"}).AddRow("target", tc.targetDept, tc.targetRole, false))
			if tc.role == models.RoleDeptAdmin {
				mock.ExpectQuery(`SELECT .*users`).WillReturnRows(sqlmock.NewRows([]string{"id", "department_id", "role", "is_active"}).AddRow("admin", tc.adminDept, tc.role, true))
			}
			if tc.allowed {
				mock.ExpectExec(`UPDATE "users"`).WillReturnResult(sqlmock.NewResult(0, 1))
				mock.ExpectExec(`INSERT INTO "audit_logs"`).WillReturnResult(sqlmock.NewResult(1, 1))
			}
			r := gin.New()
			r.Use(func(c *gin.Context) { c.Set("user_id", "admin"); c.Set("user_role", tc.role); c.Next() })
			r.PUT("/members/:id/status", (&Handler{DB: db}).UpdateMemberStatus)
			w := securityRequest(r, "PUT", "/members/target/status", `{"is_active":true}`)
			if tc.allowed && w.Code != 200 || !tc.allowed && w.Code != 403 {
				t.Fatalf("unexpected authority result %d %s", w.Code, w.Body.String())
			}
		})
	}
}

func TestJWTUsesCurrentAccountStateAndRole(t *testing.T) {
	old := config.Config
	config.Config = &config.AppConfig{JWTSecret: "test-only-jwt-key", JWTExpireHours: 1}
	defer func() { config.Config = old }()
	token, err := auth.GenerateToken("user", "user@test.local", "super_admin")
	if err != nil {
		t.Fatal(err)
	}
	for _, active := range []bool{false, true} {
		db, mock := securityDB(t)
		mock.ExpectQuery(`SELECT .*users`).WillReturnRows(sqlmock.NewRows([]string{"id", "role", "is_active"}).AddRow("user", "member", active))
		r := gin.New()
		r.Use(middleware.JWTAuth(db))
		r.GET("/protected", func(c *gin.Context) { c.String(200, middleware.GetUserRole(c)) })
		w := httptest.NewRecorder()
		req := httptest.NewRequest("GET", "/protected", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		r.ServeHTTP(w, req)
		if !active && w.Code != 401 || active && (w.Code != 200 || w.Body.String() != "member") {
			t.Fatal("stale JWT status/role trusted", w.Code, w.Body.String())
		}
	}
}

func TestProjectCreationRejectsSSRFBeforeDatabaseWrite(t *testing.T) {
	r := gin.New()
	r.POST("/projects", (&Handler{}).CreateProject)
	for _, raw := range []string{"file:///etc/passwd", "http://127.0.0.1:8080/", "http://169.254.169.254/latest/meta-data/"} {
		w := securityRequest(r, "POST", "/projects", `{"name":"probe","repo_type":"github","repo_url":"`+raw+`"}`)
		if w.Code != 400 || !strings.Contains(w.Body.String(), "repo_url_blocked") {
			t.Fatal("SSRF reached project storage", w.Code, w.Body.String())
		}
	}
}

func TestPrivateBranchAPIPreservesApprovedOrigin(t *testing.T) {
	endpoint, err := hostedRepoBranchesEndpoint("gitea", "http://git.corp:3000/team/repo.git")
	if err != nil || endpoint != "http://git.corp:3000/api/v1/repos/team/repo/branches?limit=100" {
		t.Fatal("private Git port/scheme lost", endpoint, err)
	}
}
