package handlers

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/aicr/platform/internal/config"
	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/scan"
	cryptoutil "github.com/aicr/platform/pkg/crypto"
	"github.com/gin-gonic/gin"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

func testAuthedRouter(userID, role string) *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Set("user_id", userID)
		c.Set("user_role", role)
		c.Next()
	})
	return r
}

func TestSoftDeletedProjectMiddlewareAndWritePermissions(t *testing.T) {
	now := time.Now()
	projectCols := []string{"id", "owner_id", "department_id", "repo_type", "deleted_at"}

	t.Run("active project routes keep deleted project 404 while restore and permanent delete allow deleted", func(t *testing.T) {
		// Active PUT route uses requireProjectWrite() which keeps deleted_at IS NULL scope -> 404 on deleted project.
		db, mock := securityDB(t)
		h := &Handler{DB: db}
		mock.ExpectQuery(`SELECT \* FROM "projects" WHERE id = \$1 AND "projects"\."deleted_at" IS NULL`).
			WithArgs("proj-1", 1).
			WillReturnRows(sqlmock.NewRows(projectCols))

		r := testAuthedRouter("owner-1", models.RoleMember)
		r.PUT("/projects/:id", h.requireProjectWrite(), func(c *gin.Context) { c.Status(http.StatusOK) })
		w := securityRequest(r, http.MethodPut, "/projects/proj-1", `{}`)
		if w.Code != http.StatusNotFound || !strings.Contains(w.Body.String(), "project_not_found") {
			t.Fatalf("expected active route 404 on soft-deleted project, got %d %s", w.Code, w.Body.String())
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatal(err)
		}

		// Restore route uses requireProjectWriteAllowDeleted() (.Unscoped()) and succeeds for owner.
		db2, mock2 := securityDB(t)
		h2 := &Handler{DB: db2}
		mock2.ExpectQuery(`SELECT \* FROM "projects" WHERE id = \$1 ORDER BY "projects"\."id" LIMIT \$2`).
			WithArgs("proj-1", 1).
			WillReturnRows(sqlmock.NewRows(projectCols).AddRow("proj-1", "owner-1", nil, "github", now))
		mock2.ExpectQuery(`SELECT \* FROM "projects" WHERE id = \$1 ORDER BY "projects"\."id" LIMIT \$2`).
			WithArgs("proj-1", 1).
			WillReturnRows(sqlmock.NewRows(projectCols).AddRow("proj-1", "owner-1", nil, "github", now))
		mock2.ExpectExec(`UPDATE "projects" SET "deleted_at"=\$1,"updated_at"=\$2 WHERE id = \$3`).
			WithArgs(nil, sqlmock.AnyArg(), "proj-1").
			WillReturnResult(sqlmock.NewResult(0, 1))
		mock2.ExpectQuery(`SELECT "id" FROM "finding_tracks" WHERE project_id = \$1`).
			WithArgs("proj-1").
			WillReturnRows(sqlmock.NewRows([]string{"id"}))
		mock2.ExpectExec(`INSERT INTO "audit_logs"`).
			WillReturnResult(sqlmock.NewResult(1, 1))

		r2 := testAuthedRouter("owner-1", models.RoleMember)
		r2.POST("/projects/:id/restore", h2.requireProjectWriteAllowDeleted(), h2.RestoreProject)
		w2 := securityRequest(r2, http.MethodPost, "/projects/proj-1/restore", "")
		if w2.Code != http.StatusOK || !strings.Contains(w2.Body.String(), "project restored") {
			t.Fatalf("expected restore 200, got %d %s", w2.Code, w2.Body.String())
		}
		if err := mock2.ExpectationsWereMet(); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("restore and permanent delete reject viewer directly and in middleware", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			method  string
			route   string
			path    string
			handler func(*Handler, *gin.Context)
		}{
			{"restore direct", http.MethodPost, "/projects/:id/restore", "/projects/proj-1/restore", (*Handler).RestoreProject},
			{"permanent delete direct", http.MethodDelete, "/projects/:id/permanent", "/projects/proj-1/permanent", (*Handler).PermanentDeleteProject},
		} {
			t.Run(tc.name, func(t *testing.T) {
				db, mock := securityDB(t)
				h := &Handler{DB: db}
				mock.ExpectQuery(`SELECT \* FROM "projects" WHERE id = \$1`).
					WithArgs("proj-1", 1).
					WillReturnRows(sqlmock.NewRows(projectCols).AddRow("proj-1", "owner-1", nil, "github", now))
				mock.ExpectQuery(`SELECT \* FROM "project_members"`).
					WithArgs("proj-1", "viewer-1", 1).
					WillReturnRows(sqlmock.NewRows([]string{"id", "project_id", "user_id", "role"}).AddRow("pm-1", "proj-1", "viewer-1", "viewer"))

				r := testAuthedRouter("viewer-1", models.RoleMember)
				fn := tc.handler
				r.Handle(tc.method, tc.route, func(c *gin.Context) { fn(h, c) })
				w := securityRequest(r, tc.method, tc.path, "")
				if w.Code != http.StatusForbidden {
					t.Fatalf("viewer bypassed write check on %s: %d %s", tc.path, w.Code, w.Body.String())
				}
			})
		}

		// Also verify middleware blocks viewer on permanent delete.
		db, mock := securityDB(t)
		h := &Handler{DB: db}
		mock.ExpectQuery(`SELECT \* FROM "projects" WHERE id = \$1`).
			WithArgs("proj-1", 1).
			WillReturnRows(sqlmock.NewRows(projectCols).AddRow("proj-1", "owner-1", nil, "github", now))
		mock.ExpectQuery(`SELECT \* FROM "project_members"`).
			WithArgs("proj-1", "viewer-1", 1).
			WillReturnRows(sqlmock.NewRows([]string{"id", "project_id", "user_id", "role"}).AddRow("pm-1", "proj-1", "viewer-1", "viewer"))

		r := testAuthedRouter("viewer-1", models.RoleMember)
		r.DELETE("/projects/:id/permanent", h.requireProjectWriteAllowDeleted(), h.PermanentDeleteProject)
		w := securityRequest(r, http.MethodDelete, "/projects/proj-1/permanent", "")
		if w.Code != http.StatusForbidden {
			t.Fatalf("middleware allowed viewer permanent delete: %d %s", w.Code, w.Body.String())
		}
	})

	t.Run("permanent delete unscoped succeeds for owner", func(t *testing.T) {
		db, mock := securityDB(t)
		h := &Handler{DB: db}
		mock.ExpectQuery(`SELECT \* FROM "projects" WHERE id = \$1`).
			WithArgs("proj-1", 1).
			WillReturnRows(sqlmock.NewRows(projectCols).AddRow("proj-1", "owner-1", nil, "github", now))
		mock.ExpectExec(`DELETE FROM "projects" WHERE id = \$1`).
			WithArgs("proj-1").
			WillReturnResult(sqlmock.NewResult(0, 1))
		mock.ExpectQuery(`SELECT "id" FROM "finding_tracks" WHERE project_id = \$1`).
			WithArgs("proj-1").
			WillReturnRows(sqlmock.NewRows([]string{"id"}))
		mock.ExpectExec(`INSERT INTO "audit_logs"`).
			WillReturnResult(sqlmock.NewResult(1, 1))

		r := testAuthedRouter("owner-1", models.RoleMember)
		r.DELETE("/projects/:id/permanent", h.PermanentDeleteProject)
		w := securityRequest(r, http.MethodDelete, "/projects/proj-1/permanent", "")
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "permanently deleted") {
			t.Fatalf("expected permanent delete 200, got %d %s", w.Code, w.Body.String())
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatal(err)
		}
	})
}

func TestListProjectsAndDeletedProjectsDepartmentIsolation(t *testing.T) {
	t.Run("ListProjects scopes dept_admin to department, owner, or membership", func(t *testing.T) {
		var captured []string
		rawDB, rawMock, err := sqlmock.New(sqlmock.QueryMatcherOption(sqlmock.QueryMatcherFunc(func(_, actual string) error {
			captured = append(captured, actual)
			return nil
		})))
		if err != nil {
			t.Fatal(err)
		}
		defer rawDB.Close()
		rawMock.ExpectQuery(".").WillReturnRows(sqlmock.NewRows([]string{"id", "department_id"}).AddRow("admin-1", "dept-a"))
		rawMock.ExpectQuery(".").WillReturnRows(sqlmock.NewRows([]string{"count"}).AddRow(0))
		rawMock.ExpectQuery(".").WillReturnRows(sqlmock.NewRows([]string{"id"}))
		gdb, err := gorm.Open(postgres.New(postgres.Config{Conn: rawDB}), &gorm.Config{SkipDefaultTransaction: true})
		if err != nil {
			t.Fatal(err)
		}

		r := testAuthedRouter("admin-1", models.RoleDeptAdmin)
		r.GET("/projects", (&Handler{DB: gdb}).ListProjects)
		w := securityRequest(r, http.MethodGet, "/projects", "")
		if w.Code != http.StatusOK {
			t.Fatalf("ListProjects failed: %d %s", w.Code, w.Body.String())
		}
		foundDeptScope := false
		for _, q := range captured {
			if strings.Contains(q, `FROM "projects"`) && strings.Contains(q, "department_id =") && strings.Contains(q, "project_members") {
				foundDeptScope = true
			}
		}
		if !foundDeptScope {
			t.Fatalf("expected dept_admin ListProjects to filter by department_id/owner_id/project_members, got queries: %v", captured)
		}
	})

	t.Run("ListProjects handles nil DepartmentID safely for dept_admin", func(t *testing.T) {
		var captured []string
		rawDB, rawMock, err := sqlmock.New(sqlmock.QueryMatcherOption(sqlmock.QueryMatcherFunc(func(_, actual string) error {
			captured = append(captured, actual)
			return nil
		})))
		if err != nil {
			t.Fatal(err)
		}
		defer rawDB.Close()
		rawMock.ExpectQuery(".").WillReturnRows(sqlmock.NewRows([]string{"id", "department_id"}).AddRow("admin-no-dept", nil))
		rawMock.ExpectQuery(".").WillReturnRows(sqlmock.NewRows([]string{"count"}).AddRow(0))
		rawMock.ExpectQuery(".").WillReturnRows(sqlmock.NewRows([]string{"id"}))
		gdb, err := gorm.Open(postgres.New(postgres.Config{Conn: rawDB}), &gorm.Config{SkipDefaultTransaction: true})
		if err != nil {
			t.Fatal(err)
		}

		r := testAuthedRouter("admin-no-dept", models.RoleDeptAdmin)
		r.GET("/projects", (&Handler{DB: gdb}).ListProjects)
		w := securityRequest(r, http.MethodGet, "/projects", "")
		if w.Code != http.StatusOK {
			t.Fatalf("ListProjects failed with nil department: %d %s", w.Code, w.Body.String())
		}
		for _, q := range captured {
			if strings.Contains(q, `FROM "projects"`) && strings.Contains(q, "department_id =") {
				t.Fatalf("nil department user should fall back to owner_id/project_members without department_id =, got: %s", q)
			}
		}
	})

	t.Run("ListDeletedProjects includes department for dept_admin and excludes it for member", func(t *testing.T) {
		for _, tc := range []struct {
			role        string
			expectDept  bool
			expectUsers bool
		}{
			{models.RoleDeptAdmin, true, true},
			{models.RoleMember, false, false},
		} {
			var captured []string
			rawDB, rawMock, err := sqlmock.New(sqlmock.QueryMatcherOption(sqlmock.QueryMatcherFunc(func(_, actual string) error {
				captured = append(captured, actual)
				return nil
			})))
			if err != nil {
				t.Fatal(err)
			}
			if tc.expectUsers {
				rawMock.ExpectQuery(".").WillReturnRows(sqlmock.NewRows([]string{"id", "department_id"}).AddRow("u-1", "dept-a"))
			}
			rawMock.ExpectQuery(".").WillReturnRows(sqlmock.NewRows([]string{"id"}))
			gdb, err := gorm.Open(postgres.New(postgres.Config{Conn: rawDB}), &gorm.Config{SkipDefaultTransaction: true})
			if err != nil {
				t.Fatal(err)
			}

			r := testAuthedRouter("u-1", tc.role)
			r.GET("/projects/deleted", (&Handler{DB: gdb}).ListDeletedProjects)
			w := securityRequest(r, http.MethodGet, "/projects/deleted", "")
			rawDB.Close()
			if w.Code != http.StatusOK {
				t.Fatalf("ListDeletedProjects failed for %s: %d %s", tc.role, w.Code, w.Body.String())
			}
			hasDept := false
			for _, q := range captured {
				if strings.Contains(q, `FROM "projects"`) && strings.Contains(q, "department_id =") {
					hasDept = true
				}
			}
			if hasDept != tc.expectDept {
				t.Fatalf("role=%s expected dept filter=%t, got=%t (%v)", tc.role, tc.expectDept, hasDept, captured)
			}
		}
	})
}

func TestCreateAndUpdateProjectDepartmentAndWriteRBAC(t *testing.T) {
	t.Run("non-super_admin cannot assign project to another department on create", func(t *testing.T) {
		db, mock := securityDB(t)
		mock.ExpectQuery(`SELECT \* FROM "users"`).
			WithArgs("admin-a", 1).
			WillReturnRows(sqlmock.NewRows([]string{"id", "department_id"}).AddRow("admin-a", "dept-a"))

		r := testAuthedRouter("admin-a", models.RoleDeptAdmin)
		r.POST("/projects", (&Handler{DB: db}).CreateProject)
		w := securityRequest(r, http.MethodPost, "/projects", `{"name":"p1","repo_type":"upload","department_id":"dept-b"}`)
		if w.Code != http.StatusForbidden {
			t.Fatalf("cross-dept project creation allowed: %d %s", w.Code, w.Body.String())
		}
	})

	t.Run("super_admin rejects nonexistent department_id on create", func(t *testing.T) {
		db, mock := securityDB(t)
		mock.ExpectQuery(`SELECT count\(\*\) FROM "departments" WHERE id = \$1`).
			WithArgs("missing-dept").
			WillReturnRows(sqlmock.NewRows([]string{"count"}).AddRow(0))

		r := testAuthedRouter("super-1", models.RoleSuperAdmin)
		r.POST("/projects", (&Handler{DB: db}).CreateProject)
		w := securityRequest(r, http.MethodPost, "/projects", `{"name":"p1","repo_type":"upload","department_id":"missing-dept"}`)
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "invalid_department") {
			t.Fatalf("missing department was not rejected: %d %s", w.Code, w.Body.String())
		}
	})

	t.Run("UpdateProject rejects viewer and cross-dept move, preserves department when omitted", func(t *testing.T) {
		// 1. Viewer cannot update project.
		db, mock := securityDB(t)
		mock.ExpectQuery(`SELECT \* FROM "projects" WHERE id = \$1`).
			WithArgs("proj-1", 1).
			WillReturnRows(sqlmock.NewRows([]string{"id", "owner_id", "department_id"}).AddRow("proj-1", "owner-1", "dept-a"))
		mock.ExpectQuery(`SELECT \* FROM "project_members"`).
			WithArgs("proj-1", "viewer-1", 1).
			WillReturnRows(sqlmock.NewRows([]string{"id", "project_id", "user_id", "role"}).AddRow("pm-1", "proj-1", "viewer-1", "viewer"))

		r := testAuthedRouter("viewer-1", models.RoleMember)
		r.PUT("/projects/:id", (&Handler{DB: db}).UpdateProject)
		w := securityRequest(r, http.MethodPut, "/projects/proj-1", `{"name":"new","repo_type":"upload"}`)
		if w.Code != http.StatusForbidden {
			t.Fatalf("viewer updated project: %d %s", w.Code, w.Body.String())
		}

		// 2. Non-super_admin cannot move project to another department.
		db2, mock2 := securityDB(t)
		mock2.ExpectQuery(`SELECT \* FROM "projects" WHERE id = \$1`).
			WithArgs("proj-1", 1).
			WillReturnRows(sqlmock.NewRows([]string{"id", "owner_id", "department_id"}).AddRow("proj-1", "owner-1", "dept-a"))
		mock2.ExpectQuery(`SELECT \* FROM "users"`).
			WithArgs("owner-1", 1).
			WillReturnRows(sqlmock.NewRows([]string{"id", "department_id"}).AddRow("owner-1", "dept-a"))

		r2 := testAuthedRouter("owner-1", models.RoleMember)
		r2.PUT("/projects/:id", (&Handler{DB: db2}).UpdateProject)
		w2 := securityRequest(r2, http.MethodPut, "/projects/proj-1", `{"name":"new","repo_type":"upload","department_id":"dept-b"}`)
		if w2.Code != http.StatusForbidden {
			t.Fatalf("cross-dept move allowed on update: %d %s", w2.Code, w2.Body.String())
		}

		// 3. Omitting department_id does not wipe existing department_id.
		var capturedSQL []string
		rawDB, rawMock, err := sqlmock.New(sqlmock.QueryMatcherOption(sqlmock.QueryMatcherFunc(func(_, actual string) error {
			capturedSQL = append(capturedSQL, actual)
			return nil
		})))
		if err != nil {
			t.Fatal(err)
		}
		defer rawDB.Close()
		rawMock.ExpectQuery(".").WillReturnRows(sqlmock.NewRows([]string{"id", "owner_id", "department_id"}).AddRow("proj-1", "owner-1", "dept-a"))
		rawMock.ExpectExec(".").WillReturnResult(sqlmock.NewResult(0, 1))
		gdb, err := gorm.Open(postgres.New(postgres.Config{Conn: rawDB}), &gorm.Config{SkipDefaultTransaction: true})
		if err != nil {
			t.Fatal(err)
		}

		r3 := testAuthedRouter("owner-1", models.RoleMember)
		r3.PUT("/projects/:id", (&Handler{DB: gdb}).UpdateProject)
		w3 := securityRequest(r3, http.MethodPut, "/projects/proj-1", `{"name":"renamed","repo_type":"upload"}`)
		if w3.Code != http.StatusOK {
			t.Fatalf("UpdateProject failed when department_id omitted: %d %s", w3.Code, w3.Body.String())
		}
		for _, q := range capturedSQL {
			if strings.HasPrefix(q, `UPDATE "projects"`) && strings.Contains(q, `"department_id"`) {
				t.Fatalf("UpdateProject wiped department_id when omitted: %s", q)
			}
		}
	})
}

func TestFindingSuppressionWriteRBAC(t *testing.T) {
	t.Run("ListFindingSuppressions remains readable for project viewer", func(t *testing.T) {
		db, mock := securityDB(t)
		mock.ExpectQuery(`SELECT \* FROM "projects"`).
			WithArgs("proj-1", 1).
			WillReturnRows(sqlmock.NewRows([]string{"id", "owner_id", "department_id"}).AddRow("proj-1", "owner-1", nil))
		mock.ExpectQuery(`SELECT count\(\*\) FROM "project_members"`).
			WithArgs("proj-1", "viewer-1").
			WillReturnRows(sqlmock.NewRows([]string{"count"}).AddRow(1))
		mock.ExpectQuery(`SELECT \* FROM "finding_suppression_rules"`).
			WithArgs("proj-1").
			WillReturnRows(sqlmock.NewRows([]string{"id"}))

		r := testAuthedRouter("viewer-1", models.RoleMember)
		r.GET("/finding-suppressions", (&Handler{DB: db}).ListFindingSuppressions)
		w := securityRequest(r, http.MethodGet, "/finding-suppressions?project_id=proj-1", "")
		if w.Code != http.StatusOK {
			t.Fatalf("viewer lost read access to suppressions: %d %s", w.Code, w.Body.String())
		}
	})

	t.Run("CreateFindingSuppression and DisableFindingSuppression reject viewer", func(t *testing.T) {
		// CreateFindingSuppression
		db, mock := securityDB(t)
		mock.ExpectQuery(`SELECT \* FROM "findings"`).
			WithArgs("find-1", 1).
			WillReturnRows(sqlmock.NewRows([]string{"id", "project_id", "scan_task_id"}).AddRow("find-1", "proj-1", "task-1"))
		mock.ExpectQuery(`SELECT \* FROM "scan_tasks"`).
			WithArgs("task-1").
			WillReturnRows(sqlmock.NewRows([]string{"id", "project_id"}).AddRow("task-1", "proj-1"))
		mock.ExpectQuery(`SELECT \* FROM "projects"`).
			WithArgs("proj-1").
			WillReturnRows(sqlmock.NewRows([]string{"id", "owner_id", "department_id"}).AddRow("proj-1", "owner-1", nil))
		mock.ExpectQuery(`SELECT \* FROM "project_members"`).
			WithArgs("proj-1", "viewer-1", 1).
			WillReturnRows(sqlmock.NewRows([]string{"id", "project_id", "user_id", "role"}).AddRow("pm-1", "proj-1", "viewer-1", "viewer"))

		r := testAuthedRouter("viewer-1", models.RoleMember)
		r.POST("/finding-suppressions", (&Handler{DB: db}).CreateFindingSuppression)
		w := securityRequest(r, http.MethodPost, "/finding-suppressions", `{"finding_id":"find-1","reason":"fp"}`)
		if w.Code != http.StatusForbidden {
			t.Fatalf("viewer created suppression rule: %d %s", w.Code, w.Body.String())
		}

		// DisableFindingSuppression
		db2, mock2 := securityDB(t)
		mock2.ExpectQuery(`SELECT \* FROM "finding_suppression_rules"`).
			WithArgs("sup-1", 1).
			WillReturnRows(sqlmock.NewRows([]string{"id", "project_id"}).AddRow("sup-1", "proj-1"))
		mock2.ExpectQuery(`SELECT \* FROM "projects"`).
			WithArgs("proj-1", 1).
			WillReturnRows(sqlmock.NewRows([]string{"id", "owner_id", "department_id"}).AddRow("proj-1", "owner-1", nil))
		mock2.ExpectQuery(`SELECT \* FROM "project_members"`).
			WithArgs("proj-1", "viewer-1", 1).
			WillReturnRows(sqlmock.NewRows([]string{"id", "project_id", "user_id", "role"}).AddRow("pm-1", "proj-1", "viewer-1", "viewer"))

		r2 := testAuthedRouter("viewer-1", models.RoleMember)
		r2.DELETE("/finding-suppressions/:id", (&Handler{DB: db2}).DisableFindingSuppression)
		w2 := securityRequest(r2, http.MethodDelete, "/finding-suppressions/sup-1", "")
		if w2.Code != http.StatusForbidden {
			t.Fatalf("viewer disabled suppression rule: %d %s", w2.Code, w2.Body.String())
		}
	})
}

func TestFindingReviewQueueAndClusterMembershipAndWriteCheck(t *testing.T) {
	t.Run("GetFindingReviewQueue includes project_members scope for non-super_admin", func(t *testing.T) {
		var captured []string
		rawDB, rawMock, err := sqlmock.New(sqlmock.QueryMatcherOption(sqlmock.QueryMatcherFunc(func(_, actual string) error {
			captured = append(captured, actual)
			return nil
		})))
		if err != nil {
			t.Fatal(err)
		}
		defer rawDB.Close()
		rawMock.ExpectQuery(".").WillReturnRows(sqlmock.NewRows([]string{"department_id"}).AddRow("dept-a"))
		rawMock.ExpectQuery(".").WillReturnRows(sqlmock.NewRows([]string{"id"}))
		gdb, err := gorm.Open(postgres.New(postgres.Config{Conn: rawDB}), &gorm.Config{SkipDefaultTransaction: true})
		if err != nil {
			t.Fatal(err)
		}

		r := testAuthedRouter("member-1", models.RoleMember)
		r.GET("/findings/review-queue", (&Handler{DB: gdb}).GetFindingReviewQueue)
		w := securityRequest(r, http.MethodGet, "/findings/review-queue", "")
		if w.Code != http.StatusOK {
			t.Fatalf("GetFindingReviewQueue failed: %d %s", w.Code, w.Body.String())
		}
		hasMemberScope := false
		for _, q := range captured {
			if strings.Contains(q, `FROM "findings"`) && strings.Contains(q, "project_members") {
				hasMemberScope = true
			}
		}
		if !hasMemberScope {
			t.Fatalf("expected project_members EXISTS clause in review queue query: %v", captured)
		}
	})

	t.Run("UpdateFindingReviewCluster checks project_members scope and rejects viewer write", func(t *testing.T) {
		eligible := models.Finding{
			Base:               models.Base{ID: "find-1"},
			ProjectID:          "proj-1",
			ScanTaskID:         "task-1",
			Title:              "Potential SQL Injection",
			FilePath:           "api/query.go",
			LineNumber:         42,
			Severity:           "high",
			Status:             "open",
			VerificationStatus: "needs_review",
			Confidence:         0.6,
			MissingEvidence:    `["external_service_contract"]`,
			EvidenceJSON:       "{}",
		}
		if !scan.ClassifyManualReviewCandidate(eligible).Eligible {
			t.Fatal("test fixture is not an eligible manual review candidate")
		}
		clusterID := scan.FindingReviewCluster(eligible).ID

		var captured []string
		rawDB, rawMock, err := sqlmock.New(sqlmock.QueryMatcherOption(sqlmock.QueryMatcherFunc(func(_, actual string) error {
			captured = append(captured, actual)
			return nil
		})))
		if err != nil {
			t.Fatal(err)
		}
		defer rawDB.Close()
		rawMock.ExpectQuery(".").WillReturnRows(sqlmock.NewRows([]string{"department_id"}).AddRow(nil))
		rawMock.ExpectQuery(".").WillReturnRows(sqlmock.NewRows([]string{
			"id", "project_id", "scan_task_id", "title", "file_path", "line_number", "severity", "status", "verification_status", "confidence", "missing_evidence", "evidence_json",
		}).AddRow(
			eligible.ID, eligible.ProjectID, eligible.ScanTaskID, eligible.Title, eligible.FilePath, eligible.LineNumber, eligible.Severity, eligible.Status, eligible.VerificationStatus, eligible.Confidence, eligible.MissingEvidence, eligible.EvidenceJSON,
		))
		rawMock.ExpectQuery(".").WillReturnRows(sqlmock.NewRows([]string{"id", "project_id"}).AddRow("task-1", "proj-1"))
		rawMock.ExpectQuery(".").WillReturnRows(sqlmock.NewRows([]string{"id", "owner_id", "department_id"}).AddRow("proj-1", "owner-1", nil))
		rawMock.ExpectQuery(".").WillReturnRows(sqlmock.NewRows([]string{"id", "project_id", "user_id", "role"}).AddRow("pm-1", "proj-1", "viewer-1", "viewer"))

		gdb, err := gorm.Open(postgres.New(postgres.Config{Conn: rawDB}), &gorm.Config{SkipDefaultTransaction: true})
		if err != nil {
			t.Fatal(err)
		}

		r := testAuthedRouter("viewer-1", models.RoleMember)
		r.PUT("/finding-review-clusters/:cluster_id/status", (&Handler{DB: gdb}).UpdateFindingReviewCluster)
		w := securityRequest(r, http.MethodPut, "/finding-review-clusters/"+clusterID+"/status", `{"status":"false_positive"}`)
		if w.Code != http.StatusForbidden {
			t.Fatalf("viewer modified review cluster: %d %s", w.Code, w.Body.String())
		}
		hasMemberScope := false
		for _, q := range captured {
			if strings.Contains(q, `FROM "findings"`) && strings.Contains(q, "project_members") {
				hasMemberScope = true
			}
			if strings.HasPrefix(q, `UPDATE "findings"`) {
				t.Fatalf("findings updated despite viewer forbidden: %s", q)
			}
		}
		if !hasMemberScope {
			t.Fatalf("expected project_members EXISTS clause in review cluster query: %v", captured)
		}
	})

	t.Run("UpdateFindingReviewCluster refreshes counts and syncs tracks even when recordFindingReviewKnowledge fails", func(t *testing.T) {
		eligible := models.Finding{
			Base:               models.Base{ID: "find-1"},
			ProjectID:          "proj-1",
			ScanTaskID:         "task-1",
			Title:              "Potential SQL Injection",
			FilePath:           "api/query.go",
			LineNumber:         42,
			Severity:           "high",
			Status:             "open",
			VerificationStatus: "needs_review",
			Confidence:         0.6,
			MissingEvidence:    `["external_service_contract"]`,
			EvidenceJSON:       "{}",
		}
		clusterID := scan.FindingReviewCluster(eligible).ID

		db, mock := securityDB(t)
		mock.ExpectQuery(`SELECT .* FROM "findings"`).
			WillReturnRows(sqlmock.NewRows([]string{
				"id", "project_id", "scan_task_id", "title", "file_path", "line_number", "severity", "status", "verification_status", "confidence", "missing_evidence", "evidence_json",
			}).AddRow(
				eligible.ID, eligible.ProjectID, eligible.ScanTaskID, eligible.Title, eligible.FilePath, eligible.LineNumber, eligible.Severity, eligible.Status, eligible.VerificationStatus, eligible.Confidence, eligible.MissingEvidence, eligible.EvidenceJSON,
			))
		mock.ExpectQuery(`SELECT \* FROM "scan_tasks"`).
			WithArgs("task-1").
			WillReturnRows(sqlmock.NewRows([]string{"id", "project_id"}).AddRow("task-1", "proj-1"))
		mock.ExpectQuery(`SELECT \* FROM "projects"`).
			WithArgs("proj-1").
			WillReturnRows(sqlmock.NewRows([]string{"id", "owner_id", "department_id"}).AddRow("proj-1", "owner-1", nil))
		mock.ExpectBegin()
		mock.ExpectExec(`UPDATE "findings"`).WillReturnResult(sqlmock.NewResult(0, 1))
		mock.ExpectCommit()
		// 1. refreshScanFindingCounts runs first after commit:
		mock.ExpectQuery(`SELECT .* FROM "findings"`).
			WillReturnRows(sqlmock.NewRows([]string{"severity", "count"}))
		mock.ExpectExec(`UPDATE "scan_tasks"`).
			WillReturnResult(sqlmock.NewResult(0, 1))
		// 2. syncFindingReview runs next:
		mock.ExpectQuery(`SELECT .* FROM "users"`).
			WillReturnRows(sqlmock.NewRows([]string{"id", "username", "email"}))
		mock.ExpectQuery(`SELECT .* FROM "findings"`).
			WillReturnRows(sqlmock.NewRows([]string{"id"}))
		// 3. recordFindingReviewKnowledge fails after counts and tracks were synced:
		mock.ExpectExec(`UPDATE "finding_review_knowledge"`).
			WillReturnError(errors.New("knowledge write failed"))

		r := testAuthedRouter("owner-1", models.RoleSuperAdmin)
		r.PUT("/finding-review-clusters/:cluster_id/status", (&Handler{DB: db}).UpdateFindingReviewCluster)
		w := securityRequest(r, http.MethodPut, "/finding-review-clusters/"+clusterID+"/status", `{"status":"ignored"}`)
		if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), "knowledge_update_failed") {
			t.Fatalf("expected 500 knowledge_update_failed, got %d %s", w.Code, w.Body.String())
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatalf("refreshScanFindingCounts/syncFindingReview did not run before knowledge failure: %v", err)
		}
	})
}

func TestUpdateAuditRuleAllowlistAndPermissions(t *testing.T) {
	ruleCols := []string{"id", "name", "is_builtin", "is_active"}

	t.Run("member is forbidden", func(t *testing.T) {
		db, _ := securityDB(t)
		r := testAuthedRouter("m-1", models.RoleMember)
		r.PUT("/audit-rules/:id", (&Handler{DB: db}).UpdateAuditRule)
		w := securityRequest(r, http.MethodPut, "/audit-rules/rule-1", `{"name":"x"}`)
		if w.Code != http.StatusForbidden {
			t.Fatalf("member allowed to update audit rule: %d %s", w.Code, w.Body.String())
		}
	})

	t.Run("missing rule returns 404", func(t *testing.T) {
		db, mock := securityDB(t)
		mock.ExpectQuery(`SELECT \* FROM "audit_rules" WHERE id = \$1`).
			WithArgs("missing", 1).
			WillReturnRows(sqlmock.NewRows(ruleCols))
		r := testAuthedRouter("sa-1", models.RoleSuperAdmin)
		r.PUT("/audit-rules/:id", (&Handler{DB: db}).UpdateAuditRule)
		w := securityRequest(r, http.MethodPut, "/audit-rules/missing", `{"name":"x"}`)
		if w.Code != http.StatusNotFound {
			t.Fatalf("expected 404, got %d %s", w.Code, w.Body.String())
		}
	})

	t.Run("dept_admin cannot modify builtin rule", func(t *testing.T) {
		db, mock := securityDB(t)
		mock.ExpectQuery(`SELECT \* FROM "audit_rules" WHERE id = \$1`).
			WithArgs("rule-builtin", 1).
			WillReturnRows(sqlmock.NewRows(ruleCols).AddRow("rule-builtin", "SQLi", true, true))
		r := testAuthedRouter("da-1", models.RoleDeptAdmin)
		r.PUT("/audit-rules/:id", (&Handler{DB: db}).UpdateAuditRule)
		w := securityRequest(r, http.MethodPut, "/audit-rules/rule-builtin", `{"name":"tampered","is_builtin":false}`)
		if w.Code != http.StatusForbidden {
			t.Fatalf("dept_admin modified builtin rule: %d %s", w.Code, w.Body.String())
		}
	})

	t.Run("protected fields id and is_builtin cannot be mass assigned", func(t *testing.T) {
		// Reject payload with only protected fields.
		db, mock := securityDB(t)
		mock.ExpectQuery(`SELECT \* FROM "audit_rules" WHERE id = \$1`).
			WithArgs("rule-1", 1).
			WillReturnRows(sqlmock.NewRows(ruleCols).AddRow("rule-1", "Custom", false, true))
		r := testAuthedRouter("sa-1", models.RoleSuperAdmin)
		r.PUT("/audit-rules/:id", (&Handler{DB: db}).UpdateAuditRule)
		w := securityRequest(r, http.MethodPut, "/audit-rules/rule-1", `{"id":"hijacked","is_builtin":true}`)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 when only protected fields sent, got %d %s", w.Code, w.Body.String())
		}

		// When safe + protected fields are sent together, only safe fields appear in UPDATE.
		var captured []string
		rawDB, rawMock, err := sqlmock.New(sqlmock.QueryMatcherOption(sqlmock.QueryMatcherFunc(func(_, actual string) error {
			captured = append(captured, actual)
			return nil
		})))
		if err != nil {
			t.Fatal(err)
		}
		defer rawDB.Close()
		rawMock.ExpectQuery(".").WillReturnRows(sqlmock.NewRows(ruleCols).AddRow("rule-1", "Custom", false, true))
		rawMock.ExpectExec(".").WillReturnResult(sqlmock.NewResult(0, 1))
		gdb, err := gorm.Open(postgres.New(postgres.Config{Conn: rawDB}), &gorm.Config{SkipDefaultTransaction: true})
		if err != nil {
			t.Fatal(err)
		}

		r2 := testAuthedRouter("sa-1", models.RoleSuperAdmin)
		r2.PUT("/audit-rules/:id", (&Handler{DB: gdb}).UpdateAuditRule)
		w2 := securityRequest(r2, http.MethodPut, "/audit-rules/rule-1", `{"id":"hijacked","is_builtin":true,"name":"Safe Name"}`)
		if w2.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d %s", w2.Code, w2.Body.String())
		}
		for _, q := range captured {
			if strings.HasPrefix(q, `UPDATE "audit_rules"`) && strings.Contains(q, `"is_builtin"`) {
				t.Fatalf("is_builtin was overwritten in UPDATE: %s", q)
			}
		}
	})
}

func TestDatabaseImportRollsBackAndStopsOnRowError(t *testing.T) {
	db, mock := securityDB(t)
	stubAnalysisClearBarrier(t, func(context.Context, *gorm.DB) (func(), error) {
		return func() {}, nil
	})
	mock.ExpectBegin()
	mock.ExpectExec(`UPDATE "departments"`).WillReturnResult(sqlmock.NewResult(1, 1))
	mock.ExpectExec(`UPDATE "departments"`).WillReturnError(errors.New("duplicate key"))
	mock.ExpectRollback()

	r := testAuthedRouter("sa-1", models.RoleSuperAdmin)
	r.POST("/database/import", (&Handler{DB: db}).DatabaseImport)
	body := `{"data":{"departments":[{"id":"d1","name":"One"},{"id":"d2","name":"Two"}],"projects":[{"id":"p1","name":"Proj"}]}}`
	w := securityRequest(r, http.MethodPost, "/database/import", body)
	if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), "import_failed") {
		t.Fatalf("DatabaseImport swallowed error or failed to rollback: %d %s", w.Code, w.Body.String())
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unexpected queries after row failure (would cause 25P02): %v", err)
	}
}

func TestDatabaseClearRollsBackIfFindingTracksDeleteFails(t *testing.T) {
	db, mock := securityDB(t)
	stubAnalysisClearBarrier(t, func(context.Context, *gorm.DB) (func(), error) {
		return func() {}, nil
	})
	mock.ExpectBegin()
	for _, table := range []string{"finding_chain_edges", "finding_chain_nodes", "fix_proposals", "finding_review_knowledge", "agent_events", "agent_checkpoints", "benchmark_runs", "findings", "instant_analyses", "scan_tasks"} {
		expectAnalysisHide(mock, table).WillReturnResult(sqlmock.NewResult(0, 1))
	}
	mock.ExpectExec(`UPDATE "notifications"`).WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectExec(`DELETE FROM "finding_tracks" WHERE 1 = 1`).WillReturnError(errors.New("finding_tracks locked"))
	mock.ExpectRollback()

	w := securityRequest(maintenanceClearRouter(db), http.MethodDelete, "/database/clear", `{"confirm":"CLEAR","scope":"analysis"}`)
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 when finding_tracks clear fails: %d %s", w.Code, w.Body.String())
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func signGitHubPayload(secret string, payload []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(payload)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

func TestReceiveRepositoryWebhookEnqueueFailureCleansUpTaskAndPreservesRetryability(t *testing.T) {
	oldCfg := config.Config
	config.Config = &config.AppConfig{EncryptionKey: "webhook-test-enc-key", JWTSecret: "webhook-test-jwt"}
	defer func() { config.Config = oldCfg }()

	secret := "top-secret-webhook"
	encSecret, err := cryptoutil.AESEncryptString(gitCredentialEncryptionKey(), secret)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte(`{"before":"aaa","after":"bbb","repository":{"full_name":"org/repo"}}`)
	sig := signGitHubPayload(secret, payload)
	hookCols := []string{"id", "project_id", "creator_id", "provider", "secret_encrypted", "enabled", "scan_type", "last_delivery_id"}

	// 1. Invalid signature with matching last_delivery_id must return 401, not duplicate_ignored.
	dbAuth, mockAuth := securityDB(t)
	mockAuth.ExpectQuery(`SELECT \* FROM "repository_webhooks"`).
		WithArgs("hook-1", true, 1).
		WillReturnRows(sqlmock.NewRows(hookCols).AddRow("hook-1", "proj-1", "creator-1", "github", encSecret, true, "incremental", "deliv-seen"))
	mockAuth.ExpectQuery(`SELECT \* FROM "projects"`).
		WithArgs("proj-1").
		WillReturnRows(sqlmock.NewRows([]string{"id", "owner_id"}).AddRow("proj-1", "creator-1"))

	rAuth := gin.New()
	rAuth.POST("/webhooks/:webhook_id", (&Handler{DB: dbAuth}).ReceiveRepositoryWebhook)
	req := httptest.NewRequest(http.MethodPost, "/webhooks/hook-1", strings.NewReader(string(payload)))
	req.Header.Set("X-GitHub-Delivery", "deliv-seen")
	req.Header.Set("X-Hub-Signature-256", "sha256=deadbeef")
	wAuth := httptest.NewRecorder()
	rAuth.ServeHTTP(wAuth, req)
	if wAuth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 invalid_signature before duplicate check, got %d %s", wAuth.Code, wAuth.Body.String())
	}
	if err := mockAuth.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}

	// 2. When EnqueueScan fails, task is deleted and last_delivery_id is NOT updated, so retry is not dropped.
	db, mock := securityDB(t)
	mock.ExpectQuery(`SELECT \* FROM "repository_webhooks"`).
		WithArgs("hook-1", true, 1).
		WillReturnRows(sqlmock.NewRows(hookCols).AddRow("hook-1", "proj-1", "creator-1", "github", encSecret, true, "incremental", "old-deliv"))
	mock.ExpectQuery(`SELECT \* FROM "projects"`).
		WithArgs("proj-1").
		WillReturnRows(sqlmock.NewRows([]string{"id", "owner_id"}).AddRow("proj-1", "creator-1"))
	mock.ExpectExec(`INSERT INTO "scan_tasks"`).WillReturnResult(sqlmock.NewResult(1, 1))
	// EnqueueScan queries projects; failing here simulates an enqueue failure after task creation.
	mock.ExpectQuery(`SELECT \* FROM "projects"`).WillReturnError(errors.New("enqueue lookup failed"))
	mock.ExpectExec(`DELETE FROM "scan_tasks" WHERE id = \$1`).WithArgs(sqlmock.AnyArg()).WillReturnResult(sqlmock.NewResult(0, 1))

	r := gin.New()
	r.POST("/webhooks/:webhook_id", (&Handler{DB: db}).ReceiveRepositoryWebhook)
	req2 := httptest.NewRequest(http.MethodPost, "/webhooks/hook-1", strings.NewReader(string(payload)))
	req2.Header.Set("X-GitHub-Delivery", "deliv-retry-1")
	req2.Header.Set("X-Hub-Signature-256", sig)
	w2 := httptest.NewRecorder()
	r.ServeHTTP(w2, req2)
	if w2.Code != http.StatusInternalServerError || !strings.Contains(w2.Body.String(), "queue_failed") {
		t.Fatalf("expected 500 queue_failed on enqueue failure, got %d %s", w2.Code, w2.Body.String())
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("cleanup or skipped last_delivery_id update expectation failed: %v", err)
	}
}

func TestUpdateFixProposalStatusAndPublishFixProposal(t *testing.T) {
	t.Run("UpdateFixProposalStatus returns 409 when already published", func(t *testing.T) {
		db, mock := securityDB(t)
		mock.ExpectQuery(`SELECT \* FROM "fix_proposals"`).
			WithArgs("prop-1", 1).
			WillReturnRows(sqlmock.NewRows([]string{"id", "finding_id", "project_id", "status"}).AddRow("prop-1", "find-1", "proj-1", "published"))
		mock.ExpectQuery(`SELECT \* FROM "findings"`).
			WithArgs("find-1").
			WillReturnRows(sqlmock.NewRows([]string{"id", "scan_task_id"}).AddRow("find-1", "task-1"))
		mock.ExpectQuery(`SELECT \* FROM "scan_tasks"`).
			WithArgs("task-1").
			WillReturnRows(sqlmock.NewRows([]string{"id", "project_id"}).AddRow("task-1", "proj-1"))
		mock.ExpectQuery(`SELECT \* FROM "projects"`).
			WithArgs("proj-1").
			WillReturnRows(sqlmock.NewRows([]string{"id", "owner_id"}).AddRow("proj-1", "publisher-1"))

		r := testAuthedRouter("publisher-1", models.RoleMember)
		r.PUT("/fix-proposals/:proposal_id/status", (&Handler{DB: db}).UpdateFixProposalStatus)
		w := securityRequest(r, http.MethodPut, "/fix-proposals/prop-1/status", `{"status":"rejected"}`)
		if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "proposal_already_published") {
			t.Fatalf("expected 409 on published proposal status update, got %d %s", w.Code, w.Body.String())
		}
	})

	t.Run("PublishFixProposal uses current user credential, guards short ID, and saves branch_name on PR failure plus idempotent retry", func(t *testing.T) {
		oldCfg := config.Config
		config.Config = &config.AppConfig{EncryptionKey: "fix-pub-enc-key", JWTSecret: "fix-pub-jwt"}
		defer func() { config.Config = oldCfg }()

		encToken, err := cryptoutil.AESEncryptString(gitCredentialEncryptionKey(), "ghp_publisher_secret")
		if err != nil {
			t.Fatal(err)
		}

		var gotAuthHeader string
		var failPR = true
		var putCount int
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			gotAuthHeader = req.Header.Get("Authorization")
			w.Header().Set("Content-Type", "application/json")
			switch {
			case req.Method == http.MethodGet && strings.Contains(req.URL.Path, "/git/ref/heads/"):
				_, _ = w.Write([]byte(`{"object":{"sha":"base-sha-123"}}`))
			case req.Method == http.MethodPost && strings.HasSuffix(req.URL.Path, "/git/refs"):
				if failPR {
					w.WriteHeader(http.StatusCreated)
					_, _ = w.Write([]byte(`{"ref":"refs/heads/aicr/fix-shortid"}`))
				} else {
					w.WriteHeader(http.StatusUnprocessableEntity)
					_, _ = w.Write([]byte(`{"message":"Reference already exists"}`))
				}
			case req.Method == http.MethodGet && strings.Contains(req.URL.Path, "/contents/"):
				src := "package main\nfunc bad() { unsafeCall() }\n"
				if !failPR {
					src = "package main\nfunc bad() { safeCall() }\n"
				}
				encoded := base64.StdEncoding.EncodeToString([]byte(src))
				_ = json.NewEncoder(w).Encode(map[string]string{"sha": "file-sha-1", "content": encoded})
			case req.Method == http.MethodPut && strings.Contains(req.URL.Path, "/contents/"):
				putCount++
				_, _ = w.Write([]byte(`{"commit":{"sha":"new-commit-sha"}}`))
			case req.Method == http.MethodPost && strings.HasSuffix(req.URL.Path, "/pulls"):
				if failPR {
					w.WriteHeader(http.StatusUnprocessableEntity)
					_, _ = w.Write([]byte(`{"message":"PR creation blocked"}`))
				} else {
					w.WriteHeader(http.StatusCreated)
					_, _ = w.Write([]byte(`{"html_url":"https://github.com/org/repo/pull/42"}`))
				}
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer srv.Close()

		// Attempt 1: branch commit succeeds, PR creation fails -> saves branch_name and returns 502 with branch_name.
		db, mock := securityDB(t)
		mock.ExpectQuery(`SELECT \* FROM "fix_proposals"`).
			WithArgs("shortid", 1).
			WillReturnRows(sqlmock.NewRows([]string{
				"id", "finding_id", "project_id", "created_by", "file_path", "original_code", "fixed_code", "status", "verification_status",
			}).AddRow(
				"shortid", "find-1", "proj-1", "creator-other", "main.go", "func bad() { unsafeCall() }", "func bad() { safeCall() }", "approved", scan.FixVerified,
			))
		mock.ExpectQuery(`SELECT \* FROM "findings"`).
			WithArgs("find-1").
			WillReturnRows(sqlmock.NewRows([]string{"id", "project_id", "scan_task_id", "title"}).AddRow("find-1", "proj-1", "task-1", "Unsafe call"))
		mock.ExpectQuery(`SELECT \* FROM "scan_tasks"`).
			WithArgs("task-1").
			WillReturnRows(sqlmock.NewRows([]string{"id", "project_id"}).AddRow("task-1", "proj-1"))
		mock.ExpectQuery(`SELECT \* FROM "projects"`).
			WithArgs("proj-1").
			WillReturnRows(sqlmock.NewRows([]string{"id", "owner_id", "repo_type", "repo_url", "repo_branch"}).
				AddRow("proj-1", "publisher-2", "github", "https://github.com/org/repo.git", "main"))
		mock.ExpectQuery(`SELECT \* FROM "git_credentials" WHERE \(user_id = \$1 AND platform = \$2\)`).
			WithArgs("publisher-2", "github", 1).
			WillReturnRows(sqlmock.NewRows([]string{"id", "user_id", "platform", "token_encrypted", "base_url"}).
				AddRow("cred-2", "publisher-2", "github", encToken, srv.URL))
		mock.ExpectExec(`UPDATE "fix_proposals" SET "branch_name"=\$1,"updated_at"=\$2 WHERE id = \$3 AND "fix_proposals"\."deleted_at" IS NULL`).
			WithArgs("aicr/fix-shortid", sqlmock.AnyArg(), "shortid").
			WillReturnResult(sqlmock.NewResult(0, 1))

		r := testAuthedRouter("publisher-2", models.RoleMember)
		r.POST("/fix-proposals/:proposal_id/publish", (&Handler{DB: db}).PublishFixProposal)
		w := securityRequest(r, http.MethodPost, "/fix-proposals/shortid/publish", `{}`)
		if w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), `"branch_name":"aicr/fix-shortid"`) {
			t.Fatalf("expected 502 with saved branch_name, got %d %s", w.Code, w.Body.String())
		}
		if gotAuthHeader != "Bearer ghp_publisher_secret" {
			t.Fatalf("expected publisher token header, got %q", gotAuthHeader)
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatal(err)
		}

		// Attempt 2: retry reuses branch_name and skips redundant commit when branch already contains FixedCode.
		failPR = false
		db2, mock2 := securityDB(t)
		mock2.ExpectQuery(`SELECT \* FROM "fix_proposals"`).
			WithArgs("shortid", 1).
			WillReturnRows(sqlmock.NewRows([]string{
				"id", "finding_id", "project_id", "created_by", "file_path", "original_code", "fixed_code", "status", "branch_name", "verification_status",
			}).AddRow(
				"shortid", "find-1", "proj-1", "creator-other", "main.go", "func bad() { unsafeCall() }", "func bad() { safeCall() }", "approved", "aicr/fix-shortid", scan.FixVerified,
			))
		mock2.ExpectQuery(`SELECT \* FROM "findings"`).
			WithArgs("find-1").
			WillReturnRows(sqlmock.NewRows([]string{"id", "project_id", "scan_task_id", "title"}).AddRow("find-1", "proj-1", "task-1", "Unsafe call"))
		mock2.ExpectQuery(`SELECT \* FROM "scan_tasks"`).
			WithArgs("task-1").
			WillReturnRows(sqlmock.NewRows([]string{"id", "project_id"}).AddRow("task-1", "proj-1"))
		mock2.ExpectQuery(`SELECT \* FROM "projects"`).
			WithArgs("proj-1").
			WillReturnRows(sqlmock.NewRows([]string{"id", "owner_id", "repo_type", "repo_url", "repo_branch"}).
				AddRow("proj-1", "publisher-2", "github", "https://github.com/org/repo.git", "main"))
		mock2.ExpectQuery(`SELECT \* FROM "git_credentials" WHERE \(user_id = \$1 AND platform = \$2\)`).
			WithArgs("publisher-2", "github", 1).
			WillReturnRows(sqlmock.NewRows([]string{"id", "user_id", "platform", "token_encrypted", "base_url"}).
				AddRow("cred-2", "publisher-2", "github", encToken, srv.URL))
		mock2.ExpectExec(`UPDATE "fix_proposals" SET "branch_name"=\$1,"pull_request_url"=\$2,"status"=\$3,"updated_at"=\$4 WHERE id = \$5 AND "fix_proposals"\."deleted_at" IS NULL`).
			WithArgs("aicr/fix-shortid", "https://github.com/org/repo/pull/42", "published", sqlmock.AnyArg(), "shortid").
			WillReturnResult(sqlmock.NewResult(0, 1))

		r2 := testAuthedRouter("publisher-2", models.RoleMember)
		r2.POST("/fix-proposals/:proposal_id/publish", (&Handler{DB: db2}).PublishFixProposal)
		w2 := securityRequest(r2, http.MethodPost, "/fix-proposals/shortid/publish", `{}`)
		if w2.Code != http.StatusOK || !strings.Contains(w2.Body.String(), `"pull_request_url":"https://github.com/org/repo/pull/42"`) {
			t.Fatalf("expected 200 on retry publish, got %d %s", w2.Code, w2.Body.String())
		}
		if putCount != 1 {
			t.Fatalf("expected exactly 1 file commit across initial + idempotent retry, got %d", putCount)
		}
		if err := mock2.ExpectationsWereMet(); err != nil {
			t.Fatal(err)
		}
	})
}
