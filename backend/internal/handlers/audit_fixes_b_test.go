package handlers

import (
	"archive/zip"
	"bytes"
	"errors"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/aicr/platform/internal/config"
	"github.com/aicr/platform/internal/models"
	"github.com/gin-gonic/gin"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

func bTestSetUser(c *gin.Context, userID, role string) {
	c.Set("user_id", userID)
	c.Set("user_role", role)
}

func bTestRecorderContext(method, target, body string, params ...gin.Param) (*gin.Context, *httptest.ResponseRecorder) {
	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	var reader *strings.Reader
	if body != "" {
		reader = strings.NewReader(body)
	} else {
		reader = strings.NewReader("")
	}
	c.Request = httptest.NewRequest(method, target, reader)
	if body != "" {
		c.Request.Header.Set("Content-Type", "application/json")
	}
	c.Params = params
	return c, w
}

func bTestSQLRecorderDB(t *testing.T) (*gorm.DB, *[]string) {
	t.Helper()
	sqlDB, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 32; i++ {
		mock.ExpectQuery(".").WillReturnRows(sqlmock.NewRows([]string{"id"}))
	}
	db, err := gorm.Open(postgres.New(postgres.Config{Conn: sqlDB}), &gorm.Config{SkipDefaultTransaction: true})
	if err != nil {
		t.Fatal(err)
	}
	var statements []string
	if err := db.Callback().Query().After("gorm:query").Register("audit-b-capture-query", func(tx *gorm.DB) {
		if sqlText := tx.Statement.SQL.String(); sqlText != "" {
			statements = append(statements, sqlText)
		}
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sqlDB.Close() })
	return db, &statements
}

func TestListScansQualifiesCreatedAtWhenJoined(t *testing.T) {
	t.Run("non_super_admin_joins_projects_and_qualifies_created_at", func(t *testing.T) {
		db, mock := securityDB(t)
		mock.ExpectQuery(`SELECT "department_id" FROM "users"`).
			WillReturnRows(sqlmock.NewRows([]string{"department_id"}).AddRow(nil))
		mock.ExpectQuery(`SELECT count\(\*\) FROM "scan_tasks" LEFT JOIN projects ON projects\.id = scan_tasks\.project_id`).
			WillReturnRows(sqlmock.NewRows([]string{"count"}).AddRow(0))
		mock.ExpectQuery(`SELECT .* FROM "scan_tasks" LEFT JOIN projects ON projects\.id = scan_tasks\.project_id .*ORDER BY scan_tasks\.created_at DESC`).
			WillReturnRows(sqlmock.NewRows([]string{"id"}))

		c, w := bTestRecorderContext(http.MethodGet, "/scans?page=1&page_size=20", "")
		bTestSetUser(c, "member-1", models.RoleMember)
		(&Handler{DB: db}).ListScans(c)
		if w.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
		}
	})

	t.Run("super_admin_with_search_joins_projects_and_qualifies_created_at", func(t *testing.T) {
		db, mock := securityDB(t)
		mock.ExpectQuery(`SELECT count\(\*\) FROM "scan_tasks" LEFT JOIN projects ON projects\.id = scan_tasks\.project_id`).
			WillReturnRows(sqlmock.NewRows([]string{"count"}).AddRow(0))
		mock.ExpectQuery(`SELECT .* FROM "scan_tasks" LEFT JOIN projects ON projects\.id = scan_tasks\.project_id .*ORDER BY scan_tasks\.created_at DESC`).
			WillReturnRows(sqlmock.NewRows([]string{"id"}))

		c, w := bTestRecorderContext(http.MethodGet, "/scans?search=demo", "")
		bTestSetUser(c, "admin-1", models.RoleSuperAdmin)
		(&Handler{DB: db}).ListScans(c)
		if w.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
		}
	})

	t.Run("query_error_returns_500_instead_of_empty_items_with_total", func(t *testing.T) {
		db, mock := securityDB(t)
		mock.ExpectQuery(`SELECT "department_id" FROM "users"`).
			WillReturnRows(sqlmock.NewRows([]string{"department_id"}).AddRow(nil))
		mock.ExpectQuery(`SELECT count\(\*\) FROM "scan_tasks"`).
			WillReturnRows(sqlmock.NewRows([]string{"count"}).AddRow(4))
		mock.ExpectQuery(`SELECT .* FROM "scan_tasks".*ORDER BY scan_tasks\.created_at DESC`).
			WillReturnError(errors.New("simulated query failure"))

		c, w := bTestRecorderContext(http.MethodGet, "/scans", "")
		bTestSetUser(c, "member-1", models.RoleMember)
		(&Handler{DB: db}).ListScans(c)
		if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), "list_scans_failed") {
			t.Fatalf("expected 500 list_scans_failed, got %d: %s", w.Code, w.Body.String())
		}
	})

	t.Run("count_error_returns_500", func(t *testing.T) {
		db, mock := securityDB(t)
		mock.ExpectQuery(`SELECT count\(\*\) FROM "scan_tasks"`).
			WillReturnError(errors.New("simulated count failure"))

		c, w := bTestRecorderContext(http.MethodGet, "/scans", "")
		bTestSetUser(c, "admin-1", models.RoleSuperAdmin)
		(&Handler{DB: db}).ListScans(c)
		if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), "list_scans_failed") {
			t.Fatalf("expected 500 list_scans_failed, got %d: %s", w.Code, w.Body.String())
		}
	})
}

func TestScanAndAgentTaskMutationsDenyViewer(t *testing.T) {
	scanCases := []struct {
		name string
		run  func(*Handler, *gin.Context)
	}{
		{"CancelScan", (*Handler).CancelScan},
		{"PauseScan", (*Handler).PauseScan},
		{"ResumeScan", (*Handler).ResumeScan},
	}
	for _, tc := range scanCases {
		t.Run(tc.name, func(t *testing.T) {
			db, mock := securityDB(t)
			mock.ExpectQuery(`SELECT \* FROM "scan_tasks"`).
				WillReturnRows(sqlmock.NewRows([]string{"id", "project_id", "status", "scan_type"}).
					AddRow("scan-1", "proj-1", "running", "full"))
			mock.ExpectQuery(`SELECT \* FROM "projects"`).
				WillReturnRows(sqlmock.NewRows([]string{"id", "owner_id"}).AddRow("proj-1", "owner-1"))
			mock.ExpectQuery(`SELECT \* FROM "project_members"`).
				WillReturnRows(sqlmock.NewRows([]string{"id", "project_id", "user_id", "role"}).
					AddRow("pm-1", "proj-1", "viewer-1", "viewer"))

			c, w := bTestRecorderContext(http.MethodPost, "/scans/scan-1", "", gin.Param{Key: "id", Value: "scan-1"})
			bTestSetUser(c, "viewer-1", models.RoleMember)
			tc.run(&Handler{DB: db}, c)
			if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "project_write_forbidden") {
				t.Fatalf("%s allowed viewer or wrong error: %d %s", tc.name, w.Code, w.Body.String())
			}
		})
	}

	t.Run("UpdateFindingStatus", func(t *testing.T) {
		db, mock := securityDB(t)
		mock.ExpectQuery(`SELECT \* FROM "findings"`).
			WillReturnRows(sqlmock.NewRows([]string{"id", "project_id", "scan_task_id", "status"}).
				AddRow("finding-1", "proj-1", "scan-1", "open"))
		mock.ExpectQuery(`SELECT \* FROM "scan_tasks"`).
			WillReturnRows(sqlmock.NewRows([]string{"id", "project_id"}).AddRow("scan-1", "proj-1"))
		mock.ExpectQuery(`SELECT \* FROM "projects"`).
			WillReturnRows(sqlmock.NewRows([]string{"id", "owner_id"}).AddRow("proj-1", "owner-1"))
		mock.ExpectQuery(`SELECT \* FROM "project_members"`).
			WillReturnRows(sqlmock.NewRows([]string{"id", "project_id", "user_id", "role"}).
				AddRow("pm-1", "proj-1", "viewer-1", "viewer"))

		c, w := bTestRecorderContext(http.MethodPut, "/findings/finding-1/status", `{"status":"confirmed"}`, gin.Param{Key: "id", Value: "finding-1"})
		bTestSetUser(c, "viewer-1", models.RoleMember)
		(&Handler{DB: db}).UpdateFindingStatus(c)
		if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "project_write_forbidden") {
			t.Fatalf("UpdateFindingStatus allowed viewer or wrong error: %d %s", w.Code, w.Body.String())
		}
	})

	agentCases := []struct {
		name   string
		method string
		body   string
		params []gin.Param
		run    func(*Handler, *gin.Context)
	}{
		{"CancelAgentTask", http.MethodPost, "", []gin.Param{{Key: "task_id", Value: "task-1"}}, (*Handler).CancelAgentTask},
		{"PauseAgentTask", http.MethodPost, "", []gin.Param{{Key: "task_id", Value: "task-1"}}, (*Handler).PauseAgentTask},
		{"ResumeAgentTask", http.MethodPost, "", []gin.Param{{Key: "task_id", Value: "task-1"}}, (*Handler).ResumeAgentTask},
		{"UpdateAgentTaskFinding", http.MethodPatch, `{"status":"confirmed"}`, []gin.Param{{Key: "task_id", Value: "task-1"}, {Key: "finding_id", Value: "finding-1"}}, (*Handler).UpdateAgentTaskFinding},
		{"UpdateAgentTaskFindingStatus", http.MethodPatch, `{"status":"confirmed"}`, []gin.Param{{Key: "task_id", Value: "task-1"}, {Key: "finding_id", Value: "finding-1"}}, (*Handler).UpdateAgentTaskFindingStatus},
	}
	for _, tc := range agentCases {
		t.Run(tc.name, func(t *testing.T) {
			db, mock := securityDB(t)
			mock.ExpectQuery(`SELECT \* FROM "scan_tasks"`).
				WillReturnRows(sqlmock.NewRows([]string{"id", "project_id", "status", "scan_type"}).
					AddRow("task-1", "proj-1", "running", "agent"))
			mock.ExpectQuery(`SELECT \* FROM "projects"`).
				WillReturnRows(sqlmock.NewRows([]string{"id", "owner_id"}).AddRow("proj-1", "owner-1"))
			mock.ExpectQuery(`SELECT \* FROM "project_members"`).
				WillReturnRows(sqlmock.NewRows([]string{"id", "project_id", "user_id", "role"}).
					AddRow("pm-1", "proj-1", "viewer-1", "viewer"))

			c, w := bTestRecorderContext(tc.method, "/agent-tasks/task-1", tc.body, tc.params...)
			bTestSetUser(c, "viewer-1", models.RoleMember)
			tc.run(&Handler{DB: db}, c)
			if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "project_write_forbidden") {
				t.Fatalf("%s allowed viewer or wrong error: %d %s", tc.name, w.Code, w.Body.String())
			}
		})
	}
}

func TestAgentTaskWriteDeniesSafelyWhenProjectIsNil(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
		run  func(*Handler, *gin.Context)
	}{
		{"CancelAgentTask", "", (*Handler).CancelAgentTask},
		{"PauseAgentTask", "", (*Handler).PauseAgentTask},
		{"ResumeAgentTask", "", (*Handler).ResumeAgentTask},
		{"UpdateAgentTaskFinding", `{"status":"confirmed"}`, (*Handler).UpdateAgentTaskFinding},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, mock := securityDB(t)
			mock.ExpectQuery(`SELECT \* FROM "scan_tasks"`).
				WillReturnRows(sqlmock.NewRows([]string{"id", "project_id", "status", "scan_type"}).
					AddRow("task-1", "deleted-proj", "running", "agent"))
			mock.ExpectQuery(`SELECT \* FROM "projects"`).
				WillReturnRows(sqlmock.NewRows([]string{"id"}))

			c, w := bTestRecorderContext(http.MethodPost, "/agent-tasks/task-1", tc.body, gin.Param{Key: "task_id", Value: "task-1"})
			bTestSetUser(c, "admin-1", models.RoleSuperAdmin)
			tc.run(&Handler{DB: db}, c)
			if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "project_write_forbidden") {
				t.Fatalf("%s did not deny nil project safely: %d %s", tc.name, w.Code, w.Body.String())
			}
		})
	}
}

func TestAgentTaskReadAllowsViewer(t *testing.T) {
	db, mock := securityDB(t)
	mock.ExpectQuery(`SELECT \* FROM "scan_tasks"`).
		WillReturnRows(sqlmock.NewRows([]string{"id", "project_id", "status", "scan_type"}).
			AddRow("task-1", "proj-1", "completed", "agent"))
	mock.ExpectQuery(`SELECT \* FROM "projects"`).
		WillReturnRows(sqlmock.NewRows([]string{"id", "owner_id"}).AddRow("proj-1", "owner-1"))
	mock.ExpectQuery(`SELECT count\(\*\) FROM "project_members"`).
		WillReturnRows(sqlmock.NewRows([]string{"count"}).AddRow(1))

	c, w := bTestRecorderContext(http.MethodGet, "/agent-tasks/task-1/summary", "", gin.Param{Key: "task_id", Value: "task-1"})
	bTestSetUser(c, "viewer-1", models.RoleMember)
	(&Handler{DB: db}).GetAgentTaskSummary(c)
	if w.Code != http.StatusOK {
		t.Fatalf("expected viewer read 200, got %d: %s", w.Code, w.Body.String())
	}
}

func TestUpdateFindingStatusRefreshesScanFindingCounts(t *testing.T) {
	db, mock := securityDB(t)
	mock.ExpectQuery(`SELECT \* FROM "findings"`).
		WillReturnRows(sqlmock.NewRows([]string{"id", "project_id", "scan_task_id", "status", "severity"}).
			AddRow("finding-1", "proj-1", "task-1", "open", "high"))
	mock.ExpectQuery(`SELECT \* FROM "scan_tasks"`).
		WillReturnRows(sqlmock.NewRows([]string{"id", "project_id"}).AddRow("task-1", "proj-1"))
	mock.ExpectQuery(`SELECT \* FROM "projects"`).
		WillReturnRows(sqlmock.NewRows([]string{"id", "owner_id"}).AddRow("proj-1", "owner-1"))
	mock.ExpectExec(`UPDATE "findings" SET`).
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectQuery(`SELECT LOWER\(COALESCE\(NULLIF\(TRIM\(severity\), ''\), 'info'\)\) AS severity, count\(\*\) as count FROM "findings"`).
		WillReturnRows(sqlmock.NewRows([]string{"severity", "count"}).AddRow("high", 2))
	mock.ExpectExec(`UPDATE "scan_tasks" SET`).
		WithArgs(int64(0), int64(2), int64(2), int64(0), int64(0), int64(0), sqlmock.AnyArg(), "task-1").
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectQuery(`SELECT id, username, email FROM "users"`).
		WillReturnRows(sqlmock.NewRows([]string{"id", "username", "email"}).AddRow("owner-1", "owner", "owner@test.local"))
	mock.ExpectQuery(`SELECT .* FROM "findings" WHERE id IN`).
		WillReturnRows(sqlmock.NewRows([]string{"id"}))

	c, w := bTestRecorderContext(http.MethodPut, "/findings/finding-1/status", `{"status":"fixed"}`, gin.Param{Key: "id", Value: "finding-1"})
	bTestSetUser(c, "owner-1", models.RoleMember)
	(&Handler{DB: db}).UpdateFindingStatus(c)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
}

func TestPendingScanTaskCleanedUpOnEnqueueOrCallbackFailure(t *testing.T) {
	t.Run("CreateScan", func(t *testing.T) {
		db, mock := securityDB(t)
		mock.ExpectQuery(`SELECT \* FROM "projects"`).
			WillReturnRows(sqlmock.NewRows([]string{"id", "owner_id"}).AddRow("proj-1", "owner-1"))
		mock.ExpectExec(`INSERT INTO "scan_tasks"`).
			WillReturnResult(sqlmock.NewResult(1, 1))
		// EnqueueScan loads project and fails here.
		mock.ExpectQuery(`SELECT \* FROM "projects"`).
			WillReturnError(errors.New("queue project lookup failed"))
		mock.ExpectExec(`DELETE FROM "scan_tasks" WHERE id = \$1`).
			WithArgs(sqlmock.AnyArg()).
			WillReturnResult(sqlmock.NewResult(0, 1))

		c, w := bTestRecorderContext(http.MethodPost, "/scans", `{"project_id":"proj-1","scan_type":"full"}`)
		bTestSetUser(c, "owner-1", models.RoleSuperAdmin)
		(&Handler{DB: db}).CreateScan(c)
		if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), "queue_error") {
			t.Fatalf("expected 500 queue_error, got %d: %s", w.Code, w.Body.String())
		}
	})

	t.Run("CreateAgentTask", func(t *testing.T) {
		db, mock := securityDB(t)
		mock.ExpectQuery(`SELECT \* FROM "projects"`).
			WillReturnRows(sqlmock.NewRows([]string{"id", "owner_id"}).AddRow("proj-1", "owner-1"))
		mock.ExpectExec(`INSERT INTO "scan_tasks"`).
			WillReturnResult(sqlmock.NewResult(1, 1))
		mock.ExpectQuery(`SELECT \* FROM "projects"`).
			WillReturnError(errors.New("queue project lookup failed"))
		mock.ExpectExec(`DELETE FROM "scan_tasks" WHERE id = \$1`).
			WithArgs(sqlmock.AnyArg()).
			WillReturnResult(sqlmock.NewResult(0, 1))

		c, w := bTestRecorderContext(http.MethodPost, "/agent-tasks", `{"project_id":"proj-1"}`)
		bTestSetUser(c, "owner-1", models.RoleSuperAdmin)
		(&Handler{DB: db}).CreateAgentTask(c)
		if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), "queue_error") {
			t.Fatalf("expected 500 queue_error, got %d: %s", w.Code, w.Body.String())
		}
	})

	t.Run("ScanStoredZip", func(t *testing.T) {
		srcDir := t.TempDir()
		db, mock := securityDB(t)
		mock.ExpectQuery(`SELECT \* FROM "projects"`).
			WillReturnRows(sqlmock.NewRows([]string{"id", "owner_id", "repo_type", "repo_url"}).
				AddRow("proj-1", "owner-1", "upload", srcDir))
		mock.ExpectExec(`INSERT INTO "scan_tasks"`).
			WillReturnResult(sqlmock.NewResult(1, 1))
		mock.ExpectQuery(`SELECT \* FROM "projects"`).
			WillReturnError(errors.New("queue project lookup failed"))
		mock.ExpectExec(`DELETE FROM "scan_tasks" WHERE id = \$1`).
			WithArgs(sqlmock.AnyArg()).
			WillReturnResult(sqlmock.NewResult(0, 1))

		c, w := bTestRecorderContext(http.MethodPost, "/scan/scan-stored-zip", `{"project_id":"proj-1","scan_type":"agent"}`)
		bTestSetUser(c, "owner-1", models.RoleSuperAdmin)
		(&Handler{DB: db}).ScanStoredZip(c)
		if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), "queue_error") {
			t.Fatalf("expected 500 queue_error, got %d: %s", w.Code, w.Body.String())
		}
	})

	t.Run("UploadZipAndScan", func(t *testing.T) {
		t.Chdir(t.TempDir())
		var zipBuf bytes.Buffer
		zw := zip.NewWriter(&zipBuf)
		f, err := zw.Create("main.go")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write([]byte("package main\n")); err != nil {
			t.Fatal(err)
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}

		var body bytes.Buffer
		mw := multipart.NewWriter(&body)
		if err := mw.WriteField("project_id", "proj-1"); err != nil {
			t.Fatal(err)
		}
		fw, err := mw.CreateFormFile("file", "repo.zip")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fw.Write(zipBuf.Bytes()); err != nil {
			t.Fatal(err)
		}
		if err := mw.Close(); err != nil {
			t.Fatal(err)
		}

		db, mock := securityDB(t)
		mock.ExpectQuery(`SELECT \* FROM "projects"`).
			WillReturnRows(sqlmock.NewRows([]string{"id", "owner_id"}).AddRow("proj-1", "owner-1"))
		mock.ExpectExec(`UPDATE "projects" SET`).
			WillReturnResult(sqlmock.NewResult(0, 1))
		mock.ExpectExec(`INSERT INTO "audit_logs"`).
			WillReturnResult(sqlmock.NewResult(1, 1))
		mock.ExpectExec(`INSERT INTO "scan_tasks"`).
			WillReturnResult(sqlmock.NewResult(1, 1))
		mock.ExpectQuery(`SELECT \* FROM "projects"`).
			WillReturnError(errors.New("queue project lookup failed"))
		mock.ExpectExec(`DELETE FROM "scan_tasks" WHERE id = \$1`).
			WithArgs(sqlmock.AnyArg()).
			WillReturnResult(sqlmock.NewResult(0, 1))

		gin.SetMode(gin.TestMode)
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodPost, "/scan/upload-zip", &body)
		c.Request.Header.Set("Content-Type", mw.FormDataContentType())
		bTestSetUser(c, "owner-1", models.RoleSuperAdmin)
		(&Handler{DB: db}).UploadZipAndScan(c)
		if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), "queue_error") {
			t.Fatalf("expected 500 queue_error, got %d: %s", w.Code, w.Body.String())
		}
	})

	t.Run("CICDTriggerScan_invalid_callback_cleans_up_task", func(t *testing.T) {
		db, mock := securityDB(t)
		mock.ExpectQuery(`SELECT \* FROM "api_tokens"`).
			WillReturnRows(sqlmock.NewRows([]string{"id", "user_id", "is_active", "scopes", "project_ids"}).
				AddRow("tok-1", "owner-1", true, `["scan:trigger"]`, `[]`))
		mock.ExpectQuery(`SELECT \* FROM "users"`).
			WillReturnRows(sqlmock.NewRows([]string{"id", "role", "is_active"}).
				AddRow("owner-1", models.RoleSuperAdmin, true))
		mock.ExpectExec(`UPDATE "api_tokens" SET "last_used_at"`).
			WillReturnResult(sqlmock.NewResult(0, 1))
		mock.ExpectQuery(`SELECT \* FROM "projects"`).
			WillReturnRows(sqlmock.NewRows([]string{"id", "owner_id"}).AddRow("proj-1", "owner-1"))
		mock.ExpectExec(`INSERT INTO "scan_tasks"`).
			WillReturnResult(sqlmock.NewResult(1, 1))
		mock.ExpectExec(`DELETE FROM "scan_tasks" WHERE id = \$1`).
			WithArgs(sqlmock.AnyArg()).
			WillReturnResult(sqlmock.NewResult(0, 1))

		c, w := bTestRecorderContext(http.MethodPost, "/cicd/scan", `{"project_id":"proj-1","callback_url":"http://127.0.0.1:8080/hook"}`)
		c.Set("api_token", "aicr_test_token")
		(&Handler{DB: db}).CICDTriggerScan(c)
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "invalid_callback") {
			t.Fatalf("expected 400 invalid_callback, got %d: %s", w.Code, w.Body.String())
		}
	})

	t.Run("CICDTriggerScan_enqueue_failure_cleans_up_task_and_callback", func(t *testing.T) {
		prevCfg := config.Config
		config.Config = &config.AppConfig{JWTSecret: "audit-fix-b-secret"}
		prevAllowed := callbackAddressAllowed
		callbackAddressAllowed = func(net.IP) bool { return true }
		t.Cleanup(func() {
			config.Config = prevCfg
			callbackAddressAllowed = prevAllowed
		})

		db, mock := securityDB(t)
		mock.ExpectQuery(`SELECT \* FROM "api_tokens"`).
			WillReturnRows(sqlmock.NewRows([]string{"id", "user_id", "is_active", "scopes", "project_ids"}).
				AddRow("tok-1", "owner-1", true, `["scan:trigger"]`, `[]`))
		mock.ExpectQuery(`SELECT \* FROM "users"`).
			WillReturnRows(sqlmock.NewRows([]string{"id", "role", "is_active"}).
				AddRow("owner-1", models.RoleSuperAdmin, true))
		mock.ExpectExec(`UPDATE "api_tokens" SET "last_used_at"`).
			WillReturnResult(sqlmock.NewResult(0, 1))
		mock.ExpectQuery(`SELECT \* FROM "projects"`).
			WillReturnRows(sqlmock.NewRows([]string{"id", "owner_id"}).AddRow("proj-1", "owner-1"))
		mock.ExpectExec(`INSERT INTO "scan_tasks"`).
			WillReturnResult(sqlmock.NewResult(1, 1))
		mock.ExpectExec(`UPDATE "system_settings" SET`).
			WillReturnResult(sqlmock.NewResult(0, 0))
		mock.ExpectExec(`INSERT INTO "system_settings"`).
			WillReturnResult(sqlmock.NewResult(1, 1))
		mock.ExpectQuery(`SELECT \* FROM "projects"`).
			WillReturnError(errors.New("queue project lookup failed"))
		mock.ExpectExec(`DELETE FROM "system_settings"`).
			WithArgs(sqlmock.AnyArg()).
			WillReturnResult(sqlmock.NewResult(0, 1))
		mock.ExpectExec(`DELETE FROM "scan_tasks" WHERE id = \$1`).
			WithArgs(sqlmock.AnyArg()).
			WillReturnResult(sqlmock.NewResult(0, 1))

		c, w := bTestRecorderContext(http.MethodPost, "/cicd/scan", `{"project_id":"proj-1","callback_url":"https://192.0.2.1/hook"}`)
		c.Set("api_token", "aicr_test_token")
		(&Handler{DB: db}).CICDTriggerScan(c)
		if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), "queue_error") {
			t.Fatalf("expected 500 queue_error, got %d: %s", w.Code, w.Body.String())
		}
	})
}

func TestFindingsOrderBySeverityRank(t *testing.T) {
	t.Run("ListFindings_ungrouped_and_grouped", func(t *testing.T) {
		for _, grouped := range []string{"false", "true"} {
			db, mock := securityDB(t)
			var statements []string
			if err := db.Callback().Query().After("gorm:query").Register("audit-b-list-findings", func(tx *gorm.DB) {
				if sqlText := tx.Statement.SQL.String(); sqlText != "" {
					statements = append(statements, sqlText)
				}
			}); err != nil {
				t.Fatal(err)
			}
			mock.ExpectQuery(`SELECT \* FROM "scan_tasks"`).
				WillReturnRows(sqlmock.NewRows([]string{"id", "project_id"}).AddRow("scan-1", "proj-1"))
			mock.ExpectQuery(`SELECT \* FROM "projects"`).
				WillReturnRows(sqlmock.NewRows([]string{"id", "owner_id"}).AddRow("proj-1", "owner-1"))
			if grouped == "true" {
				mock.ExpectQuery(`SELECT \* FROM "findings".*ORDER BY CASE LOWER`).
					WillReturnRows(sqlmock.NewRows([]string{"id"}))
			} else {
				mock.ExpectQuery(`SELECT count\(\*\) FROM "findings"`).
					WillReturnRows(sqlmock.NewRows([]string{"count"}).AddRow(0))
				mock.ExpectQuery(`SELECT LOWER\(COALESCE\(NULLIF\(TRIM\(findings\.severity\), ''\), 'info'\)\) AS key`).
					WillReturnRows(sqlmock.NewRows([]string{"key", "count"}))
				mock.ExpectQuery(`SELECT LOWER\(COALESCE\(NULLIF\(TRIM\(findings\.status\), ''\), 'open'\)\) AS key`).
					WillReturnRows(sqlmock.NewRows([]string{"key", "count"}))
				mock.ExpectQuery(`SELECT \* FROM "findings".*ORDER BY CASE LOWER`).
					WillReturnRows(sqlmock.NewRows([]string{"id"}))
			}

			c, w := bTestRecorderContext(http.MethodGet, "/scans/scan-1/findings?grouped="+grouped, "", gin.Param{Key: "id", Value: "scan-1"})
			bTestSetUser(c, "admin-1", models.RoleSuperAdmin)
			(&Handler{DB: db}).ListFindings(c)
			if w.Code != http.StatusOK {
				t.Fatalf("ListFindings (grouped=%s) failed: %d %s", grouped, w.Code, w.Body.String())
			}

			matched := false
			for _, sqlText := range statements {
				if !strings.Contains(sqlText, `FROM "findings"`) || !strings.Contains(sqlText, "ORDER BY") {
					continue
				}
				matched = true
				if strings.Contains(sqlText, "ORDER BY severity DESC") {
					t.Fatalf("ListFindings still uses lexicographic severity order: %s", sqlText)
				}
				if !strings.Contains(sqlText, "CASE LOWER(COALESCE(TRIM(severity), '')) WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 WHEN 'low' THEN 4 ELSE 5 END ASC, created_at DESC") {
					t.Fatalf("ListFindings missing expected CASE severity order: %s", sqlText)
				}
			}
			if !matched {
				t.Fatalf("ListFindings (grouped=%s) never executed ordered findings query: %v", grouped, statements)
			}
		}
	})

	t.Run("ListAllFindings_joined_qualified_ungrouped_and_grouped", func(t *testing.T) {
		for _, grouped := range []string{"false", "true"} {
			db, statements := bTestSQLRecorderDB(t)
			h := &Handler{DB: db}
			c, _ := bTestRecorderContext(http.MethodGet, "/findings?grouped="+grouped, "")
			bTestSetUser(c, "member-1", models.RoleMember)
			h.ListAllFindings(c)

			matched := false
			for _, sqlText := range *statements {
				if !strings.Contains(sqlText, `FROM "findings"`) || !strings.Contains(sqlText, "ORDER BY") {
					continue
				}
				matched = true
				if strings.Contains(sqlText, "findings.severity DESC") {
					t.Fatalf("ListAllFindings still uses lexicographic severity order: %s", sqlText)
				}
				if !strings.Contains(sqlText, "CASE LOWER(COALESCE(TRIM(findings.severity), '')) WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 WHEN 'low' THEN 4 ELSE 5 END ASC, findings.created_at DESC") {
					t.Fatalf("ListAllFindings missing qualified CASE severity order: %s", sqlText)
				}
			}
			if !matched {
				t.Fatalf("ListAllFindings (grouped=%s) never executed ordered findings query: %v", grouped, *statements)
			}
		}
	})

	t.Run("GetAgentTaskFindings", func(t *testing.T) {
		db, mock := securityDB(t)
		var captured []string
		if err := db.Callback().Query().After("gorm:query").Register("audit-b-agent-findings", func(tx *gorm.DB) {
			if s := tx.Statement.SQL.String(); s != "" {
				captured = append(captured, s)
			}
		}); err != nil {
			t.Fatal(err)
		}
		mock.ExpectQuery(`SELECT \* FROM "scan_tasks"`).
			WillReturnRows(sqlmock.NewRows([]string{"id", "project_id", "scan_type"}).AddRow("task-1", "proj-1", "agent"))
		mock.ExpectQuery(`SELECT \* FROM "projects"`).
			WillReturnRows(sqlmock.NewRows([]string{"id", "owner_id"}).AddRow("proj-1", "owner-1"))
		mock.ExpectQuery(`SELECT \* FROM "findings" WHERE scan_task_id = \$1 .*ORDER BY CASE LOWER`).
			WillReturnRows(sqlmock.NewRows([]string{"id"}))

		c, w := bTestRecorderContext(http.MethodGet, "/agent-tasks/task-1/findings", "", gin.Param{Key: "task_id", Value: "task-1"})
		bTestSetUser(c, "owner-1", models.RoleSuperAdmin)
		(&Handler{DB: db}).GetAgentTaskFindings(c)
		if w.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
		}
		found := false
		for _, sqlText := range captured {
			if strings.Contains(sqlText, `FROM "findings"`) && strings.Contains(sqlText, "CASE LOWER(COALESCE(TRIM(severity), '')) WHEN 'critical' THEN 1") {
				found = true
			}
		}
		if !found {
			t.Fatalf("GetAgentTaskFindings did not use severity CASE order: %v", captured)
		}
	})
}

func TestRefreshScanFindingCountsNormalizesAndAccumulatesSeverities(t *testing.T) {
	t.Run("normalizes_case_and_accumulates_without_overwriting", func(t *testing.T) {
		db, mock := securityDB(t)
		mock.ExpectQuery(`SELECT LOWER\(COALESCE\(NULLIF\(TRIM\(severity\), ''\), 'info'\)\) AS severity, count\(\*\) as count FROM "findings"`).
			WillReturnRows(sqlmock.NewRows([]string{"severity", "count"}).
				AddRow("CRITICAL", 2).
				AddRow("High", 3).
				AddRow("high", 4).
				AddRow("Medium", 1).
				AddRow("LOW ", 2).
				AddRow("", 1).
				AddRow("informational", 2))
		mock.ExpectExec(`UPDATE "scan_tasks" SET`).
			WithArgs(int64(2), int64(15), int64(7), int64(3), int64(2), int64(1), sqlmock.AnyArg(), "task-1").
			WillReturnResult(sqlmock.NewResult(0, 1))

		(&Handler{DB: db}).refreshScanFindingCounts("task-1")
	})

	t.Run("query_error_does_not_overwrite_counts_with_zeroes", func(t *testing.T) {
		db, mock := securityDB(t)
		mock.ExpectQuery(`SELECT LOWER\(COALESCE\(NULLIF\(TRIM\(severity\), ''\), 'info'\)\) AS severity, count\(\*\) as count FROM "findings"`).
			WillReturnError(errors.New("simulated aggregation failure"))

		(&Handler{DB: db}).refreshScanFindingCounts("task-1")
	})
}
