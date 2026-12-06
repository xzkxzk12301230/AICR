package handlers

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/scan"
	"github.com/gin-gonic/gin"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

func maintenanceClearRouter(db *gorm.DB) *gin.Engine {
	router := gin.New()
	router.DELETE("/database/clear", (&Handler{DB: db}).DatabaseClear)
	return router
}

func stubAnalysisClearBarrier(t *testing.T, acquire func(context.Context, *gorm.DB) (func(), error)) {
	t.Helper()
	previous := acquireAnalysisClearBarrier
	acquireAnalysisClearBarrier = acquire
	t.Cleanup(func() { acquireAnalysisClearBarrier = previous })
}

// expectAnalysisHide matches the soft delete of one table: only rows still
// visible are stamped, so already hidden rows keep their original deleted_at.
func expectAnalysisHide(mock sqlmock.Sqlmock, table string) *sqlmock.ExpectedExec {
	if table == "finding_review_knowledge" {
		return mock.ExpectExec(`UPDATE "finding_review_knowledge" SET "deleted_at"=\$1 WHERE \(?deleted_at IS NULL AND source = \$2\)? AND "finding_review_knowledge"\."deleted_at" IS NULL`).WithArgs(sqlmock.AnyArg(), "ai_verification")
	}
	if table == "agent_checkpoints" {
		mock.ExpectExec(`DELETE FROM "agent_checkpoints" WHERE COALESCE\(agent_name, ''\) NOT IN \(\$1,\$2,\$3\)`).
			WithArgs("Independent Business Chain Audit", "Lookup Audit", "Lookup Audit Totals").
			WillReturnResult(sqlmock.NewResult(0, 3))
	}
	return mock.ExpectExec(`UPDATE "` + table + `" SET "deleted_at"=\$1 WHERE deleted_at IS NULL AND "` + table + `"."deleted_at" IS NULL`).WithArgs(sqlmock.AnyArg())
}

func expectAnalysisDeletes(mock sqlmock.Sqlmock) {
	for _, table := range []string{"finding_chain_edges", "finding_chain_nodes", "fix_proposals", "finding_review_knowledge", "agent_events", "agent_checkpoints", "benchmark_runs", "findings", "instant_analyses", "scan_tasks"} {
		expectAnalysisHide(mock, table).WillReturnResult(sqlmock.NewResult(0, 3))
	}
	mock.ExpectExec(`UPDATE "notifications" SET "deleted_at"=\$1 WHERE source_type = \$2 AND "notifications"."deleted_at" IS NULL`).WithArgs(sqlmock.AnyArg(), "scan_task").WillReturnResult(sqlmock.NewResult(0, 3))
	mock.ExpectExec(`DELETE FROM "finding_tracks" WHERE 1 = 1`).WillReturnResult(sqlmock.NewResult(0, 3))
	mock.ExpectExec(`DELETE FROM "system_settings" WHERE key = \$1`).WithArgs("findingtrack.reconcile_watermark").WillReturnResult(sqlmock.NewResult(0, 1))
}

func TestDatabaseClearAnalysisDrainsBeforeAtomicSoftDeletion(t *testing.T) {
	db, mock := securityDB(t)
	acquired, released := false, false
	stubAnalysisClearBarrier(t, func(ctx context.Context, received *gorm.DB) (func(), error) {
		if received != db {
			t.Fatal("barrier received another database")
		}
		if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) > analysisClearDrainTimeout || time.Until(deadline) < analysisClearDrainTimeout-time.Second {
			t.Fatal("drain is not independently bounded")
		}
		acquired = true
		return func() {
			if err := mock.ExpectationsWereMet(); err != nil {
				t.Errorf("dispatch resumed before commit: %v", err)
			}
			released = true
		}, nil
	})
	mock.ExpectBegin()
	expectAnalysisDeletes(mock)
	mock.ExpectCommit()
	w := securityRequest(maintenanceClearRouter(db), http.MethodDelete, "/database/clear", `{"confirm":"CLEAR","scope":"analysis"}`)
	if w.Code != http.StatusOK || !acquired || !released || !strings.Contains(w.Body.String(), "清理完成") {
		t.Fatalf("clear failed or leaked barrier: status=%d body=%s acquired=%t released=%t", w.Code, w.Body.String(), acquired, released)
	}
}

func TestDatabaseClearFailureRollsBackEveryDeletionAndReleasesBarrier(t *testing.T) {
	db, mock := securityDB(t)
	released := false
	stubAnalysisClearBarrier(t, func(context.Context, *gorm.DB) (func(), error) {
		return func() {
			if err := mock.ExpectationsWereMet(); err != nil {
				t.Errorf("barrier released before rollback: %v", err)
			}
			released = true
		}, nil
	})
	mock.ExpectBegin()
	expectAnalysisHide(mock, "finding_chain_edges").WillReturnResult(sqlmock.NewResult(0, 3))
	expectAnalysisHide(mock, "finding_chain_nodes").WillReturnError(errors.New("write error with private database details"))
	mock.ExpectRollback()
	w := securityRequest(maintenanceClearRouter(db), http.MethodDelete, "/database/clear", `{"confirm":"CLEAR"}`)
	if w.Code != http.StatusInternalServerError || !released || !strings.Contains(w.Body.String(), "回滚") || strings.Contains(w.Body.String(), "private database") {
		t.Fatalf("partial deletion reported as success or leaked DB detail: %d %s release=%t", w.Code, w.Body.String(), released)
	}
}

func TestDatabaseClearBarrierFailureNeverStartsDeletion(t *testing.T) {
	for _, tc := range []struct {
		name   string
		err    error
		status int
		code   string
	}{
		{"busy", scan.ErrAnalysisMaintenanceBusy, http.StatusConflict, "analysis_clear_busy"},
		{"drain-timeout", scan.ErrAnalysisDrainTimeout, http.StatusConflict, "analysis_clear_timeout"},
		{"deadline", context.DeadlineExceeded, http.StatusConflict, "analysis_clear_timeout"},
		{"cancelled", context.Canceled, http.StatusRequestTimeout, "analysis_clear_cancelled"},
		{"database-error", errors.New("private database issue"), http.StatusInternalServerError, "analysis_clear_prepare_failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, _ := securityDB(t)
			stubAnalysisClearBarrier(t, func(context.Context, *gorm.DB) (func(), error) { return nil, tc.err })
			w := securityRequest(maintenanceClearRouter(db), http.MethodDelete, "/database/clear", `{"confirm":"CLEAR","scope":"analysis"}`)
			if w.Code != tc.status || !strings.Contains(w.Body.String(), tc.code) || strings.Contains(w.Body.String(), "private database") {
				t.Fatalf("unsafe barrier failure response: %d %s", w.Code, w.Body.String())
			}
		})
	}
}

func TestDatabaseClearValidatesConfirmationAndScopeBeforePausing(t *testing.T) {
	stubAnalysisClearBarrier(t, func(context.Context, *gorm.DB) (func(), error) {
		t.Fatal("invalid request paused scans")
		return nil, nil
	})
	for _, body := range []string{`{"confirm":"WRONG","scope":"analysis"}`, `{"confirm":"CLEAR","scope":"users"}`, `invalid-json`} {
		db, _ := securityDB(t)
		w := securityRequest(maintenanceClearRouter(db), http.MethodDelete, "/database/clear", body)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("invalid destructive request accepted: %d %s", w.Code, w.Body.String())
		}
	}
}

func TestDatabaseClearRulesUsesTransactionWithoutCancellingScans(t *testing.T) {
	db, mock := securityDB(t)
	stubAnalysisClearBarrier(t, func(context.Context, *gorm.DB) (func(), error) {
		t.Fatal("rule clearing cancelled scans")
		return nil, nil
	})
	mock.ExpectBegin()
	for _, table := range []string{"audit_rules", "audit_rule_sets", "prompt_templates"} {
		mock.ExpectExec(`UPDATE "`+table+`" SET "deleted_at"=\$1 WHERE is_builtin = \$2`).WithArgs(sqlmock.AnyArg(), false).WillReturnResult(sqlmock.NewResult(0, 1))
	}
	mock.ExpectCommit()
	w := securityRequest(maintenanceClearRouter(db), http.MethodDelete, "/database/clear", `{"confirm":"CLEAR","scope":"rules"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("custom rule transaction failed: %d %s", w.Code, w.Body.String())
	}
}

func TestDatabaseClearRulesFailureDoesNotClaimSuccess(t *testing.T) {
	db, mock := securityDB(t)
	stubAnalysisClearBarrier(t, func(context.Context, *gorm.DB) (func(), error) {
		t.Fatal("rule clearing paused scans")
		return nil, nil
	})
	mock.ExpectBegin()
	mock.ExpectExec(`UPDATE "audit_rules"`).WillReturnError(errors.New("write failed"))
	mock.ExpectRollback()
	w := securityRequest(maintenanceClearRouter(db), http.MethodDelete, "/database/clear", `{"confirm":"CLEAR","scope":"rules"}`)
	if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), "回滚") {
		t.Fatalf("rule deletion failure was swallowed: %d %s", w.Code, w.Body.String())
	}
}

func TestDatabaseImportCannotWriteAnalysisWhileClearBarrierIsHeld(t *testing.T) {
	db, mock := securityDB(t)
	mock.ExpectExec(`UPDATE "scan_tasks"`).WillReturnResult(sqlmock.NewResult(0, 0))
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	release, err := scan.AcquireAnalysisClearBarrier(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	router := gin.New()
	router.POST("/database/import", (&Handler{DB: db}).DatabaseImport)
	w := securityRequest(router, http.MethodPost, "/database/import", `{"data":{}}`)
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "analysis_maintenance_in_progress") {
		t.Fatalf("import bypassed maintenance and started a write transaction: %d %s", w.Code, w.Body.String())
	}
}

// recordingDB answers every read with an empty result and records the SQL, so
// a listing's queries can be inspected without fixing their exact shape.
func recordingDB(t *testing.T) (*gorm.DB, *[]string) {
	t.Helper()
	var statements []string
	sqlDB, mock, err := sqlmock.New(sqlmock.QueryMatcherOption(sqlmock.QueryMatcherFunc(func(_, actual string) error {
		statements = append(statements, actual)
		return nil
	})))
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
	t.Cleanup(func() { sqlDB.Close() })
	return db, &statements
}

func TestClearedAnalysisDataStaysHiddenFromListings(t *testing.T) {
	for _, tc := range []struct {
		name    string
		path    string
		table   string
		handler func(*Handler, *gin.Context)
	}{
		{"scan center agent tasks", "/agent-tasks", "scan_tasks", (*Handler).ListAgentTasks},
		{"instant analysis history", "/scan/instant/history", "instant_analyses", (*Handler).ListInstantAnalysisHistory},
		{"vulnerability findings", "/findings", "findings", (*Handler).ListAllFindings},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, statements := recordingDB(t)
			h := &Handler{DB: db}
			router := gin.New()
			router.GET(tc.path, func(c *gin.Context) {
				c.Set("user_id", "00000000-0000-0000-0000-000000000001")
				c.Set("user_role", models.RoleSuperAdmin)
				tc.handler(h, c)
			})
			if w := securityRequest(router, http.MethodGet, tc.path, ""); w.Code != http.StatusOK {
				t.Fatalf("listing failed: %d %s", w.Code, w.Body.String())
			}
			from, hidden := `FROM "`+tc.table+`"`, `"`+tc.table+`"."deleted_at" IS NULL`
			listed := false
			for _, statement := range *statements {
				if !strings.Contains(statement, from) {
					continue
				}
				listed = true
				if !strings.Contains(statement, hidden) {
					t.Fatalf("listing would show cleared %s rows: %s", tc.table, statement)
				}
			}
			if !listed {
				t.Fatalf("listing never read %s: %v", tc.table, *statements)
			}
		})
	}
}
