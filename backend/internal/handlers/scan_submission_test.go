package handlers

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/scan"
	"github.com/gin-gonic/gin"
)

func scanSubmissionRequest() (*gin.Context, *httptest.ResponseRecorder) {
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/scans", strings.NewReader(`{"project_id":"project","scan_type":"agent"}`))
	c.Request.Header.Set("Content-Type", "application/json")
	c.Params = gin.Params{{Key: "id", Value: "project"}}
	c.Set("user_id", "owner")
	c.Set("user_role", models.RoleSuperAdmin)
	return c, w
}

func TestScanCreationDuringAnalysisClearReturnsConflictBeforeInsert(t *testing.T) {
	for _, tc := range []struct {
		name string
		run  func(*Handler, *gin.Context)
	}{
		{"scan", (*Handler).CreateScan},
		{"agent", (*Handler).CreateAgentTask},
		{"project", (*Handler).StartProjectScan},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, mock := securityDB(t)
			mock.ExpectExec(`UPDATE "scan_tasks" SET`).WillReturnResult(sqlmock.NewResult(0, 0))
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			releaseClear, err := scan.AcquireAnalysisClearBarrier(ctx, db)
			if err != nil {
				t.Fatalf("acquire fixture clear barrier: %v", err)
			}
			defer releaseClear()
			mock.ExpectQuery(`SELECT .*"projects"`).WillReturnRows(sqlmock.NewRows([]string{"id", "owner_id"}).AddRow("project", "owner"))
			c, w := scanSubmissionRequest()
			tc.run(&Handler{DB: db}, c)
			// There is deliberately no INSERT expectation: a paused admission
			// must reject before creating any durable pending task.
			if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "analysis_clear_in_progress") || !strings.Contains(w.Body.String(), scanAdmissionPausedMessage) {
				t.Fatalf("paused create persisted/queued or returned the wrong response: %d %s", w.Code, w.Body.String())
			}
		})
	}
}

func TestScanCreateFailureReleasesSubmissionBeforeMaintenance(t *testing.T) {
	db, mock := securityDB(t)
	mock.ExpectQuery(`SELECT .*"projects"`).WillReturnRows(sqlmock.NewRows([]string{"id", "owner_id"}).AddRow("project", "owner"))
	mock.ExpectExec(`INSERT INTO "scan_tasks"`).WillReturnError(errors.New("fixture insert failed"))
	c, w := scanSubmissionRequest()
	(&Handler{DB: db}).CreateScan(c)
	if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), "create_error") {
		t.Fatalf("fixture task insertion did not fail as expected: %d %s", w.Code, w.Body.String())
	}
	mock.ExpectExec(`UPDATE "scan_tasks" SET`).WillReturnResult(sqlmock.NewResult(0, 0))
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	releaseClear, err := scan.AcquireAnalysisClearBarrier(ctx, db)
	if err != nil {
		t.Fatalf("failed task creation leaked its submission lease: %v", err)
	}
	releaseClear()
}

func TestScanSubmissionPauseResponsePreservesErrorIdentity(t *testing.T) {
	c, w := scanSubmissionRequest()
	if respondScanSubmissionPaused(c, errors.New("source pin failed")) || w.Code != http.StatusOK {
		t.Fatal("unrelated queue failure was misreported as maintenance pause")
	}
	if !respondScanSubmissionPaused(c, scan.ErrScanAdmissionPaused) || w.Code != http.StatusConflict {
		t.Fatalf("maintenance pause was not reported consistently: %d %s", w.Code, w.Body.String())
	}
}
