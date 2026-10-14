package scan

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/aicr/platform/internal/models"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func deletedTaskTestDB(t *testing.T) (*gorm.DB, sqlmock.Sqlmock) {
	t.Helper()
	sqlDB, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	db, err := gorm.Open(postgres.New(postgres.Config{Conn: sqlDB}), &gorm.Config{SkipDefaultTransaction: true, Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatal(err)
	}
	return db, mock
}

func TestScanCancellationTreatsDeletedTaskAsCancelled(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status string
		err    error
		want   bool
	}{
		{name: "deleted", want: true},
		{name: "cancelled", status: "cancelled", want: true},
		{name: "paused", status: "paused", want: true},
		{name: "running", status: "running"},
		{name: "pending", status: "pending"},
		{name: "database unavailable", err: errors.New("connection reset")},
		{name: "query timeout", err: context.DeadlineExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, mock := deletedTaskTestDB(t)
			query := mock.ExpectQuery(`SELECT "status" FROM "scan_tasks"`).WithArgs("deleted-task", 1)
			if tc.err != nil {
				query.WillReturnError(tc.err)
			} else {
				rows := sqlmock.NewRows([]string{"status"})
				if tc.status != "" {
					rows.AddRow(tc.status)
				}
				query.WillReturnRows(rows)
			}
			if got := isScanCancelledWithContext(context.Background(), db, "deleted-task"); got != tc.want {
				t.Fatalf("cancelled=%v, want %v", got, tc.want)
			}
			if err := mock.ExpectationsWereMet(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestCancellationWatcherStopsDeletedTaskAfterTransientDatabaseFailure(t *testing.T) {
	db, mock := deletedTaskTestDB(t)
	mock.ExpectQuery(`SELECT "status" FROM "scan_tasks"`).WithArgs("watch-deleted", 1).WillReturnError(errors.New("temporary database failure"))
	mock.ExpectQuery(`SELECT "status" FROM "scan_tasks"`).WithArgs("watch-deleted", 1).WillReturnRows(sqlmock.NewRows([]string{"status"}))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ticks := make(chan time.Time)
	done := make(chan struct{})
	go func() {
		defer close(done)
		watchScanCancellationTicks(ctx, db, "watch-deleted", cancel, ticks)
	}()
	select {
	case ticks <- time.Now():
	case <-time.After(time.Second):
		t.Fatal("watcher did not start")
	}
	// An unbuffered second tick cannot be received until the first failed
	// query has returned. This proves a DB outage did not stop the scan.
	select {
	case ticks <- time.Now():
	case <-done:
		t.Fatal("transient database error incorrectly cancelled the scan")
	case <-time.After(time.Second):
		t.Fatal("watcher did not retry")
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("deleted task still owns an active execution context")
	}
	if !errors.Is(ctx.Err(), context.Canceled) {
		t.Fatal("deleted task cancellation was not delivered")
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestCancelledActiveScanDoesNotDependOnDatabase(t *testing.T) {
	db, mock := deletedTaskTestDB(t)
	db.Callback().Query().Before("gorm:query").Register("test:cancel_without_query", func(tx *gorm.DB) {
		t.Error("local cancellation attempted a database status query")
	})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	activeScans.Store("cancel-with-db-down", activeScanControl{ctx: ctx, cancel: cancel})
	t.Cleanup(func() { activeScans.Delete("cancel-with-db-down") })
	if !isScanCancelled(db, "cancel-with-db-down") {
		t.Fatal("local cancellation was not observed")
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestMarkDeletedTaskCancelledDoesNotRecreateChildrenOrCleanSources(t *testing.T) {
	db, mock := deletedTaskTestDB(t)
	db.Callback().Query().Before("gorm:query").Register("test:no_deleted_parent_queries", func(tx *gorm.DB) {
		// Reading the parent's own status (paused or gone) is allowed.
		if tx.Statement.Table != "scan_tasks" {
			t.Error("deleted task attempted to query sources or child events")
		}
	})
	db.Callback().Create().Before("gorm:create").Register("test:no_deleted_parent_inserts", func(tx *gorm.DB) {
		t.Error("deleted task attempted to recreate a child record")
	})
	mock.ExpectExec(`UPDATE "scan_tasks" SET`).WillReturnResult(sqlmock.NewResult(0, 0))
	mock.ExpectQuery(`SELECT "status" FROM "scan_tasks"`).WillReturnRows(sqlmock.NewRows([]string{"status"}))
	task := &models.ScanTask{Base: models.Base{ID: "already-deleted"}, ProjectID: "keep-source", ScanType: "agent"}
	markScanCancelled(db, task)
	if task.Status != "cancelled" || task.CompletedAt == nil {
		t.Fatal("in-memory task did not terminate")
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestDuplicateStartScanCannotReplaceActiveCancellationControl(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	activeScans.Store("duplicate-start", activeScanControl{ctx: ctx, cancel: cancel})
	t.Cleanup(func() { activeScans.Delete("duplicate-start") })
	StartScan(nil, &models.ScanTask{Base: models.Base{ID: "duplicate-start"}})
	if activeScanContext("duplicate-start") != ctx {
		t.Fatal("duplicate execution replaced or removed the original control")
	}
	if !Cancel("duplicate-start") || ctx.Err() == nil {
		t.Fatal("original execution can no longer be cancelled")
	}
}
