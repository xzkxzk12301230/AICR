package database

import (
	"errors"
	"strings"
	"testing"

	"github.com/DATA-DOG/go-sqlmock"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func mockPostgresDB(t *testing.T) (*gorm.DB, sqlmock.Sqlmock) {
	t.Helper()
	sqlDB, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("sqlmock.New: %v", err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	db, err := gorm.Open(postgres.New(postgres.Config{Conn: sqlDB}), &gorm.Config{
		Logger: logger.Default.LogMode(logger.Silent),
	})
	if err != nil {
		t.Fatalf("gorm.Open: %v", err)
	}
	return db, mock
}

func TestRunVersionedPostMigrateFixesRunsBackfillsOnceAndSkipsOnRestart(t *testing.T) {
	ddl := []string{
		`CREATE INDEX IF NOT EXISTS idx_test_ddl ON findings(id)`,
	}
	backfills := []string{
		`UPDATE findings SET finding_metadata = '{}'::jsonb WHERE finding_metadata IS NULL`,
		`UPDATE findings SET data_flow_path = '[]'::jsonb WHERE data_flow_path IS NULL`,
	}

	t.Run("first startup runs backfills and records version marker", func(t *testing.T) {
		db, mock := mockPostgresDB(t)
		mock.ExpectExec(`CREATE INDEX IF NOT EXISTS idx_test_ddl`).WillReturnResult(sqlmock.NewResult(0, 0))
		mock.ExpectQuery(`SELECT value FROM system_settings WHERE key = \$1 LIMIT 1`).
			WithArgs(postMigrateBackfillSettingKey).
			WillReturnRows(sqlmock.NewRows([]string{"value"}))
		mock.ExpectExec(`UPDATE findings SET finding_metadata`).WillReturnResult(sqlmock.NewResult(0, 0))
		mock.ExpectExec(`UPDATE findings SET data_flow_path`).WillReturnResult(sqlmock.NewResult(0, 0))
		mock.ExpectExec(`INSERT INTO system_settings`).
			WithArgs(postMigrateBackfillSettingKey, "1", postMigrateBackfillSettingCategory).
			WillReturnResult(sqlmock.NewResult(1, 1))

		runVersionedPostMigrateFixes(db, ddl, backfills, 1)
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatalf("sqlmock expectations: %v", err)
		}
	})

	t.Run("subsequent restart with recorded version skips all historical backfills", func(t *testing.T) {
		db, mock := mockPostgresDB(t)
		mock.ExpectExec(`CREATE INDEX IF NOT EXISTS idx_test_ddl`).WillReturnResult(sqlmock.NewResult(0, 0))
		mock.ExpectQuery(`SELECT value FROM system_settings WHERE key = \$1 LIMIT 1`).
			WithArgs(postMigrateBackfillSettingKey).
			WillReturnRows(sqlmock.NewRows([]string{"value"}).AddRow("1"))

		runVersionedPostMigrateFixes(db, ddl, backfills, 1)
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatalf("sqlmock expectations: %v", err)
		}
	})
}

func TestRunVersionedPostMigrateFixesDoesNotRecordVersionOnPartialFailure(t *testing.T) {
	db, mock := mockPostgresDB(t)
	ddl := []string{`ALTER TABLE findings ALTER COLUMN tags SET DEFAULT '[]'::jsonb`}
	backfills := []string{
		`UPDATE findings SET finding_metadata = '{}'::jsonb WHERE finding_metadata IS NULL`,
		`UPDATE findings SET data_flow_path = '[]'::jsonb WHERE data_flow_path IS NULL`,
	}

	mock.ExpectExec(`ALTER TABLE findings`).WillReturnResult(sqlmock.NewResult(0, 0))
	mock.ExpectQuery(`SELECT value FROM system_settings WHERE key = \$1 LIMIT 1`).
		WithArgs(postMigrateBackfillSettingKey).
		WillReturnRows(sqlmock.NewRows([]string{"value"}))
	mock.ExpectExec(`UPDATE findings SET finding_metadata`).WillReturnResult(sqlmock.NewResult(0, 0))
	mock.ExpectExec(`UPDATE findings SET data_flow_path`).WillReturnError(errors.New("temporary lock timeout"))
	// Must NOT insert post_migrate_backfill_version because second backfill failed.

	runVersionedPostMigrateFixes(db, ddl, backfills, 1)
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("sqlmock expectations: %v", err)
	}
}

func TestRunVersionedPostMigrateFixesToleratesMissingSystemSettingsTable(t *testing.T) {
	db, mock := mockPostgresDB(t)
	ddl := []string{`ALTER TABLE findings ALTER COLUMN tags SET DEFAULT '[]'::jsonb`}
	backfills := []string{`UPDATE findings SET finding_metadata = '{}'::jsonb WHERE finding_metadata IS NULL`}

	mock.ExpectExec(`ALTER TABLE findings`).WillReturnResult(sqlmock.NewResult(0, 0))
	mock.ExpectQuery(`SELECT value FROM system_settings WHERE key = \$1 LIMIT 1`).
		WithArgs(postMigrateBackfillSettingKey).
		WillReturnError(errors.New(`ERROR: relation "system_settings" does not exist`))
	mock.ExpectExec(`UPDATE findings SET finding_metadata`).WillReturnResult(sqlmock.NewResult(0, 0))
	mock.ExpectExec(`INSERT INTO system_settings`).
		WithArgs(postMigrateBackfillSettingKey, "1", postMigrateBackfillSettingCategory).
		WillReturnError(errors.New(`ERROR: relation "system_settings" does not exist`))

	runVersionedPostMigrateFixes(db, ddl, backfills, 1)
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("sqlmock expectations: %v", err)
	}
}

func TestRunVersionedPostMigrateFixesRerunsWhenVersionBumped(t *testing.T) {
	db, mock := mockPostgresDB(t)
	backfills := []string{`UPDATE findings SET data_flow_path = '[]'::jsonb WHERE data_flow_path IS NULL`}

	mock.ExpectQuery(`SELECT value FROM system_settings WHERE key = \$1 LIMIT 1`).
		WithArgs(postMigrateBackfillSettingKey).
		WillReturnRows(sqlmock.NewRows([]string{"value"}).AddRow("1"))
	mock.ExpectExec(`UPDATE findings SET data_flow_path`).WillReturnResult(sqlmock.NewResult(0, 0))
	mock.ExpectExec(`INSERT INTO system_settings`).
		WithArgs(postMigrateBackfillSettingKey, "2", postMigrateBackfillSettingCategory).
		WillReturnResult(sqlmock.NewResult(1, 1))

	runVersionedPostMigrateFixes(db, nil, backfills, 2)
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("sqlmock expectations: %v", err)
	}
}

func TestPostMigrateDDLAndBackfillPartitionSafety(t *testing.T) {
	ddlFixes := postMigrateDDLFixes()
	for _, stmt := range ddlFixes {
		upper := strings.ToUpper(strings.TrimSpace(stmt))
		if strings.HasPrefix(upper, "UPDATE ") || strings.HasPrefix(upper, "DELETE ") || strings.HasPrefix(upper, "WITH ") {
			t.Fatalf("postMigrateDDLFixes must not contain full-table DML backfill: %s", stmt)
		}
	}
	joinedDDL := strings.Join(ddlFixes, "\n")
	for _, requiredIndex := range []string{
		`CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_finding_chain_nodes_live_id ON finding_chain_nodes(id) WHERE deleted_at IS NULL`,
		`CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_finding_chain_edges_live_id ON finding_chain_edges(id) WHERE deleted_at IS NULL`,
		`CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_finding_review_knowledge_live_project ON finding_review_knowledge(project_id, id) WHERE deleted_at IS NULL`,
		`CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_fix_proposals_live_id ON fix_proposals(id) WHERE deleted_at IS NULL`,
	} {
		if !strings.Contains(joinedDDL, requiredIndex) {
			t.Fatalf("postMigrateDDLFixes missing live partial index %q", requiredIndex)
		}
	}
	backfills := strings.Join(postMigrateDataBackfills(), "\n")
	for _, required := range []string{
		"UPDATE findings SET finding_metadata =",
		"UPDATE findings SET data_flow_path =",
		"UPDATE scan_tasks st SET",
	} {
		if !strings.Contains(backfills, required) {
			t.Fatalf("postMigrateDataBackfills missing expected historical backfill %q", required)
		}
	}
}

func TestPostMigrateDDLFixesExecuteConcurrentlyOutsideTransactions(t *testing.T) {
	sqlDB, mock, err := sqlmock.New(sqlmock.QueryMatcherOption(sqlmock.QueryMatcherEqual))
	if err != nil {
		t.Fatalf("sqlmock.New: %v", err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	db, err := gorm.Open(postgres.New(postgres.Config{Conn: sqlDB}), &gorm.Config{
		Logger: logger.Default.LogMode(logger.Silent),
	})
	if err != nil {
		t.Fatalf("gorm.Open: %v", err)
	}

	ddlFixes := postMigrateDDLFixes()
	concurrentCount := 0
	for _, stmt := range ddlFixes {
		if strings.Contains(stmt, "CREATE INDEX CONCURRENTLY") {
			concurrentCount++
		}
		// No ExpectBegin / ExpectCommit: sqlmock fails if GORM wraps any
		// CREATE INDEX CONCURRENTLY statement inside a transaction block.
		mock.ExpectExec(stmt).WillReturnResult(sqlmock.NewResult(0, 0))
	}
	if concurrentCount < 10 {
		t.Fatalf("expected at least 10 CREATE INDEX CONCURRENTLY statements (6 existing + 4 live partial indexes), got %d", concurrentCount)
	}

	runVersionedPostMigrateFixes(db, ddlFixes, nil, currentPostMigrateBackfillVersion)
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("expected all postMigrateDDLFixes to run outside transactions cleanly: %v", err)
	}
}
