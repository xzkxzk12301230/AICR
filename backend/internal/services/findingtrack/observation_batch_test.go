package findingtrack

import (
	"strings"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/aicr/platform/internal/models"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

func trackerMock(t *testing.T) (*gorm.DB, sqlmock.Sqlmock) {
	t.Helper()
	conn, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	db, err := gorm.Open(postgres.New(postgres.Config{Conn: conn}), &gorm.Config{SkipDefaultTransaction: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Error(err)
		}
		conn.Close()
	})
	return db, mock
}

func TestScan1027UnobservedScanRowsAreNotLoadedTwice(t *testing.T) {
	db, mock := trackerMock(t)
	s := newSyncer(db)
	s.tasks["scan"] = &models.ScanTask{}
	mock.ExpectQuery(`SELECT .* FROM "findings" WHERE id IN`).WithArgs("row").WillReturnRows(sqlmock.NewRows([]string{"id", "scan_task_id", "track_id"}).AddRow("row", "scan", ""))
	rows, err := s.linkRows([]string{"row"})
	if err != nil || len(rows) != 1 {
		t.Fatal(rows, err)
	}
}

func TestScan1027BatchLoadsThreeQueriesInsteadOfPerTrackReads(t *testing.T) {
	db, mock := trackerMock(t)
	mock.ExpectQuery(`SELECT .* FROM "finding_tracks" WHERE id IN`).WithArgs("a", "b").WillReturnRows(sqlmock.NewRows([]string{"id"}).AddRow("a").AddRow("b"))
	mock.ExpectQuery(`SELECT .* FROM "findings" WHERE id IN \(SELECT DISTINCT ON \(findings.track_id\) findings.id .*created_at DESC`).WithArgs("a", "b").WillReturnRows(sqlmock.NewRows([]string{"id", "track_id", "scan_task_id"}).AddRow("new", "a", "new-scan"))
	mock.ExpectQuery(`SELECT id, track_id, scan_task_id FROM "findings" WHERE id IN \(SELECT DISTINCT ON \(findings.track_id\) findings.id .*created_at ASC`).WithArgs("a", "b").WillReturnRows(sqlmock.NewRows([]string{"id", "track_id", "scan_task_id"}).AddRow("old", "a", "old-scan"))
	s := newSyncer(db)
	if err := s.preloadObservations([]string{"a", "b", "a"}); err != nil {
		t.Fatal(err)
	}
	for _, newest := range []bool{true, false} {
		row, ok, err := s.observation("a", newest)
		if !ok || err != nil || (newest && row.ScanTaskID != "new-scan") || (!newest && row.ScanTaskID != "old-scan") {
			t.Fatal(row, ok, err)
		}
		_, ok, err = s.observation("b", newest)
		if ok || err != nil {
			t.Fatal("missing live observation manufactured")
		}
	}
}

func TestScan1027TrackingProjectionOmitsOnlyRecoveryHistory(t *testing.T) {
	db, _ := trackerMock(t)
	query := trackingFindings(liveRows(db.Session(&gorm.Session{DryRun: true}))).Where("findings.track_id = ?", "track").Find(&[]models.Finding{})
	sql := query.Statement.SQL.String()
	if strings.Contains(sql, `"findings"."finding_metadata",`) || !strings.Contains(sql, "jsonb_build_object") || !strings.Contains(sql, "normalization_resource_guard") || strings.Contains(sql, "findings.*") || !strings.Contains(sql, "verification_reason") || !strings.Contains(sql, "evidence_json") || !strings.Contains(sql, "function_code") || !strings.Contains(sql, "scan_tasks.deleted_at IS NULL") {
		t.Fatal("tracking projection lost verdict/visibility fields or retained large trajectory", sql)
	}
}

func TestScan1027TrackingRetainsTruncatedSecretGuard(t *testing.T) {
	db, mock := trackerMock(t)
	f := models.Finding{FilePath: "config.yml", LineNumber: 8, Scanner: "gitleaks", CodeSnippet: `apiKey: "real-secret"`, VerificationStatus: "not_required", EvidenceJSON: `{"tool":"gitleaks","finding_type":"secret","rule_id":"generic-api-key","secret_proof":true}`}
	if Observe(f).Status != StatusConfirmed {
		t.Fatal("invalid test fixture")
	}
	guard := `{"normalization_resource_guard":{"code_snippet":true}}`
	mock.ExpectQuery(`SELECT .*normalization_resource_guard.* FROM "findings"`).WillReturnRows(sqlmock.NewRows([]string{"file_path", "line_number", "scanner", "code_snippet", "verification_status", "evidence_json", "finding_metadata"}).AddRow(f.FilePath, f.LineNumber, f.Scanner, f.CodeSnippet, f.VerificationStatus, f.EvidenceJSON, guard))
	var rows []models.Finding
	if err := trackingFindings(db).Find(&rows).Error; err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || Observe(rows[0]).Status != StatusCandidate {
		t.Fatal("query optimization promoted truncated secret to confirmed", rows)
	}
}

func TestScan1027ReconcileAdvancesIdleWatermarkAndSkipsActiveScans(t *testing.T) {
	db, mock := trackerMock(t)
	now := time.Date(2026, 10, 28, 1, 0, 0, 0, time.UTC)
	previous := nowFunc
	nowFunc = func() time.Time { return now }
	t.Cleanup(func() { nowFunc = previous })
	mock.ExpectQuery(`SELECT .* FROM "system_settings"`).WillReturnRows(sqlmock.NewRows([]string{"key", "value"}).AddRow(reconcileWatermarkKey, now.Add(-time.Hour).Format(time.RFC3339Nano)))
	mock.ExpectQuery(`SELECT findings.id, findings.updated_at FROM "findings" WHERE findings.updated_at <= .*EXISTS .*tracks_synced_at IS NOT NULL.*ORDER BY updated_at ASC, id ASC`).WillReturnRows(sqlmock.NewRows([]string{"id", "updated_at"}))
	mock.ExpectExec(`UPDATE "system_settings" SET`).WillReturnResult(sqlmock.NewResult(0, 1))
	Reconcile(db)
}
