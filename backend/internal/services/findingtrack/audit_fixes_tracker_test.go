package findingtrack

import (
	"database/sql/driver"
	"encoding/json"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/aicr/platform/internal/models"
)

func TestAuditFix_ResolvableScanSelectionFilters(t *testing.T) {
	mustJSON := func(v map[string]interface{}) string {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatalf("marshal config: %v", err)
		}
		return string(b)
	}

	cases := []struct {
		name string
		task *models.ScanTask
		want bool
	}{
		{
			name: "nil task",
			task: nil,
			want: false,
		},
		{
			name: "non-completed task",
			task: &models.ScanTask{ScanType: "full", Status: "running", Config: "{}"},
			want: false,
		},
		{
			name: "incremental task",
			task: &models.ScanTask{ScanType: "incremental", Status: "completed", Config: "{}"},
			want: false,
		},
		{
			name: "full scan empty config",
			task: &models.ScanTask{ScanType: "full", Status: "completed", Config: ""},
			want: true,
		},
		{
			name: "full scan empty target_files and exclude_patterns arrays",
			task: &models.ScanTask{
				ScanType: "full",
				Status:   "completed",
				Config: mustJSON(map[string]interface{}{
					"target_files":     []string{},
					"exclude_patterns": []string{},
					"changed_files":    []string{},
				}),
			},
			want: true,
		},
		{
			name: "agent scan whitespace-only filters still full",
			task: &models.ScanTask{
				ScanType: "agent",
				Status:   "completed",
				Config: mustJSON(map[string]interface{}{
					"target_files":     []string{"  ", "\t"},
					"exclude_patterns": " \n ",
				}),
			},
			want: true,
		},
		{
			name: "full scan with target_files slice",
			task: &models.ScanTask{
				ScanType: "full",
				Status:   "completed",
				Config: mustJSON(map[string]interface{}{
					"target_files": []string{"backend/internal/auth/handler.go"},
				}),
			},
			want: false,
		},
		{
			name: "agent scan with exclude_patterns slice",
			task: &models.ScanTask{
				ScanType: "agent",
				Status:   "completed",
				Config: mustJSON(map[string]interface{}{
					"exclude_patterns": []string{"vendor/**", "*_test.go"},
				}),
			},
			want: false,
		},
		{
			name: "full scan with target_files string",
			task: &models.ScanTask{
				ScanType: "full",
				Status:   "completed",
				Config: mustJSON(map[string]interface{}{
					"target_files": "cmd/server/main.go",
				}),
			},
			want: false,
		},
		{
			name: "full scan with exclude_patterns string",
			task: &models.ScanTask{
				ScanType: "full",
				Status:   "completed",
				Config: mustJSON(map[string]interface{}{
					"exclude_patterns": "third_party/**",
				}),
			},
			want: false,
		},
		{
			name: "full scan with changed_files/files/paths",
			task: &models.ScanTask{
				ScanType: "full",
				Status:   "completed",
				Config: mustJSON(map[string]interface{}{
					"paths": []string{"src/api"},
				}),
			},
			want: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ResolvableScan(tc.task); got != tc.want {
				t.Fatalf("ResolvableScan(%+v) = %v, want %v", tc.task, got, tc.want)
			}
		})
	}
}

func TestAuditFix_ResolveUnseenSkipsTargetFilesAndExcludePatterns(t *testing.T) {
	for _, cfg := range []string{
		`{"target_files":["src/only_this.go"]}`,
		`{"exclude_patterns":["vendor/**"]}`,
	} {
		db, mock := trackerMock(t)
		s := newSyncer(db)
		task := &models.ScanTask{
			Base:      models.Base{ID: "scan-filtered"},
			ProjectID: "proj-1",
			ScanType:  "full",
			Status:    "completed",
			Config:    cfg,
		}
		if err := s.resolveUnseen(task, "git", "main", map[string]bool{}); err != nil {
			t.Fatalf("resolveUnseen(%s) error: %v", cfg, err)
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatalf("unexpected DB query during filtered scan %s: %v", cfg, err)
		}
	}
}

func TestAuditFix_RecomputeUpdatesStaleFirstSeenScanID(t *testing.T) {
	db, mock := trackerMock(t)
	s := newSyncer(db)

	t1 := time.Date(2026, 1, 1, 10, 0, 0, 0, time.UTC)
	t2 := time.Date(2026, 2, 1, 10, 0, 0, 0, time.UTC)
	t3 := time.Date(2026, 3, 1, 10, 0, 0, 0, time.UTC)

	// scan-1 has been deleted (omitted from s.tasks and observations); scan-2 is
	// now the earliest remaining observation, while scan-3 is the latest.
	s.projects["proj-1"] = &models.Project{Base: models.Base{ID: "proj-1"}, Name: "demo"}
	s.tasks["scan-2"] = &models.ScanTask{
		Base:      models.Base{ID: "scan-2", CreatedAt: t2},
		ProjectID: "proj-1",
		ScanType:  "full",
		Status:    "completed",
		CommitSHA: "sha-2",
	}
	s.tasks["scan-3"] = &models.ScanTask{
		Base:      models.Base{ID: "scan-3", CreatedAt: t3},
		ProjectID: "proj-1",
		ScanType:  "full",
		Status:    "completed",
		CommitSHA: "sha-3",
	}

	trackRows := sqlmock.NewRows([]string{
		"id", "project_id", "identity_key", "identity_type", "category", "file_path",
		"line_number", "title", "severity", "dimension", "scanner", "tool_rule_id",
		"cwe", "status", "source", "first_seen_scan_id", "last_seen_scan_id",
		"scan_id", "latest_row_id", "commit_sha", "first_branch", "last_branch",
		"revision_count", "created_at", "updated_at", "last_seen_at",
	}).AddRow(
		"trk-1", "proj-1", "id-key-1", "rule_line", "sqli", "app.go",
		42, "SQL injection", "high", "security", "semgrep", "go-sqli",
		"CWE-89", StatusConfirmed, SourceScan, "scan-1", "scan-1",
		"scan-1", "row-1", "sha-1", "main", "main",
		1, t1, t1, t1,
	)
	mock.ExpectQuery(`SELECT \* FROM "finding_tracks"`).
		WithArgs("trk-1", 1).
		WillReturnRows(trackRows)

	findingCols := []string{
		"id", "scan_task_id", "project_id", "track_id", "file_path", "line_number",
		"category", "title", "severity", "dimension", "scanner", "tool_rule_id",
		"cwe", "status", "verification_status", "created_at", "updated_at",
	}
	latestRows := sqlmock.NewRows(findingCols).AddRow(
		"row-3", "scan-3", "proj-1", "trk-1", "app.go", 42,
		"sqli", "SQL injection", "high", "security", "semgrep", "go-sqli",
		"CWE-89", "open", "confirmed", t3, t3,
	)
	mock.ExpectQuery(`SELECT .* FROM "findings"`).
		WithArgs("trk-1", 1).
		WillReturnRows(latestRows)

	// Recompute calls s.observation(trackID, false) for earliest live observation.
	earliestRows := sqlmock.NewRows(findingCols).AddRow(
		"row-2", "scan-2", "proj-1", "trk-1", "app.go", 42,
		"sqli", "SQL injection", "high", "security", "semgrep", "go-sqli",
		"CWE-89", "open", "confirmed", t2, t2,
	)
	mock.ExpectQuery(`SELECT .* FROM "findings"`).
		WithArgs("trk-1", 1).
		WillReturnRows(earliestRows)

	var persistedFirstSeen, persistedLastSeen string
	var persistedCreatedAt time.Time
	mock.ExpectExec(`UPDATE "finding_tracks" SET`).
		WithArgs(
			sqlmock.AnyArg(),                   // 1: project_id
			sqlmock.AnyArg(),                   // 2: branch
			sqlmock.AnyArg(),                   // 3: fingerprint
			sqlmock.AnyArg(),                   // 4: snippet_hash
			sqlmock.AnyArg(),                   // 5: rule_id
			sqlmock.AnyArg(),                   // 6: function_name
			sqlmock.AnyArg(),                   // 7: repo
			sqlmock.AnyArg(),                   // 8: commit_sha
			sqlmock.AnyArg(),                   // 9: scan_id
			captureString(&persistedFirstSeen), // 10: first_seen_scan_id
			captureString(&persistedLastSeen),  // 11: last_seen_scan_id
			sqlmock.AnyArg(),                   // 12: last_seen_at
			sqlmock.AnyArg(),                   // 13: latest_row_id
			sqlmock.AnyArg(),                   // 14: file_path
			sqlmock.AnyArg(),                   // 15: line_start
			sqlmock.AnyArg(),                   // 16: line_end
			sqlmock.AnyArg(),                   // 17: cwe
			sqlmock.AnyArg(),                   // 18: title
			sqlmock.AnyArg(),                   // 19: description
			sqlmock.AnyArg(),                   // 20: solution
			sqlmock.AnyArg(),                   // 21: severity
			sqlmock.AnyArg(),                   // 22: confidence
			sqlmock.AnyArg(),                   // 23: status
			sqlmock.AnyArg(),                   // 24: status_source
			sqlmock.AnyArg(),                   // 25: prev_status
			sqlmock.AnyArg(),                   // 26: status_changed_at
			sqlmock.AnyArg(),                   // 27: reviewed_by
			sqlmock.AnyArg(),                   // 28: review_comment
			sqlmock.AnyArg(),                   // 29: code_snippet
			sqlmock.AnyArg(),                   // 30: extra
			sqlmock.AnyArg(),                   // 31: deleted
			sqlmock.AnyArg(),                   // 32: tombstoned_at
			sqlmock.AnyArg(),                   // 33: content_hash
			captureTime(&persistedCreatedAt),   // 34: created_at
			sqlmock.AnyArg(),                   // 35: updated_at
			sqlmock.AnyArg(),                   // 36: sync_key
			"trk-1",                            // 37: id
		).
		WillReturnResult(sqlmock.NewResult(1, 1))

	if err := s.recompute("trk-1", nil, nil); err != nil {
		t.Fatalf("recompute failed: %v", err)
	}
	if persistedFirstSeen != "scan-2" {
		t.Fatalf("FirstSeenScanID = %q, want %q", persistedFirstSeen, "scan-2")
	}
	if persistedLastSeen != "scan-3" {
		t.Fatalf("LastSeenScanID = %q, want %q", persistedLastSeen, "scan-3")
	}
	if !persistedCreatedAt.Equal(t2) {
		t.Fatalf("CreatedAt = %v, want %v", persistedCreatedAt, t2)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet SQL expectations: %v", err)
	}
}

type stringCapture struct{ out *string }

func captureString(out *string) sqlmock.Argument { return stringCapture{out: out} }

func (s stringCapture) Match(v driver.Value) bool {
	str, ok := v.(string)
	if !ok {
		return false
	}
	*s.out = str
	return true
}

type timeCapture struct{ out *time.Time }

func captureTime(out *time.Time) sqlmock.Argument { return timeCapture{out: out} }

func (t timeCapture) Match(v driver.Value) bool {
	tm, ok := v.(time.Time)
	if !ok {
		return false
	}
	*t.out = tm
	return true
}
