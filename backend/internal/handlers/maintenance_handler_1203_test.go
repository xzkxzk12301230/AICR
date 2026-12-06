package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/DATA-DOG/go-sqlmock"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

func expectAnalysisDeletesWithKnowledgeOption(mock sqlmock.Sqlmock, resetKnowledge bool) {
	for _, table := range []string{
		"finding_chain_edges",
		"finding_chain_nodes",
		"fix_proposals",
		"finding_review_knowledge",
		"agent_events",
		"agent_checkpoints",
		"benchmark_runs",
		"findings",
		"instant_analyses",
		"scan_tasks",
	} {
		if table == "finding_review_knowledge" && !resetKnowledge {
			mock.ExpectExec(`UPDATE "finding_review_knowledge" SET "deleted_at"=\$1 WHERE \(?deleted_at IS NULL AND source = \$2\)? AND "finding_review_knowledge"\."deleted_at" IS NULL`).
				WithArgs(sqlmock.AnyArg(), "ai_verification").
				WillReturnResult(sqlmock.NewResult(0, 2))
			continue
		}
		if table == "agent_checkpoints" {
			mock.ExpectExec(`DELETE FROM "agent_checkpoints" WHERE COALESCE\(agent_name, ''\) NOT IN \(\$1,\$2,\$3\)`).
				WithArgs("Independent Business Chain Audit", "Lookup Audit", "Lookup Audit Totals").
				WillReturnResult(sqlmock.NewResult(0, 3))
		}
		mock.ExpectExec(`UPDATE "` + table + `" SET "deleted_at"=\$1 WHERE deleted_at IS NULL AND "` + table + `"."deleted_at" IS NULL`).
			WithArgs(sqlmock.AnyArg()).
			WillReturnResult(sqlmock.NewResult(0, 3))
	}
	mock.ExpectExec(`UPDATE "notifications" SET "deleted_at"=\$1 WHERE source_type = \$2 AND "notifications"\."deleted_at" IS NULL`).
		WithArgs(sqlmock.AnyArg(), "scan_task").
		WillReturnResult(sqlmock.NewResult(0, 2))
	mock.ExpectExec(`DELETE FROM "finding_tracks" WHERE 1 = 1`).
		WillReturnResult(sqlmock.NewResult(0, 3))
	mock.ExpectExec(`DELETE FROM "system_settings" WHERE key = \$1`).
		WithArgs("findingtrack.reconcile_watermark").
		WillReturnResult(sqlmock.NewResult(0, 1))
}

func TestDatabaseClearDefaultPreservesManualReviewKnowledgeAndUsesPartialIndexPredicates(t *testing.T) {
	var executedSQL []string
	sqlDB, mock, err := sqlmock.New(sqlmock.QueryMatcherOption(sqlmock.QueryMatcherFunc(func(expected, actual string) error {
		executedSQL = append(executedSQL, actual)
		return sqlmock.QueryMatcherRegexp.Match(expected, actual)
	})))
	if err != nil {
		t.Fatalf("sqlmock.New: %v", err)
	}
	db, err := gorm.Open(postgres.New(postgres.Config{Conn: sqlDB}), &gorm.Config{SkipDefaultTransaction: true})
	if err != nil {
		t.Fatalf("gorm.Open: %v", err)
	}
	t.Cleanup(func() {
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Errorf("sqlmock expectations: %v", err)
		}
		_ = sqlDB.Close()
	})

	stubAnalysisClearBarrier(t, func(context.Context, *gorm.DB) (func(), error) {
		return func() {}, nil
	})
	mock.ExpectBegin()
	expectAnalysisDeletesWithKnowledgeOption(mock, false)
	mock.ExpectCommit()

	w := securityRequest(maintenanceClearRouter(db), http.MethodDelete, "/database/clear", `{"confirm":"CLEAR","scope":"analysis"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d: %s", w.Code, w.Body.String())
	}

	var resp struct {
		Message        string `json:"message"`
		Scope          string `json:"scope"`
		ResetKnowledge *bool  `json:"reset_knowledge"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal response: %v (%s)", err, w.Body.String())
	}
	if resp.Scope != "analysis" {
		t.Fatalf("expected scope=analysis, got %q", resp.Scope)
	}
	if resp.ResetKnowledge == nil || *resp.ResetKnowledge {
		t.Fatalf("expected reset_knowledge=false in response, got %v", resp.ResetKnowledge)
	}
	if !strings.Contains(resp.Message, "清理完成") {
		t.Fatalf("expected backward-compatible message containing 清理完成, got %q", resp.Message)
	}

	for _, sqlText := range executedSQL {
		if strings.HasPrefix(sqlText, "UPDATE ") && strings.Contains(sqlText, "WHERE 1 = 1") {
			t.Fatalf("soft-deleted table update must not use WHERE 1 = 1 (breaks partial index matching): %s", sqlText)
		}
		if strings.Contains(sqlText, `"finding_tracks"`) && strings.Contains(sqlText, "deleted_at") {
			t.Fatalf("finding_tracks has no deleted_at column and must hard-delete: %s", sqlText)
		}
		if strings.Contains(sqlText, `"system_settings"`) && strings.Contains(sqlText, "deleted_at") {
			t.Fatalf("system_settings has no deleted_at column and must hard-delete: %s", sqlText)
		}
	}
}

func TestDatabaseClearResetKnowledgeOptions(t *testing.T) {
	for _, tc := range []struct {
		name               string
		path               string
		body               string
		wantResetKnowledge bool
	}{
		{
			name:               "JSON body reset_knowledge true soft-deletes all review knowledge",
			path:               "/database/clear",
			body:               `{"confirm":"CLEAR","scope":"analysis","reset_knowledge":true}`,
			wantResetKnowledge: true,
		},
		{
			name:               "query param reset_knowledge=true soft-deletes all review knowledge",
			path:               "/database/clear?reset_knowledge=true",
			body:               `{"confirm":"CLEAR"}`,
			wantResetKnowledge: true,
		},
		{
			name:               "query param false does not override body reset_knowledge true",
			path:               "/database/clear?reset_knowledge=false",
			body:               `{"confirm":"CLEAR","scope":"analysis","reset_knowledge":true}`,
			wantResetKnowledge: true,
		},
		{
			name:               "explicit false in query and body preserves manual review knowledge",
			path:               "/database/clear?reset_knowledge=false",
			body:               `{"confirm":"CLEAR","scope":"analysis","reset_knowledge":false}`,
			wantResetKnowledge: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, mock := securityDB(t)
			stubAnalysisClearBarrier(t, func(context.Context, *gorm.DB) (func(), error) {
				return func() {}, nil
			})
			mock.ExpectBegin()
			expectAnalysisDeletesWithKnowledgeOption(mock, tc.wantResetKnowledge)
			mock.ExpectCommit()

			w := securityRequest(maintenanceClearRouter(db), http.MethodDelete, tc.path, tc.body)
			if w.Code != http.StatusOK {
				t.Fatalf("expected 200 OK, got %d: %s", w.Code, w.Body.String())
			}

			var resp struct {
				Message        string `json:"message"`
				Scope          string `json:"scope"`
				ResetKnowledge *bool  `json:"reset_knowledge"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
				t.Fatalf("unmarshal response: %v", err)
			}
			if resp.Scope != "analysis" {
				t.Fatalf("expected scope=analysis, got %q", resp.Scope)
			}
			if resp.ResetKnowledge == nil || *resp.ResetKnowledge != tc.wantResetKnowledge {
				t.Fatalf("expected reset_knowledge=%v, got %v (body=%s)", tc.wantResetKnowledge, resp.ResetKnowledge, w.Body.String())
			}
		})
	}
}

func TestClearAnalysisDatabaseHelperBackwardCompatibilityAndErrorPropagation(t *testing.T) {
	t.Run("clearAnalysisDatabase delegates with resetKnowledge=false", func(t *testing.T) {
		db, mock := securityDB(t)
		expectAnalysisDeletesWithKnowledgeOption(mock, false)
		if err := clearAnalysisDatabase(db); err != nil {
			t.Fatalf("clearAnalysisDatabase failed: %v", err)
		}
	})

	t.Run("clearAnalysisDatabaseWithOptions true deletes all active review knowledge", func(t *testing.T) {
		db, mock := securityDB(t)
		expectAnalysisDeletesWithKnowledgeOption(mock, true)
		if err := clearAnalysisDatabaseWithOptions(db, true); err != nil {
			t.Fatalf("clearAnalysisDatabaseWithOptions(true) failed: %v", err)
		}
	})

	t.Run("clearAnalysisDatabaseWithOptions wraps finding_review_knowledge error", func(t *testing.T) {
		db, mock := securityDB(t)
		for _, table := range []string{"finding_chain_edges", "finding_chain_nodes", "fix_proposals"} {
			mock.ExpectExec(`UPDATE "` + table + `" SET "deleted_at"=\$1 WHERE deleted_at IS NULL AND "` + table + `"."deleted_at" IS NULL`).
				WithArgs(sqlmock.AnyArg()).
				WillReturnResult(sqlmock.NewResult(0, 1))
		}
		mock.ExpectExec(`UPDATE "finding_review_knowledge"`).
			WithArgs(sqlmock.AnyArg(), "ai_verification").
			WillReturnError(errors.New("lock timeout"))

		err := clearAnalysisDatabaseWithOptions(db, false)
		if err == nil || !strings.Contains(err.Error(), "hide finding_review_knowledge") {
			t.Fatalf("expected wrapped hide finding_review_knowledge error, got %v", err)
		}
	})
}
