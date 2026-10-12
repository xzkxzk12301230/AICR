package handlers

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/aicr/platform/internal/models"
	"github.com/gin-gonic/gin"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

func TestBenchmarkReportDistinguishesUnknownAndUnavailable(t *testing.T) {
	run := models.BenchmarkRun{
		TotalCases: 1, FalsePositives: 0,
		MetricsJSON: `{"metric_version":"benchmark-v2","recall_available":false,"unlabeled_findings":12,"inapplicable_cases":1,"cases":[{"title":"Pinned SQL case","file_path":"src/Query.java","outcome":"source_revision_unverified"}]}`,
	}
	report := benchmarkReportText("Project", "example", run)
	for _, text := range []string{"Recall: N/A", "Known-negative false positives: 0", "Unlabeled findings (not false positives): 12", "Source-inapplicable cases: 1", "Pinned SQL case", "src/Query.java"} {
		if !strings.Contains(report, text) {
			t.Fatalf("missing %q in report: %s", text, report)
		}
	}
	if strings.Contains(report, "Report recall: 0.00") {
		t.Fatal("unavailable recall displayed as measured zero")
	}
	legacy := benchmarkReportText("Project", "example", models.BenchmarkRun{FalsePositives: 12})
	if !strings.Contains(legacy, "False positives (legacy metric): 12") {
		t.Fatal("historical metric silently relabeled as the new metric")
	}
}

func TestQualityReportIncludesScopedMetricsAndNoFabricatedZeroCost(t *testing.T) {
	run := models.BenchmarkRun{MetricsJSON: `{"metric_version":"benchmark-v3-quality","recall_available":false,"labeled_precision_available":false,"unlabeled_findings":7,"cost":{"available":false},"workload":{"counts":{"human_review":3,"automatic_followup":8,"unresolved":2},"human_review_clusters":2},"provisional":true}`}
	report := benchmarkReportText("Project", "fixture", run)
	for _, want := range []string{"Recall: N/A", "Known-negative false positives", "准确率：不可计算", "人工复核记录：3", "自动待补证：8", "暂无计量数据，不按 0 计算", "阶段快照"} {
		if !strings.Contains(report, want) {
			t.Fatalf("missing %q: %s", want, report)
		}
	}
}

func TestBenchmarkComparisonLoadsBothRunsWithinAuthorizedProject(t *testing.T) {
	for _, foreign := range []bool{false, true} {
		t.Run(map[bool]string{false: "matching", true: "foreign_baseline"}[foreign], func(t *testing.T) {
			sqlDB, mock, err := sqlmock.New()
			if err != nil {
				t.Fatal(err)
			}
			defer sqlDB.Close()
			db, err := gorm.Open(postgres.New(postgres.Config{Conn: sqlDB}), &gorm.Config{SkipDefaultTransaction: true})
			if err != nil {
				t.Fatal(err)
			}
			mock.ExpectQuery(`(?s)SELECT .*FROM "projects" WHERE id = \$1`).WithArgs("project", 1).WillReturnRows(sqlmock.NewRows([]string{"id", "name"}).AddRow("project", "fixture"))
			metrics := `{"metric_version":"benchmark-v3-quality","provisional":false,"source_fingerprint":"same","dataset_fingerprint":"same","recall_available":false}`
			mock.ExpectQuery(`(?s)SELECT .*FROM "benchmark_runs" WHERE \(project_id = \$1 AND id = \$2\)`).WithArgs("project", "current", 1).WillReturnRows(sqlmock.NewRows([]string{"id", "project_id", "scan_task_id", "metrics_json"}).AddRow("current", "project", "scan-a", metrics))
			rows := sqlmock.NewRows([]string{"id", "project_id", "scan_task_id", "metrics_json"})
			if !foreign {
				rows.AddRow("baseline", "project", "scan-b", metrics)
			}
			mock.ExpectQuery(`(?s)SELECT .*FROM "benchmark_runs" WHERE \(project_id = \$1 AND id = \$2\)`).WithArgs("project", "baseline", 1).WillReturnRows(rows)
			gin.SetMode(gin.TestMode)
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Set("user_role", models.RoleSuperAdmin)
			c.Params = gin.Params{{Key: "id", Value: "project"}}
			c.Request = httptest.NewRequest("GET", "/projects/project/benchmarks/compare?current=current&baseline=baseline", nil)
			(&Handler{DB: db}).CompareProjectBenchmarks(c)
			if foreign {
				if w.Code != 404 {
					t.Fatalf("foreign project result leaked: %d %s", w.Code, w.Body.String())
				}
			} else {
				var result map[string]interface{}
				_ = json.Unmarshal(w.Body.Bytes(), &result)
				if w.Code != 200 || result["quality_gate"] != "insufficient_labels" {
					t.Fatalf("wrong comparison: %d %s", w.Code, w.Body.String())
				}
			}
			if err := mock.ExpectationsWereMet(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestBenchmarkReportExportsExactAuthorizedRun(t *testing.T) {
	for _, endpoint := range []string{"project", "task"} {
		for _, exists := range []bool{true, false} {
			t.Run(endpoint+map[bool]string{true: "_selected", false: "_foreign_or_missing"}[exists], func(t *testing.T) {
				db, mock := benchmarkHandlerTestDB(t)
				w := httptest.NewRecorder()
				c, _ := gin.CreateTestContext(w)
				c.Set("user_role", models.RoleSuperAdmin)
				rows := sqlmock.NewRows([]string{"id", "project_id", "scan_task_id", "total_cases", "metrics_json"})
				if exists {
					rows.AddRow("selected-run", "project1", "scan-task-123", 42, `{"recall_available":false}`)
				}
				if endpoint == "project" {
					mock.ExpectQuery(`(?s)SELECT .*FROM "projects" WHERE id = \$1`).WithArgs("project1", 1).WillReturnRows(sqlmock.NewRows([]string{"id", "name"}).AddRow("project1", "fixture"))
					mock.ExpectQuery(`(?s)SELECT .*FROM "benchmark_runs" WHERE project_id = \$1 AND scan_task_id = \$2 AND id = \$3`).WithArgs("project1", "scan-task-123", "selected-run", 1).WillReturnRows(rows)
					c.Params = gin.Params{{Key: "id", Value: "project1"}}
					c.Request = httptest.NewRequest("GET", "/?scan_id=scan-task-123&run_id=selected-run", nil)
					(&Handler{DB: db}).DownloadProjectBenchmarkReport(c)
				} else {
					expectBenchmarkAgentTask(mock)
					mock.ExpectQuery(`(?s)SELECT .*FROM "benchmark_runs" WHERE \(scan_task_id = \$1 AND project_id = \$2\) AND id = \$3`).WithArgs("scan-task-123", "project1", "selected-run", 1).WillReturnRows(rows)
					c.Params = gin.Params{{Key: "task_id", Value: "scan-task-123"}}
					c.Request = httptest.NewRequest("GET", "/?run_id=selected-run", nil)
					(&Handler{DB: db}).DownloadAgentTaskBenchmarkReport(c)
				}
				if exists {
					if w.Code != 200 || !strings.Contains(w.Body.String(), "Evaluation run: selected-run") || !strings.Contains(w.Body.String(), "Total cases: 42") {
						t.Fatalf("wrong report selected: %d %s", w.Code, w.Body.String())
					}
				} else if w.Code != 404 {
					t.Fatalf("missing/foreign run must not fall back to newest: %d %s", w.Code, w.Body.String())
				}
				if err := mock.ExpectationsWereMet(); err != nil {
					t.Fatal(err)
				}
			})
		}
	}
}

func TestBenchmarkTaskHistoryDoesNotSelectOtherScans(t *testing.T) {
	db, mock := benchmarkHandlerTestDB(t)
	expectBenchmarkAgentTask(mock)
	mock.ExpectQuery(`(?s)SELECT .*FROM "benchmark_runs" WHERE project_id = \$1 AND scan_task_id = \$2`).WithArgs("project1", "scan-task-123", 12).WillReturnRows(sqlmock.NewRows([]string{"id", "scan_task_id"}).AddRow("run", "scan-task-123"))
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Set("user_role", models.RoleSuperAdmin)
	c.Params = gin.Params{{Key: "task_id", Value: "scan-task-123"}}
	c.Request = httptest.NewRequest("GET", "/?scope=task&limit=12", nil)
	(&Handler{DB: db}).GetAgentTaskBenchmarkHistory(c)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "scan-task-123") {
		t.Fatalf("wrong history: %d %s", w.Code, w.Body.String())
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func benchmarkHandlerTestDB(t *testing.T) (*gorm.DB, sqlmock.Sqlmock) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	sqlDB, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	db, err := gorm.Open(postgres.New(postgres.Config{Conn: sqlDB}), &gorm.Config{SkipDefaultTransaction: true})
	if err != nil {
		t.Fatal(err)
	}
	return db, mock
}

func expectBenchmarkAgentTask(mock sqlmock.Sqlmock) {
	mock.ExpectQuery(`(?s)SELECT .*FROM "scan_tasks" WHERE .*id = \$1 AND scan_type = \$2`).WithArgs("scan-task-123", "agent", 1).WillReturnRows(sqlmock.NewRows([]string{"id", "project_id", "scan_type"}).AddRow("scan-task-123", "project1", "agent"))
	mock.ExpectQuery(`(?s)SELECT .*FROM "projects" WHERE "projects"\."id" = \$1`).WithArgs("project1").WillReturnRows(sqlmock.NewRows([]string{"id", "name"}).AddRow("project1", "fixture"))
}
