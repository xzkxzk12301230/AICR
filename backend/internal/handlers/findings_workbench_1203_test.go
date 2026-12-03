package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/aicr/platform/internal/models"
	"github.com/gin-gonic/gin"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

func wb1203Context(method, target string) (*gin.Context, *httptest.ResponseRecorder) {
	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(method, target, strings.NewReader(""))
	return c, w
}

func wb1203StrictDB(t *testing.T) (*gorm.DB, sqlmock.Sqlmock, *[]string) {
	t.Helper()
	sqlDB, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	db, err := gorm.Open(postgres.New(postgres.Config{Conn: sqlDB}), &gorm.Config{SkipDefaultTransaction: true})
	if err != nil {
		t.Fatal(err)
	}
	var statements []string
	if err := db.Callback().Query().After("gorm:query").Register("wb1203-capture", func(tx *gorm.DB) {
		if sqlText := tx.Statement.SQL.String(); sqlText != "" {
			statements = append(statements, sqlText)
		}
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	return db, mock, &statements
}

func TestListAllFindingsScanScopeLatestAndProjection(t *testing.T) {
	t.Run("scan_scope_latest_adds_distinct_on_subquery_and_projects_lightweight_columns", func(t *testing.T) {
		db, statements := bTestSQLRecorderDB(t)
		h := &Handler{DB: db}
		c, w := wb1203Context(http.MethodGet, "/findings?scan_scope=latest")
		bTestSetUser(c, "admin-1", models.RoleSuperAdmin)
		h.ListAllFindings(c)
		if w.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
		}

		sawLatestSubquery := false
		sawLightweightSelect := false
		for _, sqlText := range *statements {
			if strings.Contains(sqlText, "DISTINCT ON (project_id) id") && strings.Contains(sqlText, `FROM "scan_tasks"`) {
				sawLatestSubquery = true
			}
			if selectPart, _, ok := strings.Cut(sqlText, ` FROM "findings"`); ok && strings.Contains(selectPart, "findings.id") {
				if strings.Contains(selectPart, "LEFT(COALESCE(findings.code_snippet, ''), 500) AS code_snippet") {
					sawLightweightSelect = true
				}
				if strings.Contains(selectPart, "function_code") || strings.Contains(selectPart, "chain_nodes") || strings.Contains(selectPart, "poc_code") || strings.Contains(selectPart, "code_context") || strings.Contains(selectPart, "poc_steps") {
					t.Fatalf("expected heavyweight finding columns excluded from SELECT projection, got: %s", selectPart)
				}
			}
		}
		if !sawLatestSubquery {
			t.Fatalf("expected DISTINCT ON (project_id) subquery for scan_scope=latest, got: %v", *statements)
		}
		if !sawLightweightSelect {
			t.Fatalf("expected lightweight select columns in ListAllFindings query, got: %v", *statements)
		}
	})

	t.Run("bare_findings_does_not_add_distinct_on_subquery", func(t *testing.T) {
		db, statements := bTestSQLRecorderDB(t)
		h := &Handler{DB: db}
		c, w := wb1203Context(http.MethodGet, "/findings")
		bTestSetUser(c, "admin-1", models.RoleSuperAdmin)
		h.ListAllFindings(c)
		if w.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
		}
		for _, sqlText := range *statements {
			if strings.Contains(sqlText, "DISTINCT ON (project_id)") {
				t.Fatalf("did not expect DISTINCT ON (project_id) on bare /findings, got: %s", sqlText)
			}
		}
	})
}

func TestGetFindingReviewQueueScanScopeLatestAndProjection(t *testing.T) {
	db, statements := bTestSQLRecorderDB(t)
	h := &Handler{DB: db}
	c, w := wb1203Context(http.MethodGet, "/findings/review-queue?scan_scope=latest")
	bTestSetUser(c, "admin-1", models.RoleSuperAdmin)
	h.GetFindingReviewQueue(c)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	sawLatest := false
	sawLightweight := false
	for _, sqlText := range *statements {
		if selectPart, rest, ok := strings.Cut(sqlText, ` FROM "findings"`); ok {
			if strings.Contains(rest, "DISTINCT ON (project_id) id") {
				sawLatest = true
			}
			if strings.Contains(selectPart, "LEFT(COALESCE(findings.code_snippet, ''), 500) AS code_snippet") &&
				!strings.Contains(selectPart, "function_code") &&
				!strings.Contains(selectPart, "chain_nodes") {
				sawLightweight = true
			}
		}
	}
	if !sawLatest || !sawLightweight {
		t.Fatalf("expected review queue to apply scan_scope=latest and lightweight select; sawLatest=%v sawLightweight=%v statements=%v", sawLatest, sawLightweight, *statements)
	}
}

func TestGroupFindingsForResponseWithOptionsIsolationAndSlimming(t *testing.T) {
	t.Run("isolates_different_projects_sharing_identical_manifest_path", func(t *testing.T) {
		findings := []models.Finding{
			{
				Base:         models.Base{ID: "f-proj-1"},
				ProjectID:    "proj-1",
				ScanTaskID:   "scan-1",
				FilePath:     "backend/package-lock.json",
				LineNumber:   1,
				EndLine:      1,
				Severity:     "high",
				Status:       "open",
				Scanner:      "trivy",
				Category:     "trivy",
				CWE:          "CWE-1321",
				Title:        "Prototype Pollution in lodash",
				Description:  "long description 1",
				CodeSnippet:  "snippet 1",
				CodeContext:  "context 1",
				FunctionCode: "func 1",
				ChainNodes:   `[{"node":"a"}]`,
				EvidenceJSON: `{"tool":"trivy","rule_id":"CVE-2026-0001"}`,
				DataFlow:     "flow 1",
				Suggestion:   "upgrade lodash",
				FixCode:      "npm update",
				POC:          "poc 1",
				POCCode:      "poc code 1",
				ScanTask:     &models.ScanTask{Base: models.Base{ID: "scan-1"}},
			},
			{
				Base:         models.Base{ID: "f-proj-2"},
				ProjectID:    "proj-2",
				ScanTaskID:   "scan-2",
				FilePath:     "backend/package-lock.json",
				LineNumber:   1,
				EndLine:      1,
				Severity:     "high",
				Status:       "open",
				Scanner:      "trivy",
				Category:     "trivy",
				CWE:          "CWE-1321",
				Title:        "Prototype Pollution in lodash",
				Description:  "long description 2",
				EvidenceJSON: `{"tool":"trivy","rule_id":"CVE-2026-0001"}`,
			},
		}

		groups := groupFindingsForResponseWithOptions(findings, false)
		if len(groups) != 2 {
			t.Fatalf("expected 2 groups isolated by ProjectID, got %d: %#v", len(groups), groups)
		}
		for _, g := range groups {
			if len(g.MemberFindings) != 1 {
				t.Fatalf("expected 1 member per isolated project group, got %d", len(g.MemberFindings))
			}
			m := g.MemberFindings[0]
			if m.ID == "" || m.FilePath != "backend/package-lock.json" || m.Severity != "high" || m.Scanner != "trivy" || m.Title == "" {
				t.Fatalf("expected core member identity fields preserved, got: %+v", m)
			}
			if m.CodeSnippet != "" || m.CodeContext != "" || m.FunctionCode != "" || m.ChainNodes != "" ||
				m.EvidenceJSON != "" || m.DataFlow != "" || m.Description != "" || m.Suggestion != "" ||
				m.FixCode != "" || m.POC != "" || m.POCCode != "" || m.ScanTask != nil {
				t.Fatalf("expected slimMemberFinding to clear heavyweight fields, got: %+v", m)
			}
		}
	})

	t.Run("isolates_historical_scans_within_same_project_when_isolateByScan_true", func(t *testing.T) {
		findings := []models.Finding{
			{
				Base:       models.Base{ID: "f-old"},
				ProjectID:  "proj-1",
				ScanTaskID: "scan-old",
				FilePath:   "backend/package-lock.json",
				LineNumber: 10,
				EndLine:    10,
				Severity:   "high",
				Status:     "open",
				Scanner:    "semgrep",
				CWE:        "CWE-89",
				Category:   "SQL injection",
				Title:      "SQL injection",
			},
			{
				Base:       models.Base{ID: "f-new"},
				ProjectID:  "proj-1",
				ScanTaskID: "scan-new",
				FilePath:   "backend/package-lock.json",
				LineNumber: 10,
				EndLine:    10,
				Severity:   "high",
				Status:     "open",
				Scanner:    "semgrep",
				CWE:        "CWE-89",
				Category:   "SQL injection",
				Title:      "SQL injection",
			},
		}

		merged := groupFindingsForResponseWithOptions(findings, false)
		if len(merged) != 1 {
			t.Fatalf("expected 1 group when isolateByScan=false, got %d", len(merged))
		}

		isolated := groupFindingsForResponseWithOptions(findings, true)
		if len(isolated) != 2 {
			t.Fatalf("expected 2 groups when isolateByScan=true, got %d", len(isolated))
		}
	})
}

func TestListScansViewOptionsSkipsLLMUsageAndCapsPageSize(t *testing.T) {
	db, mock, statements := wb1203StrictDB(t)
	now := time.Date(2026, 12, 3, 5, 0, 0, 0, time.UTC)

	mock.ExpectQuery(`SELECT count\(\*\) FROM "scan_tasks"`).
		WillReturnRows(sqlmock.NewRows([]string{"count"}).AddRow(1))
	mock.ExpectQuery(`SELECT scan_tasks\.id, scan_tasks\.created_at, .* FROM "scan_tasks"`).
		WillReturnRows(sqlmock.NewRows([]string{
			"id", "created_at", "updated_at", "project_id", "user_id",
			"status", "phase", "scan_type", "priority", "branch", "commit_sha",
			"total_files", "scanned_files", "findings", "completed_at", "error_msg",
		}).AddRow(
			"scan-opt-1", now, now, "proj-1", "user-1",
			"completed", "done", "agent", 1, "main", "deadbeef",
			42, 42, 3, now, "",
		))
	mock.ExpectQuery(`SELECT \* FROM "projects" WHERE "projects"\."id" = \$1`).
		WithArgs("proj-1").
		WillReturnRows(sqlmock.NewRows([]string{"id", "name"}).AddRow("proj-1", "Demo Project"))

	c, w := wb1203Context(http.MethodGet, "/scans?view=options&page_size=500")
	bTestSetUser(c, "admin-1", models.RoleSuperAdmin)
	(&Handler{DB: db}).ListScans(c)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet sqlmock expectations: %v", err)
	}
	for _, sqlText := range *statements {
		if strings.Contains(sqlText, "llm_usage_events") {
			t.Fatalf("view=options must not query llm_usage_events, got: %s", sqlText)
		}
		if strings.Contains(sqlText, `FROM "users"`) {
			t.Fatalf("view=options must not preload users, got: %s", sqlText)
		}
	}

	var body struct {
		Items    []models.ScanTask `json:"items"`
		Total    int64             `json:"total"`
		PageSize int               `json:"page_size"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("invalid json response: %v", err)
	}
	if body.PageSize != 200 {
		t.Fatalf("expected page_size capped at 200 for view=options, got %d", body.PageSize)
	}
	if len(body.Items) != 1 || body.Items[0].ID != "scan-opt-1" || body.Items[0].Project == nil || body.Items[0].Project.Name != "Demo Project" {
		t.Fatalf("unexpected scan items: %+v", body.Items)
	}
}

func TestGetFindingProjectsSummary(t *testing.T) {
	t.Run("returns_403_for_auditor", func(t *testing.T) {
		db, mock, _ := wb1203StrictDB(t)
		c, w := wb1203Context(http.MethodGet, "/findings/projects-summary")
		bTestSetUser(c, "auditor-1", models.RoleAuditor)
		(&Handler{DB: db}).GetFindingProjectsSummary(c)

		if w.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for auditor, got %d: %s", w.Code, w.Body.String())
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatalf("expected zero DB queries for forbidden role: %v", err)
		}
	})

	t.Run("aggregates_latest_completed_scans_and_sorts_by_severity_and_open_total", func(t *testing.T) {
		db, mock, _ := wb1203StrictDB(t)
		tCreated := time.Date(2026, 12, 3, 3, 0, 0, 0, time.UTC)
		tCompleted := time.Date(2026, 12, 3, 4, 30, 0, 0, time.UTC)

		mock.ExpectQuery(`SELECT projects\.id, projects\.name FROM "projects"`).
			WillReturnRows(sqlmock.NewRows([]string{"id", "name"}).
				AddRow("proj-a", "Alpha").
				AddRow("proj-b", "Beta").
				AddRow("proj-c", "Gamma"))

		mock.ExpectQuery(`SELECT project_id, COUNT\(\*\) AS total_scans FROM "scan_tasks"`).
			WillReturnRows(sqlmock.NewRows([]string{"project_id", "total_scans"}).
				AddRow("proj-a", 2).
				AddRow("proj-b", 4).
				AddRow("proj-c", 1))

		mock.ExpectQuery(`SELECT DISTINCT ON \(project_id\) id, project_id, scan_type, status, branch, commit_sha, created_at, completed_at FROM "scan_tasks"`).
			WillReturnRows(sqlmock.NewRows([]string{
				"id", "project_id", "scan_type", "status", "branch", "commit_sha", "created_at", "completed_at",
			}).
				AddRow("scan-a2", "proj-a", "quick", "completed_with_warnings", "develop", "1111aaaa", tCreated, nil).
				AddRow("scan-b4", "proj-b", "agent", "completed", "main", "2222bbbb", tCreated, tCompleted))

		mock.ExpectQuery(`SELECT findings\.project_id AS project_id, .* FROM "findings"`).
			WillReturnRows(sqlmock.NewRows([]string{"project_id", "severity", "count", "open_count"}).
				AddRow("proj-a", "high", 1, 1).
				AddRow("proj-a", "medium", 2, 1).
				AddRow("proj-b", "critical", 2, 2).
				AddRow("proj-b", "high", 1, 1).
				AddRow("proj-b", "info", 1, 0))

		c, w := wb1203Context(http.MethodGet, "/findings/projects-summary")
		bTestSetUser(c, "admin-1", models.RoleSuperAdmin)
		(&Handler{DB: db}).GetFindingProjectsSummary(c)

		if w.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatalf("unmet sqlmock expectations: %v", err)
		}

		var resp struct {
			Items []FindingProjectSummaryItem `json:"items"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
			t.Fatalf("unmarshal failed: %v", err)
		}
		if len(resp.Items) != 3 {
			t.Fatalf("expected 3 project summary items, got %d: %+v", len(resp.Items), resp.Items)
		}

		// Sorted: Beta (critical=2) -> Alpha (critical=0, high=1) -> Gamma (all 0)
		beta := resp.Items[0]
		if beta.ProjectID != "proj-b" || beta.ProjectName != "Beta" || beta.LatestScanID != "scan-b4" ||
			beta.LatestScanType != "agent" || beta.LatestScanStatus != "completed" ||
			beta.Branch != "main" || beta.CommitSHA != "2222bbbb" || beta.TotalScans != 4 ||
			beta.Critical != 2 || beta.High != 1 || beta.Info != 1 || beta.OpenTotal != 3 ||
			beta.LatestScanAt == nil || !beta.LatestScanAt.Equal(tCompleted) {
			t.Fatalf("unexpected Beta summary: %+v", beta)
		}

		alpha := resp.Items[1]
		if alpha.ProjectID != "proj-a" || alpha.ProjectName != "Alpha" || alpha.LatestScanID != "scan-a2" ||
			alpha.LatestScanStatus != "completed_with_warnings" || alpha.TotalScans != 2 ||
			alpha.High != 1 || alpha.Medium != 2 || alpha.OpenTotal != 2 ||
			alpha.LatestScanAt == nil || !alpha.LatestScanAt.Equal(tCreated) {
			t.Fatalf("unexpected Alpha summary (including created_at fallback): %+v", alpha)
		}

		gamma := resp.Items[2]
		if gamma.ProjectID != "proj-c" || gamma.LatestScanID != "" || gamma.LatestScanAt != nil || gamma.TotalScans != 1 || gamma.OpenTotal != 0 {
			t.Fatalf("unexpected Gamma summary: %+v", gamma)
		}
	})
}
