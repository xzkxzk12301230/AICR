package handlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/aicr/platform/internal/config"
	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
	"github.com/gin-gonic/gin"
)

func expectFixFinding(mock sqlmock.Sqlmock, scanner, verification string) {
	mock.ExpectQuery(`SELECT .*"findings"`).WillReturnRows(sqlmock.NewRows([]string{"id", "project_id", "scan_task_id", "scanner", "status", "verification_status", "finding_metadata"}).
		AddRow("finding", "project", "task", scanner, "open", verification, "{}"))
	mock.ExpectQuery(`SELECT .*"scan_tasks"`).WillReturnRows(sqlmock.NewRows([]string{"id", "project_id"}).AddRow("task", "project"))
	mock.ExpectQuery(`SELECT .*"projects"`).WillReturnRows(sqlmock.NewRows([]string{"id", "owner_id"}).AddRow("project", "owner"))
}

func TestFindingFixExcludesTrivyWithoutExcludingOtherScannerProof(t *testing.T) {
	for _, f := range []models.Finding{
		{Scanner: "Trivy"},
		{Scanner: "verified_merged", EvidenceJSON: `{"tool":"trivy"}`},
		{Scanner: "ai_llm", VerificationStatus: "rejected"},
		{Scanner: "ai_llm", VerificationStatus: "needs_review"},
	} {
		if findingFixExclusionReason(f) == "" {
			t.Fatalf("inapplicable finding accepted: %#v", f)
		}
	}
	f := models.Finding{Scanner: "semgrep", VerificationStatus: "confirmed", EvidenceJSON: `{"evidence_scanners":["semgrep","trivy"]}`}
	if reason := findingFixExclusionReason(f); reason != "" {
		t.Fatalf("non-Trivy code finding incorrectly excluded: %s", reason)
	}
}

func TestFindingFixCannotGenerateForReadOnlyProjectMember(t *testing.T) {
	db, mock := securityDB(t)
	expectFixFinding(mock, "semgrep", "confirmed")
	mock.ExpectQuery(`SELECT .*"project_members"`).WillReturnRows(sqlmock.NewRows([]string{"role"}).AddRow("viewer"))
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/findings/finding/fix-code", nil)
	c.Params = gin.Params{{Key: "id", Value: "finding"}}
	c.Set("user_id", "viewer")
	c.Set("user_role", models.RoleMember)
	called := false
	h := &Handler{DB: db}
	h.generateFindingFixCode(c, func(context.Context, ai.LLMAdapter, string, models.Finding) (models.Finding, ai.FindingRemediation, error) {
		called = true
		return models.Finding{}, ai.FindingRemediation{}, nil
	})
	if w.Code != http.StatusForbidden || called {
		t.Fatalf("readonly user could generate or modify repair: %d %s", w.Code, w.Body.String())
	}
}

func TestFindingFixTrivySkipsGenerationAndPersistence(t *testing.T) {
	db, mock := securityDB(t)
	expectFixFinding(mock, "trivy", "not_required")
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/findings/finding/fix-code", nil)
	c.Params = gin.Params{{Key: "id", Value: "finding"}}
	c.Set("user_role", models.RoleSuperAdmin)
	h := &Handler{DB: db}
	h.generateFindingFixCode(c, func(context.Context, ai.LLMAdapter, string, models.Finding) (models.Finding, ai.FindingRemediation, error) {
		t.Fatal("Trivy invoked repair generation")
		return models.Finding{}, ai.FindingRemediation{}, nil
	})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"status":"not_applicable"`) {
		t.Fatalf("Trivy exclusion missing: %d %s", w.Code, w.Body.String())
	}
}

func TestFindingFixPersistsProposalWithoutChangingVerdict(t *testing.T) {
	oldConfig := config.Config
	config.Config = &config.AppConfig{LLMProvider: "openai", LLMModel: "fixture", LLMTimeout: 30, LLMContextWindow: 32768}
	t.Cleanup(func() { config.Config = oldConfig })
	db, mock := securityDB(t)
	expectFixFinding(mock, "semgrep", "confirmed")
	mock.ExpectExec(`UPDATE "findings" SET "finding_metadata"=\$1,"fix_code"=\$2,"fix_description"=\$3,"updated_at"=\$4 WHERE id = \$5`).
		WithArgs(`{"remediation":{"status":"ready"}}`, "function run() { return safe(); }", "参数化调用。", sqlmock.AnyArg(), "finding").
		WillReturnResult(sqlmock.NewResult(0, 1))
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/findings/finding/fix-code", nil)
	c.Params = gin.Params{{Key: "id", Value: "finding"}}
	c.Set("user_role", models.RoleSuperAdmin)
	h := &Handler{DB: db}
	h.generateFindingFixCode(c, func(_ context.Context, _ ai.LLMAdapter, root string, f models.Finding) (models.Finding, ai.FindingRemediation, error) {
		if root != "" {
			t.Fatal("historical finding tried to open a current repository")
		}
		f.FindingMetadata = `{"remediation":{"status":"ready"}}`
		return f, ai.FindingRemediation{Status: "ready", FixCode: "function run() { return safe(); }", FixDescription: "参数化调用。"}, nil
	})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"status":"ready"`) {
		t.Fatalf("ready proposal not saved: %d %s", w.Code, w.Body.String())
	}
}
