package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/vulnmonitor"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

func sbomVulnMonitorRouter(db *gorm.DB, userID, role string) *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Set("user_id", userID)
		c.Set("user_role", role)
		c.Next()
	})
	h := &Handler{DB: db}
	v1 := r.Group("/api/v1")
	h.registerSBOMRoutes(v1)
	v1.GET("/database/health", h.DatabaseHealth)
	return r
}

func TestAggregateComponentVersionsAndAttachVulns(t *testing.T) {
	rows := []componentDetail{
		{
			SBOMComponent: models.SBOMComponent{
				Base:           models.Base{ID: "c-1"},
				ProjectID:      "proj-1",
				SnapshotID:     "snap-1",
				Ecosystem:      "npm",
				Name:           "lodash",
				Version:        "4.17.20",
				DependencyType: "transitive",
				Scope:          "dev",
				UsageStatus:    "dev_only",
				UsageEvidence:  []string{"packages/admin/test.ts:4"},
				ManifestPath:   "packages/admin/package-lock.json",
			},
			ProjectName: "Portal",
		},
		{
			SBOMComponent: models.SBOMComponent{
				Base:           models.Base{ID: "c-2"},
				ProjectID:      "proj-1",
				SnapshotID:     "snap-1",
				Ecosystem:      "npm",
				Name:           "Lodash",
				Version:        "4.17.20",
				PURL:           "pkg:npm/lodash@4.17.20",
				DependencyType: "direct",
				Scope:          "runtime",
				UsageStatus:    "in_use",
				UsageEvidence:  []string{"apps/web/src/main.ts:12", "packages/admin/test.ts:4"},
				ManifestPath:   "apps/web/package-lock.json",
			},
			ProjectName: "Portal",
		},
		{
			SBOMComponent: models.SBOMComponent{
				Base:              models.Base{ID: "c-3"},
				ProjectID:         "proj-1",
				SnapshotID:        "snap-1",
				Ecosystem:         "npm",
				Name:              "express",
				Version:           "",
				VersionConstraint: "^4.18.0",
				DependencyType:    "direct",
				Scope:             "runtime",
				UsageStatus:       "in_use",
				ManifestPath:      "apps/web/package.json",
			},
			ProjectName: "Portal",
		},
	}

	grouped := aggregateComponentVersions(rows)
	if len(grouped) != 2 {
		t.Fatalf("expected 2 grouped component versions, got %d", len(grouped))
	}
	lodash := grouped[0]
	if lodash.ManifestCount != 2 || len(lodash.Manifests) != 2 {
		t.Fatalf("expected manifest_count=2, got %d (%+v)", lodash.ManifestCount, lodash.Manifests)
	}
	if lodash.UsageStatus != "in_use" || lodash.DependencyType != "direct" || lodash.PURL != "pkg:npm/lodash@4.17.20" {
		t.Fatalf("expected highest exposure in_use/direct/purl, got usage=%s dep=%s purl=%s",
			lodash.UsageStatus, lodash.DependencyType, lodash.PURL)
	}
	if len(lodash.UsageEvidence) != 2 {
		t.Fatalf("expected deduplicated usage_evidence of len 2, got %v", lodash.UsageEvidence)
	}

	db, mock := securityDB(t)
	vulnColumns := []string{
		"id", "project_id", "snapshot_id", "purl_key", "version_key",
		"advisory_id", "severity", "cvss_score", "in_kev", "origin", "match_kind", "status", "priority_score", "priority_tier",
	}
	mock.ExpectQuery(`SELECT \* FROM "sbom_component_vulns"`).
		WillReturnRows(sqlmock.NewRows(vulnColumns).
			AddRow("v-1", "proj-1", "snap-1", "npm:lodash", "4.17.20", "CVE-2026-1111", "critical", 9.8, true, "newly_disclosed", "exact_pinned", "active", 95.0, "p0").
			AddRow("v-2", "proj-1", "snap-1", "npm:lodash", "4.17.20", "CVE-2026-1112", "medium", 5.3, false, "code_introduced", "exact_pinned", "active", 35.0, "p2").
			AddRow("v-3", "proj-1", "snap-1", "npm:express", "range:^4.18.0", "CVE-2026-5555", "high", 7.5, false, "newly_disclosed", "potential_unpinned", "active", 20.0, "info"))

	if err := attachComponentVulns(db, grouped); err != nil {
		t.Fatalf("attachComponentVulns failed: %v", err)
	}
	if grouped[0].VulnCount != 2 || grouped[0].PotentialVulnCount != 0 || grouped[0].HighestVulnSeverity != "critical" || !grouped[0].HasKEV || !grouped[0].HasNewlyDisclosed {
		t.Fatalf("unexpected lodash vuln enrichment: %+v", grouped[0])
	}
	if grouped[1].VulnCount != 0 || grouped[1].PotentialVulnCount != 1 || grouped[1].HighestVulnSeverity != "" || grouped[1].HasKEV {
		t.Fatalf("potential_unpinned must not inflate confirmed vuln fields: %+v", grouped[1])
	}
}

func TestSBOMVulnMonitorOverviewRBACAndDatabaseHealth(t *testing.T) {
	// 1. Auditor is denied overview & member is denied manual run
	dbDenied, _ := securityDB(t)
	wAud := httptest.NewRecorder()
	sbomVulnMonitorRouter(dbDenied, uuid.NewString(), models.RoleAuditor).
		ServeHTTP(wAud, httptest.NewRequest(http.MethodGet, "/api/v1/sbom/vuln-monitor/overview", nil))
	if wAud.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for auditor on overview, got %d", wAud.Code)
	}

	wMem := httptest.NewRecorder()
	sbomVulnMonitorRouter(dbDenied, uuid.NewString(), models.RoleMember).
		ServeHTTP(wMem, httptest.NewRequest(http.MethodPost, "/api/v1/sbom/vuln-monitor/run", nil))
	if wMem.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for member on manual run, got %d", wMem.Code)
	}

	// 2. Security officer reads overview (4 feeds, staleness, last_run, active_stats, stale_snapshots)
	db, mock := securityDB(t)
	now := time.Now()
	freshAt := now.Add(-2 * time.Hour)
	staleAt := now.Add(-72 * time.Hour)

	feedCols := []string{"feed_name", "display_name", "source_url", "feed_version", "last_attempt_at", "last_success_at", "record_count"}
	mock.ExpectQuery(`SELECT \* FROM "vulnerability_feed_statuses"`).
		WillReturnRows(sqlmock.NewRows(feedCols).
			AddRow("osv", "OSV.dev Advisory API", "https://api.osv.dev/v1", "v1", freshAt, freshAt, 12).
			AddRow("cisa_kev", "CISA KEV", "https://www.cisa.gov/kev.json", "2026.11.28", staleAt, staleAt, 1180).
			AddRow("epss", "FIRST EPSS", "https://api.first.org/data/v1/epss", "2026-12-03", freshAt, freshAt, 50))

	runID := uuid.NewString()
	mock.ExpectQuery(`SELECT \* FROM "component_vuln_sync_runs"`).
		WillReturnRows(sqlmock.NewRows([]string{"id", "trigger", "status", "started_at", "active_confirmed_count", "newly_disclosed_count", "summary_json"}).
			AddRow(runID, "scheduled", "completed", freshAt, 4, 2, `{}`))

	mock.ExpectQuery(`SELECT[\s\S]*FROM sbom_component_vulns AS v`).
		WillReturnRows(sqlmock.NewRows([]string{"confirmed_total", "production_affected", "kev_total", "newly_disclosed", "potential_unpinned"}).
			AddRow(4, 3, 1, 2, 5))

	staleProjID := uuid.NewString()
	staleSnapAt := now.Add(-40 * 24 * time.Hour)
	mock.ExpectQuery(`SELECT p\.id AS project_id, p\.name AS project_name, s\.created_at AS snapshot_created_at FROM sbom_snapshots AS s`).
		WillReturnRows(sqlmock.NewRows([]string{"project_id", "project_name", "snapshot_created_at"}).
			AddRow(staleProjID, "Legacy Billing", staleSnapAt))

	wOv := httptest.NewRecorder()
	sbomVulnMonitorRouter(db, uuid.NewString(), models.RoleSecurityOfficer).
		ServeHTTP(wOv, httptest.NewRequest(http.MethodGet, "/api/v1/sbom/vuln-monitor/overview", nil))
	if wOv.Code != http.StatusOK {
		t.Fatalf("expected 200 on overview, got %d: %s", wOv.Code, wOv.Body.String())
	}
	var payload map[string]any
	if err := json.Unmarshal(wOv.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode overview: %v", err)
	}
	feeds := payload["feeds"].([]any)
	if len(feeds) != 4 || payload["any_feed_stale"] != true {
		t.Fatalf("expected 4 feeds and any_feed_stale=true, got %+v", payload)
	}
	activeStats := payload["active_stats"].(map[string]any)
	if activeStats["confirmed_total"] != float64(4) || activeStats["production_affected"] != float64(3) || activeStats["potential_unpinned"] != float64(5) {
		t.Fatalf("unexpected active_stats: %+v", activeStats)
	}
	staleSnaps := payload["stale_snapshots"].([]any)
	if len(staleSnaps) != 1 || staleSnaps[0].(map[string]any)["project_name"] != "Legacy Billing" {
		t.Fatalf("unexpected stale_snapshots: %+v", staleSnaps)
	}

	// 3. DatabaseHealth reports vuln_feeds_stale and stale_vuln_feeds without breaking ok/stats
	dbHealth, mockHealth := securityDB(t)
	mockHealth.ExpectQuery(`SELECT \* FROM "vulnerability_feed_statuses"`).
		WillReturnRows(sqlmock.NewRows(feedCols).
			AddRow("cisa_kev", "CISA KEV", "https://www.cisa.gov/kev.json", "2026.11.28", staleAt, staleAt, 1180).
			AddRow("osv", "OSV.dev", "https://api.osv.dev/v1", "v1", freshAt, freshAt, 10))

	wHealth := httptest.NewRecorder()
	sbomVulnMonitorRouter(dbHealth, uuid.NewString(), models.RoleSuperAdmin).
		ServeHTTP(wHealth, httptest.NewRequest(http.MethodGet, "/api/v1/database/health", nil))
	if wHealth.Code != http.StatusOK {
		t.Fatalf("expected 200 on DatabaseHealth, got %d: %s", wHealth.Code, wHealth.Body.String())
	}
	var healthBody map[string]any
	_ = json.Unmarshal(wHealth.Body.Bytes(), &healthBody)
	if healthBody["ok"] != true || healthBody["vuln_feeds_stale"] != true {
		t.Fatalf("unexpected DatabaseHealth body: %+v", healthBody)
	}
	staleList := healthBody["stale_vuln_feeds"].([]any)
	if len(staleList) != 1 || staleList[0] != "cisa_kev" {
		t.Fatalf("expected stale_vuln_feeds=[cisa_kev], got %+v", staleList)
	}

	// 4. Manual trigger endpoint completes synchronously within 8s when feeds respond immediately
	osvSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"results": []map[string]any{{"vulns": []any{}}}})
	}))
	defer osvSrv.Close()
	kevSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"catalogVersion": "2026.12.03", "vulnerabilities": []any{}})
	}))
	defer kevSrv.Close()
	epssSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"version": "1.0", "total": 100, "data": []any{}})
	}))
	defer epssSrv.Close()

	dbRun, mockRun := securityDB(t)
	mon := vulnmonitor.DefaultMonitor(dbRun)
	prevOSV, prevKEV, prevEPSS := mon.OSVBaseURL, mon.KEVURL, mon.EPSSBaseURL
	mon.OSVBaseURL, mon.KEVURL, mon.EPSSBaseURL = osvSrv.URL, kevSrv.URL, epssSrv.URL
	t.Cleanup(func() {
		mon.OSVBaseURL, mon.KEVURL, mon.EPSSBaseURL = prevOSV, prevKEV, prevEPSS
	})

	mockRun.ExpectExec(`INSERT INTO "component_vuln_sync_runs"`).WillReturnResult(sqlmock.NewResult(1, 1))
	mockRun.ExpectQuery(`SELECT s\.\* FROM sbom_snapshots AS s`).WillReturnRows(sqlmock.NewRows([]string{"id", "project_id", "scan_id"}))
	for range 3 {
		mockRun.ExpectQuery(`SELECT \* FROM "vulnerability_feed_statuses"`).WillReturnRows(sqlmock.NewRows([]string{"feed_name"}))
		mockRun.ExpectExec(`INSERT INTO "vulnerability_feed_statuses"`).WillReturnResult(sqlmock.NewResult(1, 1))
	}
	mockRun.ExpectExec(`UPDATE "component_vuln_sync_runs"`).WillReturnResult(sqlmock.NewResult(1, 1))

	wRun := httptest.NewRecorder()
	sbomVulnMonitorRouter(dbRun, uuid.NewString(), models.RoleSecurityOfficer).
		ServeHTTP(wRun, httptest.NewRequest(http.MethodPost, "/api/v1/sbom/vuln-monitor/run", nil))
	if wRun.Code != http.StatusOK {
		t.Fatalf("expected 200 on fast manual run, got %d: %s", wRun.Code, wRun.Body.String())
	}
	var runResp map[string]any
	_ = json.Unmarshal(wRun.Body.Bytes(), &runResp)
	if runResp["completed"] != true || runResp["run"] == nil {
		t.Fatalf("expected completed=true with run object, got %+v", runResp)
	}
}

func TestSBOMVulnMonitorOverviewPrefersCompletedLastRunAndProductionFilter(t *testing.T) {
	db, mock := securityDB(t)
	now := time.Now()
	completedAt := now.Add(-5 * time.Minute)

	mock.ExpectQuery(`SELECT \* FROM "vulnerability_feed_statuses"`).
		WillReturnRows(sqlmock.NewRows([]string{"feed_name"}))

	runCols := []string{"id", "trigger", "status", "started_at", "completed_at", "active_confirmed_count", "summary_json"}
	mock.ExpectQuery(`SELECT \* FROM "component_vuln_sync_runs"`).
		WillReturnRows(sqlmock.NewRows(runCols).
			AddRow("run-inflight", "manual", "running", now, nil, 0, `{}`).
			AddRow("run-done", "scheduled", "completed", now.Add(-6*time.Minute), completedAt, 12, `{}`))

	mock.ExpectQuery(`SELECT[\s\S]*FROM sbom_component_vulns AS v`).
		WillReturnRows(sqlmock.NewRows([]string{"confirmed_total", "production_affected", "kev_total", "newly_disclosed", "potential_unpinned"}).
			AddRow(12, 7, 1, 4, 0))

	mock.ExpectQuery(`SELECT p\.id AS project_id, p\.name AS project_name, s\.created_at AS snapshot_created_at FROM sbom_snapshots AS s`).
		WillReturnRows(sqlmock.NewRows([]string{"project_id", "project_name", "snapshot_created_at"}))

	w := httptest.NewRecorder()
	sbomVulnMonitorRouter(db, uuid.NewString(), models.RoleSecurityOfficer).
		ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/v1/sbom/vuln-monitor/overview", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 on overview, got %d: %s", w.Code, w.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode overview: %v", err)
	}
	lastRun := body["last_run"].(map[string]any)
	if lastRun["id"] != "run-done" || lastRun["completed_at"] == nil {
		t.Fatalf("expected overview to prefer latest completed run while a new run is in-flight, got %+v", lastRun)
	}

	// Verify vuln_filter=production is accepted and filters out dev_only
	dbProd, mockProd := securityDB(t)
	mockProd.ExpectQuery(`SELECT count\(\*\) FROM \(SELECT 1 FROM sbom_snapshots AS s[\s\S]*v\.match_kind = 'exact_pinned' AND COALESCE\(v\.usage_status, ''\) <> 'dev_only'`).
		WillReturnRows(sqlmock.NewRows([]string{"count"}).AddRow(0))
	mockProd.ExpectQuery(`SELECT[\s\S]*FROM sbom_snapshots AS s[\s\S]*v\.match_kind = 'exact_pinned' AND COALESCE\(v\.usage_status, ''\) <> 'dev_only'`).
		WillReturnRows(sqlmock.NewRows([]string{"id"}))

	wProd := httptest.NewRecorder()
	sbomVulnMonitorRouter(dbProd, uuid.NewString(), models.RoleSecurityOfficer).
		ServeHTTP(wProd, httptest.NewRequest(http.MethodGet, "/api/v1/sbom/components?view=details&group_by=raw&vuln_filter=production", nil))
	if wProd.Code != http.StatusOK {
		t.Fatalf("expected 200 for vuln_filter=production, got %d: %s", wProd.Code, wProd.Body.String())
	}
}
