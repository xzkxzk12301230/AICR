package handlers

import (
	"encoding/csv"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/sbom"
)

func TestSBOMScopedQueriesAndExportsPG(t *testing.T) {
	f := newRBACFixture(t)
	for key, task := range f.scans {
		scan := models.SBOMSnapshot{ScanID: task.ID, ProjectID: task.ProjectID, IsLatest: true, TotalComponents: 1, Branch: "main"}
		f.mustCreate(&scan)
		spdx, risk := "MIT", "low"
		if key == "deptB" {
			spdx, risk = "GPL-3.0-only", "high"
		}
		f.mustCreate(&models.SBOMComponent{SnapshotID: scan.ID, ProjectID: task.ProjectID, Name: "lib", Version: "2.12.0", SemverKey: sbom.VersionKey("2.12.0"), PURL: "pkg:npm/lib@2.12.0", Ecosystem: "npm", UsageStatus: "in_use", UsageEvidence: []string{"src/index.ts:2"}, LicenseSPDX: spdx, LicenseRisk: risk, ManifestPath: "package-lock.json"})
	}
	old := models.ScanTask{ProjectID: f.pOwn.ID, UserID: f.pOwn.OwnerID, Status: "failed"}
	f.mustCreate(&old)
	hist := models.SBOMSnapshot{ProjectID: f.pOwn.ID, ScanID: old.ID}
	f.mustCreate(&hist)
	for _, tc := range []struct {
		user     string
		projects int
	}{{"memberA", 2}, {"deptadminA", 2}, {"super", 4}} {
		code, p := f.call(tc.user, "GET", "/api/v1/sbom/overview", "")
		if code != 200 || p["covered_projects"] != float64(tc.projects) || p["components"] != float64(1) {
			t.Fatalf("%s overview %d %v", tc.user, code, p)
		}
		code, p = f.call(tc.user, "GET", "/api/v1/sbom/components?version_range="+url.QueryEscape(">=2.0.0, <2.15.0"), "")
		if code != 200 || p["total"] != float64(1) {
			t.Fatalf("groups %d %v", code, p)
		}
		group := p["items"].([]any)[0].(map[string]any)
		if group["project_count"] != float64(tc.projects) || group["in_use_projects"] != float64(tc.projects) {
			t.Fatalf("group %v", group)
		}
	}
	for _, endpoint := range []string{"overview", "licenses", "components", "export"} {
		if code, _ := f.call("auditor", "GET", "/api/v1/sbom/"+endpoint, ""); code != 403 {
			t.Fatalf("auditor %s status %d", endpoint, code)
		}
	}
	code, p := f.call("memberA", "GET", "/api/v1/sbom/licenses?license_risk=high", "")
	if code != 200 || p["total"] != float64(0) {
		t.Fatalf("leaked license %d %v", code, p)
	}
	code, p = f.call("memberA", "GET", "/api/v1/projects/"+f.pOwn.ID+"/sbom?scan_id="+old.ID, "")
	if code != 200 || p["snapshot"].(map[string]any)["id"] != hist.ID {
		t.Fatalf("historical snapshot %d %v", code, p)
	}
	if code, _ = f.call("memberA", "GET", "/api/v1/sbom/export?format=cyclonedx&project_id="+f.pDeptB.ID, ""); code != 404 {
		t.Fatalf("cross-project export %d", code)
	}
	code, p = f.call("memberA", "GET", "/api/v1/sbom/export?format=cyclonedx&project_id="+f.pOwn.ID, "")
	if code != 200 || p["specVersion"] != "1.5" || len(p["components"].([]any)) != 1 {
		t.Fatalf("CycloneDX %d %v", code, p)
	}
	bom := p["components"].([]any)[0].(map[string]any)
	if bom["purl"] != "pkg:npm/lib@2.12.0" || !strings.Contains(bom["properties"].([]any)[len(bom["properties"].([]any))-1].(map[string]any)["value"].(string), "index.ts") {
		t.Fatalf("BOM component %v", bom)
	}
	req := httptest.NewRequest("GET", "/api/v1/sbom/export?format=csv&license_risk=low&page_size=1", nil)
	req.Header.Set("Authorization", "Bearer "+f.tokens["memberA"])
	w := httptest.NewRecorder()
	f.router.ServeHTTP(w, req)
	data, err := csv.NewReader(strings.NewReader(w.Body.String())).ReadAll()
	if err != nil || w.Code != 200 || len(data) != 3 {
		t.Fatalf("CSV %d %v %v", w.Code, data, err)
	}
	if code, _ = f.call("memberA", "PUT", "/api/v1/sbom/policy", `{"deny":["MIT"]}`); code != 403 {
		t.Fatalf("policy access %d", code)
	}
	if code, p = f.call("super", "PUT", "/api/v1/sbom/policy", `{"deny":["mit"]}`); code != 200 {
		t.Fatalf("policy save %d %v", code, p)
	}
}
