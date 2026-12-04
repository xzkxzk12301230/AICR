package sbom

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/aicr/platform/internal/models"
)

func TestDepsDevBatchAndNPMRegistryLicenseResolution(t *testing.T) {
	var depsBatchCalls atomic.Int32
	var npmCalls atomic.Int32

	depsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/versionbatch" {
			http.NotFound(w, r)
			return
		}
		depsBatchCalls.Add(1)
		var req depsDevVersionBatchRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Fatalf("decode batch req: %v", err)
		}
		type respItem struct {
			Request map[string]any `json:"request"`
			Version map[string]any `json:"version,omitempty"`
		}
		var responses []respItem
		for _, item := range req.Requests {
			switch item.VersionKey.System + ":" + item.VersionKey.Name + "@" + item.VersionKey.Version {
			case "NPM:body-parser@1.20.1":
				responses = append(responses, respItem{
					Request: map[string]any{"versionKey": item.VersionKey},
					Version: map[string]any{
						"licenses":       []string{"MIT"},
						"licenseDetails": []map[string]string{{"license": "MIT", "spdx": "MIT"}},
					},
				})
			case "NPM:@babel/template@7.25.0":
				responses = append(responses, respItem{
					Request: map[string]any{"versionKey": item.VersionKey},
					Version: map[string]any{
						"licenses": []string{"CC-BY-4.0"},
					},
				})
			case "PYPI:my-pkg@1.0.0":
				responses = append(responses, respItem{
					Request: map[string]any{"versionKey": item.VersionKey},
					Version: map[string]any{
						"licenses": []string{"GPL-3.0-only"},
					},
				})
			default:
				responses = append(responses, respItem{
					Request: map[string]any{"versionKey": item.VersionKey},
				})
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"responses": responses})
	}))
	defer depsSrv.Close()

	npmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		npmCalls.Add(1)
		if r.URL.Path == "/babel-walk/3.0.0-canary-5" {
			_ = json.NewEncoder(w).Encode(map[string]any{"license": map[string]any{"type": "ISC"}})
			return
		}
		http.NotFound(w, r)
	}))
	defer npmSrv.Close()

	resolver := NewLicenseResolver(depsSrv.Client())
	resolver.DepsDevBaseURL = depsSrv.URL
	resolver.NPMRegistryURL = npmSrv.URL
	resolver.PackagistBaseURL = "off"

	components := []models.SBOMComponent{
		{Ecosystem: "npm", Name: "body-parser", Version: "1.20.1", LicenseSPDX: "UNKNOWN", LicenseRisk: "unknown"},
		{Ecosystem: "npm", Name: "@babel/template", Version: "7.25.0", LicenseSPDX: "UNKNOWN", LicenseRisk: "unknown"},
		{Ecosystem: "pypi", Name: "My_Pkg", Version: "1.0.0", LicenseSPDX: "UNKNOWN", LicenseRisk: "unknown"},
		{Ecosystem: "npm", Name: "babel-walk", Version: "3.0.0-canary-5", LicenseSPDX: "UNKNOWN", LicenseRisk: "unknown"},
		{Ecosystem: "npm", Name: "already-known", Version: "1.0.0", LicenseRaw: "Apache-2.0", LicenseSPDX: "Apache-2.0", LicenseRisk: "low"},
	}

	updated := resolver.EnrichComponents(context.Background(), components, Policy{})
	if updated != 4 {
		t.Fatalf("expected 4 components enriched, got %d: %+v", updated, components)
	}
	if components[0].LicenseSPDX != "MIT" || components[0].LicenseRisk != "low" || components[0].LicenseSource != "deps.dev" {
		t.Fatalf("unexpected body-parser enrichment: %+v", components[0])
	}
	if components[1].LicenseSPDX != "CC-BY-4.0" || components[1].LicenseRisk != "low" {
		t.Fatalf("unexpected @babel/template enrichment: %+v", components[1])
	}
	if components[2].LicenseSPDX != "GPL-3.0-only" || components[2].LicenseRisk != "high" {
		t.Fatalf("unexpected My_Pkg enrichment: %+v", components[2])
	}
	if components[3].LicenseSPDX != "ISC" || components[3].LicenseRisk != "low" || components[3].LicenseSource != "npm registry" {
		t.Fatalf("unexpected babel-walk fallback enrichment: %+v", components[3])
	}
	if depsBatchCalls.Load() != 1 || npmCalls.Load() != 1 {
		t.Fatalf("expected 1 deps.dev batch and 1 npm fallback call, got deps=%d npm=%d", depsBatchCalls.Load(), npmCalls.Load())
	}

	// Second call hits in-memory cache with zero network requests.
	dup := []models.SBOMComponent{{Ecosystem: "npm", Name: "body-parser", Version: "1.20.1", LicenseSPDX: "UNKNOWN", LicenseRisk: "unknown"}}
	if n := resolver.EnrichComponents(context.Background(), dup, Policy{}); n != 1 || depsBatchCalls.Load() != 1 {
		t.Fatalf("expected cached hit without extra HTTP calls, got n=%d calls=%d", n, depsBatchCalls.Load())
	}
}
