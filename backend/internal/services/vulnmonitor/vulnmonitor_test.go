package vulnmonitor

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aicr/platform/internal/models"
)

type stubTrivyRunner struct {
	result TrivyRunResult
	err    error
}

func (s stubTrivyRunner) RunSBOM(_ context.Context, _ []PinnedComponent) (TrivyRunResult, error) {
	return s.result, s.err
}

func TestDualSourceAliasDeduplicationAndAttribution(t *testing.T) {
	pubTime := time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC)
	var detailHits atomic.Int32

	osvSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/querybatch":
			var req osvBatchRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Errorf("decode querybatch: %v", err)
			}
			results := make([]map[string]any, len(req.Queries))
			for i, q := range req.Queries {
				if strings.Contains(q.Package.PURL, "lodash@4.17.20") || q.Package.Name == "lodash" {
					results[i] = map[string]any{
						"vulns": []map[string]string{{"id": "GHSA-xxxx-1111"}},
					}
				} else if strings.Contains(q.Package.PURL, "axios@1.6.0") || q.Package.Name == "axios" {
					results[i] = map[string]any{
						"vulns": []map[string]string{{"id": "OSV-2026-2222"}},
					}
				} else {
					results[i] = map[string]any{"vulns": []any{}}
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"results": results})

		case r.Method == http.MethodGet && r.URL.Path == "/vulns/GHSA-xxxx-1111":
			detailHits.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":        "GHSA-xxxx-1111",
				"aliases":   []string{"CVE-2026-1111"},
				"summary":   "Lodash Prototype Pollution",
				"details":   "Detailed advisory for CVE-2026-1111",
				"published": pubTime.Format(time.RFC3339),
				"severity": []map[string]string{
					{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
				},
				"database_specific": map[string]any{
					"severity": "CRITICAL",
					"cwe_ids":  []string{"CWE-1321"},
				},
				"affected": []map[string]any{
					{
						"package": map[string]string{"name": "lodash", "ecosystem": "npm"},
						"ranges": []map[string]any{
							{
								"type":   "SEMVER",
								"events": []map[string]string{{"introduced": "0"}, {"fixed": "4.17.21"}},
							},
						},
					},
				},
			})

		case r.Method == http.MethodGet && r.URL.Path == "/vulns/OSV-2026-2222":
			detailHits.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":      "OSV-2026-2222",
				"aliases": []string{"CVE-2026-2222"},
				"summary": "Axios Newly Disclosed SSRF",
				"severity": []map[string]string{
					{"type": "CVSS_V3", "score": "8.2"},
				},
				"affected": []map[string]any{
					{
						"package": map[string]string{"name": "axios", "ecosystem": "npm"},
						"ranges": []map[string]any{
							{
								"type":   "SEMVER",
								"events": []map[string]string{{"introduced": "1.0.0"}, {"fixed": "1.6.2"}},
							},
						},
					},
				},
			})

		default:
			http.NotFound(w, r)
		}
	}))
	defer osvSrv.Close()

	kevSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"catalogVersion": "2026.12.01",
			"dateReleased":   "2026-12-01T00:00:00Z",
			"vulnerabilities": []map[string]string{
				{"cveID": "CVE-2026-2222"},
			},
		})
	}))
	defer kevSrv.Close()

	epssSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":     "OK",
			"version":    "1.0",
			"score_date": "2026-12-03",
			"total":      2,
			"data": []map[string]string{
				{"cve": "CVE-2026-1111", "epss": "0.85000"},
				{"cve": "CVE-2026-2222", "epss": "0.92000"},
			},
		})
		_ = r
	}))
	defer epssSrv.Close()

	now := time.Date(2026, 12, 3, 3, 0, 0, 0, time.UTC)
	snap := models.SBOMSnapshot{
		Base:      models.Base{ID: "snap-1", CreatedAt: now.Add(-2 * 24 * time.Hour)},
		ProjectID: "proj-1",
		ScanID:    "scan-1",
		IsLatest:  true,
	}
	comps := []models.SBOMComponent{
		{
			Base:         models.Base{ID: "comp-lodash"},
			SnapshotID:   "snap-1",
			ProjectID:    "proj-1",
			Ecosystem:    "npm",
			Name:         "lodash",
			Version:      "4.17.20",
			PURL:         "pkg:npm/lodash@4.17.20",
			UsageStatus:  "in_use",
			ManifestPath: "package-lock.json",
		},
		{
			Base:         models.Base{ID: "comp-axios"},
			SnapshotID:   "snap-1",
			ProjectID:    "proj-1",
			Ecosystem:    "npm",
			Name:         "axios",
			Version:      "1.6.0",
			PURL:         "pkg:npm/axios@1.6.0",
			UsageStatus:  "in_use",
			ManifestPath: "package-lock.json",
		},
	}

	// CVE-2026-1111 was already detected during scan-1 -> code_introduced!
	// CVE-2026-2222 was NOT in scan-1 -> newly_disclosed!
	scanFindings := map[string][]models.Finding{
		"scan-1": {
			{
				Base:         models.Base{ID: "finding-lodash-1"},
				ScanTaskID:   "scan-1",
				ProjectID:    "proj-1",
				CVE:          "CVE-2026-1111",
				Status:       "open",
				TrackID:      "track-lodash-1",
				EvidenceJSON: `{"tool":"trivy","finding_type":"dependency","package_name":"lodash","rule_id":"CVE-2026-1111"}`,
			},
		},
	}

	trivyStub := stubTrivyRunner{
		result: TrivyRunResult{
			FeedVersion: "2026-12-03T00:00:00Z",
			Matches: []TrivyVulnMatch{
				{
					VulnerabilityID:  "CVE-2026-1111",
					PkgName:          "lodash",
					InstalledVersion: "4.17.20",
					FixedVersion:     "4.17.21",
					Title:            "lodash prototype pollution",
					Severity:         "critical",
					CVSSScore:        9.8,
					CWEIDs:           []string{"CWE-1321"},
				},
			},
		},
	}

	out, err := MatchSnapshots(context.Background(), MatchInput{
		Now:                  now,
		Snapshots:            []models.SBOMSnapshot{snap},
		Components:           comps,
		ScanFindingsByScanID: scanFindings,
	}, FeedProviders{
		OSV:         NewOSVClient(osvSrv.URL, osvSrv.Client()),
		KEV:         NewKEVClient(kevSrv.URL, kevSrv.Client()),
		EPSS:        NewEPSSClient(epssSrv.URL, epssSrv.Client()),
		TrivyRunner: trivyStub,
	})
	if err != nil {
		t.Fatalf("MatchSnapshots failed: %v", err)
	}
	if len(out.Upserts) != 2 {
		t.Fatalf("expected 2 merged matches, got %d: %+v", len(out.Upserts), out.Upserts)
	}
	if detailHits.Load() != 2 {
		t.Fatalf("expected OSV detail memoization (2 fetches), got %d", detailHits.Load())
	}

	byPkg := map[string]models.SBOMComponentVuln{}
	for _, u := range out.Upserts {
		byPkg[u.ComponentName] = u
	}

	lodashVuln := byPkg["lodash"]
	if lodashVuln.AdvisoryID != "CVE-2026-1111" {
		t.Fatalf("expected canonical CVE-2026-1111, got %q", lodashVuln.AdvisoryID)
	}
	if lodashVuln.ConfidenceLevel != ConfidenceHigh {
		t.Fatalf("expected high confidence for dual-source match, got %q", lodashVuln.ConfidenceLevel)
	}
	if lodashVuln.SourcesJSON != `["osv","trivy"]` {
		t.Fatalf("expected sources [\"osv\",\"trivy\"], got %s", lodashVuln.SourcesJSON)
	}
	if !strings.Contains(lodashVuln.AliasesJSON, "GHSA-xxxx-1111") {
		t.Fatalf("expected GHSA alias preserved, got %s", lodashVuln.AliasesJSON)
	}
	if lodashVuln.Origin != OriginCodeIntroduced || lodashVuln.LinkedFindingID != "finding-lodash-1" || lodashVuln.LinkedTrackID != "track-lodash-1" {
		t.Fatalf("expected code_introduced linked to finding-lodash-1/track-lodash-1, got origin=%s finding=%s track=%s",
			lodashVuln.Origin, lodashVuln.LinkedFindingID, lodashVuln.LinkedTrackID)
	}
	if lodashVuln.CVSSScore != 9.8 || lodashVuln.Severity != "critical" {
		t.Fatalf("expected CVSS 9.8 critical, got %v %s", lodashVuln.CVSSScore, lodashVuln.Severity)
	}

	axiosVuln := byPkg["axios"]
	if axiosVuln.AdvisoryID != "CVE-2026-2222" {
		t.Fatalf("expected CVE-2026-2222, got %q", axiosVuln.AdvisoryID)
	}
	if axiosVuln.Origin != OriginNewlyDisclosed {
		t.Fatalf("expected newly_disclosed for axios, got %q", axiosVuln.Origin)
	}
	if !axiosVuln.InKEV || axiosVuln.PriorityTier != "p0" {
		t.Fatalf("expected axios in KEV with tier p0, got inKEV=%v tier=%s", axiosVuln.InKEV, axiosVuln.PriorityTier)
	}
	if out.RunStats.NewlyDisclosedCount != 1 || out.RunStats.ActiveConfirmedCount != 2 || out.RunStats.KEVAffectedCount != 1 {
		t.Fatalf("unexpected run stats: %+v", out.RunStats)
	}
}

func TestWithdrawnAndResolvedTransitions(t *testing.T) {
	withdrawnAt := time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC)
	osvSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/querybatch":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"results": []map[string]any{
					{"vulns": []map[string]string{{"id": "GHSA-withdrawn-1"}}},
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/vulns/GHSA-withdrawn-1":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":        "GHSA-withdrawn-1",
				"aliases":   []string{"CVE-2026-9999"},
				"withdrawn": withdrawnAt.Format(time.RFC3339),
				"summary":   "Withdrawn false advisory",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer osvSrv.Close()

	now := time.Date(2026, 12, 3, 3, 0, 0, 0, time.UTC)
	snap := models.SBOMSnapshot{
		Base:      models.Base{ID: "snap-1", CreatedAt: now.Add(-45 * 24 * time.Hour)}, // >30d stale!
		ProjectID: "proj-1",
		ScanID:    "scan-1",
		IsLatest:  true,
	}
	comp := models.SBOMComponent{
		Base:       models.Base{ID: "comp-1"},
		SnapshotID: "snap-1",
		ProjectID:  "proj-1",
		Ecosystem:  "pypi",
		Name:       "requests",
		Version:    "2.31.0",
	}
	existing := []models.SBOMComponentVuln{
		{
			Base:       models.Base{ID: "ev-withdrawn"},
			ProjectID:  "proj-1",
			SnapshotID: "snap-1",
			PURLKey:    "pypi:requests",
			VersionKey: "2.31.0",
			AdvisoryID: "CVE-2026-9999",
			MatchKind:  MatchKindExactPinned,
			Status:     StatusActive,
		},
		{
			Base:       models.Base{ID: "ev-resolved"},
			ProjectID:  "proj-1",
			SnapshotID: "snap-1",
			PURLKey:    "pypi:urllib3",
			VersionKey: "1.26.0",
			AdvisoryID: "CVE-2025-0001",
			MatchKind:  MatchKindExactPinned,
			Status:     StatusActive,
		},
	}

	out, err := MatchSnapshots(context.Background(), MatchInput{
		Now:           now,
		Snapshots:     []models.SBOMSnapshot{snap},
		Components:    []models.SBOMComponent{comp},
		ExistingVulns: existing,
	}, FeedProviders{
		OSV:         NewOSVClient(osvSrv.URL, osvSrv.Client()),
		TrivyRunner: stubTrivyRunner{result: TrivyRunResult{Skipped: true}},
	})
	if err != nil {
		t.Fatalf("MatchSnapshots failed: %v", err)
	}
	if len(out.Upserts) != 0 {
		t.Fatalf("withdrawn advisory must not emit active match, got %+v", out.Upserts)
	}
	if out.RunStats.WithdrawnCount != 1 || out.RunStats.ResolvedCount != 1 || out.RunStats.StaleProjects != 1 {
		t.Fatalf("expected withdrawn=1 resolved=1 stale=1, got %+v", out.RunStats)
	}
	statusByID := map[string]VulnStatusTransition{}
	for _, tr := range out.Transitions {
		statusByID[tr.ID] = tr
	}
	if statusByID["ev-withdrawn"].Status != StatusWithdrawn || statusByID["ev-withdrawn"].ResolvedAt.IsZero() {
		t.Fatalf("expected ev-withdrawn marked withdrawn, got %+v", statusByID["ev-withdrawn"])
	}
	if statusByID["ev-resolved"].Status != StatusResolved || statusByID["ev-resolved"].ResolvedAt.IsZero() {
		t.Fatalf("expected ev-resolved marked resolved, got %+v", statusByID["ev-resolved"])
	}
}

func TestUnpinnedConstraintPotentialOnlyAndExcludedFromConfirmedCounts(t *testing.T) {
	osvSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/querybatch":
			var req osvBatchRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			if len(req.Queries) != 1 || req.Queries[0].Version != "" || req.Queries[0].Package.Ecosystem != "npm" {
				t.Errorf("expected unpinned package-level query without version, got %+v", req.Queries)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"results": []map[string]any{
					{"vulns": []map[string]string{{"id": "GHSA-overlap"}, {"id": "GHSA-old-fix"}}},
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/vulns/GHSA-overlap":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":      "GHSA-overlap",
				"aliases": []string{"CVE-2026-5555"},
				"summary": "Affects < 1.4.0 which overlaps ^1.0.0",
				"severity": []map[string]string{
					{"type": "CVSS_V3", "score": "9.8"},
				},
				"affected": []map[string]any{
					{
						"package": map[string]string{"name": "express", "ecosystem": "npm"},
						"ranges": []map[string]any{
							{"type": "SEMVER", "events": []map[string]string{{"introduced": "0"}, {"fixed": "1.4.0"}}},
						},
					},
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/vulns/GHSA-old-fix":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":      "GHSA-old-fix",
				"aliases": []string{"CVE-2020-0001"},
				"summary": "Fixed in 0.8.0 below ^1.0.0 lower bound",
				"affected": []map[string]any{
					{
						"package": map[string]string{"name": "express", "ecosystem": "npm"},
						"ranges": []map[string]any{
							{"type": "SEMVER", "events": []map[string]string{{"introduced": "0"}, {"fixed": "0.8.0"}}},
						},
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer osvSrv.Close()

	kevSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"catalogVersion":  "2026.12.03",
			"vulnerabilities": []map[string]string{{"cveID": "CVE-2026-5555"}},
		})
	}))
	defer kevSrv.Close()

	now := time.Date(2026, 12, 3, 3, 0, 0, 0, time.UTC)
	snap := models.SBOMSnapshot{Base: models.Base{ID: "snap-u", CreatedAt: now}, ProjectID: "proj-u", ScanID: "scan-u", IsLatest: true}
	comp := models.SBOMComponent{
		Base:              models.Base{ID: "comp-u"},
		SnapshotID:        "snap-u",
		ProjectID:         "proj-u",
		Ecosystem:         "npm",
		Name:              "express",
		Version:           "",
		VersionConstraint: "^1.0.0",
		UsageStatus:       "in_use",
		ManifestPath:      "package.json",
	}

	out, err := MatchSnapshots(context.Background(), MatchInput{
		Now:        now,
		Snapshots:  []models.SBOMSnapshot{snap},
		Components: []models.SBOMComponent{comp},
	}, FeedProviders{
		OSV:         NewOSVClient(osvSrv.URL, osvSrv.Client()),
		KEV:         NewKEVClient(kevSrv.URL, kevSrv.Client()),
		TrivyRunner: stubTrivyRunner{result: TrivyRunResult{Skipped: true}},
	})
	if err != nil {
		t.Fatalf("MatchSnapshots failed: %v", err)
	}
	if len(out.Upserts) != 1 {
		t.Fatalf("expected 1 overlapping unpinned advisory (excluding 0.8.0 fix), got %d: %+v", len(out.Upserts), out.Upserts)
	}
	u := out.Upserts[0]
	if u.MatchKind != MatchKindPotentialUnpinned || u.VersionKey != "range:^1.0.0" {
		t.Fatalf("expected potential_unpinned with range:^1.0.0, got kind=%s verKey=%s", u.MatchKind, u.VersionKey)
	}
	if u.PriorityTier != "info" || u.PriorityScore > 20 {
		t.Fatalf("expected potential_unpinned capped at <=20 info, got score=%v tier=%s", u.PriorityScore, u.PriorityTier)
	}
	if out.RunStats.ActiveConfirmedCount != 0 || out.RunStats.ProductionAffectedCount != 0 || out.RunStats.PotentialUnpinnedCount != 1 {
		t.Fatalf("unpinned leaked into confirmed/production counts: %+v", out.RunStats)
	}
	if len(out.Alertable) != 0 {
		t.Fatalf("potential_unpinned must never trigger alerts: %+v", out.Alertable)
	}
}

func TestPriorityFormulaAndEPSSBatching(t *testing.T) {
	// 1. in_use + KEV -> p0
	scoreP0, tierP0 := ComputePriority("high", true, 0.8, "in_use", MatchKindExactPinned, "2.0.1")
	if tierP0 != "p0" || scoreP0 != 32+25+12+12+3 {
		t.Fatalf("expected p0 score=84, got tier=%s score=%v", tierP0, scoreP0)
	}

	// 2. critical + dev_only -> capped <=20 & tier=info
	scoreDev, tierDev := ComputePriority("critical", true, 1.0, "dev_only", MatchKindExactPinned, "2.0.1")
	if tierDev != "info" || scoreDev != 20 {
		t.Fatalf("expected dev_only capped at 20/info, got tier=%s score=%v", tierDev, scoreDev)
	}

	// 3. high + transitive (not KEV) -> p1
	scoreP1, tierP1 := ComputePriority("high", false, 0.2, "transitive", MatchKindExactPinned, "")
	if tierP1 != "p1" || scoreP1 != 32+3+4 {
		t.Fatalf("expected p1 score=39, got tier=%s score=%v", tierP1, scoreP1)
	}

	// 4. medium + declared_unused -> p2
	scoreP2, tierP2 := ComputePriority("medium", false, 0.0, "declared_unused", MatchKindExactPinned, "1.1.0")
	if tierP2 != "p2" || scoreP2 != 18+4+3 {
		t.Fatalf("expected p2 score=25, got tier=%s score=%v", tierP2, scoreP2)
	}

	// 5. EPSS batching (>80 CVEs -> 2 HTTP requests)
	var batchRequests atomic.Int32
	epssSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		batchRequests.Add(1)
		cves := strings.Split(r.URL.Query().Get("cve"), ",")
		if len(cves) > epssBatchLimit {
			t.Errorf("EPSS batch exceeded %d: got %d", epssBatchLimit, len(cves))
		}
		var data []map[string]string
		for _, cve := range cves {
			if cve != "" {
				data = append(data, map[string]string{"cve": cve, "epss": "0.5000"})
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"version": "1.0", "score_date": "2026-12-03", "data": data})
	}))
	defer epssSrv.Close()

	cves := make([]string, 95)
	for i := range cves {
		cves[i] = fmt.Sprintf("CVE-2026-%04d", i+1)
	}
	res, err := NewEPSSClient(epssSrv.URL, epssSrv.Client()).FetchScores(context.Background(), cves)
	if err != nil {
		t.Fatalf("FetchScores failed: %v", err)
	}
	if batchRequests.Load() != 2 || len(res.Scores) != 95 || res.Scores["CVE-2026-0001"] != 0.5 {
		t.Fatalf("expected 2 EPSS batches and 95 scores, got batches=%d len=%d", batchRequests.Load(), len(res.Scores))
	}

	// 6. Delta digest notification aggregation
	notifs := BuildProjectDigestNotifications("run-123", "proj-abc", "Core Payment", []string{"user-owner", "user-sec"}, []models.SBOMComponentVuln{
		{ComponentName: "lodash", Version: "4.17.20", AdvisoryID: "CVE-2026-1111", Severity: "high", PriorityScore: 70},
		{ComponentName: "axios", Version: "1.6.0", AdvisoryID: "CVE-2026-2222", Severity: "critical", InKEV: true, Origin: OriginNewlyDisclosed, PriorityScore: 95},
	})
	if len(notifs) != 2 {
		t.Fatalf("expected 1 digest notification per recipient (2 total), got %d", len(notifs))
	}
	if notifs[0].SourceType != "sbom_vuln_digest" || notifs[0].SourceID != "run-123:proj-abc" || notifs[0].Link != "/sbom?project_id=proj-abc&vuln_filter=affected" {
		t.Fatalf("unexpected notification metadata: %+v", notifs[0])
	}
}
