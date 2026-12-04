package sbom

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/aicr/platform/internal/models"
	"gorm.io/gorm"
)

const (
	DefaultDepsDevAPIURL    = "https://api.deps.dev/v3alpha"
	DefaultNPMRegistryURL   = "https://registry.npmjs.org"
	DefaultPackagistBaseURL = "https://repo.packagist.org"

	depsDevBatchSize         = 180
	depsDevMaxPagesPerBatch  = 10
	registryFallbackCap      = 48
	registryFallbackWorkers  = 8
	maxLicenseCacheEntries   = 50000
	maxRegistryResponseBytes = 4 << 20
)

var pypiNormalizeRe = regexp.MustCompile(`[-_.]+`)

type cachedLicenseEntry struct {
	licenses []string
	source   string
}

// LicenseResolver resolves missing/UNKNOWN component licenses via authoritative
// public package metadata (deps.dev batch API + npm/Packagist fallback) with caching.
type LicenseResolver struct {
	HTTPClient       *http.Client
	DepsDevBaseURL   string
	NPMRegistryURL   string
	PackagistBaseURL string

	mu    sync.RWMutex
	cache map[string]cachedLicenseEntry
}

var (
	defaultLicenseResolverOnce sync.Once
	defaultLicenseResolverInst *LicenseResolver
)

func DepsDevAPIURL() string {
	if v := strings.TrimSpace(os.Getenv("SBOM_DEPS_DEV_API_URL")); v != "" {
		return strings.TrimRight(v, "/")
	}
	return DefaultDepsDevAPIURL
}

func NPMRegistryBaseURL() string {
	if v := strings.TrimSpace(os.Getenv("SBOM_NPM_REGISTRY_URL")); v != "" {
		return strings.TrimRight(v, "/")
	}
	return DefaultNPMRegistryURL
}

func PackagistBaseURL() string {
	if v := strings.TrimSpace(os.Getenv("SBOM_PACKAGIST_URL")); v != "" {
		return strings.TrimRight(v, "/")
	}
	return DefaultPackagistBaseURL
}

func isEndpointDisabled(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "off", "false", "0", "disabled", "none":
		return true
	}
	return false
}

func NewLicenseResolver(httpClient *http.Client) *LicenseResolver {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 15 * time.Second}
	}
	return &LicenseResolver{
		HTTPClient:       httpClient,
		DepsDevBaseURL:   DepsDevAPIURL(),
		NPMRegistryURL:   NPMRegistryBaseURL(),
		PackagistBaseURL: PackagistBaseURL(),
		cache:            make(map[string]cachedLicenseEntry),
	}
}

func DefaultLicenseResolver() *LicenseResolver {
	defaultLicenseResolverOnce.Do(func() {
		defaultLicenseResolverInst = NewLicenseResolver(nil)
	})
	return defaultLicenseResolverInst
}

// MapEcosystemToDepsDev maps AICR SBOM ecosystems to deps.dev v3 system names.
func MapEcosystemToDepsDev(ecosystem string) string {
	switch strings.ToLower(strings.TrimSpace(ecosystem)) {
	case "npm", "node", "nodejs":
		return "NPM"
	case "pypi", "pip", "python":
		return "PYPI"
	case "go", "golang", "gomod":
		return "GO"
	case "maven", "gradle", "java":
		return "MAVEN"
	case "cargo", "crates.io", "rust":
		return "CARGO"
	case "nuget", "dotnet", "csharp":
		return "NUGET"
	case "rubygems", "gem", "ruby":
		return "RUBYGEMS"
	default:
		return ""
	}
}

func normalizeDepsDevPackageName(system, name string) string {
	trimmed := strings.TrimSpace(name)
	switch system {
	case "NPM":
		return strings.ToLower(trimmed)
	case "PYPI":
		return pypiNormalizeRe.ReplaceAllString(strings.ToLower(trimmed), "-")
	default:
		return trimmed
	}
}

func licenseCacheKey(eco, name, version string) string {
	return strings.ToLower(strings.TrimSpace(eco)) + "\x00" + strings.ToLower(strings.TrimSpace(name)) + "\x00" + strings.TrimSpace(version)
}

func componentNeedsLicenseEnrichment(c models.SBOMComponent) bool {
	if strings.TrimSpace(c.Version) == "" || strings.TrimSpace(c.Name) == "" {
		return false
	}
	return MissingLicense(c.LicenseSPDX) && MissingLicense(c.LicenseRaw)
}

type depsDevVersionKey struct {
	System  string `json:"system"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

type depsDevVersionBatchReqItem struct {
	VersionKey depsDevVersionKey `json:"versionKey"`
}

type depsDevVersionBatchRequest struct {
	Requests  []depsDevVersionBatchReqItem `json:"requests"`
	PageToken string                       `json:"pageToken,omitempty"`
}

type depsDevLicenseDetail struct {
	License string `json:"license"`
	SPDX    string `json:"spdx"`
}

type depsDevVersionBatchResponse struct {
	Responses []struct {
		Request struct {
			VersionKey depsDevVersionKey `json:"versionKey"`
		} `json:"request"`
		Version *struct {
			Licenses       []string               `json:"licenses"`
			LicenseDetails []depsDevLicenseDetail `json:"licenseDetails"`
		} `json:"version"`
	} `json:"responses"`
	NextPageToken string `json:"nextPageToken"`
}

func extractDepsDevLicenses(details []depsDevLicenseDetail, fallback []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, d := range details {
		cand := strings.TrimSpace(d.SPDX)
		if cand == "" || strings.EqualFold(cand, "non-standard") || MissingLicense(cand) {
			cand = strings.TrimSpace(d.License)
		}
		if cand == "" || MissingLicense(cand) || strings.EqualFold(cand, "non-standard") {
			continue
		}
		if !seen[cand] {
			seen[cand] = true
			out = append(out, cand)
		}
	}
	if len(out) > 0 {
		return out
	}
	for _, raw := range fallback {
		cand := strings.TrimSpace(raw)
		if cand == "" || MissingLicense(cand) || strings.EqualFold(cand, "non-standard") {
			continue
		}
		if !seen[cand] {
			seen[cand] = true
			out = append(out, cand)
		}
	}
	return out
}

func (r *LicenseResolver) getCached(key string) (cachedLicenseEntry, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	v, ok := r.cache[key]
	return v, ok
}

func (r *LicenseResolver) putCached(key string, entry cachedLicenseEntry) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cache == nil {
		r.cache = make(map[string]cachedLicenseEntry)
	}
	if len(r.cache) >= maxLicenseCacheEntries {
		r.cache = make(map[string]cachedLicenseEntry, 1024)
	}
	r.cache[key] = entry
}

type pendingLicenseTarget struct {
	CacheKey  string
	Ecosystem string
	System    string
	OrigName  string
	QueryName string
	Version   string
}

// EnrichComponents populates missing/UNKNOWN licenses on `components` in-place
// using cached metadata, deps.dev batch lookup, and bounded npm/Packagist fallback.
// Returns the number of component slice elements updated with a non-UNKNOWN license.
func (r *LicenseResolver) EnrichComponents(ctx context.Context, components []models.SBOMComponent, policy Policy) int {
	if r == nil || len(components) == 0 {
		return 0
	}

	targetsByKey := make(map[string]pendingLicenseTarget)
	var targetOrder []string

	for i := range components {
		if !componentNeedsLicenseEnrichment(components[i]) {
			continue
		}
		ck := licenseCacheKey(components[i].Ecosystem, components[i].Name, components[i].Version)
		if _, exists := targetsByKey[ck]; exists {
			continue
		}
		if _, cached := r.getCached(ck); cached {
			continue
		}
		sys := MapEcosystemToDepsDev(components[i].Ecosystem)
		targetOrder = append(targetOrder, ck)
		targetsByKey[ck] = pendingLicenseTarget{
			CacheKey:  ck,
			Ecosystem: strings.ToLower(strings.TrimSpace(components[i].Ecosystem)),
			System:    sys,
			OrigName:  strings.TrimSpace(components[i].Name),
			QueryName: normalizeDepsDevPackageName(sys, components[i].Name),
			Version:   strings.TrimSpace(components[i].Version),
		}
	}

	// 1. Batch query deps.dev for all supported ecosystems.
	if len(targetOrder) > 0 && !isEndpointDisabled(r.DepsDevBaseURL) {
		var depsTargets []pendingLicenseTarget
		byDepsKey := make(map[string][]string, len(targetOrder))
		for _, ck := range targetOrder {
			t := targetsByKey[ck]
			if t.System == "" || t.QueryName == "" || t.Version == "" {
				continue
			}
			dk := t.System + "\x00" + strings.ToLower(t.QueryName) + "\x00" + t.Version
			if _, seen := byDepsKey[dk]; !seen {
				depsTargets = append(depsTargets, t)
			}
			byDepsKey[dk] = append(byDepsKey[dk], ck)
		}

		for start := 0; start < len(depsTargets); start += depsDevBatchSize {
			if ctx.Err() != nil {
				break
			}
			end := min(start+depsDevBatchSize, len(depsTargets))
			chunk := depsTargets[start:end]
			r.queryDepsDevChunk(ctx, chunk, byDepsKey)
		}
	}

	// 2. Bounded registry fallback for npm / composer items not resolved by deps.dev.
	var fallbackTargets []pendingLicenseTarget
	for _, ck := range targetOrder {
		if _, ok := r.getCached(ck); ok {
			continue
		}
		t := targetsByKey[ck]
		switch t.Ecosystem {
		case "npm", "node", "nodejs":
			if !isEndpointDisabled(r.NPMRegistryURL) {
				fallbackTargets = append(fallbackTargets, t)
			}
		case "composer", "packagist", "php":
			if !isEndpointDisabled(r.PackagistBaseURL) {
				fallbackTargets = append(fallbackTargets, t)
			}
		}
		if len(fallbackTargets) >= registryFallbackCap {
			break
		}
	}
	if len(fallbackTargets) > 0 && ctx.Err() == nil {
		r.runRegistryFallbacks(ctx, fallbackTargets)
	}

	// 3. Apply resolved licenses to component rows.
	updated := 0
	for i := range components {
		if !componentNeedsLicenseEnrichment(components[i]) {
			continue
		}
		ck := licenseCacheKey(components[i].Ecosystem, components[i].Name, components[i].Version)
		entry, ok := r.getCached(ck)
		if !ok || len(entry.licenses) == 0 {
			continue
		}
		raw, spdx, risk := policy.ClassifyList(entry.licenses)
		if MissingLicense(spdx) && MissingLicense(raw) {
			continue
		}
		components[i].LicenseRaw = raw
		components[i].LicenseSPDX = spdx
		components[i].LicenseRisk = risk
		components[i].LicenseSource = entry.source
		updated++
	}
	return updated
}

func (r *LicenseResolver) queryDepsDevChunk(ctx context.Context, chunk []pendingLicenseTarget, byDepsKey map[string][]string) {
	client := r.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	reqs := make([]depsDevVersionBatchReqItem, len(chunk))
	for i, t := range chunk {
		reqs[i] = depsDevVersionBatchReqItem{
			VersionKey: depsDevVersionKey{
				System:  t.System,
				Name:    t.QueryName,
				Version: t.Version,
			},
		}
	}

	endpoint := strings.TrimRight(r.DepsDevBaseURL, "/") + "/versionbatch"
	pageToken := ""
	for page := 0; page < depsDevMaxPagesPerBatch; page++ {
		reqCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		payload, err := json.Marshal(depsDevVersionBatchRequest{
			Requests:  reqs,
			PageToken: pageToken,
		})
		if err != nil {
			cancel()
			return
		}
		httpReq, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(payload))
		if err != nil {
			cancel()
			return
		}
		httpReq.Header.Set("Content-Type", "application/json")
		httpReq.Header.Set("Accept", "application/json")
		httpReq.Header.Set("User-Agent", "AICR-SBOMLicenseResolver/1.0")

		resp, err := client.Do(httpReq)
		if err != nil {
			cancel()
			return
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
		resp.Body.Close()
		cancel()
		if readErr != nil || resp.StatusCode != http.StatusOK {
			return
		}

		var parsed depsDevVersionBatchResponse
		if err := json.Unmarshal(body, &parsed); err != nil {
			return
		}
		for _, item := range parsed.Responses {
			if item.Version == nil {
				continue
			}
			lics := extractDepsDevLicenses(item.Version.LicenseDetails, item.Version.Licenses)
			if len(lics) == 0 {
				continue
			}
			dk := item.Request.VersionKey.System + "\x00" + strings.ToLower(strings.TrimSpace(item.Request.VersionKey.Name)) + "\x00" + strings.TrimSpace(item.Request.VersionKey.Version)
			for _, ck := range byDepsKey[dk] {
				r.putCached(ck, cachedLicenseEntry{
					licenses: lics,
					source:   "deps.dev",
				})
			}
		}

		if strings.TrimSpace(parsed.NextPageToken) == "" {
			break
		}
		pageToken = strings.TrimSpace(parsed.NextPageToken)
	}
}

func (r *LicenseResolver) runRegistryFallbacks(ctx context.Context, targets []pendingLicenseTarget) {
	fbCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	sem := make(chan struct{}, registryFallbackWorkers)
	var wg sync.WaitGroup
	for _, target := range targets {
		wg.Add(1)
		go func(t pendingLicenseTarget) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-fbCtx.Done():
				return
			}
			switch t.Ecosystem {
			case "npm", "node", "nodejs":
				if lics := r.fetchNPMLicense(fbCtx, t.OrigName, t.Version); len(lics) > 0 {
					r.putCached(t.CacheKey, cachedLicenseEntry{licenses: lics, source: "npm registry"})
				}
			case "composer", "packagist", "php":
				if lics := r.fetchPackagistLicense(fbCtx, t.OrigName, t.Version); len(lics) > 0 {
					r.putCached(t.CacheKey, cachedLicenseEntry{licenses: lics, source: "Packagist"})
				}
			}
		}(target)
	}
	wg.Wait()
}

func (r *LicenseResolver) fetchNPMLicense(ctx context.Context, name, version string) []string {
	escapedName := url.PathEscape(strings.TrimSpace(name))
	escapedVer := url.PathEscape(strings.TrimSpace(version))
	if escapedName == "" || escapedVer == "" {
		return nil
	}
	endpoint := strings.TrimRight(r.NPMRegistryURL, "/") + "/" + escapedName + "/" + escapedVer
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("Accept", "application/json")
	client := r.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 8 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxRegistryResponseBytes))
	resp.Body.Close()
	if readErr != nil || resp.StatusCode != http.StatusOK {
		return nil
	}
	var doc struct {
		License  any `json:"license"`
		Licenses any `json:"licenses"`
	}
	if json.Unmarshal(body, &doc) != nil {
		return nil
	}
	if lics := ParseFlexibleJSONLicenseField(doc.License); len(lics) > 0 {
		return lics
	}
	return ParseFlexibleJSONLicenseField(doc.Licenses)
}

func (r *LicenseResolver) fetchPackagistLicense(ctx context.Context, name, version string) []string {
	trimmedName := strings.ToLower(strings.TrimSpace(name))
	parts := strings.Split(trimmedName, "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return nil
	}
	endpoint := fmt.Sprintf("%s/p2/%s/%s.json", strings.TrimRight(r.PackagistBaseURL, "/"), url.PathEscape(parts[0]), url.PathEscape(parts[1]))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("Accept", "application/json")
	client := r.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 8 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxRegistryResponseBytes))
	resp.Body.Close()
	if readErr != nil || resp.StatusCode != http.StatusOK {
		return nil
	}
	var doc struct {
		Packages map[string][]struct {
			Version           string   `json:"version"`
			VersionNormalized string   `json:"version_normalized"`
			License           []string `json:"license"`
		} `json:"packages"`
	}
	if json.Unmarshal(body, &doc) != nil {
		return nil
	}
	want := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(version)), "v")
	for _, entries := range doc.Packages {
		for _, item := range entries {
			v1 := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(item.Version)), "v")
			v2 := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(item.VersionNormalized)), "v")
			if v1 == want || strings.HasPrefix(v2, want+".") || v2 == want {
				var out []string
				for _, l := range item.License {
					if trimmed := strings.TrimSpace(l); trimmed != "" && !MissingLicense(trimmed) {
						out = append(out, trimmed)
					}
				}
				if len(out) > 0 {
					return out
				}
			}
		}
	}
	return nil
}

// ParseFlexibleJSONLicenseField extracts license strings from npm/composer JSON
// fields which may be a string, {"type":"MIT"}, or an array of strings/objects.
func ParseFlexibleJSONLicenseField(v any) []string {
	if v == nil {
		return nil
	}
	switch val := v.(type) {
	case string:
		s := strings.TrimSpace(val)
		if s == "" || MissingLicense(s) {
			return nil
		}
		return []string{s}
	case map[string]any:
		for _, k := range []string{"type", "name", "spdx", "license"} {
			if raw, ok := val[k].(string); ok {
				if s := strings.TrimSpace(raw); s != "" && !MissingLicense(s) {
					return []string{s}
				}
			}
		}
	case []any:
		var out []string
		seen := map[string]bool{}
		for _, item := range val {
			for _, s := range ParseFlexibleJSONLicenseField(item) {
				if !seen[s] {
					seen[s] = true
					out = append(out, s)
				}
			}
		}
		return out
	}
	return nil
}

// BackfillSnapshotLicenses resolves missing/UNKNOWN licenses on existing persisted
// SBOMComponent rows for the given snapshotIDs and refreshes snapshot license counters.
func (r *LicenseResolver) BackfillSnapshotLicenses(ctx context.Context, db *gorm.DB, snapshotIDs []string) (int, error) {
	if r == nil || db == nil || len(snapshotIDs) == 0 {
		return 0, nil
	}
	policy, err := LoadPolicy(db.WithContext(ctx))
	if err != nil {
		return 0, err
	}

	var missingRows []models.SBOMComponent
	if err := db.WithContext(ctx).
		Where("snapshot_id IN ? AND deleted_at IS NULL AND version <> '' AND (license_spdx = '' OR UPPER(license_spdx) = 'UNKNOWN')", snapshotIDs).
		Find(&missingRows).Error; err != nil {
		return 0, err
	}
	if len(missingRows) == 0 {
		return 0, nil
	}

	enriched := r.EnrichComponents(ctx, missingRows, policy)
	if enriched == 0 {
		return 0, nil
	}

	// Group identical (license_raw, license_spdx, license_risk, license_source) updates to minimize SQL statements.
	type licenseTuple struct {
		raw, spdx, risk, source string
	}
	idsByTuple := make(map[licenseTuple][]string)
	touchedSnapshots := make(map[string]bool)

	for _, comp := range missingRows {
		if comp.ID == "" || (MissingLicense(comp.LicenseSPDX) && MissingLicense(comp.LicenseRaw)) {
			continue
		}
		tk := licenseTuple{
			raw:    comp.LicenseRaw,
			spdx:   comp.LicenseSPDX,
			risk:   comp.LicenseRisk,
			source: comp.LicenseSource,
		}
		idsByTuple[tk] = append(idsByTuple[tk], comp.ID)
		if comp.SnapshotID != "" {
			touchedSnapshots[comp.SnapshotID] = true
		}
	}

	tuples := make([]licenseTuple, 0, len(idsByTuple))
	for tk := range idsByTuple {
		tuples = append(tuples, tk)
	}
	sort.Slice(tuples, func(i, j int) bool {
		if tuples[i].spdx != tuples[j].spdx {
			return tuples[i].spdx < tuples[j].spdx
		}
		return tuples[i].raw < tuples[j].raw
	})

	now := time.Now()
	for _, tk := range tuples {
		ids := idsByTuple[tk]
		for start := 0; start < len(ids); start += 250 {
			end := min(start+250, len(ids))
			if err := db.WithContext(ctx).Model(&models.SBOMComponent{}).
				Where("id IN ?", ids[start:end]).
				Updates(map[string]any{
					"license_raw":    tk.raw,
					"license_spdx":   tk.spdx,
					"license_risk":   tk.risk,
					"license_source": tk.source,
					"updated_at":     now,
				}).Error; err != nil {
				return enriched, err
			}
		}
	}

	// Recompute high_risk_license_count and unknown_license_count on touched snapshots.
	for snapID := range touchedSnapshots {
		var counts struct {
			High    int `gorm:"column:high"`
			Unknown int `gorm:"column:unknown"`
		}
		if err := db.WithContext(ctx).Table("sbom_components").
			Where("snapshot_id = ? AND deleted_at IS NULL", snapID).
			Select(`COUNT(*) FILTER (WHERE license_risk = 'high') AS high, COUNT(*) FILTER (WHERE license_risk = 'unknown') AS unknown`).
			Scan(&counts).Error; err == nil {
			_ = db.WithContext(ctx).Model(&models.SBOMSnapshot{}).
				Where("id = ?", snapID).
				Updates(map[string]any{
					"high_risk_license_count": counts.High,
					"unknown_license_count":   counts.Unknown,
					"updated_at":              now,
				}).Error
		}
	}

	return enriched, nil
}
