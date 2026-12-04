package vulnmonitor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aicr/platform/internal/config"
	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/sandbox"
	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const (
	FeedNameTrivyDB = "trivy_db"
	FeedNameOSV     = "osv"
	FeedNameCISAKEV = "cisa_kev"
	FeedNameEPSS    = "epss"

	DefaultOSVAPIURL = "https://api.osv.dev/v1"
	DefaultKEVURL    = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	DefaultEPSSURL   = "https://api.first.org/data/v1/epss"

	osvBatchLimit        = 500
	osvDetailConcurrency = 20
	epssBatchLimit       = 80
	maxFeedResponseBytes = 32 << 20
)

func OSVBaseURL() string {
	if v := strings.TrimSpace(os.Getenv("VULN_FEED_OSV_API_URL")); v != "" {
		return strings.TrimRight(v, "/")
	}
	return DefaultOSVAPIURL
}

func KEVFeedURL() string {
	if v := strings.TrimSpace(os.Getenv("VULN_FEED_KEV_URL")); v != "" {
		return v
	}
	return DefaultKEVURL
}

func EPSSFeedURL() string {
	if v := strings.TrimSpace(os.Getenv("VULN_FEED_EPSS_URL")); v != "" {
		return strings.TrimRight(v, "/")
	}
	return DefaultEPSSURL
}

// DefaultFeedMetadata returns the canonical 4 feed definitions in display order.
func DefaultFeedMetadata() []models.VulnerabilityFeedStatus {
	return []models.VulnerabilityFeedStatus{
		{
			FeedName:    FeedNameTrivyDB,
			DisplayName: "Trivy Vulnerability DB",
			SourceURL:   "ghcr.io/aquasecurity/trivy-db",
		},
		{
			FeedName:    FeedNameOSV,
			DisplayName: "OSV.dev Advisory API",
			SourceURL:   OSVBaseURL(),
		},
		{
			FeedName:    FeedNameCISAKEV,
			DisplayName: "CISA Known Exploited Vulnerabilities",
			SourceURL:   KEVFeedURL(),
		},
		{
			FeedName:    FeedNameEPSS,
			DisplayName: "FIRST EPSS Exploit Prediction",
			SourceURL:   EPSSFeedURL(),
		},
	}
}

// MapEcosystemToOSV converts AICR SBOM ecosystem identifiers to OSV ecosystem names.
func MapEcosystemToOSV(ecosystem string) string {
	switch strings.ToLower(strings.TrimSpace(ecosystem)) {
	case "npm", "node", "nodejs":
		return "npm"
	case "pypi", "pip", "python":
		return "PyPI"
	case "go", "golang", "gomod":
		return "Go"
	case "maven", "gradle", "java":
		return "Maven"
	case "composer", "packagist", "php":
		return "Packagist"
	case "cargo", "crates.io", "rust":
		return "crates.io"
	case "rubygems", "gem", "ruby":
		return "RubyGems"
	case "nuget", "dotnet", "csharp":
		return "NuGet"
	default:
		return ""
	}
}

func buildFallbackPURL(ecosystem, name, version string) string {
	name = strings.TrimSpace(name)
	version = strings.TrimSpace(version)
	if name == "" || version == "" {
		return ""
	}
	var purlType string
	switch strings.ToLower(strings.TrimSpace(ecosystem)) {
	case "npm":
		purlType = "npm"
	case "pypi":
		purlType = "pypi"
	case "go":
		purlType = "golang"
	case "maven":
		purlType = "maven"
		name = strings.ReplaceAll(name, ":", "/")
	case "composer":
		purlType = "composer"
	case "cargo":
		purlType = "cargo"
	case "rubygems":
		purlType = "gem"
	case "nuget":
		purlType = "nuget"
	default:
		return ""
	}
	return fmt.Sprintf("pkg:%s/%s@%s", purlType, name, version)
}

type OSVQuery struct {
	Ecosystem string
	Name      string
	Version   string
	PURL      string
}

type OSVEvent struct {
	Introduced   string `json:"introduced,omitempty"`
	Fixed        string `json:"fixed,omitempty"`
	LastAffected string `json:"last_affected,omitempty"`
}

type OSVRange struct {
	Type   string     `json:"type"`
	Events []OSVEvent `json:"events"`
}

type OSVAffected struct {
	Package struct {
		Name      string `json:"name"`
		Ecosystem string `json:"ecosystem"`
		PURL      string `json:"purl"`
	} `json:"package"`
	Ranges           []OSVRange      `json:"ranges"`
	Versions         []string        `json:"versions"`
	DatabaseSpecific json.RawMessage `json:"database_specific"`
	EcosystemSpec    json.RawMessage `json:"ecosystem_specific"`
	Severity         []osvSeverity   `json:"severity"`
}

type osvSeverity struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}

type OSVVulnerability struct {
	ID          string
	Aliases     []string
	Summary     string
	Details     string
	Published   *time.Time
	Modified    *time.Time
	Withdrawn   *time.Time
	Severity    string
	CVSSScore   float64
	CWEIDs      []string
	Affected    []OSVAffected
	FixedVers   []string
	AffectedVer []string
}

type OSVClient struct {
	BaseURL    string
	HTTPClient *http.Client

	mu    sync.RWMutex
	cache map[string]*OSVVulnerability
}

func NewOSVClient(baseURL string, client *http.Client) *OSVClient {
	if strings.TrimSpace(baseURL) == "" {
		baseURL = OSVBaseURL()
	}
	if client == nil {
		client = &http.Client{Timeout: 45 * time.Second}
	}
	return &OSVClient{
		BaseURL:    strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		HTTPClient: client,
		cache:      make(map[string]*OSVVulnerability),
	}
}

func (c *OSVClient) CachedCount() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.cache)
}

type osvBatchRequest struct {
	Queries []osvSingleQuery `json:"queries"`
}

type osvSingleQuery struct {
	Version string          `json:"version,omitempty"`
	Package osvQueryPackage `json:"package"`
}

type osvQueryPackage struct {
	Name      string `json:"name,omitempty"`
	Ecosystem string `json:"ecosystem,omitempty"`
	PURL      string `json:"purl,omitempty"`
}

type osvBatchResponse struct {
	Results []struct {
		Vulns []struct {
			ID       string     `json:"id"`
			Modified *time.Time `json:"modified,omitempty"`
		} `json:"vulns"`
	} `json:"results"`
}

func buildOSVSingleQuery(q OSVQuery) (osvSingleQuery, bool) {
	purl := strings.TrimSpace(q.PURL)
	ver := strings.TrimSpace(q.Version)
	if ver != "" && purl != "" && strings.Contains(purl, "@") {
		return osvSingleQuery{
			Package: osvQueryPackage{PURL: purl},
		}, true
	}
	osvEco := MapEcosystemToOSV(q.Ecosystem)
	name := strings.TrimSpace(q.Name)
	if osvEco != "" && name != "" {
		return osvSingleQuery{
			Version: ver,
			Package: osvQueryPackage{
				Name:      name,
				Ecosystem: osvEco,
			},
		}, true
	}
	if purl != "" {
		if ver == "" {
			if at := strings.Index(purl, "@"); at > 0 {
				purl = purl[:at]
			}
		}
		return osvSingleQuery{
			Version: ver,
			Package: osvQueryPackage{PURL: purl},
		}, true
	}
	return osvSingleQuery{}, false
}

// QueryBatch queries OSV /querybatch in chunks of up to 500 and hydrates unique
// vulnerability details via GET /vulns/{id} with bounded concurrency 8.
func (c *OSVClient) QueryBatch(ctx context.Context, queries []OSVQuery) ([][]*OSVVulnerability, error) {
	out := make([][]*OSVVulnerability, len(queries))
	if len(queries) == 0 {
		return out, nil
	}

	type indexedQuery struct {
		origIdx int
		payload osvSingleQuery
	}
	valid := make([]indexedQuery, 0, len(queries))
	for i, q := range queries {
		if sq, ok := buildOSVSingleQuery(q); ok {
			valid = append(valid, indexedQuery{origIdx: i, payload: sq})
		}
	}
	if len(valid) == 0 {
		return out, nil
	}

	rawIDsByOrig := make(map[int][]string, len(valid))
	uniqueIDs := make(map[string]struct{})

	for start := 0; start < len(valid); start += osvBatchLimit {
		end := start + osvBatchLimit
		if end > len(valid) {
			end = len(valid)
		}
		chunk := valid[start:end]
		reqPayload := osvBatchRequest{Queries: make([]osvSingleQuery, len(chunk))}
		for i, item := range chunk {
			reqPayload.Queries[i] = item.payload
		}
		body, err := json.Marshal(reqPayload)
		if err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/querybatch", bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", "AICR-VulnMonitor/1.0")

		resp, err := c.HTTPClient.Do(req)
		if err != nil {
			return nil, fmt.Errorf("osv querybatch request failed: %w", err)
		}
		respBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, maxFeedResponseBytes))
		resp.Body.Close()
		if readErr != nil {
			return nil, fmt.Errorf("osv querybatch read failed: %w", readErr)
		}
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("osv querybatch returned HTTP %d: %s", resp.StatusCode, truncateText(string(respBytes), 240))
		}
		var parsed osvBatchResponse
		if err := json.Unmarshal(respBytes, &parsed); err != nil {
			return nil, fmt.Errorf("osv querybatch decode failed: %w", err)
		}
		for i := 0; i < len(chunk) && i < len(parsed.Results); i++ {
			origIdx := chunk[i].origIdx
			for _, v := range parsed.Results[i].Vulns {
				id := strings.TrimSpace(v.ID)
				if id == "" {
					continue
				}
				rawIDsByOrig[origIdx] = append(rawIDsByOrig[origIdx], id)
				uniqueIDs[id] = struct{}{}
			}
		}
	}

	if len(uniqueIDs) == 0 {
		return out, nil
	}

	toFetch := make([]string, 0, len(uniqueIDs))
	c.mu.RLock()
	for id := range uniqueIDs {
		if _, ok := c.cache[id]; !ok {
			toFetch = append(toFetch, id)
		}
	}
	c.mu.RUnlock()
	sort.Strings(toFetch)

	if len(toFetch) > 0 {
		sem := make(chan struct{}, osvDetailConcurrency)
		var wg sync.WaitGroup
		var errMu sync.Mutex
		var firstErr error

		for _, vulnID := range toFetch {
			wg.Add(1)
			go func(id string) {
				defer wg.Done()
				select {
				case sem <- struct{}{}:
					defer func() { <-sem }()
				case <-ctx.Done():
					errMu.Lock()
					if firstErr == nil {
						firstErr = ctx.Err()
					}
					errMu.Unlock()
					return
				}
				detail, err := c.fetchVulnDetail(ctx, id)
				if err != nil {
					errMu.Lock()
					if firstErr == nil {
						firstErr = err
					}
					errMu.Unlock()
					return
				}
				c.mu.Lock()
				c.cache[id] = detail
				c.mu.Unlock()
			}(vulnID)
		}
		wg.Wait()
		if firstErr != nil {
			return nil, firstErr
		}
	}

	c.mu.RLock()
	for origIdx, ids := range rawIDsByOrig {
		seen := make(map[string]bool, len(ids))
		for _, id := range ids {
			if seen[id] {
				continue
			}
			seen[id] = true
			if detail, ok := c.cache[id]; ok && detail != nil {
				out[origIdx] = append(out[origIdx], detail)
			}
		}
	}
	c.mu.RUnlock()

	return out, nil
}

// Ping verifies OSV endpoint reachability when there are zero components to query.
func (c *OSVClient) Ping(ctx context.Context) error {
	payload := osvBatchRequest{
		Queries: []osvSingleQuery{
			{
				Version: "0.0.0-aicr-healthcheck",
				Package: osvQueryPackage{Name: "aicr-healthcheck-noop", Ecosystem: "npm"},
			},
		},
	}
	body, _ := json.Marshal(payload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/querybatch", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "AICR-VulnMonitor/1.0")
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return fmt.Errorf("osv ping failed: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxFeedResponseBytes))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("osv ping returned HTTP %d", resp.StatusCode)
	}
	return nil
}

type osvRawVuln struct {
	ID               string          `json:"id"`
	Summary          string          `json:"summary"`
	Details          string          `json:"details"`
	Aliases          []string        `json:"aliases"`
	Published        *time.Time      `json:"published"`
	Modified         *time.Time      `json:"modified"`
	Withdrawn        *time.Time      `json:"withdrawn"`
	Severity         []osvSeverity   `json:"severity"`
	DatabaseSpecific json.RawMessage `json:"database_specific"`
	Affected         []OSVAffected   `json:"affected"`
}

func (c *OSVClient) fetchVulnDetail(ctx context.Context, id string) (*OSVVulnerability, error) {
	endpoint := c.BaseURL + "/vulns/" + url.PathEscape(id)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "AICR-VulnMonitor/1.0")
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("osv get vuln %s failed: %w", id, err)
	}
	respBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, maxFeedResponseBytes))
	resp.Body.Close()
	if readErr != nil {
		return nil, fmt.Errorf("osv read vuln %s failed: %w", id, readErr)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("osv get vuln %s returned HTTP %d: %s", id, resp.StatusCode, truncateText(string(respBytes), 240))
	}
	var raw osvRawVuln
	if err := json.Unmarshal(respBytes, &raw); err != nil {
		return nil, fmt.Errorf("osv decode vuln %s failed: %w", id, err)
	}
	return parseOSVRawVuln(raw), nil
}

func parseOSVRawVuln(raw osvRawVuln) *OSVVulnerability {
	vulnID := strings.TrimSpace(raw.ID)
	aliases := make([]string, 0, len(raw.Aliases))
	seenAlias := map[string]bool{strings.ToUpper(vulnID): true}
	for _, a := range raw.Aliases {
		trimmed := strings.TrimSpace(a)
		if trimmed == "" {
			continue
		}
		upper := strings.ToUpper(trimmed)
		if seenAlias[upper] {
			continue
		}
		seenAlias[upper] = true
		aliases = append(aliases, trimmed)
	}

	var allSeverities []osvSeverity
	allSeverities = append(allSeverities, raw.Severity...)
	var dbSeverities []string
	var cweList []string
	seenCWE := map[string]bool{}
	addCWEs := func(items []string) {
		for _, item := range items {
			v := strings.TrimSpace(item)
			if v != "" && !seenCWE[v] {
				seenCWE[v] = true
				cweList = append(cweList, v)
			}
		}
	}

	if sev, cwes := parseOSVSpecificBlock(raw.DatabaseSpecific); sev != "" || len(cwes) > 0 {
		if sev != "" {
			dbSeverities = append(dbSeverities, sev)
		}
		addCWEs(cwes)
	}

	fixedSet := map[string]bool{}
	var fixedVers []string
	affectedVerSet := map[string]bool{}
	var affectedVers []string

	for _, aff := range raw.Affected {
		allSeverities = append(allSeverities, aff.Severity...)
		if sev, cwes := parseOSVSpecificBlock(aff.DatabaseSpecific); sev != "" || len(cwes) > 0 {
			if sev != "" {
				dbSeverities = append(dbSeverities, sev)
			}
			addCWEs(cwes)
		}
		if sev, cwes := parseOSVSpecificBlock(aff.EcosystemSpec); sev != "" || len(cwes) > 0 {
			if sev != "" {
				dbSeverities = append(dbSeverities, sev)
			}
			addCWEs(cwes)
		}
		for _, r := range aff.Ranges {
			for _, ev := range r.Events {
				if fv := strings.TrimSpace(ev.Fixed); fv != "" && !fixedSet[fv] {
					fixedSet[fv] = true
					fixedVers = append(fixedVers, fv)
				}
			}
		}
		for _, av := range aff.Versions {
			if trimmed := strings.TrimSpace(av); trimmed != "" && !affectedVerSet[trimmed] {
				affectedVerSet[trimmed] = true
				affectedVers = append(affectedVers, trimmed)
			}
		}
	}

	cvssScore, sevLabel := resolveOSVSeverity(allSeverities, dbSeverities)

	return &OSVVulnerability{
		ID:          vulnID,
		Aliases:     aliases,
		Summary:     strings.TrimSpace(raw.Summary),
		Details:     strings.TrimSpace(raw.Details),
		Published:   raw.Published,
		Modified:    raw.Modified,
		Withdrawn:   raw.Withdrawn,
		Severity:    sevLabel,
		CVSSScore:   cvssScore,
		CWEIDs:      cweList,
		Affected:    raw.Affected,
		FixedVers:   fixedVers,
		AffectedVer: affectedVers,
	}
}

func parseOSVSpecificBlock(raw json.RawMessage) (string, []string) {
	if len(raw) == 0 {
		return "", nil
	}
	var block struct {
		Severity string   `json:"severity"`
		CWEIDs   []string `json:"cwe_ids"`
	}
	if json.Unmarshal(raw, &block) != nil {
		return "", nil
	}
	return strings.TrimSpace(block.Severity), block.CWEIDs
}

func resolveOSVSeverity(entries []osvSeverity, labels []string) (float64, string) {
	var bestScore float64
	var bestSev string
	for _, entry := range entries {
		score, sev := parseScoreOrVector(entry.Score)
		if score > bestScore {
			bestScore = score
		}
		if SeverityRank(sev) > SeverityRank(bestSev) {
			bestSev = sev
		}
	}
	if bestScore > 0 {
		fromScore := SeverityFromCVSS(bestScore)
		if SeverityRank(fromScore) > SeverityRank(bestSev) {
			bestSev = fromScore
		}
	}
	for _, label := range labels {
		norm := NormalizeSeverityLabel(label)
		if SeverityRank(norm) > SeverityRank(bestSev) {
			bestSev = norm
		}
	}
	if bestSev == "" {
		bestSev = "medium"
	}
	return bestScore, bestSev
}

// SeverityFromCVSS maps CVSS v3/v4 numeric score to normalized severity.
func SeverityFromCVSS(score float64) string {
	switch {
	case score >= 9.0:
		return "critical"
	case score >= 7.0:
		return "high"
	case score >= 4.0:
		return "medium"
	case score > 0:
		return "low"
	default:
		return ""
	}
}

// NormalizeSeverityLabel normalizes advisory severity strings to critical/high/medium/low.
func NormalizeSeverityLabel(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "critical":
		return "critical"
	case "high":
		return "high"
	case "moderate", "medium":
		return "medium"
	case "low", "negligible", "info", "informational":
		return "low"
	default:
		return ""
	}
}

func SeverityRank(severity string) int {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "critical":
		return 5
	case "high":
		return 4
	case "medium":
		return 3
	case "low":
		return 2
	case "info":
		return 1
	default:
		return 0
	}
}

func parseScoreOrVector(raw string) (float64, string) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0, ""
	}
	if val, err := strconv.ParseFloat(trimmed, 64); err == nil && val >= 0 && val <= 10 {
		return val, SeverityFromCVSS(val)
	}
	upper := strings.ToUpper(trimmed)
	if strings.HasPrefix(upper, "CVSS:3.") {
		if score, ok := computeCVSSv3BaseScore(upper); ok {
			return score, SeverityFromCVSS(score)
		}
	}
	if strings.HasPrefix(upper, "CVSS:4.") {
		score, sev := estimateCVSSv4Severity(upper)
		return score, sev
	}
	return 0, NormalizeSeverityLabel(trimmed)
}

// computeCVSSv3BaseScore implements the standard FIRST CVSS v3.0 / v3.1 base score formula.
func computeCVSSv3BaseScore(vector string) (float64, bool) {
	metrics := map[string]string{}
	for _, part := range strings.Split(vector, "/") {
		if k, v, ok := strings.Cut(part, ":"); ok {
			metrics[k] = v
		}
	}
	avMap := map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
	acMap := map[string]float64{"L": 0.77, "H": 0.44}
	uiMap := map[string]float64{"N": 0.85, "R": 0.62}
	ciaMap := map[string]float64{"H": 0.56, "L": 0.22, "N": 0.0}

	av, ok1 := avMap[metrics["AV"]]
	ac, ok2 := acMap[metrics["AC"]]
	ui, ok3 := uiMap[metrics["UI"]]
	scope := metrics["S"]
	cVal, ok4 := ciaMap[metrics["C"]]
	iVal, ok5 := ciaMap[metrics["I"]]
	aVal, ok6 := ciaMap[metrics["A"]]
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6 || (scope != "U" && scope != "C") {
		return 0, false
	}

	var pr float64
	switch metrics["PR"] {
	case "N":
		pr = 0.85
	case "L":
		if scope == "C" {
			pr = 0.68
		} else {
			pr = 0.62
		}
	case "H":
		if scope == "C" {
			pr = 0.50
		} else {
			pr = 0.27
		}
	default:
		return 0, false
	}

	iss := 1.0 - ((1.0 - cVal) * (1.0 - iVal) * (1.0 - aVal))
	if iss <= 0 {
		return 0, true
	}
	var impact float64
	if scope == "U" {
		impact = 6.42 * iss
	} else {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	}
	if impact <= 0 {
		return 0, true
	}
	exploitability := 8.22 * av * ac * pr * ui
	var base float64
	if scope == "U" {
		base = math.Min(impact+exploitability, 10.0)
	} else {
		base = math.Min(1.08*(impact+exploitability), 10.0)
	}
	// CVSS roundup to 1 decimal place.
	intInput := math.Round(base * 100000.0)
	if int64(intInput)%10000 == 0 {
		return intInput / 100000.0, true
	}
	return (math.Floor(intInput/10000.0) + 1.0) / 10.0, true
}

func estimateCVSSv4Severity(vector string) (float64, string) {
	metrics := map[string]string{}
	for _, part := range strings.Split(vector, "/") {
		if k, v, ok := strings.Cut(part, ":"); ok {
			metrics[k] = v
		}
	}
	highImpact := metrics["VC"] == "H" || metrics["VI"] == "H" || metrics["VA"] == "H"
	subHigh := metrics["SC"] == "H" || metrics["SI"] == "H" || metrics["SA"] == "H"
	easyAttack := metrics["AV"] == "N" && metrics["AC"] == "L" && metrics["AT"] == "N" && metrics["PR"] == "N" && metrics["UI"] == "N"
	switch {
	case highImpact && easyAttack:
		if subHigh {
			return 9.8, "critical"
		}
		return 9.3, "critical"
	case highImpact:
		return 7.8, "high"
	case metrics["VC"] == "L" || metrics["VI"] == "L" || metrics["VA"] == "L":
		return 5.3, "medium"
	default:
		return 3.1, "low"
	}
}

// KEVCatalog holds parsed CISA Known Exploited Vulnerabilities metadata and CVE set.
type KEVCatalog struct {
	CatalogVersion string
	DateReleased   string
	CVEs           map[string]bool
}

type KEVClient struct {
	URL        string
	HTTPClient *http.Client
}

func NewKEVClient(feedURL string, client *http.Client) *KEVClient {
	if strings.TrimSpace(feedURL) == "" {
		feedURL = KEVFeedURL()
	}
	if client == nil {
		client = &http.Client{Timeout: 45 * time.Second}
	}
	return &KEVClient{
		URL:        strings.TrimSpace(feedURL),
		HTTPClient: client,
	}
}

func (c *KEVClient) FetchCatalog(ctx context.Context) (*KEVCatalog, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.URL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "AICR-VulnMonitor/1.0")
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("cisa kev fetch failed: %w", err)
	}
	respBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, maxFeedResponseBytes))
	resp.Body.Close()
	if readErr != nil {
		return nil, fmt.Errorf("cisa kev read failed: %w", readErr)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("cisa kev returned HTTP %d: %s", resp.StatusCode, truncateText(string(respBytes), 240))
	}
	var payload struct {
		CatalogVersion  string `json:"catalogVersion"`
		DateReleased    string `json:"dateReleased"`
		Vulnerabilities []struct {
			CVEID string `json:"cveID"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(respBytes, &payload); err != nil {
		return nil, fmt.Errorf("cisa kev decode failed: %w", err)
	}
	cves := make(map[string]bool, len(payload.Vulnerabilities))
	for _, item := range payload.Vulnerabilities {
		if id := strings.ToUpper(strings.TrimSpace(item.CVEID)); id != "" {
			cves[id] = true
		}
	}
	return &KEVCatalog{
		CatalogVersion: strings.TrimSpace(payload.CatalogVersion),
		DateReleased:   strings.TrimSpace(payload.DateReleased),
		CVEs:           cves,
	}, nil
}

// EPSSResult holds FIRST.org EPSS probability scores (0..1) keyed by uppercase CVE ID.
type EPSSResult struct {
	FeedVersion string
	Total       int
	Scores      map[string]float64
}

type EPSSClient struct {
	BaseURL    string
	HTTPClient *http.Client
}

func NewEPSSClient(baseURL string, client *http.Client) *EPSSClient {
	if strings.TrimSpace(baseURL) == "" {
		baseURL = EPSSFeedURL()
	}
	if client == nil {
		client = &http.Client{Timeout: 45 * time.Second}
	}
	return &EPSSClient{
		BaseURL:    strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		HTTPClient: client,
	}
}

func (c *EPSSClient) FetchScores(ctx context.Context, cves []string) (*EPSSResult, error) {
	seen := make(map[string]bool, len(cves))
	normalized := make([]string, 0, len(cves))
	for _, raw := range cves {
		upper := strings.ToUpper(strings.TrimSpace(raw))
		if !strings.HasPrefix(upper, "CVE-") || seen[upper] {
			continue
		}
		seen[upper] = true
		normalized = append(normalized, upper)
	}
	sort.Strings(normalized)

	res := &EPSSResult{Scores: make(map[string]float64, len(normalized))}
	if len(normalized) == 0 {
		return res, nil
	}

	for start := 0; start < len(normalized); start += epssBatchLimit {
		end := start + epssBatchLimit
		if end > len(normalized) {
			end = len(normalized)
		}
		batch := normalized[start:end]
		u, err := url.Parse(c.BaseURL)
		if err != nil {
			return nil, err
		}
		q := u.Query()
		q.Set("cve", strings.Join(batch, ","))
		u.RawQuery = q.Encode()

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", "AICR-VulnMonitor/1.0")
		resp, err := c.HTTPClient.Do(req)
		if err != nil {
			return nil, fmt.Errorf("epss fetch failed: %w", err)
		}
		respBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, maxFeedResponseBytes))
		resp.Body.Close()
		if readErr != nil {
			return nil, fmt.Errorf("epss read failed: %w", readErr)
		}
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("epss returned HTTP %d: %s", resp.StatusCode, truncateText(string(respBytes), 240))
		}
		var payload struct {
			Version   string `json:"version"`
			ScoreDate string `json:"score_date"`
			Total     int    `json:"total"`
			Data      []struct {
				CVE  string          `json:"cve"`
				EPSS json.RawMessage `json:"epss"`
				Date string          `json:"date"`
			} `json:"data"`
		}
		if err := json.Unmarshal(respBytes, &payload); err != nil {
			return nil, fmt.Errorf("epss decode failed: %w", err)
		}
		if payload.Total > res.Total {
			res.Total = payload.Total
		}
		if res.FeedVersion == "" {
			res.FeedVersion = firstNonEmpty(payload.ScoreDate, payload.Version)
		}
		for _, item := range payload.Data {
			cve := strings.ToUpper(strings.TrimSpace(item.CVE))
			if cve == "" {
				continue
			}
			if res.FeedVersion == "" && strings.TrimSpace(item.Date) != "" {
				res.FeedVersion = strings.TrimSpace(item.Date)
			}
			score, ok := parseJSONFloat(item.EPSS)
			if ok {
				res.Scores[cve] = score
			}
		}
	}
	return res, nil
}

func (c *EPSSClient) Ping(ctx context.Context) (*EPSSResult, error) {
	u, err := url.Parse(c.BaseURL)
	if err != nil {
		return nil, err
	}
	q := u.Query()
	q.Set("limit", "1")
	u.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "AICR-VulnMonitor/1.0")
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("epss ping failed: %w", err)
	}
	respBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, maxFeedResponseBytes))
	resp.Body.Close()
	if readErr != nil {
		return nil, fmt.Errorf("epss ping read failed: %w", readErr)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("epss ping returned HTTP %d", resp.StatusCode)
	}
	var payload struct {
		Version   string `json:"version"`
		ScoreDate string `json:"score_date"`
		Total     int    `json:"total"`
	}
	_ = json.Unmarshal(respBytes, &payload)
	return &EPSSResult{
		FeedVersion: firstNonEmpty(payload.ScoreDate, payload.Version),
		Total:       payload.Total,
		Scores:      map[string]float64{},
	}, nil
}

func parseJSONFloat(raw json.RawMessage) (float64, bool) {
	trimmed := strings.Trim(strings.TrimSpace(string(raw)), `"`)
	if trimmed == "" || trimmed == "null" {
		return 0, false
	}
	val, err := strconv.ParseFloat(trimmed, 64)
	if err != nil {
		return 0, false
	}
	return val, true
}

// PinnedComponent identifies one globally deduplicated pinned dependency for batch scanning.
type PinnedComponent struct {
	BOMRef    string
	Ecosystem string
	Name      string
	Version   string
	PURL      string
}

type TrivyVulnMatch struct {
	VulnerabilityID  string
	Aliases          []string
	BOMRef           string
	PURL             string
	PkgName          string
	InstalledVersion string
	FixedVersion     string
	Title            string
	Description      string
	Severity         string
	CVSSScore        float64
	CWEIDs           []string
	PublishedAt      *time.Time
}

type TrivyRunResult struct {
	Skipped     bool
	FeedVersion string
	LastAttempt *time.Time
	LastSuccess *time.Time
	LastError   string
	Matches     []TrivyVulnMatch
}

// TrivySBOMRunner executes offline Trivy SBOM vulnerability matching over a deduplicated component BOM.
type TrivySBOMRunner interface {
	RunSBOM(ctx context.Context, components []PinnedComponent) (TrivyRunResult, error)
}

type DefaultTrivySBOMRunner struct{}

func isSandboxAvailable() bool {
	if config.Config == nil || !config.Config.SandboxEnabled {
		return false
	}
	return sandbox.DefaultManager().IsAvailable()
}

func (DefaultTrivySBOMRunner) RunSBOM(ctx context.Context, components []PinnedComponent) (TrivyRunResult, error) {
	dbStatus := sandbox.DefaultMaintenanceManager().TrivyDBStatus()
	res := TrivyRunResult{
		FeedVersion: firstNonEmpty(dbStatus.UpdatedAt, dbStatus.DownloadedAt),
		LastAttempt: dbStatus.LastAttempt,
		LastSuccess: dbStatus.LastSuccess,
		LastError:   dbStatus.Error,
	}
	if res.LastSuccess == nil && strings.TrimSpace(dbStatus.DownloadedAt) != "" {
		if ts, err := time.Parse(time.RFC3339, strings.TrimSpace(dbStatus.DownloadedAt)); err == nil {
			res.LastSuccess = &ts
		}
	}
	if !isSandboxAvailable() {
		res.Skipped = true
		return res, nil
	}
	if len(components) == 0 {
		now := time.Now()
		res.LastAttempt = &now
		if res.LastSuccess == nil && res.LastError == "" {
			res.LastSuccess = &now
		}
		return res, nil
	}

	workspaceRoot := os.TempDir()
	if config.Config != nil && strings.TrimSpace(config.Config.SandboxWorkspaceRoot) != "" {
		workspaceRoot = strings.TrimSpace(config.Config.SandboxWorkspaceRoot)
		_ = os.MkdirAll(workspaceRoot, 0o755)
	}
	tempDir, err := os.MkdirTemp(workspaceRoot, "aicr-vuln-sbom-*")
	if err != nil {
		return res, fmt.Errorf("create trivy sbom temp dir: %w", err)
	}
	defer os.RemoveAll(tempDir)
	_ = os.Chmod(tempDir, 0o755)

	bomBytes, err := buildMinimalCycloneDX(components)
	if err != nil {
		return res, err
	}
	bomPath := filepath.Join(tempDir, "bom.cdx.json")
	if err := os.WriteFile(bomPath, bomBytes, 0o644); err != nil {
		return res, fmt.Errorf("write trivy bom.cdx.json: %w", err)
	}

	now := time.Now()
	res.LastAttempt = &now
	execRes := sandbox.DefaultManager().ExecuteToolArgs(
		ctx, "trivy", tempDir, nil, 180, "none",
		"sbom", "--quiet", "--cache-dir", "/opt/trivy-cache",
		"--skip-db-update", "--skip-java-db-update", "--skip-check-update",
		"--offline-scan", "--format", "json", "bom.cdx.json",
	)
	if !execRes.Success {
		errMsg := fmt.Sprintf("trivy sbom exited %d: %s", execRes.ExitCode, truncateText(firstNonEmpty(execRes.Stderr, execRes.Stdout, execRes.Error), 300))
		res.LastError = errMsg
		return res, errors.New(errMsg)
	}

	matches, parseErr := parseTrivySBOMJSON(execRes.Stdout)
	if parseErr != nil {
		res.LastError = parseErr.Error()
		return res, parseErr
	}
	if res.LastSuccess == nil {
		res.LastSuccess = &now
	}
	res.LastError = ""
	res.Matches = matches
	return res, nil
}

func buildMinimalCycloneDX(components []PinnedComponent) ([]byte, error) {
	cdxComponents := make([]map[string]any, 0, len(components))
	for i, comp := range components {
		ref := comp.BOMRef
		if ref == "" {
			ref = fmt.Sprintf("comp-%d", i)
		}
		purl := strings.TrimSpace(comp.PURL)
		if purl == "" || !strings.Contains(purl, "@") {
			if fallback := buildFallbackPURL(comp.Ecosystem, comp.Name, comp.Version); fallback != "" {
				purl = fallback
			}
		}
		entry := map[string]any{
			"type":    "library",
			"bom-ref": ref,
			"name":    comp.Name,
			"version": comp.Version,
		}
		if purl != "" {
			entry["purl"] = purl
		}
		cdxComponents = append(cdxComponents, entry)
	}
	doc := map[string]any{
		"bomFormat":    "CycloneDX",
		"specVersion":  "1.5",
		"version":      1,
		"serialNumber": "urn:uuid:" + uuid.NewString(),
		"metadata": map[string]any{
			"timestamp": time.Now().UTC().Format(time.RFC3339),
			"component": map[string]string{
				"type":    "application",
				"name":    "aicr-global-sbom-rematch",
				"version": "1.0.0",
			},
		},
		"components": cdxComponents,
	}
	return json.Marshal(doc)
}

func parseTrivySBOMJSON(stdout string) ([]TrivyVulnMatch, error) {
	trimmed := strings.TrimSpace(stdout)
	if trimmed == "" {
		return nil, nil
	}
	jsonStart := strings.Index(trimmed, "{")
	if jsonStart < 0 {
		return nil, errors.New("trivy sbom produced non-JSON output")
	}
	var report struct {
		Results []struct {
			Vulnerabilities []struct {
				VulnerabilityID  string     `json:"VulnerabilityID"`
				VendorIDs        []string   `json:"VendorIDs"`
				PkgID            string     `json:"PkgID"`
				PkgRef           string     `json:"PkgRef"`
				PkgName          string     `json:"PkgName"`
				InstalledVersion string     `json:"InstalledVersion"`
				FixedVersion     string     `json:"FixedVersion"`
				Title            string     `json:"Title"`
				Description      string     `json:"Description"`
				Severity         string     `json:"Severity"`
				CweIDs           []string   `json:"CweIDs"`
				PublishedDate    *time.Time `json:"PublishedDate"`
				PkgIdentifier    struct {
					PURL   string `json:"PURL"`
					BOMRef string `json:"BOMRef"`
				} `json:"PkgIdentifier"`
				CVSS map[string]struct {
					V3Score  float64 `json:"V3Score"`
					V2Score  float64 `json:"V2Score"`
					V3Vector string  `json:"V3Vector"`
				} `json:"CVSS"`
			} `json:"Vulnerabilities"`
		} `json:"Results"`
	}
	if err := json.Unmarshal([]byte(trimmed[jsonStart:]), &report); err != nil {
		return nil, fmt.Errorf("parse trivy sbom json: %w", err)
	}
	var matches []TrivyVulnMatch
	for _, r := range report.Results {
		for _, v := range r.Vulnerabilities {
			id := strings.TrimSpace(v.VulnerabilityID)
			if id == "" {
				continue
			}
			var maxCVSS float64
			for _, entry := range v.CVSS {
				if entry.V3Score > maxCVSS {
					maxCVSS = entry.V3Score
				} else if entry.V3Score == 0 && entry.V3Vector != "" {
					if s, _ := parseScoreOrVector(entry.V3Vector); s > maxCVSS {
						maxCVSS = s
					}
				} else if maxCVSS == 0 && entry.V2Score > maxCVSS {
					maxCVSS = entry.V2Score
				}
			}
			sev := NormalizeSeverityLabel(v.Severity)
			if sev == "" && maxCVSS > 0 {
				sev = SeverityFromCVSS(maxCVSS)
			}
			if sev == "" {
				sev = "medium"
			}
			matches = append(matches, TrivyVulnMatch{
				VulnerabilityID:  id,
				Aliases:          v.VendorIDs,
				BOMRef:           firstNonEmpty(v.PkgIdentifier.BOMRef, v.PkgRef),
				PURL:             strings.TrimSpace(v.PkgIdentifier.PURL),
				PkgName:          strings.TrimSpace(v.PkgName),
				InstalledVersion: strings.TrimSpace(v.InstalledVersion),
				FixedVersion:     strings.TrimSpace(v.FixedVersion),
				Title:            strings.TrimSpace(v.Title),
				Description:      strings.TrimSpace(v.Description),
				Severity:         sev,
				CVSSScore:        maxCVSS,
				CWEIDs:           v.CweIDs,
				PublishedAt:      v.PublishedDate,
			})
		}
	}
	return matches, nil
}

type FeedStatusUpdate struct {
	FeedName      string
	DisplayName   string
	SourceURL     string
	FeedVersion   string
	AttemptedAt   *time.Time
	SucceededAt   *time.Time
	RecordCount   int
	HasRecordCnt  bool
	LastError     string
	PreserveOnErr bool
}

// UpsertFeedStatus persists feed freshness status while preserving previous LastSuccessAt on transient failure.
func UpsertFeedStatus(ctx context.Context, db *gorm.DB, upd FeedStatusUpdate) error {
	if db == nil || strings.TrimSpace(upd.FeedName) == "" {
		return nil
	}
	var existing models.VulnerabilityFeedStatus
	_ = db.WithContext(ctx).Limit(1).Find(&existing, "feed_name = ?", upd.FeedName).Error
	hasExisting := existing.FeedName != ""

	now := time.Now()
	row := models.VulnerabilityFeedStatus{
		FeedName:    upd.FeedName,
		DisplayName: firstNonEmpty(upd.DisplayName, existing.DisplayName, upd.FeedName),
		SourceURL:   firstNonEmpty(upd.SourceURL, existing.SourceURL),
		FeedVersion: firstNonEmpty(upd.FeedVersion, existing.FeedVersion),
		RecordCount: existing.RecordCount,
		LastError:   strings.TrimSpace(upd.LastError),
		UpdatedAt:   now,
	}
	if upd.AttemptedAt != nil {
		row.LastAttemptAt = upd.AttemptedAt
	} else {
		row.LastAttemptAt = existing.LastAttemptAt
	}
	if upd.SucceededAt != nil {
		row.LastSuccessAt = upd.SucceededAt
	} else if hasExisting {
		row.LastSuccessAt = existing.LastSuccessAt
	}
	if upd.HasRecordCnt {
		row.RecordCount = upd.RecordCount
	}

	return db.WithContext(ctx).Clauses(clause.OnConflict{
		Columns: []clause.Column{{Name: "feed_name"}},
		DoUpdates: clause.AssignmentColumns([]string{
			"display_name", "source_url", "feed_version",
			"last_attempt_at", "last_success_at", "record_count",
			"last_error", "updated_at",
		}),
	}).Create(&row).Error
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func truncateText(value string, maxLen int) string {
	value = strings.TrimSpace(value)
	runes := []rune(value)
	if maxLen > 0 && len(runes) > maxLen {
		return string(runes[:maxLen]) + "..."
	}
	return value
}
