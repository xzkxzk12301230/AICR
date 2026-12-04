package vulnmonitor

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/sbom"
)

const StaleSnapshotThreshold = 30 * 24 * time.Hour

const (
	MatchKindExactPinned       = "exact_pinned"
	MatchKindPotentialUnpinned = "potential_unpinned"

	OriginCodeIntroduced = "code_introduced"
	OriginNewlyDisclosed = "newly_disclosed"

	StatusActive    = "active"
	StatusResolved  = "resolved"
	StatusWithdrawn = "withdrawn"

	ConfidenceHigh     = "high"
	ConfidenceStandard = "standard"
)

// UsageRank returns exposure priority rank: in_use > declared_unused > transitive > dev_only > unknown.
func UsageRank(usage string) int {
	switch strings.ToLower(strings.TrimSpace(usage)) {
	case "in_use":
		return 5
	case "declared_unused":
		return 4
	case "transitive":
		return 3
	case "dev_only":
		return 2
	default:
		return 1
	}
}

func HigherUsageStatus(current, candidate string) string {
	if strings.TrimSpace(current) == "" {
		return strings.TrimSpace(candidate)
	}
	if UsageRank(candidate) > UsageRank(current) {
		return strings.TrimSpace(candidate)
	}
	return current
}

// ComputePriority calculates the multi-factor priority score (0..100) and tier (p0/p1/p2/info).
func ComputePriority(severity string, inKEV bool, epss float64, usageStatus string, matchKind string, fixedVersion string) (float64, string) {
	sev := strings.ToLower(strings.TrimSpace(severity))
	usage := strings.ToLower(strings.TrimSpace(usageStatus))

	var score float64
	switch sev {
	case "critical":
		score = 45
	case "high":
		score = 32
	case "medium":
		score = 18
	case "low":
		score = 8
	default:
		score = 3
	}

	if inKEV {
		score += 25
	}

	clampedEPSS := math.Max(0, math.Min(1, epss))
	score += math.Round(clampedEPSS * 15)

	switch usage {
	case "in_use":
		score += 12
	case "declared_unused", "transitive":
		score += 4
	}

	if strings.TrimSpace(fixedVersion) != "" {
		score += 3
	}

	if score < 0 {
		score = 0
	}
	if score > 100 {
		score = 100
	}

	if usage == "dev_only" || matchKind == MatchKindPotentialUnpinned {
		if score > 20 {
			score = 20
		}
		return score, "info"
	}

	var tier string
	isCritOrHigh := sev == "critical" || sev == "high"
	switch {
	case inKEV || (isCritOrHigh && usage == "in_use"):
		tier = "p0"
	case isCritOrHigh:
		tier = "p1"
	case sev == "medium":
		tier = "p2"
	default:
		tier = "info"
	}
	return score, tier
}

// ComponentPURLKey builds the canonical component key lower(ecosystem)+":"+lower(name).
func ComponentPURLKey(ecosystem, name string) string {
	return strings.ToLower(strings.TrimSpace(ecosystem)) + ":" + strings.ToLower(strings.TrimSpace(name))
}

// ComponentVersionKey builds version or "range:"+constraint bounded to 160 chars.
func ComponentVersionKey(version, versionConstraint string) string {
	v := strings.TrimSpace(version)
	if v != "" {
		return truncateRaw(v, 160)
	}
	return truncateRaw("range:"+strings.TrimSpace(versionConstraint), 160)
}

func truncateRaw(s string, maxRunes int) string {
	runes := []rune(s)
	if maxRunes > 0 && len(runes) > maxRunes {
		return string(runes[:maxRunes])
	}
	return s
}

type FeedProviders struct {
	OSV         *OSVClient
	KEV         *KEVClient
	EPSS        *EPSSClient
	TrivyRunner TrivySBOMRunner
}

type MatchInput struct {
	Now                  time.Time
	Snapshots            []models.SBOMSnapshot
	Components           []models.SBOMComponent
	ExistingVulns        []models.SBOMComponentVuln
	ScanFindingsByScanID map[string][]models.Finding
}

type VulnStatusTransition struct {
	ID         string
	Status     string
	ResolvedAt time.Time
	LastSeenAt time.Time
}

type FeedSyncSummary struct {
	OSVAttempted   *time.Time
	OSVSucceeded   *time.Time
	OSVRecordCount int
	OSVError       string

	TrivyResult TrivyRunResult
	TrivyError  string

	KEVAttempted   *time.Time
	KEVSucceeded   *time.Time
	KEVVersion     string
	KEVRecordCount int
	KEVError       string

	EPSSAttempted   *time.Time
	EPSSSucceeded   *time.Time
	EPSSVersion     string
	EPSSRecordCount int
	EPSSError       string
}

type MatchOutput struct {
	Upserts       []models.SBOMComponentVuln
	Transitions   []VulnStatusTransition
	Alertable     []models.SBOMComponentVuln
	RunStats      models.ComponentVulnSyncRun
	FeedSummaries FeedSyncSummary
	Warnings      []string
}

type aggregatedSnapshotComp struct {
	ProjectID         string
	SnapshotID        string
	ScanID            string
	ComponentID       string
	Ecosystem         string
	Name              string
	PURL              string
	PURLKey           string
	Version           string
	VersionConstraint string
	VersionKey        string
	ManifestPath      string
	UsageStatus       string
}

type pinnedGlobalKey struct {
	Ecosystem string
	NameLower string
	Version   string
	PURL      string
}

type unpinnedGlobalKey struct {
	Ecosystem string
	NameLower string
}

type mergedAdvisory struct {
	AdvisoryID      string
	Aliases         []string
	AllUpperIDs     map[string]bool
	Title           string
	Summary         string
	Severity        string
	CVSSScore       float64
	CWE             string
	FixedVersion    string
	PublishedAt     *time.Time
	Sources         []string
	ConfidenceLevel string
	Withdrawn       bool
}

// MatchSnapshots runs global deduplicated vulnerability matching, dual-source alias
// unification, scan-finding attribution, priority scoring, and delta reconciliation.
func MatchSnapshots(ctx context.Context, in MatchInput, feeds FeedProviders) (*MatchOutput, error) {
	now := in.Now
	if now.IsZero() {
		now = time.Now()
	}

	out := &MatchOutput{}
	snapshotByID := make(map[string]models.SBOMSnapshot, len(in.Snapshots))
	coveredProjectSet := make(map[string]bool, len(in.Snapshots))
	staleProjects := 0
	for _, s := range in.Snapshots {
		snapshotByID[s.ID] = s
		coveredProjectSet[s.ProjectID] = true
		if !s.CreatedAt.IsZero() && now.Sub(s.CreatedAt) > StaleSnapshotThreshold {
			staleProjects++
		}
	}
	out.RunStats.CoveredProjects = len(coveredProjectSet)
	out.RunStats.StaleProjects = staleProjects

	// Aggregate components per (ProjectID, PURLKey, VersionKey) so multi-manifest occurrences
	// map cleanly to idx_sbom_comp_vuln_identity using the highest-exposure UsageStatus.
	aggOrder := make([]string, 0, len(in.Components))
	aggMap := make(map[string]*aggregatedSnapshotComp, len(in.Components))

	for _, c := range in.Components {
		snap, ok := snapshotByID[c.SnapshotID]
		if !ok {
			continue
		}
		ver := strings.TrimSpace(c.Version)
		constraint := strings.TrimSpace(c.VersionConstraint)
		if ver == "" && constraint == "" {
			continue
		}
		purlKey := ComponentPURLKey(c.Ecosystem, c.Name)
		verKey := ComponentVersionKey(ver, constraint)
		identity := snap.ProjectID + "\x00" + purlKey + "\x00" + verKey

		existing, exists := aggMap[identity]
		if !exists {
			aggOrder = append(aggOrder, identity)
			aggMap[identity] = &aggregatedSnapshotComp{
				ProjectID:         snap.ProjectID,
				SnapshotID:        snap.ID,
				ScanID:            snap.ScanID,
				ComponentID:       c.ID,
				Ecosystem:         strings.TrimSpace(c.Ecosystem),
				Name:              strings.TrimSpace(c.Name),
				PURL:              strings.TrimSpace(c.PURL),
				PURLKey:           purlKey,
				Version:           ver,
				VersionConstraint: constraint,
				VersionKey:        verKey,
				ManifestPath:      strings.TrimSpace(c.ManifestPath),
				UsageStatus:       strings.TrimSpace(c.UsageStatus),
			}
			continue
		}
		if UsageRank(c.UsageStatus) > UsageRank(existing.UsageStatus) {
			existing.UsageStatus = strings.TrimSpace(c.UsageStatus)
			if strings.TrimSpace(c.ManifestPath) != "" {
				existing.ManifestPath = strings.TrimSpace(c.ManifestPath)
			}
			if c.ID != "" {
				existing.ComponentID = c.ID
			}
		}
		if existing.PURL == "" && strings.TrimSpace(c.PURL) != "" {
			existing.PURL = strings.TrimSpace(c.PURL)
		}
	}

	// Build global deduplicated pinned and unpinned lists.
	pinnedIndexByKey := make(map[pinnedGlobalKey]int)
	var pinnedList []PinnedComponent
	var pinnedKeys []pinnedGlobalKey

	unpinnedIndexByKey := make(map[unpinnedGlobalKey]int)
	var unpinnedQueries []OSVQuery
	var unpinnedKeys []unpinnedGlobalKey

	for _, idKey := range aggOrder {
		comp := aggMap[idKey]
		if comp.Version != "" {
			gk := pinnedGlobalKey{
				Ecosystem: strings.ToLower(comp.Ecosystem),
				NameLower: strings.ToLower(comp.Name),
				Version:   comp.Version,
				PURL:      comp.PURL,
			}
			if _, ok := pinnedIndexByKey[gk]; !ok {
				idx := len(pinnedList)
				pinnedIndexByKey[gk] = idx
				pinnedKeys = append(pinnedKeys, gk)
				pinnedList = append(pinnedList, PinnedComponent{
					BOMRef:    fmt.Sprintf("pinned-%d", idx),
					Ecosystem: comp.Ecosystem,
					Name:      comp.Name,
					Version:   comp.Version,
					PURL:      comp.PURL,
				})
			}
		} else if comp.VersionConstraint != "" {
			uk := unpinnedGlobalKey{
				Ecosystem: strings.ToLower(comp.Ecosystem),
				NameLower: strings.ToLower(comp.Name),
			}
			if _, ok := unpinnedIndexByKey[uk]; !ok {
				unpinnedIndexByKey[uk] = len(unpinnedQueries)
				unpinnedKeys = append(unpinnedKeys, uk)
				unpinnedQueries = append(unpinnedQueries, OSVQuery{
					Ecosystem: comp.Ecosystem,
					Name:      comp.Name,
				})
			}
		}
	}

	out.RunStats.UniquePinnedComponents = len(pinnedList)
	out.RunStats.UniqueUnpinnedComponents = len(unpinnedQueries)

	// 1. Query OSV for pinned + unpinned components.
	osvPinnedResults := make([][]*OSVVulnerability, len(pinnedList))
	osvUnpinnedResults := make([][]*OSVVulnerability, len(unpinnedQueries))
	if feeds.OSV != nil {
		tAttempt := time.Now()
		out.FeedSummaries.OSVAttempted = &tAttempt
		combinedQueries := make([]OSVQuery, 0, len(pinnedList)+len(unpinnedQueries))
		for _, p := range pinnedList {
			combinedQueries = append(combinedQueries, OSVQuery{
				Ecosystem: p.Ecosystem,
				Name:      p.Name,
				Version:   p.Version,
				PURL:      p.PURL,
			})
		}
		combinedQueries = append(combinedQueries, unpinnedQueries...)

		if len(combinedQueries) > 0 {
			batchRes, err := feeds.OSV.QueryBatch(ctx, combinedQueries)
			if err != nil {
				out.FeedSummaries.OSVError = err.Error()
				return out, fmt.Errorf("osv feed query failed: %w", err)
			}
			copy(osvPinnedResults, batchRes[:len(pinnedList)])
			copy(osvUnpinnedResults, batchRes[len(pinnedList):])
		} else {
			if err := feeds.OSV.Ping(ctx); err != nil {
				out.FeedSummaries.OSVError = err.Error()
				return out, fmt.Errorf("osv feed ping failed: %w", err)
			}
		}
		tSucc := time.Now()
		out.FeedSummaries.OSVSucceeded = &tSucc
		out.FeedSummaries.OSVRecordCount = feeds.OSV.CachedCount()
	}

	// 2. Run Trivy SBOM over unique pinned components (gracefully skipped when sandbox unavailable).
	trivyByPinnedIdx := make(map[int][]TrivyVulnMatch)
	if feeds.TrivyRunner != nil {
		trivyRes, trivyErr := feeds.TrivyRunner.RunSBOM(ctx, pinnedList)
		out.FeedSummaries.TrivyResult = trivyRes
		if trivyErr != nil {
			out.FeedSummaries.TrivyError = trivyErr.Error()
			out.Warnings = append(out.Warnings, "trivy_sbom: "+trivyErr.Error())
		} else if !trivyRes.Skipped {
			mapTrivyMatchesToPinned(pinnedList, trivyRes.Matches, trivyByPinnedIdx)
		}
	}

	// 3. Merge OSV + Trivy advisories per unique pinned component and collect all CVEs.
	mergedByPinnedIdx := make(map[int][]mergedAdvisory, len(pinnedList))
	allDiscoveredCVEs := make(map[string]bool)
	collectCVEs := func(id string, aliases []string) {
		for _, candidate := range append([]string{id}, aliases...) {
			upper := strings.ToUpper(strings.TrimSpace(candidate))
			if strings.HasPrefix(upper, "CVE-") {
				allDiscoveredCVEs[upper] = true
			}
		}
	}

	for idx, p := range pinnedList {
		merged := MergePinnedAdvisories(p, osvPinnedResults[idx], trivyByPinnedIdx[idx])
		mergedByPinnedIdx[idx] = merged
		for _, m := range merged {
			if !m.Withdrawn {
				collectCVEs(m.AdvisoryID, m.Aliases)
			}
		}
	}
	for _, vulnList := range osvUnpinnedResults {
		for _, v := range vulnList {
			if v != nil && v.Withdrawn == nil {
				collectCVEs(v.ID, v.Aliases)
			}
		}
	}

	// 4. Fetch CISA KEV catalog (bounded sub-timeout so a slow upstream never stalls manual rematch).
	kevSet := map[string]bool{}
	kevFailed := false
	var kevFeedVersion string
	if feeds.KEV != nil {
		tAttempt := time.Now()
		out.FeedSummaries.KEVAttempted = &tAttempt
		kevCtx, kevCancel := context.WithTimeout(ctx, 12*time.Second)
		cat, err := feeds.KEV.FetchCatalog(kevCtx)
		kevCancel()
		if err != nil {
			kevFailed = true
			out.FeedSummaries.KEVError = err.Error()
			out.Warnings = append(out.Warnings, "cisa_kev: "+err.Error())
		} else if cat != nil {
			tSucc := time.Now()
			out.FeedSummaries.KEVSucceeded = &tSucc
			kevFeedVersion = firstNonEmpty(cat.CatalogVersion, cat.DateReleased)
			out.FeedSummaries.KEVVersion = kevFeedVersion
			out.FeedSummaries.KEVRecordCount = len(cat.CVEs)
			kevSet = cat.CVEs
		}
	}

	// 5. Fetch FIRST EPSS scores for all discovered CVEs.
	epssScores := map[string]float64{}
	epssFailed := false
	if feeds.EPSS != nil {
		tAttempt := time.Now()
		out.FeedSummaries.EPSSAttempted = &tAttempt
		cveSlice := make([]string, 0, len(allDiscoveredCVEs))
		for cve := range allDiscoveredCVEs {
			cveSlice = append(cveSlice, cve)
		}
		var epssRes *EPSSResult
		var err error
		epssCtx, epssCancel := context.WithTimeout(ctx, 12*time.Second)
		if len(cveSlice) > 0 {
			epssRes, err = feeds.EPSS.FetchScores(epssCtx, cveSlice)
		} else {
			epssRes, err = feeds.EPSS.Ping(epssCtx)
		}
		epssCancel()
		if err != nil {
			epssFailed = true
			out.FeedSummaries.EPSSError = err.Error()
			out.Warnings = append(out.Warnings, "epss: "+err.Error())
		} else if epssRes != nil {
			tSucc := time.Now()
			out.FeedSummaries.EPSSSucceeded = &tSucc
			out.FeedSummaries.EPSSVersion = epssRes.FeedVersion
			out.FeedSummaries.EPSSRecordCount = max(len(epssRes.Scores), epssRes.Total)
			epssScores = epssRes.Scores
		}
	}

	feedVerTag := buildCompositeFeedVersion(kevFeedVersion, out.FeedSummaries.TrivyResult.FeedVersion, out.FeedSummaries.EPSSVersion)

	// Index existing SBOMComponentVuln rows by exact identity AND by component+alias
	// so alias promotion (e.g. GHSA -> CVE) preserves FirstDetectedAt/Origin/AlertedAt.
	type compSlotKey struct {
		ProjectID  string
		PURLKey    string
		VersionKey string
	}
	existingExact := make(map[string]models.SBOMComponentVuln, len(in.ExistingVulns))
	existingByCompSlot := make(map[compSlotKey][]models.SBOMComponentVuln)
	for _, ev := range in.ExistingVulns {
		exactKey := ev.ProjectID + "\x00" + ev.PURLKey + "\x00" + ev.VersionKey + "\x00" + ev.AdvisoryID
		existingExact[exactKey] = ev
		slot := compSlotKey{ProjectID: ev.ProjectID, PURLKey: ev.PURLKey, VersionKey: ev.VersionKey}
		existingByCompSlot[slot] = append(existingByCompSlot[slot], ev)
	}

	// Pre-index scan findings per ScanID for O(1) attribution lookup.
	findingIndexByScan := make(map[string]*scanFindingIndex, len(in.ScanFindingsByScanID))
	for scanID, findings := range in.ScanFindingsByScanID {
		findingIndexByScan[scanID] = buildScanFindingIndex(findings)
	}

	activeExactKeys := make(map[string]bool)
	supersededExistingIDs := make(map[string]bool)
	withdrawnExistingIDs := make(map[string]bool)

	lookupExisting := func(slot compSlotKey, advisoryID string, upperIDs map[string]bool) (models.SBOMComponentVuln, bool) {
		exactKey := slot.ProjectID + "\x00" + slot.PURLKey + "\x00" + slot.VersionKey + "\x00" + advisoryID
		if ev, ok := existingExact[exactKey]; ok {
			return ev, true
		}
		for _, cand := range existingByCompSlot[slot] {
			if upperIDs[strings.ToUpper(strings.TrimSpace(cand.AdvisoryID))] {
				if cand.ID != "" {
					supersededExistingIDs[cand.ID] = true
				}
				return cand, true
			}
			for _, a := range parseJSONStringSlice(cand.AliasesJSON) {
				if upperIDs[strings.ToUpper(strings.TrimSpace(a))] {
					if cand.ID != "" {
						supersededExistingIDs[cand.ID] = true
					}
					return cand, true
				}
			}
		}
		return models.SBOMComponentVuln{}, false
	}

	resolveKEVAndEPSS := func(upperIDs map[string]bool, prev models.SBOMComponentVuln, hasPrev bool) (bool, float64) {
		inKEV := false
		var maxEPSS float64
		for id := range upperIDs {
			if !strings.HasPrefix(id, "CVE-") {
				continue
			}
			if kevSet[id] {
				inKEV = true
			}
			if s, ok := epssScores[id]; ok && s > maxEPSS {
				maxEPSS = s
			}
		}
		if kevFailed && hasPrev && prev.InKEV {
			inKEV = true
		}
		if epssFailed && hasPrev && prev.EPSSScore > maxEPSS {
			maxEPSS = prev.EPSSScore
		}
		return inKEV, maxEPSS
	}

	for _, idKey := range aggOrder {
		comp := aggMap[idKey]
		slot := compSlotKey{ProjectID: comp.ProjectID, PURLKey: comp.PURLKey, VersionKey: comp.VersionKey}
		scanIdx := findingIndexByScan[comp.ScanID]

		if comp.Version != "" {
			gk := pinnedGlobalKey{
				Ecosystem: strings.ToLower(comp.Ecosystem),
				NameLower: strings.ToLower(comp.Name),
				Version:   comp.Version,
				PURL:      comp.PURL,
			}
			pinnedIdx := pinnedIndexByKey[gk]
			for _, adv := range mergedByPinnedIdx[pinnedIdx] {
				if adv.Withdrawn {
					// Mark any matching existing row as withdrawn!
					for _, cand := range existingByCompSlot[slot] {
						if existingMatchesAdvisory(cand, adv.AllUpperIDs) {
							if cand.ID != "" {
								withdrawnExistingIDs[cand.ID] = true
							}
						}
					}
					continue
				}

				prev, hasPrev := lookupExisting(slot, adv.AdvisoryID, adv.AllUpperIDs)
				inKEV, epss := resolveKEVAndEPSS(adv.AllUpperIDs, prev, hasPrev)
				prioScore, prioTier := ComputePriority(adv.Severity, inKEV, epss, comp.UsageStatus, MatchKindExactPinned, adv.FixedVersion)

				origin := OriginNewlyDisclosed
				var linkedFindingID, linkedTrackID string
				firstDetected := now
				var alertedAt *time.Time

				if matchedFinding, foundInScan := scanIdx.Match(comp.Name, adv.AllUpperIDs); foundInScan {
					origin = OriginCodeIntroduced
					linkedFindingID = matchedFinding.ID
					linkedTrackID = matchedFinding.TrackID
					if hasPrev && !prev.FirstDetectedAt.IsZero() {
						firstDetected = prev.FirstDetectedAt
					}
					if hasPrev {
						alertedAt = prev.AlertedAt
						if !prev.InKEV && inKEV {
							out.RunStats.KEVEscalatedCount++
							alertedAt = nil
						}
					} else {
						out.RunStats.AddedCount++
					}
				} else if hasPrev {
					if prev.Origin != "" {
						origin = prev.Origin
					}
					linkedFindingID = prev.LinkedFindingID
					linkedTrackID = prev.LinkedTrackID
					if !prev.FirstDetectedAt.IsZero() {
						firstDetected = prev.FirstDetectedAt
					}
					alertedAt = prev.AlertedAt
					if !prev.InKEV && inKEV {
						out.RunStats.KEVEscalatedCount++
						alertedAt = nil
					}
					if prev.Status != StatusActive {
						out.RunStats.AddedCount++
					}
				} else {
					origin = OriginNewlyDisclosed
					firstDetected = now
					out.RunStats.AddedCount++
					out.RunStats.NewlyDisclosedCount++
				}

				aliasesJSON, _ := json.Marshal(adv.Aliases)
				sourcesJSON, _ := json.Marshal(adv.Sources)
				row := models.SBOMComponentVuln{
					ProjectID:         comp.ProjectID,
					SnapshotID:        comp.SnapshotID,
					ComponentID:       comp.ComponentID,
					Ecosystem:         comp.Ecosystem,
					ComponentName:     comp.Name,
					PURL:              comp.PURL,
					PURLKey:           comp.PURLKey,
					Version:           comp.Version,
					VersionConstraint: comp.VersionConstraint,
					VersionKey:        comp.VersionKey,
					ManifestPath:      comp.ManifestPath,
					UsageStatus:       comp.UsageStatus,
					AdvisoryID:        adv.AdvisoryID,
					AliasesJSON:       string(aliasesJSON),
					Title:             adv.Title,
					Summary:           adv.Summary,
					Severity:          adv.Severity,
					CVSSScore:         adv.CVSSScore,
					CWE:               truncateRaw(adv.CWE, 120),
					FixedVersion:      truncateRaw(adv.FixedVersion, 200),
					PublishedAt:       adv.PublishedAt,
					SourcesJSON:       string(sourcesJSON),
					ConfidenceLevel:   adv.ConfidenceLevel,
					InKEV:             inKEV,
					EPSSScore:         epss,
					FeedVersion:       feedVerTag,
					MatchKind:         MatchKindExactPinned,
					Origin:            origin,
					LinkedFindingID:   linkedFindingID,
					LinkedTrackID:     linkedTrackID,
					PriorityScore:     prioScore,
					PriorityTier:      prioTier,
					Status:            StatusActive,
					FirstDetectedAt:   firstDetected,
					LastSeenAt:        now,
					ResolvedAt:        nil,
					AlertedAt:         alertedAt,
				}
				if hasPrev && prev.ID != "" && !supersededExistingIDs[prev.ID] {
					row.ID = prev.ID
				}

				exactKey := row.ProjectID + "\x00" + row.PURLKey + "\x00" + row.VersionKey + "\x00" + row.AdvisoryID
				activeExactKeys[exactKey] = true
				out.Upserts = append(out.Upserts, row)

				// Update confirmed run counters (never includes potential_unpinned).
				out.RunStats.ActiveConfirmedCount++
				if strings.ToLower(strings.TrimSpace(row.UsageStatus)) != "dev_only" {
					out.RunStats.ProductionAffectedCount++
				}
				if row.InKEV {
					out.RunStats.KEVAffectedCount++
				}
				if isRowAlertable(row) {
					out.Alertable = append(out.Alertable, row)
				}
			}
			continue
		}

		// Unpinned component with VersionConstraint (no lockfile).
		uk := unpinnedGlobalKey{
			Ecosystem: strings.ToLower(comp.Ecosystem),
			NameLower: strings.ToLower(comp.Name),
		}
		unpinnedIdx, ok := unpinnedIndexByKey[uk]
		if !ok {
			continue
		}
		unpinnedAdvisories := MatchUnpinnedAdvisories(comp.Ecosystem, comp.Name, comp.VersionConstraint, osvUnpinnedResults[unpinnedIdx])
		for _, adv := range unpinnedAdvisories {
			if adv.Withdrawn {
				for _, cand := range existingByCompSlot[slot] {
					if existingMatchesAdvisory(cand, adv.AllUpperIDs) && cand.ID != "" {
						withdrawnExistingIDs[cand.ID] = true
					}
				}
				continue
			}
			prev, hasPrev := lookupExisting(slot, adv.AdvisoryID, adv.AllUpperIDs)
			inKEV, epss := resolveKEVAndEPSS(adv.AllUpperIDs, prev, hasPrev)
			prioScore, prioTier := ComputePriority(adv.Severity, inKEV, epss, comp.UsageStatus, MatchKindPotentialUnpinned, adv.FixedVersion)

			origin := OriginNewlyDisclosed
			firstDetected := now
			if hasPrev {
				if prev.Origin != "" {
					origin = prev.Origin
				}
				if !prev.FirstDetectedAt.IsZero() {
					firstDetected = prev.FirstDetectedAt
				}
			}

			aliasesJSON, _ := json.Marshal(adv.Aliases)
			sourcesJSON, _ := json.Marshal(adv.Sources)
			row := models.SBOMComponentVuln{
				ProjectID:         comp.ProjectID,
				SnapshotID:        comp.SnapshotID,
				ComponentID:       comp.ComponentID,
				Ecosystem:         comp.Ecosystem,
				ComponentName:     comp.Name,
				PURL:              comp.PURL,
				PURLKey:           comp.PURLKey,
				Version:           "",
				VersionConstraint: comp.VersionConstraint,
				VersionKey:        comp.VersionKey,
				ManifestPath:      comp.ManifestPath,
				UsageStatus:       comp.UsageStatus,
				AdvisoryID:        adv.AdvisoryID,
				AliasesJSON:       string(aliasesJSON),
				Title:             adv.Title,
				Summary:           adv.Summary,
				Severity:          adv.Severity,
				CVSSScore:         adv.CVSSScore,
				CWE:               truncateRaw(adv.CWE, 120),
				FixedVersion:      truncateRaw(adv.FixedVersion, 200),
				PublishedAt:       adv.PublishedAt,
				SourcesJSON:       string(sourcesJSON),
				ConfidenceLevel:   ConfidenceStandard,
				InKEV:             inKEV,
				EPSSScore:         epss,
				FeedVersion:       feedVerTag,
				MatchKind:         MatchKindPotentialUnpinned,
				Origin:            origin,
				PriorityScore:     prioScore,
				PriorityTier:      prioTier,
				Status:            StatusActive,
				FirstDetectedAt:   firstDetected,
				LastSeenAt:        now,
				AlertedAt:         prev.AlertedAt,
			}
			if hasPrev && prev.ID != "" && !supersededExistingIDs[prev.ID] {
				row.ID = prev.ID
			}

			exactKey := row.ProjectID + "\x00" + row.PURLKey + "\x00" + row.VersionKey + "\x00" + row.AdvisoryID
			activeExactKeys[exactKey] = true
			out.Upserts = append(out.Upserts, row)
			out.RunStats.PotentialUnpinnedCount++
		}
	}

	// Reconcile existing SBOMComponentVuln rows for covered projects -> withdrawn / resolved.
	for _, ev := range in.ExistingVulns {
		if !coveredProjectSet[ev.ProjectID] {
			continue
		}
		exactKey := ev.ProjectID + "\x00" + ev.PURLKey + "\x00" + ev.VersionKey + "\x00" + ev.AdvisoryID
		if activeExactKeys[exactKey] {
			continue
		}
		if withdrawnExistingIDs[ev.ID] {
			if ev.Status != StatusWithdrawn {
				out.Transitions = append(out.Transitions, VulnStatusTransition{
					ID:         ev.ID,
					Status:     StatusWithdrawn,
					ResolvedAt: now,
					LastSeenAt: now,
				})
				out.RunStats.WithdrawnCount++
			}
			continue
		}
		if ev.Status == StatusActive {
			out.Transitions = append(out.Transitions, VulnStatusTransition{
				ID:         ev.ID,
				Status:     StatusResolved,
				ResolvedAt: now,
				LastSeenAt: ev.LastSeenAt,
			})
			if !supersededExistingIDs[ev.ID] && ev.MatchKind != MatchKindPotentialUnpinned {
				out.RunStats.ResolvedCount++
			}
		}
	}

	return out, nil
}

func isRowAlertable(v models.SBOMComponentVuln) bool {
	if v.MatchKind != MatchKindExactPinned || v.Status != StatusActive {
		return false
	}
	if strings.ToLower(strings.TrimSpace(v.UsageStatus)) == "dev_only" {
		return false
	}
	if v.AlertedAt != nil {
		return false
	}
	sev := strings.ToLower(strings.TrimSpace(v.Severity))
	return v.InKEV || sev == "critical" || sev == "high"
}

type rawCandidateAdvisory struct {
	Source       string
	PrimaryID    string
	Aliases      []string
	Title        string
	Summary      string
	Severity     string
	CVSSScore    float64
	CWEIDs       []string
	FixedVersion string
	PublishedAt  *time.Time
	Withdrawn    bool
}

// MergePinnedAdvisories deduplicates OSV and Trivy matches that share any CVE/GHSA/OSV ID or alias.
func MergePinnedAdvisories(comp PinnedComponent, osvVulns []*OSVVulnerability, trivyVulns []TrivyVulnMatch) []mergedAdvisory {
	var candidates []rawCandidateAdvisory
	for _, v := range osvVulns {
		if v == nil || strings.TrimSpace(v.ID) == "" {
			continue
		}
		fixed := selectBestFixedVersionForPinned(comp.Ecosystem, comp.Name, comp.Version, v)
		title := firstNonEmpty(v.Summary, v.ID)
		summary := firstNonEmpty(v.Details, v.Summary)
		candidates = append(candidates, rawCandidateAdvisory{
			Source:       "osv",
			PrimaryID:    v.ID,
			Aliases:      v.Aliases,
			Title:        title,
			Summary:      summary,
			Severity:     v.Severity,
			CVSSScore:    v.CVSSScore,
			CWEIDs:       v.CWEIDs,
			FixedVersion: fixed,
			PublishedAt:  v.Published,
			Withdrawn:    v.Withdrawn != nil,
		})
	}
	for _, tv := range trivyVulns {
		if strings.TrimSpace(tv.VulnerabilityID) == "" {
			continue
		}
		candidates = append(candidates, rawCandidateAdvisory{
			Source:       "trivy",
			PrimaryID:    tv.VulnerabilityID,
			Aliases:      tv.Aliases,
			Title:        firstNonEmpty(tv.Title, tv.VulnerabilityID),
			Summary:      firstNonEmpty(tv.Description, tv.Title),
			Severity:     tv.Severity,
			CVSSScore:    tv.CVSSScore,
			CWEIDs:       tv.CWEIDs,
			FixedVersion: tv.FixedVersion,
			PublishedAt:  tv.PublishedAt,
			Withdrawn:    false,
		})
	}
	return unifyCandidateAdvisories(candidates)
}

// MatchUnpinnedAdvisories evaluates package-level OSV advisories against a manifest VersionConstraint.
func MatchUnpinnedAdvisories(ecosystem, name, constraint string, osvVulns []*OSVVulnerability) []mergedAdvisory {
	var candidates []rawCandidateAdvisory
	for _, v := range osvVulns {
		if v == nil || strings.TrimSpace(v.ID) == "" {
			continue
		}
		if v.Withdrawn != nil {
			candidates = append(candidates, rawCandidateAdvisory{
				Source:    "osv",
				PrimaryID: v.ID,
				Aliases:   v.Aliases,
				Withdrawn: true,
			})
			continue
		}
		affected, fixed := ConstraintPotentiallyAffected(ecosystem, name, constraint, v)
		if !affected {
			continue
		}
		candidates = append(candidates, rawCandidateAdvisory{
			Source:       "osv",
			PrimaryID:    v.ID,
			Aliases:      v.Aliases,
			Title:        firstNonEmpty(v.Summary, v.ID),
			Summary:      firstNonEmpty(v.Details, v.Summary),
			Severity:     v.Severity,
			CVSSScore:    v.CVSSScore,
			CWEIDs:       v.CWEIDs,
			FixedVersion: fixed,
			PublishedAt:  v.Published,
			Withdrawn:    false,
		})
	}
	return unifyCandidateAdvisories(candidates)
}

func unifyCandidateAdvisories(candidates []rawCandidateAdvisory) []mergedAdvisory {
	n := len(candidates)
	if n == 0 {
		return nil
	}
	parent := make([]int, n)
	for i := range parent {
		parent[i] = i
	}
	var find func(int) int
	find = func(x int) int {
		if parent[x] != x {
			parent[x] = find(parent[x])
		}
		return parent[x]
	}
	union := func(a, b int) {
		ra, rb := find(a), find(b)
		if ra != rb {
			if ra < rb {
				parent[rb] = ra
			} else {
				parent[ra] = rb
			}
		}
	}

	ownerByUpperID := make(map[string]int)
	for i, c := range candidates {
		for _, id := range append([]string{c.PrimaryID}, c.Aliases...) {
			upper := strings.ToUpper(strings.TrimSpace(id))
			if upper == "" {
				continue
			}
			if prevIdx, exists := ownerByUpperID[upper]; exists {
				union(i, prevIdx)
			} else {
				ownerByUpperID[upper] = i
			}
		}
	}

	groupIndices := make(map[int][]int)
	var groupOrder []int
	for i := 0; i < n; i++ {
		r := find(i)
		if _, ok := groupIndices[r]; !ok {
			groupOrder = append(groupOrder, r)
		}
		groupIndices[r] = append(groupIndices[r], i)
	}

	out := make([]mergedAdvisory, 0, len(groupOrder))
	for _, root := range groupOrder {
		idxs := groupIndices[root]
		idDisplayByUpper := make(map[string]string)
		upperSet := make(map[string]bool)
		sourceSet := make(map[string]bool)
		cweSet := make(map[string]bool)
		var cwes []string
		withdrawn := false

		var bestSev string
		var maxCVSS float64
		var title, summary, fixedVer string
		var earliestPub *time.Time

		for _, idx := range idxs {
			c := candidates[idx]
			if c.Withdrawn {
				withdrawn = true
			}
			if c.Source != "" {
				sourceSet[c.Source] = true
			}
			for _, rawID := range append([]string{c.PrimaryID}, c.Aliases...) {
				clean := canonicalizeAdvisoryToken(rawID)
				if clean == "" {
					continue
				}
				upper := strings.ToUpper(clean)
				upperSet[upper] = true
				if _, exists := idDisplayByUpper[upper]; !exists {
					idDisplayByUpper[upper] = clean
				}
			}
			if SeverityRank(c.Severity) > SeverityRank(bestSev) {
				bestSev = c.Severity
			}
			if c.CVSSScore > maxCVSS {
				maxCVSS = c.CVSSScore
			}
			if title == "" && c.Title != "" {
				title = c.Title
			}
			if len(c.Summary) > len(summary) {
				summary = c.Summary
			}
			if fixedVer == "" && c.FixedVersion != "" {
				fixedVer = c.FixedVersion
			}
			for _, cwe := range c.CWEIDs {
				trimmed := strings.TrimSpace(cwe)
				if trimmed != "" && !cweSet[trimmed] {
					cweSet[trimmed] = true
					cwes = append(cwes, trimmed)
				}
			}
			if c.PublishedAt != nil && !c.PublishedAt.IsZero() {
				if earliestPub == nil || c.PublishedAt.Before(*earliestPub) {
					ts := *c.PublishedAt
					earliestPub = &ts
				}
			}
		}

		canonicalID, aliases := pickCanonicalAndAliases(idDisplayByUpper)
		if canonicalID == "" {
			continue
		}
		sources := make([]string, 0, len(sourceSet))
		for s := range sourceSet {
			sources = append(sources, s)
		}
		sort.Strings(sources)

		confidence := ConfidenceStandard
		if sourceSet["osv"] && sourceSet["trivy"] {
			confidence = ConfidenceHigh
		}
		if bestSev == "" {
			bestSev = "medium"
		}
		if title == "" {
			title = canonicalID
		}

		out = append(out, mergedAdvisory{
			AdvisoryID:      canonicalID,
			Aliases:         aliases,
			AllUpperIDs:     upperSet,
			Title:           title,
			Summary:         summary,
			Severity:        bestSev,
			CVSSScore:       maxCVSS,
			CWE:             strings.Join(cwes, ", "),
			FixedVersion:    fixedVer,
			PublishedAt:     earliestPub,
			Sources:         sources,
			ConfidenceLevel: confidence,
			Withdrawn:       withdrawn,
		})
	}
	return out
}

func canonicalizeAdvisoryToken(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	upper := strings.ToUpper(trimmed)
	if strings.HasPrefix(upper, "CVE-") {
		return upper
	}
	if strings.HasPrefix(upper, "GHSA-") {
		return "GHSA-" + strings.ToLower(trimmed[5:])
	}
	return trimmed
}

func pickCanonicalAndAliases(idDisplayByUpper map[string]string) (string, []string) {
	var cves, ghsas, others []string
	for upper, display := range idDisplayByUpper {
		switch {
		case strings.HasPrefix(upper, "CVE-"):
			cves = append(cves, display)
		case strings.HasPrefix(upper, "GHSA-"):
			ghsas = append(ghsas, display)
		default:
			others = append(others, display)
		}
	}
	sort.Strings(cves)
	sort.Strings(ghsas)
	sort.Strings(others)

	var canonical string
	switch {
	case len(cves) > 0:
		canonical = cves[0]
	case len(ghsas) > 0:
		canonical = ghsas[0]
	case len(others) > 0:
		canonical = others[0]
	default:
		return "", nil
	}

	canonicalUpper := strings.ToUpper(canonical)
	var aliases []string
	for _, list := range [][]string{cves, ghsas, others} {
		for _, item := range list {
			if strings.ToUpper(item) != canonicalUpper {
				aliases = append(aliases, item)
			}
		}
	}
	sort.Strings(aliases)
	return canonical, aliases
}

func selectBestFixedVersionForPinned(ecosystem, name, installedVersion string, v *OSVVulnerability) string {
	affectedList := matchingOSVAffected(ecosystem, name, v.Affected)
	var fixedCandidates []string
	seen := map[string]bool{}
	for _, aff := range affectedList {
		for _, r := range aff.Ranges {
			for _, ev := range r.Events {
				fv := strings.TrimSpace(ev.Fixed)
				if fv != "" && !seen[fv] {
					seen[fv] = true
					fixedCandidates = append(fixedCandidates, fv)
				}
			}
		}
	}
	if len(fixedCandidates) == 0 {
		fixedCandidates = v.FixedVers
	}
	if len(fixedCandidates) == 0 {
		return ""
	}
	instKey := sbom.VersionKey(coerceSemver(installedVersion))
	if instKey == "" {
		return fixedCandidates[0]
	}
	var bestVer, bestKey string
	for _, cand := range fixedCandidates {
		ck := sbom.VersionKey(coerceSemver(cand))
		if ck != "" && ck > instKey {
			if bestKey == "" || ck < bestKey {
				bestKey = ck
				bestVer = cand
			}
		}
	}
	if bestVer != "" {
		return bestVer
	}
	return fixedCandidates[0]
}

func matchingOSVAffected(ecosystem, name string, affected []OSVAffected) []OSVAffected {
	if len(affected) == 0 {
		return nil
	}
	osvEco := strings.ToLower(MapEcosystemToOSV(ecosystem))
	targetPkg := normalizeComparablePkg(name)
	var matched []OSVAffected
	for _, aff := range affected {
		affName := normalizeComparablePkg(aff.Package.Name)
		affEco := strings.ToLower(strings.TrimSpace(aff.Package.Ecosystem))
		if affName != "" && affName == targetPkg && (osvEco == "" || affEco == "" || affEco == osvEco) {
			matched = append(matched, aff)
		}
	}
	if len(matched) > 0 {
		return matched
	}
	return affected
}

// ConstraintPotentiallyAffected checks whether an unpinned dependency constraint
// overlaps a non-withdrawn OSV advisory's vulnerable range using sbom.ParseRange + sbom.VersionKey.
func ConstraintPotentiallyAffected(ecosystem, name, constraint string, v *OSVVulnerability) (bool, string) {
	if v == nil || v.Withdrawn != nil {
		return false, ""
	}
	affectedList := matchingOSVAffected(ecosystem, name, v.Affected)

	type vulnInterval struct {
		introduced string
		fixed      string
	}
	var intervals []vulnInterval
	var fixedList []string
	seenFixed := map[string]bool{}

	for _, aff := range affectedList {
		for _, r := range aff.Ranges {
			curIntro := ""
			hasFixedInRange := false
			for _, ev := range r.Events {
				if strings.TrimSpace(ev.Introduced) != "" {
					curIntro = strings.TrimSpace(ev.Introduced)
				}
				if fv := strings.TrimSpace(ev.Fixed); fv != "" {
					hasFixedInRange = true
					intervals = append(intervals, vulnInterval{introduced: curIntro, fixed: fv})
					if !seenFixed[fv] {
						seenFixed[fv] = true
						fixedList = append(fixedList, fv)
					}
				}
			}
			if !hasFixedInRange {
				intervals = append(intervals, vulnInterval{introduced: curIntro, fixed: ""})
			}
		}
	}
	if len(intervals) == 0 {
		if len(v.FixedVers) == 0 {
			return true, ""
		}
		for _, fv := range v.FixedVers {
			intervals = append(intervals, vulnInterval{fixed: fv})
			if !seenFixed[fv] {
				seenFixed[fv] = true
				fixedList = append(fixedList, fv)
			}
		}
	}

	bounds, ok := parseFlexibleRange(constraint)
	if !ok {
		firstFixed := ""
		if len(fixedList) > 0 {
			firstFixed = fixedList[0]
		}
		return true, firstFixed
	}

	for _, iv := range intervals {
		if iv.fixed == "" {
			if introducedCompatibleWithUpperBounds(iv.introduced, bounds) {
				firstFixed := ""
				if len(fixedList) > 0 {
					firstFixed = fixedList[0]
				}
				return true, firstFixed
			}
			continue
		}
		fixedKey := sbom.VersionKey(coerceSemver(iv.fixed))
		if fixedKey == "" {
			return true, iv.fixed
		}
		if fixedAboveLowerBounds(fixedKey, bounds) && introducedCompatibleWithUpperBounds(iv.introduced, bounds) {
			return true, iv.fixed
		}
	}
	return false, ""
}

func fixedAboveLowerBounds(fixedKey string, bounds []sbom.Bound) bool {
	for _, b := range bounds {
		switch b.Operator {
		case ">=", ">", "=":
			if fixedKey <= b.Key {
				return false
			}
		}
	}
	return true
}

func introducedCompatibleWithUpperBounds(introduced string, bounds []sbom.Bound) bool {
	intro := strings.TrimSpace(introduced)
	if intro == "" || intro == "0" {
		return true
	}
	introKey := sbom.VersionKey(coerceSemver(intro))
	if introKey == "" {
		return true
	}
	for _, b := range bounds {
		switch b.Operator {
		case "<":
			if introKey >= b.Key {
				return false
			}
		case "<=", "=":
			if introKey > b.Key {
				return false
			}
		}
	}
	return true
}

var (
	caretPattern      = regexp.MustCompile(`^\^\s*v?(\d+)(?:\.(\d+|x|\*))?(?:\.(\d+|x|\*))?(?:[-+].*)?$`)
	tildePattern      = regexp.MustCompile(`^~>?\s*v?(\d+)(?:\.(\d+|x|\*))?(?:\.(\d+|x|\*))?(?:[-+].*)?$`)
	pyCompatPattern   = regexp.MustCompile(`^~=\s*v?(\d+)\.(\d+)(?:\.(\d+))?(?:[-+].*)?$`)
	mavenBracketRange = regexp.MustCompile(`^([\[\(])\s*([^,\s]*)\s*,\s*([^\]\)\s]*)\s*([\]\)])$`)
	comparatorSplitRe = regexp.MustCompile(`([><=]+\s*v?\d+(?:\.\d+){0,2}(?:[-+][0-9A-Za-z.-]+)?)`)
)

func parseFlexibleRange(raw string) ([]sbom.Bound, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "*" || strings.EqualFold(trimmed, "latest") || strings.Contains(trimmed, "||") {
		return nil, false
	}
	if b, err := sbom.ParseRange(trimmed); err == nil && len(b) > 0 {
		return b, true
	}

	normalized := translateManifestConstraint(trimmed)
	if normalized == "" {
		return nil, false
	}
	b, err := sbom.ParseRange(normalized)
	if err != nil || len(b) == 0 {
		return nil, false
	}
	return b, true
}

func translateManifestConstraint(c string) string {
	c = strings.TrimSpace(c)
	if m := mavenBracketRange.FindStringSubmatch(c); m != nil {
		var parts []string
		if lo := coerceSemver(m[2]); lo != "" {
			op := ">="
			if m[1] == "(" {
				op = ">"
			}
			parts = append(parts, op+lo)
		}
		if hi := coerceSemver(m[3]); hi != "" {
			op := "<="
			if m[4] == ")" {
				op = "<"
			}
			parts = append(parts, op+hi)
		}
		return strings.Join(parts, ", ")
	}
	if m := pyCompatPattern.FindStringSubmatch(c); m != nil {
		maj, _ := strconv.Atoi(m[1])
		minVer, _ := strconv.Atoi(m[2])
		patch := 0
		if m[3] != "" {
			patch, _ = strconv.Atoi(m[3])
			return fmt.Sprintf(">=%d.%d.%d, <%d.%d.0", maj, minVer, patch, maj, minVer+1)
		}
		return fmt.Sprintf(">=%d.%d.0, <%d.0.0", maj, minVer, maj+1)
	}
	if m := caretPattern.FindStringSubmatch(c); m != nil {
		maj, _ := strconv.Atoi(m[1])
		minVer := parseWildcardNum(m[2])
		patch := parseWildcardNum(m[3])
		lower := fmt.Sprintf("%d.%d.%d", maj, minVer, patch)
		var upper string
		switch {
		case maj > 0:
			upper = fmt.Sprintf("%d.0.0", maj+1)
		case minVer > 0:
			upper = fmt.Sprintf("0.%d.0", minVer+1)
		default:
			upper = fmt.Sprintf("0.0.%d", patch+1)
		}
		return fmt.Sprintf(">=%s, <%s", lower, upper)
	}
	if m := tildePattern.FindStringSubmatch(c); m != nil {
		maj, _ := strconv.Atoi(m[1])
		if m[2] == "" || m[2] == "x" || m[2] == "*" {
			return fmt.Sprintf(">=%d.0.0, <%d.0.0", maj, maj+1)
		}
		minVer, _ := strconv.Atoi(m[2])
		patch := parseWildcardNum(m[3])
		return fmt.Sprintf(">=%d.%d.%d, <%d.%d.0", maj, minVer, patch, maj, minVer+1)
	}

	// Space- or comma-separated comparators (>=1.0.0 <2.0.0, ==1.2.3, etc.).
	cleaned := strings.ReplaceAll(c, "==", "=")
	matches := comparatorSplitRe.FindAllString(cleaned, -1)
	if len(matches) > 0 {
		var terms []string
		for _, tok := range matches {
			tok = strings.TrimSpace(tok)
			for _, op := range []string{">=", "<=", ">", "<", "="} {
				if rest, ok := strings.CutPrefix(tok, op); ok {
					if sv := coerceSemver(rest); sv != "" {
						terms = append(terms, op+sv)
					}
					break
				}
			}
		}
		if len(terms) > 0 {
			return strings.Join(terms, ", ")
		}
	}

	if sv := coerceSemver(c); sv != "" && !strings.ContainsAny(c, "*xX") {
		return "=" + sv
	}
	return ""
}

func parseWildcardNum(s string) int {
	if s == "" || s == "x" || s == "*" || s == "X" {
		return 0
	}
	n, _ := strconv.Atoi(s)
	return n
}

func coerceSemver(raw string) string {
	v := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(raw), "v"))
	if v == "" {
		return ""
	}
	if sbom.VersionKey(v) != "" {
		return v
	}
	var suffix string
	base := v
	if idx := strings.IndexAny(base, "-+"); idx >= 0 {
		suffix = base[idx:]
		base = base[:idx]
	}
	parts := strings.Split(base, ".")
	switch len(parts) {
	case 1:
		candidate := parts[0] + ".0.0" + suffix
		if sbom.VersionKey(candidate) != "" {
			return candidate
		}
	case 2:
		candidate := parts[0] + "." + parts[1] + ".0" + suffix
		if sbom.VersionKey(candidate) != "" {
			return candidate
		}
	default:
		if len(parts) > 3 {
			candidate := strings.Join(parts[:3], ".") + suffix
			if sbom.VersionKey(candidate) != "" {
				return candidate
			}
		}
	}
	return ""
}

func mapTrivyMatchesToPinned(pinned []PinnedComponent, matches []TrivyVulnMatch, dst map[int][]TrivyVulnMatch) {
	byRef := make(map[string]int, len(pinned))
	byPURL := make(map[string][]int, len(pinned))
	byNameVer := make(map[string][]int, len(pinned))

	for i, p := range pinned {
		if p.BOMRef != "" {
			byRef[p.BOMRef] = i
		}
		if p.PURL != "" {
			byPURL[strings.ToLower(p.PURL)] = append(byPURL[strings.ToLower(p.PURL)], i)
		}
		if fb := buildFallbackPURL(p.Ecosystem, p.Name, p.Version); fb != "" {
			byPURL[strings.ToLower(fb)] = append(byPURL[strings.ToLower(fb)], i)
		}
		nvKey := normalizeComparablePkg(p.Name) + "@" + strings.TrimSpace(p.Version)
		byNameVer[nvKey] = append(byNameVer[nvKey], i)
	}

	for _, m := range matches {
		if m.BOMRef != "" {
			if idx, ok := byRef[m.BOMRef]; ok {
				dst[idx] = append(dst[idx], m)
				continue
			}
		}
		if m.PURL != "" {
			if idxs := byPURL[strings.ToLower(m.PURL)]; len(idxs) > 0 {
				for _, idx := range idxs {
					dst[idx] = append(dst[idx], m)
				}
				continue
			}
		}
		nvKey := normalizeComparablePkg(m.PkgName) + "@" + strings.TrimSpace(m.InstalledVersion)
		for _, idx := range byNameVer[nvKey] {
			dst[idx] = append(dst[idx], m)
		}
	}
}

func normalizeComparablePkg(name string) string {
	n := strings.ToLower(strings.TrimSpace(name))
	if strings.Contains(n, ":") && !strings.HasPrefix(n, "@") {
		return n
	}
	// Normalize Maven group/artifact vs group:artifact when non-scoped.
	if !strings.HasPrefix(n, "@") && strings.Count(n, "/") == 1 && strings.Contains(strings.SplitN(n, "/", 2)[0], ".") {
		return strings.ReplaceAll(n, "/", ":")
	}
	return n
}

type scanFindingRef struct {
	ID      string
	TrackID string
}

type scanFindingIndex struct {
	byPkgAndID map[string]scanFindingRef
	byBareID   map[string]scanFindingRef
}

func buildScanFindingIndex(findings []models.Finding) *scanFindingIndex {
	idx := &scanFindingIndex{
		byPkgAndID: make(map[string]scanFindingRef),
		byBareID:   make(map[string]scanFindingRef),
	}
	for _, f := range findings {
		status := strings.ToLower(strings.TrimSpace(f.Status))
		verif := strings.ToLower(strings.TrimSpace(f.VerificationStatus))
		tier := strings.ToLower(strings.TrimSpace(f.ConfidenceTier))
		if status == "false_positive" || status == "ignored" || verif == "rejected" || tier == "rejected" {
			continue
		}
		pkg, ruleID := extractFindingPkgAndRule(f)
		ids := extractFindingAdvisoryIDs(f, ruleID)
		if len(ids) == 0 {
			continue
		}
		ref := scanFindingRef{ID: f.ID, TrackID: f.TrackID}
		normPkg := normalizeComparablePkg(pkg)
		for _, advID := range ids {
			if normPkg != "" {
				k := normPkg + "\x00" + advID
				if _, exists := idx.byPkgAndID[k]; !exists {
					idx.byPkgAndID[k] = ref
				}
			} else {
				if _, exists := idx.byBareID[advID]; !exists {
					idx.byBareID[advID] = ref
				}
			}
		}
	}
	return idx
}

func (idx *scanFindingIndex) Match(compName string, upperIDs map[string]bool) (scanFindingRef, bool) {
	if idx == nil {
		return scanFindingRef{}, false
	}
	normPkg := normalizeComparablePkg(compName)
	sortedIDs := make([]string, 0, len(upperIDs))
	for id := range upperIDs {
		sortedIDs = append(sortedIDs, id)
	}
	sort.Strings(sortedIDs)

	for _, id := range sortedIDs {
		if ref, ok := idx.byPkgAndID[normPkg+"\x00"+id]; ok {
			return ref, true
		}
	}
	for _, id := range sortedIDs {
		if ref, ok := idx.byBareID[id]; ok {
			return ref, true
		}
	}
	return scanFindingRef{}, false
}

func extractFindingPkgAndRule(f models.Finding) (string, string) {
	var ev struct {
		PackageName string `json:"package_name"`
		RuleID      string `json:"rule_id"`
	}
	if strings.TrimSpace(f.EvidenceJSON) != "" {
		_ = json.Unmarshal([]byte(f.EvidenceJSON), &ev)
	}
	pkg := strings.TrimSpace(ev.PackageName)
	if pkg == "" && strings.TrimSpace(f.FindingMetadata) != "" {
		var meta map[string]any
		if json.Unmarshal([]byte(f.FindingMetadata), &meta) == nil {
			if v, ok := meta["package_name"].(string); ok {
				pkg = strings.TrimSpace(v)
			} else if dr, ok := meta["dependency_reachability"].(map[string]any); ok {
				if v, ok := dr["package_name"].(string); ok {
					pkg = strings.TrimSpace(v)
				}
			}
		}
	}
	return pkg, strings.TrimSpace(ev.RuleID)
}

var advisoryTokenSplitter = regexp.MustCompile(`[\s,;]+`)

func extractFindingAdvisoryIDs(f models.Finding, evidenceRuleID string) []string {
	seen := map[string]bool{}
	var out []string
	addTokens := func(raw string) {
		for _, tok := range advisoryTokenSplitter.Split(strings.TrimSpace(raw), -1) {
			upper := strings.ToUpper(strings.Trim(tok, "()[]\"'"))
			if upper == "" || seen[upper] {
				continue
			}
			seen[upper] = true
			out = append(out, upper)
		}
	}
	addTokens(f.CVE)
	addTokens(f.MatchedRuleCode)
	addTokens(evidenceRuleID)
	return out
}

func existingMatchesAdvisory(ev models.SBOMComponentVuln, upperIDs map[string]bool) bool {
	if upperIDs[strings.ToUpper(strings.TrimSpace(ev.AdvisoryID))] {
		return true
	}
	for _, a := range parseJSONStringSlice(ev.AliasesJSON) {
		if upperIDs[strings.ToUpper(strings.TrimSpace(a))] {
			return true
		}
	}
	return false
}

func parseJSONStringSlice(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var items []string
	_ = json.Unmarshal([]byte(raw), &items)
	return items
}

func buildCompositeFeedVersion(kevVer, trivyVer, epssVer string) string {
	var parts []string
	if kevVer != "" {
		parts = append(parts, "kev:"+kevVer)
	}
	if trivyVer != "" {
		parts = append(parts, "trivy:"+trivyVer)
	}
	if epssVer != "" {
		parts = append(parts, "epss:"+epssVer)
	}
	if len(parts) == 0 {
		return "osv:live"
	}
	return truncateRaw(strings.Join(parts, "|"), 160)
}
