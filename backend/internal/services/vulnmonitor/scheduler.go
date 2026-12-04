package vulnmonitor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/sandbox"
	"github.com/aicr/platform/internal/services/sbom"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const DefaultDailyTime = "03:00"

type Monitor struct {
	mu              sync.RWMutex
	db              *gorm.DB
	HTTPClient      *http.Client
	OSVBaseURL      string
	KEVURL          string
	EPSSBaseURL     string
	TrivyRunner     TrivySBOMRunner
	LicenseResolver *sbom.LicenseResolver
	NowFunc         func() time.Time
	cachedOSV       *OSVClient
	cachedOSVURL    string

	runMu            sync.Mutex
	running          bool
	activeDone       chan struct{}
	lastRun          *models.ComponentVulnSyncRun
	lastErr          error
	lastScheduledDay string

	schedulerActive bool
	startOnce       sync.Once
	stopOnce        sync.Once
	stopCh          chan struct{}
}

var (
	defaultMonitorOnce sync.Once
	defaultMonitorInst *Monitor
)

func NewMonitor(db *gorm.DB) *Monitor {
	return &Monitor{
		db:          db,
		HTTPClient:  &http.Client{Timeout: 45 * time.Second},
		TrivyRunner: DefaultTrivySBOMRunner{},
		NowFunc:     time.Now,
		stopCh:      make(chan struct{}),
	}
}

func DefaultMonitor(db *gorm.DB) *Monitor {
	defaultMonitorOnce.Do(func() {
		m := NewMonitor(db)
		m.LicenseResolver = sbom.DefaultLicenseResolver()
		defaultMonitorInst = m
	})
	if db != nil {
		defaultMonitorInst.SetDB(db)
	}
	return defaultMonitorInst
}

func (m *Monitor) SetDB(db *gorm.DB) {
	m.mu.Lock()
	m.db = db
	m.mu.Unlock()
}

func (m *Monitor) getDB() *gorm.DB {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.db
}

func (m *Monitor) now() time.Time {
	m.mu.RLock()
	fn := m.NowFunc
	m.mu.RUnlock()
	if fn != nil {
		return fn()
	}
	return time.Now()
}

func (m *Monitor) IsRunning() bool {
	m.runMu.Lock()
	defer m.runMu.Unlock()
	return m.running
}

func ParseDailyTime(raw string) (int, int) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		trimmed = DefaultDailyTime
	}
	parts := strings.Split(trimmed, ":")
	if len(parts) != 2 {
		return 3, 0
	}
	h, err1 := strconv.Atoi(strings.TrimSpace(parts[0]))
	minVal, err2 := strconv.Atoi(strings.TrimSpace(parts[1]))
	if err1 != nil || err2 != nil || h < 0 || h > 23 || minVal < 0 || minVal > 59 {
		return 3, 0
	}
	return h, minVal
}

// IsSchedulerStarted reports whether the background daily scheduler is active in this process.
func (m *Monitor) IsSchedulerStarted() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.schedulerActive
}

// StartDailyScheduler launches a background ticker checking once per minute for the daily rematch window,
// and triggers a one-time startup bootstrap if latest SBOM snapshots lack completed vulnerability runs or licenses.
func (m *Monitor) StartDailyScheduler() {
	m.startOnce.Do(func() {
		m.mu.Lock()
		m.schedulerActive = true
		m.mu.Unlock()
		go m.bootstrapInitialSync()
		go func() {
			ticker := time.NewTicker(time.Minute)
			defer ticker.Stop()
			for {
				select {
				case <-ticker.C:
					m.checkDailyTick()
				case <-m.stopCh:
					return
				}
			}
		}()
	})
}

func (m *Monitor) bootstrapInitialSync() {
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-m.stopCh:
		return
	}

	db := m.getDB()
	if db == nil {
		return
	}
	var latestSnapshots []struct {
		ID                  string
		CreatedAt           time.Time
		UnknownLicenseCount int
	}
	if err := db.Table("sbom_snapshots AS s").
		Select("s.id, s.created_at, s.unknown_license_count").
		Joins("JOIN projects p ON p.id = s.project_id AND p.deleted_at IS NULL").
		Joins("JOIN scan_tasks t ON t.id = s.scan_id AND t.project_id = p.id AND t.deleted_at IS NULL").
		Where("s.deleted_at IS NULL AND s.is_latest = true").
		Scan(&latestSnapshots).Error; err != nil || len(latestSnapshots) == 0 {
		return
	}

	var completedRuns []models.ComponentVulnSyncRun
	_ = db.Where("completed_at IS NOT NULL").Order("completed_at DESC").Limit(1).Find(&completedRuns).Error

	needsBootstrap := len(completedRuns) == 0
	if !needsBootstrap {
		lastDone := *completedRuns[0].CompletedAt
		for _, snap := range latestSnapshots {
			if snap.CreatedAt.After(lastDone) || snap.UnknownLicenseCount > 0 {
				needsBootstrap = true
				break
			}
		}
	}
	if needsBootstrap {
		_, _, _ = m.TriggerRematch(context.Background(), "startup_bootstrap", 0)
	}
}

func (m *Monitor) Stop() {
	m.stopOnce.Do(func() {
		close(m.stopCh)
	})
}

func (m *Monitor) checkDailyTick() {
	now := m.now()
	targetHour, targetMin := ParseDailyTime(os.Getenv("VULN_MONITOR_DAILY_TIME"))
	today := now.Format("2006-01-02")

	nowMinutes := now.Hour()*60 + now.Minute()
	targetMinutes := targetHour*60 + targetMin
	if nowMinutes < targetMinutes || nowMinutes >= targetMinutes+5 {
		return
	}

	m.runMu.Lock()
	if m.lastScheduledDay == today || m.running {
		m.runMu.Unlock()
		return
	}
	m.lastScheduledDay = today
	m.runMu.Unlock()

	if isSandboxAvailable() {
		if sandbox.DefaultMaintenanceManager().TriggerTrivyDBUpdate() {
			m.waitForTrivyDBRefresh(3 * time.Minute)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	if _, err := m.RunRematch(ctx, "scheduled"); err != nil {
		log.Printf("[VulnMonitor] scheduled rematch finished with error: %v", err)
	}
}

func (m *Monitor) waitForTrivyDBRefresh(maxWait time.Duration) {
	deadline := time.Now().Add(maxWait)
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for time.Now().Before(deadline) {
		if !sandbox.DefaultMaintenanceManager().TrivyDBStatus().Running {
			return
		}
		select {
		case <-ticker.C:
		case <-m.stopCh:
			return
		}
	}
}

// TriggerRematch starts an asynchronous rematch (or attaches to an in-flight run)
// and waits up to `wait`. Returns (run, false, err) if completed in time, or (nil, true, nil) if still running.
func (m *Monitor) TriggerRematch(ctx context.Context, trigger string, wait time.Duration) (*models.ComponentVulnSyncRun, bool, error) {
	m.runMu.Lock()
	if m.running {
		doneCh := m.activeDone
		m.runMu.Unlock()
		return m.waitForRun(ctx, doneCh, wait)
	}
	if m.getDB() == nil {
		m.runMu.Unlock()
		return nil, false, errors.New("database unavailable")
	}

	m.running = true
	doneCh := make(chan struct{})
	m.activeDone = doneCh
	m.lastRun = nil
	m.lastErr = nil
	m.runMu.Unlock()

	go func() {
		bgCtx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
		defer cancel()
		run, err := m.executeRematch(bgCtx, trigger)
		m.runMu.Lock()
		m.lastRun = run
		m.lastErr = err
		m.running = false
		close(doneCh)
		m.runMu.Unlock()
	}()

	return m.waitForRun(ctx, doneCh, wait)
}

func (m *Monitor) waitForRun(ctx context.Context, doneCh <-chan struct{}, wait time.Duration) (*models.ComponentVulnSyncRun, bool, error) {
	if wait <= 0 {
		select {
		case <-doneCh:
			return m.snapshotLastRun()
		default:
			return nil, true, nil
		}
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-doneCh:
		return m.snapshotLastRun()
	case <-timer.C:
		return nil, true, nil
	case <-ctx.Done():
		return nil, true, nil
	}
}

func (m *Monitor) snapshotLastRun() (*models.ComponentVulnSyncRun, bool, error) {
	m.runMu.Lock()
	defer m.runMu.Unlock()
	if m.lastRun == nil {
		return nil, false, m.lastErr
	}
	cp := *m.lastRun
	return &cp, false, m.lastErr
}

// RunRematch executes a full rematch synchronously (guarded so concurrent calls share or wait).
func (m *Monitor) RunRematch(ctx context.Context, trigger string) (*models.ComponentVulnSyncRun, error) {
	m.runMu.Lock()
	if m.running {
		doneCh := m.activeDone
		m.runMu.Unlock()
		select {
		case <-doneCh:
			run, _, err := m.snapshotLastRun()
			return run, err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	m.running = true
	doneCh := make(chan struct{})
	m.activeDone = doneCh
	m.lastRun = nil
	m.lastErr = nil
	m.runMu.Unlock()

	run, err := m.executeRematch(ctx, trigger)

	m.runMu.Lock()
	m.lastRun = run
	m.lastErr = err
	m.running = false
	close(doneCh)
	m.runMu.Unlock()
	return run, err
}

type projectDigestMeta struct {
	ID      string
	Name    string
	OwnerID string
}

func (m *Monitor) executeRematch(ctx context.Context, trigger string) (*models.ComponentVulnSyncRun, error) {
	db := m.getDB()
	if db == nil {
		return nil, errors.New("database unavailable")
	}
	if strings.TrimSpace(trigger) == "" {
		trigger = "manual"
	}

	startedAt := m.now()
	run := &models.ComponentVulnSyncRun{
		Trigger:     trigger,
		Status:      "running",
		StartedAt:   startedAt,
		SummaryJSON: "{}",
	}
	if err := db.WithContext(ctx).Create(run).Error; err != nil {
		return nil, fmt.Errorf("create sync run: %w", err)
	}

	failRun := func(cause error) (*models.ComponentVulnSyncRun, error) {
		fin := m.now()
		run.Status = "failed"
		run.CompletedAt = &fin
		run.DurationMs = fin.Sub(startedAt).Milliseconds()
		run.ErrorMsg = cause.Error()
		_ = db.WithContext(ctx).Save(run).Error
		return run, cause
	}

	// Load all latest SBOM snapshots belonging to non-deleted projects & scan_tasks.
	var snapshots []models.SBOMSnapshot
	if err := db.WithContext(ctx).Table("sbom_snapshots AS s").
		Select("s.*").
		Joins("JOIN projects p ON p.id = s.project_id AND p.deleted_at IS NULL").
		Joins("JOIN scan_tasks t ON t.id = s.scan_id AND t.project_id = p.id AND t.deleted_at IS NULL").
		Where("s.deleted_at IS NULL AND s.is_latest = true").
		Find(&snapshots).Error; err != nil {
		return failRun(fmt.Errorf("load latest sbom snapshots: %w", err))
	}

	snapshotIDs := make([]string, 0, len(snapshots))
	projectIDs := make([]string, 0, len(snapshots))
	scanIDs := make([]string, 0, len(snapshots))
	projectIDSet := map[string]bool{}
	scanIDSet := map[string]bool{}
	for _, s := range snapshots {
		snapshotIDs = append(snapshotIDs, s.ID)
		if s.ProjectID != "" && !projectIDSet[s.ProjectID] {
			projectIDSet[s.ProjectID] = true
			projectIDs = append(projectIDs, s.ProjectID)
		}
		if s.ScanID != "" && !scanIDSet[s.ScanID] {
			scanIDSet[s.ScanID] = true
			scanIDs = append(scanIDs, s.ScanID)
		}
	}

	projectMetaMap := make(map[string]projectDigestMeta, len(projectIDs))
	if len(projectIDs) > 0 {
		var projects []models.Project
		if err := db.WithContext(ctx).Select("id, name, owner_id").Where("id IN ? AND deleted_at IS NULL", projectIDs).Find(&projects).Error; err == nil {
			for _, p := range projects {
				projectMetaMap[p.ID] = projectDigestMeta{ID: p.ID, Name: p.Name, OwnerID: p.OwnerID}
			}
		}
	}

	m.mu.RLock()
	httpClient := m.HTTPClient
	osvURL := m.OSVBaseURL
	kevURL := m.KEVURL
	epssURL := m.EPSSBaseURL
	trivyRunner := m.TrivyRunner
	licenseResolver := m.LicenseResolver
	m.mu.RUnlock()

	// Backfill missing/UNKNOWN licenses on existing latest snapshots before loading components.
	if licenseResolver != nil && len(snapshotIDs) > 0 {
		licCtx, licCancel := context.WithTimeout(ctx, 25*time.Second)
		if enriched, licErr := licenseResolver.BackfillSnapshotLicenses(licCtx, db, snapshotIDs); licErr != nil {
			log.Printf("[VulnMonitor] license backfill warning: %v", licErr)
		} else if enriched > 0 {
			log.Printf("[VulnMonitor] backfilled %d missing SBOM component licenses across %d snapshots", enriched, len(snapshotIDs))
		}
		licCancel()
	}

	var components []models.SBOMComponent
	if len(snapshotIDs) > 0 {
		if err := db.WithContext(ctx).Where("snapshot_id IN ? AND deleted_at IS NULL", snapshotIDs).Find(&components).Error; err != nil {
			return failRun(fmt.Errorf("load sbom components: %w", err))
		}
	}

	var existingVulns []models.SBOMComponentVuln
	if len(projectIDs) > 0 {
		if err := db.WithContext(ctx).Where("project_id IN ? AND deleted_at IS NULL", projectIDs).Find(&existingVulns).Error; err != nil {
			return failRun(fmt.Errorf("load existing sbom component vulns: %w", err))
		}
	}

	findingsByScanID := make(map[string][]models.Finding, len(scanIDs))
	if len(scanIDs) > 0 {
		var scanFindings []models.Finding
		if err := db.WithContext(ctx).
			Select("id, scan_task_id, project_id, cve, matched_rule_code, status, verification_status, confidence_tier, evidence_json, finding_metadata, track_id").
			Where("scan_task_id IN ? AND deleted_at IS NULL", scanIDs).
			Find(&scanFindings).Error; err != nil {
			return failRun(fmt.Errorf("load scan findings: %w", err))
		}
		for _, f := range scanFindings {
			findingsByScanID[f.ScanTaskID] = append(findingsByScanID[f.ScanTaskID], f)
		}
	}

	m.mu.Lock()
	resolvedOSVURL := osvURL
	if strings.TrimSpace(resolvedOSVURL) == "" {
		resolvedOSVURL = OSVBaseURL()
	}
	if m.cachedOSV == nil || m.cachedOSVURL != resolvedOSVURL {
		m.cachedOSV = NewOSVClient(resolvedOSVURL, httpClient)
		m.cachedOSVURL = resolvedOSVURL
	} else if httpClient != nil {
		m.cachedOSV.HTTPClient = httpClient
	}
	osvClient := m.cachedOSV
	m.mu.Unlock()

	kevClient := NewKEVClient(kevURL, httpClient)
	epssClient := NewEPSSClient(epssURL, httpClient)
	if trivyRunner == nil {
		trivyRunner = DefaultTrivySBOMRunner{}
	}

	matchOut, matchErr := MatchSnapshots(ctx, MatchInput{
		Now:                  startedAt,
		Snapshots:            snapshots,
		Components:           components,
		ExistingVulns:        existingVulns,
		ScanFindingsByScanID: findingsByScanID,
	}, FeedProviders{
		OSV:         osvClient,
		KEV:         kevClient,
		EPSS:        epssClient,
		TrivyRunner: trivyRunner,
	})

	// Persist feed health rows even if primary or secondary feeds had errors.
	if matchOut != nil {
		m.persistFeedSummaries(ctx, db, osvClient.BaseURL, kevClient.URL, epssClient.BaseURL, matchOut.FeedSummaries)
	}
	if matchErr != nil {
		return failRun(matchErr)
	}

	// Upsert active SBOMComponentVuln matches.
	if len(matchOut.Upserts) > 0 {
		upsertCols := []string{
			"snapshot_id", "component_id", "ecosystem", "component_name", "purl",
			"version", "version_constraint", "manifest_path", "usage_status",
			"aliases_json", "title", "summary", "severity", "cvss_score", "cwe",
			"fixed_version", "published_at", "sources_json", "confidence_level",
			"in_kev", "epss_score", "feed_version", "match_kind", "origin",
			"linked_finding_id", "linked_track_id", "priority_score", "priority_tier",
			"status", "first_detected_at", "last_seen_at", "resolved_at", "alerted_at",
			"deleted_at", "updated_at",
		}
		if err := db.WithContext(ctx).Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "project_id"}, {Name: "purl_key"}, {Name: "version_key"}, {Name: "advisory_id"}},
			DoUpdates: clause.AssignmentColumns(upsertCols),
		}).CreateInBatches(&matchOut.Upserts, 100).Error; err != nil {
			return failRun(fmt.Errorf("upsert sbom component vulns: %w", err))
		}
	}

	// Apply withdrawn / resolved transitions.
	for _, tr := range matchOut.Transitions {
		if tr.ID == "" {
			continue
		}
		updates := map[string]any{
			"status":      tr.Status,
			"resolved_at": tr.ResolvedAt,
			"updated_at":  startedAt,
		}
		if !tr.LastSeenAt.IsZero() {
			updates["last_seen_at"] = tr.LastSeenAt
		}
		if err := db.WithContext(ctx).Model(&models.SBOMComponentVuln{}).Where("id = ?", tr.ID).Updates(updates).Error; err != nil {
			return failRun(fmt.Errorf("transition sbom component vuln %s: %w", tr.ID, err))
		}
	}

	// Send aggregated delta digest notifications (1 per affected project per recipient) and stamp alerted_at.
	notificationsSent := m.deliverDeltaDigestNotifications(ctx, db, run.ID, startedAt, projectMetaMap, matchOut.Alertable)

	finishedAt := m.now()
	stats := matchOut.RunStats
	run.CoveredProjects = stats.CoveredProjects
	run.StaleProjects = stats.StaleProjects
	run.UniquePinnedComponents = stats.UniquePinnedComponents
	run.UniqueUnpinnedComponents = stats.UniqueUnpinnedComponents
	run.ActiveConfirmedCount = stats.ActiveConfirmedCount
	run.PotentialUnpinnedCount = stats.PotentialUnpinnedCount
	run.ProductionAffectedCount = stats.ProductionAffectedCount
	run.KEVAffectedCount = stats.KEVAffectedCount
	run.AddedCount = stats.AddedCount
	run.NewlyDisclosedCount = stats.NewlyDisclosedCount
	run.KEVEscalatedCount = stats.KEVEscalatedCount
	run.ResolvedCount = stats.ResolvedCount
	run.WithdrawnCount = stats.WithdrawnCount
	run.CompletedAt = &finishedAt
	run.DurationMs = finishedAt.Sub(startedAt).Milliseconds()

	if len(matchOut.Warnings) > 0 {
		run.Status = "completed_with_warnings"
		run.ErrorMsg = strings.Join(matchOut.Warnings, "; ")
	} else {
		run.Status = "completed"
		run.ErrorMsg = ""
	}

	summaryBytes, _ := json.Marshal(map[string]any{
		"notifications_sent": notificationsSent,
		"alertable_matches":  len(matchOut.Alertable),
		"trivy_skipped":      matchOut.FeedSummaries.TrivyResult.Skipped,
		"warnings":           matchOut.Warnings,
	})
	run.SummaryJSON = string(summaryBytes)

	if err := db.WithContext(ctx).Save(run).Error; err != nil {
		return run, fmt.Errorf("finalize sync run: %w", err)
	}
	return run, nil
}

func (m *Monitor) persistFeedSummaries(ctx context.Context, db *gorm.DB, osvURL, kevURL, epssURL string, fs FeedSyncSummary) {
	if fs.OSVAttempted != nil {
		_ = UpsertFeedStatus(ctx, db, FeedStatusUpdate{
			FeedName:     FeedNameOSV,
			DisplayName:  "OSV.dev Advisory API",
			SourceURL:    osvURL,
			FeedVersion:  "v1",
			AttemptedAt:  fs.OSVAttempted,
			SucceededAt:  fs.OSVSucceeded,
			RecordCount:  fs.OSVRecordCount,
			HasRecordCnt: fs.OSVSucceeded != nil,
			LastError:    fs.OSVError,
		})
	}

	trivyErr := firstNonEmpty(fs.TrivyError, fs.TrivyResult.LastError)
	if fs.TrivyResult.LastAttempt != nil || fs.TrivyResult.LastSuccess != nil || fs.TrivyResult.FeedVersion != "" || trivyErr != "" {
		_ = UpsertFeedStatus(ctx, db, FeedStatusUpdate{
			FeedName:     FeedNameTrivyDB,
			DisplayName:  "Trivy Vulnerability DB",
			SourceURL:    "ghcr.io/aquasecurity/trivy-db",
			FeedVersion:  fs.TrivyResult.FeedVersion,
			AttemptedAt:  fs.TrivyResult.LastAttempt,
			SucceededAt:  fs.TrivyResult.LastSuccess,
			RecordCount:  len(fs.TrivyResult.Matches),
			HasRecordCnt: !fs.TrivyResult.Skipped && trivyErr == "",
			LastError:    trivyErr,
		})
	}

	if fs.KEVAttempted != nil {
		_ = UpsertFeedStatus(ctx, db, FeedStatusUpdate{
			FeedName:     FeedNameCISAKEV,
			DisplayName:  "CISA Known Exploited Vulnerabilities",
			SourceURL:    kevURL,
			FeedVersion:  fs.KEVVersion,
			AttemptedAt:  fs.KEVAttempted,
			SucceededAt:  fs.KEVSucceeded,
			RecordCount:  fs.KEVRecordCount,
			HasRecordCnt: fs.KEVSucceeded != nil,
			LastError:    fs.KEVError,
		})
	}

	if fs.EPSSAttempted != nil {
		_ = UpsertFeedStatus(ctx, db, FeedStatusUpdate{
			FeedName:     FeedNameEPSS,
			DisplayName:  "FIRST EPSS Exploit Prediction",
			SourceURL:    epssURL,
			FeedVersion:  fs.EPSSVersion,
			AttemptedAt:  fs.EPSSAttempted,
			SucceededAt:  fs.EPSSSucceeded,
			RecordCount:  fs.EPSSRecordCount,
			HasRecordCnt: fs.EPSSSucceeded != nil,
			LastError:    fs.EPSSError,
		})
	}
}

func (m *Monitor) deliverDeltaDigestNotifications(
	ctx context.Context,
	db *gorm.DB,
	runID string,
	alertedAt time.Time,
	projects map[string]projectDigestMeta,
	alertable []models.SBOMComponentVuln,
) int {
	if len(alertable) == 0 || db == nil {
		return 0
	}

	byProject := make(map[string][]models.SBOMComponentVuln)
	var projectOrder []string
	for _, v := range alertable {
		if !isRowAlertable(v) {
			continue
		}
		if _, ok := byProject[v.ProjectID]; !ok {
			projectOrder = append(projectOrder, v.ProjectID)
		}
		byProject[v.ProjectID] = append(byProject[v.ProjectID], v)
	}
	if len(projectOrder) == 0 {
		return 0
	}
	sort.Strings(projectOrder)

	var globalUsers []models.User
	_ = db.WithContext(ctx).Select("id").
		Where("role IN ? AND is_active = ? AND deleted_at IS NULL", []string{models.RoleSuperAdmin, models.RoleSecurityOfficer}, true).
		Find(&globalUsers).Error

	var ownerCandidates []string
	ownerSet := map[string]bool{}
	for _, pid := range projectOrder {
		if ownerID := strings.TrimSpace(projects[pid].OwnerID); ownerID != "" && !ownerSet[ownerID] {
			ownerSet[ownerID] = true
			ownerCandidates = append(ownerCandidates, ownerID)
		}
	}
	activeOwners := map[string]bool{}
	if len(ownerCandidates) > 0 {
		var owners []models.User
		if err := db.WithContext(ctx).Select("id").Where("id IN ? AND is_active = ? AND deleted_at IS NULL", ownerCandidates, true).Find(&owners).Error; err == nil {
			for _, u := range owners {
				activeOwners[u.ID] = true
			}
		}
	}

	totalCreated := 0
	for _, pid := range projectOrder {
		matches := byProject[pid]
		meta := projects[pid]
		projectName := firstNonEmpty(meta.Name, pid)

		recipientSet := map[string]bool{}
		var recipients []string
		if meta.OwnerID != "" && activeOwners[meta.OwnerID] {
			recipientSet[meta.OwnerID] = true
			recipients = append(recipients, meta.OwnerID)
		}
		for _, gu := range globalUsers {
			if gu.ID != "" && !recipientSet[gu.ID] {
				recipientSet[gu.ID] = true
				recipients = append(recipients, gu.ID)
			}
		}
		sort.Strings(recipients)

		notifications := BuildProjectDigestNotifications(runID, pid, projectName, recipients, matches)
		projectFailed := false
		for i := range notifications {
			res := db.WithContext(ctx).Clauses(clause.OnConflict{
				Columns:   []clause.Column{{Name: "user_id"}, {Name: "source_type"}, {Name: "source_id"}},
				DoNothing: true,
			}).Create(&notifications[i])
			if res.Error != nil {
				log.Printf("[VulnMonitor] create digest notification project=%s user=%s failed: %v", pid, notifications[i].UserID, res.Error)
				projectFailed = true
				continue
			}
			totalCreated += int(res.RowsAffected)
		}

		if !projectFailed && len(matches) > 0 {
			advisoryIDs := make([]string, 0, len(matches))
			for _, match := range matches {
				if match.AdvisoryID != "" {
					advisoryIDs = append(advisoryIDs, match.AdvisoryID)
				}
			}
			if len(advisoryIDs) > 0 {
				_ = db.WithContext(ctx).Model(&models.SBOMComponentVuln{}).
					Where("project_id = ? AND status = ? AND advisory_id IN ?", pid, StatusActive, advisoryIDs).
					Update("alerted_at", alertedAt).Error
			}
		}
	}
	return totalCreated
}

// BuildProjectDigestNotifications constructs 1 aggregated delta-digest Notification per recipient for a project.
func BuildProjectDigestNotifications(runID, projectID, projectName string, recipientUserIDs []string, matches []models.SBOMComponentVuln) []models.Notification {
	if len(matches) == 0 || len(recipientUserIDs) == 0 {
		return nil
	}
	notifSeverity := "high"
	critCount, highCount, kevCount, newlyDisclosed := 0, 0, 0, 0
	samples := make([]string, 0, 3)

	sorted := append([]models.SBOMComponentVuln(nil), matches...)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].PriorityScore != sorted[j].PriorityScore {
			return sorted[i].PriorityScore > sorted[j].PriorityScore
		}
		return sorted[i].AdvisoryID < sorted[j].AdvisoryID
	})

	for _, m := range sorted {
		sev := strings.ToLower(strings.TrimSpace(m.Severity))
		if sev == "critical" {
			critCount++
			notifSeverity = "critical"
		} else if sev == "high" {
			highCount++
		}
		if m.InKEV {
			kevCount++
			notifSeverity = "critical"
		}
		if m.Origin == OriginNewlyDisclosed {
			newlyDisclosed++
		}
		if len(samples) < 3 {
			samples = append(samples, fmt.Sprintf("%s@%s (%s)", m.ComponentName, m.Version, m.AdvisoryID))
		}
	}

	name := firstNonEmpty(projectName, projectID)
	title := truncateRaw(fmt.Sprintf("组件漏洞重匹告警：%s 新增 %d 项高风险影响", name, len(sorted)), 200)
	msg := fmt.Sprintf(
		"项目「%s」最新 SBOM 持续监测发现 %d 项需关注组件漏洞（严重 %d、高危 %d、CISA KEV %d、新披露 %d）。代表项：%s。",
		name, len(sorted), critCount, highCount, kevCount, newlyDisclosed, strings.Join(samples, "，"),
	)
	sourceID := truncateRaw(runID+":"+projectID, 80)
	link := "/sbom?project_id=" + projectID + "&vuln_filter=affected"

	out := make([]models.Notification, 0, len(recipientUserIDs))
	for _, uid := range recipientUserIDs {
		if strings.TrimSpace(uid) == "" {
			continue
		}
		out = append(out, models.Notification{
			UserID:     uid,
			Type:       notifSeverity,
			Title:      title,
			Message:    msg,
			Link:       link,
			SourceType: "sbom_vuln_digest",
			SourceID:   sourceID,
		})
	}
	return out
}
