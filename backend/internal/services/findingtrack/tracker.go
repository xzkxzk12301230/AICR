package findingtrack

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/scan"
	"gorm.io/gorm"
)

// mu serializes track writes in this process. Matching reads every track of
// a project branch before writing, and the backend runs as one instance.
var mu sync.Mutex

// nowFunc is replaced in tests that need deterministic timestamps.
var nowFunc = time.Now

// Review carries the analyst behind a status change made in AICR.
type Review struct {
	Reviewer string
	Comment  string
}

type syncer struct {
	db            *gorm.DB
	now           time.Time
	tasks         map[string]*models.ScanTask
	projects      map[string]*models.Project
	trackCache    map[string]*models.FindingTrack
	latestCache   map[string]*models.Finding
	earliestCache map[string]*models.Finding
}

func newSyncer(db *gorm.DB) *syncer {
	return &syncer{db: db, now: nowFunc(), tasks: map[string]*models.ScanTask{}, projects: map[string]*models.Project{}}
}

func terminalScanStatus(status string) bool {
	switch status {
	case "completed", "completed_with_warnings", "failed", "cancelled":
		return true
	}
	return false
}

// ObserveScan matches a finished scan's findings to stable identities,
// refreshes the matched tracks and, after a complete full scan, marks the
// branch's open tracks it no longer found as resolved. It is idempotent.
func ObserveScan(db *gorm.DB, scanID string) error {
	mu.Lock()
	defer mu.Unlock()
	return newSyncer(db).observeScan(scanID, true)
}

// ApplyReview records an analyst decision made on the given finding rows.
func ApplyReview(db *gorm.DB, rowIDs []string, review Review) error {
	mu.Lock()
	defer mu.Unlock()
	s := newSyncer(db)
	rows, err := s.linkRows(rowIDs)
	if err != nil {
		return err
	}
	for i := range rows {
		if rows[i].TrackID == "" {
			continue
		}
		if err := s.recompute(rows[i].TrackID, &review, &rows[i]); err != nil {
			return err
		}
	}
	return nil
}

// SyncRows refreshes the tracks of rows that changed outside a scan
// completion, linking rows of already tracked scans that became reportable.
func SyncRows(db *gorm.DB, rowIDs []string) error {
	mu.Lock()
	defer mu.Unlock()
	s := newSyncer(db)
	rows, err := s.linkRows(rowIDs)
	if err != nil {
		return err
	}
	var trackIDs []string
	for _, row := range rows {
		if row.TrackID != "" {
			trackIDs = append(trackIDs, row.TrackID)
		}
	}
	if err := s.preloadObservations(trackIDs); err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, row := range rows {
		if row.TrackID == "" || seen[row.TrackID] {
			continue
		}
		seen[row.TrackID] = true
		if err := s.recompute(row.TrackID, nil, nil); err != nil {
			return err
		}
	}
	return nil
}

// SyncTracks recomputes tracks after their rows were deleted or restored; a
// track without any live observation becomes a tombstone.
func SyncTracks(db *gorm.DB, trackIDs []string) error {
	mu.Lock()
	defer mu.Unlock()
	s := newSyncer(db)
	if err := s.preloadObservations(trackIDs); err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, id := range trackIDs {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		if err := s.recompute(id, nil, nil); err != nil {
			return err
		}
	}
	return nil
}

// TrackIDsForProject lists the live tracks of a project, for callers that are
// about to hide or restore the whole project.
func TrackIDsForProject(db *gorm.DB, projectID string) []string {
	var ids []string
	db.Model(&models.FindingTrack{}).Where("project_id = ?", projectID).Pluck("id", &ids)
	return ids
}

// linkRows loads the rows and links those without a track by re-observing
// their (already tracked) scans without resolving anything.
func (s *syncer) linkRows(rowIDs []string) ([]models.Finding, error) {
	ids := uniqueStrings(rowIDs)
	if len(ids) == 0 {
		return nil, nil
	}
	var rows []models.Finding
	if err := trackingFindings(s.db.Unscoped()).Where("id IN ?", ids).Find(&rows).Error; err != nil {
		return nil, err
	}
	pendingScans := map[string]bool{}
	for _, row := range rows {
		if row.TrackID == "" && !row.DeletedAt.Valid {
			pendingScans[row.ScanTaskID] = true
		}
	}
	if len(pendingScans) == 0 {
		return rows, nil
	}
	relinked := false
	for scanID := range pendingScans {
		task := s.task(scanID)
		if task == nil || task.TracksSyncedAt == nil {
			// The scan has not been observed yet; its completion links the row.
			continue
		}
		if err := s.observeScan(scanID, false); err != nil {
			return nil, err
		}
		relinked = true
	}
	if !relinked {
		return rows, nil
	}
	rows = rows[:0]
	if err := trackingFindings(s.db.Unscoped()).Where("id IN ?", ids).Find(&rows).Error; err != nil {
		return nil, err
	}
	return rows, nil
}

type trackKey struct {
	ID           string
	Fingerprint  string
	SnippetHash  string
	RuleID       string
	FilePath     string
	FunctionName string
	Deleted      bool
}

func (s *syncer) observeScan(scanID string, allowResolve bool) error {
	task := s.task(scanID)
	if task == nil || !terminalScanStatus(task.Status) {
		return nil
	}
	project := s.project(task.ProjectID)
	if project == nil {
		return s.markScanSynced(task)
	}
	branch := NormalizeBranch(firstNonEmpty(task.Branch, project.RepoBranch))
	commit := firstNonEmpty(task.CommitSHA, scan.PrimarySourceRevision(task, project))
	if task.CommitSHA != commit || task.Branch == "" {
		task.CommitSHA = commit
		if task.Branch == "" {
			task.Branch = strings.TrimPrefix(strings.TrimSpace(project.RepoBranch), "refs/heads/")
		}
		if err := s.db.Model(&models.ScanTask{}).Where("id = ?", task.ID).
			UpdateColumns(map[string]interface{}{"commit_sha": task.CommitSHA, "branch": task.Branch}).Error; err != nil {
			return err
		}
	}

	var rows []models.Finding
	if err := trackingFindings(s.db).Where("scan_task_id = ?", task.ID).Order("line_number ASC, id ASC").Find(&rows).Error; err != nil {
		return err
	}
	observations := make([]Observation, len(rows))
	rules := make([]string, len(rows))
	hashes := make([]string, len(rows))
	bases := make([]string, len(rows))
	for i, row := range rows {
		observations[i] = Observe(row)
		rules[i] = RuleID(row)
		hashes[i] = SnippetHash(row)
		bases[i] = BaseFingerprint(task.ProjectID, rules[i], row.FilePath, hashes[i])
	}
	ordinals := assignOrdinals(rows, bases)
	fingerprints := make([]string, len(rows))
	for i := range rows {
		fingerprints[i] = OccurrenceFingerprint(bases[i], ordinals[i])
	}

	var existing []trackKey
	if err := s.db.Model(&models.FindingTrack{}).
		Select("id, fingerprint, snippet_hash, rule_id, file_path, function_name, deleted").
		Where("project_id = ? AND branch = ?", task.ProjectID, branch).
		Scan(&existing).Error; err != nil {
		return err
	}
	byID := make(map[string]*trackKey, len(existing))
	byFingerprint := make(map[string]*trackKey, len(existing))
	for i := range existing {
		byID[existing[i].ID] = &existing[i]
		byFingerprint[existing[i].Fingerprint] = &existing[i]
	}

	assigned := make([]string, len(rows))
	claimed := map[string]bool{}
	claim := func(i int, key *trackKey) {
		assigned[i] = key.ID
		claimed[key.ID] = true
	}
	// Rows linked by an earlier pass keep their track.
	for i, row := range rows {
		if key := byID[row.TrackID]; key != nil && !claimed[key.ID] {
			claim(i, key)
		}
	}
	// Exact fingerprint, including resolved tracks and tombstones, so an issue
	// that comes back keeps its finding_id.
	for i := range rows {
		if assigned[i] != "" {
			continue
		}
		if key := byFingerprint[fingerprints[i]]; key != nil && !claimed[key.ID] {
			claim(i, key)
		}
	}
	// The same code under the same rule in a moved or renamed file.
	refreshed := map[string]bool{}
	s.fuzzyMatch(rows, assigned, claimed, existing, func(i int, key *trackKey) bool {
		return key.RuleID == rules[i] && key.SnippetHash == hashes[i] && key.FilePath != NormalizePath(rows[i].FilePath)
	}, refreshed)
	// A model that quoted the same hit differently: same file, rule and
	// enclosing function.
	s.fuzzyMatch(rows, assigned, claimed, existing, func(i int, key *trackKey) bool {
		function := strings.TrimSpace(rows[i].FunctionName)
		return function != "" && key.RuleID == rules[i] && key.FilePath == NormalizePath(rows[i].FilePath) &&
			strings.EqualFold(key.FunctionName, function)
	}, refreshed)

	return s.db.Transaction(func(tx *gorm.DB) error {
		ts := &syncer{db: tx, now: s.now, tasks: s.tasks, projects: s.projects}
		touched := []string{}
		touchedSet := map[string]bool{}
		touch := func(id string) {
			if !touchedSet[id] {
				touchedSet[id] = true
				touched = append(touched, id)
			}
		}
		for i := range rows {
			if assigned[i] == "" {
				if !observations[i].Create {
					continue
				}
				track := models.FindingTrack{
					ID:              NewTrackID(),
					ProjectID:       task.ProjectID,
					Branch:          branch,
					Fingerprint:     fingerprints[i],
					SnippetHash:     hashes[i],
					RuleID:          rules[i],
					FilePath:        NormalizePath(rows[i].FilePath),
					FunctionName:    strings.TrimSpace(rows[i].FunctionName),
					FirstSeenScanID: task.ID,
					Status:          observations[i].Status,
					StatusSource:    SourceScan,
					StatusChangedAt: s.now,
					CreatedAt:       task.CreatedAt,
					UpdatedAt:       s.now,
				}
				if err := tx.Create(&track).Error; err != nil {
					return fmt.Errorf("create finding track: %w", err)
				}
				key := &trackKey{ID: track.ID, Fingerprint: track.Fingerprint, SnippetHash: track.SnippetHash, RuleID: track.RuleID, FilePath: track.FilePath, FunctionName: track.FunctionName}
				byFingerprint[track.Fingerprint] = key
				claim(i, key)
			} else if refreshed[assigned[i]] {
				if err := tx.Model(&models.FindingTrack{}).Where("id = ?", assigned[i]).
					UpdateColumn("fingerprint", fingerprints[i]).Error; err != nil {
					return err
				}
			}
			if rows[i].TrackID != assigned[i] {
				// UpdateColumn keeps findings.updated_at, so the reconciler
				// does not treat the link itself as a change.
				if err := tx.Model(&models.Finding{}).Where("id = ?", rows[i].ID).
					UpdateColumn("track_id", assigned[i]).Error; err != nil {
					return err
				}
				rows[i].TrackID = assigned[i]
			}
			touch(assigned[i])
		}
		if err := ts.preloadObservations(touched); err != nil {
			return err
		}
		for _, id := range touched {
			if err := ts.recompute(id, nil, nil); err != nil {
				return err
			}
		}
		if allowResolve {
			if err := ts.resolveUnseen(task, branch, commit, touchedSet); err != nil {
				return err
			}
		}
		return ts.markScanSynced(task)
	})
}

// fuzzyMatch assigns each unassigned row to the only unclaimed live track
// accepted by match; ambiguous rows stay unassigned.
func (s *syncer) fuzzyMatch(rows []models.Finding, assigned []string, claimed map[string]bool, existing []trackKey, match func(int, *trackKey) bool, refreshed map[string]bool) {
	for i := range rows {
		if assigned[i] != "" {
			continue
		}
		var only *trackKey
		count := 0
		for k := range existing {
			key := &existing[k]
			if key.Deleted || claimed[key.ID] || !match(i, key) {
				continue
			}
			count++
			only = key
		}
		if count == 1 {
			assigned[i] = only.ID
			claimed[only.ID] = true
			refreshed[only.ID] = true
		}
	}
}

func (s *syncer) markScanSynced(task *models.ScanTask) error {
	now := s.now
	task.TracksSyncedAt = &now
	return s.db.Model(&models.ScanTask{}).Where("id = ?", task.ID).UpdateColumn("tracks_synced_at", now).Error
}

// ResolvableScan reports whether a scan covered the whole branch, so an open
// issue it did not report can be considered fixed.
func ResolvableScan(task *models.ScanTask) bool {
	if task == nil || task.Status != "completed" {
		return false
	}
	if task.ScanType != "full" && task.ScanType != "agent" {
		return false
	}
	config := map[string]interface{}{}
	if json.Unmarshal([]byte(task.Config), &config) == nil {
		for _, key := range []string{"changed_files", "files", "paths", "target_files", "exclude_patterns"} {
			if hasNonEmptyScanFilter(config[key]) {
				return false
			}
		}
	}
	return true
}

func hasNonEmptyScanFilter(raw interface{}) bool {
	switch val := raw.(type) {
	case []interface{}:
		for _, item := range val {
			if s, ok := item.(string); ok {
				if hasNonSpace(s) {
					return true
				}
				continue
			}
			if item != nil {
				return true
			}
		}
	case string:
		return hasNonSpace(val)
	}
	return false
}

func hasNonSpace(s string) bool {
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case ' ', '\t', '\r', '\n':
		default:
			return true
		}
	}
	return false
}

func (s *syncer) resolveUnseen(task *models.ScanTask, branch, commit string, observed map[string]bool) error {
	if !ResolvableScan(task) {
		return nil
	}
	var open []models.FindingTrack
	if err := s.db.Where("project_id = ? AND branch = ? AND deleted = ? AND status IN ? AND last_seen_at < ?",
		task.ProjectID, branch, false, []string{StatusCandidate, StatusConfirmed}, task.CreatedAt).
		Find(&open).Error; err != nil {
		return err
	}
	for i := range open {
		track := &open[i]
		if observed[track.ID] {
			continue
		}
		before := contentHash(*track)
		track.PrevStatus = track.Status
		track.Status = StatusResolved
		track.StatusSource = SourceScan
		track.StatusChangedAt = s.now
		track.ScanID = task.ID
		track.CommitSHA = commit
		if hash := contentHash(*track); hash != before {
			track.ContentHash = hash
			track.UpdatedAt = s.now
			if err := s.db.Save(track).Error; err != nil {
				return err
			}
		}
	}
	return nil
}

type observedRow struct {
	models.Finding
	ScanCreatedAt time.Time
}

// liveRows selects findings whose scan and project are still visible.
func liveRows(db *gorm.DB) *gorm.DB {
	return db.Model(&models.Finding{}).
		Joins("JOIN scan_tasks ON scan_tasks.id = findings.scan_task_id AND scan_tasks.deleted_at IS NULL").
		Joins("JOIN projects ON projects.id = scan_tasks.project_id AND projects.deleted_at IS NULL")
}

func (s *syncer) observation(trackID string, newest bool) (*models.Finding, bool, error) {
	cache := s.latestCache
	if !newest {
		cache = s.earliestCache
	}
	if row, loaded := cache[trackID]; loaded {
		return row, row != nil, nil
	}
	order := "scan_tasks.created_at DESC, findings.created_at DESC, findings.id DESC"
	if !newest {
		order = "scan_tasks.created_at ASC, findings.created_at ASC, findings.id ASC"
	}
	var rows []models.Finding
	if err := trackingFindings(liveRows(s.db)).Where("findings.track_id = ?", trackID).
		Order(order).Limit(1).Find(&rows).Error; err != nil {
		return nil, false, err
	}
	if len(rows) == 0 {
		return nil, false, nil
	}
	return &rows[0], true, nil
}

// recompute rebuilds a track from its newest live observation. review is set
// when an analyst just changed reviewedRow.
func (s *syncer) recompute(trackID string, review *Review, reviewedRow *models.Finding) error {
	var track models.FindingTrack
	if cached, loaded := s.trackCache[trackID]; loaded {
		if cached == nil {
			return nil
		}
		track = *cached
	} else if err := s.db.First(&track, "id = ?", trackID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil
		}
		return err
	}
	latest, ok, err := s.observation(trackID, true)
	if err != nil {
		return err
	}
	if !ok {
		if track.Deleted {
			return nil
		}
		track.Deleted = true
		now := s.now
		track.TombstonedAt = &now
		track.UpdatedAt = s.now
		track.ContentHash = contentHash(track)
		return s.db.Save(&track).Error
	}
	task := s.task(latest.ScanTaskID)
	if task == nil {
		return nil
	}
	project := s.project(task.ProjectID)
	before := contentHash(track)
	wasDeleted := track.Deleted
	previous := track.Status
	newerObservation := track.LastSeenAt == nil || task.CreatedAt.After(*track.LastSeenAt)

	observation := Observe(*latest)
	status, source := observation.Status, SourceScan
	if observation.Human {
		source = SourceReview
	}
	if review != nil && reviewedRow != nil {
		status, source = Observe(*reviewedRow).Status, SourceReview
	} else if !observation.Human {
		switch {
		case track.Status == StatusResolved && track.StatusSource == SourceScan && !newerObservation:
			// A later full scan no longer found it; it stays resolved until
			// a newer scan reports it again.
			status, source = StatusResolved, SourceScan
		case track.StatusSource == SourceReview && track.Status != "" &&
			!(track.Status == StatusResolved && newerObservation && (status == StatusCandidate || status == StatusConfirmed)):
			// An analyst decision outlives automated re-observations, except
			// that an issue marked fixed reopens when a newer scan finds it.
			status, source = track.Status, SourceReview
		}
	}

	track.Deleted = false
	track.TombstonedAt = nil
	track.SnippetHash = SnippetHash(*latest)
	track.RuleID = RuleID(*latest)
	track.FunctionName = strings.TrimSpace(latest.FunctionName)
	track.Repo = RepoName(project)
	if newerObservation || track.LastSeenScanID == "" || track.LastSeenScanID != latest.ScanTaskID {
		lastSeen := task.CreatedAt
		track.LastSeenAt = &lastSeen
	}
	track.LastSeenScanID = latest.ScanTaskID
	track.LatestRowID = latest.ID
	if !(status == StatusResolved && source == SourceScan) {
		track.ScanID = latest.ScanTaskID
		track.CommitSHA = firstNonEmpty(task.CommitSHA, scan.PrimarySourceRevision(task, project))
	}
	if earliest, found, err := s.observation(trackID, false); err != nil {
		return err
	} else if found {
		if first := s.task(earliest.ScanTaskID); first != nil && (track.FirstSeenScanID == "" || track.FirstSeenScanID != first.ID || first.CreatedAt.Before(track.CreatedAt)) {
			track.FirstSeenScanID = first.ID
			track.CreatedAt = first.CreatedAt
		}
	}
	track.FilePath = NormalizePath(latest.FilePath)
	track.LineStart = latest.LineNumber
	track.LineEnd = latest.EndLine
	if track.LineEnd < track.LineStart {
		track.LineEnd = track.LineStart
	}
	cwe, _ := json.Marshal(CWEList(latest.CWE))
	track.CWE = string(cwe)
	track.Title = firstNonEmpty(latest.Title, latest.VulnerabilityType, latest.Category)
	track.Description = firstNonEmpty(latest.Description, latest.XAIWhat)
	track.Solution = firstNonEmpty(latest.Suggestion, latest.FixDescription)
	track.Severity = NormalizeSeverity(latest.Severity)
	track.Confidence = ConfidenceLabel(*latest)
	track.CodeSnippet = firstNonEmpty(latest.CodeSnippet, latest.CodeContext)
	extra, _ := json.Marshal(map[string]interface{}{
		"aicr_finding_id":     latest.ID,
		"aicr_status":         latest.Status,
		"verification_status": latest.VerificationStatus,
		"confidence_tier":     latest.ConfidenceTier,
		"confidence_score":    latest.Confidence,
		"scanner":             latest.Scanner,
		"category":            latest.Category,
		"vulnerability_type":  latest.VulnerabilityType,
		"dimension":           latest.Dimension,
		"cve":                 latest.CVE,
		"function_name":       latest.FunctionName,
		"evidence_grade":      latest.EvidenceGrade,
		"status_source":       source,
	})
	track.Extra = string(extra)

	if review != nil {
		track.ReviewedBy = strings.TrimSpace(review.Reviewer)
		track.ReviewComment = strings.TrimSpace(review.Comment)
	} else if source == SourceScan {
		track.ReviewedBy = ""
		track.ReviewComment = ""
	}
	if status == StatusFalsePositive && track.ReviewComment == "" {
		// A false positive always carries its reason: the analyst's, else
		// the automated verdict that rejected it. An analyst's row keeps
		// the model's earlier reasoning, which must not pass for theirs.
		switch reason := strings.TrimSpace(latest.VerificationReason); {
		case source == SourceReview:
			track.ReviewComment = "人工标记为误报（未填写理由）"
		case reason != "":
			track.ReviewComment = reason
		default:
			track.ReviewComment = "AICR 自动复核判定为误报"
		}
	}
	track.Status = status
	track.StatusSource = source
	if status != previous || wasDeleted {
		track.PrevStatus = previous
		track.StatusChangedAt = s.now
	}
	if track.StatusChangedAt.IsZero() {
		track.StatusChangedAt = s.now
	}
	hash := contentHash(track)
	if hash == before && !wasDeleted && track.ContentHash == hash {
		return nil
	}
	track.ContentHash = hash
	track.UpdatedAt = s.now
	return s.db.Save(&track).Error
}

// contentHash covers every exported field except timestamps.
func contentHash(track models.FindingTrack) string {
	view := NewView(track)
	view.UpdatedAt, view.StatusChangedAt, view.CreatedAt = "", "", ""
	raw, _ := json.Marshal(struct {
		View
		Deleted bool `json:"deleted"`
	}{View: view, Deleted: track.Deleted})
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func (s *syncer) task(id string) *models.ScanTask {
	if task, ok := s.tasks[id]; ok {
		return task
	}
	var task models.ScanTask
	if err := s.db.Select("id, project_id, user_id, status, scan_type, config, snapshot_json, branch, commit_sha, created_at, tracks_synced_at").
		First(&task, "id = ?", id).Error; err != nil {
		s.tasks[id] = nil
		return nil
	}
	s.tasks[id] = &task
	return &task
}

func (s *syncer) project(id string) *models.Project {
	if project, ok := s.projects[id]; ok {
		return project
	}
	var project models.Project
	if err := s.db.First(&project, "id = ?", id).Error; err != nil {
		s.projects[id] = nil
		return nil
	}
	s.projects[id] = &project
	return &project
}

func uniqueStrings(values []string) []string {
	seen := map[string]bool{}
	result := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		result = append(result, value)
	}
	return result
}

func logf(format string, args ...interface{}) {
	log.Printf("[FindingTrack] "+format, args...)
}
