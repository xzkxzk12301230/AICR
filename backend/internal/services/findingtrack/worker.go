package findingtrack

import (
	"sync"
	"time"

	"github.com/aicr/platform/internal/models"
	"gorm.io/gorm"
)

const (
	reconcileWatermarkKey = "findingtrack.reconcile_watermark"
	settingCategory       = "integration"
	// reconcileOverlap re-reads rows committed slightly out of order.
	reconcileOverlap = 5 * time.Second
	// TombstoneRetention keeps deletion records long enough for consumers
	// that sync daily or weekly (the contract guarantees at least 30 days).
	TombstoneRetention = 90 * 24 * time.Hour
)

var startOnce sync.Once

// Start runs the background maintenance that keeps tracks consistent with
// changes that do not pass through a scan completion or a review handler:
// historical scans, status edits by other code paths, and deletions.
func Start(db *gorm.DB) {
	if db == nil {
		return
	}
	startOnce.Do(func() {
		go func() {
			ensureWatermark(db)
			started := time.Now()
			if processed := Backfill(db, 0); processed > 0 {
				logf("backfilled stable finding identities for %d finished scans in %s", processed, time.Since(started).Round(time.Second))
			}
			minute := time.NewTicker(time.Minute)
			defer minute.Stop()
			ticks := 0
			for range minute.C {
				ticks++
				Backfill(db, 50)
				Reconcile(db)
				if ticks%5 == 0 {
					SweepOrphans(db)
				}
				if ticks%60 == 0 {
					PurgeTombstones(db)
				}
			}
		}()
	})
}

// Backfill observes finished scans that were never matched (scans finished
// before tracking existed, or whose completion hook was missed), oldest
// first. limit <= 0 processes all of them.
func Backfill(db *gorm.DB, limit int) int {
	processed := 0
	for limit <= 0 || processed < limit {
		var ids []string
		batch := 20
		if limit > 0 && limit-processed < batch {
			batch = limit - processed
		}
		if err := db.Model(&models.ScanTask{}).
			Where("tracks_synced_at IS NULL AND status IN ?", []string{"completed", "completed_with_warnings", "failed", "cancelled"}).
			Order("created_at ASC, id ASC").Limit(batch).Pluck("id", &ids).Error; err != nil {
			logf("backfill query failed: %v", err)
			return processed
		}
		if len(ids) == 0 {
			return processed
		}
		for _, id := range ids {
			if err := ObserveScan(db, id); err != nil {
				logf("observe scan %s failed: %v", id, err)
				// Mark it so one broken scan cannot stall the backfill.
				now := time.Now()
				db.Model(&models.ScanTask{}).Where("id = ?", id).UpdateColumn("tracks_synced_at", now)
			}
			processed++
		}
	}
	return processed
}

func ensureWatermark(db *gorm.DB) {
	var setting models.SystemSetting
	if db.First(&setting, "key = ?", reconcileWatermarkKey).Error == nil {
		return
	}
	// History is covered by Backfill; reconcile only edits made from now on.
	saveWatermark(db, time.Now())
}

func loadWatermark(db *gorm.DB) time.Time {
	var setting models.SystemSetting
	if db.First(&setting, "key = ?", reconcileWatermarkKey).Error != nil {
		return time.Now()
	}
	value, err := time.Parse(time.RFC3339Nano, setting.Value)
	if err != nil {
		return time.Now()
	}
	return value
}

func saveWatermark(db *gorm.DB, value time.Time) {
	db.Save(&models.SystemSetting{Key: reconcileWatermarkKey, Value: value.UTC().Format(time.RFC3339Nano), Category: settingCategory, UpdatedAt: time.Now()})
}

// Reconcile refreshes the tracks of finding rows edited since the last run
// (status changes made by any code path bump findings.updated_at).
func Reconcile(db *gorm.DB) {
	const batch = 1000
	watermark := loadWatermark(db)
	start := watermark.Add(-reconcileOverlap)
	// Fixed cutoff prevents a busy scan from keeping this loop alive forever.
	// Completion/Backfill handles unobserved scans when they become terminal.
	cutoff := nowFunc()
	var lastAt time.Time
	lastID := ""
	for {
		query := db.Model(&models.Finding{}).Select("findings.id, findings.updated_at").
			Where("findings.updated_at <= ?", cutoff).
			Where("EXISTS (SELECT 1 FROM scan_tasks st WHERE st.id = findings.scan_task_id AND st.deleted_at IS NULL AND st.tracks_synced_at IS NOT NULL AND st.status IN ?)", []string{"completed", "completed_with_warnings", "failed", "cancelled"})
		if lastID == "" {
			query = query.Where("updated_at > ?", start)
		} else {
			query = query.Where("updated_at > ? OR (updated_at = ? AND id > ?)", lastAt, lastAt, lastID)
		}
		var rows []struct {
			ID        string
			UpdatedAt time.Time
		}
		if err := query.Order("updated_at ASC, id ASC").Limit(batch).Scan(&rows).Error; err != nil {
			logf("reconcile query failed: %v", err)
			return
		}
		if len(rows) == 0 {
			if cutoff.After(watermark) {
				saveWatermark(db, cutoff)
			}
			return
		}
		ids := make([]string, 0, len(rows))
		for _, row := range rows {
			ids = append(ids, row.ID)
		}
		if err := SyncRows(db, ids); err != nil {
			logf("reconcile sync failed: %v", err)
			return
		}
		lastAt, lastID = rows[len(rows)-1].UpdatedAt, rows[len(rows)-1].ID
		if lastAt.After(watermark) {
			watermark = lastAt
			saveWatermark(db, watermark)
		}
		if len(rows) < batch {
			if cutoff.After(watermark) {
				saveWatermark(db, cutoff)
			}
			return
		}
	}
}

// SweepOrphans tombstones tracks whose observations were all deleted (rows,
// scans or the project) and revives tombstones whose rows came back.
func SweepOrphans(db *gorm.DB) {
	live := `SELECT 1 FROM findings f
		JOIN scan_tasks st ON st.id = f.scan_task_id AND st.deleted_at IS NULL
		JOIN projects p ON p.id = st.project_id AND p.deleted_at IS NULL
		WHERE f.track_id = finding_tracks.id AND f.deleted_at IS NULL`
	for _, condition := range []string{
		"deleted = false AND NOT EXISTS (" + live + ")",
		"deleted = true AND EXISTS (" + live + ")",
	} {
		var ids []string
		if err := db.Model(&models.FindingTrack{}).Where(condition).Limit(2000).Pluck("id", &ids).Error; err != nil {
			logf("orphan sweep query failed: %v", err)
			continue
		}
		if len(ids) > 0 {
			if err := SyncTracks(db, ids); err != nil {
				logf("orphan sweep sync failed: %v", err)
			}
		}
	}
}

// PurgeTombstones removes deletion records older than TombstoneRetention.
func PurgeTombstones(db *gorm.DB) {
	cutoff := time.Now().Add(-TombstoneRetention)
	if err := db.Where("deleted = ? AND tombstoned_at < ?", true, cutoff).Delete(&models.FindingTrack{}).Error; err != nil {
		logf("tombstone purge failed: %v", err)
	}
}
