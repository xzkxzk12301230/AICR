package findingtrack

import (
	"strings"

	"github.com/aicr/platform/internal/models"
	"gorm.io/gorm"
)

// Preserve the normalization truncation guard used by FindingIsFormal for
// deterministic secret findings, without loading the recovery source/history.
func trackingFindings(db *gorm.DB) *gorm.DB {
	statement := &gorm.Statement{DB: db}
	if err := statement.Parse(&models.Finding{}); err != nil {
		query := db.Session(&gorm.Session{})
		query.AddError(err)
		return query
	}
	columns := make([]string, 0, len(statement.Schema.DBNames))
	for _, name := range statement.Schema.DBNames {
		if name != "finding_metadata" {
			columns = append(columns, `"findings"."`+name+`"`)
		}
	}
	columns = append(columns, `jsonb_build_object('normalization_resource_guard', "findings"."finding_metadata"->'normalization_resource_guard') AS finding_metadata`)
	return db.Select(strings.Join(columns, ", "))
}

// Recompute previously loaded a track and two full observations per ID.
// Fetch each bounded group in three queries; only the newest observation
// needs display/evidence columns. The earliest one needs just its scan ID.
// Recovery trajectories stay in the DB; the small normalization guard used by
// formal-verdict checks remains in the projected metadata.
func (s *syncer) preloadObservations(trackIDs []string) error {
	ids := uniqueStrings(trackIDs)
	if len(ids) < 2 {
		return nil
	}
	s.trackCache = map[string]*models.FindingTrack{}
	s.latestCache = map[string]*models.Finding{}
	s.earliestCache = map[string]*models.Finding{}
	for start := 0; start < len(ids); start += 200 {
		batch := ids[start:min(start+200, len(ids))]
		var tracks []models.FindingTrack
		if err := s.db.Where("id IN ?", batch).Find(&tracks).Error; err != nil {
			return err
		}
		for _, id := range batch {
			s.trackCache[id], s.latestCache[id], s.earliestCache[id] = nil, nil, nil
		}
		for i := range tracks {
			s.trackCache[tracks[i].ID] = &tracks[i]
		}
		for _, newest := range []bool{true, false} {
			direction := "DESC"
			if !newest {
				direction = "ASC"
			}
			// Select IDs first so the large JSONB recovery history is neither
			// sorted nor transferred. Visible scan/project rules are unchanged.
			chosen := liveRows(s.db).Select("DISTINCT ON (findings.track_id) findings.id").
				Where("findings.track_id IN ?", batch).
				Order("findings.track_id, scan_tasks.created_at " + direction + ", findings.created_at " + direction + ", findings.id " + direction)
			query := trackingFindings(s.db).Where("id IN (?)", chosen)
			if !newest {
				query = query.Select("id, track_id, scan_task_id")
			}
			var rows []models.Finding
			if err := query.Find(&rows).Error; err != nil {
				return err
			}
			cache := s.latestCache
			if !newest {
				cache = s.earliestCache
			}
			for i := range rows {
				cache[rows[i].TrackID] = &rows[i]
			}
		}
	}
	return nil
}
