package handlers

import (
	"net/http"
	"strings"
	"time"

	"github.com/aicr/platform/internal/middleware"
	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/sandbox"
	"github.com/aicr/platform/internal/services/vulnmonitor"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

type vulnFeedStatusDTO struct {
	models.VulnerabilityFeedStatus
	Stale bool `json:"stale"`
}

type vulnMonitorActiveStats struct {
	ConfirmedTotal     int `json:"confirmed_total"`
	ProductionAffected int `json:"production_affected"`
	KEVTotal           int `json:"kev_total"`
	NewlyDisclosed     int `json:"newly_disclosed"`
	PotentialUnpinned  int `json:"potential_unpinned"`
}

type staleSnapshotDTO struct {
	ProjectID         string    `json:"project_id"`
	ProjectName       string    `json:"project_name"`
	SnapshotCreatedAt time.Time `json:"snapshot_created_at"`
	AgeDays           int       `json:"age_days"`
}

func (h *Handler) sbomVulnMonitorOverview(c *gin.Context) {
	projectID := strings.TrimSpace(c.Query("project_id"))
	if projectID != "" {
		if _, err := uuid.Parse(projectID); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_id"})
			return
		}
	}

	db := h.DB.WithContext(c.Request.Context())
	now := time.Now()

	var storedFeeds []models.VulnerabilityFeedStatus
	if sbomDBError(c, db.Find(&storedFeeds).Error) {
		return
	}
	storedByName := make(map[string]models.VulnerabilityFeedStatus, len(storedFeeds))
	for _, f := range storedFeeds {
		storedByName[f.FeedName] = f
	}

	defaults := vulnmonitor.DefaultFeedMetadata()
	feeds := make([]vulnFeedStatusDTO, 0, len(defaults))
	anyFeedStale := false

	for _, meta := range defaults {
		row, exists := storedByName[meta.FeedName]
		if !exists {
			row = meta
		} else {
			if row.DisplayName == "" {
				row.DisplayName = meta.DisplayName
			}
			if row.SourceURL == "" {
				row.SourceURL = meta.SourceURL
			}
		}

		if meta.FeedName == vulnmonitor.FeedNameTrivyDB {
			live := sandbox.DefaultMaintenanceManager().TrivyDBStatus()
			if !exists || (row.LastSuccessAt == nil && row.LastAttemptAt == nil && row.FeedVersion == "") {
				row.LastAttemptAt = live.LastAttempt
				row.LastSuccessAt = live.LastSuccess
				if row.LastSuccessAt == nil && strings.TrimSpace(live.DownloadedAt) != "" {
					if ts, err := time.Parse(time.RFC3339, strings.TrimSpace(live.DownloadedAt)); err == nil {
						row.LastSuccessAt = &ts
					}
				}
				if strings.TrimSpace(live.UpdatedAt) != "" {
					row.FeedVersion = strings.TrimSpace(live.UpdatedAt)
				} else if strings.TrimSpace(live.DownloadedAt) != "" {
					row.FeedVersion = strings.TrimSpace(live.DownloadedAt)
				}
				if row.LastError == "" && live.Error != "" {
					row.LastError = live.Error
				}
			} else if live.LastSuccess != nil && (row.LastSuccessAt == nil || live.LastSuccess.After(*row.LastSuccessAt)) {
				row.LastSuccessAt = live.LastSuccess
				if live.LastAttempt != nil {
					row.LastAttemptAt = live.LastAttempt
				}
				if strings.TrimSpace(live.UpdatedAt) != "" {
					row.FeedVersion = strings.TrimSpace(live.UpdatedAt)
				}
			}
		}

		stale := row.IsStale(now)
		if stale {
			anyFeedStale = true
		}
		feeds = append(feeds, vulnFeedStatusDTO{
			VulnerabilityFeedStatus: row,
			Stale:                   stale,
		})
	}

	var runs []models.ComponentVulnSyncRun
	if sbomDBError(c, db.Order("started_at DESC, created_at DESC").Limit(5).Find(&runs).Error) {
		return
	}
	var lastRunPtr *models.ComponentVulnSyncRun
	if len(runs) > 0 {
		lastRunPtr = &runs[0]
		for i := range runs {
			if runs[i].CompletedAt != nil {
				lastRunPtr = &runs[i]
				break
			}
		}
	}

	role := middleware.GetUserRole(c)
	userID := middleware.GetUserID(c)

	var activeStats vulnMonitorActiveStats
	statsQ := db.Table("sbom_component_vulns AS v").
		Joins("JOIN sbom_snapshots s ON s.id = v.snapshot_id AND s.is_latest = true AND s.deleted_at IS NULL").
		Joins("JOIN projects p ON p.id = v.project_id AND p.deleted_at IS NULL").
		Joins("JOIN scan_tasks t ON t.id = s.scan_id AND t.project_id = p.id AND t.deleted_at IS NULL").
		Where("v.deleted_at IS NULL AND v.status = ?", vulnmonitor.StatusActive)
	statsQ = h.scopeByProjectColumn(statsQ, role, userID, "v.project_id")
	if projectID != "" {
		statsQ = statsQ.Where("v.project_id = ?", projectID)
	}
	err := statsQ.Select(`
		COUNT(DISTINCT (v.project_id, v.purl_key, v.version_key)) FILTER (WHERE v.match_kind = 'exact_pinned') AS confirmed_total,
		COUNT(DISTINCT (v.project_id, v.purl_key, v.version_key)) FILTER (WHERE v.match_kind = 'exact_pinned' AND COALESCE(v.usage_status, '') <> 'dev_only') AS production_affected,
		COUNT(DISTINCT (v.project_id, v.purl_key, v.version_key)) FILTER (WHERE v.match_kind = 'exact_pinned' AND v.in_kev = true) AS kev_total,
		COUNT(DISTINCT (v.project_id, v.purl_key, v.version_key)) FILTER (WHERE v.match_kind = 'exact_pinned' AND v.origin = 'newly_disclosed') AS newly_disclosed,
		COUNT(DISTINCT (v.project_id, v.purl_key, v.version_key)) FILTER (WHERE v.match_kind = 'potential_unpinned') AS potential_unpinned
	`).Scan(&activeStats).Error
	if sbomDBError(c, err) {
		return
	}

	cutoff := now.Add(-vulnmonitor.StaleSnapshotThreshold)
	staleQ := db.Table("sbom_snapshots AS s").
		Joins("JOIN projects p ON p.id = s.project_id AND p.deleted_at IS NULL").
		Joins("JOIN scan_tasks t ON t.id = s.scan_id AND t.project_id = p.id AND t.deleted_at IS NULL").
		Where("s.deleted_at IS NULL AND s.is_latest = true AND s.created_at < ?", cutoff)
	staleQ = h.scopeByProjectColumn(staleQ, role, userID, "s.project_id")
	if projectID != "" {
		staleQ = staleQ.Where("s.project_id = ?", projectID)
	}
	staleSnapshots := []staleSnapshotDTO{}
	if sbomDBError(c, staleQ.Select("p.id AS project_id, p.name AS project_name, s.created_at AS snapshot_created_at").
		Order("s.created_at ASC, p.name ASC").Scan(&staleSnapshots).Error) {
		return
	}
	for i := range staleSnapshots {
		staleSnapshots[i].AgeDays = int(now.Sub(staleSnapshots[i].SnapshotCreatedAt).Hours() / 24)
	}

	c.JSON(http.StatusOK, gin.H{
		"feeds":           feeds,
		"any_feed_stale":  anyFeedStale,
		"running":         vulnmonitor.DefaultMonitor(h.DB).IsRunning(),
		"last_run":        lastRunPtr,
		"active_stats":    activeStats,
		"stale_snapshots": staleSnapshots,
	})
}

func (h *Handler) sbomVulnMonitorRun(c *gin.Context) {
	run, running, err := vulnmonitor.DefaultMonitor(h.DB).TriggerRematch(c.Request.Context(), "manual", 15*time.Second)
	if running {
		c.JSON(http.StatusAccepted, gin.H{
			"completed": false,
			"running":   true,
		})
		return
	}
	if err != nil && run == nil {
		_ = c.Error(err)
		c.JSON(http.StatusInternalServerError, gin.H{
			"error":   "vuln_rematch_failed",
			"message": "触发组件漏洞重匹失败",
		})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"completed": true,
		"run":       run,
	})
}
