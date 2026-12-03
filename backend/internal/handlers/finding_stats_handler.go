package handlers

import (
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/aicr/platform/internal/middleware"
	"github.com/aicr/platform/internal/models"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

const normalizedFindingSeveritySQL = "LOWER(COALESCE(NULLIF(TRIM(findings.severity), ''), 'info'))"
const normalizedFindingStatusSQL = "LOWER(COALESCE(NULLIF(TRIM(findings.status), ''), 'open'))"

// FindingStatsResponse is counts only: no finding ids, titles, paths,
// snippets or project names, so it is safe for the auditor role.
type FindingStatsResponse struct {
	Scope string `json:"scope"` // global | scoped
	// Formal (reportable) findings, the same population as the dashboard.
	Total      int64            `json:"total"`
	BySeverity map[string]int64 `json:"by_severity"`
	ByStatus   map[string]int64 `json:"by_status"`
	// Findings closed by a human verdict (outside the formal population).
	Closed struct {
		FalsePositive int64 `json:"false_positive"`
		Ignored       int64 `json:"ignored"`
	} `json:"closed"`
	// Active candidates that are not formal yet (awaiting review/verification).
	PendingReview int64 `json:"pending_review"`
	Remediation   struct {
		Fixed   int64   `json:"fixed"`
		Unfixed int64   `json:"unfixed"`
		FixRate float64 `json:"fix_rate"` // fixed / total, 0..1
	} `json:"remediation"`
}

// GetFindingStats returns aggregate finding counts. super_admin,
// security_officer and auditor get global counts; other roles get counts over
// the projects they can see (access_scope.go).
func (h *Handler) GetFindingStats(c *gin.Context) {
	role := middleware.GetUserRole(c)
	userID := middleware.GetUserID(c)
	projectID := strings.TrimSpace(c.Query("project_id"))

	base := func() *gorm.DB {
		query := h.DB.Model(&models.Finding{})
		if !roleFindingStatsGlobal(role) {
			query = h.scopeByProjectColumn(query, role, userID, "findings.project_id")
		}
		if projectID != "" {
			query = query.Where("findings.project_id = ?", projectID)
		}
		return query
	}

	resp := FindingStatsResponse{BySeverity: map[string]int64{}, ByStatus: map[string]int64{}}
	resp.Scope = "scoped"
	if roleFindingStatsGlobal(role) {
		resp.Scope = "global"
	}
	for _, key := range []string{"critical", "high", "medium", "low", "info"} {
		resp.BySeverity[key] = 0
	}
	for _, key := range []string{"open", "confirmed", "fixed"} {
		resp.ByStatus[key] = 0
	}

	type bucket struct {
		BucketKey string
		Count     int64
	}
	var severityRows []bucket
	if err := applyFormalFindingScope(base(), "findings").
		Select(normalizedFindingSeveritySQL + " AS bucket_key, COUNT(*) AS count").
		Group(normalizedFindingSeveritySQL).Scan(&severityRows).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "finding_stats_failed"})
		return
	}
	for _, row := range severityRows {
		key := row.BucketKey
		if _, ok := resp.BySeverity[key]; !ok {
			key = "info"
		}
		resp.BySeverity[key] += row.Count
		resp.Total += row.Count
	}

	var statusRows []bucket
	if err := applyFormalFindingScope(base(), "findings").
		Select(normalizedFindingStatusSQL + " AS bucket_key, COUNT(*) AS count").
		Group(normalizedFindingStatusSQL).Scan(&statusRows).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "finding_stats_failed"})
		return
	}
	for _, row := range statusRows {
		resp.ByStatus[row.BucketKey] += row.Count
	}

	base().Where(normalizedFindingStatusSQL+" = ?", "false_positive").Count(&resp.Closed.FalsePositive)
	base().Where(normalizedFindingStatusSQL+" = ?", "ignored").Count(&resp.Closed.Ignored)
	applyActiveFindingScope(base(), "findings").Where("NOT (" + formalFindingPredicate("findings") + ")").Count(&resp.PendingReview)

	resp.Remediation.Fixed = resp.ByStatus["fixed"]
	resp.Remediation.Unfixed = resp.Total - resp.Remediation.Fixed
	if resp.Total > 0 {
		resp.Remediation.FixRate = float64(resp.Remediation.Fixed) / float64(resp.Total)
	}
	c.JSON(http.StatusOK, resp)
}

type FindingProjectSummaryItem struct {
	ProjectID        string     `json:"project_id"`
	ProjectName      string     `json:"project_name"`
	LatestScanID     string     `json:"latest_scan_id"`
	LatestScanType   string     `json:"latest_scan_type"`
	LatestScanStatus string     `json:"latest_scan_status"`
	LatestScanAt     *time.Time `json:"latest_scan_at"`
	Branch           string     `json:"branch"`
	CommitSHA        string     `json:"commit_sha"`
	TotalScans       int64      `json:"total_scans"`
	Critical         int64      `json:"critical"`
	High             int64      `json:"high"`
	Medium           int64      `json:"medium"`
	Low              int64      `json:"low"`
	Info             int64      `json:"info"`
	OpenTotal        int64      `json:"open_total"`
}

func (h *Handler) GetFindingProjectsSummary(c *gin.Context) {
	role := middleware.GetUserRole(c)
	if !roleCanViewFindingDetail(role) {
		c.JSON(http.StatusForbidden, gin.H{"error": "forbidden"})
		return
	}
	userID := middleware.GetUserID(c)

	type projectRow struct {
		ID   string
		Name string
	}
	var projects []projectRow
	if err := h.scopeByProjectColumn(h.DB.Model(&models.Project{}), role, userID, "projects.id").
		Select("projects.id, projects.name").
		Order("projects.name ASC").
		Scan(&projects).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "projects_summary_failed"})
		return
	}
	if len(projects) == 0 {
		c.JSON(http.StatusOK, gin.H{"items": []FindingProjectSummaryItem{}})
		return
	}

	projectIDs := make([]string, len(projects))
	byProject := make(map[string]*FindingProjectSummaryItem, len(projects))
	for i, p := range projects {
		projectIDs[i] = p.ID
		byProject[p.ID] = &FindingProjectSummaryItem{
			ProjectID:   p.ID,
			ProjectName: p.Name,
		}
	}

	type scanCountRow struct {
		ProjectID  string
		TotalScans int64
	}
	var scanCounts []scanCountRow
	if err := h.DB.Model(&models.ScanTask{}).
		Select("project_id, COUNT(*) AS total_scans").
		Where("project_id IN ?", projectIDs).
		Group("project_id").
		Scan(&scanCounts).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "projects_summary_failed"})
		return
	}
	for _, row := range scanCounts {
		if item, ok := byProject[row.ProjectID]; ok {
			item.TotalScans = row.TotalScans
		}
	}

	type latestScanRow struct {
		ID          string
		ProjectID   string
		ScanType    string
		Status      string
		Branch      string
		CommitSHA   string
		CreatedAt   time.Time
		CompletedAt *time.Time
	}
	var latestScans []latestScanRow
	if err := h.DB.Model(&models.ScanTask{}).
		Select("DISTINCT ON (project_id) id, project_id, scan_type, status, branch, commit_sha, created_at, completed_at").
		Where("project_id IN ? AND status IN ?", projectIDs, []string{"completed", "completed_with_warnings"}).
		Order("project_id, created_at DESC, id DESC").
		Scan(&latestScans).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "projects_summary_failed"})
		return
	}

	latestScanIDs := make([]string, 0, len(latestScans))
	for _, s := range latestScans {
		item, ok := byProject[s.ProjectID]
		if !ok || s.ID == "" {
			continue
		}
		item.LatestScanID = s.ID
		item.LatestScanType = s.ScanType
		item.LatestScanStatus = s.Status
		item.Branch = s.Branch
		item.CommitSHA = s.CommitSHA
		if s.CompletedAt != nil && !s.CompletedAt.IsZero() {
			ts := *s.CompletedAt
			item.LatestScanAt = &ts
		} else if !s.CreatedAt.IsZero() {
			ts := s.CreatedAt
			item.LatestScanAt = &ts
		}
		latestScanIDs = append(latestScanIDs, s.ID)
	}

	if len(latestScanIDs) > 0 {
		type findingAggRow struct {
			ProjectID string
			Severity  string
			Count     int64
			OpenCount int64
		}
		var aggRows []findingAggRow
		findingsQuery := applyFindingVisibilityScopeWithTier(
			h.DB.Model(&models.Finding{}),
			"findings",
			strings.TrimSpace(c.Query("status")),
			false,
			c.DefaultQuery("confidence_tier", "reportable"),
		).Where("findings.scan_task_id IN ?", latestScanIDs)

		selectExpr := "findings.project_id AS project_id, " +
			normalizedFindingSeveritySQL + " AS severity, " +
			"COUNT(*) AS count, " +
			"COALESCE(SUM(CASE WHEN " + normalizedFindingStatusSQL + " IN ('open', 'confirmed') THEN 1 ELSE 0 END), 0) AS open_count"

		if err := findingsQuery.
			Select(selectExpr).
			Group("findings.project_id, " + normalizedFindingSeveritySQL).
			Scan(&aggRows).Error; err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "projects_summary_failed"})
			return
		}

		for _, row := range aggRows {
			item, ok := byProject[row.ProjectID]
			if !ok {
				continue
			}
			switch strings.ToLower(strings.TrimSpace(row.Severity)) {
			case "critical":
				item.Critical += row.Count
			case "high":
				item.High += row.Count
			case "medium":
				item.Medium += row.Count
			case "low":
				item.Low += row.Count
			default:
				item.Info += row.Count
			}
			item.OpenTotal += row.OpenCount
		}
	}

	items := make([]FindingProjectSummaryItem, 0, len(projects))
	for _, p := range projects {
		items = append(items, *byProject[p.ID])
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].Critical != items[j].Critical {
			return items[i].Critical > items[j].Critical
		}
		if items[i].High != items[j].High {
			return items[i].High > items[j].High
		}
		if items[i].OpenTotal != items[j].OpenTotal {
			return items[i].OpenTotal > items[j].OpenTotal
		}
		if items[i].ProjectName != items[j].ProjectName {
			return items[i].ProjectName < items[j].ProjectName
		}
		return items[i].ProjectID < items[j].ProjectID
	})

	c.JSON(http.StatusOK, gin.H{"items": items})
}
