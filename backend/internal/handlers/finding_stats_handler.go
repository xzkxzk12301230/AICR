package handlers

import (
	"net/http"
	"strings"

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
	Scope string `json:"scope"` // global | department | scoped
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
// security_officer and department-less auditors get global counts; a
// department-bound auditor gets its department's projects; other roles get
// counts over the projects they can see (access_scope.go statsScope).
func (h *Handler) GetFindingStats(c *gin.Context) {
	role := middleware.GetUserRole(c)
	userID := middleware.GetUserID(c)
	projectID := strings.TrimSpace(c.Query("project_id"))

	scope, _, applyScope := h.statsScope(role, userID)
	base := func() *gorm.DB {
		query := applyScope(h.DB.Model(&models.Finding{}), "findings.project_id")
		if projectID != "" {
			query = query.Where("findings.project_id = ?", projectID)
		}
		return query
	}

	resp := FindingStatsResponse{BySeverity: map[string]int64{}, ByStatus: map[string]int64{}}
	resp.Scope = scope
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
