package handlers

import (
	"encoding/json"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/findingtrack"
	"github.com/aicr/platform/internal/services/scan"
	"github.com/gin-gonic/gin"
)

// ==================== R2: incremental findings ====================

// CICDListFindings returns findings across scans ordered by (updated_at,
// finding_id) for incremental sync, including tombstones of deleted ones.
// GET /api/v1/cicd/findings?updated_since=&project_id=&branch=&status=&include_candidate=&severity=&scan_id=&page_size=&cursor=
func (h *Handler) CICDListFindings(c *gin.Context) {
	principal, ok := h.requireCICDScope(c, scopeFindingRead)
	if !ok {
		return
	}
	pageSize, ok := parsePageSize(c)
	if !ok {
		return
	}
	statuses := splitListParam(c, "status")
	for _, status := range statuses {
		if !containsString(findingtrack.Statuses, status) {
			respondAPIError(c, http.StatusBadRequest, "invalid_status", "status must be one of candidate, confirmed, false_positive, resolved")
			return
		}
	}
	if len(statuses) == 0 {
		statuses = []string{findingtrack.StatusConfirmed, findingtrack.StatusFalsePositive, findingtrack.StatusResolved}
		if strings.EqualFold(c.Query("include_candidate"), "true") {
			statuses = append(statuses, findingtrack.StatusCandidate)
		}
	} else if strings.EqualFold(c.Query("include_candidate"), "true") && !containsString(statuses, findingtrack.StatusCandidate) {
		statuses = append(statuses, findingtrack.StatusCandidate)
	}
	severities := splitListParam(c, "severity")
	for i := range severities {
		severities[i] = strings.ToLower(severities[i])
	}
	serverTime := time.Now()

	query := h.DB.Model(&models.FindingTrack{})
	query = h.scopeToPrincipalProjects(query, principal, "project_id", true)
	if projectIDs := splitListParam(c, "project_id"); len(projectIDs) > 0 {
		query = query.Where("project_id IN ?", projectIDs)
	}
	if branch := strings.TrimSpace(c.Query("branch")); branch != "" {
		query = query.Where("branch = ?", findingtrack.NormalizeBranch(branch))
	}
	if since, present, valid := parseRFC3339Param(c, "updated_since"); !valid {
		return
	} else if present {
		query = query.Where("updated_at > ?", since)
	}
	if scanID := strings.TrimSpace(c.Query("scan_id")); scanID != "" {
		query = query.Where("EXISTS (SELECT 1 FROM findings f WHERE f.track_id = finding_tracks.id AND f.scan_task_id = ? AND f.deleted_at IS NULL)", scanID)
	}
	// Tombstones bypass the status and severity filters: a consumer has to
	// learn about a deletion whatever state it last saw.
	live := h.DB.Where("deleted = ? AND status IN ?", false, statuses)
	if len(severities) > 0 {
		live = live.Where("severity IN ?", severities)
	}
	query = query.Where(h.DB.Where(live).Or("deleted = ?", true))
	query, ok = applyCursor(c, query, "updated_at", "id")
	if !ok {
		return
	}
	var tracks []models.FindingTrack
	if err := query.Order("updated_at ASC, id ASC").Limit(pageSize + 1).Find(&tracks).Error; err != nil {
		respondAPIError(c, http.StatusInternalServerError, "query_failed", "failed to load findings")
		return
	}
	hasMore := len(tracks) > pageSize
	if hasMore {
		tracks = tracks[:pageSize]
	}
	items := make([]interface{}, 0, len(tracks))
	for _, track := range tracks {
		items = append(items, findingtrack.Render(track))
	}
	nextCursor := strings.TrimSpace(c.Query("cursor"))
	if len(tracks) > 0 {
		last := tracks[len(tracks)-1]
		nextCursor = encodeCursor(last.UpdatedAt, last.ID)
	}
	c.JSON(http.StatusOK, gin.H{
		"items":       items,
		"next_cursor": nextCursor,
		"has_more":    hasMore,
		"server_time": findingtrack.FormatTime(serverTime),
	})
}

// withTrackFields adds the unified fields to the existing per-scan finding
// rows without changing any existing key: new keys are added at the top
// level and the complete unified object is attached as "unified".
func (h *Handler) withTrackFields(task *models.ScanTask, findings []models.Finding) []map[string]interface{} {
	tracks := h.loadTracksForRows(findings)
	project := task.Project
	branch, commit := scanBranchAndCommit(task, project)
	result := make([]map[string]interface{}, 0, len(findings))
	for _, finding := range findings {
		raw, _ := json.Marshal(finding)
		item := map[string]interface{}{}
		_ = json.Unmarshal(raw, &item)
		lineEnd := finding.EndLine
		if lineEnd < finding.LineNumber {
			lineEnd = finding.LineNumber
		}
		additions := map[string]interface{}{
			"finding_id":         nil,
			"scan_id":            task.ID,
			"repo":               findingtrack.RepoName(project),
			"branch":             branch,
			"commit":             commit,
			"file":               findingtrack.NormalizePath(finding.FilePath),
			"line_start":         finding.LineNumber,
			"line_end":           lineEnd,
			"rule_id":            findingtrack.RuleID(finding),
			"solution":           firstNonEmpty(finding.Suggestion, finding.FixDescription),
			"first_seen_scan_id": nil,
			"last_seen_scan_id":  nil,
			"status_changed_at":  nil,
			"reviewed_by":        nil,
			"review_comment":     nil,
			"extra":              map[string]interface{}{},
			"unified":            nil,
		}
		if track, ok := tracks[finding.TrackID]; ok && !track.Deleted {
			view := findingtrack.NewView(track)
			additions["finding_id"] = view.FindingID
			additions["first_seen_scan_id"] = view.FirstSeenScanID
			additions["last_seen_scan_id"] = view.LastSeenScanID
			additions["status_changed_at"] = view.StatusChangedAt
			additions["reviewed_by"] = view.ReviewedBy
			additions["review_comment"] = view.ReviewComment
			additions["extra"] = view.Extra
			additions["unified"] = view
		}
		for key, value := range additions {
			if _, exists := item[key]; !exists {
				item[key] = value
			}
		}
		result = append(result, item)
	}
	return result
}

// unifiedScanFindings renders a scan's rows as unified objects
// (format=unified). Rows not yet matched to a track are rendered from the
// row itself with an empty finding_id.
func (h *Handler) unifiedScanFindings(task *models.ScanTask, findings []models.Finding) []findingtrack.View {
	tracks := h.loadTracksForRows(findings)
	branch, commit := scanBranchAndCommit(task, task.Project)
	result := make([]findingtrack.View, 0, len(findings))
	for _, finding := range findings {
		if track, ok := tracks[finding.TrackID]; ok && !track.Deleted {
			result = append(result, findingtrack.NewView(track))
			continue
		}
		cwe := findingtrack.CWEList(finding.CWE)
		lineEnd := finding.EndLine
		if lineEnd < finding.LineNumber {
			lineEnd = finding.LineNumber
		}
		result = append(result, findingtrack.View{
			ProjectID:       task.ProjectID,
			Repo:            findingtrack.RepoName(task.Project),
			Branch:          branch,
			Commit:          commit,
			ScanID:          task.ID,
			FirstSeenScanID: task.ID,
			LastSeenScanID:  task.ID,
			File:            findingtrack.NormalizePath(finding.FilePath),
			LineStart:       finding.LineNumber,
			LineEnd:         lineEnd,
			RuleID:          findingtrack.RuleID(finding),
			CWE:             cwe,
			Title:           finding.Title,
			Description:     finding.Description,
			Solution:        firstNonEmpty(finding.Suggestion, finding.FixDescription),
			Severity:        findingtrack.NormalizeSeverity(finding.Severity),
			Confidence:      findingtrack.ConfidenceLabel(finding),
			Status:          findingtrack.Observe(finding).Status,
			StatusChangedAt: findingtrack.FormatTime(finding.UpdatedAt),
			CodeSnippet:     firstNonEmpty(finding.CodeSnippet, finding.CodeContext),
			CreatedAt:       findingtrack.FormatTime(finding.CreatedAt),
			UpdatedAt:       findingtrack.FormatTime(finding.UpdatedAt),
			Extra:           map[string]interface{}{"aicr_finding_id": finding.ID, "aicr_status": finding.Status},
		})
	}
	return result
}

func (h *Handler) loadTracksForRows(findings []models.Finding) map[string]models.FindingTrack {
	ids := make([]string, 0, len(findings))
	for _, finding := range findings {
		if finding.TrackID != "" {
			ids = append(ids, finding.TrackID)
		}
	}
	result := map[string]models.FindingTrack{}
	if len(ids) == 0 {
		return result
	}
	var tracks []models.FindingTrack
	h.DB.Where("id IN ?", uniqueConfigStrings(ids)).Find(&tracks)
	for _, track := range tracks {
		result[track.ID] = track
	}
	return result
}

func scanBranchAndCommit(task *models.ScanTask, project *models.Project) (string, string) {
	branch := task.Branch
	if strings.TrimSpace(branch) == "" && project != nil {
		branch = project.RepoBranch
	}
	return findingtrack.NormalizeBranch(branch), firstNonEmpty(task.CommitSHA, scan.PrimarySourceRevision(task, project))
}

// ==================== R3: projects and scans ====================

// CICDListProjects lists the projects the token can see.
// GET /api/v1/cicd/projects?page_size=&cursor=
func (h *Handler) CICDListProjects(c *gin.Context) {
	principal, ok := h.requireCICDScope(c, scopeScanList)
	if !ok {
		return
	}
	pageSize, ok := parsePageSize(c)
	if !ok {
		return
	}
	query := h.scopeToPrincipalProjects(h.DB.Model(&models.Project{}), principal, "id", false)
	query, ok = applyCursor(c, query, "created_at", "id")
	if !ok {
		return
	}
	var projects []models.Project
	if err := query.Order("created_at ASC, id ASC").Limit(pageSize + 1).Find(&projects).Error; err != nil {
		respondAPIError(c, http.StatusInternalServerError, "query_failed", "failed to load projects")
		return
	}
	hasMore := len(projects) > pageSize
	if hasMore {
		projects = projects[:pageSize]
	}
	ids := make([]string, 0, len(projects))
	for _, project := range projects {
		ids = append(ids, project.ID)
	}
	branches := h.projectBranches(ids)
	items := make([]gin.H, 0, len(projects))
	for _, project := range projects {
		defaultBranch := findingtrack.NormalizeBranch(project.RepoBranch)
		list := append([]string{defaultBranch}, branches[project.ID]...)
		items = append(items, gin.H{
			"project_id":     project.ID,
			"name":           project.Name,
			"repo":           findingtrack.RepoName(&project),
			"repo_type":      project.RepoType,
			"default_branch": defaultBranch,
			"branches":       uniqueConfigStrings(list),
			"created_at":     findingtrack.FormatTime(project.CreatedAt),
			"updated_at":     findingtrack.FormatTime(project.UpdatedAt),
		})
	}
	nextCursor := strings.TrimSpace(c.Query("cursor"))
	if len(projects) > 0 {
		last := projects[len(projects)-1]
		nextCursor = encodeCursor(last.CreatedAt, last.ID)
	}
	c.JSON(http.StatusOK, gin.H{"items": items, "next_cursor": nextCursor, "has_more": hasMore, "server_time": findingtrack.FormatTime(time.Now())})
}

// projectBranches collects the branches a project is known to use: its
// extra repositories and the branches its scans recorded.
func (h *Handler) projectBranches(projectIDs []string) map[string][]string {
	result := map[string][]string{}
	if len(projectIDs) == 0 {
		return result
	}
	var repositories []models.ProjectRepository
	h.DB.Select("project_id, branch").Where("project_id IN ? AND is_active = ?", projectIDs, true).Find(&repositories)
	for _, repository := range repositories {
		if strings.TrimSpace(repository.Branch) != "" {
			result[repository.ProjectID] = append(result[repository.ProjectID], findingtrack.NormalizeBranch(repository.Branch))
		}
	}
	var scanned []struct {
		ProjectID string
		Branch    string
	}
	h.DB.Model(&models.ScanTask{}).Distinct("project_id", "branch").
		Where("project_id IN ? AND branch <> ''", projectIDs).Scan(&scanned)
	for _, row := range scanned {
		result[row.ProjectID] = append(result[row.ProjectID], findingtrack.NormalizeBranch(row.Branch))
	}
	for id, list := range result {
		list = uniqueConfigStrings(list)
		sort.Strings(list)
		result[id] = list
	}
	return result
}

var scanStatusGroups = map[string][]string{
	"queued":    {"pending", "queued"},
	"running":   {"running", "paused"},
	"completed": {"completed", "completed_with_warnings"},
	"failed":    {"failed"},
	"cancelled": {"cancelled"},
}

// normalizeScanStatus maps AICR's scan states onto queued, running,
// completed, failed and cancelled (paused counts as running).
func normalizeScanStatus(raw string) string {
	for normalized, values := range scanStatusGroups {
		if containsString(values, raw) {
			return normalized
		}
	}
	return raw
}

// CICDListScans lists scans of visible projects, whatever started them.
// GET /api/v1/cicd/scans?project_id=&branch=&status=&created_since=&finished_since=&trigger_source=&page_size=&cursor=
func (h *Handler) CICDListScans(c *gin.Context) {
	principal, ok := h.requireCICDScope(c, scopeScanList)
	if !ok {
		return
	}
	pageSize, ok := parsePageSize(c)
	if !ok {
		return
	}
	query := h.scopeToPrincipalProjects(h.DB.Model(&models.ScanTask{}), principal, "project_id", false)
	if projectIDs := splitListParam(c, "project_id"); len(projectIDs) > 0 {
		query = query.Where("project_id IN ?", projectIDs)
	}
	if branch := strings.TrimSpace(c.Query("branch")); branch != "" {
		branch = strings.TrimPrefix(branch, "refs/heads/")
		query = query.Where("branch = ? OR (branch = '' AND project_id IN (?))", branch,
			h.DB.Model(&models.Project{}).Select("id").Where("repo_branch = ?", branch))
	}
	if statuses := splitListParam(c, "status"); len(statuses) > 0 {
		raw := []string{}
		for _, status := range statuses {
			values, known := scanStatusGroups[strings.ToLower(status)]
			if !known {
				respondAPIError(c, http.StatusBadRequest, "invalid_status", "status must be one of queued, running, completed, failed, cancelled")
				return
			}
			raw = append(raw, values...)
		}
		query = query.Where("status IN ?", raw)
	}
	if sources := splitListParam(c, "trigger_source"); len(sources) > 0 {
		for _, source := range sources {
			if source != "web" && source != "cicd" && source != "api" {
				respondAPIError(c, http.StatusBadRequest, "invalid_trigger_source", "trigger_source must be one of web, cicd, api")
				return
			}
		}
		query = query.Where("trigger_source IN ?", sources)
	}
	if since, present, valid := parseRFC3339Param(c, "created_since"); !valid {
		return
	} else if present {
		query = query.Where("created_at > ?", since)
	}
	if since, present, valid := parseRFC3339Param(c, "finished_since"); !valid {
		return
	} else if present {
		query = query.Where("completed_at > ? AND status IN ?", since, []string{"completed", "completed_with_warnings", "failed", "cancelled"})
	}
	query, ok = applyCursor(c, query, "created_at", "id")
	if !ok {
		return
	}
	var tasks []models.ScanTask
	if err := query.Preload("Project").Order("created_at ASC, id ASC").Limit(pageSize + 1).Find(&tasks).Error; err != nil {
		respondAPIError(c, http.StatusInternalServerError, "query_failed", "failed to load scans")
		return
	}
	hasMore := len(tasks) > pageSize
	if hasMore {
		tasks = tasks[:pageSize]
	}
	fields := h.scanIntegrationFields(tasks)
	items := make([]gin.H, 0, len(tasks))
	for _, task := range tasks {
		item := fields[task.ID]
		item["scan_id"] = task.ID
		item["status"] = normalizeScanStatus(task.Status)
		item["error"] = task.ErrorMsg
		item["scan_type"] = task.ScanType
		items = append(items, item)
	}
	nextCursor := strings.TrimSpace(c.Query("cursor"))
	if len(tasks) > 0 {
		last := tasks[len(tasks)-1]
		nextCursor = encodeCursor(last.CreatedAt, last.ID)
	}
	c.JSON(http.StatusOK, gin.H{"items": items, "next_cursor": nextCursor, "has_more": hasMore, "server_time": findingtrack.FormatTime(time.Now())})
}

// scanIntegrationFields builds the R3 scan fields for a page of scans in a
// fixed number of queries.
func (h *Handler) scanIntegrationFields(tasks []models.ScanTask) map[string]gin.H {
	result := map[string]gin.H{}
	if len(tasks) == 0 {
		return result
	}
	ids := make([]string, 0, len(tasks))
	userIDs := make([]string, 0, len(tasks))
	for _, task := range tasks {
		ids = append(ids, task.ID)
		userIDs = append(userIDs, task.UserID)
	}
	usernames := map[string]string{}
	var users []models.User
	h.DB.Select("id, username").Where("id IN ?", uniqueConfigStrings(userIDs)).Find(&users)
	for _, user := range users {
		usernames[user.ID] = user.Username
	}
	counts := h.scanStatusCounts(ids)
	for i := range tasks {
		task := &tasks[i]
		project := task.Project
		if project == nil {
			var loaded models.Project
			if h.DB.Unscoped().First(&loaded, "id = ?", task.ProjectID).Error == nil {
				project = &loaded
			}
		}
		branch, commit := scanBranchAndCommit(task, project)
		finishedAt := ""
		if task.CompletedAt != nil && isTerminalScanStatus(task.Status) {
			finishedAt = findingtrack.FormatTime(*task.CompletedAt)
		}
		startedAt := ""
		if task.StartedAt != nil {
			startedAt = findingtrack.FormatTime(*task.StartedAt)
		}
		byStatus := counts[task.ID]
		if byStatus == nil {
			byStatus = map[string]int64{"candidate": 0, "confirmed": 0, "false_positive": 0}
		}
		triggerSource := task.TriggerSource
		if triggerSource == "" {
			triggerSource = "web"
		}
		result[task.ID] = gin.H{
			"project_id":        task.ProjectID,
			"repo":              findingtrack.RepoName(project),
			"branch":            branch,
			"commit":            commit,
			"normalized_status": normalizeScanStatus(task.Status),
			"raw_status":        task.Status,
			"trigger_source":    triggerSource,
			"triggered_by":      usernames[task.UserID],
			"created_at":        findingtrack.FormatTime(task.CreatedAt),
			"started_at":        startedAt,
			"finished_at":       finishedAt,
			"counts": gin.H{
				"by_severity": gin.H{"critical": task.Critical, "high": task.High, "medium": task.Medium, "low": task.Low, "info": task.Info},
				"by_status":   byStatus,
			},
		}
	}
	return result
}

// scanStatusCounts counts each scan's findings as confirmed (formal
// vulnerabilities), candidate (awaiting review) and false_positive.
func (h *Handler) scanStatusCounts(scanIDs []string) map[string]map[string]int64 {
	result := map[string]map[string]int64{}
	if len(scanIDs) == 0 {
		return result
	}
	formal := formalFindingPredicate("")
	active := "LOWER(COALESCE(status, 'open')) NOT IN ('false_positive', 'ignored') AND LOWER(COALESCE(verification_status, 'unverified')) <> 'rejected'"
	var rows []struct {
		ScanTaskID    string
		Confirmed     int64
		Candidate     int64
		FalsePositive int64
	}
	h.DB.Model(&models.Finding{}).
		Select("scan_task_id, "+
			"SUM(CASE WHEN "+formal+" THEN 1 ELSE 0 END) AS confirmed, "+
			"SUM(CASE WHEN ("+active+") AND NOT ("+formal+") THEN 1 ELSE 0 END) AS candidate, "+
			"SUM(CASE WHEN LOWER(COALESCE(status, 'open')) IN ('false_positive', 'ignored') THEN 1 ELSE 0 END) AS false_positive").
		Where("scan_task_id IN ?", scanIDs).Group("scan_task_id").Scan(&rows)
	for _, row := range rows {
		result[row.ScanTaskID] = map[string]int64{"candidate": row.Candidate, "confirmed": row.Confirmed, "false_positive": row.FalsePositive}
	}
	return result
}

func containsString(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}
