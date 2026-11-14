package handlers

import (
	"net/http"
	"strings"

	"github.com/aicr/platform/internal/middleware"
	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/scan"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

type findingReviewQueueItem struct {
	models.Finding
	Followup             *scan.ScanFollowup `json:"followup,omitempty"`
	ReviewReason         string             `json:"review_reason"`
	ReviewCategory       string             `json:"review_category"`
	ReviewClusterID      string             `json:"review_cluster_id"`
	ReviewClusterKind    string             `json:"review_cluster_kind"`
	ReviewClusterSize    int                `json:"review_cluster_size"`
	ReviewClusterMembers []string           `json:"review_cluster_member_ids"`
}

func (h *Handler) GetFindingReviewQueue(c *gin.Context) {
	queue := strings.TrimSpace(c.Query("queue"))
	if queue != "" && queue != "manual" && queue != "followup" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "queue must be manual or followup"})
		return
	}
	userID := middleware.GetUserID(c)
	role := middleware.GetUserRole(c)
	page := getIntQuery(c, "page", 1)
	pageSize := getIntQuery(c, "page_size", 20)
	if page < 1 {
		page = 1
	}
	if pageSize < 1 {
		pageSize = 20
	}
	if pageSize > 100 {
		pageSize = 100
	}
	projectID := strings.TrimSpace(c.Query("project_id"))
	scanID := strings.TrimSpace(c.Query("scan_task_id"))
	if scanID == "" {
		scanID = strings.TrimSpace(c.Query("scan_id"))
	}

	query := h.DB.Model(&models.Finding{}).
		Preload("ScanTask").
		Preload("ScanTask.Project").
		Joins("LEFT JOIN projects ON projects.id = findings.project_id")

	if role != models.RoleSuperAdmin {
		var user models.User
		if h.DB.Select("department_id").First(&user, "id = ?", userID).Error == nil && user.DepartmentID != nil && strings.TrimSpace(*user.DepartmentID) != "" {
			query = query.Where("projects.owner_id = ? OR projects.department_id = ? OR EXISTS (SELECT 1 FROM project_members pm WHERE pm.project_id = projects.id AND pm.user_id = ? AND pm.deleted_at IS NULL)", userID, strings.TrimSpace(*user.DepartmentID), userID)
		} else {
			query = query.Where("projects.owner_id = ? OR EXISTS (SELECT 1 FROM project_members pm WHERE pm.project_id = projects.id AND pm.user_id = ? AND pm.deleted_at IS NULL)", userID, userID)
		}
	}
	if projectID != "" {
		query = query.Where("findings.project_id = ?", projectID)
	}
	if scanID != "" {
		query = query.Where("findings.scan_task_id = ?", scanID)
	}

	reviewFilter := h.DB.
		Where("LOWER(COALESCE(findings.verification_status, '')) IN ?", []string{"", "unverified", "needs_review"}).
		Or("UPPER(COALESCE(findings.evidence_grade, '')) IN ?", []string{"C", "D"}).
		Or("findings.confidence < ?", 0.70).
		Or("findings.description ILIKE ? OR findings.verification_reason ILIKE ?", "%review%", "%review%").
		Or("findings.description ILIKE ? OR findings.verification_reason ILIKE ?", "%复核%", "%复核%")

	query = applyActiveFindingScope(query, "findings").
		Where("LOWER(COALESCE(findings.status, 'open')) <> ?", "fixed").
		Where("NOT (" + formalFindingPredicate("findings") + ")").
		Where(reviewFilter)

	var findings []models.Finding
	query.Session(&gorm.Session{}).
		Order("CASE LOWER(findings.severity) WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 WHEN 'low' THEN 4 ELSE 5 END ASC").
		Order("CASE UPPER(COALESCE(findings.evidence_grade, '')) WHEN 'D' THEN 1 WHEN 'C' THEN 2 WHEN 'B' THEN 3 WHEN 'A' THEN 4 ELSE 2 END ASC").
		Order("findings.confidence ASC").
		Order("findings.created_at DESC").
		Find(&findings)

	grouped := make([]findingReviewQueueItem, 0, len(findings))
	positions := make(map[string]int)
	rawTotal := 0
	deferredTotal := 0
	deferredReasons := make(map[string]int)
	for _, finding := range findings {
		classification := scan.ClassifyManualReviewCandidate(finding)
		var followup *scan.ScanFollowup
		if queue == "followup" {
			followup = scan.ClassifyScanFollowup(finding)
			if followup != nil {
				classification = scan.ManualReviewClassification{Eligible: true, Category: followup.Category, Reason: followup.Reason}
			}
		}
		if !classification.Eligible {
			if classification.Category != "" {
				deferredTotal++
				deferredReasons[classification.Category]++
			}
			continue
		}
		rawTotal++
		finding = scan.PrepareFindingForDetail(finding)
		cluster := scan.FindingReviewCluster(finding)
		if followup != nil {
			// Different candidates may have different pending evidence even
			// when they share a root cause. Do not discard their individual work.
			cluster.ID = "followup-" + finding.ID
			cluster.Kind = "evidence_followup"
		}
		if index, exists := positions[cluster.ID]; exists {
			grouped[index].ReviewClusterSize++
			grouped[index].ReviewClusterMembers = append(grouped[index].ReviewClusterMembers, finding.ID)
			continue
		}
		positions[cluster.ID] = len(grouped)
		grouped = append(grouped, findingReviewQueueItem{
			Followup: followup,
			Finding:  finding, ReviewReason: classification.Reason, ReviewCategory: classification.Category,
			ReviewClusterID: cluster.ID, ReviewClusterKind: cluster.Kind, ReviewClusterSize: 1,
			ReviewClusterMembers: []string{finding.ID},
		})
	}
	total := len(grouped)
	start := (page - 1) * pageSize
	if start > total {
		start = total
	}
	end := min(start+pageSize, total)
	items := grouped[start:end]

	c.JSON(http.StatusOK, gin.H{
		"queue":            firstNonEmpty(queue, "manual"),
		"followup_metrics": scan.ScanFollowupMetrics(findings),
		"items":            items,
		"total":            total,
		"raw_total":        rawTotal,
		"deferred_total":   deferredTotal,
		"deferred_reasons": deferredReasons,
		"page":             page,
		"page_size":        pageSize,
	})
}

type updateReviewClusterRequest struct {
	Status        string `json:"status" binding:"required"`
	ReviewComment string `json:"review_comment"`
}

// UpdateFindingReviewCluster applies one analyst verdict to every active
// member of the same root-cause/dependency/call-chain review group. Each member
// still writes its own manual knowledge signatures so future scans retain an
// auditable, human-priority decision trail.
func (h *Handler) UpdateFindingReviewCluster(c *gin.Context) {
	clusterID := strings.TrimSpace(c.Param("cluster_id"))
	var req updateReviewClusterRequest
	if clusterID == "" || c.ShouldBindJSON(&req) != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request"})
		return
	}
	if req.Status != "confirmed" && req.Status != "false_positive" && req.Status != "ignored" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_status"})
		return
	}

	userID := middleware.GetUserID(c)
	role := middleware.GetUserRole(c)
	query := h.DB.Model(&models.Finding{}).
		Preload("ScanTask").Preload("ScanTask.Project").
		Joins("LEFT JOIN projects ON projects.id = findings.project_id")
	if role != models.RoleSuperAdmin {
		var user models.User
		if h.DB.Select("department_id").First(&user, "id = ?", userID).Error == nil && user.DepartmentID != nil && strings.TrimSpace(*user.DepartmentID) != "" {
			query = query.Where("projects.owner_id = ? OR projects.department_id = ? OR EXISTS (SELECT 1 FROM project_members pm WHERE pm.project_id = projects.id AND pm.user_id = ? AND pm.deleted_at IS NULL)", userID, strings.TrimSpace(*user.DepartmentID), userID)
		} else {
			query = query.Where("projects.owner_id = ? OR EXISTS (SELECT 1 FROM project_members pm WHERE pm.project_id = projects.id AND pm.user_id = ? AND pm.deleted_at IS NULL)", userID, userID)
		}
	}
	query = applyActiveFindingScope(query, "findings").Where("NOT (" + formalFindingPredicate("findings") + ")")
	var candidates []models.Finding
	if err := query.Find(&candidates).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "query_failed"})
		return
	}
	members := make([]models.Finding, 0)
	for _, finding := range candidates {
		if !scan.ClassifyManualReviewCandidate(finding).Eligible || scan.FindingReviewCluster(finding).ID != clusterID {
			continue
		}
		members = append(members, finding)
	}
	if len(members) == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "review_cluster_not_found"})
		return
	}
	writableProjects := make(map[string]bool)
	for i := range members {
		projectKey := strings.TrimSpace(members[i].ProjectID)
		if projectKey != "" {
			if allowed, checked := writableProjects[projectKey]; checked {
				if !allowed {
					c.JSON(http.StatusForbidden, gin.H{"error": "forbidden"})
					return
				}
				continue
			}
		}
		project, ok := h.findingAccessProject(&members[i])
		allowed := ok && h.canWriteProject(c, project)
		if projectKey != "" {
			writableProjects[projectKey] = allowed
		}
		if !allowed {
			c.JSON(http.StatusForbidden, gin.H{"error": "forbidden"})
			return
		}
	}
	updates := findingStatusMutation(req.Status)
	if err := h.DB.Transaction(func(tx *gorm.DB) error {
		for _, finding := range members {
			if err := tx.Model(&models.Finding{}).Where("id = ?", finding.ID).Updates(updates).Error; err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "update_failed"})
		return
	}
	tasks := make(map[string]bool)
	memberIDs := make([]string, 0, len(members))
	for index := range members {
		members[index].Status = req.Status
		for key, value := range updates {
			switch key {
			case "verification_status":
				members[index].VerificationStatus = strings.TrimSpace(value.(string))
			case "is_verified":
				members[index].IsVerified, _ = value.(bool)
			}
		}
		if strings.TrimSpace(members[index].ScanTaskID) != "" {
			tasks[members[index].ScanTaskID] = true
		}
		memberIDs = append(memberIDs, members[index].ID)
	}
	for taskID := range tasks {
		h.refreshScanFindingCounts(taskID)
	}
	h.syncFindingReview(c, memberIDs, req.ReviewComment)

	var knowledgeErr error
	for index := range members {
		if err := h.recordFindingReviewKnowledge(c, members[index], req.Status); err != nil && knowledgeErr == nil {
			knowledgeErr = err
		}
	}
	if knowledgeErr != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "knowledge_update_failed", "updated": len(members)})
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": "review_cluster_updated", "updated": len(members), "cluster_id": clusterID})
}

func findingReviewQueueReason(finding models.Finding) string {
	reasons := []string{}
	verification := strings.ToLower(strings.TrimSpace(finding.VerificationStatus))
	switch verification {
	case "", "unverified":
		reasons = append(reasons, "AI 尚未完成复核")
	case "needs_review":
		reasons = append(reasons, "AI 判定需要人工复核")
	}
	grade := strings.ToUpper(strings.TrimSpace(finding.EvidenceGrade))
	if grade == "" {
		if evidence := parseEvidenceGradeFromJSON(finding.EvidenceJSON); evidence != "" {
			grade = evidence
		}
	}
	if grade == "C" || grade == "D" {
		reasons = append(reasons, "证据等级 "+grade)
	}
	if finding.Confidence > 0 && finding.Confidence < 0.70 {
		reasons = append(reasons, "置信度较低")
	}
	if strings.TrimSpace(finding.CodeSnippet) == "" && strings.TrimSpace(finding.FunctionCode) == "" && chainNodeCountForResponse(finding.ChainNodes) == 0 {
		reasons = append(reasons, "缺少代码或调用链证据")
	}
	evidence := strings.ToLower(finding.EvidenceJSON)
	if strings.Contains(evidence, `"dependency_reachability"`) &&
		(strings.Contains(evidence, `"unknown"`) || strings.Contains(evidence, `"insufficient_manifest_evidence"`)) {
		reasons = append(reasons, "依赖可达性尚未证明")
	}
	if len(reasons) == 0 {
		return "建议人工复核"
	}
	return strings.Join(reasons, "; ")
}

func parseEvidenceGradeFromJSON(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	lower := strings.ToLower(value)
	for _, grade := range []string{"a", "b", "c", "d"} {
		if strings.Contains(lower, `"evidence_grade":"`+grade+`"`) || strings.Contains(lower, `"evidence_grade": "`+grade+`"`) {
			return strings.ToUpper(grade)
		}
	}
	return ""
}
