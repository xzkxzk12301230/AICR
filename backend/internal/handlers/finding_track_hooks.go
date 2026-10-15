package handlers

import (
	"log"
	"strings"

	"github.com/aicr/platform/internal/middleware"
	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/findingtrack"
	"github.com/aicr/platform/internal/services/scan"
	"github.com/gin-gonic/gin"
)

// falsePositiveReasonLabels names the reasons of the false-positive dialog
// so the recorded review comment reads as the analyst chose it.
var falsePositiveReasonLabels = map[string]string{
	"effective_sanitizer": "有效的净化/编码/强类型转换函数",
	"global_filter":       "全局过滤器/拦截器/中间件已防护",
	"not_production":      "该路径不随生产发布（示例、演示、脚本）",
	"unreachable":         "代码不可达/组件未被使用",
	"intended_behavior":   "业务预期行为",
	"other":               "其他",
}

func falsePositiveFeedbackComment(feedback scan.FalsePositiveFeedback) string {
	parts := []string{}
	if label := falsePositiveReasonLabels[strings.TrimSpace(feedback.Reason)]; label != "" {
		parts = append(parts, label)
	} else if reason := strings.TrimSpace(feedback.Reason); reason != "" {
		parts = append(parts, reason)
	}
	if detail := strings.TrimSpace(feedback.Detail); detail != "" {
		parts = append(parts, detail)
	}
	if note := strings.TrimSpace(feedback.Note); note != "" {
		parts = append(parts, note)
	}
	return strings.Join(parts, "；")
}

func (h *Handler) reviewerName(c *gin.Context) string {
	userID := middleware.GetUserID(c)
	if userID == "" {
		return ""
	}
	var user models.User
	if err := h.DB.Select("id, username, email").First(&user, "id = ?", userID).Error; err != nil {
		return userID
	}
	return firstNonEmpty(user.Username, user.Email, userID)
}

// syncFindingReview pushes an analyst's decision on finding rows to their
// stable tracks, so the incremental API reports it right away.
func (h *Handler) syncFindingReview(c *gin.Context, rowIDs []string, comment string) {
	if err := findingtrack.ApplyReview(h.DB, rowIDs, findingtrack.Review{Reviewer: h.reviewerName(c), Comment: comment}); err != nil {
		log.Printf("[FindingTrack] review sync for %v failed: %v", rowIDs, err)
	}
}

// syncFindingRows refreshes tracks after non-status edits or new rows.
func (h *Handler) syncFindingRows(rowIDs ...string) {
	if err := findingtrack.SyncRows(h.DB, rowIDs); err != nil {
		log.Printf("[FindingTrack] row sync for %v failed: %v", rowIDs, err)
	}
}

// syncFindingTracks re-evaluates tracks whose rows were deleted or restored.
func (h *Handler) syncFindingTracks(trackIDs ...string) {
	if err := findingtrack.SyncTracks(h.DB, trackIDs); err != nil {
		log.Printf("[FindingTrack] track sync failed: %v", err)
	}
}

func (h *Handler) syncProjectFindingTracks(projectID string) {
	h.syncFindingTracks(findingtrack.TrackIDsForProject(h.DB, projectID)...)
}
