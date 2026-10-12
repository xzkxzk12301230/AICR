package handlers

import (
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/aicr/platform/internal/middleware"
	"github.com/aicr/platform/internal/models"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm/clause"
)

const notificationPageSizeLimit = 50

// ListNotifications returns only the current user's messages. The unread
// count is calculated from persisted state and is therefore never a UI
// placeholder.
func (h *Handler) ListNotifications(c *gin.Context) {
	userID := middleware.GetUserID(c)
	page := getIntQuery(c, "page", 1)
	pageSize := getIntQuery(c, "page_size", 10)
	if page < 1 {
		page = 1
	}
	if pageSize < 1 {
		pageSize = 10
	}
	if pageSize > notificationPageSizeLimit {
		pageSize = notificationPageSizeLimit
	}

	query := h.DB.Model(&models.Notification{}).Where("user_id = ?", userID)
	if c.Query("unread_only") == "true" {
		query = query.Where("read_at IS NULL")
	}

	var total int64
	if err := query.Count(&total).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "list_notifications_failed"})
		return
	}
	var unread int64
	if err := h.DB.Model(&models.Notification{}).Where("user_id = ? AND read_at IS NULL", userID).Count(&unread).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "count_notifications_failed"})
		return
	}

	var items []models.Notification
	if err := query.Order("created_at DESC").Offset((page - 1) * pageSize).Limit(pageSize).Find(&items).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "list_notifications_failed"})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"items": items, "total": total, "unread_count": unread,
		"page": page, "page_size": pageSize,
	})
}

func (h *Handler) MarkNotificationRead(c *gin.Context) {
	userID := middleware.GetUserID(c)
	now := time.Now()
	result := h.DB.Model(&models.Notification{}).
		Where("id = ? AND user_id = ?", c.Param("id"), userID).
		Update("read_at", now)
	if result.Error != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "mark_notification_read_failed"})
		return
	}
	if result.RowsAffected == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "notification_not_found"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"success": true, "unread_count": h.unreadNotificationCount(userID)})
}

func (h *Handler) MarkAllNotificationsRead(c *gin.Context) {
	userID := middleware.GetUserID(c)
	now := time.Now()
	if err := h.DB.Model(&models.Notification{}).
		Where("user_id = ? AND read_at IS NULL", userID).
		Update("read_at", now).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "mark_notifications_read_failed"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"success": true, "unread_count": 0})
}

func (h *Handler) unreadNotificationCount(userID string) int64 {
	var count int64
	if err := h.DB.Model(&models.Notification{}).
		Where("user_id = ? AND read_at IS NULL", userID).Count(&count).Error; err != nil {
		return 0
	}
	return count
}

func (h *Handler) createScanCompletionNotification(taskID string) {
	if h == nil || h.DB == nil || strings.TrimSpace(taskID) == "" {
		return
	}
	var task models.ScanTask
	if err := h.DB.Preload("Project").First(&task, "id = ?", taskID).Error; err != nil {
		log.Printf("[Notification] load scan task %s: %v", taskID, err)
		return
	}
	notification, ok := buildScanCompletionNotification(&task)
	if !ok {
		return
	}
	result := h.DB.Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "user_id"}, {Name: "source_type"}, {Name: "source_id"}},
		DoNothing: true,
	}).Create(&notification)
	if result.Error != nil {
		log.Printf("[Notification] create scan notification for %s: %v", taskID, result.Error)
	}
}

func buildScanCompletionNotification(task *models.ScanTask) (models.Notification, bool) {
	if task == nil || strings.TrimSpace(task.ID) == "" || strings.TrimSpace(task.UserID) == "" {
		return models.Notification{}, false
	}
	status := strings.ToLower(strings.TrimSpace(task.Status))
	if status != "completed" && status != "completed_with_warnings" && status != "failed" && status != "cancelled" {
		return models.Notification{}, false
	}

	projectName := task.ProjectID
	if task.Project != nil && strings.TrimSpace(task.Project.Name) != "" {
		projectName = task.Project.Name
	}
	scanName := "代码扫描"
	link := "/scans"
	if task.ScanType == "agent" {
		scanName = "Agent 扫描"
		link = "/agent-tasks?task_id=" + task.ID
	}

	title := scanName + "已完成"
	message := fmt.Sprintf("项目「%s」扫描完成，发现 %d 个漏洞。", projectName, task.Findings)
	switch status {
	case "completed_with_warnings":
		title = scanName + "完成（有警告）"
		message = fmt.Sprintf("项目「%s」扫描完成，但存在执行警告；发现 %d 个漏洞，请查看任务详情。", projectName, task.Findings)
	case "failed":
		title = scanName + "失败"
		reason := truncateNotificationText(task.ErrorMsg, 180)
		if reason == "" {
			reason = "扫描执行异常，请查看任务详情"
		}
		message = fmt.Sprintf("项目「%s」扫描失败：%s", projectName, reason)
	case "cancelled":
		title = scanName + "已取消"
		message = fmt.Sprintf("项目「%s」的扫描任务已取消。", projectName)
	}

	return models.Notification{
		UserID: task.UserID, Type: status, Title: title, Message: message,
		Link: link, SourceType: "scan_task", SourceID: task.ID,
	}, true
}

func truncateNotificationText(value string, limit int) string {
	value = strings.Join(strings.Fields(strings.TrimSpace(value)), " ")
	runes := []rune(value)
	if limit <= 0 || len(runes) <= limit {
		return value
	}
	return string(runes[:limit]) + "…"
}
