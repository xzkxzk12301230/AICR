package handlers

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/events"
	"github.com/gin-gonic/gin"
)

// streamScanLogRedis is the live path for scan progress. The legacy polling
// body remains below for source compatibility but is unreachable.
func isAgentLifecycleEvent(event map[string]interface{}) bool {
	if strings.EqualFold(fmt.Sprint(event["scope"]), "agent_event") {
		return true
	}
	eventName := strings.ToLower(strings.TrimSpace(fmt.Sprint(event["event_type"])))
	if eventName == "" {
		eventName = strings.ToLower(strings.TrimSpace(fmt.Sprint(event["event"])))
	}
	return strings.HasPrefix(eventName, "tool_") || strings.HasPrefix(eventName, "phase_") || eventName == "metrics" || strings.HasPrefix(eventName, "task_")
}
func (h *Handler) streamScanLogRedis(c *gin.Context) bool {
	id := c.Param("id")
	var task models.ScanTask
	if err := h.DB.Preload("Project").Where("id = ?", id).First(&task).Error; err != nil {
		c.JSON(404, gin.H{"error": "not_found"})
		return true
	}
	if !h.canAccessProject(c, task.Project) {
		c.JSON(403, gin.H{"error": "forbidden"})
		return true
	}
	prepareSSE(c)
	pubsub, err := events.SubscribeScan(c.Request.Context(), id)
	if err != nil {
		writeSSE(c, "error", gin.H{"message": "scan event stream unavailable"})
		return false
	}
	defer pubsub.Close()
	writeSSE(c, "status", gin.H{
		"status": task.Status, "phase": task.Phase, "scanned": task.ScannedFiles,
		"total": task.TotalFiles, "findings": task.Findings,
		"quality_score": task.QualityScore, "risk_score": task.RiskScore,
		"quality_metrics_json": task.QualityMetricsJSON,
	})
	if isTerminalScanStatus(task.Status) {
		writeSSE(c, "done", gin.H{"status": task.Status, "findings": task.Findings})
		return true
	}
	heartbeat := time.NewTicker(15 * time.Second)
	defer heartbeat.Stop()
	timeout := time.NewTimer(30 * time.Minute)
	defer timeout.Stop()
	for {
		select {
		case message, ok := <-pubsub.Channel():
			if !ok {
				return true
			}
			var event map[string]interface{}
			if json.Unmarshal([]byte(message.Payload), &event) != nil {
				continue
			}
			eventName := "progress"
			if name, ok := event["event"].(string); ok && strings.TrimSpace(name) != "" {
				eventName = name
			}
			writeSSE(c, eventName, event)
			// Agent/tool lifecycle events use status=completed for the tool,
			// not for the scan task. Only task-scoped events may terminate SSE.
			if isAgentLifecycleEvent(event) {
				continue
			}
			if isTerminalScanStatus(fmt.Sprint(event["status"])) {
				writeSSE(c, "done", event)
				return true
			}
		case <-heartbeat.C:
			writeSSE(c, "heartbeat", gin.H{"status": task.Status})
		case <-timeout.C:
			writeSSE(c, "error", gin.H{"message": "timeout"})
			return true
		case <-c.Request.Context().Done():
			return true
		}
	}
}
