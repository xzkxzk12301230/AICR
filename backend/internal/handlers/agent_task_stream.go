package handlers

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/aicr/platform/internal/services/events"
	"github.com/gin-gonic/gin"
)

func (h *Handler) streamAgentTaskEventsRedis(c *gin.Context) bool {
	task, ok := h.loadAgentTaskForAccess(c)
	if !ok {
		return true
	}
	prepareSSE(c)
	pubsub, err := events.SubscribeScan(c.Request.Context(), task.ID)
	if err != nil {
		writeSSE(c, "error", gin.H{"message": "agent event stream unavailable"})
		return false
	}
	defer pubsub.Close()
	writeSSE(c, "status", agentTaskResponse(task))
	if isTerminalScanStatus(task.Status) {
		writeSSE(c, "done", gin.H{"status": task.Status})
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
			name := "agent_event"
			if value, ok := event["event"].(string); ok && strings.TrimSpace(value) != "" {
				name = value
			}
			writeSSE(c, name, event)
			if !isAgentLifecycleEvent(event) && isTerminalScanStatus(fmt.Sprint(event["status"])) {
				writeSSE(c, "done", event)
				return true
			}
		case <-heartbeat.C:
			writeSSE(c, "heartbeat", gin.H{"status": task.Status})
		case <-timeout.C:
			writeSSE(c, "timeout", gin.H{"message": "stream timeout"})
			return true
		case <-c.Request.Context().Done():
			return true
		}
	}
}
