package handlers

import (
	"net/http"

	"github.com/aicr/platform/internal/services/sandbox"
	"github.com/gin-gonic/gin"
)

func (h *Handler) GetSandboxToolVersions(c *gin.Context) {
	force := c.Query("force") == "true"
	versions, err := sandbox.DefaultMaintenanceManager().DiscoverLatest(c.Request.Context(), force)
	response := gin.H{"versions": versions, "success": err == nil}
	if err != nil {
		response["error"] = err.Error()
	}
	c.JSON(http.StatusOK, response)
}

func (h *Handler) StartSandboxImageUpdate(c *gin.Context) {
	manager := sandbox.DefaultMaintenanceManager()
	if !manager.StartImageUpdate() {
		c.JSON(http.StatusConflict, gin.H{"error": "sandbox_update_running", "message": "A sandbox image update is already running", "status": manager.BuildStatus()})
		return
	}
	c.JSON(http.StatusAccepted, gin.H{"success": true, "status": manager.BuildStatus()})
}

func (h *Handler) GetSandboxImageUpdateStatus(c *gin.Context) {
	c.JSON(http.StatusOK, sandbox.DefaultMaintenanceManager().BuildStatus())
}

func (h *Handler) UpdateTrivyDB(c *gin.Context) {
	manager := sandbox.DefaultMaintenanceManager()
	if !manager.TriggerTrivyDBUpdate() {
		c.JSON(http.StatusConflict, gin.H{"error": "trivy_db_update_running", "message": "Trivy DB update is already running", "status": manager.TrivyDBStatus()})
		return
	}
	c.JSON(http.StatusAccepted, gin.H{"success": true, "status": manager.TrivyDBStatus()})
}
