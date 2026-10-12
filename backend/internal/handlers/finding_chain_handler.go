package handlers

import (
	"net/http"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/scan"
	"github.com/gin-gonic/gin"
)

func (h *Handler) GetFindingChain(c *gin.Context) {
	id := c.Param("id")
	var finding models.Finding
	if err := h.DB.Preload("ScanTask.Project").First(&finding, "id = ?", id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return
	}
	project, ok := h.findingAccessProject(&finding)
	if !ok {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return
	}
	if !h.canAccessProject(c, project) {
		c.JSON(http.StatusForbidden, gin.H{"error": "forbidden"})
		return
	}
	h.respondFindingChain(c, finding)
}

func (h *Handler) GetAgentTaskFindingChain(c *gin.Context) {
	taskID := c.Param("task_id")
	findingID := c.Param("finding_id")

	var task models.ScanTask
	if err := h.DB.Preload("Project").First(&task, "id = ?", taskID).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "task_not_found"})
		return
	}
	if task.Project == nil || !h.canAccessProject(c, task.Project) {
		c.JSON(http.StatusForbidden, gin.H{"error": "forbidden"})
		return
	}

	var finding models.Finding
	if err := h.DB.First(&finding, "id = ? AND scan_task_id = ?", findingID, taskID).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "finding_not_found"})
		return
	}
	h.respondFindingChain(c, finding)
}

func (h *Handler) respondFindingChain(c *gin.Context, finding models.Finding) {
	var nodes []models.FindingChainNode
	if err := h.DB.Where("finding_id = ?", finding.ID).Order("order_index ASC, created_at ASC").Find(&nodes).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "nodes_query_failed"})
		return
	}
	var edges []models.FindingChainEdge
	if err := h.DB.Where("finding_id = ?", finding.ID).Order("order_index ASC, created_at ASC").Find(&edges).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "edges_query_failed"})
		return
	}
	_, nodes = scan.PrepareFindingFunctionSources(finding, nodes)
	c.JSON(http.StatusOK, gin.H{
		"finding_id": finding.ID,
		"nodes":      nodes,
		"edges":      edges,
	})
}

func (h *Handler) findingAccessProject(finding *models.Finding) (*models.Project, bool) {
	if finding == nil {
		return nil, false
	}
	if finding.ScanTask != nil && finding.ScanTask.Project != nil {
		return finding.ScanTask.Project, true
	}
	var project models.Project
	if err := h.DB.First(&project, "id = ?", finding.ProjectID).Error; err != nil {
		return nil, false
	}
	return &project, true
}
