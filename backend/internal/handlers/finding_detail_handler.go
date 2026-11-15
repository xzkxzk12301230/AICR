package handlers

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/scan"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

// GetFindingDetail returns the complete structured audit record. The list
// endpoint stays compact; callers should use this endpoint before rendering a
// vulnerability detail view.
func (h *Handler) GetFindingDetail(c *gin.Context) {
	var finding models.Finding
	if err := h.DB.Preload("ScanTask.Project").First(&finding, "id = ?", c.Param("id")).Error; err != nil {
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

	original := finding
	finding = scan.PrepareFindingForDetail(finding)
	sourced, enriched := scan.PrepareFindingFunctionSources(original, nodes)
	finding.FunctionCode, finding.FunctionName = sourced.FunctionCode, sourced.FunctionName
	finding.FunctionStartLine, finding.FunctionEndLine = sourced.FunctionStartLine, sourced.FunctionEndLine
	finding.FunctionSourceStatus, finding.FunctionSourceReason = sourced.FunctionSourceStatus, sourced.FunctionSourceReason
	nodes = enriched
	finding = scan.PrepareFindingRemediationForDetail(finding)
	c.JSON(http.StatusOK, findingDetailResponse(finding, nodes, edges))
}

func findingDetailResponse(finding models.Finding, nodes []models.FindingChainNode, edges []models.FindingChainEdge) gin.H {
	finding.ScanTask = nil
	raw, _ := json.Marshal(finding)
	response := gin.H{}
	_ = json.Unmarshal(raw, &response)

	response["task_id"] = finding.ScanTaskID
	response["line_start"] = finding.LineNumber
	response["line_end"] = finding.EndLine
	response["chain_edges"] = edges
	if len(nodes) > 0 {
		response["chain_nodes"] = nodes
	} else {
		response["chain_nodes"] = parseFindingDetailJSON(finding.ChainNodes, []interface{}{})
	}
	response["dataflow_path"] = parseFindingDetailJSON(finding.DataFlowPath, []interface{}{})
	response["evidence_json"] = parseFindingDetailJSON(finding.EvidenceJSON, map[string]interface{}{})
	response["verification_result"] = parseFindingDetailJSON(finding.VerificationResult, map[string]interface{}{})
	response["finding_metadata"] = parseFindingDetailJSON(finding.FindingMetadata, map[string]interface{}{})
	response["poc_steps"] = parseFindingDetailJSON(finding.POCSteps, []interface{}{})
	response["references"] = parseFindingDetailJSON(finding.References, []interface{}{})
	response["tags"] = parseFindingDetailJSON(finding.Tags, []interface{}{})
	response["poc_detail"] = gin.H{
		"has_poc":     finding.HasPOC,
		"code":        finding.POCCode,
		"description": finding.POCDescription,
		"steps":       response["poc_steps"],
	}

	if metadata, ok := response["finding_metadata"].(map[string]interface{}); ok {
		if decision, exists := metadata["decision_card"]; exists {
			response["decision_card"] = decision
		}
		if locations, exists := metadata["merged_locations"]; exists {
			response["affected_locations"] = locations
		}
	}
	return response
}

func parseFindingDetailJSON(raw string, fallback interface{}) interface{} {
	if strings.TrimSpace(raw) == "" {
		return fallback
	}
	var value interface{}
	if json.Unmarshal([]byte(raw), &value) != nil {
		return fallback
	}
	return value
}

const (
	reopenVerificationStatusSQL = "CASE WHEN LOWER(COALESCE(verification_status, '')) = 'rejected' THEN 'needs_review' ELSE verification_status END"
	reopenVerificationMethodSQL = "CASE WHEN LOWER(COALESCE(verification_status, '')) = 'rejected' THEN '' ELSE verification_method END"
)

func findingStatusMutation(status string) map[string]interface{} {
	updates := map[string]interface{}{"status": status}
	switch status {
	case "confirmed":
		updates["is_verified"] = true
		updates["verification_status"] = "confirmed"
		updates["verification_method"] = scan.HumanReviewVerificationMethod
		updates["verified_at"] = time.Now().UTC()
		updates["confidence_tier"] = scan.ConfidenceTierConfirmed
	case "fixed":
		updates["is_verified"] = true
		updates["verified_at"] = time.Now().UTC()
	case "false_positive", "ignored":
		updates["is_verified"] = false
		updates["verification_status"] = "rejected"
		// Attribute the rejection to the analyst, not to an automated stage.
		updates["verification_method"] = scan.HumanReviewVerificationMethod
		updates["confidence_tier"] = scan.ConfidenceTierRejected
	case "open":
		// Reopening must also clear a previous rejection; otherwise the
		// finding keeps verification_status=rejected and stays hidden from
		// the active list and the review queue. Only a rejected verdict is
		// reset (to needs_review, which the active scope and review queue
		// accept); a confirmed verdict, e.g. a fixed finding that regressed,
		// is kept so it stays in the formal list.
		updates["is_verified"] = false
		updates["verification_status"] = gorm.Expr(reopenVerificationStatusSQL)
		updates["verification_method"] = gorm.Expr(reopenVerificationMethodSQL)
		updates["confidence_tier"] = ""
	}
	return updates
}
