package handlers

import (
	"context"
	"encoding/json"
	"time"

	"github.com/aicr/platform/internal/middleware"
	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
	"github.com/aicr/platform/internal/services/scan"
	"github.com/gin-gonic/gin"
)

// fixProposalVerification re-checks the patched function. withModel adds an
// independent model review when an LLM is configured for the user.
func (h *Handler) fixProposalVerification(ctx context.Context, proposal *models.FixProposal, userID string, withModel bool) scan.FixVerification {
	finding := models.Finding{}
	if proposal.Finding != nil {
		finding = *proposal.Finding
	}
	finding.FilePath = firstNonEmpty(finding.FilePath, proposal.FilePath)
	result := scan.VerifyFixDeterministic(finding, proposal.OriginalCode, proposal.FixedCode)
	if withModel && result.Status != scan.FixRejected && result.Status != scan.FixStillVulnerable && h.DB != nil {
		runtime := ai.EffectiveRuntimeConfig(h.DB, userID)
		if ai.RuntimeConfigAvailable(runtime) {
			reviewCtx, cancel := context.WithTimeout(ctx, 3*time.Minute)
			defer cancel()
			input := ai.FindingInput{FilePath: finding.FilePath, LineNumber: finding.LineNumber, CWE: finding.CWE, Title: finding.Title, VulnerabilityType: finding.VulnerabilityType}
			if verdict, reason, err := ai.ReviewPatchedFunction(reviewCtx, ai.NewAdapterWithRuntimeConfig(runtime), input, proposal.OriginalCode, proposal.FixedCode); err == nil {
				result = scan.CombineFixVerification(result, verdict, reason)
			} else {
				result.ModelVerdict, result.ModelReason = "unavailable", err.Error()
			}
		}
	}
	return result
}

func (h *Handler) storeFixVerification(proposal *models.FixProposal, result scan.FixVerification) {
	raw, _ := json.Marshal(result)
	proposal.VerificationStatus, proposal.VerificationJSON = result.Status, string(raw)
	if h.DB != nil && proposal.ID != "" {
		h.DB.Model(proposal).Updates(map[string]interface{}{"verification_status": result.Status, "verification_json": proposal.VerificationJSON})
	}
}

// VerifyFixProposal re-checks a proposal on demand (deterministic + model).
// POST /fix-proposals/:proposal_id/verify
func (h *Handler) VerifyFixProposal(c *gin.Context) {
	var proposal models.FixProposal
	if h.DB.Preload("Finding.ScanTask.Project").First(&proposal, "id = ?", c.Param("proposal_id")).Error != nil {
		c.JSON(404, gin.H{"error": "not_found"})
		return
	}
	if proposal.Finding == nil || proposal.Finding.ScanTask == nil || proposal.Finding.ScanTask.Project == nil || !h.canWriteProject(c, proposal.Finding.ScanTask.Project) {
		c.JSON(403, gin.H{"error": "forbidden"})
		return
	}
	result := h.fixProposalVerification(c.Request.Context(), &proposal, middleware.GetUserID(c), true)
	h.storeFixVerification(&proposal, result)
	c.JSON(200, gin.H{"proposal_id": proposal.ID, "verification": result, "reasons": result.Reasons()})
}
