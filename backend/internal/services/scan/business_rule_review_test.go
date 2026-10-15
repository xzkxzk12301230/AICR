package scan

import (
	"strings"
	"testing"

	"github.com/aicr/platform/internal/models"
)

// 2026-10-14 idurar invoiceController/update.js: once the confirmer states
// that the open question is the invoice workflow rule itself, the candidate
// is a business question for a person, never an unproven candidate to drop.
func TestBusinessRuleGapGoesToHumanReviewNotAutoRejection(t *testing.T) {
	gap := `["business_rule:_已支付、已取消发票是否允许编辑，允许的状态流转顺序"]`
	workflow := models.Finding{Status: "open", VerificationStatus: "needs_review", CWE: "CWE-841", Scanner: "ai_llm", Tags: `["business_chain_audit"]`,
		FilePath: "app/backend/src/controllers/middlewaresControllers/createCRUDController/update.js", LineNumber: 70, CodeSnippet: "await Model.findOneAndUpdate({ _id: req.params.id }, body)", MissingEvidence: gap}
	if decision := evaluateFindingEvidenceContractWithPolicy(workflow, findingEvidencePolicy{AutoRejectUnproven: true}); decision.Action != "review" {
		t.Fatalf("a business-rule question was auto-rejected: %+v", decision)
	}
	review := ClassifyManualReviewCandidate(workflow)
	if !review.Eligible || review.Category != "external_evidence_gap" || !strings.Contains(review.Reason, "业务方确认") {
		t.Fatalf("a business-rule question did not reach the review queue: %+v", review)
	}

	// The category is not an escape hatch for taint candidates.
	sql := models.Finding{Status: "open", VerificationStatus: "needs_review", CWE: "CWE-89", Scanner: "ai_llm", FilePath: "Dao.java", LineNumber: 3, MissingEvidence: gap}
	if findingHasExternalEvidenceGap(sql) || ClassifyManualReviewCandidate(sql).Eligible {
		t.Fatal("a taint candidate used business_rule to reach the review queue")
	}
}
