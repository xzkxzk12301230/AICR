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

	// Nor for authorization: 2026-10-15 idurar admin-vs-admin IDOR candidates.
	idor := models.Finding{Status: "open", VerificationStatus: "needs_review", CWE: "CWE-639", Title: "发票删除缺少对象归属校验（IDOR）", Scanner: "ai_llm", Tags: `["business_chain_audit"]`,
		FilePath: "app/backend/src/controllers/appControllers/invoiceController/remove.js", LineNumber: 9, MissingEvidence: `["business_rule:_同一公司内多个管理员之间，发票删除是否要求仅创建者可删除"]`}
	if key, _ := findingTaxonomy(idor); !findingRequiresLogicEvidence(key, idor) || findingHasExternalEvidenceGap(idor) || ClassifyManualReviewCandidate(idor).Eligible {
		t.Fatal("an authorization candidate used business_rule to reach the review queue")
	}

	// The category is not an escape hatch for taint candidates.
	sql := models.Finding{Status: "open", VerificationStatus: "needs_review", CWE: "CWE-89", Scanner: "ai_llm", FilePath: "Dao.java", LineNumber: 3, MissingEvidence: gap}
	if findingHasExternalEvidenceGap(sql) || ClassifyManualReviewCandidate(sql).Eligible {
		t.Fatal("a taint candidate used business_rule to reach the review queue")
	}
}

// The scan-side contract agrees: H2 console configuration is a direct
// configuration weakness, not an authorization chain.
func TestH2ConsoleYAMLIsADirectConfigurationWeakness(t *testing.T) {
	f := models.Finding{CWE: "CWE-284", Title: "H2 控制台在应用内启用", Category: "访问控制缺陷", Scanner: "ai_llm",
		FilePath: "JavaSecurity-main/session-handling-spring-security/src/main/resources/application.yml", LineNumber: 11,
		CodeSnippet: "   9 |   h2:\n  10 |     console:\n  11 |       enabled: true\n  12 |   jpa:"}
	if key, _ := findingTaxonomy(f); findingRequiresLogicEvidence(key, f) {
		t.Fatal("H2 console configuration was held to the business-logic contract")
	}
}
