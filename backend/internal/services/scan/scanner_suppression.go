package scan

import (
	"fmt"
	"strings"
	"time"

	"github.com/aicr/platform/internal/models"
	"gorm.io/gorm"
)

func applyFindingSuppressionRules(db *gorm.DB, task *models.ScanTask, findings []models.Finding) ([]models.Finding, error) {
	if db == nil || task == nil || len(findings) == 0 {
		return findings, nil
	}
	var rules []models.FindingSuppressionRule
	now := time.Now()
	ctx := activeScanContext(task.ID)
	err := retryScanDatabaseOperation(ctx, task.ID, "load_suppression_rules", func() error {
		rules = nil
		return db.WithContext(ctx).
			Where("project_id = ? AND active = ? AND (expires_at IS NULL OR expires_at > ?)", task.ProjectID, true, now).
			Order("updated_at DESC, id ASC").
			Find(&rules).Error
	})
	if err != nil {
		return nil, fmt.Errorf("load finding suppression rules: %w", err)
	}
	if len(rules) == 0 {
		return findings, nil
	}
	rulesBySignature := map[string]models.FindingSuppressionRule{}
	for _, rule := range rules {
		if strings.TrimSpace(rule.Signature) != "" {
			if _, exists := rulesBySignature[rule.Signature]; !exists {
				// The query is newest-first; keep the newest rule when legacy data
				// contains duplicate active signatures.
				rulesBySignature[rule.Signature] = rule
			}
		}
	}
	for i := range findings {
		for _, signature := range findingReviewSignatures(findings[i]) {
			rule, ok := rulesBySignature[signature]
			if !ok {
				continue
			}
			note := fmt.Sprintf("命中抑制规则：%s；原因：%s", rule.ID, firstNonEmpty(rule.Reason, "未填写"))
			findings[i].Status = "ignored"
			findings[i].VerificationStatus = "rejected"
			findings[i].VerificationReason = appendTextBlock(findings[i].VerificationReason, note)
			findings[i].Description = appendTextBlock(findings[i].Description, note)
			if findings[i].Confidence > 0.2 {
				findings[i].Confidence = 0.2
			}
			db.Model(&models.FindingSuppressionRule{}).Where("id = ?", rule.ID).Updates(map[string]interface{}{
				"trigger_count":     gorm.Expr("trigger_count + 1"),
				"last_triggered_at": now,
			})
			break
		}
	}
	return findings, nil
}
