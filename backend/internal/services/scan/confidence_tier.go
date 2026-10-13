package scan

import (
	"encoding/json"
	"log"
	"strings"
	"time"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
	"gorm.io/gorm"
)

// Confidence tiers separate what a deterministic check proved from what a model
// agreed with. A model-only "confirmed" is reported as likely: it stays visible
// (no recall loss) but is no longer presented with the same weight as a
// source-bound flow that the host re-verified.
const (
	ConfidenceTierConfirmed     = "confirmed"
	ConfidenceTierLikely        = "likely"
	ConfidenceTierNeedsReview   = "needs_review"
	ConfidenceTierRejected      = "rejected"
	ConfidenceTierInformational = "informational"
)

const confidenceTierPolicy = "confidence-tier-v1"

func normalizeConfidenceTier(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case ConfidenceTierConfirmed:
		return ConfidenceTierConfirmed
	case ConfidenceTierLikely:
		return ConfidenceTierLikely
	case ConfidenceTierNeedsReview, "needs-review", "review":
		return ConfidenceTierNeedsReview
	case ConfidenceTierRejected:
		return ConfidenceTierRejected
	case ConfidenceTierInformational, "info", "component_risk":
		return ConfidenceTierInformational
	default:
		return ""
	}
}

// FindingConfidenceTier returns the persisted tier, or derives it for legacy
// rows written before the column existed.
func FindingConfidenceTier(f models.Finding) string {
	if tier := normalizeConfidenceTier(f.ConfidenceTier); tier != "" {
		return tier
	}
	return computeFindingConfidenceTier(f)
}

// computeFindingConfidenceTier is the single source of truth for tiering.
func computeFindingConfidenceTier(f models.Finding) string {
	status := strings.ToLower(strings.TrimSpace(f.Status))
	verification := normalizeAgentVerificationStatus(f.VerificationStatus)
	method := strings.TrimSpace(f.VerificationMethod)
	if method == HumanReviewVerificationMethod && (status == "confirmed" || status == "fixed") {
		return ConfidenceTierConfirmed
	}
	if status == "false_positive" || status == "ignored" || verification == "rejected" {
		return ConfidenceTierRejected
	}
	metadata := findingMetadataObject(f.FindingMetadata)
	if findingIsInformational(metadata) {
		return ConfidenceTierInformational
	}
	if !FindingIsFormal(f) {
		return ConfidenceTierNeedsReview
	}
	if verification == "not_required" {
		// Deterministic tool evidence (reachable dependency, verified secret,
		// configuration rule) is not a model opinion.
		return ConfidenceTierConfirmed
	}
	if status == "confirmed" || status == "fixed" {
		if method == HumanReviewVerificationMethod {
			return ConfidenceTierConfirmed
		}
	}
	if findingHasDeterministicProof(f, metadata) {
		return ConfidenceTierConfirmed
	}
	return ConfidenceTierLikely
}

func findingIsInformational(metadata map[string]interface{}) bool {
	if section, ok := metadata["dependency_reachability"].(map[string]interface{}); ok {
		if reachable, _ := section["status"].(string); reachable == dependencyReachabilityUnreachable || reachable == dependencyReachabilityDevOnly {
			return true
		}
	}
	if section, ok := metadata["tier_override"].(map[string]interface{}); ok {
		if tier, _ := section["tier"].(string); normalizeConfidenceTier(tier) == ConfidenceTierInformational {
			return true
		}
	}
	return false
}

// Deterministic proof: the host-side chain checker re-derived the flow, or a
// host-observed executable validation succeeded.
func findingHasDeterministicProof(f models.Finding, metadata map[string]interface{}) bool {
	if section, ok := metadata["deterministic_proof"].(map[string]interface{}); ok {
		if status, _ := section["status"].(string); status == proofStatusVerified {
			return true
		}
	}
	if section, ok := findingEvidenceSection(f.EvidenceJSON, "executable_validation").(map[string]interface{}); ok {
		if verdict, _ := section["verdict"].(string); verdict == executableValidationConfirmed {
			return true
		}
	}
	return false
}

// applyConfidenceTiers stamps every finding right before persistence.
func applyConfidenceTiers(findings []models.Finding) []models.Finding {
	for i := range findings {
		findings[i].ConfidenceTier = computeFindingConfidenceTier(findings[i])
	}
	return findings
}

// confidenceTierReportable reports whether a finding belongs in the default
// report view: deterministic confirmations plus high-impact model findings.
func confidenceTierReportable(f models.Finding) bool {
	switch FindingConfidenceTier(f) {
	case ConfidenceTierConfirmed:
		return true
	case ConfidenceTierLikely:
		switch strings.ToLower(strings.TrimSpace(f.Severity)) {
		case "critical", "high":
			return true
		}
	}
	return false
}

// BackfillConfidenceTiers stamps rows persisted before the confidence_tier
// column existed, in small batches so a very large findings table does not
// block startup. Query-side tier filters rely on the stored value.
func BackfillConfidenceTiers(db *gorm.DB) {
	if db == nil {
		return
	}
	updated := 0
	for batch := 0; batch < 100000; batch++ {
		var findings []models.Finding
		if err := db.Where("confidence_tier IS NULL OR confidence_tier = ''").Order("id").Limit(500).Find(&findings).Error; err != nil {
			log.Printf("[ConfidenceTier] backfill query failed: %v", err)
			return
		}
		if len(findings) == 0 {
			break
		}
		for _, finding := range findings {
			tier := computeFindingConfidenceTier(finding)
			if err := db.Model(&models.Finding{}).Where("id = ?", finding.ID).UpdateColumn("confidence_tier", tier).Error; err != nil {
				log.Printf("[ConfidenceTier] backfill update failed for %s: %v", finding.ID, err)
				return
			}
			updated++
		}
		time.Sleep(50 * time.Millisecond)
	}
	if updated > 0 {
		log.Printf("[ConfidenceTier] backfilled %d findings (%s)", updated, confidenceTierPolicy)
	}
}

// stampFindingPromptVersion records which built-in prompt set produced the
// finding, plus the task's custom prompt fingerprint when one was recorded.
func stampFindingPromptVersion(finding models.Finding, task *models.ScanTask) models.Finding {
	metadata := findingMetadataObject(finding.FindingMetadata)
	metadata["prompt_version"] = ai.PromptSetVersion()
	if task != nil {
		var snapshot struct {
			CustomPrompts string `json:"custom_prompts"`
		}
		if json.Unmarshal([]byte(task.SnapshotJSON), &snapshot) == nil && snapshot.CustomPrompts != "" {
			metadata["custom_prompts"] = snapshot.CustomPrompts
		}
	}
	finding.FindingMetadata = marshalFindingObject(metadata)
	return finding
}
