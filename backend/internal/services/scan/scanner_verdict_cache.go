package scan

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"strings"

	"github.com/aicr/platform/internal/config"
	"github.com/aicr/platform/internal/models"
	"gorm.io/gorm"
)

const automatedVerdictContractVersion = "aicr-exact-verdict-v25-untrusted-source-rejection-integrity"

type exactVerdictCacheStats struct {
	Eligible  int
	Matched   int
	Confirmed int
	Rejected  int
}

func scanTaskSourceFingerprint(task *models.ScanTask) string {
	if task == nil {
		return ""
	}
	var snapshot struct {
		Source struct {
			Fingerprint string `json:"fingerprint"`
		} `json:"source"`
	}
	if json.Unmarshal([]byte(strings.TrimSpace(task.SnapshotJSON)), &snapshot) != nil {
		return ""
	}
	value := strings.ToLower(strings.TrimSpace(snapshot.Source.Fingerprint))
	if len(value) != 64 {
		return ""
	}
	if _, err := hex.DecodeString(value); err != nil {
		return ""
	}
	return value
}

func automatedVerdictRuleVersion(finding models.Finding) string {
	appVersion := "unknown-app-version"
	if config.Config != nil {
		appVersion = firstNonEmpty(strings.TrimSpace(config.Config.AppVersion), appVersion)
	}
	ruleID := firstNonEmpty(
		strings.TrimSpace(ToolRuleIDFromEvidence(finding.EvidenceJSON)),
		strings.TrimSpace(finding.MatchedRuleCode),
		matchedRuleFromScanner(finding.Scanner),
		"semantic-verifier",
	)
	components := []string{
		automatedVerdictContractVersion,
		appVersion,
		strings.ToLower(strings.TrimSpace(finding.Scanner)),
		strings.ToLower(strings.TrimSpace(ruleID)),
	}
	digest := sha256.Sum256([]byte(strings.Join(components, "|")))
	return fmt.Sprintf("%s:%x", automatedVerdictContractVersion, digest[:12])
}

func exactAutomatedVerdictIdentity(task *models.ScanTask, finding models.Finding) (string, string, string, bool) {
	sourceFingerprint := scanTaskSourceFingerprint(task)
	if sourceFingerprint == "" {
		return "", "", "", false
	}
	candidateFingerprint := firstNonEmpty(strings.TrimSpace(finding.Fingerprint), findingFingerprint(finding))
	if candidateFingerprint == "" {
		return "", "", "", false
	}
	return sourceFingerprint, candidateFingerprint, automatedVerdictRuleVersion(finding), true
}

func exactVerdictCacheKey(candidateFingerprint, ruleVersion string) string {
	return strings.ToLower(strings.TrimSpace(candidateFingerprint)) + "|" + strings.ToLower(strings.TrimSpace(ruleVersion))
}

func applyExactAutomatedVerdictKnowledge(db *gorm.DB, task *models.ScanTask, findings []models.Finding) ([]models.Finding, exactVerdictCacheStats, error) {
	stats := exactVerdictCacheStats{}
	if db == nil || task == nil || len(findings) == 0 {
		return findings, stats, nil
	}
	sourceFingerprint := scanTaskSourceFingerprint(task)
	if sourceFingerprint == "" {
		return findings, stats, nil
	}
	for _, finding := range findings {
		if _, _, _, ok := exactAutomatedVerdictIdentity(task, finding); ok {
			stats.Eligible++
		}
	}

	var knowledge []models.FindingReviewKnowledge
	ctx := activeScanContext(task.ID)
	err := retryScanDatabaseOperation(ctx, task.ID, "load_exact_automated_verdict_cache", func() error {
		knowledge = nil
		return scanReferenceSnapshotQuery(db.WithContext(ctx), task).
			Where("project_id = ? AND active = ? AND source = ? AND source_fingerprint = ?", task.ProjectID, true, "ai_verification", sourceFingerprint).
			Where("candidate_fingerprint <> '' AND rule_version <> '' AND verdict IN ?", []string{"confirmed", "false_positive", "ignored"}).
			Order("created_at ASC, id ASC").
			Limit(5000).
			Find(&knowledge).Error
	})
	if err != nil {
		return nil, stats, fmt.Errorf("load exact automated verdict cache: %w", err)
	}
	if len(knowledge) == 0 {
		return findings, stats, nil
	}

	// First completed verdict wins for an exact source/candidate/rule tuple.
	// The task-start snapshot cutoff above prevents concurrently launched paired
	// scans from learning from one another while they are still running.
	index := make(map[string]models.FindingReviewKnowledge, len(knowledge))
	for _, item := range knowledge {
		key := exactVerdictCacheKey(item.CandidateFingerprint, item.RuleVersion)
		if key == "|" {
			continue
		}
		if _, exists := index[key]; !exists {
			index[key] = item
		}
	}

	result := append([]models.Finding(nil), findings...)
	for i := range result {
		_, candidateFingerprint, ruleVersion, ok := exactAutomatedVerdictIdentity(task, result[i])
		if !ok {
			continue
		}
		item, exists := index[exactVerdictCacheKey(candidateFingerprint, ruleVersion)]
		if !exists {
			continue
		}
		// A rejection reopened by the integrity guard in this scan must not be
		// closed again by an earlier verdict for the same candidate.
		if _, reopened := findingMetadataObject(result[i].FindingMetadata)["rejection_integrity"]; reopened {
			continue
		}
		result[i] = applyExactAutomatedVerdictRecord(result[i], item)
		switch item.Verdict {
		case "confirmed":
			stats.Confirmed++
		case "false_positive", "ignored":
			stats.Rejected++
		}
		stats.Matched++
	}
	if stats.Matched > 0 {
		log.Printf("[Scan %s] P2 exact verdict cache matched=%d eligible=%d confirmed=%d rejected=%d source_fingerprint=%s",
			task.ID, stats.Matched, stats.Eligible, stats.Confirmed, stats.Rejected, sourceFingerprint[:16])
	}
	return result, stats, nil
}

func applyExactAutomatedVerdictRecord(finding models.Finding, item models.FindingReviewKnowledge) models.Finding {
	signal := scanLearningSignal{
		Signature: item.Signature, Source: "同源码精确判定缓存", Title: item.Title,
		FilePath: item.FilePath, LineNumber: item.LineNumber, Content: item.Content,
	}
	finding = ApplyFindingLearningDecisionMetadata(finding, item.Verdict, signal)
	finding = restoreExactVerdictEvidence(finding, item)
	finding.VerificationMethod = "exact_verdict_cache"
	note := fmt.Sprintf("命中同源码精确判定缓存：源码指纹、候选指纹和规则版本均一致；历史结论=%s。", item.Verdict)
	finding.VerificationReason = appendTextBlock(finding.VerificationReason, note)
	switch item.Verdict {
	case "confirmed":
		finding.Status = "confirmed"
		finding.VerificationStatus = "confirmed"
		if finding.Confidence < 0.85 {
			finding.Confidence = 0.85
		}
	case "false_positive", "ignored":
		finding.Status = item.Verdict
		finding.VerificationStatus = "rejected"
		finding.FixCode = ""
		if finding.Confidence > 0.35 {
			finding.Confidence = 0.35
		}
	}
	return finding
}

func restoreExactVerdictEvidence(finding models.Finding, item models.FindingReviewKnowledge) models.Finding {
	var evidence struct {
		VerificationReason string          `json:"verification_reason"`
		DataFlow           string          `json:"data_flow"`
		ChainNodes         json.RawMessage `json:"chain_nodes"`
	}
	if json.Unmarshal([]byte(item.EvidenceJSON), &evidence) != nil {
		return finding
	}
	if strings.TrimSpace(finding.DataFlow) == "" {
		finding.DataFlow = strings.TrimSpace(evidence.DataFlow)
	}
	if (strings.TrimSpace(finding.ChainNodes) == "" || strings.TrimSpace(finding.ChainNodes) == "[]") && len(evidence.ChainNodes) > 0 && json.Valid(evidence.ChainNodes) {
		finding.ChainNodes = string(evidence.ChainNodes)
	}
	if strings.TrimSpace(finding.VerificationReason) == "" {
		finding.VerificationReason = strings.TrimSpace(evidence.VerificationReason)
	}
	return finding
}
