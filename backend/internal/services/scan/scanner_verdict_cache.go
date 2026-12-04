package scan

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"sort"
	"strings"

	"github.com/aicr/platform/internal/config"
	"github.com/aicr/platform/internal/models"
	"gorm.io/gorm"
)

const automatedVerdictContractVersion = "aicr-exact-verdict-v29-real-source-targets"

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

func automatedVerdictRuleVersion(finding models.Finding, task *models.ScanTask) string {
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
	if invDigest := normalizedBusinessInvariantsDigest(task); invDigest != "" {
		components = append(components, "invariants:"+invDigest)
	}
	if defDigest := taskDefenseAndSecurityModelDigest(task, finding); defDigest != "" {
		components = append(components, "defense:"+defDigest)
	}
	digest := sha256.Sum256([]byte(strings.Join(components, "|")))
	return fmt.Sprintf("%s:%x", automatedVerdictContractVersion, digest[:12])
}

// VerdictCacheScopeEnv selects how far automated verdicts are reused:
//
//	function (default when unset) the 4-tuple of enclosing function source,
//	         chain-node function sources, project defense/security-model
//	         digest, and business invariants, across commits;
//	source   the exact repository commit/tree source fingerprint only.
const VerdictCacheScopeEnv = "AICR_VERDICT_CACHE_SCOPE"

func verdictCacheFunctionScope() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(VerdictCacheScopeEnv))) {
	case "source", "commit", "false", "0", "off":
		return false
	default:
		return true
	}
}

// functionScopedSourceFingerprint hashes the complete source of the finding's
// function and of every chain-node function that carries its source.
func functionScopedSourceFingerprint(finding models.Finding) (string, bool) {
	return functionScopedSourceFingerprintForTask(nil, finding)
}

func functionScopedSourceFingerprintForTask(task *models.ScanTask, finding models.Finding) (string, bool) {
	if strings.TrimSpace(finding.FunctionSourceStatus) != "complete" || strings.TrimSpace(finding.FunctionCode) == "" {
		return "", false
	}
	parts := []string{
		"function-scope-v2-4tuple",
		normalizeRelativePath(finding.FilePath),
		strings.TrimSpace(finding.FunctionCode),
	}
	var nodes []string
	for _, node := range modelChainNodesToAgent(finding.ChainNodes) {
		if code := strings.TrimSpace(node.FunctionCode); code != "" {
			nodes = append(nodes, normalizeRelativePath(firstNonEmpty(node.FilePath, finding.FilePath))+"\n"+code)
		}
	}
	sort.Strings(nodes)
	parts = append(parts, nodes...)
	parts = append(parts, "defense_profile:"+taskDefenseAndSecurityModelDigest(task, finding))
	parts = append(parts, "business_invariants:"+normalizedBusinessInvariantsDigest(task))
	digest := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(digest[:]), true
}

func normalizedBusinessInvariantsDigest(task *models.ScanTask) string {
	if task == nil {
		return ""
	}
	seen := map[string]bool{}
	var rules []string
	addRule := func(raw string) {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || seen[trimmed] {
			return
		}
		seen[trimmed] = true
		rules = append(rules, trimmed)
	}
	if strings.TrimSpace(task.Config) != "" {
		for _, r := range parseScanSelection(task.Config).BusinessInvariants {
			addRule(r)
		}
	}
	if strings.TrimSpace(task.SnapshotJSON) != "" {
		var snap map[string]interface{}
		if json.Unmarshal([]byte(task.SnapshotJSON), &snap) == nil {
			if rawList, ok := snap["business_invariants"].([]interface{}); ok {
				for _, item := range rawList {
					addRule(fmt.Sprint(item))
				}
			}
		}
	}
	if len(rules) == 0 {
		return ""
	}
	sort.Strings(rules)
	encoded, _ := json.Marshal(rules)
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:16])
}

func taskDefenseAndSecurityModelDigest(task *models.ScanTask, finding models.Finding) string {
	var tokens []string
	appendCanonicalJSON := func(prefix string, value interface{}) {
		if value == nil {
			return
		}
		switch typed := value.(type) {
		case string:
			if strings.TrimSpace(typed) == "" {
				return
			}
			tokens = append(tokens, prefix+"="+strings.TrimSpace(typed))
		default:
			if raw, err := json.Marshal(value); err == nil && len(raw) > 0 && string(raw) != "null" && string(raw) != "{}" && string(raw) != "[]" {
				tokens = append(tokens, prefix+"="+string(raw))
			}
		}
	}
	if task != nil {
		if strings.TrimSpace(task.SnapshotJSON) != "" {
			var snap map[string]interface{}
			if json.Unmarshal([]byte(task.SnapshotJSON), &snap) == nil {
				for _, k := range []string{"defense_profile_digest", "defense_profile", "project_defense_profile", "security_model_digest", "security_models"} {
					appendCanonicalJSON("snap."+k, snap[k])
				}
				if policies, ok := snap["policies"].(map[string]interface{}); ok {
					appendCanonicalJSON("snap.policies.framework_defense_policy", policies["framework_defense_policy"])
				}
			}
		}
		if strings.TrimSpace(task.Config) != "" {
			var cfg map[string]interface{}
			if json.Unmarshal([]byte(task.Config), &cfg) == nil {
				for _, k := range []string{"defense_profile_digest", "defense_profile", "project_defense_profile", "security_model_digest", "security_models"} {
					appendCanonicalJSON("cfg."+k, cfg[k])
				}
			}
		}
		for _, cp := range task.AgentCheckpoints {
			if strings.EqualFold(strings.TrimSpace(cp.AgentID), "defense_profile") && strings.TrimSpace(cp.StateJSON) != "" {
				appendCanonicalJSON("cp.defense_profile", cp.StateJSON)
			}
		}
	}
	if strings.TrimSpace(finding.FindingMetadata) != "" {
		meta := parseFindingObject(finding.FindingMetadata)
		for _, k := range []string{"defense_profile_digest", "defense_profile_assessment"} {
			appendCanonicalJSON("finding."+k, meta[k])
		}
	}
	if len(tokens) == 0 {
		return ""
	}
	sort.Strings(tokens)
	sum := sha256.Sum256([]byte(strings.Join(tokens, "|")))
	return hex.EncodeToString(sum[:16])
}

func exactAutomatedVerdictIdentity(task *models.ScanTask, finding models.Finding) (string, string, string, bool) {
	if task == nil {
		return "", "", "", false
	}
	commitFingerprint := scanTaskSourceFingerprint(task)
	sourceFingerprint := commitFingerprint
	if verdictCacheFunctionScope() {
		if scoped, ok := functionScopedSourceFingerprintForTask(task, finding); ok &&
			(commitFingerprint != "" || strings.TrimSpace(task.ProjectID) != "" || strings.TrimSpace(task.Config) != "") {
			sourceFingerprint = scoped
		}
	}
	if sourceFingerprint == "" {
		return "", "", "", false
	}
	candidateFingerprint := firstNonEmpty(strings.TrimSpace(finding.Fingerprint), findingFingerprint(finding))
	if candidateFingerprint == "" {
		return "", "", "", false
	}
	return sourceFingerprint, candidateFingerprint, automatedVerdictRuleVersion(finding, task), true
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
	fingerprints := map[string]bool{}
	for _, finding := range findings {
		if fingerprint, _, _, ok := exactAutomatedVerdictIdentity(task, finding); ok {
			stats.Eligible++
			fingerprints[fingerprint] = true
		}
	}
	if len(fingerprints) == 0 {
		return findings, stats, nil
	}
	fingerprintList := make([]string, 0, len(fingerprints))
	for fingerprint := range fingerprints {
		fingerprintList = append(fingerprintList, fingerprint)
	}
	sort.Strings(fingerprintList)

	var knowledge []models.FindingReviewKnowledge
	ctx := activeScanContext(task.ID)
	err := retryScanDatabaseOperation(ctx, task.ID, "load_exact_automated_verdict_cache", func() error {
		knowledge = nil
		return scanReferenceSnapshotQuery(db.WithContext(ctx), task).
			Where("project_id = ? AND active = ? AND source = ? AND source_fingerprint IN ?", task.ProjectID, true, "ai_verification", fingerprintList).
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
	clusterIndex := make(map[string]models.FindingReviewKnowledge, len(knowledge))
	for _, item := range knowledge {
		if item.CandidateFingerprint == "" || item.RuleVersion == "" {
			continue
		}
		srcKey := strings.ToLower(strings.TrimSpace(item.SourceFingerprint))
		key := srcKey + "|" + exactVerdictCacheKey(item.CandidateFingerprint, item.RuleVersion)
		if _, exists := index[key]; !exists {
			index[key] = item
		}
		if clusterKey := knowledgeItemClusterKey(item); clusterKey != "" {
			cKey := srcKey + "|cluster:" + clusterKey + "|" + strings.ToLower(strings.TrimSpace(item.RuleVersion))
			if _, exists := clusterIndex[cKey]; !exists {
				clusterIndex[cKey] = item
			}
		}
	}

	result := append([]models.Finding(nil), findings...)
	for i := range result {
		findingSource, candidateFingerprint, ruleVersion, ok := exactAutomatedVerdictIdentity(task, result[i])
		if !ok {
			continue
		}
		srcKey := strings.ToLower(findingSource)
		item, exists := index[srcKey+"|"+exactVerdictCacheKey(candidateFingerprint, ruleVersion)]
		if !exists && verdictCacheFunctionScope() && strings.TrimSpace(result[i].FunctionSourceStatus) == "complete" {
			if clusterKey := findingClusterInheritanceKey(result[i]); clusterKey != "" {
				item, exists = clusterIndex[srcKey+"|cluster:"+clusterKey+"|"+strings.ToLower(strings.TrimSpace(ruleVersion))]
			}
		}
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
		log.Printf("[Scan %s] P2 exact verdict cache matched=%d eligible=%d confirmed=%d rejected=%d source_fingerprint=%.16s function_scope=%t",
			task.ID, stats.Matched, stats.Eligible, stats.Confirmed, stats.Rejected, sourceFingerprint, verdictCacheFunctionScope())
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
	note := fmt.Sprintf("命中同源码精确判定缓存：源码指纹（启用 %s=function 时为函数源码指纹）、候选指纹和规则版本均一致；历史结论=%s。", VerdictCacheScopeEnv, item.Verdict)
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

func findingClusterInheritanceKey(finding models.Finding) string {
	file := normalizeRelativePath(finding.FilePath)
	if file == "" {
		return ""
	}
	if sub := inferFindingClusterSubFamily(finding); sub != "" {
		return file + "|" + sub
	}
	key, _ := findingTaxonomy(finding)
	if key == "" {
		return ""
	}
	return file + "|" + strings.ToLower(strings.TrimSpace(key))
}

func knowledgeItemClusterKey(item models.FindingReviewKnowledge) string {
	probe := models.Finding{
		FilePath: item.FilePath,
		CWE:      item.CWE,
		Category: item.Category,
		Title:    item.Title,
		Scanner:  item.Scanner,
	}
	return findingClusterInheritanceKey(probe)
}
