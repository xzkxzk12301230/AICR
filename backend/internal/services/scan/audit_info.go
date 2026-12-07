package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/aicr/platform/internal/models"
	"gorm.io/gorm"
)

// Automated verification is useful provenance, but feeding one scan's LLM
// verdict back into another concurrent scan makes paired runs influence each
// other. Only analyst-maintained knowledge is admitted as prior evidence.
func scanReviewKnowledgeQuery(db *gorm.DB, task *models.ScanTask) *gorm.DB {
	query := db.Where("(source IS NULL OR source <> ?)", "ai_verification")
	return scanReferenceSnapshotQuery(query, task)
}

func scanReferenceSnapshotQuery(query *gorm.DB, task *models.ScanTask) *gorm.DB {
	if query == nil || task == nil {
		return query
	}
	var cutoff time.Time
	if task.StartedAt != nil {
		cutoff = *task.StartedAt
	} else {
		cutoff = task.CreatedAt
	}
	if cutoff.IsZero() {
		return query
	}
	return query.Where("updated_at <= ?", cutoff)
}

func buildAuditInfoContext(db *gorm.DB, task *models.ScanTask) string {
	if db == nil || task == nil || strings.TrimSpace(task.ProjectID) == "" {
		return ""
	}
	var knowledge []models.FindingReviewKnowledge
	if err := scanReviewKnowledgeQuery(db, task).
		Where("project_id = ? AND active = ?", task.ProjectID, true).
		Order("updated_at DESC, id ASC").
		Limit(16).
		Find(&knowledge).Error; err != nil {
		log.Printf("[Scan %s] load AuditInfo context failed: %v", task.ID, err)
		return ""
	}
	if len(knowledge) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("Known AuditInfo for this project. Use it as prior evidence, but still verify the current code path:\n")
	for _, item := range knowledge {
		location := normalizeRelativePath(item.FilePath)
		if item.LineNumber > 0 {
			location = fmt.Sprintf("%s:%d", location, item.LineNumber)
		}
		content := strings.TrimSpace(item.Content)
		if content == "" {
			content = firstNonEmpty(item.Title, item.Category, item.Signature)
		}
		fmt.Fprintf(&b, "- verdict=%s source=%s category=%s cwe=%s location=%s title=%s note=%s\n",
			item.Verdict,
			firstNonEmpty(item.Source, "manual_review"),
			item.Category,
			item.CWE,
			location,
			item.Title,
			truncateAuditInfoText(content, 320),
		)
	}
	return strings.TrimSpace(b.String())
}

func persistFindingAuditInfoKnowledge(db *gorm.DB, task *models.ScanTask, finding models.Finding) {
	if db == nil || task == nil || strings.TrimSpace(finding.ProjectID) == "" {
		return
	}
	verdict := ""
	switch normalizeAgentVerificationStatus(finding.VerificationStatus) {
	case "confirmed":
		verdict = "confirmed"
	case "rejected":
		verdict = "false_positive"
	default:
		return
	}
	signatures := findingReviewSignatures(finding)
	if len(signatures) == 0 {
		return
	}
	content := findingAuditInfoContent(finding, verdict)
	evidenceJSON := findingAuditInfoEvidenceJSON(finding)
	sourceFingerprint, candidateFingerprint, ruleVersion, exactReusable := exactAutomatedVerdictIdentity(task, finding)
	values := map[string]interface{}{
		"finding_id":            finding.ID,
		"scan_task_id":          finding.ScanTaskID,
		"user_id":               task.UserID,
		"title":                 finding.Title,
		"category":              finding.Category,
		"scanner":               finding.Scanner,
		"file_path":             finding.FilePath,
		"line_number":           finding.LineNumber,
		"cwe":                   finding.CWE,
		"confidence":            finding.Confidence,
		"scope":                 "finding",
		"source":                "ai_verification",
		"source_fingerprint":    sourceFingerprint,
		"candidate_fingerprint": candidateFingerprint,
		"rule_version":          ruleVersion,
		"content":               content,
		"evidence_json":         evidenceJSON,
		"active":                true,
	}
	for _, signature := range signatures {
		if strings.TrimSpace(signature) == "" {
			continue
		}
		var existing models.FindingReviewKnowledge
		lookup := db.Where("project_id = ? AND signature = ? AND verdict = ? AND source = ?", finding.ProjectID, signature, verdict, "ai_verification")
		if exactReusable {
			lookup = lookup.Where("source_fingerprint = ? AND candidate_fingerprint = ? AND rule_version = ?", sourceFingerprint, candidateFingerprint, ruleVersion)
		}
		err := lookup.First(&existing).Error
		if err == nil {
			if updateErr := db.Model(&existing).Updates(values).Error; updateErr != nil {
				log.Printf("[Scan %s] update AuditInfo failed: %v", task.ID, updateErr)
			}
			continue
		}
		if err != nil && err != gorm.ErrRecordNotFound {
			log.Printf("[Scan %s] lookup AuditInfo failed: %v", task.ID, err)
			continue
		}
		record := models.FindingReviewKnowledge{
			ProjectID:            finding.ProjectID,
			FindingID:            finding.ID,
			ScanTaskID:           finding.ScanTaskID,
			UserID:               task.UserID,
			Verdict:              verdict,
			Signature:            signature,
			Title:                finding.Title,
			Category:             finding.Category,
			Scanner:              finding.Scanner,
			FilePath:             finding.FilePath,
			LineNumber:           finding.LineNumber,
			CWE:                  finding.CWE,
			Confidence:           finding.Confidence,
			Scope:                "finding",
			Source:               "ai_verification",
			SourceFingerprint:    sourceFingerprint,
			CandidateFingerprint: candidateFingerprint,
			RuleVersion:          ruleVersion,
			Content:              content,
			EvidenceJSON:         evidenceJSON,
			Active:               true,
		}
		if createErr := db.Create(&record).Error; createErr != nil {
			log.Printf("[Scan %s] create AuditInfo failed: %v", task.ID, createErr)
		}
	}
}

type pendingAuditInfoEntry struct {
	exactReusable bool
	record        models.FindingReviewKnowledge
	values        map[string]interface{}
}

func auditInfoLookupKey(verdict, sig string, exact bool, srcFP, candFP, ruleVer string) string {
	if exact {
		return strings.Join([]string{"1", verdict, sig, srcFP, candFP, ruleVer}, "\x00")
	}
	return strings.Join([]string{"0", verdict, sig}, "\x00")
}

const auditInfoInsertBatchSize = 15

func persistFindingsAuditInfoBatch(ctx context.Context, db *gorm.DB, task *models.ScanTask, findings []models.Finding) {
	if db == nil || task == nil || len(findings) == 0 || strings.TrimSpace(task.ProjectID) == "" {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	pendingByKey := make(map[string]pendingAuditInfoEntry, len(findings)*2)
	orderedKeys := make([]string, 0, len(findings)*2)
	uniqueSigs := make([]string, 0, len(findings)*2)
	seenSigs := make(map[string]bool, len(findings)*2)

	for _, finding := range findings {
		if strings.TrimSpace(finding.ProjectID) == "" {
			continue
		}
		verdict := ""
		switch normalizeAgentVerificationStatus(finding.VerificationStatus) {
		case "confirmed":
			verdict = "confirmed"
		case "rejected":
			verdict = "false_positive"
		default:
			continue
		}
		signatures := findingReviewSignatures(finding)
		if len(signatures) == 0 {
			continue
		}
		content := findingAuditInfoContent(finding, verdict)
		evidenceJSON := findingAuditInfoEvidenceJSON(finding)
		sourceFP, candidateFP, ruleVer, exactReusable := exactAutomatedVerdictIdentity(task, finding)
		values := map[string]interface{}{
			"finding_id":            finding.ID,
			"scan_task_id":          finding.ScanTaskID,
			"user_id":               task.UserID,
			"title":                 finding.Title,
			"category":              finding.Category,
			"scanner":               finding.Scanner,
			"file_path":             finding.FilePath,
			"line_number":           finding.LineNumber,
			"cwe":                   finding.CWE,
			"confidence":            finding.Confidence,
			"scope":                 "finding",
			"source":                "ai_verification",
			"source_fingerprint":    sourceFP,
			"candidate_fingerprint": candidateFP,
			"rule_version":          ruleVer,
			"content":               content,
			"evidence_json":         evidenceJSON,
			"active":                true,
		}
		for _, sig := range signatures {
			sig = strings.TrimSpace(sig)
			if sig == "" {
				continue
			}
			if !seenSigs[sig] {
				seenSigs[sig] = true
				uniqueSigs = append(uniqueSigs, sig)
			}
			key := auditInfoLookupKey(verdict, sig, exactReusable, sourceFP, candidateFP, ruleVer)
			if _, exists := pendingByKey[key]; !exists {
				orderedKeys = append(orderedKeys, key)
			}
			pendingByKey[key] = pendingAuditInfoEntry{
				exactReusable: exactReusable,
				values:        values,
				record: models.FindingReviewKnowledge{
					ProjectID:            finding.ProjectID,
					FindingID:            finding.ID,
					ScanTaskID:           finding.ScanTaskID,
					UserID:               task.UserID,
					Verdict:              verdict,
					Signature:            sig,
					Title:                finding.Title,
					Category:             finding.Category,
					Scanner:              finding.Scanner,
					FilePath:             finding.FilePath,
					LineNumber:           finding.LineNumber,
					CWE:                  finding.CWE,
					Confidence:           finding.Confidence,
					Scope:                "finding",
					Source:               "ai_verification",
					SourceFingerprint:    sourceFP,
					CandidateFingerprint: candidateFP,
					RuleVersion:          ruleVer,
					Content:              content,
					EvidenceJSON:         evidenceJSON,
					Active:               true,
				},
			}
		}
	}
	if len(orderedKeys) == 0 {
		return
	}

	existingExact := make(map[string]string)
	existingBroad := make(map[string]string)
	const sigChunk = 200
	for start := 0; start < len(uniqueSigs); start += sigChunk {
		end := min(len(uniqueSigs), start+sigChunk)
		var rows []models.FindingReviewKnowledge
		if err := db.WithContext(ctx).
			Select("id", "verdict", "signature", "source_fingerprint", "candidate_fingerprint", "rule_version").
			Where("project_id = ? AND source = ? AND signature IN ?", task.ProjectID, "ai_verification", uniqueSigs[start:end]).
			Find(&rows).Error; err != nil {
			log.Printf("[Scan %s] batch lookup AuditInfo failed: %v", task.ID, err)
			continue
		}
		for _, row := range rows {
			exactKey := auditInfoLookupKey(row.Verdict, row.Signature, true, row.SourceFingerprint, row.CandidateFingerprint, row.RuleVersion)
			if existingExact[exactKey] == "" {
				existingExact[exactKey] = row.ID
			}
			broadKey := auditInfoLookupKey(row.Verdict, row.Signature, false, "", "", "")
			if existingBroad[broadKey] == "" {
				existingBroad[broadKey] = row.ID
			}
		}
	}

	toCreate := make([]models.FindingReviewKnowledge, 0, len(orderedKeys))
	type updateOp struct {
		id     string
		values map[string]interface{}
	}
	toUpdate := make([]updateOp, 0)
	for _, key := range orderedKeys {
		entry := pendingByKey[key]
		existingID := ""
		if entry.exactReusable {
			existingID = existingExact[key]
		} else {
			existingID = existingBroad[key]
		}
		if existingID != "" {
			toUpdate = append(toUpdate, updateOp{id: existingID, values: entry.values})
		} else {
			toCreate = append(toCreate, entry.record)
		}
	}
	if len(toCreate) > 0 {
		if err := db.WithContext(ctx).CreateInBatches(&toCreate, auditInfoInsertBatchSize).Error; err != nil {
			log.Printf("[Scan %s] batch create AuditInfo (%d) failed: %v", task.ID, len(toCreate), err)
		}
	}
	if len(toUpdate) > 0 {
		_ = db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
			for _, op := range toUpdate {
				if err := tx.Model(&models.FindingReviewKnowledge{}).Where("id = ?", op.id).Updates(op.values).Error; err != nil {
					log.Printf("[Scan %s] batch update AuditInfo %s failed: %v", task.ID, op.id, err)
				}
			}
			return nil
		})
	}
}

func findingAuditInfoContent(finding models.Finding, verdict string) string {
	parts := []string{
		"verdict=" + verdict,
		"verification_status=" + finding.VerificationStatus,
	}
	if reason := strings.TrimSpace(finding.VerificationReason); reason != "" {
		parts = append(parts, "reason="+reason)
	}
	if flow := strings.TrimSpace(finding.DataFlow); flow != "" {
		parts = append(parts, "data_flow="+truncateAuditInfoText(flow, 500))
	}
	return strings.Join(parts, "\n")
}

func findingAuditInfoEvidenceJSON(finding models.Finding) string {
	chainNodes := strings.TrimSpace(finding.ChainNodes)
	if chainNodes == "" || !json.Valid([]byte(chainNodes)) {
		chainNodes = "[]"
	}
	payload := map[string]interface{}{
		"verification_status": finding.VerificationStatus,
		"verification_reason": finding.VerificationReason,
		"data_flow":           finding.DataFlow,
		"chain_nodes":         json.RawMessage(chainNodes),
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return "{}"
	}
	return string(raw)
}

func truncateAuditInfoText(value string, limit int) string {
	value = strings.TrimSpace(value)
	return truncateUTF8Text(value, limit, "...")
}

// reviewKnowledgeCWEFamily maps CWEs into tight semantic families so human
// adjudications survive minor cross-scan CWE relabeling on the same code line.
func reviewKnowledgeCWEFamily(cwe string) string {
	upper := strings.ToUpper(strings.TrimSpace(cwe))
	if !strings.HasPrefix(upper, "CWE-") && upper != "" {
		upper = "CWE-" + strings.TrimPrefix(strings.ToLower(upper), "cwe_")
	}
	switch upper {
	case "CWE-284", "CWE-285", "CWE-639", "CWE-862", "CWE-863", "CWE-620", "CWE-269":
		return "authorization_ownership"
	case "CWE-362", "CWE-367", "CWE-460", "CWE-662", "CWE-799", "CWE-837", "CWE-840", "CWE-841":
		return "workflow_state_concurrency"
	case "CWE-287", "CWE-306":
		return "authentication"
	case "CWE-79", "CWE-80":
		return "xss"
	case "CWE-22", "CWE-23", "CWE-36":
		return "path_traversal"
	case "CWE-312", "CWE-319":
		return "cleartext_exposure"
	case "CWE-614", "CWE-1004", "CWE-1275":
		return "cookie_security"
	default:
		return ""
	}
}

func extractReviewKnowledgeCWEs(values ...string) []string {
	seen := map[string]bool{}
	var out []string
	for _, value := range values {
		for _, match := range findingCWEIDPattern.FindAllStringSubmatch(value, -1) {
			if len(match) > 1 {
				id := "CWE-" + match[1]
				if !seen[id] {
					seen[id] = true
					out = append(out, id)
				}
			}
		}
	}
	return out
}

func reviewKnowledgeSameCWEFamily(leftValues, rightValues []string) (string, bool) {
	if len(leftValues) == 0 || len(rightValues) == 0 {
		return "", false
	}
	leftFamilies := map[string]bool{}
	for _, cwe := range leftValues {
		if fam := reviewKnowledgeCWEFamily(cwe); fam != "" {
			leftFamilies[fam] = true
		}
	}
	if len(leftFamilies) == 0 {
		return "", false
	}
	for _, cwe := range rightValues {
		if fam := reviewKnowledgeCWEFamily(cwe); fam != "" && leftFamilies[fam] {
			return fam, true
		}
	}
	return "", false
}
