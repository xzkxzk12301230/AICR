package scan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/aicr/platform/internal/models"
	"gorm.io/gorm"
)

func retryScanDatabaseOperation(ctx context.Context, taskID, operation string, operationFn func() error) error {
	if operationFn == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	var lastErr error
	for attempt := 0; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		lastErr = operationFn()
		if lastErr == nil {
			return nil
		}
		if !retryableScanDatabaseError(lastErr) || attempt >= len(scanDatabaseRetryDelays) {
			return lastErr
		}
		delay := scanDatabaseRetryDelays[attempt]
		log.Printf("[Scan %s] database operation %s failed transiently (attempt %d/%d): %v; retrying in %s",
			taskID, operation, attempt+1, len(scanDatabaseRetryDelays)+1, lastErr, delay)
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				<-timer.C
			}
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func retryableScanDatabaseError(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	lower := strings.ToLower(err.Error())
	return textContainsAny(lower,
		"connection refused", "connection reset", "broken pipe", "server closed", "unexpected eof", "eof",
		"no such host", "temporary failure", "i/o timeout", "timeout", "too many clients", "remaining connection slots",
		"database system is starting up", "database system is in recovery", "database system is not yet accepting connections",
		"sqlstate 57p01", "sqlstate 57p02", "sqlstate 57p03", "sqlstate 08000", "sqlstate 08003",
		"sqlstate 08006", "sqlstate 08001", "failed to connect",
	)
}

// finalFindingsInsertBatchSize keeps each multi-row INSERT small enough that
// rows carrying large function_code and finding_metadata JSONB payloads do not
// trigger multi-second PostgreSQL TOAST/WAL spikes while staying atomic inside
// one transaction.
const finalFindingsInsertBatchSize = 20

func saveFinalFindings(db *gorm.DB, task *models.ScanTask, findings []models.Finding) ([]models.Finding, error) {
	if len(findings) == 0 {
		return nil, nil
	}
	if db == nil {
		return nil, errors.New("persist final findings: database is nil")
	}
	prepared := make([]models.Finding, 0, len(findings))
	invalidAICandidates := 0
	invalidNamedCandidates := 0
	generatedSourceCandidates := 0
	for _, finding := range findings {
		if activeScanCancelled(task) {
			return nil, errScanCancelled
		}
		finding.ID = ""
		finding.CWE = normalizeCWEValue(finding.CWE)
		finding.CVE = strings.TrimSpace(finding.CVE)
		if isGeneratedOrBundledSourceFinding(finding) {
			generatedSourceCandidates++
			continue
		}
		// This is the final persistence boundary. Agent parsing and candidate
		// normalization already enforce the same contract, but resumed scans,
		// imported checkpoints, and future call sites must not be able to publish
		// "template", "Security", a file type, a language, a bare CWE, or an
		// explicit no-vulnerability verdict as if it were a real vulnerability.
		if isAIGeneratedFinding(finding) {
			if findingHasNegativeIdentity(finding) || !findingHasSpecificIssueIdentity(finding) {
				invalidAICandidates++
				continue
			}
			var canonical bool
			finding, canonical = canonicalizeAIFindingIdentity(finding)
			if !canonical {
				invalidAICandidates++
				continue
			}
		}
		finding = PrepareFindingForDetail(finding)
		if !findingHasConcreteDisplayIdentity(finding) {
			invalidNamedCandidates++
			continue
		}
		if task != nil {
			finding.ScanTaskID = task.ID
			finding.ProjectID = task.ProjectID
		}
		finding.ConfidenceTier = computeFindingConfidenceTier(finding)
		finding = stampFindingPromptVersion(finding, task)
		prepared = append(prepared, finding)
	}
	if invalidAICandidates > 0 {
		taskID := ""
		if task != nil {
			taskID = task.ID
		}
		log.Printf("[Scan %s] withheld %d AI candidate(s) that could not be mapped to a standardized Chinese vulnerability name at persistence boundary", taskID, invalidAICandidates)
	}
	if invalidNamedCandidates > 0 {
		taskID := ""
		if task != nil {
			taskID = task.ID
		}
		log.Printf("[Scan %s] withheld %d finding(s) whose user-facing identity is only a context, tool, severity, or placeholder label", taskID, invalidNamedCandidates)
	}
	if generatedSourceCandidates > 0 {
		taskID := ""
		if task != nil {
			taskID = task.ID
		}
		log.Printf("[Scan %s] withheld %d source-analysis finding(s) from generated, bundled, minified, or vendored files", taskID, generatedSourceCandidates)
	}
	if len(prepared) == 0 {
		return nil, nil
	}
	taskID := ""
	ctx := context.Background()
	if task != nil {
		taskID = task.ID
		ctx = activeScanContext(task.ID)
	}
	err := retryScanDatabaseOperation(ctx, taskID, "persist_final_findings", func() error {
		return db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
			// One failed insert rolls the whole candidate set back. The previous
			// per-row continue path silently produced partial reports whenever
			// PostgreSQL restarted or entered recovery during finalization.
			return tx.CreateInBatches(&prepared, finalFindingsInsertBatchSize).Error
		})
	})
	if err != nil {
		return nil, fmt.Errorf("persist final findings atomically: %w", err)
	}
	persistFindingChainGraphsBatch(ctx, db, taskID, prepared)
	persistFindingsAuditInfoBatch(ctx, db, task, prepared)
	return prepared, nil
}

func applyFindingReviewKnowledge(db *gorm.DB, task *models.ScanTask, findings []models.Finding) ([]models.Finding, error) {
	if db == nil || task == nil || len(findings) == 0 {
		return findings, nil
	}
	falsePositive, ignored, review, confirmed, err := loadScanLearningSignals(db, task)
	if err != nil {
		return nil, fmt.Errorf("load final review knowledge: %w", err)
	}
	if len(falsePositive) == 0 && len(ignored) == 0 && len(review) == 0 && len(confirmed) == 0 {
		return findings, nil
	}
	for i := range findings {
		signatures := findingReviewSignatures(findings[i])
		if len(signatures) == 0 {
			continue
		}
		if item, secondary, ok := matchKnowledgeWithSemanticFallback(findings[i], falsePositive, signatures); ok {
			if secondary {
				findings[i] = preserveKnowledgeCWELabels(findings[i], item)
			}
			findings[i] = ApplyFindingLearningDecisionMetadata(findings[i], "false_positive", item)
			findings[i].Status = "false_positive"
			findings[i].VerificationStatus = "rejected"
			findings[i].VerificationReason = appendTextBlock(findings[i].VerificationReason, scanLearningNote("误报", item))
			if findings[i].Confidence > 0.35 {
				findings[i].Confidence = 0.35
			}
			findings[i].Description = appendTextBlock(findings[i].Description, scanLearningNote("误报", item))
			continue
		}
		if item, secondary, ok := matchKnowledgeWithSemanticFallback(findings[i], ignored, signatures); ok {
			if secondary {
				findings[i] = preserveKnowledgeCWELabels(findings[i], item)
			}
			findings[i] = ApplyFindingLearningDecisionMetadata(findings[i], "ignored", item)
			findings[i].Status = "ignored"
			findings[i].VerificationStatus = "rejected"
			findings[i].VerificationReason = appendTextBlock(findings[i].VerificationReason, scanLearningNote("已忽略", item))
			if findings[i].Confidence > 0.45 {
				findings[i].Confidence = 0.45
			}
			findings[i].Description = appendTextBlock(findings[i].Description, scanLearningNote("已忽略", item))
			continue
		}
		reviewMatched := false
		if item, _, ok := matchKnowledgeWithSemanticFallback(findings[i], review, signatures); ok {
			findings[i] = ApplyFindingLearningDecisionMetadata(findings[i], "needs_review", item)
			reviewMatched = true
			findings[i].VerificationStatus = "needs_review"
			findings[i].VerificationReason = appendTextBlock(findings[i].VerificationReason, scanLearningNote("待复核", item))
			if findings[i].Confidence > 0.65 {
				findings[i].Confidence = 0.65
			}
			findings[i].Description = appendTextBlock(findings[i].Description, scanLearningNote("待复核", item))
		}
		if item, secondary, ok := matchKnowledgeWithSemanticFallback(findings[i], confirmed, signatures); ok {
			if reviewMatched && item.Source != "人工复核知识库" {
				continue
			}
			if secondary {
				findings[i] = preserveKnowledgeCWELabels(findings[i], item)
			}
			findings[i] = ApplyFindingLearningDecisionMetadata(findings[i], "confirmed", item)
			findings[i].Status = "confirmed"
			findings[i].VerificationStatus = "confirmed"
			findings[i].VerificationReason = appendTextBlock(findings[i].VerificationReason, scanLearningNote("已确认", item))
			if findings[i].Confidence < 0.85 {
				findings[i].Confidence = 0.85
			}
			findings[i].Description = appendTextBlock(findings[i].Description, scanLearningNote("已确认", item))
		}
	}
	return findings, nil
}

type scanLearningSignal struct {
	Signature  string
	Source     string
	RawSource  string
	Title      string
	Category   string
	CWE        string
	FilePath   string
	LineNumber int
	Content    string
}

func loadScanLearningSignals(db *gorm.DB, task *models.ScanTask) (
	map[string]scanLearningSignal,
	map[string]scanLearningSignal,
	map[string]scanLearningSignal,
	map[string]scanLearningSignal,
	error,
) {
	falsePositive := map[string]scanLearningSignal{}
	ignored := map[string]scanLearningSignal{}
	review := map[string]scanLearningSignal{}
	confirmed := map[string]scanLearningSignal{}
	var knowledge []models.FindingReviewKnowledge
	ctx := activeScanContext(task.ID)
	err := retryScanDatabaseOperation(ctx, task.ID, "load_review_knowledge", func() error {
		knowledge = nil
		return scanReviewKnowledgeQuery(db.WithContext(ctx), task).
			Select("id", "signature", "verdict", "title", "category", "cwe", "source", "file_path", "line_number", "content").
			Where("project_id = ? AND active = ? AND verdict IN ?", task.ProjectID, true, []string{"false_positive", "confirmed", "ignored"}).
			Order("updated_at DESC, id ASC").
			Find(&knowledge).Error
	})
	if err != nil {
		return falsePositive, ignored, review, confirmed, err
	}
	{
		for _, item := range knowledge {
			if strings.EqualFold(strings.TrimSpace(item.Source), "ai_verification") {
				continue
			}
			signal := scanLearningSignal{
				Signature:  item.Signature,
				Source:     "人工复核知识库",
				RawSource:  firstNonEmpty(strings.TrimSpace(item.Source), "manual_review"),
				Title:      item.Title,
				Category:   item.Category,
				CWE:        item.CWE,
				FilePath:   item.FilePath,
				LineNumber: item.LineNumber,
				Content:    item.Content,
			}
			switch item.Verdict {
			case "false_positive":
				falsePositive[item.Signature] = signal
			case "ignored":
				ignored[item.Signature] = signal
			case "confirmed":
				confirmed[item.Signature] = signal
			}
		}
	}

	var cases []models.BenchmarkCase
	err = retryScanDatabaseOperation(ctx, task.ID, "load_benchmark_learning_cases", func() error {
		cases = nil
		return scanReferenceSnapshotQuery(db.WithContext(ctx), task).
			Select("id", "file_path", "line_number", "severity", "category", "title", "description", "expected").
			Where("project_id = ? AND is_active = ?", task.ProjectID, true).
			Order("created_at ASC, id ASC").
			Find(&cases).Error
	})
	if err != nil {
		return falsePositive, ignored, review, confirmed, err
	}
	for _, item := range cases {
		if benchmarkCaseEvaluationOnly(item) {
			continue
		}
		finding := benchmarkCaseFinding(item, task.ProjectID)
		signatures := findingReviewSignatures(finding)
		if len(signatures) == 0 {
			continue
		}
		expectation := benchmarkCaseLearningExpectation(item)
		for _, signature := range signatures {
			signal := scanLearningSignal{
				Signature:  signature,
				Source:     "Benchmark样本",
				Title:      item.Title,
				FilePath:   item.FilePath,
				LineNumber: item.LineNumber,
				Content:    firstNonEmpty(item.Expected, item.Description),
			}
			switch expectation {
			case "not_report":
				if _, exists := falsePositive[signature]; !exists {
					falsePositive[signature] = signal
				}
			case "review":
				if _, exists := review[signature]; !exists {
					review[signature] = signal
				}
			default:
				if _, exists := confirmed[signature]; !exists {
					confirmed[signature] = signal
				}
			}
		}
	}
	return falsePositive, ignored, review, confirmed, nil
}

func firstKnowledgeMatch(items map[string]scanLearningSignal, signatures []string) (scanLearningSignal, bool) {
	for _, signature := range signatures {
		if item, ok := items[signature]; ok {
			return item, true
		}
	}
	return scanLearningSignal{}, false
}

func matchKnowledgeWithSemanticFallback(finding models.Finding, items map[string]scanLearningSignal, signatures []string) (scanLearningSignal, bool, bool) {
	if item, ok := firstKnowledgeMatch(items, signatures); ok {
		return item, false, true
	}
	findingPath := normalizeRelativePath(finding.FilePath)
	if findingPath == "" || len(items) == 0 {
		return scanLearningSignal{}, false, false
	}
	findingCWEs := extractReviewKnowledgeCWEs(finding.CWE, finding.Title, finding.Category)
	if len(findingCWEs) == 0 {
		return scanLearningSignal{}, false, false
	}
	keys := make([]string, 0, len(items))
	for k := range items {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	bestDist := 999999
	var best scanLearningSignal
	found := false
	for _, k := range keys {
		item := items[k]
		if item.Source != "人工复核知识库" || strings.EqualFold(strings.TrimSpace(item.RawSource), "ai_verification") {
			continue
		}
		if !strings.EqualFold(findingPath, normalizeRelativePath(item.FilePath)) {
			continue
		}
		itemCWEs := extractReviewKnowledgeCWEs(item.CWE, item.Signature, item.Title, item.Category)
		if _, ok := reviewKnowledgeSameCWEFamily(findingCWEs, itemCWEs); !ok {
			continue
		}
		lineClose := finding.LineNumber > 0 && item.LineNumber > 0 && absHealthDelta(finding.LineNumber-item.LineNumber) <= 3
		textMatches := false
		if !lineClose {
			normFindingTitle := normalizeFindingText(finding.Title)
			normItemTitle := normalizeFindingText(item.Title)
			if normFindingTitle != "" && normFindingTitle == normItemTitle {
				textMatches = true
			} else if snippet := normalizedBenchmarkSource(finding.CodeSnippet); len(snippet) >= 12 && strings.Contains(normalizedBenchmarkSource(item.Content), snippet) {
				textMatches = true
			}
		}
		if !lineClose && !textMatches {
			continue
		}
		dist := 100
		if lineClose {
			dist = absHealthDelta(finding.LineNumber - item.LineNumber)
		}
		if !found || dist < bestDist {
			best = item
			bestDist = dist
			found = true
		}
	}
	if !found {
		return scanLearningSignal{}, false, false
	}
	return best, true, true
}

func preserveKnowledgeCWELabels(finding models.Finding, item scanLearningSignal) models.Finding {
	allCWEs := extractReviewKnowledgeCWEs(finding.CWE, item.CWE, item.Signature)
	if len(allCWEs) > 0 {
		finding.CWE = normalizeCWEValue(strings.Join(allCWEs, ", "))
		tags := parseFindingStringList(finding.Tags)
		for _, cwe := range allCWEs {
			tags = appendUniqueFindingString(tags, cwe)
		}
		finding.Tags = marshalFindingList(tags)
	}
	return finding
}

func scanLearningNote(verdictLabel string, item scanLearningSignal) string {
	location := strings.TrimSpace(filepath.ToSlash(item.FilePath))
	if item.LineNumber > 0 {
		location = fmt.Sprintf("%s:%d", location, item.LineNumber)
	}
	if location == "" {
		location = strings.TrimSpace(item.Signature)
	}
	source := firstNonEmpty(item.Source, "学习样本")
	if content := strings.TrimSpace(item.Content); content != "" {
		source = source + " AuditInfo: " + truncateAuditInfoText(content, 240)
	}
	return fmt.Sprintf("命中%s：历史样本将相同项目、同类问题判定为%s；参考位置：%s。", source, verdictLabel, location)
}

func benchmarkCaseFinding(item models.BenchmarkCase, projectID string) models.Finding {
	return models.Finding{
		ProjectID:   projectID,
		FilePath:    item.FilePath,
		LineNumber:  item.LineNumber,
		Severity:    item.Severity,
		Category:    item.Category,
		Title:       item.Title,
		Description: item.Description,
		Suggestion:  item.Expected,
		Status:      "open",
	}
}

func benchmarkCaseLearningExpectation(item models.BenchmarkCase) string {
	text := strings.ToLower(strings.TrimSpace(strings.Join([]string{item.Expected, item.Description, item.Title}, " ")))
	if strings.TrimSpace(item.Expected) != "" {
		var payload map[string]interface{}
		if json.Unmarshal([]byte(item.Expected), &payload) == nil {
			candidates := []string{
				fmt.Sprint(payload["expectation"]),
				fmt.Sprint(payload["expected"]),
				fmt.Sprint(payload["action"]),
				fmt.Sprint(payload["verdict"]),
				fmt.Sprint(payload["type"]),
			}
			text = strings.ToLower(strings.Join(candidates, " "))
		}
	}
	switch {
	case strings.Contains(text, "not_report"),
		strings.Contains(text, "not report"),
		strings.Contains(text, "false_positive"),
		strings.Contains(text, "false positive"),
		strings.Contains(text, "negative"),
		strings.Contains(text, "suppress"),
		strings.Contains(text, "误报"),
		strings.Contains(text, "不应报告"),
		strings.Contains(text, "不要报告"):
		return "not_report"
	case strings.Contains(text, "review"),
		strings.Contains(text, "manual"),
		strings.Contains(text, "待复核"),
		strings.Contains(text, "人工复核"):
		return "review"
	default:
		return "report"
	}
}
