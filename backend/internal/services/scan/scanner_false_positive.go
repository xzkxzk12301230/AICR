package scan

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/aicr/platform/internal/models"
	"gorm.io/gorm"
)

type similarFalsePositiveSignal struct {
	Source     string
	Verdict    string
	ClassKey   string
	CWE        string
	FilePath   string
	Title      string
	Content    string
	Signature  string
	LineNumber int
}

func applySimilarFalsePositiveSuppression(db *gorm.DB, task *models.ScanTask, findings []models.Finding) ([]models.Finding, error) {
	if db == nil || task == nil || len(findings) == 0 {
		return findings, nil
	}
	signals, err := loadSimilarFalsePositiveSignals(db, task)
	if err != nil {
		return nil, fmt.Errorf("load similar false-positive evidence: %w", err)
	}
	if len(signals) == 0 {
		return findings, nil
	}
	for i := range findings {
		if findingAlreadyFinal(findings[i]) {
			continue
		}
		findings[i] = attachSimilarFalsePositiveHint(findings[i], signals)
	}
	return findings, nil
}

func attachSimilarFalsePositiveHint(finding models.Finding, signals []similarFalsePositiveSignal) models.Finding {
	best, score := bestSimilarFalsePositiveSignal(finding, signals)
	if score >= 3 {
		// Same category/file/nearby line is not proof of the same argument or
		// protection. Exact source-bound verdict reuse has its own cache gate.
		finding.FindingMetadata = mergeFindingEvidenceSection(finding.FindingMetadata, "historical_similarity", map[string]interface{}{
			"note": similarFalsePositiveNote(best, score), "score": score, "automatic_suppression": false,
		})
	}
	return finding
}

func loadSimilarFalsePositiveSignals(db *gorm.DB, task *models.ScanTask) ([]similarFalsePositiveSignal, error) {
	signals := make([]similarFalsePositiveSignal, 0)
	var knowledge []models.FindingReviewKnowledge
	ctx := activeScanContext(task.ID)
	err := retryScanDatabaseOperation(ctx, task.ID, "load_similar_false_positive_knowledge", func() error {
		knowledge = nil
		return scanReviewKnowledgeQuery(db.WithContext(ctx), task).
			Where("project_id = ? AND active = ? AND verdict IN ?", task.ProjectID, true, []string{"false_positive", "ignored"}).
			Order("updated_at DESC, id ASC").
			Limit(200).
			Find(&knowledge).Error
	})
	if err != nil {
		return nil, err
	}
	for _, item := range knowledge {
		finding := models.Finding{
			Title:       item.Title,
			Category:    item.Category,
			Scanner:     item.Scanner,
			FilePath:    item.FilePath,
			LineNumber:  item.LineNumber,
			CWE:         item.CWE,
			Description: item.Content,
		}
		classKey, _ := findingTaxonomy(finding)
		if classKey == "" {
			continue
		}
		signals = append(signals, similarFalsePositiveSignal{
			Source:     firstNonEmpty(item.Source, "manual_review"),
			Verdict:    item.Verdict,
			ClassKey:   classKey,
			CWE:        normalizeFindingText(item.CWE),
			FilePath:   normalizeRelativePath(item.FilePath),
			Title:      item.Title,
			Content:    item.Content,
			Signature:  item.Signature,
			LineNumber: item.LineNumber,
		})
	}

	var cases []models.BenchmarkCase
	err = retryScanDatabaseOperation(ctx, task.ID, "load_similar_false_positive_benchmarks", func() error {
		cases = nil
		return scanReferenceSnapshotQuery(db.WithContext(ctx), task).
			Where("project_id = ? AND is_active = ?", task.ProjectID, true).
			Order("created_at ASC, id ASC").
			Find(&cases).Error
	})
	if err != nil {
		return nil, err
	}
	for _, item := range cases {
		if benchmarkCaseEvaluationOnly(item) {
			continue
		}
		if benchmarkCaseLearningExpectation(item) != "not_report" {
			continue
		}
		finding := benchmarkCaseFinding(item, task.ProjectID)
		classKey, _ := findingTaxonomy(finding)
		if classKey == "" {
			continue
		}
		signals = append(signals, similarFalsePositiveSignal{
			Source:     "benchmark_negative",
			Verdict:    "false_positive",
			ClassKey:   classKey,
			CWE:        normalizeFindingText(item.Category + " " + item.Expected),
			FilePath:   normalizeRelativePath(item.FilePath),
			Title:      item.Title,
			Content:    firstNonEmpty(item.Expected, item.Description),
			LineNumber: item.LineNumber,
		})
	}
	return signals, nil
}

func bestSimilarFalsePositiveSignal(finding models.Finding, signals []similarFalsePositiveSignal) (similarFalsePositiveSignal, int) {
	classKey, _ := findingTaxonomy(finding)
	if classKey == "" {
		return similarFalsePositiveSignal{}, 0
	}
	currentPath := normalizeRelativePath(finding.FilePath)
	currentCWE := normalizeFindingText(finding.CWE)
	currentText := findingEvidenceText(finding)
	best := similarFalsePositiveSignal{}
	bestScore := 0
	for _, signal := range signals {
		if signal.ClassKey != classKey {
			continue
		}
		score := 2
		if currentCWE != "" && signal.CWE != "" && strings.Contains(signal.CWE, currentCWE) {
			score++
		}
		if currentPath != "" && signal.FilePath != "" {
			switch {
			case strings.EqualFold(currentPath, signal.FilePath):
				score += 3
			case sameFindingDirectory(currentPath, signal.FilePath):
				score += 2
			case filepath.Ext(currentPath) != "" && filepath.Ext(currentPath) == filepath.Ext(signal.FilePath):
				score++
			}
		}
		if findingHasDefenseCue(currentText) || findingHasDefenseCue(signal.Content) {
			score++
		}
		if signal.LineNumber > 0 && finding.LineNumber > 0 {
			delta := finding.LineNumber - signal.LineNumber
			if delta < 0 {
				delta = -delta
			}
			if delta <= 5 {
				score++
			}
		}
		if score > bestScore {
			bestScore = score
			best = signal
		}
	}
	return best, bestScore
}

func findingAlreadyFinal(finding models.Finding) bool {
	switch strings.ToLower(strings.TrimSpace(finding.Status)) {
	case "confirmed", "fixed", "false_positive", "ignored":
		return true
	}
	switch normalizeAgentVerificationStatus(finding.VerificationStatus) {
	case "confirmed", "rejected":
		return true
	default:
		return false
	}
}

func sameFindingDirectory(left, right string) bool {
	leftDir := filepath.ToSlash(filepath.Dir(filepath.FromSlash(left)))
	rightDir := filepath.ToSlash(filepath.Dir(filepath.FromSlash(right)))
	return leftDir != "." && leftDir != "" && strings.EqualFold(leftDir, rightDir)
}

func findingHasDefenseCue(text string) bool {
	text = strings.ToLower(text)
	return textContainsAny(text,
		"sanitize", "escape", "encode", "validate", "validator", "allowlist", "whitelist",
		"parameterized", "prepared statement", "bind", "permission", "authorize", "authorization",
		"filepath.clean", "path.clean", "url.parse", "safe api", "framework default",
		"过滤", "校验", "白名单", "编码", "转义", "参数化", "权限", "鉴权",
	)
}

func similarFalsePositiveNote(signal similarFalsePositiveSignal, score int) string {
	location := signal.FilePath
	if signal.LineNumber > 0 {
		location = fmt.Sprintf("%s:%d", location, signal.LineNumber)
	}
	return fmt.Sprintf("相似历史样本（仅作线索，不改变当前结论）：历史 %s 样本结论为 %s，位置 %s，相似度分 %d；当前调用及防护必须独立核验。",
		firstNonEmpty(signal.Source, "review"),
		firstNonEmpty(signal.Verdict, "false_positive"),
		firstNonEmpty(location, signal.Signature, signal.Title),
		score,
	)
}
