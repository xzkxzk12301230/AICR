package scan

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/aicr/platform/internal/models"
	"gorm.io/gorm"
)

// New samples are a held-out evaluation set by default. Creating a benchmark
// must not silently teach its expected answer to future scanner prompts.
func PrepareEvaluationBenchmark(item *models.BenchmarkCase) error {
	label := benchmarkEvaluationExpectation(*item)
	if label == "unlabeled" {
		return fmt.Errorf("请选择明确标签：report（真漏洞）、not_report（已核实误报）或 review（尚未定性）；修复建议不能作为标签")
	}
	if strings.TrimSpace(item.Title) == "" || strings.TrimSpace(item.FilePath) == "" {
		return fmt.Errorf("样本必须指定名称和源码文件")
	}
	if item.LineNumber <= 0 && (strings.TrimSpace(item.EntryAnchor) == "" || strings.TrimSpace(item.EffectAnchor) == "") && !benchmarkWholeFileCase(*item) {
		return fmt.Errorf("请指定具体行号，或同时填写入口与执行点源码锚点，不能用整个文件代表一个漏洞")
	}
	if item.LineNumber < 0 || strings.HasPrefix(item.FilePath, "/") || strings.Contains(item.FilePath, "..") || strings.Contains(item.FilePath, ":") {
		return fmt.Errorf("样本路径或行号无效")
	}
	var expected map[string]interface{}
	_ = json.Unmarshal([]byte(item.Expected), &expected)
	if expected == nil {
		expected = map[string]interface{}{}
	}
	expected["expectation"] = label
	expected["evaluation_only"] = true
	if expected["evidence_scope"] == nil {
		expected["evidence_scope"] = "source_function"
	}
	raw, _ := json.Marshal(expected)
	item.Expected = string(raw)
	return nil
}

func EvaluationBenchmarkFromFinding(finding models.Finding, task *models.ScanTask, label, title string) (models.BenchmarkCase, error) {
	fingerprint := scanTaskSourceFingerprint(task)
	if fingerprint == "" {
		return models.BenchmarkCase{}, fmt.Errorf("该扫描缺少可核验的源码快照，不能自动创建版本绑定样本；请重新扫描或手动录入带源码版本的样本")
	}
	if strings.TrimSpace(finding.CodeSnippet) == "" || finding.LineNumber <= 0 {
		return models.BenchmarkCase{}, fmt.Errorf("缺少具体源码行或片段，不能直接沉淀为评估真值")
	}
	if len(finding.CodeSnippet) > 16384 {
		return models.BenchmarkCase{}, fmt.Errorf("源码片段过大，请手动选择具体执行点创建样本")
	}
	taxonomy, _ := findingTaxonomy(finding)
	expected, _ := json.Marshal(map[string]interface{}{"expectation": label, "evaluation_only": true, "evidence_scope": "direct_sink", "source_anchor": finding.CodeSnippet, "label_origin": "explicit_human_annotation", "origin_finding_id": finding.ID})
	item := models.BenchmarkCase{ProjectID: finding.ProjectID, Title: firstNonEmpty(title, finding.Title), Description: "人工显式标注的版本绑定评估样本；不会自动作为模型答案或误报抑制规则。", FilePath: finding.FilePath, LineNumber: finding.LineNumber, Severity: finding.Severity, Category: finding.Category, Taxonomy: taxonomy, SourceRevision: "source-sha256:" + fingerprint, Expected: string(expected), IsActive: true}
	err := PrepareEvaluationBenchmark(&item)
	return item, err
}

// RecordTriageBenchmarkLabel turns an analyst verdict into a held-out
// evaluation label bound to the scanned source version, so the labeled corpus
// grows with every triage instead of staying a handful of samples. A changed
// verdict deactivates the previous label for the same finding.
func RecordTriageBenchmarkLabel(db *gorm.DB, finding models.Finding, verdict string) error {
	if db == nil || strings.TrimSpace(finding.ID) == "" {
		return nil
	}
	label := ""
	switch verdict {
	case "confirmed":
		label = "report"
	case "false_positive":
		label = "not_report"
	case "open":
	default:
		return nil
	}
	marker := fmt.Sprintf(`%%"origin_finding_id":"%s"%%`, finding.ID)
	var existing []models.BenchmarkCase
	if err := db.Where("project_id = ? AND is_active = ? AND expected LIKE ?", finding.ProjectID, true, marker).Find(&existing).Error; err != nil {
		return err
	}
	for _, item := range existing {
		if label != "" && benchmarkEvaluationExpectation(item) == label {
			return nil
		}
		if err := db.Model(&models.BenchmarkCase{}).Where("id = ?", item.ID).Update("is_active", false).Error; err != nil {
			return err
		}
	}
	if label == "" {
		return nil
	}
	var task models.ScanTask
	if err := db.First(&task, "id = ?", finding.ScanTaskID).Error; err != nil {
		return err
	}
	item, err := EvaluationBenchmarkFromFinding(finding, &task, label, "")
	if err != nil {
		// No source snapshot or no precise line: not a usable ground truth.
		return nil
	}
	var expected map[string]interface{}
	_ = json.Unmarshal([]byte(item.Expected), &expected)
	expected["label_origin"] = "triage_feedback"
	raw, _ := json.Marshal(expected)
	item.Expected = string(raw)
	item.Description = "分析员复核结论自动沉淀的版本绑定评估样本；仅用于质量评估，不进入模型提示或误报抑制。"
	return db.Create(&item).Error
}
