package scan

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/aicr/platform/internal/models"
)

// Supported evaluation corpora. Every imported label is evaluation-only and is
// never fed into scanner prompts, verdict caches or suppression learning.
const (
	BenchmarkImportOWASPCSV    = "owasp_benchmark_csv"
	BenchmarkImportFixPairs    = "fix_pairs_json"
	BenchmarkImportAuditLabels = "audit_labels"
	// BenchmarkImportFixPairsCSV is the tabular form of fix_pairs_json, one row
	// per vulnerable/fixed pair. Column names of common fix-commit datasets
	// (CVEfixes exports, Vul4J-style CSVs) are accepted as aliases.
	BenchmarkImportFixPairsCSV = "fix_pairs_csv"
)

const defaultOWASPBenchmarkPathPrefix = "src/main/java/org/owasp/benchmark/testcode/"

type BenchmarkImportOptions struct {
	ProjectID string
	// SourceRevision pins labels to a git revision (optional).
	SourceRevision string
	// PathPrefix overrides the OWASP Benchmark test-code directory.
	PathPrefix string
}

type BenchmarkImportResult struct {
	Cases    []models.BenchmarkCase `json:"-"`
	Format   string                 `json:"format"`
	Parsed   int                    `json:"parsed"`
	Warnings []string               `json:"warnings"`
}

// OWASP Benchmark category -> AICR taxonomy key and CWE.
var owaspBenchmarkCategories = map[string]struct {
	Taxonomy string
	Title    string
	Severity string
}{
	"cmdi":         {"command_injection", "命令注入", "critical"},
	"crypto":       {"cryptography", "使用弱加密算法", "medium"},
	"hash":         {"cryptography", "使用弱哈希算法", "medium"},
	"ldapi":        {"ldap_injection", "LDAP 注入", "high"},
	"pathtraver":   {"path_traversal", "路径穿越", "high"},
	"securecookie": {"cookie_security", "Cookie 缺少 Secure 属性", "low"},
	"sqli":         {"sql_injection", "SQL 注入", "critical"},
	"trustbound":   {"cwe-501", "违反信任边界", "medium"},
	"weakrand":     {"weak_random", "使用不安全的随机数", "medium"},
	"xpathi":       {"xpath_injection", "XPath 注入", "high"},
	"xss":          {"xss", "跨站脚本 XSS", "high"},
}

// DetectBenchmarkImportFormat guesses a format from content when the caller
// did not specify one.
func DetectBenchmarkImportFormat(data []byte) string {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return ""
	}
	if trimmed[0] == '{' {
		var probe struct {
			Pairs json.RawMessage `json:"pairs"`
		}
		if json.Unmarshal(trimmed, &probe) == nil && len(probe.Pairs) > 0 {
			return BenchmarkImportFixPairs
		}
		return BenchmarkImportAuditLabels
	}
	if trimmed[0] == '[' {
		return BenchmarkImportAuditLabels
	}
	firstLine := strings.ToLower(strings.SplitN(string(trimmed), "\n", 2)[0])
	if strings.Contains(firstLine, "test name") || strings.HasPrefix(firstLine, "benchmarktest") {
		return BenchmarkImportOWASPCSV
	}
	for _, column := range []string{"fixed_revision", "fixed_commit", "fix_commit", "fixing_commit_hash", "vulnerable_revision", "vulnerable_commit"} {
		if strings.Contains(firstLine, column) {
			return BenchmarkImportFixPairsCSV
		}
	}
	return BenchmarkImportAuditLabels
}

// ParseBenchmarkImport converts an external labeled corpus into evaluation
// cases. Rows that cannot become a precise, explicitly labeled case are
// reported as warnings instead of being guessed.
func ParseBenchmarkImport(format string, data []byte, options BenchmarkImportOptions) (BenchmarkImportResult, error) {
	format = strings.TrimSpace(format)
	if format == "" || format == "auto" {
		format = DetectBenchmarkImportFormat(data)
	}
	result := BenchmarkImportResult{Format: format}
	var err error
	switch format {
	case BenchmarkImportOWASPCSV:
		err = parseOWASPBenchmarkCSV(data, options, &result)
	case BenchmarkImportFixPairs:
		err = parseFixPairLabels(data, options, &result)
	case BenchmarkImportFixPairsCSV:
		err = parseFixPairCSV(data, options, &result)
	case BenchmarkImportAuditLabels:
		err = parseAuditLabels(data, options, &result)
	default:
		return result, fmt.Errorf("不支持的标注格式 %q；可选 %s、%s、%s、%s", format, BenchmarkImportOWASPCSV, BenchmarkImportFixPairs, BenchmarkImportFixPairsCSV, BenchmarkImportAuditLabels)
	}
	if err != nil {
		return result, err
	}
	result.Parsed = len(result.Cases)
	return result, nil
}

func parseOWASPBenchmarkCSV(data []byte, options BenchmarkImportOptions, result *BenchmarkImportResult) error {
	prefix := strings.TrimSpace(options.PathPrefix)
	if prefix == "" {
		prefix = defaultOWASPBenchmarkPathPrefix
	}
	prefix = strings.TrimPrefix(strings.ReplaceAll(prefix, "\\", "/"), "/")
	if prefix != "" && !strings.HasSuffix(prefix, "/") {
		prefix += "/"
	}
	reader := csv.NewReader(bytes.NewReader(data))
	reader.FieldsPerRecord = -1
	reader.TrimLeadingSpace = true
	reader.Comment = '#'
	line := 0
	for {
		record, err := reader.Read()
		if err == io.EOF {
			break
		}
		line++
		if err != nil {
			return fmt.Errorf("OWASP Benchmark CSV 第 %d 行解析失败：%w", line, err)
		}
		if len(record) < 4 {
			result.Warnings = append(result.Warnings, fmt.Sprintf("第 %d 行字段不足，已跳过", line))
			continue
		}
		name := strings.TrimSpace(record[0])
		if name == "" || strings.EqualFold(name, "test name") {
			continue
		}
		category := strings.ToLower(strings.TrimSpace(record[1]))
		meta, ok := owaspBenchmarkCategories[category]
		if !ok {
			result.Warnings = append(result.Warnings, fmt.Sprintf("%s：未知类别 %q，已跳过", name, category))
			continue
		}
		real, err := strconv.ParseBool(strings.TrimSpace(record[2]))
		if err != nil {
			result.Warnings = append(result.Warnings, fmt.Sprintf("%s：真实性字段 %q 无法解析，已跳过", name, record[2]))
			continue
		}
		cwe := "CWE-" + strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(record[3])), "CWE-")
		expectation := "not_report"
		if real {
			expectation = "report"
		}
		item := models.BenchmarkCase{
			ProjectID: options.ProjectID, ClusterID: "owasp:" + name, Taxonomy: meta.Taxonomy,
			Title: meta.Title + " · " + name, Description: "OWASP Benchmark 标注样本（整文件即一个用例）。",
			FilePath: prefix + name + ".java", Severity: meta.Severity, Category: cwe,
			SourceRevision: strings.TrimSpace(options.SourceRevision), IsActive: true,
		}
		item.Expected = benchmarkImportExpected(expectation, map[string]interface{}{
			"dataset": "owasp-benchmark", "case_scope": "whole_file", "cwe": cwe, "label_origin": "public_benchmark",
		})
		if err := PrepareEvaluationBenchmark(&item); err != nil {
			result.Warnings = append(result.Warnings, fmt.Sprintf("%s：%v", name, err))
			continue
		}
		result.Cases = append(result.Cases, item)
	}
	return nil
}

type fixPairSide struct {
	Revision     string `json:"revision"`
	FilePath     string `json:"file_path"`
	Line         int    `json:"line"`
	EntryAnchor  string `json:"entry_anchor"`
	EffectAnchor string `json:"effect_anchor"`
	SourceAnchor string `json:"source_anchor"`
}

type fixPairLabel struct {
	ID         string      `json:"id"`
	CWE        string      `json:"cwe"`
	Taxonomy   string      `json:"taxonomy"`
	Title      string      `json:"title"`
	Severity   string      `json:"severity"`
	Notes      string      `json:"notes"`
	Vulnerable fixPairSide `json:"vulnerable"`
	Fixed      fixPairSide `json:"fixed"`
}

// A fix pair yields a positive at the vulnerable revision and a negative at the
// fixed revision. The negative is exactly the "defense present" control that
// a precision-focused change must not report.
func parseFixPairLabels(data []byte, options BenchmarkImportOptions, result *BenchmarkImportResult) error {
	var document struct {
		Dataset string         `json:"dataset"`
		Pairs   []fixPairLabel `json:"pairs"`
	}
	if err := json.Unmarshal(data, &document); err != nil {
		return fmt.Errorf("修复对 JSON 解析失败：%w", err)
	}
	appendFixPairCases(firstNonEmpty(strings.TrimSpace(document.Dataset), "fix-pairs"), document.Pairs, options, result)
	return nil
}

var fixPairCSVColumns = map[string][]string{
	"id":                  {"id", "pair_id", "vul_id", "case_id", "cve_id", "cve"},
	"cwe":                 {"cwe", "cwe_id"},
	"taxonomy":            {"taxonomy", "category"},
	"title":               {"title", "name"},
	"severity":            {"severity"},
	"notes":               {"notes", "description"},
	"dataset":             {"dataset"},
	"vulnerable_revision": {"vulnerable_revision", "vulnerable_commit", "parent_commit", "before_commit"},
	"fixed_revision":      {"fixed_revision", "fixed_commit", "fix_commit", "fixing_commit_hash", "after_commit"},
	"file_path":           {"file_path", "vulnerable_file", "old_path", "filename", "file"},
	"fixed_file_path":     {"fixed_file_path", "new_path", "fixed_file"},
	"line":                {"line", "vulnerable_line", "line_number"},
	"fixed_line":          {"fixed_line"},
}

func parseFixPairCSV(data []byte, options BenchmarkImportOptions, result *BenchmarkImportResult) error {
	reader := csv.NewReader(bytes.NewReader(bytes.TrimPrefix(bytes.TrimSpace(data), []byte("\ufeff"))))
	reader.FieldsPerRecord = -1
	reader.TrimLeadingSpace = true
	rows, err := reader.ReadAll()
	if err != nil {
		return fmt.Errorf("修复对 CSV 解析失败：%w", err)
	}
	if len(rows) < 2 {
		return fmt.Errorf("修复对 CSV 需要表头和至少一行数据")
	}
	header := map[string]int{}
	for index, name := range rows[0] {
		header[strings.ToLower(strings.TrimSpace(name))] = index
	}
	column := map[string]int{}
	for field, aliases := range fixPairCSVColumns {
		for _, alias := range aliases {
			if index, ok := header[alias]; ok {
				column[field] = index
				break
			}
		}
	}
	if _, ok := column["file_path"]; !ok {
		return fmt.Errorf("修复对 CSV 缺少文件列（file_path / old_path / filename）")
	}
	if _, ok := column["fixed_revision"]; !ok {
		if _, ok := column["vulnerable_revision"]; !ok {
			return fmt.Errorf("修复对 CSV 缺少提交列（vulnerable_revision 或 fixed_revision）")
		}
	}
	field := func(row []string, name string) string {
		if index, ok := column[name]; ok && index < len(row) {
			return strings.TrimSpace(row[index])
		}
		return ""
	}
	number := func(value string) int {
		parsed, _ := strconv.Atoi(strings.TrimSpace(value))
		return parsed
	}
	dataset := ""
	var pairs []fixPairLabel
	for index, row := range rows[1:] {
		if len(row) == 0 || (len(row) == 1 && strings.TrimSpace(row[0]) == "") {
			continue
		}
		dataset = firstNonEmpty(dataset, field(row, "dataset"))
		id := firstNonEmpty(field(row, "id"), fmt.Sprintf("row-%d", index+2))
		file := field(row, "file_path")
		pair := fixPairLabel{
			ID: id, CWE: field(row, "cwe"), Taxonomy: field(row, "taxonomy"), Title: field(row, "title"),
			Severity: field(row, "severity"), Notes: field(row, "notes"),
			Vulnerable: fixPairSide{Revision: field(row, "vulnerable_revision"), FilePath: file, Line: number(field(row, "line"))},
			Fixed:      fixPairSide{Revision: field(row, "fixed_revision"), FilePath: firstNonEmpty(field(row, "fixed_file_path"), file), Line: number(field(row, "fixed_line"))},
		}
		// Without a fixed-side line, check the same location after the fix.
		if pair.Fixed.Line == 0 && pair.Fixed.FilePath == pair.Vulnerable.FilePath {
			pair.Fixed.Line = pair.Vulnerable.Line
		}
		if pair.CWE != "" && !strings.HasPrefix(strings.ToUpper(pair.CWE), "CWE-") {
			pair.CWE = "CWE-" + strings.TrimPrefix(strings.ToUpper(pair.CWE), "CWE")
		}
		if pair.Vulnerable.Revision == "" && strings.TrimSpace(options.SourceRevision) == "" {
			result.Warnings = append(result.Warnings, fmt.Sprintf("%s：缺少修复前提交号；修复前用例只在扫描版本与 -revision 一致时适用，可用 git rev-parse <fix>^ 补齐", id))
		}
		pairs = append(pairs, pair)
	}
	appendFixPairCases(firstNonEmpty(dataset, "fix-pairs-csv"), pairs, options, result)
	return nil
}

func appendFixPairCases(dataset string, pairs []fixPairLabel, options BenchmarkImportOptions, result *BenchmarkImportResult) {
	for index, pair := range pairs {
		id := firstNonEmpty(strings.TrimSpace(pair.ID), fmt.Sprintf("pair-%d", index+1))
		taxonomy := firstNonEmpty(strings.TrimSpace(pair.Taxonomy), taxonomyForCWE(pair.CWE))
		title := firstNonEmpty(strings.TrimSpace(pair.Title), id)
		for _, side := range []struct {
			name        string
			value       fixPairSide
			expectation string
		}{{"vulnerable", pair.Vulnerable, "report"}, {"fixed", pair.Fixed, "not_report"}} {
			if strings.TrimSpace(side.value.FilePath) == "" {
				result.Warnings = append(result.Warnings, fmt.Sprintf("%s/%s：缺少 file_path，已跳过", id, side.name))
				continue
			}
			revision := firstNonEmpty(strings.TrimSpace(side.value.Revision), strings.TrimSpace(options.SourceRevision))
			if revision != "" && !validGitRevision(revision) {
				result.Warnings = append(result.Warnings, fmt.Sprintf("%s/%s：revision %q 不是有效的 Git 提交号，已跳过", id, side.name, revision))
				continue
			}
			item := models.BenchmarkCase{
				ProjectID: options.ProjectID, ClusterID: id + ":" + side.name, Taxonomy: taxonomy,
				Title:       title + map[string]string{"vulnerable": "（修复前）", "fixed": "（修复后）"}[side.name],
				Description: strings.TrimSpace(pair.Notes), FilePath: side.value.FilePath, LineNumber: side.value.Line,
				Severity: firstNonEmpty(pair.Severity, "high"), Category: strings.TrimSpace(pair.CWE),
				EntryAnchor: side.value.EntryAnchor, EffectAnchor: side.value.EffectAnchor,
				SourceRevision: revision, IsActive: true,
			}
			extra := map[string]interface{}{"dataset": dataset, "pair_id": id, "pair_side": side.name, "cwe": pair.CWE, "label_origin": "fix_commit_pair"}
			if anchor := strings.TrimSpace(side.value.SourceAnchor); anchor != "" {
				extra["source_anchor"] = anchor
			}
			item.Expected = benchmarkImportExpected(side.expectation, extra)
			if err := PrepareEvaluationBenchmark(&item); err != nil {
				result.Warnings = append(result.Warnings, fmt.Sprintf("%s/%s：%v", id, side.name, err))
				continue
			}
			result.Cases = append(result.Cases, item)
		}
	}
}

type auditLabel struct {
	ID             string `json:"id"`
	FilePath       string `json:"file_path"`
	Line           int    `json:"line"`
	LineNumber     int    `json:"line_number"`
	CWE            string `json:"cwe"`
	Taxonomy       string `json:"taxonomy"`
	Title          string `json:"title"`
	Severity       string `json:"severity"`
	Expectation    string `json:"expectation"`
	EntryAnchor    string `json:"entry_anchor"`
	EffectAnchor   string `json:"effect_anchor"`
	SourceAnchor   string `json:"source_anchor"`
	SourceRevision string `json:"source_revision"`
	Notes          string `json:"notes"`
	Dataset        string `json:"dataset"`
}

// Audit labels come from a human audit report: one row per location with an
// explicit report / not_report / review label. JSON (array or {labels:[...]})
// and CSV with a header row are accepted.
func parseAuditLabels(data []byte, options BenchmarkImportOptions, result *BenchmarkImportResult) error {
	labels, err := decodeAuditLabels(data)
	if err != nil {
		return err
	}
	for index, label := range labels {
		id := firstNonEmpty(strings.TrimSpace(label.ID), fmt.Sprintf("label-%d", index+1))
		line := label.Line
		if line == 0 {
			line = label.LineNumber
		}
		expectation := normalizeAuditExpectation(label.Expectation)
		if expectation == "" {
			result.Warnings = append(result.Warnings, fmt.Sprintf("%s：标签 %q 无效，需为 report/not_report/review（或 TP/FP）", id, label.Expectation))
			continue
		}
		revision := firstNonEmpty(strings.TrimSpace(label.SourceRevision), strings.TrimSpace(options.SourceRevision))
		if revision != "" && !validGitRevision(revision) && !strings.HasPrefix(revision, "source-sha256:") {
			result.Warnings = append(result.Warnings, fmt.Sprintf("%s：source_revision %q 无法核验，已跳过", id, revision))
			continue
		}
		taxonomy := firstNonEmpty(strings.TrimSpace(label.Taxonomy), taxonomyForCWE(label.CWE))
		item := models.BenchmarkCase{
			ProjectID: options.ProjectID, ClusterID: "audit:" + id, Taxonomy: taxonomy,
			Title: firstNonEmpty(strings.TrimSpace(label.Title), taxonomy, id), Description: strings.TrimSpace(label.Notes),
			FilePath: strings.TrimSpace(label.FilePath), LineNumber: line, Severity: firstNonEmpty(label.Severity, "medium"),
			Category: strings.TrimSpace(label.CWE), EntryAnchor: label.EntryAnchor, EffectAnchor: label.EffectAnchor,
			SourceRevision: revision, IsActive: true,
		}
		extra := map[string]interface{}{"dataset": firstNonEmpty(strings.TrimSpace(label.Dataset), "audit-report"), "label_origin": "audit_report"}
		if label.CWE != "" {
			extra["cwe"] = label.CWE
		}
		if anchor := strings.TrimSpace(label.SourceAnchor); anchor != "" {
			extra["source_anchor"] = anchor
		}
		item.Expected = benchmarkImportExpected(expectation, extra)
		if err := PrepareEvaluationBenchmark(&item); err != nil {
			result.Warnings = append(result.Warnings, fmt.Sprintf("%s：%v", id, err))
			continue
		}
		result.Cases = append(result.Cases, item)
	}
	return nil
}

func decodeAuditLabels(data []byte) ([]auditLabel, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("标注内容为空")
	}
	switch trimmed[0] {
	case '[':
		var labels []auditLabel
		if err := json.Unmarshal(trimmed, &labels); err != nil {
			return nil, fmt.Errorf("审计标签 JSON 解析失败：%w", err)
		}
		return labels, nil
	case '{':
		var wrapper struct {
			Labels []auditLabel `json:"labels"`
		}
		if err := json.Unmarshal(trimmed, &wrapper); err != nil {
			return nil, fmt.Errorf("审计标签 JSON 解析失败：%w", err)
		}
		return wrapper.Labels, nil
	}
	reader := csv.NewReader(bytes.NewReader(trimmed))
	reader.FieldsPerRecord = -1
	reader.TrimLeadingSpace = true
	rows, err := reader.ReadAll()
	if err != nil {
		return nil, fmt.Errorf("审计标签 CSV 解析失败：%w", err)
	}
	if len(rows) < 2 {
		return nil, fmt.Errorf("审计标签 CSV 需要表头和至少一行数据")
	}
	header := map[string]int{}
	for index, name := range rows[0] {
		header[strings.ToLower(strings.TrimSpace(strings.TrimPrefix(name, "\ufeff")))] = index
	}
	for _, required := range []string{"file_path", "expectation"} {
		if _, ok := header[required]; !ok {
			return nil, fmt.Errorf("审计标签 CSV 缺少列 %s", required)
		}
	}
	field := func(row []string, name string) string {
		if index, ok := header[name]; ok && index < len(row) {
			return strings.TrimSpace(row[index])
		}
		return ""
	}
	labels := make([]auditLabel, 0, len(rows)-1)
	for _, row := range rows[1:] {
		line, _ := strconv.Atoi(firstNonEmpty(field(row, "line"), field(row, "line_number")))
		labels = append(labels, auditLabel{
			ID: field(row, "id"), FilePath: field(row, "file_path"), Line: line, CWE: field(row, "cwe"),
			Taxonomy: field(row, "taxonomy"), Title: field(row, "title"), Severity: field(row, "severity"),
			Expectation: field(row, "expectation"), EntryAnchor: field(row, "entry_anchor"), EffectAnchor: field(row, "effect_anchor"),
			SourceAnchor: field(row, "source_anchor"), SourceRevision: field(row, "source_revision"), Notes: field(row, "notes"),
			Dataset: field(row, "dataset"),
		})
	}
	return labels, nil
}

func normalizeAuditExpectation(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "report", "tp", "true", "true_positive", "vulnerable", "真漏洞", "漏洞":
		return "report"
	case "not_report", "fp", "false", "false_positive", "safe", "误报":
		return "not_report"
	case "review", "unknown", "待定":
		return "review"
	default:
		return ""
	}
}

func benchmarkImportExpected(expectation string, extra map[string]interface{}) string {
	expected := map[string]interface{}{"expectation": expectation, "evaluation_only": true}
	for key, value := range extra {
		expected[key] = value
	}
	raw, _ := json.Marshal(expected)
	return string(raw)
}

// taxonomyForCWE maps a CWE to the taxonomy key used by findingTaxonomy so the
// matcher compares like with like; unknown CWEs fall back to the CWE token.
func taxonomyForCWE(cwe string) string {
	number := strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(cwe)), "CWE-")
	if number == "" {
		return ""
	}
	probe := models.Finding{CWE: "CWE-" + number}
	if key, _ := findingTaxonomy(probe); strings.HasPrefix(key, "class:") {
		return strings.TrimPrefix(key, "class:")
	}
	return "cwe-" + number
}

// FilterNewBenchmarkCases drops imported cases whose identity already exists.
func FilterNewBenchmarkCases(existing, imported []models.BenchmarkCase) ([]models.BenchmarkCase, int) {
	seen := make(map[string]bool, len(existing)+len(imported))
	for _, item := range existing {
		seen[benchmarkCaseIdentity(item)] = true
	}
	fresh := make([]models.BenchmarkCase, 0, len(imported))
	skipped := 0
	for _, item := range imported {
		key := benchmarkCaseIdentity(item)
		if seen[key] {
			skipped++
			continue
		}
		seen[key] = true
		fresh = append(fresh, item)
	}
	return fresh, skipped
}

func benchmarkWholeFileCase(item models.BenchmarkCase) bool {
	var expected struct {
		CaseScope string `json:"case_scope"`
		Dataset   string `json:"dataset"`
	}
	_ = json.Unmarshal([]byte(item.Expected), &expected)
	return expected.CaseScope == "whole_file" && strings.TrimSpace(expected.Dataset) != ""
}
