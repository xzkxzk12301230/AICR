package scan

import (
	"container/heap"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
	"github.com/aicr/platform/internal/services/sandbox"
)

func TestLocalizedFindingTitleUsesFirstCWEOrder(t *testing.T) {
	finding := models.Finding{CWE: "CWE-918, CWE-89"}
	for i := 0; i < 50; i++ {
		if got := localizedFindingTitle(finding, "zh-CN"); got != "服务端请求伪造（SSRF）" {
			t.Fatalf("localized title = %q, want first supplied CWE title", got)
		}
	}
}

func TestSpecificChineseRuleNameIsNotCollapsedToBroadTaxonomy(t *testing.T) {
	finding := normalizeSourceFindingIdentityPresentation(models.Finding{
		FilePath: "WebSecurityConfig.java", LineNumber: 58, Scanner: "rule:H2 数据库控制台未授权暴露",
		Title: "H2 数据库控制台未授权暴露", Category: "Configuration", CWE: "CWE-16",
	})
	if finding.Title != "H2 数据库控制台未授权暴露" {
		t.Fatalf("specific rule name collapsed to a broad label: %#v", finding)
	}
	if finding.Category != "安全配置不当" {
		t.Fatalf("specific title lost canonical taxonomy category: %#v", finding)
	}
}

func TestWeakCryptoRuleUsesConcreteChineseAlgorithmName(t *testing.T) {
	finding := normalizeSourceFindingIdentityPresentation(models.Finding{
		FilePath: "MD5.java", LineNumber: 31, Scanner: "rule:Weak cryptographic primitive",
		Title: "Weak cryptographic primitive", Category: "Cryptography", CWE: "CWE-327",
		CodeSnippet: `31 | private static final String ALGORITHM = "MD5";`,
	})
	if finding.Title != "使用 MD5 弱哈希算法" || finding.Category != "弱加密/密码学风险" {
		t.Fatalf("weak crypto rule kept an opaque generic identity: %#v", finding)
	}
}

func TestNearbyRuleAndAICryptoLocationsMergeAsOneWeakness(t *testing.T) {
	functionCode := `public byte[] calculateHash(String password) {
    MessageDigest md = MessageDigest.getInstance(ALGORITHM);
    return md.digest(password.getBytes());
}`
	input := []models.Finding{
		{FilePath: "MD5.java", LineNumber: 31, EndLine: 31, CWE: "CWE-327", Category: "弱加密/密码学风险", Title: "使用 MD5 弱哈希算法", Scanner: "rule:Weak cryptographic primitive", FunctionName: "sample", Sink: "MessageDigest.getInstance", FunctionCode: functionCode, VerificationStatus: "confirmed", Status: "confirmed"},
		{FilePath: "MD5.java", LineNumber: 34, EndLine: 34, CWE: "CWE-327", Category: "弱加密/密码学风险", Title: "MD5 密码哈希算法不安全", Scanner: "ai_llm", FunctionName: "calculateHash", Sink: "MessageDigest.getInstance", FunctionCode: functionCode, VerificationStatus: "confirmed", Status: "confirmed"},
	}
	merged := mergeSemanticScanFindings(input)
	if len(merged) != 1 {
		t.Fatalf("constant and JCA call for one MD5 weakness were not merged: %#v", merged)
	}
}

func TestRuleAndAISQLLocationsInSameFunctionMergeAsOneWeakness(t *testing.T) {
	functionCode := `public Customer find(String name) {
    String sql = "select * from customer where name = '" + name + "'";
    return jdbcTemplate.queryForObject(sql, mapper);
}`
	input := []models.Finding{
		{FilePath: "CustomerService.java", LineNumber: 59, CWE: "CWE-89", Category: "SQL 注入", Title: "SQL 注入 - 字符串拼接", Scanner: "rule:SQL 注入 - 字符串拼接", FunctionCode: functionCode},
		{FilePath: "CustomerService.java", LineNumber: 67, CWE: "CWE-89", Category: "SQL 注入", Title: "SQL 注入", Scanner: "ai_llm", FunctionCode: functionCode, VerificationStatus: "confirmed", Status: "confirmed"},
	}
	merged := mergeSemanticScanFindings(input)
	if len(merged) != 1 || merged[0].VerificationStatus != "confirmed" {
		t.Fatalf("same SQL root cause remained duplicated or lost the stronger verdict: %#v", merged)
	}
}

func TestCWE916UsesCryptographyTaxonomyInsteadOfSecretExposure(t *testing.T) {
	key, label := findingExactCWETaxonomy(models.Finding{CWE: "CWE-916", Title: "PBKDF2 口令哈希计算强度不足"})
	if key != "class:cryptography" || label != "弱加密/密码学风险" {
		t.Fatalf("CWE-916 taxonomy = %q/%q", key, label)
	}
}

func TestParseGitNameStatusPreservesRenameAndDelete(t *testing.T) {
	got := parseGitNameStatusOutput("R100\told/service.go\tnew/service.go\nD\tremoved.go\nM\tmain.go\n")
	sort.Strings(got)
	want := []string{"main.go", "new/service.go", "old/service.go", "removed.go"}
	sort.Strings(want)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestImpactedFilesAreNotFilteredByChangedLines(t *testing.T) {
	root := t.TempDir()
	changedFile := filepath.Join(root, "changed.go")
	callerFile := filepath.Join(root, "caller.go")
	if err := os.WriteFile(changedFile, []byte("package demo"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(callerFile, []byte("package demo"), 0600); err != nil {
		t.Fatal(err)
	}
	changed := map[string]map[int]bool{"changed.go": {5: true}}
	changed = markIncrementalImpactFiles(changed, root, []string{changedFile, callerFile})
	findings := []models.Finding{{FilePath: "caller.go", LineNumber: 100, Title: "affected caller"}}
	filtered := filterFindingsToChangedLines(findings, changed)
	if len(filtered) != 1 {
		t.Fatalf("impact finding was filtered out: %#v", changed)
	}
}

func TestMergeScanFindingsKeepsDistinctLocations(t *testing.T) {
	input := []models.Finding{
		{FilePath: "src/app.go", LineNumber: 10, EndLine: 10, CWE: "CWE-89", Category: "SQL injection", Title: "first", Severity: "high"},
		{FilePath: "src/app.go", LineNumber: 30, EndLine: 30, CWE: "CWE-89", Category: "SQL injection", Title: "second", Severity: "high"},
	}
	merged := mergeScanFindings(input)
	if len(merged) != 2 {
		t.Fatalf("distinct code locations were merged: %#v", merged)
	}
}

func TestMergeScanFindingsIsIndependentOfConcurrentCollectionOrder(t *testing.T) {
	input := []models.Finding{
		{
			FilePath: "src/z.go", LineNumber: 30, EndLine: 30, CWE: "CWE-89",
			Category: "SQL injection", Title: "SQL injection", Severity: "high",
			Scanner: "semgrep", Description: "z finding",
		},
		{
			FilePath: "src/a.go", LineNumber: 10, EndLine: 10, CWE: "CWE-78",
			Category: "Command injection", Title: "Command injection", Severity: "high",
			Scanner: "gosec", Description: "a finding",
		},
		{
			FilePath: "src/a.go", LineNumber: 10, EndLine: 10, CWE: "CWE-78",
			Category: "Command injection", Title: "Command injection", Severity: "high",
			Scanner: "semgrep", Description: "b finding",
		},
	}
	reversed := append([]models.Finding(nil), input...)
	for left, right := 0, len(reversed)-1; left < right; left, right = left+1, right-1 {
		reversed[left], reversed[right] = reversed[right], reversed[left]
	}

	first := mergeScanFindings(input)
	second := mergeScanFindings(reversed)
	if !reflect.DeepEqual(first, second) {
		t.Fatalf("collection order changed merged candidates:\nfirst=%#v\nsecond=%#v", first, second)
	}
}

func TestMergeScanFindingsPreservesSingleScannerProvenance(t *testing.T) {
	input := []models.Finding{{
		FilePath: "src/app.go", LineNumber: 10, EndLine: 10, CWE: "CWE-89",
		Category: "semgrep", Title: "[semgrep] sql-injection", Scanner: "semgrep",
		Severity: "high", EvidenceJSON: `{"tool":"semgrep","rule_id":"sql-injection"}`,
	}}
	merged := mergeScanFindings(input)
	if len(merged) != 1 || merged[0].Scanner != "semgrep" {
		t.Fatalf("single scanner provenance was overwritten: %#v", merged)
	}
	if got := EvidenceScannersFromJSON(merged[0].EvidenceJSON); !reflect.DeepEqual(got, []string{"semgrep"}) {
		t.Fatalf("unexpected scanner evidence: %#v (%s)", got, merged[0].EvidenceJSON)
	}
}

func TestTrivyPresentationSurvivesNormalization(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "pom.xml"), []byte("<project></project>\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	task := &models.ScanTask{Base: models.Base{ID: "scan"}, ProjectID: "project", Config: `{"output_language":"zh-CN"}`}
	finding := modelFindingFromExternalTool(task, root, sandbox.ToolScanResult{Tool: "trivy"}, sandbox.ToolFinding{
		Tool: "trivy", RuleID: "CVE-2026-1234", Title: "Original Trivy vulnerability name",
		Description: "Original Trivy description", Suggestion: "Fixed version: 2.0.0",
		FilePath: "pom.xml", LineNumber: 1, Severity: "medium", CWE: "CWE-552",
	})
	normalized := normalizeCandidateFindings(task, []models.Finding{finding})
	if len(normalized) != 1 {
		t.Fatalf("Trivy finding was lost: %#v", normalized)
	}
	got := normalized[0]
	if got.Scanner != "trivy" || !containsHan(got.Title) || !containsHan(got.Description) || !containsHan(got.Suggestion) || got.FixCode != "" {
		t.Fatalf("Trivy presentation was not localized and preserved: %#v", got)
	}
}

func TestExternalToolPresentationIsLocalizedAndSurvivesRestore(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module demo\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	task := &models.ScanTask{Base: models.Base{ID: "scan"}, ProjectID: "project", Config: `{"output_language":"zh-CN"}`}
	finding := modelFindingFromExternalTool(task, root, sandbox.ToolScanResult{
		Tool:      "osv-scanner",
		RawOutput: `{"id":"GO-2026-0001","summary":"HTTP request smuggling"}`,
	}, sandbox.ToolFinding{
		Tool: "osv-scanner", RuleID: "GO-2026-0001", AdvisoryTitle: "HTTP request smuggling",
		Message: "English advisory", FilePath: "go.mod", LineNumber: 1, Severity: "high",
		PackageName: "example.org/lib", InstalledVersion: "1.2.3", FixedVersion: "1.2.4",
	})
	if !containsHan(finding.Title) || !containsHan(finding.Description) || !containsHan(finding.Suggestion) {
		t.Fatalf("OSV presentation was not localized: %#v", finding)
	}
	original := finding
	finding.Title, finding.Description, finding.Suggestion, finding.Scanner = "English title", "English description", "English suggestion", "ai_llm"
	restored := RestoreToolFindingPresentation(finding)
	if restored.Title != original.Title || restored.Description != original.Description || restored.Suggestion != original.Suggestion || restored.Scanner != "osv-scanner" {
		t.Fatalf("localized OSV presentation was not restored: %#v", restored)
	}
}

func TestExternalToolFindingUsesLineNumberedSourceSnippetFallback(t *testing.T) {
	root := t.TempDir()
	source := strings.Join([]string{
		"package main",
		"",
		"func run(cmd string) {",
		"    exec.Command(cmd).Run()",
		"}",
	}, "\n")
	if err := os.WriteFile(filepath.Join(root, "app.go"), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	task := &models.ScanTask{Base: models.Base{ID: "scan"}, ProjectID: "project", Config: `{"output_language":"zh-CN"}`}
	finding := modelFindingFromExternalTool(task, root, sandbox.ToolScanResult{Tool: "semgrep"}, sandbox.ToolFinding{
		Tool: "semgrep", RuleID: "go-command-injection", Message: "command injection",
		FilePath: "app.go", LineNumber: 4, Severity: "high", CWE: "CWE-78",
	})
	for _, evidence := range []string{finding.CodeSnippet, finding.CodeContext, finding.DataFlow} {
		if !strings.Contains(evidence, "4 |     exec.Command(cmd).Run()") {
			t.Fatalf("line-numbered source evidence was not propagated: %#v", finding)
		}
	}
	if strings.Contains(finding.DataFlow, "Tool evidence") || !strings.Contains(finding.DataFlow, "工具证据") {
		t.Fatalf("external tool data flow was not localized: %q", finding.DataFlow)
	}
}

func TestDependencyFindingsDeduplicateInheritedMultiModuleManifests(t *testing.T) {
	task := &models.ScanTask{ProjectID: "project"}
	task.ID = "task"
	result := sandbox.ToolScanResult{Tool: "osv-scanner", Success: true}
	first := modelFindingFromExternalTool(task, t.TempDir(), result, sandbox.ToolFinding{
		Tool: "osv-scanner", FindingType: "dependency", RuleID: "CVE-2026-1234",
		AdvisoryTitle: "Denial of service", Severity: "high", FilePath: "pom.xml", LineNumber: 1,
		PackageName: "org.example:shared", InstalledVersion: "1.2.3", FixedVersion: "1.2.4",
	})
	second := modelFindingFromExternalTool(task, t.TempDir(), result, sandbox.ToolFinding{
		Tool: "osv-scanner", FindingType: "dependency", RuleID: "CVE-2026-1234",
		AdvisoryTitle: "Denial of service", Severity: "high", FilePath: "module-a/pom.xml", LineNumber: 1,
		PackageName: "org.example:shared", InstalledVersion: "1.2.3", FixedVersion: "1.2.4",
	})
	otherPackage := modelFindingFromExternalTool(task, t.TempDir(), result, sandbox.ToolFinding{
		Tool: "osv-scanner", FindingType: "dependency", RuleID: "CVE-2026-1234",
		AdvisoryTitle: "Denial of service", Severity: "high", FilePath: "module-b/pom.xml", LineNumber: 1,
		PackageName: "org.example:other", InstalledVersion: "1.2.3", FixedVersion: "1.2.4",
	})
	merged := mergeScanFindings([]models.Finding{first, second, otherPackage})
	if len(merged) != 2 {
		t.Fatalf("same component advisory across inherited manifests was not deduplicated: got=%d %#v", len(merged), merged)
	}
	for _, finding := range merged {
		packageName, version := toolDependencyIdentityFromEvidence(finding.EvidenceJSON)
		if packageName == "" || version != "1.2.3" {
			t.Fatalf("dependency identity metadata was not preserved: %#v", finding)
		}
	}
}

func TestExternalToolFindingDoesNotReadOutsideSourceRoot(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "source")
	if err := os.Mkdir(root, 0o755); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(parent, "outside.go")
	if err := os.WriteFile(outside, []byte("package secret\nconst token = \"must-not-leak\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	finding := modelFindingFromExternalTool(
		&models.ScanTask{Base: models.Base{ID: "task-1"}, ProjectID: "project-1"},
		root,
		sandbox.ToolScanResult{Tool: "gosec"},
		sandbox.ToolFinding{Tool: "gosec", RuleID: "G101", FilePath: "../outside.go", LineNumber: 2, Severity: "high"},
	)
	if strings.Contains(finding.CodeSnippet, "must-not-leak") || strings.Contains(finding.FunctionCode, "must-not-leak") || strings.Contains(finding.EvidenceJSON, "must-not-leak") {
		t.Fatalf("external tool path escaped source root: %#v", finding)
	}
}

func TestTrivyDependencyUsesExactManifestEvidenceInsteadOfFileHeader(t *testing.T) {
	root := t.TempDir()
	pom := strings.Join([]string{
		`<?xml version="1.0" encoding="UTF-8"?>`,
		`<project>`,
		`  <dependencies>`,
		`    <dependency>`,
		`      <groupId>io.minio</groupId>`,
		`      <artifactId>minio</artifactId>`,
		`      <version>8.5.7</version>`,
		`    </dependency>`,
		`  </dependencies>`,
		`</project>`,
	}, "\n")
	if err := os.WriteFile(filepath.Join(root, "pom.xml"), []byte(pom), 0o600); err != nil {
		t.Fatal(err)
	}
	snippet := strings.Join([]string{
		`   4 |     <dependency>`,
		`   5 |       <groupId>io.minio</groupId>`,
		`   6 |       <artifactId>minio</artifactId>`,
		`   7 |       <version>8.5.7</version>`,
		`   8 |     </dependency>`,
	}, "\n")
	task := &models.ScanTask{Base: models.Base{ID: "scan"}, ProjectID: "project"}
	finding := modelFindingFromExternalTool(task, root, sandbox.ToolScanResult{Tool: "trivy"}, sandbox.ToolFinding{
		Tool:             "trivy",
		RuleID:           "CVE-2025-0001",
		Title:            "io.minio/minio：minio-java 客户端 XML 标签存在值替换漏洞",
		Description:      "中文描述",
		Suggestion:       "中文修复建议",
		FilePath:         "pom.xml",
		LineNumber:       6,
		EndLine:          8,
		Severity:         "high",
		PackageName:      "io.minio/minio",
		InstalledVersion: "8.5.7",
		FixedVersion:     "8.5.8",
		CodeSnippet:      snippet,
	})
	if finding.CodeSnippet != snippet || finding.FunctionCode != snippet || finding.CodeContext != snippet {
		t.Fatalf("exact dependency evidence was not propagated: %#v", finding)
	}
	if strings.Contains(finding.FunctionCode, "<?xml") ||
		finding.LineNumber != 6 ||
		finding.EndLine != 8 ||
		finding.VulnerabilityType != "第三方依赖已知漏洞" ||
		finding.VerificationStatus != "not_required" || !FindingIsFormal(finding) {
		t.Fatalf("dependency finding fell back to the manifest header: %#v", finding)
	}
	for _, want := range []string{"pom.xml:6-8", "io.minio/minio", "8.5.7", "CVE-2025-0001"} {
		if !strings.Contains(finding.DataFlow, want) {
			t.Fatalf("dependency evidence %q does not contain %q", finding.DataFlow, want)
		}
	}
}

func TestTrivyMisconfigurationUsesConfigurationPresentationAndSkipsTaintReview(t *testing.T) {
	root := t.TempDir()
	dockerfile := "FROM eclipse-temurin:17\nMAINTAINER macro\nENTRYPOINT [\"java\", \"-jar\", \"app.jar\"]\n"
	if err := os.WriteFile(filepath.Join(root, "Dockerfile"), []byte(dockerfile), 0o600); err != nil {
		t.Fatal(err)
	}
	task := &models.ScanTask{Base: models.Base{ID: "scan"}, ProjectID: "project"}
	finding := modelFindingFromExternalTool(task, root, sandbox.ToolScanResult{Tool: "trivy"}, sandbox.ToolFinding{
		Tool: "trivy", FindingType: "misconfiguration", RuleID: "DS-0022",
		Title: "Docker No Maintainer", Description: "Deprecated MAINTAINER used",
		Suggestion: "Use LABEL instead", FilePath: "Dockerfile", LineNumber: 2, EndLine: 2,
		Severity: "high", CodeSnippet: "   2 | MAINTAINER macro",
	})
	if finding.Title != "Dockerfile 使用已弃用的 MAINTAINER 指令（DS-0022）" || finding.VulnerabilityType != "配置基线问题" {
		t.Fatalf("Trivy configuration identity is opaque: %#v", finding)
	}
	if finding.VerificationStatus != "not_required" || strings.Contains(finding.DataFlow, "输入源到危险点") {
		t.Fatalf("Trivy configuration was assigned a taint-flow contract: %#v", finding)
	}
	prepared := PrepareFindingForDetail(finding)
	if prepared.VerificationMethod != "Trivy 配置规则与命中代码行静态校验" {
		t.Fatalf("unexpected verification method: %q", prepared.VerificationMethod)
	}
	var metadata map[string]interface{}
	if err := json.Unmarshal([]byte(prepared.FindingMetadata), &metadata); err != nil {
		t.Fatal(err)
	}
	card := metadata["decision_card"].(map[string]interface{})
	if missing, ok := card["missing_evidence"].([]interface{}); ok && len(missing) > 0 {
		t.Fatalf("configuration finding reported taint evidence as missing: %#v", missing)
	}
}

func TestPrepareHistoricalDS0022RepairsOpaqueStoredPresentation(t *testing.T) {
	finding := models.Finding{
		FilePath: "document/sh/Dockerfile", LineNumber: 10, EndLine: 10,
		Scanner: "trivy", Category: "trivy", Severity: "high", Status: "open",
		Title: "存在已知安全漏洞（DS-0022）", Description: "通用漏洞描述", Suggestion: "通用修复建议",
		CodeSnippet: "   10 | MAINTAINER macro", VerificationStatus: "needs_review",
		VerificationReason: "Analyzer 未返回该候选项，或返回了无法使用的验证结果。",
		EvidenceJSON:       restoredToolEvidenceJSON("trivy", "DS-0022", "存在已知安全漏洞（DS-0022）", "通用漏洞描述", "通用修复建议"),
	}
	got := PrepareFindingForDetail(finding)
	if got.Title != "Dockerfile 使用已弃用的 MAINTAINER 指令（DS-0022）" || got.VerificationStatus != "not_required" {
		t.Fatalf("historical DS-0022 was not repaired at read time: %#v", got)
	}
	if !strings.Contains(got.Suggestion, `LABEL org.opencontainers.image.authors="macro"`) {
		t.Fatalf("historical DS-0022 still lacks an actionable fix: %q", got.Suggestion)
	}
}

func TestMergeScanFindingsKeepsDistinctTrivyRulesWithSameCWE(t *testing.T) {
	makeFinding := func(ruleID, title string) models.Finding {
		return models.Finding{
			FilePath: "pom.xml", LineNumber: 1, EndLine: 1, CWE: "CWE-552", Category: "trivy",
			Title: title, Scanner: "trivy", Description: title + " description", Severity: "medium",
			EvidenceJSON: restoredToolEvidenceJSON("trivy", ruleID, title, title+" description", ""),
		}
	}
	merged := mergeScanFindings([]models.Finding{
		makeFinding("CVE-2026-1001", "First Trivy vulnerability"),
		makeFinding("CVE-2026-1002", "Second Trivy vulnerability"),
	})
	if len(merged) != 2 {
		t.Fatalf("distinct Trivy vulnerabilities were grouped by CWE: %#v", merged)
	}
	for _, finding := range merged {
		if finding.Scanner != "trivy" || finding.Title == "CWE-552" || finding.Title == "安全漏洞" {
			t.Fatalf("Trivy identity was replaced: %#v", finding)
		}
	}
}

func TestTrivyDependencyEvidenceUsesOriginalAdvisoryID(t *testing.T) {
	finding := models.Finding{
		FilePath: "pom.xml", LineNumber: 1, EndLine: 1, CWE: "CWE-552", Category: "trivy",
		Title: "Original Trivy vulnerability name", Scanner: "trivy", Description: "Original Trivy description",
		Severity: "medium", Confidence: 0.8,
		EvidenceJSON: restoredToolEvidenceJSON("trivy", "CVE-2026-1234", "Original Trivy vulnerability name", "Original Trivy description", "Fixed version: 2.0.0"),
	}
	decision := evaluateFindingEvidenceContract(finding)
	if decision.Action != "pass" {
		t.Fatalf("Trivy advisory and manifest evidence was not recognized: %#v", decision)
	}
	if grade := evidenceGradeForFinding(finding); grade != "B" {
		t.Fatalf("stable Trivy evidence received grade %s, want B", grade)
	}
}

func TestEvidenceBreakdownRetainsTrivyPresentation(t *testing.T) {
	finding := models.Finding{
		FilePath: "pom.xml", LineNumber: 1, CWE: "CWE-552", Category: "trivy", Scanner: "trivy",
		Title: "Original title", Description: "Original description", Suggestion: "Fixed version: 2.0.0",
		EvidenceJSON: restoredToolEvidenceJSON("trivy", "CVE-2026-1234", "Original title", "Original description", "Fixed version: 2.0.0"),
	}
	finding.EvidenceJSON = buildFindingEvidenceBreakdownJSON(nil, nil, finding)
	finding.Title, finding.Description, finding.Suggestion, finding.Scanner = "CWE-552", "generic description", "generic suggestion", "ai_llm"
	restored := RestoreToolFindingPresentation(finding)
	if restored.Title != "Original title" || restored.Description != "Original description" || restored.Suggestion != "Fixed version: 2.0.0" || restored.Scanner != "trivy" {
		t.Fatalf("evidence breakdown lost immutable Trivy presentation: %#v (%s)", restored, restored.EvidenceJSON)
	}
}

func TestMergeScanFindingsPersistsMultipleScannerProvenance(t *testing.T) {
	input := []models.Finding{
		{FilePath: "src/app.go", LineNumber: 10, EndLine: 10, CWE: "CWE-89", Category: "SQL injection", Title: "semgrep", Scanner: "semgrep", Severity: "high", EvidenceJSON: `{"tool":"semgrep"}`},
		{FilePath: "src/app.go", LineNumber: 10, EndLine: 10, CWE: "CWE-89", Category: "SQL injection", Title: "AI", Scanner: "ai_llm", Severity: "high", EvidenceJSON: `{"scanner":"ai_llm"}`},
	}
	merged := mergeScanFindings(input)
	if len(merged) != 1 || merged[0].Scanner != "verified_merged" {
		t.Fatalf("multiple scanners were not marked as merged: %#v", merged)
	}
	want := []string{"ai_llm", "semgrep"}
	if got := EvidenceScannersFromJSON(merged[0].EvidenceJSON); !reflect.DeepEqual(got, want) {
		t.Fatalf("scanner provenance was not persisted: got %#v want %#v (%s)", got, want, merged[0].EvidenceJSON)
	}
}

func TestScanPriorityQueueOrdersHighPriorityFirst(t *testing.T) {
	q := scanPriorityQueue{}
	heap.Init(&q)
	now := time.Now()
	heap.Push(&q, &scanQueueItem{taskID: "low", priority: 1, createdAt: now})
	heap.Push(&q, &scanQueueItem{taskID: "high", priority: 9, createdAt: now.Add(time.Second)})
	if item := heap.Pop(&q).(*scanQueueItem); item.taskID != "high" {
		t.Fatalf("popped %s first", item.taskID)
	}
}

func TestAgentTimeoutUsesEffectiveRequestTimeoutAndBatchCount(t *testing.T) {
	const scannerBatches = 33
	const reviewFindings = 20
	// Six workers are split into five Scanner workers and one Analyzer worker.
	// max(ceil(33/5), ceil(20/1)) + ceil(20/6) + 10 = 34 waves,
	// with two-times retry/split headroom.
	want := 600 * 34 * 2
	if got := agentTimeoutSeconds(600, scannerBatches, reviewFindings, 6); got != want {
		t.Fatalf("agent timeout = %d, want %d", got, want)
	}
	if got := agentTimeoutSeconds(30, 1, 0, 6); got != 30*60 {
		t.Fatalf("minimum agent timeout = %d, want %d", got, 30*60)
	}
	const productionBatches = 1036
	productionWant := 120 * (max((productionBatches+4)/5, 300) + (40+5)/6 + 10) * 2
	if got := agentTimeoutSeconds(120, productionBatches, 300, 6); got != productionWant || got <= 2*60*60 {
		t.Fatalf("large-scan timeout = %d, want %d and greater than the old two-hour cap", got, productionWant)
	}
}

func TestScannerExactResponseReuseIsDisabledForStabilityScans(t *testing.T) {
	if scannerResponseReuseEnabled("stability") {
		t.Fatal("stability scans must always execute live Scanner requests")
	}
	for _, mode := range []string{"production_full", "production_incremental", "auto", ""} {
		if !scannerResponseReuseEnabled(mode) {
			t.Fatalf("production execution mode %q unexpectedly disabled exact Scanner reuse", mode)
		}
	}
}

func TestScannerTextTruncationKeepsUTF8Valid(t *testing.T) {
	value := strings.Repeat("界", 221)
	for name, got := range map[string]string{
		"audit_info": truncateAuditInfoText(value, 220),
		"sink":       truncateSinkEvidence(value),
		"code_sag":   firstCodeLine(value),
	} {
		if !utf8.ValidString(got) {
			t.Fatalf("%s truncation produced invalid UTF-8: %q", name, got)
		}
		if !strings.HasPrefix(got, strings.Repeat("界", 220)) {
			t.Fatalf("%s truncation cut at the wrong rune boundary", name)
		}
	}
}

func TestSelectAIAgentFindingsPrioritizesHighRiskAndPreservesDeferred(t *testing.T) {
	findings := []models.Finding{
		{FilePath: "low.go", Severity: "low", Scanner: "rule", VerificationStatus: "unverified"},
		{FilePath: "critical.go", Severity: "critical", Scanner: "sink_discovery", VerificationStatus: "unverified"},
		{FilePath: "medium.go", Severity: "medium", Scanner: "rule", VerificationStatus: "unverified"},
	}
	selected, deferred := selectAIAgentFindings(findings, 1)
	if len(selected) != 1 || selected[0].FilePath != "critical.go" {
		t.Fatalf("wrong finding selected: %#v", selected)
	}
	if len(deferred) != 2 || deferred[0].VerificationStatus != "needs_review" || deferred[0].VerificationReason == "" {
		t.Fatalf("deferred findings were not preserved for review: %#v", deferred)
	}
	for _, finding := range deferred {
		if !containsAnyString(parseFindingStringList(finding.MissingEvidence), "analyzer_budget_deferred") {
			t.Fatalf("unreviewed candidate lost its machine-validation marker: %#v", finding)
		}
		if got := ClassifyManualReviewCandidate(finding); got.Eligible || got.Category != "review_capacity_required" {
			t.Fatalf("unreviewed candidate entered the human vulnerability queue: %#v", got)
		}
		if (findingEvidencePolicy{AutoRejectUnproven: true}).autoRejectUnprovenForFinding(finding) {
			t.Fatal("unreviewed candidate was eligible for automatic rejection")
		}
	}
}

func TestSelectAIAgentFindingsAlwaysIncludesStaticToolVerification(t *testing.T) {
	findings := []models.Finding{
		{FilePath: "critical.go", Severity: "critical", Scanner: "sink_discovery", VerificationStatus: "unverified"},
		{FilePath: "semgrep.go", Severity: "low", Scanner: "semgrep", VerificationStatus: "unverified"},
		{FilePath: "bandit.py", Severity: "low", Scanner: "bandit", VerificationStatus: "unverified"},
		{
			FilePath: "merged.go", Severity: "low", Scanner: "verified_merged", VerificationStatus: "unverified",
			EvidenceJSON: `{"evidence_scanners":["gosec","rule"]}`,
		},
		{FilePath: "ordinary.go", Severity: "low", Scanner: "rule", VerificationStatus: "unverified"},
	}
	selected, deferred := selectAIAgentFindings(findings, 1)
	if len(selected) != 4 {
		t.Fatalf("mandatory static-tool findings did not bypass the ordinary limit: %#v", selected)
	}
	selectedPaths := map[string]bool{}
	for _, finding := range selected {
		selectedPaths[finding.FilePath] = true
	}
	for _, required := range []string{"semgrep.go", "bandit.py", "merged.go", "critical.go"} {
		if !selectedPaths[required] {
			t.Fatalf("required LLM verification finding %s was omitted: %#v", required, selected)
		}
	}
	if len(deferred) != 1 || deferred[0].FilePath != "ordinary.go" {
		t.Fatalf("ordinary finding budget was not applied independently: %#v", deferred)
	}
}

func TestSelectAIAgentFindingsDoesNotChargeDeterministicEvidenceToLLMBudget(t *testing.T) {
	findings := []models.Finding{
		{
			FilePath: "pom.xml", Severity: "critical", Scanner: "trivy", CVE: "CVE-2026-1000",
			EvidenceJSON: `{"tool":"trivy","finding_type":"dependency","rule_id":"CVE-2026-1000"}`,
		},
		{
			FilePath: "Dockerfile", Severity: "high", Scanner: "trivy",
			EvidenceJSON: `{"tool":"trivy","finding_type":"misconfiguration","rule_id":"DS-0022"}`,
		},
		{
			FilePath: "package-lock.json", Severity: "low", Scanner: "trivy",
			EvidenceJSON: `{"tool":"trivy","finding_type":"license","rule_id":"MIT"}`,
		},
		{
			FilePath: "config.yml", LineNumber: 8, Severity: "high", Scanner: "gitleaks", CodeSnippet: `apiKey: "real-secret-value"`,
			EvidenceJSON: `{"tool":"gitleaks","finding_type":"secret","rule_id":"generic-api-key","secret_proof":true}`,
		},
		{FilePath: "critical.go", Severity: "critical", Scanner: "sink_discovery"},
		{FilePath: "ordinary.go", Severity: "low", Scanner: "rule"},
	}

	selected, deferred := selectAIAgentFindings(findings, 1)
	selectedPaths := map[string]bool{}
	for _, finding := range selected {
		selectedPaths[finding.FilePath] = true
	}
	for _, expected := range []string{"pom.xml", "Dockerfile", "package-lock.json", "config.yml", "critical.go"} {
		if !selectedPaths[expected] {
			t.Fatalf("deterministic bypass or real LLM candidate %s was omitted: %#v", expected, selected)
		}
	}
	if len(selected) != 5 || len(deferred) != 1 || deferred[0].FilePath != "ordinary.go" {
		t.Fatalf("deterministic evidence consumed the LLM budget: selected=%#v deferred=%#v", selected, deferred)
	}
	selectedReviewable, totalReviewable := aiAgentReviewCoverage(selected, deferred)
	if selectedReviewable != 1 || totalReviewable != 2 {
		t.Fatalf("wrong user-visible AI review coverage: selected=%d total=%d", selectedReviewable, totalReviewable)
	}
}

func TestSelectAIAgentFindingsOrderIsIndependentOfScannerTraversal(t *testing.T) {
	left := []models.Finding{
		{FilePath: "z.go", LineNumber: 20, Severity: "high", Scanner: "rule", Title: "Z"},
		{FilePath: "a.go", LineNumber: 10, Severity: "high", Scanner: "rule", Title: "A"},
		{FilePath: "m.go", LineNumber: 15, Severity: "medium", Scanner: "semgrep", Title: "M"},
	}
	right := []models.Finding{left[2], left[0], left[1]}

	leftSelected, leftDeferred := selectAIAgentFindings(left, 1)
	rightSelected, rightDeferred := selectAIAgentFindings(right, 1)
	paths := func(findings []models.Finding) []string {
		result := make([]string, 0, len(findings))
		for _, finding := range findings {
			result = append(result, finding.FilePath)
		}
		return result
	}
	if !reflect.DeepEqual(paths(leftSelected), paths(rightSelected)) ||
		!reflect.DeepEqual(paths(leftDeferred), paths(rightDeferred)) {
		t.Fatalf("AI finding selection depends on scanner traversal: left=%v/%v right=%v/%v",
			paths(leftSelected), paths(leftDeferred), paths(rightSelected), paths(rightDeferred))
	}
}

func TestCompactAgentCheckpointSnapshotBoundsVerboseFindings(t *testing.T) {
	huge := strings.Repeat("func vulnerable() { dangerous(input) }\n", 1500)
	snapshot := make([]ai.FindingInput, 100)
	for i := range snapshot {
		snapshot[i] = ai.FindingInput{
			FilePath:           fmt.Sprintf("src/handler-%03d.go", i),
			LineNumber:         i + 1,
			Severity:           "high",
			Category:           "command injection",
			Title:              "Command injection",
			Description:        huge,
			CodeSnippet:        huge,
			CodeContext:        huge,
			FunctionCode:       huge,
			FixCode:            huge,
			POCCode:            huge,
			VerificationStatus: "needs_review",
		}
	}

	compact := compactAgentCheckpointSnapshot(snapshot)
	if len(compact) != len(snapshot) {
		t.Fatalf("checkpoint compaction dropped findings: got %d, want %d", len(compact), len(snapshot))
	}
	const perFindingBudget = 1200
	for i := range compact {
		raw, err := json.Marshal(compact[i])
		if err != nil {
			t.Fatal(err)
		}
		if tokens := ai.EstimateTextTokens(string(raw)); tokens > perFindingBudget {
			t.Fatalf("checkpoint finding %d exceeds budget: got %d, want <= %d", i, tokens, perFindingBudget)
		}
		if compact[i].FilePath != snapshot[i].FilePath || compact[i].LineNumber != snapshot[i].LineNumber {
			t.Fatalf("checkpoint finding %d lost identity/location: %#v", i, compact[i])
		}
	}
}

func TestLimitAIAgentFileInputsRoundRobinsLargeFiles(t *testing.T) {
	inputs := []string{
		"File: a.go (part 1, lines 1-10)\n```go\na\n```",
		"File: a.go (part 2, lines 9-20)\n```go\na\n```",
		"File: b.go (part 1, lines 1-10)\n```go\nb\n```",
		"File: b.go (part 2, lines 9-20)\n```go\nb\n```",
	}
	got := limitAIAgentFileInputs(inputs, 2)
	if len(got) != 2 || !strings.Contains(got[0], "a.go (part 1") || !strings.Contains(got[1], "b.go (part 1") {
		t.Fatalf("file input limit was monopolized by one file: %#v", got)
	}
}

func TestScheduleAllAIAgentFileInputsContinuesPastWindow(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"a.go", "b.go"} {
		if err := os.WriteFile(filepath.Join(root, name), []byte("package demo\nfunc first() {}\nfunc second() {}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	inputs := []string{
		"File: a.go (part 1, lines 1-10)\n```go\na1\n```",
		"File: a.go (part 2, lines 9-20)\n```go\na2\n```",
		"File: b.go (part 1, lines 1-10)\n```go\nb1\n```",
		"File: b.go (part 2, lines 9-20)\n```go\nb2\n```",
	}
	got := scheduleAllAIAgentFileInputs(inputs, 2)
	if len(got) != len(inputs) {
		t.Fatalf("scheduling window dropped source chunks: got %d, want %d", len(got), len(inputs))
	}
	if !strings.Contains(got[0], "a.go (part 1") || !strings.Contains(got[1], "b.go (part 1") {
		t.Fatalf("initial scheduling window did not retain broad file coverage: %#v", got)
	}
	wantCounts := make(map[string]int, len(inputs))
	gotCounts := make(map[string]int, len(got))
	for _, input := range inputs {
		wantCounts[input]++
	}
	for _, input := range got {
		gotCounts[input]++
	}
	if !reflect.DeepEqual(gotCounts, wantCounts) {
		t.Fatalf("scheduled inputs changed the complete source set: got %#v, want %#v", gotCounts, wantCounts)
	}
	report := aiAgentAuditableInputCoverageReport(root, []string{
		filepath.Join(root, "a.go"), filepath.Join(root, "b.go"),
	}, inputs, got, aiAgentInputBuildReport{})
	if !report.Complete || len(report.UncoveredFiles) != 0 || report.SkipReasonCounts["input_limit"] != 0 {
		t.Fatalf("scheduling window was incorrectly reported as a source coverage limit: %#v", report)
	}
}

func TestCompleteAIAgentSourceSelectionDoesNotApplySchedulingWindow(t *testing.T) {
	root := t.TempDir()
	files := make([]string, 0, 4)
	for index := 0; index < 4; index++ {
		files = append(files, filepath.Join(root, fmt.Sprintf("module-%d", index), "routes", "web.php"))
	}
	selected := prioritizeAIAgentSourceFiles(root, files, nil, 0)
	if len(selected) != len(files) {
		t.Fatalf("complete AI source selection dropped files: got %d, want %d", len(selected), len(files))
	}
}

func TestSourceTreeFingerprintIsOrderIndependentAndContentSensitive(t *testing.T) {
	root := t.TempDir()
	firstPath := filepath.Join(root, "a.go")
	secondPath := filepath.Join(root, "b.go")
	if err := os.WriteFile(firstPath, []byte("package demo\nconst A = 1\n"), 0o600); err != nil {
		t.Fatalf("write first source file: %v", err)
	}
	if err := os.WriteFile(secondPath, []byte("package demo\nconst B = 2\n"), 0o600); err != nil {
		t.Fatalf("write second source file: %v", err)
	}

	first, err := sourceTreeFingerprint(root, []string{firstPath, secondPath})
	if err != nil {
		t.Fatalf("fingerprint source tree: %v", err)
	}
	reordered, err := sourceTreeFingerprint(root, []string{secondPath, firstPath})
	if err != nil {
		t.Fatalf("fingerprint reordered source tree: %v", err)
	}
	if first != reordered {
		t.Fatalf("fingerprint depends on file traversal order: %q != %q", first, reordered)
	}

	if err := os.WriteFile(secondPath, []byte("package demo\nconst B = 3\n"), 0o600); err != nil {
		t.Fatalf("update second source file: %v", err)
	}
	changed, err := sourceTreeFingerprint(root, []string{firstPath, secondPath})
	if err != nil {
		t.Fatalf("fingerprint changed source tree: %v", err)
	}
	if changed == first {
		t.Fatal("fingerprint did not change after source content changed")
	}
}

func TestPrioritizeAIAgentSourceFilesKeepsModuleCoverageWhenLimited(t *testing.T) {
	root := t.TempDir()
	files := make([]string, 0, 12)
	for module := 0; module < 3; module++ {
		for index := 0; index < 4; index++ {
			files = append(files, filepath.Join(root, fmt.Sprintf("module-%d", module), "src", fmt.Sprintf("Service%d.java", index)))
		}
	}
	selected := prioritizeAIAgentSourceFiles(root, files, nil, 3)
	modules := make(map[string]bool)
	for _, filePath := range selected {
		modules[logicModuleForPath(relativeDisplayPath(root, filePath))] = true
	}
	if len(selected) != 3 || len(modules) != 3 {
		t.Fatalf("limited AI source selection lost module coverage: selected=%#v modules=%#v", selected, modules)
	}
}

func TestAIAgentAuditableCoverageIgnoresNonSourceManifestPaths(t *testing.T) {
	root := t.TempDir()
	appPath := filepath.Join(root, "src", "app.go")
	manifestPath := filepath.Join(root, "package-lock.json")
	if err := os.MkdirAll(filepath.Dir(appPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(appPath, []byte("package app\nfunc run() {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manifestPath, []byte(`{"lockfileVersion":3}`), 0o600); err != nil {
		t.Fatal(err)
	}
	appInput := "File: src/app.go\n```go\nLine 1 | package app\n```"
	manifestInput := "File: package-lock.json\n```json\nLine 1 | {}\n```"
	selectedFiles, totalFiles, selectedChunks, totalChunks := aiAgentAuditableInputCoverage(
		root, []string{appPath, manifestPath}, []string{appInput, manifestInput}, []string{appInput},
	)
	if selectedFiles != 1 || totalFiles != 1 || selectedChunks != 1 || totalChunks != 1 {
		t.Fatalf("non-source manifest made source coverage incomplete: files=%d/%d chunks=%d/%d", selectedFiles, totalFiles, selectedChunks, totalChunks)
	}
}

func TestAIAgentAuditableCoverageDetectsOmittedSourceChunk(t *testing.T) {
	root := t.TempDir()
	appPath := filepath.Join(root, "app.go")
	if err := os.WriteFile(appPath, []byte("package app\nfunc first() {}\nfunc second() {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	first := "File: app.go (part 1, lines 1-2)\n```go\nLine 1 | package app\n```"
	second := "File: app.go (part 2, lines 2-3)\n```go\nLine 3 | func second() {}\n```"
	selectedFiles, totalFiles, selectedChunks, totalChunks := aiAgentAuditableInputCoverage(
		root, []string{appPath}, []string{first, second}, []string{first},
	)
	if selectedFiles != 0 || totalFiles != 1 || selectedChunks != 1 || totalChunks != 2 {
		t.Fatalf("omitted source chunk was not reflected in coverage: files=%d/%d chunks=%d/%d", selectedFiles, totalFiles, selectedChunks, totalChunks)
	}
}

func TestAIAgentAuditableCoverageTreatsEmptySourceAsCoveredNoOp(t *testing.T) {
	root := t.TempDir()
	appPath := filepath.Join(root, "app.go")
	emptyPath := filepath.Join(root, "empty.go")
	if err := os.WriteFile(appPath, []byte("package app\nfunc run() {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(emptyPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	inputs, buildReport := buildAgentFileInputsWithReport(root, []string{appPath, emptyPath}, 800)
	report := aiAgentAuditableInputCoverageReport(root, []string{appPath, emptyPath}, inputs, inputs, buildReport)
	if !report.Complete || report.SelectedFiles != 2 || report.TotalFiles != 2 || report.EmptyFiles != 1 || len(report.UncoveredFiles) != 0 {
		t.Fatalf("empty source disabled complete coverage: %#v", report)
	}
}

func TestAIAgentInputChunksSourceLargerThanGeneralFileLimit(t *testing.T) {
	root := t.TempDir()
	largePath := filepath.Join(root, "large.go")
	content := strings.Repeat("func check(input string) { println(input) }\n", 7000)
	if len(content) <= maxFileSizeBytes() {
		t.Fatalf("test source size %d did not exceed general limit %d", len(content), maxFileSizeBytes())
	}
	if err := os.WriteFile(largePath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	inputs, buildReport := buildAgentFileInputsWithReport(root, []string{largePath}, 1200)
	if len(inputs) < 2 || buildReport.SkipReasons[normalizedAIAgentPath("large.go")] != "" {
		t.Fatalf("large source was skipped instead of token chunked: inputs=%d report=%#v", len(inputs), buildReport)
	}
	report := aiAgentAuditableInputCoverageReport(root, []string{largePath}, inputs, inputs, buildReport)
	if !report.Complete || report.SelectedFiles != 1 || report.TotalFiles != 1 {
		t.Fatalf("chunked large source did not receive complete coverage: %#v", report)
	}
}

func TestTrivyFindingTypeSurvivesAgentRoundTripAndLicenseIsDeterministic(t *testing.T) {
	evidence := restoredToolEvidenceJSONWithType("trivy", "license", "license:MIT", "存在跨站脚本漏洞", "license detail", "review policy")
	if got := ToolFindingTypeFromEvidence(evidence); got != "license" {
		t.Fatalf("restored tool finding type = %q, want license; evidence=%s", got, evidence)
	}
	finding := RestoreToolFindingPresentation(models.Finding{
		FilePath: "package-lock.json", LineNumber: 1, Scanner: "trivy", Status: "open",
		VerificationStatus: "needs_review", EvidenceJSON: evidence,
	})
	if findingLooksDependencyIssue(finding, findingEvidenceText(finding)) {
		t.Fatalf("explicit Trivy license result was misclassified as a dependency vulnerability: %#v", finding)
	}
	if finding.VerificationStatus != "not_required" || !FindingIsFormal(finding) {
		t.Fatalf("deterministic Trivy license result remained in manual review: %#v", finding)
	}
	if finding.Title != "MIT 许可证合规项" || finding.Category != "许可证合规项" || finding.VulnerabilityType != "许可证合规项" {
		t.Fatalf("persisted license presentation was not repaired: %#v", finding)
	}
	if decision := evaluateFindingEvidenceContractWithPolicy(finding, findingEvidencePolicy{AutoRejectUnproven: true}); decision.Action != "pass" {
		t.Fatalf("deterministic license record entered the taint-flow evidence contract: %#v", decision)
	}
}

func TestDedicatedSecretScannerRuleAloneIsNotFormal(t *testing.T) {
	evidence := restoredToolEvidenceJSONWithType("gitleaks", "secret", "generic-api-key", "硬编码 API 密钥", "detail", "rotate secret")
	finding := RestoreToolFindingPresentation(models.Finding{
		FilePath: "config/application.yml", LineNumber: 12, Scanner: "gitleaks", Status: "open",
		CodeSnippet: `apiKey: "test-secret-value"`, VerificationStatus: "needs_review", EvidenceJSON: evidence,
	})
	if finding.VerificationStatus == "not_required" || FindingIsFormal(finding) {
		t.Fatalf("unattested detector label became a formal secret finding: %#v", finding)
	}
}
