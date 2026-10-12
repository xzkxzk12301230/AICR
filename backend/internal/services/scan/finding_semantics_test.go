package scan

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
)

func TestPrepareFindingForDetailBuildsStructuredAuditRecord(t *testing.T) {
	finding := models.Finding{
		FilePath: "src/user.go", LineNumber: 42, EndLine: 44,
		Category: "SQL injection", Title: "Untrusted query parameter reaches db.Query",
		Severity: "high", Scanner: "ai_llm", Confidence: 0.91,
		Description: "The id parameter is concatenated into a SQL query.",
		CodeSnippet: `id := req.Query("id")`,
		FunctionCode: `func getUser(req Request) {
	id := req.Query("id")
	db.Query("SELECT * FROM users WHERE id=" + id)
}`,
		VerificationStatus: "confirmed",
		VerificationReason: "The source-to-sink path is reachable and has no parameterization.",
		EvidenceGrade:      "A",
		ChainNodes: `[
			{"role":"source","name":"id","file_path":"src/user.go","line":42,"evidence":"id := req.Query(\"id\")"},
			{"role":"sink","name":"db.Query","file_path":"src/user.go","line":44,"evidence":"db.Query(query)"}
		]`,
	}

	got := PrepareFindingForDetail(finding)
	if got.VulnerabilityType != "SQL 注入" || got.FunctionName != "getUser" {
		t.Fatalf("identity fields were not derived: %#v", got)
	}
	if got.Source == "" || got.Sink != "db.Query" || got.SourceVariable != "id" {
		t.Fatalf("source/sink fields were not derived: source=%q sink=%q variable=%q", got.Source, got.Sink, got.SourceVariable)
	}
	if !got.IsVerified || got.VerifiedAt == nil || len(got.Fingerprint) != 16 {
		t.Fatalf("verification or fingerprint missing: verified=%v at=%v fingerprint=%q", got.IsVerified, got.VerifiedAt, got.Fingerprint)
	}

	var metadata map[string]interface{}
	if err := json.Unmarshal([]byte(got.FindingMetadata), &metadata); err != nil {
		t.Fatal(err)
	}
	card, ok := metadata["decision_card"].(map[string]interface{})
	if !ok || card["status"] != "verified" || card["fingerprint"] != got.Fingerprint {
		t.Fatalf("decision card missing or incorrect: %#v", metadata["decision_card"])
	}

	var verification map[string]interface{}
	if err := json.Unmarshal([]byte(got.VerificationResult), &verification); err != nil {
		t.Fatal(err)
	}
	if verification["status"] != "confirmed" || verification["is_verified"] != true {
		t.Fatalf("structured verification result missing: %#v", verification)
	}
}

func TestMergeScanFindingsMergesSemanticDuplicatesAndKeepsLocations(t *testing.T) {
	functionCode := `func loadUser(id string) { db.Query("SELECT * FROM users WHERE id=" + id) }`
	findings := []models.Finding{
		{
			FilePath: "src/user.go", LineNumber: 40, EndLine: 40, Category: "SQL injection", CWE: "CWE-89",
			Title: "SQL injection", FunctionCode: functionCode, CodeSnippet: `db.Query(query)`, Scanner: "semgrep",
		},
		{
			FilePath: "src/user.go", LineNumber: 41, EndLine: 41, Category: "SQL injection", CWE: "CWE-89",
			Title: "Untrusted SQL query", FunctionCode: functionCode, CodeSnippet: `db.Query(query)`, Scanner: "ai_llm",
		},
	}

	merged := mergeScanFindings(findings)
	if len(merged) != 1 {
		t.Fatalf("semantic duplicates were not merged: %#v", merged)
	}
	var metadata map[string]interface{}
	if err := json.Unmarshal([]byte(merged[0].FindingMetadata), &metadata); err != nil {
		t.Fatal(err)
	}
	locations, ok := metadata["merged_locations"].([]interface{})
	if !ok || len(locations) != 2 {
		t.Fatalf("merged locations were not retained: %#v", metadata)
	}
}

func TestMergeScanFindingsKeepsDistinctOccurrencesInSameFunction(t *testing.T) {
	functionCode := `func render(input string) { first(input); second(input) }`
	findings := []models.Finding{
		{FilePath: "src/view.go", LineNumber: 10, Category: "XSS", CWE: "CWE-79", FunctionCode: functionCode, CodeSnippet: `first(input)`},
		{FilePath: "src/view.go", LineNumber: 25, Category: "XSS", CWE: "CWE-79", FunctionCode: functionCode, CodeSnippet: `second(input)`},
	}
	if merged := mergeScanFindings(findings); len(merged) != 2 {
		t.Fatalf("distinct occurrences were merged: %#v", merged)
	}
}

func TestFindingIsReportableOnlyIncludesFormalFindings(t *testing.T) {
	cases := []struct {
		name    string
		finding models.Finding
		want    bool
	}{
		{name: "new candidate", finding: models.Finding{Status: "open", VerificationStatus: "unverified"}, want: false},
		{name: "verified", finding: models.Finding{Status: "confirmed", VerificationStatus: "confirmed"}, want: true},
		{name: "review candidate", finding: models.Finding{Status: "open", VerificationStatus: "needs_review"}, want: false},
		{name: "stable trivy configuration", finding: models.Finding{
			Status: "open", VerificationStatus: "not_required", Scanner: "trivy", FilePath: "Dockerfile", LineNumber: 10,
			CodeSnippet: `10 | MAINTAINER macro`, EvidenceJSON: `{"tool":"trivy","finding_type":"misconfiguration","rule_id":"DS-0022"}`,
		}, want: true},
		{name: "invalid not-required candidate", finding: models.Finding{Status: "open", VerificationStatus: "not_required", Scanner: "ai_llm"}, want: false},
		{name: "rejected", finding: models.Finding{Status: "false_positive", VerificationStatus: "rejected"}, want: false},
		{name: "suppressed", finding: models.Finding{Status: "ignored"}, want: false},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			if got := findingIsReportable(test.finding); got != test.want {
				t.Fatalf("findingIsReportable() = %v, want %v", got, test.want)
			}
		})
	}
}

func TestLearningDecisionIsIncludedInDecisionCard(t *testing.T) {
	finding := models.Finding{
		FilePath: "src/app.go", LineNumber: 8, Category: "XSS", Title: "XSS",
		Status: "open", VerificationStatus: "needs_review",
	}
	finding = ApplyFindingLearningDecisionMetadata(finding, "needs_review", scanLearningSignal{
		Signature:  "class:xss|loc:src/app.go:8",
		Source:     "benchmark",
		FilePath:   "src/app.go",
		LineNumber: 8,
	})
	finding = PrepareFindingForDetail(finding)
	var metadata map[string]interface{}
	if err := json.Unmarshal([]byte(finding.FindingMetadata), &metadata); err != nil {
		t.Fatal(err)
	}
	card := metadata["decision_card"].(map[string]interface{})
	learning, ok := card["learning_decision"].(map[string]interface{})
	if !ok || learning["verdict"] != "needs_review" || learning["source"] != "benchmark" {
		t.Fatalf("learning decision missing from decision card: %#v", card)
	}
}

func TestPrepareFindingForDetailRepairsHistoricalSecurityIdentity(t *testing.T) {
	finding := models.Finding{
		FilePath: "src/UmsRoleServiceImpl.java", LineNumber: 89, EndLine: 91,
		Title: "Security", Category: "Security", VulnerabilityType: "Security", CWE: "CWE-462",
		Scanner: "ai_llm", Sink: "Security", Source: "Security", SourceVariable: "Security",
		FunctionCode: `public int allocMenu(Long roleId, List<Long> menuIds) {
	return roleMenuRelationDao.insertList(roleId, menuIds);
}`,
		ChainNodes: `[{"role":"sink","name":"Security","file_path":"src/UmsRoleServiceImpl.java","line":90,"evidence":"Security"}]`,
	}

	got := PrepareFindingForDetail(finding)
	if got.Title != "关联列表重复键风险" || got.Category != got.Title || got.VulnerabilityType != got.Title {
		t.Fatalf("historical generic identity was not repaired: %#v", got)
	}
	if got.Sink != "" || got.Source != "" || got.SourceVariable != "" {
		t.Fatalf("historical generic endpoints were retained: %#v", got)
	}
	if got.FunctionName != "allocMenu" {
		t.Fatalf("real function name was not inferred: %#v", got)
	}
	if !strings.Contains(got.Description, "重复") || !strings.Contains(got.Suggestion, "去重") || !strings.Contains(got.Suggestion, "唯一约束") {
		t.Fatalf("CWE-462 explanation or remediation is not actionable: %#v", got)
	}
}

func TestPrepareFindingForDetailCanonicalizesHistoricalAIActionTitle(t *testing.T) {
	finding := models.Finding{
		FilePath: "src/UserService.java", LineNumber: 42,
		Title: "修复授权", Category: "修复授权", VulnerabilityType: "修复授权",
		Scanner: "AICR Security Scanner", Status: "open", VerificationStatus: "needs_review",
		Description: "资源查询前缺少权限校验，普通用户可能读取其他用户的数据。",
	}

	got := PrepareFindingForDetail(finding)
	if got.Title != "访问控制缺陷" || got.Category != got.Title || got.VulnerabilityType != got.Title {
		t.Fatalf("historical AI action title was not canonicalized: %#v", got)
	}
}

func TestPrepareFindingForDetailCanonicalizesAllAICRScannerVariants(t *testing.T) {
	for _, scanner := range []string{"AICR-SW-1.0", "AICR-Scanner", "AICR-Scan-Audit"} {
		got := PrepareFindingForDetail(models.Finding{
			Scanner: scanner,
			Title:   "修复授权",
			CWE:     "CWE-862",
		})
		if got.Title != "访问控制缺陷" {
			t.Errorf("scanner %q retained a remediation action as its title: %#v", scanner, got)
		}
		if got.Scanner != "ai_llm" {
			t.Errorf("scanner %q was not normalized to ai_llm: %#v", scanner, got)
		}
	}
}

func TestPrepareFindingForDetailLocalizesHistoricalEnglishAIName(t *testing.T) {
	got := PrepareFindingForDetail(models.Finding{
		Scanner: "ai_llm", Title: "SQL injection", Category: "SQL injection", VulnerabilityType: "SQL injection", CWE: "CWE-89",
	})
	if got.Title != "SQL 注入" || got.Category != "SQL 注入" || got.VulnerabilityType != "SQL 注入" {
		t.Fatalf("historical English AI name was not localized: %#v", got)
	}
}

func TestPrepareFindingForDetailMarksHistoricalNoVulnerabilityAsFalsePositive(t *testing.T) {
	finding := models.Finding{
		FilePath: "packageFx/pages/myusers/index.js", LineNumber: 23, EndLine: 25,
		Title: "无漏洞", Category: "敏感信息泄露", VulnerabilityType: "敏感信息泄露",
		Scanner: "ai_llm", Status: "open", VerificationStatus: "needs_review", Confidence: 0.95,
		Source: "source", Sink: "sink", SourceVariable: "token", DataFlow: "Propagation",
		ChainNodes: `[{"role":"propagation","name":"Propagation","line":23,"evidence":"this.setData({"}]`,
	}

	got := PrepareFindingForDetail(finding)
	if got.Title != "误报：未发现“敏感信息泄露”" || got.Status != "false_positive" || got.VerificationStatus != "rejected" {
		t.Fatalf("historical negative finding was not rejected: %#v", got)
	}
	if got.Confidence != 0.35 || got.Source != "" || got.Sink != "" || got.DataFlow != "" || got.ChainNodes != "[]" {
		t.Fatalf("fabricated evidence was retained on rejected historical finding: %#v", got)
	}
	if !strings.Contains(got.Suggestion, "无需") || !strings.Contains(got.VerificationReason, "自相矛盾") {
		t.Fatalf("historical rejection is not explained: %#v", got)
	}
}

func TestPrepareFindingForDetailMarksHistoricalGeneralPlaceholderAsFalsePositive(t *testing.T) {
	finding := models.Finding{
		FilePath: "miniprogram_npm/@vant/weapp/skeleton/index.json", LineNumber: 3, EndLine: 5,
		Title: "general", Category: "general", VulnerabilityType: "general", CWE: "N/A",
		Scanner: "ai_llm", Status: "open", VerificationStatus: "needs_review", Confidence: 0.60,
		Source: "source", Sink: "sink", DataFlow: "general",
		ChainNodes: `[{"role":"sink","name":"general","line":3,"evidence":"{}"}]`,
	}

	got := PrepareFindingForDetail(finding)
	if got.Title != "误报：未识别具体漏洞类型" || got.Status != "false_positive" || got.VerificationStatus != "rejected" {
		t.Fatalf("historical general placeholder was not rejected: %#v", got)
	}
	if got.Confidence != 0.35 || got.Source != "" || got.Sink != "" || got.DataFlow != "" || got.ChainNodes != "[]" {
		t.Fatalf("fabricated generic evidence was retained: %#v", got)
	}
	if !strings.Contains(got.Suggestion, "无需") || !strings.Contains(got.VerificationReason, "占位词") {
		t.Fatalf("historical generic rejection is not actionable: %#v", got)
	}
}

func TestPrepareFindingForDetailMarksHistoricalTemplatePlaceholderAsFalsePositive(t *testing.T) {
	finding := models.Finding{
		FilePath: "pages/huodong/index.json", LineNumber: 1, EndLine: 3,
		Title: "template", Category: "template", VulnerabilityType: "template",
		Scanner: "ai_llm", Status: "open", VerificationStatus: "needs_review", Confidence: 0.60,
		Source: "template", Sink: "template", DataFlow: "template",
		ChainNodes: `[{"role":"sink","name":"template","line":1,"evidence":"{"}]`,
	}

	got := PrepareFindingForDetail(finding)
	if got.Title != "误报：未识别具体漏洞类型" || got.Status != "false_positive" || got.VerificationStatus != "rejected" {
		t.Fatalf("historical template placeholder was not rejected: %#v", got)
	}
	if got.Confidence != 0.35 || got.Source != "" || got.Sink != "" || got.DataFlow != "" || got.ChainNodes != "[]" {
		t.Fatalf("fabricated template evidence was retained: %#v", got)
	}
	if !strings.Contains(got.VerificationReason, "template") || !strings.Contains(got.Suggestion, "无需") {
		t.Fatalf("historical template rejection is not explained: %#v", got)
	}
}

func TestPrepareFindingForDetailUsesCWENameInsteadOfNumber(t *testing.T) {
	finding := models.Finding{
		FilePath: "src/main/java/com/yami/shop/common/util/ImgUploadUtil.java", LineNumber: 48, EndLine: 50,
		Title: "CWE-434", Category: "CWE-434", VulnerabilityType: "CWE-434", CWE: "CWE-434",
		Scanner: "semgrep", Status: "open", VerificationStatus: "needs_review", Confidence: 0.65,
		Sink: "CWE-434", FunctionName: "CWE-434", FunctionCode: "public File getImagePath(File upload) { return upload; }",
		ChainNodes: `[{"role":"sink","name":"CWE-434","line":48,"evidence":"File result = getImagePath(upload);"}]`,
	}

	got := PrepareFindingForDetail(finding)
	if got.Title != "危险文件上传限制不当" || got.Category != got.Title || got.VulnerabilityType != got.Title {
		t.Fatalf("bare CWE title was not replaced with its vulnerability name: %#v", got)
	}
	if got.Sink == "CWE-434" || strings.Contains(got.ChainNodes, `"name":"CWE-434"`) {
		t.Fatalf("bare CWE leaked into flow/function presentation: %#v", got)
	}
	if got.FunctionName != "getImagePath" {
		t.Fatalf("concrete function name was not inferred: %#v", got)
	}
}

func TestPrepareFindingForDetailUsesRuleNameForUnknownCWE(t *testing.T) {
	finding := models.Finding{
		Title: "CWE-99999", Category: "CWE-99999", VulnerabilityType: "CWE-99999", CWE: "CWE-99999",
		Scanner: "rule:Custom_unmapped_security_check",
	}
	got := PrepareFindingForDetail(finding)
	if got.Title != "Custom unmapped security check" || ai.IsBareCWEFindingIdentity(got.Title) {
		t.Fatalf("unknown bare CWE was not replaced by the concrete rule name: %#v", got)
	}
}

func TestPrepareFindingForDetailLocalizesDeterministicSourceFindingName(t *testing.T) {
	for _, finding := range []models.Finding{
		{Title: "SSRF Enabled", Category: "SSRF", Scanner: "rule:SSRF", CWE: "CWE-918"},
		{Title: "Open redirect from user input", Scanner: "rule:Open redirect from user input", CWE: "CWE-601"},
		{Title: "Weak cryptographic primitive", Scanner: "semgrep", CWE: "CWE-327"},
		{Title: "Mass assignment from request", Scanner: "gosec", CWE: "CWE-915"},
	} {
		got := PrepareFindingForDetail(finding)
		if !containsHan(got.Title) || got.Category != got.Title || got.VulnerabilityType != got.Title {
			t.Errorf("source finding identity was not normalized to Chinese: %#v", got)
		}
		if got.Scanner != finding.Scanner {
			t.Errorf("scanner provenance changed from %q to %q", finding.Scanner, got.Scanner)
		}
	}
}

func TestPrepareFindingForDetailKeepsDependencyAdvisoryIdentity(t *testing.T) {
	finding := models.Finding{
		Title:    "io.minio/minio: minio-java Client XML Tag is Vulnerable to Value Substitution",
		Category: "trivy", VulnerabilityType: "第三方依赖已知漏洞", Scanner: "trivy", CVE: "CVE-2025-0001",
		EvidenceJSON: `{"tool":"trivy","finding_type":"dependency","rule_id":"CVE-2025-0001"}`,
	}
	got := PrepareFindingForDetail(finding)
	if got.Title != finding.Title || got.CVE != finding.CVE {
		t.Fatalf("dependency advisory identity was unexpectedly rewritten: %#v", got)
	}
}
