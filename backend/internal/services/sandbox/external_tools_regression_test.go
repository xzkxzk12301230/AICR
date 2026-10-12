package sandbox

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestParseOSVScannerNestedPackages(t *testing.T) {
	payload := `{"results":[{"source":{"path":"go.mod"},"packages":[{"package":{"name":"golang.org/x/net","version":"v0.1.0","ecosystem":"Go"},"vulnerabilities":[{"id":"GO-2024-0001","aliases":["CVE-2024-0001"],"summary":"request smuggling","database_specific":{"severity":"HIGH"},"affected":[{"ranges":[{"events":[{"introduced":"0"},{"fixed":"v0.2.0"}]}]}]}]}]}]}`
	result := parseOSVScannerResult(ExecutionResult{Success: true, Stdout: payload})
	if result.Error != "" {
		t.Fatal(result.Error)
	}
	if len(result.Findings) != 1 {
		t.Fatalf("expected one finding, got %#v", result.Findings)
	}
	finding := result.Findings[0]
	if finding.RuleID != "GO-2024-0001" || finding.FilePath != "go.mod" || finding.Severity != "high" {
		t.Fatalf("unexpected finding: %#v", finding)
	}
	if !strings.Contains(finding.Message, "v0.2.0") || !strings.Contains(finding.Message, "CVE-2024-0001") {
		t.Fatalf("aliases/fix version missing: %s", finding.Message)
	}
}

func TestOSVScannerCommandCompactsLargeJSONBeforeCapture(t *testing.T) {
	command := osvScannerCommand("packages/api")
	for _, want := range []string{"osv-scanner scan source", "'packages/api'", "| jq -c", "[0:2048]", "fixed: .fixed"} {
		if !strings.Contains(command, want) {
			t.Fatalf("OSV command %q does not contain %q", command, want)
		}
	}
}

func TestOSVScannerDefaultTimeoutHasNetworkScanFloor(t *testing.T) {
	manager := &Manager{config: Config{Timeout: 120}}
	tools := &ExternalTools{manager: manager}
	if got := tools.osvScannerTimeout(0); got != 300 {
		t.Fatalf("OSV default timeout = %d, want 300", got)
	}
	manager.config.Timeout = 600
	if got := tools.osvScannerTimeout(0); got != 600 {
		t.Fatalf("configured long timeout = %d, want 600", got)
	}
	if got := tools.osvScannerTimeout(90); got != 90 {
		t.Fatalf("explicit timeout = %d, want 90", got)
	}
}

func TestOSVDependencyFingerprintIsStableAcrossWorkspaceCopies(t *testing.T) {
	createProject := func(root, version string) {
		if err := os.MkdirAll(filepath.Join(root, "packages", "api"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "packages", "api", "package-lock.json"), []byte(`{"name":"api","version":"`+version+`"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "README.md"), []byte("workspace-specific prose"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	firstRoot := filepath.Join(t.TempDir(), "scan-a")
	secondRoot := filepath.Join(t.TempDir(), "scan-b")
	createProject(firstRoot, "1.0.0")
	createProject(secondRoot, "1.0.0")

	first := osvDependencyFingerprint(firstRoot, ".")
	second := osvDependencyFingerprint(secondRoot, ".")
	if first == "" || first != second {
		t.Fatalf("identical dependency snapshots produced different fingerprints: first=%q second=%q", first, second)
	}
	if err := os.WriteFile(filepath.Join(secondRoot, "packages", "api", "package-lock.json"), []byte(`{"name":"api","version":"2.0.0"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if changed := osvDependencyFingerprint(secondRoot, "."); changed == first {
		t.Fatalf("dependency change did not invalidate OSV fingerprint: %q", changed)
	}
}

func TestParseOSVScannerReportsSandboxTruncationInsteadOfUnexpectedEOF(t *testing.T) {
	result := parseOSVScannerResult(ExecutionResult{
		ExitCode: -1,
		Error:    "sandbox output exceeded the configured limit",
		Stdout:   `{"results":[`,
	})
	if result.Success {
		t.Fatalf("truncated output must fail: %#v", result)
	}
	if !strings.Contains(result.Error, "sandbox output exceeded the configured limit") {
		t.Fatalf("execution cause was lost: %q", result.Error)
	}
	if strings.Contains(result.Error, "unexpected EOF") {
		t.Fatalf("low-level parse symptom must not replace the execution cause: %q", result.Error)
	}
}

func TestParseTrivyMultiScannerResult(t *testing.T) {
	payload := `{"Results":[{"Target":"package-lock.json","Vulnerabilities":[{"VulnerabilityID":"CVE-1","PkgName":"demo","InstalledVersion":"1.0","FixedVersion":"1.1","Title":"demo vuln","Description":"original vulnerability description","Severity":"HIGH","CweIDs":["CWE-79"]}],"Misconfigurations":[{"ID":"CFG-1","Title":"Public bucket","Description":"original misconfiguration description","Message":"bucket is public","Resolution":"make the bucket private","Severity":"MEDIUM","CauseMetadata":{"StartLine":7,"Code":{"Lines":[{"Content":"public = true"}]}}}],"Secrets":[{"RuleID":"secret-key","Title":"API key","Severity":"CRITICAL","StartLine":9,"Match":"redacted"}]}]}`
	result := parseTrivyResult(ExecutionResult{Success: true, Stdout: payload})
	if result.Error != "" {
		t.Fatal(result.Error)
	}
	if len(result.Findings) != 3 {
		t.Fatalf("expected vuln, misconfig and secret, got %#v", result.Findings)
	}
	if result.Findings[0].Severity != "high" || result.Findings[1].LineNumber != 7 || result.Findings[2].Severity != "critical" {
		t.Fatalf("unexpected Trivy normalization: %#v", result.Findings)
	}
	vulnerability := result.Findings[0]
	if vulnerability.Title != "demo：存在已知安全漏洞（CVE-1）" ||
		!strings.Contains(vulnerability.Description, "当前版本为 1.0") ||
		!strings.Contains(vulnerability.Suggestion, "已修复版本 1.1") ||
		strings.Contains(vulnerability.Description, "original vulnerability description") {
		t.Fatalf("Trivy vulnerability was not presented in Chinese: %#v", vulnerability)
	}
	if result.Findings[1].Title != "Public bucket" || result.Findings[1].Description != "original misconfiguration description" || result.Findings[1].Suggestion != "make the bucket private" {
		t.Fatalf("Trivy misconfiguration presentation was rewritten: %#v", result.Findings[1])
	}
}

func TestParseAndLocalizeTrivyDS0022WithExactFixAndLines(t *testing.T) {
	payload := `{"Results":[{"Target":"document/sh/Dockerfile","Misconfigurations":[{"ID":"DS-0022","Title":"Docker No Maintainer","Description":"Deprecated MAINTAINER used","Message":"MAINTAINER has been deprecated since Docker 1.13.0.","Resolution":"Use LABEL instead, as MAINTAINER is deprecated.","Severity":"HIGH","CauseMetadata":{"StartLine":10,"EndLine":10,"StartColumn":1,"Code":{"Lines":[{"Number":8,"Content":"ENTRYPOINT [\"java\", \"-jar\", \"/mall-admin-1.0-SNAPSHOT.jar\"]"},{"Number":9,"Content":"# 指定维护者的名字"},{"Number":10,"Content":"MAINTAINER macro","IsCause":true}]}}}]}]}`
	result := parseTrivyResult(ExecutionResult{Success: true, Stdout: payload})
	if result.Error != "" || len(result.Findings) != 1 {
		t.Fatalf("failed to parse DS-0022: %#v", result)
	}
	raw := result.Findings[0]
	if raw.FindingType != "misconfiguration" || raw.LineNumber != 10 || raw.EndLine != 10 || !strings.Contains(raw.CodeSnippet, "  10 | MAINTAINER macro") {
		t.Fatalf("Trivy cause metadata was not retained: %#v", raw)
	}
	got := LocalizeToolFindingChinese(raw)
	if got.Title != "Dockerfile 使用已弃用的 MAINTAINER 指令（DS-0022）" {
		t.Fatalf("unexpected localized DS-0022 title: %q", got.Title)
	}
	for _, expected := range []string{"不是 CVE 类已知漏洞", "MAINTAINER", "LABEL", `org.opencontainers.image.authors="macro"`, "document/sh/Dockerfile 第 10 行"} {
		if !strings.Contains(got.Description+"\n"+got.Suggestion, expected) {
			t.Fatalf("localized DS-0022 lost %q: %#v", expected, got)
		}
	}
	if strings.Contains(got.Title, "存在已知安全漏洞") {
		t.Fatalf("DS-0022 fell back to an opaque vulnerability title: %#v", got)
	}
}

func TestParseTrivyMinIOUsesChinesePresentationAndExactMavenLines(t *testing.T) {
	root := t.TempDir()
	pom := `<?xml version="1.0" encoding="UTF-8"?>
<project>
  <modelVersion>4.0.0</modelVersion>
  <dependencies>
    <dependency>
      <groupId>org.example</groupId>
      <artifactId>unrelated</artifactId>
      <version>1.0.0</version>
    </dependency>
    <dependency>
      <groupId>io.minio</groupId>
      <artifactId>minio</artifactId>
      <version>8.5.7</version>
    </dependency>
  </dependencies>
</project>
`
	if err := os.WriteFile(filepath.Join(root, "pom.xml"), []byte(pom), 0o600); err != nil {
		t.Fatal(err)
	}
	payload := `{"Results":[{"Target":"pom.xml","Vulnerabilities":[{"VulnerabilityID":"CVE-2025-0001","PkgName":"io.minio/minio","InstalledVersion":"8.5.7","FixedVersion":"8.5.8","Title":"minio-java Client XML Tag is Vulnerable to Value Substitution","Description":"upstream English description","Severity":"HIGH","CweIDs":["CWE-74"]}]}]}`
	result := parseTrivyResultForProject(ExecutionResult{Success: true, Stdout: payload}, root)
	if result.Error != "" || len(result.Findings) != 1 {
		t.Fatalf("unexpected result: %#v", result)
	}
	finding := result.Findings[0]
	if finding.Title != "io.minio/minio：minio-java 客户端 XML 标签存在值替换漏洞" {
		t.Fatalf("title = %q", finding.Title)
	}
	if finding.LineNumber != 12 || finding.EndLine != 14 {
		t.Fatalf("location = %d-%d, want 12-14: %#v", finding.LineNumber, finding.EndLine, finding)
	}
	for _, want := range []string{
		"  10 |     <dependency>",
		"  11 |       <groupId>io.minio</groupId>",
		"  12 |       <artifactId>minio</artifactId>",
		"  13 |       <version>8.5.7</version>",
		"  14 |     </dependency>",
	} {
		if !strings.Contains(finding.CodeSnippet, want) {
			t.Fatalf("snippet %q does not contain %q", finding.CodeSnippet, want)
		}
	}
	if strings.Contains(finding.CodeSnippet, "<?xml") || strings.Contains(finding.Description, "upstream English description") {
		t.Fatalf("irrelevant header or English description leaked: %#v", finding)
	}
	if !strings.Contains(finding.Description, "pom.xml 第 12-14 行") ||
		!strings.Contains(finding.Suggestion, "8.5.8") ||
		!strings.Contains(finding.Suggestion, "回归测试") {
		t.Fatalf("Chinese description/fix guidance is incomplete: %#v", finding)
	}
}

func TestTrivyDependencyWithoutSourceMatchDoesNotClaimLineOne(t *testing.T) {
	root := t.TempDir()
	pom := `<project>
  <dependencies>
    <dependency>
      <groupId>other.group</groupId>
      <artifactId>pkg</artifactId>
      <version>1.0</version>
    </dependency>
  </dependencies>
</project>`
	if err := os.WriteFile(filepath.Join(root, "pom.xml"), []byte(pom), 0o600); err != nil {
		t.Fatal(err)
	}
	payload := `{"Results":[{"Target":"pom.xml","Vulnerabilities":[{"VulnerabilityID":"CVE-1","PkgName":"missing/pkg","InstalledVersion":"1.0","Title":"unknown issue","Severity":"MEDIUM"}]}]}`
	result := parseTrivyResultForProject(ExecutionResult{Success: true, Stdout: payload}, root)
	if len(result.Findings) != 1 {
		t.Fatalf("unexpected result: %#v", result)
	}
	finding := result.Findings[0]
	if finding.LineNumber != 0 || finding.EndLine != 0 || finding.CodeSnippet != "" ||
		strings.Contains(finding.Description, "第 1 行") {
		t.Fatalf("unmatched dependency was attached to a fabricated location: %#v", finding)
	}
}

func TestTrivyGenericLockfileLocatorRequiresPackageAndListsExactLines(t *testing.T) {
	root := t.TempDir()
	lock := `{
  "packages": {
    "node_modules/demo": {
      "version": "1.0.0",
      "integrity": "sha512-example"
    }
  }
}`
	if err := os.WriteFile(filepath.Join(root, "package-lock.json"), []byte(lock), 0o600); err != nil {
		t.Fatal(err)
	}
	payload := `{"Results":[{"Target":"package-lock.json","Vulnerabilities":[{"VulnerabilityID":"CVE-2","PkgName":"demo","InstalledVersion":"1.0.0","FixedVersion":"1.1.0","Title":"denial of service","Severity":"HIGH"}]}]}`
	result := parseTrivyResultForProject(ExecutionResult{Success: true, Stdout: payload}, root)
	if len(result.Findings) != 1 {
		t.Fatalf("unexpected result: %#v", result)
	}
	finding := result.Findings[0]
	if finding.LineNumber != 3 || !strings.Contains(finding.CodeSnippet, `   3 |     "node_modules/demo": {`) ||
		!strings.Contains(finding.CodeSnippet, `   4 |       "version": "1.0.0"`) ||
		strings.Contains(finding.CodeSnippet, `   1 | {`) {
		t.Fatalf("generic dependency location is not exact: %#v", finding)
	}
}

func TestParseSemgrepFlexibleCWE(t *testing.T) {
	payload := `{"results":[{"check_id":"one","path":"a.py","start":{"line":2,"col":3},"extra":{"message":"x","severity":"ERROR","lines":"bad()","metadata":{"cwe":"CWE-78"}}},{"check_id":"two","path":"b.js","start":{"line":4,"col":1},"extra":{"message":"y","severity":"WARNING","metadata":{"cwe":["CWE-79"]}}}]}`
	result := parseSemgrepResult(ExecutionResult{Success: true, Stdout: payload})
	if result.Error != "" || len(result.Findings) != 2 {
		t.Fatalf("unexpected result: %#v", result)
	}
	if result.Findings[0].CWE != "CWE-78" || result.Findings[1].CWE != "CWE-79" {
		t.Fatalf("CWE normalization failed: %#v", result.Findings)
	}
}

func TestParseSemgrepRejectsZeroScannedFiles(t *testing.T) {
	result := parseSemgrepResult(ExecutionResult{Success: true, Stdout: `{"results":[],"errors":[],"paths":{"scanned":[]}}`})
	if result.Success || !strings.Contains(result.Error, "zero files") {
		t.Fatalf("empty sandbox mount was reported as a successful scan: %#v", result)
	}

	result = parseSemgrepResult(ExecutionResult{Success: true, Stdout: `{"results":[],"errors":[],"paths":{"scanned":["src/App.java"]}}`})
	if !result.Success || result.Error != "" {
		t.Fatalf("a real zero-finding scan should remain successful: %#v", result)
	}
}

func TestParseSemgrepPreservesErrorDetails(t *testing.T) {
	payload := `{"results":[],"errors":[{"code":2,"type":"Timeout","path":"src/App.java","rule_id":"aicr.xss","message":"analysis timed out"},{"type":"ParseError","path":"src/Broken.java","message":"unexpected token"}],"paths":{"scanned":["src/App.java"]}}`
	result := parseSemgrepResult(ExecutionResult{Success: true, Stdout: payload})
	if result.Success {
		t.Fatalf("Semgrep errors must keep the run unsuccessful: %#v", result)
	}
	for _, want := range []string{"2 scan error(s)", "Timeout", "src/App.java", "aicr.xss", "analysis timed out", "ParseError", "unexpected token"} {
		if !strings.Contains(result.Error, want) {
			t.Fatalf("Semgrep error %q does not contain %q", result.Error, want)
		}
	}
}

func TestSemgrepZeroScanIsAllowedWhenBundledRulesDoNotSupportProjectLanguage(t *testing.T) {
	zero := parseSemgrepResult(ExecutionResult{Success: true, Stdout: `{"results":[],"errors":[],"paths":{"scanned":[]}}`})
	unsupported := normalizeSemgrepZeroScan(zero, false)
	if !unsupported.Success || unsupported.Error != "" {
		t.Fatalf("unsupported source should be a successful Semgrep no-op: %#v", unsupported)
	}
	supported := normalizeSemgrepZeroScan(zero, true)
	if supported.Success || supported.Error == "" {
		t.Fatalf("supported source with zero scanned files must remain a mount/target error: %#v", supported)
	}

	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "README.md"), []byte("docs"), 0o600); err != nil {
		t.Fatal(err)
	}
	if semgrepTargetHasSupportedSource(root, ".") {
		t.Fatal("documentation-only target was treated as Semgrep-supported source")
	}
	if err := os.WriteFile(filepath.Join(root, "main.go"), []byte("package main"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !semgrepTargetHasSupportedSource(root, ".") {
		t.Fatal("Go source was not recognized as Semgrep-supported")
	}
}

func TestSemgrepExcludesOnlyLargeGeneratedSource(t *testing.T) {
	root := t.TempDir()
	assets := filepath.Join(root, "assets")
	if err := os.MkdirAll(assets, 0o700); err != nil {
		t.Fatal(err)
	}
	largeMinified := filepath.Join(assets, "vendor.js")
	largeFormatted := filepath.Join(assets, "application.js")
	smallMinified := filepath.Join(assets, "small.js")
	if err := os.WriteFile(largeMinified, []byte(strings.Repeat("a", semgrepGeneratedSourceMinBytes+1)), 0o600); err != nil {
		t.Fatal(err)
	}
	formatted := strings.Repeat(strings.Repeat("b", 128)+"\n", (semgrepGeneratedSourceMinBytes/129)+2)
	if err := os.WriteFile(largeFormatted, []byte(formatted), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(smallMinified, []byte(strings.Repeat("c", semgrepGeneratedSourceLineBytes+1)), 0o600); err != nil {
		t.Fatal(err)
	}

	excluded := semgrepGeneratedSourceExcludes(context.Background(), root, ".")
	if len(excluded) != 1 || excluded[0] != "assets/vendor.js" {
		t.Fatalf("generated source exclusions = %#v, want only assets/vendor.js", excluded)
	}
}

func TestSemgrepExcludesCommonMinifiedBundleBelowOneHundredKiB(t *testing.T) {
	root := t.TempDir()
	assets := filepath.Join(root, "src", "View", "resources")
	if err := os.MkdirAll(assets, 0o700); err != nil {
		t.Fatal(err)
	}
	// CRMEB ships a minified jquery.js below 100 KiB, while Statamic and Krayin
	// ship larger chart.js bundles. They are generated distributions rather than
	// maintainable application source.
	bundle := filepath.Join(assets, "chart.js")
	if err := os.WriteFile(bundle, []byte(strings.Repeat("x", 96<<10)), 0o600); err != nil {
		t.Fatal(err)
	}

	excluded := semgrepGeneratedSourceExcludes(context.Background(), root, ".")
	if len(excluded) != 1 || excluded[0] != "src/View/resources/chart.js" {
		t.Fatalf("96 KiB generated bundle exclusions = %#v", excluded)
	}
}

func TestSemgrepExcludesBundledMiniProgramDependenciesAndTypeDeclarations(t *testing.T) {
	root := t.TempDir()
	bundled := filepath.Join(root, "front-end", "miniprogram_npm", "crypto-js")
	declarations := filepath.Join(root, "public", "tinymce")
	if err := os.MkdirAll(bundled, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(declarations, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bundled, "index.js"), []byte("module.exports = {};"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(declarations, "tinymce.d.ts"), []byte("declare const tinymce: unknown;"), 0o600); err != nil {
		t.Fatal(err)
	}

	excluded := semgrepGeneratedSourceExcludes(context.Background(), root, ".")
	want := []string{"front-end/miniprogram_npm", "public/tinymce/tinymce.d.ts"}
	if !reflect.DeepEqual(excluded, want) {
		t.Fatalf("generated source exclusions = %#v, want %#v", excluded, want)
	}
	if semgrepTargetHasSupportedSource(root, ".", excluded...) {
		t.Fatal("generated-only target was treated as Semgrep-supported source")
	}
}

func TestMergeSemgrepRetainsLocalAndDeduplicates(t *testing.T) {
	finding := ToolFinding{Tool: "semgrep", RuleID: "rule", FilePath: "a.py", LineNumber: 1}
	merged := mergeToolScanResults(ToolScanResult{Tool: "semgrep", Success: true, Findings: []ToolFinding{finding}}, ToolScanResult{Tool: "semgrep", Error: "registry unavailable", Findings: []ToolFinding{finding}})
	if !merged.Success || len(merged.Findings) != 1 || !strings.Contains(merged.Error, "registry unavailable") {
		t.Fatalf("unexpected merge: %#v", merged)
	}
	configs := splitSemgrepConfigs("p/security-audit,p/owasp-top-ten;local.yml")
	if len(configs) != 3 {
		t.Fatalf("unexpected configs: %#v", configs)
	}
}

func TestParseBanditOfficialJSON(t *testing.T) {
	payload := `{"results":[{"test_id":"B602","issue_text":"shell injection","issue_severity":"HIGH","filename":"app.py","line_number":8,"code":"subprocess.call(x, shell=True)","issue_cwe":{"id":78}}]}`
	result := parseBanditResult(ExecutionResult{ExitCode: 1, Stdout: payload})
	if result.Error != "" || len(result.Findings) != 1 {
		t.Fatalf("unexpected result: %#v", result)
	}
	if result.Findings[0].CWE != "CWE-78" || result.Findings[0].CodeSnippet == "" {
		t.Fatalf("fields missing: %#v", result.Findings[0])
	}
}

func TestParseGitleaksOfficialJSON(t *testing.T) {
	payload := `[{"RuleID":"generic-api-key","Description":"key","File":"config.env","StartLine":3,"StartColumn":5}]`
	result := parseGitleaksResult(ExecutionResult{Success: true, Stdout: payload})
	if len(result.Findings) != 1 || result.Findings[0].FilePath != "config.env" || result.Findings[0].Column != 5 {
		t.Fatalf("unexpected result: %#v", result)
	}
}

func TestSecretScannerRawValueIsTransient(t *testing.T) {
	result := parseTruffleHogResult(ExecutionResult{Success: true, Stdout: `{"SourceMetadata":{"Data":{"Filesystem":{"file":"config.yml","line":3}}},"DetectorName":"JDBC","Raw":"jdbc:mysql://localhost:3306/dbName","Verified":false}`})
	if len(result.Findings) != 1 || result.Findings[0].SecretRaw != "jdbc:mysql://localhost:3306/dbName" {
		t.Fatalf("raw match not available for line verification: %#v", result.Findings)
	}
	serialized, err := json.Marshal(result.Findings[0])
	if err != nil || strings.Contains(string(serialized), "jdbc:mysql") {
		t.Fatalf("secret scanner raw value escaped into checkpoint JSON: %s, %v", serialized, err)
	}
}

func TestParseTruffleHogNestedMetadata(t *testing.T) {
	payload := "{\"SourceMetadata\":{\"Data\":{\"Filesystem\":{\"file\":\".env\",\"line\":6}}},\"SourceID\":12,\"DetectorName\":\"AWS\",\"Verified\":true}\n" +
		"{\"SourceMetadata\":{\"Data\":{\"Git\":{\"file\":\"old.env\",\"line\":9}}},\"SourceID\":13,\"DetectorName\":\"GitHub\"}\n"
	result := parseTruffleHogResult(ExecutionResult{Success: true, Stdout: payload})
	if len(result.Findings) != 2 || result.Findings[0].FilePath != ".env" || result.Findings[0].LineNumber != 6 || result.Findings[1].FilePath != "old.env" {
		t.Fatalf("unexpected result: %#v", result)
	}
}

func TestParseNpmAuditV7JSON(t *testing.T) {
	payload := `{"auditReportVersion":2,"vulnerabilities":{"lodash":{"name":"lodash","severity":"high","isDirect":true,"via":[{"source":1,"name":"lodash","title":"prototype pollution","url":"https://example.invalid","severity":"high","range":"<4.17.21"}],"effects":[],"range":"<4.17.21","nodes":["node_modules/lodash"],"fixAvailable":true}}}`
	result := parseNpmAuditResult(ExecutionResult{ExitCode: 1, Stdout: payload})
	if result.Error != "" || len(result.Findings) == 0 || result.Findings[0].Severity != "high" {
		t.Fatalf("unexpected result: %#v", result)
	}
}

func TestParsersTreatFindingExitCodesAsSuccessful(t *testing.T) {
	semgrep := parseSemgrepResult(ExecutionResult{ExitCode: 1, Stdout: `{"results":[]}`})
	if !semgrep.Success || semgrep.Error != "" {
		t.Fatalf("valid Semgrep JSON must be successful: %#v", semgrep)
	}

	osv := parseOSVScannerResult(ExecutionResult{ExitCode: 1, Stdout: "{\"results\":[]}\nprogress complete", Stderr: "Scanned 2 package files"})
	if !osv.Success || osv.Error != "" {
		t.Fatalf("valid OSV JSON must be successful: %#v", osv)
	}
}

func TestParseNpmAuditHandlesNoLockfileAndRegistryErrors(t *testing.T) {
	noLock := parseNpmAuditResult(ExecutionResult{ExitCode: 1, Stdout: `{"error":{"code":"ENOLOCK","summary":"loadVirtual requires existing lockfile"}}`})
	if !noLock.Success || noLock.Error != "" {
		t.Fatalf("ENOLOCK must be treated as a skipped audit: %#v", noLock)
	}

	registry := parseNpmAuditResult(ExecutionResult{ExitCode: 1, Stdout: `{"error":{"code":"ENETUNREACH","summary":"registry is unreachable"}}`})
	if registry.Success || !strings.Contains(registry.Error, "unreachable") {
		t.Fatalf("registry failure must remain visible: %#v", registry)
	}
}

func TestNpmAuditCommandUsesWritableCopyAndOfflineFirst(t *testing.T) {
	command := npmAuditCommand("packages/web")
	copyIndex := strings.Index(command, "cp --")
	offlineIndex := strings.Index(command, "npm audit --json --offline")
	onlineIndex := strings.LastIndex(command, "npm audit --json")
	if copyIndex < 0 || offlineIndex < copyIndex || onlineIndex <= offlineIndex {
		t.Fatalf("npm audit command does not copy manifests and prefer offline mode: %s", command)
	}
	if !strings.Contains(command, "missing-npm-lockfile") || !strings.Contains(command, "/tmp/aicr-npm-cache") {
		t.Fatalf("npm audit command does not handle a read-only workspace/no lockfile: %s", command)
	}
}

func TestOSVProjectHasDependencyManifests(t *testing.T) {
	root := t.TempDir()
	if osvProjectHasDependencyManifests(root) {
		t.Fatal("empty project should not report dependency manifests")
	}

	manifest := filepath.Join(root, "package-lock.json")
	if err := os.WriteFile(manifest, []byte(`{"lockfileVersion":3}`), 0o600); err != nil {
		t.Fatalf("write dependency manifest: %v", err)
	}
	if !osvProjectHasDependencyManifests(root) {
		t.Fatal("package-lock.json should be recognized as a dependency manifest")
	}
}
