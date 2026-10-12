package sandbox

import (
	"strings"
	"testing"
)

func TestLocalizeToolFindingChineseCoversExternalScanners(t *testing.T) {
	tests := []struct {
		name    string
		finding ToolFinding
	}{
		{
			name: "osv dependency",
			finding: ToolFinding{
				Tool: "osv-scanner", RuleID: "GO-2026-0001", AdvisoryTitle: "HTTP request smuggling",
				Message: "English advisory text", Severity: "high", FilePath: "go.mod", LineNumber: 1,
				PackageName: "example.org/lib", InstalledVersion: "1.2.3", FixedVersion: "1.2.4",
			},
		},
		{
			name: "npm dependency",
			finding: ToolFinding{
				Tool: "npm-audit", RuleID: "GHSA-test", AdvisoryTitle: "Prototype pollution",
				Message: "Prototype pollution in demo", Severity: "high", FilePath: "package-lock.json",
				PackageName: "demo", InstalledVersion: "1.0.0", FixedVersion: "1.1.0",
			},
		},
		{
			name: "pip dependency",
			finding: ToolFinding{
				Tool: "pip-audit", RuleID: "PYSEC-2026-1", AdvisoryTitle: "Arbitrary code execution",
				Message: "English Python advisory", Severity: "critical", FilePath: "requirements.txt",
				PackageName: "demo", InstalledVersion: "1.0", FixedVersion: "1.1",
			},
		},
		{
			name: "semgrep code finding",
			finding: ToolFinding{
				Tool: "semgrep", RuleID: "go.lang.security.audit.dangerous-exec-command",
				Message: "Detected non-literal command passed to exec", Severity: "high",
				FilePath: "cmd/app.go", LineNumber: 42, CWE: "CWE-78",
			},
		},
		{
			name: "gosec code finding",
			finding: ToolFinding{
				Tool: "gosec", RuleID: "G204", Message: "Subprocess launched with variable",
				Severity: "high", FilePath: "cmd/app.go", LineNumber: 42, CWE: "CWE-78",
			},
		},
		{
			name: "secret finding",
			finding: ToolFinding{
				Tool: "gitleaks", RuleID: "generic-api-key", Message: "Generic API key",
				Severity: "high", FilePath: ".env", LineNumber: 3,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := LocalizeToolFindingChinese(tt.finding)
			for field, value := range map[string]string{
				"title": got.Title, "description": got.Description, "suggestion": got.Suggestion,
			} {
				if !containsHanRune(value) {
					t.Fatalf("%s was not localized: %#v", field, got)
				}
			}
			if got.Message != got.Description {
				t.Fatalf("localized message and description diverged: %#v", got)
			}
		})
	}
}

func TestLocalizeDependencyFindingKeepsIdentifiersAndFixVersion(t *testing.T) {
	got := LocalizeToolFindingChinese(ToolFinding{
		Tool: "osv-scanner", RuleID: "CVE-2026-1234", AdvisoryTitle: "Denial of service",
		Severity: "high", FilePath: "go.mod", PackageName: "example.org/lib",
		InstalledVersion: "1.2.3", FixedVersion: "1.2.4",
	})
	for _, expected := range []string{"example.org/lib", "CVE-2026-1234", "1.2.3"} {
		if !strings.Contains(got.Description, expected) {
			t.Fatalf("description lost %q: %s", expected, got.Description)
		}
	}
	if !strings.Contains(got.Suggestion, "1.2.4") || strings.Contains(got.Description, "Denial of service") {
		t.Fatalf("dependency localization is incomplete: %#v", got)
	}
}

func TestTrivyLicenseCannotBeRenamedFromModulePathOrPriorTitle(t *testing.T) {
	got := LocalizeToolFindingChinese(ToolFinding{
		Tool: "trivy", FindingType: "license", RuleID: "license:Apache-2.0",
		Title: "Cross-site scripting", Description: "Package demo uses Apache-2.0 license",
		Severity: "low", FilePath: "xss/pom.xml", LineNumber: 1, PackageName: "demo",
	})
	if got.Title != "Apache-2.0 许可证合规项" {
		t.Fatalf("license title was polluted by a vulnerability/module label: %#v", got)
	}
	if strings.Contains(got.Title, "XSS") || strings.Contains(got.Title, "漏洞") || !strings.Contains(got.Description, "不是 XSS、CSRF") {
		t.Fatalf("license was still presented as a code vulnerability: %#v", got)
	}
}
