package sandbox

import (
	"strings"
	"testing"
)

func TestParseOSVScannerNestedPackagesWithFixMetadata(t *testing.T) {
	fixture := `{"results":[{"source":{"path":"go.mod"},"packages":[{"package":{"name":"example.org/lib","version":"1.2.3","ecosystem":"Go"},"vulnerabilities":[{"id":"GO-2026-0001","aliases":["CVE-2026-0001"],"summary":"test vulnerability","database_specific":{"severity":"HIGH"},"affected":[{"ranges":[{"events":[{"fixed":"1.2.4"}]}]}]}]}]}]}`
	result := parseOSVScannerResult(ExecutionResult{Success: true, Stdout: fixture})
	if len(result.Findings) != 1 {
		t.Fatalf("expected one OSV finding, got %d: %s", len(result.Findings), result.Error)
	}
	finding := result.Findings[0]
	if finding.FilePath != "go.mod" || finding.RuleID != "GO-2026-0001" || finding.Severity != "high" {
		t.Fatalf("unexpected OSV finding: %+v", finding)
	}
	if finding.PackageName != "example.org/lib" || finding.InstalledVersion != "1.2.3" || finding.FixedVersion != "1.2.4" {
		t.Fatalf("OSV package metadata was not preserved: %+v", finding)
	}
	if !strings.Contains(finding.Message, "1.2.4") || !strings.Contains(finding.Message, "CVE-2026-0001") {
		t.Fatalf("OSV aliases/fix were not preserved: %s", finding.Message)
	}
}

func TestParseGosecResult(t *testing.T) {
	fixture := `{"Issues":[{"severity":"HIGH","confidence":"HIGH","rule_id":"G204","details":"Subprocess launched with variable","file":"cmd/app.go","code":"exec.Command(name)","line":"42","cwe":{"id":"78"}}]}`
	result := parseGosecResult(ExecutionResult{Success: false, ExitCode: 1, Stdout: fixture})
	if !result.Success || len(result.Findings) != 1 {
		t.Fatalf("expected parsed gosec finding: %+v", result)
	}
	if result.Findings[0].CWE != "CWE-78" || result.Findings[0].LineNumber != 42 {
		t.Fatalf("unexpected gosec finding: %+v", result.Findings[0])
	}
}

func TestParsePipAuditResult(t *testing.T) {
	fixture := `[{"name":"demo","version":"1.0","vulns":[{"id":"PYSEC-2026-1","aliases":["CVE-2026-2"],"description":"demo issue","fix_versions":["1.1"]}]}]`
	result := parsePipAuditResult(ExecutionResult{Success: false, ExitCode: 1, Stdout: fixture}, "requirements.txt")
	if !result.Success || len(result.Findings) != 1 {
		t.Fatalf("expected parsed pip-audit finding: %+v", result)
	}
	if !strings.Contains(result.Findings[0].Message, "1.1") {
		t.Fatalf("fix version missing: %s", result.Findings[0].Message)
	}
	if finding := result.Findings[0]; finding.PackageName != "demo" || finding.InstalledVersion != "1.0" || finding.FixedVersion != "1.1" {
		t.Fatalf("pip-audit package metadata was not preserved: %+v", finding)
	}
}
func TestParseBanditResultWithCWEObject(t *testing.T) {
	fixture := `{"results":[{"test_id":"B602","test_name":"subprocess_popen_with_shell_equals_true","issue_text":"subprocess call with shell=True","issue_severity":"HIGH","issue_confidence":"HIGH","filename":"app.py","line_number":12,"line_range":[12],"code":"11 cmd = input()\n12 subprocess.Popen(cmd, shell=True)","issue_cwe":{"id":78,"link":"https://cwe.mitre.org/data/definitions/78.html"}}]}`
	result := parseBanditResult(ExecutionResult{Success: false, ExitCode: 1, Stdout: fixture})
	if result.Error != "" || len(result.Findings) != 1 {
		t.Fatalf("expected one Bandit finding, got %+v", result)
	}
	finding := result.Findings[0]
	if finding.CWE != "CWE-78" || finding.LineNumber != 12 || !strings.Contains(finding.CodeSnippet, "subprocess.Popen") {
		t.Fatalf("unexpected Bandit finding: %+v", finding)
	}
}

func TestParseTruffleHogFilesystemAndGitMetadata(t *testing.T) {
	fixture := strings.Join([]string{
		`{"SourceMetadata":{"Data":{"Filesystem":{"file":"config/.env","line":7}}},"DetectorName":"AWS","Verified":true}`,
		`{"SourceMetadata":{"Data":{"Git":{"file":"legacy/key.txt","line":4}}},"DetectorName":"PrivateKey","Verified":false}`,
	}, "\n")
	result := parseTruffleHogResult(ExecutionResult{Success: true, Stdout: fixture})
	if result.Error != "" || len(result.Findings) != 2 {
		t.Fatalf("expected two TruffleHog findings, got %+v", result)
	}
	if result.Findings[0].FilePath != "config/.env" || result.Findings[0].LineNumber != 7 {
		t.Fatalf("filesystem metadata was not parsed: %+v", result.Findings[0])
	}
	if result.Findings[1].FilePath != "legacy/key.txt" || result.Findings[1].LineNumber != 4 {
		t.Fatalf("git metadata was not parsed: %+v", result.Findings[1])
	}
}

func TestParseTruffleHogPreservesFailureWithPartialFindings(t *testing.T) {
	fixture := `{"SourceMetadata":{"Data":{"Filesystem":{"file":"config/.env","line":7}}},"DetectorName":"AWS","Verified":true}`
	result := parseTruffleHogResult(ExecutionResult{Success: false, ExitCode: -1, Error: "execution timeout", Stdout: fixture})
	if len(result.Findings) != 1 {
		t.Fatalf("expected the partial finding to be retained, got %+v", result)
	}
	if !strings.Contains(result.Error, "execution timeout") {
		t.Fatalf("expected the execution failure to remain visible, got %+v", result)
	}
}
