package scan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/sandbox"
)

func TestDependencyLockfilesExcludedFromAIAgentChunksWhileRetainedForScanners(t *testing.T) {
	root := t.TempDir()
	lockfiles := []string{
		"package-lock.json",
		"npm-shrinkwrap.json",
		"yarn.lock",
		"pnpm-lock.yaml",
		"composer.lock",
		"Cargo.lock",
		"poetry.lock",
		"Pipfile.lock",
		"go.sum",
		"Gemfile.lock",
		"gradle.lockfile",
		"packages.lock.json",
		"bun.lockb",
		"bun.lock",
	}
	sourceFiles := map[string]string{
		"src/app.js":     "const express = require('express');\nmodule.exports = express();\n",
		"src/service.go": "package src\nfunc Run() string { return \"ok\" }\n",
		"package.json":   `{"name":"demo","dependencies":{"express":"^4.19.2"}}`,
	}

	var allFiles []string
	for rel, body := range sourceFiles {
		full := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		allFiles = append(allFiles, full)
	}
	for _, lockName := range lockfiles {
		full := filepath.Join(root, "sub", lockName)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(`{"lockfileVersion":3,"packages":{"node_modules/demo":{"version":"1.0.0"}}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		allFiles = append(allFiles, full)
	}

	extensions := getFileExtensions("")
	for _, scannableLock := range []string{"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "composer.lock", "Cargo.lock", "poetry.lock", "Pipfile.lock", "go.sum", "Gemfile.lock"} {
		if !isScannableProjectFile(scannableLock, extensions) {
			t.Fatalf("isScannableProjectFile(%q) became false; Trivy/SBOM require lockfiles in project inventory", scannableLock)
		}
	}

	inputs, buildReport := buildAgentFileInputsWithReport(root, allFiles, 1200)
	for _, chunk := range inputs {
		for _, lockName := range lockfiles {
			if strings.Contains(strings.ToLower(chunk), strings.ToLower(lockName)) {
				t.Fatalf("lockfile %s leaked into AI Scan Agent input chunk: %s", lockName, chunk)
			}
		}
	}
	if len(inputs) != len(sourceFiles) {
		t.Fatalf("expected %d source chunks (one per non-lockfile), got %d: %v", len(sourceFiles), len(inputs), inputs)
	}

	coverage := aiAgentAuditableInputCoverageReport(root, allFiles, inputs, inputs, buildReport)
	if !coverage.Complete || len(coverage.UncoveredFiles) != 0 {
		t.Fatalf("lockfile policy exclusion penalized auditable source coverage: %+v", coverage)
	}
	if coverage.SelectedFiles != len(sourceFiles) || coverage.TotalFiles != len(sourceFiles) {
		t.Fatalf("expected auditable file coverage %d/%d, got %d/%d", len(sourceFiles), len(sourceFiles), coverage.SelectedFiles, coverage.TotalFiles)
	}
	if len(coverage.PolicyExcludedFiles) != len(lockfiles) {
		t.Fatalf("expected %d PolicyExcludedFiles, got %d: %v", len(lockfiles), len(coverage.PolicyExcludedFiles), coverage.PolicyExcludedFiles)
	}
}

func TestTrivyPackageMetadataSurvivesAgentRoundTripAndEnablesReachability(t *testing.T) {
	root := t.TempDir()
	writeFixture := func(rel, content string) string {
		full := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return full
	}
	files := []string{
		writeFixture("package.json", `{
  "name": "erp",
  "dependencies": {
    "form-data": "4.0.0",
    "unused-prod-pkg": "1.2.0"
  },
  "devDependencies": {
    "@babel/traverse": "7.20.0"
  }
}`),
		writeFixture("package-lock.json", `{
  "name": "erp",
  "lockfileVersion": 3,
  "packages": {
    "node_modules/form-data": { "version": "4.0.0" },
    "node_modules/unused-prod-pkg": { "version": "1.2.0" },
    "node_modules/@babel/traverse": { "version": "7.20.0", "dev": true }
  }
}`),
		writeFixture("src/upload.js", "const FormData = require('form-data');\nmodule.exports = new FormData();\n"),
	}

	task := &models.ScanTask{}
	task.ID = "task-1204"
	task.ProjectID = "proj-1204"
	toolRes := sandbox.ToolScanResult{Tool: "trivy", Success: true}

	seedFindings := []models.Finding{
		modelFindingFromExternalTool(task, root, toolRes, sandbox.ToolFinding{
			Tool: "trivy", FindingType: "dependency", RuleID: "CVE-2025-7783",
			Severity: "critical", FilePath: "package-lock.json", LineNumber: 5,
			CWE: "CWE-1104", PackageName: "form-data", InstalledVersion: "4.0.0",
			FixedVersion: "2.5.4, 3.0.4, 4.0.4", AdvisoryTitle: "Unsafe random boundary in form-data",
		}),
		modelFindingFromExternalTool(task, root, toolRes, sandbox.ToolFinding{
			Tool: "trivy", FindingType: "dependency", RuleID: "CVE-2025-1001",
			Severity: "medium", FilePath: "package-lock.json", LineNumber: 6,
			CWE: "CWE-1104", PackageName: "unused-prod-pkg", InstalledVersion: "1.2.0",
			FixedVersion: "1.2.5", AdvisoryTitle: "Denial of service",
		}),
		modelFindingFromExternalTool(task, root, toolRes, sandbox.ToolFinding{
			Tool: "trivy", FindingType: "dependency", RuleID: "CVE-2023-45133",
			Severity: "high", FilePath: "package-lock.json", LineNumber: 7,
			CWE: "CWE-1104", PackageName: "@babel/traverse", InstalledVersion: "7.20.0",
			FixedVersion: "7.23.2", AdvisoryTitle: "Arbitrary code execution",
		}),
	}

	// Verify multi-branch FixedVersion filtered out 2.5.4 and 3.0.4 for 4.0.0.
	if strings.Contains(seedFindings[0].Suggestion, "2.5.4") || strings.Contains(seedFindings[0].Suggestion, "3.0.4") || !strings.Contains(seedFindings[0].Suggestion, "4.0.4") {
		t.Fatalf("expected FixedVersion downgrade suggestion filtered to 4.0.4, got: %s", seedFindings[0].Suggestion)
	}

	// Round-trip: models.Finding -> ai.FindingInput -> checkpoint compaction -> models.Finding.
	agentInputs := modelFindingsToAgentInputs(seedFindings)
	compacted := compactAgentCheckpointSnapshot(agentInputs)
	roundTripped := make([]models.Finding, 0, len(compacted))
	for _, in := range compacted {
		f, ok := agentInputToModelFinding(task, root, in)
		if !ok {
			t.Fatalf("agentInputToModelFinding rejected %+v", in)
		}
		roundTripped = append(roundTripped, f)
	}

	wantMeta := []struct {
		pkg, installed, fixed string
	}{
		{"form-data", "4.0.0", "4.0.4"},
		{"unused-prod-pkg", "1.2.0", "1.2.5"},
		{"@babel/traverse", "7.20.0", "7.23.2"},
	}
	for i, want := range wantMeta {
		pkg, ver, fixed := toolDependencyMetadataFromEvidence(roundTripped[i].EvidenceJSON)
		if pkg != want.pkg || ver != want.installed || fixed != want.fixed {
			t.Fatalf("finding %d lost Trivy metadata across round-trip: got (%q, %q, %q), want (%q, %q, %q)",
				i, pkg, ver, fixed, want.pkg, want.installed, want.fixed)
		}
		// Also verify checkpoint restoration helper preserves all three fields.
		ckptEvidence := restoredToolEvidenceJSONWithPackage(
			compacted[i].Scanner, compacted[i].ToolFindingType, compacted[i].ToolRuleID,
			compacted[i].ToolPackageName, compacted[i].ToolInstalledVersion, compacted[i].ToolFixedVersion,
			compacted[i].Title, compacted[i].Description, compacted[i].Suggestion,
		)
		cPkg, cVer, cFixed := toolDependencyMetadataFromEvidence(ckptEvidence)
		if cPkg != want.pkg || cVer != want.installed || cFixed != want.fixed {
			t.Fatalf("checkpoint evidence lost package metadata: got (%q, %q, %q)", cPkg, cVer, cFixed)
		}
	}

	reached, counts := applyDependencyReachability(root, files, roundTripped)
	if counts[dependencyReachabilityUnknown] != 0 {
		t.Fatalf("expected 0 unknown reachability results after round-trip, got counts=%v", counts)
	}
	if counts[dependencyReachabilityImported] != 1 || counts[dependencyReachabilityUnreachable] != 1 || counts[dependencyReachabilityDevOnly] != 1 {
		t.Fatalf("expected 1 imported, 1 unreachable, 1 dev_only, got counts=%v", counts)
	}
	if strings.Contains(reached[0].Tags, "component_risk") {
		t.Fatalf("imported production dependency form-data should not be tagged component_risk: %s", reached[0].Tags)
	}
	if !strings.Contains(reached[1].Tags, "component_risk") || !strings.Contains(reached[2].Tags, "component_risk") {
		t.Fatalf("unreachable and dev_only dependencies must be tagged component_risk: [1]=%s [2]=%s", reached[1].Tags, reached[2].Tags)
	}
}

func TestDependencyPackageNameFallbackFromLocalizedTitle(t *testing.T) {
	cases := []struct {
		name    string
		finding models.Finding
		want    string
	}{
		{
			name: "legacy_evidence_without_package_extracts_scoped_npm",
			finding: models.Finding{
				Scanner:      "trivy",
				Title:        "@babel/helpers：存在正则表达式复杂度漏洞（CVE-2024-1234）",
				EvidenceJSON: restoredToolEvidenceJSONWithType("trivy", "dependency", "CVE-2024-1234", "@babel/helpers：存在正则表达式复杂度漏洞（CVE-2024-1234）", "desc", "fix"),
			},
			want: "@babel/helpers",
		},
		{
			name: "legacy_evidence_without_package_extracts_plain_pkg",
			finding: models.Finding{
				Scanner:      "trivy",
				Title:        "form-data：存在已知安全漏洞（CVE-2025-7783）",
				EvidenceJSON: `{"tool":"trivy","finding_type":"dependency","rule_id":"CVE-2025-7783"}`,
			},
			want: "form-data",
		},
		{
			name: "excludes_generic_chinese_placeholder",
			finding: models.Finding{
				Scanner:      "trivy",
				Title:        "第三方依赖：存在已知安全漏洞",
				EvidenceJSON: `{"tool":"trivy","finding_type":"dependency","rule_id":"CVE-2025-0001"}`,
			},
			want: "",
		},
		{
			name: "excludes_unknown_component_placeholder_and_scanner_prefix",
			finding: models.Finding{
				Scanner:      "trivy",
				Title:        "未知组件：存在已知安全漏洞",
				EvidenceJSON: `{"tool":"trivy","finding_type":"dependency","rule_id":"CVE-2025-0002","original":{"title":"trivy：检测到安全问题（CVE-2025-0002）"}}`,
			},
			want: "",
		},
		{
			name: "ignores_non_dependency_finding_type",
			finding: models.Finding{
				Scanner:      "trivy",
				Title:        "nginx：配置基线问题",
				EvidenceJSON: `{"tool":"trivy","finding_type":"misconfiguration","rule_id":"DS-0001"}`,
			},
			want: "",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := dependencyPackageName(tc.finding); got != tc.want {
				t.Fatalf("dependencyPackageName() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestTrivyMultiBranchFixedVersionAvoidsDowngradeSuggestions(t *testing.T) {
	cases := []struct {
		name      string
		installed string
		fixedCSV  string
		wantFixed string
		wantNoFix bool
	}{
		{
			name:      "same_major_filters_older_maintenance_branches",
			installed: "4.0.0",
			fixedCSV:  "2.5.4, 3.0.4, 4.0.4",
			wantFixed: "4.0.4",
		},
		{
			name:      "picks_lowest_applicable_in_same_major",
			installed: "4.0.1",
			fixedCSV:  "2.5.4, 4.0.8, 4.0.4, 5.0.0",
			wantFixed: "4.0.4",
		},
		{
			name:      "falls_back_to_sorted_higher_majors_when_current_major_unfixed",
			installed: "3.2.0",
			fixedCSV:  "2.5.4, 5.1.0, 4.0.4",
			wantFixed: "4.0.4, 5.1.0",
		},
		{
			name:      "all_versions_below_installed_suppresses_downgrade",
			installed: "4.0.0",
			fixedCSV:  "2.5.4, 3.0.4",
			wantFixed: "",
			wantNoFix: true,
		},
		{
			name:      "non_semver_distro_version_preserved_verbatim",
			installed: "1:7.88.1-10+deb12u4",
			fixedCSV:  "1:7.88.1-10+deb12u5",
			wantFixed: "1:7.88.1-10+deb12u5",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := sandbox.LocalizeToolFindingChinese(sandbox.ToolFinding{
				Tool:             "trivy",
				FindingType:      "dependency",
				RuleID:           "CVE-2025-7783",
				Severity:         "high",
				FilePath:         "package-lock.json",
				LineNumber:       42,
				PackageName:      "form-data",
				InstalledVersion: tc.installed,
				FixedVersion:     tc.fixedCSV,
				AdvisoryTitle:    "Improper randomness",
			})
			if got.FixedVersion != tc.wantFixed {
				t.Fatalf("FixedVersion = %q, want %q", got.FixedVersion, tc.wantFixed)
			}
			if tc.wantNoFix {
				if !strings.Contains(got.Suggestion, "暂未提供") || strings.Contains(got.Suggestion, "2.5.4") {
					t.Fatalf("expected no-fix message without downgrade version, got: %s", got.Suggestion)
				}
			} else if !strings.Contains(got.Suggestion, tc.wantFixed) || strings.Contains(got.Suggestion, "2.5.4") {
				t.Fatalf("expected suggestion to recommend %q without downgrade, got: %s", tc.wantFixed, got.Suggestion)
			}
		})
	}
}
