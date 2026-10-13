package scan

// Regression cases recorded on 2026-10-13 (formerly tool_triage_1013_test.go).

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/aicr/platform/internal/models"
)

func secretToolFinding(verified bool, snippet string) models.Finding {
	evidence, _ := json.Marshal(toolFindingEvidence{Tool: "trufflehog", FindingType: "secret", RuleID: "AWS", Code: snippet, SecretProof: true, SecretVerified: verified})
	return models.Finding{Scanner: "trufflehog", FilePath: "config/app.yml", LineNumber: 3, CodeSnippet: snippet, EvidenceJSON: string(evidence), VerificationStatus: "not_required", Status: "open", CWE: "CWE-798", Title: "硬编码凭据"}
}

func TestSecretTriageRoutesUnverifiedHitsToModel(t *testing.T) {
	counts := map[string]int{}
	verified := triageSecretToolFinding(secretToolFinding(true, `aws_secret: "wJalrXUtnFEMIK7MDENGbPxRfiCYzEXAMPLEKEY"`), toolTriageOptions{RouteSecretsToModel: true}, counts)
	if verified.VerificationStatus != "not_required" || !findingHasTag(verified, secretLiveVerifiedTag) || !bypassesLLMChainVerification(verified) {
		t.Fatalf("live-verified secret must stay deterministic: %+v", verified)
	}
	if computeFindingConfidenceTier(verified) == ConfidenceTierLikely {
		t.Fatal("deterministic secret evidence is not a model-only verdict")
	}
	unverified := triageSecretToolFinding(secretToolFinding(false, `token: "ghp_r4nd0mL00kingT0kenValue12345"`), toolTriageOptions{RouteSecretsToModel: true}, counts)
	if unverified.VerificationStatus != "needs_review" || !findingHasTag(unverified, secretModelTriageTag) || bypassesLLMChainVerification(unverified) {
		t.Fatalf("unverified secret must be reviewed by the model: %+v", unverified)
	}
	inputs := modelFindingsToAgentInputs([]models.Finding{unverified})
	if len(inputs[0].Tags) == 0 || inputs[0].Tags[0] != secretModelTriageTag {
		t.Fatalf("triage tag must reach the AI stage: %v", inputs[0].Tags)
	}
	again := triageSecretToolFinding(unverified, toolTriageOptions{RouteSecretsToModel: true}, counts)
	if again.FindingMetadata != unverified.FindingMetadata {
		t.Fatal("triage must be idempotent")
	}
	public := triageSecretToolFinding(secretToolFinding(false, "key: ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC7 user@host"), toolTriageOptions{}, counts)
	if public.VerificationStatus != "rejected" || public.Status != "false_positive" {
		t.Fatalf("public key material must be rejected: %+v", public)
	}
	untouched := triageSecretToolFinding(secretToolFinding(false, `token: "ghp_r4nd0mL00kingT0kenValue12345"`), toolTriageOptions{}, counts)
	if untouched.VerificationStatus != "not_required" {
		t.Fatal("without an AI stage the deterministic verdict must be preserved (no recall loss)")
	}
}

func dependencyFinding(file, pkg string) models.Finding {
	evidence, _ := json.Marshal(toolFindingEvidence{Tool: "trivy", FindingType: "dependency", RuleID: "CVE-2024-0001", PackageName: pkg})
	return models.Finding{Scanner: "trivy", FilePath: file, LineNumber: 1, EvidenceJSON: string(evidence), CVE: "CVE-2024-0001", VerificationStatus: "not_required"}
}

func writeTree(t *testing.T, root string, files map[string]string) []string {
	t.Helper()
	var paths []string
	for name, content := range files {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, path)
	}
	return paths
}

func TestDependencyReachabilityIsConservative(t *testing.T) {
	root := t.TempDir()
	files := writeTree(t, root, map[string]string{
		"package.json":      `{"dependencies":{"lodash":"4.17.0","unused-lib":"1.0.0","pg":"8.0.0","left-pad":"1.0.0"},"devDependencies":{"jest":"29.0.0"}}`,
		"package-lock.json": `{"packages":{"node_modules/minimist":{"dev":true},"node_modules/lodash":{}}}`,
		"src/app.js":        "const _ = require('lodash');\nconst cfg = { plugin: 'left-pad' };\n",
		"test/app.test.js":  "require('unused-lib')\n",
		"requirements.txt":  "PyYAML==5.1\nrequests==2.0\n",
		"app/main.py":       "import yaml\n",
		"pom.xml":           "<project><dependencies><dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId></dependency><dependency><groupId>junit</groupId><artifactId>junit</artifactId><scope>test</scope></dependency></dependencies></project>",
	})
	findings := []models.Finding{
		dependencyFinding("package.json", "lodash"),
		dependencyFinding("package.json", "unused-lib"),
		dependencyFinding("package.json", "jest"),
		dependencyFinding("package-lock.json", "minimist"),
		dependencyFinding("package.json", "pg"),
		dependencyFinding("package-lock.json", "transitive-lib"),
		dependencyFinding("package.json", "left-pad"),
		dependencyFinding("requirements.txt", "PyYAML"),
		dependencyFinding("requirements.txt", "requests"),
		dependencyFinding("pom.xml", "org.apache.logging.log4j:log4j-core"),
		dependencyFinding("pom.xml", "junit:junit"),
	}
	findings, counts := applyDependencyReachability(root, files, findings)
	want := []string{
		dependencyReachabilityImported,    // lodash
		dependencyReachabilityUnreachable, // unused-lib: only imported by a test file
		dependencyReachabilityDevOnly,     // jest
		dependencyReachabilityDevOnly,     // minimist (lockfile dev tree)
		dependencyReachabilityUnknown,     // pg: loaded by a dialect
		dependencyReachabilityUnknown,     // transitive
		dependencyReachabilityUnknown,     // left-pad referenced as a string
		dependencyReachabilityImported,    // PyYAML -> yaml
		dependencyReachabilityUnreachable, // requests
		dependencyReachabilityUnknown,     // maven never claimed unreachable
		dependencyReachabilityDevOnly,     // junit test scope
	}
	for i, finding := range findings {
		section, _ := findingMetadataObject(finding.FindingMetadata)["dependency_reachability"].(map[string]interface{})
		if section["status"] != want[i] {
			t.Fatalf("finding %d (%s): status=%v want %s reason=%v", i, dependencyPackageName(finding), section["status"], want[i], section["reason"])
		}
	}
	if counts[dependencyReachabilityUnreachable] != 2 || counts[dependencyReachabilityDevOnly] != 3 {
		t.Fatalf("counts=%v", counts)
	}
	if !findingHasTag(findings[1], "component_risk") || findingHasTag(findings[0], "component_risk") {
		t.Fatal("only unreachable/dev-only advisories are component risks")
	}
}

func TestInformationalFindingsAreNotCountedAsVulnerabilities(t *testing.T) {
	finding := models.Finding{VerificationStatus: "confirmed", Status: "open", FindingMetadata: `{"dependency_reachability":{"status":"unreachable"}}`}
	if !FindingIsFormal(finding) || findingIsReportable(finding) || computeFindingConfidenceTier(finding) != ConfidenceTierInformational {
		t.Fatal("unreachable dependency must be informational and excluded from totals")
	}
}

func TestTrivyConfigurationLinesAreAggregated(t *testing.T) {
	trivy := func(line int) models.Finding {
		evidence := `{"tool":"trivy","finding_type":"misconfiguration","rule_id":"DS002"}`
		return models.Finding{Scanner: "trivy", FilePath: "Dockerfile", LineNumber: line, EvidenceJSON: evidence, Title: "以 root 运行"}
	}
	other := trivy(9)
	other.EvidenceJSON = `{"tool":"trivy","finding_type":"misconfiguration","rule_id":"DS026"}`
	persisted := trivy(11)
	persisted.ID = "existing"
	result, folded := aggregateTrivyConfigurationFindings([]models.Finding{trivy(7), trivy(3), other, trivy(5), persisted})
	if folded != 2 || len(result) != 3 {
		t.Fatalf("folded=%d len=%d", folded, len(result))
	}
	if result[0].LineNumber != 3 {
		t.Fatalf("the earliest line represents the group, got %d", result[0].LineNumber)
	}
	locations := findingMetadataLocations(findingMetadataObject(result[0].FindingMetadata))
	if len(locations) != 3 {
		t.Fatalf("all lines must be kept as affected locations: %v", locations)
	}
}
