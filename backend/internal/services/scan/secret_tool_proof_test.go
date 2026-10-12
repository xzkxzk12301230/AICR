package scan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/sandbox"
)

func TestTruffleHogJDBCHitRequiresCredentialAtReportedLine(t *testing.T) {
	root := t.TempDir()
	file := "rx-datasource-edit.vue"
	lines := make([]string, 230)
	for i := range lines {
		lines[i] = "// ordinary source"
	}
	url := `jdbc:mysql://localhost:3306/dbName?useUnicode=true&useSSL=false`
	lines[119] = `val: "` + url + `"`
	lines[161] = `return Api.getFormDataSourceDef(id);`
	lines[199] = `url = "jdbc:mysql://db.internal:3306/app?user=svc&password=s3cureP4ssword!";`
	if err := os.WriteFile(filepath.Join(root, file), []byte(strings.Join(lines, "\n")), 0600); err != nil {
		t.Fatal(err)
	}
	base := sandbox.ToolFinding{Tool: "trufflehog", RuleID: "JDBC", FilePath: file}
	plain := base
	plain.LineNumber, plain.SecretRaw = 120, url
	if secretToolFindingHasLocalProof(root, plain) {
		t.Fatal("plain JDBC connection address was treated as leaked credentials")
	}
	wrongLine := plain
	wrongLine.LineNumber = 162
	if secretToolFindingHasLocalProof(root, wrongLine) {
		t.Fatal("a detector hit from another line was attributed to an unrelated method")
	}
	real := base
	real.LineNumber = 200
	real.SecretRaw = `jdbc:mysql://db.internal:3306/app?user=svc&password=s3cureP4ssword!`
	if !secretToolFindingHasLocalProof(root, real) {
		t.Fatal("line-bound JDBC credential was lost")
	}
	finding := modelFindingFromExternalTool(&models.ScanTask{}, root, sandbox.ToolScanResult{Tool: "trufflehog", RawOutput: `{"Raw":"s3cureP4ssword!"}`}, real)
	if !findingHasStableSecretToolEvidence(finding) || finding.VerificationStatus != "not_required" {
		t.Fatalf("verified local evidence was not recognized: %s", finding.VerificationStatus)
	}
	if strings.Contains(finding.EvidenceJSON, `\"Raw\"`) || strings.Contains(finding.EvidenceJSON, `raw_output`) {
		t.Fatal("unrelated raw scanner output leaked into persisted tool evidence")
	}
	legacy := finding
	legacy.EvidenceJSON = `{"tool":"trufflehog","finding_type":"secret","rule_id":"JDBC"}`
	if findingHasStableSecretToolEvidence(legacy) || bypassesLLMChainVerification(legacy) {
		t.Fatal("rule name and location alone bypassed verification")
	}
	if decision := evaluateFindingEvidenceContractWithPolicy(legacy, findingEvidencePolicy{AutoRejectUnproven: true}); decision.Action != "false_positive" {
		t.Fatalf("unproven legacy detector hit entered review or formal results: %#v", decision)
	}
}

func TestGitleaksHitRequiresExactLocalValue(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "settings.yml"), []byte("api_key: 'AbCdEf1234567890'\nother: value\n"), 0600); err != nil {
		t.Fatal(err)
	}
	f := sandbox.ToolFinding{Tool: "gitleaks", RuleID: "generic-api-key", FilePath: "settings.yml", LineNumber: 1, SecretRaw: "AbCdEf1234567890"}
	if !secretToolFindingHasLocalProof(root, f) {
		t.Fatal("exact secret scanner value was rejected")
	}
	f.LineNumber = 2
	if secretToolFindingHasLocalProof(root, f) {
		t.Fatal("secret from another line was accepted")
	}
	if err := os.WriteFile(filepath.Join(root, "bundle.zip"), []byte("AbCdEf1234567890\n"), 0600); err != nil {
		t.Fatal(err)
	}
	f.FilePath, f.LineNumber = "bundle.zip", 1
	if secretToolFindingHasLocalProof(root, f) {
		t.Fatal("binary artifact bytes were treated as a source-line secret")
	}
}

func TestConfirmedLogicCandidateWithNegativeVerifierReasonIsRejected(t *testing.T) {
	finding := models.Finding{
		Scanner: "logic_semantic", Title: "对象级授权缺失（IDOR/BOLA）", Category: "访问控制",
		FilePath: "OsPlatformIntegrateController.java", LineNumber: 417,
		CodeSnippet:        `417 | userService.getById(currentUser.getUserId());`,
		VerificationStatus: "confirmed", Status: "confirmed",
		VerificationReason: "unBind 使用当前登录用户ID，未发现对象级授权缺失。请求参数未被使用，外部无法控制目标对象。",
	}
	decision := evaluateFindingEvidenceContractWithPolicy(finding, findingEvidencePolicy{AutoRejectUnproven: true})
	if decision.Action != "false_positive" {
		t.Fatalf("contradictory confirmed verdict was accepted: %#v", decision)
	}
	if FindingIsFormal(finding) {
		t.Fatal("historical contradictory confirmed verdict remained visible as a formal finding")
	}
	positive := finding
	positive.VerificationReason = "未发现对象级授权校验，请求参数可控制目标对象。"
	if findingHasExplicitNegativeVerdict(positive) {
		t.Fatal("absence of an authorization check was misread as a negative verdict")
	}
}
