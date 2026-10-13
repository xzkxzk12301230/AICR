package ai

// Regression cases recorded on 2026-09-27 (formerly false_positive_0927_test.go).

import (
	"strings"
	"testing"
)

func TestCleartextStorageDeclarationTriggersTargetedRecovery(t *testing.T) {
	f := FindingInput{FilePath: "SysGitManage.java", LineNumber: 50, CWE: "CWE-312", Title: "敏感信息明文存储", ClassName: "SysGitManage", CodeSnippet: `@TableField(value="SECRET_", jdbcType=JdbcType.VARCHAR) private String secret;`}
	d := findingVerificationDecision{VerificationStatus: "confirmed", DangerousCall: "proven", DefenseEffectiveness: "absent", ChainNodes: []FindingChainNode{{Role: "sink", FilePath: f.FilePath, Line: 50, Evidence: f.CodeSnippet}}}
	if !evidenceRecoveryNeeded(f, d) || len(verificationRepairErrors(f, d)) == 0 {
		t.Fatal("annotation-only confirmation bypassed recovery")
	}
	requests := recoveryRequests(f, d)
	if len(requests) != 2 || requests[1].Kind != "persistence_mapping" || requests[1].Symbol != f.ClassName {
		t.Fatalf("requests=%+v", requests)
	}
	got, reason := tightenVerificationDecisionForCoverage(f, d, AgentInput{})
	if got.VerificationStatus != "needs_review" || reason != "storage_write_evidence_required" {
		t.Fatalf("verdict=%+v reason=%s", got, reason)
	}
	if !strings.Contains(verificationPromptForFinding("custom", f), storageVerificationInstruction) {
		t.Fatal("storage contract absent from custom prompt")
	}
}

func TestStorageWriteMustComeFromSuppliedSource(t *testing.T) {
	f := FindingInput{CWE: "CWE-312", FilePath: "Entity.java", CodeSnippet: "private String secret;"}
	write := "mapper.insert(entity);"
	d := findingVerificationDecision{VerificationStatus: "confirmed", DangerousCall: "proven", DefenseEffectiveness: "absent", ChainNodes: []FindingChainNode{{Role: "sink", FilePath: "Writer.java", Line: 20, Evidence: write}}}
	if storageDecisionHasWrite(f, d) {
		t.Fatal("invented write accepted")
	}
	f.RepositoryEvidence = &RepositoryEvidence{References: []RepositorySourceReference{{FilePath: "Writer.java", Line: 19, EndLine: 21, Code: "entity.setSecret(password);\n" + write + "\n}"}}}
	if !storageDecisionHasWrite(f, d) || evidenceRecoveryNeeded(f, d) {
		t.Fatal("actual retrieved write was not usable")
	}
	d.ChainNodes[0].Line = 19
	if storageDecisionHasWrite(f, d) {
		t.Fatal("a write on another line was accepted")
	}
	d.ChainNodes[0].Line = 20
	d.ChainNodes[0].FilePath = "other/Writer.java"
	if storageDecisionHasWrite(f, d) {
		t.Fatal("a different file supplied the write proof")
	}
	d.ChainNodes[0].FilePath = "Writer.java"
	f.RepositoryEvidence.References[0].FilePath = "module/Writer.java"
	if storageDecisionHasWrite(f, d) {
		t.Fatal("basename-only match supplied the write proof")
	}
	f.RepositoryEvidence.References[0].FilePath = "Writer.java"
	f.RepositoryEvidence.References[0].Code = "/*\n" + write + "\n*/"
	if storageDecisionHasWrite(f, d) {
		t.Fatal("a write inside a multiline comment was accepted")
	}
	f.RepositoryEvidence.References[0].Code = "entity.setSecret(password);\n" + write + "\n}"
	local := FindingInput{FilePath: "Writer.java", LineNumber: 19, CodeSnippet: "19 | entity.setSecret(password);\n20 | mapper.insert(entity);"}
	if !storageDecisionHasWrite(local, d) {
		t.Fatal("numbered source write was lost")
	}
	d.ChainNodes[0].Line = 19
	if storageDecisionHasWrite(local, d) {
		t.Fatal("numbered snippet accepted a neighboring write")
	}
	d.ChainNodes[0].Line = 20
	d.DefenseEffectiveness = "effective"
	got, _ := tightenVerificationDecisionForCoverage(f, d, AgentInput{})
	if got.VerificationStatus != "rejected" {
		t.Fatal("effective transform was ignored")
	}
}

func TestStorageStatementIsNotQuotedDocumentation(t *testing.T) {
	for _, code := range []string{`// mapper.insert(entity);`, `String help = "mapper.insert(entity);";`, `@TableField("SECRET_") private String secret;`, `/* mapper.save(entity) */`} {
		if storageExecutableWrite(code) {
			t.Fatalf("non-write accepted: %s", code)
		}
	}
	for _, code := range []string{`mapper.insert(entity);`, `file_put_contents($path, $secret);`, `statement.executeUpdate();`, `os.WriteFile(path, secret, 0600)`} {
		if !storageExecutableWrite(code) {
			t.Fatalf("actual write missed: %s", code)
		}
	}
}
