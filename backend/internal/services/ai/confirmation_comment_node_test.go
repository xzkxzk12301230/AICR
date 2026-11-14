package ai

import (
	"strings"
	"testing"
)

// blindSQLFixtureWithComment adds the commented-out guard a judge cites as
// context, as in authUser.js:34 ("//     httpOnly: true,") on 2026-10-14.
func blindSQLFixtureWithComment() (FindingInput, findingVerificationDecision) {
	f, d := blindSQLFixture()
	ref := &f.RepositoryEvidence.References[0]
	ref.Code += "\n// if (!id.matches(\"\\\\d+\")) throw new IllegalArgumentException();"
	ref.EndLine = 12
	return f, d
}

func commentNode(evidence string) FindingChainNode {
	return FindingChainNode{Role: "defense", Name: "disabled check", FilePath: "src/Dao.java", Line: 12, Evidence: evidence}
}

func TestVerbatimCommentNodeDoesNotVoidASourceBoundDecision(t *testing.T) {
	f, d := blindSQLFixtureWithComment()
	d.ChainNodes = append(d.ChainNodes, commentNode(`// if (!id.matches("\\d+")) throw new IllegalArgumentException();`))
	if errors := confirmationContractErrors(f, d); len(errors) != 0 {
		t.Fatalf("a verbatim comment beside bound code voided the decision: %v", errors)
	}
	for _, node := range bindIndependentDecisionNodes(f, d) {
		if node.Line == 12 {
			t.Fatal("a comment was persisted as a source-bound node")
		}
	}

	// Rejections too: the WebSecurityConfig judge cited a class comment
	// beside the credential statement.
	d.VerificationStatus, d.DangerousCall, d.DefenseEffectiveness = "rejected", "disproven", "effective"
	if errors := confirmationContractErrors(f, d); len(errors) != 0 {
		t.Fatalf("a verbatim comment voided a source-bound rejection: %v", errors)
	}
}

func TestCommentNodesStillProveNothing(t *testing.T) {
	f, d := blindSQLFixtureWithComment()
	// A quote that is not the supplied comment remains fabricated.
	d.ChainNodes = append(d.ChainNodes, commentNode(`// id is validated upstream`))
	if errors := confirmationContractErrors(f, d); len(errors) == 0 || !strings.Contains(strings.Join(errors, ";"), "must quote the supplied original statement") {
		t.Fatalf("an invented comment was accepted: %v", errors)
	}
	// A decision resting only on a comment has no source-bound node.
	_, d = blindSQLFixtureWithComment()
	d.VerificationStatus, d.DangerousCall, d.DefenseEffectiveness = "rejected", "disproven", "effective"
	d.ChainNodes = []FindingChainNode{commentNode(`// if (!id.matches("\\d+")) throw new IllegalArgumentException();`)}
	if errors := confirmationContractErrors(f, d); !strings.Contains(strings.Join(errors, ";"), "no independently source-bound") {
		t.Fatalf("a comment-only rejection passed: %v", errors)
	}
}

// 2026-10-14 java MD5.java:34: the analyzer read the category "弱加密", but
// the blind confirmer only sees the CWE identity, and CWE-916 had none, so it
// demanded attacker controllability for a weak password hash.
func TestWeakPasswordHashIsIntrinsicInBlindReview(t *testing.T) {
	f := FindingInput{CWE: "CWE-916", Title: "口令哈希强度不足", Category: "弱加密/密码学风险", VulnerabilityType: "口令哈希强度不足", FilePath: "MD5.java", LineNumber: 34}
	if !findingUsesIntrinsicEvidence(blindConfirmationFinding(f)) {
		t.Fatal("blind review lost the intrinsic classification of CWE-916")
	}
	d := findingVerificationDecision{VerificationStatus: "confirmed", ExternalControllability: "unknown", VariableConnectivity: "unknown", DangerousCall: "proven", DefenseEffectiveness: "absent"}
	for _, e := range verificationRepairErrors(blindConfirmationFinding(f), d) {
		if strings.HasPrefix(e, "external_controllability") {
			t.Fatalf("an intrinsic weakness required attacker controllability: %v", e)
		}
	}
}

// 2026-10-14 idurar setup.js:21: a missing Joi import (a guaranteed
// ReferenceError, dimension "bug") was held to the taint contract.
func TestQualityDefectsAreIntrinsicInBlindReview(t *testing.T) {
	bug := FindingInput{Dimension: "bug", Title: "未导入 Joi 导致运行时 ReferenceError", Category: "敏感信息泄露", VulnerabilityType: "未导入 Joi 导致运行时 ReferenceError", FilePath: "setup.js", LineNumber: 21}
	if blind := blindConfirmationFinding(bug); !findingUsesIntrinsicEvidence(blind) || confirmationCategory(blind) != "intrinsic" {
		t.Fatalf("a quality defect lost its intrinsic contract in blind review: %q", confirmationCategory(blind))
	}
	sql := FindingInput{Dimension: "security", Title: "SQL 注入", CWE: "CWE-89", FilePath: "Dao.java", LineNumber: 11}
	if findingUsesIntrinsicEvidence(blindConfirmationFinding(sql)) {
		t.Fatal("a security taint finding became intrinsic")
	}
}

func TestBusinessChainPromptCarriesRepositoryFacts(t *testing.T) {
	packet := BusinessChainPacket{RepositoryFacts: []string{"主机检索：在全部 2 个扫描源码文件中未发现租户/组织/公司/工作区作用域标识"}}
	messages := businessChainMessagesWithLookupReview(BusinessChainJob{ID: "job"}, packet, nil, nil, nil, 200000, nil)
	joined := messages[0].Content + messages[1].Content
	if !strings.Contains(joined, `"repository_facts":["主机检索`) || !strings.Contains(joined, "mark tenant_isolation not_applicable") || !strings.Contains(joined, "this establishes only the reported search scope") || strings.Contains(joined, "that module does not exist") {
		t.Fatalf("the tenant scope fact or its rule did not reach the model: %s", joined)
	}
}
