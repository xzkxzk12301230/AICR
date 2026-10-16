package ai

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

// workflowCandidate is idurar invoiceController/update.js:70 (CWE-841): the
// update writes the client body, and nothing in source says which invoice
// status transitions the product allows.
func workflowCandidate() FindingInput {
	return FindingInput{CandidateID: "w1", FilePath: "update.js", LineNumber: 70, EndLine: 72, CWE: "CWE-841", Category: "业务流程状态跳转校验缺失", Title: "发票更新未约束状态机", Severity: "medium", Scanner: "ai_llm", Tags: []string{"business_chain_audit"},
		CodeSnippet: "const result = await Model.findOneAndUpdate({ _id: req.params.id }, body, { new: true });", FunctionCode: "const update = async (Model, req, res) => { const body = req.body; }"}
}

const invoiceRuleGap = "business_rule: 已支付、已取消发票是否允许编辑，允许的状态流转顺序"

func TestBusinessRuleIsExternalOnlyForLogicFindings(t *testing.T) {
	if !findingUsesLogicEvidence(workflowCandidate()) {
		t.Fatal("fixture: the workflow candidate is not a logic finding")
	}
	gap := func(values ...string) findingVerificationDecision {
		return findingVerificationDecision{MissingEvidence: values}
	}
	if !findingDecisionHasExternalGap(workflowCandidate(), gap(invoiceRuleGap)) {
		t.Fatal("a stated business rule was not an external gap for a logic finding")
	}
	if findingDecisionHasExternalGap(recoveryCandidate(), gap(invoiceRuleGap)) {
		t.Fatal("a taint finding escaped local verification with a business_rule gap")
	}
	for _, empty := range []string{"business_rule:", "business_rule: ", "business_rule"} {
		if findingDecisionHasExternalGap(workflowCandidate(), gap(empty)) {
			t.Fatalf("an empty business_rule gap was accepted: %q", empty)
		}
	}
	if recoveryGapsAllExternal(workflowCandidate(), gap(invoiceRuleGap, "invoice status guard")) {
		t.Fatal("a local gap beside the business rule was treated as external")
	}
	// 2026-10-15 idurar invoiceController/remove.js:9: "may one admin delete
	// another admin's invoice" is the source's ownership model, not a rule
	// for a product owner.
	idor := FindingInput{CWE: "CWE-639", Title: "发票删除缺少对象归属校验（IDOR）", Category: "访问控制缺陷", Scanner: "ai_llm", Tags: []string{"business_chain_audit"}}
	if !findingUsesLogicEvidence(idor) {
		t.Fatal("fixture: the IDOR candidate is not a logic finding")
	}
	if findingDecisionHasExternalGap(idor, gap("business_rule: 同一公司内多个管理员之间，发票删除是否要求仅创建者可删除")) {
		t.Fatal("an authorization candidate escaped its ownership decision with a business_rule gap")
	}
}

// Four rounds browsing for a rule the source never states end as a business
// question, not as unfinished automation.
func TestRoundLimitWithOnlyABusinessRuleGapIsNotBlocked(t *testing.T) {
	run := func(f FindingInput, gaps string, rounds int) (FindingInput, findingVerificationDecision) {
		var replies []string
		for i := 0; i < evidenceRecoveryProgressRounds; i++ {
			replies = append(replies, fmt.Sprintf(`{"verification_status":"needs_review","verification_reason":"源码未定义状态机","missing_evidence":[%s],"evidence_requests":[{"kind":"source","file_path":"Form%d.jsx"}]}`, gaps, i))
		}
		llm := &recoveryLLM{replies: replies}
		input := AgentInput{Context: map[string]string{"verification_source_complete": "true"}, ResolveFindingEvidence: func(_ context.Context, _ FindingInput, r []EvidenceRequest) EvidenceLookupResult {
			return EvidenceLookupResult{Complete: true, References: []RepositorySourceReference{recoveryRef(strings.TrimSuffix(r[0].FilePath, ".jsx"))}}
		}}
		f, d, validation, err := recoverVerificationEvidence(context.Background(), recoveryAdapter(llm), input, f, findingVerificationDecision{VerificationStatus: "needs_review", EvidenceRequests: []EvidenceRequest{{Kind: "source", FilePath: "create.js"}}}, AgentConfirmer)
		if err != nil || len(llm.prompts) != rounds {
			t.Fatalf("fixture: %v after %d rounds, want %d", err, len(llm.prompts), rounds)
		}
		d, _ = tightenVerificationDecisionForCoverage(f, d, validation)
		return f, d
	}

	// Lookups cannot supply a business rule: no progress rounds for it.
	f, d := run(workflowCandidate(), `"`+invoiceRuleGap+`"`, evidenceRecoveryRounds)
	if f.EvidenceRecovery.Blocked || f.EvidenceRecovery.StopReason != "external_evidence_required" || d.VerificationStatus != "needs_review" {
		t.Fatalf("a business-rule-only gap stayed unfinished automation: %#v %#v", f.EvidenceRecovery, d)
	}
	if len(d.MissingEvidence) != 1 || !businessRuleGap(d.MissingEvidence[0]) {
		t.Fatalf("the business rule must be the only remaining gap, without incomplete markers: %v", d.MissingEvidence)
	}

	// A local gap beside the rule, or a taint finding, keeps progressing to
	// the round bound and stops blocked.
	for name, c := range map[string]struct {
		f    FindingInput
		gaps string
	}{
		"local gap":     {workflowCandidate(), `"` + invoiceRuleGap + `","invoice status guard"`},
		"taint finding": {recoveryCandidate(), `"` + invoiceRuleGap + `"`},
	} {
		f, _ := run(c.f, c.gaps, evidenceRecoveryProgressRounds)
		if !f.EvidenceRecovery.Blocked || f.EvidenceRecovery.StopReason != "round_limit" {
			t.Fatalf("%s: left the round limit unblocked: %#v", name, f.EvidenceRecovery)
		}
	}
}
