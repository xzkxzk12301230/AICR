package ai

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestScan1102MixedExternalChecksAreCountedButNotClosed(t *testing.T) {
	checks := []BusinessChainCheck{
		{Status: "unknown", Reason: "local source delegates to the deployed provider", GapScope: "external_or_deployment", MissingFact: "business_rule: required order cancellation ownership policy", Evidence: []FindingChainNode{{FilePath: "app.java", Line: 1, Evidence: "provider.invoke();"}}},
		{Status: "unknown", Reason: "local validation not read"},
	}
	if businessChainExternalUnknowns(checks) != 1 || businessChainAllUnknownsExternal(checks) {
		t.Fatal("mixed gap routing wrong")
	}
	refs := []RepositorySourceReference{{FilePath: "app.java", Line: 1, EndLine: 1, Code: "provider.invoke();"}}
	if validatedBusinessChainExternalUnknowns(checks, refs) != 1 || validatedBusinessChainExternalUnknowns(checks, nil) != 0 {
		t.Fatal("external routing did not validate actual boundary source")
	}
	if !businessChainAllUnknownsExternal(checks[:1]) {
		t.Fatal("verified boundary lost")
	}
	checks[0].Evidence = nil
	if businessChainExternalUnknowns(checks) != 0 {
		t.Fatal("unsubstantiated external claim accepted")
	}
	messages := businessChainMessagesWithLookupReview(BusinessChainJob{ID: "job"}, BusinessChainPacket{}, nil, nil, nil, 200000, nil)
	joined := messages[len(messages)-1].Content
	if !strings.Contains(joined, `"gap_scope":""`) || !strings.Contains(joined, `"missing_fact":""`) || !strings.Contains(joined, "business_rule:") {
		t.Fatal("external fields absent from output template")
	}
}

func TestScan1102HighRiskCreditsRequireSourceAndStayBounded(t *testing.T) {
	f := recoveryCandidate()
	budget := NewCandidateEvidenceRecoveryBudget(6)
	for i := 0; i < 6; i++ {
		if !budget.reserveForStage(f, AgentAnalyzer) {
			t.Fatal("normal quota lost")
		}
	}
	if budget.reserveForStage(f, AgentAnalyzer) {
		t.Fatal("normal quota changed")
	}
	refs := []RepositorySourceReference{recoveryRef("A")}
	low := f
	low.Severity = "low"
	if budget.reserveSourceProgress(low, AgentAnalyzer, refs, true) || budget.reserveSourceProgress(f, AgentAnalyzer, refs, false) {
		t.Fatal("unearned credit")
	}
	if !budget.reserveSourceProgress(f, AgentAnalyzer, refs, true) || budget.reserveSourceProgress(f, AgentAnalyzer, refs, true) {
		t.Fatal("source credit reused")
	}
	if !budget.reserveSourceProgress(f, AgentAnalyzer, []RepositorySourceReference{recoveryRef("B")}, true) || budget.reserveSourceProgress(f, AgentAnalyzer, []RepositorySourceReference{recoveryRef("C")}, true) {
		t.Fatal("extra quota unbounded")
	}
	if !budget.reserveForStage(f, AgentConfirmer) {
		t.Fatal("stage quota shared incorrectly")
	}
}

func TestScan1102HighRiskProgressCanFinishAfterSixRounds(t *testing.T) {
	for _, severity := range []string{"high", "medium"} {
		f := recoveryCandidate()
		f.Severity = severity
		first := findingVerificationDecision{VerificationStatus: "needs_review", EvidenceRequests: []EvidenceRequest{{Kind: "source", FilePath: "R1.java"}}}
		llm := &recoveryLLM{}
		for i := 2; i <= 8; i++ {
			raw, _ := json.Marshal(findingVerificationDecision{VerificationStatus: "needs_review", EvidenceRequests: []EvidenceRequest{{Kind: "source", FilePath: string(rune('A'+i)) + ".java"}}})
			llm.replies = append(llm.replies, string(raw))
		}
		llm.replies = append(llm.replies, `{"verification_status":"rejected","verification_reason":"actual guard","dangerous_call":"disproven","defense_effectiveness":"effective"}`)
		n := 0
		input := AgentInput{EvidenceRecoveryBudget: NewCandidateEvidenceRecoveryBudget(6), ResolveFindingEvidence: func(_ context.Context, _ FindingInput, qs []EvidenceRequest) EvidenceLookupResult {
			n++
			ref := recoveryRef(string(rune('A' + n)))
			ref.FilePath = qs[0].FilePath
			return EvidenceLookupResult{Complete: true, References: []RepositorySourceReference{ref}}
		}}
		out, d, _, err := recoverVerificationEvidence(context.Background(), recoveryAdapter(llm), input, f, first, AgentAnalyzer)
		if err != nil {
			t.Fatal(err)
		}
		if severity == "high" && (len(llm.prompts) != 8 || d.VerificationStatus != "rejected" || out.EvidenceRecovery.Blocked) {
			t.Fatal("progressive high risk stopped early", len(llm.prompts), out.EvidenceRecovery)
		}
		if severity == "high" && (!out.EvidenceRecovery.Steps[6].ProgressAllowance || !out.EvidenceRecovery.Steps[7].ProgressAllowance) {
			t.Fatal("extra requests not recorded in trace")
		}
		if severity == "medium" && (len(llm.prompts) != 6 || !out.EvidenceRecovery.Blocked) {
			t.Fatal("ordinary quota changed", len(llm.prompts), out.EvidenceRecovery)
		}
	}
}

func TestScan1102Output49KRemainsIndependentAndBounded(t *testing.T) {
	t.Setenv("AICR_VERIFICATION_INITIAL_OUTPUT_TOKENS", "49152")
	large := []Message{{Role: "user", Content: strings.Repeat("source evidence ", 16000)}}
	a := &needsBudgetFixture{}
	ctx := stageBudgetContext(t.Name(), "analyzer", 1)
	if got := verificationInitialOutput(ctx, a, large, 8192, 49152); got != 49152 {
		t.Fatal("49K experiment unavailable", got)
	}
	if got := verificationInitialOutput(ctx, a, large, 8192, 32768); got != 32768 {
		t.Fatal("provider/time ceiling bypassed", got)
	}
	if RecoveryExperimentSettings()["verification_initial_output_tokens"] != 49152 {
		t.Fatal("snapshot omitted setting")
	}
	if got := verificationInitialOutput(stageBudgetContext(t.Name(), "business_chain_audit", 1), a, large, 8192, 49152); got != 49152 {
		t.Fatal("business_chain_audit initial output budget lost", got)
	}
	if got := verificationInitialOutput(stageBudgetContext(t.Name(), "remediation", 1), a, large, 8192, 49152); got != 49152 {
		t.Fatal("remediation initial output budget lost", got)
	}
	if got := verificationInitialOutput(stageBudgetContext(t.Name(), "reporter", 1), a, large, 8192, 49152); got != 8192 {
		t.Fatal("unrelated stage changed", got)
	}
}

func TestScan1102CommentRejectionGetsOneSourceBoundRepair(t *testing.T) {
	f := FindingInput{CandidateID: "header", FilePath: "Filter.java", LineNumber: 1, CWE: "CWE-113", Severity: "high", RepositoryEvidence: &RepositoryEvidence{References: []RepositorySourceReference{{FilePath: "Filter.java", Line: 1, EndLine: 2, Code: "response.addHeader(\"X-Frame-Options\", \"DENY\");\n// response.addHeader(\"X-Frame-Options\", userValue);"}}}}
	original := findingVerificationDecision{VerificationStatus: "rejected", VerificationReason: "fixed value", DangerousCall: "disproven", DefenseEffectiveness: "effective", ChainNodes: []FindingChainNode{{Role: "defense", FilePath: "Filter.java", Line: 2, Evidence: `// response.addHeader("X-Frame-Options", userValue);`}}}
	corrected := original
	corrected.ChainNodes = []FindingChainNode{{Role: "defense", FilePath: "Filter.java", Line: 1, Evidence: `response.addHeader("X-Frame-Options", "DENY");`}}
	for _, valid := range []bool{true, false} {
		reply := original
		if valid {
			reply = corrected
		}
		raw, _ := json.Marshal(reply)
		llm := &recoveryLLM{replies: []string{string(raw)}}
		input := AgentInput{EvidenceRecoveryBudget: NewCandidateEvidenceRecoveryBudget(6)}
		out, d, _, err := recoverVerificationEvidence(context.Background(), recoveryAdapter(llm), input, f, original, AgentConfirmer)
		if err != nil || len(llm.prompts) != 1 {
			t.Fatal("repair missing/unbounded", err, len(llm.prompts))
		}
		if valid && (d.VerificationStatus != "rejected" || out.EvidenceRecovery.Blocked) {
			t.Fatal("real source repair not accepted", d, out.EvidenceRecovery)
		}
		if !valid && (d.VerificationStatus != "needs_review" || !out.EvidenceRecovery.Blocked) {
			t.Fatal("comment promoted to proof", d)
		}
		recoverVerificationEvidence(context.Background(), recoveryAdapter(llm), input, f, original, AgentConfirmer)
		if len(llm.prompts) != 1 {
			t.Fatal("repair allowance reused")
		}
	}
}
