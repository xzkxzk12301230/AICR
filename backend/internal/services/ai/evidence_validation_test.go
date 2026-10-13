package ai

// Regression cases recorded on 2026-10-12 (formerly evidence_validation_1012_test.go).

import (
	"context"
	"errors"
	"strings"
	"testing"
)

type recoveryContractReply struct {
	text      string
	truncated bool
	err       error
}

type recoveryContractLLM struct {
	replies []recoveryContractReply
	prompts []string
}

func (l *recoveryContractLLM) Name() string { return "recovery-contract-test" }
func (l *recoveryContractLLM) Chat(ctx context.Context, messages []Message) (string, error) {
	l.prompts = append(l.prompts, messages[len(messages)-1].Content)
	if len(l.replies) == 0 {
		return "{}", nil
	}
	reply := l.replies[0]
	l.replies = l.replies[1:]
	if reply.truncated {
		markCompletionTruncated(ctx)
	}
	return reply.text, reply.err
}
func (l *recoveryContractLLM) ChatStream(context.Context, []Message, func(string)) error {
	return nil
}

func recoveryContractInput() AgentInput {
	return AgentInput{
		EvidenceRecoveryBudget: NewCandidateEvidenceRecoveryBudget(6),
		ResolveFindingEvidence: func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult {
			return EvidenceLookupResult{Complete: true, References: []RepositorySourceReference{recoveryRef("Service")}}
		},
	}
}

func TestRecoveryTruncatedVerdictCannotReachFormatOnlyClosure(t *testing.T) {
	confirmed := `{"verification_status":"confirmed","verification_reason":"partial review omitted counterevidence","external_controllability":"proven","variable_connectivity":"proven","dangerous_call":"proven","defense_effectiveness":"absent"}`
	llm := &recoveryContractLLM{replies: []recoveryContractReply{
		{text: confirmed, truncated: true},
		{text: "[]"},
		{text: confirmed}, // A format normalizer could misleadingly certify this prefix.
	}}
	first := findingVerificationDecision{VerificationStatus: "needs_review", EvidenceRequests: []EvidenceRequest{{Kind: "source", FilePath: "Service.java", Line: 5}}, MissingEvidence: []string{"actual caller guard"}}
	f, d, _, err := recoverVerificationEvidence(context.Background(), llm, recoveryContractInput(), recoveryCandidate(), first, AgentAnalyzer)
	if err != nil || len(llm.prompts) != 2 || d.VerificationStatus != "needs_review" || !f.EvidenceRecovery.Blocked {
		t.Fatalf("truncated output reached a format-only verdict: calls=%d err=%v d=%+v trace=%+v", len(llm.prompts), err, d, f.EvidenceRecovery)
	}
	step := f.EvidenceRecovery.Steps[0]
	if !step.OutputTruncated || step.SourceRepairFailure != "decision_repair_invalid_output" || len(f.EvidenceRecovery.PendingRequests) != 1 || !containsRecoveryGap(f.EvidenceRecovery.RemainingGaps, "actual caller guard") {
		t.Fatalf("truncation or exact remaining work was lost: step=%+v trace=%+v", step, f.EvidenceRecovery)
	}
	if !strings.Contains(llm.prompts[1], "Service.java") || !strings.Contains(llm.prompts[1], "Original candidate and source") {
		t.Fatal("truncated response did not receive the allowed source-bound reevaluation")
	}
}

func TestRecoveryTruncatedVerdictCanCloseWithFreshSourceReview(t *testing.T) {
	llm := &recoveryContractLLM{replies: []recoveryContractReply{
		{text: `{"verification_status":"confirmed"}`, truncated: true},
		{text: `{"verification_status":"rejected","verification_reason":"the supplied service returns input without executing SQL","dangerous_call":"disproven","defense_effectiveness":"unknown"}`},
	}}
	f, d, _, err := recoverVerificationEvidence(context.Background(), llm, recoveryContractInput(), recoveryCandidate(), findingVerificationDecision{VerificationStatus: "needs_review"}, AgentAnalyzer)
	if err != nil || len(llm.prompts) != 2 || d.VerificationStatus != "rejected" || f.EvidenceRecovery.Blocked || f.EvidenceRecovery.StopReason != "decision_reached" {
		t.Fatalf("source-backed reevaluation was incorrectly suppressed: err=%v d=%+v trace=%+v", err, d, f.EvidenceRecovery)
	}
}

func TestRecoveryRetainsSourceRepairFailureDiagnostics(t *testing.T) {
	for _, tc := range []struct {
		name, failure, outcome string
		reply                  recoveryContractReply
		truncated              bool
	}{
		{"truncated", "decision_repair_truncated_output", "invalid_output", recoveryContractReply{text: `{"verification_status":"rejected","verification_reason":"unfinished"}`, truncated: true}, true},
		{"provider", "decision_repair_request_error", "request_failed", recoveryContractReply{err: errors.New("provider rejected request")}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			llm := &recoveryContractLLM{replies: []recoveryContractReply{{text: "invalid initial response"}, tc.reply}}
			first := findingVerificationDecision{VerificationStatus: "needs_review", EvidenceRequests: []EvidenceRequest{{Kind: "source", FilePath: "Service.java", Line: 5}}, MissingEvidence: []string{"original missing fact"}}
			f, d, _, err := recoverVerificationEvidence(context.Background(), llm, recoveryContractInput(), recoveryCandidate(), first, AgentAnalyzer)
			if err != nil || len(llm.prompts) != 2 || d.VerificationStatus != "needs_review" || !f.EvidenceRecovery.Blocked {
				t.Fatalf("failed source repair escaped review: err=%v calls=%d d=%+v trace=%+v", err, len(llm.prompts), d, f.EvidenceRecovery)
			}
			step := f.EvidenceRecovery.Steps[0]
			if step.SourceRepairFailure != tc.failure || step.OutputTruncated != tc.truncated || step.Outcome != tc.outcome || !containsRecoveryGap(f.EvidenceRecovery.RemainingGaps, "original missing fact") || len(f.EvidenceRecovery.PendingRequests) != 1 {
				t.Fatalf("source repair failure confused with semantic or retrieval outcome: %+v trace=%+v", step, f.EvidenceRecovery)
			}
		})
	}
}

func TestVerificationUnknownDefenseNeverBecomesAbsent(t *testing.T) {
	for _, value := range []string{"", "unknown", "unsupported value"} {
		d := normalizeFindingVerificationDecision(findingVerificationDecision{
			VerificationStatus: "confirmed", ExternalControllability: "proven", VariableConnectivity: "proven", DangerousCall: "proven", DefenseEffectiveness: value,
		})
		if d.DefenseEffectiveness != "unknown" || !evidenceRecoveryNeeded(recoveryCandidate(), d) {
			t.Fatalf("unsupported protection inferred absent: value=%q decision=%+v", value, d)
		}
		if !strings.Contains(strings.Join(verificationRepairErrors(recoveryCandidate(), d), "\n"), "defense_effectiveness: unresolved") {
			t.Fatal("unknown defense did not retain its required repair field")
		}
	}
	d := normalizeFindingVerificationDecision(findingVerificationDecision{VerificationStatus: "confirmed", ExternalControllability: "proven", VariableConnectivity: "proven", DangerousCall: "proven", DefenseEffectiveness: "absent"})
	if d.DefenseEffectiveness != "absent" || evidenceRecoveryNeeded(recoveryCandidate(), d) {
		t.Fatalf("explicit complete facets changed: %+v", d)
	}
}

func TestCORSReviewPreservesPrivateAudienceAndCredentialProof(t *testing.T) {
	f := FindingInput{FilePath: "app.js", LineNumber: 1, CWE: "CWE-942", Title: "CORS 跨域资源共享配置缺陷", Category: "CORS"}
	code := `app.use(cors({ origin: true, credentials: true }));`
	f.RepositoryEvidence = &RepositoryEvidence{References: []RepositorySourceReference{{FilePath: "app.js", Line: 1, EndLine: 1, Code: code}}}
	prompt := blindVerificationPrompt("Inspect the supplied source", blindConfirmationFinding(f))
	if !strings.Contains(prompt, corsVerificationInstruction) || !strings.Contains(prompt, "bearer token") || !strings.Contains(prompt, "runtime_configuration") {
		t.Fatal("CORS review omitted the actual credential/recipient and non-local boundary contract")
	}
	d := findingVerificationDecision{
		VerificationStatus: "confirmed", VerificationReason: "permissive CORS configuration only", ExternalControllability: "proven", VariableConnectivity: "proven", DangerousCall: "proven", DefenseEffectiveness: "absent",
		ChainNodes: []FindingChainNode{{Role: "sink", Name: "cors", FilePath: "app.js", Line: 1, Evidence: code}},
	}
	if len(confirmationContractErrors(f, d)) == 0 || enforceConfirmationContract(f, d).VerificationStatus != "needs_review" {
		t.Fatal("CORS configuration alone became source-backed victim credential/response proof")
	}
	llm := &recoveryContractLLM{replies: []recoveryContractReply{{text: `{"verification_status":"needs_review","verification_reason":"actual credential transport is unknown"}`}}}
	if _, ok, failure, err := retryVerificationDecisionWithSource(context.Background(), llm, []Message{{Role: "user", Content: prompt}}, "[]"); err != nil || !ok || failure != "" || !strings.Contains(llm.prompts[0], corsVerificationInstruction) || !strings.Contains(llm.prompts[0], "Omit remediation, fix_code, poc, function_code") {
		t.Fatalf("source-bound CORS retry lost its minimal output or evidence contract: ok=%t failure=%s err=%v", ok, failure, err)
	}
}
