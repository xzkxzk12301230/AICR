package ai

// Regression cases recorded on 2026-09-23 (formerly evidence_closure_0923_test.go).

import (
	"context"
	"strings"
	"testing"
)

func TestEmptyCandidateDecisionIsNotACompletedReview(t *testing.T) {
	for _, raw := range []string{`[]`, "```json\n[]\n```", `{"findings":[]}`} {
		if _, ok := parseFindingVerificationDecision(raw); ok {
			t.Fatalf("empty answer accepted as a verdict: %s", raw)
		}
	}
}

func TestRecoveryAllowanceIsIndependentForAnalyzerAndConfirmer(t *testing.T) {
	b := NewCandidateEvidenceRecoveryBudget(6)
	f := recoveryCandidate()
	for _, stage := range []AgentType{AgentAnalyzer, AgentConfirmer} {
		for i := 0; i < 6; i++ {
			if !b.reserveForStage(f, stage) {
				t.Fatalf("stage %s starved at request %d", stage, i)
			}
		}
		if b.reserveForStage(f, stage) {
			t.Fatal("per-stage cap exceeded")
		}
	}
}

func TestTrustedRetryPreservesNewHostEvidenceAndClearsOldGaps(t *testing.T) {
	base := recoveryCandidate()
	base.MissingEvidence = []string{"analyzer_output_missing", "evidence_closure_incomplete:round_limit"}
	base.RepositoryEvidence = &RepositoryEvidence{Version: "before"}
	base.EvidenceRecovery = &EvidenceRecoveryTrace{Blocked: true, StopReason: "round_limit"}
	incoming := base
	incoming.VerificationStatus = "rejected"
	incoming.VerificationReason = "实际调用使用绑定参数"
	incoming.MissingEvidence = nil
	incoming.RepositoryEvidence = &RepositoryEvidence{Version: "after", References: []RepositorySourceReference{recoveryRef("Service")}}
	incoming.EvidenceRecovery = &EvidenceRecoveryTrace{StopReason: "decision_reached"}
	got := mergeTrustedVerificationResult(base, incoming)
	if got.RepositoryEvidence.Version != "after" || got.EvidenceRecovery.Blocked || len(got.MissingEvidence) != 0 || got.CandidateID != base.CandidateID {
		t.Fatalf("host retry state lost: %+v", got)
	}
	// The raw model merge must retain the original trusted host state.
	untrusted := mergeVerificationUpdate(base, incoming)
	if untrusted.RepositoryEvidence != base.RepositoryEvidence || untrusted.EvidenceRecovery != base.EvidenceRecovery {
		t.Fatal("model-controlled evidence was trusted")
	}
}

func TestBatchMissingCandidateEmptyRetryThenRecoveredGuardPersists(t *testing.T) {
	f := recoveryCandidate()
	f.Dimension = "security"
	f.Description = "请求参数传入服务查询，需验证服务是否使用参数绑定。"
	f.VerificationStatus = "needs_review"
	f.MissingEvidence = []string{"analyzer_output_missing"}
	llm := &recoveryLLM{replies: []string{
		`[]`,
		`{"verification_status":"needs_review","verification_reason":"需查询调用实现","evidence_requests":[{"kind":"service_callee","symbol":"Service"}]}`,
		`{"verification_status":"rejected","verification_reason":"实际服务使用绑定参数","dangerous_call":"disproven","defense_effectiveness":"effective"}`,
	}}
	input := AgentInput{
		Findings: []FindingInput{f}, Files: []string{"File: Controller.java\nLine 3 | return service.search(name);"},
		EvidenceRecoveryBudget: NewCandidateEvidenceRecoveryBudget(6),
		ResolveFindingEvidence: func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult {
			return EvidenceLookupResult{Complete: true, References: []RepositorySourceReference{recoveryRef("Service")}}
		},
	}
	a := AnalyzerAgent{llm: recoveryAdapter(llm)}
	out, counts, err := a.retryIncompleteBatchFindings(context.Background(), input, verificationReconcileResult{Findings: []FindingInput{f}, Missing: []FindingInput{f}})
	if err != nil || len(out) != 1 || len(llm.prompts) != 3 || counts["batch_retry_recovered"] != 1 {
		t.Fatalf("batch recovery failed: %v %v %+v", err, counts, out)
	}
	got := out[0]
	if got.VerificationStatus != "rejected" || got.EvidenceRecovery == nil || got.EvidenceRecovery.Blocked || got.EvidenceRecovery.StopReason != "decision_reached" || got.RepositoryEvidence == nil || len(got.RepositoryEvidence.References) == 0 || len(got.MissingEvidence) != 0 {
		t.Fatalf("successful retry retained stale warning or lost host source: %+v", got)
	}
}

type decisionSourceCapture struct {
	messages []Message
}

func (l *decisionSourceCapture) Name() string { return "source-retry" }
func (l *decisionSourceCapture) Chat(_ context.Context, messages []Message) (string, error) {
	l.messages = messages
	return `{"verification_status":"rejected","verification_reason":"This is a public key, not a private key persistence operation.","dangerous_call":"disproven","defense_effectiveness":"unknown"}`, nil
}
func (l *decisionSourceCapture) ChatStream(context.Context, []Message, func(string)) error {
	return nil
}

func TestInvalidDecisionRetryContainsOriginalSource(t *testing.T) {
	llm := &decisionSourceCapture{}
	original := []Message{{Role: "system", Content: "Verify candidate"}, {Role: "user", Content: "public KeysetHandle loadPublicKey() { return CleartextKeysetHandle.read(publicKey); }"}}
	d, ok, failure, err := retryVerificationDecisionWithSource(context.Background(), llm, original, `[]`)
	if err != nil || !ok || failure != "" || d.VerificationStatus != "rejected" {
		t.Fatalf("source retry failed: %+v %v", d, err)
	}
	if len(llm.messages) != 2 || !strings.Contains(llm.messages[1].Content, "loadPublicKey") || !strings.Contains(llm.messages[1].Content, "never []") {
		t.Fatal("format repair lost the actual candidate source")
	}
}

func TestChinesePrivateSaltUsesIntrinsicEvidence(t *testing.T) {
	f := FindingInput{Title: "硬编码私有盐", Category: "不安全的密码存储", CodeSnippet: `private static final String PRIVATE_SALT = "fixed";`}
	if !findingUsesIntrinsicEvidence(f) {
		t.Fatal("Chinese intrinsic finding was treated as external-input taint")
	}
	d := findingVerificationDecision{VerificationStatus: "confirmed", DangerousCall: "proven", DefenseEffectiveness: "absent"}
	if errors := verificationRepairErrors(f, d); len(errors) > 0 {
		t.Fatalf("irrelevant external control was required: %v", errors)
	}
	prompt := verificationPromptForFinding("custom prompt", f)
	if !strings.Contains(prompt, "INTRINSIC-WEAKNESS") || !strings.Contains(prompt, "defense_effectiveness:") {
		t.Fatal("custom prompt bypassed the evidence/output contract")
	}
}

func TestDisclosureUsesRecipientEvidenceWithoutRelaxingRequiredFacets(t *testing.T) {
	f := FindingInput{CWE: "CWE-200", Title: "会话 ID 泄露到响应页面"}
	prompt := verificationPromptForFinding("custom", f)
	if !strings.Contains(prompt, "unauthorized recipient") || !strings.Contains(prompt, "authorized owner does not prove") {
		t.Fatal("disclosure was evaluated as attacker-controlled secret injection")
	}
	if findingUsesIntrinsicEvidence(f) || len(verificationRepairErrors(f, findingVerificationDecision{DangerousCall: "proven", DefenseEffectiveness: "absent"})) == 0 {
		t.Fatal("unknown recipient/dataflow was silently accepted as confirmed")
	}
}

func TestDuplicateRetrievedGuardGetsOneSourceBoundReconciliation(t *testing.T) {
	f := recoveryCandidate()
	f.RepositoryEvidence = &RepositoryEvidence{References: []RepositorySourceReference{recoveryRef("Guard")}}
	llm := &recoveryLLM{replies: []string{`{"verification_status":"rejected","verification_reason":"已提供的 Guard 对查询值使用参数绑定","dangerous_call":"disproven","defense_effectiveness":"effective"}`}}
	input := AgentInput{ResolveFindingEvidence: func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult {
		return EvidenceLookupResult{Complete: true} // already delivered refs are not novel
	}}
	got, d, _, err := recoverVerificationEvidence(context.Background(), recoveryAdapter(llm), input, f, findingVerificationDecision{VerificationStatus: "needs_review"}, AgentAnalyzer)
	if err != nil || d.VerificationStatus != "rejected" || got.EvidenceRecovery.Blocked || len(llm.prompts) != 1 || !strings.Contains(llm.prompts[0], "BOUNDED RECONCILIATION") || !strings.Contains(llm.prompts[0], "Guard.java") {
		t.Fatalf("duplicate-source request was not reconciled: %+v %v", got.EvidenceRecovery, err)
	}
}
