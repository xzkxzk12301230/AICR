package ai

import (
	"context"
	"strings"
	"testing"
)

func TestScan1024RecoveryDeliversNewFeedbackButStopsRepeats(t *testing.T) {
	// SendInvoice's second inventory lookup returned different real navigation
	// targets after its first caller lookup, but the old single boolean dropped
	// that feedback before the verifier could correct the request.
	request := EvidenceRequest{Kind: "search_files", Symbol: "SendInvoice", FilePath: "src"}
	d := findingVerificationDecision{VerificationStatus: "needs_review", EvidenceRequests: []EvidenceRequest{request}}
	llm := &recoveryLLM{replies: []string{blindJSON(t, d), blindJSON(t, d)}}
	calls := 0
	input := AgentInput{ResolveFindingEvidence: func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult {
		calls++
		feedback := "First lookup: selected module has no SendInvoice declaration"
		if calls > 1 {
			feedback = "Second lookup: actual export is buildInvoiceEmail in email.js"
		}
		return EvidenceLookupResult{Missing: []string{"inventory_not_found"}, Feedback: []string{feedback}}
	}}
	f, decision, _, err := recoverVerificationEvidence(context.Background(), recoveryAdapter(llm), input, recoveryCandidate(), d, AgentAnalyzer)
	if err != nil || calls != 3 || len(llm.prompts) != 2 || f.EvidenceRecovery.StopReason != "no_new_evidence" || !f.EvidenceRecovery.Blocked {
		t.Fatalf("new feedback lost or repeats unbounded: err=%v calls=%d prompts=%d trace=%+v", err, calls, len(llm.prompts), f.EvidenceRecovery)
	}
	if !strings.Contains(llm.prompts[1], "buildInvoiceEmail") || decision.VerificationStatus != "needs_review" || len(f.RepositoryEvidence.References) != 0 {
		t.Fatal("new host feedback was not delivered as navigation-only data")
	}
}

func TestScan1024SameFieldErrorCanBeRepairedAfterNewSource(t *testing.T) {
	f, good := blindSQLFixture()
	missingDefense := good
	missingDefense.DefenseEffectiveness = "unknown"
	request := EvidenceRequest{Kind: "source", FilePath: "Guard.java", Line: 5}
	needGuard := findingVerificationDecision{VerificationStatus: "needs_review", EvidenceRequests: []EvidenceRequest{request}}
	llm := &recoveryLLM{replies: []string{blindJSON(t, needGuard), blindJSON(t, missingDefense), blindJSON(t, good)}}
	lookups := 0
	input := AgentInput{ResolveFindingEvidence: func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult {
		lookups++
		return EvidenceLookupResult{Complete: true, References: []RepositorySourceReference{recoveryRef("Guard")}}
	}}
	got, decision, _, err := recoverVerificationEvidence(context.Background(), recoveryAdapter(llm), input, f, missingDefense, AgentConfirmer, f)
	if err != nil || lookups != 1 || len(llm.prompts) != 3 || got.EvidenceRecovery.Blocked || decision.VerificationStatus != "confirmed" {
		t.Fatalf("same error was not retried against new delivered source: err=%v lookups=%d prompts=%d trace=%+v", err, lookups, len(llm.prompts), got.EvidenceRecovery)
	}
	if got.EvidenceRecovery.Steps[0].RepairKind != "output_repair" || got.EvidenceRecovery.Steps[1].RepairKind != "source_retrieval" || got.EvidenceRecovery.Steps[2].RepairKind != "output_repair" || !strings.Contains(llm.prompts[2], "Guard.java") {
		t.Fatal("repair did not use the newly delivered source")
	}
	if errors := confirmationContractErrors(got, decision); len(errors) != 0 {
		t.Fatalf("source contract weakened: %v", errors)
	}
}

func TestScan1024RepeatedFieldRepairStillStops(t *testing.T) {
	f, d := blindSQLFixture()
	d.DefenseEffectiveness = "unknown"
	llm := &recoveryLLM{replies: []string{blindJSON(t, d)}}
	input := AgentInput{ResolveFindingEvidence: func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult {
		t.Fatal("same packet must not be retrieved again to bypass field repair deduplication")
		return EvidenceLookupResult{}
	}}
	got, decision, _, err := recoverVerificationEvidence(context.Background(), recoveryAdapter(llm), input, f, d, AgentConfirmer, f)
	if err != nil || len(llm.prompts) != 1 || !got.EvidenceRecovery.Blocked || got.EvidenceRecovery.StopReason != "incomplete_verification_fields" || decision.VerificationStatus != "needs_review" {
		t.Fatalf("unchanged source/error repeated or confirmed: err=%v prompts=%d trace=%+v", err, len(llm.prompts), got.EvidenceRecovery)
	}
}

func TestScan1024RepairSourceSignatureIgnoresOrdering(t *testing.T) {
	a, b := recoveryRef("A"), recoveryRef("B")
	sig := verificationRepairSourceSignature([]string{"missing_object", "missing_guard"}, []RepositorySourceReference{a, b})
	if sig != verificationRepairSourceSignature([]string{"missing_guard", "missing_object", "missing_guard"}, []RepositorySourceReference{b, a, a}) {
		t.Fatal("order or duplicate diagnostics created a new repair allowance")
	}
	b.Code += " // source changed"
	if sig == verificationRepairSourceSignature([]string{"missing_guard", "missing_object"}, []RepositorySourceReference{a, b}) {
		t.Fatal("changed source was not distinguished")
	}
}

func TestScan1024ConfirmerFinalPromptHasOneRoleContract(t *testing.T) {
	for _, cwe := range []string{"CWE-639", "CWE-915", "CWE-89", "CWE-79"} {
		t.Run(cwe, func(t *testing.T) {
			f, _ := blindSQLFixture()
			f.CWE = cwe
			llm := &recoveryLLM{replies: []string{`{"verification_status":"needs_review","verification_reason":"Missing local evidence","missing_evidence":["unresolved source"]}`}}
			_, err := (&ConfirmerAgent{llm: recoveryAdapter(llm)}).Execute(context.Background(), AgentInput{Findings: []FindingInput{f}})
			if err != nil || len(llm.prompts) != 1 {
				t.Fatalf("confirmer prompt not observed: err=%v calls=%d", err, len(llm.prompts))
			}
			prompt := llm.prompts[0]
			logicSchema := `"role":"entry|subject|object|guard|state_check|effect|commit"`
			taintSchema := `"role":"source|propagation|sink|defense"`
			if findingUsesLogicEvidence(f) {
				if !strings.Contains(prompt, logicSchema) || strings.Contains(prompt, taintSchema) {
					t.Fatal("final independent review reintroduced a contradictory taint role schema")
				}
			} else if !strings.Contains(prompt, taintSchema) || strings.Contains(prompt, logicSchema) {
				t.Fatal("taint candidate inherited logic roles")
			}
		})
	}
}

func TestScan1024CandidateAbsentSourceRequiresScopedHostProof(t *testing.T) {
	request := EvidenceRequest{Kind: "search_files", FilePath: "app/Observers", Symbol: "Observer"}
	missing := []string{"inventory_not_found", "source_not_in_scan:app/Observers"}
	contextRef := RepositorySourceReference{FilePath: "app/composer.json", Line: 1, EndLine: 1, Code: `{}`}
	lookup := EvidenceLookupResult{Missing: missing, RequestedReferences: []RepositorySourceReference{contextRef}, RequestStatuses: []EvidenceRequestStatus{{Request: request, Status: "not_found", Missing: missing, Targets: []EvidenceRequest{{Kind: "source", FilePath: contextRef.FilePath, Line: 1, EndLine: 1}}}}}
	if _, ok := candidateSourceNotInScanOnly([]EvidenceRequest{request}, lookup, []RepositorySourceReference{contextRef}); !ok {
		t.Fatal("already-delivered project context blocked verified absent scope")
	}
	for _, kind := range []string{"no_status", "unread", "truncated", "target", "contradictory_sent_source", "continuation", "missing_context_page"} {
		t.Run(kind, func(t *testing.T) {
			bad := lookup
			bad.RequestStatuses = append([]EvidenceRequestStatus(nil), lookup.RequestStatuses...)
			sent := []RepositorySourceReference{contextRef}
			switch kind {
			case "no_status":
				bad.RequestStatuses = nil
			case "unread":
				sent = nil
			case "truncated":
				sent[0].Truncated = true
			case "target":
				bad.RequestStatuses[0].Targets = []EvidenceRequest{{Kind: "source", FilePath: "app/Observers/A.php", Line: 1, EndLine: 1}}
				sent = append(sent, RepositorySourceReference{FilePath: "app/Observers/A.php", Line: 1, EndLine: 1, Code: "<?php"})
			case "contradictory_sent_source":
				bad.RequestedReferences = nil
				bad.RequestStatuses[0].Targets = nil
				sent = append(sent, RepositorySourceReference{FilePath: "app/Observers/A.php", Line: 1, EndLine: 1, Code: "<?php"})
			case "continuation":
				bad.Continuations = []EvidenceRequest{{Kind: "source", FilePath: "app/config.php", Line: 61, EndLine: 120}}
			case "missing_context_page":
				bad.RequestStatuses[0].Targets = []EvidenceRequest{{Kind: "source", FilePath: contextRef.FilePath, Line: 1, EndLine: 2}}
			}
			if _, ok := candidateSourceNotInScanOnly([]EvidenceRequest{request}, bad, sent); ok {
				t.Fatal("missing or unfinished host source became a nonblocking absent-source terminal")
			}
		})
	}
}
