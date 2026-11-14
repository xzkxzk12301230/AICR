package ai

import (
	"context"
	"strings"
	"testing"
)

func TestScan1022QuoteRepairUsesSuppliedIDCoordinates(t *testing.T) {
	// Recorded JSP candidate 2e58ba75-cdc2-493f-842c-60bcf87ecbda.
	ref := RepositorySourceReference{FilePath: "JavaSecurity-main/security-header/src/main/webapp/x-xss-protection/protected.jsp", Line: 10, EndLine: 10, Code: `    <div>Name <%= request.getParameter("name") %></div>`}
	f := FindingInput{CandidateID: "jsp-1022", FilePath: ref.FilePath, LineNumber: 10, CWE: "CWE-79", RepositoryEvidence: &RepositoryEvidence{References: []RepositorySourceReference{ref}}}
	d := findingVerificationDecision{VerificationStatus: "confirmed", ExternalControllability: "proven", VariableConnectivity: "proven", DangerousCall: "proven", DefenseEffectiveness: "absent", ChainNodes: []FindingChainNode{{Role: "source", FilePath: ref.FilePath, Line: 10, Evidence: `request.getParameter("name")`}, {Role: "sink", FilePath: ref.FilePath, Line: 10, Evidence: ref.Code}}}
	if len(confirmationContractErrors(f, d)) == 0 {
		t.Fatal("partial quotation must still fail the exact source contract")
	}
	corrected := d
	corrected.VerificationReason = "The request parameter flows directly to the JSP response expression without encoding."
	corrected.ChainNodes = []FindingChainNode{{Role: "source", EvidenceID: sourceEvidenceID(ref)}, {Role: "sink", EvidenceID: sourceEvidenceID(ref)}}
	llm := &recoveryLLM{replies: []string{blindJSON(t, corrected)}}
	input := AgentInput{ResolveFindingEvidence: func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult {
		t.Fatal("source is already supplied; output repair must not re-read it")
		return EvidenceLookupResult{}
	}}
	got, decision, _, err := recoverVerificationEvidence(context.Background(), recoveryAdapter(llm), input, f, d, AgentConfirmer, f)
	if err != nil || got.EvidenceRecovery.Blocked || decision.VerificationStatus != "confirmed" || len(llm.prompts) != 1 || len(confirmationContractErrors(got, decision)) != 0 {
		t.Fatalf("ID repair failed: %v %+v %+v", err, got.EvidenceRecovery, decision)
	}
	if !strings.Contains(llm.prompts[0], "SOURCE COORDINATE REPAIR") || !strings.Contains(llm.prompts[0], sourceEvidenceID(ref)) || !strings.Contains(llm.prompts[0], `"evidence_offset":0`) {
		t.Fatal("repair lacks exact host source coordinates")
	}
	if !strings.Contains(verificationDecisionFieldContract, "These are alternative source encodings") {
		t.Fatal("output schema still conflicts with evidence ID instructions")
	}
}

func TestScan1022CandidateDiscoveryReadsSourceWithoutExtraModelRound(t *testing.T) {
	f := recoveryCandidate()
	discovery := EvidenceRequest{Kind: "search_declarations", Symbol: "Service"}
	target := EvidenceRequest{Kind: "source", FilePath: "Service.java", Line: 5, EndLine: 5}
	calls := 0
	input := AgentInput{ResolveFindingEvidence: func(_ context.Context, _ FindingInput, requests []EvidenceRequest) EvidenceLookupResult {
		calls++
		if len(requests) != 1 {
			t.Fatal(requests)
		}
		if calls == 1 && requests[0] == discovery {
			return EvidenceLookupResult{RequestStatuses: []EvidenceRequestStatus{{Request: discovery, Status: "inventoried", Targets: []EvidenceRequest{target}}}}
		}
		if calls == 2 && requests[0] == target {
			return EvidenceLookupResult{Complete: true, References: []RepositorySourceReference{recoveryRef("Service")}, RequestStatuses: []EvidenceRequestStatus{{Request: target, Status: "supplied"}}}
		}
		t.Fatalf("unexpected source lookup: %+v", requests)
		return EvidenceLookupResult{}
	}}
	llm := &recoveryLLM{replies: []string{`{"verification_status":"rejected","verification_reason":"The supplied service only returns the parameter, with no query execution.","dangerous_call":"disproven","chain_nodes":[{"role":"sink","file_path":"Service.java","line":5,"evidence":"String Service(String x) { return x; }"}]}`}}
	d := findingVerificationDecision{VerificationStatus: "needs_review", EvidenceRequests: []EvidenceRequest{discovery}}
	got, decision, _, err := recoverVerificationEvidence(context.Background(), recoveryAdapter(llm), input, f, d, AgentConfirmer)
	if err != nil || calls != 2 || len(llm.prompts) != 1 || decision.VerificationStatus != "rejected" || got.EvidenceRecovery.Blocked || len(got.EvidenceRecovery.Steps[0].Requests) != 2 || !strings.Contains(llm.prompts[0], recoveryRef("Service").Code) {
		t.Fatalf("inventory was not read before review: err=%v calls=%d trace=%+v decision=%+v", err, calls, got.EvidenceRecovery, decision)
	}
}

func TestScan1022SourceHintsNeverAuthorizeInvalidOrMissingEvidence(t *testing.T) {
	f, d := blindSQLFixture()
	d.ChainNodes[0].Evidence = "invented();"
	before := d.ChainNodes[0]
	instruction := verificationSourceRepairInstruction(f.RepositoryEvidence, d)
	if instruction == "" || d.ChainNodes[0] != before || len(confirmationContractErrors(f, d)) == 0 {
		t.Fatal("navigation hints changed the decision or validated a fabricated quote")
	}
	for _, packet := range []*RepositoryEvidence{nil, {References: []RepositorySourceReference{{FilePath: f.FilePath, Line: 1, EndLine: 100, Code: "cut", Truncated: true}}}} {
		if verificationSourceRepairInstruction(packet, d) != "" {
			t.Fatal("unavailable/truncated source received a trusted repair coordinate")
		}
	}
	d.ChainNodes[0].EvidenceID = "src_invented"
	if len(confirmationContractErrors(f, d)) == 0 {
		t.Fatal("invented ID escaped validation")
	}
}

func TestScan1022UnprovenRejectionIsNotMissingOutputFields(t *testing.T) {
	// The 1022 invoice recovery stopped as incomplete_verification_fields even
	// with no validation_errors: high-risk second-pass policy was mistaken for
	// a malformed output contract. It still must not produce a safe verdict.
	f := recoveryCandidate()
	f.CWE = "CWE-841"
	f.RepositoryEvidence = &RepositoryEvidence{References: []RepositorySourceReference{recoveryRef("Service")}}
	d := findingVerificationDecision{VerificationStatus: "rejected", VerificationReason: "The workflow rule is still unknown", MissingEvidence: []string{"business_rule:allowed workflow"}, ChainNodes: []FindingChainNode{{Role: "guard", FilePath: "Service.java", Line: 5, Evidence: recoveryRef("Service").Code}}}
	if len(stageVerificationRepairErrors(f, d, AgentConfirmer)) != 0 {
		t.Fatal("fixture should have no output contract errors")
	}
	llm := &recoveryLLM{replies: []string{blindJSON(t, d)}}
	input := AgentInput{ResolveFindingEvidence: func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult {
		return EvidenceLookupResult{Complete: true}
	}}
	got, decision, _, err := recoverVerificationEvidence(context.Background(), recoveryAdapter(llm), input, f, findingVerificationDecision{VerificationStatus: "needs_review"}, AgentConfirmer, f)
	if err != nil || got.EvidenceRecovery.StopReason == "incomplete_verification_fields" || decision.VerificationStatus != "needs_review" {
		t.Fatalf("unproven claim misclassified or accepted: %v %+v %+v", err, got.EvidenceRecovery, decision)
	}
}
