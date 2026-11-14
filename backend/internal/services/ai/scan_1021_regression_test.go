package ai

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

func TestScan1021UnifiedContracts(t *testing.T) {
	for _, tc := range []struct{ cwe, category, want string }{
		{"CWE-798", "敏感信息泄露", "intrinsic"}, {"CWE-943", "NoSQL注入", "taint"},
		{"CWE-79", "业务流程", "taint"}, {"CWE-532", "日志中写入敏感信息", "disclosure"},
		{"CWE-639", "对象级越权", "authorization"}, {"CWE-89", "敏感信息泄露", "sql"},
	} {
		f := FindingInput{CWE: tc.cwe, Category: tc.category, Scanner: "logic_semantic", Tags: []string{"business_logic"}}
		if confirmationCategory(f) != tc.want || findingUsesLogicEvidence(f) != (tc.want == "authorization" || tc.want == "business_state") || findingUsesIntrinsicEvidence(f) != (tc.want == "intrinsic" || tc.cwe == "CWE-532") {
			t.Fatalf("conflicting contracts for %s: %s", tc.cwe, confirmationCategory(f))
		}
		if !strings.Contains(verificationPromptForFinding("", f), "HOST EVIDENCE CONTRACT: "+tc.want) || confirmationCategory(blindConfirmationFinding(f)) != tc.want {
			t.Fatal("stage-specific contract drift")
		}
	}
}

func TestScan1021FailureCodesDoNotReadIdentifiers(t *testing.T) {
	for _, tc := range []struct {
		gaps []string
		want string
	}{
		{[]string{"local_lookup_unresolved:source:cancelSerialNumber:SerialNumberController.java", "no_new_chain_source"}, "retrieval_stalled"},
		{[]string{"outside_scan_selection:request_budget_cancel.java"}, "source_gap"},
		{[]string{"stage_interrupted"}, "interrupted"},
		{[]string{"chain_repair_chain_token_budget"}, "budget_exhausted"},
		{[]string{"invalid_check_contract"}, "contract"},
	} {
		if got := classifyAuditFailure(tc.gaps); got == nil || got.Kind != tc.want {
			t.Fatalf("%v => %+v", tc.gaps, got)
		}
	}
}

func TestScan1021PromptIDsResolveWithoutCopyingSource(t *testing.T) {
	ref := RepositorySourceReference{FilePath: "view.jsp", Line: 9, EndLine: 10, Code: "<div>\n<%= request.getParameter(\"name\") %>"}
	f := FindingInput{RepositoryEvidence: &RepositoryEvidence{References: []RepositorySourceReference{ref}}}
	view := findingEvidencePromptView(f, f)
	d := resolveVerificationEvidenceIDs(f, findingVerificationDecision{VerificationStatus: "confirmed", ChainNodes: []FindingChainNode{{Role: "sink", EvidenceID: view.RepositoryEvidence.References[0].EvidenceID, EvidenceOffset: 1}}})
	if d.ChainNodes[0].Line != 10 || d.ChainNodes[0].Evidence != strings.Split(ref.Code, "\n")[1] || f.RepositoryEvidence.References[0].EvidenceID != "" {
		t.Fatal("initial prompt lost immutable source binding")
	}
	truncated := f
	packet := *f.RepositoryEvidence
	packet.References = []RepositorySourceReference{ref}
	packet.References[0].Code = "short"
	truncated.RepositoryEvidence = &packet
	if findingEvidencePromptView(truncated, f).RepositoryEvidence.References[0].EvidenceID != "" {
		t.Fatal("projected source acquired a trusted ID")
	}
}

func TestScan1021OutputRepairDoesNotRepeatLookup(t *testing.T) {
	f := recoveryCandidate()
	f.RepositoryEvidence = &RepositoryEvidence{Complete: true, References: []RepositorySourceReference{recoveryRef("Service")}}
	llm := &recoveryLLM{replies: []string{`{"verification_status":"rejected","verification_reason":"actual operation only returns a value","dangerous_call":"disproven","defense_effectiveness":"effective","chain_nodes":[{"role":"sink","file_path":"Service.java","line":5,"evidence":"String Service(String x) { return x; }"}]}`}}
	input := AgentInput{ResolveFindingEvidence: func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult {
		t.Fatal("field repair performed a source lookup")
		return EvidenceLookupResult{}
	}}
	got, d, _, err := recoverVerificationEvidence(context.Background(), recoveryAdapter(llm), input, f, findingVerificationDecision{VerificationStatus: "confirmed"}, AgentConfirmer, f)
	if err != nil || d.VerificationStatus != "rejected" || got.EvidenceRecovery.Blocked || len(got.EvidenceRecovery.Steps) != 1 || got.EvidenceRecovery.Steps[0].RepairKind != "output_repair" {
		t.Fatalf("repair failed: %v %+v", err, got.EvidenceRecovery)
	}
}

func TestScan1021ScopedIncrementalSourceInvalidation(t *testing.T) {
	a := RepositorySourceReference{FilePath: "A.java", Line: 1, EndLine: 1, Code: "read();"}
	b := RepositorySourceReference{FilePath: "B.java", Line: 1, EndLine: 1, Code: "write();"}
	packet := BusinessChainPacket{References: []RepositorySourceReference{a}, Summaries: []FunctionSecuritySummary{{ID: "a", Extraction: "declaration_index", FilePath: a.FilePath, Line: 1, EndLine: 1}, {ID: "b", Extraction: "declaration_index", FilePath: b.FilePath, Line: 1, EndLine: 1}}}
	d := businessChainDecision{JobID: "job", Checks: []BusinessChainCheck{{Dimension: "authorization", Status: "no_issue_observed", Evidence: []FindingChainNode{{EvidenceID: sourceEvidenceID(a)}}}}}
	next := nextBusinessChecksForSource(d, packet, []RepositorySourceReference{a, b})
	if len(next.Checks) != 1 {
		t.Fatal("disconnected resolved source invalidated unrelated dimension")
	}
	packet.Summaries[0].Calls = []FunctionSecurityCall{{Targets: []string{"b"}, Resolution: "resolved"}}
	if len(nextBusinessChecksForSource(d, packet, []RepositorySourceReference{a, b}).Checks) != 0 {
		t.Fatal("connected new callee kept stale conclusion")
	}
	packet.Summaries[0].Calls = []FunctionSecurityCall{{Resolution: "unresolved"}}
	if len(nextBusinessChecksForSource(d, packet, []RepositorySourceReference{a, b}).Checks) != 0 {
		t.Fatal("uncertain dependency kept stale conclusion")
	}
	if len(nextBusinessChecksForSource(d, packet, []RepositorySourceReference{a, a}).Checks) != 1 {
		t.Fatal("identical source forced a full audit")
	}
	if len(nextBusinessChecksForSource(d, packet, []RepositorySourceReference{b}).Checks) != 0 {
		t.Fatal("eviction kept an unbound conclusion")
	}
}

// Replay exact recorded decisions against exact recorded source. No replacement
// model answers are generated, and no offline acceptance rate is called accuracy.
func TestScan1021RecordedFailureReplay(t *testing.T) {
	raw, err := os.ReadFile("testdata/scan1021/failures.json")
	if err != nil {
		t.Fatal(err)
	}
	var corpus struct {
		Cases []struct {
			ID     string             `json:"id"`
			TaskID string             `json:"task_id"`
			State  BusinessChainState `json:"state"`
		} `json:"cases"`
	}
	if err = json.Unmarshal(raw, &corpus); err != nil || len(corpus.Cases) < 24 {
		t.Fatalf("invalid real replay corpus: %v, %d", err, len(corpus.Cases))
	}
	start := time.Now()
	checks, invalid, refs, oldCalls, oldTokens := 0, 0, 0, 0, 0
	for _, c := range corpus.Cases {
		t.Run(c.ID[:12], func(t *testing.T) {
			s := c.State
			if c.TaskID == "" || s.Result.Status == "completed" {
				t.Fatal("fixture is not a recorded incomplete job")
			}
			oldCalls += s.Result.ProviderCalls
			oldTokens += s.Result.ReservedTokens
			if len(businessChainContractErrors(s.Working, s.Packet.References)) > 0 {
				invalid++
			}
			checks++
			// Source references, not model quotes, determine reconstructed statements.
			for _, ref := range s.Packet.References {
				if ref.Truncated || ref.Line < 1 || ref.Code == "" {
					continue
				}
				offset := 0
				lines := strings.Split(strings.ReplaceAll(ref.Code, "\r\n", "\n"), "\n")
				for offset < len(lines) && strings.TrimSpace(lines[offset]) == "" {
					offset++
				}
				if offset == len(lines) {
					continue
				}
				node := FindingChainNode{EvidenceID: sourceEvidenceID(ref), EvidenceOffset: offset}
				if !resolveEvidenceNode(&node, []RepositorySourceReference{ref}) || !chainSourceQuote(node.FilePath, node.Line, node.Evidence, []RepositorySourceReference{ref}) {
					t.Fatal("recorded source ID failed round trip")
				}
				refs++
			}
			if s.Result.Failure != nil && s.Result.Failure.Kind == "interrupted" && !containsChainString(s.Result.Gaps, "stage_interrupted") {
				if got := classifyAuditFailure(s.Result.Gaps); got != nil && got.Kind == "interrupted" {
					t.Fatal("identifier mistaken for interruption")
				}
			}
			// Equal evidence can retain only valid, closed checks; unknowns remain open.
			valid := mergeValidBusinessChecks(businessChainDecision{}, s.Working, s.Packet.References)
			retained := nextBusinessChecksForSource(valid, s.Packet, s.Packet.References)
			for _, check := range retained.Checks {
				if check.Status == "unknown" {
					t.Fatal("unknown check treated as complete")
				}
			}
		})
	}
	report := map[string]interface{}{"recorded_cases": checks, "recorded_contract_failures": invalid, "source_id_roundtrips": refs, "historical_provider_calls": oldCalls, "historical_reserved_tokens": oldTokens, "replay_provider_calls": 0, "replay_model_tokens": 0, "replay_elapsed_ms": time.Since(start).Milliseconds(), "online_closure_rate": nil, "false_positive_rate": nil, "note": "Offline recorded-output replay; new model quality and online latency were not measured."}
	encoded, _ := json.MarshalIndent(report, "", "  ")
	t.Log(string(encoded))
	if target := os.Getenv("AICR_SCAN1021_REPLAY_REPORT"); target != "" {
		if err := os.WriteFile(target, encoded, 0600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestScan1021InitialAnalyzerAndConfirmerAcceptSourceIDs(t *testing.T) {
	for _, stage := range []AgentType{AgentAnalyzer, AgentConfirmer} {
		f, d := blindSQLFixture()
		id := sourceEvidenceID(f.RepositoryEvidence.References[0])
		d.ChainNodes = []FindingChainNode{{Role: "source", Name: "id", EvidenceID: id}, {Role: "sink", Name: "query", EvidenceID: id, EvidenceOffset: 1}}
		llm := &recoveryLLM{replies: []string{blindJSON(t, d)}}
		input := AgentInput{Findings: []FindingInput{f}, Context: map[string]string{"verification_source_complete": "true"}}
		var out *AgentOutput
		var err error
		if stage == AgentAnalyzer {
			out, err = (&AnalyzerAgent{llm: recoveryAdapter(llm)}).Execute(context.Background(), input)
		} else {
			out, err = (&ConfirmerAgent{llm: recoveryAdapter(llm)}).Execute(context.Background(), input)
		}
		if err != nil || out == nil || len(out.Findings) != 1 || out.Findings[0].VerificationStatus != "confirmed" {
			t.Fatalf("%s initial ID decision failed: %v %+v", stage, err, out)
		}
		if len(llm.prompts) != 1 || !strings.Contains(llm.prompts[0], id) || !strings.Contains(llm.prompts[0], "evidence_offset") {
			t.Fatalf("%s initial prompt lacks ID protocol", stage)
		}
	}
}

func TestScan1021RecordedCandidateContracts(t *testing.T) {
	raw, err := os.ReadFile("testdata/scan1021/failures.json")
	if err != nil {
		t.Fatal(err)
	}
	var corpus struct {
		Candidates []struct {
			ID       string             `json:"finding_id"`
			Expected string             `json:"expected_contract"`
			Finding  FindingInput       `json:"finding"`
			Nodes    []FindingChainNode `json:"original_chain_nodes"`
		} `json:"candidates"`
	}
	if err := json.Unmarshal(raw, &corpus); err != nil || len(corpus.Candidates) != 3 {
		t.Fatal("missing recorded candidate fixtures")
	}
	for _, c := range corpus.Candidates {
		if got := confirmationCategory(c.Finding); got != c.Expected {
			t.Fatalf("%s: contract %s, want %s", c.ID, got, c.Expected)
		}
		if c.Finding.RepositoryEvidence == nil {
			continue
		} // identity-only secret fixture
		for _, ref := range c.Finding.RepositoryEvidence.References {
			if ref.Truncated || ref.Line <= 0 {
				continue
			}
			// Counterfactual guardrail: adding a valid ID without actual proof roles
			// must never convert the recorded incomplete candidate into a confirmation.
			d := findingVerificationDecision{VerificationStatus: "confirmed", ChainNodes: []FindingChainNode{{EvidenceID: sourceEvidenceID(ref)}}}
			if len(confirmationContractErrors(c.Finding, d)) == 0 {
				t.Fatal("source identity substituted for semantic proof")
			}
		}
	}
}

func TestScan1021CompleteLogicIDsDoNotTriggerRetrieval(t *testing.T) {
	ref := RepositorySourceReference{FilePath: "a.java", Line: 1, EndLine: 3, Code: "entry();\nobject();\nwrite();"}
	f := FindingInput{CWE: "CWE-639", RepositoryEvidence: &RepositoryEvidence{References: []RepositorySourceReference{ref}}}
	d := findingVerificationDecision{VerificationStatus: "confirmed", ExternalControllability: "proven", VariableConnectivity: "proven", DangerousCall: "proven", DefenseEffectiveness: "absent"}
	for i, role := range []string{"entry", "object", "effect"} {
		d.ChainNodes = append(d.ChainNodes, FindingChainNode{Role: role, EvidenceID: sourceEvidenceID(ref), EvidenceOffset: i})
	}
	if evidenceRecoveryNeeded(f, d) {
		t.Fatal("valid source IDs mistaken for missing coordinates")
	}
	d.ChainNodes[0].EvidenceID = "invented"
	if !evidenceRecoveryNeeded(f, d) {
		t.Fatal("invalid ID escaped recovery")
	}
}

func TestScan1021LoggingDisclosureDoesNotRequireControllingTheSecret(t *testing.T) {
	f := FindingInput{CWE: "CWE-532", Category: "敏感信息泄露"}
	d := findingVerificationDecision{VerificationStatus: "confirmed", DangerousCall: "proven", DefenseEffectiveness: "absent"}
	if len(verificationRepairErrors(f, d)) != 0 {
		t.Fatal("server-owned secret incorrectly requires attacker control")
	}
	if confirmationCategory(f) != "disclosure" || len(confirmationContractErrors(f, d)) == 0 {
		t.Fatal("disclosure source/recipient proof was relaxed")
	}
}
