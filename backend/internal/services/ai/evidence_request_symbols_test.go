package ai

// Regression cases recorded on 2026-09-22 (formerly evidence_closure_0922_test.go).

import (
	"context"
	"strings"
	"testing"
)

func TestStructuredRequestsOverrideNormalizedDiagnosticSymbols(t *testing.T) {
	q := recoveryRequests(recoveryCandidate(), findingVerificationDecision{EvidenceRequests: []EvidenceRequest{{Kind: "policy", Symbol: `App\Policies\VaultPolicy`, FilePath: "VaultPolicy.php"}}, MissingEvidence: []string{`policy::app\policies\vaultpolicy`}})
	if len(q) != 1 || q[0].Symbol != `App\Policies\VaultPolicy` {
		t.Fatalf("diagnostic produced duplicate corrupted symbol: %+v", q)
	}
}

func TestMissingEvidenceRetainsCaseSensitiveSymbolsAndRoleAliases(t *testing.T) {
	got := normalizeMissingEvidence([]string{`policy::App\Policies\VaultPolicy`, "global_auth_config:Gate::define('vault-viewer')"})
	if len(got) != 2 || got[0] != `policy:App\Policies\VaultPolicy` || got[1] != "global_auth_config:Gate::define('vault-viewer')" {
		t.Fatalf("identifier corrupted: %+v", got)
	}
	d := normalizeFindingVerificationDecision(findingVerificationDecision{ChainNodes: []FindingChainNode{{Role: "protected_field"}, {Role: "sensitive_effect"}}})
	if d.ChainNodes[0].Role != "object" || d.ChainNodes[1].Role != "effect" {
		t.Fatalf("known alias falsely treated as missing field: %+v", d.ChainNodes)
	}
}

func TestLogicPromptSchemaAndPreciseRepairDiagnostics(t *testing.T) {
	f := recoveryCandidate()
	f.CWE = "CWE-639"
	f.Title = "对象级越权"
	f.Tags = []string{"business_logic"}
	p := verificationPromptForFinding(`{"role":"source|propagation|sink|defense"}`, f)
	if strings.Contains(p, `"role":"source|`) || !strings.Contains(p, `"role":"entry|`) {
		t.Fatal("contradictory logic schema")
	}
	llm := &recoveryLLM{replies: []string{`{"verification_status":"rejected","verification_reason":"effective owner guard","defense_effectiveness":"effective","chain_nodes":[{"role":"guard","file_path":"Guard.java","line":5,"evidence":"String Guard(String x) { return x; }"}]}`}}
	d := findingVerificationDecision{VerificationStatus: "confirmed", ExternalControllability: "proven", VariableConnectivity: "proven", DangerousCall: "proven", DefenseEffectiveness: "absent", ChainNodes: []FindingChainNode{{Role: "source", Line: 3, Evidence: "input"}}}
	input := AgentInput{ResolveFindingEvidence: func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult {
		return EvidenceLookupResult{Complete: true, References: []RepositorySourceReference{recoveryRef("Guard")}}
	}}
	_, _, _, err := recoverVerificationEvidence(context.Background(), recoveryAdapter(llm), input, f, d, AgentConfirmer)
	if err != nil || len(llm.prompts) != 1 || !strings.Contains(llm.prompts[0], "missing source-backed role entry") || !strings.Contains(llm.prompts[0], "missing source-backed role effect or commit") {
		t.Fatalf("repair did not identify actual output errors: %v %+v", err, llm.prompts)
	}
}
