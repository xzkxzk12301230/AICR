package ai

// Regression cases recorded on 2026-09-24 (formerly evidence_closure_0924_test.go).

import (
	"strings"
	"testing"
)

func TestDecisionWrapperAndAliasesRetainFacetsNodesAndRequests(t *testing.T) {
	raw := `{"output":{"verificationStatus":"needs_review","reason":"需要真实服务方法",
"externalControllability":{"status":"proven","evidence":"request.getParameter"},
"variableConnectivity":{"value":"unknown"},"dangerousCall":{"verdict":"proven"},
"defenseEffectiveness":{"status":"unknown"},
"chainNodes":[{"role":"source","name":"id","file_path":"src/Role.java","line":"12","evidence":"String id = req.getParameter(\"id\");"}],
"evidenceRequests":{"kind":"service_callee","file_path":"src/RoleService.java","symbol":"insertRole","line":"34"},
"missingEvidence":"service implementation"}}`
	d, ok := parseFindingVerificationDecision(raw)
	if !ok || d.ExternalControllability != "proven" || d.DangerousCall != "proven" || len(d.ChainNodes) != 1 || d.ChainNodes[0].Line != 12 || len(d.EvidenceRequests) != 1 || d.EvidenceRequests[0].Line != 34 || len(d.MissingEvidence) != 1 {
		t.Fatalf("serialization variant lost real evidence: %+v valid=%v", d, ok)
	}
}

func TestDecisionNeverUsesFacetOrContradictoryOrTruncatedVerdict(t *testing.T) {
	for _, raw := range []string{
		`{"external_controllability":{"status":"confirmed","reason":"tainted"}}`,
		`{"verification_status":"confirmed","vulnerable":false,"reason":"conflict"}`,
		`{"verification_status":"confirmed","verificationStatus":"rejected","reason":"conflict"}`,
		`{"decisions":[{"status":"rejected","reason":"one"},{"status":"confirmed","reason":"two"}]}`,
		`{"decision":{"status":"rejected","reason":"one"},"result":{"status":"confirmed","reason":"two"}}`,
		`{"decision":{"status":"rejected","reason":"incomplete outer root"}`,
		`{"status":"rejected","reason":"one"} {"status":"confirmed","reason":"two"}`,
		`{"verification_status":"confirmed","reason":"root","dangerous_call":{"status":"proven","value":"disproven"}}`,
	} {
		if d, ok := parseFindingVerificationDecision(raw); ok {
			t.Fatalf("ambiguous/partial output accepted: %s => %+v", raw, d)
		}
	}
}

func TestDecisionDiagnosticDoesNotLogResponseValuesOrUnknownKeys(t *testing.T) {
	raw := `{"verification_status":"SECRET_VALUE","private_customer_name":"secret", "evidence_requests":[]}`
	shape := verificationResponseShape(raw)
	if strings.Contains(shape, "SECRET") || strings.Contains(shape, "customer") || !strings.Contains(shape, "verificationstatus:string") {
		t.Fatalf("diagnostic exposes raw values: %s", shape)
	}
}

func TestBatchDecisionsUseSameDecoderAndRefuseDuplicateIdentities(t *testing.T) {
	raw := `{"decisions":[{"finding_id":"a","verificationStatus":"rejected","reason":"explicit defense","defense_effectiveness":{"status":"effective"}}, {"finding_id":"b","status":"confirmed","reason":"first"}, {"finding_id":"b","status":"rejected","reason":"contradiction"}]}`
	d := parseBatchFindingVerificationDecisions(raw)
	if len(d) != 1 || d[0].CandidateID != "a" || d[0].DefenseEffectiveness != "effective" {
		t.Fatalf("batch lost facets or chose contradictory candidate: %+v", d)
	}
}
