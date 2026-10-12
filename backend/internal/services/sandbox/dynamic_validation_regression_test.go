package sandbox

import "testing"

func TestDynamicEvidenceRequiresStructuredExploitControlProof(t *testing.T) {
	if vulnerable, evidence := analyzeVulnEvidence("SQL syntax error", ""); vulnerable || len(evidence) == 0 {
		t.Fatalf("ordinary output must remain a clue, vulnerable=%v evidence=%v", vulnerable, evidence)
	}
	proof := `AICR_PROOF={"vulnerable":true,"exploit_observation":"error for injected value","control_observation":"normal response","evidence":["differential response"]}`
	vulnerable, evidence := analyzeVulnEvidence(proof, "")
	if !vulnerable || len(evidence) == 0 {
		t.Fatalf("structured proof was not accepted: %v %v", vulnerable, evidence)
	}
}
