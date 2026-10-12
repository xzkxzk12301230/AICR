package sandbox

import "testing"

func TestAnalyzeVulnEvidenceRequiresStructuredProof(t *testing.T) {
	vulnerable, _ := analyzeVulnEvidence("[VULN]", "")
	if vulnerable {
		t.Fatal("plain marker must not confirm a vulnerability")
	}

	proof := `AICR_PROOF={"vulnerable":true,"exploit_observation":"status=500 secret=abc","control_observation":"status=200","evidence":["exploit differs from control"]}`
	vulnerable, evidence := analyzeVulnEvidence(proof, "")
	if !vulnerable {
		t.Fatal("valid structured exploit/control proof was not accepted")
	}
	if len(evidence) == 0 {
		t.Fatal("structured proof evidence was not preserved")
	}
}

func TestAnalyzeVulnEvidenceRejectsUnchangedControl(t *testing.T) {
	proof := `AICR_PROOF={"vulnerable":true,"exploit_observation":"same","control_observation":"same"}`
	vulnerable, _ := analyzeVulnEvidence(proof, "")
	if vulnerable {
		t.Fatal("identical exploit and control observations are not proof")
	}
}
