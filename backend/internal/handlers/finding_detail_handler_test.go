package handlers

import (
	"testing"

	"github.com/aicr/platform/internal/models"
)

func TestFindingDetailResponseExposesStructuredJSONAndAliases(t *testing.T) {
	finding := models.Finding{
		ScanTaskID: "task-1", FilePath: "src/app.go", LineNumber: 12, EndLine: 14,
		Category: "SQL injection", Title: "SQL injection", Source: "req.Query(\"id\")", Sink: "db.Query",
		DataFlowPath:       `[{"role":"source","name":"id"},{"role":"sink","name":"db.Query"}]`,
		EvidenceJSON:       `{"evidence_grade":"A"}`,
		VerificationResult: `{"status":"confirmed","is_verified":true}`,
		FindingMetadata:    `{"decision_card":{"status":"verified"},"merged_locations":[{"file_path":"src/app.go","line_start":12,"line_end":14}]}`,
		POCSteps:           `["send request","observe query error"]`,
		References:         `["CWE-89"]`,
		Tags:               `["security"]`,
	}

	response := findingDetailResponse(finding, nil, nil)
	if response["task_id"] != "task-1" || response["line_start"] != 12 || response["line_end"] != 14 {
		t.Fatalf("compatibility aliases missing: %#v", response)
	}
	if _, ok := response["dataflow_path"].([]interface{}); !ok {
		t.Fatalf("dataflow_path was not decoded: %#v", response["dataflow_path"])
	}
	if _, ok := response["verification_result"].(map[string]interface{}); !ok {
		t.Fatalf("verification_result was not decoded: %#v", response["verification_result"])
	}
	if _, ok := response["decision_card"].(map[string]interface{}); !ok {
		t.Fatalf("decision_card was not promoted: %#v", response["decision_card"])
	}
	if _, ok := response["affected_locations"].([]interface{}); !ok {
		t.Fatalf("affected locations missing: %#v", response["affected_locations"])
	}
}

func TestFindingStatusMutationSynchronizesVerificationState(t *testing.T) {
	confirmed := findingStatusMutation("confirmed")
	if confirmed["is_verified"] != true || confirmed["verification_status"] != "confirmed" || confirmed["verified_at"] == nil {
		t.Fatalf("confirmed mutation is incomplete: %#v", confirmed)
	}
	rejected := findingStatusMutation("false_positive")
	if rejected["is_verified"] != false || rejected["verification_status"] != "rejected" {
		t.Fatalf("false-positive mutation is incomplete: %#v", rejected)
	}
}
