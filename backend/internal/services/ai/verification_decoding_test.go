package ai

// Regression cases recorded on 2026-10-10 (formerly verification_decoding_1010_test.go).

import (
	"strings"
	"testing"
)

func TestBusinessChainResponseShapeShowsContractFieldsWithoutSource(t *testing.T) {
	raw := `{"job_id":"private-job","checks":[{"reason":"private-source"}],"findings":[],"evidence_requests":[]}`
	shape := verificationResponseShape(raw)
	if !strings.Contains(shape, "jobid:string") || !strings.Contains(shape, "checks:[]interface {}") || strings.Contains(shape, "private-") {
		t.Fatalf("contract shape omitted or source disclosed: %s", shape)
	}
}

func TestVerificationJSONRootsDoNotCountNestedEvidenceOrFences(t *testing.T) {
	decision := `{"verification_status":"needs_review","verification_reason":"retrieve the original guard","dangerous_call":{"status":"proven"},"chain_nodes":[{"role":"sink","file_path":"Service.js","line":7,"evidence":"call({key: value}, [input]);"}],"evidence_requests":[{"kind":"source","file_path":"Guard.js","line":3}]}`
	for _, raw := range []string{decision, "```json\n" + decision + "\n```", `{"response":[` + decision + `]}`} {
		roots := verificationJSONCandidates(raw)
		if len(roots) != 1 {
			t.Fatalf("nested evidence was counted as separate roots: %d", len(roots))
		}
		d, ok := parseFindingVerificationDecision(raw)
		if !ok || d.VerificationStatus != "needs_review" || len(d.ChainNodes) != 1 || len(d.EvidenceRequests) != 1 || d.DangerousCall != "proven" {
			t.Fatalf("single response lost its evidence: valid=%v decision=%+v", ok, d)
		}
		if strings.Contains(verificationResponseShape(raw), "multiple_json_roots") {
			t.Fatal("single wrapped root misdiagnosed as multiple roots")
		}
	}
}

func TestVerificationTrailingCommasPreserveSourceAndRequests(t *testing.T) {
	raw := `{"output":{"verification_status":"needs_review","verification_reason":"need the guard", "chain_nodes":[{"role":"sink","file_path":"Service.js","line":7,"evidence":"call(\",}\");",},],"evidence_requests":[{"kind":"source","file_path":"Guard.js","line":"3",},],},}`
	d, ok := parseFindingVerificationDecision("```json\n" + raw + "\n```")
	if !ok || len(d.ChainNodes) != 1 || d.ChainNodes[0].Evidence != `call(",}");` || len(d.EvidenceRequests) != 1 || d.EvidenceRequests[0].FilePath != "Guard.js" || d.EvidenceRequests[0].Line != 3 {
		t.Fatalf("complete serialization repair changed source or dropped request: valid=%v decision=%+v", ok, d)
	}
	if !strings.HasPrefix(verificationResponseShape(raw), "trailing_comma:") {
		t.Fatal("trailing comma diagnosis was lost")
	}
}

func TestSingleVerificationRejectsAllCompetingDecisions(t *testing.T) {
	confirmed := `{"finding_id":"candidate-a","verification_status":"confirmed","verification_reason":"data reaches the operation","external_controllability":"proven","variable_connectivity":"proven","dangerous_call":"proven","defense_effectiveness":"absent","chain_nodes":[{"role":"sink","file_path":"Service.js","line":7,"evidence":"call(input);"}]}`
	rejected := `{"finding_id":"candidate-b","verification_status":"rejected","verification_reason":"the source is constant"}`
	for name, raw := range map[string]string{
		"more complete conflicting root":           confirmed + "\n" + rejected,
		"same verdict different candidate":         rejected + "\n" + strings.Replace(rejected, "candidate-b", "candidate-c", 1),
		"duplicated root":                          confirmed + "\n" + confirmed,
		"fenced root hides competing root":         "```json\n" + confirmed + "\n```\n" + rejected,
		"concatenated inside fence":                "```json\n" + confirmed + "\n" + rejected + "\n```",
		"two wrapper keys":                         `{"decision":` + rejected + `,"output":` + rejected + `}`,
		"outer status hides child verdict":         `{"verification_status":"confirmed","verification_reason":"outer","decision":` + rejected + `}`,
		"wrapper array hides competing candidates": `{"decision":` + confirmed + `,"findings":[` + rejected + `,` + rejected + `]}`,
		"invalid verdict beside valid root":        `{"verification_status":"confirmed","vulnerable":false,"reason":"conflicting aliases"}` + rejected,
		"explicit and generic opposing verdicts":   `{"verification_status":"confirmed","status":"rejected","reason":"conflict"}`,
		"explicit and generic result oppose":       `{"verification_status":"confirmed","result":"rejected","reason":"conflict"}`,
		"duplicate conflicting JSON key":           `{"verification_status":"confirmed","verification_status":"rejected","reason":"conflict"}`,
	} {
		t.Run(name, func(t *testing.T) {
			if d, ok := parseFindingVerificationDecision(raw); ok {
				t.Fatalf("single-candidate verification selected a competing verdict: %+v", d)
			}
		})
	}
}

func TestVerificationRootDiagnosticsDistinguishMetadataFromVerdicts(t *testing.T) {
	raw := `{"debug":"private customer data","status":"unverified"} [] {"output":{"verificationStatus":"rejected","reason":"source is parameterized"}}`
	d, ok := parseFindingVerificationDecision(raw)
	if !ok || d.VerificationStatus != "rejected" {
		t.Fatalf("unrelated roots blocked the one verification verdict: valid=%v decision=%+v", ok, d)
	}
	shape := verificationResponseShape(raw)
	if !strings.Contains(shape, "multiple_json_roots[3],verification_roots=1") || strings.Contains(shape, "private") || strings.Contains(shape, "debug") || strings.Contains(shape, "parameterized") {
		t.Fatalf("diagnostic is misleading or exposes response data: %s", shape)
	}
}

func TestVerificationWorkflowWrapperAndStrictSingleJSON(t *testing.T) {
	raw := `{"status":"open","output":{"verification_status":"rejected","verification_reason":"original source binds parameters"}}`
	if d, ok := parseFindingVerificationDecision(raw); !ok || d.VerificationStatus != "rejected" {
		t.Fatalf("workflow wrapper obscured actual verdict: valid=%v decision=%+v", ok, d)
	}
	for _, invalid := range []string{raw + raw, raw + " trailing data", `{"decision":{"verification_status":"rejected","reason":"truncated parent"}`} {
		if _, ok := parseFindingVerificationDecisionJSON(invalid); ok {
			t.Fatal("strict JSON entry accepted a partial or concatenated document")
		}
	}
}
