package handlers

import "testing"

func TestBuildCICDScanConfigRejectsOptionLikeRefs(t *testing.T) {
	cases := []CICDTriggerScanRequest{
		{BaseRef: "--output=/tmp/x", HeadRef: "main"},
		{BaseRef: "main", HeadSHA: "-p"},
		{Config: map[string]interface{}{"base_ref": "--no-index"}},
		{BaseRef: "main\nfoo", HeadRef: "dev"},
	}
	for i, req := range cases {
		if _, err := buildCICDScanConfig(req); err == nil {
			t.Fatalf("case %d: expected error for option-like ref", i)
		}
	}
	if _, err := buildCICDScanConfig(CICDTriggerScanRequest{BaseRef: "main", HeadRef: "refs/heads/feature"}); err != nil {
		t.Fatalf("valid refs rejected: %v", err)
	}
}
