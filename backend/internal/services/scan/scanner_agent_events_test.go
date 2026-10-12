package scan

import "testing"

func TestStableFindingSetHashIsOrderIndependentAndVerdictSensitive(t *testing.T) {
	first := stableFindingSetHash([]string{"review|b", "formal|a"})
	second := stableFindingSetHash([]string{"formal|a", "review|b"})
	if first != second {
		t.Fatalf("finding-set hash depends on input order: %s != %s", first, second)
	}
	if first == stableFindingSetHash([]string{"review|a", "review|b"}) {
		t.Fatal("finding-set hash did not detect verdict drift")
	}
}

func TestStableFindingSemanticEvidenceIgnoresOperationalTranscript(t *testing.T) {
	left := stableFindingSemanticEvidence(`{
		"tool":"trivy",
		"rule_id":"CVE-2026-1000",
		"raw_output":"scan took 1.2s in /workspace/task-a",
		"dynamic_validation":{"confirmed":true,"elapsed_ms":1200}
	}`)
	right := stableFindingSemanticEvidence(`{
		"dynamic_validation":{"elapsed_ms":9800,"confirmed":true},
		"raw_output":"scan took 9.8s in /workspace/task-b",
		"rule_id":"CVE-2026-1000",
		"tool":"trivy"
	}`)
	if left != right {
		t.Fatalf("semantic evidence fingerprint retained operational drift:\n%s\n%s", left, right)
	}
	changed := stableFindingSemanticEvidence(`{"tool":"trivy","rule_id":"CVE-2026-2000"}`)
	if left == changed {
		t.Fatal("semantic evidence fingerprint ignored a rule identity change")
	}
}

func TestStableFindingSemanticJSONCanonicalizesObjectKeyOrder(t *testing.T) {
	left := stableFindingSemanticJSON(`[{"role":"source","line":1,"name":"input"}]`)
	right := stableFindingSemanticJSON(`[{"name":"input","line":1,"role":"source"}]`)
	if left != right {
		t.Fatalf("semantic JSON depends on object key order: %s != %s", left, right)
	}
}
