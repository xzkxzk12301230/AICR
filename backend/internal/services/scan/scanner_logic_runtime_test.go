package scan

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/sandbox"
)

func TestPinnedLogicProfileSourceAndOperatorSelection(t *testing.T) {
	root := t.TempDir()
	source := "<?php function objectById($id) { return find($id); }"
	p := sandbox.LogicTestProfile{Version: 1, SourceFile: "app.php", SourceSHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(source))), CWE: "CWE-639", Line: 1, Start: []string{"php", "server.php"}, Port: 18080, Actors: map[string]map[string]string{"A": {"Authorization": "fixture-A"}, "B": {"Authorization": "fixture-B"}}, Scenarios: []sandbox.LogicScenario{{ID: "owner-boundary", Kind: "authorization", Control: []sandbox.LogicRequest{{Method: "GET", Path: "/object/1", Actor: "A"}}, Probe: []sandbox.LogicRequest{{Method: "GET", Path: "/object/1", Actor: "B"}}, ControlAssertions: []sandbox.LogicAssertion{{Response: 0, Field: "status", Equals: 200}}, Preconditions: []sandbox.LogicAssertion{{Response: 0, Field: "json.actor", Equals: "B"}}, Invariants: []sandbox.LogicAssertion{{Response: 0, Field: "status", Equals: 403}}}}}
	raw, _ := json.Marshal(p)
	for name, value := range map[string][]byte{"app.php": []byte(source), "profile.json": raw} {
		if err := os.WriteFile(filepath.Join(root, name), value, 0600); err != nil {
			t.Fatal(err)
		}
	}
	selection := logicTestProfileSelection{Path: "profile.json", SHA256: fmt.Sprintf("%x", sha256.Sum256(raw))}
	if _, err := loadPinnedLogicProfile(root, selection); err != nil {
		t.Fatal(err)
	}
	bad := selection
	bad.SHA256 = strings.Repeat("0", 64)
	if _, err := loadPinnedLogicProfile(root, bad); err == nil {
		t.Fatal("unpinned profile executed")
	}
	bad.Path = "../outside.json"
	if _, err := loadPinnedLogicProfile(root, bad); err == nil {
		t.Fatal("outside profile accepted")
	}
	if err := os.WriteFile(filepath.Join(root, "app.php"), []byte(source+" changed"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadPinnedLogicProfile(root, selection); err == nil {
		t.Fatal("changed source accepted")
	}
	if logicProfileMatches(p, models.Finding{FilePath: "other.php", LineNumber: 1, CWE: p.CWE}) || logicProfileMatches(p, models.Finding{FilePath: p.SourceFile, LineNumber: 2, CWE: p.CWE}) {
		t.Fatal("profile relocated to other candidate")
	}
}

func TestIsolatedLogicProofSurvivesFinalGateWithoutForgingStaticChain(t *testing.T) {
	f := models.Finding{FilePath: "app/Controller.php", LineNumber: 10, EndLine: 10, Title: "越权访问", Category: "越权访问", CWE: "CWE-639", Scanner: "ai_llm", Status: "open", VerificationStatus: "needs_review", CodeSnippet: "return Contact::find($id);", Confidence: .8}
	r := sandbox.LogicScenarioResult{Version: 1, SourceSHA256: strings.Repeat("a", 64), Success: true, ObservedViolation: true, Observations: []sandbox.LogicScenarioObservation{{ID: "owner", Kind: "authorization", ControlPassed: true, PreconditionsPassed: true, ViolatedInvariants: []int{0}, ControlResponses: 1, ProbeResponses: 1, Outcome: "observed_violation"}}}
	hash := strings.Repeat("b", 64)
	confirmed := applyLogicScenarioResult(f, r, hash)
	if !findingHasIsolatedLogicProof(confirmed) {
		t.Fatal("runtime proof not accepted")
	}
	out := applyFindingEvidenceContractWithPolicy([]models.Finding{confirmed}, findingEvidencePolicy{AutoRejectUnproven: true, SourceScopeComplete: true})
	if out[0].VerificationStatus != "confirmed" {
		t.Fatalf("runtime evidence downgraded: %#v", out[0])
	}
	if confirmed.ChainNodes != f.ChainNodes {
		t.Fatal("fabricated static evidence")
	}
	for _, failure := range []sandbox.LogicScenarioResult{{Success: false, ObservedViolation: true}, {Success: true, ObservedViolation: false}} {
		if got := applyLogicScenarioResult(f, failure, hash); got.VerificationStatus != "needs_review" || findingHasIsolatedLogicProof(got) {
			t.Fatal("failure or no observed violation became a verdict")
		}
	}
	rejected := f
	rejected.Status, rejected.VerificationStatus = "false_positive", "rejected"
	if got := applyLogicScenarioResult(rejected, r, hash); got.VerificationStatus != "rejected" || findingHasIsolatedLogicProof(got) {
		t.Fatal("resurrected static rejection")
	}
	confirmed.FilePath = "other.php"
	if findingHasIsolatedLogicProof(confirmed) {
		t.Fatal("proof relocated")
	}
	f.VerificationMethod, f.VerificationStatus, f.EvidenceJSON = "sandbox_poc", "confirmed", `{"dynamic_validation":{"vulnerable":true}}`
	if findingHasIsolatedLogicProof(f) {
		t.Fatal("legacy print marker accepted")
	}
}

func TestRuntimeProtectionIsScopedCounterevidenceNotUniversalRejection(t *testing.T) {
	r := sandbox.LogicScenarioResult{Success: true, ObservedProtection: true, SourceSHA256: strings.Repeat("a", 64)}
	for _, status := range []string{"confirmed", "needs_review", "rejected"} {
		f := models.Finding{FilePath: "app.php", LineNumber: 1, CWE: "CWE-639", VerificationStatus: status}
		got := applyLogicScenarioResult(f, r, strings.Repeat("b", 64))
		if got.VerificationStatus != status || findingHasIsolatedLogicProof(got) {
			t.Fatal("single passing probe changed universal verdict")
		}
		if !strings.Contains(got.EvidenceJSON, `"status":"protection_observed"`) || !strings.Contains(got.EvidenceJSON, `"protection_observed":true`) {
			t.Fatalf("counterevidence not persisted: %s", got.EvidenceJSON)
		}
	}
}

func TestPinnedProfileChecksAdditionalGuardSource(t *testing.T) {
	root := t.TempDir()
	for name, code := range map[string]string{"app.php": "<?php app();", "guard.php": "<?php guard();"} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(code), 0600); err != nil {
			t.Fatal(err)
		}
	}
	p := sandbox.LogicTestProfile{Version: 1, SourceFile: "app.php", SourceSHA256: fmt.Sprintf("%x", sha256.Sum256([]byte("<?php app();"))), SourcePins: map[string]string{"guard.php": fmt.Sprintf("%x", sha256.Sum256([]byte("<?php guard();")))}, CWE: "CWE-89", Line: 1, Start: []string{"php", "app.php"}, Port: 18080, Scenarios: []sandbox.LogicScenario{{ID: "binding", Kind: "parameter_binding", Control: []sandbox.LogicRequest{{Method: "GET", Path: "/?input=normal"}}, Probe: []sandbox.LogicRequest{{Method: "GET", Path: "/?input=probe"}}, ControlAssertions: []sandbox.LogicAssertion{{Response: 0, Field: "status", Equals: 200}}, Preconditions: []sandbox.LogicAssertion{{Response: 0, Field: "status", Equals: 200}}, Invariants: []sandbox.LogicAssertion{{Response: 0, Field: "json.count", Equals: 0}}}}}
	raw, _ := json.Marshal(p)
	if err := os.WriteFile(filepath.Join(root, "profile.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	selection := logicTestProfileSelection{Path: "profile.json", SHA256: fmt.Sprintf("%x", sha256.Sum256(raw))}
	if _, err := loadPinnedLogicProfile(root, selection); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "guard.php"), []byte("<?php changed_guard();"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadPinnedLogicProfile(root, selection); err == nil {
		t.Fatal("changed guard source accepted")
	}
}
