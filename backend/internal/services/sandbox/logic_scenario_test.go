package sandbox

import (
	"encoding/json"
	"os/exec"
	"strings"
	"testing"
)

func logicProfileFixture() LogicTestProfile {
	return LogicTestProfile{Version: 1, SourceFile: "app.php", SourceSHA256: strings.Repeat("a", 64), CWE: "CWE-639", Line: 3, Start: []string{"php", "server.php"}, Port: 18080, Actors: map[string]map[string]string{"A": {"Authorization": "test-A"}, "B": {"Authorization": "test-B"}}, Scenarios: []LogicScenario{{ID: "owner-check", Kind: "authorization", Control: []LogicRequest{{Method: "GET", Path: "/objects/1", Actor: "A"}}, Probe: []LogicRequest{{Method: "GET", Path: "/objects/1", Actor: "B"}}, ControlAssertions: []LogicAssertion{{Response: 0, Field: "status", Equals: 200}}, Preconditions: []LogicAssertion{{Response: 0, Field: "json.actor", Equals: "B"}}, Invariants: []LogicAssertion{{Response: 0, Field: "status", Equals: 403}}}}}
}

func TestLogicScenarioProfileRejectsUnsafeOrEmptyComparisons(t *testing.T) {
	if err := ValidateLogicTestProfile(logicProfileFixture()); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*LogicTestProfile){
		func(p *LogicTestProfile) { p.Scenarios[0].Probe[0].Path = "https://production.example/" },
		func(p *LogicTestProfile) { p.Scenarios[0].Probe[0].Path = "//127.0.0.1:1234/" },
		func(p *LogicTestProfile) { p.Scenarios[0].Probe[0].Actor = "A" },
		func(p *LogicTestProfile) { p.Actors["B"] = p.Actors["A"] },
		func(p *LogicTestProfile) { p.Scenarios[0].ControlAssertions = nil },
		func(p *LogicTestProfile) { p.Scenarios[0].Preconditions = nil },
		func(p *LogicTestProfile) { p.Scenarios[0].Invariants = nil },
		func(p *LogicTestProfile) { p.Scenarios[0].Probe[0].Parallel = 99 },
		func(p *LogicTestProfile) { p.Scenarios[0].Kind = "replay" },
		func(p *LogicTestProfile) { p.Scenarios[0].Kind = "concurrency" },
		func(p *LogicTestProfile) { p.Actors["A"]["Host"] = "production.example" },
		func(p *LogicTestProfile) { p.SourceFile = "../app.php" },
		func(p *LogicTestProfile) { p.SourcePins = map[string]string{"../guard.php": strings.Repeat("a", 64)} },
		func(p *LogicTestProfile) { p.SourcePins = map[string]string{"guard.php": "not-a-digest"} },
		func(p *LogicTestProfile) { p.SourcePins = map[string]string{p.SourceFile: strings.Repeat("b", 64)} },
		func(p *LogicTestProfile) {
			p.Scenarios[0].DefenseAssertions = []LogicAssertion{{Response: 99, Field: "status", Equals: 403}}
		},
		func(p *LogicTestProfile) {
			p.Scenarios[0].DefenseAssertions = []LogicAssertion{{Response: 0, Field: "body", Equals: true}}
		},
	} {
		p := logicProfileFixture()
		change(&p)
		if ValidateLogicTestProfile(p) == nil {
			t.Fatalf("invalid profile accepted: %#v", p)
		}
	}
}

func TestLogicScenarioProofNeedsSuccessfulBoundHarness(t *testing.T) {
	p := logicProfileFixture()
	report := LogicScenarioResult{Version: 1, Nonce: "one-run", SourceSHA256: p.SourceSHA256, Success: true, Observations: []LogicScenarioObservation{{ID: "owner-check", Kind: "authorization", ControlPassed: true, PreconditionsPassed: true, ViolatedInvariants: []int{0}, ControlResponses: 1, ProbeResponses: 1, Outcome: "observed_violation"}}}
	encode := func(r LogicScenarioResult) string { raw, _ := json.Marshal(r); return string(raw) }
	good := ExecutionResult{Success: true, ExitCode: 0, Stdout: encode(report)}
	if got := validateLogicScenarioOutput(p, "one-run", good); !got.Success || !got.ObservedViolation {
		t.Fatalf("valid observation lost: %#v", got)
	}
	for _, bad := range []ExecutionResult{{Success: false, ExitCode: 1, Stdout: good.Stdout}, {Success: true, ExitCode: 0, Stdout: `AICR_PROOF={"vulnerable":true}`}, {Success: true, ExitCode: 0, Stdout: strings.Replace(good.Stdout, "one-run", "old-run", 1)}, {Success: true, ExitCode: 0, Stdout: strings.Replace(good.Stdout, p.SourceSHA256, strings.Repeat("b", 64), 1)}} {
		if got := validateLogicScenarioOutput(p, "one-run", bad); got.ObservedViolation {
			t.Fatal("forged/failed/stale observation accepted")
		}
	}
	report.Observations[0].ControlPassed = false
	if validateLogicScenarioOutput(p, "one-run", ExecutionResult{Success: true, Stdout: encode(report)}).ObservedViolation {
		t.Fatal("failed control was accepted")
	}
}

func TestLogicScenarioIsolationOverridesUnsafeDefaults(t *testing.T) {
	m := &Manager{config: Config{Image: "test-image", NetworkMode: "host", User: "root", ReadOnly: false}}
	args := m.buildLogicScenarioArgs("/tmp/test-project", "{}")
	joined := strings.Join(args, " ")
	for _, want := range []string{"--network none", "--user 1000:1000", "--read-only", "--cap-drop ALL", "--memory 1g", ":/workspace:ro", "--security-opt no-new-privileges:true"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing isolation %s", want)
		}
	}
	if strings.Contains(joined, "--network host") || strings.Contains(joined, "--user root") {
		t.Fatal("unsafe defaults leaked")
	}
}

func TestLogicScenarioPythonHarnessControlsAndOrdering(t *testing.T) {
	python, err := exec.LookPath("python")
	if err != nil {
		t.Skip("Python unavailable for harness unit tests")
	}
	script := logicScenarioRunner + `
from unittest import mock
scenario={"id":"test","kind":"authorization","control_assertions":[{"response":0,"field":"status","equals":200}],"preconditions":[{"response":0,"field":"json.actor","equals":"B"}],"invariants":[{"response":0,"field":"status","equals":403}]}
assert evaluate(scenario,[{"status":200}],[{"status":200,"json":{"actor":"B"}}])["outcome"]=="observed_violation"
assert evaluate(scenario,[{"status":403}],[{"status":200,"json":{"actor":"B"}}])["outcome"]=="inconclusive"
assert evaluate(scenario,[{"status":200}],[{"status":403,"json":{"actor":"B"}}])["outcome"]=="inconclusive"
scenario["defense_assertions"]=[{"response":0,"field":"json.reason","equals":"ownership_denied"}]
assert evaluate(scenario,[{"status":200}],[{"status":403,"json":{"actor":"B","reason":"ownership_denied"}}])["outcome"]=="protection_observed"
assert evaluate(scenario,[{"status":200}],[{"status":403,"json":{"actor":"B","reason":"csrf_denied"}}])["outcome"]=="inconclusive"
assert evaluate(scenario,[{"status":403}],[{"status":403,"json":{"actor":"B","reason":"ownership_denied"}}])["outcome"]=="inconclusive"
assert evaluate(scenario,[{"status":200}],[{"status":200,"json":{"actor":"B","reason":"ownership_denied"}}])["outcome"]=="observed_violation"
del scenario["defense_assertions"]
try:
 evaluate(scenario,[{"status":200}],[{"status":200}])
 raise AssertionError("missing field was treated as invariant failure")
except ValueError:
 pass
assert matches({"response":0,"field":"body","equals":"<p>&lt;b&gt;</p>"},[{"body":"<p>&lt;b&gt;</p>"}])
# Test source-pin validation only; never launch repository code on the host.
with tempfile.TemporaryDirectory() as temp:
 root=Path(temp)
 (root/"app.py").write_text("original application",encoding="utf-8")
 (root/"guard.py").write_text("original guard",encoding="utf-8")
 pins={"source_file":"app.py","source_sha256":hashlib.sha256((root/"app.py").read_bytes()).hexdigest(),"source_pins":{"guard.py":hashlib.sha256((root/"guard.py").read_bytes()).hexdigest()}}
 verify_source_pins(pins,root)
 (root/"guard.py").write_text("replaced guard",encoding="utf-8")
 try:
  verify_source_pins(pins,root)
  raise AssertionError("changed guard accepted")
 except ValueError:
  pass
 pins["source_pins"]={}
 (root/"app.py").write_text("reimplemented application",encoding="utf-8")
 try:
  verify_source_pins(pins,root)
  raise AssertionError("changed original source accepted")
 except ValueError:
  pass
seen=[]
def fake_request(profile,step):
 seen.append(step["path"])
 return {"status":200}
with mock.patch.dict(globals(),request=fake_request):
 execute_steps({},[{"path":"/pay","repeat":3},{"path":"/observe"}])
 assert seen==["/pay","/pay","/pay","/observe"]
 seen.clear()
 execute_steps({},[{"path":"/redeem","parallel":4},{"path":"/observe"}])
 assert len(seen)==5 and seen[-1]=="/observe"
print("harness checks passed")
`
	// Import mode avoids invoking the real /workspace server harness on host.
	script = "__name__='aicr_harness_test'\n" + script
	out, err := exec.Command(python, "-c", script).CombinedOutput()
	if err != nil {
		t.Fatalf("harness tests: %v %s", err, out)
	}
	if !strings.Contains(string(out), "harness checks passed") {
		t.Fatal(string(out))
	}
}

func TestIsolatedProtectionRequiresExplicitApplicableAssertions(t *testing.T) {
	p := logicProfileFixture()
	p.Scenarios[0].DefenseAssertions = []LogicAssertion{{Response: 0, Field: "json.reason", Equals: "ownership_denied"}}
	report := LogicScenarioResult{Version: 1, Nonce: "run", SourceSHA256: p.SourceSHA256, Success: true, ObservedProtection: true, Observations: []LogicScenarioObservation{{ID: "owner-check", Kind: "authorization", ControlPassed: true, PreconditionsPassed: true, DefenseAssertionsPassed: true, DefenseAssertionsChecked: 1, ControlResponses: 1, ProbeResponses: 1, Outcome: "protection_observed"}}}
	validate := func(r LogicScenarioResult) LogicScenarioResult {
		raw, _ := json.Marshal(r)
		return validateLogicScenarioOutput(p, "run", ExecutionResult{Success: true, ExitCode: 0, Stdout: string(raw)})
	}
	if r := validate(report); !r.Success || !r.ObservedProtection || r.ObservedViolation {
		t.Fatalf("valid counterexample lost: %#v", r)
	}
	for _, mutate := range []func(*LogicScenarioResult){
		func(r *LogicScenarioResult) { r.Observations[0].ControlPassed = false },
		func(r *LogicScenarioResult) { r.Observations[0].PreconditionsPassed = false },
		func(r *LogicScenarioResult) { r.Observations[0].DefenseAssertionsPassed = false },
		func(r *LogicScenarioResult) { r.Observations[0].DefenseAssertionsChecked = 0 },
		func(r *LogicScenarioResult) { r.Observations[0].ViolatedInvariants = []int{0} },
		func(r *LogicScenarioResult) { r.Observations[0].Outcome = "inconclusive" },
		func(r *LogicScenarioResult) { r.Error = "failed" },
		func(r *LogicScenarioResult) { r.Success = false },
	} {
		r := report
		r.Observations = append([]LogicScenarioObservation(nil), report.Observations...)
		mutate(&r)
		if got := validate(r); got.ObservedProtection {
			t.Fatalf("unsupported protection accepted: %#v", got)
		}
	}
	p.Scenarios[0].DefenseAssertions = nil
	report.Observations[0].DefenseAssertionsPassed = false
	report.Observations[0].DefenseAssertionsChecked = 0
	report.Observations[0].Outcome = "inconclusive"
	if got := validate(report); !got.Success || got.ObservedProtection || got.ObservedViolation {
		t.Fatalf("absence of violation not distinguished: %#v", got)
	}
}

func TestIsolatedProtectionCannotHideAnotherScenarioViolation(t *testing.T) {
	p := logicProfileFixture()
	p.Scenarios[0].DefenseAssertions = []LogicAssertion{{Response: 0, Field: "status", Equals: 403}}
	other := p.Scenarios[0]
	other.ID = "bypass"
	p.Scenarios = append(p.Scenarios, other)
	report := LogicScenarioResult{Version: 1, Nonce: "run", SourceSHA256: p.SourceSHA256, Success: true, ObservedProtection: true, Observations: []LogicScenarioObservation{
		{ID: "owner-check", Kind: "authorization", ControlPassed: true, PreconditionsPassed: true, DefenseAssertionsPassed: true, DefenseAssertionsChecked: 1, ControlResponses: 1, ProbeResponses: 1, Outcome: "protection_observed"},
		{ID: "bypass", Kind: "authorization", ControlPassed: true, PreconditionsPassed: true, DefenseAssertionsChecked: 1, ViolatedInvariants: []int{0}, ControlResponses: 1, ProbeResponses: 1, Outcome: "observed_violation"},
	}}
	raw, _ := json.Marshal(report)
	got := validateLogicScenarioOutput(p, "run", ExecutionResult{Success: true, Stdout: string(raw)})
	if !got.Success || got.ObservedProtection || !got.ObservedViolation {
		t.Fatalf("mixed observations lost: %#v", got)
	}
}

func TestTaintScenarioKindsRequireChangedProbe(t *testing.T) {
	for _, kind := range []string{"input_validation", "output_encoding", "parameter_binding"} {
		p := logicProfileFixture()
		p.Scenarios[0].Kind = kind
		p.Scenarios[0].Probe[0].Path = "/objects/1?input=probe"
		p.Scenarios[0].ControlAssertions = append(p.Scenarios[0].ControlAssertions, LogicAssertion{Response: 0, Field: "body", Equals: "normal"})
		if err := ValidateLogicTestProfile(p); err != nil {
			t.Fatal(err)
		}
		p.Scenarios[0].Probe = append([]LogicRequest(nil), p.Scenarios[0].Control...)
		if ValidateLogicTestProfile(p) == nil {
			t.Fatal("identical control/probe accepted")
		}
	}
}
