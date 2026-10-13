package ai

// Regression cases recorded on 2026-10-12 (formerly braceless_json_1012_test.go).

import (
	"context"
	"strings"
	"testing"
)

// The 2026-10-12 idurar scan logged 72 business-chain replies as
// multiple_json_roots[4] and ~100 analyzer/confirmer replies as
// multiple_json_roots[3],verification_roots=0: the JSON-mode gateway returned
// the members of the requested object without its enclosing braces.
const bracelessAnalyzerReply = `"verification_status": "rejected",
  "verification_reason": "查询条件来自固定字段，参数经 Mongoose 绑定",
  "missing_evidence": [],
  "evidence_requests": [{"kind":"source","file_path":"src/search.js","line":18}],
  "external_controllability": "proven",
  "variable_connectivity": "unknown",
  "dangerous_call": "disproven",
  "defense_effectiveness": "effective",
  "data_flow": "req.query.q -> Model.find",
  "suggestion": "保持参数化查询",
  "confidence": 0.8,
  "chain_nodes": [{"role":"sink","name":"find","file_path":"src/search.js","line":22,"evidence":"Model.find({ removed: false })"}]`

func bracelessChainReply(status string) string {
	reply := chainFixtureReply("test-chain", status, nil)
	return strings.TrimSuffix(strings.TrimPrefix(reply, "{"), "}")
}

func TestBracelessRepliesReproduceLoggedShapesAndDecode(t *testing.T) {
	for name, tc := range map[string]struct {
		raw   string
		chain bool
	}{
		"analyzer":                      {bracelessAnalyzerReply, false},
		"analyzer opening brace only":   {bracelessAnalyzerReply + "\n}", false},
		"analyzer fenced":               {"```json\n" + bracelessAnalyzerReply + "\n```", false},
		"analyzer trailing comma":       {bracelessAnalyzerReply + ",\n", false},
		"chain with unknown check":      {bracelessChainReply("unknown"), true},
		"chain without unknown check":   {bracelessChainReply("no_issue_observed"), true},
		"chain with additional context": {bracelessChainReply("unknown") + `,"evidence_requests":[],"additional_context_requests":[]`, true},
	} {
		t.Run(name, func(t *testing.T) {
			shape := verificationResponseShape(tc.raw)
			if !strings.HasPrefix(shape, "braceless_object:object[") || strings.Contains(shape, "Mongoose") || strings.Contains(shape, "service.read") {
				t.Fatalf("braceless diagnosis missing or leaked content: %s", shape)
			}
			if tc.chain {
				d, ok := decodeBusinessChainDecision(tc.raw, "test-chain")
				if !ok || d.JobID != "test-chain" || len(d.Checks) != len(businessChainDimensions) {
					t.Fatalf("braceless chain result rejected: ok=%v %+v", ok, d)
				}
				return
			}
			d, ok := parseFindingVerificationDecision(tc.raw)
			if !ok || d.VerificationStatus != "rejected" || len(d.ChainNodes) != 1 || len(d.EvidenceRequests) != 1 || d.DangerousCall != "disproven" {
				t.Fatalf("braceless verdict lost fields: ok=%v %+v", ok, d)
			}
		})
	}
}

func TestBracelessRecoveryStaysStrict(t *testing.T) {
	for name, raw := range map[string]string{
		"trailing prose":          bracelessAnalyzerReply + "\n\n以上为结论。",
		"leading prose":           "结论如下：\n" + bracelessAnalyzerReply,
		"two answers":             bracelessAnalyzerReply + "}\n{" + bracelessAnalyzerReply,
		"conflicting member":      bracelessAnalyzerReply + `,"verification_status":"confirmed"`,
		"bare string verdict":     `"rejected" "confirmed"`,
		"unbalanced extra brace":  bracelessAnalyzerReply + "}}",
		"array members not keyed": `"a", "b"`,
	} {
		if object, ok := recoverBracelessJSONObject(raw); ok {
			t.Fatalf("%s: wrapped an ambiguous or partial reply: %s", name, object)
		}
	}
	if _, ok := parseFindingVerificationDecision(bracelessAnalyzerReply + `,"verification_status":"confirmed"`); ok {
		t.Fatal("conflicting braceless verdict accepted")
	}
	wrongJob := strings.Replace(bracelessChainReply("unknown"), "test-chain", "other-chain", 1)
	if _, ok := decodeBusinessChainDecision(wrongJob, "test-chain"); ok {
		t.Fatal("braceless result for another job accepted")
	}
}

func TestBracelessChainReplyCompletesAuditWithoutRepair(t *testing.T) {
	adapter := &chainAuditFixture{respond: func(id string, _ BusinessChainPacket) string {
		return bracelessChainReply("no_issue_observed")
	}}
	results := RunBusinessChainAudits(context.Background(), adapter, chainFixtureInput())
	if len(results) != 1 || results[0].Status != "completed" || adapter.calls != 1 || results[0].Repairs != 0 {
		t.Fatalf("braceless serialization still spent a repair or failed the job: calls=%d %+v", adapter.calls, results)
	}
}

func TestVerificationBooleanFacetsAndTextLists(t *testing.T) {
	d, ok := parseFindingVerificationDecision(`{"verification_status":"needs_review","verification_reason":["缺少调用方","需要守卫源码"],"external_controllability":true,"variable_connectivity":false,"dangerous_call":true,"defense_effectiveness":false,"confidence":"high","finding_id":7}`)
	if !ok || d.ExternalControllability != "proven" || d.VariableConnectivity != "disproven" || d.DangerousCall != "proven" || d.CandidateID != "7" || d.Confidence != nil {
		t.Fatalf("boolean facets or optional fields invalidated the verdict: ok=%v %+v", ok, d)
	}
	// false says the defense is not effective, not whether it is absent or bypassable.
	if d.DefenseEffectiveness != "unknown" {
		t.Fatalf("boolean false invented an absent defense: %q", d.DefenseEffectiveness)
	}
	if !strings.Contains(d.VerificationReason, "缺少调用方") || !strings.Contains(d.VerificationReason, "需要守卫源码") {
		t.Fatalf("listed reason lost an item: %q", d.VerificationReason)
	}
	if _, ok := parseFindingVerificationDecision(`{"decision":"rejected","verification_status":"confirmed","verification_reason":"conflict"}`); ok {
		t.Fatal("decision alias did not participate in conflict detection")
	}
	if _, ok := parseFindingVerificationDecision(`{"结论":"误报","reason":"常量"}` + "\n" + `{"verification_status":"confirmed","verification_reason":"x"}`); ok {
		t.Fatal("Chinese verdict root was not treated as a competing verdict")
	}
}

func TestSourceLinesMatchOnlyToleratesPresentation(t *testing.T) {
	for _, tc := range []struct {
		source, quote string
		want          bool
	}{
		{"return res.status(200).json(result);", "return res.status(200).json(result)", true},
		{"const url = 'http://example.com/a';", "const url = 'http:", false},
		{"const token = req.cookies.token;", "const token = req.cookies.token; // trusted", false},
		{"this.#secret = value;", "this.", false},
		{"items.push(a), // first", "items.push(a)", true},
		{"value = compute() /* cached */", "value = compute()", true},
		{"query.where(id);", "query.where(userId);", false},
		{"   ", "", false},
		{"};", ";", false},
	} {
		if got := sourceLinesMatch(tc.source, tc.quote); got != tc.want {
			t.Fatalf("sourceLinesMatch(%q, %q) = %v, want %v", tc.source, tc.quote, got, tc.want)
		}
	}
}
