package ai

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func repairSourceFixture() RemediationSource {
	return RemediationSource{FilePath: "read.js", Line: 10, EndLine: 12, Code: "const read = async (req, res) => {\n  return Model.findById(req.query.id);\n};", Complete: true}
}

func TestRepairRejectsPartialUnchangedAndWrongFunction(t *testing.T) {
	source := repairSourceFixture()
	for _, code := range []string{
		source.Code, source.Code + "\n// AICR fix", "return Model.findById(id);", "const other = async (req, res) => { return safe(); };",
		"const read = async (req, res) => { // TODO implement the fix\n return safe();\n};",
		"const read = async (req, res) => {\n return safe();",
	} {
		if _, reason := ValidateRemediationReplacement(source, code); reason == "" {
			t.Fatalf("noncopyable replacement accepted: %q", code)
		}
	}
	if _, reason := ValidateRemediationReplacement(source, "const read = async (req, res) => {\n  return Model.findOne({ _id: req.query.id, owner: req.user._id });\n};"); reason != "" {
		t.Fatal(reason)
	}
}

func TestRepairGenerationUsesWholeOriginalAndDoesNotGenerateVerdict(t *testing.T) {
	source := repairSourceFixture()
	fixed := "const read = async (req, res) => {\n  return Model.findOne({ _id: req.query.id, owner: req.user._id });\n};"
	raw, _ := json.Marshal(map[string]string{"status": "ready", "fix_code": fixed, "fix_description": "按当前用户限定对象范围。"})
	llm := &sequenceLLM{responses: []string{string(raw)}}
	evidence := &RepositoryEvidence{References: []RepositorySourceReference{
		{FilePath: "schema.js", Line: 1, EndLine: 1, Code: "const schema = { owner: ObjectId };"},
		{FilePath: "missing.js", Line: 1, Code: "truncated secret source", Truncated: true},
	}}
	result, err := GenerateFindingRemediation(context.Background(), llm, FindingInput{FilePath: source.FilePath, VerificationStatus: "confirmed", Scanner: "semgrep", Title: "对象级授权缺失", RepositoryEvidence: evidence}, source)
	if err != nil || result.Status != "ready" || result.FixCode != fixed || result.SourceFingerprint == "" {
		t.Fatalf("valid repair missing: %#v %v", result, err)
	}
	var payload map[string]interface{}
	if json.Unmarshal([]byte(llm.messages[0][1].Content), &payload) != nil || payload["complete_original_source"] != source.Code {
		t.Fatal("repair used truncated or rewritten source")
	}
	if !strings.Contains(llm.messages[0][1].Content, "ObjectId") || strings.Contains(llm.messages[0][1].Content, "truncated secret source") {
		t.Fatal("repair omitted real model context or supplied truncated evidence")
	}
}

func TestRepairExcludedOrMissingSourceNeverCallsModel(t *testing.T) {
	for _, fixture := range []struct {
		finding FindingInput
		source  RemediationSource
	}{
		{FindingInput{FilePath: "read.js", Scanner: "trivy", VerificationStatus: "confirmed"}, repairSourceFixture()},
		{FindingInput{FilePath: "read.js", Scanner: "ai_llm", VerificationStatus: "needs_review"}, repairSourceFixture()},
		{FindingInput{FilePath: "read.js", Scanner: "semgrep", VerificationStatus: "confirmed"}, RemediationSource{FilePath: "read.js"}},
	} {
		llm := &sequenceLLM{}
		result, err := GenerateFindingRemediation(context.Background(), llm, fixture.finding, fixture.source)
		if err != nil || result.Status == "ready" || llm.calls != 0 {
			t.Fatalf("inapplicable source invoked model: %#v %v", result, err)
		}
	}
}

func TestRepairRejectsAmbiguousResponsesAndInvalidConfiguration(t *testing.T) {
	source := repairSourceFixture()
	llm := &sequenceLLM{responses: []string{
		`{"status":"ready","fix_code":"first"}{"status":"ready","fix_code":"second"}`,
		`{"status":"ready","fix_code":"first"}{"status":"ready","fix_code":"second"}`,
		`{"status":"ready","fix_code":"first"}{"status":"ready","fix_code":"second"}`,
	}}
	result, err := GenerateFindingRemediation(context.Background(), llm, FindingInput{FilePath: source.FilePath, VerificationStatus: "confirmed"}, source)
	if err != nil || result.Status != "unavailable" || result.FixCode != "" || llm.calls != 3 {
		t.Fatalf("competing repairs accepted: %#v %v", result, err)
	}
	for _, fixture := range []struct{ path, before, after string }{
		{"package.json", `{"dependencies":{"safe":"1"}}`, `"upgrade dependencies"`},
		{"config.yaml", "security:\n  enabled: false\n", "请开启安全配置"},
		{"config.xml", "<security enabled=\"false\"/>", "<security>"},
	} {
		if _, reason := ValidateRemediationReplacement(RemediationSource{FilePath: fixture.path, Code: fixture.before, Complete: true}, fixture.after); reason == "" {
			t.Fatalf("invalid replacement document accepted: %s", fixture.path)
		}
	}
	code, reason := ValidateRemediationReplacement(RemediationSource{FilePath: "config.yaml", Code: "security:\n  enabled: false\n", Complete: true}, "security:\n  enabled: true\n")
	if reason != "" || !strings.Contains(code, "true") {
		t.Fatalf("complete configuration repair rejected: %s", reason)
	}
}
