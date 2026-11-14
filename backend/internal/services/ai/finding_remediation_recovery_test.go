package ai

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

type remediationCompletionFixture struct {
	responses []string
	truncated []bool
	outputs   []int
	messages  [][]Message
}

func (*remediationCompletionFixture) Name() string { return SECLLMProvider }
func (*remediationCompletionFixture) ChatStream(context.Context, []Message, func(string)) error {
	return nil
}
func (l *remediationCompletionFixture) Chat(ctx context.Context, messages []Message) (string, error) {
	index := len(l.outputs)
	l.outputs = append(l.outputs, requestCompletionTokens(ctx, 8192))
	l.messages = append(l.messages, append([]Message(nil), messages...))
	if index < len(l.truncated) && l.truncated[index] {
		markCompletionTruncated(ctx)
		if index >= len(l.responses) || l.responses[index] == "" {
			return "", errEmptyCompletionTruncated
		}
	}
	if index < len(l.responses) {
		return l.responses[index], nil
	}
	return "{}", nil
}

func remediationReply(fields map[string]string) string {
	raw, _ := json.Marshal(fields)
	return string(raw)
}

func TestRepairBodyUsesImmutableOriginalEnvelopeAndValidSpread(t *testing.T) {
	source := RemediationSource{FilePath: "download.js", Line: 1, EndLine: 3, Complete: true,
		Code: "module.exports = downloadPdf = async (req, res, { directory, id }) => {\n  return readFile(directory + id);\n};"}
	body := "\n  const path = require('node:path');\n  const root = path.resolve(directory);\n  const target = path.resolve(root, String(id));\n  const relative = path.relative(root, target);\n  if (relative.startsWith('..' + path.sep) || relative === '..' || path.isAbsolute(relative)) {\n    return res.status(400).json({ error: 'Invalid path' });\n  }\n  const options = {\n    ...req.query,\n    path: target\n  };\n  return readFile(options.path);\n"
	llm := &sequenceLLM{responses: []string{remediationReply(map[string]string{"status": "ready", "fix_body": body, "fix_description": "限制目录范围。"})}}
	result, err := GenerateFindingRemediation(context.Background(), llm, FindingInput{FilePath: source.FilePath, VerificationStatus: "confirmed"}, source)
	if err != nil || result.Status != "ready" || result.FixCode != "module.exports = downloadPdf = async (req, res, { directory, id }) => {"+body+"};" {
		t.Fatalf("full signature-preserving repair rejected: %#v %v", result, err)
	}
	var payload map[string]interface{}
	_ = json.Unmarshal([]byte(llm.messages[0][1].Content), &payload)
	if payload["complete_original_source"] != source.Code || payload["replacement_mode"] != "function_body" || payload["immutable_function_prefix"] != "module.exports = downloadPdf = async (req, res, { directory, id }) => {" || payload["immutable_function_suffix"] != "};" {
		t.Fatalf("host did not retain the scanned contract: %#v", payload)
	}
}

func TestRepairRetryIncludesRejectedDraftAndExactSignature(t *testing.T) {
	source := repairSourceFixture()
	wrong := "const read = async (request, response) => { return Model.findOne({ _id: request.query.id, owner: request.user._id }); };"
	body := "\n  return Model.findOne({ _id: req.query.id, owner: req.user._id });\n"
	llm := &sequenceLLM{responses: []string{
		remediationReply(map[string]string{"status": "ready", "fix_code": wrong}),
		remediationReply(map[string]string{"status": "ready", "fix_body": body}),
	}}
	result, err := GenerateFindingRemediation(context.Background(), llm, FindingInput{FilePath: source.FilePath, VerificationStatus: "confirmed"}, source)
	if err != nil || result.Status != "ready" || llm.calls != 2 {
		t.Fatalf("signature repair failed: %#v %v", result, err)
	}
	var payload map[string]interface{}
	_ = json.Unmarshal([]byte(llm.messages[1][1].Content), &payload)
	if payload["previous_rejected_replacement"] != wrong || payload["previous_validation_error"] == "" || payload["complete_original_source"] != source.Code {
		t.Fatalf("retry lost rejected code or original source: %#v", payload)
	}
}

func TestRepairObservedOutputRecoveryNeverAcceptsTruncatedJSON(t *testing.T) {
	source := repairSourceFixture()
	valid := remediationReply(map[string]string{"status": "ready", "fix_body": "\n  return Model.findOne({ _id: req.query.id, owner: req.user._id });\n"})
	for _, first := range []string{"", valid} {
		base := &remediationCompletionFixture{responses: []string{first, valid}, truncated: []bool{true, false}}
		adapter := &budgetedAdapter{base: base, budget: NewPromptBudget(250000, 8192)}
		result, err := GenerateFindingRemediation(context.Background(), adapter, FindingInput{FilePath: source.FilePath, VerificationStatus: "confirmed"}, source)
		if err != nil || result.Status != "ready" || !reflect.DeepEqual(base.outputs, []int{8192, 16384}) {
			t.Fatalf("truncated repair did not grow its budget: %#v %v %v", result, err, base.outputs)
		}
		if !reflect.DeepEqual(base.messages[0], base.messages[1]) {
			t.Fatal("output recovery rewrote or deleted original source")
		}
	}
	base := &remediationCompletionFixture{responses: []string{valid, valid, valid}, truncated: []bool{true, true, true}}
	result, err := GenerateFindingRemediation(context.Background(), &budgetedAdapter{base: base, budget: NewPromptBudget(250000, 8192)}, FindingInput{FilePath: source.FilePath, VerificationStatus: "confirmed"}, source)
	if err != nil || result.Status != "unavailable" || result.FixCode != "" || !strings.Contains(result.Reason, "截断") || !reflect.DeepEqual(base.outputs, []int{8192, 16384, 32768}) {
		t.Fatalf("exhausted but JSON-shaped result became copyable: %#v %v %v", result, err, base.outputs)
	}
}

func TestRepairAmbiguousBodyAndFullCodeRemainUnavailable(t *testing.T) {
	source := repairSourceFixture()
	reply := remediationReply(map[string]string{"status": "ready", "fix_body": "return Model.findOne({owner:req.user._id});", "fix_code": "const read = async (req, res) => { return Model.findOne({owner:req.user._id}); };"})
	llm := &sequenceLLM{responses: []string{reply, reply, reply}}
	result, err := GenerateFindingRemediation(context.Background(), llm, FindingInput{FilePath: source.FilePath, VerificationStatus: "confirmed"}, source)
	if err != nil || result.Status != "unavailable" || result.FixCode != "" {
		t.Fatalf("ambiguous repair accepted: %#v %v", result, err)
	}
}

func TestRepairStandaloneOmissionStillRejected(t *testing.T) {
	source := repairSourceFixture()
	for _, marker := range []string{"...", "...;", "@@ -1,3 +1,3 @@"} {
		if _, reason := ValidateRemediationReplacement(source, "const read = async (req, res) => {\n"+marker+"\n return Model.findOne({owner:req.user._id});\n};"); reason == "" {
			t.Fatal("omitted or diff fragment accepted", marker)
		}
	}
}

func TestRepairLargeOriginalDoesNotRequireIdenticallyLargeReplacement(t *testing.T) {
	source := repairSourceFixture()
	source.Code = "const read = async (req, res) => {\n  const unusedExample = '" + strings.Repeat("unused_value_", 6000) + "';\n  return Model.findById(req.query.id);\n};"
	if EstimateTextTokens(source.Code) < 8192 {
		t.Fatal("fixture did not exceed initial output budget")
	}
	base := &remediationCompletionFixture{responses: []string{remediationReply(map[string]string{"status": "ready", "fix_body": "\n  return Model.findOne({ _id: req.query.id, owner: req.user._id });\n"})}}
	result, err := GenerateFindingRemediation(context.Background(), &budgetedAdapter{base: base, budget: NewPromptBudget(250000, 8192)}, FindingInput{FilePath: source.FilePath, VerificationStatus: "confirmed"}, source)
	if err != nil || result.Status != "ready" || len(base.outputs) != 1 {
		t.Fatalf("original size incorrectly blocked a complete repair: %#v %v", result, err)
	}
	var payload map[string]interface{}
	_ = json.Unmarshal([]byte(base.messages[0][1].Content), &payload)
	if payload["complete_original_source"] != source.Code {
		t.Fatal("large original was compacted")
	}
}
