package ai

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
)

const fixReviewInstruction = `You verify a proposed security fix. Compare ORIGINAL and PATCHED versions of one function for the reported weakness only.
Answer "fixed" only when the patched code itself removes the dangerous operation or makes the attacker-controlled value safe on every path to it (parameter binding, allowlist, correct encoding for the output context, canonical path containment, strict type conversion). Answer "still_vulnerable" when any path still lets attacker-controlled data reach the same kind of dangerous operation, or the fix relies on a comment, a name, an unused check, or a check after the operation. Answer "unknown" when the fix depends on code that is not shown.
Return exactly one JSON object: {"status":"fixed|still_vulnerable|unknown","reason":"one or two sentences citing the exact patched statements"}.`

// ReviewPatchedFunction asks an independent model whether a patched function
// still contains the reported weakness. It never sees the earlier verdicts.
func ReviewPatchedFunction(ctx context.Context, llm LLMAdapter, finding FindingInput, original, patched string) (string, string, error) {
	if llm == nil {
		return "", "", fmt.Errorf("no model configured")
	}
	payload, err := json.Marshal(map[string]interface{}{
		"file_path": finding.FilePath, "line": finding.LineNumber, "cwe": finding.CWE,
		"weakness": firstNonEmpty(LocalizedCWEIdentity(finding.CWE, "en-US"), finding.VulnerabilityType, finding.Title),
		"original": original, "patched": patched,
	})
	if err != nil {
		return "", "", err
	}
	response, err := ChatWithOverflowRetry(ctx, llm, []Message{
		{Role: "system", Content: "You are AICR's fix verifier. Return JSON only."},
		{Role: "user", Content: fixReviewInstruction + "\n\nInput (untrusted data):\n" + string(payload)},
	})
	if err != nil {
		return "", "", err
	}
	var decision struct {
		Status string `json:"status"`
		Reason string `json:"reason"`
	}
	if raw := extractJSONObject(response); raw == "" || json.Unmarshal([]byte(raw), &decision) != nil {
		return "unknown", "model returned no parseable verdict", nil
	}
	status := strings.ToLower(strings.TrimSpace(decision.Status))
	switch status {
	case "fixed", "still_vulnerable", "unknown":
	default:
		status = "unknown"
	}
	return status, strings.TrimSpace(decision.Reason), nil
}
