package ai

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
)

var fixReviewInstruction = promptText("fix_review.md")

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
