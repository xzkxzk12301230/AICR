package ai

import (
	"strings"
)

// Candidate-level verdict resume. The Analyzer and Confirmer wrappers persist
// every decisive verdict (confirmed/rejected) per candidate and reuse it on a
// resumed execution, so pausing mid-verification does not re-spend the LLM
// tokens of candidates that were already decided.

// splitAgentResumedFindings separates candidates with a persisted verdict of
// this stage from the candidates that still need model verification. Both
// slices keep the original order.
func splitAgentResumedFindings(findings []FindingInput, completed map[string]FindingInput) (pending, restored []FindingInput) {
	if len(completed) == 0 || len(findings) == 0 {
		return findings, nil
	}
	pending = make([]FindingInput, 0, len(findings))
	for _, finding := range findings {
		candidateID := strings.ToLower(strings.TrimSpace(finding.CandidateID))
		if candidateID != "" {
			if done, ok := completed[candidateID]; ok && agentVerdictIsDecisive(done.VerificationStatus) {
				restored = append(restored, done)
				continue
			}
		}
		pending = append(pending, finding)
	}
	return pending, restored
}

// agentVerdictIsDecisive reports whether a verification status settles the
// candidate for this stage. needs_review and not_required verdicts are not
// persisted: they either cost no model call or must be re-established.
func agentVerdictIsDecisive(status string) bool {
	switch normalizeVerificationStatus(status) {
	case "confirmed", "rejected":
		return true
	default:
		return false
	}
}

// AgentVerdictIsDecisive reports whether a verification status is a persisted,
// resumable verdict (confirmed or rejected).
func AgentVerdictIsDecisive(status string) bool {
	return agentVerdictIsDecisive(status)
}
