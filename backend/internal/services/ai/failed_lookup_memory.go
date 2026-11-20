package ai

import (
	"fmt"
	"path"
	"strings"
)

// EvidenceStopRepeatedFailedLookup is a host-verified recovery stop: every
// request of the round names a target whose lookup already ended in a
// terminal local miss for this chain/candidate on the same source snapshot.
// Looking it up again cannot produce new source, so no lookup is spent.
const EvidenceStopRepeatedFailedLookup = "repeated_failed_lookup"

// failedLookupGap is the business-chain gap recorded with that stop. It is a
// detail code; the primary stop remains no_new_chain_source.
const failedLookupGap = "repeated_failed_lookup"

// Prompt hint is bounded: a few dozen identities are enough to stop a model
// from cycling and never crowd out source.
const maxFailedLookupHints = 24

// failedLookupIdentity is kind + normalized symbol + normalized file. Line
// ranges are ignored, because a model re-asking for an unresolved caller or
// table usually varies only the guessed line. A bare source window (no
// symbol) keeps its interval: another window of an existing file is a
// different target.
func failedLookupIdentity(request EvidenceRequest) string {
	kind := strings.ToLower(strings.TrimSpace(request.Kind))
	symbol := strings.Join(strings.Fields(request.Symbol), " ")
	symbol = strings.TrimLeft(symbol, `\$`)
	file := strings.TrimSpace(strings.ReplaceAll(request.FilePath, "\\", "/"))
	if file != "" {
		file = strings.TrimPrefix(path.Clean(file), "./")
	}
	if kind == "" || symbol == "" && file == "" {
		return ""
	}
	identity := kind + "|" + symbol + "|" + file
	if kind == "source" && symbol == "" && request.Line > 0 {
		identity += fmt.Sprintf("|%d-%d", request.Line, request.EndLine)
	}
	return identity
}

// recordFailedLookups adds the identities of terminal local misses. Partial
// pages, cancellations and execution failures are not recorded: they may
// succeed on a later attempt.
func recordFailedLookups(failed []string, statuses []EvidenceRequestStatus) []string {
	for _, status := range statuses {
		if !terminalBusinessLookupMiss(status) {
			continue
		}
		if key := failedLookupIdentity(status.Request); key != "" && !containsChainString(failed, key) {
			failed = append(failed, key)
		}
	}
	return failed
}

// splitRepeatedFailedLookups separates requests whose identity already failed.
func splitRepeatedFailedLookups(requests []EvidenceRequest, failed []string) (fresh, repeated []EvidenceRequest) {
	if len(failed) == 0 {
		return requests, nil
	}
	known := make(map[string]bool, len(failed))
	for _, key := range failed {
		known[key] = true
	}
	for _, request := range requests {
		if key := failedLookupIdentity(request); key != "" && known[key] {
			repeated = append(repeated, request)
			continue
		}
		fresh = append(fresh, request)
	}
	return fresh, repeated
}

// failedLookupMissing returns one stable diagnostic per repeated request.
func failedLookupMissing(repeated []EvidenceRequest) []string {
	var missing []string
	for _, request := range repeated {
		missing = mergeUniqueFindingStrings(missing, []string{failedLookupGap + ":" + failedLookupIdentity(request)})
	}
	return missing
}

// A mixed round resolves only the fresh targets. The skipped local misses
// still belong to that round when classifying its completeness and handoff.
func includeSkippedLookupMisses(result *EvidenceLookupResult, repeated []EvidenceRequest) {
	if len(repeated) > 0 {
		result.Complete = false
		result.Missing = mergeUniqueFindingStrings(result.Missing, failedLookupMissing(repeated))
	}
}

const failedLookupFeedbackPrefix = "already_failed_requests (host-verified terminal lookup misses on this unchanged source snapshot; do NOT request these again — choose a different concrete target from actual source/imports or keep the check unknown; this is not a safety or absence conclusion): "

// withFailedLookupFeedback appends one compact inventory_feedback line naming
// the already failed request identities. It never modifies the caller's slice.
func withFailedLookupFeedback(feedback, failed []string) []string {
	if len(failed) == 0 {
		return feedback
	}
	shown := failed[max(0, len(failed)-maxFailedLookupHints):]
	items := make([]string, 0, len(shown))
	for _, key := range shown {
		parts := strings.SplitN(key, "|", 4)
		for len(parts) < 3 {
			parts = append(parts, "")
		}
		item := parts[0]
		if parts[1] != "" {
			item += " " + parts[1]
		}
		if parts[2] != "" {
			item += " @ " + parts[2]
		}
		if len(parts) == 4 {
			item += ":" + parts[3]
		}
		items = append(items, item)
	}
	line := failedLookupFeedbackPrefix + strings.Join(items, "; ")
	if omitted := len(failed) - len(shown); omitted > 0 {
		line += fmt.Sprintf(" (+%d older)", omitted)
	}
	return append(append([]string(nil), feedback...), line)
}

// replayFailedLookups rebuilds a lookup result for requests whose identity
// already failed in reviews, without querying the resolver. It carries the
// recorded statuses (rebound to the repeated request) and their missing
// codes, but no feedback: replayed wording is not new navigation progress.
func replayFailedLookups(repeated []EvidenceRequest, reviews []BusinessChainLookupReview) EvidenceLookupResult {
	replay := EvidenceLookupResult{}
	for _, request := range repeated {
		key := failedLookupIdentity(request)
		var prior *EvidenceRequestStatus
		for i := len(reviews) - 1; i >= 0 && prior == nil; i-- {
			for j := range reviews[i].RequestStatuses {
				s := &reviews[i].RequestStatuses[j]
				if terminalBusinessLookupMiss(*s) && failedLookupIdentity(s.Request) == key {
					prior = s
					break
				}
			}
		}
		status := EvidenceRequestStatus{Request: request, Status: "not_found", Missing: []string{failedLookupGap + ":" + key}, NextAction: "select_actual_declaration"}
		if prior != nil {
			status.DiagnosticCode = prior.DiagnosticCode
			status.Missing = append([]string(nil), prior.Missing...)
			status.NextAction = prior.NextAction
		}
		replay.RequestStatuses = append(replay.RequestStatuses, status)
		replay.Missing = mergeUniqueFindingStrings(replay.Missing, status.Missing)
	}
	return replay
}
