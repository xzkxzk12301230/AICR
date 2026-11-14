package ai

import "strings"

// Fingerprints identify one exact representation. Progress instead requires
// unseen source: a narrower page of an already supplied complete interval is
// not new evidence. Use one containing reference with exact line contents;
// never infer coverage across gaps, truncated snippets or inconsistent spans.
func businessChainSourceIntervalSupplied(ref RepositorySourceReference, current []RepositorySourceReference) bool {
	if ref.Truncated || ref.Line < 1 || ref.EndLine < ref.Line || ref.Code == "" {
		return false
	}
	lines := strings.Split(strings.ReplaceAll(ref.Code, "\r\n", "\n"), "\n")
	if len(lines) != ref.EndLine-ref.Line+1 {
		return false
	}
	for _, existing := range current {
		if existing.Truncated || existing.FilePath != ref.FilePath || existing.Line < 1 || existing.Line > ref.Line || existing.EndLine < ref.EndLine {
			continue
		}
		provided := strings.Split(strings.ReplaceAll(existing.Code, "\r\n", "\n"), "\n")
		if len(provided) != existing.EndLine-existing.Line+1 {
			continue
		}
		matches := true
		for i, line := range lines {
			if provided[ref.Line-existing.Line+i] != line {
				matches = false
				break
			}
		}
		if matches {
			return true
		}
	}
	return false
}

// Validate checks independently without manufacturing a verdict for missing
// dimensions. Temporary unknowns are used only to reuse the strict validator.
func mergeValidBusinessChecks(previous, next businessChainDecision, refs []RepositorySourceReference) businessChainDecision {
	merged := previous
	merged.Checks = append([]BusinessChainCheck(nil), previous.Checks...)
	merged.Findings = append([]FindingInput(nil), previous.Findings...)
	merged.JobID = next.JobID
	merged.Requests = prioritizeExactRecoveryRequests(append(append([]EvidenceRequest(nil), previous.Requests...), next.Requests...))
	merged.AdditionalContextRequests = next.AdditionalContextRequests
	counts := map[string]int{}
	for _, c := range next.Checks {
		counts[c.Dimension]++
	}
	for _, c := range next.Checks {
		if counts[c.Dimension] != 1 || !containsChainString(businessChainDimensions, c.Dimension) {
			continue
		}
		trial := businessChainDecision{JobID: next.JobID, Checks: []BusinessChainCheck{c}}
		for _, f := range next.Findings {
			if findingToBusinessChainDimension(f) == c.Dimension || c.Status == "candidate" && findingToBusinessChainDimension(f) == "" {
				f.Dimension = c.Dimension
				trial.Findings = append(trial.Findings, f)
			}
		}
		for _, dim := range businessChainDimensions {
			if dim != c.Dimension {
				trial.Checks = append(trial.Checks, BusinessChainCheck{Dimension: dim, Status: "unknown", Reason: "not part of this validation"})
			}
		}
		if len(businessChainContractErrors(trial, refs)) != 0 {
			continue
		}
		// A conflicting, source-backed observation reopens its dimension. The
		// next request must resolve it; never silently keep a stale safe result.
		found := false
		for i, old := range merged.Checks {
			if old.Dimension != c.Dimension {
				continue
			}
			found = true
			// Unknown is an unresolved question, not an opposing verdict.
			// A source-validated answer can resolve it during contract repair;
			// newly reported uncertainty must also supersede a prior answer.
			if old.Status == "unknown" || c.Status == "unknown" {
				merged.Checks[i] = c
				var retained []FindingInput
				for _, f := range merged.Findings {
					if findingToBusinessChainDimension(f) != c.Dimension {
						retained = append(retained, f)
					}
				}
				merged.Findings = append(retained, trial.Findings...)
				break
			}
			if old.Status != c.Status {
				merged.Checks = append(merged.Checks[:i], merged.Checks[i+1:]...)
				var retained []FindingInput
				for _, f := range merged.Findings {
					if findingToBusinessChainDimension(f) != c.Dimension {
						retained = append(retained, f)
					}
				}
				merged.Findings = retained
			}
			break
		}
		if found {
			continue
		}
		merged.Checks = append(merged.Checks, c)
		merged.Findings = append(merged.Findings, trial.Findings...)
	}
	return merged
}

func pendingBusinessDimensions(d businessChainDecision) []string {
	var pending []string
	for _, dim := range businessChainDimensions {
		found := false
		for _, c := range d.Checks {
			found = found || c.Dimension == dim
		}
		if !found {
			pending = append(pending, dim)
		}
	}
	return pending
}

// Any new source can change a negative observation (e.g. an unseen caller).
// Invalidate conservatively across dimensions when the source window changes.
// With identical evidence only unresolved dimensions need another evaluation.
func nextBusinessChecks(d businessChainDecision, sourceChanged bool) businessChainDecision {
	if sourceChanged {
		return businessChainDecision{JobID: d.JobID}
	}
	next := businessChainDecision{JobID: d.JobID, Findings: d.Findings}
	for _, c := range d.Checks {
		if c.Status != "unknown" {
			next.Checks = append(next.Checks, c)
		}
	}
	return next
}

// Reuse is host-scoped, not based on a model's declaration that new source is
// irrelevant. Unknown calls, configuration, missing summaries or source loss
// reopen every dimension. Only disconnected, fully resolved function components
// can be updated independently; candidate findings are always reevaluated.
func nextBusinessChecksForSource(d businessChainDecision, packet BusinessChainPacket, nextRefs []RepositorySourceReference) businessChainDecision {
	oldView, newView := businessChainSourceView(packet.References), businessChainSourceView(nextRefs)
	// A repacked interval can contain identical lines but no longer contain the
	// old immutable ID. Never keep such nodes without validating their binding.
	for _, check := range d.Checks {
		for _, node := range check.Evidence {
			if node.EvidenceID != "" && !resolveEvidenceNode(&node, nextRefs) {
				return nextBusinessChecks(d, true)
			}
		}
	}

	if !newView.containsAll(packet.References) {
		return nextBusinessChecks(d, true)
	}
	var added []RepositorySourceReference
	for _, ref := range nextRefs {
		if !oldView.contains(ref) {
			added = append(added, ref)
		}
	}
	if len(added) == 0 {
		return nextBusinessChecks(d, false)
	}
	if len(packet.Gaps) > 0 {
		return nextBusinessChecks(d, true)
	}
	summaries := map[string]FunctionSecuritySummary{}
	graph := map[string][]string{}
	for _, summary := range packet.Summaries {
		if len(summary.Gaps) > 0 || summary.Extraction != "declaration_index" {
			return nextBusinessChecks(d, true)
		}
		summaries[summary.ID] = summary
	}
	for _, summary := range packet.Summaries {
		for _, call := range summary.Calls {
			if call.Resolution != "resolved" || len(call.Targets) == 0 {
				return nextBusinessChecks(d, true)
			}
			for _, target := range call.Targets {
				if _, ok := summaries[target]; !ok {
					return nextBusinessChecks(d, true)
				}
				graph[summary.ID] = append(graph[summary.ID], target)
				graph[target] = append(graph[target], summary.ID)
			}
		}
	}
	owner := func(file string, line, end int) string {
		id := ""
		for _, summary := range packet.Summaries {
			if summary.FilePath == file && summary.Line <= line && max(line, end) <= summary.EndLine {
				if id != "" {
					return ""
				} // overlapping/ambiguous extraction
				id = summary.ID
			}
		}
		return id
	}
	affected := map[string]bool{}
	var queue []string
	for _, ref := range added {
		id := owner(ref.FilePath, ref.Line, ref.EndLine)
		if id == "" || ref.Truncated {
			return nextBusinessChecks(d, true)
		}
		queue = append(queue, id)
	}
	for len(queue) > 0 {
		id := queue[0]
		queue = queue[1:]
		if affected[id] {
			continue
		}
		affected[id] = true
		queue = append(queue, graph[id]...)
	}
	// Quotations need not enumerate everything the model read. Treat ALL
	// previously supplied function source as dependency context. A change to
	// any of those components reopens every check, even if its quote is elsewhere.
	for _, ref := range packet.References {
		id := owner(ref.FilePath, ref.Line, ref.EndLine)
		if id == "" || affected[id] {
			return nextBusinessChecks(d, true)
		}
		for other := range affected {
			if summaries[other].FilePath == ref.FilePath {
				return nextBusinessChecks(d, true)
			}
		}
	}
	next := businessChainDecision{JobID: d.JobID}
	for _, check := range d.Checks {
		if check.Status != "no_issue_observed" && check.Status != "not_applicable" || len(check.Evidence) == 0 {
			continue
		}
		retain := true
		for _, node := range check.Evidence {
			if !resolveEvidenceNode(&node, packet.References) {
				retain = false
				break
			}
			id := owner(node.FilePath, node.Line, node.Line)
			if id == "" || affected[id] || !chainSourceQuote(node.FilePath, node.Line, node.Evidence, nextRefs) {
				retain = false
				break
			}
		}
		if retain {
			next.Checks = append(next.Checks, check)
		}
	}
	return next
}
