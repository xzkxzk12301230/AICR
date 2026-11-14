package ai

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// A repair that failed against one source packet must not suppress the same
// repair after retrieval supplies new source. Order-only changes do not create
// another opportunity, and the caller retains the per-candidate repair limit.
func verificationRepairSourceSignature(errors []string, refs []RepositorySourceReference) string {
	canonicalErrors := uniqueSortedRecoveryValues(errors)
	var source []string
	for _, ref := range refs {
		source = append(source, EvidenceReferenceFingerprint(ref))
	}
	raw, _ := json.Marshal(struct {
		Errors []string `json:"errors"`
		Source []string `json:"source"`
	}{canonicalErrors, uniqueSortedRecoveryValues(source)})
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func uniqueSortedRecoveryValues(values []string) []string {
	seen := make(map[string]bool, len(values))
	var result []string
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value != "" && !seen[value] {
			seen[value] = true
			result = append(result, value)
		}
	}
	sort.Strings(result)
	return result
}

func hasUnsentRecoveryFeedback(feedback []string, sent map[string]bool) bool {
	for _, value := range feedback {
		if value = strings.TrimSpace(value); value != "" && !sent[value] {
			return true
		}
	}
	return false
}

// An absent-source lookup may repeat already-read project context. Strip only
// complete, delivered context outside every requested path before the strict
// request-scoped host check. Never hide an unread page or a target itself.
func candidateSourceNotInScanOnly(requests []EvidenceRequest, lookup EvidenceLookupResult, sent []RepositorySourceReference) ([]string, bool) {
	for _, ref := range sent {
		if ref.Truncated {
			return nil, false
		}
	}
	isContext := func(file string) bool {
		file = cleanValidatedAgentFilePath(file)
		if file == "" {
			return false
		}
		for _, request := range requests {
			path := cleanValidatedAgentFilePath(request.FilePath)
			if path == "" || file == path || strings.HasPrefix(file, strings.TrimSuffix(path, "/")+"/") {
				return false
			}
		}
		return true
	}
	for _, ref := range sent {
		if !isContext(ref.FilePath) {
			return nil, false
		}
	}
	view := businessChainSourceView(sent)
	for _, refs := range [][]RepositorySourceReference{lookup.References, lookup.RequestedReferences} {
		for _, ref := range refs {
			if !isContext(ref.FilePath) || ref.Truncated || !view.containsAll([]RepositorySourceReference{ref}) {
				return nil, false
			}
		}
	}
	verified := lookup
	verified.References, verified.RequestedReferences = nil, nil
	verified.RequestStatuses = append([]EvidenceRequestStatus(nil), lookup.RequestStatuses...)
	for i, status := range verified.RequestStatuses {
		for _, target := range status.Targets {
			if target.Kind != "source" || !isContext(target.FilePath) || !chainSourceWindowCovered(fmt.Sprintf("source_window:%s|%d|%d", target.FilePath, target.Line, target.EndLine), sent) {
				return nil, false
			}
		}
		verified.RequestStatuses[i].Targets = nil
	}
	return sourceNotInScanLookupOnly(requests, verified)
}

func recoveryRoundLimit(f FindingInput, budget *EvidenceRecoveryBudget) int {
	if budget != nil && budget.perCandidate > 0 && isHighRiskFinding(f) {
		return evidenceRecoveryHighRiskRounds
	}
	return evidenceRecoveryProgressRounds
}

// Up to two additional calls per high-risk candidate/stage, only for distinct
// source packets that add actual code. Guessed paths/feedback/format retries
// cannot earn credits. Normal quotas and other candidates are unaffected.
func (b *EvidenceRecoveryBudget) reserveSourceProgress(f FindingInput, stage AgentType, refs []RepositorySourceReference, novel bool) bool {
	if b == nil || b.perCandidate <= 0 || !isHighRiskFinding(f) || !novel || len(refs) == 0 {
		return false
	}
	key := evidenceRecoveryBudgetKey(f, stage)
	signature := verificationRepairSourceSignature(nil, refs)
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.progressSources == nil {
		b.progressSources = map[string]map[string]bool{}
	}
	if b.progressSources[key] == nil {
		b.progressSources[key] = map[string]bool{}
	}
	used := b.progressSources[key]
	if len(used) >= 2 || used[signature] {
		return false
	}
	used[signature] = true
	b.used[key]++
	return true
}
