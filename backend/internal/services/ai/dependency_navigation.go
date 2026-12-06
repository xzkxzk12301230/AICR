package ai

import (
	"encoding/json"
	"strings"
)

// Manifest observations are navigation, never implementation or security proof.
type RepositoryDependencyFact struct {
	Manifest    string `json:"manifest"`
	Scope       string `json:"scope"`
	Package     string `json:"package"`
	Version     string `json:"version"`
	VersionKind string `json:"version_kind"` // declared_constraint or locked_version, never deployed_version
}

const DependencyNavigationPolicy = "scoped-manifest-navigation-v1"
const dependencyNavigationInstruction = `Dependency facts describe only the selected manifest and its directory scope. A declared constraint is not an installed version; even a lockfile does not prove the deployed version. Use these facts to locate local imports, actual calls, configuration, overrides, middleware and dependency implementation. Never classify a class as external from its name (for example BaseService), or infer parameter binding, authorization, transaction semantics or safety from a framework/API name. If the host verifies implementation is absent/excluded, retain the exact unresolved fact and dependency boundary; do not repeatedly request the same unavailable path. Missing implementation means unknown/needs_review, never not_applicable. not_applicable requires source-backed evidence that the check does not apply. Do not invent Kernel.php/WebSecurityConfig or replace required evidence with framework knowledge. Distinguish SQL execution from NoSQL query objects when generating a candidate; preserve an existing candidate's identity during verification and explain any mismatch instead of manufacturing an SQL executor.`

func dependencyNavigationForInput(input AgentInput) string {
	facts := append([]RepositoryDependencyFact(nil), input.DependencyFacts...)
	for _, f := range input.Findings {
		if f.RepositoryEvidence != nil {
			facts = append(facts, f.RepositoryEvidence.DependencyFacts...)
		}
	}
	seen := map[RepositoryDependencyFact]bool{}
	unique := []RepositoryDependencyFact{}
	for _, fact := range facts {
		if len(input.Findings) > 0 {
			relevant := false
			for _, finding := range input.Findings {
				if dependencyFactCovers(fact, finding.FilePath) {
					relevant = true
					break
				}
			}
			if !relevant {
				continue
			}
		}
		if !seen[fact] && len(unique) < 64 {
			seen[fact] = true
			unique = append(unique, fact)
		}
	}
	if len(unique) == 0 {
		return dependencyNavigationInstruction
	}
	raw, _ := json.Marshal(unique)
	out := dependencyNavigationInstruction + "\nHost-selected dependency manifest observations (navigation only; bounded list):\n" + string(raw)
	if securityFacts := deterministicDependencySecurityFacts(unique); securityFacts != "" {
		out += "\n" + securityFacts
	}
	return out
}

func dependencyFactCovers(fact RepositoryDependencyFact, file string) bool {
	file = strings.TrimPrefix(strings.ReplaceAll(file, `\`, "/"), "./")
	scope := strings.TrimSpace(fact.Scope)
	return scope == "" || scope == "." || file == scope || strings.HasPrefix(file, scope+"/")
}

func dependencyNavigationForBatch(input AgentInput, batch []string) string {
	paths := strings.Split(scannerBatchPathText(batch), "\n")
	return dependencyNavigationForInput(inputWithBatchDependencies(input, paths))
}

func inputWithBatchDependencies(input AgentInput, paths []string) AgentInput {
	// Caller supplies the original inventory. Kept separate for deterministic
	// tests without constructing scanner source fragments.
	facts := input.DependencyFacts
	input.DependencyFacts = nil
	for _, fact := range facts {
		for _, file := range paths {
			if dependencyFactCovers(fact, file) {
				input.DependencyFacts = append(input.DependencyFacts, fact)
				break
			}
		}
	}
	input.Findings = nil
	return input
}
