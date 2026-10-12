package scan

import (
	"github.com/aicr/platform/internal/services/ai"
	"strings"
)

// An excluded lambda/anonymous-class span is an unresolved execution edge, not
// a reason to refuse reading its enclosing source and real callers/callees.
func (r *repositoryEvidenceResolver) candidateLookupContext(f ai.FindingInput) *ai.RepositoryEvidence {
	if evidence := r.index.evidenceFor(f); evidence != nil {
		return evidence
	}
	var match *semanticMethod
	for _, m := range r.index.methodsByFile[normalizeRelativePath(f.FilePath)] {
		if f.LineNumber < m.line || f.LineNumber > m.endLine {
			continue
		}
		if match != nil {
			return nil
		}
		match = m
	}
	if match == nil {
		return nil
	}
	f.LineNumber = match.line
	evidence := r.index.evidenceFor(f)
	if evidence != nil {
		evidence.Complete = false
		evidence.Gaps = appendUniqueString(evidence.Gaps, "nested_execution_scope_requires_verification")
		for i := range evidence.References {
			evidence.References[i].Applicability += "; enclosing declaration context only, nested execution remains unproven"
		}
	}
	return evidence
}

// Real security registration inventory helps correct absent guessed classes.
// Never infer an active defense from a declaration's presence or its name.
func (r *repositoryEvidenceResolver) securityInventory(f ai.FindingInput) []ai.RepositorySourceReference {
	module := logicModuleForPath(f.FilePath)
	var refs []ai.RepositorySourceReference
	seen := map[string]bool{}
	for _, b := range r.index.bindings {
		if b.kind != "spring_security_configuration" && b.kind != "java_global_control_configuration" && b.kind != "gate_registration" && b.kind != "policy_registration" && b.kind != "middleware_alias" {
			continue
		}
		if !strings.EqualFold(logicModuleForPath(b.path), module) {
			continue
		}
		key := b.path + ":" + b.symbol
		if seen[key] {
			continue
		}
		seen[key] = true
		refs = append(refs, ai.RepositorySourceReference{Kind: b.kind, FilePath: b.path, Symbol: b.symbol, Line: b.line, EndLine: b.endLine, Code: b.code, Applicability: b.applicability + "; real registration inventory, not proof of activation"})
	}
	return refs
}
