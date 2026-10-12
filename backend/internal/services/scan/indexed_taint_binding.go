package scan

import (
	"strings"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
)

// A propagation node often contains the assignment, not the declaration. Map
// arguments through an exact locally resolved edge, not through a same-named
// method elsewhere in the repository or model prose claiming connectivity.
func taintedIndexedCallParameters(f models.Finding, node ai.FindingChainNode, prior []ai.FindingChainNode, tainted map[string]bool) []string {
	e := repositoryEvidenceFromMetadata(f.FindingMetadata)
	if e == nil {
		return nil
	}
	var result []string
	for _, ref := range e.References {
		if ref.Kind != "method_source" || normalizeRelativePath(ref.FilePath) != normalizeRelativePath(node.FilePath) || node.Line < ref.Line || node.Line > ref.EndLine ||
			!flowEvidenceMatchesSource(node.Evidence, ref.Code) || normalizeSourceText(ref.Code) != normalizeSourceText(node.FunctionCode) {
			continue
		}
		declaration := ""
		for _, line := range strings.Split(ref.Code, "\n") {
			if looksLikeFunctionDeclaration(line) {
				declaration = line
				break
			}
		}
		parameters := inferredParameterNames(declaration)
		if len(parameters) == 0 {
			continue
		}
		for _, call := range e.Calls {
			if call.Callee != ref.Symbol || call.Resolution != "resolved_receiver_and_signature" {
				continue
			}
			for _, caller := range prior {
				if normalizeRelativePath(caller.FilePath) != normalizeRelativePath(call.FilePath) || caller.Line != call.Line ||
					!flowEvidenceMatchesSource(call.Call, caller.Evidence) || !flowEvidenceMatchesSource(caller.Evidence, caller.FunctionCode) {
					continue
				}
				name := inferredCallName(declaration)
				args := callArgumentsForName(call.Call, name)
				// Avoid shifting positions for an unsupported/filtered parameter.
				if len(args) != len(parameters) {
					continue
				}
				for i, arg := range args {
					if evidenceUsesTaint(arg, tainted) {
						result = appendUniqueString(result, parameters[i])
					}
				}
			}
		}
	}
	return result
}
