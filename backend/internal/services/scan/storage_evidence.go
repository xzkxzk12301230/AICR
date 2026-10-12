package scan

import (
	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
)

func findingStorageWriteEvidenceState(f models.Finding) (claim, write bool) {
	input := ai.FindingInput{CWE: f.CWE, Title: f.Title, Category: f.Category, VulnerabilityType: f.VulnerabilityType}
	if !ai.CleartextStorageNeedsWriteEvidence(input) {
		return false, false
	}
	// Metadata can contain large repository packets. Decode only for the
	// storage family, never for every record in a large task's result set.
	input.FilePath, input.LineNumber, input.CodeSnippet = f.FilePath, f.LineNumber, f.CodeSnippet
	input.ChainNodes = modelChainNodesToAgent(firstNonEmpty(f.DataFlowPath, f.ChainNodes))
	input.RepositoryEvidence = repositoryEvidenceFromMetadata(f.FindingMetadata)
	return true, !ai.CleartextStorageNeedsWriteEvidence(input)
}
