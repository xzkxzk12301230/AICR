package scan

import (
	"context"
	"encoding/json"
	"path/filepath"
	"sync"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
	"gorm.io/gorm"
)

const repositoryEvidenceCacheBytes = 8 << 20
const repositoryEvidenceCacheEntries = 128
const repositoryPreparationWindow = 64

// Owned by one immutable repository index, never shared across task workspaces.
// Serialized entries bound retained memory and ensure callers cannot mutate a
// sibling candidate's references, gaps or nested transfer inputs.
type repositoryEvidenceCache struct {
	sync.Mutex
	entries map[string][]byte
	order   []string
	bytes   int
}

func (x *repositorySemanticIndex) evidenceFor(finding ai.FindingInput) *ai.RepositoryEvidence {
	if x == nil {
		return nil
	}
	method := x.methodAt(finding.FilePath, finding.LineNumber)
	if method == nil {
		return x.evidenceForUncached(finding)
	}
	// A framework binding can introduce additional roots at a particular line.
	// Those uncommon candidates retain exact uncached behavior.
	for _, b := range x.bindings {
		if b.path == normalizeRelativePath(finding.FilePath) && b.line <= finding.LineNumber && b.endLine >= finding.LineNumber {
			return x.evidenceForUncached(finding)
		}
	}
	c := &x.evidenceCache
	c.Lock()
	defer c.Unlock()
	raw, ok := c.entries[method.id]
	if !ok {
		// Use the original line when building: moving to the method declaration
		// could activate a different framework binding. Only focus is normalized.
		evidence := x.evidenceForUncached(finding)
		if evidence == nil {
			return nil
		}
		for i := range evidence.References {
			if evidence.References[i].Kind == "method_source" && evidence.References[i].Symbol == method.id {
				evidence.References[i].FocusLine = method.line
			}
		}
		raw, _ = json.Marshal(evidence)
		if len(raw) <= repositoryEvidenceCacheBytes {
			if c.entries == nil {
				c.entries = make(map[string][]byte)
			}
			for len(c.order) > 0 && (len(c.order) >= repositoryEvidenceCacheEntries || c.bytes+len(raw) > repositoryEvidenceCacheBytes) {
				key := c.order[0]
				c.order = c.order[1:]
				c.bytes -= len(c.entries[key])
				delete(c.entries, key)
			}
			c.entries[method.id] = raw
			c.order = append(c.order, method.id)
			c.bytes += len(raw)
		}
	}
	var result ai.RepositoryEvidence
	if json.Unmarshal(raw, &result) != nil {
		return x.evidenceForUncached(finding)
	}
	for i := range result.References {
		if result.References[i].Kind == "method_source" && result.References[i].Symbol == method.id {
			result.References[i].FocusLine = finding.LineNumber
		}
	}
	return &result
}

// Reuse only exact paths from this task's index. Missing/unsupported files still
// go through the existing source safety/size checks; no suffix or case folding.
func readIndexedAuditableSource(root, path string, indexes ...*repositorySemanticIndex) ([]byte, string) {
	if len(indexes) > 0 && indexes[0] != nil {
		x := indexes[0]
		if x.root == filepath.Clean(root) {
			if s := x.sources[normalizeRelativePath(relativeDisplayPath(root, path))]; s != nil {
				return []byte(s.code), ""
			}
		}
	}
	return readAuditableSource(path)
}

func (x *repositorySemanticIndex) prepareFindingsObserved(db *gorm.DB, task *models.ScanTask) func(context.Context, []ai.FindingInput) []ai.FindingInput {
	return func(ctx context.Context, findings []ai.FindingInput) []ai.FindingInput {
		progress, finish := startPreparationProgress(db, task, "repository_evidence", "候选公共证据准备", len(findings))
		defer finish()
		for start := 0; start < len(findings); start += repositoryPreparationWindow {
			if ctx.Err() != nil {
				break
			}
			end := min(len(findings), start+repositoryPreparationWindow)
			x.prepareFindings(ctx, findings[start:end])
			if ctx.Err() != nil {
				break
			}
			progress(end)
			if task != nil && db != nil {
				recordAgentCheckpoint(db, task.ID, "preparation", "本地分析编排", "repository_evidence_window", end-start, map[string]interface{}{
					"processed": end, "total": len(findings), "window_start": start, "window_end": end,
					"complete": end == len(findings), "progress_only": true,
				})
			}
		}
		return findings
	}
}
