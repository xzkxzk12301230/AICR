package scan

import (
	"path"
	"strings"

	"github.com/aicr/platform/internal/services/ai"
)

func isLockFile(filePath string) bool {
	base := strings.ToLower(path.Base(filePath))
	return base == "composer.lock" || base == "package-lock.json" || base == "yarn.lock" || base == "pnpm-lock.yaml" || base == "cargo.lock"
}

// Pages are complete source intervals, not claims of whole-file coverage. A
// lookup is complete only when all intervals in the requested scope have been
// delivered. Stable interval fingerprints advance retrieval beyond file heads.
func (r *repositoryEvidenceResolver) evidencePages(ref ai.RepositorySourceReference, delivered, selected map[string]bool, omitted ...func(ai.RepositorySourceReference)) ([]ai.RepositorySourceReference, bool) {
	return r.evidencePagesLimited(ref, delivered, selected, 8, omitted...)
}

// evidencePagesLimited is evidencePages with an explicit fresh-page limit; the
// large-file page cap passes the remaining per-file allowance (at most 8).
func (r *repositoryEvidenceResolver) evidencePagesLimited(ref ai.RepositorySourceReference, delivered, selected map[string]bool, limit int, omitted ...func(ai.RepositorySourceReference)) ([]ai.RepositorySourceReference, bool) {
	limit = min(8, max(0, limit))
	source := r.source(ref.FilePath)
	if source.reason != "" {
		return []ai.RepositorySourceReference{ref}, false
	}
	lines := strings.Split(source.code, "\n")
	// Truncated describes a reference, not a request for every line in its
	// file. In particular a line-5484 DOM sink must not restart at line 1.
	start, end := max(0, ref.Line-1), min(len(lines), ref.EndLine)
	if start >= end {
		return []ai.RepositorySourceReference{ref}, false
	}
	if isLockFile(ref.FilePath) && ref.Kind != "requested_source_interval" {
		if treeJSON, _, ok := r.lockFileDependencyTree(ref.FilePath, ref.Symbol); ok {
			page := ai.RepositorySourceReference{
				Kind:          "dependency_lock_facts",
				FilePath:      ref.FilePath,
				Symbol:        ref.Symbol,
				Line:          1,
				EndLine:       1,
				Code:          treeJSON,
				Applicability: "依赖检索防火墙提取的结构化依赖 JSON 树；严禁逐页翻页拉取原始锁文件",
			}
			return []ai.RepositorySourceReference{page}, true
		}
		if ref.Symbol != "" {
			for i, line := range lines {
				if strings.Contains(line, ref.Symbol) {
					startLine := max(0, i-2)
					endLine := min(len(lines), i+30)
					page := ai.RepositorySourceReference{
						Kind:          "requested_source_page",
						FilePath:      ref.FilePath,
						Symbol:        ref.Symbol,
						Line:          startLine + 1,
						EndLine:       endLine,
						Code:          strings.Join(lines[startLine:endLine], "\n"),
						Applicability: "locked dependency package definition for " + ref.Symbol,
					}
					return []ai.RepositorySourceReference{page}, true
				}
			}
		}
		last := min(end, start+60)
		if start < last {
			page := ai.RepositorySourceReference{
				Kind:          "requested_source_page",
				FilePath:      ref.FilePath,
				Symbol:        ref.Symbol,
				Line:          start + 1,
				EndLine:       last,
				Code:          strings.Join(lines[start:last], "\n"),
				Applicability: "lockfile excerpt; specify package name as symbol to lookup specific package version instead of paging entire lockfile",
			}
			return []ai.RepositorySourceReference{page}, true
		}
		return []ai.RepositorySourceReference{ref}, true
	}
	var pages []ai.RepositorySourceReference
	var prior []ai.RepositorySourceReference
	complete := true
	for pos := start; pos < end; pos += 60 {
		last := min(end, pos+60)
		page := ai.RepositorySourceReference{Kind: "requested_source_page", FilePath: ref.FilePath, Symbol: ref.Symbol, Line: pos + 1, EndLine: last,
			Code: strings.Join(lines[pos:last], "\n"), Applicability: "complete source interval only; use all delivered intervals for the requested scope and independently verify activation/invocation; " + ref.Applicability}
		key := ai.EvidenceReferenceFingerprint(page)
		if selected[key] {
			continue
		}
		if delivered[key] {
			// A model may need an earlier interval again after prompt compaction.
			// Return it separately from fresh progress; keep both windows bounded.
			if len(prior) < 24 {
				prior = append(prior, page)
			} else {
				complete = false // historical delivery is not current delivery
				if len(omitted) > 0 {
					omitted[0](page)
				}
			}
			continue
		}
		// Eight 60-line pages (480 lines) per reference and lookup. With four,
		// the 2026-10-14 idurar helpers.js candidate spent its whole evidence
		// request budget paging Invoice.pug and Payment.pug 240 lines at a time;
		// prompts there stayed far below the 390K context (p90 58K tokens).
		if len(pages) >= limit {
			complete = false
			if len(omitted) > 0 {
				omitted[0](page)
			}
			continue
		}
		pages = append(pages, page)
	}
	return append(pages, prior...), complete
}
