package scan

import (
	"fmt"
	"strconv"
	"strings"
	"sync"

	"github.com/aicr/platform/internal/services/ai"
)

// Large-file paging cap.
//
// 2026-11 CRMEB: 22 business chains paged the whole ~2800-line
// UpgradeController.php 60 lines at a time (40-100 pages each, 30.8M reserved
// tokens) and only stopped at repository_evidence_prompt_budget. Whole-file
// paging of one file is bounded per chain/finding: after
// largeFilePageCap fresh pages (or largeFilePageBudgetPercent of the prompt
// budget) the resolver stops paging that file, stops issuing continuations
// for it, and returns lookup_page_cap:<file> with a hint to request one
// method via search_declarations and an exact source interval. Exact
// model-chosen intervals that are not the resolver's own page continuations
// remain available; the cap only ends blind paging.
const (
	largeFilePageCap           = 10
	largeFilePageBudgetPercent = 30
	// pageCapExactIntervalLines is the largest model-chosen interval served
	// unpaged for a capped file (one method body, not another page run).
	pageCapExactIntervalLines = 240
)

type pageLedgerEntry struct {
	mu            sync.Mutex
	pages, tokens int
	capped        bool
	continuations map[[2]int]bool
}

// The ledger is scoped to one business chain (anchor CandidateID = job ID) or
// one candidate's evidence recovery. A lookup without an owning candidate has
// no chain scope to bound and is not capped.
func pageLedgerKey(f ai.FindingInput, file string) string {
	if f.CandidateID == "" {
		return ""
	}
	return f.CandidateID + "\x00" + normalizeRelativePath(file)
}

func (r *repositoryEvidenceResolver) pageLedger(f ai.FindingInput, file string) *pageLedgerEntry {
	key := pageLedgerKey(f, file)
	if key == "" {
		return nil
	}
	value, _ := r.pageLedgers.LoadOrStore(key, &pageLedgerEntry{continuations: map[[2]int]bool{}})
	return value.(*pageLedgerEntry)
}

// allowance is how many fresh pages may still be delivered from this file.
func (e *pageLedgerEntry) allowance() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.capped {
		return 0
	}
	return max(0, largeFilePageCap-e.pages)
}

func (e *pageLedgerEntry) isCapped() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.capped
}

// refuses reports whether a fresh reference may not be served because the
// file is capped: the resolver's own page continuations are refused; exact,
// method-sized intervals are not. Larger ranges go through the pager with a
// zero allowance, which still restores already-delivered pages.
func (e *pageLedgerEntry) refuses(ref ai.RepositorySourceReference) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.capped && e.continuations[[2]int{ref.Line, ref.EndLine}]
}

func (e *pageLedgerEntry) isContinuation(ref ai.RepositorySourceReference) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.continuations[[2]int{ref.Line, ref.EndLine}]
}

func (e *pageLedgerEntry) rememberContinuation(ref ai.RepositorySourceReference) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.continuations[[2]int{ref.Line, ref.EndLine}] = true
}

// record counts one freshly delivered page and reports whether the file is
// now capped.
func (e *pageLedgerEntry) record(ref ai.RepositorySourceReference, promptBudget int) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.pages++
	e.tokens += ai.EstimateTextTokens(ref.Code)
	if e.pages >= largeFilePageCap || promptBudget > 0 && e.tokens*100 >= promptBudget*largeFilePageBudgetPercent {
		e.capped = true
	}
	return e.capped
}

func pageCapFeedback(file string) string {
	return "大文件分页已达上限：" + file + " 在本业务链/候选内已交付 " + strconv.Itoa(largeFilePageCap) + " 页（或超过提示预算的 " + strconv.Itoa(largeFilePageBudgetPercent) + "%），停止整文件逐页读取，剩余分页不再作为待补源码。请先用 search_declarations 定位所需的具体类/方法，再以精确 source 区间（file_path + line..end_line，单次不超过 " + strconv.Itoa(pageCapExactIntervalLines) + " 行）请求该方法；未读页面不代表其中没有相关逻辑。"
}

func (r *repositoryEvidenceResolver) pageCapFeedbackWithIndex(file string) string {
	norm := normalizeRelativePath(file)
	base := pageCapFeedback(norm)
	if r == nil || r.index == nil {
		return base
	}
	methods := r.index.methodsByFile[norm]
	if len(methods) == 0 {
		return base
	}
	const maxListed = 36
	entries := make([]string, 0, min(len(methods), maxListed))
	for i, m := range methods {
		if i >= maxListed {
			break
		}
		label := m.name
		if m.class != nil && m.class.name != "" {
			label = m.class.name + "#" + m.name
		}
		entries = append(entries, fmt.Sprintf("%s(%d..%d)", label, m.line, m.endLine))
	}
	suffix := " 已索引方法区间目录（可直接按 line..end_line 请求）：" + strings.Join(entries, ", ")
	if len(methods) > maxListed {
		suffix += fmt.Sprintf(" ...（共 %d 个方法，其余请用 search_declarations 过滤）", len(methods))
	}
	return base + suffix
}
