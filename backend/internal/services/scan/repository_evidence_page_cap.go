package scan

import (
	"fmt"
	"path"
	"sort"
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

func pageCapFeedbackWithoutDeclarations(file string) string {
	return "大文件分页已达上限：" + file + " 在本业务链/候选内已交付 " + strconv.Itoa(largeFilePageCap) + " 页（或超过提示预算的 " + strconv.Itoa(largeFilePageBudgetPercent) + "%），停止整文件逐页读取，剩余分页不再作为待补源码。该文件无类方法声明，请直接以精确 source 区间（file_path + line..end_line，单次不超过 " + strconv.Itoa(pageCapExactIntervalLines) + " 行）请求所需路由/绑定段；未读页面不代表其中没有相关逻辑。"
}

func (r *repositoryEvidenceResolver) pageCapFeedbackWithIndex(file string) string {
	norm := normalizeRelativePath(file)
	base := pageCapFeedback(norm)
	if r == nil {
		return base
	}
	var methods []*semanticMethod
	if r.index != nil {
		methods = r.index.methodsByFile[norm]
	}
	const maxListed = 36
	if len(methods) == 0 {
		entries, total := r.pageCapRouteEntries(norm, maxListed)
		if len(entries) == 0 && !isPageCapRouteScriptFile(norm) {
			return base
		}
		routeBase := pageCapFeedbackWithoutDeclarations(norm)
		if len(entries) == 0 {
			return routeBase
		}
		suffix := " 已索引路由/绑定区间目录（该文件无类方法声明，请直接按 file_path + line..end_line 精确区间请求所需路由段）：" + strings.Join(entries, ", ")
		if total > maxListed {
			suffix += fmt.Sprintf(" ...（共 %d 个路由/绑定区间，其余请直接按 file_path + line..end_line 精确请求）", total)
		}
		return routeBase + suffix
	}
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

type pageCapRouteEntry struct {
	line, endLine int
	label         string
	isGroup       bool
}

func isPageCapRouteScriptFile(norm string) bool {
	lower := "/" + strings.ToLower(strings.TrimPrefix(norm, "/"))
	switch strings.ToLower(path.Ext(lower)) {
	case ".php", ".js", ".mjs", ".cjs", ".ts":
		return strings.Contains(lower, "/routes/") || strings.Contains(lower, "/route/")
	default:
		return false
	}
}

func (r *repositoryEvidenceResolver) pageCapRouteEntries(norm string, maxListed int) ([]string, int) {
	if r == nil || maxListed <= 0 {
		return nil, 0
	}
	var items []pageCapRouteEntry
	seenRange := map[[2]int]bool{}
	groupStartIndex := map[int]int{}
	addItem := func(item pageCapRouteEntry) {
		if item.line < 1 || item.endLine < item.line || strings.TrimSpace(item.label) == "" {
			return
		}
		key := [2]int{item.line, item.endLine}
		if seenRange[key] {
			return
		}
		seenRange[key] = true
		if item.isGroup {
			groupStartIndex[item.line] = len(items)
		}
		items = append(items, item)
	}
	if r.index != nil {
		for _, b := range r.index.bindings {
			if b.path != norm || b.line < 1 || b.endLine < b.line {
				continue
			}
			label := strings.TrimSuffix(strings.TrimSpace(b.symbol), "#")
			if label == "" {
				label = b.kind
			}
			isGroup := strings.Contains(b.kind, "group")
			if isGroup && b.kind != "" && label != b.kind {
				label = b.kind + ":" + label
			}
			addItem(pageCapRouteEntry{line: b.line, endLine: b.endLine, label: label, isGroup: isGroup})
		}
	}
	if isPageCapRouteScriptFile(norm) {
		var code string
		var phpTokens []semanticToken
		if r.index != nil && r.index.sources[norm] != nil {
			code = r.index.sources[norm].code
			phpTokens = r.index.sources[norm].tokens
		} else if src := r.source(norm); src.reason == "" {
			code = src.code
		}
		if code != "" {
			for _, scanned := range scanRouteScriptBlocks(norm, code, phpTokens) {
				if scanned.isGroup {
					if idx, ok := groupStartIndex[scanned.line]; ok && items[idx].endLine < scanned.endLine {
						delete(seenRange, [2]int{items[idx].line, items[idx].endLine})
						items[idx] = scanned
						seenRange[[2]int{scanned.line, scanned.endLine}] = true
						continue
					}
				}
				addItem(scanned)
			}
		}
	}
	if len(items) == 0 {
		return nil, 0
	}
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].line != items[j].line {
			return items[i].line < items[j].line
		}
		if items[i].endLine != items[j].endLine {
			return items[i].endLine > items[j].endLine
		}
		return items[i].label < items[j].label
	})
	total := len(items)
	picked := items
	if total > maxListed {
		chosen := make([]bool, total)
		picked = make([]pageCapRouteEntry, 0, maxListed)
		for i, item := range items {
			if len(picked) >= maxListed {
				break
			}
			if item.isGroup {
				chosen[i] = true
				picked = append(picked, item)
			}
		}
		remainingSlots := maxListed - len(picked)
		if remainingSlots > 0 {
			var rest []pageCapRouteEntry
			for i, item := range items {
				if !chosen[i] {
					rest = append(rest, item)
				}
			}
			if len(rest) <= remainingSlots {
				picked = append(picked, rest...)
			} else {
				for i := 0; i < remainingSlots; i++ {
					idx := 0
					if remainingSlots > 1 {
						idx = i * (len(rest) - 1) / (remainingSlots - 1)
					}
					picked = append(picked, rest[idx])
				}
			}
		}
		sort.SliceStable(picked, func(i, j int) bool {
			if picked[i].line != picked[j].line {
				return picked[i].line < picked[j].line
			}
			return picked[i].endLine > picked[j].endLine
		})
	}
	entries := make([]string, 0, len(picked))
	for _, item := range picked {
		entries = append(entries, fmt.Sprintf("%s(%d..%d)", item.label, item.line, item.endLine))
	}
	return entries, total
}

func scanRouteScriptBlocks(norm, code string, phpTokens []semanticToken) []pageCapRouteEntry {
	if strings.EqualFold(path.Ext(norm), ".php") {
		t := phpTokens
		if len(t) == 0 {
			t, _ = lexSemanticSource(code)
		}
		return scanPHPRouteScriptBlocks(code, t)
	}
	t, _ := lexJavaScriptSource(code)
	return scanJSRouteScriptBlocks(code, t)
}

func isPHPRouteGroupVerb(verb string) bool {
	switch strings.ToLower(verb) {
	case "group", "prefix", "middleware", "controller", "name", "domain", "withoutmiddleware", "where", "scopebindings", "namespace", "as":
		return true
	default:
		return false
	}
}

func findRouteClosureBodyOpen(t []semanticToken, open, close int) int {
	for k := open + 1; k < close; k++ {
		if t[k].text == "function" {
			for m := k + 1; m < close; m++ {
				if t[m].text == "{" && t[m].pair > m && t[m].pair < close {
					return m
				}
				if t[m].pair > m && t[m].pair < close {
					m = t[m].pair
				}
			}
			return -1
		}
		if t[k].pair > k && t[k].pair < close {
			k = t[k].pair
		}
	}
	return -1
}

func scanPHPRouteScriptBlocks(code string, t []semanticToken) []pageCapRouteEntry {
	var blocks []pageCapRouteEntry
	for i := 0; i+3 < len(t); i++ {
		isRouteFacade := t[i].text == "Route" && t[i+1].text == "::"
		isRouterVar := t[i].text == "$router" && t[i+1].text == "->"
		if !isRouteFacade && !isRouterVar {
			continue
		}
		if t[i+2].kind != "identifier" || t[i+3].text != "(" || t[i+3].pair <= i+3 {
			continue
		}
		if i > 0 && (t[i-1].text == "->" || t[i-1].text == "::") {
			continue
		}
		curClose := t[i+3].pair
		hasGroupVerb := isPHPRouteGroupVerb(t[i+2].text)
		firstBodyOpen := findRouteClosureBodyOpen(t, i+3, curClose)
		for curClose+3 < len(t) && t[curClose+1].text == "->" && t[curClose+2].kind == "identifier" && t[curClose+3].text == "(" && t[curClose+3].pair > curClose+3 {
			if isPHPRouteGroupVerb(t[curClose+2].text) {
				hasGroupVerb = true
			}
			nextOpen := curClose + 3
			nextClose := t[nextOpen].pair
			if firstBodyOpen < 0 {
				firstBodyOpen = findRouteClosureBodyOpen(t, nextOpen, nextClose)
			}
			curClose = nextClose
		}
		stmtEnd := curClose
		if stmtEnd+1 < len(t) && t[stmtEnd+1].text == ";" {
			stmtEnd++
		}
		headerEndOffset := t[stmtEnd].end
		if firstBodyOpen >= 0 && t[firstBodyOpen].start > t[i].start {
			headerEndOffset = t[firstBodyOpen].start
		}
		label := compactOutlineLine(code[t[i].start:headerEndOffset], 96)
		if label == "" {
			label = t[i].text + t[i+1].text + t[i+2].text
		}
		isGroup := firstBodyOpen >= 0 && hasGroupVerb
		blocks = append(blocks, pageCapRouteEntry{
			line:    t[i].line,
			endLine: t[stmtEnd].line,
			label:   label,
			isGroup: isGroup,
		})
		if isGroup {
			i = firstBodyOpen
		} else {
			i = stmtEnd
		}
	}
	return blocks
}

func isJSRouteChainVerb(verb string) bool {
	switch strings.ToLower(verb) {
	case "use", "route", "get", "post", "put", "patch", "delete", "all", "options", "head":
		return true
	default:
		return false
	}
}

func scanJSRouteScriptBlocks(code string, t []semanticToken) []pageCapRouteEntry {
	var blocks []pageCapRouteEntry
	for i := 0; i+3 < len(t); i++ {
		if t[i].kind != "identifier" || t[i+1].text != "." || t[i+2].kind != "identifier" || t[i+3].text != "(" || t[i+3].pair <= i+3 {
			continue
		}
		recvLower := strings.ToLower(t[i].text)
		if recvLower != "router" && recvLower != "app" && !strings.HasSuffix(recvLower, "router") {
			continue
		}
		if !isJSRouteChainVerb(t[i+2].text) {
			continue
		}
		if i > 0 && t[i-1].text == "." {
			continue
		}
		curClose := t[i+3].pair
		for curClose+3 < len(t) && t[curClose+1].text == "." && t[curClose+2].kind == "identifier" && t[curClose+3].text == "(" && t[curClose+3].pair > curClose+3 {
			curClose = t[curClose+3].pair
		}
		stmtEnd := curClose
		if stmtEnd+1 < len(t) && t[stmtEnd+1].text == ";" {
			stmtEnd++
		}
		header := code[t[i].start:t[stmtEnd].end]
		if nl := strings.IndexByte(header, '\n'); nl >= 0 {
			header = header[:nl]
		}
		label := compactOutlineLine(header, 96)
		if label == "" {
			label = t[i].text + "." + t[i+2].text
		}
		blocks = append(blocks, pageCapRouteEntry{
			line:    t[i].line,
			endLine: t[stmtEnd].line,
			label:   label,
			isGroup: strings.EqualFold(t[i+2].text, "use") || strings.EqualFold(t[i+2].text, "route"),
		})
		i = stmtEnd
	}
	return blocks
}
