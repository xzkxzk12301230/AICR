package scan

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/aicr/platform/internal/services/ai"
)

// On 2026-10-14 four idurar audits stalled asking who uses a declaration:
// "increaseBySettingKey callers / caller argument binding", "OrderForm 的调用方",
// LocalSingleStorage requested again in files that do not mount it, and
// helpers.image() call sites. Lookups resolve declarations, not their users,
// so each round re-delivered the declaring file and ended as no new source.
// A literal identifier search over the scanned source answers that question
// (or states that nothing else references the name), without claiming
// runtime reachability.
const (
	symbolReferenceMaxSites = 40 // more occurrences: too generic to deliver
	symbolReferenceContext  = 12
)

var symbolReferenceIntent = regexp.MustCompile(`(?i)\b(?:callers?|call[ -]?sites?|usages?|used by|referenced by|importers?|imported by|required by|mount(?:ed|s|ing)?|who calls|invocations?)\b|调用方|调用点|调用者|调用位置|调用处|使用方|使用位置|使用处|被调用|引用位置|引用方|引用处|被引用|挂载|导入方|被导入|require 了`)

var symbolReferenceToken = regexp.MustCompile(`[A-Za-z_$][A-Za-z0-9_$]*(?:\.[A-Za-z_$][A-Za-z0-9_$]*)*`)

var symbolReferenceStopwords = map[string]bool{
	"caller": true, "callers": true, "call": true, "calls": true, "site": true, "sites": true, "argument": true, "arguments": true,
	"binding": true, "bindings": true, "usage": true, "usages": true, "used": true, "by": true, "reference": true, "references": true,
	"referenced": true, "importer": true, "importers": true, "imported": true, "required": true, "require": true, "mount": true,
	"mounted": true, "mounts": true, "mounting": true, "who": true, "the": true, "of": true, "and": true, "or": true, "to": true,
	"from": true, "in": true, "its": true, "actual": true, "invocation": true, "invocations": true, "source": true, "line": true,
	"lines": true, "context": true, "point": true, "points": true, "chain": true, "route": true, "routes": true,
}

func symbolReferenceRequested(q ai.EvidenceRequest) bool {
	return q.Kind == "callers" || symbolReferenceIntent.MatchString(q.Symbol)
}

// referenceIdentifier picks the declaration name a request is about: the first
// non-stopword identifier in its symbol that occurs in the requested file, or
// anywhere in the scanned source when no file is given.
func (r *repositoryEvidenceResolver) referenceIdentifier(q ai.EvidenceRequest) string {
	path := normalizeRelativePath(q.FilePath)
	var fileCode string
	if _, ok := r.allowed[path]; ok {
		fileCode = r.source(path).code
	}
	for _, token := range symbolReferenceToken.FindAllString(q.Symbol, -1) {
		token = strings.Trim(token, ".")
		if len(token) < 3 || symbolReferenceStopwords[strings.ToLower(token)] {
			continue
		}
		if fileCode != "" {
			// Java callers use a receiver variable, not necessarily the class
			// name. Bind UnitMapper.updateByExample before searching its uses.
			for _, m := range r.index.methodsByFile[path] {
				if evidenceSymbolMatches(token, m) || token == m.class.qualified+"."+m.name {
					return m.name
				}
			}
			if symbolOccurrence(token).MatchString(fileCode) {
				return token
			}
			// A Vue SFC component is often named by its filename (e.g. JUpload.vue
			// with <script setup> or template-only) rather than repeating the name
			// inside its own file body.
			if strings.HasSuffix(strings.ToLower(path), ".vue") {
				base := path[strings.LastIndex(path, "/")+1:]
				stem := strings.TrimSuffix(base, base[strings.LastIndex(base, "."):])
				if strings.EqualFold(stem, token) {
					return token
				}
			}
			continue
		}
		if len(r.symbolReferenceSites(context.Background(), token, "", 1)) > 0 {
			return token
		}
	}
	return ""
}

// A hyphen joins CSS properties and HTML attributes (background-image,
// data-image); it never joins a code identifier, so it is no boundary here.
func symbolOccurrence(name string) *regexp.Regexp {
	return regexp.MustCompile(`(?:^|[^A-Za-z0-9_$-])(` + regexp.QuoteMeta(name) + `)(?:$|[^A-Za-z0-9_$-])`)
}

// symbolCall matches name( : the call form of a generic function name.
func symbolCall(name string) *regexp.Regexp {
	return regexp.MustCompile(`(?:^|[^A-Za-z0-9_$-])(` + regexp.QuoteMeta(name) + `)\s*\(`)
}

// functionDeclaration reports whether code declares name as a function.
func functionDeclaration(name, code string) bool {
	short := regexp.QuoteMeta(name[strings.LastIndex(name, ".")+1:])
	value := `\s*[:=]\s*(?:async\s+)?(?:function\b|\(|[A-Za-z_$][A-Za-z0-9_$]*\s*=>)`
	return regexp.MustCompile(`\b(?:function\*?|def|func)\s+` + short + `\b` +
		`|(?:^|[^A-Za-z0-9_$.])` + short + value + `|\bexports\.` + short + value).MatchString(code)
}

// referenceInCode reports whether the line uses the name outside a string
// literal. On 2026-10-14 a search for idurar's helpers `image` returned 33
// "uses", mostly MIME strings such as 'image/png' in upload filters.
func referenceInCode(line string, occurrence *regexp.Regexp) bool {
	for _, loc := range occurrence.FindAllStringSubmatchIndex(line, -1) {
		if !insideStringLiteral(line, loc[2]) {
			return true
		}
	}
	return false
}

// insideStringLiteral tracks ', " and ` quotes up to pos on one line.
func insideStringLiteral(line string, pos int) bool {
	var quote byte
	for i := 0; i < pos && i < len(line); i++ {
		switch c := line[i]; {
		case quote != 0 && c == '\\':
			i++
		case quote != 0 && c == quote:
			quote = 0
		case quote == 0 && (c == '\'' || c == '"' || c == '`'):
			quote = c
		}
	}
	return quote != 0
}

func symbolDeclaration(name string) *regexp.Regexp {
	short := regexp.QuoteMeta(name[strings.LastIndex(name, ".")+1:])
	return regexp.MustCompile(`\b(?:function\*?|class|const|let|var|def|func|interface|type|enum|struct|trait)\s+` + short + `\b` +
		`|(?:^|[^A-Za-z0-9_$.])` + short + `\s*[:=]\s*(?:async\s+)?(?:function\b|\(|[A-Za-z_$][A-Za-z0-9_$]*\s*=>)` +
		`|\bexports\.` + short + `\s*=`)
}

type symbolReferenceSite struct {
	path string
	line int // 1-based
}

// symbolReferenceSites lists literal occurrences of name outside skipFile,
// ignoring comment-only lines; it stops after limit sites.
func (r *repositoryEvidenceResolver) symbolReferenceSites(ctx context.Context, name, skipFile string, limit int) []symbolReferenceSite {
	return r.symbolSites(ctx, name, symbolOccurrence(name), skipFile, limit)
}

func (r *repositoryEvidenceResolver) symbolSites(ctx context.Context, name string, occurrence *regexp.Regexp, skipFile string, limit int) []symbolReferenceSite {
	paths := make([]string, 0, len(r.allowed))
	for path := range r.allowed {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	var sites []symbolReferenceSite
	for _, path := range paths {
		if ctx.Err() != nil || len(sites) >= limit {
			break
		}
		if path != skipFile {
			sites = append(sites, r.fileSymbolSites(path, name, occurrence, limit-len(sites))...)
		}
	}
	return sites
}

// vueKebabCaseName converts a PascalCase Vue component name (e.g. JUpload,
// BillExcelIframe) into its template kebab-case tag name (j-upload,
// bill-excel-iframe). Returns "" when name is not multi-word PascalCase.
func vueKebabCaseName(name string) string {
	if len(name) < 3 || name[0] < 'A' || name[0] > 'Z' {
		return ""
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
			return ""
		}
	}
	var b strings.Builder
	dashes := 0
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c >= 'A' && c <= 'Z' {
			if i > 0 {
				prev := name[i-1]
				nextLower := i+1 < len(name) && name[i+1] >= 'a' && name[i+1] <= 'z'
				if (prev >= 'a' && prev <= 'z') || (prev >= '0' && prev <= '9') || nextLower {
					b.WriteByte('-')
					dashes++
				}
			}
			b.WriteByte(c + ('a' - 'A'))
		} else {
			b.WriteByte(c)
		}
	}
	if dashes == 0 {
		return ""
	}
	return b.String()
}

// fileSymbolSites lists occurrences in one file, skipping comment-only lines.
func (r *repositoryEvidenceResolver) fileSymbolSites(path, name string, occurrence *regexp.Regexp, limit int) []symbolReferenceSite {
	source := r.source(path)
	if source.reason != "" {
		return nil
	}
	kebab := ""
	var kebabOccurrence *regexp.Regexp
	if strings.HasSuffix(strings.ToLower(path), ".vue") {
		if k := vueKebabCaseName(name); k != "" && strings.Contains(source.code, k) {
			kebab = k
			kebabOccurrence = regexp.MustCompile(`</?(` + regexp.QuoteMeta(kebab) + `)(?:[\s/>]|$)`)
		}
	}
	if !strings.Contains(source.code, name) && kebab == "" {
		return nil
	}
	var sites []symbolReferenceSite
	for i, line := range strings.Split(source.code, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "*") || strings.HasPrefix(trimmed, "/*") || strings.HasPrefix(trimmed, "<!--") {
			continue
		}
		if referenceInCode(line, occurrence) || (kebabOccurrence != nil && kebabOccurrence.MatchString(line)) {
			sites = append(sites, symbolReferenceSite{path: path, line: i + 1})
			if len(sites) >= limit {
				break
			}
		}
	}
	return sites
}

// symbolDeclaration finds the file declaring name: the requested file when it
// does, otherwise the first scanned file that does. Without a declaration it
// returns the requested file and false.
func (r *repositoryEvidenceResolver) symbolDeclaration(name, requested string) (string, bool) {
	// The textual fallback does not recognize Java return-type declarations.
	for _, m := range r.index.methodsByFile[requested] {
		if evidenceSymbolMatches(name, m) {
			return requested, true
		}
	}
	declaration := symbolDeclaration(name)
	if _, ok := r.allowed[requested]; ok && declaration.MatchString(r.source(requested).code) {
		return requested, true
	}
	short := name[strings.LastIndex(name, ".")+1:]
	paths := make([]string, 0, len(r.allowed))
	for path := range r.allowed {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	for _, path := range paths {
		if source := r.source(path); source.reason == "" && strings.Contains(source.code, short) && declaration.MatchString(source.code) {
			return path, true
		}
	}
	return requested, false
}

// symbolReferenceEvidence returns source windows around each literal use of
// name outside its declaring file, and feedback stating what was searched.
func (r *repositoryEvidenceResolver) symbolReferenceEvidence(ctx context.Context, name, requested string) ([]ai.RepositorySourceReference, string, string) {
	declaring, declared := r.symbolDeclaration(name, normalizeRelativePath(requested))
	mixinDeclaring := isVueMixinPath(declaring)
	siteLimit := symbolReferenceMaxSites + 1
	if mixinDeclaring {
		// Scan beyond symbolReferenceMaxSites so a shared Vue Mixin with dozens
		// of isomorphic .vue consumers still produces a bounded representative
		// sample instead of failing with reference_search_ambiguous.
		siteLimit = 256
	}
	sites := r.symbolReferenceSites(ctx, name, declaring, siteLimit)
	// A service often calls another method in its own file. Excluding the
	// entire declaration file hid those callers; only declaration tokens are
	// excluded here. These are syntactic call sites, not proven dispatch edges.
	for _, m := range r.index.methodsByFile[declaring] {
		for _, call := range m.calls {
			if call.name == name && len(sites) <= symbolReferenceMaxSites {
				sites = append(sites, symbolReferenceSite{path: declaring, line: call.line})
			}
		}
	}
	mixinVueNote := ""
	if mixinDeclaring && len(sites) > 0 {
		var kept []symbolReferenceSite
		vueFiles := map[string]bool{}
		vueTotal := map[string]bool{}
		for _, site := range sites {
			if isVueConsumerPath(site.path) {
				vueTotal[site.path] = true
				if !vueFiles[site.path] {
					if len(vueFiles) >= vueMixinMaxVueConsumers {
						continue
					}
					vueFiles[site.path] = true
				}
			}
			kept = append(kept, site)
		}
		if len(vueTotal) > vueMixinMaxVueConsumers {
			sites = kept
			mixinVueNote = fmt.Sprintf("（共享 Vue Mixin 共有 %d+ 个 .vue 消费组件，已收敛为代表性样本 %d 个，无需逐一检索其余同构 .vue 文件）", len(vueTotal), vueMixinMaxVueConsumers)
		}
	}
	searched := name
	if len(sites) > symbolReferenceMaxSites && declared && functionDeclaration(name, r.source(declaring).code) {
		// 2026-10-14 idurar helpers.icon/helpers.image: the bare names recur
		// as antd icon props and image MIME types, so the search was dropped
		// as too generic and the audit paged four whole templates instead.
		// Their call sites are few.
		sites, searched = r.symbolSites(ctx, name, symbolCall(name), declaring, symbolReferenceMaxSites+1), name+"("
	}
	if len(sites) > symbolReferenceMaxSites {
		return nil, fmt.Sprintf("%s 在扫描源码中出现超过 %d 处，过于通用，无法逐一提供引用；请指明具体的调用文件或调用表达式。", searched, symbolReferenceMaxSites), "reference_search_ambiguous"
	}
	if len(sites) == 0 {
		if searched != name {
			return nil, fmt.Sprintf("%s 作为名称在扫描源码中出现超过 %d 处（多为同名属性或字符串）；已按调用形式 %s 逐字检索全部扫描源码：除声明文件 %s 外，没有任何文件调用它。作为值传递、动态调用或框架反射引用无法排除；这不等于安全结论。", name, symbolReferenceMaxSites, searched, declaring), "reference_not_found"
		}
		return nil, fmt.Sprintf("已按标识符逐字检索全部扫描源码：除声明文件 %s 外，没有任何文件引用 %s。动态调用、字符串拼接或框架反射引用无法排除；这不等于安全结论。", declaring, name), "reference_not_found"
	}
	refs, locations := r.referenceWindows(name, sites)
	feedback := fmt.Sprintf("已按标识符逐字检索 %s 的引用并补充同文件调用点（共 %d 处）：%s%s。引用不等于运行时可达或安全，请核对实际调用与实参。", searched, len(sites), strings.Join(locations, "、"), mixinVueNote)
	return refs, feedback, ""
}

func (r *repositoryEvidenceResolver) uniqueReferenceDeclaration(name, requested string) bool {
	declaring, declared := r.symbolDeclaration(name, requested)
	if !declared {
		return false
	}
	declaration := symbolDeclaration(name)
	classDeclaration := regexp.MustCompile(`\b(?:class|interface|trait|enum)\s+` + regexp.QuoteMeta(name) + `\b`)
	for p := range r.allowed {
		if p == declaring {
			continue
		}
		for _, method := range r.index.methodsByFile[p] {
			if evidenceSymbolMatches(name, method) {
				return false
			}
		}
		if source := r.source(p); source.reason == "" && declaration.MatchString(source.code) {
			// An imported binding references the original declaration; only
			// another callable/class implementation makes this fallback unsafe.
			if functionDeclaration(name, source.code) || classDeclaration.MatchString(source.code) {
				return false
			}
		}
	}
	return true
}

// referenceWindows returns source windows around sites, merging nearby sites
// of one file, and the site locations they cover.
func (r *repositoryEvidenceResolver) referenceWindows(name string, sites []symbolReferenceSite) ([]ai.RepositorySourceReference, []string) {
	var refs []ai.RepositorySourceReference
	var locations []string
	// The caller already bounds discovery to symbolReferenceMaxSites. Pass
	// every discovered interval to the shared 24-reference delivery window so
	// omitted files get exact continuations instead of disappearing silently.
	for i := 0; i < len(sites); i++ {
		site := sites[i]
		lines := strings.Split(r.source(site.path).code, "\n")
		start, end := max(1, site.line-symbolReferenceContext), min(len(lines), site.line+symbolReferenceContext)
		// Merge later sites of the same file that fall inside this window.
		for i+1 < len(sites) && sites[i+1].path == site.path && sites[i+1].line-symbolReferenceContext <= end {
			i++
			end = min(len(lines), sites[i].line+symbolReferenceContext)
		}
		locations = append(locations, fmt.Sprintf("%s:%d", site.path, site.line))
		refs = append(refs, ai.RepositorySourceReference{
			Kind: "symbol_reference_source", Symbol: name, FilePath: site.path, Line: start, EndLine: end, FocusLine: site.line,
			Code:          strings.Join(lines[start-1:end], "\n"),
			Applicability: "literal occurrence of " + name + " found by host text search; inspect whether it is a call, import, mount or JSX use and its arguments; a textual reference does not prove runtime reachability or safety",
		})
	}
	return refs, locations
}

// templateSymbolEvidence answers a request for name inside a selected
// template without paging the whole template: windows around its uses, or a
// statement that the template has none. A function declared in another file
// is searched in its call form: on 2026-10-15 helpers.image requested in
// idurar Quote.pug matched CSS "background-image" and two pages of styles
// were delivered instead of the call sites. answered is false when the name
// is no identifier or is a non-function the template uses; the caller then
// delivers the template as before.
func (r *repositoryEvidenceResolver) templateSymbolEvidence(template, name string) (refs []ai.RepositorySourceReference, feedback string, answered bool) {
	if _, selected := r.allowed[template]; !selected || !evidenceIdentifierSymbol(name) || r.source(template).reason != "" {
		return nil, "", false
	}
	short := name[strings.LastIndexAny(name, ".#")+1:]
	occurrence, searched := symbolOccurrence(short), name
	declaring, declared := r.symbolDeclaration(short, template)
	callForm := declared && declaring != template && functionDeclaration(short, r.source(declaring).code)
	if callForm {
		occurrence, searched = symbolCall(short), short+"("
	}
	sites := r.fileSymbolSites(template, short, occurrence, symbolReferenceMaxSites)
	if len(sites) == 0 {
		return nil, "已逐字检索模板 " + template + "：其中没有 " + searched + "。如需完整模板，请不带 symbol 请求该文件。", true
	}
	if !callForm {
		return nil, "", false
	}
	refs, locations := r.referenceWindows(short, sites)
	return refs, fmt.Sprintf("已逐字检索模板 %s 中 %s 的调用（共 %d 处）：%s；声明位于 %s。只提供调用处源码，不证明实参来源或可达；如需完整模板，请不带 symbol 请求该文件。", template, searched, len(sites), strings.Join(locations, "、"), declaring), true
}
