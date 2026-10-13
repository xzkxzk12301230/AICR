package scan

import (
	"encoding/json"
	"fmt"
	"os"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
	"gorm.io/gorm"
)

// Entry slices change the audit unit from "a token-sized file chunk" to "one
// externally reachable entry point with its call closure": the handler, the
// functions it calls (depth 2) and the data-access code they reach, packed
// into one Scanner input. Cross-layer SQL injection and authorization flaws
// are only visible when the handler and the repository method are read
// together; file chunks never put them side by side.
const (
	entrySliceVersion       = "entry-slices-v1"
	entrySliceHeader        = "Entry slice:"
	defaultEntrySliceBudget = 8 << 20
	maxEntrySliceBytes      = 24 << 10
	maxEntrySlices          = 2000
	maxEntrySliceDepth      = 2
	maxEntrySliceFunctions  = 10
)

type scanEntryPoint struct {
	ID        string `json:"id"`
	Kind      string `json:"kind"` // http | mq | scheduled | rpc
	Framework string `json:"framework"`
	Route     string `json:"route,omitempty"`
	File      string `json:"file"`
	Line      int    `json:"line"`
	Handler   string `json:"handler,omitempty"`
}

type entrySliceFunction struct {
	file             string
	name             string
	start, end, line int
	code             string
}

type entrySliceReport struct {
	Version          string         `json:"version"`
	Entries          int            `json:"entries"`
	Sliced           int            `json:"sliced"`
	SkippedBudget    int            `json:"skipped_budget"`
	Unresolved       int            `json:"unresolved_handlers"`
	ReachableFiles   int            `json:"reachable_files"`
	ReachableFuncs   int            `json:"reachable_functions"`
	ByKind           map[string]int `json:"by_kind"`
	ByFramework      map[string]int `json:"by_framework"`
	SliceFingerprint []string       `json:"-"`
	EntryIDs         []string       `json:"-"`
}

type entryPattern struct {
	languages []string
	framework string
	kind      string
	re        *regexp.Regexp
	route     int // capture group with the route, 0 = none
	handler   int // capture group naming a handler reference, 0 = next declaration
	inline    bool
	// Optional narrowing: the file must contain fileRequires, its path must
	// contain one of paths, and its extension must be one of extensions.
	fileRequires *regexp.Regexp
	paths        []string
	extensions   []string
	// stop ends matching for the rest of the file (Ruby "private").
	stop *regexp.Regexp
	// oncePerFile records only the first match (file-level entry points).
	oncePerFile bool
}

var entryPatterns = []entryPattern{
	{languages: []string{"java", "kotlin"}, framework: "spring", kind: "http", re: regexp.MustCompile(`@(?:Get|Post|Put|Delete|Patch|Request)Mapping\b(?:\s*\(\s*(?:value\s*=\s*|path\s*=\s*)?\{?\s*"([^"]*)")?`), route: 1},
	{languages: []string{"java", "kotlin"}, framework: "jax-rs", kind: "http", re: regexp.MustCompile(`@(?:GET|POST|PUT|DELETE|PATCH)\b`)},
	{languages: []string{"java", "kotlin"}, framework: "servlet", kind: "http", re: regexp.MustCompile(`\b(?:protected|public)\s+void\s+do(?:Get|Post|Put|Delete)\s*\(`), inline: true},
	{languages: []string{"java", "kotlin"}, framework: "mq", kind: "mq", re: regexp.MustCompile(`@(?:KafkaListener|RabbitListener|JmsListener|SqsListener|StreamListener|RocketMQMessageListener)\b`)},
	{languages: []string{"java", "kotlin"}, framework: "scheduler", kind: "scheduled", re: regexp.MustCompile(`@Scheduled\b`)},
	// Spring WebFlux functional routes: route(GET("/x"), handler::find) and
	// RouterFunctions.route().GET("/x", handler::find).
	{languages: []string{"java", "kotlin"}, framework: "webflux", kind: "http", re: regexp.MustCompile(`\b(?:GET|POST|PUT|DELETE|PATCH)\s*\(\s*"([^"]+)"[^;]*?(\w+::\w+)`), route: 1, handler: 2},
	// gRPC service implementations (generated *ImplBase subclasses).
	{languages: []string{"java", "kotlin"}, framework: "grpc", kind: "rpc", re: regexp.MustCompile(`\bpublic\s+void\s+\w+\s*\([^)]*StreamObserver<`), inline: true},
	// Dubbo providers: every public method of an exported service class.
	{languages: []string{"java"}, framework: "dubbo", kind: "rpc", re: regexp.MustCompile(`^\s*public\s+(?:[\w<>\[\], ?.]+)\s+(\w+)\s*\(`), inline: true,
		fileRequires: regexp.MustCompile(`@(?:DubboService|org\.apache\.dubbo\.config\.annotation\.Service|com\.alibaba\.dubbo\.config\.annotation\.Service)\b`)},
	// Struts 1/2 actions.
	{languages: []string{"java"}, framework: "struts", kind: "http", re: regexp.MustCompile(`\bpublic\s+(?:String|ActionForward)\s+(?:execute|\w+)\s*\(`), inline: true,
		fileRequires: regexp.MustCompile(`\bextends\s+(?:ActionSupport|Action|DispatchAction)\b|@Action\s*\(`)},
	// A JSP page that reads request input is itself the entry point.
	{languages: []string{"java"}, framework: "jsp", kind: "http", re: regexp.MustCompile(`\brequest\.(?:getParameter|getHeader|getQueryString|getCookies)\s*\(`), inline: true, extensions: []string{".jsp", ".jspx"}, oncePerFile: true},
	{languages: []string{"javascript"}, framework: "express", kind: "http", re: regexp.MustCompile(`\b(?:app|router|route|api|server|fastify|instance|routes)\.(get|post|put|delete|patch|all)\s*\(\s*['"` + "`" + `]([^'"` + "`" + `]+)['"` + "`" + `]\s*,(.*)`), route: 2, handler: 3},
	{languages: []string{"javascript"}, framework: "nestjs", kind: "http", re: regexp.MustCompile(`@(?:Get|Post|Put|Delete|Patch|All)\s*\(\s*(?:['"]([^'"]*)['"])?`), route: 1},
	{languages: []string{"javascript"}, framework: "nextjs", kind: "http", re: regexp.MustCompile(`^\s*export\s+(?:async\s+)?function\s+(GET|POST|PUT|DELETE|PATCH)\s*\(`), inline: true},
	{languages: []string{"python"}, framework: "flask/fastapi", kind: "http", re: regexp.MustCompile(`^\s*@\w+\.(?:route|get|post|put|delete|patch|api_route)\s*\(\s*['"]([^'"]+)['"]`), route: 1},
	// Django URLconf: path('users/<id>/', views.detail) resolves the view.
	{languages: []string{"python"}, framework: "django", kind: "http", re: regexp.MustCompile(`\b(?:path|re_path|url)\s*\(\s*r?['"]([^'"]*)['"]\s*,\s*([A-Za-z_][\w.]*)\s*[,)]`), route: 1, handler: 2},
	// Django class-based views and DRF APIView/ViewSet handlers.
	{languages: []string{"python"}, framework: "django", kind: "http", re: regexp.MustCompile(`^\s+def\s+(get|post|put|patch|delete|list|create|retrieve|update|partial_update|destroy)\s*\(\s*self\s*,\s*request\b`), inline: true,
		fileRequires: regexp.MustCompile(`\b(?:APIView|ViewSet|ModelViewSet|GenericAPIView|GenericViewSet|View|TemplateView|FormView)\b`)},
	{languages: []string{"python"}, framework: "django", kind: "http", re: regexp.MustCompile(`^\s*@action\s*\(`)},
	{languages: []string{"python"}, framework: "celery", kind: "mq", re: regexp.MustCompile(`^\s*@(?:shared_task|\w+\.task)\b`)},
	{languages: []string{"python"}, framework: "grpc", kind: "rpc", re: regexp.MustCompile(`^\s+def\s+[A-Z]\w*\s*\(\s*self\s*,\s*request\s*,\s*context\s*\)`), inline: true},
	{languages: []string{"go"}, framework: "go-http", kind: "http", re: regexp.MustCompile(`\.(GET|POST|PUT|DELETE|PATCH|Get|Post|Put|Delete|Patch|Any|Handle|HandleFunc)\s*\(\s*"([^"]+)"\s*,\s*([A-Za-z_][\w.]*)`), route: 2, handler: 3},
	{languages: []string{"go"}, framework: "grpc", kind: "rpc", re: regexp.MustCompile(`^func\s+\([^)]*\)\s+[A-Z]\w*\s*\(\s*\w+\s+context\.Context\s*,\s*\w+\s+\*\w+\.\w+(?:Request|Req)\b`), inline: true},
	// ASP.NET Core: attribute routes, minimal APIs and MVC action methods.
	{languages: []string{"csharp"}, framework: "aspnet", kind: "http", re: regexp.MustCompile(`\[\s*Http(?:Get|Post|Put|Delete|Patch)\s*(?:\(\s*"([^"]*)")?`), route: 1},
	{languages: []string{"csharp"}, framework: "aspnet", kind: "http", re: regexp.MustCompile(`\b\w+\.Map(?:Get|Post|Put|Delete|Patch|Methods)\s*\(\s*"([^"]+)"\s*,(.*)`), route: 1, handler: 2},
	{languages: []string{"csharp"}, framework: "aspnet", kind: "http", re: regexp.MustCompile(`^\s*public\s+(?:async\s+)?(?:virtual\s+)?(?:Task<)?(?:IActionResult|ActionResult(?:<[^>]+>)?|JsonResult|ViewResult|IResult)>?\s+\w+\s*\(`), inline: true},
	// Rails controllers: public actions until private/protected.
	{languages: []string{"ruby"}, framework: "rails", kind: "http", re: regexp.MustCompile(`^\s*def\s+([a-z_]\w*[!?]?)\s*(?:\(|$)`), inline: true,
		paths: []string{"app/controllers/"}, stop: regexp.MustCompile(`^\s*(?:private|protected)\s*$`)},
	{languages: []string{"ruby"}, framework: "sinatra", kind: "http", re: regexp.MustCompile(`^\s*(?:get|post|put|patch|delete)\s+['"]([^'"]+)['"]\s+do\b`), route: 1, inline: true},
	// PHP: Symfony routes and plain scripts reading superglobals.
	{languages: []string{"php"}, framework: "symfony", kind: "http", re: regexp.MustCompile(`(?:#\[Route\s*\(|@Route\s*\()\s*['"]([^'"]*)['"]`), route: 1},
	{languages: []string{"php"}, framework: "php", kind: "http", re: regexp.MustCompile(`\$_(?:GET|POST|REQUEST|COOKIE|FILES)\s*\[`), inline: true, oncePerFile: true},
	// Rust: actix/rocket attributes and axum routers.
	{languages: []string{"rust"}, framework: "actix/rocket", kind: "http", re: regexp.MustCompile(`#\[(?:get|post|put|delete|patch)\s*\(\s*"([^"]+)"`), route: 1},
	{languages: []string{"rust"}, framework: "axum", kind: "http", re: regexp.MustCompile(`\.route\s*\(\s*"([^"]+)"\s*,\s*(?:get|post|put|delete|patch)\s*\(\s*([A-Za-z_][\w:]*)`), route: 1, handler: 2},
	// C/C++: process entry points.
	{languages: []string{"c", "cpp"}, framework: "process", kind: "process", re: regexp.MustCompile(`^\s*(?:int|void)\s+main\s*\(`), inline: true},
}

var (
	nextDeclarationPattern  = regexp.MustCompile(`^\s*(?:(?:public|protected|private|static|final|async|override|suspend|abstract|synchronized)\s+)*(?:def\s+\w+|function\s+\w+|fun\s+\w+|[\w<>\[\], ?.]+\s+\w+\s*\(|async\s+\w+\s*\(|\w+\s*\([^)]*\)\s*[:{])`)
	handlerReferencePattern = regexp.MustCompile(`([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)\s*\)?\s*;?\s*$`)
	jsDefinitionPatterns    = []*regexp.Regexp{
		regexp.MustCompile(`^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)\s*\(`),
		regexp.MustCompile(`^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?(?:function\b|\([^)]*\)\s*=>|[A-Za-z_$][\w$]*\s*=>)`),
		regexp.MustCompile(`^\s*(?:exports|module\.exports)\.([A-Za-z_$][\w$]*)\s*=`),
		regexp.MustCompile(`^\s*(?:public\s+|private\s+|protected\s+|static\s+)*(?:async\s+)?([A-Za-z_$][\w$]*)\s*\([^)]*\)\s*(?::\s*[^{]+)?\{\s*$`),
	}
	pythonDefinitionPattern = regexp.MustCompile(`^\s*(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(`)
	goDefinitionPattern     = regexp.MustCompile(`^func\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)\s*\(`)
	csharpDefinitionPattern = regexp.MustCompile(`^\s*(?:(?:public|private|protected|internal|static|async|virtual|override|sealed|partial)\s+)+[\w<>\[\],.?]+\s+([A-Za-z_]\w*)\s*\(`)
	rubyDefinitionPattern   = regexp.MustCompile(`^\s*def\s+(?:self\.)?([a-z_]\w*[!?]?)`)
	rustDefinitionPattern   = regexp.MustCompile(`^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?fn\s+([a-z_]\w*)`)
	cDefinitionPattern      = regexp.MustCompile(`^(?:static\s+|inline\s+|extern\s+)*[A-Za-z_][\w\s\*:<>]*?[\s\*&]([A-Za-z_]\w*)\s*\([^;]*$`)
)

type entrySliceBuilder struct {
	root     string
	files    []string
	semantic *repositorySemanticIndex
	lines    map[string][]string
	defs     map[string][]prefetchCallSite // name -> definitions (non Java/PHP)
}

func newEntrySliceBuilder(root string, files []string, semantic *repositorySemanticIndex) *entrySliceBuilder {
	return &entrySliceBuilder{root: root, files: files, semantic: semantic, lines: map[string][]string{}}
}

func (b *entrySliceBuilder) fileLines(rel string) []string {
	if cached, ok := b.lines[rel]; ok {
		return cached
	}
	file, ok := resolveFindingPath(b.root, rel)
	var lines []string
	if ok {
		if raw, reason := readAuditableSource(file); reason == "" && len(raw) <= 2<<20 {
			lines = strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
		}
	}
	b.lines[rel] = lines
	return lines
}

func (b *entrySliceBuilder) relFiles() []string {
	result := make([]string, 0, len(b.files))
	for _, file := range b.files {
		rel := normalizeRelativePath(relativeDisplayPath(b.root, file))
		if ai.IsNonProductionPath(rel) || isGeneratedOrBundledSourcePath(rel) {
			continue
		}
		result = append(result, rel)
	}
	sort.Strings(result)
	return result
}

// enumerate finds entry points; Spring and Laravel routes come from the
// semantic index, the rest from per-framework registration patterns.
func (b *entrySliceBuilder) enumerate() []scanEntryPoint {
	var entries []scanEntryPoint
	seen := map[string]bool{}
	add := func(entry scanEntryPoint) {
		key := fmt.Sprintf("%s:%d", entry.File, entry.Line)
		if seen[key] || entry.File == "" || entry.Line < 1 {
			return
		}
		seen[key] = true
		entry.ID = fmt.Sprintf("%s|%s|%s:%d", entry.Kind, entry.Framework, entry.File, entry.Line)
		entries = append(entries, entry)
	}
	if b.semantic != nil {
		for _, binding := range b.semantic.bindings {
			if binding.kind != "spring_route" && binding.kind != "laravel_route" {
				continue
			}
			for _, id := range binding.targets {
				if method := b.semantic.methods[id]; method != nil {
					framework := "spring"
					if binding.kind == "laravel_route" {
						framework = "laravel"
					}
					add(scanEntryPoint{Kind: "http", Framework: framework, Route: firstLine(binding.code), File: method.class.source.path, Line: method.line, Handler: method.name})
				}
			}
		}
	}
	for _, rel := range b.relFiles() {
		language := securityModelLanguage(rel)
		if language == "" || language == "xml" || language == "template" {
			continue
		}
		lower := strings.ToLower(rel)
		nextAPIRoute := strings.Contains(lower, "pages/api/") || strings.HasSuffix(lower, "/route.ts") || strings.HasSuffix(lower, "/route.js")
		lines := b.fileLines(rel)
		applicable := make([]bool, len(entryPatterns))
		var content string
		for i, pattern := range entryPatterns {
			if !securityModelLanguageMatches(pattern.languages, language) || (pattern.framework == "nextjs" && !nextAPIRoute) || !entryPatternFileMatches(pattern, lower) {
				continue
			}
			if pattern.fileRequires != nil {
				if content == "" {
					content = strings.Join(lines, "\n")
				}
				if !pattern.fileRequires.MatchString(content) {
					continue
				}
			}
			applicable[i] = true
		}
		for number, line := range lines {
			for i, pattern := range entryPatterns {
				if !applicable[i] {
					continue
				}
				if pattern.stop != nil && pattern.stop.MatchString(line) {
					applicable[i] = false
					continue
				}
				match := pattern.re.FindStringSubmatch(line)
				if match == nil {
					continue
				}
				if pattern.oncePerFile {
					applicable[i] = false
				}
				entry := scanEntryPoint{Kind: pattern.kind, Framework: pattern.framework, File: rel}
				if pattern.route > 0 && pattern.route < len(match) {
					entry.Route = match[pattern.route]
				}
				switch {
				case pattern.inline:
					entry.Line = number + 1
				case pattern.handler > 0 && pattern.handler < len(match):
					reference := strings.TrimSpace(match[pattern.handler])
					if strings.Contains(reference, "=>") || strings.Contains(reference, "function") {
						entry.Line = number + 1 // inline handler starts on the registration line
						break
					}
					if strings.Contains(reference, "::") {
						reference = strings.ReplaceAll(reference, "::", ".")
					}
					if ref := handlerReferencePattern.FindStringSubmatch(reference); ref != nil {
						entry.Handler = ref[1]
					}
					entry.Line = number + 1
					if pattern.framework == "webflux" {
						b.resolveSemanticHandler(&entry)
					}
				default:
					for next := number + 1; next < len(lines) && next <= number+6; next++ {
						trimmed := strings.TrimSpace(lines[next])
						if trimmed == "" || strings.HasPrefix(trimmed, "@") {
							continue
						}
						if nextDeclarationPattern.MatchString(lines[next]) {
							entry.Line = next + 1
						}
						break
					}
				}
				if entry.Line > 0 {
					add(entry)
				}
				break
			}
		}
	}
	if len(entries) > maxEntrySlices {
		entries = entries[:maxEntrySlices]
	}
	return entries
}

func entryPatternFileMatches(pattern entryPattern, lowerPath string) bool {
	if len(pattern.extensions) > 0 {
		matched := false
		for _, extension := range pattern.extensions {
			if strings.HasSuffix(lowerPath, extension) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	if len(pattern.paths) == 0 {
		return true
	}
	for _, fragment := range pattern.paths {
		if strings.Contains("/"+lowerPath, "/"+fragment) {
			return true
		}
	}
	return false
}

// resolveSemanticHandler moves a functional-route entry to the handler method
// when exactly one method of that name exists.
func (b *entrySliceBuilder) resolveSemanticHandler(entry *scanEntryPoint) {
	if b.semantic == nil || entry.Handler == "" {
		return
	}
	name := entry.Handler[strings.LastIndex(entry.Handler, ".")+1:]
	if methods := b.semantic.methodsByName[name]; len(methods) == 1 {
		entry.File, entry.Line = methods[0].class.source.path, methods[0].line
	}
}

func firstLine(value string) string {
	value = strings.TrimSpace(value)
	if index := strings.IndexByte(value, '\n'); index >= 0 {
		value = value[:index]
	}
	return truncateSinkEvidence(value)
}

func (b *entrySliceBuilder) buildDefinitions() {
	b.defs = map[string][]prefetchCallSite{}
	for _, rel := range b.relFiles() {
		language := securityModelLanguage(rel)
		switch language {
		case "javascript", "python", "go", "csharp", "ruby", "rust", "c", "cpp":
		default:
			continue
		}
		for number, line := range b.fileLines(rel) {
			var name string
			switch language {
			case "javascript":
				for _, pattern := range jsDefinitionPatterns {
					if match := pattern.FindStringSubmatch(line); match != nil {
						name = match[1]
						break
					}
				}
			case "python":
				if match := pythonDefinitionPattern.FindStringSubmatch(line); match != nil {
					name = match[1]
				}
			case "go":
				if match := goDefinitionPattern.FindStringSubmatch(line); match != nil {
					name = match[1]
				}
			case "csharp":
				if match := csharpDefinitionPattern.FindStringSubmatch(line); match != nil {
					name = match[1]
				}
			case "ruby":
				if match := rubyDefinitionPattern.FindStringSubmatch(line); match != nil {
					name = match[1]
				}
			case "rust":
				if match := rustDefinitionPattern.FindStringSubmatch(line); match != nil {
					name = match[1]
				}
			case "c", "cpp":
				if match := cDefinitionPattern.FindStringSubmatch(line); match != nil && !strings.HasPrefix(strings.TrimSpace(line), "return") {
					name = match[1]
				}
			}
			if name == "" || prefetchKeyword(name) {
				continue
			}
			if defs := b.defs[name]; len(defs) < 8 {
				b.defs[name] = append(defs, prefetchCallSite{path: rel, line: number + 1})
			}
		}
	}
}

func (b *entrySliceBuilder) functionAt(rel string, line int) (entrySliceFunction, bool) {
	lines := b.fileLines(rel)
	if line < 1 || line > len(lines) {
		return entrySliceFunction{}, false
	}
	source := extractCompleteFunctionSource(rel, strings.Join(lines, "\n"), 1, line, true)
	if source.Status != "complete" || source.StartLine < 1 {
		// Inline handlers (registration-line closures): bounded window.
		end := min(len(lines), line+40)
		return entrySliceFunction{file: rel, start: line, end: end, line: line, code: strings.Join(lines[line-1:end], "\n")}, true
	}
	end := source.EndLine
	if end < source.StartLine {
		end = source.StartLine + strings.Count(source.Code, "\n")
	}
	return entrySliceFunction{file: rel, name: source.Name, start: source.StartLine, end: end, line: line, code: source.Code}, true
}

// closure returns the handler and the functions it reaches (depth 2).
func (b *entrySliceBuilder) closure(entry scanEntryPoint) []entrySliceFunction {
	var functions []entrySliceFunction
	seen := map[string]bool{}
	push := func(fn entrySliceFunction) bool {
		key := fmt.Sprintf("%s:%d", fn.file, fn.start)
		if seen[key] || len(functions) >= maxEntrySliceFunctions {
			return false
		}
		seen[key] = true
		functions = append(functions, fn)
		return true
	}
	language := securityModelLanguage(entry.File)
	if b.semantic != nil && (language == "java" || language == "kotlin" || language == "php") {
		if method := b.semantic.methodAt(entry.File, entry.Line); method != nil {
			type work struct {
				method *semanticMethod
				depth  int
			}
			queue := []work{{method, 0}}
			for len(queue) > 0 {
				current := queue[0]
				queue = queue[1:]
				m := current.method
				if !push(entrySliceFunction{file: m.class.source.path, name: m.name, start: m.line, end: m.endLine, line: m.line, code: semanticMethodSource(m)}) {
					continue
				}
				if current.depth >= maxEntrySliceDepth {
					continue
				}
				for _, call := range m.calls {
					if len(call.targets) == 1 {
						queue = append(queue, work{call.targets[0], current.depth + 1})
					}
				}
			}
			return functions
		}
	}
	start := entry.Line
	if entry.Handler != "" {
		if fn, ok := b.resolveByName(entry.Handler, entry.File); ok {
			start = 0
			push(fn)
		}
	}
	if start > 0 {
		fn, ok := b.functionAt(entry.File, start)
		if !ok {
			return nil
		}
		push(fn)
	}
	if b.defs == nil {
		b.buildDefinitions()
	}
	frontier := append([]entrySliceFunction(nil), functions...)
	for depth := 0; depth < maxEntrySliceDepth && len(frontier) > 0; depth++ {
		var next []entrySliceFunction
		for _, fn := range frontier {
			for _, match := range prefetchCallPattern.FindAllStringSubmatch(sinkCodeMask(fn.code), -1) {
				name := match[1]
				if len(name) < 3 || prefetchKeyword(name) || name == fn.name {
					continue
				}
				if callee, ok := b.resolveByName(name, fn.file); ok && push(callee) {
					next = append(next, callee)
				}
			}
		}
		frontier = next
	}
	return functions
}

// resolveByName prefers a definition in the caller's directory, then a unique
// definition anywhere; ambiguous names are not guessed.
func (b *entrySliceBuilder) resolveByName(reference, fromFile string) (entrySliceFunction, bool) {
	if b.defs == nil {
		b.buildDefinitions()
	}
	name := reference[strings.LastIndex(reference, ".")+1:]
	defs := b.defs[name]
	if len(defs) == 0 {
		return entrySliceFunction{}, false
	}
	pick := -1
	dir := path.Dir(fromFile)
	for i, def := range defs {
		if path.Dir(def.path) == dir {
			pick = i
			break
		}
	}
	if pick < 0 && len(defs) == 1 {
		pick = 0
	}
	if pick < 0 {
		return entrySliceFunction{}, false
	}
	return b.functionAt(defs[pick].path, defs[pick].line)
}

func renderEntrySlice(entry scanEntryPoint, functions []entrySliceFunction, defenseHints string) string {
	var builder strings.Builder
	route := firstNonEmpty(entry.Route, entry.Handler, "-")
	fmt.Fprintf(&builder, "%s [%s/%s] %s — handler at %s:%d\n", entrySliceHeader, entry.Kind, entry.Framework, route, entry.File, entry.Line)
	builder.WriteString("Audit this externally reachable path end to end (entry → callees → data access / dangerous operations). Report each vulnerability at its exact original file and line shown below.\n")
	if defenseHints != "" {
		builder.WriteString("Project-wide defenses to check for applicability (located facts, not proof):\n" + defenseHints + "\n")
	}
	for _, fn := range functions {
		fmt.Fprintf(&builder, "Source: %s (lines %d-%d)\n```%s\n", fn.file, fn.start, fn.end, languageFenceForFile(fn.file))
		// Each line carries its own file:line so a split or batched slice can
		// never attribute a statement to the wrong file.
		for offset, line := range strings.Split(fn.code, "\n") {
			fmt.Fprintf(&builder, "Line %s:%d | %s\n", fn.file, fn.start+offset, line)
		}
		builder.WriteString("```\n")
	}
	return strings.TrimRight(builder.String(), "\n")
}

func entrySliceBudget() int {
	if value, err := strconv.Atoi(strings.TrimSpace(os.Getenv("AI_AGENT_ENTRY_SLICE_BUDGET_MB"))); err == nil && value >= 0 {
		return value << 20
	}
	return defaultEntrySliceBudget
}

// buildEntrySlices enumerates entries and packs one Scanner input per entry
// within the slice budget. It also returns the files reachable from entries
// for source-budget prioritization.
func buildEntrySlices(root string, files []string, semantic *repositorySemanticIndex, profile ai.DefenseProfile) ([]string, map[string]bool, entrySliceReport) {
	builder := newEntrySliceBuilder(root, files, semantic)
	entries := builder.enumerate()
	report := entrySliceReport{Version: entrySliceVersion, Entries: len(entries), ByKind: map[string]int{}, ByFramework: map[string]int{}}
	reachable := map[string]bool{}
	budget := entrySliceBudget()
	used := 0
	defenseHints := profile.Render([]string{"authorization", "authentication", "object_authorization", "xss", "csrf"}, 6)
	var inputs []string
	functionKeys := map[string]bool{}
	for _, entry := range entries {
		report.ByKind[entry.Kind]++
		report.ByFramework[entry.Framework]++
		functions := builder.closure(entry)
		if len(functions) == 0 {
			report.Unresolved++
			continue
		}
		slice := renderEntrySlice(entry, functions, defenseHints)
		if len(slice) > maxEntrySliceBytes {
			slice = slice[:maxEntrySliceBytes] + "\n… (slice truncated; remaining functions are covered by file chunks)"
		}
		if used+len(slice) > budget {
			report.SkippedBudget++
			continue
		}
		used += len(slice)
		inputs = append(inputs, slice)
		report.Sliced++
		report.EntryIDs = append(report.EntryIDs, entry.ID)
		report.SliceFingerprint = append(report.SliceFingerprint, ai.ScannerInputFingerprint(slice))
		for _, fn := range functions {
			reachable[normalizedAIAgentPath(fn.file)] = true
			functionKeys[fmt.Sprintf("%s:%d", fn.file, fn.start)] = true
		}
	}
	report.ReachableFiles = len(reachable)
	report.ReachableFuncs = len(functionKeys)
	return inputs, reachable, report
}

func isEntrySliceInput(input string) bool {
	return strings.HasPrefix(input, entrySliceHeader)
}

// prioritizeReachableSourceFiles orders files: existing candidate-driven
// priority first, then entry-reachable business code, then everything else
// (SQL dumps/docs are already pushed last by aiAgentSourceFilePriority).
// Under the aggregate source budget unreachable files are dropped first.
func prioritizeReachableSourceFiles(rootPath string, ordered []string, reachable map[string]bool) []string {
	if len(reachable) == 0 {
		return ordered
	}
	result := append([]string(nil), ordered...)
	sort.SliceStable(result, func(i, j int) bool {
		left := reachable[normalizedAIAgentPath(relativeDisplayPath(rootPath, result[i]))]
		right := reachable[normalizedAIAgentPath(relativeDisplayPath(rootPath, result[j]))]
		return left && !right
	})
	return result
}

func scanEntrySlicesEnabled(task *models.ScanTask) bool {
	if task == nil {
		return true
	}
	config := map[string]interface{}{}
	_ = json.Unmarshal([]byte(firstNonEmpty(task.Config, "{}")), &config)
	if enabled, ok := config["entry_slices"].(bool); ok {
		return enabled
	}
	return true
}

// recordEntryCoverage measures coverage by entry points: entries whose slice
// the Scanner completed, not files touched.
func recordEntryCoverage(db *gorm.DB, task *models.ScanTask, report entrySliceReport) {
	if task == nil || report.Entries == 0 {
		return
	}
	completed, _ := restoreScannerBatchCheckpoints(db, task.ID)
	audited := 0
	for _, fingerprint := range report.SliceFingerprint {
		if completed[fingerprint] {
			audited++
		}
	}
	percent := float64(audited) * 100 / float64(report.Entries)
	recordAgentCheckpoint(db, task.ID, "entry_coverage", "Entry Coverage", "analysis", audited, map[string]interface{}{
		"version": entrySliceVersion, "entries": report.Entries, "sliced": report.Sliced, "audited": audited,
		"skipped_budget": report.SkippedBudget, "unresolved_handlers": report.Unresolved,
		"reachable_files": report.ReachableFiles, "reachable_functions": report.ReachableFuncs,
		"coverage_percent": percent, "by_kind": report.ByKind, "by_framework": report.ByFramework,
	})
	if audited < report.Entries {
		recordScanNotice(db, task, fmt.Sprintf("入口覆盖率 %.1f%%：%d/%d 个入口完成了切片审计；其余入口仅经过文件分片审计或未完成。", percent, audited, report.Entries))
	}
}
