package scan

import (
	"bytes"
	"context"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type goASTFunctionSummary struct {
	definition codeSagEvent
	paramSinks []codeSagEvent
}

type goASTCallSite struct {
	event   codeSagEvent
	callee  string
	sources []codeSagEvent
}

func augmentCodeSagWithGoAST(rootPath string, graph *codeSagGraph) {
	_ = augmentCodeSagWithGoASTContext(context.Background(), rootPath, graph)
}

func augmentCodeSagWithGoASTContext(ctx context.Context, rootPath string, graph *codeSagGraph) error {
	if graph == nil {
		return nil
	}
	fset := token.NewFileSet()
	summaries := map[string]goASTFunctionSummary{}
	var calls []goASTCallSite
	var astRelations []codeSagRelation

	for _, relativePath := range sortedCodeSagFileKeys(graph.Files) {
		absolutePath := graph.Files[relativePath]
		if err := ctx.Err(); err != nil {
			return err
		}
		if strings.ToLower(filepath.Ext(absolutePath)) != ".go" {
			continue
		}
		source, err := os.ReadFile(absolutePath)
		if err != nil {
			continue
		}
		parsed, err := parser.ParseFile(fset, absolutePath, source, parser.SkipObjectResolution)
		if err != nil {
			continue
		}
		relative := normalizeRelativePath(relativeDisplayPath(rootPath, absolutePath))
		for _, declaration := range parsed.Decls {
			function, ok := declaration.(*ast.FuncDecl)
			if !ok || function.Body == nil || function.Name == nil {
				continue
			}
			events, relations, sites, summary := analyzeGoASTFunction(fset, relative, function)
			graph.Events = append(graph.Events, events...)
			astRelations = append(astRelations, relations...)
			calls = append(calls, sites...)
			summaries[function.Name.Name] = summary
		}
	}

	for _, call := range calls {
		if err := ctx.Err(); err != nil {
			return err
		}
		summary, ok := summaries[call.callee]
		if !ok {
			continue
		}
		astRelations = append(astRelations, codeSagRelation{
			SourceID: call.event.ID, TargetID: summary.definition.ID,
			Type: "ast_calls", Evidence: "Go AST resolved call to function declaration", Confidence: 0.96,
		})
		if len(call.sources) == 0 {
			continue
		}
		for _, source := range call.sources {
			for _, sink := range summary.paramSinks {
				astRelations = append(astRelations, codeSagRelation{
					SourceID: source.ID, TargetID: sink.ID,
					Type:       "interprocedural_taint",
					Evidence:   "Tainted call argument reaches a callee parameter used by a security sink",
					Confidence: 0.88,
				})
			}
		}
	}
	graph.Events = dedupeCodeSagEvents(graph.Events)
	graph.Relations = append(graph.Relations, dedupeCodeSagRelations(astRelations)...)
	return nil
}

func analyzeGoASTFunction(fset *token.FileSet, relative string, function *ast.FuncDecl) ([]codeSagEvent, []codeSagRelation, []goASTCallSite, goASTFunctionSummary) {
	definition := goASTCodeSagEvent(fset, "definition", function.Name.Name, relative, function, nil)
	definition.Metadata["method"] = function.Name.Name
	definition.Metadata["parser"] = "go/ast"

	var events []codeSagEvent
	events = append(events, definition)
	var relations []codeSagRelation
	var calls []goASTCallSite

	sourceByPosition := map[token.Pos]codeSagEvent{}
	ast.Inspect(function.Body, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}
		label := goASTCallName(call.Fun)
		if goASTIsSource(label) {
			event := goASTCodeSagEvent(fset, "source", label, relative, call, []string{"user_input"})
			event.Metadata["function"] = function.Name.Name
			event.Metadata["parser"] = "go/ast"
			sourceByPosition[call.Pos()] = event
			events = append(events, event)
		}
		return true
	})

	tainted := map[string]bool{}
	sourceByVariable := map[string][]codeSagEvent{}
	for iteration := 0; iteration < 6; iteration++ {
		changed := false
		ast.Inspect(function.Body, func(node ast.Node) bool {
			assign, ok := node.(*ast.AssignStmt)
			if !ok {
				return true
			}
			for index, left := range assign.Lhs {
				identifier, ok := left.(*ast.Ident)
				if !ok || index >= len(assign.Rhs) {
					continue
				}
				sources := goASTExpressionSources(assign.Rhs[index], sourceByPosition, sourceByVariable)
				if len(sources) == 0 {
					continue
				}
				if !tainted[identifier.Name] {
					changed = true
				}
				tainted[identifier.Name] = true
				sourceByVariable[identifier.Name] = appendUniqueCodeSagEvents(sourceByVariable[identifier.Name], sources...)
			}
			return true
		})
		if !changed {
			break
		}
	}

	paramTainted := map[string][]codeSagEvent{}
	if function.Type.Params != nil {
		for _, field := range function.Type.Params.List {
			for _, name := range field.Names {
				paramTainted[name.Name] = []codeSagEvent{{ID: "parameter:" + function.Name.Name + ":" + name.Name}}
			}
		}
	}

	var parameterSinks []codeSagEvent
	ast.Inspect(function.Body, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}
		label := goASTCallName(call.Fun)
		risk := goASTSinkRisk(label)
		sources := goASTCallArgumentSources(call, sourceByPosition, sourceByVariable)
		if risk != "" {
			sink := goASTCodeSagEvent(fset, "sink", risk, relative, call, []string{risk})
			sink.Metadata["callee"] = label
			sink.Metadata["function"] = function.Name.Name
			sink.Metadata["parser"] = "go/ast"
			events = append(events, sink)
			for _, source := range sources {
				relations = append(relations, codeSagRelation{
					SourceID: source.ID, TargetID: sink.ID,
					Type: "ast_taint_flow", Evidence: "Go AST def-use propagation reaches sink argument", Confidence: 0.92,
				})
			}
			if len(goASTCallArgumentSources(call, nil, paramTainted)) > 0 {
				parameterSinks = append(parameterSinks, sink)
			}
		}

		callee := goASTSimpleCallee(call.Fun)
		if callee == "" || goASTIsBuiltin(callee) {
			return true
		}
		callEvent := goASTCodeSagEvent(fset, "call", label, relative, call, nil)
		callEvent.Metadata["method"] = callee
		callEvent.Metadata["function"] = function.Name.Name
		callEvent.Metadata["parser"] = "go/ast"
		events = append(events, callEvent)
		relations = append(relations, codeSagRelation{
			SourceID: definition.ID, TargetID: callEvent.ID,
			Type: "ast_contains", Evidence: "Call belongs to parsed Go function body", Confidence: 0.98,
		})
		calls = append(calls, goASTCallSite{event: callEvent, callee: callee, sources: sources})
		return true
	})

	return events, relations, calls, goASTFunctionSummary{definition: definition, paramSinks: dedupeCodeSagEvents(parameterSinks)}
}

func goASTCodeSagEvent(fset *token.FileSet, kind, label, relative string, node ast.Node, risks []string) codeSagEvent {
	start := fset.Position(node.Pos())
	end := fset.Position(node.End())
	var buffer bytes.Buffer
	_ = format.Node(&buffer, fset, node)
	event := codeSagEvent{
		Kind: kind, Label: label, FilePath: relative,
		LineStart: start.Line, LineEnd: end.Line, Code: buffer.String(),
		RiskTypes: risks, Metadata: map[string]string{"parser": "go/ast"}, Confidence: 0.9,
	}
	event.ID = codeSagEventID(kind, relative, start.Line, label)
	return event
}

func goASTExpressionSources(expression ast.Expr, sourceByPosition map[token.Pos]codeSagEvent, sourceByVariable map[string][]codeSagEvent) []codeSagEvent {
	var sources []codeSagEvent
	ast.Inspect(expression, func(node ast.Node) bool {
		switch value := node.(type) {
		case *ast.CallExpr:
			if sourceByPosition != nil {
				if source, ok := sourceByPosition[value.Pos()]; ok {
					sources = appendUniqueCodeSagEvents(sources, source)
				}
			}
		case *ast.Ident:
			sources = appendUniqueCodeSagEvents(sources, sourceByVariable[value.Name]...)
		}
		return true
	})
	return sources
}

func goASTCallArgumentSources(call *ast.CallExpr, sourceByPosition map[token.Pos]codeSagEvent, sourceByVariable map[string][]codeSagEvent) []codeSagEvent {
	var sources []codeSagEvent
	for _, argument := range call.Args {
		sources = appendUniqueCodeSagEvents(sources, goASTExpressionSources(argument, sourceByPosition, sourceByVariable)...)
	}
	return sources
}

func appendUniqueCodeSagEvents(base []codeSagEvent, incoming ...codeSagEvent) []codeSagEvent {
	seen := map[string]bool{}
	for _, event := range base {
		seen[event.ID] = true
	}
	for _, event := range incoming {
		if event.ID == "" || seen[event.ID] {
			continue
		}
		seen[event.ID] = true
		base = append(base, event)
	}
	return base
}

func goASTCallName(expression ast.Expr) string {
	switch value := expression.(type) {
	case *ast.Ident:
		return value.Name
	case *ast.SelectorExpr:
		prefix := goASTCallName(value.X)
		if prefix == "" {
			return value.Sel.Name
		}
		return prefix + "." + value.Sel.Name
	case *ast.ParenExpr:
		return goASTCallName(value.X)
	default:
		return ""
	}
}

func goASTSimpleCallee(expression ast.Expr) string {
	switch value := expression.(type) {
	case *ast.Ident:
		return value.Name
	case *ast.SelectorExpr:
		return value.Sel.Name
	default:
		return ""
	}
}

func goASTIsSource(name string) bool {
	lower := strings.ToLower(name)
	for _, marker := range []string{".query", ".param", ".formvalue", ".postformvalue", ".bind", ".shouldbind", ".decode", ".cookie", ".header", "os.getenv"} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func goASTSinkRisk(name string) string {
	lower := strings.ToLower(name)
	switch {
	case strings.Contains(lower, "exec.command"), strings.Contains(lower, "commandcontext"), strings.Contains(lower, "syscall.exec"):
		return "command_injection"
	case (strings.Contains(lower, "db.") || strings.Contains(lower, "sql.") || strings.Contains(lower, "gorm.")) &&
		(strings.HasSuffix(lower, ".query") || strings.Contains(lower, ".querycontext") || strings.HasSuffix(lower, ".exec") || strings.Contains(lower, ".execcontext") || strings.HasSuffix(lower, ".raw")):
		return "sql_injection"
	case strings.Contains(lower, "http.get"), strings.Contains(lower, "http.post"), strings.HasSuffix(lower, ".do"):
		return "ssrf"
	case strings.Contains(lower, "os.open"), strings.Contains(lower, "os.readfile"), strings.Contains(lower, "os.writefile"), strings.Contains(lower, "filepath.join"):
		return "path_traversal"
	case strings.Contains(lower, "template.html"):
		return "xss"
	default:
		return ""
	}
}

func goASTIsBuiltin(name string) bool {
	switch name {
	case "append", "cap", "close", "complex", "copy", "delete", "imag", "len", "make", "new", "panic", "print", "println", "real", "recover":
		return true
	default:
		return false
	}
}

func dedupeCodeSagRelations(relations []codeSagRelation) []codeSagRelation {
	seen := map[string]bool{}
	var result []codeSagRelation
	for _, relation := range relations {
		key := relation.SourceID + "|" + relation.TargetID + "|" + relation.Type
		if relation.SourceID == "" || relation.TargetID == "" || seen[key] {
			continue
		}
		seen[key] = true
		result = append(result, relation)
	}
	return result
}

func sortCodeSagEvents(events []codeSagEvent) []codeSagEvent {
	result := append([]codeSagEvent(nil), events...)
	sort.SliceStable(result, func(i, j int) bool {
		return codeSagEventOrderKey(result[i]) < codeSagEventOrderKey(result[j])
	})
	return result
}

func codeSagEventOrderKey(event codeSagEvent) string {
	return strings.Join([]string{
		strings.ToLower(normalizeRelativePath(event.FilePath)),
		fmt.Sprintf("%010d", event.LineStart),
		fmt.Sprintf("%010d", event.LineEnd),
		strings.ToLower(event.Kind),
		strings.ToLower(event.Label),
		event.ID,
	}, "\x00")
}

func sortCodeSagRelations(relations []codeSagRelation) []codeSagRelation {
	result := append([]codeSagRelation(nil), relations...)
	sort.SliceStable(result, func(i, j int) bool {
		left := result[i].SourceID + "\x00" + result[i].TargetID + "\x00" + result[i].Type + "\x00" + result[i].Evidence
		right := result[j].SourceID + "\x00" + result[j].TargetID + "\x00" + result[j].Type + "\x00" + result[j].Evidence
		return left < right
	})
	return result
}

func sortedCodeSagFileKeys(values map[string]string) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		left := strings.ToLower(normalizeRelativePath(keys[i]))
		right := strings.ToLower(normalizeRelativePath(keys[j]))
		if left != right {
			return left < right
		}
		return keys[i] < keys[j]
	})
	return keys
}

func sortedCodeSagEventFileKeys(values map[string][]codeSagEvent) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		left := strings.ToLower(normalizeRelativePath(keys[i]))
		right := strings.ToLower(normalizeRelativePath(keys[j]))
		if left != right {
			return left < right
		}
		return keys[i] < keys[j]
	})
	return keys
}

func sortedCodeSagBoolKeys(values map[string]bool) []string {
	keys := make([]string, 0, len(values))
	for key, enabled := range values {
		if enabled {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	return keys
}
