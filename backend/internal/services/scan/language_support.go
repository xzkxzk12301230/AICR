package scan

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"github.com/aicr/platform/internal/services/ai"
)

// languageSupport states what deterministic analysis exists for a language.
// The LLM reads every language; without entry points, security models and
// function boundaries it reads files as unstructured chunks, so recall and the
// chain proof are weaker. The scan says so instead of degrading silently.
// Keep docs/guides/SUPPORT_MATRIX.md in sync.
type languageSupport struct {
	Name               string `json:"name"`
	EntryPoints        bool   `json:"entry_points"`
	SecurityModels     bool   `json:"security_models"`
	FunctionBoundaries bool   `json:"function_boundaries"`
	CallGraph          bool   `json:"call_graph"`
}

func (s languageSupport) level() string {
	switch {
	case s.EntryPoints && s.SecurityModels && s.FunctionBoundaries && s.CallGraph:
		return "full"
	case s.EntryPoints || s.SecurityModels:
		return "partial"
	}
	return "llm_only"
}

var languageSupportMatrix = map[string]languageSupport{
	"java":       {Name: "Java", EntryPoints: true, SecurityModels: true, FunctionBoundaries: true, CallGraph: true},
	"kotlin":     {Name: "Kotlin", EntryPoints: true, SecurityModels: true, FunctionBoundaries: true, CallGraph: true},
	"php":        {Name: "PHP", EntryPoints: true, SecurityModels: true, FunctionBoundaries: true, CallGraph: true},
	"javascript": {Name: "JavaScript/TypeScript", EntryPoints: true, SecurityModels: true, FunctionBoundaries: true, CallGraph: true},
	"python":     {Name: "Python", EntryPoints: true, SecurityModels: true, FunctionBoundaries: true, CallGraph: true},
	"go":         {Name: "Go", EntryPoints: true, SecurityModels: true, FunctionBoundaries: true, CallGraph: true},
	"csharp":     {Name: "C#", EntryPoints: true, SecurityModels: true, FunctionBoundaries: true, CallGraph: true},
	"ruby":       {Name: "Ruby", EntryPoints: true, SecurityModels: true, FunctionBoundaries: true, CallGraph: true},
	"c":          {Name: "C", EntryPoints: true, SecurityModels: true, FunctionBoundaries: true, CallGraph: true},
	"cpp":        {Name: "C++", EntryPoints: true, SecurityModels: true, FunctionBoundaries: true, CallGraph: true},
	"rust":       {Name: "Rust", EntryPoints: true, SecurityModels: true, FunctionBoundaries: true, CallGraph: true},
	"scala":      {Name: "Scala"},
	"swift":      {Name: "Swift"},
}

// Extensions that are source code but have no entry in the matrix at all.
var unsupportedSourceExtensions = map[string]string{
	".m": "Objective-C", ".mm": "Objective-C++", ".dart": "Dart", ".lua": "Lua", ".pl": "Perl", ".pm": "Perl",
	".ex": "Elixir", ".exs": "Elixir", ".erl": "Erlang", ".hs": "Haskell", ".clj": "Clojure", ".groovy": "Groovy",
	".cls": "Apex", ".sol": "Solidity", ".r": "R", ".jl": "Julia", ".fs": "F#", ".vb": "Visual Basic", ".cob": "COBOL", ".abap": "ABAP",
}

const languageCoverageMinFiles = 5

type languageCoverageEntry struct {
	Language string `json:"language"`
	Name     string `json:"name"`
	Files    int    `json:"files"`
	Level    string `json:"level"`
}

// languageCoverage counts production source files per language and returns
// the languages whose analysis is degraded, plus a notice when any of them is
// a meaningful part of the repository.
func languageCoverage(rootPath string, files []string) ([]languageCoverageEntry, string) {
	counts := map[string]int{}
	names := map[string]string{}
	total := 0
	for _, file := range files {
		rel := relativeDisplayPath(rootPath, file)
		if ai.IsNonProductionPath(rel) || isGeneratedOrBundledSourcePath(rel) {
			continue
		}
		language := securityModelLanguage(rel)
		switch language {
		case "", "xml", "template":
			extension := strings.ToLower(filepath.Ext(rel))
			name, ok := unsupportedSourceExtensions[extension]
			if !ok {
				continue
			}
			language = "unsupported:" + strings.TrimPrefix(extension, ".")
			names[language] = name
		}
		counts[language]++
		total++
	}
	var entries []languageCoverageEntry
	for language, count := range counts {
		support, known := languageSupportMatrix[language]
		entry := languageCoverageEntry{Language: language, Files: count, Level: "unsupported", Name: names[language]}
		if known {
			entry.Name, entry.Level = support.Name, support.level()
		}
		entries = append(entries, entry)
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Files != entries[j].Files {
			return entries[i].Files > entries[j].Files
		}
		return entries[i].Language < entries[j].Language
	})
	var degraded []string
	for _, entry := range entries {
		if entry.Level == "full" || entry.Files < languageCoverageMinFiles {
			continue
		}
		label := map[string]string{"partial": "部分支持", "llm_only": "无入口识别与安全模型，仅由模型通读", "unsupported": "不在支持矩阵内，仅由模型通读"}[entry.Level]
		degraded = append(degraded, fmt.Sprintf("%s %d 个文件（%s）", entry.Name, entry.Files, label))
	}
	if len(degraded) == 0 {
		return entries, ""
	}
	return entries, "以下语言的确定性分析受限，检出率可能低于完整支持的语言：" + strings.Join(degraded, "；") + "。详见 docs/guides/SUPPORT_MATRIX.md。"
}
