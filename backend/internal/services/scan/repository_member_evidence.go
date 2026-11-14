package scan

import (
	"strings"

	"github.com/aicr/platform/internal/services/ai"
)

// Properties and constants are source declarations too. Only inspect direct
// class members in the explicitly selected file; method locals, comments and
// initializer strings cannot satisfy a member request.
func (r *repositoryEvidenceResolver) memberDeclarationEvidence(q ai.EvidenceRequest) []ai.RepositorySourceReference {
	if r == nil || r.index == nil {
		return nil
	}
	if q.Kind != "source" && q.Kind != "policy" && q.Kind != "model_scope" && q.Kind != "binding_allowlist" {
		return nil
	}
	p := normalizeRelativePath(q.FilePath)
	if _, selected := r.allowed[p]; !selected {
		return nil
	}
	s := r.index.sources[p]
	if s == nil || s.language != "java" && s.language != "php" || q.Symbol == "" || q.EndLine > 0 {
		return nil
	}
	symbol := strings.ReplaceAll(strings.TrimSpace(q.Symbol), "::", "#")
	owner, name := "", symbol
	if at := strings.LastIndexAny(symbol, "#."); at >= 0 {
		owner, name = symbol[:at], symbol[at+1:]
	}
	name = strings.TrimPrefix(name, "$")
	if !javaEvidenceIdentifier(name) {
		return nil
	}
	var refs []ai.RepositorySourceReference
	tokens := s.tokens
	lines := strings.Split(s.code, "\n")
	for _, class := range s.classes {
		if owner != "" && owner != class.name && owner != class.qualified {
			continue
		}
		methods := map[int]int{}
		for _, m := range class.methods {
			methods[m.start] = m.end
		}
		start := class.open + 1
		for i := start; i < class.close; i++ {
			if end, method := methods[i]; method {
				i, start = end, end+1
				continue
			}
			if (tokens[i].text == "(" || tokens[i].text == "[" || tokens[i].text == "{") && tokens[i].pair > i {
				end := tokens[i].pair
				if tokens[i].text == "{" && semanticDeclarationAssignment(tokens, start, i) < 0 {
					start = end + 1
				}
				i = end
				continue
			}
			if tokens[i].text != ";" {
				continue
			}
			end := i
			if assignment := semanticDeclarationAssignment(tokens, start, i); assignment >= 0 {
				end = assignment
			}
			member := semanticParseParameter(s, start, end)
			if strings.TrimPrefix(member.Name, "$") == name && (s.language == "java" && member.Type != "" || s.language == "php" && strings.HasPrefix(member.Name, "$")) {
				first, last := tokens[start].line, tokens[i].line
				refs = append(refs, ai.RepositorySourceReference{Kind: "requested_member", FilePath: p, Symbol: class.qualified + "#" + member.Name, Line: first, EndLine: last, Code: strings.Join(lines[first-1:last], "\n"), Applicability: "exact class member declaration; inspect uses, mutations and enforcement independently"})
			}
			start = i + 1
		}
	}
	if len(refs) != 1 {
		return nil // do not choose between same-named members in different classes
	}
	return refs
}

func (r *repositoryEvidenceResolver) unresolvedDeclarationInventory(q ai.EvidenceRequest) ([]ai.RepositorySourceReference, string) {
	p := normalizeRelativePath(q.FilePath)
	s := r.index.sources[p]
	if s == nil || s.language != "java" && s.language != "php" || q.Line > 0 || q.EndLine > 0 {
		return nil, ""
	}
	var names []string
	for _, m := range r.index.methodsByFile[p] {
		if len(names) < 24 {
			names = append(names, m.id)
		}
	}
	if len(names) == 0 {
		return nil, ""
	}
	note := "请求的声明未定位；该文件实际可检索的方法包括：" + strings.Join(names, "、") + "。请沿真实调用选择目标，不能将相似方法视为请求方法的替身或安全证明。"
	if q.Kind != "source" {
		return nil, note // a callee request cannot be satisfied by its caller's file
	}
	lines := strings.Split(s.code, "\n")
	end := len(lines)
	if end > 240 {
		end = 80
	}
	return []ai.RepositorySourceReference{{Kind: "unresolved_symbol_context", FilePath: p, Line: 1, EndLine: end, Code: strings.Join(lines[:end], "\n"), Applicability: "actual file context only; requested declaration remains unresolved; this interval is not whole-file coverage"}},
		note
}
