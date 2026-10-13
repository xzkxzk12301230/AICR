package scan

import (
	"path"
	"sort"
	"strings"
	"unicode"
)

// nearestSelectedPaths lists real selected files whose path tokens match a
// guessed (non-existent) request path or its symbol. It is navigation feedback
// only: nothing is read, substituted or treated as the requested source, and
// the original request stays unresolved until the model asks for a real file.
func (r *repositoryEvidenceResolver) nearestSelectedPaths(requested, symbol string, limit int) []string {
	requested = normalizeRelativePath(requested)
	if requested == "" || requested == "." || limit <= 0 {
		return nil
	}
	requestedDirs := pathDirComponents(requested)
	stem := pathStem(requested)
	stemTokens := pathTokens(stem)
	nameTokens := append(append([]string(nil), stemTokens...), pathTokens(symbol)...)
	var dirTokens []string
	if len(requestedDirs) > 0 {
		dirTokens = pathTokens(requestedDirs[len(requestedDirs)-1])
	}
	dirTokens = append(dirTokens, stemTokens...)

	// A real directory requested as a "file" is answered with its own files.
	directory := ""
	for p := range r.allowed {
		if strings.HasPrefix(p, requested+"/") {
			directory = requested + "/"
			break
		}
	}
	type candidate struct {
		path          string
		score, common int
	}
	var candidates []candidate
	scope := 0
	for p := range r.allowed {
		dirs := pathDirComponents(p)
		common := 0
		for common < len(dirs) && common < len(requestedDirs) && dirs[common] == requestedDirs[common] {
			common++
		}
		score := 0
		candidateStem := pathStem(p)
		if stem != "" && strings.EqualFold(candidateStem, stem) {
			score += 100
		}
		candidateNameTokens := pathTokens(candidateStem)
		for _, token := range nameTokens {
			if tokenListMatches(candidateNameTokens, token) {
				score += 12
			}
		}
		if directory != "" && strings.HasPrefix(p, directory) {
			score += 50
		}
		if score == 0 {
			continue // a shared directory alone does not identify the guessed file
		}
		var candidateDirTokens []string
		for _, dir := range dirs {
			candidateDirTokens = append(candidateDirTokens, pathTokens(dir)...)
		}
		for _, token := range dirTokens {
			if tokenListMatches(candidateDirTokens, token) {
				score += 4
			}
		}
		if common == 0 && len(requestedDirs) > 0 {
			continue // never cross into another repository on a name alone
		}
		scope = max(scope, common)
		candidates = append(candidates, candidate{path: p, score: score + 2*common, common: common})
	}
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].score != candidates[j].score {
			return candidates[i].score > candidates[j].score
		}
		return candidates[i].path < candidates[j].path
	})
	var result []string
	for _, c := range candidates {
		// Stay near the deepest directory that actually exists (backend vs
		// frontend, one service vs another) rather than listing the whole tree.
		if c.common+1 < scope {
			continue
		}
		result = append(result, c.path)
		if len(result) >= limit {
			break
		}
	}
	return result
}

// sourceTreeAbsent reports a requested file whose language has no source at
// all under the deepest directory of the selection that contains the request
// (for example a module uploaded with its JSP and web.xml but without any
// .java files). An invented name in a module that does contain that language
// is not absent; it stays an ordinary outside_scan_selection miss.
func (r *repositoryEvidenceResolver) sourceTreeAbsent(requested string) bool {
	requested = normalizeRelativePath(requested)
	ext := strings.ToLower(path.Ext(requested))
	if requested == "" || ext == "" || strings.Contains(requested, "..") {
		return false
	}
	if _, selected := r.allowed[requested]; selected {
		return false
	}
	for dir := path.Dir(requested); dir != "." && dir != "/" && dir != ""; dir = path.Dir(dir) {
		prefix := dir + "/"
		containsSelection, containsLanguage := false, false
		for p := range r.allowed {
			if strings.HasPrefix(p, prefix) {
				containsSelection = true
				if strings.ToLower(path.Ext(p)) == ext {
					containsLanguage = true
					break
				}
			}
		}
		if containsSelection {
			return !containsLanguage
		}
	}
	return false // no part of the path is in the selection: likely an invented root
}

func pathDirComponents(p string) []string {
	dir := path.Dir(p)
	if dir == "." || dir == "/" || dir == "" {
		return nil
	}
	return strings.Split(dir, "/")
}

func pathStem(p string) string {
	base := path.Base(p)
	if ext := path.Ext(base); ext != "" && ext != base {
		base = strings.TrimSuffix(base, ext)
	}
	return base
}

var pathTokenStopWords = map[string]bool{"index": true, "src": true, "lib": true, "the": true, "js": true, "ts": true, "jsx": true, "tsx": true, "mjs": true, "cjs": true, "vue": true, "php": true, "java": true}

// pathTokens splits identifiers on separators and camelCase/acronym
// boundaries: createCRUDController -> create, crud, controller.
func pathTokens(value string) []string {
	var tokens []string
	var current []rune
	flush := func() {
		if len(current) >= 3 {
			token := strings.ToLower(string(current))
			if !pathTokenStopWords[token] {
				tokens = append(tokens, token)
			}
		}
		current = current[:0]
	}
	runes := []rune(value)
	for i, r := range runes {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			flush()
			continue
		}
		if i > 0 && unicode.IsUpper(r) && len(current) > 0 {
			prev := runes[i-1]
			nextLower := i+1 < len(runes) && unicode.IsLower(runes[i+1])
			if unicode.IsLower(prev) || unicode.IsDigit(prev) || unicode.IsUpper(prev) && nextLower {
				flush()
			}
		}
		current = append(current, r)
	}
	flush()
	return tokens
}

// Equal tokens, or a prefix of at least five letters (middleware/middlewares,
// tenant/tenants). Short fragments such as mode/model never match by prefix.
func tokenListMatches(tokens []string, token string) bool {
	for _, candidate := range tokens {
		if candidate == token {
			return true
		}
		short, long := candidate, token
		if len(short) > len(long) {
			short, long = long, short
		}
		if len(short) >= 5 && strings.HasPrefix(long, short) {
			return true
		}
	}
	return false
}
