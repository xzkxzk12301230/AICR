package scan

import "strings"

// Preserve codeSagPathMatches semantics for priority only. This is not symbol
// or file resolution. Avoid O(files*candidates) repeated path normalization in
// repositories with thousands of findings.
func newCodeSagFocusMatcher(paths []string) func(string) bool {
	exact, suffixes := map[string]bool{}, map[string]bool{}
	for _, path := range paths {
		p := strings.ToLower(normalizeRelativePath(path))
		exact[p] = true
		for {
			suffixes[p] = true
			i := strings.IndexByte(p, '/')
			if i < 0 {
				break
			}
			p = p[i+1:]
		}
	}
	return func(path string) bool {
		p := strings.ToLower(normalizeRelativePath(path))
		if suffixes[p] {
			return true
		}
		for {
			if exact[p] {
				return true
			}
			i := strings.IndexByte(p, '/')
			if i < 0 {
				return false
			}
			p = p[i+1:]
		}
	}
}
