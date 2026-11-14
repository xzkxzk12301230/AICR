package scan

import (
	"strings"

	"github.com/aicr/platform/internal/services/ai"
)

// Preserve unresolved registration evidence across both initial context and
// subsequent lookup. Line-scoped framework gaps belong to their actual route
// or group span; a sibling route must not contaminate this candidate.
func (x *repositorySemanticIndex) thinkPHPReferenceGaps(ref ai.RepositorySourceReference) []string {
	if !strings.HasPrefix(ref.Kind, "thinkphp_") {
		return nil
	}
	s := x.sources[normalizeRelativePath(ref.FilePath)]
	if s == nil {
		return nil
	}
	var gaps []string
	for _, gap := range s.parseGaps {
		if strings.HasPrefix(gap, "thinkphp_") {
			if !thinkPHPGapInRange(gap, ref.Line, ref.EndLine) {
				continue
			}
			code, detail, _ := strings.Cut(gap, ":")
			gaps = appendUniqueString(gaps, code+":"+s.path+":"+detail)
		} else {
			gaps = appendUniqueString(gaps, "thinkphp_source_parse_gap:"+s.path+":"+gap)
		}
	}
	return gaps
}
