package sbom

import (
	"fmt"
	"regexp"
	"strings"
)

// Lexical ordering of keys under PostgreSQL's C collation is SemVer ordering.
// The length prefix preserves numeric order without integer overflow.
var versionPattern = regexp.MustCompile(`^v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$`)

func VersionKey(version string) string {
	if len(version) > 255 {
		return ""
	}
	m := versionPattern.FindStringSubmatch(version)
	if m == nil {
		return ""
	}
	var b strings.Builder
	number := func(n string) { fmt.Fprintf(&b, "%03d%s", len(n), n) }
	for _, n := range m[1:4] {
		number(n)
	}
	if m[4] == "" {
		return b.String() + "~"
	}
	for _, part := range strings.Split(m[4], ".") {
		if strings.Trim(part, "0123456789") == "" {
			if len(part) > 1 && part[0] == '0' {
				return ""
			}
			b.WriteByte('0')
			number(part)
		} else {
			b.WriteByte('1')
			b.WriteString(part)
		}
		b.WriteByte('!')
	}
	return b.String()
}

type Bound struct{ Operator, Key string }

func ParseRange(value string) ([]Bound, error) {
	var bounds []Bound
	for _, term := range strings.Split(value, ",") {
		term = strings.TrimSpace(term)
		var bound Bound
		for _, op := range []string{">=", "<=", ">", "<", "="} {
			if rest, ok := strings.CutPrefix(term, op); ok {
				bound = Bound{op, VersionKey(strings.TrimSpace(rest))}
				break
			}
		}
		if bound.Key == "" || len(bounds) >= 8 {
			return nil, fmt.Errorf("invalid semantic version range")
		}
		bounds = append(bounds, bound)
	}
	return bounds, nil
}
