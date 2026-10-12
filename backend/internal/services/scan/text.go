package scan

import "strings"

// truncateUTF8Text normalizes arbitrary scanner/source text to valid UTF-8
// before truncating it by Unicode code points. Go permits invalid UTF-8 in a
// string, while PostgreSQL UTF8 databases reject it. In particular, slicing a
// multibyte character by byte and appending "..." produced the 0xe8/0xe9
// write failures seen in production scans.
func truncateUTF8Text(value string, maxRunes int, suffix string) string {
	value = strings.ToValidUTF8(value, "\uFFFD")
	if maxRunes <= 0 {
		return value
	}
	runes := []rune(value)
	if len(runes) <= maxRunes {
		return value
	}
	return string(runes[:maxRunes]) + suffix
}
