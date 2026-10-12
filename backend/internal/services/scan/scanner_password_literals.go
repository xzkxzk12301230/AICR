package scan

import (
	"regexp"
	"strings"
)

// Password hashing does not make a fixed bootstrap password unpredictable.
// Limit the custom generateHash form to a password-named receiver: its second
// argument is not assumed to be a password for arbitrary hashing APIs.
var passwordHashLiteralInput = regexp.MustCompile(`(?i)(?:\b[\w$]*password[\w$]*\.generateHash\s*\(\s*[^,;\r\n]+,\s*|\b(?:bcrypt\.(?:hash|hashSync)|passwordencoder\.encode)\s*\(\s*)["']([^"'\r\n]+)["']`)

func hasLiteralPasswordHashInput(code string) bool {
	tokens, _ := lexSemanticSource(code)
	masked := []byte(strings.Repeat(" ", len(code)))
	starts := map[int]bool{}
	for _, tok := range tokens {
		copy(masked[tok.start:tok.end], code[tok.start:tok.end])
		starts[tok.start] = true
	}
	for _, loc := range passwordHashLiteralInput.FindAllStringSubmatchIndex(string(masked), -1) {
		if !starts[loc[0]] {
			continue
		}
		value := strings.ToLower(string(masked[loc[2]:loc[3]]))
		if textContainsAny(value, "${", "{{", "<password>", "placeholder", "not_a_secret", "replace_me") {
			continue
		}
		return true
	}
	return false
}
