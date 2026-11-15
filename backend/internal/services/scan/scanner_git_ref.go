package scan

import (
	"fmt"
	"strings"
	"unicode"
)

// ValidateGitRef rejects revision strings that git could parse as an option
// (leading '-') or that carry whitespace/control characters. Refs reach git
// as positional arguments from user/CI controlled scan config, so a value
// like "--output=/etc/passwd" must never be passed through. An empty value is
// accepted so callers keep their existing "ref not provided" behaviour.
func ValidateGitRef(ref string) error {
	trimmed := strings.TrimSpace(ref)
	if trimmed == "" {
		return nil
	}
	if strings.HasPrefix(trimmed, "-") {
		return fmt.Errorf("invalid git ref %q: must not start with '-'", ref)
	}
	for _, r := range trimmed {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return fmt.Errorf("invalid git ref %q: contains whitespace or control characters", ref)
		}
	}
	return nil
}

func validateGitRefs(refs ...string) error {
	for _, ref := range refs {
		if err := ValidateGitRef(ref); err != nil {
			return err
		}
	}
	return nil
}
