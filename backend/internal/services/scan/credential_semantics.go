package scan

import (
	"path/filepath"
	"regexp"
	"strings"
)

var filesystemOpenCall = regexp.MustCompile(`\bopen\s*\(`)
var credentialLiteralAssignment = regexp.MustCompile(`(?i)\b([a-z0-9_]*(?:api[_-]?key|secret|token|password|passwd|credential|keystore[_-]?pass(?:word)?|private[_-]?key)[a-z0-9_]*)\b["']?\s*[:=]\s*["']([^"'\r\n]+)["']`)
var credentialLabelName = regexp.MustCompile(`(?i)(?:label|placeholder|message|description|tooltip|fieldname)$`)
var passwordCredentialName = regexp.MustCompile(`(?i)(?:password|passwd|credential|keystore[_-]?pass)`)
var sensitiveValueIdentifier = regexp.MustCompile(`(?i)\b(?:get)?(?:api[_-]?key|secret|token|password|passwd|credential|private[_-]?key)\b`)
var secretTemplateExpression = regexp.MustCompile(`\$\{([^}]*)\}`)
var phpInterpolatedSecret = regexp.MustCompile(`(?i)\$(?:api_?key|secret|token|password|passwd|credential)\b`)

func credentialLiteralAssignments(code string) [][]string {
	return credentialLiteralAssignment.FindAllStringSubmatch(code, -1)
}

func explicitCredentialPlaceholder(value string) bool {
	value = strings.ToLower(strings.TrimSpace(value))
	return value == "<password>" || value == "<token>" || value == "<api_key>" ||
		value == "your-api-key" || value == "your_token" || value == "replace_me" ||
		strings.HasPrefix(value, "${") && strings.HasSuffix(value, "}") ||
		strings.HasPrefix(value, "{{") && strings.HasSuffix(value, "}}")
}

func hasConcreteCredentialAssignment(code string) bool {
	for _, value := range credentialLiteralAssignments(code) {
		if !credentialLabelName.MatchString(value[1]) && !explicitCredentialPlaceholder(value[2]) &&
			(passwordCredentialName.MatchString(value[1]) || len(value[2]) >= 8) {
			return true
		}
	}
	return false
}

func sensitiveArgumentExposure(code string, filePaths ...string) bool {
	// "password updated" is a log label, not the password. Inspect argument
	// expressions after masking literals/comments, not words in their messages.
	masked := sinkCodeMask(code)
	for _, loc := range findingSecretExposureSink.FindAllStringIndex(masked, -1) {
		call := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(code[loc[0]:loc[1]]), "("))
		for _, arg := range callArgumentsForName(code[loc[0]:], call) {
			if sensitiveValueIdentifier.MatchString(sinkCodeMask(arg)) || hasConcreteCredentialAssignment(arg) {
				return true
			}
			if strings.Contains(arg, "`") {
				for _, expr := range secretTemplateExpression.FindAllStringSubmatch(arg, -1) {
					if sensitiveValueIdentifier.MatchString(sinkCodeMask(expr[1])) {
						return true
					}
				}
			}
			if len(filePaths) > 0 && strings.EqualFold(filepath.Ext(filePaths[0]), ".php") &&
				strings.HasPrefix(strings.TrimSpace(arg), `"`) && phpInterpolatedSecret.MatchString(arg) {
				return true
			}
		}
	}
	return false
}
