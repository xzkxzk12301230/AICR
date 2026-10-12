package sandbox

import (
	"encoding/json"
	"path"
	"regexp"
	"strings"
)

// Match release names, not every JS file in public/static. Requiring both a
// content hash and an output directory keeps ordinary first-party assets in
// scope; the caller additionally verifies actual minified long-line content.
var semgrepReleaseAssetName = regexp.MustCompile(`(?i)^(?:chunk-[a-z0-9_-]+|app|index|main|runtime|vendors?)\.[a-f0-9]{8,64}\.(?:js|mjs|cjs)$`)

func semgrepHashedReleaseAsset(relative string) bool {
	p := strings.Trim(strings.ToLower(strings.ReplaceAll(relative, "\\", "/")), "/")
	if !semgrepReleaseAssetName.MatchString(path.Base(p)) {
		return false
	}
	for _, segment := range strings.Split(path.Dir(p), "/") {
		switch segment {
		case "public", "static", "assets", "dist", "build":
			return true
		}
	}
	return strings.Contains("/"+p, "/release/html/")
}

type semgrepErrorLocation struct {
	Path  string `json:"path"`
	Start struct {
		Line int `json:"line"`
		Col  int `json:"col"`
	} `json:"start"`
}

// Semgrep encodes some error kinds as tagged unions, e.g.
// ["PartialParsing", [{"path": ..., "start": ...}]]. Keep raw payloads in
// RawOutput, but do not render Go's nested map dump as the diagnostic type.
func semgrepErrorVariant(raw json.RawMessage) (string, []semgrepErrorLocation) {
	var kind string
	if json.Unmarshal(raw, &kind) == nil && kind != "" {
		return kind, nil
	}
	var variant []json.RawMessage
	if json.Unmarshal(raw, &variant) == nil && len(variant) > 0 && json.Unmarshal(variant[0], &kind) == nil {
		var locations []semgrepErrorLocation
		if len(variant) > 1 {
			_ = json.Unmarshal(variant[1], &locations)
		}
		return kind, locations
	}
	if len(raw) > 0 && string(raw) != "null" {
		return string(raw), nil // preserve unknown error variants instead of hiding them
	}
	return "", nil
}
