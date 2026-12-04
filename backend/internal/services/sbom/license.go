package sbom

import (
	_ "embed"
	"net/url"
	"regexp"
	"strings"
)

// SPDX License List Data v3.27.0, json/licenses.json. Keep the list independent
// of the risk policy so recognized but unclassified licenses remain searchable.
//
//go:embed spdx-ids.txt
var identifiers string

var canonicalIDs = func() map[string]string {
	m := map[string]string{}
	for _, id := range strings.Fields(identifiers) {
		m[strings.ToUpper(id)] = id
	}
	return m
}()

var aliases = map[string]string{
	"MIT LICENSE": "MIT", "MIT/X11": "MIT", "X11": "MIT",
	"APACHE LICENSE 2.0": "Apache-2.0", "APACHE LICENSE, VERSION 2.0": "Apache-2.0",
	"APACHE 2.0": "Apache-2.0", "APACHE-2": "Apache-2.0", "APACHE2": "Apache-2.0",
	"BSD": "BSD-3-Clause", "BSD-3": "BSD-3-Clause", "BSD 3-CLAUSE": "BSD-3-Clause",
	"BSD-2": "BSD-2-Clause", "BSD 2-CLAUSE": "BSD-2-Clause",
	"THE MIT LICENSE": "MIT", "THE ISC LICENSE": "ISC", "ISC LICENSE": "ISC",
	"THE APACHE LICENSE, VERSION 2.0": "Apache-2.0",
	"THE BSD 3-CLAUSE LICENSE":        "BSD-3-Clause", "NEW BSD LICENSE": "BSD-3-Clause",
	"SIMPLIFIED BSD LICENSE": "BSD-2-Clause", "FREEBSD": "BSD-2-Clause",
	"ECLIPSE PUBLIC LICENSE V2.0": "EPL-2.0", "PUBLIC DOMAIN": "Unlicense",
	"WTFPL LICENSE": "WTFPL", "CREATIVE COMMONS ZERO V1.0 UNIVERSAL": "CC0-1.0",
	"CREATIVE COMMONS 3.0 BY-SA": "CC-BY-SA-3.0",
}

var spacedLicenseVersion = regexp.MustCompile(`(?i)\b(AGPL|LGPL|GPL|MPL|EPL|CDDL)\s+([0-9]+\.[0-9]+)\b`)

// Some POMs expose only a license URL. Recognize canonical publisher URLs
// locally, without fetching a URL supplied by a package.
func licenseURLID(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return ""
	}
	switch strings.ToLower(u.Host) {
	case "spdx.org":
		if id, ok := strings.CutPrefix(u.Path, "/licenses/"); ok {
			return CanonicalID(strings.TrimSuffix(id, ".html"))
		}
	case "apache.org", "www.apache.org":
		if strings.TrimSuffix(u.Path, ".txt") == "/licenses/LICENSE-2.0" {
			return "Apache-2.0"
		}
	}
	return ""
}

// A reported but unrecognized license name still carries evidence. Only a
// missing declaration may be supplemented by external release metadata.
func MissingLicense(raw string) bool {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "", "UNKNOWN", "NOASSERTION", "LICENSEREF-UNKNOWN":
		return true
	}
	return false
}

type Policy struct {
	Allow []string `json:"allow"`
	Deny  []string `json:"deny"`
}

// Higher ranks take precedence in conjunctions. A known high risk remains
// actionable even when another condition needs manual review.
const (
	low = iota
	medium
	unknown
	high
)

var riskNames = [...]string{"low", "medium", "unknown", "high"}

func CanonicalID(id string) string {
	token := strings.ToUpper(strings.TrimSpace(id))
	base := strings.TrimSuffix(token, "+")
	for _, family := range []string{"GPL-", "AGPL-", "LGPL-"} {
		if strings.HasPrefix(base, family) && canonicalIDs[base+"-ONLY"] != "" {
			if strings.HasSuffix(token, "+") {
				return canonicalIDs[base+"-OR-LATER"]
			}
			return canonicalIDs[base+"-ONLY"]
		}
	}
	return canonicalIDs[token]
}

func (policy Policy) risk(id string) int {
	for _, match := range policy.Deny {
		if match == id {
			return high
		}
	}
	for _, match := range policy.Allow {
		if match == id {
			return low
		}
	}
	for _, prefix := range []string{"AGPL-", "GPL-", "SSPL-", "BUSL-"} {
		if strings.HasPrefix(id, prefix) {
			return high
		}
	}
	for _, prefix := range []string{"LGPL-", "MPL-", "EPL-", "CDDL-", "CC-BY-SA-", "EUPL-", "OSL-"} {
		if strings.HasPrefix(id, prefix) {
			return medium
		}
	}
	switch id {
	case "MIT", "MIT-0", "Apache-2.0", "ISC", "Unlicense", "0BSD",
		"CC0-1.0", "CC-BY-4.0", "CC-BY-3.0", "BlueOak-1.0.0",
		"Zlib", "WTFPL", "BSL-1.0", "Artistic-2.0", "Python-2.0", "PSF-2.0", "UPL-1.0":
		return low
	}
	if strings.HasPrefix(id, "BSD-") {
		return low
	}
	return unknown
}

type parser struct {
	tokens []string
	pos    int
	policy Policy
}

func (p *parser) take(value string) bool {
	if p.pos >= len(p.tokens) || !strings.EqualFold(p.tokens[p.pos], value) {
		return false
	}
	p.pos++
	return true
}

type licenseTerm struct {
	text       string
	risk       int
	precedence int
}

func (t licenseTerm) operand(precedence int) string {
	if t.precedence < precedence {
		return "(" + t.text + ")"
	}
	return t.text
}

func (p *parser) expression(level int) (licenseTerm, bool) {
	if level == 2 {
		return p.term()
	}
	op := []string{"OR", "AND"}[level]
	left, ok := p.expression(level + 1)
	for ok && p.take(op) {
		right, valid := p.expression(level + 1)
		if !valid {
			return licenseTerm{}, false
		}
		risk := max(left.risk, right.risk)
		if op == "OR" {
			risk = min(left.risk, right.risk)
		}
		left = licenseTerm{left.operand(level) + " " + op + " " + right.operand(level), risk, level}
	}
	return left, ok
}

var licenseRef = regexp.MustCompile(`^LicenseRef-[a-zA-Z0-9.-]+$`)

func (p *parser) term() (licenseTerm, bool) {
	if p.take("(") {
		term, ok := p.expression(0)
		return term, ok && p.take(")")
	}
	if p.pos >= len(p.tokens) {
		return licenseTerm{}, false
	}
	token := p.tokens[p.pos]
	p.pos++
	id := CanonicalID(token)
	if id == "" {
		switch {
		case strings.EqualFold(token, "UNKNOWN"), strings.EqualFold(token, "NOASSERTION"), strings.EqualFold(token, "NONE"):
			id = "LicenseRef-Unknown"
		case licenseRef.MatchString(token):
			id = token
		default:
			return licenseTerm{}, false
		}
	}
	risk := p.policy.risk(id)
	if p.take("WITH") {
		if p.pos >= len(p.tokens) {
			return licenseTerm{}, false
		}
		exception := exceptions[strings.ToUpper(p.tokens[p.pos])]
		if exception == "" {
			return licenseTerm{}, false
		}
		p.pos++
		id += " WITH " + exception
	}
	return licenseTerm{id, risk, 2}, true
}

// Exception IDs from the same SPDX release, json/exceptions.json.
//
//go:embed spdx-exceptions.txt
var exceptionIDs string
var exceptions = func() map[string]string {
	result := map[string]string{}
	for _, id := range strings.Fields(exceptionIDs) {
		result[strings.ToUpper(id)] = id
	}
	return result
}()

func (policy Policy) Classify(raw string) (string, string) {
	raw = strings.TrimSpace(raw)
	if alias := aliases[strings.ToUpper(raw)]; alias != "" {
		raw = alias
	} else if strings.Contains(raw, "://") {
		raw = licenseURLID(raw)
	} else {
		raw = spacedLicenseVersion.ReplaceAllString(raw, "${1}-${2}")
	}
	tokens := strings.Fields(strings.NewReplacer("(", " ( ", ")", " ) ").Replace(raw))
	if len(tokens) == 0 || len(tokens) > 256 {
		return "UNKNOWN", "unknown"
	}
	p := parser{tokens: tokens, policy: policy}
	term, ok := p.expression(0)
	if !ok || p.pos != len(tokens) || term.text == "LicenseRef-Unknown" {
		return "UNKNOWN", "unknown"
	}
	return term.text, riskNames[term.risk]
}

// Trivy keeps an explicit OR inside a license string. Separate list items
// have no choice operator. Treat them as concurrent obligations and retain
// known high-risk obligations alongside unrecognized license text.
func (policy Policy) ClassifyList(licenses []string) (raw, expression, risk string) {
	if len(licenses) <= 1 {
		raw = strings.Join(licenses, "")
		expression, risk = policy.Classify(raw)
		return
	}
	reported := make([]string, 0, len(licenses))
	terms := make([]string, 0, len(licenses))
	for _, l := range licenses {
		reported = append(reported, "("+l+")")
		id, _ := policy.Classify(l)
		if id == "UNKNOWN" {
			id = "LicenseRef-Unknown"
		}
		terms = append(terms, "("+id+")")
	}
	expression, risk = policy.Classify(strings.Join(terms, " AND "))
	return strings.Join(reported, " AND "), expression, risk
}
