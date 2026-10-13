package ai

import (
	"encoding/json"
	"fmt"
	"strings"
)

// DefenseProfilePolicy versions the project-level defense facts contract.
const DefenseProfilePolicy = "defense-profile-v1"

// DefenseProfileFact is a deterministic, source-located fact about a
// project-wide protection (or its absence): a registered security filter, a
// template engine's escaping behavior, a disabled CSRF guard, raw MyBatis
// interpolation. Facts are evidence to check applicability against, never a
// verdict for any single finding.
type DefenseProfileFact struct {
	ID         string         `json:"id"`
	Kind       string         `json:"kind"` // defense | disabled_defense | auto_escape | raw_interpolation | analyst_defense | noop_sanitizer
	Categories []string       `json:"categories"`
	Scope      string         `json:"scope,omitempty"`
	Effect     string         `json:"effect,omitempty"`
	Engine     string         `json:"engine,omitempty"`
	Evidence   []string       `json:"evidence"`
	Stats      map[string]int `json:"stats,omitempty"`
}

type DefenseProfile struct {
	Version string               `json:"version"`
	Facts   []DefenseProfileFact `json:"facts"`
}

func ParseDefenseProfile(raw string) (DefenseProfile, bool) {
	var profile DefenseProfile
	if strings.TrimSpace(raw) == "" || json.Unmarshal([]byte(raw), &profile) != nil || len(profile.Facts) == 0 {
		return DefenseProfile{}, false
	}
	return profile, true
}

// Render returns a compact prompt block for facts matching any of the given
// categories (all facts when categories is empty).
func (p DefenseProfile) Render(categories []string, maxFacts int) string {
	if maxFacts <= 0 {
		maxFacts = 40
	}
	var builder strings.Builder
	count := 0
	for _, fact := range p.Facts {
		if len(categories) > 0 && !defenseFactMatches(fact, categories) {
			continue
		}
		if count >= maxFacts {
			builder.WriteString("- …（其余事实已省略）\n")
			break
		}
		count++
		label := fact.Effect
		if fact.Engine != "" {
			label = fact.Engine + "：" + label
		}
		fmt.Fprintf(&builder, "- [%s/%s] %s", fact.Kind, strings.Join(fact.Categories, ","), strings.TrimSpace(label))
		if len(fact.Stats) > 0 {
			raw, _ := json.Marshal(fact.Stats)
			builder.WriteString(" stats=" + string(raw))
		}
		builder.WriteString("\n")
		for _, evidence := range fact.Evidence {
			builder.WriteString("    " + evidence + "\n")
		}
	}
	if count == 0 {
		return ""
	}
	return strings.TrimRight(builder.String(), "\n")
}

func defenseFactMatches(fact DefenseProfileFact, categories []string) bool {
	// A no-op "sanitizer" is relevant to every category: it is exactly the
	// name a model might accept as protection.
	if fact.Kind == "noop_sanitizer" {
		return true
	}
	for _, wanted := range categories {
		for _, category := range fact.Categories {
			if category == wanted {
				return true
			}
		}
	}
	return false
}

// DefenseProfileCategoriesForFinding maps a finding to defense categories.
func DefenseProfileCategoriesForFinding(f FindingInput) []string {
	text := strings.ToLower(strings.Join([]string{f.CWE, f.Title, f.Category, f.VulnerabilityType}, " "))
	switch {
	case textContainsAnyAgent(text, "cwe-79", "xss", "跨站脚本"):
		return []string{"xss"}
	case textContainsAnyAgent(text, "cwe-352", "csrf", "跨站请求伪造"):
		return []string{"csrf"}
	case textContainsAnyAgent(text, "cwe-89", "sql"):
		return []string{"sql_injection"}
	case textContainsAnyAgent(text, "idor", "bola", "对象级授权", "cwe-639"):
		return []string{"object_authorization", "authorization"}
	case textContainsAnyAgent(text, "cwe-862", "cwe-863", "cwe-285", "cwe-284", "cwe-306", "cwe-287", "越权", "授权", "访问控制", "认证", "authorization", "authentication"):
		return []string{"authorization", "authentication", "object_authorization"}
	case textContainsAnyAgent(text, "cwe-22", "路径"):
		return []string{"path_traversal"}
	case textContainsAnyAgent(text, "cwe-918", "ssrf"):
		return []string{"ssrf"}
	case textContainsAnyAgent(text, "cwe-502", "反序列化", "deserializ"):
		return []string{"deserialization"}
	case textContainsAnyAgent(text, "cwe-611", "xxe"):
		return []string{"xxe"}
	}
	return nil
}

const defenseProfileInstruction = `PROJECT DEFENSE PROFILE (deterministic facts with source locations): use these to look for the strongest applicable protection. A listed global defense applies to this finding only if its registration actually covers this route/output/statement; explain applicability or the gap. A disabled_defense or raw_interpolation fact is a signal to check, not proof of a vulnerability. A noop_sanitizer fact names a project function that returns its input unchanged (or a check that always returns true): calling it is never a defense.`

func renderDefenseProfileContext(input AgentInput, findings []FindingInput) string {
	profile, ok := ParseDefenseProfile(input.Context["defense_profile_json"])
	if !ok {
		return ""
	}
	seen := map[string]bool{}
	var categories []string
	for _, finding := range findings {
		for _, category := range DefenseProfileCategoriesForFinding(finding) {
			if !seen[category] {
				seen[category] = true
				categories = append(categories, category)
			}
		}
	}
	if len(categories) == 0 {
		return ""
	}
	rendered := profile.Render(categories, 24)
	if rendered == "" {
		return ""
	}
	return defenseProfileInstruction + "\n" + rendered
}
