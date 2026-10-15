// Package findingtrack gives every issue AICR reports a stable identity across
// the scans of a project branch. Scans keep writing their own Finding rows;
// this package matches the rows of a finished scan to FindingTrack records by
// a line-independent fingerprint and keeps each track's status, location and
// timestamps current so external systems can sync findings incrementally.
package findingtrack

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"
	"unicode"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/scan"
)

// Track statuses exposed to integrations.
const (
	StatusCandidate     = "candidate"
	StatusConfirmed     = "confirmed"
	StatusFalsePositive = "false_positive"
	StatusResolved      = "resolved"

	SourceScan   = "scan"
	SourceReview = "review"
)

// Statuses lists the status enum in its documented order.
var Statuses = []string{StatusCandidate, StatusConfirmed, StatusFalsePositive, StatusResolved}

// DefaultBranch names the branch of sources that have none (uploaded archives).
const DefaultBranch = "default"

// NewTrackID returns a random finding_id. IDs are persisted, so they do not
// need to be derivable from the fingerprint, which may change when a file moves.
func NewTrackID() string { return "fnd_" + randomHex(12) }

func randomHex(bytes int) string {
	buf := make([]byte, bytes)
	if _, err := rand.Read(buf); err != nil {
		panic(fmt.Sprintf("findingtrack: random source unavailable: %v", err))
	}
	return hex.EncodeToString(buf)
}

// NormalizePath returns the repository-relative slash path used for matching.
func NormalizePath(value string) string {
	value = strings.TrimSpace(strings.ReplaceAll(value, "\\", "/"))
	if value == "" {
		return ""
	}
	cleaned := path.Clean(value)
	cleaned = strings.TrimPrefix(cleaned, "./")
	cleaned = strings.TrimPrefix(cleaned, "/")
	if cleaned == "." {
		return ""
	}
	return cleaned
}

var lineNumberPrefix = regexp.MustCompile(`^\s*\d+\s*[:|]\s?`)

// NormalizeSnippet makes a code snippet independent of indentation, blank
// lines, whitespace runs and editor line-number gutters, so moving the code
// down a file or re-indenting it keeps the same hash.
func NormalizeSnippet(value string) string {
	value = strings.ReplaceAll(strings.ReplaceAll(value, "\r\n", "\n"), "\r", "\n")
	value = strings.Trim(value, "`")
	lines := strings.Split(value, "\n")
	kept := make([]string, 0, len(lines))
	for _, line := range lines {
		if strings.TrimSpace(line) != "" {
			kept = append(kept, line)
		}
	}
	// Strip "88: code" / "88 | code" gutters only when every line carries
	// one; a single numeric label is more likely to be real code.
	if len(kept) > 0 {
		allNumbered := true
		for _, line := range kept {
			if !lineNumberPrefix.MatchString(line) {
				allNumbered = false
				break
			}
		}
		if allNumbered {
			for i, line := range kept {
				kept[i] = lineNumberPrefix.ReplaceAllString(line, "")
			}
		}
	}
	for i, line := range kept {
		kept[i] = strings.Join(strings.Fields(line), " ")
	}
	return strings.Join(kept, "\n")
}

// SnippetHash hashes the normalized snippet. Findings without a snippet
// (dependency advisories, file-level issues) fall back to stable descriptive
// fields so they still get a line-independent identity.
func SnippetHash(finding models.Finding) string {
	material := NormalizeSnippet(finding.CodeSnippet)
	if material == "" {
		material = "nosnippet|" + strings.Join([]string{
			normalizeToken(finding.FunctionName),
			normalizeToken(finding.CVE),
			normalizeToken(finding.Title),
		}, "|")
	}
	sum := sha256.Sum256([]byte(material))
	return hex.EncodeToString(sum[:])
}

var cwePattern = regexp.MustCompile(`(?i)cwe[\s_-]*(\d+)`)

// CWEList extracts CWE identifiers ("CWE-89") in their original order.
func CWEList(raw string) []string {
	matches := cwePattern.FindAllStringSubmatch(raw, -1)
	result := make([]string, 0, len(matches))
	seen := map[string]bool{}
	for _, match := range matches {
		id := "CWE-" + strings.TrimLeft(match[1], "0")
		if id == "CWE-" || seen[id] {
			continue
		}
		seen[id] = true
		result = append(result, id)
	}
	return result
}

// RuleID names the detection rule. Tool findings keep the tool's rule code;
// model findings are identified by their primary weakness, which is steadier
// across runs than a generated title.
func RuleID(finding models.Finding) string {
	if code := strings.TrimSpace(finding.MatchedRuleCode); code != "" {
		return code
	}
	if cwes := CWEList(finding.CWE); len(cwes) > 0 {
		return "aicr." + strings.ToLower(cwes[0])
	}
	if token := normalizeToken(firstNonEmpty(finding.VulnerabilityType, finding.Category, finding.Title)); token != "" {
		return "aicr." + token
	}
	return "aicr.security_finding"
}

// BaseFingerprint identifies an issue by project, rule, normalized path and
// normalized snippet. It deliberately excludes line numbers and commits.
func BaseFingerprint(projectID, ruleID, filePath, snippetHash string) string {
	material := strings.Join([]string{
		strings.TrimSpace(projectID),
		strings.ToLower(strings.TrimSpace(ruleID)),
		NormalizePath(filePath),
		snippetHash,
	}, "\x00")
	sum := sha256.Sum256([]byte(material))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// OccurrenceFingerprint separates identical snippets that the same rule hits
// more than once in one file. The first occurrence keeps the base value, so
// the common single-occurrence case is unaffected.
func OccurrenceFingerprint(base string, ordinal int) string {
	if ordinal <= 0 {
		return base
	}
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s#%d", base, ordinal)))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// Observation is how one Finding row contributes to its track.
type Observation struct {
	Status string
	// Create is false when the row may update an existing track but must not
	// create one: automated rejections of issues nobody was ever shown.
	Create bool
	// Human reports an analyst decision rather than an automated one.
	Human bool
}

// IsHumanDecision reports whether the row's status was set by an analyst.
func IsHumanDecision(finding models.Finding) bool {
	return strings.TrimSpace(finding.VerificationMethod) == scan.HumanReviewVerificationMethod ||
		strings.EqualFold(strings.TrimSpace(finding.Scanner), "manual")
}

// Observe maps AICR's row status, verification and formal-vulnerability
// boundary onto the integration status enum.
func Observe(finding models.Finding) Observation {
	status := strings.ToLower(strings.TrimSpace(finding.Status))
	verification := strings.ToLower(strings.TrimSpace(finding.VerificationStatus))
	human := IsHumanDecision(finding)
	switch {
	case status == "false_positive" || status == "ignored":
		return Observation{Status: StatusFalsePositive, Create: human, Human: human}
	case status == "fixed":
		return Observation{Status: StatusResolved, Create: human, Human: human}
	case status == "confirmed" && human:
		return Observation{Status: StatusConfirmed, Create: true, Human: true}
	case verification == "rejected":
		return Observation{Status: StatusFalsePositive, Create: false, Human: human}
	case scan.FindingIsFormal(finding):
		return Observation{Status: StatusConfirmed, Create: true, Human: human}
	default:
		return Observation{Status: StatusCandidate, Create: true, Human: human}
	}
}

// ConfidenceLabel converts the 0-1 confidence into high/medium/low.
func ConfidenceLabel(finding models.Finding) string {
	switch {
	case finding.Confidence >= 0.8:
		return "high"
	case finding.Confidence >= 0.5:
		return "medium"
	case finding.Confidence > 0:
		return "low"
	}
	switch strings.ToLower(strings.TrimSpace(finding.ConfidenceTier)) {
	case scan.ConfidenceTierConfirmed:
		return "high"
	case "likely":
		return "medium"
	case "needs_review":
		return "low"
	}
	return ""
}

// NormalizeSeverity keeps the documented severity set.
func NormalizeSeverity(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	switch value {
	case "critical", "high", "medium", "low", "info":
		return value
	case "informational", "note":
		return "info"
	case "moderate":
		return "medium"
	}
	return "info"
}

// NormalizeBranch strips ref prefixes so "refs/heads/main" and "main" match.
func NormalizeBranch(value string) string {
	value = strings.TrimSpace(value)
	value = strings.TrimPrefix(value, "refs/heads/")
	if value == "" {
		return DefaultBranch
	}
	return value
}

// RepoName returns the project's repository without credentials, or the
// project name for uploaded sources.
func RepoName(project *models.Project) string {
	if project == nil {
		return ""
	}
	raw := strings.TrimSpace(project.RepoURL)
	if raw == "" {
		return project.Name
	}
	if parsed, err := url.Parse(raw); err == nil && parsed.Scheme != "" && parsed.Host != "" {
		parsed.User = nil
		parsed.RawQuery = ""
		parsed.Fragment = ""
		return parsed.String()
	}
	// scp-like git@host:group/repo.git keeps the host path; drop the user.
	if at := strings.Index(raw, "@"); at >= 0 && strings.Contains(raw[at:], ":") {
		return raw[at+1:]
	}
	return raw
}

func normalizeToken(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	var b strings.Builder
	lastSep := true
	for _, r := range value {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
			lastSep = false
			continue
		}
		if !lastSep {
			b.WriteByte('_')
			lastSep = true
		}
	}
	return strings.Trim(b.String(), "_")
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

// assignOrdinals returns, for each index, its occurrence ordinal among the
// rows sharing a base fingerprint (ordered by line, then row ID).
func assignOrdinals(rows []models.Finding, bases []string) []int {
	groups := map[string][]int{}
	for i, base := range bases {
		if base != "" {
			groups[base] = append(groups[base], i)
		}
	}
	ordinals := make([]int, len(rows))
	for _, indexes := range groups {
		sort.SliceStable(indexes, func(a, b int) bool {
			left, right := rows[indexes[a]], rows[indexes[b]]
			if left.LineNumber != right.LineNumber {
				return left.LineNumber < right.LineNumber
			}
			return left.ID < right.ID
		})
		for ordinal, index := range indexes {
			ordinals[index] = ordinal
		}
	}
	return ordinals
}
