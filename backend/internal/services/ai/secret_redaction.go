package ai

import (
	"crypto/sha256"
	"encoding/hex"
	"math"
	"regexp"
	"strconv"
	"strings"
	"sync"
)

// Outbound secret redaction. Repository source sent to a model provider (or an
// embedding service) can carry live credentials; some gateways are plain HTTP.
// Recognized secret values are replaced with stable placeholders before the
// request leaves the host. The kind and length stay visible, so a hard-coded
// credential is still reportable, and placeholders in the model's reply are
// restored to the original value so evidence quoting and line matching keep
// working on the host.
const SecretRedactionPolicyVersion = "secret-redaction-v1"

const secretPlaceholderPrefix = "[[AICR_SECRET:"

var secretPlaceholderPattern = regexp.MustCompile(`\[\[AICR_SECRET:[a-z0-9_]+:len=\d+:[0-9a-f]{8}\]\]`)

type secretPattern struct {
	kind string
	re   *regexp.Regexp
	// group is the submatch holding the value; 0 means the whole match.
	group int
	// minEntropy filters generic assignments that hold placeholders.
	minEntropy float64
}

var secretPatterns = []secretPattern{
	{kind: "aws_access_key", re: regexp.MustCompile(`\b((?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA|AIPA)[0-9A-Z]{16})\b`), group: 1},
	{kind: "github_token", re: regexp.MustCompile(`\b(gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})\b`), group: 1},
	{kind: "gitlab_token", re: regexp.MustCompile(`\b(glpat-[A-Za-z0-9_\-]{20,})\b`), group: 1},
	{kind: "slack_token", re: regexp.MustCompile(`\b(xox[abprs]-[A-Za-z0-9-]{10,})\b`), group: 1},
	{kind: "google_api_key", re: regexp.MustCompile(`\b(AIza[0-9A-Za-z_\-]{35})\b`), group: 1},
	{kind: "stripe_key", re: regexp.MustCompile(`\b((?:sk|rk)_(?:live|test)_[0-9A-Za-z]{24,})\b`), group: 1},
	{kind: "llm_api_key", re: regexp.MustCompile(`\b(sk-(?:ant-|proj-)?[A-Za-z0-9_\-]{32,})\b`), group: 1},
	{kind: "jwt", re: regexp.MustCompile(`\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b`), group: 1},
	{kind: "url_credential", re: regexp.MustCompile(`\b[a-zA-Z][a-zA-Z0-9+.\-]*://[^:/\s@"'\\]+:([^@\s/"'\\]{3,})@`), group: 1},
	{kind: "credential", re: regexp.MustCompile(`(?i)\b(?:password|passwd|pwd|secret|secret[_-]?key|api[_-]?key|apikey|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key|signing[_-]?key)\b["']?\s*(?:[:=]|=>|:=)\s*["']([^"'\s\\]{8,})["']`), group: 1, minEntropy: 3.0},
}

var privateKeyBegin = regexp.MustCompile(`-----BEGIN (?:[A-Z]+ )*PRIVATE KEY(?: BLOCK)?-----`)
var privateKeyEnd = regexp.MustCompile(`-----END (?:[A-Z]+ )*PRIVATE KEY(?: BLOCK)?-----`)
var privateKeyBody = regexp.MustCompile(`[A-Za-z0-9+/=]{24,}`)

// Values that are obviously not live secrets.
var secretPlaceholderValue = regexp.MustCompile(`(?i)^(?:\$\{.*\}|\{\{.*\}\}|<.*>|%\(.*\)s|%s|changeme|change_me|your[_-].*|example.*|xxx+|\*+|placeholder|password|secret|test(?:ing)?|dummy|redacted|none|null|undefined|process\.env.*|os\.environ.*|env\(.*\))$`)

// SecretRedaction maps placeholders back to original values for one request.
type SecretRedaction struct {
	mu     sync.Mutex
	values map[string]string
}

func (r *SecretRedaction) Count() int {
	if r == nil {
		return 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.values)
}

func (r *SecretRedaction) placeholder(kind, value string) string {
	sum := sha256.Sum256([]byte(value))
	token := secretPlaceholderPrefix + kind + ":len=" + strconv.Itoa(len(value)) + ":" + hex.EncodeToString(sum[:4]) + "]]"
	r.mu.Lock()
	if r.values == nil {
		r.values = map[string]string{}
	}
	r.values[token] = value
	r.mu.Unlock()
	return token
}

// Restore replaces placeholders in a model reply with the original values.
// Unknown placeholders (invented by the model) are left untouched.
func (r *SecretRedaction) Restore(text string) string {
	if r == nil || text == "" || !strings.Contains(text, secretPlaceholderPrefix) {
		return text
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return secretPlaceholderPattern.ReplaceAllStringFunc(text, func(token string) string {
		if value, ok := r.values[token]; ok {
			return value
		}
		return token
	})
}

// RedactSecrets rewrites one text. Line structure is preserved.
func (r *SecretRedaction) RedactSecrets(text string) string {
	if text == "" {
		return text
	}
	lines := strings.Split(text, "\n")
	inKey := false
	for index, line := range lines {
		if privateKeyBegin.MatchString(line) {
			inKey = true
		}
		if inKey {
			lines[index] = privateKeyBody.ReplaceAllStringFunc(line, func(body string) string {
				return r.placeholder("private_key", body)
			})
			if privateKeyEnd.MatchString(line) {
				inKey = false
			}
			continue
		}
		lines[index] = r.redactLine(line)
	}
	return strings.Join(lines, "\n")
}

func (r *SecretRedaction) redactLine(line string) string {
	if len(line) > 8192 {
		return line
	}
	for _, pattern := range secretPatterns {
		matches := pattern.re.FindAllStringSubmatchIndex(line, -1)
		for i := len(matches) - 1; i >= 0; i-- {
			start, end := matches[i][2*pattern.group], matches[i][2*pattern.group+1]
			if start < 0 {
				continue
			}
			value := line[start:end]
			if strings.HasPrefix(value, secretPlaceholderPrefix) || secretPlaceholderValue.MatchString(value) {
				continue
			}
			if pattern.minEntropy > 0 && shannonEntropy(value) < pattern.minEntropy {
				continue
			}
			line = line[:start] + r.placeholder(pattern.kind, value) + line[end:]
		}
	}
	return line
}

func shannonEntropy(value string) float64 {
	if value == "" {
		return 0
	}
	counts := map[rune]int{}
	total := 0
	for _, c := range value {
		counts[c]++
		total++
	}
	entropy := 0.0
	for _, count := range counts {
		p := float64(count) / float64(total)
		entropy -= p * math.Log2(p)
	}
	return entropy
}

// RedactMessages returns redacted copies of the messages and the mapping
// needed to restore the reply.
func RedactMessages(messages []Message) ([]Message, *SecretRedaction) {
	redaction := &SecretRedaction{}
	result := make([]Message, len(messages))
	for i, message := range messages {
		message.Content = redaction.RedactSecrets(message.Content)
		result[i] = message
	}
	return result, redaction
}

// streamingRestorer restores placeholders that may be split across chunks.
type streamingRestorer struct {
	redaction *SecretRedaction
	pending   string
	emit      func(string)
}

func (s *streamingRestorer) write(chunk string) {
	if s.redaction.Count() == 0 {
		s.emit(chunk)
		return
	}
	text := s.pending + chunk
	s.pending = ""
	// Hold back a possibly incomplete placeholder at the end.
	if open := strings.LastIndex(text, "[["); open >= 0 && !strings.Contains(text[open:], "]]") && len(text)-open < 96 {
		s.pending = text[open:]
		text = text[:open]
	}
	if text != "" {
		s.emit(s.redaction.Restore(text))
	}
}

func (s *streamingRestorer) flush() {
	if s.pending != "" {
		s.emit(s.redaction.Restore(s.pending))
		s.pending = ""
	}
}
