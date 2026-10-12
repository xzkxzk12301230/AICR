package scan

import (
	"regexp"
	"strings"
)

var shortIDImport = regexp.MustCompile(`\bconst\s+shortid\s*=\s*require\(['"]shortid['"]\)`)
var recoveryShortID = regexp.MustCompile(`(?i)\b(?:reset|recovery|verification|password)[\w$]*token\s*=\s*shortid\.generate\(\)`)

// Deterministic seed only. The verifier must still inspect issuance, use,
// expiration and effective controls; this does not assert account takeover.
func detectRecoveryTokenHypotheses(snapshot logicSourceSnapshot) []businessLogicHypothesis {
	if !jsEvidenceFile(snapshot.path) {
		return nil
	}
	tokens, _ := lexSemanticSource(snapshot.content)
	masked := []byte(strings.Repeat(" ", len(snapshot.content)))
	starts := map[int]bool{}
	for i, b := range []byte(snapshot.content) {
		if b == '\n' || b == '\r' {
			masked[i] = b
		}
	}
	for _, tok := range tokens {
		copy(masked[tok.start:tok.end], snapshot.content[tok.start:tok.end])
		starts[tok.start] = true
	}
	code := string(masked)
	imported := false
	for _, loc := range shortIDImport.FindAllStringIndex(code, -1) {
		imported = imported || starts[loc[0]]
	}
	if !imported {
		return nil
	}
	var out []businessLogicHypothesis
	lines := strings.Split(snapshot.content, "\n")
	for _, loc := range recoveryShortID.FindAllStringIndex(code, -1) {
		if !starts[loc[0]] {
			continue
		}
		line := strings.Count(code[:loc[0]], "\n") + 1
		out = append(out, businessLogicHypothesis{
			Kind: "weak_recovery_token", Title: "账户验证令牌使用非密码学安全随机标识", CWE: "CWE-338", Severity: "high", FilePath: snapshot.path, Line: line, Confidence: .75,
			Invariant:      "账户恢复或验证凭据必须由密码学安全随机源生成",
			MissingControl: "重置或验证 token 由 shortid.generate 赋值，需要确认它是否实际作为认证凭据",
			Counterexample: "追踪签发、投递、比对、过期、一次性消费和限流；核对是否另有不可预测凭据参与验证。不得仅据短标识推断可接管账户。",
			Evidence:       []logicEvidenceRef{{Role: "effect", Name: "shortid.generate", FilePath: snapshot.path, Line: line, Evidence: strings.TrimSpace(lines[line-1])}},
		})
	}
	return out
}
