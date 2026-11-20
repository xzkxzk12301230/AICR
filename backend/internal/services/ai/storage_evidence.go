package ai

import (
	"regexp"
	"strconv"
	"strings"
	"text/scanner"
)

var storageVerificationInstruction = promptText("storage_verification.md")

func findingClaimsCleartextStorage(f FindingInput) bool {
	text := strings.ToLower(strings.Join([]string{f.CWE, f.Title, f.Category, f.VulnerabilityType}, " "))
	return textContainsAnyAgent(text, "cwe-256", "cwe-312", "明文存储", "明文保存", "明文持久化", "cleartext storage", "plaintext storage", "cleartext keyset persistence")
}

var storageWriteCall = regexp.MustCompile(`(?i)(?:(?:\.|->|::)\s*(?:save\w*|insert\w*|update\w*|findOneAndUpdate|findByIdAndUpdate|findOneAndReplace|replaceOne|bulkWrite|executeUpdate|batchUpdate|create|persist|store\w*|write\w*|setItem|put)|\b(?:ls|storage|localStorage|sessionStorage|cookie|cookies|cache|store|redis)\s*\.\s*set|\b(?:file_put_contents|fwrite|writeFile|writeFileSync))\s*\(|\bdocument\s*\.\s*cookie\s*=`)
var numberedStorageLine = regexp.MustCompile(`^\s*(?:Line\s+)?(\d+)\s*[|:]\s?(.*)$`)

// This is a necessary operation check, not a positive plaintext verdict. The
// model must still prove sensitive value, mapping/transform and applicability.
// Never accept a model's standalone quotation that has no supplied source.
func storageDecisionHasWrite(f FindingInput, d findingVerificationDecision) bool {
	nodes := d.ChainNodes
	if len(nodes) == 0 {
		nodes = f.ChainNodes
	}
	for _, node := range nodes {
		role := strings.ToLower(strings.TrimSpace(node.Role))
		if role != "sink" && role != "effect" && role != "commit" || node.Line <= 0 || node.FilePath == "" {
			continue
		}
		evidence := strings.TrimSpace(node.Evidence)
		if !storageExecutableWrite(evidence) {
			continue
		}
		if storageSameSourcePath(node.FilePath, f.FilePath) && storageSnippetHasWriteAtLine(f, node) {
			return true
		}
		if f.RepositoryEvidence != nil {
			for _, ref := range f.RepositoryEvidence.References {
				if storageSameSourcePath(node.FilePath, ref.FilePath) && node.Line >= ref.Line && node.Line <= ref.EndLine &&
					storageWriteAtLine(ref.Code, ref.Line, node.Line, evidence) {
					return true
				}
			}
		}
	}
	return storageCandidateLineWrites(f)
}

func storageSameSourcePath(left, right string) bool {
	left, right = cleanValidatedAgentFilePath(left), cleanValidatedAgentFilePath(right)
	return left != "" && left == right
}

func storageSnippetHasWriteAtLine(f FindingInput, node FindingChainNode) bool {
	code, start, ok := storageSnippetSource(f)
	return ok && storageWriteAtLine(code, start, node.Line, node.Evidence)
}

// storageCandidateLineWrites reports whether the candidate's own located line
// is an executable write in its supplied snippet. That line is the finding's
// sink: on 2026-10-15 idurar storePersist.js:32 and auth/actions.js:20 were
// located at window.localStorage.setItem(...), yet no chain node repeated it
// with a sink role, so both stayed "write not shown".
func storageCandidateLineWrites(f FindingInput) bool {
	code, start, ok := storageSnippetSource(f)
	lines := strings.Split(code, "\n")
	if !ok || f.LineNumber < start || f.LineNumber-start >= len(lines) {
		return false
	}
	line := strings.TrimSpace(lines[f.LineNumber-start])
	return storageExecutableWrite(line) && storageWriteAtLine(code, start, f.LineNumber, line)
}

// storageSnippetSource returns the snippet as contiguous source and its first
// line number; numbered excerpts with gaps are not contiguous source.
func storageSnippetSource(f FindingInput) (string, int, bool) {
	lines := strings.Split(strings.ReplaceAll(f.CodeSnippet, "\r\n", "\n"), "\n")
	start := f.LineNumber
	var numbered []string
	for _, line := range lines {
		match := numberedStorageLine.FindStringSubmatch(line)
		if len(match) == 0 {
			if len(numbered) > 0 && strings.TrimSpace(line) != "" {
				return "", 0, false // incomplete/ellipsized numbered excerpts are not contiguous source
			}
			continue
		}
		n, err := strconv.Atoi(match[1])
		if err != nil {
			return "", 0, false
		}
		if len(numbered) == 0 {
			start = n
		}
		if n != start+len(numbered) {
			return "", 0, false
		}
		numbered = append(numbered, match[2])
	}
	if len(numbered) > 0 {
		lines = numbered
	}
	return strings.Join(lines, "\n"), start, true
}

func storageWriteAtLine(code string, start, line int, evidence string) bool {
	code = strings.ReplaceAll(code, "\r\n", "\n")
	evidence = strings.TrimSpace(strings.ReplaceAll(evidence, "\r\n", "\n"))
	lines := strings.Split(code, "\n")
	i, count := line-start, strings.Count(evidence, "\n")+1
	if start <= 0 || i < 0 || i+count > len(lines) || evidence == "" {
		return false
	}
	window := strings.Join(lines[i:i+count], "\n")
	pos := strings.Index(window, evidence)
	if pos < 0 {
		return false
	}
	for _, prior := range lines[:i] {
		pos += len(prior) + 1
	}
	masked := storageExecutionMask(code)
	for _, call := range storageWriteCall.FindAllStringIndex(evidence, -1) {
		// Match the operation at the claimed line in the complete supplied
		// source, not a quotation/comment or another write elsewhere in it.
		if string(masked[pos+call[0]:pos+call[1]]) == evidence[call[0]:call[1]] {
			return true
		}
	}
	return false
}

func storageExecutableWrite(evidence string) bool {
	return storageWriteCall.Match(storageExecutionMask(evidence))
}

func storageExecutionMask(evidence string) []byte {
	// Tokenization is used only to exclude quoted/comment examples from this
	// necessary check; it does not establish ORM semantics or encryption safety.
	masked := []byte(evidence)
	var lexer scanner.Scanner
	lexer.Init(strings.NewReader(evidence))
	lexer.Mode = scanner.ScanIdents | scanner.ScanStrings | scanner.ScanRawStrings | scanner.ScanChars | scanner.ScanComments
	lexer.Error = func(*scanner.Scanner, string) {} // multi-language snippet, not Go parsing
	for token := lexer.Scan(); token != scanner.EOF; token = lexer.Scan() {
		if token != scanner.String && token != scanner.RawString && token != scanner.Char && token != scanner.Comment {
			continue
		}
		start, end := lexer.Position.Offset, lexer.Position.Offset+len(lexer.TokenText())
		for i := start; i < end; i++ {
			if masked[i] != '\n' && masked[i] != '\r' {
				masked[i] = ' '
			}
		}
	}
	return masked
}

// Used by the persistence gate as well as the model verifier, including cached
// or legacy confirmations that did not pass the new verification contract.
func CleartextStorageNeedsWriteEvidence(f FindingInput) bool {
	return findingClaimsCleartextStorage(f) && !storageDecisionHasWrite(f, findingVerificationDecision{ChainNodes: f.ChainNodes})
}
