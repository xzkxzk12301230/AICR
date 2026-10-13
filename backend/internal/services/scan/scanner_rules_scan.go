package scan

import (
	"log"
	"regexp"
	"strings"

	"github.com/aicr/platform/internal/models"
)

// scanFileWithRules 使用规则扫描单个文件
func scanFileWithRules(filePath, realFilePath, content string, rules []models.AuditRule) []models.Finding {
	var findings []models.Finding
	if strings.TrimSpace(content) == "" || len(rules) == 0 {
		return findings
	}

	lines := strings.Split(content, "\n")
	offsets := lineOffsets(content)
	executable := vueSourceRegions(filePath, content, false)

	for _, rule := range rules {
		if !auditRuleAppliesToFile(rule, filePath) {
			continue
		}
		ruleType := strings.ToLower(strings.TrimSpace(rule.RuleType))
		if ruleType != "" && ruleType != "regex" && ruleType != "hybrid" {
			continue
		}

		pattern := strings.TrimSpace(rule.Pattern)
		if pattern == "" {
			continue
		}

		re, err := regexp.Compile(pattern)
		if err != nil {
			log.Printf("invalid audit rule regex %q (%s): %v", rule.Name, rule.ID, err)
			continue
		}

		matches := re.FindAllStringIndex(ruleOperationRegions(filePath, content, executable, normalizeCWEValue(rule.CWE)), -1)
		if len(matches) == 0 {
			continue
		}

		seenLines := make(map[int]bool)
		for _, loc := range matches {
			if len(loc) != 2 {
				continue
			}
			if nonExecutableRuleMatch(filePath, content, executable, normalizeCWEValue(rule.CWE), loc[0]) {
				continue
			}
			line := lineForOffset(offsets, loc[0])
			if line < 1 || line > len(lines) || shouldSkipSinkDiscoveryLine(lines[line-1]) {
				continue
			}
			if seenLines[line] {
				continue
			}
			seenLines[line] = true

			endOffset := loc[1] - 1
			if endOffset < loc[0] {
				endOffset = loc[0]
			}
			endLine := lineForOffset(offsets, endOffset)
			snippet, snippetEndLine := codeSnippet(lines, line, 2)
			if snippetEndLine > endLine {
				endLine = snippetEndLine
			}

			functionCode := functionCodeForFinding(firstNonEmpty(realFilePath, filePath), line)
			fixCode := defaultFixCode(rule, functionCode, snippet)
			findings = append(findings, models.Finding{
				FilePath:     filePath,
				LineNumber:   line,
				EndLine:      endLine,
				Severity:     normalizeRuleSeverity(rule.Severity),
				Category:     firstNonEmpty(rule.Category, "规则扫描"),
				Title:        firstNonEmpty(rule.Name, "规则命中"),
				Scanner:      "rule:" + firstNonEmpty(rule.Name, rule.Category, "regex"),
				Description:  findingDescription(rule, filePath, line),
				DataFlow:     defaultDataFlowDetailed(rule.Category, rule.Name, filePath, line, content),
				CodeSnippet:  snippet,
				FunctionCode: functionCode,
				Suggestion:   findingSuggestion(rule),
				FixCode:      fixCode,
				POC:          defaultPOC(rule.Category, rule.Name, filePath, line),
				CWE:          rule.CWE,
				Status:       "open",
				Confidence:   0.7,
			})
		}
	}

	return findings
}
