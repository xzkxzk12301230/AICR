package scan

import (
	"log"
	"regexp"
	"strings"

	"github.com/aicr/platform/internal/models"
)

const (
	BuiltinNoSQLInjectionPattern = `(?i)(?:(?:findOneAndUpdate|findOneAndDelete|findOneAndRemove|findOne|findById|find|countDocuments|updateOne|updateMany|deleteOne|deleteMany|aggregate)\s*\([\s\S]{0,220}?(?:\b(?:req\.(?:body|query)|request\.|c\.Query\s*\(|r\.URL\.Query\s*\()|\$where|\$regex)|\.(?:where|equals)\s*\([^\r\n;]{0,160}\b(?:req\.(?:query|body)|request\.)|\b(?:const|let|var)\s*\{[^};]{1,160}\}\s*=\s*req\.(?:body|query)\b[\s\S]{0,360}?\b(?:findOneAndUpdate|findOneAndDelete|findOneAndRemove|findOne|findById|find|countDocuments|updateOne|deleteOne)\s*\(\s*\{[^}){]{0,120}\b(?:user|_id|id|email|username|token|resetToken|filter)\s*:)`
	BuiltinMassAssignmentPattern = `(?i)(?:(?:Object\.assign|_\.merge|BeanUtils\.copyProperties|Model\(\*\*|serializer\.save\s*\(|fill\s*\(|assign_attributes)\s*[^\r\n;]{0,180}\b(?:req\.body|request\.(?:body|POST|data|json)|\$request->(?:all|input)\s*\(|params\.permit!)|(?:\b(?-i:[A-Z])[\w$]*|\bModel)\s*\.\s*(?:create|insertMany)\s*\(\s*(?:\{\s*\.\.\.req\.body|req\.body)\b|\bnew\s+(?:(?-i:[A-Z])[\w$]*|Model)\s*\(\s*(?:\{\s*\.\.\.req\.body|req\.body)\b|(?:\b(?-i:[A-Z])[\w$]*|\bModel)\s*\.\s*(?:findOneAndUpdate|findByIdAndUpdate|updateOne|updateMany)\s*\(\s*\{[^}]*\}\s*,\s*(?:\{\s*\.\.\.req\.body|req\.body)\b)`
)

var (
	nosqlMultilineDestructMatchRE = regexp.MustCompile(`(?i)^\s*(?:const|let|var)\s*\{[\s\S]*?\}\s*=\s*(?:req|request)\.(?:body|query)\b`)
	nosqlSinkAnchorInMatchRE      = regexp.MustCompile(`(?i)\b(?:findOneAndUpdate|findOneAndDelete|findOneAndRemove|findOne|findById|find|countDocuments|updateOne|updateMany|deleteOne|deleteMany|aggregate)\s*\(`)
)

func anchorRuleMatchOffset(region, normalizedCWE, ruleName string, start, end int) int {
	if start < 0 || end <= start || end > len(region) {
		return start
	}
	if normalizedCWE == "CWE-943" || strings.EqualFold(strings.TrimSpace(ruleName), "NoSQL query injection") {
		matched := region[start:end]
		if strings.Contains(matched, "\n") && nosqlMultilineDestructMatchRE.MatchString(matched) {
			if locs := nosqlSinkAnchorInMatchRE.FindAllStringIndex(matched, -1); len(locs) > 0 {
				return start + locs[len(locs)-1][0]
			}
		}
	}
	return start
}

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

		normalizedCWE := normalizeCWEValue(rule.CWE)
		region := ruleOperationRegions(filePath, content, executable, normalizedCWE)
		matches := re.FindAllStringIndex(region, -1)
		if len(matches) == 0 {
			continue
		}

		seenLines := make(map[int]bool)
		for _, loc := range matches {
			if len(loc) != 2 {
				continue
			}
			anchorOffset := anchorRuleMatchOffset(region, normalizedCWE, rule.Name, loc[0], loc[1])
			if nonExecutableRuleMatch(filePath, content, executable, normalizedCWE, anchorOffset) {
				continue
			}
			line := lineForOffset(offsets, anchorOffset)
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
