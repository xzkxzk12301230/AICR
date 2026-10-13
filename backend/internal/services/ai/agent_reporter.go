package ai

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
)

// ReporterAgent 报告 Agent
type ReporterAgent struct {
	llm LLMAdapter
}

func (a *ReporterAgent) Type() AgentType { return AgentReporter }

func (a *ReporterAgent) Execute(ctx context.Context, input AgentInput) (*AgentOutput, error) {
	ctx = WithLLMRequestMetadata(ctx, LLMRequestMetadata{Stage: string(AgentReporter), InputCount: len(input.Findings)})
	reviewCandidates := agentReviewCandidateFindings(input.Findings)
	input.Findings = agentReportableFindings(input.Findings)
	if len(input.Findings) == 0 {
		if len(reviewCandidates) > 0 {
			return &AgentOutput{Summary: fmt.Sprintf("本次扫描未形成已确认漏洞；已保留 %d 个候选发现进入待复核列表。", len(reviewCandidates))}, nil
		}
		return &AgentOutput{Summary: generateBasicReportSummary(nil)}, nil
	}
	return &AgentOutput{
		Findings: input.Findings,
		// Reporter runs after pre-analysis Code-SAG enrichment but before the
		// deterministic final evidence gate.
		// A free-form summary here can invent facts which remain in the event log
		// after the final gate rejects the underlying candidates. Emit an exact,
		// deterministic hand-off; final_verdict is the authoritative report.
		Summary:   provisionalReporterSummary(generateEvidenceOnlyReportSummary(input.Findings, input)),
		NextAgent: "", // 结束
	}, nil
}

func provisionalReporterSummary(summary string) string {
	return "AI 初步报告（已使用前置代码图证据；最终结论以确定性证据门禁为准，不代表正式漏洞）：\n\n" + strings.TrimSpace(summary)
}

func generateEvidenceOnlyReportSummary(findings []FindingInput, input AgentInput) string {
	english := outputLanguage(input) == "en-US"
	var b strings.Builder
	if english {
		fmt.Fprintf(&b, "%d candidate finding(s) were marked confirmed by the pre-gate AI review. No new facts are inferred here; use the final_verdict event and persisted finding status as the authoritative result.", len(findings))
	} else {
		fmt.Fprintf(&b, "门禁前 AI 复核暂时标记了 %d 个候选发现。本摘要不推断任何新事实；请以 final_verdict 事件和最终持久化状态为准。", len(findings))
	}
	limit := min(10, len(findings))
	for i := 0; i < limit; i++ {
		finding := findings[i]
		title := firstNonEmpty(strings.TrimSpace(finding.Title), strings.TrimSpace(finding.Category), strings.TrimSpace(finding.CWE))
		location := strings.TrimSpace(finding.FilePath)
		if finding.LineNumber > 0 {
			location = fmt.Sprintf("%s:%d", location, finding.LineNumber)
		}
		if location == "" {
			location = "-"
		}
		fmt.Fprintf(&b, "\n- [%s] %s — %s", firstNonEmpty(strings.TrimSpace(finding.Severity), "info"), firstNonEmpty(title, "candidate"), location)
	}
	if len(findings) > limit {
		if english {
			fmt.Fprintf(&b, "\n- … %d additional candidate(s) omitted from this event.", len(findings)-limit)
		} else {
			fmt.Fprintf(&b, "\n- ……其余 %d 个候选未在本事件中展开。", len(findings)-limit)
		}
	}
	return b.String()
}

func reportFindingsWithinBudget(findings []FindingInput, tokenBudget int) []FindingInput {
	if tokenBudget < 512 {
		tokenBudget = 512
	}
	result := make([]FindingInput, 0, min(30, len(findings)))
	used := 0
	for _, finding := range findings {
		compact := compactFindingForBudget(finding, min(1800, tokenBudget/3))
		raw, _ := json.Marshal(compact)
		tokens := EstimateTextTokens(string(raw)) + 12
		if len(result) > 0 && (len(result) >= 30 || used+tokens > tokenBudget) {
			break
		}
		result = append(result, compact)
		used += tokens
	}
	return result
}

// generateBasicReportSummary 生成基础报告摘要（LLM 不可用时的回退方案）
func generateBasicReportSummary(findings []FindingInput) string {
	if len(findings) == 0 {
		return "未发现已确认的安全漏洞；未确认候选不会进入正式报告。"
	}
	severityCount := map[string]int{}
	for _, f := range findings {
		sev := strings.ToLower(strings.TrimSpace(f.Severity))
		if sev == "" {
			sev = "info"
		}
		severityCount[sev]++
	}
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("本次审计共发现 %d 个安全问题。\n\n", len(findings)))
	sb.WriteString("风险等级分布：\n")
	for _, sev := range []string{"critical", "high", "medium", "low", "info"} {
		if c, ok := severityCount[sev]; ok && c > 0 {
			sb.WriteString(fmt.Sprintf("- %s: %d 个\n", sev, c))
		}
	}
	sb.WriteString("\n建议优先修复 critical 和 high 级别的漏洞。")
	return sb.String()
}
