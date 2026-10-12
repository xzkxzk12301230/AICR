package handlers

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/aicr/platform/internal/middleware"
	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
	"github.com/gin-gonic/gin"
)

const instantLLMMaxTimeout = 45 * time.Second

type instantFinding struct {
	Title        string  `json:"title"`
	Severity     string  `json:"severity"`
	Dimension    string  `json:"dimension"`
	Category     string  `json:"category"`
	Scanner      string  `json:"scanner"`
	LineNumber   int     `json:"line_number"`
	CodeSnippet  string  `json:"code_snippet"`
	FunctionCode string  `json:"function_code"`
	Description  string  `json:"description"`
	DataFlow     string  `json:"data_flow"`
	Suggestion   string  `json:"suggestion"`
	FixCode      string  `json:"fix_code"`
	POC          string  `json:"poc"`
	CWE          string  `json:"cwe"`
	Confidence   float64 `json:"confidence"`
}

func (h *Handler) RunInstantAnalysis(c *gin.Context) {
	var req struct {
		Title    string `json:"title"`
		Language string `json:"language"`
		Code     string `json:"code" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request", "message": err.Error()})
		return
	}
	language := strings.TrimSpace(req.Language)
	if language == "" {
		language = "multi"
	}
	title := strings.TrimSpace(req.Title)
	if title == "" {
		title = fmt.Sprintf("Instant analysis %s", time.Now().Format("2006-01-02 15:04:05"))
	}
	userID := middleware.GetUserID(c)
	item := models.InstantAnalysis{
		UserID:       userID,
		Language:     language,
		Title:        title,
		Code:         req.Code,
		Status:       "running",
		FindingsJSON: "[]",
		Summary:      "分析任务已进入历史，后台正在执行。",
	}
	if err := h.DB.Create(&item).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "create_error"})
		return
	}
	go h.completeInstantAnalysis(item.ID, userID, language, req.Code)
	c.JSON(http.StatusAccepted, gin.H{
		"id":         item.ID,
		"title":      item.Title,
		"language":   item.Language,
		"status":     item.Status,
		"summary":    item.Summary,
		"findings":   []instantFinding{},
		"created_at": item.CreatedAt,
	})
}

func (h *Handler) completeInstantAnalysis(analysisID, userID, language, code string) {
	defer func() {
		if r := recover(); r != nil {
			h.DB.Model(&models.InstantAnalysis{}).
				Where("id = ? AND user_id = ?", analysisID, userID).
				Updates(map[string]interface{}{
					"status":        "failed",
					"summary":       fmt.Sprintf("分析失败: %v", r),
					"findings_json": "[]",
				})
		}
	}()
	findings := h.analyzeInstantCode(language, code)
	llmRuntime := ai.EffectiveRuntimeConfig(h.DB, userID)
	llmFindings, llmErr := h.analyzeInstantCodeWithLLM(context.Background(), language, code, findings, llmRuntime)
	findings = mergeInstantFindings(findings, llmFindings)
	raw, _ := json.Marshal(findings)
	status := "completed"
	summary := instantSummary(findings)
	if llmErr != nil {
		status = "partial"
		summary = strings.TrimSpace(summary + "\nAI analysis warning: " + llmErr.Error())
	}
	if err := h.DB.Model(&models.InstantAnalysis{}).
		Where("id = ? AND user_id = ?", analysisID, userID).
		Updates(map[string]interface{}{
			"status":        status,
			"findings_json": string(raw),
			"summary":       summary,
		}).Error; err != nil {
		fmt.Printf("update instant analysis %s failed: %v\n", analysisID, err)
	}
}

func (h *Handler) ListInstantAnalysisHistory(c *gin.Context) {
	userID := middleware.GetUserID(c)
	page := getIntQuery(c, "page", 1)
	pageSize := getIntQuery(c, "page_size", 20)
	query := h.DB.Model(&models.InstantAnalysis{}).Where("user_id = ?", userID)
	var total int64
	query.Count(&total)
	var items []models.InstantAnalysis
	query.Order("created_at DESC").Offset((page - 1) * pageSize).Limit(pageSize).Find(&items)
	c.JSON(http.StatusOK, gin.H{"items": items, "total": total, "page": page, "page_size": pageSize})
}

func (h *Handler) GetInstantAnalysis(c *gin.Context) {
	var item models.InstantAnalysis
	if err := h.DB.First(&item, "id = ? AND user_id = ?", c.Param("analysis_id"), middleware.GetUserID(c)).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return
	}
	var findings []instantFinding
	_ = json.Unmarshal([]byte(item.FindingsJSON), &findings)
	c.JSON(http.StatusOK, gin.H{
		"id":         item.ID,
		"title":      item.Title,
		"language":   item.Language,
		"status":     item.Status,
		"summary":    item.Summary,
		"findings":   findings,
		"created_at": item.CreatedAt,
		"updated_at": item.UpdatedAt,
	})
}

func (h *Handler) DeleteInstantAnalysis(c *gin.Context) {
	result := h.DB.Delete(&models.InstantAnalysis{}, "id = ? AND user_id = ?", c.Param("analysis_id"), middleware.GetUserID(c))
	if result.RowsAffected == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": "deleted"})
}

func (h *Handler) ClearInstantAnalysisHistory(c *gin.Context) {
	h.DB.Where("user_id = ?", middleware.GetUserID(c)).Delete(&models.InstantAnalysis{})
	c.JSON(http.StatusOK, gin.H{"message": "history cleared"})
}

func (h *Handler) DownloadInstantAnalysisReport(c *gin.Context) {
	var item models.InstantAnalysis
	if err := h.DB.First(&item, "id = ? AND user_id = ?", c.Param("analysis_id"), middleware.GetUserID(c)).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return
	}
	var findings []instantFinding
	_ = json.Unmarshal([]byte(item.FindingsJSON), &findings)
	format := c.DefaultQuery("format", "markdown")
	if format == "html" {
		c.Header("Content-Disposition", fmt.Sprintf("attachment; filename=instant-%s.html", item.ID[:8]))
		c.Data(http.StatusOK, "text/html; charset=utf-8", []byte(instantHTMLReport(&item, findings)))
		return
	}
	if format == "pdf" {
		c.Header("Content-Disposition", fmt.Sprintf("attachment; filename=instant-%s.pdf", item.ID[:8]))
		c.Data(http.StatusOK, "application/pdf", simplePDFDocument(instantMarkdownReport(&item, findings)))
		return
	}
	c.Header("Content-Disposition", fmt.Sprintf("attachment; filename=instant-%s.md", item.ID[:8]))
	c.Data(http.StatusOK, "text/markdown; charset=utf-8", []byte(instantMarkdownReport(&item, findings)))
}

func (h *Handler) analyzeInstantCode(language, code string) []instantFinding {
	var rules []models.AuditRule
	h.DB.Where("is_active = ? AND (rule_type IN ? OR rule_type = '') AND (language = ? OR language = 'multi' OR language = '')",
		true, []string{"regex", "hybrid"}, language).Find(&rules)

	lines := strings.Split(code, "\n")
	var findings []instantFinding
	for _, rule := range rules {
		pattern := strings.TrimSpace(rule.Pattern)
		if pattern == "" {
			continue
		}
		re, err := regexp.Compile(pattern)
		if err != nil {
			continue
		}
		for idx, line := range lines {
			if !re.MatchString(line) {
				continue
			}
			findings = append(findings, instantFinding{
				Title:        rule.Name,
				Severity:     normalizeInstantSeverity(rule.Severity),
				Category:     rule.Category,
				Scanner:      "rule:" + firstNonEmpty(rule.Name, rule.Category, "regex"),
				LineNumber:   idx + 1,
				CodeSnippet:  strings.TrimSpace(line),
				FunctionCode: instantFunctionAroundLine(code, idx+1),
				Description:  rule.Description,
				DataFlow:     fmt.Sprintf("入口/外部输入需要沿调用链追踪；当前命中点位于第 %d 行，规则将其识别为 %s。", idx+1, firstNonEmpty(rule.Category, rule.Name, "security finding")),
				Suggestion:   "Review this code path and apply the rule guidance.",
				POC:          fmt.Sprintf("构造能执行到第 %d 行的最小输入，替换为该漏洞类型的边界 payload，观察是否触发危险行为或安全控制缺失。", idx+1),
				CWE:          rule.CWE,
				Confidence:   0.7,
			})
			break
		}
	}
	return findings
}

func (h *Handler) analyzeInstantCodeWithLLM(ctx context.Context, language, code string, seed []instantFinding, llmRuntime ai.RuntimeConfig) ([]instantFinding, error) {
	if !ai.RuntimeConfigAvailable(llmRuntime) || strings.TrimSpace(code) == "" {
		return nil, fmt.Errorf("LLM is not configured")
	}

	seedJSON, _ := json.Marshal(seed)
	customRules := h.instantLLMRuleContext(language)
	prompt := fmt.Sprintf("你是代码安全审计专家。请对下面这段 %s 代码做安全分析。\n"+
		"必须返回 JSON 数组，不要返回 Markdown。每个对象字段：\n"+
		"title, severity, dimension, category, scanner, line_number, code_snippet, function_code, description, data_flow, suggestion, fix_code, poc, cwe, confidence。\n"+
		"\n要求：\n"+
		"- scanner 固定为 \"ai_llm\"。\n"+
		"- data_flow 写清楚从入参/外部输入，到被污染变量，再到危险函数或敏感 sink 的传播路径。\n"+
		"- function_code 至少返回包含问题的完整函数；无法判断函数边界时返回相关完整代码块。\n"+
		"- fix_code 给出可参考的修复代码。\n"+
		"- poc 给出如何验证漏洞的最小输入、请求或复现步骤；不要生成破坏性利用，只说明验证方式。\n"+
		"- 如果已有规则命中，请补充/校正这些发现；也可以新增规则未发现的漏洞。\n"+
		"\n规则已命中的候选发现：\n"+
		"%s\n"+
		"\n代码：\n"+
		"```%s\n"+
		"%s\n"+
		"```\n", language, string(seedJSON), language, ai.TruncateTextToTokens(code, ai.PromptBudgetForRuntime(llmRuntime).MaxInput*65/100))

	prompt += "\nFive-dimensional review is mandatory: independently inspect security vulnerabilities, functional bugs/correctness, performance/resource use, style/readability, and maintainability/design debt. Set dimension to security, bug, performance, style, or maintainability for every result. Non-security results do not require CWE or PoC but must include exact line evidence and a concrete fix.\n"
	if customRules != "" {
		prompt += "\n\nCustom LLM/hybrid audit rules:\n" + customRules + "\n"
	}

	timeout := time.Duration(120) * time.Second
	if llmRuntime.Timeout > 0 {
		timeout = time.Duration(llmRuntime.Timeout) * time.Second
	}
	if timeout > instantLLMMaxTimeout {
		timeout = instantLLMMaxTimeout
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	adapter := ai.NewAdapterWithRuntimeConfig(llmRuntime)
	resp, err := ai.ChatWithOverflowRetry(reqCtx, adapter, []ai.Message{
		{Role: "system", Content: "你是 AICR 的即时代码安全审计引擎，只返回 JSON。"},
		{Role: "user", Content: prompt},
	})
	if err != nil {
		if reqCtx.Err() == context.DeadlineExceeded {
			return nil, fmt.Errorf("LLM analysis timed out after %.0f seconds", instantLLMMaxTimeout.Seconds())
		}
		return nil, err
	}
	return normalizeInstantLLMFindings(parseInstantLLMFindings(resp), code), nil
}

func (h *Handler) instantLLMRuleContext(language string) string {
	if h == nil || h.DB == nil {
		return ""
	}
	var rules []models.AuditRule
	if err := h.DB.Where(
		"is_active = ? AND (language = ? OR language = 'multi' OR language = '') AND rule_type IN ?",
		true,
		language,
		[]string{"llm", "hybrid"},
	).Order("severity DESC, created_at DESC").Limit(20).Find(&rules).Error; err != nil || len(rules) == 0 {
		return ""
	}
	var b strings.Builder
	for _, rule := range rules {
		fmt.Fprintf(&b, "- %s [%s/%s]", firstNonEmpty(rule.Name, rule.ID), firstNonEmpty(rule.RuleType, "llm"), firstNonEmpty(rule.Severity, "medium"))
		if strings.TrimSpace(rule.Category) != "" {
			fmt.Fprintf(&b, " category=%s", strings.TrimSpace(rule.Category))
		}
		if strings.TrimSpace(rule.CWE) != "" {
			fmt.Fprintf(&b, " cwe=%s", strings.TrimSpace(rule.CWE))
		}
		b.WriteString("\n")
		if strings.TrimSpace(rule.Description) != "" {
			fmt.Fprintf(&b, "  description: %s\n", strings.TrimSpace(rule.Description))
		}
		if strings.TrimSpace(rule.Pattern) != "" {
			fmt.Fprintf(&b, "  detection guidance: %s\n", strings.TrimSpace(rule.Pattern))
		}
	}
	return strings.TrimSpace(b.String())
}

func parseInstantLLMFindings(resp string) []instantFinding {
	raw := extractInstantJSON(resp)
	if raw == "" {
		return nil
	}
	var findings []instantFinding
	if err := json.Unmarshal([]byte(raw), &findings); err == nil {
		return findings
	}
	var wrapped struct {
		Findings []instantFinding `json:"findings"`
	}
	if err := json.Unmarshal([]byte(raw), &wrapped); err == nil {
		return wrapped.Findings
	}
	return nil
}

func extractInstantJSON(value string) string {
	value = strings.TrimSpace(value)
	value = strings.TrimPrefix(value, "\ufeff")
	if strings.HasPrefix(value, "```") {
		lines := strings.Split(value, "\n")
		if len(lines) >= 2 {
			lines = lines[1:]
			if strings.TrimSpace(lines[len(lines)-1]) == "```" {
				lines = lines[:len(lines)-1]
			}
			value = strings.TrimSpace(strings.Join(lines, "\n"))
		}
	}
	start := strings.Index(value, "[")
	end := strings.LastIndex(value, "]")
	if start >= 0 && end > start {
		return value[start : end+1]
	}
	start = strings.Index(value, "{")
	end = strings.LastIndex(value, "}")
	if start >= 0 && end > start {
		return value[start : end+1]
	}
	return ""
}

func normalizeInstantLLMFindings(findings []instantFinding, code string) []instantFinding {
	for i := range findings {
		findings[i].Scanner = firstNonEmpty(findings[i].Scanner, "ai_llm")
		findings[i].Severity = normalizeInstantSeverity(findings[i].Severity)
		if findings[i].LineNumber < 1 {
			findings[i].LineNumber = 1
		}
		if strings.TrimSpace(findings[i].FunctionCode) == "" {
			findings[i].FunctionCode = instantFunctionAroundLine(code, findings[i].LineNumber)
		}
		if strings.TrimSpace(findings[i].CodeSnippet) == "" {
			findings[i].CodeSnippet = instantLine(code, findings[i].LineNumber)
		}
		if findings[i].Confidence <= 0 || findings[i].Confidence > 1 {
			findings[i].Confidence = 0.75
		}
	}
	return findings
}

func mergeInstantFindings(base, llm []instantFinding) []instantFinding {
	if len(llm) == 0 {
		return base
	}
	merged := append([]instantFinding{}, base...)
	index := map[string]int{}
	for i, finding := range merged {
		index[instantFindingKey(finding)] = i
	}
	for _, finding := range llm {
		key := instantFindingKey(finding)
		if pos, ok := index[key]; ok {
			merged[pos] = mergeInstantFinding(merged[pos], finding)
			continue
		}
		index[key] = len(merged)
		merged = append(merged, finding)
	}
	return merged
}

func instantFindingKey(finding instantFinding) string {
	return strings.ToLower(strings.TrimSpace(finding.Title)) + "|" + fmt.Sprintf("%d", finding.LineNumber)
}

func mergeInstantFinding(base, update instantFinding) instantFinding {
	if strings.TrimSpace(update.Scanner) != "" {
		base.Scanner = update.Scanner
	}
	if strings.TrimSpace(update.Description) != "" {
		base.Description = update.Description
	}
	if strings.TrimSpace(update.DataFlow) != "" {
		base.DataFlow = update.DataFlow
	}
	if strings.TrimSpace(update.FunctionCode) != "" {
		base.FunctionCode = update.FunctionCode
	}
	if strings.TrimSpace(update.Suggestion) != "" {
		base.Suggestion = update.Suggestion
	}
	if strings.TrimSpace(update.FixCode) != "" {
		base.FixCode = update.FixCode
	}
	if strings.TrimSpace(update.POC) != "" {
		base.POC = update.POC
	}
	if update.Confidence > base.Confidence {
		base.Confidence = update.Confidence
	}
	return base
}

func truncateInstantCode(code string, maxRunes int) string {
	runes := []rune(code)
	if len(runes) <= maxRunes {
		return code
	}
	return string(runes[:maxRunes]) + "\n\n[truncated]"
}

func instantLine(code string, line int) string {
	lines := strings.Split(code, "\n")
	if line < 1 || line > len(lines) {
		return ""
	}
	return strings.TrimSpace(lines[line-1])
}

func instantFunctionAroundLine(code string, line int) string {
	lines := strings.Split(code, "\n")
	if len(lines) == 0 {
		return ""
	}
	if line < 1 {
		line = 1
	}
	if line > len(lines) {
		line = len(lines)
	}
	start := line - 1
	for i := start; i >= 0 && start-i <= 80; i-- {
		trimmed := strings.TrimSpace(lines[i])
		if strings.HasPrefix(trimmed, "def ") || strings.HasPrefix(trimmed, "async def ") ||
			strings.HasPrefix(trimmed, "func ") || strings.Contains(trimmed, " function ") ||
			strings.HasPrefix(trimmed, "function ") || strings.Contains(trimmed, "=>") ||
			strings.Contains(trimmed, "{") {
			start = i
			break
		}
	}
	end := line - 1
	for i := end; i < len(lines) && i-start <= 160; i++ {
		end = i
		if strings.TrimSpace(lines[i]) == "}" {
			break
		}
	}
	return strings.Join(lines[start:end+1], "\n")
}

func normalizeInstantSeverity(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	switch value {
	case "critical", "high", "medium", "low", "info":
		return value
	default:
		return "medium"
	}
}

func instantSummary(findings []instantFinding) string {
	counts := map[string]int{}
	for _, finding := range findings {
		counts[finding.Severity]++
	}
	return fmt.Sprintf("total=%d critical=%d high=%d medium=%d low=%d info=%d",
		len(findings), counts["critical"], counts["high"], counts["medium"], counts["low"], counts["info"])
}

func instantMarkdownReport(item *models.InstantAnalysis, findings []instantFinding) string {
	var b strings.Builder
	b.WriteString("# Instant Analysis Report\n\n")
	b.WriteString(fmt.Sprintf("- Title: %s\n- Language: %s\n- Created At: %s\n- Summary: %s\n\n",
		item.Title, item.Language, item.CreatedAt.Format(time.RFC3339), item.Summary))
	for i, finding := range findings {
		b.WriteString(fmt.Sprintf("## %d. [%s] %s\n\n", i+1, finding.Severity, finding.Title))
		b.WriteString(fmt.Sprintf("- Scanner: %s\n- Line: %d\n- Category: %s\n- CWE: %s\n\n", finding.Scanner, finding.LineNumber, finding.Category, finding.CWE))
		b.WriteString(finding.Description + "\n\n")
		if finding.DataFlow != "" {
			b.WriteString("### Data Flow\n\n" + finding.DataFlow + "\n\n")
		}
		if finding.CodeSnippet != "" {
			b.WriteString("### Problem Code\n\n```\n" + firstNonEmpty(finding.FunctionCode, finding.CodeSnippet) + "\n```\n\n")
		}
		if finding.Suggestion != "" {
			b.WriteString("### Fix Suggestion\n\n" + finding.Suggestion + "\n\n")
		}
		if finding.FixCode != "" {
			b.WriteString("### Fix Code Reference\n\n```\n" + finding.FixCode + "\n```\n\n")
		}
		if finding.POC != "" {
			b.WriteString("### PoC / Verification\n\n" + finding.POC + "\n\n")
		}
	}
	return b.String()
}

func instantHTMLReport(item *models.InstantAnalysis, findings []instantFinding) string {
	return markdownToStyledHTML("Instant Analysis", instantMarkdownReport(item, findings))
}
