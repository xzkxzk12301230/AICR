package ai

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
)

// PlanAgent builds an auditable plan from the actual project file inventory.
// It deliberately avoids claiming that an LLM plan ran when only static
// metadata is available.
type PlanAgent struct {
	Ctx *BrainContext
}

func (a *PlanAgent) Name() string {
	return "PlanAgent"
}

func (a *PlanAgent) Run(ctx context.Context, input map[string]interface{}) (map[string]interface{}, error) {
	if a.Ctx == nil {
		return nil, fmt.Errorf("brain context is required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	languageSet := map[string]bool{}
	if language := strings.TrimSpace(strings.ToLower(a.Ctx.Language)); language != "" && language != "multi" {
		languageSet[language] = true
	}
	for _, file := range a.Ctx.Files {
		if language := languageForPlanExtension(filepath.Ext(file)); language != "" {
			languageSet[language] = true
		}
	}
	languages := sortedPlanKeys(languageSet)
	if len(languages) == 0 {
		languages = []string{"unknown"}
	}

	riskSet := map[string]bool{
		"Broken Access Control": true,
		"Secret Exposure":       true,
	}
	for _, language := range languages {
		switch language {
		case "javascript", "typescript", "php", "python", "ruby", "java", "go", "csharp":
			riskSet["SQL Injection"] = true
			riskSet["Command Injection"] = true
			riskSet["Path Traversal"] = true
			riskSet["SSRF"] = true
		case "html", "vue", "svelte":
			riskSet["Cross-Site Scripting (XSS)"] = true
			riskSet["Open Redirect"] = true
		}
	}
	riskCategories := sortedPlanKeys(riskSet)

	plan := map[string]interface{}{
		"languages":       languages,
		"risk_categories": riskCategories,
		"file_count":      len(a.Ctx.Files),
		"source":          "project_inventory",
		"status":          "completed",
	}
	planBytes, _ := json.Marshal(plan)
	fmt.Printf("[PlanAgent] Generated project-derived plan: %s\n", string(planBytes))
	a.Ctx.SharedKV["plan"] = plan

	return map[string]interface{}{"plan": plan}, nil
}

func languageForPlanExtension(extension string) string {
	switch strings.ToLower(extension) {
	case ".py":
		return "python"
	case ".js", ".jsx":
		return "javascript"
	case ".ts", ".tsx":
		return "typescript"
	case ".java", ".kt":
		return "java"
	case ".go":
		return "go"
	case ".php":
		return "php"
	case ".rb":
		return "ruby"
	case ".cs":
		return "csharp"
	case ".html":
		return "html"
	case ".vue":
		return "vue"
	case ".svelte":
		return "svelte"
	default:
		return ""
	}
}

func sortedPlanKeys(values map[string]bool) []string {
	result := make([]string, 0, len(values))
	for value := range values {
		result = append(result, value)
	}
	sort.Strings(result)
	return result
}
