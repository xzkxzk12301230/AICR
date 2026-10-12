package ai

import (
	"context"
	"strings"
	"testing"
)

func TestScannerSourceRoleContractSurvivesSavedPromptAndMixedFiles(t *testing.T) {
	for _, source := range []string{
		"File: UserMapper.xml\n```xml\nLine 1 | <mapper><select id=\"search\">SELECT * FROM users ORDER BY ${column}</select></mapper>\n```",
		"File: actions.tsx\n```tsx\nLine 1 | 'use server';\nLine 2 | export async function action() { return db.query(sql); }\n```",
		"File: web.xml\n```xml\nLine 1 | <session-config><cookie-config><http-only>false</http-only></cookie-config></session-config>\n```",
	} {
		base := &scannerPromptCaptureAdapter{}
		agent := &ScannerAgent{llm: NewBudgetedAdapter(base, RuntimeConfig{ContextWindow: 32768, MaxTokens: 8192})}
		_, err := agent.Execute(context.Background(), AgentInput{Files: []string{source}, Context: map[string]string{"prompt.scanner": "旧自定义模板：XML 仅检查密钥；TSX 仅检查 XSS。"}})
		if err != nil {
			t.Fatal(err)
		}
		if len(base.messages) != 1 {
			t.Fatalf("unexpected provider calls: %d", len(base.messages))
		}
		prompt := base.messages[0][1].Content
		for _, required := range []string{"overrides earlier file-extension restrictions", "MyBatis Mapper XML", "JSX/TSX/Vue/Svelte", "cookie/session", source} {
			if !strings.Contains(prompt, required) {
				t.Fatalf("saved prompt omitted source or role policy %q", required)
			}
		}
		if strings.Count(prompt, source) != 1 {
			t.Fatal("source was duplicated or removed while applying the role policy")
		}
	}
}
