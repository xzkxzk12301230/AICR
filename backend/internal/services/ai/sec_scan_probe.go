package ai

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// MaxLLMRequestTimeoutSeconds bounds one LLM request. 1200 s lets a reasoning
// model deliver up to a 64K-token reply (or finish slow 32K thinking under
// gateway load) without premature request timeout (see completionTimeoutCeiling);
// the settings form uses the same limit.
const MaxLLMRequestTimeoutSeconds = 1200

// Scan probe deliberately retains the model's default thinking behavior and
// scan output budget. Only synthetic code is sent; no repository is uploaded.
func TestSECScanConnection(ctx context.Context, base, key, model string, stream bool, timeout, contextWindow int) TestConnectionResult {
	started := time.Now()
	if model == "" {
		model = SECLLMDefaultModel
	}
	if timeout < 30 {
		timeout = 150
	}
	if timeout > MaxLLMRequestTimeoutSeconds {
		timeout = MaxLLMRequestTimeoutSeconds
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(timeout)*time.Second)
	defer cancel()
	a := &OpenAIAdapter{provider: SECLLMProvider, baseURL: base, apiKey: strings.TrimSpace(key), model: model, streamResponses: stream, timeout: time.Duration(timeout) * time.Second, params: llmParams{MaxTokens: DynamicMaxOutputTokens(contextWindow), TopP: 1}}
	messages := []Message{{Role: "system", Content: `You are a code security auditor. Return exactly a JSON object with a findings array. Each finding must contain title and evidence strings. Do not include markdown.`}, {Role: "user", Content: "Audit this synthetic Java example. Assess SQL injection and give code evidence: class Example { void lookup(String userInput, java.sql.Statement stmt) throws Exception { stmt.executeQuery(\"SELECT * FROM users WHERE name='\" + userInput + \"'\"); } }"}}
	observed, observation := observeCompletion(ctx)
	response, err := a.Chat(observed, messages)
	if err == nil && observation.truncated {
		err = fmt.Errorf("扫描式测试输出被截断")
	}
	if err == nil {
		err = validateScanProbe(response)
	}
	result := TestConnectionResult{Success: err == nil, Latency: time.Since(started).Milliseconds(), Message: "扫描式测试通过：使用所选模型默认思考行为和扫描输出预算；不代表大项目必然成功"}
	if err != nil {
		result.Message = "扫描式测试失败：" + err.Error()
	}
	return result
}

func validateScanProbe(response string) error {
	var value struct {
		Findings *[]struct {
			Title    string `json:"title"`
			Evidence string `json:"evidence"`
		} `json:"findings"`
	}
	if json.Unmarshal([]byte(response), &value) != nil || value.Findings == nil || len(*value.Findings) == 0 {
		return fmt.Errorf("未返回有效结构化 findings 或未识别合成样例风险")
	}
	for _, finding := range *value.Findings {
		if strings.TrimSpace(finding.Title) == "" || strings.TrimSpace(finding.Evidence) == "" {
			return fmt.Errorf("测试结果缺少名称或证据")
		}
	}
	return nil
}
