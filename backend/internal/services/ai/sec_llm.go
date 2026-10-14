package ai

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/aicr/platform/internal/config"
)

// Built-in gateway presets for the company deployment. A build distributed
// elsewhere overrides them with SEC_LLM_TEST_BASE_URL and
// SEC_LLM_PRODUCTION_BASE_URL instead of editing source.
const (
	SECLLMProvider          = "sec_llm"
	SECLLMTestBaseURL       = "http://222.66.108.176/apigateway/SEDTAIGC/sec-llm-api/v1"
	SECLLMProductionBaseURL = "http://222.66.108.173/apigateway/SEDTAIGC/sec-llm-api/v1"
	SECLLMDefaultModel      = "Qwen/Qwen3-235B-A22B"
)

func secLLMTestEndpoint() string {
	if config.Config != nil && strings.TrimSpace(config.Config.SECLLMTestBaseURL) != "" {
		return strings.TrimSpace(config.Config.SECLLMTestBaseURL)
	}
	return SECLLMTestBaseURL
}

func secLLMProductionEndpoint() string {
	if config.Config != nil && strings.TrimSpace(config.Config.SECLLMProductionBaseURL) != "" {
		return strings.TrimSpace(config.Config.SECLLMProductionBaseURL)
	}
	return SECLLMProductionBaseURL
}

var secLLMKeyPattern = regexp.MustCompile(`^[a-z0-9]{32}$`)

func ValidateSECLLMAPIKey(key string) error {
	if !secLLMKeyPattern.MatchString(strings.TrimSpace(key)) {
		return fmt.Errorf("内部 LLM API Key 必须是 32 位小写字母或数字，请只填写密钥，不要填写 Bearer 前缀")
	}
	return nil
}

// Preserve the gateway prefix; accept the documented root, /v1, or a pasted
// full chat endpoint. Do not silently discard URL credentials or query tokens.
func NormalizeSECLLMBaseURL(raw string) (string, error) {
	if strings.TrimSpace(raw) == "" {
		raw = secLLMTestEndpoint()
	}
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("内部 LLM Base URL 必须是无账号、查询参数或片段的 HTTP/HTTPS 网关地址")
	}
	path := strings.TrimRight(u.Path, "/")
	path = strings.TrimSuffix(path, "/chat/completions")
	if !strings.HasSuffix(path, "/v1") {
		path += "/v1"
	}
	u.Path, u.RawPath = path, ""
	return strings.TrimRight(u.String(), "/"), nil
}

func NewSECLLMAdapter() *OpenAIAdapter {
	a := &OpenAIAdapter{provider: SECLLMProvider, apiKey: strings.TrimSpace(config.Config.LLMAPIKey), params: currentLLMParams(), baseURL: config.Config.LLMBaseURL, model: strings.TrimSpace(config.Config.LLMModel), timeout: time.Duration(config.Config.LLMTimeout) * time.Second}
	a.streamResponses = config.Config.LLMStream
	if a.baseURL == "" {
		// The transport mode is snapshotted with the rest of the task config.
		a.baseURL = secLLMTestEndpoint()
	}
	if a.model == "" {
		a.model = SECLLMDefaultModel
	}
	if a.timeout <= 0 {
		a.timeout = 150 * time.Second
	}
	return a
}

func testSECLLM(ctx context.Context, baseURL, apiKey, model string, messages []Message, stream ...bool) (string, error) {
	// The existing generic 16-token health probe can consume its entire budget
	// in reasoning. Disable thinking for the documented hybrid Qwen probe only;
	// actual scans retain the model's default behavior except for the last
	// fallback after a runaway (see chatWithCompletionRecoveryObserved).
	a := &OpenAIAdapter{provider: SECLLMProvider, baseURL: baseURL, apiKey: strings.TrimSpace(apiKey), model: model, timeout: 30 * time.Second, params: llmParams{MaxTokens: 1024, TopP: 1}, disableThinking: model == "Qwen/Qwen3-235B-A22B"}
	a.streamResponses = len(stream) > 0 && stream[0]
	return a.Chat(ctx, messages)
}
