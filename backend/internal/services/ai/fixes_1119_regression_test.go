package ai

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestMyBatisPlaceholderExecutableInBlindConfirmation(t *testing.T) {
	f := FindingInput{
		FilePath: "mapper_xml/UserBusinessMapper.xml",
		RepositoryEvidence: &RepositoryEvidence{
			References: []RepositorySourceReference{{
				FilePath: "mapper_xml/UserBusinessMapper.xml",
				Line:     59,
				EndLine:  62,
				Code:     "and ${criterion.condition}\n<foreach collection=\"criterion.value\" item=\"listItem\">\n  #{listItem}\n</foreach>",
			}},
		},
	}
	node := FindingChainNode{
		FilePath: "mapper_xml/UserBusinessMapper.xml",
		Line:     61,
		Role:     "defense",
		Evidence: "#{listItem}",
	}
	_, executable, quoted := confirmationNodeQuote(f, node)
	if !quoted || strings.TrimSpace(executable) == "" {
		t.Fatalf("MyBatis #{listItem} in XML should be executable, got quoted=%v executable=%q", quoted, executable)
	}
}

func TestStorageWriteCallRecognizesFrontendLsAndCookieSet(t *testing.T) {
	for _, code := range []string{
		"Vue.ls.set('cache_password', values.password)",
		"Cookies.set('token', pwd)",
		"localStorage.setItem('pwd', values.password)",
		"document.cookie = 'pwd=' + values.password",
	} {
		if !storageExecutableWrite(code) {
			t.Fatalf("expected storageExecutableWrite=true for %q", code)
		}
	}
	if storageExecutableWrite("user.setName(values.name)") {
		t.Fatal("ordinary setter must not match storageExecutableWrite")
	}
}

func TestCompletionRecoveryScopeNormalizesEvidenceRoundSuffix(t *testing.T) {
	adapter := &OpenAIAdapter{provider: SECLLMProvider, baseURL: "https://example.invalid", model: "agent"}
	budget := PromptBudget{ContextWindow: 390000, MaxOutput: 16384, SafetyMargin: 4096}
	baseCtx := WithLLMTaskID(context.Background(), "task-1119")
	s0 := completionRecoveryScope(WithLLMRequestMetadata(baseCtx, LLMRequestMetadata{Stage: "analyzer", UnitID: "aicr-abc123"}), adapter, budget)
	s1 := completionRecoveryScope(WithLLMRequestMetadata(baseCtx, LLMRequestMetadata{Stage: "analyzer", UnitID: "aicr-abc123-evidence-1"}), adapter, budget)
	s3 := completionRecoveryScope(WithLLMRequestMetadata(baseCtx, LLMRequestMetadata{Stage: "analyzer", UnitID: "aicr-abc123-evidence-3"}), adapter, budget)
	other := completionRecoveryScope(WithLLMRequestMetadata(baseCtx, LLMRequestMetadata{Stage: "analyzer", UnitID: "aicr-other"}), adapter, budget)
	if s0 == "" || s0 != s1 || s0 != s3 {
		t.Fatalf("evidence round suffix broke recovery scope reuse: s0=%q s1=%q s3=%q", s0, s1, s3)
	}
	if s0 == other {
		t.Fatal("distinct candidates collapsed to same scope")
	}
}

func TestFastPlainHTTPResetsAnnotateWAFHint(t *testing.T) {
	oldTransient, oldGateway := llmTransientRetryDelays, llmGatewayRetryDelays
	llmTransientRetryDelays = []time.Duration{0, 0}
	llmGatewayRetryDelays = []time.Duration{0, 0}
	defer func() { llmTransientRetryDelays, llmGatewayRetryDelays = oldTransient, oldGateway }()

	rawErr := fmt.Errorf("LLM request failed: %w", &url.Error{Op: "Post", URL: "http://222.66.108.173/apigateway/sec-llm-api/v1/chat/completions", Err: syscall.ECONNRESET})
	base := &budgetTestLLM{err: rawErr}
	_, got := ChatWithTransientRetry(context.Background(), base, nil)
	if got == nil || !errors.Is(got, syscall.ECONNRESET) || !strings.Contains(got.Error(), "WAF/IPS") {
		t.Fatalf("expected wrapped ECONNRESET with WAF/IPS diagnostic hint, got: %v", got)
	}
}

type splitOnKeywordResetLLM struct {
	keyword string
	calls   int
}

func (l *splitOnKeywordResetLLM) Chat(_ context.Context, messages []Message) (string, error) {
	l.calls++
	for _, m := range messages {
		if strings.Contains(m.Content, l.keyword) {
			return "", fmt.Errorf("LLM request failed: %w", &url.Error{Op: "Post", URL: "http://gateway.invalid/v1/chat/completions", Err: syscall.ECONNRESET})
		}
	}
	return "[]", nil
}
func (l *splitOnKeywordResetLLM) ChatStream(ctx context.Context, messages []Message, onChunk func(string)) error {
	resp, err := l.Chat(ctx, messages)
	if err == nil && onChunk != nil {
		onChunk(resp)
	}
	return err
}
func (l *splitOnKeywordResetLLM) Name() string { return "split-reset-fixture" }

func TestScannerSplitsBatchOnPeerResetError(t *testing.T) {
	oldTransient, oldGateway := llmTransientRetryDelays, llmGatewayRetryDelays
	llmTransientRetryDelays = nil
	llmGatewayRetryDelays = nil
	defer func() { llmTransientRetryDelays, llmGatewayRetryDelays = oldTransient, oldGateway }()

	llm := &splitOnKeywordResetLLM{keyword: "Runtime.getRuntime().exec"}
	agent := &ScannerAgent{llm: llm}
	output, err := agent.Execute(context.Background(), AgentInput{
		Files: []string{
			"File: SafeA.java\n1 | class SafeA {}",
			"File: ComputerInfo.java\n1 | Runtime.getRuntime().exec(cmd);",
		},
		WorkerLimit: 1,
	})
	if err != nil {
		t.Fatalf("scanner aborted instead of isolating single reset file: %v", err)
	}
	partial, failedBatches := agentOutputPartial(output)
	if !partial || failedBatches != 1 {
		t.Fatalf("expected only the single offending file batch to remain failed: partial=%v failed=%d meta=%+v", partial, failedBatches, output.Metadata)
	}
	if llm.calls < 3 {
		t.Fatalf("expected batch split to scan SafeA.java independently, calls=%d", llm.calls)
	}
}

func TestBusinessChainInstructionUsesEvidenceLineSchema(t *testing.T) {
	if strings.Contains(businessChainInstruction, `"evidence_offset":0`) {
		t.Fatal("businessChainInstruction still contains conflicting evidence_offset:0 example")
	}
	if !strings.Contains(businessChainInstruction, `"evidence_line":123`) {
		t.Fatal("businessChainInstruction must demonstrate evidence_line in its JSON schema")
	}
}
