// Package sandbox - 代码执行验证
// 在沙箱中执行 LLM 编写的测试代码，用于漏洞验证和 PoC 执行
package sandbox

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
)

// CodeExecutionResult 代码执行结果
type CodeExecutionResult struct {
	Success  bool   `json:"success"`
	Language string `json:"language"`
	Stdout   string `json:"stdout"`
	Stderr   string `json:"stderr"`
	ExitCode int    `json:"exit_code"`
	Error    string `json:"error,omitempty"`
	Duration int    `json:"duration_ms"`
	// 漏洞验证分析
	Vulnerable bool     `json:"vulnerable"`
	Evidence   []string `json:"evidence,omitempty"`
}

// CodeExecutor 代码执行器
type CodeExecutor struct {
	manager *Manager
}

// NewCodeExecutor 创建代码执行器
func NewCodeExecutor(m *Manager) *CodeExecutor {
	if m == nil {
		m = DefaultManager()
	}
	return &CodeExecutor{manager: m}
}

// RunCode 在沙箱中执行代码
// language: python, php, javascript, ruby, go, java, bash
func (e *CodeExecutor) RunCode(ctx context.Context, code, language string, timeout int) CodeExecutionResult {
	if !e.manager.IsAvailable() {
		return CodeExecutionResult{
			Success:  false,
			Language: language,
			Error:    "Docker 不可用",
			ExitCode: -1,
		}
	}

	if timeout <= 0 {
		timeout = 120 // 代码执行默认 120 秒
	}

	// 转义代码中的单引号
	escapedCode := strings.ReplaceAll(code, "'", "'\\''")

	cmd := e.buildCommand(language, escapedCode)
	if cmd == "" {
		return CodeExecutionResult{
			Success:  false,
			Language: language,
			Error:    fmt.Sprintf("不支持的语言: %s", language),
			ExitCode: -1,
		}
	}

	// Model-written code runs under the exec runtime (gVisor when configured).
	result := e.manager.ExecuteUntrustedCode(ctx, cmd, "", timeout)

	execResult := CodeExecutionResult{
		Success:  result.Success,
		Language: language,
		Stdout:   result.Stdout,
		Stderr:   result.Stderr,
		ExitCode: result.ExitCode,
		Error:    result.Error,
	}

	// 分析输出，检测漏洞特征
	execResult.Vulnerable, execResult.Evidence = analyzeVulnEvidence(result.Stdout, result.Stderr)

	return execResult
}

// buildCommand 根据语言构建执行命令
func (e *CodeExecutor) buildCommand(language, escapedCode string) string {
	switch strings.ToLower(language) {
	case "python", "py":
		return fmt.Sprintf("python3 -c '%s'", escapedCode)
	case "php":
		// php -r 不需要 <?php 标签
		return fmt.Sprintf("php -r '%s'", escapedCode)
	case "javascript", "js", "node":
		return fmt.Sprintf("node -e '%s'", escapedCode)
	case "ruby", "rb":
		return fmt.Sprintf("ruby -e '%s'", escapedCode)
	case "bash", "sh", "shell":
		return fmt.Sprintf("bash -c '%s'", escapedCode)
	case "go", "golang":
		// Go 需要写完整 package main，使用临时文件
		return fmt.Sprintf("echo '%s' > /tmp/test.go && cd /tmp && go run test.go", escapedCode)
	case "java":
		// Java 需要写完整 class
		return fmt.Sprintf("echo '%s' > /tmp/Main.java && cd /tmp && javac Main.java && java Main", escapedCode)
	default:
		return ""

	}
}

// analyzeVulnEvidence 分析输出，检测漏洞特征
// 通用漏洞特征检测，不硬编码 payload
func analyzeVulnEvidence(stdout, stderr string) (bool, []string) {
	var evidence []string
	if proof, ok := parseStructuredDynamicProof(stdout); ok {
		evidence = append(evidence, proof.Evidence...)
		evidence = append(evidence, "structured exploit/control proof accepted")
		return true, evidence
	}

	vulnerable := false

	combined := strings.ToLower(stdout + "\n" + stderr)

	// 命令执行成功特征
	cmdExecIndicators := []string{
		"uid=", "root:", "www-data", "nobody", "daemon",
		"/bin/sh", "/bin/bash", "/etc/passwd",
	}
	for _, indicator := range cmdExecIndicators {
		if strings.Contains(combined, indicator) {
			evidence = append(evidence, fmt.Sprintf("检测到命令执行特征: %s", indicator))
		}
	}

	// SQL 注入特征
	sqlIndicators := []string{
		"sql syntax", "mysql_fetch", "ora-01756",
		"pg_query", "sqlite3::query",
		"you have an error in your sql syntax",
	}
	for _, indicator := range sqlIndicators {
		if strings.Contains(combined, indicator) {
			evidence = append(evidence, fmt.Sprintf("检测到 SQL 注入特征: %s", indicator))
		}
	}

	// 文件包含/路径穿越特征
	fileIndicators := []string{
		"failed to open stream", "no such file or directory",
		"permission denied", "is a directory",
	}
	for _, indicator := range fileIndicators {
		if strings.Contains(combined, indicator) {
			evidence = append(evidence, fmt.Sprintf("检测到文件操作特征: %s", indicator))
			// 文件操作特征不一定是漏洞，但记录
		}
	}

	// 自定义标记：LLM 可在代码中输出 [VULN] 标记

	return vulnerable, evidence
}

// RunCodeWithProject 在项目上下文中执行代码（挂载项目目录）
// 用于测试项目中的特定函数
func (e *CodeExecutor) RunCodeWithProject(ctx context.Context, code, language, projectRoot string, timeout int) CodeExecutionResult {
	if !e.manager.IsAvailable() {
		return CodeExecutionResult{
			Success:  false,
			Language: language,
			Error:    "Docker 不可用",
			ExitCode: -1,
		}
	}

	if timeout <= 0 {
		timeout = 120
	}

	escapedCode := strings.ReplaceAll(code, "'", "'\\''")
	cmd := e.buildCommand(language, escapedCode)
	if cmd == "" {
		return CodeExecutionResult{
			Success:  false,
			Language: language,
			Error:    fmt.Sprintf("不支持的语言: %s", language),
			ExitCode: -1,
		}
	}

	// 挂载项目目录；模型编写的代码使用 exec 运行时（配置后为 gVisor）且无网络
	result := e.manager.ExecuteUntrustedCode(ctx, cmd, projectRoot, timeout)

	execResult := CodeExecutionResult{
		Success:  result.Success,
		Language: language,
		Stdout:   result.Stdout,
		Stderr:   result.Stderr,
		ExitCode: result.ExitCode,
		Error:    result.Error,
	}

	execResult.Vulnerable, execResult.Evidence = analyzeVulnEvidence(result.Stdout, result.Stderr)
	return execResult
}

type structuredDynamicProof struct {
	Vulnerable         bool     `json:"vulnerable"`
	ExploitObservation string   `json:"exploit_observation"`
	ControlObservation string   `json:"control_observation"`
	Evidence           []string `json:"evidence"`
}

func parseStructuredDynamicProof(stdout string) (structuredDynamicProof, bool) {
	for _, line := range strings.Split(stdout, "\n") {
		line = strings.TrimSpace(line)
		var raw string
		switch {
		case strings.HasPrefix(line, "AICR_PROOF="):
			raw = strings.TrimSpace(strings.TrimPrefix(line, "AICR_PROOF="))
		case strings.HasPrefix(line, "AICR_PROOF:"):
			raw = strings.TrimSpace(strings.TrimPrefix(line, "AICR_PROOF:"))
		default:
			continue
		}
		var proof structuredDynamicProof
		if json.Unmarshal([]byte(raw), &proof) != nil || !proof.Vulnerable {
			continue
		}
		exploit := strings.TrimSpace(proof.ExploitObservation)
		control := strings.TrimSpace(proof.ControlObservation)
		if exploit != "" && control != "" && exploit != control {
			return proof, true
		}
	}
	return structuredDynamicProof{}, false
}
