package scan

import (
	"context"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/events"
	"github.com/aicr/platform/internal/services/sandbox"
	"gorm.io/gorm"
)

// runSandboxToolsScan 执行沙箱工具扫描
// 调用 Semgrep、Bandit、Gitleaks 等外部安全工具。
// 已按（工具、目标）持久化且源码指纹/配置未变的检查点结果直接复用，
// 只有暂停前未完成的工具才会重新启动沙箱容器。
func runSandboxToolsScan(db *gorm.DB, task *models.ScanTask, codePath, language string) []models.Finding {
	manager := sandbox.DefaultManager()
	if !manager.IsAvailable() {
		diagnosis := manager.Diagnosis()
		log.Printf("[Scan %s] Docker 沙箱不可用，跳过工具扫描: %s", task.ID, diagnosis)
		recordScanWarning(db, task, "已跳过沙箱安全工具："+diagnosis)
		return nil
	}

	log.Printf("[Scan %s] Docker 沙箱可用，开始工具扫描 (language=%s)", task.ID, language)

	tools := sandbox.NewExternalTools(manager)
	ctx, stop := scanExecutionContext(db, task.ID)
	defer stop()

	scope := sandboxToolCheckpointScope(task, language)
	restored := restoreSandboxToolResults(db, task.ID, scope)
	if len(restored) > 0 {
		log.Printf("[Scan %s] sandbox tool resume: reusing %d persisted tool result(s), scope=%s", task.ID, len(restored), scope[:12])
	}
	skip := func(tool, target string) bool {
		_, done := restored[sandboxToolJobKey(tool, target)]
		return done
	}
	observer := func(event sandbox.ToolRunEvent) {
		recordSandboxToolRunEvent(db, task, codePath, scope, event)
	}

	// 执行所有适用的工具；已恢复的工具不再排队
	results := tools.RunAllObservedFiltered(ctx, codePath, ".", language, 0, observer, skip)
	results = appendRestoredSandboxToolResults(db, task, restored, results)
	if scanJoernEnabled(task) && ctx.Err() == nil {
		if _, done := restored[sandboxToolJobKey("joern", sandboxToolRootTarget)]; !done {
			results = append(results, runObservedSandboxTool(db, task, codePath, scope, "joern", sandboxToolRootTarget, func() sandbox.ToolScanResult { return tools.RunJoern(ctx, codePath, 0) }))
		}
	}

	findings := collectSandboxToolFindings(db, task, codePath, results)

	log.Printf("[Scan %s] 沙箱工具扫描完成，共发现 %d 个问题", task.ID, len(findings))
	return findings
}

func collectSandboxToolFindings(db *gorm.DB, task *models.ScanTask, codePath string, results []sandbox.ToolScanResult) []models.Finding {
	var findings []models.Finding
	for _, result := range results {
		if isScanCancelled(db, task.ID) {
			break
		}
		log.Printf("[Scan %s] 工具 %s: success=%v, findings=%d, error=%s",
			task.ID, result.Tool, result.Success, len(result.Findings), result.Error)
		if !result.Success || strings.TrimSpace(result.Error) != "" {
			recordScanWarning(db, task, fmt.Sprintf("沙箱工具 %s 未成功完成：%s", result.Tool, firstNonEmpty(strings.TrimSpace(result.Error), "进程未成功完成（无详细错误输出）")))
		}

		for _, tf := range result.Findings {
			if (strings.EqualFold(result.Tool, "gitleaks") || strings.EqualFold(result.Tool, "trufflehog")) &&
				!tf.SecretProof && !secretToolFindingHasLocalProof(codePath, tf) {
				continue
			}
			findings = append(findings, modelFindingFromExternalTool(task, codePath, result, tf))
		}
	}
	return findings
}

func recordSandboxToolRunEvent(db *gorm.DB, task *models.ScanTask, codePath, scope string, event sandbox.ToolRunEvent) {
	tool := firstNonEmpty(event.Tool, event.Result.Tool, "unknown")
	target := firstNonEmpty(strings.TrimSpace(event.Target), sandboxToolRootTarget)
	if event.Status == "started" {
		log.Printf("[Scan %s] sandbox tool %s started", task.ID, tool)
		metadata := map[string]interface{}{"tool": tool, "target": target, "timeout_seconds": sandbox.DefaultManager().Timeout()}
		if tool == "trufflehog" {
			metadata["timeout_seconds"] = sandbox.TruffleHogTimeoutSeconds(0, sandbox.DefaultManager().Timeout())
		}
		if task.ScanType == "agent" {
			recordAgentEvent(db, task.ID, "tool_started", "analysis", "Analysis Agent", "sandbox", tool, "started",
				fmt.Sprintf("Sandbox tool %s started", tool), metadata)
		} else {
			events.PublishScanEvent(context.Background(), task.ID, map[string]interface{}{
				"event": "tool_started", "phase": "sandbox", "tool": tool, "status": "started",
				"message": fmt.Sprintf("沙箱工具 %s 已启动", tool), "metadata": metadata,
			})
		}
		return
	}
	success := event.Result.Success && strings.TrimSpace(event.Result.Error) == ""
	status := "completed"
	if !success {
		status = "failed"
	}
	durationMS := event.Duration.Milliseconds()
	statusLabel := "已完成"
	if !success {
		statusLabel = "失败"
	}
	message := fmt.Sprintf("沙箱工具 %s %s：发现数=%d，耗时=%s", tool, statusLabel, len(event.Result.Findings), event.Duration.Round(time.Millisecond))
	if len(event.Result.ExcludedPaths) > 0 {
		message += fmt.Sprintf("，按源码策略跳过构建产物/依赖路径=%d（不计为已扫描）", len(event.Result.ExcludedPaths))
	}
	if !success {
		message += "，错误=" + firstNonEmpty(strings.TrimSpace(event.Result.Error), "进程未成功完成（无详细错误输出）")
	}
	log.Printf("[Scan %s] %s", task.ID, message)
	metadata := map[string]interface{}{
		"tool":             tool,
		"target":           target,
		"success":          success,
		"findings":         len(event.Result.Findings),
		"error":            event.Result.Error,
		"duration_ms":      durationMS,
		"duration_seconds": event.Duration.Seconds(),
	}
	if len(event.Result.ExcludedPaths) > 0 {
		metadata["source_excluded_count"] = len(event.Result.ExcludedPaths)
		metadata["source_excluded_examples"] = event.Result.ExcludedPaths[:min(20, len(event.Result.ExcludedPaths))]
	}
	// Persist every completed tool independently for every scan type. No raw
	// stdout or credentials are copied; parsed evidence survives even if another
	// tool later stalls, and a resumed execution skips this tool entirely.
	saveSandboxToolCheckpoint(db, task, codePath, scope, target, event.Result, durationMS)
	if task.ScanType == "agent" {
		recordAgentEvent(db, task.ID, "tool_"+status, "analysis", "Analysis Agent", "sandbox", tool, status, message, metadata)
	} else {
		events.PublishScanEvent(context.Background(), task.ID, map[string]interface{}{
			"event": "tool_" + status, "phase": "sandbox", "tool": tool, "status": status,
			"message": message, "metadata": metadata,
		})
	}
}
