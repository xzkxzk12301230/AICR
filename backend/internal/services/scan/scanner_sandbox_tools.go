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
// 调用 Semgrep、Bandit、Gitleaks 等外部安全工具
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

	// 执行所有适用的工具
	results := tools.RunAllObserved(ctx, codePath, ".", language, 0, func(event sandbox.ToolRunEvent) {
		recordSandboxToolRunEvent(db, task, event)
	})
	if scanJoernEnabled(task) && ctx.Err() == nil {
		results = append(results, runObservedSandboxTool(db, task, "joern", func() sandbox.ToolScanResult { return tools.RunJoern(ctx, codePath, 0) }))
	}

	var findings []models.Finding
	for _, result := range results {
		if isScanCancelled(db, task.ID) {
			break
		}
		log.Printf("[Scan %s] 工具 %s: success=%v, findings=%d, error=%s",
			task.ID, result.Tool, result.Success, len(result.Findings), result.Error)
		if strings.TrimSpace(result.Error) != "" {
			recordScanWarning(db, task, fmt.Sprintf("沙箱工具 %s 未成功完成：%s", result.Tool, firstNonEmpty(result.Error, "进程返回非零退出码")))
		}

		for _, tf := range result.Findings {
			if (strings.EqualFold(result.Tool, "gitleaks") || strings.EqualFold(result.Tool, "trufflehog")) &&
				!secretToolFindingHasLocalProof(codePath, tf) {
				continue
			}
			findings = append(findings, modelFindingFromExternalTool(task, codePath, result, tf))
		}
	}

	log.Printf("[Scan %s] 沙箱工具扫描完成，共发现 %d 个问题", task.ID, len(findings))
	return findings
}

func recordSandboxToolRunEvent(db *gorm.DB, task *models.ScanTask, event sandbox.ToolRunEvent) {
	tool := firstNonEmpty(event.Tool, event.Result.Tool, "unknown")
	if event.Status == "started" {
		log.Printf("[Scan %s] sandbox tool %s started", task.ID, tool)
		metadata := map[string]interface{}{"tool": tool, "timeout_seconds": sandbox.DefaultManager().Timeout()}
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
	success := strings.TrimSpace(event.Result.Error) == ""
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
		message += "，错误=" + event.Result.Error
	}
	log.Printf("[Scan %s] %s", task.ID, message)
	metadata := map[string]interface{}{
		"tool":             tool,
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
	if task.ScanType == "agent" {
		recordAgentEvent(db, task.ID, "tool_"+status, "analysis", "Analysis Agent", "sandbox", tool, status, message, metadata)
		// Persist each completed tool independently. No raw stdout/credentials
		// are copied; parsed evidence survives even if another tool later stalls.
		recordAgentCheckpoint(db, task.ID, tool, "Sandbox Tool", "sandbox_tool_result", len(event.Result.Findings), map[string]interface{}{
			"tool": tool, "success": success, "error": event.Result.Error,
			"duration_ms": durationMS, "findings": event.Result.Findings,
			"source_excluded_paths": event.Result.ExcludedPaths,
		})
	} else {
		events.PublishScanEvent(context.Background(), task.ID, map[string]interface{}{
			"event": "tool_" + status, "phase": "sandbox", "tool": tool, "status": status,
			"message": message, "metadata": metadata,
		})
	}
}
