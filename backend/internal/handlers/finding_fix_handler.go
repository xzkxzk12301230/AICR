package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/aicr/platform/internal/middleware"
	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
	"github.com/aicr/platform/internal/services/scan"
	"github.com/gin-gonic/gin"
)

// A repeated click must not start two costly requests for the same finding.
// Entries exist only for active requests and are removed on every exit path.
var activeFindingFixRequests sync.Map

type findingFixGenerator func(context.Context, ai.LLMAdapter, string, models.Finding) (models.Finding, ai.FindingRemediation, error)

func (h *Handler) GenerateFindingFixCode(c *gin.Context) {
	h.generateFindingFixCode(c, scan.GenerateFindingRemediation)
}

func (h *Handler) generateFindingFixCode(c *gin.Context, generate findingFixGenerator) {
	var finding models.Finding
	if err := h.DB.Preload("ScanTask.Project").First(&finding, "id = ?", c.Param("id")).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return
	}
	project, ok := h.findingAccessProject(&finding)
	if !ok {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return
	}
	if !h.canWriteProject(c, project) {
		c.JSON(http.StatusForbidden, gin.H{"error": "project_write_forbidden"})
		return
	}
	if reason := findingFixExclusionReason(finding); reason != "" {
		c.JSON(http.StatusOK, ai.FindingRemediation{Status: "not_applicable", Reason: reason})
		return
	}
	if _, busy := activeFindingFixRequests.LoadOrStore(finding.ID, true); busy {
		c.JSON(http.StatusConflict, gin.H{"error": "fix_generation_in_progress", "message": "该漏洞的修复代码正在生成，请稍后查看。"})
		return
	}
	defer activeFindingFixRequests.Delete(finding.ID)

	runtime := ai.EffectiveRuntimeConfig(h.DB, middleware.GetUserID(c))
	if strings.TrimSpace(runtime.AnalyzerModel) != "" {
		runtime.Model = runtime.AnalyzerModel
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 5*time.Minute)
	defer cancel()
	ctx = ai.WithLLMTaskID(ctx, finding.ScanTaskID)
	var adapter ai.LLMAdapter
	if ai.RuntimeConfigAvailable(runtime) {
		adapter = ai.NewAdapterWithRuntimeConfig(runtime)
	}
	rootPath := ""
	if project != nil {
		switch strings.ToLower(strings.TrimSpace(project.RepoType)) {
		case "upload", "local":
			rootPath = strings.TrimSpace(project.RepoURL)
		}
	}
	updated, result, err := generate(ctx, adapter, rootPath, finding)
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": "fix_generation_failed", "message": "修复代码生成失败，请稍后重试。"})
		return
	}
	// Generated material is a proposal. It must never change the security
	// verdict, mark the finding fixed, or modify repository source.
	updates := map[string]interface{}{"finding_metadata": updated.FindingMetadata, "fix_code": result.FixCode, "fix_description": result.FixDescription}
	if err := h.DB.Model(&models.Finding{}).Where("id = ?", finding.ID).Updates(updates).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "fix_code_save_failed"})
		return
	}
	c.JSON(http.StatusOK, result)
}

func findingFixExclusionReason(finding models.Finding) string {
	var evidence struct {
		Tool string `json:"tool"`
	}
	_ = json.Unmarshal([]byte(finding.EvidenceJSON), &evidence)
	if strings.EqualFold(strings.TrimSpace(finding.Scanner), "trivy") || strings.EqualFold(strings.TrimSpace(evidence.Tool), "trivy") {
		return "Trivy 发现保留原始修复建议，不生成函数替换代码。"
	}
	if scan.IsTemplateOrStaticResource(finding.FilePath) {
		return "JSP/SQL 等模板或静态数据文件不适用独立函数源码替换，请参考修复建议人工整改。"
	}
	switch strings.ToLower(strings.TrimSpace(finding.Status)) {
	case "false_positive", "ignored":
		return "已驳回或忽略的候选不生成修复代码。"
	}
	if strings.EqualFold(strings.TrimSpace(finding.VerificationStatus), "rejected") {
		return "已驳回的候选不生成修复代码。"
	}
	if !scan.FindingIsFormal(finding) {
		return "候选尚未完成漏洞验证，确认后再生成修复代码。"
	}
	return ""
}
