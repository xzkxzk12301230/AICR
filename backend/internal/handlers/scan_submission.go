package handlers

import (
	"context"
	"errors"
	"net/http"

	"github.com/aicr/platform/internal/services/scan"
	"github.com/gin-gonic/gin"
)

const scanAdmissionPausedMessage = "分析数据正在清理，请在清理完成后重试。"

// The submission lease spans the durable task insert and its queue admission.
// Release immediately after enqueue, before any optional synchronous wait.
func beginScanSubmission(c *gin.Context) (context.Context, func(), bool) {
	ctx, release, err := scan.BeginScanSubmission(c.Request.Context())
	if err == nil {
		return ctx, release, true
	}
	if !respondScanSubmissionPaused(c, err) {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "scan_admission_error", "message": "暂时无法提交扫描任务，请稍后重试。"})
	}
	return nil, nil, false
}

func respondScanSubmissionPaused(c *gin.Context, err error) bool {
	if !errors.Is(err, scan.ErrScanAdmissionPaused) {
		return false
	}
	c.JSON(http.StatusConflict, gin.H{"error": "analysis_clear_in_progress", "message": scanAdmissionPausedMessage})
	return true
}
