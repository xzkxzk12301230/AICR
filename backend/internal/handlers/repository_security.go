package handlers

import (
	"github.com/aicr/platform/internal/services/reponet"
	"github.com/gin-gonic/gin"
	"net/http"
)

func validateRepositoryInput(c *gin.Context, kind, raw string) bool {
	if kind == "upload" {
		if raw == "" {
			return true
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_repo_url", "message": "上传项目请通过上传接口提供源码，不能指定服务器路径。"})
		return false
	}
	if !isRemoteRepoType(kind) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_repo_type"})
		return false
	}
	if err := reponet.Validate(c.Request.Context(), raw); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "repo_url_blocked", "message": err.Error()})
		return false
	}
	return true
}
