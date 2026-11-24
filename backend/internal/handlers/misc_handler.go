// Package handlers - 杂项处理器（License、设置、仪表盘、审计日志）
package handlers

import (
	"encoding/csv"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/aicr/platform/internal/config"
	"github.com/aicr/platform/internal/middleware"
	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
	"github.com/aicr/platform/internal/services/sandbox"
	"github.com/aicr/platform/internal/services/scan"
	"github.com/aicr/platform/pkg/crypto"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

// ==================== License ====================

// GetLicenseStatus 获取 License 状态
func (h *Handler) GetLicenseStatus(c *gin.Context) {
	info := h.License.Info()
	c.JSON(http.StatusOK, gin.H{
		"app_name":    config.Config.AppName,
		"app_version": config.Config.AppVersion,
		"license":     info,
		"valid":       h.License.IsValid(),
	})
}

// GetMachineCode 获取当前机器码（硬件指纹）
// 用户将此机器码提供给授权方，用于生成绑定的 License
// GET /api/v1/license/machine-code
func (h *Handler) GetMachineCode(c *gin.Context) {
	if !requireSecurityAdministrator(c) {
		return
	}
	machineCode := crypto.HardwareFingerprint()
	c.JSON(http.StatusOK, gin.H{
		"machine_code": machineCode,
		"app_name":     config.Config.AppName,
		"app_version":  config.Config.AppVersion,
		"instructions": "请将此机器码发送给 AICR 授权方以获取 License 文件",
	})
}

// ActivateLicense 激活 License（上传 lic 文件）
// 此接口无需登录认证，用于首次激活场景
// POST /api/v1/license/activate
func (h *Handler) ActivateLicense(c *gin.Context) {
	// 如果系统已经激活且未过期，禁止通过此公开接口重新激活
	if h.License.IsValid() {
		c.JSON(http.StatusBadRequest, gin.H{"error": "already_activated", "message": "系统已激活，如需更换 License 请登录后台操作"})
		return
	}

	file, err := c.FormFile("license")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "no_file", "message": "请上传 License 文件"})
		return
	}

	// 备份原 License 文件（如果存在）
	var backupData []byte
	if fileData, err := os.ReadFile(config.Config.LicenseFile); err == nil {
		backupData = fileData
	}

	// 保存文件
	if err := c.SaveUploadedFile(file, config.Config.LicenseFile); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "save_error", "message": "保存文件失败"})
		return
	}

	// 重新加载 License
	if err := h.License.Load(); err != nil {
		// 回滚
		if len(backupData) > 0 {
			os.WriteFile(config.Config.LicenseFile, backupData, 0644)
			h.License.Load() // 恢复内存状态
		} else {
			os.Remove(config.Config.LicenseFile)
		}
		c.JSON(http.StatusBadRequest, gin.H{
			"error":   "invalid_license",
			"message": "License 文件无效: " + err.Error(),
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"message": "License 激活成功",
		"license": h.License.Info(),
		"valid":   h.License.IsValid(),
	})
}

// UploadLicense 上传 License 文件（需要管理员认证）
// POST /api/v1/license/upload
func (h *Handler) UploadLicense(c *gin.Context) {
	file, err := c.FormFile("license")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "no_file", "message": "请上传 License 文件"})
		return
	}

	// 备份原 License 文件（如果存在）
	var backupData []byte
	if fileData, err := os.ReadFile(config.Config.LicenseFile); err == nil {
		backupData = fileData
	}

	// 保存文件
	if err := c.SaveUploadedFile(file, config.Config.LicenseFile); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "save_error", "message": "保存文件失败"})
		return
	}

	// 重新加载 License
	if err := h.License.Load(); err != nil {
		// 回滚
		if len(backupData) > 0 {
			os.WriteFile(config.Config.LicenseFile, backupData, 0644)
			h.License.Load() // 恢复内存状态
		} else {
			os.Remove(config.Config.LicenseFile)
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_license", "message": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"message": "License 上传成功",
		"license": h.License.Info(),
	})
}

// ==================== LLM 供应商信息 ====================

// GetLLMProviders 获取所有支持的 LLM 供应商信息
// GET /api/v1/llm/providers
func (h *Handler) GetLLMProviders(c *gin.Context) {
	if !requireSecurityAdministrator(c) {
		return
	}
	providers := ai.GetProviders()
	c.JSON(http.StatusOK, gin.H{
		"providers":        providers,
		"current":          config.Config.LLMProvider,
		"current_model":    config.Config.LLMModel,
		"current_base_url": config.Config.LLMBaseURL,
	})
}

// GetLLMProviderInfo 获取指定供应商的详细信息（默认模型、可用模型、Base URL）
// GET /api/v1/llm/providers/:provider
func (h *Handler) GetLLMProviderInfo(c *gin.Context) {
	if !requireSecurityAdministrator(c) {
		return
	}
	provider := c.Param("provider")
	info := ai.GetProviderInfo(provider)
	if info == nil {
		c.JSON(http.StatusNotFound, gin.H{
			"error":   "provider_not_found",
			"message": "不支持的 LLM 供应商: " + provider,
		})
		return
	}
	c.JSON(http.StatusOK, info)
}

// TestLLMConnection 测试 LLM 连接是否可用
// POST /api/v1/llm/test-connection
func (h *Handler) TestLLMConnection(c *gin.Context) {
	var req struct {
		Provider      string `json:"provider"`
		Model         string `json:"model"`
		BaseURL       string `json:"base_url"`
		APIKey        string `json:"api_key"`
		Scope         string `json:"scope"`
		Stream        *bool  `json:"stream"`
		Mode          string `json:"mode"`
		Timeout       int    `json:"timeout"`
		ContextWindow int    `json:"context_window"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request", "message": "请求参数无效"})
		return
	}
	// Do not reuse another provider's (or another endpoint's) stored secret
	// when testing a newly selected internal gateway.
	effective := h.effectiveLLMConfigForRequestScope(c, req.Scope)
	stream := config.Config.LLMStream
	if effective != nil {
		stream = effective.Stream
	}
	if req.Stream != nil {
		stream = *req.Stream
	}
	if strings.TrimSpace(req.Provider) == "" && (effective != nil && effective.Provider == ai.SECLLMProvider || effective == nil && config.Config.LLMProvider == ai.SECLLMProvider) {
		req.Provider = ai.SECLLMProvider
	}
	if strings.EqualFold(strings.TrimSpace(req.Provider), ai.SECLLMProvider) {
		base := req.BaseURL
		if strings.TrimSpace(req.APIKey) == "" {
			storedBase, storedModel, storedKey := "", "", ""
			if effective != nil && effective.Provider == ai.SECLLMProvider {
				storedBase, storedModel = effective.BaseURL, effective.Model
				storedKey, _ = ai.DecryptRuntimeSecret(effective.APIKeyEncrypted)
			} else if effective == nil && config.Config.LLMProvider == ai.SECLLMProvider {
				storedBase, storedModel, storedKey = config.Config.LLMBaseURL, config.Config.LLMModel, config.Config.LLMAPIKey
			} else {
				c.JSON(http.StatusOK, ai.TestConnectionResult{Success: false, Message: "请填写内部 LLM API Key，不能沿用其他提供方密钥"})
				return
			}
			if strings.TrimSpace(base) == "" {
				base = storedBase
			}
			requested, err := ai.NormalizeSECLLMBaseURL(base)
			stored, storedErr := ai.NormalizeSECLLMBaseURL(storedBase)
			if err != nil || storedErr != nil || requested != stored {
				c.JSON(http.StatusOK, ai.TestConnectionResult{Success: false, Message: "测试地址已改变，请显式填写该地址的内部 LLM API Key"})
				return
			}
			req.APIKey = storedKey
			if req.Model == "" {
				req.Model = storedModel
			}
		}
		if req.Mode == "scan" {
			if req.Timeout == 0 {
				req.Timeout = config.Config.LLMTimeout
				if effective != nil {
					req.Timeout = effective.Timeout
				}
			}
			if req.ContextWindow == 0 {
				req.ContextWindow = config.Config.LLMContextWindow
				if effective != nil {
					req.ContextWindow = effective.ContextWindow
				}
			}
			c.JSON(http.StatusOK, ai.TestSECScanConnection(c.Request.Context(), base, req.APIKey, strings.TrimSpace(req.Model), stream, req.Timeout, req.ContextWindow))
			return
		}
		result := ai.TestConnection(ai.SECLLMProvider, strings.TrimSpace(req.Model), base, strings.TrimSpace(req.APIKey), stream)
		c.JSON(http.StatusOK, result)
		return
	}

	if req.Mode == "scan" {
		c.JSON(http.StatusBadRequest, gin.H{"message": "扫描式测试目前仅支持 SEC 提供方"})
		return
	}
	if strings.TrimSpace(req.APIKey) == "" && (effective != nil && effective.Provider == ai.SECLLMProvider || effective == nil && config.Config.LLMProvider == ai.SECLLMProvider) {
		if strings.EqualFold(strings.TrimSpace(req.Provider), "ollama") {
			c.JSON(http.StatusOK, ai.TestConnection("ollama", strings.TrimSpace(req.Model), req.BaseURL, ""))
			return
		}
		c.JSON(http.StatusOK, ai.TestConnectionResult{Success: false, Message: "切换到其他提供方时请填写目标服务密钥，不能沿用内部 LLM API Key"})
		return
	}
	callerSuppliedKey := strings.TrimSpace(req.APIKey) != ""
	savedProvider, savedBase := config.Config.LLMProvider, config.Config.LLMBaseURL
	if effective != nil {
		savedProvider = firstNonEmptyString(effective.Provider, savedProvider)
		savedBase = firstNonEmptyString(effective.BaseURL, savedBase)
	}
	if strings.TrimSpace(savedBase) == "" {
		if info := ai.GetProviderInfo(strings.ToLower(strings.TrimSpace(firstNonEmptyString(savedProvider, "openai")))); info != nil {
			savedBase = info.BaseURL
		}
	}
	if effective != nil {
		if strings.TrimSpace(req.Provider) == "" {
			req.Provider = effective.Provider
		}
		if strings.TrimSpace(req.Model) == "" {
			req.Model = effective.Model
		}
		if strings.TrimSpace(req.BaseURL) == "" {
			req.BaseURL = effective.BaseURL
		}
		if strings.TrimSpace(req.APIKey) == "" && strings.TrimSpace(effective.APIKeyEncrypted) != "" {
			if plain, err := ai.DecryptRuntimeSecret(effective.APIKeyEncrypted); err == nil {
				req.APIKey = plain
			}
		}
	}

	// 如果仍未提供参数，使用当前系统配置
	if strings.TrimSpace(req.Provider) == "" {
		req.Provider = config.Config.LLMProvider
	}
	if strings.TrimSpace(req.Model) == "" {
		req.Model = config.Config.LLMModel
	}
	if strings.TrimSpace(req.BaseURL) == "" {
		req.BaseURL = config.Config.LLMBaseURL
	}
	if strings.TrimSpace(req.APIKey) == "" {
		req.APIKey = config.Config.LLMAPIKey
	}
	req.Provider = strings.ToLower(strings.TrimSpace(req.Provider))
	req.Model = strings.TrimSpace(req.Model)
	req.BaseURL = strings.TrimRight(strings.TrimSpace(req.BaseURL), "/")
	req.APIKey = strings.TrimSpace(req.APIKey)

	if req.Provider == "" {
		req.Provider = "openai"
	}
	if info := ai.GetProviderInfo(req.Provider); info != nil {
		if req.Model == "" {
			req.Model = info.DefaultModel
		}
		if req.BaseURL == "" {
			req.BaseURL = info.BaseURL
		}
	}
	// Never send a saved/global API key to an endpoint other than the one
	// it was saved for: the caller must supply the key for a new base URL.
	if !callerSuppliedKey && req.APIKey != "" && !sameConnectionBaseURL(req.BaseURL, savedBase) {
		if req.Provider == "ollama" {
			req.APIKey = ""
		} else {
			c.JSON(http.StatusBadRequest, gin.H{"error": "api_key_required", "message": "测试地址已改变，请显式填写该地址的 API Key，不能沿用已保存的密钥"})
			return
		}
	}
	if req.Model == "" {
		c.JSON(http.StatusOK, ai.TestConnectionResult{Success: false, Message: "模型名称不能为空"})
		return
	}
	if req.Provider != "ollama" && req.APIKey == "" {
		c.JSON(http.StatusOK, ai.TestConnectionResult{Success: false, Message: "API Key 不能为空"})
		return
	}
	if req.Provider == "ollama" && req.BaseURL == "" {
		c.JSON(http.StatusOK, ai.TestConnectionResult{Success: false, Message: "Ollama Base URL 不能为空"})
		return
	}

	result := ai.TestConnection(req.Provider, req.Model, req.BaseURL, req.APIKey)
	c.JSON(http.StatusOK, result)
}

// TestEmbeddingConnection 测试 Embedding/RAG 连接是否可用
// POST /api/v1/llm/test-embedding
func (h *Handler) TestEmbeddingConnection(c *gin.Context) {
	var req struct {
		EmbeddingModel   string `json:"embedding_model"`
		EmbeddingBaseURL string `json:"embedding_base_url"`
		EmbeddingAPIKey  string `json:"embedding_api_key"`
		Scope            string `json:"scope"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request", "message": "请求参数无效"})
		return
	}

	callerSuppliedKey := strings.TrimSpace(req.EmbeddingAPIKey) != ""
	effective := h.effectiveLLMConfigForRequestScope(c, req.Scope)
	savedBase := firstNonEmptyString(config.Config.EmbeddingBaseURL, config.Config.LLMBaseURL)
	if effective != nil {
		savedBase = firstNonEmptyString(effective.EmbeddingBaseURL, savedBase)
	}
	if !callerSuppliedKey && strings.TrimSpace(req.EmbeddingBaseURL) != "" && !sameConnectionBaseURL(req.EmbeddingBaseURL, savedBase) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "api_key_required", "message": "测试地址已改变，请显式填写该地址的 Embedding API Key，不能沿用已保存的密钥"})
		return
	}

	// 从已保存的配置中补全缺失参数
	if effective != nil {
		if strings.TrimSpace(req.EmbeddingModel) == "" {
			req.EmbeddingModel = effective.EmbeddingModel
		}
		if strings.TrimSpace(req.EmbeddingBaseURL) == "" {
			req.EmbeddingBaseURL = effective.EmbeddingBaseURL
		}
		if strings.TrimSpace(req.EmbeddingAPIKey) == "" && strings.TrimSpace(effective.EmbeddingAPIKeyEnc) != "" {
			if plain, err := ai.DecryptRuntimeSecret(effective.EmbeddingAPIKeyEnc); err == nil {
				req.EmbeddingAPIKey = plain
			}
		}
	}

	// 回退到全局配置
	if strings.TrimSpace(req.EmbeddingModel) == "" {
		req.EmbeddingModel = config.Config.EmbeddingModel
	}
	if strings.TrimSpace(req.EmbeddingBaseURL) == "" {
		req.EmbeddingBaseURL = config.Config.EmbeddingBaseURL
	}
	if strings.TrimSpace(req.EmbeddingBaseURL) == "" {
		req.EmbeddingBaseURL = config.Config.LLMBaseURL
	}
	if strings.TrimSpace(req.EmbeddingAPIKey) == "" {
		req.EmbeddingAPIKey = config.Config.EmbeddingAPIKey
	}
	if strings.TrimSpace(req.EmbeddingAPIKey) == "" {
		req.EmbeddingAPIKey = config.Config.LLMAPIKey
	}

	req.EmbeddingModel = strings.TrimSpace(req.EmbeddingModel)
	req.EmbeddingBaseURL = strings.TrimRight(strings.TrimSpace(req.EmbeddingBaseURL), "/")
	req.EmbeddingAPIKey = strings.TrimSpace(req.EmbeddingAPIKey)

	if req.EmbeddingAPIKey == "" {
		c.JSON(http.StatusOK, gin.H{"success": false, "message": "Embedding API Key 未配置，请在 LLM 配置中填写 Embedding API Key"})
		return
	}
	if req.EmbeddingBaseURL == "" {
		c.JSON(http.StatusOK, gin.H{"success": false, "message": "Embedding Base URL 未配置"})
		return
	}
	if req.EmbeddingModel == "" {
		req.EmbeddingModel = "text-embedding-3-small"
	}

	svc := ai.NewEmbeddingServiceWithParams(req.EmbeddingModel, req.EmbeddingBaseURL, req.EmbeddingAPIKey)
	endpoint, err := svc.TestEmbedding()
	if err != nil {
		c.JSON(http.StatusOK, gin.H{
			"success":  false,
			"message":  fmt.Sprintf("Embedding 连接失败: %v", err),
			"endpoint": endpoint,
		})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"success":  true,
		"message":  "Embedding 连接成功，向量服务可用",
		"endpoint": endpoint,
	})
}

func (h *Handler) effectiveLLMConfigForRequest(c *gin.Context) *models.LLMConfig {
	return h.effectiveLLMConfigForRequestScope(c, "")
}

func (h *Handler) effectiveLLMConfigForRequestScope(c *gin.Context, scope string) *models.LLMConfig {
	userID := middleware.GetUserID(c)
	if userID == "" {
		return nil
	}
	var user models.User
	if err := h.DB.First(&user, "id = ?", userID).Error; err != nil {
		return nil
	}
	scope = strings.ToLower(strings.TrimSpace(scope))
	if scope == "" {
		return h.getEffectiveLLMConfig(userID, &user)
	}

	role := middleware.GetUserRole(c)
	var scoped models.LLMConfig
	switch scope {
	case "personal":
		if err := h.DB.Where("scope = ? AND target_id = ?", "personal", userID).Order("updated_at DESC").First(&scoped).Error; err == nil {
			return &scoped
		}
	case "department":
		if role != models.RoleSuperAdmin && role != models.RoleDeptAdmin {
			return nil
		}
		if user.DepartmentID == nil {
			return nil
		}
		if err := h.DB.Where("scope = ? AND target_id = ?", "department", *user.DepartmentID).Order("updated_at DESC").First(&scoped).Error; err == nil {
			return &scoped
		}
	case "global":
		if role != models.RoleSuperAdmin {
			return nil
		}
		if err := h.DB.Where("scope = ?", "global").Order("updated_at DESC").First(&scoped).Error; err == nil {
			return &scoped
		}
	default:
		return h.getEffectiveLLMConfig(userID, &user)
	}
	return h.getEffectiveLLMConfig(userID, &user)
}

// ==================== 系统设置 ====================

func (h *Handler) GetPublicSettings(c *gin.Context) {
	settings := h.loadSystemSettingsMap()
	appName := firstNonEmpty(settings["app_name"], config.Config.AppName, "AICR")
	defaultLanguage := firstNonEmpty(settings["default_language"], "zh-CN")

	c.JSON(http.StatusOK, gin.H{
		"settings": gin.H{
			"app_name":                appName,
			"app_description":         settings["app_description"],
			"default_language":        defaultLanguage,
			"registration_enabled":    config.Config.AuthLocalEnabled,
			"oauth_enabled":           config.Config.AuthOAuthEnabled,
			"oauth_google_enabled":    config.Config.AuthOAuthEnabled && config.Config.OAuthGoogleClientID != "" && config.Config.OAuthGoogleClientSecret != "",
			"oauth_microsoft_enabled": config.Config.AuthOAuthEnabled && config.Config.OAuthMicrosoftClientID != "" && config.Config.OAuthMicrosoftSecret != "",
		},
		"app_name":         appName,
		"app_description":  settings["app_description"],
		"default_language": defaultLanguage,
	})
}

// GetSettings 获取系统设置
func (h *Handler) GetSettings(c *gin.Context) {
	result := h.loadSystemSettingsMap()

	c.JSON(http.StatusOK, gin.H{
		"settings": result,
		"auth_config": gin.H{
			"local_enabled":  config.Config.AuthLocalEnabled,
			"ldap_enabled":   config.Config.AuthLDAPEnabled,
			"oauth_enabled":  config.Config.AuthOAuthEnabled,
			"two_fa_enabled": config.Config.Auth2FAEnabled,
		},
		"llm_config": gin.H{
			"provider":          config.Config.LLMProvider,
			"model":             config.Config.LLMModel,
			"base_url":          config.Config.LLMBaseURL,
			"concurrent":        config.Config.LLMConcurrent,
			"timeout":           config.Config.LLMTimeout,
			"stream":            config.Config.LLMStream,
			"temperature":       config.Config.LLMTemperature,
			"max_tokens":        ai.DynamicMaxOutputTokens(config.Config.LLMContextWindow),
			"context_window":    config.Config.LLMContextWindow,
			"token_budget_mode": "auto",
			"top_p":             config.Config.LLMTopP,
			"frequency_penalty": config.Config.LLMFrequencyPenalty,
			"presence_penalty":  config.Config.LLMPresencePenalty,
		},
		"embedding_config": gin.H{
			"model":         config.Config.EmbeddingModel,
			"base_url":      config.Config.EmbeddingBaseURL,
			"dimensions":    config.Config.EmbeddingDimensions,
			"concurrent":    config.Config.EmbeddingConcurrent,
			"chunk_size":    config.Config.RAGChunkSize,
			"chunk_overlap": config.Config.RAGChunkOverlap,
			"top_k":         config.Config.RAGTopK,
		},
		"scan_config": gin.H{
			"max_files":                       config.Config.MaxAnalyzeFiles,
			"max_file_size":                   config.Config.MaxFileSizeKB,
			"concurrency":                     config.Config.ScanConcurrency,
			"concurrency_limit":               scan.ScanConcurrencyLimit(),
			"ai_agent_global_concurrency":     effectiveAIAgentGlobalConcurrency(),
			"ai_agent_global_concurrency_max": config.MaxAIAgentGlobalConcurrency,
			"ai_agent_max_file_inputs":        config.Config.AIAgentMaxFileInputs,
			"ai_agent_max_findings":           config.Config.AIAgentMaxFindings,
			"ai_agent_candidate_policy":       "all_candidates_bounded_batches",
			"sandbox_image":                   config.Config.SandboxImage,
		},
	})
}

// UpdateSettings 更新系统设置
func (h *Handler) UpdateSettings(c *gin.Context) {
	var req map[string]string
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request"})
		return
	}
	if _, ok := req["sbom.license_policy"]; ok {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_setting", "message": "请通过 SBOM 协议风险策略接口修改此设置"})
		return
	}
	if _, ok := req["repository_access.policy"]; ok {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_setting", "message": "请通过 Git 访问白名单专用接口修改策略"})
		return
	}
	for _, key := range []string{"ai_agent_max_file_inputs", "ai_agent_max_findings"} {
		if raw, ok := req[key]; ok {
			if _, err := parseAIDeepReviewLimit(raw); err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_deep_review_limit", "message": fmt.Sprintf("%s: %v", key, err)})
				return
			}
		}
	}
	if raw, ok := req["ai_agent_global_concurrency"]; ok {
		value, err := parseAIAgentGlobalConcurrency(raw)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_agent_global_concurrency", "message": fmt.Sprintf("ai_agent_global_concurrency: %v", err)})
			return
		}
		req["ai_agent_global_concurrency"] = strconv.Itoa(value)
	}
	if raw, ok := req["scan_concurrency"]; ok {
		effective := scan.ResizeScheduler(parseIntSafe(raw, config.Config.ScanConcurrency))
		req["scan_concurrency"] = strconv.Itoa(effective)
	}

	for key, value := range req {
		setting := models.SystemSetting{
			Key:       key,
			Value:     value,
			Category:  "general",
			UpdatedAt: time.Now(),
		}
		h.DB.Save(&setting)
	}

	// 热更新 LLM 配置到内存
	if v, ok := req["app_name"]; ok && strings.TrimSpace(v) != "" {
		config.Config.AppName = v
	}
	if v, ok := req["llm_provider"]; ok {
		config.Config.LLMProvider = v
	}
	if v, ok := req["llm_model"]; ok {
		config.Config.LLMModel = v
	}
	if v, ok := req["llm_base_url"]; ok {
		config.Config.LLMBaseURL = v
	}
	if v, ok := req["llm_api_key"]; ok && v != "" {
		config.Config.LLMAPIKey = v
	}
	if v, ok := req["llm_concurrent"]; ok {
		config.Config.LLMConcurrent = parseIntSafe(v, config.Config.LLMConcurrent)
	}
	if v, ok := req["llm_timeout"]; ok {
		config.Config.LLMTimeout = parseIntSafe(v, config.Config.LLMTimeout)
	}
	if v, ok := req["ai_agent_max_file_inputs"]; ok {
		value, _ := parseAIDeepReviewLimit(v)
		config.Config.AIAgentMaxFileInputs = value
	}
	if v, ok := req["ai_agent_max_findings"]; ok {
		value, _ := parseAIDeepReviewLimit(v)
		config.Config.AIAgentMaxFindings = value
	}
	if v, ok := req["ai_agent_global_concurrency"]; ok {
		if value, err := parseAIAgentGlobalConcurrency(v); err == nil {
			config.Config.AIAgentGlobalConcurrency = value
			config.Config.AIAgentConcurrency = value
		}
	}
	// LLM 高级参数
	if v, ok := req["llm_temperature"]; ok {
		config.Config.LLMTemperature = parseFloatSafe(v, config.Config.LLMTemperature)
	}
	if v, ok := req["llm_context_window"]; ok {
		contextWindow := parseIntSafe(v, config.Config.LLMContextWindow)
		if contextWindow >= 4096 {
			config.Config.LLMContextWindow = contextWindow
		}
	}
	config.Config.LLMMaxTokens = ai.DynamicMaxOutputTokens(config.Config.LLMContextWindow)
	if v, ok := req["llm_top_p"]; ok {
		config.Config.LLMTopP = parseFloatSafe(v, config.Config.LLMTopP)
	}
	if v, ok := req["llm_frequency_penalty"]; ok {
		config.Config.LLMFrequencyPenalty = parseFloatSafe(v, config.Config.LLMFrequencyPenalty)
	}
	if v, ok := req["llm_presence_penalty"]; ok {
		config.Config.LLMPresencePenalty = parseFloatSafe(v, config.Config.LLMPresencePenalty)
	}

	// Embedding / RAG 配置
	if v, ok := req["embedding_model"]; ok {
		config.Config.EmbeddingModel = v
	}
	if v, ok := req["embedding_base_url"]; ok {
		config.Config.EmbeddingBaseURL = v
	}
	if v, ok := req["embedding_api_key"]; ok && v != "" {
		config.Config.EmbeddingAPIKey = v
	}
	if v, ok := req["embedding_dimensions"]; ok {
		config.Config.EmbeddingDimensions = parseIntSafe(v, config.Config.EmbeddingDimensions)
	}
	if v, ok := req["embedding_concurrent"]; ok {
		value := parseIntSafe(v, config.Config.EmbeddingConcurrent)
		if value >= 1 && value <= 50 {
			config.Config.EmbeddingConcurrent = value
		}
	}
	if v, ok := req["rag_chunk_size"]; ok {
		config.Config.RAGChunkSize = parseIntSafe(v, config.Config.RAGChunkSize)
	}
	if v, ok := req["rag_chunk_overlap"]; ok {
		config.Config.RAGChunkOverlap = parseIntSafe(v, config.Config.RAGChunkOverlap)
	}
	if v, ok := req["rag_top_k"]; ok {
		config.Config.RAGTopK = parseIntSafe(v, config.Config.RAGTopK)
	}

	h.recordAuditLog(middleware.GetUserID(c), "update_settings", "settings", "", c)
	c.JSON(http.StatusOK, gin.H{"message": "设置已更新"})
}

func (h *Handler) loadSystemSettingsMap() map[string]string {
	var settings []models.SystemSetting
	h.DB.Find(&settings)

	result := make(map[string]string)
	for _, s := range settings {
		result[s.Key] = s.Value
	}
	return result
}

// GetSandboxStatus 获取沙箱状态
// GET /api/v1/sandbox/status
func (h *Handler) GetSandboxStatus(c *gin.Context) {
	manager := sandbox.DefaultManager()
	maintenance := sandbox.DefaultMaintenanceManager()
	manager.Refresh() // 重新检测

	c.JSON(http.StatusOK, gin.H{
		"available":     manager.IsAvailable(),
		"diagnosis":     manager.Diagnosis(),
		"image":         config.Config.SandboxImage,
		"memory_limit":  config.Config.SandboxMemory,
		"cpu_limit":     config.Config.SandboxCPU,
		"timeout":       manager.Timeout(),
		"timeout_min":   sandbox.MinTimeoutSeconds,
		"timeout_max":   sandbox.MaxTimeoutSeconds,
		"runtime_mode":  "ephemeral_per_command",
		"trivy_db":      maintenance.TrivyDBStatus(),
		"image_update":  maintenance.BuildStatus(),
		"tool_versions": maintenance.CurrentToolVersions(c.Request.Context(), false),
	})
}

// TestSandbox 测试沙箱执行
// POST /api/v1/sandbox/test
func (h *Handler) TestSandbox(c *gin.Context) {
	manager := sandbox.DefaultManager()
	if !manager.IsAvailable() {
		c.JSON(http.StatusServiceUnavailable, gin.H{
			"error":   "sandbox_unavailable",
			"message": manager.Diagnosis(),
		})
		return
	}

	// 执行简单测试命令
	executor := sandbox.NewCodeExecutor(manager)
	result := executor.RunCode(c.Request.Context(), `print("sandbox test ok")`, "python", 30)

	c.JSON(http.StatusOK, gin.H{
		"success":   result.Success,
		"stdout":    result.Stdout,
		"stderr":    result.Stderr,
		"exit_code": result.ExitCode,
		"error":     result.Error,
	})
}

// parseIntSafe 安全解析整数，失败返回默认值
func parseIntSafe(s string, fallback int) int {
	n, err := strconv.Atoi(s)
	if err != nil {
		return fallback
	}
	return n
}

func parseAIDeepReviewLimit(raw string) (int, error) {
	value, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil {
		return 0, fmt.Errorf("must be an integer")
	}
	if value < config.MinAIAgentDeepReviewLimit || value > config.MaxAIAgentDeepReviewLimit {
		return 0, fmt.Errorf("must be between %d and %d", config.MinAIAgentDeepReviewLimit, config.MaxAIAgentDeepReviewLimit)
	}
	return value, nil
}

func parseAIAgentGlobalConcurrency(raw string) (int, error) {
	value, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil {
		return 0, fmt.Errorf("must be an integer")
	}
	if value < config.MinAIAgentGlobalConcurrency || value > config.MaxAIAgentGlobalConcurrency {
		return 0, fmt.Errorf("must be between %d and %d", config.MinAIAgentGlobalConcurrency, config.MaxAIAgentGlobalConcurrency)
	}
	return value, nil
}

func effectiveAIAgentGlobalConcurrency() int {
	limit := config.DefaultAIAgentGlobalConcurrency
	if config.Config != nil {
		if config.Config.AIAgentGlobalConcurrency > 0 {
			limit = config.Config.AIAgentGlobalConcurrency
		} else if config.Config.AIAgentConcurrency > 0 {
			limit = config.Config.AIAgentConcurrency
		}
	}
	if limit < config.MinAIAgentGlobalConcurrency {
		return config.MinAIAgentGlobalConcurrency
	}
	if limit > config.MaxAIAgentGlobalConcurrency {
		return config.MaxAIAgentGlobalConcurrency
	}
	return limit
}

// parseFloatSafe 安全解析浮点数，失败返回默认值
func parseFloatSafe(s string, fallback float64) float64 {
	f, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return fallback
	}
	return f
}

// GetAuthSettings 获取认证设置
func (h *Handler) GetAuthSettings(c *gin.Context) {
	c.JSON(http.StatusOK, h.buildAuthSettingsResponse())
}

// UpdateAuthSettings 更新认证设置
func (h *Handler) updateAuthSettingsLegacy(c *gin.Context) {
	var req map[string]interface{}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request"})
		return
	}

	// 更新环境变量（运行时生效）
	// 注意：完整实现应持久化到数据库或配置文件
	c.JSON(http.StatusOK, gin.H{"message": "认证设置已更新"})
}

// ==================== 仪表盘 ====================

// GetDashboardStats 获取仪表盘统计数据
func (h *Handler) GetDashboardStats(c *gin.Context) {
	var stats struct {
		TotalProjects int64 `json:"total_projects"`
		TotalScans    int64 `json:"total_scans"`
		TotalFindings int64 `json:"total_findings"`
		CriticalCount int64 `json:"critical_count"`
		HighCount     int64 `json:"high_count"`
		MediumCount   int64 `json:"medium_count"`
		LowCount      int64 `json:"low_count"`
		RunningScans  int64 `json:"running_scans"`
		TotalUsers    int64 `json:"total_users"`
	}

	// Counts only. super_admin/security_officer and department-less auditors
	// see global counts; a department-bound auditor its department; other
	// roles count over their visible projects (access_scope.go statsScope).
	role := middleware.GetUserRole(c)
	userID := middleware.GetUserID(c)
	_, statsDeptID, scoped := h.statsScope(role, userID)
	projects := func() *gorm.DB { return scoped(h.DB.Model(&models.Project{}), "projects.id") }
	scans := func() *gorm.DB { return scoped(h.DB.Model(&models.ScanTask{}), "scan_tasks.project_id") }
	findings := func() *gorm.DB {
		return applyFormalFindingScope(scoped(h.DB.Model(&models.Finding{}), "findings.project_id"), "findings")
	}

	projects().Count(&stats.TotalProjects)
	scans().Count(&stats.TotalScans)
	findings().Count(&stats.TotalFindings)
	findings().Where("findings.severity = ?", "critical").Count(&stats.CriticalCount)
	findings().Where("findings.severity = ?", "high").Count(&stats.HighCount)
	findings().Where("findings.severity = ?", "medium").Count(&stats.MediumCount)
	findings().Where("findings.severity = ?", "low").Count(&stats.LowCount)
	scans().Where("scan_tasks.status = ?", "running").Count(&stats.RunningScans)
	users := h.DB.Model(&models.User{})
	if statsDeptID != "" {
		users = users.Where("department_id = ?", statsDeptID)
	}
	users.Count(&stats.TotalUsers)

	// 最近7天扫描趋势
	type DailyStat struct {
		Date     string `json:"date"`
		Scans    int    `json:"scans"`
		Findings int    `json:"findings"`
	}
	var dailyStats []DailyStat
	scans().
		Select("DATE(scan_tasks.created_at) as date, COUNT(*) as scans, COALESCE(SUM(scan_tasks.findings), 0) as findings").
		Where("scan_tasks.created_at > ?", time.Now().AddDate(0, 0, -7)).
		Group("DATE(scan_tasks.created_at)").
		Order("date DESC").
		Scan(&dailyStats)

	c.JSON(http.StatusOK, gin.H{
		"stats":       stats,
		"daily_trend": dailyStats,
	})
}

// ==================== 审计日志 ====================

// ListAuditLogs 获取审计日志列表
func (h *Handler) ListAuditLogs(c *gin.Context) {
	if !roleCanReadAuditLogs(middleware.GetUserRole(c)) {
		c.JSON(http.StatusForbidden, gin.H{"error": "forbidden"})
		return
	}
	page := getIntQuery(c, "page", 1)
	pageSize := getIntQuery(c, "page_size", 50)
	action := strings.TrimSpace(c.Query("action"))
	userID := strings.TrimSpace(c.Query("user_id"))
	resource := strings.TrimSpace(c.Query("resource"))
	resourceID := strings.TrimSpace(c.Query("resource_id"))
	keyword := strings.TrimSpace(c.Query("keyword"))

	query := h.DB.Model(&models.AuditLog{}).Preload("User")
	// A department-bound auditor reads only the log entries of its
	// department's users (deleted users included); a department-less
	// auditor and super_admin read the whole log.
	if deptID := h.auditorDepartmentID(middleware.GetUserRole(c), middleware.GetUserID(c)); deptID != "" {
		deptUsers := h.DB.Session(&gorm.Session{NewDB: true}).Table("users").Select("id").Where("department_id = ?", deptID)
		query = query.Where("user_id IN (?)", deptUsers)
	}

	if action != "" {
		query = query.Where("action = ?", action)
	}
	if userID != "" {
		query = query.Where("user_id = ?", userID)
	}
	if resource != "" {
		query = query.Where("resource = ?", resource)
	}
	if resourceID != "" {
		query = query.Where("res_id = ?", resourceID)
	}
	if keyword != "" {
		like := "%" + keyword + "%"
		query = query.Where("action LIKE ? OR resource LIKE ? OR CAST(res_id AS TEXT) LIKE ? OR detail LIKE ? OR ip LIKE ?", like, like, like, like, like)
	}
	if dateFrom, ok := parseAuditLogTime(c.Query("date_from"), false); ok {
		query = query.Where("created_at >= ?", dateFrom)
	}
	if dateTo, ok := parseAuditLogTime(c.Query("date_to"), true); ok {
		query = query.Where("created_at <= ?", dateTo)
	}

	var total int64
	query.Count(&total)

	var logs []models.AuditLog
	if strings.EqualFold(c.Query("format"), "csv") {
		query.Order("created_at DESC").Limit(10000).Find(&logs)
		writeAuditLogsCSV(c, logs)
		return
	}

	query.Order("created_at DESC").
		Offset((page - 1) * pageSize).
		Limit(pageSize).
		Find(&logs)

	c.JSON(http.StatusOK, gin.H{
		"items":     logs,
		"total":     total,
		"page":      page,
		"page_size": pageSize,
	})
}

func parseAuditLogTime(value string, endOfDay bool) (time.Time, bool) {
	value = strings.TrimSpace(value)
	if value == "" {
		return time.Time{}, false
	}
	if parsed, err := time.Parse(time.RFC3339, value); err == nil {
		return parsed, true
	}
	parsed, err := time.Parse("2006-01-02", value)
	if err != nil {
		return time.Time{}, false
	}
	if endOfDay {
		parsed = parsed.Add(24*time.Hour - time.Nanosecond)
	}
	return parsed, true
}

func writeAuditLogsCSV(c *gin.Context, logs []models.AuditLog) {
	c.Header("Content-Type", "text/csv; charset=utf-8")
	c.Header("Content-Disposition", fmt.Sprintf("attachment; filename=\"audit-logs-%s.csv\"", time.Now().Format("20060102-150405")))
	writer := csv.NewWriter(c.Writer)
	_ = writer.Write([]string{"time", "user", "action", "resource", "resource_id", "ip", "user_agent", "detail"})
	for _, item := range logs {
		username := ""
		if item.User != nil {
			username = item.User.Username
		}
		_ = writer.Write([]string{
			item.CreatedAt.Format(time.RFC3339),
			username,
			item.Action,
			item.Resource,
			item.ResID,
			item.IP,
			item.UserAgent,
			item.Detail,
		})
	}
	writer.Flush()
}

func firstNonEmptyString(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}

// sameConnectionBaseURL compares two endpoint base URLs ignoring surrounding
// whitespace, trailing slashes and scheme/host case.
func sameConnectionBaseURL(a, b string) bool {
	return normalizeConnectionBaseURL(a) == normalizeConnectionBaseURL(b)
}

func normalizeConnectionBaseURL(raw string) string {
	raw = strings.TrimRight(strings.TrimSpace(raw), "/")
	if parsed, err := url.Parse(raw); err == nil && parsed.Scheme != "" && parsed.Host != "" {
		parsed.Scheme = strings.ToLower(parsed.Scheme)
		parsed.Host = strings.ToLower(parsed.Host)
		return strings.TrimRight(parsed.String(), "/")
	}
	return raw
}
