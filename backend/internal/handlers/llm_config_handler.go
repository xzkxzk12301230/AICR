// Package handlers - LLM 配置管理（支持全局/部门/个人三级作用域）
package handlers

import (
	"net/http"
	"strings"

	configpkg "github.com/aicr/platform/internal/config"
	"github.com/aicr/platform/internal/middleware"
	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
	"github.com/gin-gonic/gin"
)

// GetLLMConfig 获取当前用户可用的 LLM 配置
// 权限规则：
//   - 超级管理员：可查看全局配置，可选择 global/personal
//   - 部门管理员：可查看本部门配置，可创建 department 级配置
//   - 普通用户：只能查看生效的配置（全局 > 部门 > 个人），不能修改
//
// GET /api/v1/llm/config
func (h *Handler) GetLLMConfig(c *gin.Context) {
	userID := middleware.GetUserID(c)
	role := middleware.GetUserRole(c)

	// 获取用户信息以拿到部门 ID
	var user models.User
	h.DB.First(&user, "id = ?", userID)

	// 查找生效配置优先级：personal > department > global
	// 但展示时，管理员需要看到自己管理的配置
	var configs []models.LLMConfig
	query := h.DB.Model(&models.LLMConfig{})

	switch role {
	case models.RoleSuperAdmin:
		// 超管可看全局 + 自己的个人配置
		query = query.Where("scope = ? OR (scope = ? AND target_id = ?)", "global", "personal", userID)
	case models.RoleDeptAdmin:
		// 部门管理员可看本部门 + 自己的个人配置
		if user.DepartmentID != nil {
			query = query.Where("scope = ? AND target_id = ? OR (scope = ? AND target_id = ?)",
				"department", *user.DepartmentID, "personal", userID)
		} else {
			query = query.Where("scope = ? AND target_id = ?", "personal", userID)
		}
	default:
		// 普通用户只能看自己的个人配置
		query = query.Where("scope = ? AND target_id = ?", "personal", userID)
	}

	query.Order("scope ASC, created_at DESC").Find(&configs)
	for i := range configs {
		normalizeLLMConfigTokenBudget(&configs[i])
	}

	// 同时返回当前生效配置（用于扫描时使用）
	effective := h.getEffectiveLLMConfig(userID, &user)

	c.JSON(http.StatusOK, gin.H{
		"configs":           configs,
		"effective":         effective,
		"role":              role,
		"token_budget_mode": "auto",
	})
}

func normalizeLLMConfigTokenBudget(cfg *models.LLMConfig) *models.LLMConfig {
	if cfg == nil {
		return nil
	}
	if cfg.ContextWindow < 4096 {
		cfg.ContextWindow = 32768
	}
	if cfg.EmbeddingConcurrent <= 0 {
		cfg.EmbeddingConcurrent = 2
		if configpkg.Config != nil && configpkg.Config.EmbeddingConcurrent > 0 {
			cfg.EmbeddingConcurrent = configpkg.Config.EmbeddingConcurrent
		}
	}
	cfg.MaxTokens = ai.DynamicMaxOutputTokens(cfg.ContextWindow)
	return cfg
}

// getEffectiveLLMConfig 获取生效的 LLM 配置（优先级：personal > department > global）
func (h *Handler) getEffectiveLLMConfig(userID string, user *models.User) *models.LLMConfig {
	// 1. 个人配置
	var personal models.LLMConfig
	if err := h.DB.Where("scope = ? AND target_id = ?", "personal", userID).Order("updated_at DESC").First(&personal).Error; err == nil {
		return normalizeLLMConfigTokenBudget(&personal)
	}

	// 2. 部门配置
	if user.DepartmentID != nil {
		var dept models.LLMConfig
		if err := h.DB.Where("scope = ? AND target_id = ?", "department", *user.DepartmentID).Order("updated_at DESC").First(&dept).Error; err == nil {
			return normalizeLLMConfigTokenBudget(&dept)
		}
	}

	// 3. 全局配置
	var global models.LLMConfig
	if err := h.DB.Where("scope = ?", "global").Order("updated_at DESC").First(&global).Error; err == nil {
		return normalizeLLMConfigTokenBudget(&global)
	}

	// 4. 回退到 config.Config（环境变量配置）
	return nil
}

// SaveLLMConfig 保存 LLM 配置（按权限分级）
// POST /api/v1/llm/config
func (h *Handler) SaveLLMConfig(c *gin.Context) {
	userID := middleware.GetUserID(c)
	role := middleware.GetUserRole(c)

	var req struct {
		Scope    string  `json:"scope" binding:"required,oneof=global department personal"`
		TargetID *string `json:"target_id"`
		Provider string  `json:"provider"`
		Model    string  `json:"model"`
		BaseURL  string  `json:"base_url"`
		APIKey   string  `json:"api_key"`
		// LLM 参数
		Concurrent             int     `json:"concurrent"`
		Timeout                int     `json:"timeout"`
		Stream                 *bool   `json:"stream"`
		Temperature            float64 `json:"temperature"`
		ContextWindow          int     `json:"context_window"`
		TopP                   float64 `json:"top_p"`
		FrequencyPenalty       float64 `json:"frequency_penalty"`
		PresencePenalty        float64 `json:"presence_penalty"`
		ScannerModel           string  `json:"scanner_model"`
		AnalyzerModel          string  `json:"analyzer_model"`
		ConfirmerModel         string  `json:"confirmer_model"`
		AgentPerTaskConcurrent int     `json:"agent_per_task_concurrent"`
		AgentPerTaskBurst      int     `json:"agent_per_task_burst"`
		AgentRequestsPerSecond float64 `json:"agent_requests_per_second"`
		ScannerBatchMax        int     `json:"scanner_batch_max"`
		// High-impact review
		AdversarialReview     *bool  `json:"adversarial_review"`
		SecondOpinionProvider string `json:"second_opinion_provider"`
		SecondOpinionModel    string `json:"second_opinion_model"`
		SecondOpinionBaseURL  string `json:"second_opinion_base_url"`
		SecondOpinionAPIKey   string `json:"second_opinion_api_key"`
		// Embedding
		EmbeddingModel      string `json:"embedding_model"`
		EmbeddingBaseURL    string `json:"embedding_base_url"`
		EmbeddingAPIKey     string `json:"embedding_api_key"`
		EmbeddingDimensions int    `json:"embedding_dimensions"`
		EmbeddingConcurrent int    `json:"embedding_concurrent"`
		// RAG
		RAGChunkSize    int `json:"rag_chunk_size"`
		RAGChunkOverlap int `json:"rag_chunk_overlap"`
		RAGTopK         int `json:"rag_top_k"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request", "message": err.Error()})
		return
	}
	req.Scope = strings.ToLower(strings.TrimSpace(req.Scope))
	req.Provider = strings.ToLower(strings.TrimSpace(req.Provider))
	req.Model = strings.TrimSpace(req.Model)
	req.BaseURL = strings.TrimRight(strings.TrimSpace(req.BaseURL), "/")
	req.APIKey = strings.TrimSpace(req.APIKey)
	req.EmbeddingModel = strings.TrimSpace(req.EmbeddingModel)
	req.EmbeddingBaseURL = strings.TrimRight(strings.TrimSpace(req.EmbeddingBaseURL), "/")
	req.EmbeddingAPIKey = strings.TrimSpace(req.EmbeddingAPIKey)
	req.ScannerModel = strings.TrimSpace(req.ScannerModel)
	req.AnalyzerModel = strings.TrimSpace(req.AnalyzerModel)
	req.ConfirmerModel = strings.TrimSpace(req.ConfirmerModel)
	req.SecondOpinionProvider = strings.ToLower(strings.TrimSpace(req.SecondOpinionProvider))
	req.SecondOpinionModel = strings.TrimSpace(req.SecondOpinionModel)
	req.SecondOpinionBaseURL = strings.TrimRight(strings.TrimSpace(req.SecondOpinionBaseURL), "/")
	req.SecondOpinionAPIKey = strings.TrimSpace(req.SecondOpinionAPIKey)
	if req.SecondOpinionModel == "" {
		req.SecondOpinionProvider, req.SecondOpinionBaseURL, req.SecondOpinionAPIKey = "", "", ""
	}
	if req.Provider == "" {
		req.Provider = strings.ToLower(strings.TrimSpace(configpkg.Config.LLMProvider))
	}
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
	if req.Model == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "model_required", "message": "模型名称不能为空"})
		return
	}
	if req.Provider == ai.SECLLMProvider {
		var err error
		req.BaseURL, err = ai.NormalizeSECLLMBaseURL(req.BaseURL)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_base_url", "message": err.Error()})
			return
		}
		if req.APIKey != "" {
			if err := ai.ValidateSECLLMAPIKey(req.APIKey); err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_api_key", "message": err.Error()})
				return
			}
		}
	}
	if req.ContextWindow <= 0 {
		req.ContextWindow = 32768
	}
	if req.ContextWindow < 4096 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_context_window", "message": "Context Window must be at least 4096 tokens"})
		return
	}
	if req.EmbeddingConcurrent <= 0 {
		req.EmbeddingConcurrent = configpkg.Config.EmbeddingConcurrent
		if req.EmbeddingConcurrent <= 0 {
			req.EmbeddingConcurrent = 2
		}
	}
	if req.EmbeddingConcurrent > 50 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_embedding_concurrent", "message": "Embedding concurrency must be between 1 and 50"})
		return
	}
	if req.Concurrent <= 0 {
		req.Concurrent = max(1, configpkg.Config.LLMConcurrent)
	}
	if req.AgentPerTaskConcurrent <= 0 {
		req.AgentPerTaskConcurrent = min(req.Concurrent, max(1, configpkg.Config.AIAgentPerTaskConcurrency))
	}
	if req.AgentPerTaskBurst <= 0 {
		req.AgentPerTaskBurst = min(req.Concurrent, max(req.AgentPerTaskConcurrent, configpkg.Config.AIAgentPerTaskBurst))
	}
	if req.AgentPerTaskConcurrent > req.Concurrent || req.AgentPerTaskBurst < req.AgentPerTaskConcurrent || req.AgentPerTaskBurst > req.Concurrent {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_agent_concurrency", "message": "Agent 每任务保底并发必须不超过全局并发，突发并发必须介于两者之间"})
		return
	}
	if req.AgentRequestsPerSecond <= 0 {
		req.AgentRequestsPerSecond = max(1, configpkg.Config.AIAgentRequestsPerSecond)
	}
	if req.ScannerBatchMax <= 0 {
		req.ScannerBatchMax = max(1, configpkg.Config.AIAgentScannerBatchMax)
	}
	if req.ScannerBatchMax > 32 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_scanner_batch_max", "message": "Scanner 自适应批次上限必须介于 1 到 32"})
		return
	}
	maxTokens := ai.DynamicMaxOutputTokens(req.ContextWindow)

	// 权限校验
	var user models.User
	h.DB.First(&user, "id = ?", userID)

	switch req.Scope {
	case "global":
		if role != models.RoleSuperAdmin {
			c.JSON(http.StatusForbidden, gin.H{"error": "forbidden", "message": "仅超级管理员可配置全局 AI 引擎"})
			return
		}
	case "department":
		if role != models.RoleDeptAdmin && role != models.RoleSuperAdmin {
			c.JSON(http.StatusForbidden, gin.H{"error": "forbidden", "message": "仅部门管理员可配置部门 AI 引擎"})
			return
		}
		// 部门管理员只能配置自己部门
		if role == models.RoleDeptAdmin {
			if user.DepartmentID == nil {
				c.JSON(http.StatusForbidden, gin.H{"error": "forbidden", "message": "您未归属任何部门"})
				return
			}
			req.TargetID = user.DepartmentID
		}
	case "personal":
		// 所有用户可配置个人配置（但普通用户也允许）
		req.TargetID = &userID
	}

	// 查找是否已存在同 scope + target 的配置
	var existing models.LLMConfig
	query := h.DB.Where("scope = ?", req.Scope)
	if req.TargetID == nil || *req.TargetID == "" {
		query = query.Where("target_id IS NULL")
	} else {
		query = query.Where("target_id = ?", *req.TargetID)
	}
	result := query.First(&existing)
	stream := existing.Stream
	if req.Stream != nil {
		stream = *req.Stream
	}
	if req.Provider != ai.SECLLMProvider {
		stream = false
	}
	clearInternalKey := existing.Provider == ai.SECLLMProvider && req.Provider == "ollama" && req.APIKey == ""
	if existing.Provider == ai.SECLLMProvider && req.Provider != ai.SECLLMProvider && req.APIKey == "" && !clearInternalKey {
		c.JSON(http.StatusBadRequest, gin.H{"error": "api_key_required", "message": "离开内部 LLM 提供方时请填写目标服务密钥，不能将内部网关密钥发送给其他提供方"})
		return
	}
	if req.Provider == ai.SECLLMProvider {
		oldBase, _ := ai.NormalizeSECLLMBaseURL(existing.BaseURL)
		if req.APIKey == "" && (existing.Provider != ai.SECLLMProvider || oldBase != req.BaseURL) {
			c.JSON(http.StatusBadRequest, gin.H{"error": "api_key_required", "message": "切换内部 LLM 提供方或网关地址时，请填写对应 API Key，不能自动沿用旧地址密钥"})
			return
		}
		if existing.EmbeddingAPIKeyEnc != "" && strings.TrimRight(existing.EmbeddingBaseURL, "/") != req.EmbeddingBaseURL && req.EmbeddingAPIKey == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "embedding_api_key_required", "message": "向量服务地址已改变，请填写对应的 Embedding API Key，不能沿用旧地址密钥"})
			return
		}
	}

	// 加密 API Key
	var apiKeyEnc, apiKeyMasked, embKeyEnc, embKeyMasked string
	if req.APIKey != "" {
		enc, err := ai.EncryptRuntimeSecret(req.APIKey)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "encrypt_error"})
			return
		}
		apiKeyEnc = enc
		apiKeyMasked = maskToken(req.APIKey)
	}
	var secondKeyEnc, secondKeyMasked string
	if req.SecondOpinionAPIKey != "" {
		enc, err := ai.EncryptRuntimeSecret(req.SecondOpinionAPIKey)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "encrypt_error"})
			return
		}
		secondKeyEnc, secondKeyMasked = enc, maskToken(req.SecondOpinionAPIKey)
	}
	adversarialDisabled := existing.AdversarialReviewDisabled
	if req.AdversarialReview != nil {
		adversarialDisabled = !*req.AdversarialReview
	}
	if req.EmbeddingAPIKey != "" {
		enc, err := ai.EncryptRuntimeSecret(req.EmbeddingAPIKey)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "encrypt_error"})
			return
		}
		embKeyEnc = enc
		embKeyMasked = maskToken(req.EmbeddingAPIKey)
	}

	config := models.LLMConfig{
		Scope:                     req.Scope,
		TargetID:                  req.TargetID,
		CreatorID:                 userID,
		Provider:                  req.Provider,
		Model:                     req.Model,
		BaseURL:                   req.BaseURL,
		APIKeyEncrypted:           apiKeyEnc,
		APIKeyMasked:              apiKeyMasked,
		Concurrent:                req.Concurrent,
		Timeout:                   req.Timeout,
		Stream:                    stream,
		Temperature:               req.Temperature,
		MaxTokens:                 maxTokens,
		ContextWindow:             req.ContextWindow,
		TopP:                      req.TopP,
		FrequencyPenalty:          req.FrequencyPenalty,
		PresencePenalty:           req.PresencePenalty,
		ScannerModel:              req.ScannerModel,
		AnalyzerModel:             req.AnalyzerModel,
		ConfirmerModel:            req.ConfirmerModel,
		AgentPerTaskConcurrent:    req.AgentPerTaskConcurrent,
		AgentPerTaskBurst:         req.AgentPerTaskBurst,
		AgentRequestsPerSecond:    req.AgentRequestsPerSecond,
		ScannerBatchMax:           req.ScannerBatchMax,
		AdversarialReviewDisabled: adversarialDisabled,
		SecondOpinionProvider:     req.SecondOpinionProvider,
		SecondOpinionModel:        req.SecondOpinionModel,
		SecondOpinionBaseURL:      req.SecondOpinionBaseURL,
		SecondOpinionAPIKeyEnc:    secondKeyEnc,
		SecondOpinionAPIKeyMasked: secondKeyMasked,
		EmbeddingModel:            req.EmbeddingModel,
		EmbeddingBaseURL:          req.EmbeddingBaseURL,
		EmbeddingAPIKeyEnc:        embKeyEnc,
		EmbeddingAPIKeyMasked:     embKeyMasked,
		EmbeddingDimensions:       req.EmbeddingDimensions,
		EmbeddingConcurrent:       req.EmbeddingConcurrent,
		RAGChunkSize:              req.RAGChunkSize,
		RAGChunkOverlap:           req.RAGChunkOverlap,
		RAGTopK:                   req.RAGTopK,
	}

	if req.Provider != "ollama" && req.APIKey == "" && (result.RowsAffected == 0 || strings.TrimSpace(existing.APIKeyEncrypted) == "") {
		c.JSON(http.StatusBadRequest, gin.H{"error": "api_key_required", "message": "AI 引擎配置 API Key 不能为空"})
		return
	}

	if result.RowsAffected > 0 {
		// 更新已有配置
		updates := map[string]interface{}{
			"provider":                    config.Provider,
			"model":                       config.Model,
			"base_url":                    config.BaseURL,
			"concurrent":                  config.Concurrent,
			"timeout":                     config.Timeout,
			"stream":                      config.Stream,
			"temperature":                 config.Temperature,
			"max_tokens":                  config.MaxTokens,
			"context_window":              config.ContextWindow,
			"top_p":                       config.TopP,
			"frequency_penalty":           config.FrequencyPenalty,
			"presence_penalty":            config.PresencePenalty,
			"scanner_model":               config.ScannerModel,
			"analyzer_model":              config.AnalyzerModel,
			"confirmer_model":             config.ConfirmerModel,
			"agent_per_task_concurrent":   config.AgentPerTaskConcurrent,
			"agent_per_task_burst":        config.AgentPerTaskBurst,
			"agent_requests_per_second":   config.AgentRequestsPerSecond,
			"scanner_batch_max":           config.ScannerBatchMax,
			"adversarial_review_disabled": config.AdversarialReviewDisabled,
			"second_opinion_provider":     config.SecondOpinionProvider,
			"second_opinion_model":        config.SecondOpinionModel,
			"second_opinion_base_url":     config.SecondOpinionBaseURL,
			"embedding_model":             config.EmbeddingModel,
			"embedding_base_url":          config.EmbeddingBaseURL,
			"embedding_dimensions":        config.EmbeddingDimensions,
			"embedding_concurrent":        config.EmbeddingConcurrent,
			"rag_chunk_size":              config.RAGChunkSize,
			"rag_chunk_overlap":           config.RAGChunkOverlap,
			"rag_top_k":                   config.RAGTopK,
		}
		if req.APIKey != "" || clearInternalKey {
			updates["api_key_encrypted"] = apiKeyEnc
			updates["api_key_masked"] = apiKeyMasked
		} else {
			config.APIKeyEncrypted = existing.APIKeyEncrypted
			config.APIKeyMasked = existing.APIKeyMasked
		}
		// The second-opinion secret is kept only while the endpoint is
		// unchanged; clearing the model clears it.
		if req.SecondOpinionAPIKey != "" {
			updates["second_opinion_api_key_enc"] = secondKeyEnc
			updates["second_opinion_api_key_masked"] = secondKeyMasked
		} else if req.SecondOpinionModel == "" || req.SecondOpinionProvider != existing.SecondOpinionProvider || req.SecondOpinionBaseURL != existing.SecondOpinionBaseURL {
			updates["second_opinion_api_key_enc"] = ""
			updates["second_opinion_api_key_masked"] = ""
		}
		if req.EmbeddingAPIKey != "" {
			updates["embedding_api_key_enc"] = embKeyEnc
			updates["embedding_api_key_masked"] = embKeyMasked
		} else {
			config.EmbeddingAPIKeyEnc = existing.EmbeddingAPIKeyEnc
			config.EmbeddingAPIKeyMasked = existing.EmbeddingAPIKeyMasked
		}
		if err := h.DB.Model(&existing).Updates(updates).Error; err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "save_error", "message": "AI 引擎配置保存失败"})
			return
		}
		config.ID = existing.ID
		if err := h.DB.First(&config, "id = ?", existing.ID).Error; err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "reload_error", "message": "AI 引擎配置保存后读取失败"})
			return
		}
	} else {
		// 创建新配置
		if err := h.DB.Create(&config).Error; err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "save_error", "message": "AI 引擎配置保存失败"})
			return
		}
	}

	// 如果是全局配置，同步到 config.Config 内存
	if req.Scope == "global" {
		configpkg.Config.LLMProvider = req.Provider
		configpkg.Config.LLMModel = req.Model
		configpkg.Config.LLMBaseURL = req.BaseURL
		if req.APIKey != "" || clearInternalKey {
			configpkg.Config.LLMAPIKey = req.APIKey
		} else if strings.TrimSpace(config.APIKeyEncrypted) != "" {
			if plain, err := ai.DecryptRuntimeSecret(config.APIKeyEncrypted); err == nil {
				configpkg.Config.LLMAPIKey = plain
			}
		}
		configpkg.Config.LLMConcurrent = req.Concurrent
		configpkg.Config.LLMTimeout = req.Timeout
		configpkg.Config.LLMStream = config.Stream
		configpkg.Config.LLMTemperature = req.Temperature
		configpkg.Config.LLMMaxTokens = maxTokens
		configpkg.Config.LLMContextWindow = req.ContextWindow
		configpkg.Config.LLMTopP = req.TopP
		configpkg.Config.LLMFrequencyPenalty = req.FrequencyPenalty
		configpkg.Config.LLMPresencePenalty = req.PresencePenalty
		configpkg.Config.AIAgentScannerModel = req.ScannerModel
		configpkg.Config.AIAgentAnalyzerModel = req.AnalyzerModel
		configpkg.Config.AIAgentConfirmerModel = req.ConfirmerModel
		configpkg.Config.AIAgentPerTaskConcurrency = req.AgentPerTaskConcurrent
		configpkg.Config.AIAgentPerTaskBurst = req.AgentPerTaskBurst
		configpkg.Config.AIAgentRequestsPerSecond = req.AgentRequestsPerSecond
		configpkg.Config.AIAgentScannerBatchMax = req.ScannerBatchMax
		configpkg.Config.AIAgentAdversarialReview = !config.AdversarialReviewDisabled
		configpkg.Config.AIAgentSecondOpinionProvider = config.SecondOpinionProvider
		configpkg.Config.AIAgentSecondOpinionModel = config.SecondOpinionModel
		configpkg.Config.AIAgentSecondOpinionBaseURL = config.SecondOpinionBaseURL
		if plain, err := ai.DecryptRuntimeSecret(config.SecondOpinionAPIKeyEnc); err == nil || config.SecondOpinionAPIKeyEnc == "" {
			configpkg.Config.AIAgentSecondOpinionAPIKey = plain
		}
		configpkg.Config.EmbeddingModel = req.EmbeddingModel
		configpkg.Config.EmbeddingBaseURL = req.EmbeddingBaseURL
		if req.EmbeddingAPIKey != "" {
			configpkg.Config.EmbeddingAPIKey = req.EmbeddingAPIKey
		} else if strings.TrimSpace(config.EmbeddingAPIKeyEnc) != "" {
			if plain, err := ai.DecryptRuntimeSecret(config.EmbeddingAPIKeyEnc); err == nil {
				configpkg.Config.EmbeddingAPIKey = plain
			}
		}
		configpkg.Config.EmbeddingDimensions = req.EmbeddingDimensions
		configpkg.Config.EmbeddingConcurrent = req.EmbeddingConcurrent
		configpkg.Config.RAGChunkSize = req.RAGChunkSize
		configpkg.Config.RAGChunkOverlap = req.RAGChunkOverlap
		configpkg.Config.RAGTopK = req.RAGTopK
	}

	h.recordAuditLog(userID, "save_llm_config", "llm_config", config.ID, c)
	c.JSON(http.StatusOK, gin.H{"message": "AI 引擎配置已保存", "config": config})
}

// DeleteLLMConfig 删除 LLM 配置
// DELETE /api/v1/llm/config/:id
func (h *Handler) DeleteLLMConfig(c *gin.Context) {
	id := c.Param("id")
	userID := middleware.GetUserID(c)
	role := middleware.GetUserRole(c)

	var llmConfig models.LLMConfig
	if err := h.DB.First(&llmConfig, "id = ?", id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return
	}

	// 权限校验
	switch llmConfig.Scope {
	case "global":
		if role != models.RoleSuperAdmin {
			c.JSON(http.StatusForbidden, gin.H{"error": "forbidden"})
			return
		}
	case "department":
		if role != models.RoleSuperAdmin && role != models.RoleDeptAdmin {
			c.JSON(http.StatusForbidden, gin.H{"error": "forbidden"})
			return
		}
		// 部门管理员只能删除自己部门的
		if role == models.RoleDeptAdmin {
			var user models.User
			h.DB.First(&user, "id = ?", userID)
			if user.DepartmentID == nil || llmConfig.TargetID == nil || *user.DepartmentID != *llmConfig.TargetID {
				c.JSON(http.StatusForbidden, gin.H{"error": "forbidden"})
				return
			}
		}
	case "personal":
		// 只能删除自己的个人配置
		if llmConfig.CreatorID != userID && role != models.RoleSuperAdmin {
			c.JSON(http.StatusForbidden, gin.H{"error": "forbidden"})
			return
		}
	}

	h.DB.Delete(&llmConfig)
	h.recordAuditLog(userID, "delete_llm_config", "llm_config", id, c)
	c.JSON(http.StatusOK, gin.H{"message": "已删除"})
}
