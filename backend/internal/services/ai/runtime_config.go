package ai

import (
	"errors"
	"strings"
	"sync"

	configpkg "github.com/aicr/platform/internal/config"
	"github.com/aicr/platform/internal/models"
	cryptoutil "github.com/aicr/platform/pkg/crypto"
	"gorm.io/gorm"
)

type RuntimeConfig struct {
	Provider          string
	APIKey            string
	Model             string
	BaseURL           string
	Concurrent        int
	PerTaskConcurrent int
	PerTaskBurst      int
	// FairShareMin: minimum per-task share while several tasks contend for
	// the provider limit (0 = DefaultFairShareMin, negative = disabled).
	FairShareMin int
	// PreserveSharedLimits joins an existing provider-wide concurrency limiter
	// without overwriting its global/per-task limits or rate interval. Auxiliary
	// stages (such as post-scan finding remediation) set this so they never
	// mutate an active scan's concurrency ceiling.
	PreserveSharedLimits bool
	// AdapterMaxConcurrent optionally caps concurrent in-flight requests for
	// this adapter instance independently of the shared provider-wide limiter.
	AdapterMaxConcurrent int
	RequestsPerSecond    float64
	Timeout              int
	Stream               bool
	Temperature          float64
	MaxTokens            int
	ContextWindow        int
	TopP                 float64
	FrequencyPenalty     float64
	PresencePenalty      float64
	ScannerModel         string
	AnalyzerModel        string
	ConfirmerModel       string
	ScannerBatchMax      int
	Deterministic        bool
	// High-impact review of Critical/High confirmations.
	AdversarialReview     bool
	SecondOpinionProvider string
	SecondOpinionModel    string
	SecondOpinionBaseURL  string
	SecondOpinionAPIKey   string
	EmbeddingModel        string
	EmbeddingBaseURL      string
	EmbeddingAPIKey       string
	EmbeddingDimensions   int
	EmbeddingConcurrent   int
	RAGChunkSize          int
	RAGChunkOverlap       int
	RAGTopK               int
}

// DynamicMaxOutputTokens derives a conservative response ceiling from the only
// token setting users can reliably know: the model context window. Structured
// AICR responses do not benefit from consuming most of the window; preserving
// the remainder for code, evidence and RAG context is substantially safer.
// Large-context models still need enough output room for structured findings:
// production scan logs showed repeated JSON truncation at the former 4096 cap.
func DynamicMaxOutputTokens(contextWindow int) int {
	if contextWindow < 4096 {
		contextWindow = defaultContextWindow
	}
	maxOutput := contextWindow / 4
	if maxOutput > 16384 {
		maxOutput = 16384
	}
	if maxOutput < 512 {
		maxOutput = 512
	}
	return maxOutput
}

// NormalizeRuntimeTokenBudget makes the backend authoritative for output
// allocation. MaxTokens remains in RuntimeConfig and the database for provider
// and API compatibility, but legacy/user-supplied values are deliberately
// ignored.
func NormalizeRuntimeTokenBudget(runtime RuntimeConfig) RuntimeConfig {
	if runtime.ContextWindow < 4096 {
		runtime.ContextWindow = defaultContextWindow
	}
	runtime.MaxTokens = DynamicMaxOutputTokens(runtime.ContextWindow)
	return runtime
}

// AgentRuntimeConfig is kept as the scan-specific entry point used by callers.
func AgentRuntimeConfig(runtime RuntimeConfig) RuntimeConfig {
	runtime = NormalizeRuntimeTokenBudget(runtime)
	// Security scanning is a classification workflow, not a creative-writing
	// workflow. Keep generation parameters deterministic even when a user's
	// general chat configuration uses sampling. This materially reduces drift
	// between repeated scans of the same source and configuration.
	runtime.Temperature = 0
	runtime.TopP = 1
	runtime.FrequencyPenalty = 0
	runtime.PresencePenalty = 0
	runtime.Deterministic = true
	// Agent scans issue many long-running requests. Keep their aggregate
	// pressure below the general-purpose LLM setting so several scan workers do
	// not overload one provider endpoint at the same time.
	limit := 8
	perTaskLimit := runtime.PerTaskConcurrent
	if perTaskLimit <= 0 {
		perTaskLimit = 2
	}
	perTaskBurst := runtime.PerTaskBurst
	if perTaskBurst <= 0 {
		perTaskBurst = 4
	}
	if configpkg.Config != nil {
		if configpkg.Config.AIAgentGlobalConcurrency > 0 {
			limit = configpkg.Config.AIAgentGlobalConcurrency
		} else if configpkg.Config.AIAgentConcurrency > 0 {
			limit = configpkg.Config.AIAgentConcurrency
		}
		if runtime.PerTaskConcurrent <= 0 && configpkg.Config.AIAgentPerTaskConcurrency > 0 {
			perTaskLimit = configpkg.Config.AIAgentPerTaskConcurrency
		}
		if runtime.PerTaskBurst <= 0 && configpkg.Config.AIAgentPerTaskBurst > 0 {
			perTaskBurst = configpkg.Config.AIAgentPerTaskBurst
		}
		if runtime.ScannerBatchMax <= 0 {
			runtime.ScannerBatchMax = configpkg.Config.AIAgentScannerBatchMax
		}
		inheritStageModels := runtime.Provider != SECLLMProvider || strings.EqualFold(runtime.Provider, configpkg.Config.LLMProvider)
		if inheritStageModels && strings.TrimSpace(runtime.ScannerModel) == "" {
			runtime.ScannerModel = configpkg.Config.AIAgentScannerModel
		}
		if inheritStageModels && strings.TrimSpace(runtime.AnalyzerModel) == "" {
			runtime.AnalyzerModel = configpkg.Config.AIAgentAnalyzerModel
		}
		if inheritStageModels && strings.TrimSpace(runtime.ConfirmerModel) == "" {
			runtime.ConfirmerModel = configpkg.Config.AIAgentConfirmerModel
		}
	}
	if runtime.Concurrent <= 0 || runtime.Concurrent > limit {
		runtime.Concurrent = limit
	}
	if perTaskLimit > runtime.Concurrent {
		perTaskLimit = runtime.Concurrent
	}
	if perTaskBurst < perTaskLimit {
		perTaskBurst = perTaskLimit
	}
	if perTaskBurst > runtime.Concurrent {
		perTaskBurst = runtime.Concurrent
	}
	runtime.PerTaskConcurrent = perTaskLimit
	runtime.PerTaskBurst = perTaskBurst
	if runtime.RequestsPerSecond <= 0 && configpkg.Config != nil && configpkg.Config.AIAgentRequestsPerSecond > 0 {
		runtime.RequestsPerSecond = configpkg.Config.AIAgentRequestsPerSecond
	}
	if runtime.ScannerBatchMax <= 0 {
		runtime.ScannerBatchMax = 16
	}
	runtime.ScannerBatchMax = min(32, max(1, runtime.ScannerBatchMax))
	return runtime
}

var runtimeConfigMu sync.Mutex

func EffectiveRuntimeConfig(db *gorm.DB, userID string) RuntimeConfig {
	runtime := runtimeConfigFromGlobal()
	if db == nil || strings.TrimSpace(userID) == "" {
		return runtime
	}

	var user models.User
	if err := db.Select("id", "department_id").First(&user, "id = ?", userID).Error; err != nil {
		return runtime
	}

	if cfg, ok := findEffectiveLLMConfig(db, userID, &user); ok {
		applyStoredLLMConfig(&runtime, cfg)
	}
	return runtime
}

func RuntimeConfigAvailable(runtime RuntimeConfig) bool {
	provider := strings.ToLower(strings.TrimSpace(runtime.Provider))
	if provider == "ollama" {
		return strings.TrimSpace(runtime.BaseURL) != ""
	}
	return strings.TrimSpace(runtime.APIKey) != ""
}

// NewAdapterWithRuntimeConfig snapshots the effective settings while building
// the provider. The returned adapter stores all request parameters locally, so
// concurrent scans never mutate global configuration during network calls.
func NewAdapterWithRuntimeConfig(runtime RuntimeConfig) LLMAdapter {
	runtimeConfigMu.Lock()
	defer runtimeConfigMu.Unlock()
	if configpkg.Config == nil {
		return NewAdapter()
	}
	previous := *configpkg.Config
	applyRuntimeConfigToGlobal(runtime)
	adapter := NewAdapter()
	*configpkg.Config = previous
	if runtime.Deterministic {
		// OpenAI-compatible providers receive a fixed best-effort seed. The
		// adapter transparently falls back when a provider does not implement
		// the optional seed parameter.
		adapter = withDeterministicSeed(adapter, 0)
	}
	adapter = withRuntimeConcurrencyLimit(adapter, runtime)
	// Offline evaluation only: AICR_LLM_REPLAY_MODE records or replays exact
	// responses so a labeled-corpus regression run is reproducible.
	adapter = withLLMReplayFromEnv(adapter, runtime)
	// Do not cache final LLM decisions here. The scan coordinator may enable
	// exact, bounded reuse for the non-final Scanner discovery stage in
	// production mode only. Analyzer/Confirmer and stability scans always remain
	// live so repeated-scan evaluation cannot be manufactured by cache replay.
	return adapter
}
func WithRuntimeConfig(runtime RuntimeConfig, fn func()) {
	runtimeConfigMu.Lock()
	defer runtimeConfigMu.Unlock()

	if configpkg.Config == nil {
		fn()
		return
	}

	previous := *configpkg.Config
	applyRuntimeConfigToGlobal(runtime)
	defer func() {
		*configpkg.Config = previous
	}()

	fn()
}

func ApplyStoredGlobalRuntimeConfig(db *gorm.DB) error {
	if db == nil {
		return nil
	}
	var global models.LLMConfig
	if err := db.Where("scope = ?", "global").Order("updated_at DESC").First(&global).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil
		}
		return err
	}

	runtime := runtimeConfigFromGlobal()
	applyStoredLLMConfig(&runtime, global)

	runtimeConfigMu.Lock()
	defer runtimeConfigMu.Unlock()
	applyRuntimeConfigToGlobal(runtime)
	return nil
}

func runtimeConfigFromGlobal() RuntimeConfig {
	if configpkg.Config == nil {
		return RuntimeConfig{}
	}
	return NormalizeRuntimeTokenBudget(RuntimeConfig{
		Provider:              configpkg.Config.LLMProvider,
		APIKey:                configpkg.Config.LLMAPIKey,
		Model:                 configpkg.Config.LLMModel,
		BaseURL:               configpkg.Config.LLMBaseURL,
		Concurrent:            configpkg.Config.LLMConcurrent,
		Timeout:               configpkg.Config.LLMTimeout,
		Stream:                configpkg.Config.LLMStream,
		Temperature:           configpkg.Config.LLMTemperature,
		MaxTokens:             configpkg.Config.LLMMaxTokens,
		ContextWindow:         configpkg.Config.LLMContextWindow,
		TopP:                  configpkg.Config.LLMTopP,
		FrequencyPenalty:      configpkg.Config.LLMFrequencyPenalty,
		PresencePenalty:       configpkg.Config.LLMPresencePenalty,
		ScannerModel:          configpkg.Config.AIAgentScannerModel,
		AnalyzerModel:         configpkg.Config.AIAgentAnalyzerModel,
		ConfirmerModel:        configpkg.Config.AIAgentConfirmerModel,
		ScannerBatchMax:       configpkg.Config.AIAgentScannerBatchMax,
		AdversarialReview:     configpkg.Config.AIAgentAdversarialReview,
		SecondOpinionProvider: configpkg.Config.AIAgentSecondOpinionProvider,
		SecondOpinionModel:    configpkg.Config.AIAgentSecondOpinionModel,
		SecondOpinionBaseURL:  configpkg.Config.AIAgentSecondOpinionBaseURL,
		SecondOpinionAPIKey:   configpkg.Config.AIAgentSecondOpinionAPIKey,
		PerTaskConcurrent:     configpkg.Config.AIAgentPerTaskConcurrency,
		PerTaskBurst:          configpkg.Config.AIAgentPerTaskBurst,
		FairShareMin:          fairShareMinFromConfig(configpkg.Config.AIAgentFairShareMin),
		RequestsPerSecond:     configpkg.Config.AIAgentRequestsPerSecond,
		EmbeddingModel:        configpkg.Config.EmbeddingModel,
		EmbeddingBaseURL:      configpkg.Config.EmbeddingBaseURL,
		EmbeddingAPIKey:       configpkg.Config.EmbeddingAPIKey,
		EmbeddingDimensions:   configpkg.Config.EmbeddingDimensions,
		EmbeddingConcurrent:   configpkg.Config.EmbeddingConcurrent,
		RAGChunkSize:          configpkg.Config.RAGChunkSize,
		RAGChunkOverlap:       configpkg.Config.RAGChunkOverlap,
		RAGTopK:               configpkg.Config.RAGTopK,
	})
}

func findEffectiveLLMConfig(db *gorm.DB, userID string, user *models.User) (models.LLMConfig, bool) {
	var personal models.LLMConfig
	if err := db.Where("scope = ? AND target_id = ?", "personal", userID).Order("updated_at DESC").First(&personal).Error; err == nil {
		return personal, true
	}

	if user != nil && user.DepartmentID != nil {
		var dept models.LLMConfig
		if err := db.Where("scope = ? AND target_id = ?", "department", *user.DepartmentID).Order("updated_at DESC").First(&dept).Error; err == nil {
			return dept, true
		}
	}

	var global models.LLMConfig
	if err := db.Where("scope = ?", "global").Order("updated_at DESC").First(&global).Error; err == nil {
		return global, true
	}
	return models.LLMConfig{}, false
}

func applyStoredLLMConfig(runtime *RuntimeConfig, cfg models.LLMConfig) {
	if cfg.Provider == SECLLMProvider && runtime.Provider != SECLLMProvider {
		// A personal/department internal gateway must not inherit another
		// provider's secret, endpoint or stage-specific model identifiers.
		runtime.Model, runtime.BaseURL, runtime.APIKey = SECLLMDefaultModel, secLLMTestEndpoint(), ""
		runtime.ScannerModel, runtime.AnalyzerModel, runtime.ConfirmerModel = "", "", ""
	}
	if value := strings.TrimSpace(cfg.Provider); value != "" {
		runtime.Provider = value
	}
	if value := strings.TrimSpace(cfg.Model); value != "" {
		runtime.Model = value
	}
	if value := strings.TrimSpace(cfg.BaseURL); value != "" {
		runtime.BaseURL = value
	}
	if cfg.Concurrent > 0 {
		runtime.Concurrent = cfg.Concurrent
	}
	if cfg.Timeout > 0 {
		// Timeout is optional; streaming false must still override inheritance.
		runtime.Timeout = cfg.Timeout
	}
	runtime.Stream = cfg.Stream
	// Zero is a valid (and deterministic) temperature. Do not treat it as an
	// unset value, otherwise a stored 0 silently falls back to the environment.
	runtime.Temperature = cfg.Temperature
	if cfg.ContextWindow > 0 {
		runtime.ContextWindow = cfg.ContextWindow
	}
	if cfg.TopP > 0 {
		runtime.TopP = cfg.TopP
	}
	runtime.FrequencyPenalty = cfg.FrequencyPenalty
	runtime.PresencePenalty = cfg.PresencePenalty
	if value := strings.TrimSpace(cfg.ScannerModel); value != "" {
		runtime.ScannerModel = value
	}
	if value := strings.TrimSpace(cfg.AnalyzerModel); value != "" {
		runtime.AnalyzerModel = value
	}
	if value := strings.TrimSpace(cfg.ConfirmerModel); value != "" {
		runtime.ConfirmerModel = value
	}
	if cfg.AgentPerTaskConcurrent > 0 {
		runtime.PerTaskConcurrent = cfg.AgentPerTaskConcurrent
	}
	if cfg.AgentPerTaskBurst > 0 {
		runtime.PerTaskBurst = cfg.AgentPerTaskBurst
	}
	if cfg.AgentRequestsPerSecond > 0 {
		runtime.RequestsPerSecond = cfg.AgentRequestsPerSecond
	}
	if cfg.ScannerBatchMax > 0 {
		runtime.ScannerBatchMax = cfg.ScannerBatchMax
	}
	runtime.AdversarialReview = !cfg.AdversarialReviewDisabled
	if value := strings.TrimSpace(cfg.SecondOpinionModel); value != "" {
		runtime.SecondOpinionProvider = strings.TrimSpace(cfg.SecondOpinionProvider)
		runtime.SecondOpinionModel = value
		runtime.SecondOpinionBaseURL = strings.TrimSpace(cfg.SecondOpinionBaseURL)
		runtime.SecondOpinionAPIKey = decryptRuntimeSecret(cfg.SecondOpinionAPIKeyEnc)
	} else {
		// A stored configuration without a second model must not inherit
		// another scope's second-opinion endpoint or secret.
		runtime.SecondOpinionProvider, runtime.SecondOpinionModel, runtime.SecondOpinionBaseURL, runtime.SecondOpinionAPIKey = "", "", "", ""
	}
	if value := decryptRuntimeSecret(cfg.APIKeyEncrypted); value != "" {
		runtime.APIKey = value
	}
	if value := strings.TrimSpace(cfg.EmbeddingModel); value != "" {
		runtime.EmbeddingModel = value
	}
	if value := strings.TrimSpace(cfg.EmbeddingBaseURL); value != "" {
		runtime.EmbeddingBaseURL = value
	}
	if value := decryptRuntimeSecret(cfg.EmbeddingAPIKeyEnc); value != "" {
		runtime.EmbeddingAPIKey = value
	}
	if cfg.EmbeddingDimensions > 0 || cfg.Provider == SECLLMProvider && cfg.EmbeddingModel == "bge-large-zh-v1.5" {
		runtime.EmbeddingDimensions = cfg.EmbeddingDimensions
	}
	if cfg.EmbeddingConcurrent > 0 {
		runtime.EmbeddingConcurrent = cfg.EmbeddingConcurrent
	}
	if cfg.RAGChunkSize > 0 {
		runtime.RAGChunkSize = cfg.RAGChunkSize
	}
	if cfg.RAGChunkOverlap > 0 {
		runtime.RAGChunkOverlap = cfg.RAGChunkOverlap
	}
	if cfg.RAGTopK > 0 {
		runtime.RAGTopK = cfg.RAGTopK
	}
	*runtime = NormalizeRuntimeTokenBudget(*runtime)
}

func decryptRuntimeSecret(value string) string {
	plain, err := DecryptRuntimeSecret(value)
	if err != nil {
		return ""
	}
	return plain
}

func EncryptRuntimeSecret(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", nil
	}
	return cryptoutil.AESEncryptString(runtimeConfigEncryptionKey(), value)
}

func DecryptRuntimeSecret(value string) (string, error) {
	return cryptoutil.AESDecryptString(runtimeConfigEncryptionKey(), value)
}

func runtimeConfigEncryptionKey() []byte {
	seed := ""
	if configpkg.Config != nil {
		seed = configpkg.Config.EncryptionKey
		if seed == "" {
			seed = configpkg.Config.JWTSecret
		}
	}
	return cryptoutil.DeriveKey("aicr-llm-config:" + seed)
}

func applyRuntimeConfigToGlobal(runtime RuntimeConfig) {
	runtime = NormalizeRuntimeTokenBudget(runtime)
	configpkg.Config.LLMProvider = runtime.Provider
	configpkg.Config.LLMAPIKey = runtime.APIKey
	configpkg.Config.LLMModel = runtime.Model
	configpkg.Config.LLMBaseURL = runtime.BaseURL
	configpkg.Config.LLMConcurrent = runtime.Concurrent
	configpkg.Config.LLMTimeout = runtime.Timeout
	configpkg.Config.LLMStream = runtime.Stream
	configpkg.Config.LLMTemperature = runtime.Temperature
	configpkg.Config.LLMMaxTokens = runtime.MaxTokens
	configpkg.Config.LLMContextWindow = runtime.ContextWindow
	configpkg.Config.LLMTopP = runtime.TopP
	configpkg.Config.LLMFrequencyPenalty = runtime.FrequencyPenalty
	configpkg.Config.LLMPresencePenalty = runtime.PresencePenalty
	configpkg.Config.AIAgentScannerModel = runtime.ScannerModel
	configpkg.Config.AIAgentAnalyzerModel = runtime.AnalyzerModel
	configpkg.Config.AIAgentConfirmerModel = runtime.ConfirmerModel
	configpkg.Config.AIAgentPerTaskConcurrency = runtime.PerTaskConcurrent
	configpkg.Config.AIAgentPerTaskBurst = runtime.PerTaskBurst
	configpkg.Config.AIAgentRequestsPerSecond = runtime.RequestsPerSecond
	configpkg.Config.AIAgentScannerBatchMax = runtime.ScannerBatchMax
	configpkg.Config.EmbeddingModel = runtime.EmbeddingModel
	configpkg.Config.EmbeddingBaseURL = runtime.EmbeddingBaseURL
	configpkg.Config.EmbeddingAPIKey = runtime.EmbeddingAPIKey
	configpkg.Config.EmbeddingDimensions = runtime.EmbeddingDimensions
	configpkg.Config.EmbeddingConcurrent = runtime.EmbeddingConcurrent
	configpkg.Config.RAGChunkSize = runtime.RAGChunkSize
	configpkg.Config.RAGChunkOverlap = runtime.RAGChunkOverlap
	configpkg.Config.RAGTopK = runtime.RAGTopK
}

// SecondOpinionRuntimeConfig derives the second reviewer's settings. A secret
// is reused only for the identical provider and endpoint; it is never sent to
// a different provider.
func SecondOpinionRuntimeConfig(runtime RuntimeConfig) (RuntimeConfig, bool) {
	model := strings.TrimSpace(runtime.SecondOpinionModel)
	if model == "" {
		return RuntimeConfig{}, false
	}
	second := runtime
	second.Model = model
	second.ScannerModel, second.AnalyzerModel, second.ConfirmerModel = "", "", ""
	second.Deterministic = false
	provider := strings.ToLower(strings.TrimSpace(runtime.SecondOpinionProvider))
	if provider == "" {
		provider = strings.ToLower(strings.TrimSpace(runtime.Provider))
	}
	baseURL := strings.TrimRight(strings.TrimSpace(runtime.SecondOpinionBaseURL), "/")
	sameEndpoint := provider == strings.ToLower(strings.TrimSpace(runtime.Provider)) && (baseURL == "" || baseURL == strings.TrimRight(runtime.BaseURL, "/"))
	second.Provider = provider
	if baseURL != "" {
		second.BaseURL = baseURL
	} else if !sameEndpoint {
		if info := GetProviderInfo(provider); info != nil {
			second.BaseURL = info.BaseURL
		}
	}
	switch {
	case strings.TrimSpace(runtime.SecondOpinionAPIKey) != "":
		second.APIKey = strings.TrimSpace(runtime.SecondOpinionAPIKey)
	case sameEndpoint:
		second.APIKey = runtime.APIKey
	default:
		second.APIKey = ""
	}
	if !RuntimeConfigAvailable(second) {
		return RuntimeConfig{}, false
	}
	return second, true
}

// fairShareMinFromConfig maps the environment setting (0 = disabled) onto
// RuntimeConfig.FairShareMin (0 = default, negative = disabled).
func fairShareMinFromConfig(value int) int {
	if value <= 0 {
		return -1
	}
	return value
}
