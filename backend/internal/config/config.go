// Package config 提供 AICR 平台的全局配置管理
// 支持环境变量、配置文件和默认值三级配置
package config

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/joho/godotenv"
)

// Config 全局配置实例
var Config *AppConfig

const (
	DefaultAIAgentMaxFileInputs     = 2000
	DefaultAIAgentMaxFindings       = 300
	MinAIAgentDeepReviewLimit       = 1
	MaxAIAgentDeepReviewLimit       = 5000
	DefaultAIAgentGlobalConcurrency = 8
	MinAIAgentGlobalConcurrency     = 1
	MaxAIAgentGlobalConcurrency     = 50
)

// AppConfig 应用配置结构
type AppConfig struct {
	// 服务配置
	AppName    string
	AppVersion string
	Env        string // development, production
	Port       string
	Debug      bool

	// 数据库配置
	DBHost     string
	DBPort     string
	DBUser     string
	DBPassword string
	DBName     string
	DBSSLMode  string

	// Redis 配置
	RedisHost     string
	RedisPort     string
	RedisPassword string
	RedisDB       int

	// Neo4j 配置
	Neo4jDSN      string
	Neo4jUser     string
	Neo4jPassword string

	// JWT 配置
	JWTSecret          string
	JWTExpireHours     int
	RefreshExpireHours int

	// License 配置
	LicensePublicKey  string // 用于验证 license 签名的公钥
	LicenseFile       string // license 文件路径
	LicenseStrictMode bool   // 严格模式：无 license 拒绝启动

	// LLM 配置
	LLMProvider   string
	LLMAPIKey     string
	LLMModel      string
	LLMBaseURL    string
	LLMTimeout    int
	LLMStream     bool
	LLMConcurrent int
	// LLMRedactSecrets replaces recognized secret values in outbound model and
	// embedding requests with placeholders (restored in replies).
	LLMRedactSecrets bool
	// Optional overrides of the built-in SEC gateway presets.
	SECLLMTestBaseURL       string
	SECLLMProductionBaseURL string
	// LLM 高级参数（可在网页配置）
	LLMTemperature      float64 // 温度（0-2），越高越随机
	LLMMaxTokens        int     // 最大输出 token 数
	LLMContextWindow    int     // 模型上下文窗口 token 数（输入 + 输出）
	LLMTopP             float64 // 核采样（0-1）
	LLMFrequencyPenalty float64 // 频率惩罚（-2 到 2）
	LLMPresencePenalty  float64 // 存在惩罚（-2 到 2）

	// 认证配置
	AuthLocalEnabled    bool
	AuthLDAPEnabled     bool
	AuthOAuthEnabled    bool
	Auth2FAEnabled      bool
	AuthTOTPEnabled     bool
	AuthEmail2FAEnabled bool

	// LDAP 配置
	LDAPServer   string
	LDAPPort     int
	LDAPBaseDN   string
	LDAPBindDN   string
	LDAPBindPass string
	LDAPUseTLS   bool

	// OAuth2 配置
	OAuthGoogleClientID     string
	OAuthGoogleClientSecret string
	OAuthMicrosoftClientID  string
	OAuthMicrosoftSecret    string

	// 邮件配置 (用于双因素认证)
	SMTPHost     string
	SMTPPort     int
	SMTPUser     string
	SMTPPassword string
	SMTPFrom     string

	// 扫描配置
	MaxAnalyzeFiles int
	MaxFileSizeKB   int
	// AIAgentConcurrency is the legacy name of the provider-wide limit.  Keep
	// it for existing deployments while exposing the two limits separately.
	AIAgentConcurrency        int
	AIAgentGlobalConcurrency  int
	AIAgentPerTaskConcurrency int
	AIAgentPerTaskBurst       int
	// AIAgentFairShareMin is the minimum per-task share of the provider limit
	// while several scans contend (per-task cap = max(this, limit/tasks)).
	// 0 disables fair sharing; a single running scan is never capped by it.
	AIAgentFairShareMin      int
	AIAgentRequestsPerSecond float64
	AIAgentScannerBatchMax   int
	AIAgentScannerModel      string
	AIAgentAnalyzerModel     string
	AIAgentConfirmerModel    string
	// High-impact review: adversarial refutation of Critical/High
	// confirmations and an optional second, independent model.
	AIAgentAdversarialReview     bool
	AIAgentSecondOpinionProvider string
	AIAgentSecondOpinionModel    string
	AIAgentSecondOpinionBaseURL  string
	AIAgentSecondOpinionAPIKey   string
	AIAgentMaxFileInputs         int
	AIAgentMaxFindings           int
	AIAgentMaxSourceMB           int
	ScanConcurrency              int
	ScanConcurrencyLimit         int
	SandboxImage                 string
	SandboxMemory                string
	SandboxCPU                   float64
	SandboxConcurrency           int
	SandboxTimeout               int
	SandboxEnabled               bool
	SandboxBuildContext          string
	SandboxWorkspaceRoot         string
	SandboxHostWorkspaceRoot     string
	SandboxTrivyCacheVolume      string
	SandboxMavenRepositoryVolume string
	SBOMMavenLicenseCatalog      string
	// SandboxRuntime selects the OCI runtime for every sandbox container
	// (e.g. runsc for gVisor). SandboxExecRuntime overrides it for containers
	// that execute model-written verification code.
	SandboxRuntime       string
	SandboxExecRuntime   string
	SandboxDBUpdateHours int

	// RAG 配置
	VectorDBPath    string
	EmbeddingModel  string
	EmbeddingAPIKey string
	// Embedding 高级参数（可在网页配置）
	EmbeddingBaseURL    string // Embedding API 端点（留空则使用 LLM Base URL）
	EmbeddingDimensions int    // 向量维度（0=使用模型默认）
	EmbeddingConcurrent int    // Embedding 独立并发上限（不与 LLM 共用）
	RAGChunkSize        int    // 分块大小
	RAGChunkOverlap     int    // 分块重叠
	RAGTopK             int    // 检索 Top-K

	// 加密配置 (发布时加密核心模块用)
	EncryptCoreModules bool
	EncryptionKey      string

	// CORS 配置
	CORSOrigins []string

	// CI/CD API: requests allowed per API token per minute (429 beyond).
	CICDRateLimitPerMinute int
}

// Load 加载配置，优先级：环境变量 > .env 文件 > 默认值
func Load() error {
	// 尝试加载 .env 文件，不存在不报错
	_ = godotenv.Load()
	environment := getEnv("APP_ENV", "development")

	Config = &AppConfig{
		AppName:    getEnv("APP_NAME", "AICR"),
		AppVersion: getEnv("APP_VERSION", "1.0.0"),
		Env:        environment,
		Port:       getEnv("APP_PORT", "8080"),
		Debug:      getEnvBool("APP_DEBUG", true),

		DBHost:     getEnv("DB_HOST", "localhost"),
		DBPort:     getEnv("DB_PORT", "5432"),
		DBUser:     getEnv("DB_USER", "postgres"),
		DBPassword: getEnv("DB_PASSWORD", "postgres"),
		DBName:     getEnv("DB_NAME", "aicr"),
		DBSSLMode:  getEnv("DB_SSL_MODE", getEnv("DB_SSLMODE", "disable")),

		RedisHost:     getEnv("REDIS_HOST", "localhost"),
		RedisPort:     getEnv("REDIS_PORT", "6379"),
		RedisPassword: getEnv("REDIS_PASSWORD", ""),
		RedisDB:       getEnvInt("REDIS_DB", 0),

		Neo4jDSN:      getEnv("NEO4J_DSN", "bolt://localhost:7687"),
		Neo4jUser:     getEnv("NEO4J_USER", "neo4j"),
		Neo4jPassword: getEnv("NEO4J_PASSWORD", "password"),

		JWTSecret:          getEnv("JWT_SECRET", "aicr-change-this-in-production"),
		JWTExpireHours:     getEnvHours("JWT_EXPIRE_HOURS", "JWT_EXPIRE", 24),
		RefreshExpireHours: getEnvHours("REFRESH_EXPIRE_HOURS", "JWT_REFRESH_EXPIRE", 168),

		LicensePublicKey:  getEnv("LICENSE_PUBLIC_KEY", ""),
		LicenseFile:       getEnv("LICENSE_FILE", "./license.aicr"),
		LicenseStrictMode: getEnvBool("LICENSE_STRICT_MODE", true),

		LLMProvider:             getEnv("LLM_PROVIDER", "openai"),
		LLMAPIKey:               getEnv("LLM_API_KEY", ""),
		LLMModel:                getEnv("LLM_MODEL", "gpt-4o"),
		LLMBaseURL:              getEnv("LLM_BASE_URL", ""),
		LLMTimeout:              getEnvInt("LLM_TIMEOUT", 150),
		LLMStream:               getEnvBool("LLM_STREAM", false),
		LLMConcurrent:           getEnvInt("LLM_CONCURRENT", 5),
		LLMRedactSecrets:        getEnvBool("AICR_LLM_REDACT_SECRETS", true),
		SECLLMTestBaseURL:       getEnv("SEC_LLM_TEST_BASE_URL", ""),
		SECLLMProductionBaseURL: getEnv("SEC_LLM_PRODUCTION_BASE_URL", ""),
		// LLM 高级参数默认值
		LLMTemperature:      getEnvFloat("LLM_TEMPERATURE", 0),
		LLMMaxTokens:        getEnvInt("LLM_MAX_TOKENS", 4096),
		LLMContextWindow:    getEnvInt("LLM_CONTEXT_WINDOW", 32768),
		LLMTopP:             getEnvFloat("LLM_TOP_P", 1.0),
		LLMFrequencyPenalty: getEnvFloat("LLM_FREQUENCY_PENALTY", 0.0),
		LLMPresencePenalty:  getEnvFloat("LLM_PRESENCE_PENALTY", 0.0),

		AuthLocalEnabled:    getEnvBool("AUTH_LOCAL_ENABLED", true),
		AuthLDAPEnabled:     getEnvBool("AUTH_LDAP_ENABLED", false),
		AuthOAuthEnabled:    getEnvBool("AUTH_OAUTH_ENABLED", false),
		Auth2FAEnabled:      getEnvBool("AUTH_2FA_ENABLED", false),
		AuthTOTPEnabled:     getEnvBool("AUTH_TOTP_ENABLED", true),
		AuthEmail2FAEnabled: getEnvBool("AUTH_EMAIL_2FA_ENABLED", true),

		LDAPServer:   getEnv("LDAP_SERVER", ""),
		LDAPPort:     getEnvInt("LDAP_PORT", 389),
		LDAPBaseDN:   getEnv("LDAP_BASE_DN", ""),
		LDAPBindDN:   getEnv("LDAP_BIND_DN", ""),
		LDAPBindPass: getEnv("LDAP_BIND_PASS", ""),
		LDAPUseTLS:   getEnvBool("LDAP_USE_TLS", false),

		OAuthGoogleClientID:     getEnv("OAUTH_GOOGLE_CLIENT_ID", ""),
		OAuthGoogleClientSecret: getEnv("OAUTH_GOOGLE_CLIENT_SECRET", ""),
		OAuthMicrosoftClientID:  getEnv("OAUTH_MS_CLIENT_ID", ""),
		OAuthMicrosoftSecret:    getEnv("OAUTH_MS_CLIENT_SECRET", ""),

		SMTPHost:     getEnv("SMTP_HOST", ""),
		SMTPPort:     getEnvInt("SMTP_PORT", 587),
		SMTPUser:     getEnv("SMTP_USER", ""),
		SMTPPassword: getEnv("SMTP_PASSWORD", ""),
		SMTPFrom:     getEnv("SMTP_FROM", ""),

		MaxAnalyzeFiles:              getEnvInt("MAX_ANALYZE_FILES", 100000),
		MaxFileSizeKB:                getEnvInt("MAX_FILE_SIZE_KB", 200),
		AIAgentConcurrency:           getEnvInt("AI_AGENT_CONCURRENCY", 8),
		AIAgentGlobalConcurrency:     getEnvInt("AI_AGENT_GLOBAL_CONCURRENCY", getEnvInt("AI_AGENT_CONCURRENCY", 8)),
		AIAgentPerTaskConcurrency:    getEnvInt("AI_AGENT_PER_TASK_CONCURRENCY", 2),
		AIAgentPerTaskBurst:          getEnvInt("AI_AGENT_PER_TASK_BURST", 4),
		AIAgentFairShareMin:          getEnvInt("AI_AGENT_FAIR_SHARE_MIN", 2),
		AIAgentRequestsPerSecond:     getEnvFloat("AI_AGENT_REQUESTS_PER_SECOND", 4.0),
		AIAgentScannerBatchMax:       getEnvInt("AI_AGENT_SCANNER_BATCH_MAX", 16),
		AIAgentScannerModel:          getEnv("AI_AGENT_SCANNER_MODEL", ""),
		AIAgentAnalyzerModel:         getEnv("AI_AGENT_ANALYZER_MODEL", ""),
		AIAgentConfirmerModel:        getEnv("AI_AGENT_CONFIRMER_MODEL", ""),
		AIAgentAdversarialReview:     getEnvBool("AI_AGENT_ADVERSARIAL_REVIEW", true),
		AIAgentSecondOpinionProvider: getEnv("AI_AGENT_SECOND_OPINION_PROVIDER", ""),
		AIAgentSecondOpinionModel:    getEnv("AI_AGENT_SECOND_OPINION_MODEL", ""),
		AIAgentSecondOpinionBaseURL:  getEnv("AI_AGENT_SECOND_OPINION_BASE_URL", ""),
		AIAgentSecondOpinionAPIKey:   getEnv("AI_AGENT_SECOND_OPINION_API_KEY", ""),
		AIAgentMaxFileInputs:         getEnvInt("AI_AGENT_MAX_FILE_INPUTS", DefaultAIAgentMaxFileInputs),
		AIAgentMaxFindings:           getEnvInt("AI_AGENT_MAX_FINDINGS", DefaultAIAgentMaxFindings),
		AIAgentMaxSourceMB:           getEnvInt("AI_AGENT_MAX_SOURCE_MB", 128),
		ScanConcurrency:              getEnvInt("SCAN_CONCURRENCY", 3),
		ScanConcurrencyLimit:         getEnvInt("SCAN_CONCURRENCY_LIMIT", 3),
		SandboxImage:                 getEnv("SANDBOX_IMAGE", "aicr/sandbox:latest"),
		SandboxMemory:                getEnv("SANDBOX_MEMORY", "4G"),
		SandboxCPU:                   getEnvFloat("SANDBOX_CPU", 2),
		SandboxConcurrency:           getEnvInt("SANDBOX_CONCURRENCY", 2),
		SandboxTimeout:               getEnvInt("SANDBOX_TIMEOUT", 120),
		SandboxEnabled:               getEnvBool("SANDBOX_ENABLED", false),
		SandboxBuildContext:          getEnv("SANDBOX_BUILD_CONTEXT", "./docker/sandbox"),
		SandboxWorkspaceRoot:         getEnv("SANDBOX_WORKSPACE_ROOT", ""),
		SandboxHostWorkspaceRoot:     getEnv("SANDBOX_HOST_WORKSPACE_ROOT", ""),
		SandboxTrivyCacheVolume:      getEnv("SANDBOX_TRIVY_CACHE_VOLUME", "aicr-trivy-cache"),
		SandboxMavenRepositoryVolume: getEnv("SANDBOX_MAVEN_REPOSITORY_VOLUME", ""),
		SBOMMavenLicenseCatalog:      getEnv("SBOM_MAVEN_LICENSE_CATALOG", ""),
		SandboxRuntime:               getEnv("SANDBOX_RUNTIME", ""),
		SandboxExecRuntime:           getEnv("SANDBOX_EXEC_RUNTIME", ""),
		SandboxDBUpdateHours:         getEnvInt("SANDBOX_DB_UPDATE_HOURS", 24),

		VectorDBPath:    getEnv("VECTOR_DB_PATH", "./data/vector_db"),
		EmbeddingModel:  getEnv("EMBEDDING_MODEL", "text-embedding-3-small"),
		EmbeddingAPIKey: getEnv("EMBEDDING_API_KEY", ""),
		// Embedding 高级参数默认值
		EmbeddingBaseURL:    getEnv("EMBEDDING_BASE_URL", ""),
		EmbeddingDimensions: getEnvInt("EMBEDDING_DIMENSIONS", 0),
		EmbeddingConcurrent: getEnvInt("EMBEDDING_CONCURRENT", 2),
		RAGChunkSize:        getEnvInt("RAG_CHUNK_SIZE", 1500),
		RAGChunkOverlap:     getEnvInt("RAG_CHUNK_OVERLAP", 200),
		RAGTopK:             getEnvInt("RAG_TOP_K", 10),

		EncryptCoreModules: getEnvBool("ENCRYPT_CORE_MODULES", false),
		EncryptionKey:      getEnv("ENCRYPTION_KEY", ""),

		CORSOrigins: getEnvSlice("CORS_ORIGINS", defaultCORSOrigins(environment)),

		CICDRateLimitPerMinute: getEnvInt("CICD_RATE_LIMIT_PER_MINUTE", 300),
	}

	if Config.IsProduction() {
		if Config.JWTSecret == "aicr-change-this-in-production" {
			log.Println("[WARN] Set a unique JWT_SECRET in production")
		}
		if strings.EqualFold(strings.TrimSpace(Config.DBSSLMode), "disable") {
			log.Println("[WARN] DB_SSL_MODE=disable in production; use verify-full/require")
		}
		for _, origin := range Config.CORSOrigins {
			if origin == "*" {
				log.Println("[WARN] CORS_ORIGINS=* in production; configure an explicit allowlist")
			}
		}
	}
	if Config.JWTSecret == "aicr-change-this-in-production" && Config.Env != "development" {
		log.Println("[WARN] Using default JWT_SECRET in non-development environment! Generating random secure secret for this session.")
		b := make([]byte, 32)
		if _, err := rand.Read(b); err == nil {
			Config.JWTSecret = hex.EncodeToString(b)
		}
	}

	return nil
}

func defaultCORSOrigins(environment string) []string {
	if strings.EqualFold(strings.TrimSpace(environment), "production") {
		// The bundled frontend proxies /api on the same origin, which requires no
		// CORS header. Production deployments that intentionally expose the API to
		// another origin must opt in with an explicit CORS_ORIGINS allowlist.
		return []string{}
	}
	return []string{"*"}
}

// DSN 返回 PostgreSQL 连接字符串
func (c *AppConfig) DSN() string {
	return fmt.Sprintf("host=%s port=%s user=%s password=%s dbname=%s sslmode=%s TimeZone=Asia/Shanghai",
		c.DBHost, c.DBPort, c.DBUser, c.DBPassword, c.DBName, c.DBSSLMode)
}

// RedisAddr 返回 Redis 地址
func (c *AppConfig) RedisAddr() string {
	return fmt.Sprintf("%s:%s", c.RedisHost, c.RedisPort)
}

// IsProduction 是否生产环境
func (c *AppConfig) IsProduction() bool {
	return c.Env == "production"
}

// --- 辅助函数 ---

func getEnv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func getEnvInt(key string, fallback int) int {
	if v := os.Getenv(key); v != "" {
		if i, err := strconv.Atoi(v); err == nil {
			return i
		}
	}
	return fallback
}

// getEnvHours accepts both the current integer-hour setting and the legacy
// duration form used by the bundled .env (for example "24h").
func getEnvHours(primaryKey, legacyKey string, fallback int) int {
	value := strings.TrimSpace(os.Getenv(primaryKey))
	if value == "" {
		value = strings.TrimSpace(os.Getenv(legacyKey))
	}
	if value == "" {
		return fallback
	}
	if hours, err := strconv.Atoi(value); err == nil && hours > 0 {
		return hours
	}
	duration, err := time.ParseDuration(value)
	if err != nil || duration <= 0 {
		return fallback
	}
	hours := int(duration / time.Hour)
	if hours < 1 {
		return 1
	}
	return hours
}

func getEnvBool(key string, fallback bool) bool {
	if v := os.Getenv(key); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			return b
		}
	}
	return fallback
}

func getEnvFloat(key string, fallback float64) float64 {
	if v := os.Getenv(key); v != "" {
		if f, err := strconv.ParseFloat(v, 64); err == nil {
			return f
		}
	}
	return fallback
}

func getEnvSlice(key string, fallback []string) []string {
	if v := os.Getenv(key); v != "" {
		parts := strings.Split(v, ",")
		result := make([]string, 0, len(parts))
		for _, part := range parts {
			if value := strings.TrimSpace(part); value != "" {
				result = append(result, value)
			}
		}
		return result
	}
	return fallback
}
