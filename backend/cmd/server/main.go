// AICR Platform - AI Code Review & Audit Platform
// 主入口文件
package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/aicr/platform/internal/config"
	"github.com/aicr/platform/internal/database"
	"github.com/aicr/platform/internal/handlers"
	"github.com/aicr/platform/internal/middleware"
	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
	"github.com/aicr/platform/internal/services/license"
	"github.com/aicr/platform/internal/services/sandbox"
	"github.com/aicr/platform/internal/services/scan"
	"github.com/aicr/platform/internal/services/vulnmonitor"
	"github.com/aicr/platform/pkg/crypto"
	"github.com/gin-gonic/gin"
)

const (
	builtinHTMLSinkPattern         = `(?i)(\b(?:innerHTML|outerHTML|document\.write|dangerouslySetInnerHTML|v-html|html_safe|mark_safe)\b|(?:<%[=-]|\{\{)[^\r\n]{0,80}\braw\s*\()`
	builtinDynamicURLPattern       = `(?i)(?:v-bind:|:)href\s*=\s*["'][^"'\r\n]{0,160}(?:\.data\b|\.url\b|\.link\b|cdn_url|original_url)[^"'\r\n]{0,80}["']`
	builtinWeakCryptoPattern       = `(?i)(MessageDigest\.getInstance\(\s*["'](?:MD5|SHA-?1)["']|(?:ALGORITHM|HASH_ALGORITHM|DIGEST_ALGORITHM|SIGNATURE_ALGORITHM|CIPHER_ALGORITHM)\s*=\s*["'](?:MD5|SHA-?1|SHA1withDSA|RSA|DES|RC4|AES/CBC/[^"']*)["']|hashlib\.(?:md5|sha1)\s*\(|crypto\.createHash\(\s*["'](?:md5|sha1)["']|(?:md5|sha1)\s*\.\s*New\s*\(|(?:DES|RC4)\s*\.\s*new\s*\(|Cipher\.getInstance\(\s*["'][^"']*(?:DES|RC4|ECB)|createCipher\(\s*["'][^"']*(?:DES|RC4|ECB))`
	builtinCleartextTinkPattern    = `(?i)\bCleartextKeysetHandle\s*\.\s*(?:read|write)\s*\(`
	builtinLowPBKDF2Pattern        = `(?i)\bITERATIONS\s*=\s*(?:[1-9][0-9]{0,4})\s*;[\s\S]{0,1000}\bPBEKeySpec\s*\(`
	builtinJSPReflectedXSSPattern  = `(?i)<%=\s*(?:request\s*\.\s*)?getParameter\s*\(`
	builtinMissingHTTPOnlyPattern  = `(?i)<http-only>\s*false\s*</http-only>`
	builtinExposedH2ConsolePattern = `(?i)(?:antMatchers|requestMatchers)\s*\([^\r\n;]{0,240}/h2-console/\*\*[^\r\n;]{0,240}\)\s*\.\s*permitAll\s*\(`
	builtinAESImplicitIVPattern    = `(?i)cipher\s*\.\s*init\s*\(\s*Cipher\s*\.\s*DECRYPT_MODE[\s\S]{0,240}new\s+IvParameterSpec\s*\(\s*cipher\s*\.\s*getIV\s*\(\s*\)\s*\)`
	builtinNoSQLInjectionPattern   = `(?i)(?:(?:findOneAndUpdate|findOneAndDelete|findOneAndRemove|findOne|findById|find|countDocuments|updateOne|updateMany|deleteOne|deleteMany|aggregate)\s*\([\s\S]{0,220}?(?:\b(?:req\.(?:body|query)|request\.|c\.Query\s*\(|r\.URL\.Query\s*\()|\$where|\$regex)|\.(?:where|equals)\s*\([^\r\n;]{0,160}\b(?:req\.(?:query|body)|request\.)|\b(?:const|let|var)\s*\{[^};]{1,160}\}\s*=\s*req\.(?:body|query)\b[\s\S]{0,360}?\b(?:findOneAndUpdate|findOneAndDelete|findOneAndRemove|findOne|findById|find|countDocuments|updateOne|deleteOne)\s*\(\s*\{[^}){]{0,120}\b(?:user|_id|id|email|username|token|resetToken|filter)\s*:)`
)

var (
	Version   = "dev"
	BuildTime = "unknown"
)

func main() {
	// Local-only bootstrap utility: does not start HTTP or require a database/license.
	if len(os.Args) == 2 && os.Args[1] == "--machine-code" {
		fmt.Println(crypto.HardwareFingerprint())
		return
	}
	// Scan diagnostics must be included alongside GIN/GORM in stdout exports.
	log.SetOutput(os.Stdout)
	log.Printf("[AICR] backend process starting pid=%d", os.Getpid())
	// 1. 加载配置
	if err := config.Load(); err != nil {
		log.Fatalf("Failed to load config: %v", err)
	}

	if Version != "" && Version != "dev" {
		config.Config.AppVersion = Version
	}
	log.Printf("[AICR] Starting %s v%s (%s mode, built %s)", config.Config.AppName, config.Config.AppVersion, config.Config.Env, BuildTime)

	// 2. 初始化 License 验证
	licSvc, err := license.NewService()
	if err != nil {
		log.Fatalf("[AICR] License initialization failed: %v", err)
	}

	if licSvc.IsValid() {
		info := licSvc.Info()
		log.Printf("[AICR] License valid - Customer: %v, Tier: %v", info["customer"], info["tier"])
	} else if config.Config.LicenseStrictMode {
		log.Println("[AICR] WARNING: No valid license! Activation required.")
		log.Println("[AICR] Please get machine code and request license from support@aicr.security")
	} else {
		log.Println("[AICR] Development mode - no license required")
	}

	// 启动 License 定期检查
	licSvc.StartPeriodicCheck()

	// 3. 初始化数据库
	if err := database.InitWithRetry(12, time.Second); err != nil {
		log.Fatalf("Failed to init database: %v", err)
	}
	defer database.Close()

	// 4. 自动迁移（开发模式或首次启动）
	if err := database.DB.AutoMigrate(models.AllModels()...); err != nil {
		log.Printf("[AICR] WARNING: Auto-migrate failed: %v", err)
	} else {
		log.Println("[AICR] Database migration completed")
	}
	database.RunPostMigrateFixes()
	ai.SetLLMUsageRecorder(func(usage ai.LLMTokenUsage) error {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		return database.DB.WithContext(ctx).Create(&models.LLMUsageEvent{
			UsageDate:       usage.OccurredAt.In(time.FixedZone("CST", 8*60*60)).Format("2006-01-02"),
			OccurredAt:      usage.OccurredAt,
			TaskID:          usage.TaskID,
			Stage:           usage.Stage,
			Provider:        usage.Provider,
			Model:           usage.Model,
			InputTokens:     usage.InputTokens,
			OutputTokens:    usage.OutputTokens,
			InputEstimated:  usage.InputEstimated,
			OutputEstimated: usage.OutputEstimated,
			Stream:          usage.Stream,

			CachedInputTokens: usage.CachedInputTokens,
		}).Error
	})
	defer ai.SetLLMUsageRecorder(nil)
	// 初始化默认数据（创建无密码的 admin 账号，等待首次设置）
	initDefaultData()
	handlers.LoadStoredRuntimeSettings(database.DB)
	handlers.StartCleanupScheduler(database.DB)

	// 5. 设置 Gin
	if config.Config.IsProduction() {
		gin.SetMode(gin.ReleaseMode)
	}

	r := gin.New()
	r.Use(gin.Logger())
	r.Use(gin.Recovery())
	r.Use(middleware.CORS())

	// 6. 注册路由
	h := handlers.NewHandler(database.DB, licSvc)
	h.StartIntegrationWorkers()
	scan.StartScheduler(database.DB)
	go scan.BackfillConfidenceTiers(database.DB)
	defer scan.StopScheduler()
	sandboxMaintenance := sandbox.DefaultMaintenanceManager()
	sandboxMaintenance.StartTrivyDBScheduler()
	defer sandboxMaintenance.Stop()
	vulnMonitor := vulnmonitor.DefaultMonitor(database.DB)
	vulnMonitor.StartDailyScheduler()
	defer vulnMonitor.Stop()
	h.SetupRoutes(r)

	// 7. 启动服务
	port := config.Config.Port
	if port == "" {
		port = "8080"
	}

	addr := fmt.Sprintf(":%s", port)
	log.Printf("[AICR] Server starting on http://0.0.0.0:%s", port)
	log.Printf("[AICR] License status: http://localhost:%s/api/v1/license/status", port)
	log.Printf("[AICR] Setup status:   http://localhost:%s/api/v1/setup/status", port)
	log.Println("[AICR] ============================================")

	server := &http.Server{Addr: addr, Handler: r, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 2 * time.Hour, WriteTimeout: 21 * time.Minute, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 1 << 20}
	if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("[AICR] Server failed to start: %v", err)
	}
}

// initDefaultData 初始化默认数据
// 创建无密码的 admin 账号，等待首次部署时设置密码
func initDefaultData() {
	// 检查是否已有 admin 账号
	var adminCount int64
	database.DB.Model(&models.User{}).Where("username = ?", "admin").Count(&adminCount)

	if adminCount == 0 {
		// 创建默认超级管理员（无密码，等待首次设置）
		admin := models.User{
			Email:          "admin@aicr.local",
			Username:       "admin",
			FullName:       "System Administrator",
			Role:           models.RoleSuperAdmin,
			IsActive:       true,
			HashedPassword: "", // 空密码，必须通过 setup 接口设置
		}

		if err := database.DB.Create(&admin).Error; err != nil {
			log.Printf("[AICR] Failed to create admin: %v", err)
		} else {
			log.Println("[AICR] Default admin account created (username: admin, password not set)")
			log.Println("[AICR] Please complete initial setup at: /setup")
		}
	}

	// 创建内置审计规则
	initBuiltinRules()
}

// initBuiltinRules 初始化内置审计规则
func initBuiltinRules() {
	rules := []models.AuditRule{
		{
			Name:        "SQL 注入 - 字符串拼接",
			Description: "疑似将外部输入或格式化片段拼接进 SQL 语句。",
			Category:    "SQL注入",
			Severity:    "critical",
			Language:    "multi",
			Pattern:     `(?i)\b(select\s+[\s\S]{0,180}\s+from|insert\s+into|update\s+[A-Za-z0-9_."-]+\s+set|delete\s+from)\b[\s\S]{0,240}(\+\s*[A-Za-z_$]|\$\{|fmt\.Sprintf|sprintf\(|StringBuilder|\.concat\(|%[svqd])`,
			RuleType:    "regex",
			IsBuiltin:   true,
			IsActive:    true,
			CWE:         "CWE-89",
		},
		{
			Name:        "XSS - 反射型",
			Description: "疑似使用不安全的 HTML 写入或绕过转义能力。",
			Category:    "XSS",
			Severity:    "high",
			Language:    "multi",
			Pattern:     builtinHTMLSinkPattern,
			RuleType:    "regex",
			IsBuiltin:   true,
			IsActive:    true,
			CWE:         "CWE-79",
		},
		{
			Name: "动态链接协议校验", Description: "动态链接使用持久化 URL 或数据字段；需追踪可控来源与协议白名单。HTML 文本转义不等于 URL 协议校验，不能仅凭动态绑定确认 XSS。",
			Category: "XSS", Severity: "medium", Language: "multi", Pattern: builtinDynamicURLPattern, RuleType: "regex", IsBuiltin: true, IsActive: true, CWE: "CWE-79",
		},
		{
			Name:        "命令注入",
			Description: "疑似将外部输入传入系统命令执行 API。",
			Category:    "命令注入",
			Severity:    "critical",
			Language:    "multi",
			Pattern:     `(?i)(exec\.Command|os\.system|subprocess\.(Popen|run|call)|Runtime\.getRuntime\(\)\.exec|child_process\.(exec|spawn)|system\(|popen\()[\s\S]{0,120}(request|req\.|param|query|input|args?|\+|\$\{)`,
			RuleType:    "regex",
			IsBuiltin:   true,
			IsActive:    true,
			CWE:         "CWE-78",
		},
		{
			Name:        "路径遍历",
			Description: "疑似使用外部输入构造文件路径。",
			Category:    "路径遍历",
			Severity:    "high",
			Language:    "multi",
			Pattern:     `(?i)(open\(|readFile|send_file|sendFile|filepath\.Join|path\.join)[\s\S]{0,120}(request|req\.|param|query|input|filename|filepath|path|\.\.)`,
			RuleType:    "regex",
			IsBuiltin:   true,
			IsActive:    true,
			CWE:         "CWE-22",
		},
		{
			Name:        "硬编码密钥",
			Description: "疑似在源码中硬编码 API Key、Token、密码或私钥。",
			Category:    "敏感信息",
			Severity:    "high",
			Language:    "multi",
			Pattern:     `(?i)(api[_-]?key|secret|password|passwd|token|private[_-]?key)\s*[:=]\s*["'][^"'\s]{8,}["']`,
			RuleType:    "regex",
			IsBuiltin:   true,
			IsActive:    true,
			CWE:         "CWE-798",
		},
		{
			Name:        "不安全的反序列化",
			Description: "疑似使用高风险反序列化 API 处理不可信数据。",
			Category:    "反序列化",
			Severity:    "critical",
			Language:    "multi",
			Pattern:     `(?i)(pickle\.loads?|yaml\.load\(|ObjectInputStream|readObject\(|deserialize\(|unserialize\(|BinaryFormatter|jsonpickle\.decode)`,
			RuleType:    "regex",
			IsBuiltin:   true,
			IsActive:    true,
			CWE:         "CWE-502",
		},
		{
			Name:        "SSRF",
			Description: "疑似使用外部输入构造服务端请求目标。",
			Category:    "SSRF",
			Severity:    "high",
			Language:    "multi",
			Pattern:     `(?i)(http\.Get\b|requests\.(get|post)\b|axios\.(get|post)\b|\bfetch\s*\(|\bcurl_exec\b|\bRestTemplate\b|\bnew\s+URL\s*\()[\s\S]{0,120}(request|req\.|param|query|input|url)`,
			RuleType:    "regex",
			IsBuiltin:   true,
			IsActive:    true,
			CWE:         "CWE-918",
		},
		{
			Name:        "XXE 注入",
			Description: "疑似使用 XML 解析器处理不可信 XML，需确认是否禁用外部实体。",
			Category:    "XXE",
			Severity:    "high",
			Language:    "multi",
			Pattern:     `(?i)(DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|SAXReader|lxml|etree|XmlReader)[\s\S]{0,200}(parse|load|newDocumentBuilder|createXMLStreamReader)`,
			RuleType:    "regex",
			IsBuiltin:   true,
			IsActive:    true,
			CWE:         "CWE-611",
		},
		{
			Name:        "TLS verification disabled",
			Description: "Detects code that disables certificate or hostname verification.",
			Category:    "Transport Security",
			Severity:    "high",
			Language:    "multi",
			Pattern:     `(?i)(InsecureSkipVerify\s*:\s*true|rejectUnauthorized\s*:\s*false|verify\s*=\s*False|CURLOPT_SSL_VERIFYPEER\s*,\s*0)`,
			RuleType:    "regex",
			IsBuiltin:   true,
			IsActive:    true,
			CWE:         "CWE-295",
		},
		{
			Name:        "Open redirect from user input",
			Description: "Detects redirects built from request-controlled URL parameters.",
			Category:    "Open Redirect",
			Severity:    "medium",
			Language:    "multi",
			Pattern:     `(?i)(?:(?:sendRedirect|RedirectToAction|http\.Redirect|res\.redirect|redirect)\s*\([^\r\n;)]{0,240}(?:request|req\.|query|param|url|next|returnUrl|redirect_uri)|header\s*\(\s*["']Location:[^\r\n;)]{0,240}(?:\$_(?:GET|REQUEST)|request|param))`,
			RuleType:    "regex",
			IsBuiltin:   true,
			IsActive:    true,
			CWE:         "CWE-601",
		},
		{
			Name:        "CORS wildcard with credentials",
			Description: "Detects permissive CORS settings that may expose authenticated data.",
			Category:    "CORS",
			Severity:    "high",
			Language:    "multi",
			Pattern:     `(?i)(Access-Control-Allow-Origin["']?\s*[,=:]\s*["']\*|cors\()[\s\S]{0,200}(credentials\s*[:=]\s*true|Access-Control-Allow-Credentials["']?\s*[,=:]\s*["']true)`,
			RuleType:    "regex",
			IsBuiltin:   true,
			IsActive:    true,
			CWE:         "CWE-942",
		},
		{
			Name:        "NoSQL query injection",
			Description: "Detects database queries that pass request-controlled objects or operators directly.",
			Category:    "Injection",
			Severity:    "high",
			Language:    "multi",
			Pattern:     builtinNoSQLInjectionPattern,
			RuleType:    "regex",
			IsBuiltin:   true,
			IsActive:    true,
			CWE:         "CWE-943",
		},
		{
			Name:        "Mass assignment from request",
			Description: "Detects bulk assignment patterns that may bind untrusted fields into models.",
			Category:    "Access Control",
			Severity:    "medium",
			Language:    "multi",
			Pattern:     `(?i)(Object\.assign|_.merge|BeanUtils\.copyProperties|update\(|Model\(\*\*|serializer\.save\(|fill\(|assign_attributes)[\s\S]{0,180}(req\.body|request\.|params|input)`,
			RuleType:    "regex",
			IsBuiltin:   true,
			IsActive:    true,
			CWE:         "CWE-915",
		},
		{
			Name:        "Server-side template injection",
			Description: "Detects template rendering APIs fed by request-controlled content.",
			Category:    "Injection",
			Severity:    "high",
			Language:    "multi",
			Pattern:     `(?i)(render_template_string|jinja2\.Template|new\s+Template\s*\(|Velocity\.evaluate|Handlebars\.compile|template\.Parse)[^\r\n;]{0,240}(request|req\.|param|input)`,
			RuleType:    "regex",
			IsBuiltin:   true,
			IsActive:    true,
			CWE:         "CWE-1336",
		},
		{
			Name:        "Weak cryptographic primitive",
			Description: "检测过时哈希、签名、裸 RSA、弱密码或不安全分组模式，同时支持通过常量传入 getInstance 的 Java 代码。",
			Category:    "Cryptography",
			Severity:    "medium",
			Language:    "multi",
			Pattern:     builtinWeakCryptoPattern,
			RuleType:    "regex",
			IsBuiltin:   true,
			IsActive:    true,
			CWE:         "CWE-327",
		},
		{
			Name:        "Tink 密钥集明文存储",
			Description: "检测使用 CleartextKeysetHandle 读写未加密密钥集的 Java 代码。",
			Category:    "Cryptography",
			Severity:    "high",
			Language:    "java",
			Pattern:     builtinCleartextTinkPattern,
			RuleType:    "regex",
			IsBuiltin:   true,
			IsActive:    true,
			CWE:         "CWE-312",
		},
		{
			Name:        "PBKDF2 迭代次数过低",
			Description: "检测 PBKDF2 密码派生中明显偏低的固定迭代次数，需结合算法和当前安全基线复核。",
			Category:    "Cryptography",
			Severity:    "medium",
			Language:    "java",
			Pattern:     builtinLowPBKDF2Pattern,
			RuleType:    "regex",
			IsBuiltin:   true,
			IsActive:    true,
			CWE:         "CWE-326",
		},
		{
			Name:        "JSP 反射型 XSS",
			Description: "检测 JSP 表达式将 request.getParameter 的外部输入未编码写入 HTML 的候选路径。",
			Category:    "XSS",
			Severity:    "high",
			Language:    "java",
			Pattern:     builtinJSPReflectedXSSPattern,
			RuleType:    "regex",
			IsBuiltin:   true,
			IsActive:    true,
			CWE:         "CWE-79",
		},
		{
			Name:        "Session Cookie 缺少 HttpOnly",
			Description: "检测 web.xml 中显式关闭 Session Cookie HttpOnly 属性的配置。",
			Category:    "Configuration",
			Severity:    "medium",
			Language:    "multi",
			Pattern:     builtinMissingHTTPOnlyPattern,
			RuleType:    "regex",
			IsBuiltin:   true,
			IsActive:    true,
			CWE:         "CWE-1004",
		},
		{
			Name:        "H2 数据库控制台未授权暴露",
			Description: "检测 Spring Security 将 /h2-console/** 显式配置为 permitAll 的高风险管理面暴露。",
			Category:    "Configuration",
			Severity:    "high",
			Language:    "java",
			Pattern:     builtinExposedH2ConsolePattern,
			RuleType:    "regex",
			IsBuiltin:   true,
			IsActive:    true,
			CWE:         "CWE-16",
		},
		{
			Name:        "AES 解密依赖 Cipher 内部 IV 状态",
			Description: "检测 AES 解密时直接读取新建 Cipher 的内部 IV，未从密文封装或可信元数据中恢复加密 IV，可能导致解密失败或错误复用 IV。",
			Category:    "Cryptography",
			Severity:    "medium",
			Language:    "java",
			Pattern:     builtinAESImplicitIVPattern,
			RuleType:    "regex",
			IsBuiltin:   true,
			IsActive:    true,
			CWE:         "CWE-325",
		},
		{
			Name:        "JWT none algorithm",
			Description: "Detects explicit use or acceptance of unsigned JWT tokens.",
			Category:    "Authentication",
			Severity:    "critical",
			Language:    "multi",
			Pattern:     `(?i)(alg\s*[:=]\s*["']none["']|WithValidMethods\(\[\]string\{\s*["']none["']|jwt\.UnsafeAllowNoneSignatureType)`,
			RuleType:    "regex",
			IsBuiltin:   true,
			IsActive:    true,
			CWE:         "CWE-347",
		},
		{
			Name:        "Debug mode enabled",
			Description: "Detects debug or development mode enabled in application code.",
			Category:    "Configuration",
			Severity:    "medium",
			Language:    "multi",
			Pattern:     `(?i)(debug\s*[:=]\s*true|DEBUG\s*=\s*True|app\.run\([^)]*debug\s*=\s*True|gin\.SetMode\(gin\.DebugMode\)|NODE_ENV\s*=\s*["']development["'])`,
			RuleType:    "regex",
			IsBuiltin:   true,
			IsActive:    true,
			CWE:         "CWE-489",
		},
		{
			Name:        "Unsafe file upload handling",
			Description: "Detects file upload handlers that appear to persist user-controlled filenames.",
			Category:    "File Upload",
			Severity:    "high",
			Language:    "multi",
			Pattern:     `(?i)(SaveUploadedFile|MultipartFile|multer|formidable|move_uploaded_file)[\s\S]{0,220}(filename|OriginalFilename|file\.name|req\.file)`,
			RuleType:    "regex",
			IsBuiltin:   true,
			IsActive:    true,
			CWE:         "CWE-434",
		},
		{
			Name:        "LDAP injection",
			Description: "Detects LDAP search filters built with request-controlled input.",
			Category:    "Injection",
			Severity:    "high",
			Language:    "multi",
			Pattern:     `(?i)(ldap_search|DirContext\.search|InitialDirContext|ldap\.search)[\s\S]{0,180}(\+|request|req\.|param|input|\*)`,
			RuleType:    "regex",
			IsBuiltin:   true,
			IsActive:    true,
			CWE:         "CWE-90",
		},
		{
			Name:        "Predictable randomness for security token",
			Description: "Detects non-cryptographic random APIs near token, nonce, or session generation.",
			Category:    "Cryptography",
			Severity:    "medium",
			Language:    "multi",
			Pattern:     `(?i)(Math\.random\(|random\.random\(|java\.util\.Random|rand\.Intn\(|srand\()[\s\S]{0,120}(token|secret|password|otp|nonce|session|csrf)`,
			RuleType:    "regex",
			IsBuiltin:   true,
			IsActive:    true,
			CWE:         "CWE-338",
		},
	}

	created := 0
	updated := 0
	for _, rule := range rules {
		var existing models.AuditRule
		result := database.DB.Where("name = ? AND is_builtin = ?", rule.Name, true).First(&existing)
		if result.Error != nil {
			if err := database.DB.Create(&rule).Error; err == nil {
				created++
			}
			continue
		}

		if err := database.DB.Model(&existing).Updates(map[string]interface{}{
			"description": rule.Description,
			"category":    rule.Category,
			"severity":    rule.Severity,
			"language":    rule.Language,
			"pattern":     rule.Pattern,
			"rule_type":   rule.RuleType,
			"is_active":   rule.IsActive,
			"cwe":         rule.CWE,
		}).Error; err == nil {
			updated++
		}
	}
	log.Printf("[AICR] Built-in audit rules ready (created=%d, updated=%d)", created, updated)
}
