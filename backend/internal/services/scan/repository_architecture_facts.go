package scan

import (
	"context"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
)

var (
	javaGlobalMiddlewarePattern   = regexp.MustCompile(`\b(?:implements\s+[^{]*\b(?:Filter|HandlerInterceptor|WebMvcConfigurer)\b|extends\s+(?:OncePerRequestFilter|HandlerInterceptorAdapter|WebMvcConfigurerAdapter|WebSecurityConfigurerAdapter)\b|@WebFilter\b|@RestControllerAdvice\b|@ControllerAdvice\b)`)
	javaCustomTxManagerPattern    = regexp.MustCompile(`\b(?:PlatformTransactionManager|TransactionManagementConfigurer|DataSourceTransactionManager)\b`)
	javaSpringBootTxStarter       = regexp.MustCompile(`spring-boot-starter-(?:jdbc|data-jpa)|mybatis-spring-boot-starter|mybatis-plus-boot-starter`)
	phpGlobalTxMiddlewarePattern  = regexp.MustCompile(`(?i)\bclass\s+[A-Za-z0-9_]*Transaction[A-Za-z0-9_]*Middleware\b|\bclass\s+[A-Za-z0-9_]*Idempotenc[A-Za-z0-9_]*Middleware\b`)
	phpExplicitTxCallPattern      = regexp.MustCompile(`\b(?:DB::transaction|beginTransaction)\s*\(`)
	phpGateDefinePattern          = regexp.MustCompile(`\bGate::define\s*\(\s*['"]([A-Za-z0-9_.:-]+)['"]`)
	expressGlobalMiddlewareEntry  = regexp.MustCompile(`\b(?:app|router)\.use\s*\(`)
	jsTxOrIdempotencyMiddleware   = regexp.MustCompile(`(?i)\b(?:transactionMiddleware|idempotencyMiddleware|withTransaction)\b`)
)

// repositoryArchitectureFacts emits deterministic, repository-wide navigation
// facts computed once per resolver: actual HTTP filter/interceptor/middleware
// files, transaction manager/wrapper presence, and Laravel Gate definitions.
// Like tenantScopeFact, these state only what exists in the selected source —
// never that any guard or transaction protects a specific route.
func (r *repositoryEvidenceResolver) repositoryArchitectureFacts(ctx context.Context) []string {
	if r == nil {
		return nil
	}
	if cached, ok := r.cache.Load("@repository_architecture_facts"); ok {
		return append([]string(nil), cached.([]string)...)
	}
	paths := make([]string, 0, len(r.allowed))
	for p := range r.allowed {
		paths = append(paths, p)
	}
	sort.Strings(paths)

	var (
		hasJava, hasPHP, hasJS      bool
		javaFilters                 []string
		hasJavaHandlerInterceptor   bool
		hasJavaWebMvcConfigurer     bool
		hasJavaCustomTxManager      bool
		hasJavaSpringBootTxStarter  bool
		phpMiddlewares              []string
		hasPHPGlobalTxMiddleware    bool
		phpExplicitTxFiles          int
		phpGateDefs                 []string
		jsMiddlewareEntries         []string
		hasJSTxOrIdemMiddleware     bool
	)

	for _, p := range paths {
		if ctx.Err() != nil {
			return nil
		}
		lower := strings.ToLower(p)
		ext := strings.ToLower(path.Ext(p))
		base := strings.ToLower(path.Base(p))
		isBuildManifest := base == "pom.xml" || base == "build.gradle" || base == "build.gradle.kts"
		switch ext {
		case ".java":
			hasJava = true
		case ".php":
			hasPHP = true
		case ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs":
			hasJS = true
		default:
			if !isBuildManifest {
				continue
			}
		}
		src := r.source(p)
		if src.reason != "" {
			continue
		}
		code := src.code
		if isBuildManifest {
			if javaSpringBootTxStarter.MatchString(code) {
				hasJavaSpringBootTxStarter = true
			}
			continue
		}
		switch ext {
		case ".java":
			if javaGlobalMiddlewarePattern.MatchString(code) {
				if len(javaFilters) < 10 {
					javaFilters = append(javaFilters, p)
				}
				if strings.Contains(code, "HandlerInterceptor") {
					hasJavaHandlerInterceptor = true
				}
				if strings.Contains(code, "WebMvcConfigurer") {
					hasJavaWebMvcConfigurer = true
				}
			}
			if javaCustomTxManagerPattern.MatchString(code) && (strings.Contains(code, "@Bean") || strings.Contains(code, "implements PlatformTransactionManager") || strings.Contains(code, "implements TransactionManagementConfigurer")) {
				hasJavaCustomTxManager = true
			}
		case ".php":
			if strings.HasSuffix(lower, "/bootstrap/app.php") || strings.HasSuffix(lower, "/http/kernel.php") || strings.Contains(lower, "/middleware/") {
				if len(phpMiddlewares) < 10 {
					phpMiddlewares = append(phpMiddlewares, p)
				}
			}
			if phpGlobalTxMiddlewarePattern.MatchString(code) {
				hasPHPGlobalTxMiddleware = true
			}
			if phpExplicitTxCallPattern.MatchString(code) {
				phpExplicitTxFiles++
			}
			if strings.Contains(code, "Gate::define") {
				for idx, line := range strings.Split(code, "\n") {
					if m := phpGateDefinePattern.FindStringSubmatch(line); len(m) == 2 && len(phpGateDefs) < 20 {
						phpGateDefs = append(phpGateDefs, fmt.Sprintf("%s@%s:%d", m[1], p, idx+1))
					}
				}
			}
		case ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs":
			if (strings.Contains(lower, "/middleware") || base == "app.js" || base == "server.js" || base == "index.js") && expressGlobalMiddlewareEntry.MatchString(code) {
				if len(jsMiddlewareEntries) < 8 {
					jsMiddlewareEntries = append(jsMiddlewareEntries, p)
				}
			}
			if jsTxOrIdempotencyMiddleware.MatchString(code) {
				hasJSTxOrIdemMiddleware = true
			}
		}
	}

	var facts []string
	if hasJava {
		if len(javaFilters) > 0 {
			var missing []string
			if !hasJavaHandlerInterceptor {
				missing = append(missing, "HandlerInterceptor")
			}
			if !hasJavaWebMvcConfigurer {
				missing = append(missing, "WebMvcConfigurer")
			}
			missingNote := ""
			if len(missing) > 0 {
				missingNote = fmt.Sprintf("；全仓未声明自定义 %s，请勿重复猜测检索不存在的拦截器类", strings.Join(missing, "/"))
			}
			facts = append(facts, fmt.Sprintf("主机检索：Java 扫描源码中声明的全局 Filter/Interceptor/ControllerAdvice 文件包括：%s%s。声明本身不证明保护生效，请按实际文件核验。", strings.Join(javaFilters, "、"), missingNote))
		} else {
			facts = append(facts, "主机检索：Java 扫描源码中未发现自定义 Filter、HandlerInterceptor 或 WebMvcConfigurer 声明，请勿重复检索不存在的拦截器文件。")
		}
		if !hasJavaCustomTxManager && hasJavaSpringBootTxStarter {
			facts = append(facts, "主机检索：Java 扫描源码中未定义自定义 PlatformTransactionManager 或 TransactionManagementConfigurer Bean（构建文件已声明 Spring Boot JDBC/JPA/MyBatis 依赖，默认事务管理器由外部框架自动装配提供）；审计 @Transactional 时无需重复在应用源码中检索 PlatformTransactionManager 或 DataSourceConfig。")
		}
	}
	if hasPHP {
		if !hasPHPGlobalTxMiddleware {
			mwList := "无"
			if len(phpMiddlewares) > 0 {
				mwList = strings.Join(phpMiddlewares, "、")
			}
			facts = append(facts, fmt.Sprintf("主机检索：PHP 扫描源码中未定义全局 HTTP 事务中间件（TransactionMiddleware）或全局幂等中间件（IdempotencyMiddleware），仅在 %d 个文件中存在局部显式 DB::transaction/beginTransaction 调用；实际中间件注册/目录文件：%s。请直接依据当前链路源码判定事务与幂等，不要重复搜索不存在的全局事务/幂等中间件。", phpExplicitTxFiles, mwList))
		}
		if len(phpGateDefs) > 0 {
			facts = append(facts, fmt.Sprintf("主机检索：PHP 扫描源码中已注册的 Laravel Gate::define 能力清单：%s。核验 policy/gate 授权时请直接读取上述实际注册文件。", strings.Join(phpGateDefs, "、")))
		}
	}
	if hasJS && !hasJSTxOrIdemMiddleware && len(jsMiddlewareEntries) > 0 {
		facts = append(facts, fmt.Sprintf("主机检索：JS/TS 扫描源码中未发现全局事务中间件或幂等中间件，应用级 app.use/router.use 入口包括：%s。请依据实际路由和控制器源码评估事务边界与幂等控制。", strings.Join(jsMiddlewareEntries, "、")))
	}

	r.cache.Store("@repository_architecture_facts", facts)
	return facts
}
