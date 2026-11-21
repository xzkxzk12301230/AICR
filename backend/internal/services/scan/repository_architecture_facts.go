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
	javaGlobalMiddlewarePattern    = regexp.MustCompile(`\b(?:implements\s+[^{]*\b(?:Filter|HandlerInterceptor|WebMvcConfigurer)\b|extends\s+(?:OncePerRequestFilter|HandlerInterceptorAdapter|WebMvcConfigurerAdapter|WebSecurityConfigurerAdapter)\b|@WebFilter\b|@RestControllerAdvice\b|@ControllerAdvice\b)`)
	javaAspectPattern              = regexp.MustCompile(`@Aspect\b`)
	javaMethodSecurityPattern      = regexp.MustCompile(`@(?:PreAuthorize|PostAuthorize|Secured|RolesAllowed|RequiresPermissions|RequiresRoles)\b`)
	javaSecurityFrameworkPattern   = regexp.MustCompile(`\b(?:ShiroFilterFactoryBean|SecurityFilterChain|WebSecurityConfigurerAdapter|GlobalMethodSecurityConfiguration|EnableGlobalMethodSecurity|EnableMethodSecurity)\b`)
	javaMyBatisTenantConfigPattern = regexp.MustCompile(`\b(?:PaginationInterceptor|MybatisPlusInterceptor|TenantSqlParser|TenantLineInnerInterceptor|TenantHandler|TenantLineHandler)\b`)
	javaMyBatisPlusStarterPattern  = regexp.MustCompile(`mybatis-plus(?:-boot-starter)?`)
	javaCustomTxManagerPattern     = regexp.MustCompile(`\b(?:PlatformTransactionManager|TransactionManagementConfigurer|DataSourceTransactionManager)\b`)
	javaSpringBootTxStarter        = regexp.MustCompile(`spring-boot-starter-(?:jdbc|data-jpa)|mybatis-spring-boot-starter|mybatis-plus-boot-starter`)
	phpGlobalTxMiddlewarePattern   = regexp.MustCompile(`(?i)\bclass\s+[A-Za-z0-9_]*Transaction[A-Za-z0-9_]*Middleware\b|\bclass\s+[A-Za-z0-9_]*Idempotenc[A-Za-z0-9_]*Middleware\b`)
	phpExplicitTxCallPattern       = regexp.MustCompile(`\b(?:DB::transaction|beginTransaction)\s*\(`)
	phpGateDefinePattern           = regexp.MustCompile(`\bGate::define\s*\(\s*['"]([A-Za-z0-9_.:-]+)['"]`)
	expressGlobalMiddlewareEntry   = regexp.MustCompile(`\b(?:app|router)\.use\s*\(`)
	jsTxOrIdempotencyMiddleware    = regexp.MustCompile(`(?i)\b(?:transactionMiddleware|idempotencyMiddleware|withTransaction)\b`)
)

// repositoryArchitectureFacts reports pattern matches in readable selected
// source. Neither a filename nor a missing pattern establishes runtime behavior.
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
		hasJava, hasPHP, hasJS     bool
		javaSelected, javaRead     int
		phpSelected, phpRead       int
		jsSelected, jsRead         int
		javaFilters                []string
		javaTenantConfigs          []string
		hasJavaHandlerInterceptor  bool
		hasJavaWebMvcConfigurer    bool
		hasJavaAspect              bool
		hasJavaMethodSecurity      bool
		hasJavaSecurityFramework   bool
		hasJavaMyBatisPlusStarter  bool
		hasJavaCustomTxManager     bool
		hasJavaSpringBootTxStarter bool
		phpMiddlewares             []string
		hasPHPGlobalTxMiddleware   bool
		phpExplicitTxFiles         int
		phpGateDefs                []string
		jsMiddlewareEntries        []string
		hasJSTxOrIdemMiddleware    bool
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
			javaSelected++
		case ".php":
			phpSelected++
		case ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs":
			jsSelected++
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
			if javaMyBatisPlusStarterPattern.MatchString(code) {
				hasJavaMyBatisPlusStarter = true
			}
			continue
		}
		switch ext {
		case ".java":
			hasJava = true
			javaRead++
			matchedGlobal := false
			if javaGlobalMiddlewarePattern.MatchString(code) {
				matchedGlobal = true
				if strings.Contains(code, "HandlerInterceptor") {
					hasJavaHandlerInterceptor = true
				}
				if strings.Contains(code, "WebMvcConfigurer") {
					hasJavaWebMvcConfigurer = true
				}
			}
			if javaAspectPattern.MatchString(code) {
				hasJavaAspect = true
				matchedGlobal = true
			}
			if javaSecurityFrameworkPattern.MatchString(code) {
				hasJavaSecurityFramework = true
				matchedGlobal = true
			}
			if javaMethodSecurityPattern.MatchString(code) {
				hasJavaMethodSecurity = true
			}
			if matchedGlobal && len(javaFilters) < 10 {
				javaFilters = append(javaFilters, p)
			}
			if javaMyBatisTenantConfigPattern.MatchString(code) && (strings.Contains(code, "@Configuration") || strings.Contains(code, "@Bean") || strings.Contains(code, "implements TenantHandler") || strings.Contains(code, "implements TenantLineHandler")) {
				if len(javaTenantConfigs) < 6 {
					javaTenantConfigs = append(javaTenantConfigs, p)
				}
			}
			if javaCustomTxManagerPattern.MatchString(code) && (strings.Contains(code, "@Bean") || strings.Contains(code, "implements PlatformTransactionManager") || strings.Contains(code, "implements TransactionManagementConfigurer")) {
				hasJavaCustomTxManager = true
			}
		case ".php":
			hasPHP = true
			phpRead++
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
			hasJS = true
			jsRead++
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

	javaAllRead := javaRead > 0 && javaRead == javaSelected
	phpAllRead := phpRead > 0 && phpRead == phpSelected
	jsAllRead := jsRead > 0 && jsRead == jsSelected

	var facts []string
	if hasJava {
		var missing []string
		if !hasJavaHandlerInterceptor {
			missing = append(missing, "HandlerInterceptor")
		}
		if !hasJavaWebMvcConfigurer {
			missing = append(missing, "WebMvcConfigurer")
		}
		if !hasJavaAspect {
			missing = append(missing, "@Aspect")
		}
		if !hasJavaSecurityFramework {
			missing = append(missing, "Spring Security/Shiro")
		}
		if !hasJavaMethodSecurity {
			missing = append(missing, "@PreAuthorize/@Secured/@RequiresPermissions")
		}
		missingNote := ""
		if len(missing) > 0 {
			if javaAllRead {
				missingNote = fmt.Sprintf("。全部 %d/%d 个选定 Java 文件均已读取，未匹配到以下声明模式：%s（0 处命中）；请勿重复检索或猜测上述不存在的拦截器/切面/安全框架类，请直接依据已提供的当前链路源码核验（未匹配本身不证明安全）", javaRead, javaSelected, strings.Join(missing, "、"))
			} else {
				missingNote = fmt.Sprintf("。本次已读取 %d/%d 个选定 Java 文件（存在未读文件），已读部分未匹配到以下声明模式：%s", javaRead, javaSelected, strings.Join(missing, "、"))
			}
		}
		if len(javaFilters) > 0 {
			facts = append(facts, fmt.Sprintf("主机检索：已读取 %d/%d 个选定 Java 文件，匹配 Java Filter/Interceptor/ControllerAdvice/Aspect/Security 模式的文件包括 %s（声明本身不证明保护生效，请按实际文件核验）%s。", javaRead, javaSelected, strings.Join(javaFilters, "、"), missingNote))
		} else {
			facts = append(facts, fmt.Sprintf("主机检索：已读取 %d/%d 个选定 Java 文件，未匹配到全局 Filter/Interceptor/ControllerAdvice/Aspect/Security 文件%s。", javaRead, javaSelected, missingNote))
		}
		if len(javaTenantConfigs) > 0 {
			depNote := ""
			if hasJavaMyBatisPlusStarter {
				depNote = "（已读取的构建文件中出现 mybatis-plus）"
			}
			facts = append(facts, fmt.Sprintf("主机检索：匹配 MyBatis-Plus 租户/分页配置模式的文件包括 %s%s。", strings.Join(javaTenantConfigs, "、"), depNote))
		}
		if !hasJavaCustomTxManager {
			if hasJavaSpringBootTxStarter {
				if javaAllRead {
					facts = append(facts, fmt.Sprintf("主机检索：已读取的构建文件中出现 Spring Boot JDBC/JPA/MyBatis 依赖，且全部 %d/%d 个选定 Java 源码文件均已读取，未匹配到自定义 PlatformTransactionManager 或 TransactionManagementConfigurer Bean（0 处命中）。请勿重复搜索不存在的自定义 PlatformTransactionManager 或 DataSourceConfig；审计 transaction_boundary 时请直接依据当前链路源码中的 @Transactional/显式事务与多步写操作评估（缺失自定义 Bean 本身不证明事务安全）。", javaRead, javaSelected))
				} else {
					facts = append(facts, fmt.Sprintf("主机检索：已读取的构建文件中出现 Spring Boot JDBC/JPA/MyBatis 依赖，本次已读取 %d/%d 个选定 Java 源码文件（存在未读文件），已读部分未匹配到自定义 PlatformTransactionManager 或 TransactionManagementConfigurer Bean。", javaRead, javaSelected))
				}
			} else if javaAllRead {
				facts = append(facts, fmt.Sprintf("主机检索：全部 %d/%d 个选定 Java 源码文件均已读取，未匹配到自定义 PlatformTransactionManager 或 TransactionManagementConfigurer Bean（0 处命中）。请勿重复搜索不存在的自定义事务管理器类；审计 transaction_boundary 时请直接依据当前链路源码中的显式事务与多步写操作评估（缺失自定义 Bean 本身不证明安全）。", javaRead, javaSelected))
			}
		}
	}
	if hasPHP {
		if !hasPHPGlobalTxMiddleware {
			mwList := "未匹配到"
			if len(phpMiddlewares) > 0 {
				mwList = strings.Join(phpMiddlewares, "、")
			}
			if phpAllRead {
				facts = append(facts, fmt.Sprintf("主机检索：全部 %d/%d 个选定 PHP 源码文件均已读取，未匹配到全局 TransactionMiddleware 或 IdempotencyMiddleware 类名模式（0 处命中）；%d 个文件匹配显式事务调用模式（DB::transaction/beginTransaction），中间件相关文件：%s。请勿重复搜索不存在的全局事务/幂等中间件，请直接依据已提供的当前链路源码评估 transaction_boundary 与 idempotency（缺失全局中间件本身不证明安全）。", phpRead, phpSelected, phpExplicitTxFiles, mwList))
			} else {
				facts = append(facts, fmt.Sprintf("主机检索：本次已读取 %d/%d 个选定 PHP 源码文件（存在未读文件），已读部分未匹配到 TransactionMiddleware 或 IdempotencyMiddleware 类名模式；%d 个文件匹配显式事务调用模式，中间件相关文件：%s。", phpRead, phpSelected, phpExplicitTxFiles, mwList))
			}
		}
		if len(phpGateDefs) > 0 {
			facts = append(facts, fmt.Sprintf("主机检索：已读取 %d/%d 个选定 PHP 源码文件，匹配 Laravel Gate::define 的位置包括 %s；核验 policy/gate 授权时请直接读取上述实际注册文件（注册本身不证明具体路由已调用）。", phpRead, phpSelected, strings.Join(phpGateDefs, "、")))
		}
	}
	if hasJS && !hasJSTxOrIdemMiddleware && len(jsMiddlewareEntries) > 0 {
		if jsAllRead {
			facts = append(facts, fmt.Sprintf("主机检索：全部 %d/%d 个选定 JS/TS 源码文件均已读取，未匹配到全局 TransactionMiddleware/IdempotencyMiddleware/withTransaction 模式（0 处命中）；匹配 app.use/router.use 的文件包括 %s。请勿重复搜索不存在的全局事务/幂等中间件，请直接依据已提供的当前链路路由与控制器源码评估 transaction_boundary 与 idempotency（缺失全局中间件本身不证明安全）。", jsRead, jsSelected, strings.Join(jsMiddlewareEntries, "、")))
		} else {
			facts = append(facts, fmt.Sprintf("主机检索：本次已读取 %d/%d 个选定 JS/TS 源码文件（存在未读文件），已读部分未匹配到预设事务或幂等中间件名称。匹配 app.use/router.use 的文件包括 %s。", jsRead, jsSelected, strings.Join(jsMiddlewareEntries, "、")))
		}
	}

	r.cache.Store("@repository_architecture_facts", facts)
	return facts
}
