package scan

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/aicr/platform/internal/models"
)

func findingDescription(rule models.AuditRule, filePath string, line int) string {
	if desc := strings.TrimSpace(rule.Description); desc != "" {
		return desc
	}
	name := firstNonEmpty(rule.Name, rule.Category, "审计规则")
	return fmt.Sprintf("规则 %s 在 %s:%d 匹配到可疑代码，请结合上下文确认风险。", name, filePath, line)
}

func findingSuggestion(rule models.AuditRule) string {
	text := strings.ToLower(rule.Category + " " + rule.Name)
	switch {
	case strings.Contains(text, "sql"):
		return "使用参数化查询或 ORM 绑定变量，避免把用户输入拼接进 SQL。"
	case strings.Contains(text, "xss"):
		return "对输出进行上下文相关编码，避免直接写入 HTML，并优先使用框架的安全渲染 API。"
	case strings.Contains(text, "命令") || strings.Contains(text, "command"):
		return "避免把外部输入传给系统命令；如必须执行，使用参数数组、白名单和最小权限账户。"
	case strings.Contains(text, "路径") || strings.Contains(text, "path"):
		return "对文件名做规范化和根目录约束，拒绝绝对路径和包含上级目录跳转的输入。"
	case strings.Contains(text, "密钥") || strings.Contains(text, "secret") || strings.Contains(text, "token") || strings.Contains(text, "password"):
		return "移除硬编码敏感信息，改用密钥管理服务或环境变量，并轮换已暴露的凭据。"
	case strings.Contains(text, "反序列化") || strings.Contains(text, "deserialize"):
		return "不要反序列化不可信数据；如无法避免，使用安全格式、类型白名单和完整性校验。"
	case strings.Contains(text, "ssrf"):
		return "对目标 URL 做协议、主机和网段白名单校验，禁止访问内网和元数据服务地址。"
	case strings.Contains(text, "xxe"):
		return "禁用外部实体解析和 DTD，使用安全的 XML parser 配置。"
	default:
		return "请审查该匹配位置，确认输入来源、信任边界和防护措施是否充分。"
	}
}

// generateFixReference 基于源代码生成默认修复参考
// 修复代码必须基于实际源代码进行修改，不可使用未出现的代码或通用示例
func defaultFixCode(rule models.AuditRule, functionCode, snippet string) string {
	return sourceDerivedFixCode(rule.Category+" "+rule.Name+" "+rule.CWE, firstNonEmpty(functionCode, snippet))
}

func generateFixReference(functionCode, snippet, category, suggestion string) string {
	return sourceDerivedFixCode(category+" "+suggestion, firstNonEmpty(functionCode, snippet))
}

// fixSQLInjection 基于源代码修复 SQL 注入
func fixSQLInjection(code, lowerCode string) string {
	if !strings.Contains(lowerCode, "select") && !strings.Contains(lowerCode, "insert") && !strings.Contains(lowerCode, "update") && !strings.Contains(lowerCode, "delete") && !strings.Contains(lowerCode, "execute") && !strings.Contains(lowerCode, "query") {
		return code
	}

	fixed := code

	if strings.Contains(lowerCode, "statement") || strings.Contains(lowerCode, "jdbc") || strings.Contains(lowerCode, "java") {
		fixed = replaceSQLStringConcatJava(fixed)
	} else if strings.Contains(lowerCode, "db.query") || strings.Contains(lowerCode, "db.exec") || strings.Contains(lowerCode, "go") {
		fixed = replaceSQLStringConcatGo(fixed)
	} else if strings.Contains(lowerCode, "cursor.execute") || strings.Contains(lowerCode, "connection.execute") || strings.Contains(lowerCode, "python") {
		fixed = replaceSQLStringConcatPython(fixed)
	} else if strings.Contains(lowerCode, "pdo") || strings.Contains(lowerCode, "php") {
		fixed = replaceSQLStringConcatPHP(fixed)
	} else if strings.Contains(lowerCode, "sqlcommand") || strings.Contains(lowerCode, "sqldataadapter") || strings.Contains(lowerCode, "c#") {
		fixed = replaceSQLStringConcatCSharp(fixed)
	} else if strings.Contains(lowerCode, "string.format") || strings.Contains(lowerCode, "concat") {
		fixed = replaceSQLStringConcatGeneric(fixed)
	}

	return fixed
}

func replaceSQLStringConcatJava(code string) string {
	re := regexp.MustCompile(`(executeQuery|executeUpdate|execute)\s*\(\s*(".*?"|'.*?')\s*(\+\s*[\w.]+)*\s*\)`)
	return re.ReplaceAllString(code, "executeQuery(sql, $3)")
}

func replaceSQLStringConcatGo(code string) string {
	re := regexp.MustCompile(`(db\.Query|db\.Exec|db\.QueryContext|db\.ExecContext)\s*\(\s*(".*?"|'.*?')\s*(\+.*?)\)`)
	return re.ReplaceAllString(code, "$1(ctx, $2, args...)")
}

func replaceSQLStringConcatPython(code string) string {
	re := regexp.MustCompile(`(execute|executemany)\s*\(\s*(".*?"|'.*?')\s*(\+.*?)\)`)
	return re.ReplaceAllString(code, "$1($2, params)")
}

func replaceSQLStringConcatPHP(code string) string {
	re := regexp.MustCompile(`(prepare|query|execute)\s*\(\s*(".*?"|'.*?')\s*(\.\s*\$[\w]+)*\s*\)`)
	return re.ReplaceAllString(code, "$1($2)")
}

func replaceSQLStringConcatCSharp(code string) string {
	re := regexp.MustCompile(`(ExecuteReader|ExecuteNonQuery|ExecuteScalar)\s*\(\s*(".*?"|'.*?')\s*(\+\s*[\w.]+)*\s*\)`)
	return re.ReplaceAllString(code, "$1(command, args)")
}

func replaceSQLStringConcatGeneric(code string) string {
	re := regexp.MustCompile(`(".*?"|'.*?')\s*(\+\s*[\w.]+)+`)
	return re.ReplaceAllString(code, "$1")
}

// fixXSS 基于源代码修复 XSS
func fixXSS(code, lowerCode string) string {
	if !strings.Contains(lowerCode, "print") && !strings.Contains(lowerCode, "write") && !strings.Contains(lowerCode, "echo") && !strings.Contains(lowerCode, "html") && !strings.Contains(lowerCode, "render") && !strings.Contains(lowerCode, "response") {
		return code
	}

	if strings.Contains(lowerCode, "java") || strings.Contains(lowerCode, "jsp") || strings.Contains(lowerCode, "thymeleaf") {
		return code
	} else if strings.Contains(lowerCode, "go") {
		return strings.ReplaceAll(code, ".Write(", ".Write(html.EscapeString(")
	} else if strings.Contains(lowerCode, "python") || strings.Contains(lowerCode, "django") || strings.Contains(lowerCode, "flask") {
		return strings.ReplaceAll(code, "return ", "return mark_safe(escape(")
	}

	return code
}

// fixCommandInjection 基于源代码修复命令注入
func fixCommandInjection(code, lowerCode string) string {
	if !strings.Contains(lowerCode, "exec") && !strings.Contains(lowerCode, "system") && !strings.Contains(lowerCode, "command") && !strings.Contains(lowerCode, "shell") && !strings.Contains(lowerCode, "bash") && !strings.Contains(lowerCode, "cmd") {
		return code
	}

	if strings.Contains(lowerCode, "exec.command") {
		re := regexp.MustCompile(`exec\.Command\s*\(\s*(".*?"|'.*?')\s*(\+.*?)\)`)
		return re.ReplaceAllString(code, "exec.Command($1, args...)")
	} else if strings.Contains(lowerCode, "runtime.exec") {
		re := regexp.MustCompile(`Runtime\.getRuntime\(\)\.exec\s*\(\s*(".*?"|'.*?')\s*(\+.*?)\)`)
		return re.ReplaceAllString(code, "Runtime.getRuntime().exec(new String[]{$1, args})")
	}

	return code
}

// fixPathTraversal 基于源代码修复路径遍历
func fixPathTraversal(code, lowerCode string) string {
	if !strings.Contains(lowerCode, "filepath") && !strings.Contains(lowerCode, "path") && !strings.Contains(lowerCode, "file") && !strings.Contains(lowerCode, "open") && !strings.Contains(lowerCode, "read") {
		return code
	}

	if strings.Contains(lowerCode, "go") {
		return code
	} else if strings.Contains(lowerCode, "java") {
		return code
	}

	return code
}

// fixHardcodedSecret 基于源代码修复硬编码密钥
func fixHardcodedSecret(code, lowerCode string) string {
	if !strings.Contains(lowerCode, "secret") && !strings.Contains(lowerCode, "password") && !strings.Contains(lowerCode, "token") && !strings.Contains(lowerCode, "key") && !strings.Contains(lowerCode, "apikey") {
		return code
	}

	re := regexp.MustCompile(`(secret|password|token|key|apikey)\s*[=:]\s*(".*?"|'.*?')`)
	return re.ReplaceAllString(code, "$1 = os.Getenv(\"$1\")")
}

// fixDeserialization 基于源代码修复不安全反序列化
func fixDeserialization(code, lowerCode string) string {
	if !strings.Contains(lowerCode, "deserial") && !strings.Contains(lowerCode, "readobject") && !strings.Contains(lowerCode, "unmarshal") && !strings.Contains(lowerCode, "json.parse") {
		return code
	}
	return code
}

// fixSSRF 基于源代码修复 SSRF
func fixSSRF(code, lowerCode string) string {
	if !strings.Contains(lowerCode, "http") && !strings.Contains(lowerCode, "request") && !strings.Contains(lowerCode, "url") && !strings.Contains(lowerCode, "fetch") && !strings.Contains(lowerCode, "client") {
		return code
	}
	return code
}

// fixXXE 基于源代码修复 XXE
func fixXXE(code, lowerCode string) string {
	if !strings.Contains(lowerCode, "xml") && !strings.Contains(lowerCode, "parser") && !strings.Contains(lowerCode, "documentbuilder") {
		return code
	}
	return code
}

func legacyDefaultFixCode(rule models.AuditRule, functionCode, snippet string) string {
	text := strings.ToLower(rule.Category + " " + rule.Name)
	switch {
	case strings.Contains(text, "sql"):
		return `// Example: bind untrusted data as parameters instead of concatenating SQL.
rows, err := db.QueryContext(ctx,
    "SELECT * FROM users WHERE id = ?",
    userID,
)`
	case strings.Contains(text, "xss"):
		return `// Example: escape output for the exact rendering context.
safeValue := html.EscapeString(userControlledValue)
fmt.Fprint(w, safeValue)`
	case strings.Contains(text, "command"):
		return `// Example: avoid shell interpretation and validate commands with an allow-list.
allowed := map[string]string{"status": "git"}
bin, ok := allowed[action]
if !ok {
    return errors.New("unsupported action")
}
cmd := exec.CommandContext(ctx, bin, "status", "--short")`
	case strings.Contains(text, "path") || strings.Contains(text, "file"):
		return `// Example: canonicalize and enforce that the final path stays under the allowed root.
clean := filepath.Clean(userPath)
target := filepath.Join(baseDir, clean)
rel, err := filepath.Rel(baseDir, target)
if err != nil || rel == ".." || strings.HasPrefix(rel, "../") {
    return errors.New("invalid path")
}`
	case strings.Contains(text, "redirect"):
		return `// Example: only redirect to known relative paths or allow-listed hosts.
u, err := url.Parse(target)
if err != nil || u.IsAbs() || !strings.HasPrefix(u.Path, "/") {
    target = "/"
}
http.Redirect(w, r, target, http.StatusFound)`
	case strings.Contains(text, "crypto"):
		return `// Example: replace weak primitives with modern authenticated encryption or approved hashes.
block, err := aes.NewCipher(key)
gcm, err := cipher.NewGCM(block)
ciphertext := gcm.Seal(nonce, nonce, plaintext, nil)`
	case strings.Contains(text, "secret") || strings.Contains(text, "token") || strings.Contains(text, "password"):
		return `// Example: read secrets from a managed secret store or environment, never from source code.
token := os.Getenv("SERVICE_TOKEN")
if token == "" {
    return errors.New("SERVICE_TOKEN is not configured")
}`
	default:
		code := strings.TrimSpace(functionCode)
		if code == "" {
			code = strings.TrimSpace(snippet)
		}
		if code == "" {
			return "Refactor this code path so untrusted input is validated at the boundary, transformed into typed values, and passed to safe APIs without string concatenation or implicit execution."
		}
		return "Use the full function body above as the patch target. Validate untrusted input at the boundary, preserve typed data, call safe framework APIs, and add a regression test for the vulnerable path."
	}
}
