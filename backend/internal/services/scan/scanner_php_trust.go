package scan

import (
	"path/filepath"
	"regexp"
	"strings"
)

// These are review hypotheses, not automatic confirmations. Match concrete
// framework operations rather than project/file names; retain exact line refs
// so the verifier can inspect callers, middleware and model casts.
var phpTrustPatterns = struct {
	scope, destroy, origin, intended, size, persistedSize, uuid, verified, compare *regexp.Regexp
}{
	scope:         regexp.MustCompile(`middleware\(['"]abilities:write['"]\)->only\(\[([^\]]+)\]\)`),
	destroy:       regexp.MustCompile(`\bfunction\s+destroy\s*\(`),
	origin:        regexp.MustCompile(`->startsWith\([^\n]*->getSchemeAndHttpHost\(\)`),
	intended:      regexp.MustCompile(`(?:setIntendedUrl|intended|away)\s*\(`),
	size:          regexp.MustCompile(`['"]size['"]\s*=>\s*['"]required\|integer['"]`),
	persistedSize: regexp.MustCompile(`['"]size['"]\s*=>\s*\$this->data\[['"]size['"]\]`),
	uuid:          regexp.MustCompile(`['"](?:uuid|token)['"]\s*=>\s*['"]required\|uuid['"]`),
	verified:      regexp.MustCompile(`(?:->(?:verified_at|email_verified_at)\s*=|['"](?:verified_at|email_verified_at)['"]\s*=>)`),
	compare:       regexp.MustCompile(`hash_equals\s*\(|where\(\s*['"](?:uuid|token|verification_token)['"]|(?:verification_token\s*(?:===|!==|==|!=)|(?:===|!==|==|!=)\s*[^;\n]*verification_token)`),
}

func detectPHPTrustBoundaryHypotheses(snapshot logicSourceSnapshot) []businessLogicHypothesis {
	if !strings.EqualFold(filepath.Ext(snapshot.path), ".php") {
		return nil
	}
	// Preserve byte/line positions and string literals, but remove comments.
	masked := []byte(snapshot.content)
	for i, b := range masked {
		if b != '\n' && b != '\r' {
			masked[i] = ' '
		}
	}
	tokens, _ := lexSemanticSource(snapshot.content)
	for _, token := range tokens {
		copy(masked[token.start:token.end], snapshot.content[token.start:token.end])
	}
	snapshot.content = string(masked)
	lines := strings.Split(strings.ReplaceAll(snapshot.content, "\r\n", "\n"), "\n")
	find := func(re *regexp.Regexp) int {
		for i, line := range lines {
			if !shouldSkipSinkDiscoveryLine(line) && re.MatchString(line) {
				return i
			}
		}
		return -1
	}
	var result []businessLogicHypothesis
	functions := extractLogicFunctions(snapshot, "deep")
	add := func(kind, title, cwe, severity, invariant, missing, counter string, control, effect int) {
		if control < 0 || effect < 0 {
			return
		}
		function := ""
		for _, fn := range functions {
			if effect+1 >= fn.startLine && effect+1 <= fn.endLine {
				function = fn.name
				break
			}
		}
		result = append(result, businessLogicHypothesis{
			Kind: kind, Title: title, CWE: cwe, Severity: severity, FilePath: snapshot.path, Function: function,
			Line: effect + 1, Invariant: invariant, MissingControl: missing, Counterexample: counter, Confidence: .8,
			Evidence: []logicEvidenceRef{
				{Role: "guard", Name: kind + "_validation", FilePath: snapshot.path, Line: control + 1, Evidence: strings.TrimSpace(lines[control])},
				{Role: "effect", Name: kind + "_effect", FilePath: snapshot.path, Line: effect + 1, Evidence: strings.TrimSpace(lines[effect])},
			},
		})
	}
	if i := find(phpTrustPatterns.scope); i >= 0 {
		m := phpTrustPatterns.scope.FindStringSubmatch(lines[i])
		if strings.Contains(m[1], "'delete'") || strings.Contains(m[1], `"delete"`) {
			if !strings.Contains(m[1], "destroy") {
				add("function_authorization", "删除接口的令牌写权限校验遗漏", "CWE-863", "high",
					"资源删除必须同时满足用户对象权限和 API Token 写权限", "写权限 only 列表使用 delete，但控制器实际定义 destroy",
					"核对 apiResource/resource 的 DELETE 映射、父控制器及路由上的 abilities 中间件；用户具有 manager 权限不能替代令牌 write 权限", i, find(phpTrustPatterns.destroy))
			}
		}
	}
	for _, fn := range functions {
		body := fn.text()
		if !phpTrustPatterns.origin.MatchString(body) || !phpTrustPatterns.intended.MatchString(body) {
			continue
		}
		control, effect := -1, -1
		for _, line := range fn.lines {
			if phpTrustPatterns.origin.MatchString(line.text) {
				control = line.number - 1
			}
			if phpTrustPatterns.intended.MatchString(line.text) {
				effect = line.number - 1
			}
		}
		add("redirect_origin_validation", "重定向地址仅校验字符串前缀", "CWE-601", "medium",
			"重定向必须限制到相同 scheme、host、port 或安全站内路径", "字符串前缀相同不代表 URL Origin 相同",
			"追踪 request redirect 到 intended URL 与最终重定向；检查是否另有 parse_url 后的严格 host 比较，不能把 startsWith 本身当作完整防护", control, effect)
	}
	if strings.Contains(snapshot.content, "::create(") {
		add("upload_quota_integrity", "上传文件大小信任客户端导致配额绕过", "CWE-602", "medium",
			"文件配额必须使用服务端可信元数据并在后端校验", "size 仅校验 integer 且直接保存调用方 data 中的 size，允许零值和负值",
			"追踪请求入口、上传服务回查、数据库 size 约束与配额 sum(size) 使用点；确认调用方数据是否受攻击者控制，前端上传按钮限制不是后端配额控制", find(phpTrustPatterns.size), find(phpTrustPatterns.persistedSize))
	}
	if !phpTrustPatterns.compare.MatchString(snapshot.content) {
		add("verification_token_binding", "邮箱验证状态更新缺少令牌绑定校验", "CWE-640", "medium",
			"邮箱所有权验证必须比较请求令牌与该通道签发的验证令牌", "接收格式合法的 UUID 后设置 verified_at，当前服务未见签发令牌比较",
			"必须核对路由签名、中间件、父服务与调用方；当前用户拥有通知通道不等于其拥有该邮箱，UUID 格式校验不等于令牌匹配", find(phpTrustPatterns.uuid), find(phpTrustPatterns.verified))
	}
	return result
}
