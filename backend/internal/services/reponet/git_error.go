package reponet

import (
	"fmt"
	"strings"
)

// Classify locally captured Git output without exposing credentials, URLs,
// remote response bodies or service banners. Classification changes neither
// network allowlisting nor authorization/retry decisions.
func GitCommandError(output []byte) error {
	lower := strings.ToLower(string(output))
	groups := []struct {
		code, advice string
		patterns     []string
	}{
		{"authentication", "仓库认证或授权被拒绝，请核对凭据及仓库访问权限", []string{"authentication failed", "could not read username", "permission denied (publickey)", "error: 401", "error: 403"}},
		{"tls", "Git TLS 证书校验失败，请核对证书链与系统信任配置；不要关闭证书校验", []string{"ssl certificate problem", "certificate verify failed", "server certificate verification failed"}},
		{"network_transport", "Git 连接或传输中断，请检查后端网络、代理和仓库服务可用性", []string{"timed out", "could not resolve host", "failed to connect", "connection reset", "early eof", "rpc failed", "http/2 stream"}},
		{"repository_or_permission", "仓库不存在或当前账号不可见，请核对仓库地址和授权", []string{"repository not found", "does not appear to be a git repository"}},
		{"revision", "请求的分支或引用不存在，请核对扫描版本", []string{"couldn't find remote ref", "remote branch"}},
	}
	for _, group := range groups {
		for _, pattern := range group.patterns {
			if strings.Contains(lower, pattern) {
				return fmt.Errorf("Git 仓库访问失败（%s）：%s", group.code, group.advice)
			}
		}
	}
	return GitError()
}
