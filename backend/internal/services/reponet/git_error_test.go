package reponet

import (
	"strings"
	"testing"
)

func TestGitFailureDiagnosticClassifiesWithoutLeakingRemoteOutput(t *testing.T) {
	for _, tc := range []struct{ input, category string }{
		{"RPC failed; connection reset secret-token https://user:password@private-repo", "network_transport"},
		{"Authentication failed for https://secret:password@internal", "authentication"},
		{"SSL certificate problem for secret-host", "tls"},
		{"remote branch secret-branch not found", "revision"},
		{"unknown secret-body", "Git 仓库访问失败"},
	} {
		got := GitCommandError([]byte(tc.input)).Error()
		if !strings.Contains(got, tc.category) || strings.Contains(got, "secret") || strings.Contains(got, "password") || strings.Contains(got, "https://") {
			t.Fatalf("unsafe diagnostic: %s", got)
		}
	}
}
