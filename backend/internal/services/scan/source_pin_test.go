package scan

import "testing"

func TestParseRemoteSourceRevisionUsesRequestedRefOrder(t *testing.T) {
	const head = "1111111111111111111111111111111111111111"
	const tag = "2222222222222222222222222222222222222222"
	const peeledTag = "3333333333333333333333333333333333333333"
	output := head + "\trefs/heads/main\n" + tag + "\trefs/tags/v1\n" + peeledTag + "\trefs/tags/v1^{}\n"

	if got := parseRemoteSourceRevision(output, []string{"refs/tags/v1^{}", "refs/tags/v1"}); got != peeledTag {
		t.Fatalf("annotated tag did not resolve to its commit: %q", got)
	}
	if got := parseRemoteSourceRevision(output, []string{"refs/heads/main"}); got != head {
		t.Fatalf("branch did not resolve to its exact head: %q", got)
	}
}

func TestTaskPinnedSourceRevisionIsBoundToRepositoryAndBranch(t *testing.T) {
	const repo = "https://github.com/example/project.git"
	const revision = "abcdef0123456789abcdef0123456789abcdef01"
	key := scanSourceRevisionKey(repo, "main")
	config := `{"source_revisions":{"` + key + `":"` + revision + `"}}`

	if got := taskPinnedSourceRevision(config, repo, "main"); got != revision {
		t.Fatalf("pinned revision was not restored: %q", got)
	}
	if got := taskPinnedSourceRevision(config, repo, "release"); got != "" {
		t.Fatalf("main revision leaked into release branch: %q", got)
	}
	if got := taskPinnedSourceRevision(config, "https://github.com/example/other.git", "main"); got != "" {
		t.Fatalf("revision leaked into another repository: %q", got)
	}
}

func TestConfiguredSourceRevisionRequiresFullGitObjectID(t *testing.T) {
	const revision = "abcdef0123456789abcdef0123456789abcdef01"
	if got := configuredSourceRevision(map[string]interface{}{"head_sha": revision}); got != revision {
		t.Fatalf("valid CI commit was not used: %q", got)
	}
	if got := configuredSourceRevision(map[string]interface{}{"head_sha": "main"}); got != "" {
		t.Fatalf("branch name was accepted as immutable revision: %q", got)
	}
}
