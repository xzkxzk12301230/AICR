package sandbox

import (
	"path/filepath"
	"strings"
	"testing"

	appconfig "github.com/aicr/platform/internal/config"
)

func TestManagedImageRepository(t *testing.T) {
	tests := map[string]string{
		"aicr/sandbox:latest":                "aicr/sandbox",
		"registry.example:5000/aicr/sandbox": "registry.example:5000/aicr/sandbox",
		"registry.example/aicr/sandbox:v1":   "registry.example/aicr/sandbox",
	}
	for input, expected := range tests {
		actual, err := managedImageRepository(input)
		if err != nil || actual != expected {
			t.Fatalf("managedImageRepository(%q) = %q, %v; want %q", input, actual, err, expected)
		}
	}
	if _, err := managedImageRepository("aicr/sandbox@sha256:abc"); err == nil {
		t.Fatal("digest image must be rejected because the stable tag cannot be atomically moved")
	}
}

func TestReleaseVersionValidation(t *testing.T) {
	for _, value := range []string{"1.2.3", "v3.95.0", "11.0.0-beta.1"} {
		normalized := normalizeReleaseVersion(value)
		if !validReleaseVersion(normalized) {
			t.Fatalf("expected valid release version: %q", value)
		}
	}
	for _, value := range []string{"latest", "1", "1.2; rm -rf /", ""} {
		if validReleaseVersion(value) {
			t.Fatalf("expected invalid release version: %q", value)
		}
	}
}

func TestParseToolVersionProbeOutput(t *testing.T) {
	raw := "AICR_TOOL_BEGIN\tsemgrep\n1.170.1\nAICR_TOOL_END\tsemgrep\n" +
		"AICR_TOOL_BEGIN\tbandit\nbandit 1.9.4\n  python version = 3.13.1\nAICR_TOOL_END\tbandit\n" +
		"AICR_TOOL_BEGIN\ttrivy\nVersion: 0.72.0\nAICR_TOOL_END\ttrivy\n" +
		"AICR_TOOL_BEGIN\tmissing\nsh: missing: not found\nAICR_TOOL_END\tmissing\n"
	versions := parseToolVersionProbeOutput(raw)
	for name, expected := range map[string]string{
		"semgrep": "1.170.1",
		"bandit":  "1.9.4",
		"trivy":   "0.72.0",
	} {
		if versions[name] != expected {
			t.Fatalf("%s version = %q, want %q", name, versions[name], expected)
		}
	}
	if versions["missing"] != "" {
		t.Fatalf("missing tool received a fabricated version: %q", versions["missing"])
	}
}

func TestParseToolVersionProbeResultsKeepsFailuresIndependent(t *testing.T) {
	raw := "AICR_TOOL_BEGIN\tsemgrep\n1.170.1\nAICR_TOOL_STATUS\tsemgrep\t124\nAICR_TOOL_END\tsemgrep\n" +
		"AICR_TOOL_BEGIN\tbandit\nsh: bandit: not found\nAICR_TOOL_STATUS\tbandit\t127\nAICR_TOOL_END\tbandit\n" +
		"AICR_TOOL_BEGIN\ttrivy\nVersion: 0.72.0\nAICR_TOOL_STATUS\ttrivy\t0\nAICR_TOOL_END\ttrivy\n"
	results := parseToolVersionProbeResults(raw)
	if results["semgrep"].Version != "1.170.1" || results["semgrep"].Error != "" {
		t.Fatalf("a version printed before timeout must remain usable: %#v", results["semgrep"])
	}
	if results["trivy"].Version != "0.72.0" || results["trivy"].Error != "" {
		t.Fatalf("successful tools must not inherit another tool's failure: %#v", results["trivy"])
	}
	if !strings.Contains(results["bandit"].Error, "not installed") || !strings.Contains(results["bandit"].Error, "bandit: not found") {
		t.Fatalf("missing tool diagnostics were not retained: %#v", results["bandit"])
	}
}

func TestToolVersionProbeRunsToolsConcurrentlyWithIndividualTimeouts(t *testing.T) {
	for _, expected := range []string{
		`timeout 15s "$@"`,
		`SEMGREP_ENABLE_VERSION_CHECK=0`,
		"probe semgrep",
		"probe bandit",
		"probe gitleaks",
		"probe trufflehog",
		"probe osv-scanner",
		"probe trivy",
		"probe npm",
		"wait",
	} {
		if !strings.Contains(toolVersionProbeScript, expected) {
			t.Fatalf("version probe script is missing %q", expected)
		}
	}
	if strings.Index(toolVersionProbeScript, "wait") < strings.Index(toolVersionProbeScript, "probe npm") {
		t.Fatal("tool probes must all start before the script waits for completion")
	}
}

func TestToolVersionStatus(t *testing.T) {
	tests := []struct {
		item ToolVersion
		want string
	}{
		{ToolVersion{Current: "1.2.3", Latest: "1.2.3"}, "up_to_date"},
		{ToolVersion{Current: "1.2.3", Latest: "1.3.0"}, "update_available"},
		{ToolVersion{Current: "2.0.0", Latest: "1.9.9"}, "ahead"},
		{ToolVersion{Current: "", Latest: "1.2.3", CurrentError: "not detected"}, "current_unknown"},
		{ToolVersion{Current: "1.2.3", Latest: "", Error: "offline"}, "latest_unknown"},
	}
	for _, test := range tests {
		if got := toolVersionStatus(test.item); got != test.want {
			t.Fatalf("toolVersionStatus(%#v) = %q, want %q", test.item, got, test.want)
		}
	}
}

func TestCompareReleaseVersionsHandlesPreReleaseAndBuildMetadata(t *testing.T) {
	if compareReleaseVersions("1.2.3-beta.1", "1.2.3") >= 0 {
		t.Fatal("pre-release must sort before the stable release")
	}
	if compareReleaseVersions("v1.2.3+build.7", "1.2.3") != 0 {
		t.Fatal("build metadata must not change version precedence")
	}
}

func TestBuildRunPrefixMountsTrivyCacheReadOnly(t *testing.T) {
	m := &Manager{config: Config{
		Image:            "aicr/sandbox:latest",
		NetworkMode:      "none",
		ReadOnly:         true,
		User:             "1000:1000",
		TrivyCacheVolume: "aicr-trivy-cache",
	}}
	args := strings.Join(m.buildRunPrefix("/workspace", nil, "", false), " ")
	if !strings.Contains(args, "type=volume,src=aicr-trivy-cache,dst=/opt/trivy-cache,readonly") {
		t.Fatalf("Trivy cache is not mounted read-only: %s", args)
	}
}

func TestMavenRepositoryMountedOnlyForOfflineInventory(t *testing.T) {
	m := &Manager{config: Config{Image: "sandbox:test", NetworkMode: "none", MavenRepositoryVolume: "ci-maven"}}
	for _, tc := range []struct {
		executable string
		env        map[string]string
		mounted    bool
	}{
		{"trivy", map[string]string{"HOME": SBOMMavenHome}, true},
		{"trivy", nil, false},
		{"other", map[string]string{"HOME": SBOMMavenHome}, false},
	} {
		args := strings.Join(m.buildToolRunArgs(tc.executable, t.TempDir(), tc.env, "none"), " ")
		if strings.Contains(args, "type=volume,src=ci-maven,dst=/opt/sbom-maven/.m2/repository,readonly") != tc.mounted || !strings.Contains(args, "--network none") {
			t.Fatalf("unexpected inventory mount: %s", args)
		}
	}
}

func TestBuildRunPrefixIsolatesEachExecution(t *testing.T) {
	workspace := t.TempDir()
	m := &Manager{config: Config{
		Image:            "aicr/sandbox:latest",
		MemoryLimit:      "4G",
		CPULimit:         2,
		NetworkMode:      "none",
		ReadOnly:         true,
		User:             "1000:1000",
		TrivyCacheVolume: "aicr-trivy-cache",
	}}
	args := m.buildRunPrefix("/workspace", nil, workspace, true)
	joined := strings.Join(args, " ")
	for _, expected := range []string{
		"run --rm -i",
		"--pids-limit 256",
		"--network none",
		"--user 1000:1000",
		"--cap-drop ALL",
		"--security-opt no-new-privileges:true",
		"--memory 4G --memory-swap 4G",
		"--cpus 2.00",
		"--read-only",
		"/home/sandbox:rw,size=100m,mode=1777",
		"/tmp:rw,exec,nosuid,nodev,size=2g,mode=1777",
		"type=volume,src=aicr-trivy-cache,dst=/opt/trivy-cache,readonly",
		workspace + ":/workspace:ro",
	} {
		if !strings.Contains(joined, expected) {
			t.Fatalf("missing isolation argument %q in: %s", expected, joined)
		}
	}
	if strings.Contains(joined, "--name") {
		t.Fatalf("runtime containers must not use a shared fixed name: %s", joined)
	}
}

func TestSandboxProxyVariablesAreRemovedInsteadOfSetEmpty(t *testing.T) {
	m := &Manager{config: Config{
		Image:       "aicr/sandbox:latest",
		NetworkMode: "none",
		User:        "1000:1000",
	}}
	env := map[string]string{
		"HTTP_PROXY":  "http://invalid.example",
		"https_proxy": "https://invalid.example",
		"SAFE_VALUE":  "kept",
	}
	prefix := strings.Join(m.buildRunPrefix("/workspace", env, "", false), " ")
	if strings.Contains(prefix, "HTTP_PROXY=") || strings.Contains(prefix, "https_proxy=") {
		t.Fatalf("proxy variables must not be passed as present-but-empty values: %s", prefix)
	}
	if !strings.Contains(prefix, "SAFE_VALUE=kept") {
		t.Fatalf("unrelated environment variable was removed: %s", prefix)
	}

	args := strings.Join(m.buildToolRunArgs("semgrep", "", env, "none", "scan", "."), " ")
	for _, expected := range []string{
		"aicr/sandbox:latest env",
		"-u HTTP_PROXY",
		"-u HTTPS_PROXY",
		"-u http_proxy",
		"-u https_proxy",
		"semgrep scan .",
		"sandbox workspace bind mount is empty",
	} {
		if !strings.Contains(args, expected) {
			t.Fatalf("sandbox tool command does not clear proxy variable %q: %s", expected, args)
		}
	}
}

func TestShellSandboxCommandsUnsetInjectedProxyVariables(t *testing.T) {
	m := &Manager{config: Config{Image: "aicr/sandbox:latest", NetworkMode: "none"}}
	args := m.buildRunArgs("echo ok", "/workspace", nil, "", false)
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "unset HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy") {
		t.Fatalf("shell sandbox command does not unset proxy variables: %s", joined)
	}
}

func TestBuildRunPrefixTranslatesContainerWorkspaceForDockerDaemon(t *testing.T) {
	containerRoot := t.TempDir()
	hostRoot := filepath.Join(t.TempDir(), "daemon-workspace")
	workdir := filepath.Join(containerRoot, "aicr-scan-123", "source")
	m := &Manager{config: Config{
		NetworkMode:       "none",
		User:              "1000:1000",
		WorkspaceRoot:     containerRoot,
		HostWorkspaceRoot: hostRoot,
	}}

	expected := filepath.Join(hostRoot, "aicr-scan-123", "source")
	if got := m.translateWorkspacePath(workdir); got != expected {
		t.Fatalf("translated workspace = %q, want %q", got, expected)
	}
	joined := strings.Join(m.buildRunPrefix("/workspace", nil, workdir, true), " ")
	if !strings.Contains(joined, expected+":/workspace:ro") {
		t.Fatalf("sandbox mount does not use Docker host path: %s", joined)
	}

	outside := filepath.Join(t.TempDir(), "outside")
	if got := m.translateWorkspacePath(outside); got != outside {
		t.Fatalf("path outside shared workspace must remain unchanged: %q", got)
	}
}

func TestManagerTimeoutCanBeHotUpdated(t *testing.T) {
	if appconfig.Config != nil {
		originalTimeout := appconfig.Config.SandboxTimeout
		t.Cleanup(func() { appconfig.Config.SandboxTimeout = originalTimeout })
	}

	m := &Manager{config: Config{Timeout: 120}}
	if err := m.SetTimeout(600); err != nil {
		t.Fatal(err)
	}
	if got := m.Timeout(); got != 600 {
		t.Fatalf("timeout = %d, want 600", got)
	}
	if err := m.SetTimeout(MinTimeoutSeconds - 1); err == nil {
		t.Fatal("expected timeout lower bound validation")
	}
}
