// Package sandbox provides isolated execution of source-analysis tools.
package sandbox

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/aicr/platform/internal/config"
	"github.com/google/uuid"
)

type Config struct {
	Image                 string
	MemoryLimit           string
	CPULimit              float64
	Concurrency           int
	Timeout               int
	NetworkMode           string
	ReadOnly              bool
	User                  string
	WorkspaceRoot         string
	HostWorkspaceRoot     string
	TrivyCacheVolume      string
	MavenRepositoryVolume string
	// Runtime is the OCI runtime for all sandbox containers ("" = Docker
	// default). ExecRuntime applies to containers that run model-written code
	// and defaults to Runtime. gVisor (runsc) gives those containers their own
	// kernel instead of sharing the host kernel.
	Runtime     string
	ExecRuntime string
}

func DefaultConfig() Config {
	return Config{
		Image:                 config.Config.SandboxImage,
		MemoryLimit:           config.Config.SandboxMemory,
		CPULimit:              config.Config.SandboxCPU,
		Concurrency:           config.Config.SandboxConcurrency,
		Timeout:               config.Config.SandboxTimeout,
		NetworkMode:           "none",
		ReadOnly:              true,
		User:                  "1000:1000",
		WorkspaceRoot:         config.Config.SandboxWorkspaceRoot,
		HostWorkspaceRoot:     config.Config.SandboxHostWorkspaceRoot,
		TrivyCacheVolume:      config.Config.SandboxTrivyCacheVolume,
		MavenRepositoryVolume: config.Config.SandboxMavenRepositoryVolume,
		Runtime:               strings.TrimSpace(config.Config.SandboxRuntime),
		ExecRuntime:           strings.TrimSpace(config.Config.SandboxExecRuntime),
	}
}

var sandboxRuntimeName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*$`)

const SBOMMavenHome = "/opt/sbom-maven"

func (c Config) execRuntime() string {
	if c.ExecRuntime != "" {
		return c.ExecRuntime
	}
	return c.Runtime
}

type ExecutionResult struct {
	Success  bool   `json:"success"`
	Stdout   string `json:"stdout"`
	Stderr   string `json:"stderr"`
	ExitCode int    `json:"exit_code"`
	Error    string `json:"error,omitempty"`
}

type Manager struct {
	config      Config
	timeoutMu   sync.RWMutex
	available   bool
	availableMu sync.RWMutex
	initError   string
	// execError blocks model-written code execution when its configured
	// runtime is missing; tool scans keep running.
	execError      string
	executionOnce  sync.Once
	executionSlots chan struct{}
}

const (
	MinTimeoutSeconds = 30
	MaxTimeoutSeconds = 3600
)

var sandboxProxyEnvNames = []string{
	"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
	"http_proxy", "https_proxy", "all_proxy",
}

const sandboxToolEntrypoint = `first_file="$(find /workspace -type f -print -quit 2>/dev/null)"; if [ -z "$first_file" ]; then echo "sandbox workspace bind mount is empty; verify SANDBOX_HOST_WORKSPACE_ROOT" >&2; exit 125; fi; exec "$@"`

var (
	defaultManager     *Manager
	defaultManagerOnce sync.Once
)

func DefaultManager() *Manager {
	defaultManagerOnce.Do(func() {
		defaultManager = &Manager{config: DefaultConfig()}
		defaultManager.checkAvailable()
	})
	return defaultManager
}

func ValidateTimeout(timeout int) error {
	if timeout < MinTimeoutSeconds || timeout > MaxTimeoutSeconds {
		return fmt.Errorf("sandbox timeout must be between %d and %d seconds", MinTimeoutSeconds, MaxTimeoutSeconds)
	}
	return nil
}

// SetTimeout updates the per-command default without recreating the manager.
// Commands that are already running keep their original deadline; commands
// started after this call immediately use the new value.
func (m *Manager) SetTimeout(timeout int) error {
	if err := ValidateTimeout(timeout); err != nil {
		return err
	}
	m.timeoutMu.Lock()
	m.config.Timeout = timeout
	m.timeoutMu.Unlock()
	if config.Config != nil {
		config.Config.SandboxTimeout = timeout
	}
	return nil
}

func (m *Manager) Timeout() int {
	m.timeoutMu.RLock()
	defer m.timeoutMu.RUnlock()
	return m.config.Timeout
}

func (m *Manager) resolveTimeout(timeout int) int {
	if timeout > 0 {
		return timeout
	}
	return m.Timeout()
}

func (m *Manager) checkAvailable() {
	m.availableMu.Lock()
	defer m.availableMu.Unlock()

	if config.Config != nil && !config.Config.SandboxEnabled {
		m.available = false
		m.initError = "Sandbox disabled; set SANDBOX_ENABLED=true only on a trusted runner"
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := exec.LookPath("docker"); err != nil {
		m.available = false
		m.initError = "Docker CLI not found in PATH; sandbox execution is unavailable"
		return
	}
	cmd := exec.CommandContext(ctx, "docker", "version", "--format", "{{.Server.Version}}")
	if out, err := cmd.CombinedOutput(); err != nil {
		m.available = false
		m.initError = fmt.Sprintf("Docker daemon unavailable: %v %s", err, strings.TrimSpace(string(out)))
		return
	}
	image := strings.TrimSpace(m.config.Image)
	if image == "" {
		m.available = false
		m.initError = "Sandbox image is not configured"
		return
	}
	if err := exec.CommandContext(ctx, "docker", "image", "inspect", image).Run(); err != nil {
		m.available = false
		m.initError = fmt.Sprintf("Sandbox image %q is not available: %v", image, err)
		return
	}
	if problem := checkSandboxRuntime(ctx, m.config.Runtime); problem != "" {
		m.available = false
		m.initError = problem
		return
	}
	m.execError = checkSandboxRuntime(ctx, m.config.execRuntime())
	m.available = true
	m.initError = ""
}

// checkSandboxRuntime fails closed: a configured runtime that Docker does not
// know must not silently fall back to the default runtime.
func checkSandboxRuntime(ctx context.Context, runtime string) string {
	if runtime == "" {
		return ""
	}
	if !sandboxRuntimeName.MatchString(runtime) {
		return fmt.Sprintf("invalid sandbox runtime %q", runtime)
	}
	out, err := exec.CommandContext(ctx, "docker", "info", "--format", "{{json .Runtimes}}").Output()
	if err != nil {
		return fmt.Sprintf("cannot list Docker runtimes for %q: %v", runtime, err)
	}
	if !strings.Contains(string(out), `"`+runtime+`"`) {
		return fmt.Sprintf("Docker runtime %q is not installed (configured runtimes: %s); install it (gVisor: runsc install) or unset the runtime setting", runtime, strings.TrimSpace(string(out)))
	}
	return ""
}

// ExecutionBlocked explains why model-written code may not run, if it may not.
func (m *Manager) ExecutionBlocked() string {
	m.availableMu.RLock()
	defer m.availableMu.RUnlock()
	return m.execError
}

func (m *Manager) IsAvailable() bool {
	m.availableMu.RLock()
	defer m.availableMu.RUnlock()
	return m.available
}

func (m *Manager) Refresh() { m.checkAvailable() }

func (m *Manager) Diagnosis() string {
	m.availableMu.RLock()
	defer m.availableMu.RUnlock()
	if m.available {
		return "Docker Service Available"
	}
	return fmt.Sprintf("Docker Service Unavailable. Error: %s", m.initError)
}

func (m *Manager) unavailable() ExecutionResult {
	return ExecutionResult{Success: false, Error: "Docker is unavailable", ExitCode: -1}
}

func (m *Manager) ExecuteCommand(ctx context.Context, command, workingDir string, env map[string]string, timeout int) ExecutionResult {
	if !m.IsAvailable() {
		return m.unavailable()
	}
	timeout = m.resolveTimeout(timeout)
	return m.runContainer(ctx, m.buildRunArgs(command, workingDir, env, "", false), timeout)
}

// ExecuteToolArgs executes a fixed executable with an argument vector. Tool
// paths are never interpolated into a shell command, preventing command
// injection through repository file names.
func (m *Manager) ExecuteToolArgs(ctx context.Context, executable, hostWorkdir string, env map[string]string, timeout int, networkMode string, toolArgs ...string) ExecutionResult {
	if !regexp.MustCompile(`^[A-Za-z0-9._/-]+$`).MatchString(executable) {
		return ExecutionResult{Error: "invalid sandbox executable", ExitCode: -1}
	}
	if !m.IsAvailable() {
		return m.unavailable()
	}
	timeout = m.resolveTimeout(timeout)
	args := m.buildToolRunArgs(executable, hostWorkdir, env, networkMode, toolArgs...)
	return m.runContainer(ctx, args, timeout)
}

func (m *Manager) buildToolRunArgs(executable, hostWorkdir string, env map[string]string, networkMode string, toolArgs ...string) []string {
	args := m.buildRunPrefix("/workspace", env, hostWorkdir, true)
	if volume := strings.TrimSpace(m.config.MavenRepositoryVolume); executable == "trivy" && env["HOME"] == SBOMMavenHome && sandboxRuntimeName.MatchString(volume) {
		args = append(args, "--mount", "type=volume,src="+volume+",dst="+SBOMMavenHome+"/.m2/repository,readonly")
	}
	if networkMode != "" {
		for i := range args {
			if args[i] == "--network" && i+1 < len(args) {
				args[i+1] = networkMode
				break
			}
		}
	}
	// Docker can inject proxy variables from the daemon/client configuration.
	// Passing VAR= only leaves the variable present, and Semgrep treats that as
	// a malformed proxy URI. Run the fixed executable through env -u so the
	// scanner process sees no proxy variables at all.
	args = append(args, m.config.Image, "env")
	for _, name := range sandboxProxyEnvNames {
		args = append(args, "-u", name)
	}
	// The script is fixed and every executable/argument remains a positional
	// parameter, so repository-controlled names are never evaluated by the
	// shell. This catches an invalid daemon-side bind mount before a scanner can
	// misleadingly report a successful zero-file run.
	args = append(args, "sh", "-c", sandboxToolEntrypoint, "aicr-tool", executable)
	args = append(args, toolArgs...)
	return args
}

func (m *Manager) ExecuteToolCommand(ctx context.Context, command, hostWorkdir string, env map[string]string, timeout int, networkMode string) ExecutionResult {
	if !m.IsAvailable() {
		return m.unavailable()
	}
	timeout = m.resolveTimeout(timeout)
	// Kept for legacy commands that require pipes/redirection. Callers should
	// prefer ExecuteToolArgs whenever the tool accepts an argument vector.
	args := m.buildRunArgs(command, "/workspace", env, hostWorkdir, true)
	if networkMode != "" {
		for i := range args {
			if args[i] == "--network" && i+1 < len(args) {
				args[i+1] = networkMode
				break
			}
		}
	}
	return m.runContainer(ctx, args, timeout)
}

// ExecuteUntrustedCode runs model-written verification code under the exec
// runtime with no network. hostWorkdir may be empty (no project mount).
func (m *Manager) ExecuteUntrustedCode(ctx context.Context, command, hostWorkdir string, timeout int) ExecutionResult {
	if !m.IsAvailable() {
		return m.unavailable()
	}
	if blocked := m.ExecutionBlocked(); blocked != "" {
		return ExecutionResult{Error: "code execution blocked: " + blocked, ExitCode: -1}
	}
	timeout = m.resolveTimeout(timeout)
	args := m.buildRunPrefixWithRuntime("/workspace", nil, hostWorkdir, hostWorkdir != "", m.config.execRuntime())
	for i := range args {
		if args[i] == "--network" && i+1 < len(args) {
			args[i+1] = "none"
			break
		}
	}
	proxyNames := strings.Join(sandboxProxyEnvNames, " ")
	args = append(args, m.config.Image, "sh", "-c", "unset "+proxyNames+" 2>/dev/null; "+command)
	return m.runContainer(ctx, args, timeout)
}

func (m *Manager) buildRunArgs(command, workingDir string, env map[string]string, hostWorkdir string, mountWorkspace bool) []string {
	args := m.buildRunPrefix(workingDir, env, hostWorkdir, mountWorkspace)
	proxyNames := strings.Join(sandboxProxyEnvNames, " ")
	wrapped := "unset " + proxyNames + " 2>/dev/null; " + command
	return append(args, m.config.Image, "sh", "-c", wrapped)
}

func (m *Manager) buildRunPrefix(workingDir string, env map[string]string, hostWorkdir string, mountWorkspace bool) []string {
	return m.buildRunPrefixWithRuntime(workingDir, env, hostWorkdir, mountWorkspace, m.config.Runtime)
}

func (m *Manager) buildRunPrefixWithRuntime(workingDir string, env map[string]string, hostWorkdir string, mountWorkspace bool, runtime string) []string {
	args := []string{
		"run", "--rm", "-i",
		"--pids-limit", "256",
		"--network", m.config.NetworkMode,
		"--user", m.config.User,
		"--cap-drop", "ALL",
		"--security-opt", "no-new-privileges:true",
	}
	if runtime != "" && sandboxRuntimeName.MatchString(runtime) {
		args = append(args, "--runtime", runtime)
	}
	if strings.TrimSpace(m.config.MemoryLimit) != "" {
		args = append(args, "--memory", m.config.MemoryLimit, "--memory-swap", m.config.MemoryLimit)
	}
	if m.config.CPULimit > 0 {
		args = append(args, "--cpus", fmt.Sprintf("%.2f", m.config.CPULimit))
	}
	if m.config.ReadOnly {
		args = append(args, "--read-only")
	}
	args = append(args,
		"--tmpfs", "/home/sandbox:rw,size=100m,mode=1777",
		// pip-audit builds an isolated environment below /tmp and executes its
		// interpreter. Keep the mount ephemeral and unprivileged, but executable.
		"--tmpfs", "/tmp:rw,exec,nosuid,nodev,size=2g,mode=1777",
		"-e", "NO_PROXY=*", "-e", "no_proxy=*",
	)
	// The vulnerability database is maintained by a trusted, one-shot updater.
	// Scan containers can read it but can never mutate or poison the shared DB.
	if volume := strings.TrimSpace(m.config.TrivyCacheVolume); regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*$`).MatchString(volume) {
		args = append(args, "--mount", "type=volume,src="+volume+",dst=/opt/trivy-cache,readonly")
	}
	validEnv := regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	for k, v := range env {
		if validEnv.MatchString(k) && !isSandboxProxyEnv(k) {
			args = append(args, "-e", k+"="+v)
		}
	}
	if mountWorkspace && hostWorkdir != "" {
		if abs, err := filepath.Abs(hostWorkdir); err == nil {
			hostWorkdir = abs
		}
		hostWorkdir = m.translateWorkspacePath(hostWorkdir)
		args = append(args, "-v", hostWorkdir+":/workspace:ro")
	}
	if workingDir == "" {
		workingDir = "/workspace"
	}
	return append(args, "-w", workingDir)
}

func isSandboxProxyEnv(name string) bool {
	switch strings.ToUpper(strings.TrimSpace(name)) {
	case "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY":
		return true
	default:
		return false
	}
}

// translateWorkspacePath converts a path as seen by the backend container to
// the corresponding path as seen by the Docker daemon. This is required when
// the backend itself runs in Docker and starts sandbox sibling containers via
// the host Docker socket.
func (m *Manager) translateWorkspacePath(workdir string) string {
	containerRoot := strings.TrimSpace(m.config.WorkspaceRoot)
	hostRoot := strings.TrimSpace(m.config.HostWorkspaceRoot)
	if workdir == "" || containerRoot == "" || hostRoot == "" {
		return workdir
	}

	absWorkdir, err := filepath.Abs(workdir)
	if err != nil {
		return workdir
	}
	absContainerRoot, err := filepath.Abs(containerRoot)
	if err != nil {
		return workdir
	}
	rel, err := filepath.Rel(absContainerRoot, absWorkdir)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return workdir
	}
	if rel == "." {
		return filepath.Clean(hostRoot)
	}
	return filepath.Join(filepath.Clean(hostRoot), rel)
}

// Tool output is parsed before it reaches the scanner. Keeping very large
// stdout/stderr buffers for multiple scans can otherwise exhaust the backend
// process even though each sandbox container has its own memory limit.
const maxContainerOutput = 16 << 20

type limitedBuffer struct {
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if b.buf.Len() < b.limit {
		n := len(p)
		if n > b.limit-b.buf.Len() {
			n = b.limit - b.buf.Len()
			b.truncated = true
		}
		_, _ = b.buf.Write(p[:n])
	}
	if b.buf.Len() >= b.limit && len(p) > 0 {
		b.truncated = true
	}
	return len(p), nil
}

func (b *limitedBuffer) String() string { return b.buf.String() }

func (m *Manager) acquireExecutionSlot(ctx context.Context) (func(), error) {
	m.executionOnce.Do(func() {
		concurrency := m.config.Concurrency
		if concurrency < 1 {
			concurrency = 1
		}
		// A very high value defeats the resource isolation this gate provides.
		// Scan worker concurrency remains independently configurable.
		if concurrency > 8 {
			concurrency = 8
		}
		m.executionSlots = make(chan struct{}, concurrency)
	})

	select {
	case m.executionSlots <- struct{}{}:
		return func() { <-m.executionSlots }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (m *Manager) runContainer(ctx context.Context, args []string, timeout int) ExecutionResult {
	release, err := m.acquireExecutionSlot(ctx)
	if err != nil {
		return ExecutionResult{Error: err.Error(), ExitCode: -1}
	}
	defer release()

	execCtx, cancel := context.WithTimeout(ctx, time.Duration(timeout)*time.Second)
	defer cancel()
	// Killing the docker client alone does not guarantee that its container
	// exits. Name only this run's container and explicitly remove it on cancel.
	containerName := "aicr-run-" + uuid.NewString()
	if len(args) > 0 && args[0] == "run" {
		args = append([]string{"run", "--name", containerName}, args[1:]...)
	}
	defer func() {
		if execCtx.Err() != nil {
			cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cleanupCancel()
			_ = exec.CommandContext(cleanupCtx, "docker", "rm", "-f", containerName).Run()
		}
	}()
	cmd := exec.CommandContext(execCtx, "docker", args...)
	var stdoutBuf, stderrBuf limitedBuffer
	stdoutBuf.limit, stderrBuf.limit = maxContainerOutput, maxContainerOutput
	cmd.Stdout, cmd.Stderr = &stdoutBuf, &stderrBuf
	err = cmd.Run()

	result := ExecutionResult{Stdout: stdoutBuf.String(), Stderr: stderrBuf.String()}
	if execCtx.Err() == context.DeadlineExceeded {
		result.Error = fmt.Sprintf("execution timeout (%ds)", timeout)
		result.ExitCode = -1
		return result
	}
	if stdoutBuf.truncated || stderrBuf.truncated {
		result.Error = "sandbox output exceeded the configured limit"
		result.ExitCode = -1
		return result
	}
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			result.ExitCode = exitErr.ExitCode()
			result.Error = exitErr.Error()
		} else {
			result.ExitCode = -1
			result.Error = err.Error()
		}
		return result
	}
	result.Success, result.ExitCode = true, 0
	return result
}
