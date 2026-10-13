package sandbox

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aicr/platform/internal/config"
)

const (
	managedImageRetention = 3
	maxMaintenanceLogSize = 512 << 10
)

type ToolVersion struct {
	Name         string `json:"name"`
	Current      string `json:"current,omitempty"`
	Latest       string `json:"latest,omitempty"`
	Source       string `json:"source"`
	Status       string `json:"status"`
	CurrentError string `json:"current_error,omitempty"`
	Error        string `json:"error,omitempty"`
}

type ImageBuildStatus struct {
	State          string        `json:"state"`
	Message        string        `json:"message,omitempty"`
	Error          string        `json:"error,omitempty"`
	StableImage    string        `json:"stable_image"`
	VersionedImage string        `json:"versioned_image,omitempty"`
	StartedAt      *time.Time    `json:"started_at,omitempty"`
	FinishedAt     *time.Time    `json:"finished_at,omitempty"`
	Versions       []ToolVersion `json:"versions,omitempty"`
	Log            string        `json:"log,omitempty"`
	Images         []string      `json:"images,omitempty"`
}

type TrivyDBStatus struct {
	Running      bool       `json:"running"`
	LastAttempt  *time.Time `json:"last_attempt,omitempty"`
	LastSuccess  *time.Time `json:"last_success,omitempty"`
	UpdatedAt    string     `json:"updated_at,omitempty"`
	NextUpdate   string     `json:"next_update,omitempty"`
	DownloadedAt string     `json:"downloaded_at,omitempty"`
	Stale        bool       `json:"stale"`
	Error        string     `json:"error,omitempty"`
}

type MaintenanceManager struct {
	mu         sync.RWMutex
	versionMu  sync.Mutex
	dbUpdateMu sync.Mutex
	build      ImageBuildStatus
	db         TrivyDBStatus
	current    []ToolVersion
	currentAt  time.Time
	latest     []ToolVersion
	latestAt   time.Time
	httpClient *http.Client
	stop       chan struct{}
	startOnce  sync.Once
	stopOnce   sync.Once
}

var (
	maintenanceOnce sync.Once
	maintenance     *MaintenanceManager
)

func DefaultMaintenanceManager() *MaintenanceManager {
	maintenanceOnce.Do(func() {
		maintenance = &MaintenanceManager{
			build:      ImageBuildStatus{State: "idle"},
			httpClient: &http.Client{Timeout: 20 * time.Second},
			stop:       make(chan struct{}),
		}
	})
	return maintenance
}

type versionSource struct {
	name     string
	source   string
	buildArg string
	fetch    func(context.Context) (string, error)
}

func (m *MaintenanceManager) versionSources() []versionSource {
	return []versionSource{
		{name: "semgrep", source: "PyPI", buildArg: "SEMGREP_VERSION", fetch: m.pypiVersion("semgrep")},
		{name: "bandit", source: "PyPI", buildArg: "BANDIT_VERSION", fetch: m.pypiVersion("bandit")},
		{name: "gitleaks", source: "GitHub", buildArg: "GITLEAKS_VERSION", fetch: m.githubVersion("gitleaks", "gitleaks")},
		{name: "trufflehog", source: "GitHub", buildArg: "TRUFFLEHOG_VERSION", fetch: m.githubVersion("trufflesecurity", "trufflehog")},
		{name: "osv-scanner", source: "GitHub", buildArg: "OSV_SCANNER_VERSION", fetch: m.githubVersion("google", "osv-scanner")},
		{name: "trivy", source: "GitHub", buildArg: "TRIVY_VERSION", fetch: m.githubVersion("aquasecurity", "trivy")},
		{name: "npm", source: "npm registry", buildArg: "NPM_VERSION", fetch: m.npmVersion("npm")},
	}
}

func (m *MaintenanceManager) DiscoverLatest(ctx context.Context, force bool) ([]ToolVersion, error) {
	m.mu.RLock()
	if !force && len(m.latest) > 0 && time.Since(m.latestAt) < 10*time.Minute {
		cached := append([]ToolVersion(nil), m.latest...)
		m.mu.RUnlock()
		return cached, versionsError(cached)
	}
	m.mu.RUnlock()

	sources := m.versionSources()
	result := make([]ToolVersion, len(sources))
	currentItems := m.CurrentToolVersions(ctx, force)
	current := make(map[string]ToolVersion, len(currentItems))
	for _, item := range currentItems {
		current[item.Name] = item
	}
	var wg sync.WaitGroup
	for i, source := range sources {
		wg.Add(1)
		go func(i int, source versionSource) {
			defer wg.Done()
			version, err := source.fetch(ctx)
			installed := current[source.name]
			item := ToolVersion{
				Name:         source.name,
				Current:      installed.Current,
				Latest:       normalizeReleaseVersion(version),
				Source:       source.source,
				CurrentError: installed.CurrentError,
			}
			if err != nil {
				item.Error = err.Error()
			} else if !validReleaseVersion(item.Latest) {
				item.Error = "release source returned an invalid version"
			}
			item.Status = toolVersionStatus(item)
			result[i] = item
		}(i, source)
	}
	wg.Wait()

	m.mu.Lock()
	m.latest = append([]ToolVersion(nil), result...)
	m.latestAt = time.Now()
	m.mu.Unlock()
	return result, versionsError(result)
}

func versionsError(items []ToolVersion) error {
	var failed []string
	for _, item := range items {
		if item.Error != "" {
			failed = append(failed, item.Name+": "+item.Error)
		}
	}
	if len(failed) > 0 {
		return errors.New(strings.Join(failed, "; "))
	}
	return nil
}

func normalizeReleaseVersion(value string) string {
	return strings.TrimPrefix(strings.TrimSpace(value), "v")
}

var releaseVersionPattern = regexp.MustCompile(`^[0-9]+(?:\.[0-9]+){1,3}(?:[-+][0-9A-Za-z.-]+)?$`)

func validReleaseVersion(value string) bool { return releaseVersionPattern.MatchString(value) }

func (m *MaintenanceManager) pypiVersion(pkg string) func(context.Context) (string, error) {
	return func(ctx context.Context) (string, error) {
		var payload struct {
			Info struct {
				Version string `json:"version"`
			} `json:"info"`
		}
		if err := m.getJSON(ctx, "https://pypi.org/pypi/"+pkg+"/json", &payload); err != nil {
			return "", err
		}
		return payload.Info.Version, nil
	}
}

func (m *MaintenanceManager) npmVersion(pkg string) func(context.Context) (string, error) {
	return func(ctx context.Context) (string, error) {
		var payload struct {
			Version string `json:"version"`
		}
		if err := m.getJSON(ctx, "https://registry.npmjs.org/"+pkg+"/latest", &payload); err != nil {
			return "", err
		}
		return payload.Version, nil
	}
}

func (m *MaintenanceManager) githubVersion(owner, repo string) func(context.Context) (string, error) {
	return func(ctx context.Context) (string, error) {
		var payload struct {
			TagName string `json:"tag_name"`
		}
		if err := m.getJSON(ctx, fmt.Sprintf("https://api.github.com/repos/%s/%s/releases/latest", owner, repo), &payload); err != nil {
			return "", err
		}
		return payload.TagName, nil
	}
}

func (m *MaintenanceManager) getJSON(ctx context.Context, url string, target any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "AICR-Sandbox-Updater/1.0")
	if token := strings.TrimSpace(os.Getenv("SANDBOX_RELEASE_GITHUB_TOKEN")); token != "" && strings.Contains(url, "api.github.com") {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := m.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s returned HTTP %d", url, resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(target)
}

func (m *MaintenanceManager) StartImageUpdate() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.build.State == "queued" || m.build.State == "checking" || m.build.State == "building" || m.build.State == "testing" || m.build.State == "publishing" {
		return false
	}
	now := time.Now()
	m.build = ImageBuildStatus{State: "queued", Message: "Update queued", StableImage: config.Config.SandboxImage, StartedAt: &now}
	go m.runImageUpdate()
	return true
}

func (m *MaintenanceManager) runImageUpdate() {
	m.setBuildState("checking", "Checking official release sources")
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Minute)
	defer cancel()
	versions, err := m.DiscoverLatest(ctx, true)
	if err != nil {
		m.failBuild(err)
		return
	}
	m.mu.Lock()
	m.build.Versions = append([]ToolVersion(nil), versions...)
	m.mu.Unlock()

	contextDir, err := filepath.Abs(strings.TrimSpace(config.Config.SandboxBuildContext))
	if err != nil {
		m.failBuild(err)
		return
	}
	if _, err := os.Stat(filepath.Join(contextDir, "Dockerfile")); err != nil {
		m.failBuild(fmt.Errorf("sandbox build context is unavailable at %s: %w", contextDir, err))
		return
	}
	repository, err := managedImageRepository(config.Config.SandboxImage)
	if err != nil {
		m.failBuild(err)
		return
	}
	versioned := repository + ":build-" + time.Now().UTC().Format("20060102T150405Z")
	m.mu.Lock()
	m.build.VersionedImage = versioned
	m.mu.Unlock()

	args := []string{"build", "--pull", "--no-cache", "--label", "aicr.sandbox.managed=true", "--label", "aicr.sandbox.created=" + time.Now().UTC().Format(time.RFC3339), "-t", versioned}
	sources := m.versionSources()
	for i, item := range versions {
		args = append(args, "--build-arg", sources[i].buildArg+"="+item.Latest, "--label", "aicr.tool."+item.Name+"="+item.Latest)
	}
	if JoernEnabledByEnvironment() {
		// A managed rebuild must not silently drop an enabled optional tool.
		args = append(args, "--build-arg", "INSTALL_JOERN=true")
	}
	args = append(args, contextDir)
	m.setBuildState("building", "Building sandbox image")
	if err := m.runLogged(ctx, "docker", args...); err != nil {
		_ = exec.Command("docker", "image", "rm", versioned).Run()
		m.failBuild(fmt.Errorf("image build failed: %w", err))
		return
	}

	m.setBuildState("testing", "Running sandbox smoke tests")
	testScript := `set -eu
export SEMGREP_ENABLE_VERSION_CHECK=0
semgrep --version
bandit --version
gitleaks version
trufflehog --version
osv-scanner --version
trivy --version
npm --version
tmp="$(mktemp -d)"
printf 'print("sandbox smoke test")\n' > "$tmp/test.py"
semgrep scan --metrics=off --config /opt/aicr-rules/semgrep/aicr-security.yml "$tmp" >/dev/null
bandit -q -r "$tmp" >/dev/null
trivy fs --quiet --cache-dir /tmp/trivy-smoke --skip-db-update --skip-check-update --scanners secret --format json "$tmp" >/dev/null`
	if err := m.runLogged(ctx, "docker", "run", "--rm", "--pull=never", "--network", "none", "--entrypoint", "sh", versioned, "-ec", testScript); err != nil {
		_ = exec.Command("docker", "image", "rm", versioned).Run()
		m.failBuild(fmt.Errorf("sandbox smoke tests failed: %w", err))
		return
	}

	m.setBuildState("publishing", "Publishing tested image")
	if err := m.runLogged(ctx, "docker", "tag", versioned, config.Config.SandboxImage); err != nil {
		_ = exec.Command("docker", "image", "rm", versioned).Run()
		m.failBuild(fmt.Errorf("image publish failed: %w", err))
		return
	}
	DefaultManager().Refresh()
	m.invalidateVersionCaches()
	pruneErr := m.pruneManagedImages(ctx, repository)
	dbErr := m.updateTrivyDB(ctx, versioned)
	now := time.Now()
	m.mu.Lock()
	m.db.LastAttempt = &now
	if dbErr == nil {
		m.db.LastSuccess, m.db.Error = &now, ""
	} else {
		m.db.Error = dbErr.Error()
		m.scheduleTrivyDBRetry()
	}
	m.mu.Unlock()
	message := "Sandbox image published successfully"
	if pruneErr != nil {
		message += "; old image cleanup warning: " + pruneErr.Error()
	}
	if dbErr != nil {
		message += "; Trivy DB refresh warning: " + dbErr.Error()
	}
	m.completeBuild(message)
}

func managedImageRepository(image string) (string, error) {
	image = strings.TrimSpace(image)
	if image == "" || strings.Contains(image, "@") {
		return "", errors.New("SANDBOX_IMAGE must be a tagged image name, not an empty value or digest")
	}
	lastSlash := strings.LastIndex(image, "/")
	if colon := strings.LastIndex(image, ":"); colon > lastSlash {
		image = image[:colon]
	}
	if image == "" {
		return "", errors.New("invalid SANDBOX_IMAGE")
	}
	return image, nil
}

func (m *MaintenanceManager) runLogged(ctx context.Context, executable string, args ...string) error {
	cmd := exec.CommandContext(ctx, executable, args...)
	writer := &maintenanceLogWriter{manager: m}
	cmd.Stdout, cmd.Stderr = writer, writer
	return cmd.Run()
}

type maintenanceLogWriter struct{ manager *MaintenanceManager }

func (w *maintenanceLogWriter) Write(p []byte) (int, error) {
	w.manager.mu.Lock()
	defer w.manager.mu.Unlock()
	w.manager.build.Log += string(p)
	if len(w.manager.build.Log) > maxMaintenanceLogSize {
		w.manager.build.Log = w.manager.build.Log[len(w.manager.build.Log)-maxMaintenanceLogSize:]
	}
	return len(p), nil
}

func (m *MaintenanceManager) setBuildState(state, message string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.build.State, m.build.Message = state, message
}

func (m *MaintenanceManager) failBuild(err error) {
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.build.State, m.build.Error, m.build.Message, m.build.FinishedAt = "failed", err.Error(), "Sandbox update failed", &now
}

func (m *MaintenanceManager) completeBuild(message string) {
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.build.State, m.build.Message, m.build.Error, m.build.FinishedAt = "succeeded", message, "", &now
}

func (m *MaintenanceManager) invalidateVersionCaches() {
	m.mu.Lock()
	m.current, m.latest = nil, nil
	m.currentAt, m.latestAt = time.Time{}, time.Time{}
	m.mu.Unlock()
}

func (m *MaintenanceManager) BuildStatus() ImageBuildStatus {
	m.mu.RLock()
	status := m.build
	status.Versions = append([]ToolVersion(nil), m.build.Versions...)
	m.mu.RUnlock()
	if repo, err := managedImageRepository(config.Config.SandboxImage); err == nil {
		status.Images = m.managedImages(context.Background(), repo)
	}
	status.StableImage = config.Config.SandboxImage
	return status
}

// CurrentToolVersions returns the versions actually installed in the stable
// sandbox image. Managed images expose labels, while older or locally-built
// images are probed by running their version commands in an isolated container.
func (m *MaintenanceManager) CurrentToolVersions(ctx context.Context, force bool) []ToolVersion {
	m.versionMu.Lock()
	defer m.versionMu.Unlock()

	m.mu.RLock()
	if !force && len(m.current) > 0 && time.Since(m.currentAt) < 10*time.Minute {
		cached := append([]ToolVersion(nil), m.current...)
		m.mu.RUnlock()
		return cached
	}
	m.mu.RUnlock()

	sources := m.versionSources()
	versions := make(map[string]string, len(sources))
	inspectErr := m.readToolVersionLabels(ctx, versions)
	missing := missingToolVersions(sources, versions)
	var probeErr error
	var probeResults map[string]toolVersionProbeResult
	if len(missing) > 0 {
		probeResults, probeErr = m.probeToolVersions(ctx)
		for _, name := range missing {
			if value := strings.TrimSpace(probeResults[name].Version); value != "" {
				versions[name] = value
			}
		}
	}

	result := make([]ToolVersion, 0, len(sources))
	for _, source := range sources {
		item := ToolVersion{
			Name:    source.name,
			Current: normalizeReleaseVersion(versions[source.name]),
			Source:  source.source,
			Status:  "installed",
		}
		if item.Current == "" {
			item.Status = "current_unknown"
			switch {
			case strings.TrimSpace(probeResults[source.name].Error) != "":
				item.CurrentError = probeResults[source.name].Error
			case probeErr != nil:
				item.CurrentError = probeErr.Error()
			case inspectErr != nil:
				item.CurrentError = inspectErr.Error()
			default:
				item.CurrentError = "tool is not installed or its version output was not recognized"
			}
		}
		result = append(result, item)
	}

	m.mu.Lock()
	m.current = append([]ToolVersion(nil), result...)
	m.currentAt = time.Now()
	m.mu.Unlock()
	return result
}

func (m *MaintenanceManager) readToolVersionLabels(ctx context.Context, versions map[string]string) error {
	cmd := exec.CommandContext(ctx, "docker", "image", "inspect", "--format", `{{json .Config.Labels}}`, config.Config.SandboxImage)
	raw, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("sandbox image inspection failed: %w: %s", err, tailText(string(raw), 1024))
	}
	var labels map[string]string
	if err := json.Unmarshal(bytes.TrimSpace(raw), &labels); err != nil {
		return fmt.Errorf("sandbox image labels are invalid: %w", err)
	}
	for _, source := range m.versionSources() {
		if value := normalizeReleaseVersion(labels["aicr.tool."+source.name]); validReleaseVersion(value) {
			versions[source.name] = value
		}
	}
	return nil
}

func missingToolVersions(sources []versionSource, versions map[string]string) []string {
	missing := make([]string, 0, len(sources))
	for _, source := range sources {
		if strings.TrimSpace(versions[source.name]) == "" {
			missing = append(missing, source.name)
		}
	}
	return missing
}

const toolVersionProbeScript = `set +e
probe() {
  name="$1"
  shift
  output="/tmp/aicr-tool-version-${name}.out"
  status="/tmp/aicr-tool-version-${name}.status"
  (
    if command -v timeout >/dev/null 2>&1; then
      timeout 15s "$@"
    else
      "$@"
    fi
    printf '%s' "$?" > "$status"
  ) > "$output" 2>&1 &
}
emit() {
  name="$1"
  output="/tmp/aicr-tool-version-${name}.out"
  status="/tmp/aicr-tool-version-${name}.status"
  printf 'AICR_TOOL_BEGIN\t%s\n' "$name"
  if [ -r "$output" ]; then
    cat "$output"
  fi
  code=125
  if [ -r "$status" ]; then
    code="$(cat "$status")"
  fi
  printf '\nAICR_TOOL_STATUS\t%s\t%s\n' "$name" "$code"
  printf '\nAICR_TOOL_END\t%s\n' "$name"
}
probe bandit bandit --version
probe gitleaks gitleaks version
probe trufflehog trufflehog --version
probe osv-scanner osv-scanner --version
probe trivy trivy --version
probe npm npm --version
probe semgrep env SEMGREP_ENABLE_VERSION_CHECK=0 semgrep --version
wait
emit semgrep
emit bandit
emit gitleaks
emit trufflehog
emit osv-scanner
emit trivy
emit npm`

type toolVersionProbeResult struct {
	Version  string
	ExitCode int
	Output   string
	Error    string
}

func (m *MaintenanceManager) probeToolVersions(ctx context.Context) (map[string]toolVersionProbeResult, error) {
	probeCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	args := []string{
		"run", "--rm", "--pull=never", "--network", "none", "--entrypoint", "sh",
		config.Config.SandboxImage, "-c", toolVersionProbeScript,
	}
	raw, err := exec.CommandContext(probeCtx, "docker", args...).CombinedOutput()
	results := parseToolVersionProbeResults(string(raw))
	if err != nil {
		return results, fmt.Errorf("sandbox version probe failed: %w: %s", err, tailText(string(raw), 2048))
	}
	return results, nil
}

var installedToolVersionPattern = regexp.MustCompile(`(?i)(?:^|[^0-9])v?([0-9]+(?:\.[0-9]+){1,3}(?:[-+][0-9A-Za-z.-]+)?)`)

func parseToolVersionProbeOutput(raw string) map[string]string {
	results := parseToolVersionProbeResults(raw)
	versions := make(map[string]string)
	for name, result := range results {
		if result.Version != "" {
			versions[name] = result.Version
		}
	}
	return versions
}

func parseToolVersionProbeResults(raw string) map[string]toolVersionProbeResult {
	results := make(map[string]toolVersionProbeResult)
	active := ""
	var output strings.Builder
	finish := func() {
		if active == "" {
			return
		}
		result := results[active]
		result.Output = strings.TrimSpace(output.String())
		if match := installedToolVersionPattern.FindStringSubmatch(output.String()); len(match) > 1 {
			value := normalizeReleaseVersion(match[1])
			if validReleaseVersion(value) {
				result.Version = value
			}
		}
		if result.Version == "" {
			result.Error = toolVersionProbeFailure(result.ExitCode, result.Output)
		}
		results[active] = result
		active = ""
		output.Reset()
	}
	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		if strings.HasPrefix(line, "AICR_TOOL_BEGIN\t") {
			finish()
			active = strings.TrimSpace(strings.TrimPrefix(line, "AICR_TOOL_BEGIN\t"))
			results[active] = toolVersionProbeResult{ExitCode: -1}
			continue
		}
		if strings.HasPrefix(line, "AICR_TOOL_STATUS\t") {
			parts := strings.SplitN(line, "\t", 3)
			if len(parts) == 3 {
				name := strings.TrimSpace(parts[1])
				result := results[name]
				if code, err := strconv.Atoi(strings.TrimSpace(parts[2])); err == nil {
					result.ExitCode = code
				}
				results[name] = result
			}
			continue
		}
		if strings.HasPrefix(line, "AICR_TOOL_END\t") {
			finish()
			continue
		}
		if active != "" {
			output.WriteString(line)
			output.WriteByte('\n')
		}
	}
	finish()
	return results
}

func toolVersionProbeFailure(exitCode int, output string) string {
	detail := tailText(strings.TrimSpace(output), 1024)
	switch exitCode {
	case 124:
		if detail != "" {
			return "version probe timed out: " + detail
		}
		return "version probe timed out"
	case 127:
		if detail != "" {
			return "tool is not installed: " + detail
		}
		return "tool is not installed"
	case 0:
		if detail != "" {
			return "version output was not recognized: " + detail
		}
		return "version command returned no output"
	default:
		if exitCode > 0 {
			if detail != "" {
				return fmt.Sprintf("version command failed (exit=%d): %s", exitCode, detail)
			}
			return fmt.Sprintf("version command failed (exit=%d)", exitCode)
		}
		if detail != "" {
			return "version output was not recognized: " + detail
		}
		return "tool is not installed or its version output was not recognized"
	}
}

func toolVersionStatus(item ToolVersion) string {
	if item.CurrentError != "" || !validReleaseVersion(normalizeReleaseVersion(item.Current)) {
		return "current_unknown"
	}
	if item.Error != "" || !validReleaseVersion(normalizeReleaseVersion(item.Latest)) {
		return "latest_unknown"
	}
	switch compareReleaseVersions(item.Current, item.Latest) {
	case -1:
		return "update_available"
	case 1:
		return "ahead"
	default:
		return "up_to_date"
	}
}

func compareReleaseVersions(left, right string) int {
	parse := func(value string) ([]int, string) {
		value = normalizeReleaseVersion(value)
		if plus := strings.Index(value, "+"); plus >= 0 {
			value = value[:plus]
		}
		suffix := ""
		if dash := strings.Index(value, "-"); dash >= 0 {
			suffix = value[dash+1:]
			value = value[:dash]
		}
		parts := strings.Split(value, ".")
		numbers := make([]int, 4)
		for i, part := range parts {
			if i >= len(numbers) {
				break
			}
			numbers[i], _ = strconv.Atoi(part)
		}
		return numbers, suffix
	}
	leftNumbers, leftSuffix := parse(left)
	rightNumbers, rightSuffix := parse(right)
	for i := range leftNumbers {
		if leftNumbers[i] < rightNumbers[i] {
			return -1
		}
		if leftNumbers[i] > rightNumbers[i] {
			return 1
		}
	}
	if leftSuffix == rightSuffix {
		return 0
	}
	if leftSuffix == "" {
		return 1
	}
	if rightSuffix == "" {
		return -1
	}
	return strings.Compare(leftSuffix, rightSuffix)
}

func (m *MaintenanceManager) managedImages(ctx context.Context, repository string) []string {
	if repository == "" {
		return nil
	}
	cmd := exec.CommandContext(ctx, "docker", "image", "ls", "--filter", "reference="+repository+":build-*", "--format", "{{.Repository}}:{{.Tag}}")
	raw, err := cmd.Output()
	if err != nil {
		return nil
	}
	var images []string
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if strings.TrimSpace(line) != "" {
			images = append(images, strings.TrimSpace(line))
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(images)))
	return images
}

func (m *MaintenanceManager) pruneManagedImages(ctx context.Context, repository string) error {
	images := m.managedImages(ctx, repository)
	if len(images) <= managedImageRetention {
		return nil
	}
	var failures []string
	for _, image := range images[managedImageRetention:] {
		if output, err := exec.CommandContext(ctx, "docker", "image", "rm", image).CombinedOutput(); err != nil {
			failures = append(failures, image+": "+strings.TrimSpace(string(output)))
		}
	}
	if len(failures) > 0 {
		return errors.New(strings.Join(failures, "; "))
	}
	return nil
}

func (m *MaintenanceManager) StartTrivyDBScheduler() {
	m.startOnce.Do(func() {
		interval := time.Duration(config.Config.SandboxDBUpdateHours) * time.Hour
		if interval < time.Hour {
			interval = 24 * time.Hour
		}
		go func() {
			m.TriggerTrivyDBUpdate()
			ticker := time.NewTicker(interval)
			defer ticker.Stop()
			for {
				select {
				case <-ticker.C:
					m.TriggerTrivyDBUpdate()
				case <-m.stop:
					return
				}
			}
		}()
	})
}

func (m *MaintenanceManager) Stop() { m.stopOnce.Do(func() { close(m.stop) }) }

func (m *MaintenanceManager) TriggerTrivyDBUpdate() bool {
	m.mu.Lock()
	if m.db.Running {
		m.mu.Unlock()
		return false
	}
	m.db.Running = true
	m.db.Error = ""
	m.mu.Unlock()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
		defer cancel()
		err := m.updateTrivyDB(ctx, config.Config.SandboxImage)
		now := time.Now()
		m.mu.Lock()
		m.db.Running, m.db.LastAttempt = false, &now
		if err != nil {
			m.db.Error = err.Error()
		} else {
			m.db.LastSuccess, m.db.Error = &now, ""
		}
		m.mu.Unlock()
		if err != nil {
			m.scheduleTrivyDBRetry()
		}
	}()
	return true
}

func (m *MaintenanceManager) updateTrivyDB(ctx context.Context, image string) error {
	m.dbUpdateMu.Lock()
	defer m.dbUpdateMu.Unlock()
	volume := strings.TrimSpace(config.Config.SandboxTrivyCacheVolume)
	if !regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*$`).MatchString(volume) {
		return errors.New("invalid SANDBOX_TRIVY_CACHE_VOLUME")
	}
	if output, err := exec.CommandContext(ctx, "docker", "volume", "create", volume).CombinedOutput(); err != nil {
		return fmt.Errorf("create Trivy cache volume: %w: %s", err, strings.TrimSpace(string(output)))
	}
	script := `set -eu
umask 022
mkdir -p /tmp/trivy-empty
trivy image --cache-dir /opt/trivy-cache --download-db-only
trivy image --cache-dir /opt/trivy-cache --download-java-db-only
trivy config --cache-dir /opt/trivy-cache /tmp/trivy-empty >/dev/null || true
chmod -R a+rX /opt/trivy-cache`
	cmd := exec.CommandContext(ctx, "docker", "run", "--rm", "--pull=never", "--network", "bridge", "--user", "0:0", "--mount", "type=volume,src="+volume+",dst=/opt/trivy-cache", "--entrypoint", "sh", image, "-ec", script)
	if output, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("Trivy DB update failed: %w: %s", err, tailText(string(output), 8192))
	}
	m.readTrivyMetadata(ctx, image, volume)
	return nil
}

func (m *MaintenanceManager) readTrivyMetadata(ctx context.Context, image, volume string) {
	cmd := exec.CommandContext(ctx, "docker", "run", "--rm", "--pull=never", "--network", "none", "--mount", "type=volume,src="+volume+",dst=/cache,readonly", "--entrypoint", "cat", image, "/cache/db/metadata.json")
	raw, err := cmd.Output()
	if err != nil {
		return
	}
	var metadata struct {
		UpdatedAt    string `json:"UpdatedAt"`
		NextUpdate   string `json:"NextUpdate"`
		DownloadedAt string `json:"DownloadedAt"`
	}
	if json.Unmarshal(raw, &metadata) != nil {
		return
	}
	m.mu.Lock()
	m.db.UpdatedAt, m.db.NextUpdate, m.db.DownloadedAt = metadata.UpdatedAt, metadata.NextUpdate, metadata.DownloadedAt
	if downloadedAt, err := time.Parse(time.RFC3339, metadata.DownloadedAt); err == nil {
		m.db.Stale = time.Since(downloadedAt) > 26*time.Hour
	}
	m.mu.Unlock()
}

func (m *MaintenanceManager) scheduleTrivyDBRetry() {
	go func() {
		timer := time.NewTimer(time.Hour)
		defer timer.Stop()
		select {
		case <-timer.C:
			m.TriggerTrivyDBUpdate()
		case <-m.stop:
		}
	}()
}

func (m *MaintenanceManager) TrivyDBStatus() TrivyDBStatus {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.db
}

func tailText(value string, limit int) string {
	value = strings.TrimSpace(value)
	if len(value) > limit {
		return value[len(value)-limit:]
	}
	return value
}
