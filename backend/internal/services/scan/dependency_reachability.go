package scan

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
)

const (
	dependencyReachabilityReachable   = "reachable"
	dependencyReachabilityImported    = "imported"
	dependencyReachabilityUnreachable = "unreachable"
	dependencyReachabilityDevOnly     = "dev_only"
	dependencyReachabilityUnknown     = "unknown"
)

const dependencyReachabilityVersion = "dependency-reachability-v1"

// Packages that applications load indirectly (database drivers chosen by a
// dialect string, runtime helpers injected by compilers, WSGI/ASGI servers).
// Their absence from import statements is not evidence of non-use.
var runtimeLoadedPackages = map[string]map[string]bool{
	"npm": setOf("pg", "pg-native", "pg-hstore", "mysql", "mysql2", "mariadb", "sqlite3", "better-sqlite3", "tedious", "oracledb",
		"redis", "ioredis", "bufferutil", "utf-8-validate", "encoding", "fsevents", "tslib", "core-js", "regenerator-runtime",
		"@babel/runtime", "@prisma/client", "prisma", "typescript", "ts-node", "next", "nuxt", "react-scripts", "vite", "webpack"),
	"pypi": setOf("psycopg2", "psycopg2-binary", "psycopg", "psycopg-binary", "mysqlclient", "pymysql", "cx-oracle", "oracledb",
		"gunicorn", "uvicorn", "uwsgi", "gevent", "eventlet", "daphne", "whitenoise", "setuptools", "pip", "wheel", "certifi",
		"cryptography", "urllib3", "idna", "charset-normalizer", "chardet", "pyopenssl"),
}

// Distribution name -> importable module, for distributions whose import name
// differs from the package name.
var pythonDistributionModules = map[string]string{
	"pyyaml": "yaml", "pillow": "PIL", "beautifulsoup4": "bs4", "scikit-learn": "sklearn", "python-dateutil": "dateutil",
	"opencv-python": "cv2", "opencv-python-headless": "cv2", "pyjwt": "jwt", "python-jose": "jose", "pycryptodome": "Crypto",
	"pycryptodomex": "Cryptodome", "pycrypto": "Crypto", "attrs": "attr", "protobuf": "google.protobuf", "typing-extensions": "typing_extensions",
	"python-multipart": "multipart", "djangorestframework": "rest_framework", "django-cors-headers": "corsheaders",
	"markupsafe": "markupsafe", "jinja2": "jinja2", "msgpack-python": "msgpack", "python-ldap": "ldap", "pyzmq": "zmq",
}

func setOf(values ...string) map[string]bool {
	result := make(map[string]bool, len(values))
	for _, value := range values {
		result[value] = true
	}
	return result
}

type dependencyDeclaration struct {
	Direct bool   `json:"direct"`
	Dev    bool   `json:"dev"`
	Prod   bool   `json:"prod"`
	File   string `json:"file"`
}

// dependencyReachabilityIndex is built once per scan from manifests and
// first-party imports.
type dependencyReachabilityIndex struct {
	declarations   map[string]map[string]*dependencyDeclaration // ecosystem -> package
	lockDev        map[string]map[string]bool                   // ecosystem -> package -> dev-only per lockfile
	imports        map[string]map[string]string                 // ecosystem -> module -> "file:line"
	references     map[string]string                            // quoted token -> "file:line"
	importEvidence map[string][]string                          // optional bounded evidence, keyed by ecosystem and module
	configEvidence map[string][]string
	incomplete     bool
}

var (
	jsImportPattern      = regexp.MustCompile(`(?:require\s*\(\s*|from\s+|import\s*\(\s*|import\s+)['"]([^'"./][^'"]*)['"]`)
	pythonImportPattern  = regexp.MustCompile(`^\s*(?:from\s+([A-Za-z_][\w.]*)\s+import\b|import\s+([A-Za-z_][\w., ]*))`)
	javaImportPattern    = regexp.MustCompile(`^\s*import\s+(?:static\s+)?([A-Za-z_][\w.]*)`)
	configModulePattern  = regexp.MustCompile(`(?i)^\s*(?:module|plugin|driver|adapter|loader|provider|extends)\s*[:=]\s*([@A-Za-z0-9_][@A-Za-z0-9_./+-]*)\s*(?:#.*)?$`)
	goImportLinePattern  = regexp.MustCompile(`^\s*(?:import\s+)?(?:[A-Za-z_.]+\s+)?"([^"]+)"`)
	quotedTokenPattern   = regexp.MustCompile(`['"]([@A-Za-z0-9_][@A-Za-z0-9_./+-]{1,80})['"]`)
	gradleDepPattern     = regexp.MustCompile(`^\s*(implementation|api|compile|runtimeOnly|compileOnly|testImplementation|testCompile|testRuntimeOnly|androidTestImplementation|testCompileOnly|kapt|annotationProcessor)\s*\(?\s*['"]([^:'"]+):([^:'"]+)`)
	requirementPattern   = regexp.MustCompile(`^\s*([A-Za-z0-9][A-Za-z0-9._-]*)`)
	pomDependencyPattern = regexp.MustCompile(`(?s)<dependency>(.*?)</dependency>`)
	pomGroupPattern      = regexp.MustCompile(`<groupId>\s*([^<]+?)\s*</groupId>`)
	pomArtifactPattern   = regexp.MustCompile(`<artifactId>\s*([^<]+?)\s*</artifactId>`)
	pomScopePattern      = regexp.MustCompile(`<scope>\s*([^<]+?)\s*</scope>`)
)

func buildDependencyReachabilityIndex(rootPath string, files []string) *dependencyReachabilityIndex {
	return indexDependencyFiles(rootPath, files, false)
}

func indexDependencyFiles(rootPath string, files []string, inventory bool) *dependencyReachabilityIndex {
	index := &dependencyReachabilityIndex{
		declarations: map[string]map[string]*dependencyDeclaration{},
		lockDev:      map[string]map[string]bool{},
		imports:      map[string]map[string]string{},
		references:   map[string]string{},
	}
	if inventory {
		index.importEvidence = make(map[string][]string)
		index.configEvidence = make(map[string][]string)
	}
	for _, file := range files {
		rel := relativeDisplayPath(rootPath, file)
		base := strings.ToLower(filepath.Base(file))
		switch {
		case base == "package.json":
			index.readPackageJSON(file, rel)
		case base == "package-lock.json" || base == "npm-shrinkwrap.json":
			index.readPackageLock(file)
		case base == "pom.xml":
			index.readPOM(file, rel)
		case base == "build.gradle" || base == "build.gradle.kts":
			index.readGradle(file, rel)
		case base == "composer.json":
			index.readComposer(file, rel)
		case strings.HasSuffix(base, ".txt") && strings.Contains(base, "requirements"):
			index.readRequirements(file, rel, pythonRequirementsDev(rel))
		case base == "go.mod":
			index.readGoMod(file, rel)
		}
		// Manifests declare packages; a declaration is not a use.
		if ai.IsNonProductionPath(rel) || dependencyDeclarationFile(base) {
			continue
		}
		index.readImports(file, rel)
	}
	return index
}

func dependencyDeclarationFile(base string) bool {
	if isDependencyManifest(base) {
		return true
	}
	switch base {
	case "composer.json", "pipfile", "pyproject.toml", "setup.py", "setup.cfg", "build.gradle.kts", "npm-shrinkwrap.json", "gradle.lockfile":
		return true
	}
	return strings.Contains(base, "requirements") && strings.HasSuffix(base, ".txt")
}

func pythonRequirementsDev(rel string) bool {
	lower := strings.ToLower(rel)
	return strings.Contains(lower, "dev") || strings.Contains(lower, "test") || strings.Contains(lower, "lint") || strings.Contains(lower, "doc")
}

func (x *dependencyReachabilityIndex) declare(ecosystem, name, file string, dev bool) {
	name = normalizeDependencyName(ecosystem, name)
	if name == "" {
		return
	}
	if x.declarations[ecosystem] == nil {
		x.declarations[ecosystem] = map[string]*dependencyDeclaration{}
	}
	decl := x.declarations[ecosystem][name]
	if decl == nil {
		decl = &dependencyDeclaration{Direct: true, File: file}
		x.declarations[ecosystem][name] = decl
	}
	if dev {
		decl.Dev = true
	} else {
		decl.Prod = true
	}
}

func normalizeDependencyName(ecosystem, name string) string {
	name = strings.TrimSpace(name)
	switch ecosystem {
	case "pypi":
		return strings.ReplaceAll(strings.ReplaceAll(strings.ToLower(name), "_", "-"), ".", "-")
	case "npm", "composer":
		return strings.ToLower(name)
	}
	return name
}

func readSmallFile(file string, limit int64) ([]byte, bool) {
	info, err := os.Stat(file)
	if err != nil || info.IsDir() || info.Size() > limit {
		return nil, false
	}
	raw, err := os.ReadFile(file)
	return raw, err == nil
}

func (x *dependencyReachabilityIndex) readPackageJSON(file, rel string) {
	raw, ok := readSmallFile(file, 4<<20)
	if !ok {
		return
	}
	var manifest struct {
		Dependencies         map[string]string `json:"dependencies"`
		DevDependencies      map[string]string `json:"devDependencies"`
		OptionalDependencies map[string]string `json:"optionalDependencies"`
		PeerDependencies     map[string]string `json:"peerDependencies"`
	}
	if json.Unmarshal(raw, &manifest) != nil {
		return
	}
	for name := range manifest.Dependencies {
		x.declare("npm", name, rel, false)
	}
	for name := range manifest.OptionalDependencies {
		x.declare("npm", name, rel, false)
	}
	for name := range manifest.PeerDependencies {
		x.declare("npm", name, rel, false)
	}
	for name := range manifest.DevDependencies {
		x.declare("npm", name, rel, true)
	}
}

// npm computes the transitive dev flag itself; trust it for the whole tree.
func (x *dependencyReachabilityIndex) readPackageLock(file string) {
	raw, ok := readSmallFile(file, 64<<20)
	if !ok {
		return
	}
	var lock struct {
		Packages map[string]struct {
			Dev bool `json:"dev"`
		} `json:"packages"`
	}
	if json.Unmarshal(raw, &lock) != nil {
		return
	}
	if x.lockDev["npm"] == nil {
		x.lockDev["npm"] = map[string]bool{}
	}
	for key, entry := range lock.Packages {
		idx := strings.LastIndex(key, "node_modules/")
		if idx < 0 {
			continue
		}
		name := strings.ToLower(key[idx+len("node_modules/"):])
		previous, seen := x.lockDev["npm"][name]
		// Dev-only only when every installed copy is dev.
		x.lockDev["npm"][name] = entry.Dev && (!seen || previous)
	}
}

func (x *dependencyReachabilityIndex) readPOM(file, rel string) {
	raw, ok := readSmallFile(file, 4<<20)
	if !ok {
		return
	}
	if x.importEvidence != nil {
		for _, d := range directPOMDependencies(raw) {
			x.declare("maven", d.Group+":"+d.Artifact, rel, d.Scope == "test")
		}
		return
	}
	tag := func(body string, pattern *regexp.Regexp) string {
		if match := pattern.FindStringSubmatch(body); len(match) > 1 {
			return strings.TrimSpace(match[1])
		}
		return ""
	}
	for _, match := range pomDependencyPattern.FindAllStringSubmatch(string(raw), -1) {
		group, artifact := tag(match[1], pomGroupPattern), tag(match[1], pomArtifactPattern)
		if group == "" || artifact == "" {
			continue
		}
		scope := strings.ToLower(tag(match[1], pomScopePattern))
		x.declare("maven", group+":"+artifact, rel, scope == "test")
	}
}

func (x *dependencyReachabilityIndex) readGradle(file, rel string) {
	handle, err := os.Open(file)
	if err != nil {
		return
	}
	defer handle.Close()
	scanner := bufio.NewScanner(handle)
	scanner.Buffer(make([]byte, 64<<10), 1<<20)
	for scanner.Scan() {
		match := gradleDepPattern.FindStringSubmatch(scanner.Text())
		if len(match) < 4 {
			continue
		}
		configuration := strings.ToLower(match[1])
		dev := strings.HasPrefix(configuration, "test") || strings.HasPrefix(configuration, "androidtest")
		if configuration == "compileonly" || configuration == "kapt" || configuration == "annotationprocessor" {
			continue
		}
		x.declare("maven", match[2]+":"+match[3], rel, dev)
	}
}

func (x *dependencyReachabilityIndex) readComposer(file, rel string) {
	raw, ok := readSmallFile(file, 4<<20)
	if !ok {
		return
	}
	var manifest struct {
		Require    map[string]string `json:"require"`
		RequireDev map[string]string `json:"require-dev"`
	}
	if json.Unmarshal(raw, &manifest) != nil {
		return
	}
	for name := range manifest.Require {
		x.declare("composer", name, rel, false)
	}
	for name := range manifest.RequireDev {
		x.declare("composer", name, rel, true)
	}
}

func (x *dependencyReachabilityIndex) readRequirements(file, rel string, dev bool) {
	handle, err := os.Open(file)
	if err != nil {
		return
	}
	defer handle.Close()
	scanner := bufio.NewScanner(handle)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "-") {
			continue
		}
		if match := requirementPattern.FindStringSubmatch(line); len(match) > 1 {
			x.declare("pypi", match[1], rel, dev)
		}
	}
}

func (x *dependencyReachabilityIndex) readGoMod(file, rel string) {
	handle, err := os.Open(file)
	if err != nil {
		return
	}
	defer handle.Close()
	scanner := bufio.NewScanner(handle)
	inRequire := false
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		switch {
		case strings.HasPrefix(line, "require ("):
			inRequire = true
			continue
		case inRequire && line == ")":
			inRequire = false
			continue
		}
		if strings.HasPrefix(line, "require ") {
			line = strings.TrimSpace(strings.TrimPrefix(line, "require "))
		} else if !inRequire {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && !strings.Contains(line, "// indirect") {
			x.declare("go", fields[0], rel, false)
		}
	}
}

func (x *dependencyReachabilityIndex) recordImport(ecosystem, module, location string) {
	if module == "" {
		return
	}
	if x.imports[ecosystem] == nil {
		x.imports[ecosystem] = map[string]string{}
	}
	if _, exists := x.imports[ecosystem][module]; !exists {
		x.imports[ecosystem][module] = location
	}
	recordDependencyEvidence(x.importEvidence, ecosystem+"\x00"+module, location)
}

func recordDependencyEvidence(evidence map[string][]string, key, location string) {
	if evidence == nil || len(evidence[key]) >= 5 {
		return
	}
	file, _, _ := strings.Cut(location, ":")
	for _, prev := range evidence[key] {
		if strings.HasPrefix(prev, file+":") {
			return
		}
	}
	evidence[key] = append(evidence[key], location)
}

func (x *dependencyReachabilityIndex) readImports(file, rel string) {
	language := securityModelLanguage(file)
	ext := strings.ToLower(filepath.Ext(file))
	configLike := ext == ".json" || ext == ".yml" || ext == ".yaml" || ext == ".toml" || ext == ".ini" || ext == ".cfg" || ext == ".properties" || ext == ".xml"
	if language == "" && !configLike {
		return
	}
	raw, reason := readAuditableSource(file)
	if reason != "" || len(raw) > 2<<20 {
		x.incomplete = true
		return
	}
	inGoImport := false
	code := string(raw)
	if x.importEvidence != nil && (language == "java" || language == "kotlin") {
		code = sinkCodeMask(code)
	}
	for number, line := range strings.Split(code, "\n") {
		location := rel + ":" + strconv.Itoa(number+1)
		if x.importEvidence != nil {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "/*") || strings.HasPrefix(trimmed, "*") || strings.HasPrefix(trimmed, "<!--") {
				continue
			}
			if configLike {
				x.recordMavenConfig(line, location)
				if m := configModulePattern.FindStringSubmatch(line); m != nil {
					recordDependencyEvidence(x.configEvidence, strings.ToLower(m[1]), location)
				}
			}
		}
		for _, match := range quotedTokenPattern.FindAllStringSubmatch(line, -1) {
			token := strings.ToLower(match[1])
			if _, exists := x.references[token]; !exists {
				x.references[token] = location
			}
			if configLike {
				recordDependencyEvidence(x.configEvidence, token, location)
			}
		}
		switch language {
		case "javascript":
			for _, match := range jsImportPattern.FindAllStringSubmatch(line, -1) {
				x.recordImport("npm", npmPackageFromSpecifier(match[1]), location)
			}
		case "python":
			if match := pythonImportPattern.FindStringSubmatch(line); match != nil {
				modules := match[1]
				if modules == "" {
					modules = match[2]
				}
				for _, module := range strings.Split(modules, ",") {
					fields := strings.Fields(module)
					if len(fields) == 0 {
						continue
					}
					module = fields[0]
					x.recordImport("pypi", module, location)
					if top := strings.SplitN(module, ".", 2)[0]; top != module {
						x.recordImport("pypi", top, location)
					}
				}
			}
		case "java", "kotlin":
			if match := javaImportPattern.FindStringSubmatch(line); match != nil {
				x.recordImport("maven", match[1], location)
			}
		case "go":
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "import (") {
				inGoImport = true
				continue
			}
			if inGoImport && trimmed == ")" {
				inGoImport = false
				continue
			}
			if inGoImport || strings.HasPrefix(trimmed, "import ") {
				if match := goImportLinePattern.FindStringSubmatch(trimmed); match != nil {
					x.recordImport("go", match[1], location)
				}
			}
		}
	}
}

func npmPackageFromSpecifier(specifier string) string {
	specifier = strings.TrimPrefix(strings.TrimSpace(specifier), "node:")
	parts := strings.Split(specifier, "/")
	if strings.HasPrefix(specifier, "@") && len(parts) >= 2 {
		return strings.ToLower(parts[0] + "/" + parts[1])
	}
	return strings.ToLower(parts[0])
}

func dependencyEcosystem(finding models.Finding) string {
	base := strings.ToLower(filepath.Base(finding.FilePath))
	switch {
	case base == "package.json" || base == "package-lock.json" || base == "yarn.lock" || base == "pnpm-lock.yaml" || base == "npm-shrinkwrap.json" || base == "bun.lock" || base == "bun.lockb":
		return "npm"
	case base == "pom.xml" || strings.HasPrefix(base, "build.gradle") || base == "gradle.lockfile":
		return "maven"
	case strings.Contains(base, "requirements") || base == "pipfile" || base == "pipfile.lock" || base == "poetry.lock" || base == "pyproject.toml" || base == "setup.py":
		return "pypi"
	case base == "go.mod" || base == "go.sum":
		return "go"
	case base == "composer.json" || base == "composer.lock":
		return "composer"
	}
	switch strings.ToLower(strings.TrimSpace(finding.Scanner)) {
	case "npm-audit":
		return "npm"
	case "pip-audit", "safety":
		return "pypi"
	case "govulncheck":
		return "go"
	}
	return ""
}

type dependencyReachabilityResult struct {
	Status   string                 `json:"status"`
	Reason   string                 `json:"reason"`
	Package  string                 `json:"package"`
	Ecosyst  string                 `json:"ecosystem"`
	Evidence string                 `json:"evidence,omitempty"`
	Decl     *dependencyDeclaration `json:"declaration,omitempty"`
	Version  string                 `json:"version"`
}

// classify decides reachability conservatively: "unreachable" requires a
// direct, production-declared dependency with neither an import nor a quoted
// reference anywhere in first-party code/config, and is never claimed for
// ecosystems where frameworks load libraries reflectively (Maven) or for
// transitive dependencies.
func (x *dependencyReachabilityIndex) classify(finding models.Finding) dependencyReachabilityResult {
	ecosystem := dependencyEcosystem(finding)
	pkg := dependencyPackageName(finding)
	result := dependencyReachabilityResult{Status: dependencyReachabilityUnknown, Package: pkg, Ecosyst: ecosystem, Version: dependencyReachabilityVersion}
	if pkg == "" || ecosystem == "" {
		result.Reason = "缺少包名或生态信息，无法判定可达性"
		return result
	}
	if strings.EqualFold(strings.TrimSpace(finding.Scanner), "govulncheck") {
		result.Status, result.Reason = dependencyReachabilityReachable, "govulncheck 基于调用图报告：存在到受影响符号的调用路径"
		return result
	}
	name := normalizeDependencyName(ecosystem, pkg)
	decl := x.declarations[ecosystem][name]
	result.Decl = decl
	if dev, ok := x.lockDev[ecosystem][name]; ok && dev {
		result.Status, result.Reason = dependencyReachabilityDevOnly, "锁文件标记该包仅属于开发依赖树（dev: true），不随生产构建发布"
		return result
	}
	if decl != nil && decl.Dev && !decl.Prod {
		result.Status, result.Reason = dependencyReachabilityDevOnly, "仅在开发/测试依赖中声明（"+decl.File+"），不随生产构建发布"
		return result
	}
	if location, imported := x.importLocation(ecosystem, name); imported {
		result.Status, result.Reason, result.Evidence = dependencyReachabilityImported, "业务代码导入了该依赖", location
		return result
	}
	if decl == nil || !decl.Direct {
		result.Reason = "传递依赖：可能经由其他直接依赖在运行时调用，导入检查不适用"
		return result
	}
	if ecosystem == "maven" || ecosystem == "composer" {
		result.Reason = "该生态的框架常通过反射/自动装配加载库，未发现导入不能视为不可达"
		return result
	}
	if runtimeLoadedPackages[ecosystem][name] {
		result.Reason = "该包通常由框架、驱动方言或编译产物间接加载"
		return result
	}
	for _, token := range dependencyReferenceTokens(ecosystem, name) {
		if location, ok := x.references[strings.ToLower(token)]; ok {
			result.Reason, result.Evidence = "业务代码/配置以字符串形式引用该依赖（可能动态加载）", location
			return result
		}
	}
	result.Status = dependencyReachabilityUnreachable
	result.Reason = "直接依赖已声明，但业务代码与配置中均未导入或引用；漏洞代码不在生产调用路径上（降为组件风险，仍建议升级）"
	return result
}

func (x *dependencyReachabilityIndex) importLocation(ecosystem, name string) (string, bool) {
	imports := x.imports[ecosystem]
	if len(imports) == 0 {
		return "", false
	}
	switch ecosystem {
	case "npm":
		location, ok := imports[name]
		return location, ok
	case "pypi":
		module := pythonDistributionModules[name]
		if module == "" {
			module = strings.ReplaceAll(name, "-", "_")
		}
		if location, ok := imports[module]; ok {
			return location, true
		}
		location, ok := imports[strings.SplitN(module, ".", 2)[0]]
		return location, ok
	case "go":
		for module, location := range imports {
			if module == name || strings.HasPrefix(module, name+"/") {
				return location, true
			}
		}
	case "maven":
		group := strings.SplitN(name, ":", 2)[0]
		for module, location := range imports {
			if strings.HasPrefix(module, group+".") || module == group {
				return location, true
			}
		}
	}
	return "", false
}

func dependencyReferenceTokens(ecosystem, name string) []string {
	tokens := []string{name}
	if ecosystem == "pypi" {
		tokens = append(tokens, strings.ReplaceAll(name, "-", "_"))
		if module := pythonDistributionModules[name]; module != "" {
			tokens = append(tokens, module)
		}
	}
	return tokens
}

var validDependencyPackagePrefixPattern = regexp.MustCompile(`^(?:@[A-Za-z0-9._-]+/[A-Za-z0-9._-]+|[A-Za-z0-9][A-Za-z0-9._:/-]*)$`)

func extractDependencyPackageFromTitle(title, scanner string) string {
	idx := strings.Index(title, "：")
	if idx <= 0 {
		return ""
	}
	candidate := strings.TrimSpace(title[:idx])
	if candidate == "" {
		return ""
	}
	switch strings.ToLower(candidate) {
	case "第三方依赖", "未知组件", "trivy", "osv-scanner", "npm-audit", "pip-audit", "govulncheck", "safety", "external_tool":
		return ""
	}
	if scanner != "" && strings.EqualFold(candidate, strings.TrimSpace(scanner)) {
		return ""
	}
	if !validDependencyPackagePrefixPattern.MatchString(candidate) {
		return ""
	}
	return candidate
}

func dependencyPackageName(finding models.Finding) string {
	var evidence toolFindingEvidence
	parsed := json.Unmarshal([]byte(finding.EvidenceJSON), &evidence) == nil
	if parsed && strings.TrimSpace(evidence.PackageName) != "" {
		return strings.TrimSpace(evidence.PackageName)
	}
	if ToolFindingTypeFromEvidence(finding.EvidenceJSON) != "dependency" {
		return ""
	}
	scanner := firstNonEmpty(evidence.Tool, finding.Scanner)
	if parsed && evidence.Original != nil {
		if pkg := extractDependencyPackageFromTitle(evidence.Original.Title, scanner); pkg != "" {
			return pkg
		}
	}
	return extractDependencyPackageFromTitle(finding.Title, scanner)
}

// applyDependencyReachability annotates deterministic dependency advisories.
// Unreachable and dev-only advisories become informational component risks:
// still listed, but excluded from vulnerability totals.
func applyDependencyReachability(rootPath string, files []string, findings []models.Finding) ([]models.Finding, map[string]int) {
	counts := map[string]int{}
	var index *dependencyReachabilityIndex
	for i := range findings {
		if ToolFindingTypeFromEvidence(findings[i].EvidenceJSON) != "dependency" {
			continue
		}
		metadata := findingMetadataObject(findings[i].FindingMetadata)
		if section, ok := metadata["dependency_reachability"].(map[string]interface{}); ok && section["version"] == dependencyReachabilityVersion {
			continue
		}
		if index == nil {
			index = buildDependencyReachabilityIndex(rootPath, files)
		}
		result := index.classify(findings[i])
		counts[result.Status]++
		raw, _ := json.Marshal(result)
		var section map[string]interface{}
		_ = json.Unmarshal(raw, &section)
		metadata["dependency_reachability"] = section
		findings[i].FindingMetadata = marshalFindingObject(metadata)
		if result.Status == dependencyReachabilityUnreachable || result.Status == dependencyReachabilityDevOnly {
			findings[i].Tags = marshalFindingList(appendUniqueFindingString(parseFindingStringList(findings[i].Tags), "component_risk"))
			findings[i].VerificationReason = appendTextBlock(findings[i].VerificationReason, "可达性分析："+result.Reason)
		}
	}
	return findings, counts
}

func findingsNeedDependencyReachability(findings []models.Finding) bool {
	for _, finding := range findings {
		if ToolFindingTypeFromEvidence(finding.EvidenceJSON) != "dependency" {
			continue
		}
		section, ok := findingMetadataObject(finding.FindingMetadata)["dependency_reachability"].(map[string]interface{})
		if !ok || section["version"] != dependencyReachabilityVersion {
			return true
		}
	}
	return false
}
