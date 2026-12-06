package scan

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
)

// The business-logic pass is deliberately deterministic. It creates hypotheses
// from source facts and lets Analyzer/Confirmer decide the verdict. This keeps
// repeated scans stable without treating a missing nearby check as proof.
type businessSemanticGraph struct {
	Version            string                    `json:"version"`
	Mode               string                    `json:"mode"`
	SourceFingerprint  string                    `json:"source_fingerprint"`
	Files              int                       `json:"files"`
	EligibleFiles      int                       `json:"eligible_files"`
	SkippedFiles       int                       `json:"skipped_files"`
	CoverageComplete   bool                      `json:"coverage_complete"`
	CoveragePercent    float64                   `json:"coverage_percent"`
	SourceShards       int                       `json:"source_shards"`
	ProcessedBytes     int64                     `json:"processed_bytes"`
	ModuleCoverage     []logicModuleCoverage     `json:"module_coverage,omitempty"`
	SkipReasons        map[string]int            `json:"skip_reasons,omitempty"`
	Functions          int                       `json:"functions"`
	Endpoints          int                       `json:"endpoints"`
	Hypotheses         []businessLogicHypothesis `json:"hypotheses"`
	Invariants         []string                  `json:"project_invariants,omitempty"`
	ConfigurationFacts []logicEvidenceRef        `json:"configuration_facts,omitempty"`
}

type logicSourceSnapshot struct {
	path    string
	content string
}

type logicModuleCoverage struct {
	Module          string  `json:"module"`
	EligibleFiles   int     `json:"eligible_files"`
	ProcessedFiles  int     `json:"processed_files"`
	SkippedFiles    int     `json:"skipped_files"`
	CoveragePercent float64 `json:"coverage_percent"`
}

type logicSourceInventoryEntry struct {
	path   string
	rel    string
	module string
}

type logicSourceCoverage struct {
	EligibleFiles  int
	ProcessedFiles int
	ProcessedBytes int64
	SourceShards   int
	SkipReasons    map[string]int
	Modules        map[string]*logicModuleCoverage
}

type logicLine struct {
	number int
	text   string
}

type logicFunction struct {
	filePath   string
	name       string
	startLine  int
	endLine    int
	lines      []logicLine
	entry      *logicLine
	subject    *logicLine
	guard      *logicLine
	stateCheck *logicLine
	commit     *logicLine
	endpoint   bool
	calls      []logicCall
}

type logicCall struct {
	name      string
	qualifier string
	line      logicLine
}

type logicEvidenceRef struct {
	Role     string `json:"role"`
	Name     string `json:"name"`
	FilePath string `json:"file_path"`
	Line     int    `json:"line"`
	Evidence string `json:"evidence"`
}

type businessLogicHypothesis struct {
	Kind           string             `json:"kind"`
	Title          string             `json:"title"`
	CWE            string             `json:"cwe"`
	Severity       string             `json:"severity"`
	FilePath       string             `json:"file_path"`
	Line           int                `json:"line"`
	Function       string             `json:"function"`
	Invariant      string             `json:"required_invariant"`
	MissingControl string             `json:"missing_or_unproven_control"`
	Evidence       []logicEvidenceRef `json:"evidence"`
	Counterexample string             `json:"counterexample_to_check,omitempty"`
	Confidence     float64            `json:"confidence"`
}

type logicDiscoveryCacheEntry struct {
	created time.Time
	graph   businessSemanticGraph
	funcs   []logicFunction
}

var logicDiscoveryCache = struct {
	sync.Mutex
	entries map[string]logicDiscoveryCacheEntry
}{entries: make(map[string]logicDiscoveryCacheEntry)}

var (
	logicFunctionDeclaration = regexp.MustCompile(`(?i)^\s*(?:func\s+(?:\([^)]*\)\s*)?[A-Za-z_$][\w$]*\s*\(|def\s+[A-Za-z_$][\w$]*\s*\(|(?:(?:public|protected|private|internal|static|final|synchronized|async|export|virtual|override|open|suspend|abstract)\s+)+[\w<>,.?\[\]:&$*]+\s+[A-Za-z_$][\w$]*\s*\(|(?:void|int|long|boolean|bool|string|float|double|char|byte|short|auto)\s+[A-Za-z_$][\w$]*\s*\(|(?:export\s+(?:default\s+)?)?(?:async\s+)?function(?:\s+[A-Za-z_$][\w$]*)?\s*\(|(?:export\s+(?:default\s+)?)?(?:const|let|var)\s+[A-Za-z_$][\w$]*(?:\s*:[^=]+)?\s*=\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)(?:\s*:[^=]+)?\s*=>|(?:module\.exports|exports\.[A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>|export\s+default\s+(?:async\s*)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>|(?:router|app|r|group|engine)\.(?:get|post|put|patch|delete|handle|use)\s*\(|(?:router|app|r|group|engine)\.route\s*\([^)]*\)\.(?:get|post|put|patch|delete)\s*\(|Route::(?:get|post|put|patch|delete|any|match|rule|resource|apiresource|resources|apiresources)\s*\()`)
	logicRoutePattern        = regexp.MustCompile(`(?i)@(Get|Post|Put|Patch|Delete|Request)Mapping\b|@(GET|POST|PUT|PATCH|DELETE)\b|\b(?:router|app|r|group|engine)\.(?:get|post|put|patch|delete|handle)\s*\(|\b(?:router|app|r|group|engine)\.route\s*\([^)]*\)\.(?:get|post|put|patch|delete)\s*\(|\bRoute::(?:get|post|put|patch|delete|any|match|rule|resource|apiresource|resources|apiresources)\s*\(|HandleFunc\s*\(|Methods\s*\(`)
	logicExternalInput       = regexp.MustCompile(`(?i)@(RequestBody|RequestParam|PathVariable)\b|\b(?:req|request|ctx|context|c)\.(?:body|query|params|param|form|json|bind|shouldbind|getparameter|getquery|getform)|\b(?:ShouldBindJSON|BindJSON|FormValue|QueryParam|PathParam)\s*\(|\b(?:request\.args|request\.form|request\.json|req\.body|req\.query|req\.params)\b|\$request\s*->\s*(?:input|get|post|query|route|all)\s*\(|\brequest\s*\(\s*(?:\)|["'])|\brequest\s*\(\s*\)\s*->`)
	// IDOR requires an externally controlled object identifier, not merely any
	// request parameter. Keeping this cue case-sensitive avoids treating words
	// such as "required" as an identifier because they happen to end in "id".
	logicObjectIdentifierCue = regexp.MustCompile(`\b(?:id|ID|uuid|UUID|pk|objectId|resourceId|recordId|orderId|userId|tenantId|productId|accountId|addressId|menuId|roleId|itemId|[A-Za-z][A-Za-z0-9_]*(?:Id|ID)|[a-z][a-z0-9_]*_id)\b|["'](?:id|uuid|pk|object_id|resource_id|record_id|order_id|user_id|tenant_id|product_id)["']`)
	logicSubjectPattern      = regexp.MustCompile(`(?i)\b(currentUser|current_user|principal|authentication|securityContext|claims|sessionUser|loginUser|userContext|subjectId|currentTenant|tenantContext)\b`)
	logicAuthorizationGuard  = regexp.MustCompile(`(?i)@PreAuthorize\b|@RolesAllowed\b|@Secured\b|\b(?:hasRole|hasAuthority|hasPermission|authorize|authorise|checkPermission|checkAccess|canAccess|requireRole|requirePermission|enforcePolicy|dataScope)\s*\(|\b(?:ownerId|owner_id|tenantId|tenant_id|userId|user_id)\b\s*(?:==|===|!=|!==|\.equals\s*\()`)
	logicOwnershipFilter     = regexp.MustCompile(`(?i)\b(?:ownerId|owner_id|tenantId|tenant_id|createdBy|created_by|userId|user_id)\b.*(?:where|eq\s*\(|==|===|\.equals\s*\()|(?:where|eq\s*\().*\b(?:ownerId|owner_id|tenantId|tenant_id|userId|user_id)\b`)
	logicObjectOperation     = regexp.MustCompile(`(?i)\b(?:selectById|selectByPrimaryKey|getById|getOne|findById|findOne|findUnique|findFirst|loadById|queryById|deleteById|deleteByPrimaryKey|updateById|updateByPrimaryKey|updateByPrimaryKeySelective|removeById|findOneAndUpdate|findOneAndDelete)\s*\(|\bwhere\s*\([^\n]*(?:\bid\b|_id)|\bWHERE\b[^\n]*(?:\bid\b|_id)\s*=`)
	logicMutationPattern     = regexp.MustCompile(`(?i)\b(?:save|insert|create|update|delete|remove|grant|revoke|approve|reject|refund|withdraw|transfer|pay|cancel|ship|redeem|consume|activate|disable|reset)\w*\s*\(|\.(?:save|insert|create|update|delete|remove)\s*\(|\b(?:INSERT\s+INTO|UPDATE\s+[\w.]+\s+SET|DELETE\s+FROM)\b`)
	logicCommitPattern       = regexp.MustCompile(`(?i)\b(?:save|insert|create|update|delete|remove|flush|commit|executeUpdate|updateById|deleteById)\w*\s*\(|\b(?:INSERT\s+INTO|UPDATE\s+[\w.]+\s+SET|DELETE\s+FROM)\b`)
	logicProtectedField      = regexp.MustCompile(`(?i)\b(price|amount|total|balance|credit|discount|role|roles|permission|permissions|status|state|ownerId|owner_id|tenantId|tenant_id|isAdmin|is_admin|approved|paid)\b`)
	logicBulkBinding         = regexp.MustCompile(`(?i)\b(?:ShouldBindJSON|BindJSON|Decode|bodyParser)\s*\([^\n]*&?\w+\)|@RequestBody\b|\b(?:BeanUtils\.copyProperties|Object\.assign|\.update|\.assign)\s*\([^\n]*(?:req\.body|request\.body|request\.json|payload|input|params)|\$\w+\s*=\s*request\s*\(\s*["'][^"']+["']\s*\)`)
	logicPHPBulkPersist      = regexp.MustCompile(`(?i)(?:->|::)(?:create|insert|update)\s*\(\s*\$\w+\s*\)`)
	// Do not use the generic word "request" as an allowlist signal: in PHP it
	// usually denotes the request() input helper, which is the opposite of a
	// field-binding defense. Concrete DTO/Command and explicit field-selection
	// APIs remain counterexamples for Analyzer to verify.
	logicAllowlistDefense = regexp.MustCompile(`(?i)\b(?:DTO|Command|allowlist|whitelist|allowedFields|pick\s*\(|only\s*\(|exclude|ignoreProperties|setAllowedFields|validateFields)\b|(?-i:\b[A-Z][A-Za-z0-9_$]*Request\b)`)
	logicStatusEffect     = regexp.MustCompile(`(?i)\b(?:setStatus|setState|status\s*=|state\s*=|status:|state:)\s*[^\n]*(?:approved|paid|refunded|completed|shipped|cancelled|canceled|activated|disabled|success|done)`)
	logicStateCheck       = regexp.MustCompile(`(?i)\b(?:currentStatus|oldStatus|previousStatus|status|state)\b\s*(?:==|===|!=|!==|\.equals\s*\(|in\s*\[)|\b(?:canTransition|validTransition|transitionAllowed|compareAndSet)\s*\(`)
	logicReplayAction     = regexp.MustCompile(`(?i)\b(?:redeem|coupon|refund|payment|pay|withdraw|transfer|resetPassword|verifyToken|consumeToken|claim|award|settle)\b`)
	logicReplayDefense    = regexp.MustCompile(`(?i)\b(?:idempot|nonce|dedup|alreadyProcessed|processedAt|usedAt|consumeOnce|requestId|operationId|unique\s+(?:index|constraint)|on\s+conflict|setnx)\b`)
	logicMoneyInput       = regexp.MustCompile(`(?i)(?:req|request|ctx|c|input|payload|body|params)[^\n]{0,50}\b(?:price|amount|total|discount|fee|balance)\b|\b(?:price|amount|total|discount|fee)\b\s*[:=]\s*(?:req|request|ctx|c|input|payload|body|params)`)
	logicMoneyDefense     = regexp.MustCompile(`(?i)\b(?:calculate|recalculate|compute|quote|pricing|priceService|catalog|productPrice|serverAmount|expectedAmount|BigDecimal\.valueOf)\w*\s*\(|\b(?:product|sku|catalog|price)\w*Repository\b`)
	logicRaceDomain       = regexp.MustCompile(`(?i)\b(?:stock|inventory|balance|quota|coupon|limit|remaining|available|credit|points|seats|capacity)\b`)
	logicReadPattern      = regexp.MustCompile(`(?i)\b(?:select|get|find|load|query|count|exists|read)\w*\s*\(`)
	logicCheckPattern     = regexp.MustCompile(`(?i)\bif\s*\(|\bif\s+|\brequire\s*\(|\bassert\s*\(`)
	logicAtomicDefense    = regexp.MustCompile(`(?i)@Transactional\b|\b(?:transaction|beginTransaction|for\s+update|pessimistic|optimistic|compareAndSet|atomic|synchronized|mutex|lock\s*\(|version\b|rowVersion|selectForUpdate)\b`)
	logicAdminAction      = regexp.MustCompile(`(?i)\b(?:admin|grant|revoke|approve|role|permission|disable|enable|exportAll|deleteAll|refund|settle|audit)\b`)
	// Reading into a local `Role role` (or comparing role == ...) does not
	// modify a principal. Require a setter or an actual object-field write.
	logicRoleAssignment          = regexp.MustCompile(`(?i)\b(?:setRoles?|setPermissions?|setIsAdmin)\s*\(|(?:\.|->)\s*(?:role|roles|permission|permissions|isAdmin|is_admin)\s*=\s*[^=]|\[\s*["'](?:role|roles|permission|permissions|isAdmin|is_admin)["']\s*\]\s*=\s*[^=]`)
	logicCallPattern             = regexp.MustCompile(`\b(?:(\w+)\s*\.)?([A-Za-z_$][\w$]{2,})\s*\(`)
	logicPaymentAction           = regexp.MustCompile(`(?i)\b(?:paySuccess|paymentSuccess|paymentNotify|payNotify|notifyPay|markPaid|confirmPayment)\b`)
	logicGenericCallback         = regexp.MustCompile(`(?i)\bcallback\b`)
	logicPaymentSubject          = regexp.MustCompile(`(?i)\b(?:payment|tradeNo|out_trade_no|transaction_id|paidAmount|payStatus|paymentStatus|alipay|wechatpay|wxpay)\b`)
	logicPaymentDefense          = regexp.MustCompile(`(?i)\b(?:verifySignature|checkSignature|signatureValid|rsaCheck|verifyNotify|appId|sellerId|merchantId|tradeNo|transactionId|total_amount|paidAmount)\b`)
	logicRecoveryAction          = regexp.MustCompile(`(?i)\b(?:getAuthCode|sendAuthCode|verifyCode|resetPassword|updatePassword|updatePwd|forgotPassword|authCode|verificationCode|recoveryCodes|recovery_codes|backupCodes|backup_codes|two_factor_recovery_codes)\b`)
	logicRecoveryDefense         = regexp.MustCompile(`(?i)\b(?:consume|delete|del|invalidate|oneTime|usedAt|secureRandom|rateLimit|attempt|oldPassword|currentUser|principal)\b`)
	logicSensitiveReturn         = regexp.MustCompile(`(?i)\breturn\b[^\n]*(?:authCode|verifyCode|verificationCode|resetToken|captcha|recoveryCodes|recovery_codes|backupCodes|backup_codes|two_factor_recovery_codes)|(?:success|ok|data)\s*\([^\n]*(?:authCode|verifyCode|verificationCode|resetToken|captcha|recoveryCodes|recovery_codes|backupCodes|backup_codes|two_factor_recovery_codes)`)
	logicRecoverySecret          = regexp.MustCompile(`(?i)\b(?:recoveryCodes|recovery_codes|backupCodes|backup_codes|two_factor_recovery_codes)\b`)
	logicRequestAuthContext      = regexp.MustCompile(`(?i)\$(?:guard|role|tenant)\s*=\s*(?:request\s*\(\s*\)|\$request)\s*(?:->|\.)`)
	logicDynamicAuthSelection    = regexp.MustCompile(`(?i)\bguard\s*\(\s*\$(?:guard|role|tenant)\b`)
	logicSensitiveRouterMount    = regexp.MustCompile(`(?i)\bapp\.use\s*\(\s*["'](/[^"']*(?:download|export|report|invoice|document|file|attachment|backup)[^"']*)["']\s*,\s*([^;\n]+)`)
	logicExplicitRouteAuth       = regexp.MustCompile(`(?i)\b(?:auth|authenticate|authorization|isValidAuthToken|verifyToken|requireLogin|ensureLoggedIn|passport)\b`)
	logicUploadAction            = regexp.MustCompile(`(?i)\b(?:MultipartFile|upload|putObject|presign|presigned|objectStorage|bucket)\b`)
	logicUploadDefense           = regexp.MustCompile(`(?i)\b(?:getSize|maxFileSize|contentLength|magic|mime|mediaType|allowedExtensions|allowlist|virus|scan|randomUUID|privateBucket)\b`)
	logicSensitiveFunctionAction = regexp.MustCompile(`(?i)\b(?:removeById|deleteById|updateById|grant|revoke|approve|refund|settle|stockLock|skuStock|registerAdmin|createAdmin)\b`)
	logicConfigFactPattern       = regexp.MustCompile(`(?i)(?:permitAll|anonymous|ignoreUrls|ignoredUrls|white.?list|security|authorization|tenant|data.?scope|unique|for\s+update|transaction|/[^\s,'"]+/\*\*)`)
	logicMapperStartPattern      = regexp.MustCompile(`(?i)<(select|insert|update|delete)\b[^>]*\bid\s*=\s*["']([^"']+)["'][^>]*>`)
	logicIdentifierTokenPattern  = regexp.MustCompile(`[a-zA-Z][\w-]{3,}`)
)

func discoverBusinessLogicCandidates(rootPath string, files []string, task *models.ScanTask, indexes ...*repositorySemanticIndex) ([]models.Finding, string, businessSemanticGraph) {
	if task == nil || !selectedScanDimensions(task.Config)["security"] {
		return nil, "", businessSemanticGraph{}
	}
	selection := parseScanSelection(task.Config)
	if selection.LogicScanMode == "off" {
		return nil, "", businessSemanticGraph{}
	}
	graph, functions := buildBusinessSemanticGraph(rootPath, files, selection, indexes...)
	if len(graph.Hypotheses) == 0 {
		contextBytes, _ := json.Marshal(graph)
		return nil, string(contextBytes), graph
	}
	findings := make([]models.Finding, 0, len(graph.Hypotheses))
	prepared := newLogicPreparationIndex(functions)
	for _, hypothesis := range graph.Hypotheses {
		fn := logicFunctionForHypothesis(prepared.byFile[hypothesis.FilePath], hypothesis)
		findings = append(findings, logicHypothesisFinding(task, graph, hypothesis, fn, functions, selection, prepared))
	}
	contextGraph := graph
	if len(contextGraph.Hypotheses) > 80 {
		contextGraph.Hypotheses = contextGraph.Hypotheses[:80]
	}
	contextBytes, _ := json.Marshal(contextGraph)
	return findings, string(contextBytes), graph
}

func buildBusinessSemanticGraph(rootPath string, files []string, selection scanSelectionConfig, indexes ...*repositorySemanticIndex) (businessSemanticGraph, []logicFunction) {
	coverage, fingerprint := processLogicSourceShards(rootPath, files, selection.LogicScanMode, nil, indexes...)
	cacheKey := "logic-graph-v8-arrow-recall:" + selection.LogicScanMode + ":" + fingerprint
	logicDiscoveryCache.Lock()
	if cached, ok := logicDiscoveryCache.entries[cacheKey]; ok {
		logicDiscoveryCache.Unlock()
		graph := cached.graph
		graph.Invariants = append([]string(nil), selection.BusinessInvariants...)
		return graph, append([]logicFunction(nil), cached.funcs...)
	}
	logicDiscoveryCache.Unlock()

	functions := make([]logicFunction, 0)
	configurationFacts := make([]logicEvidenceRef, 0)
	sourceHypotheses := make([]businessLogicHypothesis, 0)
	parsedCoverage, parsedFingerprint := processLogicSourceShards(rootPath, files, selection.LogicScanMode, func(snapshot logicSourceSnapshot) {
		sourceHypotheses = append(sourceHypotheses, detectSnapshotBusinessLogicHypotheses(snapshot)...)
		if logicConfigurationExtension(snapshot.path) {
			configurationFacts = append(configurationFacts, extractLogicConfigurationFacts(snapshot)...)
			functions = append(functions, extractLogicMapperFunctions(snapshot)...)
			return
		}
		functions = append(functions, extractLogicFunctions(snapshot, selection.LogicScanMode)...)
	}, indexes...)
	if parsedFingerprint != fingerprint {
		coverage, fingerprint = parsedCoverage, parsedFingerprint
		cacheKey = "logic-graph-v8-arrow-recall:" + selection.LogicScanMode + ":" + fingerprint
	}
	sort.SliceStable(functions, func(i, j int) bool {
		if functions[i].filePath != functions[j].filePath {
			return functions[i].filePath < functions[j].filePath
		}
		return functions[i].startLine < functions[j].startLine
	})
	hypotheses := detectBusinessLogicHypotheses(functions, selection.LogicScanMode)
	hypotheses = append(hypotheses, detectCrossLayerBusinessLogicHypotheses(functions, configurationFacts, selection.LogicScanMode)...)
	hypotheses = append(hypotheses, sourceHypotheses...)
	hypotheses = deduplicateLogicHypotheses(hypotheses)
	endpoints := 0
	for _, fn := range functions {
		if fn.endpoint {
			endpoints++
		}
	}
	moduleCoverage := finalizedLogicModuleCoverage(coverage)
	coveragePercent := percentage(coverage.ProcessedFiles, coverage.EligibleFiles)
	graph := businessSemanticGraph{
		Version: "logic-graph-v8-arrow-recall", Mode: selection.LogicScanMode, SourceFingerprint: fingerprint,
		Files: coverage.ProcessedFiles, EligibleFiles: coverage.EligibleFiles,
		SkippedFiles:     coverage.EligibleFiles - coverage.ProcessedFiles,
		CoverageComplete: coverage.ProcessedFiles == coverage.EligibleFiles,
		CoveragePercent:  coveragePercent, SourceShards: coverage.SourceShards,
		ProcessedBytes: coverage.ProcessedBytes, ModuleCoverage: moduleCoverage,
		SkipReasons: coverage.SkipReasons, Functions: len(functions), Endpoints: endpoints,
		Hypotheses: hypotheses, Invariants: append([]string(nil), selection.BusinessInvariants...),
		ConfigurationFacts: configurationFacts,
	}
	logicDiscoveryCache.Lock()
	if len(logicDiscoveryCache.entries) >= 16 {
		var oldestKey string
		var oldest time.Time
		for key, entry := range logicDiscoveryCache.entries {
			if oldestKey == "" || entry.created.Before(oldest) {
				oldestKey, oldest = key, entry.created
			}
		}
		delete(logicDiscoveryCache.entries, oldestKey)
	}
	logicDiscoveryCache.entries[cacheKey] = logicDiscoveryCacheEntry{created: time.Now(), graph: graph, funcs: append([]logicFunction(nil), functions...)}
	logicDiscoveryCache.Unlock()
	return graph, functions
}

const logicSourceShardSize = 256

func processLogicSourceShards(rootPath string, files []string, mode string, consume func(logicSourceSnapshot), indexes ...*repositorySemanticIndex) (logicSourceCoverage, string) {
	inventory := logicSourceInventory(rootPath, files)
	coverage := logicSourceCoverage{
		EligibleFiles: len(inventory),
		SkipReasons:   make(map[string]int),
		Modules:       make(map[string]*logicModuleCoverage),
	}
	for _, entry := range inventory {
		module := coverage.Modules[entry.module]
		if module == nil {
			module = &logicModuleCoverage{Module: entry.module}
			coverage.Modules[entry.module] = module
		}
		module.EligibleFiles++
	}
	if len(inventory) > 0 {
		coverage.SourceShards = (len(inventory) + logicSourceShardSize - 1) / logicSourceShardSize
	}

	hash := sha256.New()
	for shardStart := 0; shardStart < len(inventory); shardStart += logicSourceShardSize {
		shardEnd := min(len(inventory), shardStart+logicSourceShardSize)
		for _, entry := range inventory[shardStart:shardEnd] {
			_, _ = hash.Write([]byte(entry.rel))
			_, _ = hash.Write([]byte{0})
			content, reason := readIndexedAuditableSource(rootPath, entry.path, indexes...)
			if reason != "" {
				recordLogicSourceSkip(&coverage, entry.module, reason)
				_, _ = hash.Write([]byte("skip:" + reason))
				_, _ = hash.Write([]byte{0})
				continue
			}
			_, _ = hash.Write(content)
			_, _ = hash.Write([]byte{0})
			coverage.ProcessedFiles++
			coverage.ProcessedBytes += int64(len(content))
			coverage.Modules[entry.module].ProcessedFiles++
			if consume != nil {
				consume(logicSourceSnapshot{path: entry.rel, content: string(content)})
			}
		}
	}
	return coverage, hex.EncodeToString(hash.Sum(nil))
}

func logicSourceInventory(rootPath string, files []string) []logicSourceInventoryEntry {
	seen := make(map[string]bool)
	result := make([]logicSourceInventoryEntry, 0, len(files))
	for _, filePath := range files {
		if !logicSourceExtension(filePath) {
			continue
		}
		rel := normalizeRelativePath(relativeDisplayPath(rootPath, filePath))
		if rel == "" || seen[rel] || isGeneratedOrBundledSourcePath(rel) {
			continue
		}
		seen[rel] = true
		result = append(result, logicSourceInventoryEntry{path: filePath, rel: rel, module: logicModuleForPath(rel)})
	}
	sort.SliceStable(result, func(i, j int) bool { return result[i].rel < result[j].rel })
	return result
}

func logicModuleForPath(filePath string) string {
	parts := strings.Split(strings.Trim(filepath.ToSlash(filePath), "/"), "/")
	if len(parts) <= 1 {
		return "root"
	}
	for index, part := range parts {
		if strings.EqualFold(part, "src") {
			if index == 0 {
				return "root"
			}
			return strings.Join(parts[:index], "/")
		}
	}
	return parts[0]
}

func recordLogicSourceSkip(coverage *logicSourceCoverage, moduleName, reason string) {
	coverage.SkipReasons[reason]++
	if module := coverage.Modules[moduleName]; module != nil {
		module.SkippedFiles++
	}
}

func finalizedLogicModuleCoverage(coverage logicSourceCoverage) []logicModuleCoverage {
	result := make([]logicModuleCoverage, 0, len(coverage.Modules))
	for _, module := range coverage.Modules {
		copy := *module
		copy.CoveragePercent = percentage(copy.ProcessedFiles, copy.EligibleFiles)
		result = append(result, copy)
	}
	sort.SliceStable(result, func(i, j int) bool { return result[i].Module < result[j].Module })
	return result
}

func percentage(done, total int) float64 {
	if total == 0 {
		return 100
	}
	return float64(done) * 100 / float64(total)
}

func logicSourceExtension(filePath string) bool {
	base := strings.ToLower(filepath.Base(filePath))
	if base == "package-lock.json" || base == "npm-shrinkwrap.json" {
		return false
	}
	switch strings.ToLower(filepath.Ext(filePath)) {
	case ".go", ".java", ".kt", ".kts", ".js", ".jsx", ".ts", ".tsx", ".py", ".php", ".rb", ".cs", ".yml", ".yaml", ".properties", ".xml", ".sql", ".vue", ".svelte", ".mjs", ".cjs", ".jsp", ".jspx", ".phtml", ".html", ".htm", ".ftl", ".twig", ".erb", ".pug", ".json", ".toml", ".ini":
		return true
	default:
		return false
	}
}

func logicConfigurationExtension(filePath string) bool {
	switch strings.ToLower(filepath.Ext(filePath)) {
	case ".yml", ".yaml", ".properties", ".xml", ".sql", ".json", ".toml", ".ini":
		return true
	default:
		return false
	}
}

// detectSnapshotBusinessLogicHypotheses covers security-relevant framework
// declarations which are not function bodies. This is especially important for
// one-line generated/minified route modules where function extraction cannot
// recover a useful callback boundary.
func detectSnapshotBusinessLogicHypotheses(snapshot logicSourceSnapshot) []businessLogicHypothesis {
	result := detectPHPTrustBoundaryHypotheses(snapshot)
	result = append(result, detectRecoveryTokenHypotheses(snapshot)...)
	lines := strings.Split(strings.ReplaceAll(snapshot.content, "\r\n", "\n"), "\n")
	for index, raw := range lines {
		for _, match := range logicSensitiveRouterMount.FindAllStringSubmatch(raw, -1) {
			if len(match) < 3 {
				continue
			}
			handler := strings.TrimSpace(match[2])
			handlerLower := strings.ToLower(handler)
			if logicExplicitRouteAuth.MatchString(handler) || strings.Contains(handlerLower, "static") ||
				!textContainsAny(handlerLower, "router", "controller", "handler") {
				continue
			}
			evidence := strings.TrimSpace(match[0])
			line := index + 1
			result = append(result, businessLogicHypothesis{
				Kind: "missing_route_authentication", Title: "敏感文件下载路由缺少身份认证", CWE: "CWE-306", Severity: "high",
				FilePath: snapshot.path, Line: line, Function: "app.use",
				Invariant:      "下载、导出、报表和附件路由必须在进入业务 Router 前验证登录态，并在读取时校验对象归属",
				MissingControl: "敏感路由仅挂载了业务 Router，当前挂载语句中未发现认证中间件",
				Evidence: []logicEvidenceRef{
					{Role: "entry", Name: match[1], FilePath: snapshot.path, Line: line, Evidence: evidence},
					{Role: "object", Name: handler, FilePath: snapshot.path, Line: line, Evidence: evidence},
					{Role: "effect", Name: "download_route", FilePath: snapshot.path, Line: line, Evidence: evidence},
				},
				Counterexample: "请继续检查该 Router 内部是否对每条路由执行认证，以及下载对象查询是否绑定当前用户/租户；若存在全局认证中间件则应驳回",
				Confidence:     0.82,
			})
		}
	}
	return result
}

func extractLogicConfigurationFacts(snapshot logicSourceSnapshot) []logicEvidenceRef {
	lines := strings.Split(strings.ReplaceAll(snapshot.content, "\r\n", "\n"), "\n")
	result := make([]logicEvidenceRef, 0)
	for index, raw := range lines {
		text := strings.TrimSpace(raw)
		if text == "" || !logicConfigFactPattern.MatchString(text) {
			continue
		}
		result = append(result, logicEvidenceRef{
			Role: "configuration_control", Name: filepath.Base(snapshot.path), FilePath: snapshot.path,
			Line: index + 1, Evidence: text,
		})
		if len(result) >= 120 {
			break
		}
	}
	return result
}

func extractLogicMapperFunctions(snapshot logicSourceSnapshot) []logicFunction {
	if !strings.EqualFold(filepath.Ext(snapshot.path), ".xml") {
		return nil
	}
	rawLines := strings.Split(strings.ReplaceAll(snapshot.content, "\r\n", "\n"), "\n")
	result := make([]logicFunction, 0)
	for index, raw := range rawLines {
		match := logicMapperStartPattern.FindStringSubmatch(raw)
		if len(match) < 3 {
			continue
		}
		end := min(len(rawLines)-1, index+120)
		closing := "</" + strings.ToLower(match[1]) + ">"
		for cursor := index + 1; cursor <= end; cursor++ {
			if strings.Contains(strings.ToLower(rawLines[cursor]), closing) {
				end = cursor
				break
			}
		}
		lines := make([]logicLine, 0, end-index+1)
		for cursor := index; cursor <= end; cursor++ {
			lines = append(lines, logicLine{number: cursor + 1, text: strings.TrimSpace(rawLines[cursor])})
		}
		fn := logicFunction{filePath: snapshot.path, name: match[2], startLine: index + 1, endLine: end + 1, lines: lines}
		fn.decorate()
		result = append(result, fn)
		index = end
	}
	return result
}

func extractLogicFunctions(snapshot logicSourceSnapshot, mode string) []logicFunction {
	snapshot.content = sourceDeclarationRegions(snapshot.path, snapshot.content)
	rawLines := strings.Split(strings.ReplaceAll(snapshot.content, "\r\n", "\n"), "\n")
	maxLines := 180
	if mode == "deep" {
		maxLines = 320
	}
	result := make([]logicFunction, 0)
	for index := 0; index < len(rawLines); index++ {
		trimmed := strings.TrimSpace(rawLines[index])
		if strings.HasPrefix(trimmed, "*") || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "/*") || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "--") || strings.HasPrefix(trimmed, ";") {
			continue
		}
		fnName, matched := matchLogicFunctionHeader(rawLines, index, snapshot.path)
		if !matched {
			continue
		}
		end := logicFunctionEnd(rawLines, index, maxLines)
		if end < index {
			end = index
		}
		start := index
		for start > 0 && index-start < 6 {
			previous := strings.TrimSpace(rawLines[start-1])
			if strings.HasPrefix(previous, "@") || strings.HasPrefix(previous, "//") || strings.HasPrefix(previous, "[") {
				start--
				continue
			}
			break
		}
		lines := make([]logicLine, 0, end-start+1)
		for cursor := start; cursor <= end; cursor++ {
			lines = append(lines, logicLine{number: cursor + 1, text: strings.TrimSpace(rawLines[cursor])})
		}
		fn := logicFunction{
			filePath: snapshot.path, name: fnName,
			startLine: start + 1, endLine: end + 1, lines: lines,
		}
		fn.decorate()
		result = append(result, fn)
		if end > index {
			index = end
		}
	}
	return result
}

var (
	jsMultilineFuncPrefixRE  = regexp.MustCompile(`(?i)^\s*(?:export\s+(?:default\s+)?)?(?:(?:const|let|var)\s+[A-Za-z_$][\w$]*(?:\s*:[^=]+)?\s*=|(?:module\.exports|exports\.[A-Za-z_$][\w$]*)\s*=|export\s+default)\s*(?:async\s*)?\(`)
	jsMultilineNamedFuncRE   = regexp.MustCompile(`(?i)^\s*(?:export\s+(?:default\s+)?)?(?:async\s+)?function(?:\s+[A-Za-z_$][\w$]*)?\s*\(`)
	logicRouteCallStartRE    = regexp.MustCompile(`(?i)^\s*(?:(?:router|app|r|group|engine)\.(?:get|post|put|patch|delete|handle|use|route)\s*\(|Route::(?:get|post|put|patch|delete|any|match|rule|resource|apiresource|resources|apiresources)\s*\()`)
	logicArrowAssignPrefixRE = regexp.MustCompile(`(?i)^\s*(?:export\s+(?:default\s+)?)?(?:(?:const|let|var)\s+[A-Za-z_$][\w$]*(?:\s*:[^=]+)?\s*=|(?:module\.exports|exports\.[A-Za-z_$][\w$]*)\s*=|export\s+default\s+(?:async\s*)?(?:\(|[A-Za-z_$][\w$]*\s*=>))`)
	logicAssignFuncKeywordRE = regexp.MustCompile(`(?i)=\s*(?:async\s+)?function\b`)
)

func isJavaScriptOrTypeScriptLogicPath(filePath string) bool {
	switch strings.ToLower(filepath.Ext(filePath)) {
	case ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte":
		return true
	default:
		return false
	}
}

func matchLogicFunctionHeader(rawLines []string, index int, filePath string) (string, bool) {
	line := rawLines[index]
	if logicFunctionDeclaration.MatchString(line) {
		return logicFunctionNameForFile(line, filePath), true
	}
	if !isJavaScriptOrTypeScriptLogicPath(filePath) {
		return "", false
	}
	isArrowPrefix := jsMultilineFuncPrefixRE.MatchString(line)
	isNamedFuncPrefix := !isArrowPrefix && jsMultilineNamedFuncRE.MatchString(line)
	if !isArrowPrefix && !isNamedFuncPrefix {
		return "", false
	}
	limit := min(len(rawLines)-1, index+14)
	joinedParts := make([]string, 0, limit-index+1)
	parenDepth := 0
	openedParen := false
	for cursor := index; cursor <= limit; cursor++ {
		part := strings.TrimSpace(rawLines[cursor])
		joinedParts = append(joinedParts, part)
		for _, ch := range part {
			switch ch {
			case '(':
				parenDepth++
				openedParen = true
			case ')':
				if parenDepth > 0 {
					parenDepth--
				}
			}
		}
		if openedParen && parenDepth == 0 {
			joined := strings.Join(joinedParts, " ")
			if isArrowPrefix && strings.Contains(joined, "=>") {
				return logicFunctionNameForFile(joined, filePath), true
			}
			if isArrowPrefix && cursor+1 <= limit && strings.HasPrefix(strings.TrimSpace(rawLines[cursor+1]), "=>") {
				joined += " " + strings.TrimSpace(rawLines[cursor+1])
				return logicFunctionNameForFile(joined, filePath), true
			}
			if isNamedFuncPrefix && (strings.Contains(joined, "{") || (cursor+1 <= limit && strings.HasPrefix(strings.TrimSpace(rawLines[cursor+1]), "{"))) {
				return logicFunctionNameForFile(joined, filePath), true
			}
			break
		}
	}
	return "", false
}

func logicFunctionEnd(lines []string, start, maxLines int) int {
	limit := min(len(lines)-1, start+maxLines-1)
	trimmed := strings.TrimSpace(lines[start])
	if strings.HasSuffix(trimmed, ";") && !strings.Contains(trimmed, "{") && strings.Count(trimmed, "(") <= strings.Count(trimmed, ")") {
		return start
	}
	if strings.HasPrefix(strings.ToLower(trimmed), "def ") {
		indent := len(lines[start]) - len(strings.TrimLeft(lines[start], " \t"))
		for index := start + 1; index <= limit; index++ {
			line := lines[index]
			if strings.TrimSpace(line) == "" || strings.HasPrefix(strings.TrimSpace(line), "#") {
				continue
			}
			currentIndent := len(line) - len(strings.TrimLeft(line, " \t"))
			if currentIndent <= indent {
				return index - 1
			}
		}
		return limit
	}
	isRouteCall := logicRouteCallStartRE.MatchString(lines[start])
	isArrowAssign := !isRouteCall && logicArrowAssignPrefixRE.MatchString(lines[start]) && !logicAssignFuncKeywordRE.MatchString(lines[start])

	parenDepth := 0
	totalBraceDepth := 0
	bodyBraceDepth := 0
	sawOpenParen := false
	sawArrowAtTopLevel := false
	bodyOpened := false
	conciseArrowBody := false
	inBlockComment := false
	quote := byte(0)

	for index := start; index <= limit; index++ {
		rawLine := lines[index]
		for i := 0; i < len(rawLine); i++ {
			ch := rawLine[i]
			if inBlockComment {
				if ch == '*' && i+1 < len(rawLine) && rawLine[i+1] == '/' {
					inBlockComment = false
					i++
				}
				continue
			}
			if quote != 0 {
				if ch == '\\' {
					i++
					continue
				}
				if ch == quote {
					quote = 0
				}
				continue
			}
			if ch == '/' && i+1 < len(rawLine) {
				if rawLine[i+1] == '/' {
					break
				}
				if rawLine[i+1] == '*' {
					inBlockComment = true
					i++
					continue
				}
			}
			if ch == '\'' || ch == '"' || ch == '`' {
				quote = ch
				continue
			}

			if isArrowAssign && !sawArrowAtTopLevel && parenDepth == 0 && ch == '=' && i+1 < len(rawLine) && rawLine[i+1] == '>' {
				sawArrowAtTopLevel = true
				i++
				continue
			}
			if isArrowAssign && sawArrowAtTopLevel && !bodyOpened && !conciseArrowBody {
				if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' {
					continue
				}
				if ch == '{' {
					bodyOpened = true
					bodyBraceDepth = 1
					totalBraceDepth++
					continue
				}
				conciseArrowBody = true
			}

			switch ch {
			case '(':
				parenDepth++
				sawOpenParen = true
			case ')':
				if parenDepth > 0 {
					parenDepth--
				}
			case '{':
				totalBraceDepth++
				if isArrowAssign {
					if bodyOpened {
						bodyBraceDepth++
					}
				} else if !isRouteCall {
					if bodyOpened || parenDepth == 0 {
						bodyOpened = true
						bodyBraceDepth++
					}
				}
			case '}':
				if totalBraceDepth > 0 {
					totalBraceDepth--
				}
				if bodyOpened {
					bodyBraceDepth--
					if bodyBraceDepth <= 0 {
						return index
					}
				}
			}
			if isRouteCall && sawOpenParen && parenDepth == 0 && totalBraceDepth == 0 {
				return index
			}
		}
		trimmedLine := strings.TrimSpace(rawLine)
		if isArrowAssign && conciseArrowBody && parenDepth == 0 && totalBraceDepth == 0 && !strings.HasSuffix(trimmedLine, ".") && !strings.HasSuffix(trimmedLine, "=>") {
			return index
		}
		if !isRouteCall && !isArrowAssign && !bodyOpened && parenDepth == 0 && strings.HasSuffix(trimmedLine, ";") {
			return index
		}
	}
	return limit
}

func logicFunctionName(declaration string) string {
	return logicFunctionNameForFile(declaration, "")
}

func logicFunctionNameForFile(declaration, filePath string) string {
	declaration = strings.TrimSpace(declaration)
	patterns := []*regexp.Regexp{
		regexp.MustCompile(`(?i)^func\s+(?:\([^)]*\)\s*)?([A-Za-z_$][\w$]*)\s*\(`),
		regexp.MustCompile(`(?i)^def\s+([A-Za-z_$][\w$]*)\s*\(`),
		regexp.MustCompile(`(?i)^(?:export\s+(?:default\s+)?)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=]+)?=`),
		regexp.MustCompile(`(?i)^(?:export\s+(?:default\s+)?)?(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(`),
		regexp.MustCompile(`(?i)^exports\.([A-Za-z_$][\w$]*)\s*=`),
		regexp.MustCompile(`(?i)^(?:router|app|r|group|engine)\.(get|post|put|patch|delete|handle)\s*\(`),
	}
	for _, pattern := range patterns {
		if match := pattern.FindStringSubmatch(declaration); len(match) > 1 {
			return match[1]
		}
	}
	if regexp.MustCompile(`(?i)^(?:module\.exports\s*=|export\s+default\b)`).MatchString(declaration) && filePath != "" {
		stem := strings.TrimSuffix(filepath.Base(filePath), filepath.Ext(filePath))
		if stem != "" && stem != "index" {
			return stem
		}
	}
	if open := strings.Index(declaration, "("); open > 0 {
		prefix := strings.TrimSpace(declaration[:open])
		fields := strings.Fields(prefix)
		if len(fields) > 0 {
			candidate := strings.TrimSpace(fields[len(fields)-1])
			reserved := map[string]bool{
				"if": true, "for": true, "while": true, "switch": true, "catch": true,
				"copyright": true, "license": true, "author": true, "version": true, "package": true,
				"function": true, "async": true, "default": true, "export": true,
			}
			if regexp.MustCompile(`^[A-Za-z_$][\w$]*$`).MatchString(candidate) && !reserved[strings.ToLower(candidate)] {
				return candidate
			}
		}
	}
	return "anonymous_handler"
}

func (fn *logicFunction) decorate() {
	fn.entry = firstLogicLine(fn.lines, logicRoutePattern, logicExternalInput)
	fn.subject = firstLogicLine(fn.lines, logicSubjectPattern)
	fn.guard = firstLogicLine(fn.lines, logicAuthorizationGuard, logicOwnershipFilter)
	fn.stateCheck = firstLogicLine(fn.lines, logicStateCheck)
	fn.commit = firstLogicBodyLine(fn.lines, logicCommitPattern)
	pathText := strings.ToLower(fn.filePath)
	fn.endpoint = firstLogicLine(fn.lines, logicRoutePattern) != nil ||
		(strings.Contains(pathText, "controller") || strings.Contains(pathText, "handler") || strings.Contains(pathText, "route")) && fn.entry != nil
	fn.calls = extractLogicCalls(fn.lines)
}

func extractLogicCalls(lines []logicLine) []logicCall {
	ignored := map[string]bool{
		"if": true, "for": true, "while": true, "switch": true, "catch": true, "return": true,
		"new": true, "throw": true, "sizeof": true, "typeof": true, "synchronized": true,
		"string": true, "integer": true, "long": true, "boolean": true, "list": true, "map": true,
	}
	result := make([]logicCall, 0)
	seen := make(map[string]bool)
	for _, line := range lines {
		if logicFunctionDeclaration.MatchString(line.text) || strings.HasPrefix(strings.TrimSpace(line.text), "@") {
			continue
		}
		for _, match := range logicCallPattern.FindAllStringSubmatch(line.text, -1) {
			if len(match) < 3 {
				continue
			}
			name := strings.TrimSpace(match[2])
			if ignored[strings.ToLower(name)] || name == "" {
				continue
			}
			key := strings.ToLower(match[1] + "." + name + fmt.Sprintf(":%d", line.number))
			if seen[key] {
				continue
			}
			seen[key] = true
			result = append(result, logicCall{name: name, qualifier: strings.TrimSpace(match[1]), line: line})
		}
	}
	return result
}

func firstLogicLine(lines []logicLine, patterns ...*regexp.Regexp) *logicLine {
	for index := range lines {
		for _, pattern := range patterns {
			if logicPatternMatches(pattern, lines[index].text) {
				line := lines[index]
				return &line
			}
		}
	}
	return nil
}

func firstLogicBodyLine(lines []logicLine, patterns ...*regexp.Regexp) *logicLine {
	for index := range lines {
		if logicFunctionDeclaration.MatchString(lines[index].text) || strings.HasPrefix(strings.TrimSpace(lines[index].text), "@") {
			continue
		}
		for _, pattern := range patterns {
			if logicPatternMatches(pattern, lines[index].text) {
				line := lines[index]
				return &line
			}
		}
	}
	return nil
}

func firstLogicObjectInput(lines []logicLine) *logicLine {
	for index := range lines {
		if logicExternalInput.MatchString(lines[index].text) && logicObjectIdentifierCue.MatchString(lines[index].text) {
			line := lines[index]
			return &line
		}
	}
	return nil
}

func detectBusinessLogicHypotheses(functions []logicFunction, mode string) []businessLogicHypothesis {
	result := make([]businessLogicHypothesis, 0)
	seen := make(map[string]bool)
	guardedByResource := make(map[string]logicFunction)
	for _, fn := range functions {
		resource := logicResourceKey(fn.name)
		if resource != "" && fn.guard != nil {
			if _, exists := guardedByResource[resource]; !exists {
				guardedByResource[resource] = fn
			}
		}
	}
	appendHypothesis := func(item businessLogicHypothesis) {
		key := fmt.Sprintf("%s:%d:%s", item.FilePath, item.Line, item.Kind)
		if seen[key] {
			return
		}
		seen[key] = true
		result = append(result, item)
	}

	for _, fn := range functions {
		text := fn.text()
		input := firstLogicLine(fn.lines, logicExternalInput)
		objectInput := firstLogicObjectInput(fn.lines)
		lookup := firstLogicBodyLine(fn.lines, logicObjectOperation)
		mutation := firstLogicBodyLine(fn.lines, logicMutationPattern)
		protected := firstLogicBodyLine(fn.lines, logicProtectedField)

		if fn.endpoint && objectInput != nil && lookup != nil && fn.guard == nil && (mutation != nil || mode == "deep") {
			effect := mutation
			if effect == nil {
				effect = lookup
			}
			item := newLogicHypothesis("object_authorization", "对象级授权缺失（IDOR/BOLA）", "CWE-639", "high", fn, effect,
				"对象访问必须同时受当前用户、租户或资源所有者约束", "当前代码切片仅发现按对象 ID 访问，尚未证明存在 owner/tenant/数据权限约束", objectInput, lookup, effect)
			if sibling, ok := guardedByResource[logicResourceKey(fn.name)]; ok && (sibling.filePath != fn.filePath || sibling.startLine != fn.startLine) {
				item.Counterexample = fmt.Sprintf("同资源函数 %s 在 %s:%d 使用了权限/归属校验，请比较当前入口为何缺失", sibling.name, sibling.filePath, sibling.guard.number)
				item.Evidence = append(item.Evidence, evidenceRef("guard", sibling.guard, sibling.filePath))
				item.Confidence = 0.72
			}
			appendHypothesis(item)
		}

		if fn.endpoint && mutation != nil && logicAdminAction.MatchString(fn.name+" "+text) && fn.guard == nil {
			appendHypothesis(newLogicHypothesis("function_authorization", "关键功能缺少权限校验", "CWE-862", "high", fn, mutation,
				"管理、审批、退款、授权等关键功能只允许具备明确权限的角色调用", "当前入口和函数体未发现可验证的角色/权限控制", fn.entry, mutation))
		}

		bulk := firstLogicBodyLine(fn.lines, logicBulkBinding)
		if fn.endpoint && bulk != nil && protected != nil && mutation != nil && !logicAllowlistDefense.MatchString(text) {
			appendHypothesis(newLogicHypothesis("mass_assignment", "受保护字段批量赋值", "CWE-915", "high", fn, bulk,
				"请求只能绑定业务允许修改的字段，角色、权限、金额、状态、归属字段必须由服务端赋值", "发现整对象/动态属性绑定与持久化，但未发现字段白名单或专用 DTO 防护", fn.entry, bulk, protected, mutation))
		}
		if fn.endpoint && bulk != nil && mutation != nil && logicPHPBulkPersist.MatchString(text) && !logicAllowlistDefense.MatchString(text) {
			appendHypothesis(newLogicHypothesis("mass_assignment", "请求对象未经字段白名单直接持久化", "CWE-915", "high", fn, bulk,
				"Laravel 请求数组在进入 Repository/Model create、insert 或 update 前必须按业务字段白名单重新组装",
				"发现 request(...) 返回的动态数组被直接传入持久化方法，未发现 only/pick/DTO 等字段白名单", fn.entry, bulk, mutation))
		}

		recoverySecret := firstLogicBodyLine(fn.lines, logicSensitiveReturn)
		if recoverySecret != nil && logicRecoverySecret.MatchString(text) {
			appendHypothesis(newRoleBasedLogicHypothesis(
				"sensitive_auth_material_exposure", "双因素认证恢复码明文暴露", "CWE-200", "high", fn, recoverySecret,
				"双因素认证恢复码只能在受控的重新生成流程中一次性展示，通用模板/API 数据访问层不得直接返回原始恢复码",
				"函数直接返回原始恢复码字段，尚未证明调用方实施二次认证、一次性展示和输出字段过滤",
				[]logicEvidenceRef{
					{Role: "entry", Name: fn.name, FilePath: fn.filePath, Line: fn.startLine, Evidence: fn.lines[0].text},
					{Role: "object", Name: "recovery_codes", FilePath: fn.filePath, Line: recoverySecret.number, Evidence: recoverySecret.text},
					{Role: "effect", Name: "return", FilePath: fn.filePath, Line: recoverySecret.number, Evidence: recoverySecret.text},
				},
			))
		}

		dynamicAuthInput := firstLogicBodyLine(fn.lines, logicRequestAuthContext)
		dynamicAuthEffect := firstLogicBodyLine(fn.lines, logicDynamicAuthSelection)
		if dynamicAuthInput != nil && dynamicAuthEffect != nil {
			appendHypothesis(newRoleBasedLogicHypothesis(
				"dynamic_auth_context", "请求可控认证 Guard 导致身份域混淆", "CWE-287", "critical", fn, dynamicAuthEffect,
				"认证 Guard/Realm 必须由服务端固定路由配置决定，不能由未认证请求参数选择；高权限 Guard 还必须约束独立 Provider 或角色",
				"请求派生的 guard/role/tenant 值被用于选择认证上下文，当前函数未证明允许列表和身份角色绑定",
				[]logicEvidenceRef{
					{Role: "entry", Name: fn.name, FilePath: fn.filePath, Line: fn.startLine, Evidence: fn.lines[0].text},
					{Role: "object", Name: "guard", FilePath: fn.filePath, Line: dynamicAuthInput.number, Evidence: dynamicAuthInput.text},
					{Role: "effect", Name: "guard", FilePath: fn.filePath, Line: dynamicAuthEffect.number, Evidence: dynamicAuthEffect.text},
				},
			))
		}

		statusEffect := firstLogicBodyLine(fn.lines, logicStatusEffect)
		if fn.endpoint && input != nil && statusEffect != nil && fn.stateCheck == nil {
			appendHypothesis(newLogicHypothesis("workflow_bypass", "业务流程状态跳转校验缺失", "CWE-841", "high", fn, statusEffect,
				"状态变化必须校验当前状态、允许的前置步骤和执行角色", "发现敏感目标状态写入，但未发现旧状态/合法迁移校验", input, statusEffect, fn.commit))
		}

		if fn.endpoint && input != nil && logicReplayAction.MatchString(fn.name+" "+text) && mutation != nil && !logicReplayDefense.MatchString(text) && !(fn.stateCheck != nil && logicAtomicDefense.MatchString(text)) {
			appendHypothesis(newLogicHypothesis("single_use", "单次业务操作可被重复执行", "CWE-837", "high", fn, mutation,
				"支付、退款、兑换、提现、令牌消费等操作必须具备服务端幂等或一次性消费约束", "未发现 requestId/nonce/已处理标记/唯一约束等可验证的防重放控制", input, mutation, fn.commit))
		}

		money := firstLogicBodyLine(fn.lines, logicMoneyInput)
		if fn.endpoint && money != nil && mutation != nil && !logicMoneyDefense.MatchString(text) {
			appendHypothesis(newLogicHypothesis("price_tampering", "客户端可控金额或价格篡改", "CWE-20", "high", fn, money,
				"成交金额、价格、折扣和余额变化必须由服务端可信数据重新计算", "发现请求侧金额/价格进入业务写操作，未发现服务端商品价格或计价规则重算", money, mutation, fn.commit))
		}

		if fn.endpoint && input != nil && protected != nil && logicRoleAssignment.MatchString(text) && fn.guard == nil {
			roleEffect := firstLogicBodyLine(fn.lines, logicRoleAssignment)
			appendHypothesis(newLogicHypothesis("role_escalation", "角色或权限字段越权修改", "CWE-863", "critical", fn, roleEffect,
				"角色和权限字段只能由受信任的授权流程修改，且操作者不得自行提权", "发现外部输入参与角色/权限修改，但未发现独立授权校验", input, roleEffect, mutation))
		}

		read := firstLogicBodyLine(fn.lines, logicReadPattern)
		check := firstLogicBodyLine(fn.lines, logicCheckPattern)
		if fn.endpoint && input != nil && read != nil && check != nil && mutation != nil && logicRaceDomain.MatchString(text) && !logicAtomicDefense.MatchString(text) && read.number < mutation.number {
			appendHypothesis(newLogicHypothesis("race_condition", "检查后使用竞态条件（TOCTOU）", "CWE-367", "high", fn, check,
				"库存、余额、额度、优惠券等读-校验-写操作必须在同一事务中加锁或使用原子条件更新", "发现读-校验-写序列，但未发现事务、行锁、版本号或原子条件更新", input, read, check, mutation))
		}

		if pwdItem := detectUnverifiedPasswordChangeHypothesis(fn); pwdItem != nil {
			appendHypothesis(*pwdItem)
		}
		if enumItem := detectLoginResponseDiscrepancyHypothesis(fn, functions); enumItem != nil {
			appendHypothesis(*enumItem)
		}
		for _, nullItem := range detectUncheckedFindOneDereferenceHypotheses(fn) {
			appendHypothesis(nullItem)
		}
	}

	sort.SliceStable(result, func(i, j int) bool {
		if result[i].FilePath != result[j].FilePath {
			return result[i].FilePath < result[j].FilePath
		}
		if result[i].Line != result[j].Line {
			return result[i].Line < result[j].Line
		}
		return result[i].Kind < result[j].Kind
	})
	return result
}

type logicFunctionChain struct {
	indices []int
	calls   []logicEvidenceRef
}

func detectCrossLayerBusinessLogicHypotheses(functions []logicFunction, configuration []logicEvidenceRef, mode string) []businessLogicHypothesis {
	nameIndex := make(map[string][]int)
	for index, fn := range functions {
		name := strings.ToLower(strings.TrimSpace(fn.name))
		if name != "" {
			nameIndex[name] = append(nameIndex[name], index)
		}
	}
	result := make([]businessLogicHypothesis, 0)
	for endpointIndex, endpoint := range functions {
		if !endpoint.endpoint {
			continue
		}
		chain := buildLogicFunctionChain(endpointIndex, functions, nameIndex, mode)
		if len(chain.indices) < 2 {
			continue
		}
		chainText := logicChainText(chain, functions)
		input := firstLogicChainLine(chain, functions, logicExternalInput)
		objectInput := firstLogicChainObjectInput(chain, functions)
		guard := firstLogicChainLine(chain, functions, logicAuthorizationGuard, logicOwnershipFilter)
		lookup := firstLogicChainDownstreamLine(chain, functions, logicObjectOperation)
		mutation := firstLogicChainDownstreamLine(chain, functions, logicMutationPattern, logicCommitPattern)
		statusEffect := firstLogicChainDownstreamLine(chain, functions, logicStatusEffect)
		configEvidence := relevantLogicConfigurationFacts(endpoint, configuration)

		appendCandidate := func(kind, title, cwe, severity, invariant, missing string, primary *logicEvidenceRef, refs ...*logicEvidenceRef) {
			item := newCrossLayerLogicHypothesis(kind, title, cwe, severity, endpoint, primary, invariant, missing, chain.calls, configEvidence, refs...)
			result = append(result, item)
		}

		if objectInput != nil && lookup != nil && guard == nil {
			primary := lookup
			if mutation != nil {
				primary = mutation
			}
			appendCandidate("object_authorization", "跨层对象级授权缺失（IDOR/BOLA）", "CWE-639", "high",
				"Controller 传入的对象标识在 Service/Mapper 读取或修改时必须同时绑定当前用户、租户或资源所有者",
				"跨层调用链已到达按对象 ID 的读取或写入，但尚未证明存在 owner/user/tenant 数据权限约束", primary, objectInput, lookup, mutation)
		}

		paymentAction := firstLogicChainLine(chain, functions, logicPaymentAction)
		if paymentAction == nil && logicPaymentSubject.MatchString(chainText) {
			paymentAction = firstLogicChainLine(chain, functions, logicGenericCallback)
		}
		if input != nil && paymentAction != nil && (mutation != nil || statusEffect != nil) && !logicPaymentDefense.MatchString(chainText) {
			appendCandidate("payment_workflow", "支付状态可绕过可信回调直接推进", "CWE-841", "critical",
				"支付成功只能由验签后的服务端渠道回调推进，并核对订单归属、金额、商户字段、原状态和幂等键",
				"调用链包含外部支付/订单参数和支付成功效果，但未找到签名、实付金额、商户身份及幂等状态校验", paymentAction, input, paymentAction, statusEffect, mutation)
		}

		recoveryAction := firstLogicChainLine(chain, functions, logicRecoveryAction)
		sensitiveReturn := firstLogicChainLine(chain, functions, logicSensitiveReturn)
		if input != nil && recoveryAction != nil && (mutation != nil || sensitiveReturn != nil) && !logicRecoveryDefense.MatchString(chainText) {
			appendCandidate("account_recovery", "账号恢复凭据泄露或改密校验不足", "CWE-620", "critical",
				"验证码和重置令牌不得在响应中返回，且必须绑定账号和用途、限流、短时有效并在成功后原子消费",
				"跨层链路可生成/接收恢复凭据并返回或修改密码，但未证明旧密码、可信投递、一次性消费和限流", recoveryAction, input, recoveryAction, sensitiveReturn, mutation)
		}

		uploadAction := firstLogicChainLine(chain, functions, logicUploadAction)
		if input != nil && uploadAction != nil && mutation != nil && !logicUploadDefense.MatchString(chainText) {
			appendCandidate("unrestricted_upload", "跨层文件上传校验不完整", "CWE-434", "high",
				"文件上传必须校验身份、大小、扩展名/MIME/魔数，使用服务端对象名和私有存储策略，并进行内容扫描",
				"Controller 到对象存储写入链路成立，但未找到完整的大小、类型、内容、对象名和访问策略约束", uploadAction, input, uploadAction, mutation)
		}

		money := firstLogicChainLine(chain, functions, logicMoneyInput)
		if money != nil && mutation != nil && !logicMoneyDefense.MatchString(chainText) {
			appendCandidate("price_tampering", "跨层客户端金额或价格篡改", "CWE-20", "high",
				"成交金额、价格和折扣必须从服务端可信商品、报价或支付单数据重新计算",
				"外部金额字段跨层到达业务写操作，但未证明服务端重新计价或与本地支付单金额核对", money, money, mutation)
		}

		stateInput := input
		if stateInput != nil && statusEffect != nil && firstLogicChainLine(chain, functions, logicStateCheck) == nil {
			appendCandidate("workflow_bypass", "跨层业务状态迁移缺少前态校验", "CWE-841", "high",
				"敏感状态变化必须校验当前状态、允许的前置步骤、执行主体，并以原子条件更新保证幂等",
				"外部请求可触发跨层状态写入，但未找到旧状态、合法迁移或原子条件更新", statusEffect, stateInput, statusEffect, mutation)
		}

		sensitiveAction := firstLogicChainLine(chain, functions, logicSensitiveFunctionAction, logicAdminAction)
		if input != nil && sensitiveAction != nil && mutation != nil && guard == nil {
			appendCandidate("function_authorization", "跨层敏感功能缺少明确权限校验", "CWE-862", "high",
				"删除、库存、审批、授权和后台管理等敏感功能必须由明确角色、权限或内部服务身份授权",
				"敏感入口跨层到达写操作，但函数链中未找到角色、权限、资源归属或服务身份校验", sensitiveAction, input, sensitiveAction, mutation)
		}
	}
	return result
}

func buildLogicFunctionChain(start int, functions []logicFunction, nameIndex map[string][]int, mode string) logicFunctionChain {
	type queuedFunction struct{ index, depth int }
	maxDepth, maxFunctions, maxCandidatesPerCall := 6, 64, 8
	if mode == "deep" {
		maxDepth, maxFunctions, maxCandidatesPerCall = 10, 128, 16
	}
	queue := []queuedFunction{{start, 0}}
	seen := map[int]bool{start: true}
	chain := logicFunctionChain{indices: []int{start}}
	for len(queue) > 0 && len(chain.indices) < maxFunctions {
		current := queue[0]
		queue = queue[1:]
		if current.depth >= maxDepth {
			continue
		}
		fn := functions[current.index]
		for _, call := range fn.calls {
			candidates := append([]int(nil), nameIndex[strings.ToLower(call.name)]...)
			sort.SliceStable(candidates, func(i, j int) bool {
				return logicCallAffinity(call, fn, functions[candidates[i]]) > logicCallAffinity(call, fn, functions[candidates[j]])
			})
			if len(candidates) > 1 {
				// A name-only call graph connects every common list/get/update
				// method in a repository. For ambiguous names, keep only a same-file
				// target or a target supported by the call qualifier (service/mapper
				// class affinity). Unique function names remain usable without this
				// restriction.
				resolved := candidates[:0]
				for _, candidate := range candidates {
					if logicCallAffinity(call, fn, functions[candidate]) >= 15 {
						resolved = append(resolved, candidate)
					}
				}
				candidates = resolved
			}
			if len(candidates) > maxCandidatesPerCall {
				candidates = candidates[:maxCandidatesPerCall]
			}
			for _, candidate := range candidates {
				if candidate == current.index || seen[candidate] {
					continue
				}
				seen[candidate] = true
				chain.indices = append(chain.indices, candidate)
				chain.calls = append(chain.calls, logicEvidenceRef{
					Role: "call", Name: call.name, FilePath: fn.filePath, Line: call.line.number, Evidence: call.line.text,
				})
				queue = append(queue, queuedFunction{candidate, current.depth + 1})
				if len(chain.indices) >= maxFunctions {
					break
				}
			}
		}
	}
	return chain
}

func logicCallAffinity(call logicCall, caller, callee logicFunction) int {
	score := 0
	calleePath := strings.ToLower(callee.filePath)
	if strings.EqualFold(filepath.ToSlash(caller.filePath), filepath.ToSlash(callee.filePath)) {
		score += 30
	}
	qualifier := strings.ToLower(call.qualifier)
	for _, suffix := range []string{"impl", "service", "repository", "mapper", "feign", "client"} {
		qualifier = strings.TrimSuffix(qualifier, suffix)
	}
	if len(qualifier) >= 4 && strings.Contains(strings.NewReplacer("_", "", "-", "").Replace(calleePath), qualifier) {
		score += 20
	}
	callerParts := strings.Split(filepath.ToSlash(strings.ToLower(caller.filePath)), "/")
	calleeParts := strings.Split(filepath.ToSlash(calleePath), "/")
	for index := 0; index < min(len(callerParts), len(calleeParts)); index++ {
		if callerParts[index] != calleeParts[index] {
			break
		}
		score++
	}
	if strings.Contains(calleePath, "impl") {
		score += 2
	}
	return score
}

func logicChainText(chain logicFunctionChain, functions []logicFunction) string {
	parts := make([]string, 0, len(chain.indices))
	for _, index := range chain.indices {
		parts = append(parts, functions[index].text())
	}
	return strings.Join(parts, "\n")
}

func firstLogicChainLine(chain logicFunctionChain, functions []logicFunction, patterns ...*regexp.Regexp) *logicEvidenceRef {
	for _, index := range chain.indices {
		fn := functions[index]
		if line := firstLogicBodyLine(fn.lines, patterns...); line != nil {
			return &logicEvidenceRef{Role: "evidence", Name: fn.name, FilePath: fn.filePath, Line: line.number, Evidence: line.text}
		}
		if line := firstLogicLine(fn.lines, patterns...); line != nil {
			return &logicEvidenceRef{Role: "evidence", Name: fn.name, FilePath: fn.filePath, Line: line.number, Evidence: line.text}
		}
	}
	return nil
}

func firstLogicChainObjectInput(chain logicFunctionChain, functions []logicFunction) *logicEvidenceRef {
	for _, index := range chain.indices {
		fn := functions[index]
		if line := firstLogicObjectInput(fn.lines); line != nil {
			return &logicEvidenceRef{Role: "object", Name: fn.name, FilePath: fn.filePath, Line: line.number, Evidence: line.text}
		}
	}
	return nil
}

func firstLogicChainDownstreamLine(chain logicFunctionChain, functions []logicFunction, patterns ...*regexp.Regexp) *logicEvidenceRef {
	if len(chain.indices) > 1 {
		downstream := logicFunctionChain{indices: chain.indices[1:]}
		if result := firstLogicChainLine(downstream, functions, patterns...); result != nil {
			return result
		}
	}
	return firstLogicChainLine(chain, functions, patterns...)
}

func relevantLogicConfigurationFacts(endpoint logicFunction, facts []logicEvidenceRef) []logicEvidenceRef {
	type scoredFact struct {
		fact  logicEvidenceRef
		score int
	}
	endpointModule := logicModuleForPath(endpoint.filePath)
	endpointText := strings.ToLower(endpoint.text())
	tokens := logicIdentifierTokenPattern.FindAllString(endpointText+" "+endpoint.name+" "+endpoint.filePath, -1)
	scored := make([]scoredFact, 0)
	for _, fact := range facts {
		factText := strings.ToLower(fact.Evidence)
		score := 0
		if logicModuleForPath(fact.FilePath) == endpointModule {
			score += 20
		}
		if textContainsAny(factText, "security", "permit", "authorization", "tenant", "data_scope", "datascope") {
			score += 6
		}
		for _, token := range tokens {
			if strings.Contains(factText, strings.ToLower(token)) {
				score += 3
			}
		}
		if score > 0 {
			scored = append(scored, scoredFact{fact: fact, score: score})
		}
	}
	sort.SliceStable(scored, func(i, j int) bool {
		if scored[i].score != scored[j].score {
			return scored[i].score > scored[j].score
		}
		if scored[i].fact.FilePath != scored[j].fact.FilePath {
			return scored[i].fact.FilePath < scored[j].fact.FilePath
		}
		return scored[i].fact.Line < scored[j].fact.Line
	})
	result := make([]logicEvidenceRef, 0, min(8, len(scored)))
	for _, candidate := range scored[:min(8, len(scored))] {
		result = append(result, candidate.fact)
	}
	return result
}

func newCrossLayerLogicHypothesis(kind, title, cwe, severity string, endpoint logicFunction, primary *logicEvidenceRef, invariant, missing string, calls, config []logicEvidenceRef, refs ...*logicEvidenceRef) businessLogicHypothesis {
	line := endpoint.startLine
	if endpoint.entry != nil {
		line = endpoint.entry.number
	} else if primary != nil && primary.FilePath == endpoint.filePath && primary.Line > 0 {
		line = primary.Line
	}
	evidence := make([]logicEvidenceRef, 0, 16)
	if endpoint.entry != nil {
		evidence = append(evidence, evidenceRef("entry", endpoint.entry, endpoint.filePath))
	}
	for _, ref := range refs {
		if ref == nil {
			continue
		}
		copyRef := *ref
		switch {
		case logicExternalInput.MatchString(copyRef.Evidence):
			copyRef.Role = "object"
		case logicMutationPattern.MatchString(copyRef.Evidence), logicCommitPattern.MatchString(copyRef.Evidence), logicStatusEffect.MatchString(copyRef.Evidence):
			copyRef.Role = "effect"
		default:
			copyRef.Role = "propagation"
		}
		evidence = appendUniqueLogicEvidence(evidence, copyRef)
	}
	for _, ref := range calls {
		evidence = appendUniqueLogicEvidence(evidence, ref)
		if len(evidence) >= 12 {
			break
		}
	}
	for _, ref := range config {
		evidence = appendUniqueLogicEvidence(evidence, ref)
		if len(evidence) >= 16 {
			break
		}
	}
	return businessLogicHypothesis{
		Kind: kind, Title: title, CWE: cwe, Severity: severity, FilePath: endpoint.filePath, Line: line,
		Function: endpoint.name, Invariant: invariant, MissingControl: missing, Evidence: evidence,
		Counterexample: "请核对全局 Filter/Interceptor/AOP、Service 实现、Mapper/Feign 查询、租户插件、支付回调配置及数据库约束是否构成反例",
		Confidence:     0.74,
	}
}

func appendUniqueLogicEvidence(values []logicEvidenceRef, candidate logicEvidenceRef) []logicEvidenceRef {
	for _, value := range values {
		if value.FilePath == candidate.FilePath && value.Line == candidate.Line && value.Role == candidate.Role {
			return values
		}
	}
	return append(values, candidate)
}

func deduplicateLogicHypotheses(values []businessLogicHypothesis) []businessLogicHypothesis {
	seen := make(map[string]bool)
	result := make([]businessLogicHypothesis, 0, len(values))
	for _, value := range values {
		key := strings.ToLower(strings.Join([]string{value.FilePath, value.Function, value.Kind}, "|"))
		if seen[key] {
			continue
		}
		seen[key] = true
		result = append(result, value)
	}
	sort.SliceStable(result, func(i, j int) bool {
		if result[i].FilePath != result[j].FilePath {
			return result[i].FilePath < result[j].FilePath
		}
		if result[i].Line != result[j].Line {
			return result[i].Line < result[j].Line
		}
		return result[i].Kind < result[j].Kind
	})
	return result
}

func (fn logicFunction) text() string {
	parts := make([]string, 0, len(fn.lines)+1)
	parts = append(parts, fn.name)
	for _, line := range fn.lines {
		parts = append(parts, line.text)
	}
	return strings.Join(parts, "\n")
}

func newLogicHypothesis(kind, title, cwe, severity string, fn logicFunction, primary *logicLine, invariant, missing string, refs ...*logicLine) businessLogicHypothesis {
	if primary == nil {
		primary = fn.entry
	}
	line := fn.startLine
	if primary != nil {
		line = primary.number
	}
	evidence := make([]logicEvidenceRef, 0, len(refs)+3)
	if fn.entry != nil {
		evidence = append(evidence, evidenceRef("entry", fn.entry, fn.filePath))
	}
	if fn.subject != nil {
		evidence = append(evidence, evidenceRef("subject", fn.subject, fn.filePath))
	}
	for _, ref := range refs {
		if ref == nil {
			continue
		}
		role := "object"
		switch {
		case kind == "race_condition" && logicCheckPattern.MatchString(ref.text):
			role = "state_check"
		case logicStateCheck.MatchString(ref.text):
			role = "state_check"
		case logicCommitPattern.MatchString(ref.text), logicMutationPattern.MatchString(ref.text):
			role = "effect"
		case logicExternalInput.MatchString(ref.text):
			role = "object"
		}
		evidence = append(evidence, evidenceRef(role, ref, fn.filePath))
	}
	if fn.guard != nil {
		evidence = append(evidence, evidenceRef("guard", fn.guard, fn.filePath))
	}
	if fn.commit != nil {
		evidence = append(evidence, evidenceRef("commit", fn.commit, fn.filePath))
	}
	evidence = dedupeLogicEvidence(evidence)
	return businessLogicHypothesis{
		Kind: kind, Title: title, CWE: cwe, Severity: severity, FilePath: fn.filePath, Line: line,
		Function: fn.name, Invariant: invariant, MissingControl: missing, Evidence: evidence, Confidence: 0.64,
	}
}

func newRoleBasedLogicHypothesis(kind, title, cwe, severity string, fn logicFunction, primary *logicLine, invariant, missing string, evidence []logicEvidenceRef) businessLogicHypothesis {
	line := fn.startLine
	if primary != nil {
		line = primary.number
	}
	return businessLogicHypothesis{
		Kind: kind, Title: title, CWE: cwe, Severity: severity, FilePath: fn.filePath, Line: line,
		Function: fn.name, Invariant: invariant, MissingControl: missing, Evidence: dedupeLogicEvidence(evidence),
		Counterexample: "请检查路由中间件、调用方输出过滤、认证 Provider/角色映射和框架全局策略是否构成反例",
		Confidence:     0.78,
	}
}

func evidenceRef(role string, line *logicLine, filePath string) logicEvidenceRef {
	if line == nil {
		return logicEvidenceRef{}
	}
	name := logicEvidenceName(line.text)
	return logicEvidenceRef{Role: role, Name: name, FilePath: filePath, Line: line.number, Evidence: line.text}
}

func logicEvidenceName(value string) string {
	identifiers := regexp.MustCompile(`[A-Za-z_$][\w$]*`).FindAllString(value, -1)
	for index := len(identifiers) - 1; index >= 0; index-- {
		candidate := identifiers[index]
		if !logicEvidenceKeyword(strings.ToLower(candidate)) {
			return candidate
		}
	}
	return "business_operation"
}

func logicEvidenceKeyword(value string) bool {
	switch value {
	case "if", "else", "return", "public", "private", "protected", "static", "final", "func", "def", "true", "false", "null", "nil", "string", "long", "int", "error":
		return true
	default:
		return false
	}
}

func dedupeLogicEvidence(values []logicEvidenceRef) []logicEvidenceRef {
	seen := make(map[string]bool)
	result := make([]logicEvidenceRef, 0, len(values))
	for _, value := range values {
		if value.Line < 1 || strings.TrimSpace(value.Evidence) == "" {
			continue
		}
		key := fmt.Sprintf("%s:%d:%s", value.FilePath, value.Line, value.Role)
		if seen[key] {
			continue
		}
		seen[key] = true
		result = append(result, value)
	}
	return result
}

func logicResourceKey(name string) string {
	value := strings.ToLower(name)
	for _, action := range []string{"get", "list", "find", "query", "read", "create", "add", "save", "update", "edit", "delete", "remove", "approve", "cancel", "refund", "admin", "handler", "controller", "byid"} {
		value = strings.ReplaceAll(value, action, "")
	}
	value = regexp.MustCompile(`[^a-z0-9]+`).ReplaceAllString(value, "")
	if len(value) < 3 {
		return ""
	}
	return value
}

func logicFunctionForHypothesis(functions []logicFunction, hypothesis businessLogicHypothesis) logicFunction {
	for _, fn := range functions {
		if fn.filePath == hypothesis.FilePath && fn.name == hypothesis.Function && hypothesis.Line >= fn.startLine && hypothesis.Line <= fn.endLine {
			return fn
		}
	}
	var best *logicFunction
	for i := range functions {
		fn := &functions[i]
		if fn.filePath != hypothesis.FilePath || hypothesis.Line < fn.startLine || hypothesis.Line > fn.endLine {
			continue
		}
		if best == nil || (fn.endLine-fn.startLine) < (best.endLine-best.startLine) {
			best = fn
		}
	}
	if best != nil {
		return *best
	}
	return logicFunction{filePath: hypothesis.FilePath, name: hypothesis.Function, startLine: hypothesis.Line, endLine: hypothesis.Line}
}

func logicHypothesisAnchorSnippet(fn logicFunction, hypothesis businessLogicHypothesis) string {
	if len(fn.lines) > 0 {
		window := make([]string, 0, 5)
		for _, line := range fn.lines {
			if line.number >= hypothesis.Line-2 && line.number <= hypothesis.Line+2 && strings.TrimSpace(line.text) != "" {
				window = append(window, line.text)
			}
		}
		if len(window) > 0 {
			return strings.Join(window, "\n")
		}
	}
	for _, ref := range hypothesis.Evidence {
		if ref.FilePath == hypothesis.FilePath && ref.Line == hypothesis.Line && strings.TrimSpace(ref.Evidence) != "" {
			return strings.TrimSpace(ref.Evidence)
		}
	}
	for _, ref := range hypothesis.Evidence {
		if strings.TrimSpace(ref.Evidence) != "" {
			return strings.TrimSpace(ref.Evidence)
		}
	}
	if len(fn.lines) > 0 {
		limit := min(5, len(fn.lines))
		fallback := make([]string, 0, limit)
		for i := 0; i < limit; i++ {
			if strings.TrimSpace(fn.lines[i].text) != "" {
				fallback = append(fallback, fn.lines[i].text)
			}
		}
		return strings.Join(fallback, "\n")
	}
	return ""
}

func logicHypothesisFinding(task *models.ScanTask, graph businessSemanticGraph, hypothesis businessLogicHypothesis, fn logicFunction, functions []logicFunction, selection scanSelectionConfig, prepared ...*logicPreparationIndex) models.Finding {
	chainNodes := make([]ai.FindingChainNode, 0, len(hypothesis.Evidence))
	flowSteps := make([]string, 0, len(hypothesis.Evidence))
	functionName := firstNonEmpty(hypothesis.Function, fn.name)
	functionCode := ""
	if len(fn.lines) > 0 {
		codeLines := make([]string, 0, len(fn.lines))
		for _, line := range fn.lines {
			codeLines = append(codeLines, line.text)
		}
		functionCode = strings.Join(codeLines, "\n")
	}
	snippet := logicHypothesisAnchorSnippet(fn, hypothesis)
	for _, ref := range hypothesis.Evidence {
		refCode, refStart := "", 0
		owners := functions
		if len(prepared) > 0 {
			owners = prepared[0].byFile[ref.FilePath]
		}
		for _, owner := range owners {
			if owner.filePath == ref.FilePath && ref.Line >= owner.startLine && ref.Line <= owner.endLine {
				refCode, refStart = owner.text(), owner.startLine
				break
			}
		}
		chainNodes = append(chainNodes, ai.FindingChainNode{
			Role: ref.Role, Name: ref.Name, FilePath: ref.FilePath, Line: ref.Line,
			Evidence: ref.Evidence, FunctionCode: refCode, FunctionStartLine: refStart,
		})
		flowSteps = append(flowSteps, fmt.Sprintf("%s: %s in %s (line %d)", ref.Role, ref.Evidence, functionName, ref.Line))
	}
	description := fmt.Sprintf("确定性业务语义分析发现一个需要复核的逻辑漏洞候选。应满足的业务约束：%s。当前证据：%s。", hypothesis.Invariant, hypothesis.MissingControl)
	if hypothesis.Counterexample != "" {
		description += " 差分证据：" + hypothesis.Counterexample + "。"
	}
	if len(selection.BusinessInvariants) > 0 {
		description += " 复核时还必须验证项目配置的业务约束，不得仅凭局部代码确认漏洞。"
	}
	poc := logicVerificationPlan(hypothesis, selection.LogicDynamicValidation)
	contextFunctions := functions
	if len(prepared) > 0 {
		contextFunctions = prepared[0].contextFunctions(fn)
	}
	codeContext := logicCrossLayerContext(fn, contextFunctions, selection.BusinessInvariants)
	for _, node := range chainNodes {
		codeContext += fmt.Sprintf("\nEXACT HYPOTHESIS EVIDENCE %s:%d (%s):\n%s\n%s\n", node.FilePath, node.Line, node.Role, node.Evidence, node.FunctionCode)
	}
	evidencePayload := map[string]interface{}{
		"logic_semantic": map[string]interface{}{
			"graph_version": graph.Version, "source_fingerprint": graph.SourceFingerprint,
			"mode": graph.Mode, "kind": hypothesis.Kind, "required_invariant": hypothesis.Invariant,
			"missing_or_unproven_control": hypothesis.MissingControl, "counterexample": hypothesis.Counterexample,
			"eligible_files": graph.EligibleFiles, "processed_files": graph.Files,
			"skipped_files": graph.SkippedFiles, "coverage_complete": graph.CoverageComplete,
			"coverage_percent": graph.CoveragePercent, "source_shards": graph.SourceShards,
		},
		"evidence_scanners": []string{"logic_semantic"},
	}
	evidenceJSON, _ := json.Marshal(evidencePayload)
	chainJSON, _ := json.Marshal(chainNodes)
	tagsJSON, _ := json.Marshal([]string{"business_logic", "logic:" + hypothesis.Kind, "logic_mode:" + graph.Mode})
	return models.Finding{
		ScanTaskID: task.ID, ProjectID: task.ProjectID, FilePath: hypothesis.FilePath,
		LineNumber: hypothesis.Line, EndLine: hypothesis.Line, Severity: hypothesis.Severity,
		Dimension: "security", Category: hypothesis.Title, VulnerabilityType: hypothesis.Title,
		Title: hypothesis.Title, Scanner: "logic_semantic", Description: description,
		DataFlow: strings.Join(flowSteps, " → "), FunctionName: functionName,
		CodeSnippet: snippet, FunctionCode: functionCode, CodeContext: codeContext,
		Suggestion: logicRemediation(hypothesis.Kind), POC: poc,
		CWE: hypothesis.CWE, Status: "open", VerificationStatus: "needs_review",
		VerificationReason: "逻辑候选尚未完成全局权限、AOP/中间件、租户插件、数据库约束和跨接口反例检查。",
		Confidence:         hypothesis.Confidence, ChainNodes: string(chainJSON), DataFlowPath: string(chainJSON),
		EvidenceJSON: string(evidenceJSON), Tags: string(tagsJSON),
	}
}

func logicCrossLayerContext(target logicFunction, functions []logicFunction, invariants []string) string {
	resource := logicResourceKey(target.name)
	selected := make([]logicFunction, 0, 6)
	for _, candidate := range functions {
		if candidate.filePath == target.filePath && candidate.startLine == target.startLine {
			continue
		}
		candidateResource := logicResourceKey(candidate.name)
		related := resource != "" && candidateResource == resource
		control := logicGlobalControlFunction(candidate)
		if !related && !control {
			continue
		}
		selected = append(selected, candidate)
		if len(selected) >= 6 {
			break
		}
	}
	var builder strings.Builder
	if len(invariants) > 0 {
		builder.WriteString("PROJECT BUSINESS INVARIANTS:\n- ")
		builder.WriteString(strings.Join(invariants, "\n- "))
		builder.WriteString("\n\n")
	}
	builder.WriteString("CROSS-LAYER COUNTEREXAMPLE SLICE (absence here is not proof; inspect omitted global configuration before confirming):\n")
	if len(selected) == 0 {
		builder.WriteString("No source-linked sibling/control function was found in the deterministic graph. Check middleware, AOP/policy, ORM tenant/data-scope plugins, and database constraints before confirming.\n")
		return strings.TrimSpace(builder.String())
	}
	for _, fn := range selected {
		builder.WriteString(fmt.Sprintf("File: %s, function: %s, lines %d-%d\n", fn.filePath, fn.name, fn.startLine, fn.endLine))
		for _, line := range fn.lines {
			builder.WriteString(fmt.Sprintf("Line %d | %s\n", line.number, line.text))
		}
		builder.WriteString("\n")
	}
	return strings.TrimSpace(builder.String())
}

func logicGlobalControlFunction(fn logicFunction) bool {
	pathText := strings.ToLower(fn.filePath)
	nameText := strings.ToLower(fn.name)
	if textContainsAny(pathText, "middleware", "interceptor", "filter", "security", "authorization", "policy", "permission", "tenant", "datascope", "data_scope") {
		return fn.guard != nil || fn.subject != nil || logicAtomicDefense.MatchString(fn.text()) || logicReplayDefense.MatchString(fn.text())
	}
	return textContainsAny(nameText, "authorize", "permission", "policy", "tenant", "datascope", "idempot", "transaction") &&
		(fn.guard != nil || fn.stateCheck != nil || logicAtomicDefense.MatchString(fn.text()) || logicReplayDefense.MatchString(fn.text()))
}

func logicVerificationPlan(hypothesis businessLogicHypothesis, mode string) string {
	base := fmt.Sprintf("验证目标：%s。使用普通权限主体调用 %s:%d 的 %s，并准备一个符合业务约束的正常对照请求。", hypothesis.Title, hypothesis.FilePath, hypothesis.Line, hypothesis.Function)
	if mode != "plan" {
		return base + " 先核对全局授权、租户过滤、状态机、事务/唯一约束；证据不足时保持待人工复核。"
	}
	steps := []string{
		base,
		"1. 在隔离测试环境准备两个不同用户/租户和各自资源，记录对象 ID、初始状态、金额与余额。",
		"2. 发送正常对照请求，确认合法主体、合法状态和服务端计算值能够成功。",
		"3. 仅改变对象 ID、角色、目标状态、金额或 requestId，构造越权/跳步/篡改/重复请求。",
		"4. 对可重复或并发操作同时发送至少两个相同请求，核对数据库最终状态、扣减次数和唯一约束。",
		"5. 漏洞现象：异常请求成功产生敏感效果；修复后异常请求必须被拒绝或幂等处理，正常对照仍成功。",
	}
	return strings.Join(steps, "\n")
}

func logicRemediation(kind string) string {
	switch kind {
	case "weak_recovery_token":
		return "使用密码学安全随机源生成足够熵的验证令牌，服务端保存令牌摘要并绑定账号和用途；设置过期、原子消费及尝试限额。"
	case "object_authorization":
		return "在服务端以当前用户/租户和对象 ID 联合查询资源，并在敏感效果发生前执行统一对象级授权；同时覆盖批量和嵌套接口。"
	case "function_authorization", "role_escalation":
		return "在入口与服务层执行明确的角色/权限策略，角色和权限字段仅允许受信任的管理流程修改，并记录审计日志。"
	case "mass_assignment":
		return "使用专用请求 DTO 和显式字段映射；金额、状态、角色、权限、ownerId、tenantId 等字段必须由服务端赋值。"
	case "workflow_bypass":
		return "集中定义允许的状态迁移，原子校验当前状态、操作者和必需前置步骤，再提交目标状态。"
	case "payment_workflow":
		return "移除客户端可直接推进支付成功的路径；仅接受验签后的渠道回调，并核对订单归属、实付金额、商户字段、原状态和幂等键。"
	case "account_recovery":
		return "验证码或重置令牌只通过可信通道投递，不得返回或记录；绑定账号和用途，设置短时有效、尝试限额，并在改密事务中原子消费。"
	case "unrestricted_upload":
		return "校验上传身份、大小、扩展名、MIME 和魔数，服务端生成对象名，使用私有存储策略并在开放读取前完成内容扫描。"
	case "single_use":
		return "使用服务端幂等键、一次性消费标记和数据库唯一约束，并在同一事务中检查与提交。"
	case "price_tampering":
		return "只接收商品/方案标识和数量，金额、价格、折扣与手续费由服务端可信数据重新计算并在提交前复核。"
	case "race_condition":
		return "将读-校验-写放入同一事务，使用行锁、乐观版本或带条件的原子 UPDATE，并检查实际受影响行数。"
	case "unverified_password_change":
		return "已登录用户的自助改密接口必须要求提交并服务端校验当前旧密码（如 bcrypt.compare），改密成功后使旧会话或令牌失效。"
	case "observable_response_discrepancy":
		return "统一登录失败的 HTTP 状态码、响应结构与提示文案（如统一返回 401 及“账号或密码错误”），并对不存在账户执行等时伪哈希比较。"
	case "unchecked_null_dereference":
		return "在解构或访问 findOne 等可能返回 null 的查询结果属性前先执行显式判空（如 if (!doc) return res.status(404)...）或使用可选链安全兜底。"
	default:
		return "在敏感效果前集中执行可测试的业务约束，并增加拒绝路径、正常对照和并发回归测试。"
	}
}

var (
	logicPasswordChangeHandlerRE = regexp.MustCompile(`(?i)^(?:updateProfilePassword|changePassword|updatePassword|modifyPassword|changePwd|updatePwd)$`)
	logicResetTokenFlowRE        = regexp.MustCompile(`(?i)\b(?:resetToken|reset_token|recoveryToken|verifyToken|forgotPassword|forgetPassword|resetPassword)\b`)
	logicCurrentPasswordCheckRE  = regexp.MustCompile(`(?i)\b(?:oldPassword|old_password|currentPassword|current_password|originalPassword|existingPassword|validPassword|comparePassword|checkPassword|verifyPassword|isPasswordMatch|passwordMatches)\b|bcrypt\.compare(?:Sync)?\s*\(|argon2\.verify\s*\(`)
	logicPasswordPersistWriteRE  = regexp.MustCompile(`(?i)\b(?:findOneAndUpdate|updateOne|updateById|\.save|setPassword|updatePassword)\s*\(`)
	logicPasswordHashComputeRE   = regexp.MustCompile(`(?i)\b(?:generateHash|hashSync|bcrypt\.hash|argon2\.hash|pbkdf2(?:Sync)?)\s*\(`)

	logicLoginHandlerRE          = regexp.MustCompile(`(?i)^(?:login|signIn|signin|authenticate|userLogin|adminLogin|memberLogin)$`)
	logicLoginCredentialInputRE  = regexp.MustCompile(`(?i)\bpassword\b`)
	logicMissingUserGuardRE      = regexp.MustCompile(`^\s*if\s*\(\s*(?:!\s*([A-Za-z_$][\w$]*)|([A-Za-z_$][\w$]*)\s*(?:===?|==)\s*(?:null|undefined))\s*\)`)
	logicAccountNotFoundRespRE   = regexp.MustCompile(`(?i)(?:\.status\s*\(\s*404\s*\)|no\s+account\b|user\s+not\s+found|account\s+(?:not\s+found|does\s+not\s+exist)|not\s+registered|账号不存在|用户不存在|未注册)`)
	logicCredentialMismatchCueRE = regexp.MustCompile(`(?i)(?:\.status\s*\(\s*(?:400|401|403|409)\s*\)|invalid\s+credentials|wrong\s+password|incorrect\s+password|invalid\s+password|account\s+is\s+disabled|密码错误|凭据无效|账号已禁用)`)
	logicStatusResponseLineRE    = regexp.MustCompile(`(?i)\b(?:res|response|ctx|c)\.(?:status|json|send)\s*\(`)

	logicNullableFindOneAssignRE = regexp.MustCompile(`^\s*(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*await\s+[^\n;]*\bfindOne\s*\(`)
)

func detectUnverifiedPasswordChangeHypothesis(fn logicFunction) *businessLogicHypothesis {
	if len(fn.lines) == 0 {
		return nil
	}
	stem := strings.TrimSuffix(filepath.Base(fn.filePath), filepath.Ext(fn.filePath))
	if !logicPasswordChangeHandlerRE.MatchString(fn.name) && !logicPasswordChangeHandlerRE.MatchString(stem) {
		return nil
	}
	bodyText := fn.text()
	if logicResetTokenFlowRE.MatchString(bodyText) || logicCurrentPasswordCheckRE.MatchString(bodyText) {
		return nil
	}
	if !strings.Contains(strings.ToLower(bodyText), "password") {
		return nil
	}
	writeLine := firstLogicBodyLine(fn.lines, logicPasswordPersistWriteRE)
	hashLine := firstLogicBodyLine(fn.lines, logicPasswordHashComputeRE)
	primary := writeLine
	if primary == nil {
		primary = hashLine
	}
	if primary == nil {
		return nil
	}
	entryLine := fn.entry
	if entryLine == nil {
		entryLine = &fn.lines[0]
	}
	objectLine := hashLine
	if objectLine == nil {
		objectLine = entryLine
	}
	refs := []logicEvidenceRef{
		evidenceRef("entry", entryLine, fn.filePath),
		{Role: "object", Name: "password", FilePath: fn.filePath, Line: objectLine.number, Evidence: objectLine.text},
		{Role: "effect", Name: logicEvidenceName(primary.text), FilePath: fn.filePath, Line: primary.number, Evidence: primary.text},
	}
	item := newRoleBasedLogicHypothesis(
		"unverified_password_change",
		"修改密码未校验当前旧密码",
		"CWE-620",
		"high",
		fn,
		primary,
		"已认证用户的密码修改操作必须接收并校验当前旧密码，防止会话劫持或短暂未锁屏场景下直接接管账户",
		"密码更新处理函数直接哈希并持久化新密码，函数体中未发现 oldPassword/currentPassword 读取或 bcrypt.compare/validPassword 校验",
		refs,
	)
	item.Counterexample = "请核对路由前置中间件、独立鉴权步骤或管理员代改密接口定位（若属于管理员重置下属密码且有严格管理员角色校验则需区分说明）"
	return &item
}

func detectLoginResponseDiscrepancyHypothesis(fn logicFunction, allFunctions []logicFunction) *businessLogicHypothesis {
	if len(fn.lines) == 0 {
		return nil
	}
	stem := strings.TrimSuffix(filepath.Base(fn.filePath), filepath.Ext(fn.filePath))
	if !logicLoginHandlerRE.MatchString(fn.name) && !logicLoginHandlerRE.MatchString(stem) {
		return nil
	}
	bodyText := fn.text()
	if !logicLoginCredentialInputRE.MatchString(bodyText) {
		return nil
	}
	var guardLine *logicLine
	var notFoundRespLine *logicLine
	for i := 0; i < len(fn.lines); i++ {
		if !logicMissingUserGuardRE.MatchString(fn.lines[i].text) {
			continue
		}
		windowEnd := min(len(fn.lines)-1, i+6)
		windowParts := make([]string, 0, windowEnd-i+1)
		var respCandidate *logicLine
		for j := i; j <= windowEnd; j++ {
			windowParts = append(windowParts, fn.lines[j].text)
			if respCandidate == nil && (strings.Contains(strings.ToLower(fn.lines[j].text), "status(404)") || logicStatusResponseLineRE.MatchString(fn.lines[j].text)) {
				lineCopy := fn.lines[j]
				respCandidate = &lineCopy
			}
			if j > i && strings.Contains(fn.lines[j].text, "}") && respCandidate != nil {
				break
			}
		}
		if logicAccountNotFoundRespRE.MatchString(strings.Join(windowParts, " ")) {
			gCopy := fn.lines[i]
			guardLine = &gCopy
			if respCandidate != nil {
				notFoundRespLine = respCandidate
			} else {
				notFoundRespLine = &gCopy
			}
			break
		}
	}
	if notFoundRespLine == nil {
		return nil
	}

	var contrastRef *logicEvidenceRef
	for i := 0; i < len(fn.lines); i++ {
		if fn.lines[i].number >= guardLine.number && fn.lines[i].number <= notFoundRespLine.number+3 {
			continue
		}
		windowEnd := min(len(fn.lines)-1, i+4)
		joined := fn.lines[i].text
		for j := i + 1; j <= windowEnd; j++ {
			joined += " " + fn.lines[j].text
		}
		if logicCredentialMismatchCueRE.MatchString(joined) && logicStatusResponseLineRE.MatchString(fn.lines[i].text) {
			contrastRef = &logicEvidenceRef{
				Role: "commit", Name: "credential_error_response",
				FilePath: fn.filePath, Line: fn.lines[i].number, Evidence: fn.lines[i].text,
			}
			break
		}
	}
	if contrastRef == nil {
		for _, call := range fn.calls {
			for _, candidate := range allFunctions {
				if !strings.EqualFold(candidate.name, call.name) {
					continue
				}
				for i := 0; i < len(candidate.lines); i++ {
					windowEnd := min(len(candidate.lines)-1, i+4)
					joined := candidate.lines[i].text
					for j := i + 1; j <= windowEnd; j++ {
						joined += " " + candidate.lines[j].text
					}
					if logicCredentialMismatchCueRE.MatchString(joined) && logicStatusResponseLineRE.MatchString(candidate.lines[i].text) {
						contrastRef = &logicEvidenceRef{
							Role: "commit", Name: candidate.name,
							FilePath: candidate.filePath, Line: candidate.lines[i].number, Evidence: candidate.lines[i].text,
						}
						break
					}
				}
				if contrastRef != nil {
					break
				}
			}
			if contrastRef != nil {
				break
			}
		}
	}
	if contrastRef == nil {
		return nil
	}

	entryLine := fn.entry
	if entryLine == nil {
		entryLine = &fn.lines[0]
	}
	refs := []logicEvidenceRef{
		evidenceRef("entry", entryLine, fn.filePath),
		{Role: "state_check", Name: "missing_account_branch", FilePath: fn.filePath, Line: guardLine.number, Evidence: guardLine.text},
		{Role: "effect", Name: "account_not_found_response", FilePath: fn.filePath, Line: notFoundRespLine.number, Evidence: notFoundRespLine.text},
		*contrastRef,
	}
	item := newRoleBasedLogicHypothesis(
		"observable_response_discrepancy",
		"登录认证响应差异导致账户枚举",
		"CWE-204",
		"medium",
		fn,
		notFoundRespLine,
		"认证入口对账户不存在与密码/状态校验失败必须返回一致的状态码与通用错误提示，避免向未认证调用者暴露注册账户集合",
		"登录分支在 !user 时返回显式 404/账户未注册响应，而在后续密码或账户状态校验分支返回不同的状态码与文案",
		refs,
	)
	item.Counterexample = "请核对网关层或统一响应拦截器是否改写 404/403/409 登录错误响应，以及是否存在强验证码/严格速率限制缓解枚举风险"
	return &item
}

func detectUncheckedFindOneDereferenceHypotheses(fn logicFunction) []businessLogicHypothesis {
	if !isJavaScriptOrTypeScriptLogicPath(fn.filePath) || len(fn.lines) == 0 {
		return nil
	}
	var out []businessLogicHypothesis
	for i := 0; i < len(fn.lines); i++ {
		match := logicNullableFindOneAssignRE.FindStringSubmatch(fn.lines[i].text)
		if len(match) < 2 {
			continue
		}
		varName := match[1]
		stmtEnd := i
		parenDepth := strings.Count(fn.lines[i].text, "(") - strings.Count(fn.lines[i].text, ")")
		for stmtEnd+1 < len(fn.lines) && stmtEnd < i+10 {
			nextTrim := strings.TrimSpace(fn.lines[stmtEnd+1].text)
			if parenDepth > 0 || strings.HasPrefix(nextTrim, ".") {
				stmtEnd++
				parenDepth += strings.Count(fn.lines[stmtEnd].text, "(") - strings.Count(fn.lines[stmtEnd].text, ")")
				continue
			}
			break
		}

		rebindRE := regexp.MustCompile(`(?:^|[^\w$.])` + regexp.QuoteMeta(varName) + `\s*=\s*[^=]`)
		for cursor := stmtEnd + 1; cursor < len(fn.lines); cursor++ {
			lineText := strings.TrimSpace(fn.lines[cursor].text)
			if lineText == "" || nonExecutableEvidenceLine(lineText) {
				continue
			}
			guardPos := earliestNullGuardPosition(lineText, varName)
			derefPos := earliestNullUnsafeDerefPosition(lineText, varName)
			if guardPos >= 0 && (derefPos < 0 || guardPos < derefPos) {
				if strings.Contains(lineText, "if") || strings.Contains(lineText, "return") || strings.Contains(lineText, "throw") || strings.Contains(lineText, "assert") {
					break
				}
				continue
			}
			if derefPos >= 0 {
				entryLine := fn.entry
				if entryLine == nil {
					entryLine = &fn.lines[0]
				}
				assignLine := fn.lines[i]
				derefLine := fn.lines[cursor]
				refs := []logicEvidenceRef{
					evidenceRef("entry", entryLine, fn.filePath),
					{Role: "state_check", Name: varName, FilePath: fn.filePath, Line: assignLine.number, Evidence: assignLine.text},
					{Role: "effect", Name: varName, FilePath: fn.filePath, Line: derefLine.number, Evidence: derefLine.text},
				}
				item := newRoleBasedLogicHypothesis(
					"unchecked_null_dereference",
					"数据库单条查询结果未判空直接解引用",
					"CWE-476",
					"medium",
					fn,
					&derefLine,
					"Mongoose findOne 在记录不存在或软删除过滤不命中时返回 null，解构或访问其属性前必须先完成显式判空",
					fmt.Sprintf("变量 %s 来自 await *.findOne(...)，在完成 if (!%s) 判空或可选链保护前已在第 %d 行直接解构或访问属性", varName, varName, derefLine.number),
					refs,
				)
				item.Counterexample = "请检查前置中间件是否已保证该记录必然存在，或外层 try/catch 是否将其转换为预期业务响应而非 500 未处理异常"
				out = append(out, item)
				break
			}
			if rebindRE.MatchString(lineText) {
				break
			}
		}
	}
	return out
}

func earliestNullGuardPosition(lineText, varName string) int {
	escaped := regexp.QuoteMeta(varName)
	best := -1
	updateBest := func(pos int) {
		if pos >= 0 && (best < 0 || pos < best) {
			best = pos
		}
	}
	bangRE := regexp.MustCompile(`!\s*` + escaped + `\b`)
	for _, loc := range bangRE.FindAllStringIndex(lineText, -1) {
		rest := strings.TrimLeft(lineText[loc[1]:], " \t")
		if strings.HasPrefix(rest, ".") || strings.HasPrefix(rest, "?.") || strings.HasPrefix(rest, "[") {
			continue
		}
		updateBest(loc[0])
	}
	patterns := []*regexp.Regexp{
		regexp.MustCompile(`\b` + escaped + `\s*(?:===?|!==?)\s*(?:null|undefined)\b`),
		regexp.MustCompile(`\b(?:null|undefined)\s*(?:===?|!==?)\s*` + escaped + `\b`),
		regexp.MustCompile(`\bif\s*\(\s*` + escaped + `\s*(?:\)|&&|\|\|)`),
		regexp.MustCompile(`\b` + escaped + `\s*&&`),
		regexp.MustCompile(`\b(?:Boolean|assert|invariant)\s*\(\s*` + escaped + `\s*\)`),
	}
	for _, re := range patterns {
		if loc := re.FindStringIndex(lineText); len(loc) == 2 {
			updateBest(loc[0])
		}
	}
	ternaryRE := regexp.MustCompile(`\b` + escaped + `\s*\?`)
	for _, loc := range ternaryRE.FindAllStringIndex(lineText, -1) {
		if loc[1] < len(lineText) && lineText[loc[1]] == '.' {
			continue
		}
		updateBest(loc[0])
	}
	return best
}

func earliestNullUnsafeDerefPosition(lineText, varName string) int {
	escaped := regexp.QuoteMeta(varName)
	best := -1
	updateBest := func(pos int) {
		if pos >= 0 && (best < 0 || pos < best) {
			best = pos
		}
	}
	dotRE := regexp.MustCompile(`\b` + escaped + `\s*(\??\.)\s*[A-Za-z_$][\w$]*`)
	for _, sub := range dotRE.FindAllStringSubmatchIndex(lineText, -1) {
		if len(sub) >= 4 {
			op := lineText[sub[2]:sub[3]]
			if op == "." {
				updateBest(sub[0])
			}
		}
	}
	destructRE := regexp.MustCompile(`(?:const|let|var)\s*\{[^}=]+\}\s*=\s*` + escaped + `\b`)
	for _, loc := range destructRE.FindAllStringIndex(lineText, -1) {
		rest := strings.TrimLeft(lineText[loc[1]:], " \t")
		if strings.HasPrefix(rest, "||") || strings.HasPrefix(rest, "??") {
			continue
		}
		updateBest(loc[0])
	}
	return best
}
