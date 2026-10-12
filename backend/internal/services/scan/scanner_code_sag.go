package scan

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
	"gorm.io/gorm"
)

type codeSagEvent struct {
	ID         string
	Kind       string
	Label      string
	FilePath   string
	LineStart  int
	LineEnd    int
	Code       string
	RiskTypes  []string
	Metadata   map[string]string
	Confidence float64
}

type codeSagRelation struct {
	SourceID   string
	TargetID   string
	Type       string
	Evidence   string
	Confidence float64
}

type codeSagGraph struct {
	Coverage           sourceAnalysisCoverage
	Events             []codeSagEvent
	Relations          []codeSagRelation
	Files              map[string]string
	CandidateFiles     int
	ProcessedFiles     int
	FilesTruncated     bool
	RelationsTruncated bool
}

type codeSagGraphIndex struct {
	eventsByID   map[string]codeSagEvent
	outgoing     map[string][]codeSagRelation
	incoming     map[string][]codeSagRelation
	eventsByFile map[string][]codeSagEvent
	seeds        []codeSagEvent
	related      map[string][]codeSagEvent
	seedsByPath  map[string][]codeSagEvent
}

const (
	defaultCodeSagMaxFiles     = 2000
	defaultCodeSagMaxRelations = 100000
	defaultCodeSagMaxSeeds     = 64
	defaultCodeSagMaxRelated   = 256
	defaultCodeSagMaxFindings  = 128
	defaultCodeSagTimeout      = 3 * time.Minute
)

var codeSagGate struct {
	once  sync.Once
	slots chan struct{}
}

type codeSagDossier struct {
	ID                   string
	Title                string
	Score                float64
	Entry                *codeSagEvent
	Sources              []codeSagEvent
	Sinks                []codeSagEvent
	Defenses             []codeSagEvent
	Authorization        []codeSagEvent
	Calls                []codeSagEvent
	Definitions          []codeSagEvent
	RelatedEvents        []codeSagEvent
	RiskHypotheses       []string
	BusinessContext      codeSagBusinessContext
	CounterexampleChecks []string
}

type codeSagBusinessContext struct {
	ObjectIdentifiers     []string
	IDOnlyCalls           []codeSagEvent
	IDOnlySQL             []codeSagEvent
	OwnershipFilters      []codeSagEvent
	HasExplicitAuthz      bool
	HasServerSubject      bool
	MissingOwnershipCheck bool
}

var (
	codeSagEntryPatterns = []struct {
		re   *regexp.Regexp
		kind string
	}{
		{regexp.MustCompile(`(?i)@(?:Get|Post|Put|Delete|Patch|Request)Mapping\b`), "spring_route"},
		{regexp.MustCompile(`(?i)\b(?:app|router)\.(?:get|post|put|delete|patch|use)\s*\(`), "node_route"},
		{regexp.MustCompile(`(?i)@(?:app|router|bp)\.(?:route|get|post|put|delete|patch)\s*\(`), "python_route"},
		{regexp.MustCompile(`(?i)\b(?:path|re_path|url)\s*\(`), "django_route"},
		{regexp.MustCompile(`(?i)\bRoute::(?:get|post|put|delete|patch|any)\s*\(`), "php_route"},
		{regexp.MustCompile(`(?i)\[(?:HttpGet|HttpPost|HttpPut|HttpDelete|Route)\b`), "dotnet_route"},
	}
	codeSagSourcePatterns = []struct {
		re   *regexp.Regexp
		kind string
	}{
		{regexp.MustCompile(`(?i)@(?:Request(?:Param|Body|Header|Part)|PathVariable)|HttpServletRequest|getParameter\s*\(`), "http_input"},
		{regexp.MustCompile(`(?i)\b(?:req|request)\.(?:query|body|params|headers|cookies)\b`), "http_input"},
		{regexp.MustCompile(`(?i)\b(?:request|flask\.request)\.(?:args|form|json|files|headers|cookies)\b`), "http_input"},
		{regexp.MustCompile(`(?i)\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b`), "http_input"},
		{regexp.MustCompile(`(?i)\b(?:tenantId|orgId|ownerId|userId|accountId|fileId|orderId|projectId|roleId)\b`), "business_identifier"},
	}
	codeSagAuthzPatterns = []struct {
		re   *regexp.Regexp
		kind string
	}{
		{regexp.MustCompile(`(?i)@PreAuthorize|@PostAuthorize|@Secured|@RolesAllowed|RequiresPermissions|RequiresRoles`), "authz_annotation"},
		{regexp.MustCompile(`(?i)\b(?:hasRole|hasAuthority|hasPermission|checkPermission|authorize|isAdmin|currentUser|getCurrentUser|getLoginUser|SecurityContextHolder)\b`), "authz_check"},
		{regexp.MustCompile(`(?i)\b(?:tenantId|tenant_id|orgId|org_id|ownerId|owner_id|createdBy|created_by|userId|user_id|accountId|account_id)\b.*(?:==|equals|where|and|filter|eq\s*\()|(?:==|equals|where|and|filter|eq\s*\().*\b(?:tenantId|tenant_id|orgId|org_id|ownerId|owner_id|createdBy|created_by|userId|user_id|accountId|account_id)\b`), "ownership_check"},
	}
	codeSagDefensePatterns = []struct {
		risk string
		kind string
		re   *regexp.Regexp
	}{
		{"xss", "context_output_encoding", regexp.MustCompile(`(?i)Encode\.(?:forHtml|forHtmlAttribute|forJavaScript|forCss|forUriComponent)|encodeForHTML|htmlEscape|escapeHtml|htmlspecialchars\s*\(|DOMPurify\.sanitize|Jsoup\.clean|fn:escapeXml|<c:out\b|\bth:text\s*=|autoescape\s*=\s*(?:true|select_autoescape)`)},
		{"xss", "content_security_policy", regexp.MustCompile(`(?i)Content-Security-Policy`)},
		{"xss", "rejecting_input_allowlist", regexp.MustCompile(`(?i)\bif\s*\([^\n]*(?:matches\s*\(|Pattern\.matches|allowed\w*\.(?:contains|test)\s*\()`)},
		{"sql_injection", "parameterized_query", regexp.MustCompile(`(?i)\bprepareStatement\s*\(|\bset(?:String|Int|Long|Object|Date|Boolean)\s*\(|NamedParameterJdbcTemplate|#\{[^}]+\}`)},
		{"sql_injection", "identifier_allowlist", regexp.MustCompile(`(?i)\bif\s*\([^\n]*(?:allowed\w*\.(?:contains|test)\s*\(|switch\s*\()`)},
		{"path_traversal", "canonical_path", regexp.MustCompile(`(?i)getCanonical(?:File|Path)\s*\(|toRealPath\s*\(|\.normalize\s*\(\s*\)`)},
		{"path_traversal", "directory_boundary_check", regexp.MustCompile(`(?i)(?:startsWith|isWithin|isSubPath)\s*\(`)},
		{"ssrf", "destination_allowlist", regexp.MustCompile(`(?i)\bif\s*\([^\n]*(?:allowed(?:Hosts?|Domains?|Urls?)\.(?:contains|test)\s*\(|isAllowed(?:Host|Domain|Url)\s*\()`)},
		{"command_injection", "command_allowlist", regexp.MustCompile(`(?i)\bif\s*\([^\n]*(?:allowedCommands?\.(?:contains|test)\s*\(|isAllowedCommand\s*\()`)},
		{"open_redirect", "redirect_allowlist", regexp.MustCompile(`(?i)\bif\s*\([^\n]*(?:allowed(?:Hosts?|Domains?|Urls?)\.(?:contains|test)\s*\(|isAllowedRedirect\s*\()`)},
		{"deserialization", "deserialization_filter", regexp.MustCompile(`(?i)ObjectInputFilter|setObjectInputFilter|resolveClass\s*\([^)]*\)[^{]*\{`)},
	}
	codeSagSinkPatterns = []struct {
		risk string
		re   *regexp.Regexp
	}{
		{"sql_injection", regexp.MustCompile(`(?i)\$\{[^}]+\}|createStatement\s*\(|prepareStatement\s*\([^,)]*\+|execute(?:Query|Update)?\s*\([^)]*\+|queryFor(?:List|Object|Map)\s*\([^)]*\+|whereRaw\s*\(|orderByRaw\s*\(|cursor\.execute\s*\([^;\n]*(?:%|\+|format|f")`)},
		{"ssrf", regexp.MustCompile(`(?i)\b(?:RestTemplate|WebClient|HttpClient|OkHttpClient|FeignClient|URL|URI)\b|\.exchange\s*\(|\.getForObject\s*\(|requests\.(?:get|post|put|delete)\s*\(|axios\s*\(|fetch\s*\(|httpx\.|urllib\.request|http\.Get\s*\(`)},
		{"xss", regexp.MustCompile(`(?i)innerHTML|outerHTML|dangerouslySetInnerHTML|document\.write|v-html|\.html\s*\(|htmlspecialchars_decode|raw\s*[}]|safeHTML|(?:\bout\b|\bwriter\b|response\.getWriter\s*\(\s*\))\.(?:print|println|write|append)\s*\(`)},
		{"path_traversal", regexp.MustCompile(`(?i)new\s+File\s*\(|Paths\.get\s*\(|Path\.of\s*\(|FileInputStream\s*\(|Files\.(?:read|write|copy|delete)|readFile(?:Sync)?\s*\(|createReadStream\s*\(|send_file\s*\(|sendFile\s*\(|\bopen\s*\(`)},
		{"command_injection", regexp.MustCompile(`(?i)Runtime\.getRuntime\(\)\.exec|new\s+ProcessBuilder|ProcessBuilder\s*\(|child_process\.(?:exec|spawn|execFile)|\b(?:exec|system|popen|shell_exec|passthru)\s*\(|subprocess\.(?:Popen|run|call)|os\.system\s*\(`)},
		{"open_redirect", regexp.MustCompile(`(?i)\b(?:sendRedirect|redirect|Location|header\s*\(\s*["']Location:|router\.push|window\.location)\b`)},
		{"xxe", regexp.MustCompile(`(?i)DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|SAXReader|XMLReader|loadXML|simplexml_load_string`)},
		{"template_injection", regexp.MustCompile(`(?i)render_template_string|Template\s*\(|FreeMarker|Velocity|Thymeleaf|SpEL|OGNL|eval\s*\(|Function\s*\(`)},
		{"deserialization", regexp.MustCompile(`(?i)readObject\s*\(|ObjectInputStream|pickle\.loads?|yaml\.load\s*\(|JsonConvert\.DeserializeObject|BinaryFormatter|fastjson|JSON\.parseObject`)},
		{"nosql_injection", regexp.MustCompile(`(?i)\$where|\$regex|MongoTemplate|MongoCollection|\.find\s*\(|\.aggregate\s*\(`)},
		{"ldap_injection", regexp.MustCompile(`(?i)DirContext\.search|LdapTemplate\.search|ldap_search|\.search\s*\(`)},
		{"xpath_injection", regexp.MustCompile(`(?i)XPathFactory|xpath\.evaluate|selectNodes?\s*\(`)},
		{"response_splitting", regexp.MustCompile(`(?i)(?:setHeader|addHeader|writeHead)\s*\(`)},
		{"log_injection", regexp.MustCompile(`(?i)(?:logger|log)\.(?:trace|debug|info|warn|warning|error|fatal|printf|println|log)\s*\(`)},
		{"file_upload", regexp.MustCompile(`(?i)MultipartFile|transferTo\s*\(|FileOutputStream|writeFile\s*\(|move\s*\(`)},
		{"code_injection", regexp.MustCompile(`(?i)\b(?:eval|exec)\s*\(|ScriptEngine|GroovyShell|compile\s*\(`)},
		{"business_logic", regexp.MustCompile(`(?i)\b(?:deleteById|updateById|selectById|getById|findById|approve|reject|submit|cancel|pay|refund|charge|withdraw|download|export|grant|revoke|assignRole)\w*\s*\(`)},
	}
	codeSagCallPattern       = regexp.MustCompile(`\b([A-Za-z_][A-Za-z0-9_]*(?:Service|Mapper|Dao|DAO|Repository|Repo|Client|Template|Cache)?)\.([A-Za-z_][A-Za-z0-9_]*)\s*\(`)
	codeSagClassPattern      = regexp.MustCompile(`\b(?:class|interface|enum|record)\s+([A-Za-z_][A-Za-z0-9_]*)`)
	codeSagMethodPattern     = regexp.MustCompile(`(?i)\b(?:public|private|protected|static|async|def|function)?\s*(?:[\w<>\[\],?.]+\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*\([^;{}]*\)\s*(?:throws\s+[\w,\s]+)?\{?`)
	codeSagXMLStatement      = regexp.MustCompile(`(?i)<(?:select|insert|update|delete)\b[^>]*\bid=["']([^"']+)["']`)
	codeSagXMLStatementClose = regexp.MustCompile(`(?i)</(?:select|insert|update|delete)>`)
	codeSagRouteValue        = regexp.MustCompile(`(?:value\s*=\s*)?["'](/[^"']*)["']`)
	codeSagIdentifier        = regexp.MustCompile(`\b[A-Za-z_][A-Za-z0-9_]*(?:Id|IDs|Ids|Key|Name|Url|URL|Path|File|Tenant|Owner|User|Role|Permission)\b`)
	codeSagObjectIDMethod    = regexp.MustCompile(`(?i)\b(?:selectById|getById|findById|queryById|loadById|deleteById|updateById)\b`)
	codeSagOwnerTenant       = regexp.MustCompile(`(?i)\b(?:tenantId|tenant_id|orgId|org_id|ownerId|owner_id|createdBy|created_by|userId|user_id|accountId|account_id)\b`)
	codeSagSQLIDOnly         = regexp.MustCompile(`(?i)\bwhere\b[^;\n<]*(?:\bid\b|[a-z_]*_id)\s*=\s*(?:#\{|:\w+|\?)`)
	codeSagServerSubject     = regexp.MustCompile(`(?i)SecurityContextHolder|currentUser|getCurrentUser|getLoginUser|Authentication|Principal|loginUser`)
	codeSagTokenPattern      = regexp.MustCompile(`[A-Za-z_][A-Za-z0-9_.$-]{2,}|[\p{Han}]{2,}`)
)

var codeSagSourceExtensions = map[string]bool{
	".java": true, ".kt": true, ".kts": true, ".scala": true, ".py": true, ".js": true, ".jsx": true,
	".ts": true, ".tsx": true, ".vue": true, ".svelte": true, ".mjs": true, ".cjs": true,
	".go": true, ".php": true, ".phtml": true, ".rb": true, ".erb": true, ".cs": true, ".xml": true, ".sql": true,
	".html": true, ".htm": true, ".jsp": true, ".jspx": true, ".ftl": true, ".vm": true, ".twig": true, ".j2": true, ".pug": true,
	".yml": true, ".yaml": true, ".json": true, ".properties": true, ".toml": true, ".ini": true,
}

var codeSagExcludeDirs = map[string]bool{
	".git": true, ".hg": true, ".svn": true, "node_modules": true, "miniprogram_npm": true, "vendor": true,
	"dist": true, "build": true, "target": true, "__pycache__": true, ".pytest_cache": true,
	".venv": true, "venv": true, "coverage": true, ".vite": true, ".next": true,
	".nuxt": true, ".cache": true, ".turbo": true, "out": true, ".scannerwork": true,
}

func enrichFindingsWithCodeSAG(db *gorm.DB, task *models.ScanTask, codePath string, findings []models.Finding, semanticIndex ...*repositorySemanticIndex) []models.Finding {
	if len(findings) == 0 || strings.TrimSpace(codePath) == "" || !hasCodeSagRelevantFinding(findings) {
		return findings
	}
	baseCtx := context.Background()
	stop := func() {}
	if task != nil {
		baseCtx = activeScanContext(task.ID)
		if db != nil {
			baseCtx, stop = scanExecutionContext(db, task.ID)
		}
	}
	defer stop()

	maxFiles := codeSagMaxFiles()
	estimatedFiles := 0
	if task != nil {
		estimatedFiles = task.TotalFiles
	}
	timeout := codeSagTimeoutForFiles(estimatedFiles)
	verificationLimit := codeSagMaxFindings()
	recordAgentToolEvent(db, task, "verification", "code_sag", "started", 0,
		fmt.Sprintf("Code-SAG 已排队：全量源码索引（不按文件数截断），关系上限=%d，每个发现的种子上限=%d，每个种子的关联上限=%d，固定验证上限=%d，总执行预算=%s",
			codeSagMaxRelations(), codeSagMaxSeedsPerFinding(), codeSagMaxRelatedEvents(), verificationLimit, timeout))
	if !acquireCodeSagSlot(baseCtx) {
		return findings
	}
	defer releaseCodeSagSlot()
	// Code-SAG is optional enrichment. Keep an immutable copy so a wall-clock
	// deadline can never publish a machine-load-dependent prefix of dossiers.
	// The stage either commits the complete fixed candidate slice or commits
	// none of it.
	originalFindings := append([]models.Finding(nil), findings...)

	// The timeout is a budget for the complete optional enrichment stage, not
	// just graph construction. Previously the deadline was cancelled as soon as
	// the graph was ready, so dossier traversal could keep one of the two global
	// Code-SAG slots forever and leave later scans stuck in verification.
	stageCtx, cancelStage := context.WithTimeout(baseCtx, timeout)
	defer cancelStage()
	startedAt := time.Now()
	// Candidate paths are normalized, deduplicated and sorted before graph
	// construction. They are therefore stable across LLM wording changes while
	// ensuring that a configured file budget cannot evict the actual finding
	// files from the graph slice.
	focusPaths := codeSagFindingPaths(findings)
	graph, buildErr := buildCodeSagGraphContext(stageCtx, codePath, maxFiles, codeSagContextLines(), focusPaths, func(processed, total int) {
		if task != nil && (processed == total || processed%50 == 0) {
			log.Printf("[Scan %s] Code-SAG graph progress %d/%d files", task.ID, processed, total)
			recordAgentToolEvent(db, task, "verification", "code_sag", "running", 0,
				fmt.Sprintf("Code-SAG 图构建进度：文件=%d/%d", processed, total))
		}
	}, semanticIndex...)
	if task != nil {
		recordAgentCheckpoint(db, task.ID, "verification", "Verification Agent", "code_sag_source_coverage", graph.ProcessedFiles, map[string]interface{}{
			"coverage": graph.Coverage, "coverage_complete": buildErr == nil && graph.Coverage.complete(),
			"graph_build_complete": buildErr == nil && !graph.RelationsTruncated,
			"stage_budget_seconds": int(timeout / time.Second), "inventory_estimate": estimatedFiles,
		})
		if !graph.Coverage.complete() {
			recordScanNotice(db, task, fmt.Sprintf("Code-SAG 源码分析覆盖不完整：文件=%d/%d，原因=%v，未覆盖=%v", graph.Coverage.ProcessedFiles, graph.Coverage.EligibleFiles, graph.Coverage.SkipReasons, firstStrings(graph.Coverage.missingPaths(), 20)))
		}
	}
	if buildErr != nil {
		if baseCtx.Err() != nil || (errors.Is(buildErr, context.Canceled) && stageCtx.Err() != context.DeadlineExceeded) {
			return findings
		}
		if errors.Is(buildErr, context.DeadlineExceeded) || stageCtx.Err() == context.DeadlineExceeded {
			message := fmt.Sprintf("Code-SAG 已达到 %s 总执行预算；原始扫描发现已完整保留，任务继续收尾", timeout)
			recordAgentToolEvent(db, task, "verification", "code_sag", "completed", 0, message)
			return findings
		}
		message := fmt.Sprintf("Code-SAG 图构建在运行 %s 后停止：%v；原始扫描发现已保留", time.Since(startedAt).Round(time.Second), buildErr)
		recordScanWarning(db, task, message)
		recordAgentToolEvent(db, task, "verification", "code_sag", "failed", 0, message)
		return findings
	}
	if len(graph.Events) == 0 && len(graph.Files) == 0 {
		recordAgentToolEvent(db, task, "verification", "code_sag", "completed", 0, "Code-SAG 未发现可分析的代码图事件")
		return findings
	}
	graphDuration := time.Since(startedAt)
	if task != nil {
		recordAgentCheckpoint(db, task.ID, "verification", "Verification Agent", "code_sag_graph", graph.ProcessedFiles, map[string]interface{}{
			"candidate_files": graph.CandidateFiles, "processed_files": graph.ProcessedFiles,
			"events": len(graph.Events), "relations": len(graph.Relations),
			"files_truncated": graph.FilesTruncated, "relations_truncated": graph.RelationsTruncated,
			"duration_ms": graphDuration.Milliseconds(),
		})
		recordAgentToolEvent(db, task, "verification", "code_sag", "running", 0,
			fmt.Sprintf("Code-SAG 图已在 %s 内完成：文件=%d/%d，事件=%d，关系=%d",
				graphDuration.Round(time.Second), graph.ProcessedFiles, graph.CandidateFiles, len(graph.Events), len(graph.Relations)))
	}
	verificationIndices := codeSagVerificationIndicesForGraph(findings, graph)
	if len(verificationIndices) > verificationLimit {
		verificationIndices = verificationIndices[:verificationLimit]
	}
	index := newCodeSagGraphIndex(graph)
	enriched := 0
	suppressed := 0
	verified := 0
	reasonCounts := codeSagExclusionReasonCounts(findings)
	budgetExhausted := false
	required := len(codeSagVerificationIndices(findings))
	for _, i := range verificationIndices {
		if baseCtx.Err() != nil {
			return originalFindings
		}
		if stageCtx.Err() != nil {
			budgetExhausted = true
			break
		}
		verified++
		if task != nil && verified%25 == 0 {
			recordAgentToolEvent(db, task, "verification", "code_sag", "running", enriched,
				fmt.Sprintf("Code-SAG 发现验证进度：已验证=%d/%d（总候选=%d），已增强=%d", verified, len(verificationIndices), required, enriched))
		}
		relPath, exists := codeSagFindingFile(graph, findings[i].FilePath)
		if strings.TrimSpace(findings[i].FilePath) != "" && !exists {
			// A configured graph file budget must never turn a real finding into a
			// false positive merely because its file was outside the graph slice.
			if codeSagSourceFileExists(codePath, findings[i].FilePath) {
				reasonCounts["finding_file_not_in_graph"]++
				continue
			}
			findings[i].Status = "false_positive"
			if findings[i].Confidence <= 0 || findings[i].Confidence > 0.3 {
				findings[i].Confidence = 0.3
			}
			findings[i].Description = appendTextBlock(findings[i].Description, fmt.Sprintf("Code-SAG 多跳证据：引用文件不存在，按误报处理。文件：%s", normalizeRelativePath(findings[i].FilePath)))
			suppressed++
			reasonCounts["source_file_missing"]++
			continue
		}
		dossier, ok := bestCodeSagDossierContext(stageCtx, index, findings[i], relPath)
		if baseCtx.Err() != nil {
			return originalFindings
		}
		if stageCtx.Err() != nil {
			budgetExhausted = true
			break
		}
		if !ok {
			// A relation slice may be absent in generated code or framework glue.
			// Fall back to an exact-file dossier, but keep the same focus and score
			// requirements so unrelated keywords never become evidence.
			dossier, ok = localCodeSagDossier(index, findings[i], relPath)
		}
		if !ok {
			reasonCounts[codeSagDossierMissReason(index, findings[i], relPath)]++
			continue
		}
		findings[i] = applyCodeSagDossier(findings[i], dossier)
		enriched++
		reasonCounts["enriched"]++
	}
	if budgetExhausted {
		recordAgentToolEvent(db, task, "verification", "code_sag", "completed", 0,
			fmt.Sprintf("Code-SAG 已达到 %s 总执行预算，本轮部分增强已整体回滚：已尝试=%d/%d（总候选=%d），已计算增强=%d，已计算缺失文件=%d；原始扫描发现已完整保留",
				timeout, verified, len(verificationIndices), required, enriched, suppressed))
		return finalizeCodeSagStage(originalFindings, findings, false)
	}
	if task != nil && (enriched > 0 || suppressed > 0) {
		log.Printf("[Scan %s] Code-SAG enriched %d findings, suppressed %d missing-file findings", task.ID, enriched, suppressed)
	}
	remaining := required - verified
	if remaining > 0 {
		reasonCounts["fixed_budget_outside"] += remaining
	}
	reasonSummary := codeSagReasonSummary(reasonCounts)
	if task != nil {
		log.Printf("[Scan %s] Code-SAG candidate outcomes: %s", task.ID, reasonSummary)
		recordAgentCheckpoint(db, task.ID, "verification", "Verification Agent", "code_sag_candidate_outcomes", verified, map[string]interface{}{
			"required": required, "selected": len(verificationIndices), "verified": verified,
			"enriched": enriched, "outcomes": reasonCounts,
		})
	}
	recordAgentToolEvent(db, task, "verification", "code_sag", "completed", enriched,
		fmt.Sprintf("Code-SAG 已按固定候选预算完成：已检查=%d/%d（总候选=%d），固定预算外=%d，文件=%d/%d，事件=%d，关系=%d，已增强=%d，缺失文件=%d，候选结果=%s",
			verified, len(verificationIndices), required, remaining, graph.ProcessedFiles, graph.CandidateFiles, len(graph.Events), len(graph.Relations), enriched, suppressed, reasonSummary))
	return finalizeCodeSagStage(originalFindings, findings, true)
}

func finalizeCodeSagStage(original, candidate []models.Finding, complete bool) []models.Finding {
	if !complete {
		return original
	}
	return candidate
}

func newCodeSagStageContext(parent context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(parent, codeSagTimeout())
}

func codeSagVerificationIndices(findings []models.Finding) []int {
	indices := make([]int, 0, len(findings))
	for i := range findings {
		if codeSagRequiresVerification(findings[i]) {
			indices = append(indices, i)
		}
	}
	sort.SliceStable(indices, func(i, j int) bool {
		left := findings[indices[i]]
		right := findings[indices[j]]
		leftRank := scanSeverityRank(left.Severity)
		rightRank := scanSeverityRank(right.Severity)
		if leftRank != rightRank {
			return leftRank > rightRank
		}
		return stableFindingOrderKey(left) < stableFindingOrderKey(right)
	})
	return indices
}

func codeSagVerificationIndicesForGraph(findings []models.Finding, graph codeSagGraph) []int {
	indices := codeSagVerificationIndices(findings)
	sort.SliceStable(indices, func(i, j int) bool {
		_, leftExists := codeSagFindingFile(graph, findings[indices[i]].FilePath)
		_, rightExists := codeSagFindingFile(graph, findings[indices[j]].FilePath)
		if leftExists != rightExists {
			return leftExists
		}
		return false
	})
	return indices
}

func codeSagFindingsAtIndices(findings []models.Finding, indices []int) []models.Finding {
	selected := make([]models.Finding, 0, len(indices))
	for _, index := range indices {
		if index >= 0 && index < len(findings) {
			selected = append(selected, findings[index])
		}
	}
	return selected
}

func hasCodeSagRelevantFinding(findings []models.Finding) bool {
	for _, finding := range findings {
		if codeSagRequiresVerification(finding) {
			return true
		}
	}
	return false
}

func codeSagFindingPaths(findings []models.Finding) []string {
	paths := make([]string, 0, len(findings))
	seen := map[string]bool{}
	for _, finding := range findings {
		if !codeSagRequiresVerification(finding) {
			continue
		}
		path := strings.ToLower(normalizeRelativePath(finding.FilePath))
		if path == "" || seen[path] {
			continue
		}
		seen[path] = true
		paths = append(paths, path)
	}
	sort.Strings(paths)
	return paths
}

func codeSagRequiresVerification(finding models.Finding) bool {
	if !requiresLLMVerification(finding) && bypassesLLMChainVerification(finding) {
		return false
	}
	focus := codeSagFindingFocus(finding)
	if len(focus) == 0 {
		return false
	}
	taxonomy, _ := findingTaxonomy(finding)
	text := strings.ToLower(strings.Join([]string{
		finding.Title, finding.Category, finding.Description, finding.DataFlow, finding.Scanner, finding.CWE, finding.CVE,
	}, " "))
	if strings.Contains(text, "dependency") || strings.Contains(text, "cve-") || strings.Contains(text, "ghsa-") || strings.Contains(text, "osv-") {
		return false
	}
	// Do not exclude SQL/XSS/etc. merely because the affected parameter happens
	// to be named password or token. Only findings whose canonical taxonomy is
	// the dedicated secret-exposure class belong to the secret scanner path.
	if taxonomy == "class:secret_exposure" {
		return false
	}
	return true
}

func codeSagExclusionReasonCounts(findings []models.Finding) map[string]int {
	counts := map[string]int{}
	for _, finding := range findings {
		if codeSagRequiresVerification(finding) {
			continue
		}
		focus := codeSagFindingFocus(finding)
		taxonomy, _ := findingTaxonomy(finding)
		text := strings.ToLower(strings.Join([]string{
			finding.Title, finding.Category, finding.Description, finding.DataFlow, finding.Scanner, finding.CWE, finding.CVE,
		}, " "))
		switch {
		case !requiresLLMVerification(finding) && bypassesLLMChainVerification(finding):
			counts["excluded_deterministic_tool_pipeline"]++
		case strings.Contains(text, "dependency") || strings.Contains(text, "cve-") || strings.Contains(text, "ghsa-") || strings.Contains(text, "osv-"):
			counts["excluded_dependency_pipeline"]++
		case taxonomy == "class:secret_exposure":
			counts["excluded_secret_pipeline"]++
		case len(focus) == 0 && strings.TrimSpace(finding.FilePath) != "":
			counts["excluded_taxonomy_unmapped"]++
		}
	}
	return counts
}

func codeSagMaxFiles() int {
	value := strings.TrimSpace(os.Getenv("AICR_CODE_SAG_MAX_FILES"))
	if value == "" {
		return defaultCodeSagMaxFiles
	}
	parsed, err := strconv.Atoi(value)
	if err != nil || parsed < 0 {
		return defaultCodeSagMaxFiles
	}
	return parsed
}

func codeSagMaxRelations() int {
	value := strings.TrimSpace(os.Getenv("AICR_CODE_SAG_MAX_RELATIONS"))
	if value == "" {
		return defaultCodeSagMaxRelations
	}
	parsed, err := strconv.Atoi(value)
	if err != nil || parsed < 1 {
		return defaultCodeSagMaxRelations
	}
	return parsed
}

func codeSagMaxSeedsPerFinding() int {
	return codeSagPositiveEnv("AICR_CODE_SAG_MAX_SEEDS_PER_FINDING", defaultCodeSagMaxSeeds)
}

func codeSagMaxRelatedEvents() int {
	return codeSagPositiveEnv("AICR_CODE_SAG_MAX_RELATED_EVENTS", defaultCodeSagMaxRelated)
}

func codeSagMaxFindings() int {
	return codeSagPositiveEnv("AICR_CODE_SAG_MAX_FINDINGS", defaultCodeSagMaxFindings)
}

func codeSagPositiveEnv(name string, fallback int) int {
	parsed, err := strconv.Atoi(strings.TrimSpace(os.Getenv(name)))
	if err != nil || parsed < 1 {
		return fallback
	}
	return parsed
}

func codeSagTimeout() time.Duration {
	value := strings.TrimSpace(os.Getenv("AICR_CODE_SAG_TIMEOUT_SECONDS"))
	if value == "" {
		return defaultCodeSagTimeout
	}
	parsed, err := strconv.Atoi(value)
	if err != nil || parsed < 1 {
		return defaultCodeSagTimeout
	}
	return time.Duration(parsed) * time.Second
}

// The original three-minute whole-stage budget was sized for 2,000 paths,
// while extraction now retains all paths. Scale it deterministically with the
// inventory, with a separate hard ceiling; never remove cancellation/rollback.
func codeSagTimeoutForFiles(files int) time.Duration {
	base := codeSagTimeout()
	windows := max(1, (files+1999)/2000)
	return min(base*time.Duration(windows), codeSagTimeoutCeiling())
}

func codeSagTimeoutCeiling() time.Duration {
	ceiling := max(codeSagTimeout(), 15*time.Minute)
	if value, err := strconv.Atoi(os.Getenv("AICR_CODE_SAG_MAX_TIMEOUT_SECONDS")); err == nil && value > 0 {
		ceiling = time.Duration(value) * time.Second
	}
	return ceiling
}

func codeSagConcurrency() int {
	value := strings.TrimSpace(os.Getenv("AICR_CODE_SAG_CONCURRENCY"))
	if parsed, err := strconv.Atoi(value); err == nil && parsed > 0 {
		return parsed
	}
	concurrency := runtime.GOMAXPROCS(0) / 4
	if concurrency < 1 {
		return 1
	}
	if concurrency > 2 {
		return 2
	}
	return concurrency
}

func acquireCodeSagSlot(ctx context.Context) bool {
	codeSagGate.once.Do(func() {
		codeSagGate.slots = make(chan struct{}, codeSagConcurrency())
	})
	select {
	case codeSagGate.slots <- struct{}{}:
		return true
	case <-ctx.Done():
		return false
	}
}

func releaseCodeSagSlot() {
	<-codeSagGate.slots
}

func codeSagContextLines() int {
	value := strings.TrimSpace(os.Getenv("AICR_CODE_SAG_CONTEXT_LINES"))
	if value == "" {
		return 8
	}
	parsed, err := strconv.Atoi(value)
	if err != nil || parsed < 1 {
		return 8
	}
	return parsed
}

func buildCodeSagGraph(rootPath string, maxFiles, contextLines int) codeSagGraph {
	graph, _ := buildCodeSagGraphContext(context.Background(), rootPath, maxFiles, contextLines, nil, nil)
	return graph
}

func buildCodeSagGraphContext(ctx context.Context, rootPath string, maxFiles, contextLines int, focusPaths []string, progress func(processed, total int), semanticIndex ...*repositorySemanticIndex) (codeSagGraph, error) {
	// Retain every source path; line shards and the stage deadline bound work.
	// A file-count window cannot declare a partially indexed repository complete.
	files, candidateCount, filesTruncated, err := codeSagCandidateFilesContext(ctx, rootPath, 0, focusPaths)
	graph := codeSagGraph{Files: map[string]string{}, CandidateFiles: candidateCount, FilesTruncated: filesTruncated, Coverage: newSourceAnalysisCoverage(candidateCount)}
	if err != nil {
		return graph, err
	}
	eventsByFile := map[string][]codeSagEvent{}
	for fileIndex, abs := range files {
		if err := ctx.Err(); err != nil {
			for _, pending := range files[fileIndex:] {
				graph.Coverage.skip(relativeDisplayPath(rootPath, pending), "stage_interrupted")
			}
			return graph, err
		}
		content, reason := readIndexedAuditableSource(rootPath, abs, semanticIndex...)
		if reason != "" {
			graph.Coverage.skip(relativeDisplayPath(rootPath, abs), reason)
			continue
		}
		rel := normalizeRelativePath(relativeDisplayPath(rootPath, abs))
		graph.Files[strings.ToLower(rel)] = abs
		lines := strings.Split(strings.ReplaceAll(string(content), "\r\n", "\n"), "\n")
		var events []codeSagEvent
		className := codeSagClassName(rel, lines)
		for start := 0; start < len(lines); start += sourceAnalysisShardLines {
			if err := ctx.Err(); err != nil {
				for _, pending := range files[fileIndex:] {
					graph.Coverage.skip(relativeDisplayPath(rootPath, pending), "stage_interrupted")
				}
				return graph, err
			}
			events = append(events, extractCodeSagFileRange(rel, lines, contextLines, className, start, min(len(lines), start+sourceAnalysisShardLines))...)
			graph.Coverage.ProcessedShards++
		}
		graph.Events = append(graph.Events, events...)
		eventsByFile[rel] = events
		graph.ProcessedFiles++
		graph.Coverage.ProcessedFiles++
		graph.Coverage.ProcessedBytes += int64(len(content))
		if progress != nil && (graph.ProcessedFiles == len(files) || graph.ProcessedFiles%50 == 0) {
			progress(graph.ProcessedFiles, len(files))
		}
	}
	var semantics *repositorySemanticIndex
	if len(semanticIndex) > 0 {
		semantics = semanticIndex[0]
	}
	if semantics == nil {
		semantics = buildRepositorySemanticIndex(ctx, rootPath, files)
	}
	semantics.augmentCodeSag(&graph, eventsByFile)
	if err := augmentCodeSagWithGoASTContext(ctx, rootPath, &graph); err != nil {
		return graph, err
	}
	graph.Events = sortCodeSagEvents(dedupeCodeSagEvents(graph.Events))
	graph.Relations = sortCodeSagRelations(dedupeCodeSagRelations(graph.Relations))
	maxRelations := codeSagMaxRelations()
	if len(graph.Relations) >= maxRelations {
		graph.Relations = graph.Relations[:maxRelations]
		graph.RelationsTruncated = true
		return graph, nil
	}
	local, truncated, err := buildCodeSagLocalRelationsContext(ctx, eventsByFile, maxRelations-len(graph.Relations))
	if err != nil {
		return graph, err
	}
	graph.Relations = append(graph.Relations, local...)
	graph.RelationsTruncated = truncated
	if !truncated && len(graph.Relations) >= maxRelations {
		graph.RelationsTruncated = true
	}
	if !truncated && len(graph.Relations) < maxRelations {
		calls, callTruncated, err := buildCodeSagCallRelationsContext(ctx, graph.Events, maxRelations-len(graph.Relations))
		if err != nil {
			return graph, err
		}
		graph.Relations = append(graph.Relations, calls...)
		graph.RelationsTruncated = callTruncated
	}
	// Keep the graph canonical before it is indexed. Several downstream
	// traversals intentionally cap related events; feeding those traversals a
	// map-dependent relation order made identical scans select different
	// evidence slices even though the graph counts were equal.
	graph.Events = sortCodeSagEvents(dedupeCodeSagEvents(graph.Events))
	graph.Relations = sortCodeSagRelations(dedupeCodeSagRelations(graph.Relations))
	return graph, nil
}

func codeSagCandidateFiles(rootPath string, maxFiles int) []string {
	files, _, _, _ := codeSagCandidateFilesContext(context.Background(), rootPath, maxFiles, nil)
	return files
}

type codeSagCandidateFile struct {
	absolute string
	relative string
	focused  bool
}

func codeSagCandidateFilesContext(ctx context.Context, rootPath string, maxFiles int, focusPaths []string) ([]string, int, bool, error) {
	var candidates []codeSagCandidateFile
	inFocus := newCodeSagFocusMatcher(focusPaths)
	err := filepath.WalkDir(rootPath, func(path string, entry os.DirEntry, walkErr error) error {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		if walkErr != nil {
			return fmt.Errorf("enumerate Code-SAG source %s: %w", path, walkErr)
		}
		if entry.IsDir() {
			if path != rootPath && codeSagExcludeDirs[strings.ToLower(entry.Name())] {
				return filepath.SkipDir
			}
			return nil
		}
		if !codeSagSourceExtensions[strings.ToLower(filepath.Ext(path))] {
			return nil
		}
		if base := strings.ToLower(filepath.Base(path)); base == "package-lock.json" || base == "npm-shrinkwrap.json" {
			return nil
		}
		relative := normalizeRelativePath(relativeDisplayPath(rootPath, path))
		if isGeneratedOrBundledSourcePath(relative) {
			return nil
		}
		candidates = append(candidates, codeSagCandidateFile{
			absolute: path,
			relative: relative,
			focused:  inFocus(relative),
		})
		return nil
	})
	if err != nil {
		return nil, len(candidates), false, err
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		if candidates[i].focused != candidates[j].focused {
			return candidates[i].focused
		}
		left := codeSagFilePriority(candidates[i].relative)
		right := codeSagFilePriority(candidates[j].relative)
		if left != right {
			return left < right
		}
		return strings.ToLower(candidates[i].relative) < strings.ToLower(candidates[j].relative)
	})
	candidateCount := len(candidates)
	focusedCount := 0
	for _, candidate := range candidates {
		if !candidate.focused {
			break
		}
		focusedCount++
	}
	limit := len(candidates)
	if maxFiles > 0 && limit > maxFiles {
		limit = maxFiles
		if focusedCount > limit {
			limit = focusedCount
		}
	}
	files := make([]string, 0, limit)
	for _, candidate := range candidates[:limit] {
		files = append(files, candidate.absolute)
	}
	return files, candidateCount, limit < candidateCount, nil
}

func codeSagPathInFocus(path string, focusPaths []string) bool {
	for _, focusPath := range focusPaths {
		if codeSagPathMatches(path, focusPath) {
			return true
		}
	}
	return false
}

func codeSagFilePriority(path string) int {
	lower := strings.ToLower(filepath.ToSlash(path))
	priority := 50
	for _, item := range []struct {
		marker string
		score  int
	}{
		{"controller", 0}, {"resource", 1}, {"route", 2}, {"api", 3}, {"service", 8},
		{"mapper", 12}, {"dao", 12}, {"repository", 14}, {"client", 18}, {"security", 20},
		{"auth", 20}, {"application", 24},
	} {
		if strings.Contains(lower, item.marker) && item.score < priority {
			priority = item.score
		}
	}
	return priority
}

func extractCodeSagFile(rel string, lines []string, contextLines int) []codeSagEvent {
	className := codeSagClassName(rel, lines)
	return extractCodeSagFileRange(rel, lines, contextLines, className, 0, len(lines))
}

func extractCodeSagFileRange(rel string, lines []string, contextLines int, className string, startIndex, endIndex int) []codeSagEvent {
	var events []codeSagEvent
	for index := startIndex; index < endIndex; index++ {
		line := lines[index]
		if strings.TrimSpace(line) == "" {
			continue
		}
		// Multiple roles often share one line. Reuse the source window string
		// instead of copying it for every sink/call/defense (especially bundles).
		var window *codeSagSourceWindow
		makeEvent := func(kind, label string, risks []string) codeSagEvent {
			if window == nil {
				start, end, code := codeSagLineWindow(lines, index, contextLines, contextLines)
				window = &codeSagSourceWindow{start, end, code}
			}
			return makeCodeSagEvent(kind, label, rel, lines, index, contextLines, risks, window)
		}
		if event, ok := codeSagDefinitionEvent(rel, lines, index, contextLines, className); ok {
			events = append(events, event)
		}
		for _, pattern := range codeSagEntryPatterns {
			if pattern.re.MatchString(line) {
				event := makeEvent("entry", pattern.kind, []string{pattern.kind})
				if route := codeSagExtractRoute(line); route != "" {
					event.Metadata["route"] = route
				}
				events = append(events, event)
				break
			}
		}
		for _, pattern := range codeSagSourcePatterns {
			if pattern.re.MatchString(line) {
				events = append(events, makeEvent("source", pattern.kind, []string{"user_input"}))
				break
			}
		}
		for _, pattern := range codeSagAuthzPatterns {
			if pattern.re.MatchString(line) {
				events = append(events, makeEvent("authz", pattern.kind, []string{"auth_bypass"}))
				break
			}
		}
		for _, pattern := range codeSagDefensePatterns {
			if pattern.re.MatchString(line) {
				events = append(events, makeEvent("defense", pattern.kind, []string{pattern.risk}))
			}
		}
		for _, pattern := range codeSagSinkPatterns {
			if pattern.re.MatchString(line) {
				events = append(events, makeEvent("sink", pattern.risk, []string{pattern.risk}))
			}
		}
		if match := codeSagXMLStatement.FindStringSubmatch(line); len(match) > 1 {
			event := makeEvent("sink", "sql_mapper_statement", []string{"sql_injection"})
			start, end, block := codeSagXMLBlock(lines, index)
			event.LineStart = start
			event.LineEnd = end
			event.Code = block
			event.Metadata["statement_id"] = match[1]
			event.Metadata["method"] = match[1]
			event.Metadata["class_name"] = className
			event.Metadata["sql_has_owner_tenant_filter"] = fmt.Sprint(codeSagOwnerTenant.MatchString(block))
			sqlIDOnly := codeSagSQLIDOnly.MatchString(block) && !codeSagOwnerTenant.MatchString(block)
			event.Metadata["sql_id_only_lookup"] = fmt.Sprint(sqlIDOnly)
			if sqlIDOnly {
				event.Label = "mybatis_id_only_statement"
				event.RiskTypes = []string{"auth_bypass", "business_logic"}
			}
			if strings.Contains(block, "${") {
				event.RiskTypes = uniqueStrings(append(event.RiskTypes, "sql_injection"))
			}
			events = append(events, event)
		}
		for _, match := range codeSagCallPattern.FindAllStringSubmatch(line, -1) {
			if len(match) < 3 {
				continue
			}
			receiver := match[1]
			method := match[2]
			if codeSagSkipCall(receiver, method) {
				continue
			}
			event := makeEvent("call", receiver+"."+method, nil)
			event.Metadata["receiver"] = receiver
			event.Metadata["method"] = method
			event.Metadata["class_name"] = className
			event.Metadata["callee_class"] = codeSagReceiverClass(receiver)
			event.Metadata["receiver_role"] = codeSagReceiverRole(receiver)
			idOnly := codeSagObjectIDMethod.MatchString(method)
			event.Metadata["id_only_method"] = fmt.Sprint(idOnly)
			if idOnly {
				event.RiskTypes = []string{"auth_bypass", "business_logic"}
			}
			events = append(events, event)
		}
	}
	return dedupeCodeSagEvents(events)
}

type codeSagSourceWindow struct {
	start, end int
	code       string
}

func makeCodeSagEvent(kind, label, rel string, lines []string, index, contextLines int, riskTypes []string, cached ...*codeSagSourceWindow) codeSagEvent {
	var start, end int
	var code string
	if len(cached) > 0 && cached[0] != nil {
		start, end, code = cached[0].start, cached[0].end, cached[0].code
	} else {
		start, end, code = codeSagLineWindow(lines, index, contextLines, contextLines)
	}
	confidence := 0.55
	if kind == "entry" || kind == "sink" || kind == "authz" {
		confidence = 0.75
	}
	return codeSagEvent{
		ID:         codeSagEventID(kind, rel, index+1, label),
		Kind:       kind,
		Label:      label,
		FilePath:   rel,
		LineStart:  index + 1,
		LineEnd:    index + 1,
		Code:       code,
		RiskTypes:  uniqueStrings(riskTypes),
		Metadata:   map[string]string{"context_start": fmt.Sprint(start), "context_end": fmt.Sprint(end)},
		Confidence: confidence,
	}
}

func codeSagDefinitionEvent(rel string, lines []string, index, contextLines int, className string) (codeSagEvent, bool) {
	line := lines[index]
	trimmed := strings.TrimSpace(line)
	if strings.HasPrefix(trimmed, "@") || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "*") || strings.HasPrefix(trimmed, "/*") {
		return codeSagEvent{}, false
	}
	if codeSagClassPattern.MatchString(line) {
		return codeSagEvent{}, false
	}
	if !strings.Contains(line, "{") && !strings.HasPrefix(trimmed, "def ") && !strings.HasPrefix(trimmed, "async def ") && !strings.HasPrefix(trimmed, "function ") {
		return codeSagEvent{}, false
	}
	match := codeSagMethodPattern.FindStringSubmatch(line)
	if len(match) < 2 {
		return codeSagEvent{}, false
	}
	name := match[1]
	switch name {
	case "if", "for", "while", "switch", "catch", "return", "new":
		return codeSagEvent{}, false
	}
	event := makeCodeSagEvent("definition", "method "+name, rel, lines, index, contextLines, nil)
	event.Metadata["method"] = name
	event.Metadata["class_name"] = className
	return event, true
}

func buildCodeSagLocalRelations(eventsByFile map[string][]codeSagEvent) []codeSagRelation {
	relations, _, _ := buildCodeSagLocalRelationsContext(context.Background(), eventsByFile, 0)
	return relations
}

func buildCodeSagLocalRelationsContext(ctx context.Context, eventsByFile map[string][]codeSagEvent, maxRelations int) ([]codeSagRelation, bool, error) {
	var relations []codeSagRelation
	appendRelation := func(relation codeSagRelation) bool {
		if maxRelations > 0 && len(relations) >= maxRelations {
			return false
		}
		relations = append(relations, relation)
		return true
	}
	for _, rel := range sortedCodeSagEventFileKeys(eventsByFile) {
		events := eventsByFile[rel]
		if err := ctx.Err(); err != nil {
			return relations, false, err
		}
		entries := codeSagEventsOfKind(events, "entry")
		sources := codeSagEventsOfKind(events, "source")
		sinks := codeSagEventsOfKind(events, "sink")
		authz := codeSagEventsOfKind(events, "authz")
		calls := codeSagEventsOfKind(events, "call")
		definitions := codeSagEventsOfKind(events, "definition")
		for _, entry := range entries {
			for _, event := range append(append(append(append([]codeSagEvent{}, sources...), sinks...), authz...), calls...) {
				if !semanticCodeSagSameScope(entry, event) {
					continue
				}
				if err := ctx.Err(); err != nil {
					return relations, false, err
				}
				distance := absInt(event.LineStart - entry.LineStart)
				if distance <= 160 || event.Kind == "authz" || event.Kind == "sink" {
					relationType := "contains"
					if event.Kind == "authz" {
						relationType = "authz_check"
					} else if event.Kind == "sink" {
						relationType = "reaches_sink"
					} else if event.Kind == "call" {
						relationType = "calls"
					}
					if !appendRelation(codeSagRelation{entry.ID, event.ID, relationType, fmt.Sprintf("%s:%d->%d", rel, entry.LineStart, event.LineStart), 0.65}) {
						return relations, true, nil
					}
				}
			}
		}
		for _, source := range sources {
			for _, sink := range sinks {
				if !semanticCodeSagSameScope(source, sink) {
					continue
				}
				if err := ctx.Err(); err != nil {
					return relations, false, err
				}
				if source.LineStart <= sink.LineStart && sink.LineStart-source.LineStart <= 220 {
					if !appendRelation(codeSagRelation{source.ID, sink.ID, "taint_to", fmt.Sprintf("%s:%d->%d", rel, source.LineStart, sink.LineStart), 0.55}) {
						return relations, true, nil
					}
				}
			}
		}
		for _, definition := range definitions {
			for _, event := range append(append(append(append([]codeSagEvent{}, sources...), sinks...), authz...), calls...) {
				if !semanticCodeSagSameScope(definition, event) {
					continue
				}
				if err := ctx.Err(); err != nil {
					return relations, false, err
				}
				if event.ID == definition.ID {
					continue
				}
				if definition.LineStart <= event.LineStart && event.LineStart-definition.LineStart <= 180 {
					relationType := "contains"
					if event.Kind == "sink" {
						relationType = "reaches_sink"
					} else if event.Kind == "authz" {
						relationType = "authz_check"
					} else if event.Kind == "call" {
						relationType = "calls"
					}
					if !appendRelation(codeSagRelation{definition.ID, event.ID, relationType, fmt.Sprintf("%s:%d->%d", rel, definition.LineStart, event.LineStart), 0.6}) {
						return relations, true, nil
					}
				}
			}
		}
	}
	return relations, false, nil
}

func buildCodeSagCallRelations(events []codeSagEvent) []codeSagRelation {
	relations, _, _ := buildCodeSagCallRelationsContext(context.Background(), events, 0)
	return relations
}

func buildCodeSagCallRelationsContext(ctx context.Context, events []codeSagEvent, maxRelations int) ([]codeSagRelation, bool, error) {
	byMethod := map[string][]codeSagEvent{}
	byClassMethod := map[string][]codeSagEvent{}
	for _, event := range events {
		if err := ctx.Err(); err != nil {
			return nil, false, err
		}
		method := strings.ToLower(firstNonEmpty(event.Metadata["method"], event.Metadata["statement_id"]))
		if method == "" {
			continue
		}
		if event.Kind == "definition" || event.Metadata["statement_id"] != "" {
			byMethod[method] = append(byMethod[method], event)
			if className := strings.ToLower(event.Metadata["class_name"]); className != "" {
				byClassMethod[className+"."+method] = append(byClassMethod[className+"."+method], event)
			}
		}
	}
	var relations []codeSagRelation
	for _, event := range events {
		if err := ctx.Err(); err != nil {
			return relations, false, err
		}
		if event.Kind != "call" {
			continue
		}
		if event.Metadata["semantic_parser"] != "" {
			continue
		}
		method := strings.ToLower(event.Metadata["method"])
		if method == "" {
			continue
		}
		calleeClass := strings.ToLower(event.Metadata["callee_class"])
		targets := byClassMethod[calleeClass+"."+method]
		if len(targets) == 0 {
			targets = byMethod[method]
		}
		for _, target := range firstCodeSagEvents(targets, 6) {
			if target.ID == event.ID {
				continue
			}
			confidence := 0.45
			if calleeClass != "" && strings.EqualFold(target.Metadata["class_name"], calleeClass) {
				confidence = 0.72
			}
			relations = append(relations, codeSagRelation{event.ID, target.ID, "resolves_to", fmt.Sprintf("%s -> %s:%d", event.Label, target.FilePath, target.LineStart), confidence})
			if maxRelations > 0 && len(relations) >= maxRelations {
				return relations, true, nil
			}
		}
	}
	return relations, false, nil
}

func bestCodeSagDossier(graph codeSagGraph, finding models.Finding, relPath string) (codeSagDossier, bool) {
	return bestCodeSagDossierContext(context.Background(), newCodeSagGraphIndex(graph), finding, relPath)
}

func newCodeSagGraphIndex(graph codeSagGraph) *codeSagGraphIndex {
	index := &codeSagGraphIndex{
		eventsByID: map[string]codeSagEvent{}, outgoing: map[string][]codeSagRelation{}, incoming: map[string][]codeSagRelation{},
		eventsByFile: map[string][]codeSagEvent{}, related: map[string][]codeSagEvent{}, seedsByPath: map[string][]codeSagEvent{},
	}
	for _, event := range graph.Events {
		index.eventsByID[event.ID] = event
		path := strings.ToLower(normalizeRelativePath(event.FilePath))
		index.eventsByFile[path] = append(index.eventsByFile[path], event)
	}
	for _, relation := range graph.Relations {
		index.outgoing[relation.SourceID] = append(index.outgoing[relation.SourceID], relation)
		index.incoming[relation.TargetID] = append(index.incoming[relation.TargetID], relation)
	}
	index.seeds = codeSagEventsOfKind(graph.Events, "entry")
	if len(index.seeds) == 0 {
		index.seeds = codeSagEventsOfKind(graph.Events, "sink")
	}
	return index
}

func bestCodeSagDossierContext(ctx context.Context, index *codeSagGraphIndex, finding models.Finding, relPath string) (codeSagDossier, bool) {
	if index == nil {
		return codeSagDossier{}, false
	}
	focus := codeSagFindingFocus(finding)
	seeds := index.candidateSeedsContext(ctx, relPath, 4, codeSagMaxSeedsPerFinding())
	var best codeSagDossier
	bestScore := 0.0
	for _, seed := range seeds {
		if ctx.Err() != nil {
			return codeSagDossier{}, false
		}
		related, exists := index.related[seed.ID]
		if !exists {
			var err error
			related, err = expandCodeSagEventsContext(ctx, seed, index.eventsByID, index.outgoing, index.incoming, 4, codeSagMaxRelatedEvents())
			if err != nil {
				return codeSagDossier{}, false
			}
			index.related[seed.ID] = related
		}
		if len(related) == 0 {
			related = []codeSagEvent{seed}
		}
		if !codeSagRelatedMatchesFocus(related, focus, finding) {
			continue
		}
		dossier := makeCodeSagDossier(seed, related, focus)
		if relPath != "" && !codeSagDossierContainsPath(dossier, relPath) {
			continue
		}
		score := scoreCodeSagDossier(finding, relPath, dossier)
		if score > bestScore {
			bestScore = score
			dossier.Score = roundScore(score)
			best = dossier
		}
	}
	if bestScore < 3.0 {
		return codeSagDossier{}, false
	}
	return best, true
}

// localCodeSagDossier is a deterministic targeted-evidence fallback for files
// whose framework wiring cannot be resolved into an entry-seeded relation
// slice. It never crosses files and still requires category-matching graph
// evidence plus the normal dossier score threshold.
func localCodeSagDossier(index *codeSagGraphIndex, finding models.Finding, relPath string) (codeSagDossier, bool) {
	if index == nil || strings.TrimSpace(relPath) == "" {
		return codeSagDossier{}, false
	}
	events := append([]codeSagEvent(nil), index.eventsByFile[strings.ToLower(normalizeRelativePath(relPath))]...)
	if len(events) == 0 {
		for _, path := range sortedCodeSagEventFileKeys(index.eventsByFile) {
			if codeSagPathMatches(path, relPath) {
				events = append(events, index.eventsByFile[path]...)
			}
		}
	}
	if len(events) == 0 {
		return codeSagDossier{}, false
	}
	focus := codeSagFindingFocus(finding)
	if !codeSagRelatedMatchesFocus(events, focus, finding) {
		return codeSagDossier{}, false
	}
	seed := nearestCodeSagEvent(events, finding.LineNumber, focus)
	dossier := makeCodeSagDossier(seed, firstCodeSagEvents(events, codeSagMaxRelatedEvents()), focus)
	score := scoreCodeSagDossier(finding, relPath, dossier)
	if score < 3.0 {
		return codeSagDossier{}, false
	}
	dossier.Score = roundScore(score)
	return dossier, true
}

func nearestCodeSagEvent(events []codeSagEvent, line int, focus map[string]bool) codeSagEvent {
	ordered := append([]codeSagEvent(nil), events...)
	sort.SliceStable(ordered, func(i, j int) bool {
		leftFocus := codeSagEventMatchesFocus(ordered[i], focus)
		rightFocus := codeSagEventMatchesFocus(ordered[j], focus)
		if leftFocus != rightFocus {
			return leftFocus
		}
		leftDistance := absInt(ordered[i].LineStart - line)
		rightDistance := absInt(ordered[j].LineStart - line)
		if leftDistance != rightDistance {
			return leftDistance < rightDistance
		}
		return ordered[i].ID < ordered[j].ID
	})
	return ordered[0]
}

func codeSagEventMatchesFocus(event codeSagEvent, focus map[string]bool) bool {
	for _, risk := range event.RiskTypes {
		if focus[risk] || (risk == "business_logic" && focus["auth_bypass"]) {
			return true
		}
	}
	return false
}

func codeSagDossierMissReason(index *codeSagGraphIndex, finding models.Finding, relPath string) string {
	if len(codeSagFindingFocus(finding)) == 0 {
		return "taxonomy_unmapped"
	}
	if index == nil || strings.TrimSpace(relPath) == "" {
		return "finding_path_unavailable"
	}
	events := index.eventsByFile[strings.ToLower(normalizeRelativePath(relPath))]
	if len(events) == 0 {
		return "no_graph_event_in_finding_file"
	}
	if len(index.candidateSeeds(relPath, 4)) == 0 {
		return "no_reachable_seed"
	}
	return "focus_or_score_mismatch"
}

func codeSagReasonSummary(counts map[string]int) string {
	if len(counts) == 0 {
		return "none"
	}
	keys := make([]string, 0, len(counts))
	for key, count := range counts {
		if count > 0 {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, key := range keys {
		parts = append(parts, fmt.Sprintf("%s=%d", key, counts[key]))
	}
	return strings.Join(parts, ",")
}

// candidateSeeds returns exactly the seeds whose four-hop undirected slice can
// contain an event from relPath. The old implementation expanded every seed
// for every finding and discarded almost all of them after the traversal.
func (index *codeSagGraphIndex) candidateSeeds(relPath string, maxHops int) []codeSagEvent {
	return index.candidateSeedsContext(context.Background(), relPath, maxHops, 0)
}

func (index *codeSagGraphIndex) candidateSeedsContext(ctx context.Context, relPath string, maxHops, maxSeeds int) []codeSagEvent {
	if index == nil {
		return nil
	}
	if strings.TrimSpace(relPath) == "" {
		return index.seeds
	}
	cleaned := strings.ToLower(normalizeRelativePath(relPath))
	if seeds, ok := index.seedsByPath[cleaned]; ok {
		return firstCodeSagEvents(seeds, maxSeeds)
	}
	starts := index.eventsByFile[cleaned]
	if len(starts) == 0 {
		for _, path := range sortedCodeSagEventFileKeys(index.eventsByFile) {
			events := index.eventsByFile[path]
			if codeSagPathMatches(path, cleaned) {
				starts = append(starts, events...)
			}
		}
	}
	if len(starts) == 0 {
		index.seedsByPath[cleaned] = nil
		return nil
	}
	distance := map[string]int{}
	type frontierItem struct {
		id    string
		depth int
	}
	frontier := make([]frontierItem, 0, len(starts))
	for _, event := range starts {
		if event.ID == "" {
			continue
		}
		if _, exists := distance[event.ID]; exists {
			continue
		}
		distance[event.ID] = 0
		frontier = append(frontier, frontierItem{event.ID, 0})
	}
	for head := 0; head < len(frontier); head++ {
		if ctx.Err() != nil {
			return nil
		}
		item := frontier[head]
		if item.depth >= maxHops {
			continue
		}
		for _, relation := range index.outgoing[item.id] {
			if ctx.Err() != nil {
				return nil
			}
			if _, exists := distance[relation.TargetID]; !exists {
				distance[relation.TargetID] = item.depth + 1
				frontier = append(frontier, frontierItem{relation.TargetID, item.depth + 1})
			}
		}
		for _, relation := range index.incoming[item.id] {
			if ctx.Err() != nil {
				return nil
			}
			if _, exists := distance[relation.SourceID]; !exists {
				distance[relation.SourceID] = item.depth + 1
				frontier = append(frontier, frontierItem{relation.SourceID, item.depth + 1})
			}
		}
	}
	seeds := make([]codeSagEvent, 0)
	for _, seed := range index.seeds {
		if _, exists := distance[seed.ID]; exists {
			seeds = append(seeds, seed)
		}
	}
	sort.SliceStable(seeds, func(i, j int) bool {
		leftDistance := distance[seeds[i].ID]
		rightDistance := distance[seeds[j].ID]
		if leftDistance != rightDistance {
			return leftDistance < rightDistance
		}
		leftSameFile := codeSagPathMatches(seeds[i].FilePath, cleaned)
		rightSameFile := codeSagPathMatches(seeds[j].FilePath, cleaned)
		if leftSameFile != rightSameFile {
			return leftSameFile
		}
		return seeds[i].ID < seeds[j].ID
	})
	index.seedsByPath[cleaned] = seeds
	return firstCodeSagEvents(seeds, maxSeeds)
}

func codeSagDossierContainsPath(dossier codeSagDossier, relPath string) bool {
	for _, event := range codeSagOrderedRefs(dossier) {
		if codeSagPathMatches(event.FilePath, relPath) {
			return true
		}
	}
	return false
}

func makeCodeSagDossier(seed codeSagEvent, related []codeSagEvent, focus map[string]bool) codeSagDossier {
	sources := codeSagEventsOfKind(related, "source")
	sinks := codeSagEventsOfKind(related, "sink")
	defenses := codeSagEventsOfKind(related, "defense")
	authz := codeSagEventsOfKind(related, "authz")
	calls := codeSagEventsOfKind(related, "call")
	definitions := codeSagEventsOfKind(related, "definition")
	if seed.Kind == "sink" && len(sinks) == 0 {
		sinks = []codeSagEvent{seed}
	}
	business := codeSagBusinessContextFor(seed, related, sources, sinks, authz, calls)
	risk := "security"
	if len(sinks) > 0 && len(sinks[0].RiskTypes) > 0 {
		risk = sinks[0].RiskTypes[0]
	} else {
		focusKeys := sortedCodeSagBoolKeys(focus)
		if len(focusKeys) > 0 {
			risk = focusKeys[0]
		}
	}
	return codeSagDossier{
		ID:                   codeSagEventID("dossier", seed.FilePath, seed.LineStart, seed.Label),
		Title:                fmt.Sprintf("%s 审计切片，位置 %s:%d", risk, seed.FilePath, seed.LineStart),
		Entry:                codeSagEntryRef(seed),
		Sources:              firstCodeSagEvents(sources, 8),
		Sinks:                firstCodeSagEvents(sinks, 8),
		Defenses:             firstCodeSagEvents(defenses, 8),
		Authorization:        firstCodeSagEvents(authz, 8),
		Calls:                firstCodeSagEvents(calls, 10),
		Definitions:          firstCodeSagEvents(definitions, 8),
		RelatedEvents:        firstCodeSagEvents(related, 24),
		RiskHypotheses:       codeSagRiskHypotheses(sinks, authz, calls, focus, business),
		BusinessContext:      business,
		CounterexampleChecks: codeSagCounterexampleChecks(sinks, authz, focus, business),
	}
}

func codeSagDossierToRepositoryEvidence(finding models.Finding, dossier codeSagDossier) *ai.RepositoryEvidence {
	existing := repositoryEvidenceFromMetadata(finding.FindingMetadata)
	var evidence *ai.RepositoryEvidence
	if existing != nil {
		evidence = existing
	} else {
		evidence = &ai.RepositoryEvidence{
			Version:  "code_sag_closure_v1",
			Complete: true,
		}
	}

	refKeys := make(map[string]bool, len(evidence.References))
	for _, r := range evidence.References {
		refKeys[fmt.Sprintf("%s|%s|%d|%d", r.Kind, r.FilePath, r.Line, r.EndLine)] = true
	}

	callKeys := make(map[string]bool, len(evidence.Calls))
	for _, c := range evidence.Calls {
		callKeys[fmt.Sprintf("%s|%d|%s", c.Caller, c.Line, c.Callee)] = true
	}

	// 优先加入主函数代码范围引用
	primaryPath := normalizeRelativePath(finding.FilePath)
	if strings.TrimSpace(finding.FunctionCode) != "" && primaryPath != "" {
		startLine := max(1, finding.LineNumber)
		key := fmt.Sprintf("primary|%s|%d|%d", primaryPath, startLine, startLine)
		if !refKeys[key] && len(evidence.References) < maxRepositoryEvidenceReferences {
			refKeys[key] = true
			evidence.References = append(evidence.References, ai.RepositorySourceReference{
				Kind:          "primary_function",
				Symbol:        firstNonEmpty(finding.FunctionName, "primary"),
				FilePath:      primaryPath,
				Line:          startLine,
				EndLine:       max(startLine, finding.EndLine),
				FocusLine:     startLine,
				Code:          finding.FunctionCode,
				Applicability: "primary candidate function scope",
			})
		}
	}

	// 收集所有关联的 Code-SAG 事件构建跨文件微切片 (Cross-file micro-slice closure)
	var allEvents []codeSagEvent
	if dossier.Entry != nil {
		allEvents = append(allEvents, *dossier.Entry)
	}
	allEvents = append(allEvents, dossier.Sources...)
	allEvents = append(allEvents, dossier.Definitions...)
	allEvents = append(allEvents, dossier.Calls...)
	allEvents = append(allEvents, dossier.Defenses...)
	allEvents = append(allEvents, dossier.Authorization...)
	allEvents = append(allEvents, dossier.Sinks...)
	allEvents = append(allEvents, dossier.RelatedEvents...)

	for _, event := range allEvents {
		filePath := normalizeRelativePath(event.FilePath)
		code := strings.TrimSpace(event.Code)
		if filePath == "" || code == "" {
			continue
		}
		start := max(1, event.LineStart)
		end := max(start, event.LineEnd)
		key := fmt.Sprintf("%s|%s|%d|%d", event.Kind, filePath, start, end)
		if refKeys[key] {
			continue
		}
		if len(evidence.References) >= maxRepositoryEvidenceReferences {
			break
		}
		refKeys[key] = true
		evidence.References = append(evidence.References, ai.RepositorySourceReference{
			Kind:          firstNonEmpty(event.Kind, "code_sag_ref"),
			Symbol:        firstNonEmpty(event.Label, event.Kind),
			FilePath:      filePath,
			Line:          start,
			EndLine:       end,
			FocusLine:     start,
			Code:          code,
			Applicability: fmt.Sprintf("Code-SAG cross-file micro-slice (%s)", event.Kind),
		})
	}

	// 收集跨文件调用绑定 (Call Bindings)
	for _, call := range dossier.Calls {
		callee := strings.TrimSpace(call.Label)
		callPath := normalizeRelativePath(call.FilePath)
		callerPath := normalizeRelativePath(finding.FilePath)
		if callee == "" || callPath == "" {
			continue
		}
		key := fmt.Sprintf("%s|%d|%s", callerPath, call.LineStart, callee)
		if callKeys[key] {
			continue
		}
		if len(evidence.Calls) >= 32 {
			break
		}
		callKeys[key] = true
		evidence.Calls = append(evidence.Calls, ai.RepositoryCallBinding{
			Caller:     callerPath,
			Callee:     callee,
			FilePath:   callPath,
			Line:       max(1, call.LineStart),
			Call:       firstNonEmpty(strings.TrimSpace(call.Code), callee),
			Resolution: "code_sag_graph_resolved",
		})
	}

	return evidence
}

func applyCodeSagDossier(finding models.Finding, dossier codeSagDossier) models.Finding {
	flow := codeSagDataFlowText(dossier)
	if flow != "" {
		finding.DataFlow = appendTextBlock(finding.DataFlow, flow)
	}
	if strings.TrimSpace(finding.FunctionCode) == "" {
		finding.FunctionCode = codeSagPrimaryCode(dossier)
	}
	if strings.TrimSpace(finding.CodeSnippet) == "" {
		finding.CodeSnippet = codeSagPrimaryLine(dossier)
	}
	finding.Description = appendTextBlock(finding.Description, codeSagDescriptionNote(dossier))
	if len(dossier.CounterexampleChecks) > 0 {
		finding.POC = appendTextBlock(finding.POC, "Code-SAG 反例检查：\n- "+strings.Join(dossier.CounterexampleChecks, "\n- "))
	}
	// Analyzer/Confirmer consume FindingInput. Persist the graph references as
	// structured nodes so the exact cross-file source lines are available to
	// those agents instead of only appearing later as a prose dossier. These
	// nodes are evidence references, not a verdict: the final evidence contract
	// still proves identifier propagation from source through the sink.
	nodes := completeFindingChainNodes(
		append(modelChainNodesToAgent(finding.ChainNodes), codeSagDossierChainNodes(dossier)...),
		nil,
	)
	if len(nodes) > 0 {
		finding.ChainNodes = agentChainNodesJSON(dedupeCodeSagChainNodes(nodes))
		finding.DataFlowPath = finding.ChainNodes
	}
	// P2: Build or enrich cross-file RepositoryEvidence so Analyzer/Confirmer
	// receive real multi-hop code slices directly in FindingInput without
	// needing round-trip dynamic recovery.
	if evidence := codeSagDossierToRepositoryEvidence(finding, dossier); evidence != nil && len(evidence.References) > 0 {
		finding.FindingMetadata = repositoryEvidenceMetadata(finding.FindingMetadata, evidence)
	}
	if dossier.BusinessContext.MissingOwnershipCheck {
		if finding.Confidence < 0.8 {
			finding.Confidence = 0.8
		}
		return finding
	}
	if len(dossier.Sources) > 0 && len(dossier.Sinks) > 0 {
		if finding.Confidence < 0.82 {
			finding.Confidence = 0.82
		}
	} else if len(dossier.Sinks) > 0 && finding.Confidence < 0.72 {
		finding.Confidence = 0.72
	}
	return finding
}

func codeSagDossierChainNodes(dossier codeSagDossier) []ai.FindingChainNode {
	nodes := make([]ai.FindingChainNode, 0, 20)
	if dossier.Entry != nil {
		nodes = append(nodes, codeSagEventChainNode(*dossier.Entry, "entry"))
	}
	for _, event := range dossier.Sources {
		nodes = append(nodes, codeSagEventChainNode(event, "source"))
	}
	for _, event := range dossier.Calls {
		nodes = append(nodes, codeSagEventChainNode(event, "propagation"))
	}
	for _, event := range dossier.Definitions {
		nodes = append(nodes, codeSagEventChainNode(event, "propagation"))
	}
	for _, event := range dossier.Sinks {
		nodes = append(nodes, codeSagEventChainNode(event, "sink"))
	}
	for _, event := range dossier.Defenses {
		nodes = append(nodes, codeSagEventChainNode(event, "defense"))
	}
	for _, event := range dossier.Authorization {
		nodes = append(nodes, codeSagEventChainNode(event, "defense"))
	}
	return nodes
}

func codeSagEventChainNode(event codeSagEvent, role string) ai.FindingChainNode {
	evidence, line := codeSagEventEvidenceLine(event)
	name := strings.TrimSpace(event.Label)
	switch role {
	case "source":
		name = codeSagSourceName(evidence)
	case "sink", "propagation", "entry", "defense":
		name = firstNonEmpty(inferredCallName(evidence), name)
	}
	start := codeSagEventContextStart(event)
	return ai.FindingChainNode{
		Role:              role,
		Name:              name,
		FilePath:          normalizeRelativePath(event.FilePath),
		Line:              line,
		Evidence:          evidence,
		FunctionCode:      strings.TrimSpace(event.Code),
		FunctionStartLine: start,
	}
}

func codeSagEventEvidenceLine(event codeSagEvent) (string, int) {
	lines := strings.Split(strings.ReplaceAll(event.Code, "\r\n", "\n"), "\n")
	start := codeSagEventContextStart(event)
	index := event.LineStart - start
	// XML blocks replace the original context window and start at LineStart.
	if event.LineEnd > event.LineStart {
		index = 0
	}
	if index < 0 || index >= len(lines) {
		index = 0
	}
	if evidence := strings.TrimSpace(lines[index]); evidence != "" {
		return evidence, max(1, event.LineStart)
	}
	for offset := 1; offset < len(lines); offset++ {
		for _, candidate := range []int{index + offset, index - offset} {
			if candidate >= 0 && candidate < len(lines) && strings.TrimSpace(lines[candidate]) != "" {
				return strings.TrimSpace(lines[candidate]), max(1, start+candidate)
			}
		}
	}
	return strings.TrimSpace(event.Code), max(1, event.LineStart)
}

func codeSagEventContextStart(event codeSagEvent) int {
	if raw := strings.TrimSpace(event.Metadata["context_start"]); raw != "" {
		if value, err := strconv.Atoi(raw); err == nil && value > 0 {
			return value
		}
	}
	return max(1, event.LineStart)
}

func codeSagSourceName(evidence string) string {
	assignment := regexp.MustCompile(`(?:^|[;,{(]\s*|\b(?:final|const|let|var|String|Long|Integer|int|long|boolean|Boolean)\s+)([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::=|=)`)
	if match := assignment.FindStringSubmatch(evidence); len(match) > 1 {
		return match[1]
	}
	annotationParameter := regexp.MustCompile(`(?i)@(?:Request(?:Param|Body|Header|Part)|PathVariable)(?:\s*\([^)]*\))?\s+(?:final\s+)?[A-Za-z_$][A-Za-z0-9_$<>,.?\[\]]*\s+([A-Za-z_$][A-Za-z0-9_$]*)`)
	if match := annotationParameter.FindStringSubmatch(evidence); len(match) > 1 {
		return match[1]
	}
	if call := inferredCallName(evidence); call != "" {
		return call
	}
	identifiers := regexp.MustCompile(`[A-Za-z_$][A-Za-z0-9_$]*`).FindAllString(evidence, -1)
	if len(identifiers) > 0 {
		return identifiers[len(identifiers)-1]
	}
	return ""
}

func dedupeCodeSagChainNodes(nodes []ai.FindingChainNode) []ai.FindingChainNode {
	result := make([]ai.FindingChainNode, 0, len(nodes))
	seen := make(map[string]bool, len(nodes))
	for _, node := range nodes {
		if strings.TrimSpace(node.Evidence) == "" || strings.TrimSpace(node.Name) == "" {
			continue
		}
		key := strings.Join([]string{
			strings.ToLower(strings.TrimSpace(node.Role)),
			strings.ToLower(normalizeRelativePath(node.FilePath)),
			strconv.Itoa(node.Line),
			normalizeSourceText(node.Evidence),
		}, "|")
		if seen[key] {
			continue
		}
		seen[key] = true
		result = append(result, node)
	}
	return result
}

func scoreCodeSagDossier(finding models.Finding, relPath string, dossier codeSagDossier) float64 {
	// A same-file match within 120 lines used to select a neighbour's route
	// (e.g. escapedQuery for simpleQuery). Require the actual finding location
	// in the graph slice before scoring API/risk similarity.
	if finding.LineNumber > 0 && relPath != "" {
		anchored := false
		functionName := firstNonEmpty(finding.FunctionName, inferFindingFunctionName(models.Finding{FunctionCode: finding.FunctionCode}))
		for _, event := range dossier.RelatedEvents {
			exactMethod := event.Kind == "definition" && functionName != "" && event.Metadata["method"] == functionName && event.LineStart <= finding.LineNumber && event.LineEnd >= finding.LineNumber
			if codeSagPathMatches(event.FilePath, relPath) && (event.LineStart == finding.LineNumber || exactMethod) {
				anchored = true
				break
			}
		}
		if !anchored {
			return -1
		}
	}
	score := 0.0
	refs := codeSagOrderedRefs(dossier)
	for _, event := range refs {
		if relPath != "" && codeSagPathMatches(event.FilePath, relPath) {
			score += 4.0
			if finding.LineNumber > 0 && absInt(event.LineStart-finding.LineNumber) <= 120 {
				score += 1.5
			}
			break
		}
	}
	focus := codeSagFindingFocus(finding)
	for _, sink := range dossier.Sinks {
		for _, risk := range sink.RiskTypes {
			if focus[risk] || (risk == "business_logic" && focus["auth_bypass"]) {
				score += 2.0
				break
			}
		}
	}
	if dossier.BusinessContext.MissingOwnershipCheck {
		score += 1.4
	}
	if len(dossier.BusinessContext.IDOnlyCalls) > 0 || len(dossier.BusinessContext.IDOnlySQL) > 0 {
		score += 1.2
	}
	if len(dossier.Sources) > 0 {
		score += 1.0
	}
	if len(dossier.Sinks) > 0 {
		score += 1.2
	}
	if len(dossier.Calls) > 0 {
		score += minFloat(1.5, float64(len(dossier.Calls))*0.2)
	}
	dossierText := strings.ToLower(codeSagDataFlowText(dossier))
	tokenHits := 0
	for _, token := range codeSagFindingTokens(finding) {
		if strings.Contains(dossierText, strings.ToLower(token)) {
			tokenHits++
		}
	}
	score += minFloat(3.0, float64(tokenHits)*0.45)
	return score
}

func codeSagFindingFocus(finding models.Finding) map[string]bool {
	key, _ := findingTaxonomy(finding)
	text := strings.ToLower(strings.Join([]string{
		key, finding.Title, finding.Category, finding.Description, finding.DataFlow, finding.CWE, finding.Scanner,
	}, " "))
	focus := map[string]bool{}
	switch key {
	case "class:sql_injection":
		focus["sql_injection"] = true
	case "class:xss":
		focus["xss"] = true
	case "class:ssrf":
		focus["ssrf"] = true
	case "class:path_traversal":
		focus["path_traversal"] = true
	case "class:command_injection":
		focus["command_injection"] = true
	case "class:open_redirect":
		focus["open_redirect"] = true
	case "class:deserialization":
		focus["deserialization"] = true
	case "class:nosql_injection":
		focus["nosql_injection"] = true
	case "class:ldap_injection":
		focus["ldap_injection"] = true
	case "class:xpath_injection":
		focus["xpath_injection"] = true
	case "class:code_injection":
		focus["code_injection"] = true
	case "class:response_splitting":
		focus["response_splitting"] = true
	case "class:log_injection":
		focus["log_injection"] = true
	case "class:file_upload":
		focus["file_upload"] = true
	case "class:template_injection":
		focus["template_injection"] = true
	case "class:mass_assignment", "class:csrf":
		focus["business_logic"] = true
	}
	if textContainsAny(text, "idor", "bola", "auth bypass", "authorization", "access control", "unauthorized", "越权", "权限", "鉴权", "授权", "水平越权") {
		focus["auth_bypass"] = true
		focus["business_logic"] = true
	}
	if textContainsAny(text, "xxe", "external entity", "xml entity", "外部实体") {
		focus["xxe"] = true
	}
	if textContainsAny(text, "business logic", "selectbyid", "getbyid", "deletebyid", "updatebyid", "业务逻辑") {
		focus["business_logic"] = true
	}
	if len(focus) == 0 && (strings.TrimSpace(finding.DataFlow) != "" || strings.Contains(text, "source") || strings.Contains(text, "sink")) {
		focus["business_logic"] = true
	}
	return focus
}

func codeSagFindingFile(graph codeSagGraph, filePath string) (string, bool) {
	cleaned := strings.ToLower(normalizeRelativePath(filePath))
	if cleaned == "" {
		return "", true
	}
	if _, ok := graph.Files[cleaned]; ok {
		return cleaned, true
	}
	for _, rel := range sortedCodeSagFileKeys(graph.Files) {
		if codeSagPathMatches(rel, cleaned) {
			return rel, true
		}
	}
	return cleaned, false
}

func codeSagSourceFileExists(rootPath, filePath string) bool {
	cleaned := normalizeRelativePath(filePath)
	if cleaned == "" {
		return false
	}
	root, err := filepath.Abs(rootPath)
	if err != nil {
		return false
	}
	candidate := cleaned
	if !filepath.IsAbs(candidate) {
		candidate = filepath.Join(root, filepath.FromSlash(cleaned))
	}
	candidate, err = filepath.Abs(candidate)
	if err != nil {
		return false
	}
	relative, err := filepath.Rel(root, candidate)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return false
	}
	info, err := os.Stat(candidate)
	return err == nil && !info.IsDir()
}

func codeSagPathMatches(left, right string) bool {
	left = strings.ToLower(normalizeRelativePath(left))
	right = strings.ToLower(normalizeRelativePath(right))
	return left == right || strings.HasSuffix(left, "/"+right) || strings.HasSuffix(right, "/"+left)
}

func expandCodeSagEvents(seed codeSagEvent, events map[string]codeSagEvent, outgoing, incoming map[string][]codeSagRelation, maxHops int) []codeSagEvent {
	result, _ := expandCodeSagEventsContext(context.Background(), seed, events, outgoing, incoming, maxHops, 0)
	return result
}

func expandCodeSagEventsContext(ctx context.Context, seed codeSagEvent, events map[string]codeSagEvent, outgoing, incoming map[string][]codeSagRelation, maxHops, maxEvents int) ([]codeSagEvent, error) {
	seen := map[string]bool{seed.ID: true}
	frontier := []struct {
		id    string
		depth int
	}{{seed.ID, 0}}
	ordered := []codeSagEvent{seed}
	for head := 0; head < len(frontier); head++ {
		if err := ctx.Err(); err != nil {
			return ordered, err
		}
		if maxEvents > 0 && len(ordered) >= maxEvents {
			break
		}
		item := frontier[head]
		if item.depth >= maxHops {
			continue
		}
		neighbors := func(relations []codeSagRelation, outgoingDirection bool) bool {
			for _, relation := range relations {
				if ctx.Err() != nil {
					return false
				}
				nextID := relation.SourceID
				if outgoingDirection {
					nextID = relation.TargetID
				}
				if seen[nextID] {
					continue
				}
				event, ok := events[nextID]
				if !ok {
					continue
				}
				seen[nextID] = true
				ordered = append(ordered, event)
				frontier = append(frontier, struct {
					id    string
					depth int
				}{nextID, item.depth + 1})
				if maxEvents > 0 && len(ordered) >= maxEvents {
					return false
				}
			}
			return true
		}
		if !neighbors(outgoing[item.id], true) {
			if err := ctx.Err(); err != nil {
				return ordered, err
			}
			break
		}
		if !neighbors(incoming[item.id], false) {
			if err := ctx.Err(); err != nil {
				return ordered, err
			}
			break
		}
	}
	return ordered, nil
}

func codeSagRelatedMatchesFocus(events []codeSagEvent, focus map[string]bool, finding models.Finding) bool {
	if len(focus) == 0 {
		return true
	}
	_ = finding
	var builder strings.Builder
	for _, event := range events {
		for _, risk := range event.RiskTypes {
			if focus[risk] || (risk == "business_logic" && focus["auth_bypass"]) || (risk == "auth_bypass" && focus["business_logic"]) {
				return true
			}
		}
		builder.WriteByte(' ')
		builder.WriteString(event.Label)
		builder.WriteByte(' ')
		builder.WriteString(event.Code)
		builder.WriteByte(' ')
		builder.WriteString(event.FilePath)
		builder.WriteByte(' ')
		builder.WriteString(strings.Join(event.RiskTypes, " "))
	}
	text := strings.ToLower(builder.String())
	keywords := map[string][]string{
		"sql_injection":      {"sql", "query", "statement", "where", "select", "insert", "update"},
		"nosql_injection":    {"mongo", "$where", "$regex", "aggregate"},
		"ldap_injection":     {"ldap", "dircontext", "search"},
		"xpath_injection":    {"xpath", "selectnode", "evaluate"},
		"xss":                {"innerhtml", "document.write", "println", "html", "content-security-policy"},
		"ssrf":               {"httpclient", "resttemplate", "fetch", "url", "uri", "host"},
		"path_traversal":     {"path", "file", "canonical", "normalize", "readallbytes"},
		"command_injection":  {"runtime", "processbuilder", "exec", "command", "popen"},
		"open_redirect":      {"redirect", "location"},
		"template_injection": {"template", "freemarker", "velocity", "thymeleaf", "spel", "ognl"},
		"deserialization":    {"readobject", "objectinputstream", "pickle", "deserialize"},
		"code_injection":     {"eval", "scriptengine", "groovyshell", "compile"},
		"response_splitting": {"setheader", "addheader", "writehead", "crlf"},
		"log_injection":      {"logger", "log.info", "log.warn", "log.error"},
		"file_upload":        {"multipartfile", "transferto", "fileoutputstream", "upload"},
		"xxe":                {"documentbuilder", "saxparser", "xmlinputfactory", "doctype", "external entity"},
		"business_logic":     {"tenant", "owner", "userid", "selectbyid", "deletebyid", "updatebyid", "approve", "pay", "refund"},
		"auth_bypass":        {"tenant", "owner", "userid", "idor", "bola", "authorize", "permission"},
	}
	for risk, expected := range keywords {
		if focus[risk] && textContainsAny(text, expected...) {
			return true
		}
	}
	return false
}

func codeSagBusinessContextFor(seed codeSagEvent, related, sources, sinks, authz, calls []codeSagEvent) codeSagBusinessContext {
	text := strings.Builder{}
	for _, event := range related {
		text.WriteString(event.Code)
		text.WriteString("\n")
	}
	allText := text.String()
	identifiers := []string{}
	seen := map[string]bool{}
	for _, match := range codeSagIdentifier.FindAllString(allText, -1) {
		lower := strings.ToLower(match)
		if seen[lower] {
			continue
		}
		seen[lower] = true
		identifiers = append(identifiers, match)
		if len(identifiers) >= 16 {
			break
		}
	}
	var idOnlyCalls []codeSagEvent
	for _, call := range calls {
		if call.Metadata["id_only_method"] == "true" || codeSagObjectIDMethod.MatchString(call.Label) {
			idOnlyCalls = append(idOnlyCalls, call)
		}
	}
	var idOnlySQL []codeSagEvent
	for _, sink := range sinks {
		if sink.Metadata["sql_id_only_lookup"] == "true" {
			idOnlySQL = append(idOnlySQL, sink)
		}
	}
	var ownership []codeSagEvent
	for _, event := range append(authz, sinks...) {
		if codeSagOwnerTenant.MatchString(event.Code) || event.Metadata["sql_has_owner_tenant_filter"] == "true" {
			ownership = append(ownership, event)
		}
	}
	_ = seed
	_ = sources
	return codeSagBusinessContext{
		ObjectIdentifiers:     identifiers,
		IDOnlyCalls:           firstCodeSagEvents(idOnlyCalls, 10),
		IDOnlySQL:             firstCodeSagEvents(idOnlySQL, 10),
		OwnershipFilters:      firstCodeSagEvents(ownership, 10),
		HasExplicitAuthz:      len(authz) > 0,
		HasServerSubject:      codeSagServerSubject.MatchString(allText),
		MissingOwnershipCheck: (len(idOnlyCalls) > 0 || len(idOnlySQL) > 0) && len(ownership) == 0,
	}
}

func codeSagDataFlowText(dossier codeSagDossier) string {
	refs := codeSagOrderedRefs(dossier)
	if len(refs) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("Code-SAG 多跳证据：\n")
	for i, event := range refs {
		role := codeSagRoleName(event.Kind)
		code, line := codeSagEventEvidenceLine(event)
		b.WriteString(fmt.Sprintf("%d. %s: %s @ %s:%d", i+1, role, event.Label, event.FilePath, line))
		if len(event.RiskTypes) > 0 {
			b.WriteString(" [" + strings.Join(event.RiskTypes, ", ") + "]")
		}
		if code != "" {
			b.WriteString("\n   " + code)
		}
		b.WriteString("\n")
		if i >= 11 {
			break
		}
	}
	if dossier.BusinessContext.MissingOwnershipCheck {
		b.WriteString("业务上下文：对象 ID 只按 ID 查询/更新，切片内未发现 owner/tenant 过滤。\n")
	} else if len(dossier.BusinessContext.OwnershipFilters) > 0 {
		b.WriteString("业务上下文：切片内发现权限/归属或 owner/tenant 过滤，需要确认字段来源。\n")
	}
	return strings.TrimSpace(b.String())
}

func codeSagDescriptionNote(dossier codeSagDossier) string {
	var b strings.Builder
	b.WriteString(fmt.Sprintf("Code-SAG 语义图命中：%s，匹配分 %.2f。", dossier.Title, dossier.Score))
	if len(dossier.RiskHypotheses) > 0 {
		b.WriteString("\n验证假设：\n- " + strings.Join(dossier.RiskHypotheses, "\n- "))
	}
	if len(dossier.BusinessContext.ObjectIdentifiers) > 0 {
		b.WriteString("\n业务标识：" + strings.Join(dossier.BusinessContext.ObjectIdentifiers, "、"))
	}
	return b.String()
}

func codeSagRiskHypotheses(sinks, authz, calls []codeSagEvent, focus map[string]bool, business codeSagBusinessContext) []string {
	var result []string
	sinkRisks := map[string]bool{}
	for _, sink := range sinks {
		for _, risk := range sink.RiskTypes {
			sinkRisks[risk] = true
		}
	}
	if business.MissingOwnershipCheck {
		result = append(result, "Code-SAG 发现对象 ID 直接进入 selectById/getById/updateById/deleteById 或 id-only SQL，且切片内未发现 owner/tenant 过滤；优先按 IDOR/BOLA 候选验证。")
	}
	if sinkRisks["sql_injection"] {
		result = append(result, "检查用户输入是否进入动态 SQL、MyBatis ${}、动态排序/表名/where 片段，确认是否有白名单或参数化。")
	}
	if sinkRisks["ssrf"] {
		result = append(result, "检查外部 URL/host/path 是否可控，是否限制内网、云元数据地址和重定向。")
	}
	if sinkRisks["xss"] {
		result = append(result, "检查用户输入或存储内容是否进入 HTML/JS 渲染 sink，确认是否按上下文编码或消毒。")
	}
	if sinkRisks["path_traversal"] {
		result = append(result, "检查 file/path/key 是否来自请求，是否做 canonical path、目录边界和资源归属校验。")
	}
	if sinkRisks["command_injection"] {
		result = append(result, "检查命令参数是否可控，是否通过参数数组/白名单避免 shell 拼接。")
	}
	if sinkRisks["open_redirect"] {
		result = append(result, "检查重定向目标是否来自外部输入，是否存在 same-origin 或 allowlist 约束。")
	}
	if sinkRisks["xxe"] {
		result = append(result, "检查 XML parser 是否禁用 DTD 和外部实体解析，确认输入是否来自不可信来源。")
	}
	if (focus["auth_bypass"] || focus["business_logic"]) && (len(calls) > 0 || len(sinks) > 0) {
		if len(authz) == 0 {
			result = append(result, "该入口附近未发现明确权限/租户/归属校验，重点检查 IDOR/BOLA 和水平越权。")
		} else {
			result = append(result, "已发现权限/归属相关代码，需确认校验字段来自服务端当前用户而不是客户端传入。")
		}
	}
	if len(result) == 0 {
		result = append(result, "基于入口、调用和 sink 切片做 source/sink 闭合检查，证据不足时只输出 candidate/probable。")
	}
	return firstStrings(result, 8)
}

func codeSagCounterexampleChecks(sinks, authz []codeSagEvent, focus map[string]bool, business codeSagBusinessContext) []string {
	checks := []string{
		"是否存在统一拦截器、AOP、网关或全局 Filter 已经完成认证/权限校验？",
		"source 是否真的由外部用户控制，还是服务端生成/常量/白名单枚举？",
		"sink 前是否有参数化、白名单、canonical path、URL allowlist 或状态机校验？",
	}
	if (focus["auth_bypass"] || focus["business_logic"]) && len(authz) == 0 {
		checks = append(checks, "DAO/Mapper 查询是否在 XML、Wrapper、租户插件或数据权限插件中隐式追加 tenant/owner 条件？")
	}
	if business.MissingOwnershipCheck {
		checks = append(checks, "检查 Service 层是否在调用 id-only DAO 前查询对象并比较 currentUser/tenantId/ownerId；如果没有，按 IDOR/BOLA 输出。")
		checks = append(checks, "检查 MyBatis-Plus TenantLineInnerInterceptor、数据权限插件、@DataScope 等是否对该 Mapper 生效。")
	}
	for _, sink := range sinks {
		if containsString(sink.RiskTypes, "sql_injection") {
			checks = append(checks, "MyBatis ${} 是否只用于可信枚举字段，是否有显式 allowlist？")
		}
		if containsString(sink.RiskTypes, "xss") {
			checks = append(checks, "前端/模板层是否已经使用上下文相关编码、消毒库或框架自动转义？")
		}
		if containsString(sink.RiskTypes, "xxe") {
			checks = append(checks, "XML 解析器是否显式禁用了 DOCTYPE、外部实体和外部 DTD？")
		}
	}
	return checks
}

func codeSagOrderedRefs(dossier codeSagDossier) []codeSagEvent {
	var refs []codeSagEvent
	if dossier.Entry != nil {
		refs = append(refs, *dossier.Entry)
	}
	refs = append(refs, dossier.Sources...)
	refs = append(refs, dossier.Calls...)
	refs = append(refs, dossier.Definitions...)
	refs = append(refs, dossier.Sinks...)
	refs = append(refs, dossier.Defenses...)
	refs = append(refs, dossier.Authorization...)
	seen := map[string]bool{}
	var result []codeSagEvent
	for _, event := range refs {
		key := fmt.Sprintf("%s|%s|%d|%s", event.Kind, event.FilePath, event.LineStart, event.Label)
		if seen[key] {
			continue
		}
		seen[key] = true
		result = append(result, event)
	}
	sort.SliceStable(result, func(i, j int) bool {
		leftRank := codeSagKindRank(result[i].Kind)
		rightRank := codeSagKindRank(result[j].Kind)
		if leftRank != rightRank {
			return leftRank < rightRank
		}
		leftPath := strings.ToLower(normalizeRelativePath(result[i].FilePath))
		rightPath := strings.ToLower(normalizeRelativePath(result[j].FilePath))
		if leftPath != rightPath {
			return leftPath < rightPath
		}
		if result[i].LineStart != result[j].LineStart {
			return result[i].LineStart < result[j].LineStart
		}
		return result[i].ID < result[j].ID
	})
	return result
}

func codeSagPrimaryCode(dossier codeSagDossier) string {
	for _, event := range append(append(append([]codeSagEvent{}, dossier.Sinks...), dossier.Sources...), dossier.Calls...) {
		if strings.TrimSpace(event.Code) != "" {
			return event.Code
		}
	}
	if dossier.Entry != nil {
		return dossier.Entry.Code
	}
	return ""
}

func codeSagPrimaryLine(dossier codeSagDossier) string {
	return firstCodeLine(codeSagPrimaryCode(dossier))
}

func codeSagFindingTokens(finding models.Finding) []string {
	raw := strings.Join([]string{finding.Title, finding.Category, finding.Description, finding.DataFlow, finding.FilePath}, " ")
	var result []string
	seen := map[string]bool{}
	for _, token := range codeSagTokenPattern.FindAllString(raw, -1) {
		lower := strings.ToLower(token)
		if seen[lower] || lower == "source" || lower == "sink" || lower == "entry" {
			continue
		}
		seen[lower] = true
		result = append(result, token)
		if len(result) >= 24 {
			break
		}
	}
	return result
}

func codeSagLineWindow(lines []string, index, before, after int) (int, int, string) {
	start := index - before
	if start < 0 {
		start = 0
	}
	end := index + after + 1
	if end > len(lines) {
		end = len(lines)
	}
	return start + 1, end, strings.Join(lines[start:end], "\n")
}

func codeSagXMLBlock(lines []string, index int) (int, int, string) {
	end := index
	for pos := index; pos < len(lines) && pos-index <= 80; pos++ {
		end = pos
		if codeSagXMLStatementClose.MatchString(lines[pos]) {
			break
		}
	}
	return index + 1, end + 1, strings.Join(lines[index:end+1], "\n")
}

func codeSagClassName(rel string, lines []string) string {
	limit := len(lines)
	if limit > 250 {
		limit = 250
	}
	for _, line := range lines[:limit] {
		match := codeSagClassPattern.FindStringSubmatch(line)
		if len(match) > 1 {
			return match[1]
		}
	}
	return strings.TrimSuffix(filepath.Base(rel), filepath.Ext(rel))
}

func codeSagExtractRoute(line string) string {
	match := codeSagRouteValue.FindStringSubmatch(line)
	if len(match) > 1 {
		return match[1]
	}
	return ""
}

func codeSagEventID(kind, rel string, line int, label string) string {
	h := sha1.Sum([]byte(fmt.Sprintf("%s:%s:%d:%s", kind, rel, line, label)))
	return kind + ":" + hex.EncodeToString(h[:])[:12]
}

func codeSagSkipCall(receiver, method string) bool {
	lowerReceiver := strings.ToLower(receiver)
	frameworkReceiver := strings.HasSuffix(lowerReceiver, "service") || strings.HasSuffix(lowerReceiver, "mapper") ||
		strings.HasSuffix(lowerReceiver, "dao") || strings.HasSuffix(lowerReceiver, "repository") ||
		strings.HasSuffix(lowerReceiver, "repo") || strings.HasSuffix(lowerReceiver, "client")
	if !frameworkReceiver {
		switch method {
		case "get", "set", "toString", "equals", "hashCode":
			return true
		}
	}
	return false
}

func codeSagReceiverClass(receiver string) string {
	if receiver == "" {
		return ""
	}
	runes := []rune(receiver)
	if len(runes) == 0 {
		return ""
	}
	if runes[0] >= 'a' && runes[0] <= 'z' {
		runes[0] = runes[0] - 'a' + 'A'
	}
	return string(runes)
}

func codeSagReceiverRole(receiver string) string {
	lower := strings.ToLower(receiver)
	switch {
	case strings.HasSuffix(lower, "service"):
		return "service"
	case strings.HasSuffix(lower, "mapper"), strings.HasSuffix(lower, "dao"):
		return "mapper"
	case strings.HasSuffix(lower, "repository"), strings.HasSuffix(lower, "repo"):
		return "repository"
	case strings.HasSuffix(lower, "client"):
		return "http_client"
	case strings.HasSuffix(lower, "cache"):
		return "cache"
	case strings.HasSuffix(lower, "template"):
		return "template"
	default:
		return "unknown"
	}
}

func codeSagEventsOfKind(events []codeSagEvent, kind string) []codeSagEvent {
	var result []codeSagEvent
	for _, event := range events {
		if event.Kind == kind {
			result = append(result, event)
		}
	}
	return result
}

func firstCodeSagEvents(events []codeSagEvent, limit int) []codeSagEvent {
	if limit > 0 && len(events) > limit {
		return events[:limit]
	}
	return events
}

func dedupeCodeSagEvents(events []codeSagEvent) []codeSagEvent {
	seen := map[string]bool{}
	var result []codeSagEvent
	for _, event := range events {
		if seen[event.ID] {
			continue
		}
		seen[event.ID] = true
		result = append(result, event)
	}
	return result
}

func codeSagEntryRef(seed codeSagEvent) *codeSagEvent {
	if seed.Kind != "entry" {
		return nil
	}
	return &seed
}

func codeSagRoleName(kind string) string {
	switch kind {
	case "entry":
		return "入口"
	case "source":
		return "Source"
	case "call":
		return "调用链"
	case "definition":
		return "函数定义"
	case "sink":
		return "Sink"
	case "authz":
		return "权限/归属校验"
	case "defense":
		return "安全防护"
	default:
		return kind
	}
}

func codeSagKindRank(kind string) int {
	switch kind {
	case "entry":
		return 0
	case "source":
		return 1
	case "call":
		return 2
	case "definition":
		return 3
	case "sink":
		return 4
	case "defense", "authz":
		return 5
	default:
		return 9
	}
}

func firstCodeLine(code string) string {
	for _, line := range strings.Split(code, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed != "" {
			return truncateUTF8Text(trimmed, 220, "")
		}
	}
	return ""
}

func firstStrings(values []string, limit int) []string {
	if limit > 0 && len(values) > limit {
		return values[:limit]
	}
	return values
}

func containsString(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func absInt(value int) int {
	if value < 0 {
		return -value
	}
	return value
}

func minFloat(left, right float64) float64 {
	if left < right {
		return left
	}
	return right
}

func roundScore(value float64) float64 {
	return float64(int(value*1000)) / 1000
}
