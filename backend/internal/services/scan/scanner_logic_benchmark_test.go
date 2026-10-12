package scan

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
)

func TestBusinessLogicBenchmarkDetectsVulnerablePairs(t *testing.T) {
	root := filepath.Join("testdata", "logic_benchmark", "vulnerable")
	files := []string{filepath.Join(root, "order_handler.go")}
	graph, _ := buildBusinessSemanticGraph(root, files, scanSelectionConfig{LogicScanMode: "deep"})
	want := map[string]bool{
		"object_authorization": false,
		"mass_assignment":      false,
		"workflow_bypass":      false,
		"single_use":           false,
		"price_tampering":      false,
		"role_escalation":      false,
		"race_condition":       false,
	}
	for _, hypothesis := range graph.Hypotheses {
		if _, ok := want[hypothesis.Kind]; ok {
			want[hypothesis.Kind] = true
		}
	}
	for kind, detected := range want {
		if !detected {
			t.Errorf("logic benchmark missed %s; hypotheses=%#v", kind, graph.Hypotheses)
		}
	}
}

func TestBusinessLogicGraphConnectsSpringControllerServiceAndConfig(t *testing.T) {
	root := t.TempDir()
	controller := filepath.Join(root, "OrderController.java")
	service := filepath.Join(root, "OmsOrderServiceImpl.java")
	config := filepath.Join(root, "application.yml")
	writeLogicFixture(t, controller, `
@RestController
@RequestMapping("/order")
public class OrderController {
  @PostMapping("/paySuccess")
  public int paySuccess(@RequestParam Long orderId) {
    return orderService.paySuccess(orderId);
  }
}`)
	writeLogicFixture(t, service, `
public class OmsOrderServiceImpl {
  public int paySuccess(Long orderId) {
    OmsOrder order = orderMapper.selectByPrimaryKey(orderId);
    order.setStatus(1);
    return orderMapper.updateByPrimaryKeySelective(order);
  }
}`)
	writeLogicFixture(t, config, `security:
  ignoredUrls:
    - /order/paySuccess
`)
	graph, functions := buildBusinessSemanticGraph(root, []string{controller, service, config}, scanSelectionConfig{LogicScanMode: "deep"})
	want := map[string]bool{"payment_workflow": false, "object_authorization": false}
	for _, hypothesis := range graph.Hypotheses {
		if _, ok := want[hypothesis.Kind]; ok {
			want[hypothesis.Kind] = true
			files := map[string]bool{}
			for _, evidence := range hypothesis.Evidence {
				files[filepath.Base(evidence.FilePath)] = true
			}
			if !files["OrderController.java"] || !files["OmsOrderServiceImpl.java"] {
				t.Fatalf("cross-layer hypothesis omitted controller/service evidence: %#v", hypothesis.Evidence)
			}
		}
	}
	for kind, detected := range want {
		if !detected {
			t.Fatalf("cross-layer Spring graph missed %s: functions=%#v hypotheses=%#v", kind, functions, graph.Hypotheses)
		}
	}
	if len(graph.ConfigurationFacts) == 0 {
		t.Fatal("security YAML was not included in the semantic graph")
	}
}

func TestBusinessLogicGraphUsesCrossLayerSecurityCounterexample(t *testing.T) {
	root := t.TempDir()
	controller := filepath.Join(root, "OrderController.java")
	service := filepath.Join(root, "OrderServiceImpl.java")
	writeLogicFixture(t, controller, `
@RestController
public class OrderController {
  @PreAuthorize("hasAuthority('order:read')")
  @GetMapping("/detail")
  public Order detail(@RequestParam Long orderId) {
    return orderService.detail(orderId);
  }
}`)
	writeLogicFixture(t, service, `
public class OrderServiceImpl {
  public Order detail(Long orderId) {
    Long userId = SecurityContext.currentUserId();
    return orderMapper.selectByOrderIdAndUserId(orderId, userId);
  }
}`)
	graph, _ := buildBusinessSemanticGraph(root, []string{controller, service}, scanSelectionConfig{LogicScanMode: "deep"})
	for _, hypothesis := range graph.Hypotheses {
		if hypothesis.Kind == "object_authorization" {
			t.Fatalf("owner-bound and pre-authorized chain produced IDOR candidate: %#v", hypothesis)
		}
	}
}

func TestBusinessLogicGraphDoesNotTreatOrdinaryListFiltersAsIDOR(t *testing.T) {
	root := t.TempDir()
	controller := filepath.Join(root, "SmsHomeBrandController.java")
	service := filepath.Join(root, "SmsHomeBrandServiceImpl.java")
	writeLogicFixture(t, controller, `
@RestController
public class SmsHomeBrandController {
  @GetMapping("/list")
  public Page list(@RequestParam String brandName, @RequestParam Integer pageSize) {
    return brandService.list(brandName, pageSize);
  }
}`)
	writeLogicFixture(t, service, `
public class SmsHomeBrandServiceImpl {
  public Page list(String brandName, Integer pageSize) {
    return brandMapper.selectPage(brandName, pageSize);
  }
}`)
	graph, _ := buildBusinessSemanticGraph(root, []string{controller, service}, scanSelectionConfig{LogicScanMode: "deep"})
	for _, hypothesis := range graph.Hypotheses {
		if hypothesis.Kind == "object_authorization" {
			t.Fatalf("ordinary list filters produced an IDOR candidate: %#v", hypothesis)
		}
	}
}

func TestBusinessLogicCallGraphDoesNotFanOutCommonMethodNames(t *testing.T) {
	functions := []logicFunction{
		{filePath: "mall/controller/BrandController.java", name: "list", calls: []logicCall{{name: "list", qualifier: "brandService", line: logicLine{number: 10, text: "brandService.list(name);"}}}},
		{filePath: "mall/service/BrandServiceImpl.java", name: "list"},
		{filePath: "other/service/OrderServiceImpl.java", name: "list"},
	}
	chain := buildLogicFunctionChain(0, functions, map[string][]int{"list": {0, 1, 2}}, "deep")
	seen := map[int]bool{}
	for _, index := range chain.indices {
		seen[index] = true
	}
	if !seen[1] || seen[2] {
		t.Fatalf("ambiguous list call fanned out to an unrelated module: %#v", chain.indices)
	}
}

func writeLogicFixture(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestLogicEvidenceContractRequiresGlobalCounterexampleInspection(t *testing.T) {
	code := "func updateOrder(c *Context) {\nid := c.Param(\"id\")\norder := repo.GetById(id)\nrepo.Save(order)\n}"
	finding := models.Finding{
		FilePath: "api.go", LineNumber: 2, Title: "对象级授权缺失（IDOR/BOLA）", Category: "对象级授权缺失（IDOR/BOLA）",
		Description: "对象 ID 进入敏感写操作。", CWE: "CWE-639", Scanner: "logic_semantic", Status: "confirmed",
		VerificationStatus: "confirmed", FunctionCode: code, CodeSnippet: "2 | id := c.Param(\"id\")",
		ChainNodes: agentChainNodesJSON([]ai.FindingChainNode{
			{Role: "entry", Name: "id", FilePath: "api.go", Line: 2, Evidence: "id := c.Param(\"id\")", FunctionCode: code},
			{Role: "object", Name: "order", FilePath: "api.go", Line: 3, Evidence: "order := repo.GetById(id)", FunctionCode: code},
			{Role: "effect", Name: "Save", FilePath: "api.go", Line: 4, Evidence: "repo.Save(order)", FunctionCode: code},
		}),
	}
	decision := evaluateFindingEvidenceContract(finding)
	if decision.Action != "review" {
		t.Fatalf("logic finding without global counterexample inspection should require review: %#v", decision)
	}
	finding.VerificationReason = "已检查全局授权中间件、租户插件和数据库约束，均未提供 owner 过滤。"
	decision = evaluateFindingEvidenceContract(finding)
	if decision.Action != "pass" {
		t.Fatalf("complete logic evidence was not accepted: %#v", decision)
	}
}

func TestBusinessLogicBenchmarkRejectsSafePairs(t *testing.T) {
	root := filepath.Join("testdata", "logic_benchmark", "safe")
	files := []string{filepath.Join(root, "order_handler.go")}
	graph, _ := buildBusinessSemanticGraph(root, files, scanSelectionConfig{LogicScanMode: "deep"})
	if len(graph.Hypotheses) != 0 {
		t.Fatalf("safe benchmark produced logic hypotheses: %#v", graph.Hypotheses)
	}
}

func TestBusinessLogicDetectsLaravelRequestArrayMassAssignment(t *testing.T) {
	root := t.TempDir()
	controller := filepath.Join(root, "app", "Http", "Controllers", "WebFormController.php")
	if err := os.MkdirAll(filepath.Dir(controller), 0o700); err != nil {
		t.Fatal(err)
	}
	writeLogicFixture(t, controller, `<?php
class WebFormController {
  public function formStore(int $id) {
    $data = request('leads');
    $data['status'] = 1;
    return $this->leadRepository->create($data);
  }
}`)
	graph, _ := buildBusinessSemanticGraph(root, []string{controller}, scanSelectionConfig{LogicScanMode: "standard"})
	if !hasLogicHypothesis(graph.Hypotheses, "mass_assignment") {
		t.Fatalf("Laravel request-array persistence was not detected: %#v", graph.Hypotheses)
	}
}

func TestBusinessLogicDetectsRecoveryCodeExposure(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "src", "Auth", "AugmentedUser.php")
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		t.Fatal(err)
	}
	writeLogicFixture(t, file, `<?php
class AugmentedUser {
  public function get($handle) {
    if ($handle === 'two_factor_recovery_codes') {
      return new Value($this->data->get('two_factor_recovery_codes'));
    }
  }
}`)
	graph, _ := buildBusinessSemanticGraph(root, []string{file}, scanSelectionConfig{LogicScanMode: "standard"})
	if !hasLogicHypothesis(graph.Hypotheses, "sensitive_auth_material_exposure") {
		t.Fatalf("raw recovery-code return was not detected: %#v", graph.Hypotheses)
	}
}

func TestBusinessLogicDetectsRequestControlledAuthenticationGuard(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "app", "Http", "Middleware", "SetRouteGuard.php")
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		t.Fatal(err)
	}
	writeLogicFixture(t, file, `<?php
class SetRouteGuard {
  public function handle(Request $request, Closure $next) {
    $guard = request()->guard ?: 'client';
    guard($guard . '.web');
    return $next($request);
  }
}`)
	graph, _ := buildBusinessSemanticGraph(root, []string{file}, scanSelectionConfig{LogicScanMode: "standard"})
	if !hasLogicHypothesis(graph.Hypotheses, "dynamic_auth_context") {
		t.Fatalf("request-controlled authentication context was not detected: %#v", graph.Hypotheses)
	}
}

func TestBusinessLogicDetectsUnauthenticatedSensitiveRouterMount(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "backend", "src", "app.js")
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		t.Fatal(err)
	}
	writeLogicFixture(t, file, `app.use('/api', adminAuth.isValidAuthToken, coreApiRouter); app.use('/download', coreDownloadRouter);`)
	graph, _ := buildBusinessSemanticGraph(root, []string{file}, scanSelectionConfig{LogicScanMode: "standard"})
	if !hasLogicHypothesis(graph.Hypotheses, "missing_route_authentication") {
		t.Fatalf("unauthenticated sensitive router mount was not detected: %#v", graph.Hypotheses)
	}

	safe := filepath.Join(root, "backend", "src", "safe.js")
	writeLogicFixture(t, safe, `app.use('/download', adminAuth.isValidAuthToken, coreDownloadRouter);`)
	safeGraph, _ := buildBusinessSemanticGraph(root, []string{safe}, scanSelectionConfig{LogicScanMode: "standard"})
	if hasLogicHypothesis(safeGraph.Hypotheses, "missing_route_authentication") {
		t.Fatalf("authenticated sensitive router mount produced a candidate: %#v", safeGraph.Hypotheses)
	}
}

func hasLogicHypothesis(values []businessLogicHypothesis, kind string) bool {
	for _, value := range values {
		if value.Kind == kind {
			return true
		}
	}
	return false
}

func TestBusinessSemanticGraphFingerprintIsContentStable(t *testing.T) {
	root := filepath.Join("testdata", "logic_benchmark", "vulnerable")
	files := []string{filepath.Join(root, "order_handler.go")}
	left, _ := buildBusinessSemanticGraph(root, files, scanSelectionConfig{LogicScanMode: "standard"})
	right, _ := buildBusinessSemanticGraph(root, files, scanSelectionConfig{LogicScanMode: "standard"})
	if left.SourceFingerprint == "" || left.SourceFingerprint != right.SourceFingerprint {
		t.Fatalf("source fingerprint is not stable: %q != %q", left.SourceFingerprint, right.SourceFingerprint)
	}
	if len(left.Hypotheses) != len(right.Hypotheses) {
		t.Fatalf("cached graph changed hypothesis count: %d != %d", len(left.Hypotheses), len(right.Hypotheses))
	}
}

func TestBusinessSemanticGraphProcessesAllEligibleFilesInShards(t *testing.T) {
	root := t.TempDir()
	files := make([]string, 0, 1501)
	for index := 0; index < 1501; index++ {
		path := filepath.Join(root, fmt.Sprintf("module-%02d", index%5), "src", fmt.Sprintf("file-%04d.go", index))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		writeLogicFixture(t, path, "package fixture\n")
		files = append(files, path)
	}
	graph, _ := buildBusinessSemanticGraph(root, files, scanSelectionConfig{LogicScanMode: "standard"})
	if graph.EligibleFiles != len(files) || graph.Files != len(files) || graph.SkippedFiles != 0 || !graph.CoverageComplete {
		t.Fatalf("logic graph silently truncated eligible files: %#v", graph)
	}
	if graph.SourceShards < 2 || len(graph.ModuleCoverage) != 5 {
		t.Fatalf("logic graph did not expose sharded module coverage: shards=%d modules=%#v", graph.SourceShards, graph.ModuleCoverage)
	}
}

func TestBusinessSemanticGraphReportsOversizedFileAsUncovered(t *testing.T) {
	root := t.TempDir()
	regular := filepath.Join(root, "src", "regular.go")
	oversized := filepath.Join(root, "src", "oversized.go")
	if err := os.MkdirAll(filepath.Dir(regular), 0o700); err != nil {
		t.Fatal(err)
	}
	writeLogicFixture(t, regular, "package fixture\n")
	if err := os.WriteFile(oversized, make([]byte, maxAuditableSourceBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	graph, _ := buildBusinessSemanticGraph(root, []string{regular, oversized}, scanSelectionConfig{LogicScanMode: "standard"})
	if graph.CoverageComplete || graph.Files != 1 || graph.EligibleFiles != 2 || graph.SkipReasons["source_byte_limit"] != 1 {
		t.Fatalf("oversized source coverage was not reported accurately: %#v", graph)
	}
}

func TestBusinessSemanticGraphDoesNotCapOneVulnerabilityKindAtTwentyTwo(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "api", "order_handler.go")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	var source strings.Builder
	source.WriteString("package api\n")
	for index := 0; index < 30; index++ {
		fmt.Fprintf(&source, `func updateOrder%d(c *Context) {
id := c.Param("id")
order := repo.GetById(id)
repo.Save(order)
}
`, index)
	}
	writeLogicFixture(t, path, source.String())
	graph, _ := buildBusinessSemanticGraph(root, []string{path}, scanSelectionConfig{LogicScanMode: "standard"})
	count := 0
	for _, hypothesis := range graph.Hypotheses {
		if hypothesis.Kind == "object_authorization" {
			count++
		}
	}
	if count < 30 {
		t.Fatalf("logic hypotheses were still capped or dropped: got %d", count)
	}
}

func TestBusinessSemanticGraphFollowsLogicCallsBeyondFourLayers(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "api", "deep_order_handler.go")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	writeLogicFixture(t, path, `package api
func updateOrder(c *Context) {
  id := c.Param("id")
  stepOne(id)
}
func stepOne(id string) {
  stepTwo(id)
}
func stepTwo(id string) {
  stepThree(id)
}
func stepThree(id string) {
  stepFour(id)
}
func stepFour(id string) {
  stepFive(id)
}
func stepFive(id string) {
  order := repo.GetById(id)
  repo.Save(order)
}
`)
	graph, _ := buildBusinessSemanticGraph(root, []string{path}, scanSelectionConfig{LogicScanMode: "standard"})
	found := false
	for _, hypothesis := range graph.Hypotheses {
		if hypothesis.Kind == "object_authorization" && hypothesis.Function == "updateOrder" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("logic graph did not follow the controller chain beyond four calls: %#v", graph.Hypotheses)
	}
}

func TestLogicScanConfigDefaultsAndBounds(t *testing.T) {
	defaultConfig := parseScanSelection(`{}`)
	if defaultConfig.LogicScanMode != "standard" || defaultConfig.LogicDynamicValidation != "off" || defaultConfig.LLMExecutionMode != "auto" {
		t.Fatalf("unexpected logic defaults: %#v", defaultConfig)
	}
	deep := parseScanSelection(`{"logic_scan_mode":"DEEP","logic_dynamic_validation":"plan","business_invariants":["订单只能由创建人取消","订单只能由创建人取消"]}`)
	if deep.LogicScanMode != "deep" || deep.LogicDynamicValidation != "plan" || len(deep.BusinessInvariants) != 1 {
		t.Fatalf("logic config normalization failed: %#v", deep)
	}
	if mode := scanLLMExecutionMode(&models.ScanTask{ScanType: "agent", Config: `{"llm_execution_mode":"stability"}`}); mode != "stability" {
		t.Fatalf("stability mode was not preserved: %s", mode)
	}
	if mode := scanLLMExecutionMode(&models.ScanTask{ScanType: "incremental", Config: `{}`}); mode != "production_incremental" {
		t.Fatalf("incremental task did not select production incremental mode: %s", mode)
	}
}
