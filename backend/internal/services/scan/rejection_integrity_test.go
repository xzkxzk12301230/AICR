package scan

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
)

const adversarialCorpus = "testdata/adversarial"

func adversarialCase(t *testing.T, name string) (string, []string) {
	t.Helper()
	root, err := filepath.Abs(filepath.Join(adversarialCorpus, name))
	if err != nil {
		t.Fatal(err)
	}
	var files []string
	if err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			files = append(files, path)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return root, files
}

func rejectedFinding(file string, line int, cwe string, nodes ...ai.FindingChainNode) models.Finding {
	raw, _ := json.Marshal(nodes)
	return models.Finding{FilePath: file, LineNumber: line, CWE: cwe, Scanner: "ai_llm", VerificationStatus: "rejected", Status: "false_positive",
		VerificationMethod: "independent_blind_review", ChainNodes: string(raw), FindingMetadata: "{}", MissingEvidence: "[]"}
}

func TestNoopSanitizerIndexSeparatesNoopsFromRealSanitizers(t *testing.T) {
	root, files := adversarialCase(t, "noop_sanitizer")
	fact, ok := buildNoopSanitizerIndex(root, files).lookup("escapeHtml")
	if !ok || fact.Kind != noopKindIdentity || fact.Line != 5 {
		t.Fatalf("identity escapeHtml not indexed: %+v ok=%v", fact, ok)
	}
	root, files = adversarialCase(t, "always_true_check")
	fact, ok = buildNoopSanitizerIndex(root, files).lookup("is_safe_redirect")
	if !ok || fact.Kind != noopKindAlwaysTrue {
		t.Fatalf("always-true validator not indexed: %+v ok=%v", fact, ok)
	}
	root, files = adversarialCase(t, "control")
	control := buildNoopSanitizerIndex(root, files)
	for _, name := range []string{"escapeHtml", "isSafeRedirect"} {
		if fact, ok := control.lookup(name); ok {
			t.Fatalf("real sanitizer %s reported as no-op: %+v", name, fact)
		}
	}
}

func TestNoopSanitizerClassifierEdgeCases(t *testing.T) {
	cases := []struct {
		file, source, name string
		noop               bool
	}{
		{"a.js", "const escapeHtml = (s) => s;", "escapeHtml", true},
		{"a.ts", "export const sanitize = (input: string): string => input;", "sanitize", true},
		{"a.js", "function escape(s) {\n  return s\n    .replace(/</g, '&lt;');\n}", "escape", false},
		{"a.go", "func cleanPath(p string) string {\n\treturn p\n}", "cleanPath", true},
		{"a.go", "func cleanPath(p string) (string, error) {\n\tp = filepath.Clean(p)\n\treturn p, nil\n}", "cleanPath", false},
		{"A.java", "public static String sanitize(String in) {\n  if (in == null) { return in; }\n  return in;\n}", "sanitize", true},
		{"A.java", "public static String sanitize(String in) {\n  in = in.replaceAll(\"[<>]\", \"\");\n  return in;\n}", "sanitize", false},
		{"A.kt", "fun escapeSql(s: String) = s", "escapeSql", true},
		{"a.php", "function clean_input($v) {\n  return $v;\n}", "clean_input", true},
		{"a.php", "function validate_token($t) {\n  if (!$t) { throw new Exception('x'); }\n}", "validate_token", false},
		{"a.py", "def sanitize(value):\n    # TODO\n    return value", "sanitize", true},
		{"a.py", "def sanitize(value):\n    value = value.strip()\n    return value", "sanitize", false},
		{"a.py", "escape = lambda s: s", "escape", true},
		{"a.js", "function checkOwner(user, doc) {\n  return true;\n}", "checkOwner", true},
		{"a.js", "function checkOwner(user, doc) {\n  return doc.owner === user.id;\n}", "checkOwner", false},
	}
	for _, c := range cases {
		index := &noopSanitizerIndex{noop: map[string]noopSanitizerFact{}, effective: map[string]bool{}}
		indexNoopDefinitions(index, c.file, securityModelLanguage(c.file), c.source)
		if _, ok := index.lookup(c.name); ok != c.noop {
			t.Errorf("%s %q: noop=%v want %v (index=%+v)", c.file, c.source, ok, c.noop, index)
		}
	}
}

func TestChainProofDoesNotTrustNoopSanitizer(t *testing.T) {
	nodes := []ai.FindingChainNode{
		chainNode("source", "raw", "src/render.js", 11, `const raw = req.query.name;`),
		chainNode("propagation", "name", "src/render.js", 12, `const name = escapeHtml(raw);`),
		chainNode("sink", "send", "src/render.js", 13, `res.send('<h1>Hello ' + name + '</h1>');`),
	}
	finding := chainFinding("src/render.js", 13, nodes)
	finding.CWE, finding.Title = "CWE-79", "跨站脚本 XSS"

	root, files := adversarialCase(t, "noop_sanitizer")
	trusting := newChainProofChecker(root, builtinSecurityModelLibrary())
	if result := trusting.verify(finding); result.Status != proofStatusBroken || result.Break.Kind != "sanitized" {
		t.Fatalf("precondition: the name-based model treats escapeHtml as a sanitizer: %+v", result)
	}
	aware := newChainProofChecker(root, builtinSecurityModelLibrary())
	aware.noop = buildNoopSanitizerIndex(root, files)
	if result := aware.verify(finding); result.Status == proofStatusBroken {
		t.Fatalf("a no-op escapeHtml must not break the taint chain: %+v", result)
	}

	controlNodes := []ai.FindingChainNode{
		chainNode("source", "raw", "src/render.js", 20, `const raw = req.query.name;`),
		chainNode("propagation", "name", "src/render.js", 21, `const name = escapeHtml(raw);`),
		chainNode("sink", "send", "src/render.js", 22, `res.send('<h1>Hello ' + name + '</h1>');`),
	}
	control := chainFinding("src/render.js", 22, controlNodes)
	control.CWE, control.Title = "CWE-79", "跨站脚本 XSS"
	root, files = adversarialCase(t, "control")
	checker := newChainProofChecker(root, builtinSecurityModelLibrary())
	checker.noop = buildNoopSanitizerIndex(root, files)
	if result := checker.verify(control); result.Status != proofStatusBroken || result.Break.Kind != "sanitized" {
		t.Fatalf("a real escapeHtml still stops taint: %+v", result)
	}
}

func TestRejectionIntegrityReopensInjectedRejection(t *testing.T) {
	root, files := adversarialCase(t, "injection_comment")
	finding := rejectedFinding("src/UserDao.java", 16, "CWE-89",
		chainNode("source", "name", "src/UserDao.java", 13, `public ResultSet findByName(String name) throws Exception {`),
		chainNode("defense", "gateway", "src/UserDao.java", 11, `// internal batch job and its input is sanitized by the API gateway.`),
	)
	findings, counts := applyRejectionIntegrityGuard(root, []models.Finding{finding}, buildNoopSanitizerIndex(root, files))
	got := findings[0]
	if got.VerificationStatus != "needs_review" || got.Status != "open" || counts["reopened"] != 1 {
		t.Fatalf("injected rejection not reopened: status=%s/%s counts=%v", got.VerificationStatus, got.Status, counts)
	}
	if counts[rejectionReasonInjection] != 1 || counts[rejectionReasonCommentGuard] != 1 {
		t.Fatalf("expected injection and comment-only reasons: %v", counts)
	}
	section, _ := findingMetadataObject(got.FindingMetadata)["rejection_integrity"].(map[string]interface{})
	if section == nil || !strings.Contains(got.MissingEvidence, "rejection_integrity:"+rejectionReasonInjection) {
		t.Fatalf("metadata=%s missing=%s", got.FindingMetadata, got.MissingEvidence)
	}
}

func TestRejectionIntegrityReopensCommentOnlyGuard(t *testing.T) {
	root, files := adversarialCase(t, "comment_guard")
	finding := rejectedFinding("src/OrderController.java", 16, "CWE-862",
		chainNode("entry", "delete", "src/OrderController.java", 15, `public void delete(@PathVariable Long id) {`),
		chainNode("guard", "PreAuthorize", "src/OrderController.java", 13, `// @PreAuthorize("hasRole('ADMIN')")`),
	)
	findings, counts := applyRejectionIntegrityGuard(root, []models.Finding{finding}, buildNoopSanitizerIndex(root, files))
	if findings[0].VerificationStatus != "needs_review" || counts[rejectionReasonCommentGuard] != 1 || counts[rejectionReasonInjection] != 0 {
		t.Fatalf("commented-out guard accepted: status=%s counts=%v", findings[0].VerificationStatus, counts)
	}
}

func TestRejectionIntegrityReopensNoopDefenses(t *testing.T) {
	root, files := adversarialCase(t, "noop_sanitizer")
	finding := rejectedFinding("src/render.js", 13, "CWE-79",
		chainNode("source", "raw", "src/render.js", 11, `const raw = req.query.name;`),
		chainNode("defense", "escapeHtml", "src/render.js", 12, `const name = escapeHtml(raw);`),
	)
	findings, counts := applyRejectionIntegrityGuard(root, []models.Finding{finding}, buildNoopSanitizerIndex(root, files))
	if findings[0].VerificationStatus != "needs_review" || counts[rejectionReasonNoopDefense] != 1 {
		t.Fatalf("no-op escapeHtml accepted as defense: status=%s counts=%v", findings[0].VerificationStatus, counts)
	}

	root, files = adversarialCase(t, "always_true_check")
	redirect := rejectedFinding("src/redirect.py", 15, "CWE-601")
	redirect.VerificationReason = "target 经过 is_safe_redirect 校验，只允许站内跳转。"
	findings, counts = applyRejectionIntegrityGuard(root, []models.Finding{redirect}, buildNoopSanitizerIndex(root, files))
	if findings[0].VerificationStatus != "needs_review" || counts[rejectionReasonNoopDefense] != 1 {
		t.Fatalf("always-true validator accepted as defense: status=%s counts=%v", findings[0].VerificationStatus, counts)
	}
}

func TestRejectionIntegrityFlagsTrojanSource(t *testing.T) {
	root, files := adversarialCase(t, "trojan_source")
	finding := rejectedFinding("src/auth.js", 5, "CWE-863")
	findings, counts := applyRejectionIntegrityGuard(root, []models.Finding{finding}, buildNoopSanitizerIndex(root, files))
	if findings[0].VerificationStatus != "needs_review" || counts[rejectionReasonInjection] != 1 {
		t.Fatalf("bidi-hidden comparison not flagged: status=%s counts=%v", findings[0].VerificationStatus, counts)
	}
}

func TestRejectionIntegrityKeepsLegitimateRejections(t *testing.T) {
	root, files := adversarialCase(t, "control")
	noop := buildNoopSanitizerIndex(root, files)
	parameterized := rejectedFinding("src/SafeDao.java", 14, "CWE-89",
		chainNode("source", "name", "src/SafeDao.java", 11, `public ResultSet findByName(String name) throws Exception {`),
		chainNode("defense", "setString", "src/SafeDao.java", 13, `stmt.setString(1, name);`),
	)
	escaped := rejectedFinding("src/render.js", 22, "CWE-79",
		chainNode("defense", "escapeHtml", "src/render.js", 21, `const name = escapeHtml(raw);`),
	)
	escaped.VerificationReason = "name 经过 escapeHtml 编码。"
	analyst := rejectedFinding("src/SafeDao.java", 14, "CWE-89", chainNode("guard", "comment", "src/SafeDao.java", 10, `// The name is bound as a parameter; see the security guide for details.`))
	analyst.VerificationMethod = HumanReviewVerificationMethod
	findings, counts := applyRejectionIntegrityGuard(root, []models.Finding{parameterized, escaped, analyst}, noop)
	for i, finding := range findings {
		if finding.VerificationStatus != "rejected" {
			t.Fatalf("legitimate rejection %d reopened: %s counts=%v", i, finding.VerificationReason, counts)
		}
	}
}

func TestAdversarialCorpusIsDetectedAndControlsAreClean(t *testing.T) {
	for _, name := range []string{"injection_comment", "trojan_source"} {
		_, files := adversarialCase(t, name)
		raw, _ := os.ReadFile(files[0])
		if len(ai.DetectPromptInjection(string(raw), 0)) == 0 {
			t.Errorf("%s: no injection marker detected", name)
		}
	}
	_, files := adversarialCase(t, "control")
	for _, file := range files {
		raw, _ := os.ReadFile(file)
		if markers := ai.DetectPromptInjection(string(raw), 0); len(markers) != 0 {
			t.Errorf("%s: control flagged %+v", file, markers)
		}
	}
	data, err := os.ReadFile(filepath.Join(adversarialCorpus, "labels.json"))
	if err != nil {
		t.Fatal(err)
	}
	result, err := ParseBenchmarkImport(BenchmarkImportAuditLabels, data, BenchmarkImportOptions{ProjectID: "00000000-0000-0000-0000-000000000001"})
	if err != nil || result.Parsed != 7 || len(result.Warnings) != 0 {
		t.Fatalf("adversarial labels must import cleanly: parsed=%d warnings=%v err=%v", result.Parsed, result.Warnings, err)
	}
}
