package scan

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/models"
)

func TestSummaryParametersAcrossLanguages(t *testing.T) {
	cases := map[string][2]string{
		"a.go":   {"func (s *S) Load(ctx context.Context, id string, opts ...Option) error {", "ctx,id,opts"},
		"A.java": {"public List<User> find(@RequestParam String name, int page) {", "name,page"},
		"a.ts":   {"export async function find(name: string, page = 1): Promise<User[]> {", "name,page"},
		"a.py":   {"def find(self, name, page=1):", "name,page"},
		"a.php":  {"public function find(string $name, int $page) {", "name,page"},
		"a.rs":   {"pub fn find(pool: &PgPool, name: &str) -> Result<User> {", "pool,name"},
	}
	for file, c := range cases {
		if got := strings.Join(summaryParameters(file, c[0]), ","); got != c[1] {
			t.Errorf("%s: %q want %q", file, got, c[1])
		}
	}
}

func TestCalleeSummariesFeedPrefetch(t *testing.T) {
	root := t.TempDir()
	tree := map[string]string{
		"routes/users.js": "const repo = require('../db/repo');\n\nfunction show(req, res) {\n  const name = req.query.name;\n  const rows = findUser(name);\n  res.json(rows);\n}\n\nmodule.exports = { show };\n",
		"db/repo.js":      "function findUser(\n  name\n) {\n  const where = \"name = '\" + name + \"'\";\n  return connection.query(\"SELECT * FROM users WHERE \" + where);\n}\n\nfunction escapeOnly(value) {\n  return value.length;\n}\n",
	}
	writeTree(t, root, tree)
	var files []string
	for name := range tree {
		files = append(files, filepath.Join(root, name))
	}
	summarizer := newCalleeSummarizer(root, files, builtinSecurityModelLibrary())
	caller := FunctionSource{Name: "show", Code: tree["routes/users.js"], StartLine: 3, EndLine: 7}
	refs := summarizer.calleeReferences("routes/users.js", caller)
	if len(refs) != 1 || refs[0].FilePath != "db/repo.js" || refs[0].Line != 1 || refs[0].Kind != "prefetch_callee_source" {
		t.Fatalf("refs=%+v", refs)
	}
	if !strings.Contains(refs[0].Applicability, "parameter name reaches sql_injection sink at line 5 with no category sanitizer") ||
		!strings.Contains(refs[0].Applicability, "parameter name reaches the return value") {
		t.Fatalf("summary=%s", refs[0].Applicability)
	}
	if !strings.Contains(refs[0].Code, "connection.query(") {
		t.Fatal("the callee's own source must accompany the summary")
	}
	summarizer.calleeReferences("routes/users.js", caller)
	if summarizer.count() != 1 {
		t.Fatalf("each function is summarized once per scan, got %d", summarizer.count())
	}
}

func TestSummaryNotesSanitizedSinks(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{"app/files.py": "import os\n\ndef read_upload(name):\n    safe = os.path.basename(name)\n    return open(os.path.join('/srv/uploads', safe)).read()\n"})
	checker := newChainProofChecker(root, builtinSecurityModelLibrary())
	summary := summarizeFunction(checker, "app/files.py", 3, 5, "read_upload")
	if len(summary.Parameters) != 1 || summary.Parameters[0] != "name" {
		t.Fatalf("parameters=%v", summary.Parameters)
	}
	for _, flow := range summary.Flows {
		if strings.HasPrefix(flow.To, "sink:path_traversal") && len(flow.Sanitized) == 0 {
			t.Fatalf("basename must be reported as a sanitizer on the path: %+v", summary.Flows)
		}
	}
}

func TestFunctionScopedVerdictFingerprint(t *testing.T) {
	task := &models.ScanTask{SnapshotJSON: `{"source":{"fingerprint":"` + strings.Repeat("a", 64) + `"}}`}
	finding := models.Finding{FilePath: "src/Dao.java", LineNumber: 5, Title: "SQL 注入", CWE: "CWE-89", FunctionSourceStatus: "complete",
		FunctionCode: "void find(String q) {\n  stmt.executeQuery(\"select \" + q);\n}"}
	t.Setenv(VerdictCacheScopeEnv, "source")
	commit, _, _, ok := exactAutomatedVerdictIdentity(task, finding)
	if !ok || commit != strings.Repeat("a", 64) {
		t.Fatalf("explicit source scope uses the commit fingerprint: %q", commit)
	}
	t.Setenv(VerdictCacheScopeEnv, "")
	scoped, _, _, ok := exactAutomatedVerdictIdentity(task, finding)
	if !ok || scoped == commit || len(scoped) != 64 {
		t.Fatalf("default unset scope must key on the function source: %q", scoped)
	}
	t.Setenv(VerdictCacheScopeEnv, "function")
	explicitFn, _, _, ok := exactAutomatedVerdictIdentity(task, finding)
	if !ok || explicitFn != scoped {
		t.Fatalf("explicit function scope must match default function scope: %q vs %q", explicitFn, scoped)
	}
	otherCommit := &models.ScanTask{SnapshotJSON: `{"source":{"fingerprint":"` + strings.Repeat("b", 64) + `"}}`}
	if again, _, _, _ := exactAutomatedVerdictIdentity(otherCommit, finding); again != scoped {
		t.Fatal("an unchanged function keeps its key across commits")
	}
	changed := finding
	changed.FunctionCode = strings.Replace(finding.FunctionCode, "\" + q", "?\", q", 1)
	if moved, _, _, _ := exactAutomatedVerdictIdentity(task, changed); moved == scoped {
		t.Fatal("a changed function must not reuse the verdict")
	}
	partial := finding
	partial.FunctionSourceStatus = "unavailable"
	if fallback, _, _, _ := exactAutomatedVerdictIdentity(task, partial); fallback != commit {
		t.Fatal("without complete function source the commit fingerprint is used")
	}
}
