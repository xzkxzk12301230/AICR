package scan

// Regression cases recorded on 2026-09-27 (formerly false_positive_0927_test.go).

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/models"
)

func TestQMSOperationSemanticsPairs(t *testing.T) {
	tests := []struct {
		name, ext, code, cwe string
		want                 int
	}{
		{"layer_modal", ".js", `layer.open({title: I18n.system_tips, content: input});`, "CWE-22", 0},
		{"multiline_modal", ".js", "layui.layer.open(\n {icon: '2', content: data.msg}\n);", "CWE-22", 0},
		{"browser_navigation", ".js", `window.open(req.query.path);`, "CWE-22", 0},
		{"unknown_receiver", ".js", `storage.open(req.query.path);`, "CWE-22", 1},
		{"node_filesystem", ".js", `fs.open(req.query.path, 'r', callback);`, "CWE-22", 1},
		{"imported_filesystem", ".ts", `import {open} from 'node:fs/promises'; open(req.query.path);`, "CWE-22", 1},
		{"same_line_real_sink", ".js", `layer.open({title: input}); fs.open(input, 'r', cb);`, "CWE-22", 1},
		{"unknown_layer_wrapper", ".js", `layer.open(req.query.path);`, "CWE-22", 1},
		{"declaration", ".java", `public List<Map<String, Object>> query(String sql) { return service.find(sql); }`, "CWE-89", 0},
		{"declaration_real_body", ".java", "public void execute(String input) {\n jdbcTemplate.queryForList(input);\n}", "CWE-89", 1},
		{"return_call", ".java", `return query(sql);`, "CWE-89", 1},
		{"jdbc_static_execute", ".java", `jdbcTemplate.execute("CREATE TABLE customers(id INT)");`, "CWE-89", 0},
		{"jdbc_dynamic_execute", ".java", `jdbcTemplate.execute("DELETE FROM users WHERE id=" + input);`, "CWE-89", 1},
		{"go_bound_values", ".go", `db.Exec("DELETE FROM users WHERE id = ?", input)`, "CWE-89", 0},
		{"go_dynamic_identifier", ".go", `db.Exec("DELETE FROM " + table + " WHERE id = ?", input)`, "CWE-89", 1},
		{"vue_instruction", ".vue", `<template><a-form-item>dao.execute("{{i18n('sourceAlias')}}", "update users set name='${rows[0].name}'");</a-form-item></template>`, "CWE-89", 0},
		{"vue_script_sink", ".vue", "<template><p>dao.execute(input)</p></template>\n<script setup>\ndao.execute(input);\n</script>", "CWE-89", 1},
		{"vue_event_sink", ".vue", `<template><button @click="dao.execute(input)">Run</button></template>`, "CWE-89", 1},
		{"vue_unquoted_event", ".vue", `<template><button @click=dao.execute(input)>Run</button></template>`, "CWE-89", 1},
		{"vue_interpolation_sink", ".vue", `<template>{{ dao.execute(input) }}</template>`, "CWE-89", 1},
		{"vue_html_sink", ".vue", `<template><div v-html="userInput"></div></template>`, "CWE-79", 1},
		{"vue_style", ".vue", `<style>.x:after { content: 'dao.execute(input)'; }</style>`, "CWE-89", 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			file := filepath.Join(root, "Application"+tc.ext)
			if err := os.WriteFile(file, []byte(tc.code), 0600); err != nil {
				t.Fatal(err)
			}
			findings, report := discoverSinkCandidatesWithReport(context.Background(), &models.ScanTask{}, root, []string{file})
			count := 0
			for _, f := range findings {
				if f.CWE == tc.cwe {
					count++
				}
			}
			if count != tc.want || !report.Coverage.complete() {
				t.Fatalf("count=%d want=%d findings=%+v report=%+v", count, tc.want, findings, report)
			}
		})
	}
}

// Opt-in streaming replay: labels in the export are not ground truth. Count
// only exact UI/file-operation and constructor-name mismatches, not all review
// items. Never load the multi-gigabyte export or print its sensitive snippets.
func TestQMSFalsePositiveExportReplay(t *testing.T) {
	path := os.Getenv("AICR_QMS_REPLAY_EXPORT")
	if path == "" {
		t.Skip("set AICR_QMS_REPLAY_EXPORT")
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	decoder := json.NewDecoder(file)
	if token, err := decoder.Token(); err != nil || token != json.Delim('[') {
		t.Fatalf("expected array: %v %v", token, err)
	}
	rows, ui, constructor := 0, 0, 0
	for decoder.More() {
		var row struct {
			Path         string `json:"file_path"`
			Code         string `json:"code_snippet"`
			CWE          string `json:"cwe"`
			Line         int    `json:"line_number"`
			Verification string `json:"verification_status"`
		}
		if err := decoder.Decode(&row); err != nil {
			t.Fatal(err)
		}
		rows++
		if row.Verification == "rejected" || !isJavaScriptSource(row.Path) {
			continue
		}
		lines := strings.Split(row.Code, "\n")
		for i, raw := range lines {
			parts := strings.SplitN(raw, "|", 2)
			if len(parts) != 2 || strings.TrimSpace(parts[0]) != fmt.Sprint(row.Line) {
				continue
			}
			statement := parts[1]
			for _, extra := range lines[i+1:] {
				p := strings.SplitN(extra, "|", 2)
				if len(p) == 2 {
					statement += "\n" + p[1]
				}
			}
			if row.CWE == "CWE-22" {
				locs := sinkDiscoveryPatterns[3].RE.FindAllStringIndex(sinkCodeMask(parts[1]), -1)
				onlyUI := len(locs) > 0
				for _, loc := range locs {
					onlyUI = onlyUI && nonFilesystemOpen(row.Path, statement, loc[0])
				}
				if onlyUI {
					ui++
				}
			}
			if row.CWE == "CWE-918" && urlLookalikeConstructors.MatchString(parts[1]) {
				constructor++
			}
		}
	}
	if _, err := decoder.Token(); err != nil {
		t.Fatal(err)
	}
	if rows == 0 || ui == 0 || constructor == 0 {
		t.Fatalf("no expected source examples: rows=%d ui=%d constructors=%d", rows, ui, constructor)
	}
	t.Logf("streamed=%d; non-rejected UI calls mislabeled filesystem=%d; URL class-name matches=%d (not an overall false-positive rate)", rows, ui, constructor)
}

func TestLegacyRulesUseExecutionSemantics(t *testing.T) {
	ssrf := models.AuditRule{Name: "SSRF", Language: "multi", CWE: "CWE-918", Pattern: `(?i)(fetch\(|new URL)[\s\S]{0,120}(request|req\.|param|input|url)`}
	path := models.AuditRule{Name: "Path", Language: "multi", CWE: "CWE-22", Pattern: `(?i)(open\()[\s\S]{0,120}(input|path)`}
	sql := models.AuditRule{Name: "SQL", Language: "multi", CWE: "CWE-89", Pattern: `(?i)execute\([^;]*input`}
	for _, tc := range []struct {
		code, path string
		rule       models.AuditRule
		want       int
	}{
		{`const dialog = new URLParameterDialog();`, "app.js", ssrf, 0},
		{`const dialog = new URLParameterItemDialog(input);`, "app.js", ssrf, 0},
		{`new URL(input).openConnection();`, "App.java", ssrf, 1},
		{`fetch(req.query.url);`, "app.js", ssrf, 1},
		{`layer.open({title: input});`, "app.js", path, 0},
		{`layer.open({title: input}); fs.open(input);`, "app.js", path, 1},
		{`fs.open(input);`, "app.js", path, 1},
		{`<template>dao.execute(input);</template>`, "app.vue", sql, 0},
		{`<template><button @click="dao.execute(input)">run</button></template>`, "app.vue", sql, 1},
		{"<template>dao.execute(input)</template>\n<script>dao.execute(input)</script>", "app.vue", sql, 1},
	} {
		if got := scanFileWithRules(tc.path, "", tc.code, []models.AuditRule{tc.rule}); len(got) != tc.want {
			t.Fatalf("%s: got=%+v want=%d", tc.code, got, tc.want)
		}
	}
}

func TestUIOpenCannotSatisfyFilesystemEvidence(t *testing.T) {
	if taintSinkEvidenceMatches("class:path_traversal", `layer.open({content: input})`, "common.js") ||
		taintSinkEvidenceMatches("class:path_traversal", `window.open(input)`, "common.js") {
		t.Fatal("browser UI accepted as filesystem evidence")
	}
	if !taintSinkEvidenceMatches("class:path_traversal", `layer.open({content: input}); fs.open(input)`, "common.js") {
		t.Fatal("real filesystem operation was hidden by the UI call")
	}
}

func TestCredentialEvidenceRequiresValueNotLabel(t *testing.T) {
	for _, tc := range []struct {
		code string
		want bool
	}{
		{`const passwordLabel = "Please enter your password";`, false},
		{`logger.info("password updated successfully");`, false},
		{`logger.info("token={}, password={}", "redacted", "redacted");`, false},
		{`private String secret;`, false},
		{`const password = "s3cret-0927";`, true},
		{`const keystore_pass = "weak";`, true},
		{`const api_key = "label";`, false},
		{`const settings = {"password": "s3cret-0927"};`, true},
		{`logger.info("password={}", password);`, true},
		{"logger.info(\n \"password={}\",\n password\n);", true},
		{"console.log(`password=${password}`);", true},
		{"console.log(`password has been updated`);", false},
		{`logger.info("password={}", user.getPassword());`, true},
		{`res.json({"password": "s3cret-0927"});`, true},
	} {
		if got := findingSecretHasConcreteExposureEvidence(models.Finding{CodeSnippet: tc.code}); got != tc.want {
			t.Errorf("%s: got=%v want=%v", tc.code, got, tc.want)
		}
	}
}

func TestCredentialPlaceholderDoesNotHideRealOrDefaultValues(t *testing.T) {
	for _, tc := range []struct {
		code        string
		placeholder bool
	}{
		{`const password = "<password>";`, true},
		{`const token = "${API_TOKEN}";`, true},
		{`const password = "changeme";`, false},
		{`const password = "sample-password";`, false},
		{`const password = "s3cret-0927"; // example of a connection`, false},
		{`const token = "<token>"; const password = "s3cret-0927";`, false},
	} {
		f := models.Finding{CodeSnippet: tc.code, FilePath: "samples/production.php", Description: "example application", POC: "https://example.test"}
		if got := findingSecretLooksPlaceholder(f); got != tc.placeholder {
			t.Errorf("%s: placeholder=%v want=%v", tc.code, got, tc.placeholder)
		}
	}
}

func TestHistoricalSimilarityCannotRejectAnotherCall(t *testing.T) {
	f := models.Finding{Title: "SQL 注入", CWE: "CWE-89", FilePath: "Service.java", LineNumber: 104, VerificationStatus: "needs_review", Status: "open", Confidence: 0.85}
	key, _ := findingTaxonomy(f)
	signals := []similarFalsePositiveSignal{{ClassKey: key, CWE: "cwe-89", FilePath: f.FilePath, LineNumber: 102, Verdict: "false_positive", Content: "parameterized SQL"}}
	got := attachSimilarFalsePositiveHint(f, signals)
	if got.Status != f.Status || got.VerificationStatus != f.VerificationStatus || got.Confidence != f.Confidence || !strings.Contains(got.FindingMetadata, "historical_similarity") {
		t.Fatalf("similar neighbor changed the verdict: %+v", got)
	}
}

func TestEntityMappingIsNotConfirmedPlaintextStorage(t *testing.T) {
	f := models.Finding{FilePath: "SysGitManage.java", LineNumber: 50, Title: "敏感信息明文存储", CWE: "CWE-312", Scanner: "ai_llm", Status: "confirmed", VerificationStatus: "confirmed", CodeSnippet: `@TableField(value="SECRET_", jdbcType=JdbcType.VARCHAR) private String secret;`}
	decision := evaluateFindingEvidenceContract(f)
	if decision.Action != "review" || !strings.Contains(decision.Reason, "实际写入") {
		t.Fatalf("entity field accepted as plaintext write: %+v", decision)
	}
	f.CodeSnippet = "50 | mapper.insert(entity);"
	f.ChainNodes = `[{"role":"sink","file_path":"SysGitManage.java","line":50,"evidence":"mapper.insert(entity);"}]`
	decision = evaluateFindingEvidenceContract(f)
	if decision.Action != "pass" {
		t.Fatalf("verified storage write lost at final gate: %+v", decision)
	}
}

func TestVueExecutionViewPreservesOffsetsAndUnknownLanguages(t *testing.T) {
	source := "<template>中文示例\r\ndao.execute(input)\r\n<button @click=\"dao.execute(input)\">执行</button></template>\r\n<script setup lang=\"ts\">\r\ndao.execute(input);\r\n</script>"
	view := sourceExecutionRegions("app.vue", source)
	if len(view) != len(source) || strings.Count(view, "\n") != strings.Count(source, "\n") {
		t.Fatal("source positions changed")
	}
	for _, needle := range []string{"@click", "dao.execute(input);"} {
		if strings.Index(view, needle) != strings.Index(source, needle) {
			t.Fatalf("offset changed: %s", needle)
		}
	}
	pug := `<template lang="pug">div {{ execute(input) }}</template>`
	if sourceExecutionRegions("app.vue", pug) != pug {
		t.Fatal("unknown preprocessor was assumed safe")
	}
}
