package sandbox

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestSemgrepExcludesSmallHashedDistributionChunkButNotApplicationSource(t *testing.T) {
	root := t.TempDir()
	const reportedPath = "CRMEB-6.0.0/crmeb/public/admin/system_static/js/chunk-017f7eea.fee615ce.js"
	// A realistic single-line chunk around 31 KiB falls below both old limits:
	// 64 KiB per file and 32 KiB per physical line.
	bundle := `(window["webpackJsonp"]=window["webpackJsonp"]||[]).push([["chunk-017f7eea"],{"module":function(e,t){` + strings.Repeat("t.value=1;", 3100) + `}}]);`
	if len(bundle) >= semgrepGeneratedSourceLineBytes || len(bundle) <= 16<<10 {
		t.Fatal("fixture must reproduce the smaller-chunk threshold gap")
	}
	files := map[string]string{
		reportedPath: bundle,
		"CRMEB-6.0.0/crmeb/public/admin/system_static/js/app.1234abcd.js": strings.Repeat("const value = 1;\n", 5000),
		"CRMEB-6.0.0/crmeb/public/admin/system_static/js/business.js":     bundle,
		"src/chunk-017f7eea.fee615ce.js":                                  bundle,
		"static/js/chunk-business.js":                                     bundle,
		"public/js/main.fee615ce.js":                                      "function main() { return input; }",
	}
	for p, content := range files {
		file := filepath.Join(root, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, target := range []string{".", "CRMEB-6.0.0/crmeb/public", reportedPath} {
		got := semgrepGeneratedSourceExcludes(context.Background(), root, target)
		if !reflect.DeepEqual(got, []string{reportedPath}) {
			t.Fatalf("target %s: exclusions=%v; must exclude only the minified hashed output", target, got)
		}
		if target != reportedPath && !semgrepTargetHasSupportedSource(root, target, got...) {
			t.Fatal("ordinary application source disappeared from coverage")
		}
		if target == reportedPath && semgrepTargetHasSupportedSource(root, target, got...) {
			t.Fatal("excluded chunk was incorrectly counted as scanned source")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got := semgrepGeneratedSourceExcludes(ctx, root, "."); len(got) != 0 {
		t.Fatalf("cancelled discovery still walked the source: %v", got)
	}
}

func TestSemgrepReleaseAssetRecognitionIsScopedAndCrossPlatform(t *testing.T) {
	for _, p := range []string{
		`CRMEB-6.0.0\crmeb\public\admin\system_static\js\chunk-017f7eea.fee615ce.js`,
		"public/js/chunk-vendors.abc01234.js", "static/js/app.abc01234.js",
		"assets/main.abc01234.mjs", "module/Release/html/js/chunk-017f7eea.fee615ce.js",
	} {
		if !semgrepHashedReleaseAsset(p) {
			t.Fatalf("release asset not recognized: %s", p)
		}
	}
	for _, p := range []string{
		"src/chunk-017f7eea.fee615ce.js", "public/js/business.js", "public/js/chunk-about.js",
		"public/js/chunk-about.short.js", "public/js/chunk-about.fee615ce.php",
		"src/publicity/chunk-017f7eea.fee615ce.js", "public/js/readable.ts",
	} {
		if semgrepHashedReleaseAsset(p) {
			t.Fatalf("ordinary or ambiguous source mislabeled: %s", p)
		}
	}
}

func TestSemgrepPartialParsingVariantHasReadableLocationAndRemainsFailure(t *testing.T) {
	for _, explicitPath := range []string{"", `"path":"src/broken.js",`} {
		payload := `{"results":[{"check_id":"kept.rule","path":"src/good.js","start":{"line":8,"col":3},"extra":{"message":"source finding","severity":"WARNING"}}],"paths":{"scanned":["src/good.js","src/broken.js"]},"errors":[{` + explicitPath + `"type":["PartialParsing",[{"path":"src/broken.js","start":{"line":1,"col":31685,"offset":0},"end":{"line":1,"col":31687,"offset":2}}]],"message":"Syntax error at line src/broken.js:1"}]}`
		got := parseSemgrepResult(ExecutionResult{Success: true, Stdout: payload})
		if got.Success || len(got.Findings) != 1 || got.RawOutput != payload {
			t.Fatalf("parse error/finding/raw evidence was lost: %+v", got)
		}
		for _, want := range []string{"1 scan error(s)", "type=PartialParsing", "path=src/broken.js", "line=1 col=31685", "Syntax error"} {
			if !strings.Contains(got.Error, want) {
				t.Fatalf("diagnostic %q missing %q", got.Error, want)
			}
		}
		if strings.Contains(got.Error, "map[") {
			t.Fatalf("nested runtime data leaked into error type: %s", got.Error)
		}
		retrySemgrepTimeoutFiles(context.Background(), got, t.TempDir(), nil, func(context.Context, []string) ExecutionResult {
			t.Fatal("a syntax failure should not trigger an unchanged timeout retry")
			return ExecutionResult{}
		})
	}
}

func TestSemgrepKeepsUnknownDiagnosticAndScopeMetadata(t *testing.T) {
	for _, raw := range []string{`{"unexpected":"future-error"}`, `7`, `"OtherError"`} {
		kind, _ := semgrepErrorVariant(json.RawMessage(raw))
		if kind == "" {
			t.Fatalf("unknown diagnostic silently dropped: %s", raw)
		}
	}
	merged := mergeToolScanResults(
		ToolScanResult{Success: true, ExcludedPaths: []string{"public/b.js", "public/a.js"}},
		ToolScanResult{Success: true, ExcludedPaths: []string{"public/a.js"}},
	)
	if !reflect.DeepEqual(merged.ExcludedPaths, []string{"public/a.js", "public/b.js"}) {
		t.Fatalf("exclusion provenance duplicated or lost: %+v", merged)
	}
	raw, err := json.Marshal(merged)
	if err != nil || !strings.Contains(string(raw), `"excluded_paths"`) {
		t.Fatal("scope was not included in tool result")
	}
}
