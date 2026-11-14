package scan

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/services/ai"
)

func TestScan1028ExcludedMarkdownDoesNotInventUploadAbsenceOrJSProgress(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"app/resources/js/Pages/PrivacyPolicy.vue": "<script>\nimport Logo from '../Components/Logo.vue';\n</script>\n<template><Logo/><div v-html=\"policy\"/></template>",
		"app/resources/js/Components/Logo.vue":     "<template><img src=\"logo.png\"/></template>",
	})
	missing := "app/resources/markdown/policy.md"
	full := filepath.Join(root, filepath.FromSlash(missing))
	if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte("# Privacy\nPublic policy"), 0600); err != nil {
		t.Fatal(err)
	}
	r := newRepositoryEvidenceResolver(root, files, index)
	out := r.resolve(context.Background(), ai.FindingInput{FilePath: "app/resources/js/Pages/PrivacyPolicy.vue"}, []ai.EvidenceRequest{{Kind: "source", FilePath: missing}})
	if out.Complete || len(out.References) != 0 || len(out.RequestedReferences) != 0 || len(out.RequestStatuses) != 1 || len(out.RequestStatuses[0].Targets) != 0 {
		t.Fatal("missing resource replaced with unrelated imports", out)
	}
	feedback := strings.Join(out.Feedback, "\n")
	if !strings.Contains(feedback, "存在于上传源码中") || strings.Contains(feedback, "上传内容不包含") || strings.Contains(feedback, "上传的源码中不存在") {
		t.Fatal("selected absence confused with upload absence", feedback)
	}
	if !containsTestString(out.Missing, "source_not_in_scan:"+missing) {
		t.Fatal("verified excluded input did not retain coverage gap", out.Missing)
	}
}

func TestScan1028RenderableMarkdownSelectedButExcludesHonored(t *testing.T) {
	root := t.TempDir()
	for _, p := range []string{"app/resources/markdown/policy.md", "app/resources/markdown/terms.md", "app/README.md"} {
		full := filepath.Join(root, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("# content"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	files, err := collectFiles(root, "php")
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 2 {
		t.Fatal("application resources omitted or README unnecessarily added", files)
	}
	selected := filterSelectedFiles(root, files, `{"exclude_patterns":["**/policy.md"]}`)
	if len(selected) != 1 || filepath.Base(selected[0]) != "terms.md" {
		t.Fatal("explicit input exclusion bypassed", selected)
	}
}

func TestScan1028OverloadCallerCoordinatesAndNavigation(t *testing.T) {
	code := "package app; class Keys {\n"
	for i := 0; i < 16; i++ {
		code += fmt.Sprintf("void other%d() {}\n", i)
	}
	code += "int make(int n) { return n; }\nint make(int n, int m) { return n+m; }\nint one() { return make(1); }\nint two() { return make(1, 2); }\n}"
	root, files, index := semanticFixture(t, map[string]string{"app/Keys.java": code})
	r := newRepositoryEvidenceResolver(root, files, index)
	q := ai.EvidenceRequest{Kind: "callers", FilePath: "app/Keys.java", Symbol: "make"}
	out := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{q})
	if out.Complete || len(out.RequestStatuses) != 1 || out.RequestStatuses[0].Status != "ambiguous" {
		t.Fatal("overload chosen without identity", out)
	}
	choices := out.RequestStatuses[0].Alternatives
	if len(choices) < 2 || choices[0].Kind != "callers" || choices[1].Kind != "callers" || !strings.Contains(choices[0].Symbol, "#make(") || !strings.Contains(choices[1].Symbol, "#make(") {
		t.Fatal("requested overloads buried behind unrelated declarations", choices)
	}
	for _, retry := range []ai.EvidenceRequest{choices[0], {Kind: "callers", FilePath: "app/Keys.java", Symbol: "make", Line: 18}} {
		resolved := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{retry})
		if !resolved.Complete || len(resolved.References) != 1 || !strings.Contains(resolved.References[0].Code, "one()") || strings.Contains(resolved.References[0].Code, "two()") {
			t.Fatal("overload retry selected wrong caller", resolved)
		}
	}
	q.Line, q.EndLine = 18, 19
	out = r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{q})
	if out.Complete || out.RequestStatuses[0].Status != "ambiguous" {
		t.Fatal("range covering multiple overloads chose one declaration", out)
	}
	q.EndLine = 0
	q.FilePath = "app"
	q.Line = 18
	q.Symbol = "app.Keys#make"
	out = r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{q})
	if out.Complete || out.RequestStatuses[0].Status != "ambiguous" {
		t.Fatal("caller scope line misused as declaration coordinate", out)
	}
}

func TestScan1028MissingKernelNavigatesToVerifiedBootstrapWithoutSubstitution(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{"monica/bootstrap/app.php": scan1025Bootstrap})
	r := newRepositoryEvidenceResolver(root, files, index)
	q := ai.EvidenceRequest{Kind: "global_auth_config", FilePath: "monica/app/Http/Kernel.php", Symbol: "Kernel"}
	out := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{q})
	if out.Complete || len(out.RequestStatuses) != 1 || out.RequestStatuses[0].Status != "not_found" {
		t.Fatal("missing Kernel silently substituted", out)
	}
	choices := out.RequestStatuses[0].Alternatives
	if len(choices) == 0 || choices[0].FilePath != "monica/bootstrap/app.php" || choices[0].Kind != "source" || choices[0].Line != 1 || choices[0].EndLine < 8 {
		t.Fatal("verified bootstrap not available as next target", choices)
	}
	follow := r.resolve(context.Background(), ai.FindingInput{}, choices[:1])
	if !follow.Complete || len(follow.References) == 0 || !strings.Contains(follow.References[0].Code, "validateCsrfTokens") {
		t.Fatal("bootstrap navigation cannot retrieve configuration", follow)
	}
	q.FilePath = "other/app/Http/Kernel.php"
	alt, _ := r.declarationMissNavigation(context.Background(), q)
	if len(alt) != 0 {
		t.Fatal("cross-project bootstrap substitution", alt)
	}
}
