package scan

import (
	"context"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/services/ai"
)

func TestScan1027MapperCallerKeepsActualStatementIdentity(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"app/UserBusinessMapper.xml":  "<mapper namespace=\"com.erp.UserBusinessMapper\">\n<update id=\"updateByPrimaryKey\">UPDATE user_business SET user_id=#{userId}</update>\n</mapper>",
		"app/UserBusinessMapper.java": "package com.erp; interface UserBusinessMapper { void updateByPrimaryKey(int id); void updateByPrimaryKeySelective(int id); }",
		"app/AccountMapper.java":      "package com.erp; interface AccountMapper { void updateByPrimaryKey(int id); }",
	})
	r := newRepositoryEvidenceResolver(root, files, index)
	f := ai.FindingInput{FilePath: "app/UserBusinessMapper.xml", LineNumber: 2}
	q := ai.EvidenceRequest{Kind: "callers", FilePath: "app", Symbol: "updateByPrimaryKey"}
	got := r.anchorMapperCaller(f, q)
	if got.Symbol != "com.erp.UserBusinessMapper#updateByPrimaryKey" || got.FilePath != "app" {
		t.Fatal("mapper identity or caller scope lost", got)
	}
	for _, symbol := range []string{"updateByPrimaryKeySelective", "com.erp.AccountMapper#updateByPrimaryKey"} {
		q.Symbol = symbol
		if r.anchorMapperCaller(f, q) != q {
			t.Fatal("different method identity silently changed")
		}
	}
	q.Symbol = "updateByPrimaryKey"
	f.LineNumber = 3
	if r.anchorMapperCaller(f, q) != q {
		t.Fatal("unrelated XML interval chose statement")
	}
}

func TestScan1027MissingFrameworkMemberReportsScopeWithoutConclusions(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"app/Service.php":     "<?php\nuse Illuminate\\Support\\Facades\\DB;\nclass Service { public function execute() { DB::transaction(function() {}); } }",
		"app/composer.json":   `{"require":{"laravel/framework":"^10.0"}}`,
		"other/composer.json": `{"require":{"topthink/framework":"^6.0"}}`,
	})
	r := newRepositoryEvidenceResolver(root, files, index)
	q := ai.EvidenceRequest{Kind: "source", FilePath: "app/Service.php", Symbol: "DB::transaction"}
	alternatives, feedback := r.declarationMissNavigation(context.Background(), q)
	for _, want := range []string{"app/Service.php", "Illuminate", "laravel/framework", "retain unknown", "requested_declaration_unresolved"} {
		if !strings.Contains(feedback, want) {
			t.Fatal("missing scoped navigation", want, feedback)
		}
	}
	if len(alternatives) == 0 || strings.Contains(feedback, "topthink") {
		t.Fatal("real local declaration missing or sibling dependency leaked", feedback)
	}
	q = ai.EvidenceRequest{Kind: "search_declarations", FilePath: "app", Symbol: "WebSecurityConfig"}
	out := r.resolve(context.Background(), ai.FindingInput{FilePath: "app/Service.php"}, []ai.EvidenceRequest{q})
	if out.Complete || len(out.References) > 0 || len(out.RequestStatuses) != 1 || out.RequestStatuses[0].Status != "not_found" || !strings.Contains(strings.Join(out.Feedback, "\n"), "selected_files_in_scope") {
		t.Fatal("missing declaration turned into proof or lacked scope", out)
	}
}

func TestScan1027PagingReturnsOnlyOmittedIntervals(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{"app/Long.java": strings.Repeat("statement();\n", 600)})
	r := newRepositoryEvidenceResolver(root, files, index)
	ref := ai.RepositorySourceReference{FilePath: "app/Long.java", Line: 1, EndLine: 600, Code: strings.Repeat("statement();\n", 599) + "statement();"}
	var omitted []ai.RepositorySourceReference
	pages, complete := r.evidencePages(ref, map[string]bool{}, map[string]bool{}, func(page ai.RepositorySourceReference) { omitted = append(omitted, page) })
	if complete || len(pages) != 8 || len(omitted) != 2 || omitted[0].Line != 481 || omitted[1].EndLine != 600 {
		t.Fatal("paging restarts full file or silently drops next pages", len(pages), omitted)
	}
}
