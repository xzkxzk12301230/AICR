package scan

import (
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/aicr/platform/internal/models"
)

func referenceUnbucketedMerge(findings []models.Finding) []models.Finding {
	result := make([]models.Finding, 0, len(findings))
	for _, candidate := range findings {
		candidate = PrepareFindingForDetail(candidate)
		merged := false
		for i := range result {
			if semanticFindingDuplicate(result[i], candidate) {
				result[i] = mergeFinding(result[i], candidate)
				merged = true
				break
			}
		}
		if !merged {
			result = append(result, candidate)
		}
	}
	return result
}

func TestBucketedMergePreservesFirstMatchAndEvidence(t *testing.T) {
	var items []models.Finding
	verifiedAt := time.Date(2026, 9, 11, 0, 0, 0, 0, time.UTC)
	for i := 0; i < 60; i++ {
		f := models.Finding{FilePath: fmt.Sprintf("src/Service%d.java", i%7), Title: "SQL 注入", CWE: "CWE-89", LineNumber: i%13 + 1, FunctionName: fmt.Sprintf("query%d", i%4), FunctionCode: fmt.Sprintf("void query%d() { query(input); }", i%4), CodeSnippet: "query(input)", Scanner: "semgrep", VerificationStatus: "needs_review"}
		f.VerifiedAt = &verifiedAt // hold operational clock fixed for both implementations
		if i%3 == 0 {
			f.Scanner = "ai_llm"
			f.VerificationStatus = "confirmed"
		}
		if i%5 == 0 {
			f.CWE = "CWE-79"
			f.Title = "跨站脚本"
		}
		items = append(items, f)
	}
	for _, input := range [][]models.Finding{items, append(append([]models.Finding{}, items...), items...)} {
		got, want := mergeSemanticScanFindings(input), referenceUnbucketedMerge(input)
		if !reflect.DeepEqual(got, want) {
			for i := range got {
				if i >= len(want) {
					break
				}
				a, z := reflect.ValueOf(got[i]), reflect.ValueOf(want[i])
				for j := 0; j < a.NumField(); j++ {
					if !reflect.DeepEqual(a.Field(j).Interface(), z.Field(j).Interface()) {
						t.Logf("item %d field %s: got=%v want=%v", i, a.Type().Field(j).Name, a.Field(j).Interface(), z.Field(j).Interface())
						break
					}
				}
			}
			t.Fatalf("indexed merge changed output: got %d want %d", len(got), len(want))
		}
	}
}

func TestMergeProgressCountsCompletedInputs(t *testing.T) {
	var counts []int
	items := []models.Finding{{Title: "SQL 注入", CWE: "CWE-89", FilePath: "A.java"}, {Title: "SQL 注入", CWE: "CWE-89", FilePath: "B.java"}}
	mergeSemanticScanFindingsObserved(items, func(n int) { counts = append(counts, n) })
	if !reflect.DeepEqual(counts, []int{1, 2}) {
		t.Fatal(counts)
	}
}

func BenchmarkIndexedSemanticMerge10000(b *testing.B) {
	items := make([]models.Finding, 10000)
	for i := range items {
		items[i] = models.Finding{FilePath: fmt.Sprintf("src/Service%d.java", i), Title: "SQL 注入", CWE: "CWE-89", LineNumber: 10, FunctionName: "query", CodeSnippet: "query(input)", Scanner: "semgrep"}
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if len(mergeSemanticScanFindings(items)) != len(items) {
			b.Fatal("lost findings")
		}
	}
}
