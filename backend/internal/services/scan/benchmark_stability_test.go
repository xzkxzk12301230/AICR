package scan

import (
	"strings"
	"testing"

	"github.com/aicr/platform/internal/models"
)

func stabilityFinding(file string, line int) models.Finding {
	return models.Finding{FilePath: file, LineNumber: line, CWE: "CWE-89", Title: "SQL 注入", VerificationStatus: "confirmed", Status: "confirmed"}
}

func TestFindingSetJaccardToleratesLineDriftOnly(t *testing.T) {
	first := []models.Finding{stabilityFinding("a/Dao.java", 10), stabilityFinding("a/Dao.java", 50)}
	second := []models.Finding{stabilityFinding("a/Dao.java", 12), stabilityFinding("a/Dao.java", 70)}
	jaccard, matched := findingSetJaccard(first, second)
	if matched != 1 || jaccard != 1.0/3.0 {
		t.Fatalf("jaccard=%v matched=%d", jaccard, matched)
	}
	other := stabilityFinding("a/Dao.java", 10)
	other.CWE, other.Title = "CWE-79", "跨站脚本 XSS"
	if _, matched := findingSetJaccard(first[:1], []models.Finding{other}); matched != 0 {
		t.Fatal("a different taxonomy at the same line is a different finding")
	}
	if jaccard, _ := findingSetJaccard(nil, nil); jaccard != 1 {
		t.Fatal("two empty runs agree")
	}
}

func TestSetBenchmarkEfficiencyPerTruePositive(t *testing.T) {
	metrics := map[string]interface{}{
		"confirmed_matched_cases": 4,
		"cost":                    map[string]interface{}{"available": true, "total_tokens": int64(40000), "requests": int64(20)},
		"elapsed_seconds":         120.0,
	}
	setBenchmarkEfficiency(metrics)
	efficiency := metrics["efficiency"].(map[string]interface{})
	if efficiency["tokens_per_confirmed_true_positive"] != 10000.0 || efficiency["seconds_per_confirmed_true_positive"] != 30.0 || efficiency["requests_per_confirmed_true_positive"] != 5.0 {
		t.Fatalf("efficiency=%v", efficiency)
	}
	metrics = map[string]interface{}{"confirmed_matched_cases": 0, "elapsed_seconds": 10.0}
	setBenchmarkEfficiency(metrics)
	if _, ok := metrics["efficiency"].(map[string]interface{})["seconds_per_confirmed_true_positive"]; ok {
		t.Fatal("no per-TP figures without true positives")
	}
}

func TestBenchmarkGateFlagsCostAndStabilityRegressions(t *testing.T) {
	baseline := map[string]interface{}{"dataset_fingerprint": "d", "stability": map[string]interface{}{"confirmed_jaccard": 0.9}, "efficiency": map[string]interface{}{"tokens_per_confirmed_true_positive": 1000.0}}
	current := map[string]interface{}{"dataset_fingerprint": "d", "stability": map[string]interface{}{"confirmed_jaccard": 0.7}, "efficiency": map[string]interface{}{"tokens_per_confirmed_true_positive": 1600.0}}
	thresholds := DefaultBenchmarkGateThresholds()
	thresholds.MaxTokensPerTPIncrease = 0.25
	result := EvaluateBenchmarkGate(current, baseline, thresholds)
	if result.Passed || len(result.Violations) != 2 {
		t.Fatalf("result=%+v", result)
	}
	if !strings.Contains(strings.Join(result.Violations, "\n"), "token") {
		t.Fatalf("cost violation missing: %v", result.Violations)
	}
}

func TestFixPairCSVImportAcceptsDatasetColumnNames(t *testing.T) {
	csv := "cve_id,cwe_id,parent_commit,fix_commit,old_path,new_path,line\n" +
		"CVE-2021-0001,89,1111111111111111111111111111111111111111,2222222222222222222222222222222222222222,src/Dao.java,src/Dao.java,42\n" +
		"CVE-2021-0002,22,,3333333333333333333333333333333333333333,src/Files.java,,\n"
	if format := DetectBenchmarkImportFormat([]byte(csv)); format != BenchmarkImportFixPairsCSV {
		t.Fatalf("format=%s", format)
	}
	result, err := ParseBenchmarkImport("auto", []byte(csv), BenchmarkImportOptions{ProjectID: "00000000-0000-0000-0000-000000000001"})
	if err != nil {
		t.Fatal(err)
	}
	// The second row has no line: whole-file labels are rejected with warnings.
	if result.Parsed != 2 {
		t.Fatalf("parsed=%d warnings=%v", result.Parsed, result.Warnings)
	}
	first := result.Cases[0]
	if first.SourceRevision != "1111111111111111111111111111111111111111" || first.LineNumber != 42 || first.Category != "CWE-89" || !strings.Contains(first.Expected, "report") {
		t.Fatalf("vulnerable side: %+v", first)
	}
	if fixed := result.Cases[1]; fixed.SourceRevision != "2222222222222222222222222222222222222222" || !strings.Contains(fixed.Expected, "not_report") {
		t.Fatalf("fixed side: %+v", fixed)
	}
	if len(result.Warnings) != 3 || !strings.Contains(result.Warnings[0], "CVE-2021-0002") {
		t.Fatalf("missing vulnerable revision must warn: %v", result.Warnings)
	}
}
