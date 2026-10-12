package scan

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

// Opt-in diagnostic: replay exported function SOURCE, not the exported verdict.
// Counts refer to old candidates' excerpts, not unique or confirmed defects.
// No model calls, database writes or production-source changes are performed.
func TestP0ExportedSQLSourceReplay(t *testing.T) {
	exportPath := os.Getenv("AICR_P0_REPLAY_EXPORT")
	if exportPath == "" {
		t.Skip("set AICR_P0_REPLAY_EXPORT to scan_results.json for an offline source-excerpt replay")
	}
	data, err := os.ReadFile(exportPath)
	if err != nil {
		t.Fatal(err)
	}
	var original []struct {
		Scanner      string `json:"scanner"`
		CWE          string `json:"cwe"`
		FilePath     string `json:"file_path"`
		FunctionCode string `json:"function_code"`
	}
	if err := json.Unmarshal(data, &original); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	oldSQL, replayed, missingSource, retained := 0, 0, 0, 0
	observations := map[string]int{}
	for i, finding := range original {
		if finding.Scanner != "sink_discovery" || !strings.EqualFold(finding.CWE, "CWE-89") {
			continue
		}
		oldSQL++
		if strings.TrimSpace(finding.FunctionCode) == "" {
			missingSource++
			continue
		}
		// Never use an exported repository path as a write target.
		path := filepath.Join(root, fmt.Sprintf("excerpt_%d%s", i, filepath.Ext(finding.FilePath)))
		if err := os.WriteFile(path, []byte(finding.FunctionCode), 0600); err != nil {
			t.Fatal(err)
		}
		findings, report := discoverSinkCandidatesWithReport(context.Background(), &models.ScanTask{}, root, []string{path})
		if !report.Coverage.complete() {
			t.Fatalf("excerpt %d was not covered: %#v", i, report.Coverage)
		}
		replayed++
		for reason, count := range report.Observations {
			observations[reason] += count
		}
		for _, result := range findings {
			if result.CWE == "CWE-89" {
				retained++
				break
			}
		}
	}
	if oldSQL == 0 {
		t.Fatal("export has no sink_discovery CWE-89 candidates; not an applicable SQL replay")
	}
	t.Logf("old_sql_candidates=%d replayed_function_excerpts=%d missing_source=%d excerpts_with_remaining_sql_candidates=%d observations=%v", oldSQL, replayed, missingSource, retained, observations)
}
