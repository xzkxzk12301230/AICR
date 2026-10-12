package scan

import (
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"
)

// Optional source-excerpt replay; labels from the export are not trusted as
// ground truth. Only tests whether a declaration was classified as a call.
func TestMonicaDeclarationExportReplay(t *testing.T) {
	path := os.Getenv("AICR_MONICA_REPLAY_EXPORT")
	if path == "" {
		t.Skip("set AICR_MONICA_REPLAY_EXPORT")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var rows []struct {
		Scanner string `json:"scanner"`
		CWE     string `json:"cwe"`
		Code    string `json:"code_snippet"`
		Path    string `json:"file_path"`
	}
	if err = json.Unmarshal(data, &rows); err != nil {
		t.Fatal(err)
	}
	numbered := regexp.MustCompile(`(?m)^\s*\d+\s*\| ?`)
	declaration := regexp.MustCompile(`(?i)\bfunction\s+execute\s*\(`)
	reviewed := 0
	for _, row := range rows {
		if row.Scanner != "sink_discovery" || row.CWE != "CWE-89" {
			continue
		}
		source := numbered.ReplaceAllString(row.Code, "")
		loc := declaration.FindStringIndex(source)
		if loc == nil {
			continue
		}
		start := loc[0] + strings.Index(source[loc[0]:loc[1]], "execute")
		decision := classifySQLSink(row.Path, source, start, "execute(")
		if decision.Candidate {
			t.Fatal("declaration retained", row.Path)
		}
		reviewed++
	}
	if reviewed == 0 {
		t.Fatal("no applicable excerpts")
	}
	t.Logf("Source excerpts verified as declarations, not SQL calls: %d", reviewed)
}
