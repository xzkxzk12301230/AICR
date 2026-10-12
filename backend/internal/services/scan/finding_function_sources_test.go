package scan

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/models"
)

func TestCompleteFunctionSourceKeepsNestedBodyAndOriginalLines(t *testing.T) {
	code := "const banner = '}';\nasync function update(req, res) {\n  const text = '{';\n  if (req.body) {\n    res.send(text);\n  }\n  return res.end();\n}\nmodule.exports = update;"
	source := ExtractCompleteFunctionSource("src/update.js", code, 40, 44)
	if source.Status != "complete" || source.StartLine != 41 || source.EndLine != 47 || !strings.Contains(source.Code, "return res.end();") || strings.Contains(source.Code, "module.exports") {
		t.Fatalf("nested block or source lines used instead of full function: %#v", source)
	}
}

func TestCompleteFunctionArchiveSurvivesLargeSourceAndChainWindows(t *testing.T) {
	root := t.TempDir()
	code := "const update = async (req, res) => {\n" + strings.Repeat("  const paddingValue = 'a long original source line that must remain in the reviewer display';\n", 600) + "  return res.send(req.body);\n};\n"
	if err := os.WriteFile(filepath.Join(root, "update.js"), []byte(code), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "caller.js"), []byte("function caller(req, res) {\n  return update(req, res);\n}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	chain, _ := json.Marshal([]findingChainNodePayload{{FilePath: "caller.js", Line: 2, Name: "caller", Role: "source"}, {FilePath: "update.js", Line: 602, Name: "update", Role: "sink"}})
	finding := ArchiveFindingFunctionSources(root, models.Finding{FilePath: "update.js", LineNumber: 602, ChainNodes: string(chain)})
	finding = guardCandidateResources(finding)
	finding.ChainNodes, finding.DataFlowPath = "[]", "[]"
	expanded, nodes := PrepareFindingFunctionSources(finding, nil)
	if expanded.FunctionCode != strings.TrimSuffix(code, "\n") || len(nodes) != 2 || nodes[0].FunctionSourceStatus != "complete" || nodes[1].FunctionEndLine != 603 {
		t.Fatalf("full archive lost after prompt window trimming: source=%d nodes=%#v", len(expanded.FunctionCode), nodes)
	}
	if len(normalizedFindingChainPayloads(finding)) != 2 {
		t.Fatal("graph discarded archived nodes after JSON source trimming")
	}
}

func TestStoredFunctionWithoutOriginalLocationIsUnavailable(t *testing.T) {
	finding, nodes := PrepareFindingFunctionSources(models.Finding{FilePath: "missing.js", LineNumber: 20, FunctionCode: "function run() {\n return db.query(input);\n}"}, []models.FindingChainNode{{FilePath: "missing.js", LineNumber: 20, Evidence: "db.query(input)"}})
	if finding.FunctionSourceStatus != "unavailable" || nodes[0].FunctionSourceStatus != "unavailable" || nodes[0].FunctionCode != "" {
		t.Fatalf("missing source was invented from a statement: %#v %#v", finding, nodes)
	}
}

func TestHistoricalFunctionUsesUniqueOriginalStatementForEverySameFileNode(t *testing.T) {
	finding := models.Finding{FilePath: "read.js", LineNumber: 32, CodeSnippet: "  return db.query(input);", FunctionCode: "function read(input) {\n  return db.query(input);\n}"}
	sourced, nodes := PrepareFindingFunctionSources(finding, []models.FindingChainNode{{FilePath: "read.js", LineNumber: 31}, {FilePath: "read.js", LineNumber: 32}})
	if sourced.FunctionStartLine != 31 || len(nodes) != 2 || nodes[0].FunctionSourceStatus != "complete" || nodes[1].FunctionCode != finding.FunctionCode {
		t.Fatal("historical full function not mapped from unique original statement")
	}
	finding.FunctionCode = "function read(input) {\n  return db.query(input);\n  return db.query(input);\n}"
	if start := exactStoredFunctionStart(finding); start != 0 {
		t.Fatal("repeated statement fabricated an original line range")
	}
}

func TestPythonArchiveReadsWholeLongFunctionAtEOF(t *testing.T) {
	root := t.TempDir()
	code := "def run(value):\n" + strings.Repeat("    value = value.strip()\n", 400) + "    return value\n"
	if err := os.WriteFile(filepath.Join(root, "run.py"), []byte(code), 0600); err != nil {
		t.Fatal(err)
	}
	finding := ArchiveFindingFunctionSources(root, models.Finding{FilePath: "run.py", LineNumber: 402})
	if finding.FunctionSourceStatus != "complete" || finding.FunctionCode != code || finding.FunctionEndLine != 403 {
		t.Fatalf("Python long function clipped: %#v", finding)
	}
}
