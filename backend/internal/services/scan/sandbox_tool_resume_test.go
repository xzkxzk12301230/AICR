package scan

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/sandbox"
)

func TestSandboxToolCheckpointScopeBindsSourceLanguageAndConfig(t *testing.T) {
	task := &models.ScanTask{
		Base:         models.Base{ID: "scope-task"},
		Config:       `{"dimensions":["security"]}`,
		SnapshotJSON: `{"source":{"fingerprint":"` + "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" + `"}}`,
	}
	scope := sandboxToolCheckpointScope(task, "Go")
	if scope == "" {
		t.Fatal("scope must exist with a recorded source fingerprint")
	}
	if sandboxToolCheckpointScope(task, "Go") != scope {
		t.Fatal("scope must be deterministic for the same inputs")
	}
	if sandboxToolCheckpointScope(task, "python") == scope {
		t.Fatal("scope must change with the language")
	}
	changed := *task
	changed.Config = `{"dimensions":["security","bug"]}`
	if sandboxToolCheckpointScope(&changed, "Go") == scope {
		t.Fatal("scope must change with the scan configuration")
	}
	noFingerprint := &models.ScanTask{Base: models.Base{ID: "scope-task"}, Config: task.Config, SnapshotJSON: `{}`}
	if sandboxToolCheckpointScope(noFingerprint, "Go") != "" {
		t.Fatal("scope must be empty without a recorded source fingerprint")
	}
}

func TestRestoreSandboxToolResultsFiltersScopeAndKeepsLatestPerTool(t *testing.T) {
	db, mock := deletedTaskTestDB(t)
	valid := `{"version":"` + sandboxToolCheckpointVersion + `","scope":"scope-a","tool":"semgrep","target":".","success":true,"findings":[{"tool":"semgrep","rule_id":"r1","file_path":"a.go","line_number":3}]}`
	wrongScope := `{"version":"` + sandboxToolCheckpointVersion + `","scope":"scope-b","tool":"gitleaks","target":".","success":true}`
	legacy := `{"tool":"trivy","target":".","success":true}`
	failed := `{"version":"` + sandboxToolCheckpointVersion + `","scope":"scope-a","tool":"trufflehog","target":".","success":false,"error":"boom"}`
	staleSemgrep := `{"version":"` + sandboxToolCheckpointVersion + `","scope":"scope-a","tool":"semgrep","target":".","success":true,"findings":[]}`
	npmAudit := `{"version":"` + sandboxToolCheckpointVersion + `","scope":"scope-a","tool":"npm-audit","target":"web","success":true}`

	rows := sqlmock.NewRows([]string{"id", "task_id", "agent_id", "phase", "state_json"})
	// created_at DESC ordering is provided by the query; later rows are older.
	for _, state := range []string{valid, wrongScope, legacy, failed, staleSemgrep, npmAudit} {
		rows.AddRow("cp-"+state[10:18], "resume-sandbox", "tool", sandboxToolCheckpointPhase, state)
	}
	mock.ExpectQuery(`SELECT \* FROM "agent_checkpoints"`).
		WithArgs("resume-sandbox", sandboxToolCheckpointPhase).
		WillReturnRows(rows)

	restored := restoreSandboxToolResults(db, "resume-sandbox", "scope-a")
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
	if len(restored) != 2 {
		t.Fatalf("expected semgrep and npm-audit only, got %d: %v", len(restored), restored)
	}
	semgrep, ok := restored[sandboxToolJobKey("semgrep", ".")]
	if !ok || len(semgrep.Findings) != 1 || semgrep.Findings[0].RuleID != "r1" {
		t.Fatalf("latest semgrep checkpoint must win: %+v", semgrep)
	}
	if _, ok := restored[sandboxToolJobKey("npm-audit", "web")]; !ok {
		t.Fatal("npm-audit result with its own target must be restored")
	}
	for _, tool := range []string{"gitleaks", "trivy", "trufflehog"} {
		if _, ok := restored[sandboxToolJobKey(tool, ".")]; ok {
			t.Fatalf("%s must not be restored (wrong scope, legacy version, or failed run)", tool)
		}
	}
}

func TestRestoreSandboxToolResultsRejectsFailedAndEmptyScope(t *testing.T) {
	db, _ := deletedTaskTestDB(t)
	if restored := restoreSandboxToolResults(db, "task", ""); len(restored) != 0 {
		t.Fatal("empty scope must disable restore")
	}
	if restored := restoreSandboxToolResults(nil, "task", "scope"); len(restored) != 0 {
		t.Fatal("nil db must disable restore")
	}
}

func TestAppendRestoredSandboxToolResultsReportsReuse(t *testing.T) {
	task := &models.ScanTask{Base: models.Base{ID: "append-task"}, ScanType: "full"}
	restored := map[string]sandbox.ToolScanResult{
		sandboxToolJobKey("semgrep", "."):    {Tool: "semgrep", Success: true},
		sandboxToolJobKey("npm-audit", ""):   {Tool: "npm-audit", Success: true},
		sandboxToolJobKey("trufflehog", "."): {Tool: "trufflehog", Success: true},
	}
	results := appendRestoredSandboxToolResults(nil, task, restored, nil)
	if len(results) != 3 {
		t.Fatalf("all restored results must be appended, got %d", len(results))
	}
	if results[0].Tool != "npm-audit" || results[1].Tool != "semgrep" || results[2].Tool != "trufflehog" {
		t.Fatalf("restored results must be appended in a deterministic order: %v", results)
	}
	if again := appendRestoredSandboxToolResults(nil, task, nil, results); len(again) != len(results) {
		t.Fatal("no restored entries must leave results unchanged")
	}
}

func TestSandboxToolCheckpointPayloadPersistsSecretProofWithoutSecret(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "config.py")
	secret := "s3cureP4ssword!"
	if err := os.WriteFile(file, []byte("password = \""+secret+"\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	result := sandbox.ToolScanResult{
		Tool:    "gitleaks",
		Success: true,
		Findings: []sandbox.ToolFinding{
			{Tool: "gitleaks", RuleID: "generic-api-key", FilePath: "config.py", LineNumber: 1, SecretRaw: secret},
			{Tool: "gitleaks", RuleID: "generic-api-key", FilePath: "config.py", LineNumber: 9, SecretRaw: "unrelated-long-secret-value"},
		},
	}
	payload := sandboxToolCheckpointPayload(root, result, 1200)
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	var state struct {
		Version  string                `json:"version"`
		Findings []sandbox.ToolFinding `json:"findings"`
	}
	if err := json.Unmarshal(raw, &state); err != nil {
		t.Fatal(err)
	}
	if state.Version != sandboxToolCheckpointVersion {
		t.Fatalf("payload must carry the checkpoint version, got %q", state.Version)
	}
	if len(state.Findings) != 2 {
		t.Fatalf("both findings must be persisted, got %d", len(state.Findings))
	}
	if !state.Findings[0].SecretProof {
		t.Fatal("the line-bound proof verdict must be persisted for the matching secret")
	}
	if state.Findings[1].SecretProof {
		t.Fatal("a secret that failed the local proof must not be marked proven")
	}
	for _, finding := range state.Findings {
		if finding.SecretRaw != "" {
			t.Fatal("the detected secret must never be persisted")
		}
	}

	// The persisted proof must survive a save/restore round trip: a restored
	// result keeps the finding without re-running the local proof.
	restored := sandbox.ToolScanResult{Tool: "gitleaks", Success: true, Findings: state.Findings}
	finding := modelFindingFromExternalTool(&models.ScanTask{Base: models.Base{ID: "proof-task"}, ScanType: "full"}, root, restored, restored.Findings[0])
	if !strings.Contains(finding.EvidenceJSON, `"secret_proof":true`) {
		t.Fatalf("restored secret proof must flow into finding evidence: %s", finding.EvidenceJSON)
	}
}
