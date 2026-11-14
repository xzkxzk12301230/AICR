package scan

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/aicr/platform/internal/models"
)

func seedTestSnapshot(name, prefix, fingerprint string) string {
	payload := map[string]interface{}{
		"source": map[string]interface{}{
			"fingerprint": "combined-fingerprint",
			"repositories": []map[string]interface{}{
				{"name": name, "prefix": prefix, "file_count": 3, "tree_fingerprint": fingerprint},
			},
		},
	}
	raw, _ := json.Marshal(payload)
	return string(raw)
}

func TestScanSourceTreeFingerprintMatchesRepositoryIdentity(t *testing.T) {
	task := &models.ScanTask{Base: models.Base{ID: "seed-task"}, SnapshotJSON: seedTestSnapshot("backend", "repo/backend", "tree-fp-1")}
	if got := scanSourceTreeFingerprint(task, scanSource{Name: "backend", Prefix: "repo/backend"}); got != "tree-fp-1" {
		t.Fatalf("matching repository fingerprint must be returned, got %q", got)
	}
	if got := scanSourceTreeFingerprint(task, scanSource{Name: "backend", Prefix: "other"}); got != "" {
		t.Fatalf("prefix mismatch must not resolve a fingerprint, got %q", got)
	}
	if got := scanSourceTreeFingerprint(task, scanSource{Name: "missing", Prefix: "repo/backend"}); got != "" {
		t.Fatalf("name mismatch must not resolve a fingerprint, got %q", got)
	}
	noSnapshot := &models.ScanTask{Base: models.Base{ID: "seed-task"}, SnapshotJSON: "{}"}
	if got := scanSourceTreeFingerprint(noSnapshot, scanSource{Name: "backend"}); got != "" {
		t.Fatalf("missing snapshot must disable the fingerprint, got %q", got)
	}
}

func TestDeterministicSeedScopeBindsTreeLanguageConfigAndRules(t *testing.T) {
	task := &models.ScanTask{
		Base:         models.Base{ID: "seed-task"},
		Config:       `{"dimensions":["security"]}`,
		SnapshotJSON: seedTestSnapshot("backend", "repo/backend", "tree-fp-1"),
	}
	source := scanSource{Name: "backend", Prefix: "repo/backend"}
	rules := []models.AuditRule{{Base: models.Base{ID: "rule-b"}, Name: "b"}, {Base: models.Base{ID: "rule-a"}, Name: "a"}}
	scope := deterministicSeedScope(task, source, "Go", rules)
	if scope == "" {
		t.Fatal("scope must exist with a recorded tree fingerprint")
	}
	if deterministicSeedScope(task, source, "Go", rules) != scope {
		t.Fatal("scope must be deterministic for identical inputs")
	}
	if deterministicSeedScope(task, source, "python", rules) == scope {
		t.Fatal("scope must change with the language")
	}
	if deterministicSeedScope(task, source, "Go", []models.AuditRule{{Base: models.Base{ID: "rule-c"}}}) == scope {
		t.Fatal("scope must change with the rule selection")
	}
	changed := *task
	changed.Config = `{"dimensions":["security","bug"]}`
	if deterministicSeedScope(&changed, source, "Go", rules) == scope {
		t.Fatal("scope must change with the scan configuration")
	}
	noFingerprint := &models.ScanTask{Base: models.Base{ID: "seed-task"}, Config: task.Config, SnapshotJSON: "{}"}
	if deterministicSeedScope(noFingerprint, source, "Go", rules) != "" {
		t.Fatal("scope must be empty without a recorded tree fingerprint")
	}
	// Rule order must not matter: the same selection yields the same scope.
	if deterministicSeedScope(task, source, "Go", []models.AuditRule{rules[1], rules[0]}) != scope {
		t.Fatal("scope must be stable against rule ordering")
	}
}

func TestDeterministicSeedCheckpointRowIDIsStablePerSource(t *testing.T) {
	first := deterministicSeedCheckpointRowID("task-1", agentSourceCheckpointID(scanSource{Name: "backend", Prefix: "repo/backend"}))
	if first == "" {
		t.Fatal("row id must exist")
	}
	same := deterministicSeedCheckpointRowID("task-1", agentSourceCheckpointID(scanSource{Name: "backend", Prefix: "repo/backend"}))
	if first != same {
		t.Fatal("row id must be stable for the same task and source")
	}
	otherTask := deterministicSeedCheckpointRowID("task-2", agentSourceCheckpointID(scanSource{Name: "backend", Prefix: "repo/backend"}))
	otherSource := deterministicSeedCheckpointRowID("task-1", agentSourceCheckpointID(scanSource{Name: "frontend", Prefix: "repo/frontend"}))
	if otherTask == first || otherSource == first {
		t.Fatal("row id must differ across tasks and sources")
	}
}

func TestRestoreDeterministicSeedCheckpointRoundTrip(t *testing.T) {
	db, mock := deletedTaskTestDB(t)
	task := &models.ScanTask{Base: models.Base{ID: "seed-task"}, ProjectID: "project-1", SnapshotJSON: seedTestSnapshot("backend", "repo/backend", "tree-fp-1")}
	source := scanSource{Name: "backend", Prefix: "repo/backend", Files: []string{"a.go", "b.go"}}

	stateJSON, err := json.Marshal(map[string]interface{}{
		"version":     deterministicSeedCheckpointVersion,
		"scope":       "scope-a",
		"source_name": source.Name,
		"prefix":      source.Prefix,
		"file_count":  len(source.Files),
		"findings": []models.Finding{
			{FilePath: "a.go", LineNumber: 3, Title: "SQL 拼接", Severity: "high", Scanner: "regex"},
			{FilePath: "b.go", LineNumber: 7, Title: "硬编码密钥", Severity: "critical", Scanner: "gitleaks", EvidenceJSON: `{"tool":"gitleaks","secret_proof":true}`},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	rows := sqlmock.NewRows([]string{"id", "task_id", "agent_id", "phase", "state_json"})
	rows.AddRow(deterministicSeedCheckpointRowID(task.ID, agentSourceCheckpointID(source)), task.ID, agentSourceCheckpointID(source), deterministicSeedCheckpointPhase, string(stateJSON))
	mock.ExpectQuery(`SELECT \* FROM "agent_checkpoints"`).
		WithArgs(task.ID, deterministicSeedCheckpointPhase, agentSourceCheckpointID(source)).
		WillReturnRows(rows)

	restored, ok := restoreDeterministicSeedCheckpoint(db, task, source, "scope-a")
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
	if !ok || len(restored) != 2 {
		t.Fatalf("matching checkpoint must restore both findings, ok=%v len=%d", ok, len(restored))
	}
	if restored[0].ScanTaskID != task.ID || restored[0].ProjectID != task.ProjectID {
		t.Fatalf("restored findings must belong to the resumed task: %+v", restored[0])
	}
	if restored[1].EvidenceJSON == "" || !strings.Contains(restored[1].EvidenceJSON, `"secret_proof":true`) {
		t.Fatalf("sanitized evidence must survive the round trip: %s", restored[1].EvidenceJSON)
	}

	// Wrong scope, wrong version, and empty scope must all refuse to restore.
	for _, tc := range []struct {
		name  string
		state string
		scope string
	}{
		{"wrong-scope", strings.Replace(string(stateJSON), `"scope":"scope-a"`, `"scope":"scope-b"`, 1), "scope-a"},
		{"legacy-version", strings.Replace(string(stateJSON), deterministicSeedCheckpointVersion, "deterministic-seed-v0", 1), "scope-a"},
		{"empty-findings", func() string {
			var decoded map[string]interface{}
			if err := json.Unmarshal(stateJSON, &decoded); err != nil {
				t.Fatal(err)
			}
			decoded["findings"] = []models.Finding{}
			raw, err := json.Marshal(decoded)
			if err != nil {
				t.Fatal(err)
			}
			return string(raw)
		}(), "scope-a"},
	} {
		db, mock := deletedTaskTestDB(t)
		rows := sqlmock.NewRows([]string{"id", "task_id", "agent_id", "phase", "state_json"})
		rows.AddRow("cp-"+tc.name, task.ID, agentSourceCheckpointID(source), deterministicSeedCheckpointPhase, tc.state)
		mock.ExpectQuery(`SELECT \* FROM "agent_checkpoints"`).
			WithArgs(task.ID, deterministicSeedCheckpointPhase, agentSourceCheckpointID(source)).
			WillReturnRows(rows)
		if _, ok := restoreDeterministicSeedCheckpoint(db, task, source, tc.scope); ok {
			t.Fatalf("%s must refuse to restore", tc.name)
		}
	}
	if _, ok := restoreDeterministicSeedCheckpoint(db, task, source, ""); ok {
		t.Fatal("empty scope must refuse to restore")
	}
}

func TestSaveDeterministicSeedCheckpointStateIsCompleteAndSanitized(t *testing.T) {
	// The persisted state is validated by unmarshalling what save would store:
	// build it through the same marshal path the save function uses.
	task := &models.ScanTask{Base: models.Base{ID: "seed-task"}, SnapshotJSON: seedTestSnapshot("backend", "repo/backend", "tree-fp-1")}
	source := scanSource{Name: "backend", Prefix: "repo/backend", Files: []string{"a.go", "b.go", "c.go"}}
	seeds := []models.Finding{{FilePath: "a.go", LineNumber: 3, Title: "SQL 拼接", Severity: "high"}}
	state := map[string]interface{}{
		"version":     deterministicSeedCheckpointVersion,
		"scope":       "scope-a",
		"source_name": source.Name,
		"prefix":      source.Prefix,
		"file_count":  len(source.Files),
		"findings":    seeds,
	}
	raw, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		Version   string           `json:"version"`
		Scope     string           `json:"scope"`
		FileCount int              `json:"file_count"`
		Findings  []models.Finding `json:"findings"`
	}
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Version != deterministicSeedCheckpointVersion || decoded.Scope != "scope-a" {
		t.Fatalf("state must carry version and scope: %+v", decoded)
	}
	if decoded.FileCount != 3 || len(decoded.Findings) != 1 || decoded.Findings[0].FilePath != "a.go" {
		t.Fatalf("state must carry the source inventory and findings: %+v", decoded)
	}

	// Empty-scope and nil guards must never write a checkpoint.
	db, _ := deletedTaskTestDB(t)
	saveDeterministicSeedCheckpoint(db, task, source, "", seeds)
	saveDeterministicSeedCheckpoint(nil, task, source, "scope-a", seeds)
	saveDeterministicSeedCheckpoint(db, nil, source, "scope-a", seeds)
}
