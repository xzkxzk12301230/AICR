package scan

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DATA-DOG/go-sqlmock"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
)

type crossFileBusinessCase struct {
	ID          string   `json:"id"`
	Dimension   string   `json:"dimension"`
	Taxonomy    string   `json:"taxonomy"`
	CWE         string   `json:"cwe"`
	Expectation string   `json:"expectation"`
	Seedless    bool     `json:"seedless"`
	Entry       string   `json:"entry"`
	Effect      string   `json:"effect"`
	EffectLine  int      `json:"effect_line"`
	Files       []string `json:"files"`
}

func TestBusinessChainAuditScopeAndStandaloneEffects(t *testing.T) {
	root := t.TempDir()
	var files []string
	for path, code := range map[string]string{
		"app/Repository.java": "class Repository {\n Database database;\n public void change(long amount) {\n database.write(\"UPDATE accounts SET amount=?\", amount);\n }\n}",
		"vendor/Copied.java":  "class Copied {\n @GetMapping(\"/copy\")\n public void run() { database.write(input); }\n}",
	} {
		file := filepath.Join(root, filepath.FromSlash(path))
		if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(code), 0600); err != nil {
			t.Fatal(err)
		}
		files = append(files, file)
	}
	x := buildBusinessChainIndex(context.Background(), root, files, nil)
	if len(x.jobs) != 1 || x.jobs[0].Entry.FilePath != "app/Repository.java" || x.jobs[0].Entry.Entry {
		t.Fatalf("standalone effect not audited: %+v", x.jobs)
	}
	if len(x.excluded) != 1 || x.excluded[0] != "vendor/Copied.java" {
		t.Fatal("dependency scope not explicit")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	interrupted := buildBusinessChainIndex(ctx, root, files, nil)
	if len(interrupted.gaps) == 0 {
		t.Fatal("cancelled index pretended complete")
	}
}

func TestBusinessChainSummaryPersistenceIsAtomicAndReportsErrors(t *testing.T) {
	x, _, _ := fixtureBusinessChain(t, loadCrossFileBusinessCases(t)[0])
	for _, fail := range []bool{false, true} {
		sqlDB, mock, err := sqlmock.New()
		if err != nil {
			t.Fatal(err)
		}
		db, err := gorm.Open(postgres.New(postgres.Config{Conn: sqlDB}), &gorm.Config{SkipDefaultTransaction: true})
		if err != nil {
			t.Fatal(err)
		}
		mock.ExpectBegin()
		mock.ExpectExec(`DELETE FROM "agent_checkpoints" WHERE task_id = \$1 AND phase IN \(\$2,\$3,\$4,\$5\)`).WithArgs("chain-task", "business_function_summaries", "business_chain_plan", businessSummaryPartsPhase, businessSummaryManifestPhase).WillReturnResult(sqlmock.NewResult(0, 2))
		if fail {
			mock.ExpectExec(`INSERT INTO "agent_checkpoints"`).WillReturnError(errors.New("summary store unavailable"))
			mock.ExpectRollback()
		} else {
			mock.ExpectExec(`INSERT INTO "agent_checkpoints"`).WillReturnResult(sqlmock.NewResult(0, 2))
			mock.ExpectCommit()
		}
		err = persistBusinessChainIndex(db, &models.ScanTask{Base: models.Base{ID: "chain-task"}}, x)
		if (err != nil) != fail {
			t.Fatalf("lost store error: %v", err)
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatal(err)
		}
		_ = sqlDB.Close()
	}
}

func loadCrossFileBusinessCases(t *testing.T) []crossFileBusinessCase {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "cross_file_business", "cases.json"))
	if err != nil {
		t.Fatal(err)
	}
	var corpus struct {
		EvaluationOnly bool                    `json:"evaluation_only"`
		Cases          []crossFileBusinessCase `json:"cases"`
	}
	if err := json.Unmarshal(raw, &corpus); err != nil {
		t.Fatal(err)
	}
	if !corpus.EvaluationOnly || len(corpus.Cases) != 12 {
		t.Fatal("wrong held-out corpus")
	}
	return corpus.Cases
}

func fixtureBusinessChain(t *testing.T, c crossFileBusinessCase) (*businessChainIndex, ai.BusinessChainJob, []string) {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("testdata", "cross_file_business", c.ID))
	if err != nil {
		t.Fatal(err)
	}
	var files []string
	for _, file := range c.Files {
		files = append(files, filepath.Join(root, file))
	}
	x := buildBusinessChainIndex(context.Background(), root, files, nil)
	for _, job := range x.jobs {
		if job.Entry.FilePath == c.Entry {
			return x, job, files
		}
	}
	t.Fatalf("entry has no candidate-independent work: %s summaries=%+v jobs=%+v", c.ID, x.summaries, x.jobs)
	return nil, ai.BusinessChainJob{}, nil
}

func TestBusinessChainIndexCoversHeldOutCrossFilePairsWithoutCandidates(t *testing.T) {
	positiveWithoutLegacyCandidate := 0
	for _, c := range loadCrossFileBusinessCases(t) {
		t.Run(c.ID, func(t *testing.T) {
			x, job, files := fixtureBusinessChain(t, c)
			if len(files) < 4 || len(job.FunctionIDs) < 3 {
				t.Fatalf("lost chain: %+v", job)
			}
			packet := x.prepare(context.Background(), job, 16000)
			paths := map[string]bool{}
			for _, ref := range packet.References {
				paths[ref.FilePath] = true
			}
			for _, path := range []string{c.Entry, "Service.java", c.Effect} {
				if !paths[path] {
					t.Errorf("missing raw cross-file evidence %s: %+v", path, packet)
				}
			}
			if len(packet.Gaps) != 0 {
				t.Errorf("unexpected packet gaps: %v", packet.Gaps)
			}
			if c.Expectation == "report" {
				legacy, _, _ := discoverBusinessLogicCandidates(x.root, files, &models.ScanTask{}, x.semantic)
				if len(legacy) == 0 {
					positiveWithoutLegacyCandidate++
				}
			}
		})
	}
	if positiveWithoutLegacyCandidate == 0 {
		t.Fatal("corpus does not exercise the no-prior-candidate blind spot")
	}
	t.Logf("%d positive fixtures have no legacy deterministic candidate; all receive entry audit work", positiveWithoutLegacyCandidate)
}

func TestBusinessChainSourceBindingBudgetAndUnresolvedCalls(t *testing.T) {
	x, job, _ := fixtureBusinessChain(t, loadCrossFileBusinessCases(t)[0])
	packet := x.prepare(context.Background(), job, 400)
	if len(packet.Gaps) == 0 {
		t.Fatal("small input window silently counted complete")
	}
	stale := job
	stale.SourceFingerprint = "different-source"
	if p := x.prepare(context.Background(), stale, 16000); len(p.References) != 0 || !containsString(p.Gaps, "summary_snapshot_mismatch") {
		t.Fatal("stale navigation accepted")
	}
	hasUnresolved, hasReturn, hasGuard := false, false, false
	for _, s := range x.summaries {
		if s.SourceHash == "" || s.Line < 1 || s.EndLine < s.Line {
			t.Fatal("unbound summary")
		}
		for _, call := range s.Calls {
			hasUnresolved = hasUnresolved || len(call.Targets) == 0 && call.Resolution != "resolved"
		}
		for _, fact := range s.Facts {
			hasReturn = hasReturn || fact.Kind == "return"
			hasGuard = hasGuard || strings.Contains(fact.Expression, "owner_id")
			if strings.Contains(fact.Expression, "SELECT body") {
				t.Fatal("literal leaked into navigation summary")
			}
		}
	}
	if !hasUnresolved || !hasReturn || hasGuard {
		t.Fatal("navigation facts invented source semantics")
	}
	// A selected configuration file affects the immutable job identity too.
	root := t.TempDir()
	for _, name := range []string{"Entry.java", "Service.java", "Repository.java", "Sessions.java"} {
		raw, _ := os.ReadFile(filepath.Join(x.root, name))
		if err := os.WriteFile(filepath.Join(root, name), raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	files, _ := filepath.Glob(filepath.Join(root, "*.java"))
	config := filepath.Join(root, "application.yml")
	files = append(files, config)
	if err := os.WriteFile(config, []byte("security: enabled"), 0600); err != nil {
		t.Fatal(err)
	}
	a := buildBusinessChainIndex(context.Background(), root, files, nil)
	if err := os.WriteFile(config, []byte("security: disabled"), 0600); err != nil {
		t.Fatal(err)
	}
	b := buildBusinessChainIndex(context.Background(), root, files, nil)
	if a.jobs[0].ID == b.jobs[0].ID {
		t.Fatal("config change reused chain verdict")
	}
}
