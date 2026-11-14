package scan

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/DATA-DOG/go-sqlmock"
	"github.com/aicr/platform/internal/services/ai"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"testing"
)

func TestBusinessChainResumeUpsertsOneStateAndPropagatesStorageFailure(t *testing.T) {
	for _, fail := range []bool{false, true} {
		sqlDB, mock, err := sqlmock.New()
		if err != nil {
			t.Fatal(err)
		}
		db, err := gorm.Open(postgres.New(postgres.Config{Conn: sqlDB}), &gorm.Config{SkipDefaultTransaction: true})
		if err != nil {
			t.Fatal(err)
		}
		expect := mock.ExpectExec(`INSERT INTO "agent_checkpoints" .*ON CONFLICT \("id"\) DO UPDATE SET "state_json"="excluded"."state_json","iteration"="excluded"."iteration","updated_at"="excluded"."updated_at"`)
		if fail {
			expect.WillReturnError(errors.New("checkpoint store unavailable"))
		} else {
			expect.WillReturnResult(sqlmock.NewResult(0, 1))
		}
		s := ai.BusinessChainState{Policy: ai.BusinessChainPolicy, SourceFingerprint: "source-v1", Result: ai.BusinessChainResult{JobID: "job", Calls: 3, ProviderCalls: 4}, Round: 2}
		if err := persistBusinessChainState(db, "task", s); (err != nil) != fail {
			t.Fatalf("store failure lost: %v", err)
		}
		raw, _ := json.Marshal(s)
		mock.ExpectQuery(`SELECT .* FROM "agent_checkpoints"`).WithArgs("task", businessChainStatePhase).WillReturnRows(sqlmock.NewRows([]string{"state_json"}).AddRow(string(raw)))
		states, err := restoreBusinessChainStates(db, "task")
		if err != nil || states["job"].Result.Calls != 3 || states["job"].Result.ProviderCalls != 4 {
			t.Fatalf("budget lost: %+v %v", states, err)
		}
		mock.ExpectQuery(`SELECT .* FROM "agent_checkpoints"`).WithArgs("task", businessChainStatePhase).WillReturnError(errors.New("read unavailable"))
		if _, err := restoreBusinessChainStates(db, "task"); err == nil {
			t.Fatal("restore error silently reset budget")
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatal(err)
		}
		_ = sqlDB.Close()
	}
}

func TestStructuredLookupDistinguishesDeliveredMissingAndPartial(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{"Item.java": "class Item {\n void save() { persist(); }\n}"})
	r := newRepositoryEvidenceResolver(root, files, index)
	q := []ai.EvidenceRequest{{Kind: "source", FilePath: "Item.java", Line: 1, EndLine: 3}}
	first := r.resolve(context.Background(), ai.FindingInput{}, q)
	if len(first.RequestStatuses) != 1 || first.RequestStatuses[0].Status != "supplied" {
		t.Fatalf("missing supplied status: %+v", first)
	}
	f := ai.FindingInput{EvidenceRecovery: &ai.EvidenceRecoveryTrace{}}
	for _, ref := range first.References {
		f.EvidenceRecovery.Seen = append(f.EvidenceRecovery.Seen, ai.EvidenceReferenceFingerprint(ref))
	}
	again := r.resolve(context.Background(), f, q)
	if again.RequestStatuses[0].Status != "already_supplied" {
		t.Fatalf("delivered source misclassified: %+v", again)
	}
	missing := []ai.EvidenceRequest{{Kind: "source", FilePath: "nonexistent.java"}}
	out := r.resolve(context.Background(), ai.FindingInput{}, missing)
	if out.Complete || out.RequestStatuses[0].Status != "not_found" {
		t.Fatalf("absent target mislabeled: %+v", out)
	}
	count := 0
	r.negativeLookups.Range(func(_, _ interface{}) bool { count++; return true })
	if count != 1 {
		t.Fatal("negative query not memoized")
	}
	out.Missing[0] = "mutated caller data"
	if r.resolve(context.Background(), ai.FindingInput{}, missing).Missing[0] == "mutated caller data" {
		t.Fatal("cached diagnostics aliased")
	}
	partial := describeLookupRequest(q[0], ai.EvidenceLookupResult{References: first.References, Missing: []string{"lookup_source_continuation:Item.java"}, Continuations: []ai.EvidenceRequest{{Kind: "source", FilePath: "Item.java", Line: 4, EndLine: 8}}})
	if partial.Status != "partial" || partial.NextAction != "continue_exact_interval" {
		t.Fatal(partial)
	}
	ambiguous := describeLookupRequest(q[0], ai.EvidenceLookupResult{Missing: []string{"ambiguous_java_declaration:save:Item.java"}})
	if ambiguous.Status != "ambiguous" {
		t.Fatal(ambiguous)
	}
}
