package scan

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

func legacyBenchmarkDigest(t *testing.T, value interface{}) string {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("%x", sha256.Sum256(raw))
}

func TestBenchmarkStreamPreservesCanonicalJSONAndHash(t *testing.T) {
	type tagged struct {
		Missing string   `json:"missing,omitempty"`
		Empty   []string `json:"empty"`
		Bytes   []byte   `json:"bytes"`
		Number  int      `json:"number,string"`
	}
	duplicateType := reflect.StructOf([]reflect.StructField{{Name: "A", Type: reflect.TypeFor[string](), Tag: `json:"same"`}, {Name: "B", Type: reflect.TypeFor[string](), Tag: `json:"same"`}})
	duplicate := reflect.New(duplicateType).Elem()
	duplicate.Field(0).SetString("one")
	duplicate.Field(1).SetString("two")
	for _, value := range []interface{}{
		nil, []interface{}{nil, []string{}, []string(nil), true, 1.25, json.Number("1e10")},
		map[string]interface{}{"z": "<>&\u2028\u2029", "中文": "\xffbadUTF8", "a": tagged{Bytes: []byte{1, 2, 3}, Number: 9}},
		map[int]string{20: "twenty", 3: "three", -1: "negative"},
		[]interface{}{time.Unix(42, 123).UTC(), json.RawMessage(` { "html": "<x>" } `), duplicate.Interface()},
		[]interface{}{ai.BusinessChainPolicy, map[string]string{"b.js": "hash-b", "a.js": "hash-a"}, map[string]ai.FunctionSecuritySummary{
			"a": {ID: "a", FilePath: "a.js", Name: "entry", Line: 1, EndLine: 4, SourceHash: "hash", Extraction: "declaration_index", Entry: true, Parameters: []ai.FunctionSecurityParameter{{Name: "req", Type: "Request"}}, ReturnType: "Response", Facts: []ai.FunctionSecurityFact{{Kind: "input", Line: 2, Expression: "req.body"}}, Calls: []ai.FunctionSecurityCall{{Name: "read", Line: 3, Targets: []string{"b", "c"}, Resolution: "typed", Receiver: "repo", Arguments: []string{"req.body"}, AssignedTo: "result"}}, Gaps: []string{"unresolved"}},
			"b": {ID: "b", Calls: []ai.FunctionSecurityCall{}, Gaps: nil},
		}, []string{}},
	} {
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		var streamed bytes.Buffer
		if err := streamBenchmarkJSON(&streamed, value); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(streamed.Bytes(), raw) {
			t.Fatalf("canonical JSON changed: type=%T\ngot=%s\nwant=%s", value, streamed.Bytes(), raw)
		}
		if got := benchmarkDigest(value); got != legacyBenchmarkDigest(t, value) {
			t.Fatalf("hash changed for %T: %s", value, got)
		}
	}
}

type benchmarkChunkWriter struct {
	hash.Hash
	largest, bytes int
}

func (w *benchmarkChunkWriter) Write(p []byte) (int, error) {
	w.largest = max(w.largest, len(p))
	w.bytes += len(p)
	return w.Hash.Write(p)
}

func TestBenchmarkStreamDoesNotAggregateLargeRepeatedNavigationGraph(t *testing.T) {
	sharedTargets := make([]string, 128)
	for i := range sharedTargets {
		sharedTargets[i] = fmt.Sprintf("src/repository/Package/Repository%03d.java:31:readCustomer", i)
	}
	values := map[string]ai.FunctionSecuritySummary{}
	for i := 0; i < 128; i++ {
		calls := make([]ai.FunctionSecurityCall, 8)
		for j := range calls {
			calls[j] = ai.FunctionSecurityCall{Name: "readCustomer", Line: j + 1, Targets: sharedTargets, Resolution: "typed"}
		}
		id := fmt.Sprintf("entry-%03d", i)
		values[id] = ai.FunctionSecuritySummary{ID: id, Calls: calls}
	}
	writer := &benchmarkChunkWriter{Hash: sha256.New()}
	if err := streamBenchmarkJSON(writer, values); err != nil {
		t.Fatal(err)
	}
	if writer.bytes < 4*1024*1024 || writer.largest > 32*1024 {
		t.Fatalf("whole graph was buffered: encoded=%d maxWrite=%d", writer.bytes, writer.largest)
	}
	if got := fmt.Sprintf("%x", writer.Sum(nil)); got != legacyBenchmarkDigest(t, values) {
		t.Fatal("large graph hash changed")
	}
}

func TestBenchmarkDigestEncodingFailureCannotBecomeEmptyFingerprint(t *testing.T) {
	cycle := map[string]interface{}{}
	cycle["self"] = cycle
	for _, value := range []interface{}{cycle, map[bool]string(nil), make(chan int)} {
		func() {
			defer func() {
				if recovered := recover(); recovered == nil || !strings.Contains(fmt.Sprint(recovered), "benchmark digest encoding failed") {
					t.Fatal("invalid graph acquired a usable fingerprint")
				}
			}()
			_ = benchmarkDigest(value)
		}()
	}
}

func legacyBusinessChainNavigation(x *businessChainIndex, entry string) ([]string, bool) {
	queue := []string{entry}
	seen := map[string]bool{}
	var ids []string
	for len(queue) > 0 {
		id := queue[0]
		queue = queue[1:]
		if seen[id] {
			continue
		}
		seen[id] = true
		if len(ids) >= 64 {
			return ids, true
		}
		ids = append(ids, id)
		for _, call := range x.summaries[id].Calls {
			queue = append(queue, call.Targets...)
		}
	}
	return ids, false
}

func TestBusinessChainNavigationDedupPreservesDiamondCycleAndWindow(t *testing.T) {
	for _, count := range []int{4, 64, 2000} {
		x := &businessChainIndex{fingerprint: "same-source", summaries: map[string]ai.FunctionSecuritySummary{}}
		all := make([]string, count-1)
		for i := range all {
			all[i] = fmt.Sprintf("function-%04d", i+1)
		}
		rootCalls := make([]ai.FunctionSecurityCall, 40)
		for i := range rootCalls {
			rootCalls[i] = ai.FunctionSecurityCall{Targets: all}
		}
		x.summaries["entry"] = ai.FunctionSecuritySummary{ID: "entry", Calls: rootCalls}
		for i, id := range all {
			targets := []string{"entry", all[len(all)-1]}
			if i+1 < len(all) {
				targets = append(targets, all[i+1])
			}
			x.summaries[id] = ai.FunctionSecuritySummary{ID: id, Calls: []ai.FunctionSecurityCall{{Targets: targets}}}
		}
		want, gap := legacyBusinessChainNavigation(x, "entry")
		got := x.job("entry")
		if !reflect.DeepEqual(got.FunctionIDs, want) || containsString(got.Gaps, "chain_navigation_window") != gap {
			t.Fatalf("navigation coverage/order changed for %d functions: %+v", count, got)
		}
		if len(x.summaries) != count || len(x.summaries["entry"].Calls[0].Targets) != count-1 {
			t.Fatal("dedup removed source navigation from the store")
		}
		if got.ID != legacyBenchmarkDigest(t, []interface{}{ai.BusinessChainPolicy, x.fingerprint, "entry", want}) {
			t.Fatal("immutable job identity changed")
		}
	}
}

func TestBusinessChainTargetInterningKeepsEveryOrderedTarget(t *testing.T) {
	cache := map[string][]string{}
	first := internBusinessChainTargets(cache, []string{"b", "a", "b"})
	second := internBusinessChainTargets(cache, []string{"b", "a", "b"})
	other := internBusinessChainTargets(cache, []string{"a", "b", "b"})
	if &first[0] != &second[0] || !reflect.DeepEqual(first, []string{"b", "a", "b"}) || &first[0] == &other[0] {
		t.Fatal("target sharing changed call order or dropped duplicate targets")
	}
}

func TestBusinessChainCheckpointWritesBoundedWindowsAtomically(t *testing.T) {
	for _, fail := range []bool{false, true} {
		x := &businessChainIndex{fingerprint: "snapshot", summaries: map[string]ai.FunctionSecuritySummary{}}
		for i := 0; i < 1100; i++ {
			id := fmt.Sprintf("f-%04d", i)
			x.ordered = append(x.ordered, id)
			x.summaries[id] = ai.FunctionSecuritySummary{ID: id}
		}
		sqlDB, mock, err := sqlmock.New()
		if err != nil {
			t.Fatal(err)
		}
		db, err := gorm.Open(postgres.New(postgres.Config{Conn: sqlDB}), &gorm.Config{SkipDefaultTransaction: true})
		if err != nil {
			t.Fatal(err)
		}
		mock.ExpectBegin()
		mock.ExpectExec(`DELETE FROM "agent_checkpoints" WHERE task_id = \$1 AND phase IN \(\$2,\$3,\$4,\$5\)`).WithArgs("memory-task", "business_function_summaries", "business_chain_plan", businessSummaryPartsPhase, businessSummaryManifestPhase).WillReturnResult(sqlmock.NewResult(0, 2))
		mock.ExpectExec(`INSERT INTO "agent_checkpoints"`).WillReturnResult(sqlmock.NewResult(0, 16))
		if fail {
			mock.ExpectExec(`INSERT INTO "agent_checkpoints"`).WillReturnError(errors.New("last checkpoint window failed"))
			mock.ExpectRollback()
		} else {
			mock.ExpectExec(`INSERT INTO "agent_checkpoints"`).WillReturnResult(sqlmock.NewResult(0, 3))
			mock.ExpectCommit()
		}
		err = persistBusinessChainIndex(db, &models.ScanTask{Base: models.Base{ID: "memory-task"}}, x)
		if (err != nil) != fail {
			t.Fatalf("lost checkpoint transaction result: %v", err)
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatal(err)
		}
		_ = sqlDB.Close()
	}
}

func TestBusinessChainIndexFingerprintMatchesPreviousEncoding(t *testing.T) {
	x, _, files := fixtureBusinessChain(t, loadCrossFileBusinessCases(t)[0])
	hashes := map[string]string{}
	for _, file := range files {
		code, reason := readIndexedAuditableSource(x.root, file, x.semantic)
		if reason != "" {
			t.Fatal(reason)
		}
		path := normalizeRelativePath(relativeDisplayPath(x.root, file))
		hashes[path] = fmt.Sprintf("%x", sha256.Sum256(code))
	}
	want := legacyBenchmarkDigest(t, []interface{}{ai.BusinessChainPolicy, hashes, x.summaries, x.gaps})
	if x.fingerprint != want {
		t.Fatal("index fingerprint changed")
	}
	for i, j := 0, len(files)-1; i < j; i, j = i+1, j-1 {
		files[i], files[j] = files[j], files[i]
	}
	shuffled := buildBusinessChainIndex(context.Background(), x.root, files, nil)
	if shuffled.fingerprint != x.fingerprint {
		t.Fatal("file enumeration changed deterministic identity")
	}
}

func TestBusinessChainStreamingBudgetMatchesOriginalEstimator(t *testing.T) {
	for _, value := range []interface{}{[]string{"short", "中文"}, strings.Repeat("　", 4000), strings.Repeat("x", 40000), map[string]string{"source": "<>&\n\t 空格 中文"}} {
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		tokens := ai.EstimateTextTokens(string(raw))
		for _, budget := range []int{1, 100, tokens - 1, tokens, tokens + 1} {
			if got := businessChainJSONFitsBudget(value, budget); got != (tokens <= budget) {
				t.Fatalf("streaming changed source packet inclusion: type=%T tokens=%d budget=%d", value, tokens, budget)
			}
		}
	}
}

var businessDigestMemorySink string

func BenchmarkBusinessChainNavigationDigestMemory(b *testing.B) {
	targets := make([]string, 128)
	for i := range targets {
		targets[i] = fmt.Sprintf("src/repository/Package/Repository%03d.java:31:readCustomer", i)
	}
	values := map[string]ai.FunctionSecuritySummary{}
	for i := 0; i < 128; i++ {
		calls := make([]ai.FunctionSecurityCall, 8)
		for j := range calls {
			calls[j] = ai.FunctionSecurityCall{Name: "readCustomer", Line: j + 1, Targets: targets, Resolution: "typed"}
		}
		id := fmt.Sprintf("entry-%03d", i)
		values[id] = ai.FunctionSecuritySummary{ID: id, Calls: calls}
	}
	b.Run("legacy-json.Marshal", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			raw, err := json.Marshal(values)
			if err != nil {
				b.Fatal(err)
			}
			businessDigestMemorySink = fmt.Sprintf("%x", sha256.Sum256(raw))
		}
	})
	b.Run("bounded-stream-and-memo", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			businessDigestMemorySink = benchmarkDigest(values)
		}
	})
}
