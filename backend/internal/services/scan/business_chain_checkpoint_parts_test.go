package scan

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
)

type businessSummaryReadWindow struct {
	*bytes.Reader
	largest int
}

func (r *businessSummaryReadWindow) Read(data []byte) (int, error) {
	r.largest = max(r.largest, len(data))
	return r.Reader.Read(data)
}

func largeBusinessSummaryFixture() []ai.FunctionSecuritySummary {
	targets := make([]string, 6000)
	for i := range targets {
		targets[i] = fmt.Sprintf("源码/%x.java:42:read", sha256.Sum256([]byte(fmt.Sprint(i))))
	}
	calls := make([]ai.FunctionSecurityCall, 40)
	for i := range calls {
		calls[i] = ai.FunctionSecurityCall{Name: "读取", Line: i + 1, Targets: targets, Arguments: []string{"actor", "对象"}, Resolution: "navigation_only"}
	}
	return []ai.FunctionSecuritySummary{{ID: "entry", Name: "处理", FilePath: "入口.java", Calls: calls, Gaps: []string{"unknown_runtime"}}}
}

func encodeBusinessSummaryFixture(t *testing.T, summaries []ai.FunctionSecuritySummary) []models.AgentCheckpoint {
	t.Helper()
	var rows []models.AgentCheckpoint
	state := map[string]interface{}{"policy": ai.BusinessChainPolicy, "source_fingerprint": "same-source", "summaries": summaries, "navigation_only": true}
	err := writeBusinessSummaryCheckpoint(0, "same-source", state, func(phase string, iteration int, raw string) error {
		if len(raw) > businessSummaryInlineLimit {
			t.Fatalf("checkpoint row escaped bound: %d bytes", len(raw))
		}
		rows = append(rows, models.AgentCheckpoint{Phase: phase, Iteration: iteration, StateJSON: raw})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

func TestBusinessSummaryPartsRestoreCompleteTargetsWithSharedBacking(t *testing.T) {
	want := largeBusinessSummaryFixture()
	rows := encodeBusinessSummaryFixture(t, want)
	parts, manifests := 0, 0
	for _, row := range rows {
		if row.Phase == businessSummaryPartsPhase {
			parts++
		}
		if row.Phase == businessSummaryManifestPhase {
			manifests++
		}
	}
	if parts < 2 || manifests != 1 {
		t.Fatalf("large snapshot was not fragmented: parts=%d manifests=%d", parts, manifests)
	}
	for i, j := 0, len(rows)-1; i < j; i, j = i+1, j-1 {
		rows[i], rows[j] = rows[j], rows[i]
	}
	got, err := reassembleBusinessChainSummaries(rows)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) || benchmarkDigest(got) != legacyBenchmarkDigest(t, want) {
		t.Fatal("fragmentation changed functions/calls/ordered targets or source identity")
	}
	for _, call := range got[0].Calls {
		if &call.Targets[0] != &got[0].Calls[0].Targets[0] {
			t.Fatal("restore rematerialized repeated target arrays")
		}
	}
	normalized, err := normalizeBusinessSummaryPayload("same-source", map[string]interface{}{"policy": ai.BusinessChainPolicy, "summaries": want})
	if err != nil || len(normalized.TargetGroups) != 1 {
		t.Fatalf("same target set repeated in persistent payload: %v groups=%d", err, len(normalized.TargetGroups))
	}
	raw, _ := json.Marshal(normalized)
	if len(raw) > 6000*150+40000 {
		t.Fatalf("normalized snapshot expanded repeated Targets: %d", len(raw))
	}
}

func TestBusinessSummaryLegacyInlineRowIsByteCompatible(t *testing.T) {
	summaries := []ai.FunctionSecuritySummary{{ID: "one", Calls: []ai.FunctionSecurityCall{{Name: "read", Targets: []string{"two", "three"}}}}}
	rows := encodeBusinessSummaryFixture(t, summaries)
	if len(rows) != 1 || rows[0].Phase != "business_function_summaries" {
		t.Fatal("small checkpoint format changed")
	}
	state := map[string]interface{}{"policy": ai.BusinessChainPolicy, "source_fingerprint": "same-source", "summaries": summaries, "navigation_only": true}
	want, _ := json.Marshal(state)
	if rows[0].StateJSON != string(want) {
		t.Fatal("legacy checkpoint encoding changed")
	}
	got, err := reassembleBusinessChainSummaries(rows)
	if err != nil || !reflect.DeepEqual(got, summaries) {
		t.Fatalf("legacy snapshot failed to restore: %v", err)
	}
}

func TestBusinessSummaryReassemblyNeverDecodesWholeTargetGroupContainer(t *testing.T) {
	want, err := normalizeBusinessSummaryPayload("same-source", map[string]interface{}{"policy": ai.BusinessChainPolicy, "summaries": largeBusinessSummaryFixture()})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	reader := &businessSummaryReadWindow{Reader: bytes.NewReader(raw)}
	got, err := decodeNormalizedBusinessSummary(json.NewDecoder(reader))
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("streamed normalized payload changed: %v", err)
	}
	if len(raw) <= businessSummaryInlineLimit || reader.largest > 64*1024 {
		t.Fatalf("decoder aggregated a large container: payload=%d readWindow=%d", len(raw), reader.largest)
	}
}

func TestBusinessSummaryPartsRejectMissingDuplicateCorruptAndMixedSource(t *testing.T) {
	rows := encodeBusinessSummaryFixture(t, largeBusinessSummaryFixture())
	for _, mode := range []string{"missing", "duplicate", "corrupt", "source", "hash"} {
		t.Run(mode, func(t *testing.T) {
			broken := append([]models.AgentCheckpoint(nil), rows...)
			switch mode {
			case "missing":
				broken = broken[1:]
			case "duplicate":
				broken = append(broken, broken[0])
			case "corrupt", "source":
				var part businessSummaryPart
				_ = json.Unmarshal([]byte(broken[0].StateJSON), &part)
				if mode == "source" {
					part.SourceFingerprint = "wrong-source"
				} else {
					part.Data[0] ^= 255
				}
				raw, _ := json.Marshal(part)
				broken[0].StateJSON = string(raw)
			case "hash":
				for i := range broken {
					if broken[i].Phase == businessSummaryManifestPhase {
						var manifest businessSummaryManifest
						_ = json.Unmarshal([]byte(broken[i].StateJSON), &manifest)
						manifest.PayloadSHA256 = strings.Repeat("a", 64)
						raw, _ := json.Marshal(manifest)
						broken[i].StateJSON = string(raw)
					}
				}
			}
			if _, err := reassembleBusinessChainSummaries(broken); err == nil {
				t.Fatal("incomplete or unrelated checkpoint accepted")
			}
		})
	}
}
