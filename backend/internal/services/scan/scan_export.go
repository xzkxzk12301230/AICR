package scan

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
)

// LoadScanExport reads one task directory of a scan export bundle
// (task_summary.json, findings.json, agent_checkpoints.json,
// agent_events.json). The bundle stores JSON columns as objects; the models
// keep them as JSON text, so nested values are re-encoded on the way in.
func LoadScanExport(dir string) (ScanHealthInput, error) {
	var input ScanHealthInput
	var tasks []models.ScanTask
	if err := loadExportRows(filepath.Join(dir, "task_summary.json"), &tasks); err != nil {
		return input, err
	}
	if len(tasks) == 0 {
		return input, fmt.Errorf("%s: task_summary.json has no task", dir)
	}
	input.Task = tasks[0]
	for name, target := range map[string]interface{}{
		"findings.json":          &input.Findings,
		"agent_checkpoints.json": &input.Checkpoints,
		"agent_events.json":      &input.Events,
	} {
		if err := loadExportRows(filepath.Join(dir, name), target); err != nil && !os.IsNotExist(err) {
			return input, err
		}
	}
	return input, nil
}

func loadExportRows(file string, target interface{}) error {
	raw, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	raw = bytes.TrimSpace(raw)
	if len(raw) > 0 && raw[0] == '{' {
		raw = append(append([]byte{'['}, raw...), ']')
	}
	var rows []map[string]json.RawMessage
	if err := json.Unmarshal(raw, &rows); err != nil {
		return fmt.Errorf("%s: %w", file, err)
	}
	for _, row := range rows {
		for key, value := range row {
			if trimmed := bytes.TrimSpace(value); len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[') {
				text, _ := json.Marshal(string(trimmed))
				row[key] = text
			}
		}
	}
	normalized, err := json.Marshal(rows)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(normalized, target); err != nil {
		return fmt.Errorf("%s: %w", file, err)
	}
	return nil
}

// RecordedLookup is one lookup a model asked for during a scan: the finding
// (or business-chain job) it served and the requests of that round.
type RecordedLookup struct {
	Origin   string               `json:"origin"`
	Finding  ai.FindingInput      `json:"finding"`
	Requests []ai.EvidenceRequest `json:"requests"`
}

type recordedRounds struct {
	Steps []struct {
		Requests []ai.EvidenceRequest `json:"requests"`
	} `json:"steps"`
}

type replayCheckpoint struct {
	Result struct {
		JobID   string                         `json:"job_id"`
		Entry   *ai.BusinessChainEntryIdentity `json:"entry_identity"`
		Reviews []struct {
			Requests []ai.EvidenceRequest `json:"requests"`
		} `json:"source_lookup_reviews"`
	} `json:"result"`
}
type recordedLookupSet struct {
	lookups []RecordedLookup
	seen    map[string]bool
}

func (s *recordedLookupSet) add(origin string, f ai.FindingInput, requests []ai.EvidenceRequest) {
	if len(requests) == 0 {
		return
	}
	key, _ := json.Marshal([]interface{}{f.FilePath, f.LineNumber, f.CandidateID, requests})
	if s.seen[string(key)] {
		return
	}
	s.seen[string(key)] = true
	s.lookups = append(s.lookups, RecordedLookup{Origin: origin, Finding: f, Requests: requests})
}
func (s *recordedLookupSet) finding(anchor ai.FindingInput, raw json.RawMessage) error {
	var m struct {
		Recovery recordedRounds `json:"evidence_recovery"`
	}
	if err := decodeReplayColumn(raw, &m); err != nil {
		return err
	}
	for _, step := range m.Recovery.Steps {
		s.add("recovery", anchor, step.Requests)
	}
	return nil
}
func (s *recordedLookupSet) chain(raw json.RawMessage) error {
	var state replayCheckpoint
	if err := decodeReplayColumn(raw, &state); err != nil {
		return err
	}
	if state.Result.JobID == "" {
		return nil
	}
	anchor := ai.FindingInput{CandidateID: state.Result.JobID}
	if e := state.Result.Entry; e != nil {
		anchor.FilePath, anchor.LineNumber = e.FilePath, e.Line
	}
	for _, v := range state.Result.Reviews {
		s.add("chain", anchor, v.Requests)
	}
	return nil
}
func decodeReplayColumn(raw json.RawMessage, value interface{}) error {
	if len(raw) > 0 && raw[0] == '"' {
		var stored string
		if err := json.Unmarshal(raw, &stored); err != nil {
			return err
		}
		raw = json.RawMessage(stored)
	}
	if len(raw) == 0 {
		return nil
	}
	return json.Unmarshal(raw, value)
}

// RecordedLookups also accepts old chain checkpoints without an entry location.
func RecordedLookups(input ScanHealthInput) []RecordedLookup {
	set := recordedLookupSet{seen: map[string]bool{}}
	for _, f := range input.Findings {
		_ = set.finding(ai.FindingInput{CandidateID: f.ID, FilePath: f.FilePath, LineNumber: f.LineNumber, CWE: f.CWE, Title: f.Title, Category: f.Category}, json.RawMessage(f.FindingMetadata))
	}
	for _, cp := range input.Checkpoints {
		if cp.AgentName == "Independent Business Chain Audit" || cp.Phase == "business_chain_audit" {
			_ = set.chain(json.RawMessage(cp.StateJSON))
		}
	}
	return set.lookups
}

// Decode one row at a time. Multi-GB findings exports also contain function
// bodies, prior replies and remediation; replay needs only anchors and requests.
func visitReplayRows[T any](file string, visit func(T) error) error {
	f, err := os.Open(file)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	reader := bufio.NewReader(f)
	for {
		first, err := reader.Peek(1)
		if err != nil {
			return err
		}
		if !strings.ContainsRune(" \n\r\t", rune(first[0])) {
			break
		}
		_, _ = reader.ReadByte()
	}
	first, _ := reader.Peek(1)
	array := first[0] == '['
	dec := json.NewDecoder(reader)
	if array {
		if _, err := dec.Token(); err != nil {
			return err
		}
	}
	for !array || dec.More() {
		var row T
		if err := dec.Decode(&row); err != nil {
			return err
		}
		if err := visit(row); err != nil {
			return err
		}
		if !array {
			break
		}
	}
	if array {
		if _, err := dec.Token(); err != nil {
			return err
		}
	}
	if err := dec.Decode(new(json.RawMessage)); err != io.EOF {
		return fmt.Errorf("%s: unexpected trailing JSON", file)
	}
	return nil
}

func LoadReplayLookups(dir string) (string, []RecordedLookup, error) {
	var tasks []models.ScanTask
	if err := loadExportRows(filepath.Join(dir, "task_summary.json"), &tasks); err != nil {
		return "", nil, err
	}
	if len(tasks) == 0 {
		return "", nil, fmt.Errorf("%s: missing task summary", dir)
	}
	type findingRow struct {
		ID         string          `json:"id"`
		FilePath   string          `json:"file_path"`
		LineNumber int             `json:"line_number"`
		CWE        string          `json:"cwe"`
		Title      string          `json:"title"`
		Category   string          `json:"category"`
		Metadata   json.RawMessage `json:"finding_metadata"`
	}
	type checkpointRow struct {
		AgentName string          `json:"agent_name"`
		Phase     string          `json:"phase"`
		State     json.RawMessage `json:"state_json"`
	}
	set := recordedLookupSet{seen: map[string]bool{}}
	if err := visitReplayRows(filepath.Join(dir, "findings.json"), func(f findingRow) error {
		return set.finding(ai.FindingInput{CandidateID: f.ID, FilePath: f.FilePath, LineNumber: f.LineNumber, CWE: f.CWE, Title: f.Title, Category: f.Category}, f.Metadata)
	}); err != nil {
		return "", nil, fmt.Errorf("findings.json: %w", err)
	}
	if err := visitReplayRows(filepath.Join(dir, "agent_checkpoints.json"), func(cp checkpointRow) error {
		if cp.AgentName == "Independent Business Chain Audit" || cp.Phase == "business_chain_audit" {
			return set.chain(cp.State)
		}
		return nil
	}); err != nil {
		return "", nil, fmt.Errorf("agent_checkpoints.json: %w", err)
	}
	return tasks[0].Config, set.lookups, nil
}

// LookupReplay is the outcome of replaying recorded lookups against the
// current resolver.
type LookupReplay struct {
	Lookups    int               `json:"lookups"`
	Counts     map[string]int    `json:"counts"`
	Violations []LookupViolation `json:"violations"`
	Results    []ai.EvidenceLookupResult
}

// ReplaySourceFiles selects source under root exactly as a scan does.
func ReplaySourceFiles(root, config string) ([]string, error) {
	return collectFiles(root, "", config)
}

// VerifyReplaySource compares the selected bytes and relative paths with the
// single repository recorded by an uploaded-source task.
func VerifyReplaySource(dir, root string, files []string) error {
	var tasks []models.ScanTask
	if err := loadExportRows(filepath.Join(dir, "task_summary.json"), &tasks); err != nil {
		return err
	}
	var snapshot struct {
		Source struct {
			Repositories []struct {
				Fingerprint string `json:"tree_fingerprint"`
			} `json:"repositories"`
		} `json:"source"`
	}
	if len(tasks) != 1 || json.Unmarshal([]byte(tasks[0].SnapshotJSON), &snapshot) != nil ||
		len(snapshot.Source.Repositories) != 1 || snapshot.Source.Repositories[0].Fingerprint == "" {
		return fmt.Errorf("replay requires one recorded repository tree fingerprint for source verification")
	}
	actual, err := sourceTreeFingerprint(root, files)
	if err != nil {
		return err
	}
	if expected := snapshot.Source.Repositories[0].Fingerprint; expected != actual {
		return fmt.Errorf("replay source mismatch: selected %d files, fingerprint %s, expected %s", len(files), actual, expected)
	}
	return nil
}

// ReplayLookups answers each recorded lookup with the current resolver over
// root and checks the lookup invariants. Recorded lookups come from a scan
// export (cmd/scancheck replay) or from the regression corpus under
// internal/services/scan/testdata/lookupreplay.
func ReplayLookups(ctx context.Context, root string, files []string, lookups []RecordedLookup) LookupReplay {
	return replayLookups(ctx, root, files, lookups, "", true)
}

// ReplayLookupSummary checks every request without retaining every source
// excerpt from a multi-gigabyte export after its invariants have been checked.
func ReplayLookupSummary(ctx context.Context, root string, files []string, lookups []RecordedLookup, selection string) LookupReplay {
	return replayLookups(ctx, root, files, lookups, selection, false)
}

func replayLookups(ctx context.Context, root string, files []string, lookups []RecordedLookup, selection string, keepResults bool) LookupReplay {
	index := buildRepositorySemanticIndex(ctx, root, files)
	resolver := newRepositoryEvidenceResolver(root, files, index)
	resolver.selectionConfig = selection
	type outcome struct {
		checked    bool
		result     *ai.EvidenceLookupResult
		violations []LookupViolation
	}
	outcomes := make([]outcome, len(lookups))
	run := func(i int) {
		if ctx.Err() != nil {
			return
		}
		lookup := lookups[i]
		f := lookup.Finding
		f.EvidenceRecovery = nil
		result := resolver.resolve(ctx, f, lookup.Requests)
		outcomes[i].checked = true
		if keepResults {
			outcomes[i].result = &result
		}
		outcomes[i].violations = resolver.lookupViolations(f, lookup.Requests, result)
	}
	// Page ledgers are scoped to a candidate. Keep its requests in order,
	// while independent candidates share the scan's immutable source index.
	groups := make(map[string][]int)
	for i, lookup := range lookups {
		groups[lookup.Finding.CandidateID] = append(groups[lookup.Finding.CandidateID], i)
	}
	jobs := make(chan []int)
	var workers sync.WaitGroup
	for range min(12, runtime.GOMAXPROCS(0), len(groups)) {
		workers.Go(func() {
			for group := range jobs {
				for _, i := range group {
					run(i)
				}
			}
		})
	}
	for _, group := range groups {
		jobs <- group
	}
	close(jobs)
	workers.Wait()
	replay := LookupReplay{Counts: map[string]int{}}
	for i, o := range outcomes {
		if !o.checked {
			continue
		}
		replay.Lookups++
		if keepResults {
			replay.Results = append(replay.Results, *o.result)
		}
		for _, violation := range o.violations {
			lookup := lookups[i]
			if violation.Anchor == "" && lookup.Origin == "chain" {
				violation.Anchor = "chain:" + lookup.Finding.CandidateID
			}
			replay.Counts[violation.Kind]++
			replay.Violations = append(replay.Violations, violation)
		}
	}
	sort.SliceStable(replay.Violations, func(i, j int) bool { return replay.Violations[i].Kind < replay.Violations[j].Kind })
	return replay
}

// FormatLookupReplay renders a replay for a terminal.
func FormatLookupReplay(replay LookupReplay, perKind int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "回放检索 %d 次，违例 %d 个\n", replay.Lookups, len(replay.Violations))
	shown := map[string]int{}
	for _, kind := range sortedLookupKinds(replay.Counts) {
		fmt.Fprintf(&b, "\n%s（%s）：%d 个\n", kind, lookupViolationLabel(kind), replay.Counts[kind])
		for _, v := range replay.Violations {
			if v.Kind != kind || shown[kind] >= perKind {
				continue
			}
			shown[kind]++
			fmt.Fprintf(&b, "  - %s %s：%s\n", v.Anchor, recoveryRequestLabel(v.Request), v.Detail)
		}
	}
	return b.String()
}
