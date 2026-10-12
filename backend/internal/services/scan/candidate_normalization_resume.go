package scan

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"runtime"
	"time"

	"github.com/aicr/platform/internal/models"
	"gorm.io/gorm"
)

const normalizationCheckpointVersion = "candidate-normalization-v2-data-evidence"
const normalizationCheckpointPhase = "candidate_normalization"

type normalizedCandidateEntry struct {
	Key      string           `json:"key"`
	Done     bool             `json:"done"`
	Findings []models.Finding `json:"findings"` // empty means intentionally filtered
}
type normalizationCheckpoint struct {
	Version string                     `json:"version"`
	Scope   string                     `json:"scope"`
	Entries []normalizedCandidateEntry `json:"entries"`
}

func normalizationScope(task *models.ScanTask) string {
	if task == nil || scanTaskSourceFingerprint(task) == "" {
		return ""
	}
	// A combined digest may exist even when one source tree failed hashing.
	// Such a partial snapshot is not a safe restart identity.
	var snapshot struct {
		Source struct {
			Repositories []struct {
				FingerprintError string `json:"fingerprint_error"`
			} `json:"repositories"`
		} `json:"source"`
	}
	if json.Unmarshal([]byte(task.SnapshotJSON), &snapshot) != nil {
		return ""
	}
	for _, repo := range snapshot.Source.Repositories {
		if repo.FingerprintError != "" {
			return ""
		}
	}
	raw, _ := json.Marshal(task.Config)
	return fmt.Sprintf("%x", sha256.Sum256([]byte(normalizationCheckpointVersion+"|"+scanTaskSourceFingerprint(task)+"|"+string(raw)+"|"+scanOutputLanguage(task))))
}
func normalizationCandidateKey(f models.Finding) string {
	// Execution-generated IDs/timestamps must not defeat restart reuse.
	f.Base = models.Base{}
	f.VerifiedAt = nil
	if evidence, ok := candidateToolEvidenceForResume(f); ok {
		// This is whole-tool stdout, not this candidate's evidence. Its order,
		// timestamps and temporary paths can change on a restart. All structured
		// candidate evidence (rule/code/package/version/original text) stays keyed.
		delete(evidence, "raw_output")
		raw, _ := json.Marshal(evidence)
		f.EvidenceJSON = string(raw)
	}
	raw, _ := json.Marshal(f)
	return fmt.Sprintf("%x", sha256.Sum256(raw))
}

func candidateToolEvidenceForResume(f models.Finding) (map[string]json.RawMessage, bool) {
	var evidence map[string]json.RawMessage
	if f.FilePath == "" || f.LineNumber <= 0 || f.CodeSnippet == "" ||
		json.Unmarshal([]byte(f.EvidenceJSON), &evidence) != nil {
		return nil, false
	}
	var tool, rule string
	_ = json.Unmarshal(evidence["tool"], &tool)
	_ = json.Unmarshal(evidence["rule_id"], &rule)
	return evidence, isImmutableExternalScanner(tool) && rule != ""
}

func acceptNormalizationCheckpoint(cache map[string]normalizedCandidateEntry, state normalizationCheckpoint, scope string) {
	if scope == "" || state.Version != normalizationCheckpointVersion || state.Scope != scope {
		return
	}
	for _, entry := range state.Entries {
		if !entry.Done || len(entry.Key) != 64 || len(entry.Findings) > 1 {
			continue
		}
		if _, err := hex.DecodeString(entry.Key); err != nil {
			continue
		}
		cache[entry.Key] = entry
	}
}

func loadNormalizationCheckpoints(ctx context.Context, db *gorm.DB, taskID, scope string) map[string]normalizedCandidateEntry {
	cache := map[string]normalizedCandidateEntry{}
	if db == nil || scope == "" {
		return cache
	}
	rows, err := db.WithContext(ctx).Model(&models.AgentCheckpoint{}).Where("task_id = ? AND phase = ?", taskID, normalizationCheckpointPhase).Order("created_at ASC").Rows()
	if err != nil {
		log.Printf("[Scan %s] normalization checkpoint read failed: %v", taskID, err)
		return cache
	}
	defer rows.Close()
	for rows.Next() {
		var row models.AgentCheckpoint
		if db.ScanRows(rows, &row) != nil {
			continue
		}
		var state normalizationCheckpoint
		if json.Unmarshal([]byte(row.StateJSON), &state) == nil {
			acceptNormalizationCheckpoint(cache, state, scope)
		}
	}
	return cache
}

// All completed entries use content keys, not array offsets: tools may finish
// in a different order after restart. Never checkpoint an in-flight candidate.
func normalizeCandidatesWithCache(ctx context.Context, task *models.ScanTask, findings []models.Finding, cache map[string]normalizedCandidateEntry, progress func(int), save func([]normalizedCandidateEntry) error) ([]models.Finding, int, error) {
	out := make([]models.Finding, 0, len(findings))
	pending := make([]normalizedCandidateEntry, 0, 32)
	pendingBytes := 0
	reused := 0
	lastSave := time.Now()
	flush := func() error {
		if len(pending) == 0 {
			return nil
		}
		if save != nil {
			if err := save(pending); err != nil {
				return err
			}
		}
		pending = nil
		pendingBytes = 0
		lastSave = time.Now()
		return nil
	}
	for i, original := range findings {
		if err := ctx.Err(); err != nil {
			return out, reused, err
		}
		if progress != nil {
			progress(i)
		}
		if err := ctx.Err(); err != nil {
			return out, reused, err
		}
		f := guardCandidateResources(original)
		key := normalizationCandidateKey(f)
		if entry, ok := cache[key]; ok && entry.Done {
			for _, restored := range entry.Findings {
				if _, ok := candidateToolEvidenceForResume(f); ok {
					// Keep this execution's raw trace, not the prior tool stdout.
					restored.EvidenceJSON = f.EvidenceJSON
				}
				out = append(out, restored)
			}
			reused++
			continue
		}
		started := time.Now()
		taskID := ""
		if task != nil {
			taskID = task.ID
		}
		watchdog := time.AfterFunc(2*time.Second, func() {
			var mem runtime.MemStats
			runtime.ReadMemStats(&mem)
			log.Printf("[Scan %s] candidate normalization still running index=%d/%d file=%q line=%d scanner=%s heap_mb=%d", taskID, i, len(findings), f.FilePath, f.LineNumber, f.Scanner, mem.HeapAlloc>>20)
		})
		// No detached timeout goroutine: cancellation must not leave a CPU/memory
		// intensive candidate running. Inputs are bounded before synchronous work.
		normalized := normalizeCandidateFindingsObserved(task, []models.Finding{f}, nil)
		watchdog.Stop()
		if err := ctx.Err(); err != nil {
			return out, reused, err
		}
		elapsed := time.Since(started)
		if elapsed >= time.Second {
			log.Printf("[Scan %s] slow candidate normalization index=%d/%d file=%q line=%d scanner=%s elapsed=%s code_bytes=%d", taskID, i, len(findings), f.FilePath, f.LineNumber, f.Scanner, elapsed, len(f.FunctionCode))
		}
		out = append(out, normalized...)
		entry := normalizedCandidateEntry{Key: key, Done: true, Findings: normalized}
		encoded, err := json.Marshal(entry)
		if err != nil {
			return out, reused, err
		}
		// Keep DB writes small even when a tool supplied rich original evidence.
		// One individually large entry is persisted alone, never silently lost.
		if pendingBytes+len(encoded) > 1<<20 {
			if err := flush(); err != nil {
				return out, reused, err
			}
		}
		pending = append(pending, entry)
		pendingBytes += len(encoded)
		if len(pending) >= 32 || pendingBytes >= 1<<20 || time.Since(lastSave) >= 5*time.Second {
			if err := flush(); err != nil {
				return out, reused, err
			}
		}
	}
	if err := flush(); err != nil {
		return out, reused, err
	}
	if progress != nil {
		progress(len(findings))
	}
	return out, reused, nil
}

func normalizeCandidateFindingsResumable(db *gorm.DB, task *models.ScanTask, findings []models.Finding, progress func(int)) ([]models.Finding, error) {
	ctx := activeScanContext(task.ID)
	scope := normalizationScope(task)
	cache := loadNormalizationCheckpoints(ctx, db, task.ID, scope)
	save := func(entries []normalizedCandidateEntry) error {
		if db == nil || scope == "" {
			return nil
		}
		raw, err := json.Marshal(normalizationCheckpoint{Version: normalizationCheckpointVersion, Scope: scope, Entries: entries})
		if err != nil {
			return err
		}
		// A failed checkpoint must not roll back good scan work or label the
		// entry resumable. Log it; a future execution will recompute that batch.
		writeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		err = db.WithContext(writeCtx).Create(&models.AgentCheckpoint{TaskID: task.ID, AgentID: "candidate_normalizer", AgentName: "Candidate Normalizer", Phase: normalizationCheckpointPhase, StateJSON: string(raw)}).Error
		if err != nil {
			log.Printf("[Scan %s] normalization checkpoint write failed; batch not durable: %v", task.ID, err)
		}
		return ctx.Err()
	}
	result, reused, err := normalizeCandidatesWithCache(ctx, task, findings, cache, progress, save)
	log.Printf("[Scan %s] candidate normalization inputs=%d resumed=%d outputs=%d error=%v", task.ID, len(findings), reused, len(result), err)
	if reused > 0 {
		recordAgentEvent(db, task.ID, "normalization_resumed", "normalizer", "Candidate Normalizer", "analysis", "", "completed", fmt.Sprintf("候选标准化复用 %d 个内容匹配的已完成检查点；其余候选重新处理。", reused), map[string]interface{}{"resumed": reused, "inputs": len(findings)})
	}
	return result, err
}
