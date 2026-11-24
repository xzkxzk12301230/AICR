package scan

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"sync"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// analyzer_verdict / confirmer_verdict checkpoints persist every decisive
// (confirmed/rejected) candidate verdict of the LLM verification stages. A
// resumed execution restores them instead of re-spending model calls, so
// pausing mid-verification no longer repeats the Analyzer/Confirmer work.
// evidence_recovery checkpoints additionally retain partial step-level source
// retrieval progress so pending/failed candidates do not re-fetch already
// retrieved repository files from scratch on resume.
const (
	agentVerdictCheckpointVersion     = "agent-verdict-v1"
	analyzerVerdictCheckpointPhase    = "analyzer_verdict"
	confirmerVerdictCheckpointPhase   = "confirmer_verdict"
	evidenceRecoveryCheckpointVersion = "evidence-recovery-v1"
	evidenceRecoveryCheckpointPhase   = "evidence_recovery"
)

// agentVerdictCheckpointScope binds a persisted verdict to the source tree,
// scan configuration, prompt set, custom prompts and stage models it was
// produced with. An empty source fingerprint disables verdict reuse entirely.
func agentVerdictCheckpointScope(task *models.ScanTask, sourceScopes ...string) string {
	fingerprint := scanTaskSourceFingerprint(task)
	if fingerprint == "" {
		return ""
	}
	var payload struct {
		PromptVersion string `json:"prompt_version"`
		CustomPrompts string `json:"custom_prompts"`
		LLM           struct {
			AnalyzerModel  string `json:"analyzer_model"`
			ConfirmerModel string `json:"confirmer_model"`
		} `json:"llm"`
	}
	_ = json.Unmarshal([]byte(task.SnapshotJSON), &payload)
	parts := []string{
		agentVerdictCheckpointVersion,
		automatedVerdictContractVersion,
		fingerprint,
		strings.TrimSpace(task.Config),
		strings.TrimSpace(payload.PromptVersion),
		strings.TrimSpace(payload.CustomPrompts),
		strings.TrimSpace(payload.LLM.AnalyzerModel),
		strings.TrimSpace(payload.LLM.ConfirmerModel),
	}
	if srcScope := resolveCheckpointSourceScope(task, sourceScopes...); srcScope != "" {
		parts = append(parts, srcScope)
	}
	digest := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return fmt.Sprintf("%x", digest)
}

// saveAgentVerdictCheckpoint upserts one decisive verdict per candidate. The
// deterministic row ID keeps exactly one row per (task, [source], stage, candidate).
func saveAgentVerdictCheckpoint(db *gorm.DB, task *models.ScanTask, phase, scope string, finding ai.FindingInput, sourceScopes ...string) {
	if db == nil || task == nil || scope == "" || strings.TrimSpace(task.ID) == "" {
		return
	}
	candidateID := strings.ToLower(strings.TrimSpace(finding.CandidateID))
	if candidateID == "" {
		return
	}
	srcScope := resolveCheckpointSourceScope(task, sourceScopes...)
	state := map[string]interface{}{
		"version":      agentVerdictCheckpointVersion,
		"scope":        scope,
		"candidate_id": candidateID,
		"finding":      finding,
	}
	if srcScope != "" {
		state["source_scope"] = srcScope
	}
	raw, err := json.Marshal(state)
	if err != nil {
		return
	}
	rowIDKey := task.ID + ":" + phase + ":" + candidateID
	if srcScope != "" {
		rowIDKey = task.ID + ":" + srcScope + ":" + phase + ":" + candidateID
	}
	row := models.AgentCheckpoint{
		Base:      models.Base{ID: uuid.NewSHA1(uuid.NameSpaceOID, []byte(rowIDKey)).String()},
		TaskID:    task.ID,
		AgentID:   candidateID,
		AgentName: "Agent Verdict Resume",
		Phase:     phase,
		Iteration: 1,
		StateJSON: string(raw),
	}
	_ = db.Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "id"}}, DoUpdates: clause.AssignmentColumns([]string{"state_json", "iteration", "updated_at"})}).Create(&row).Error
}

// restoreAgentVerdictCheckpoints returns the decisive verdicts of this scope,
// keyed by candidate ID. Entries of other scopes, versions, or non-decisive
// verdicts are ignored.
func restoreAgentVerdictCheckpoints(db *gorm.DB, taskID, phase, scope string) map[string]ai.FindingInput {
	completed := map[string]ai.FindingInput{}
	if db == nil || scope == "" || strings.TrimSpace(taskID) == "" {
		return completed
	}
	var checkpoints []models.AgentCheckpoint
	if err := db.Where("task_id = ? AND phase = ?", taskID, phase).Find(&checkpoints).Error; err != nil {
		return completed
	}
	for _, checkpoint := range checkpoints {
		var state struct {
			Version   string          `json:"version"`
			Scope     string          `json:"scope"`
			Candidate string          `json:"candidate_id"`
			Finding   ai.FindingInput `json:"finding"`
		}
		if json.Unmarshal([]byte(checkpoint.StateJSON), &state) != nil {
			continue
		}
		if state.Version != agentVerdictCheckpointVersion || state.Scope != scope || strings.TrimSpace(state.Candidate) == "" {
			continue
		}
		if !ai.AgentVerdictIsDecisive(state.Finding.VerificationStatus) {
			continue
		}
		candidateID := strings.ToLower(strings.TrimSpace(state.Candidate))
		if _, exists := completed[candidateID]; !exists {
			completed[candidateID] = state.Finding
		}
	}
	return completed
}

// wireAgentVerdictResume attaches the Analyzer/Confirmer verdict resume maps,
// save callbacks, and step-level evidence_recovery checkpoint restoration to
// the agent input of this task.
func wireAgentVerdictResume(db *gorm.DB, task *models.ScanTask, input *ai.AgentInput, sourceScopes ...string) {
	wireAgentVerdictResumeWithResolver(db, task, input, nil, sourceScopes...)
}

func wireAgentVerdictResumeWithResolver(db *gorm.DB, task *models.ScanTask, input *ai.AgentInput, resolver *repositoryEvidenceResolver, sourceScopes ...string) {
	if db == nil || task == nil || input == nil {
		return
	}
	srcScope := resolveCheckpointSourceScope(task, sourceScopes...)
	scope := agentVerdictCheckpointScope(task, srcScope)
	if scope == "" {
		return
	}
	var saveMu sync.Mutex
	input.AnalyzerCompletedCandidates = restoreAgentVerdictCheckpoints(db, task.ID, analyzerVerdictCheckpointPhase, scope)
	input.SaveAnalyzerVerdict = func(finding ai.FindingInput) {
		saveMu.Lock()
		defer saveMu.Unlock()
		saveAgentVerdictCheckpoint(db, task, analyzerVerdictCheckpointPhase, scope, finding, srcScope)
	}
	input.ConfirmerCompletedCandidates = restoreAgentVerdictCheckpoints(db, task.ID, confirmerVerdictCheckpointPhase, scope)
	input.SaveConfirmerVerdict = func(finding ai.FindingInput) {
		saveMu.Lock()
		defer saveMu.Unlock()
		saveAgentVerdictCheckpoint(db, task, confirmerVerdictCheckpointPhase, scope, finding, srcScope)
	}

	tracker := newEvidenceRecoveryCheckpointTracker(db, task, scope, srcScope)
	restoredRecoveryCount := 0
	restoredRecoveryRefs := 0
	if len(input.Findings) > 0 {
		restoredRecovery := restoreEvidenceRecoveryCheckpoints(db, task.ID, scope, srcScope)
		if len(restoredRecovery) > 0 {
			restoredRecoveryCount, restoredRecoveryRefs = applyRestoredEvidenceRecovery(
				input.Findings, restoredRecovery, input.ConfirmerCompletedCandidates, resolver,
			)
			tracker.Seed(restoredRecovery)
		}
	}
	if input.ResolveFindingEvidence != nil {
		input.ResolveFindingEvidence = tracker.WrapResolver(input.ResolveFindingEvidence)
	}
	input.EvidenceRecoveryProgress = tracker.RecordProgress

	if len(input.AnalyzerCompletedCandidates) > 0 || len(input.ConfirmerCompletedCandidates) > 0 || restoredRecoveryCount > 0 {
		notice := fmt.Sprintf("已从检查点恢复 Analyzer 判定 %d 个、Confirmer 判定 %d 个候选，无需重复调用模型",
			len(input.AnalyzerCompletedCandidates), len(input.ConfirmerCompletedCandidates))
		if restoredRecoveryCount > 0 {
			notice += fmt.Sprintf("；并恢复 %d 个待继续候选的补证进度（复用已检索源码片段 %d 条）",
				restoredRecoveryCount, restoredRecoveryRefs)
		}
		recordScanNotice(db, task, notice)
	}
}

type evidenceRecoveryCheckpointState struct {
	Version     string                         `json:"version,omitempty"`
	Scope       string                         `json:"scope,omitempty"`
	SourceScope string                         `json:"source_scope,omitempty"`
	FindingID   string                         `json:"finding_id"`
	FilePath    string                         `json:"file_path,omitempty"`
	Stage       string                         `json:"stage,omitempty"`
	Trace       ai.EvidenceRecoveryTrace       `json:"trace"`
	References  []ai.RepositorySourceReference `json:"references,omitempty"`
}

type restoredEvidenceRecovery struct {
	CandidateID string
	FilePath    string
	Trace       ai.EvidenceRecoveryTrace
	References  []ai.RepositorySourceReference
}

type evidenceRecoveryCheckpointTracker struct {
	db       *gorm.DB
	task     *models.ScanTask
	scope    string
	srcScope string
	mu       sync.Mutex
	saveMu   sync.Mutex
	refs     map[string][]ai.RepositorySourceReference
}

func newEvidenceRecoveryCheckpointTracker(db *gorm.DB, task *models.ScanTask, scope, srcScope string) *evidenceRecoveryCheckpointTracker {
	return &evidenceRecoveryCheckpointTracker{
		db:       db,
		task:     task,
		scope:    scope,
		srcScope: srcScope,
		refs:     map[string][]ai.RepositorySourceReference{},
	}
}

func (t *evidenceRecoveryCheckpointTracker) Seed(restored map[string]restoredEvidenceRecovery) {
	if t == nil || len(restored) == 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for id, entry := range restored {
		normID := strings.ToLower(strings.TrimSpace(id))
		if normID == "" || len(entry.References) == 0 {
			continue
		}
		stage := strings.ToLower(strings.TrimSpace(entry.Trace.Stage))
		t.refs[":"+normID] = mergeRecoveredReferences(t.refs[":"+normID], entry.References)
		if stage != "" {
			key := stage + ":" + normID
			t.refs[key] = mergeRecoveredReferences(t.refs[key], entry.References)
		}
	}
}

func (t *evidenceRecoveryCheckpointTracker) recordRefs(stage, candidateID string, groups ...[]ai.RepositorySourceReference) []ai.RepositorySourceReference {
	normID := strings.ToLower(strings.TrimSpace(candidateID))
	if t == nil || normID == "" {
		return nil
	}
	stage = strings.ToLower(strings.TrimSpace(stage))
	t.mu.Lock()
	defer t.mu.Unlock()
	merged := append([]ai.RepositorySourceReference(nil), t.refs[":"+normID]...)
	if stage != "" {
		merged = mergeRecoveredReferences(merged, t.refs[stage+":"+normID])
	}
	for _, group := range groups {
		merged = mergeRecoveredReferences(merged, group)
	}
	t.refs[":"+normID] = merged
	if stage != "" {
		t.refs[stage+":"+normID] = merged
	}
	return append([]ai.RepositorySourceReference(nil), merged...)
}

func (t *evidenceRecoveryCheckpointTracker) WrapResolver(
	base func(context.Context, ai.FindingInput, []ai.EvidenceRequest) ai.EvidenceLookupResult,
) func(context.Context, ai.FindingInput, []ai.EvidenceRequest) ai.EvidenceLookupResult {
	if t == nil || base == nil {
		return base
	}
	return func(ctx context.Context, f ai.FindingInput, requests []ai.EvidenceRequest) ai.EvidenceLookupResult {
		result := base(ctx, f, requests)
		candidateID := strings.TrimSpace(f.CandidateID)
		if candidateID == "" {
			return result
		}
		stage := ""
		if f.EvidenceRecovery != nil {
			stage = f.EvidenceRecovery.Stage
		}
		var existingRefs []ai.RepositorySourceReference
		if f.RepositoryEvidence != nil {
			existingRefs = f.RepositoryEvidence.References
		}
		merged := t.recordRefs(stage, candidateID, existingRefs, result.References, result.RequestedReferences)
		if len(result.References) > 0 && f.EvidenceRecovery != nil {
			traceCopy := cloneEvidenceRecoveryTrace(f.EvidenceRecovery)
			if traceCopy != nil {
				t.saveMu.Lock()
				saveEvidenceRecoveryCheckpoint(t.db, t.task, t.scope, t.srcScope, candidateID, f.FilePath, *traceCopy, merged)
				t.saveMu.Unlock()
			}
		}
		return result
	}
}

func (t *evidenceRecoveryCheckpointTracker) RecordProgress(event ai.EvidenceRecoveryEvent) {
	if t == nil {
		return
	}
	refs := t.recordRefs(event.Trace.Stage, event.CandidateID)
	t.saveMu.Lock()
	defer t.saveMu.Unlock()
	saveEvidenceRecoveryCheckpoint(t.db, t.task, t.scope, t.srcScope, event.CandidateID, event.FilePath, event.Trace, refs)
}

func saveEvidenceRecoveryCheckpoint(
	db *gorm.DB,
	task *models.ScanTask,
	scope, srcScope, candidateID, filePath string,
	trace ai.EvidenceRecoveryTrace,
	refs []ai.RepositorySourceReference,
) {
	if db == nil || task == nil || strings.TrimSpace(task.ID) == "" {
		return
	}
	normID := strings.ToLower(strings.TrimSpace(candidateID))
	stage := strings.ToLower(strings.TrimSpace(trace.Stage))
	validRefs := filterValidRecoveredReferences(refs)
	state := evidenceRecoveryCheckpointState{
		Version:     evidenceRecoveryCheckpointVersion,
		Scope:       scope,
		SourceScope: srcScope,
		FindingID:   candidateID,
		FilePath:    filePath,
		Stage:       stage,
		Trace:       trace,
		References:  validRefs,
	}
	raw, err := json.Marshal(state)
	if err != nil {
		return
	}
	if normID == "" {
		var generic map[string]interface{}
		if json.Unmarshal(raw, &generic) == nil {
			recordAgentCheckpoint(db, task.ID, "verification", "Evidence Recovery", evidenceRecoveryCheckpointPhase, len(trace.Steps), generic)
		}
		return
	}
	rowIDKey := task.ID + ":" + evidenceRecoveryCheckpointPhase + ":" + stage + ":" + normID
	if srcScope != "" {
		rowIDKey = task.ID + ":" + srcScope + ":" + evidenceRecoveryCheckpointPhase + ":" + stage + ":" + normID
	}
	row := models.AgentCheckpoint{
		Base:      models.Base{ID: uuid.NewSHA1(uuid.NameSpaceOID, []byte(rowIDKey)).String()},
		TaskID:    task.ID,
		AgentID:   normID,
		AgentName: "Evidence Recovery",
		Phase:     evidenceRecoveryCheckpointPhase,
		Iteration: len(trace.Steps),
		StateJSON: string(raw),
	}
	_ = db.Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "id"}},
		DoUpdates: clause.AssignmentColumns([]string{"state_json", "iteration", "updated_at"}),
	}).Create(&row).Error
}

func restoreEvidenceRecoveryCheckpoints(db *gorm.DB, taskID, scope, srcScope string) map[string]restoredEvidenceRecovery {
	restored := map[string]restoredEvidenceRecovery{}
	if db == nil || strings.TrimSpace(taskID) == "" {
		return restored
	}
	var checkpoints []models.AgentCheckpoint
	if err := db.Where("task_id = ? AND phase = ?", taskID, evidenceRecoveryCheckpointPhase).
		Order("updated_at ASC, created_at ASC, id ASC").
		Find(&checkpoints).Error; err != nil {
		return restored
	}
	for _, cp := range checkpoints {
		var state evidenceRecoveryCheckpointState
		if json.Unmarshal([]byte(cp.StateJSON), &state) != nil {
			continue
		}
		if state.Version != "" && state.Version != evidenceRecoveryCheckpointVersion {
			continue
		}
		if state.Scope != "" && scope != "" && state.Scope != scope {
			continue
		}
		if srcScope != "" {
			if state.SourceScope != srcScope {
				continue
			}
		} else if state.SourceScope != "" {
			continue
		}
		candidateID := strings.ToLower(strings.TrimSpace(state.FindingID))
		if candidateID == "" {
			continue
		}
		if strings.TrimSpace(state.Trace.Stage) == "" && strings.TrimSpace(state.Stage) != "" {
			state.Trace.Stage = strings.TrimSpace(state.Stage)
		}
		existing, exists := restored[candidateID]
		if !exists {
			existing = restoredEvidenceRecovery{
				CandidateID: candidateID,
				FilePath:    state.FilePath,
				Trace:       state.Trace,
				References:  filterValidRecoveredReferences(state.References),
			}
			restored[candidateID] = existing
			continue
		}
		existing.References = mergeRecoveredReferences(existing.References, state.References)
		if existing.FilePath == "" {
			existing.FilePath = state.FilePath
		}
		if shouldReplaceRestoredTrace(existing.Trace, state.Trace) {
			if len(state.Trace.Steps) == 0 && len(existing.Trace.Steps) > 0 &&
				strings.EqualFold(strings.TrimSpace(existing.Trace.Stage), strings.TrimSpace(state.Trace.Stage)) {
				state.Trace.Steps = append([]ai.EvidenceRecoveryStep(nil), existing.Trace.Steps...)
			}
			existing.Trace = state.Trace
		}
		restored[candidateID] = existing
	}
	return restored
}

func shouldReplaceRestoredTrace(current, candidate ai.EvidenceRecoveryTrace) bool {
	curStage := strings.ToLower(strings.TrimSpace(current.Stage))
	candStage := strings.ToLower(strings.TrimSpace(candidate.Stage))
	if curStage == string(ai.AgentConfirmer) && candStage != "" && candStage != string(ai.AgentConfirmer) {
		return false
	}
	if candStage == string(ai.AgentConfirmer) && curStage != string(ai.AgentConfirmer) {
		return true
	}
	if len(candidate.Steps) == 0 && len(current.Steps) > 0 && candidate.StopReason == "" {
		return false
	}
	return true
}

func applyRestoredEvidenceRecovery(
	findings []ai.FindingInput,
	restored map[string]restoredEvidenceRecovery,
	confirmerCompleted map[string]ai.FindingInput,
	resolver *repositoryEvidenceResolver,
) (int, int) {
	if len(findings) == 0 || len(restored) == 0 {
		return 0, 0
	}
	normalizedCompleted := make(map[string]ai.FindingInput, len(confirmerCompleted))
	for id, verdict := range confirmerCompleted {
		if key := strings.ToLower(strings.TrimSpace(id)); key != "" {
			normalizedCompleted[key] = verdict
		}
	}
	computedIDs := agentInputCandidateIDs(findings)
	restoredCandidates := 0
	restoredRefTotal := 0
	for i := range findings {
		matchedID := ""
		if rawID := strings.ToLower(strings.TrimSpace(findings[i].CandidateID)); rawID != "" {
			if _, ok := restored[rawID]; ok {
				matchedID = rawID
			}
		}
		if matchedID == "" {
			if _, ok := restored[computedIDs[i]]; ok {
				matchedID = computedIDs[i]
			}
		}
		if matchedID == "" {
			continue
		}
		if done, ok := normalizedCompleted[matchedID]; ok && ai.AgentVerdictIsDecisive(done.VerificationStatus) {
			continue
		}
		entry := restored[matchedID]
		refs := append([]ai.RepositorySourceReference(nil), entry.References...)
		if resolver != nil {
			refs = mergeRecoveredReferences(refs, rehydrateTraceReferences(resolver, entry.Trace))
		}
		beforeCount := 0
		if findings[i].RepositoryEvidence != nil {
			beforeCount = len(findings[i].RepositoryEvidence.References)
		}
		addedRefs := 0
		if len(refs) > 0 {
			findings[i].RepositoryEvidence = mergeRecoveredRepositoryEvidence(
				findings[i].RepositoryEvidence,
				&ai.RepositoryEvidence{Version: evidenceRecoveryCheckpointVersion, References: refs},
			)
			if findings[i].RepositoryEvidence != nil && len(findings[i].RepositoryEvidence.References) > beforeCount {
				addedRefs = len(findings[i].RepositoryEvidence.References) - beforeCount
			}
		}
		traceApplied := false
		if shouldAdoptRestoredRecoveryTrace(findings[i].EvidenceRecovery, entry.Trace) {
			traceCopy := cloneEvidenceRecoveryTrace(&entry.Trace)
			if traceCopy != nil {
				seenSet := make(map[string]bool, len(traceCopy.Seen)+len(refs))
				for _, fp := range traceCopy.Seen {
					seenSet[fp] = true
				}
				for _, ref := range refs {
					if fp := ai.EvidenceReferenceFingerprint(ref); !seenSet[fp] {
						seenSet[fp] = true
						traceCopy.Seen = append(traceCopy.Seen, fp)
					}
				}
				findings[i].EvidenceRecovery = traceCopy
				traceApplied = true
			}
		}
		if addedRefs > 0 || traceApplied {
			restoredCandidates++
			restoredRefTotal += addedRefs
		}
	}
	return restoredCandidates, restoredRefTotal
}

func shouldAdoptRestoredRecoveryTrace(current *ai.EvidenceRecoveryTrace, candidate ai.EvidenceRecoveryTrace) bool {
	if len(candidate.Steps) == 0 && strings.TrimSpace(candidate.StopReason) == "" && len(candidate.Seen) == 0 {
		return false
	}
	if current == nil {
		return true
	}
	curStage := strings.ToLower(strings.TrimSpace(current.Stage))
	candStage := strings.ToLower(strings.TrimSpace(candidate.Stage))
	if candStage == string(ai.AgentConfirmer) && curStage != string(ai.AgentConfirmer) {
		return true
	}
	if curStage == string(ai.AgentConfirmer) && candStage != "" && candStage != string(ai.AgentConfirmer) {
		return false
	}
	return len(candidate.Steps) > len(current.Steps) ||
		(len(candidate.Steps) == len(current.Steps) && len(candidate.Seen) > len(current.Seen)) ||
		(len(candidate.Steps) == len(current.Steps) && strings.TrimSpace(current.StopReason) == "" && strings.TrimSpace(candidate.StopReason) != "")
}

func filterValidRecoveredReferences(refs []ai.RepositorySourceReference) []ai.RepositorySourceReference {
	if len(refs) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(refs))
	out := make([]ai.RepositorySourceReference, 0, min(len(refs), maxRepositoryEvidenceReferences))
	for _, ref := range refs {
		if ref.Truncated || ref.Line < 1 || ref.EndLine < ref.Line ||
			strings.TrimSpace(ref.FilePath) == "" || strings.TrimSpace(ref.Code) == "" {
			continue
		}
		fp := ai.EvidenceReferenceFingerprint(ref)
		if seen[fp] {
			continue
		}
		seen[fp] = true
		out = append(out, ref)
		if len(out) >= maxRepositoryEvidenceReferences {
			break
		}
	}
	return out
}

func mergeRecoveredReferences(existing, incoming []ai.RepositorySourceReference) []ai.RepositorySourceReference {
	if len(incoming) == 0 {
		return filterValidRecoveredReferences(existing)
	}
	out := filterValidRecoveredReferences(existing)
	seen := make(map[string]bool, len(out)+len(incoming))
	for _, ref := range out {
		seen[ai.EvidenceReferenceFingerprint(ref)] = true
	}
	for _, ref := range incoming {
		if len(out) >= maxRepositoryEvidenceReferences {
			break
		}
		if ref.Truncated || ref.Line < 1 || ref.EndLine < ref.Line ||
			strings.TrimSpace(ref.FilePath) == "" || strings.TrimSpace(ref.Code) == "" {
			continue
		}
		fp := ai.EvidenceReferenceFingerprint(ref)
		if seen[fp] {
			continue
		}
		seen[fp] = true
		out = append(out, ref)
	}
	return out
}

func mergeRecoveredRepositoryEvidence(base, incoming *ai.RepositoryEvidence) *ai.RepositoryEvidence {
	if incoming == nil || len(incoming.References) == 0 {
		return base
	}
	validIncoming := filterValidRecoveredReferences(incoming.References)
	if len(validIncoming) == 0 {
		return base
	}
	var merged ai.RepositoryEvidence
	if base != nil {
		merged = *base
		merged.References = append([]ai.RepositorySourceReference(nil), base.References...)
		merged.Calls = append([]ai.RepositoryCallBinding(nil), base.Calls...)
		merged.Transfers = append([]ai.RepositoryValueTransfer(nil), base.Transfers...)
		merged.Gaps = append([]string(nil), base.Gaps...)
		merged.DependencyFacts = append([]ai.RepositoryDependencyFact(nil), base.DependencyFacts...)
	} else {
		merged = ai.RepositoryEvidence{Version: firstNonEmpty(incoming.Version, evidenceRecoveryCheckpointVersion)}
	}
	seen := make(map[string]bool, len(merged.References)+len(validIncoming))
	for _, ref := range merged.References {
		seen[ai.EvidenceReferenceFingerprint(ref)] = true
	}
	for _, ref := range validIncoming {
		if len(merged.References) >= maxRepositoryEvidenceReferences {
			break
		}
		fp := ai.EvidenceReferenceFingerprint(ref)
		if seen[fp] {
			continue
		}
		seen[fp] = true
		merged.References = append(merged.References, ref)
	}
	return &merged
}

func cloneEvidenceRecoveryTrace(trace *ai.EvidenceRecoveryTrace) *ai.EvidenceRecoveryTrace {
	if trace == nil {
		return nil
	}
	copyTrace := *trace
	if len(trace.Steps) > 0 {
		copyTrace.Steps = append([]ai.EvidenceRecoveryStep(nil), trace.Steps...)
	}
	if len(trace.Seen) > 0 {
		copyTrace.Seen = append([]string(nil), trace.Seen...)
	}
	if len(trace.PendingRequests) > 0 {
		copyTrace.PendingRequests = append([]ai.EvidenceRequest(nil), trace.PendingRequests...)
	}
	if len(trace.RemainingGaps) > 0 {
		copyTrace.RemainingGaps = append([]string(nil), trace.RemainingGaps...)
	}
	return &copyTrace
}

func rehydrateTraceReferences(resolver *repositoryEvidenceResolver, trace ai.EvidenceRecoveryTrace) []ai.RepositorySourceReference {
	if resolver == nil || resolver.index == nil || len(trace.Steps) == 0 {
		return nil
	}
	seen := map[string]bool{}
	var out []ai.RepositorySourceReference
	for _, step := range trace.Steps {
		for _, status := range step.RequestStatuses {
			switch strings.ToLower(strings.TrimSpace(status.Status)) {
			case "supplied", "already_supplied", "partial":
			default:
				continue
			}
			for _, target := range status.Targets {
				if len(out) >= maxRepositoryEvidenceReferences {
					return out
				}
				if strings.TrimSpace(target.FilePath) == "" || target.Line < 1 || target.EndLine < target.Line {
					continue
				}
				p := normalizeRelativePath(target.FilePath)
				if p == "" {
					continue
				}
				src := resolver.source(p)
				if src.reason != "" || strings.TrimSpace(src.code) == "" {
					continue
				}
				lines := strings.Split(strings.ReplaceAll(src.code, "\r\n", "\n"), "\n")
				if target.EndLine > len(lines) {
					continue
				}
				code := strings.Join(lines[target.Line-1:target.EndLine], "\n")
				if strings.TrimSpace(code) == "" {
					continue
				}
				ref := ai.RepositorySourceReference{
					Kind:          "recovered_source_context",
					Symbol:        strings.TrimSpace(target.Symbol),
					FilePath:      p,
					Line:          target.Line,
					EndLine:       target.EndLine,
					FocusLine:     target.Line,
					Code:          code,
					Applicability: "revalidated exact selected source interval from prior evidence_recovery checkpoint; independently verify invocation, guards and all verdict facets",
				}
				fp := ai.EvidenceReferenceFingerprint(ref)
				if seen[fp] {
					continue
				}
				seen[fp] = true
				out = append(out, ref)
			}
		}
	}
	return out
}

func isRetryableEvidenceRecoveryStop(stopReason string) bool {
	switch strings.ToLower(strings.TrimSpace(stopReason)) {
	case "request_failed", "queue_retry_exhausted", "invalid_output":
		return true
	default:
		return false
	}
}
