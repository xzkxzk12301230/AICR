package ai

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
)

type customProviderChainAdapter struct {
	name   string
	budget PromptBudget
	mu     sync.Mutex
	calls  int
	reply  func(ctx context.Context, messages []Message, call int) (string, error)
}

func (a *customProviderChainAdapter) Name() string {
	if a.name != "" {
		return a.name
	}
	return "openai"
}

func (a *customProviderChainAdapter) PromptBudget() PromptBudget {
	if a.budget.ContextWindow > 0 {
		return a.budget
	}
	return NewPromptBudget(128000, 16384)
}

func (a *customProviderChainAdapter) ChatStream(context.Context, []Message, func(string)) error {
	return nil
}

func (a *customProviderChainAdapter) Chat(ctx context.Context, messages []Message) (string, error) {
	a.mu.Lock()
	a.calls++
	call := a.calls
	a.mu.Unlock()
	return a.reply(ctx, messages, call)
}

func TestChain1202LexicalJSONRepairInBusinessChainContract(t *testing.T) {
	input := chainFixtureInput()
	packet := input.PrepareBusinessChain(context.Background(), input.BusinessChainJobs[0], 4096)
	evID := sourceEvidenceID(packet.References[0])

	// Reproduces 7fba33c3 / 8528ae10: unescaped inner quotes, raw newline/tab, and regex backslashes (\d, \$).
	var checkItems []string
	for i, dim := range businessChainDimensions {
		reason := fmt.Sprintf("已核对源码 %s", dim)
		if i == 0 {
			reason = "调用 client.post(\"/api/v1\", \"json\") 且正则 /^\\d+\\$/ 校验\n并检查 \"owner\" 字段\t无越权"
		}
		checkItems = append(checkItems, fmt.Sprintf(
			`{"dimension":%q,"status":"no_issue_observed","reason":"%s","evidence":[{"evidence_id":%q,"evidence_line":1,"role":"entry"}]}`,
			dim, reason, evID,
		))
	}
	malformed := fmt.Sprintf(`{"job_id":"test-chain","checks":[%s],"findings":[],"evidence_requests":[]}`, strings.Join(checkItems, ","))
	if json.Valid([]byte(malformed)) {
		t.Fatal("fixture must be invalid standard JSON before lexical repair")
	}

	t.Run("bare and fenced malformed JSON decode with zero retry calls", func(t *testing.T) {
		for _, wrapped := range []string{
			malformed,
			"```json\n" + malformed + "\n```\n\n补充说明：参考数组 `[1, 2]`。",
		} {
			adapter := &customProviderChainAdapter{
				reply: func(_ context.Context, _ []Message, _ int) (string, error) {
					return wrapped, nil
				},
			}
			res := RunBusinessChainAudits(context.Background(), adapter, input)[0]
			if res.Status != "completed" || res.Calls != 1 || res.ProviderCalls != 1 || res.Repairs != 0 {
				t.Fatalf("expected 1-call zero-retry completion, got %+v", res)
			}
		}
	})

	t.Run("competing wrong-job root and truncated fragment still rejected", func(t *testing.T) {
		competing := "```json\n" + malformed + "\n```\n" + `{"job_id":"other-chain","checks":[]}`
		if _, ok := decodeBusinessChainDecision(competing, "test-chain"); ok {
			t.Fatal("competing root accepted after lexical repair")
		}
		truncated := malformed[:len(malformed)-12]
		if _, ok := decodeBusinessChainDecision(truncated, "test-chain"); ok {
			t.Fatal("truncated JSON fragment accepted")
		}
	})
}

func TestChain1202TruncationSplitAccountingAndMisclassificationFix(t *testing.T) {
	t.Run("empty reasoning truncation split does not exhaust logical MaxCalls across rounds", func(t *testing.T) {
		input := chainFixtureInput()
		input.BusinessChainLimits = BusinessChainLimits{MaxRounds: 6, MaxCalls: 3, MaxProviderCalls: 30, MaxReservedTokens: 512000}
		lookups := 0
		input.ResolveFindingEvidence = func(_ context.Context, _ FindingInput, reqs []EvidenceRequest) EvidenceLookupResult {
			lookups++
			return EvidenceLookupResult{
				Complete:   true,
				References: []RepositorySourceReference{{FilePath: reqs[0].FilePath, Line: 1, EndLine: 1, Code: "enforceTenant(actor);"}},
			}
		}
		adapter := &customProviderChainAdapter{
			name: "fixture", // avoid compatible 4-hop completion recovery so we test pure chain split accounting
			reply: func(ctx context.Context, messages []Message, _ int) (string, error) {
				d, dims := incrementalReply(messages)
				if len(dims) > 3 {
					markCompletionTruncated(ctx)
					return "", nil // empty reasoning truncation
				}
				if lookups == 0 {
					for i := range d.Checks {
						if d.Checks[i].Dimension == "tenant_isolation" {
							d.Checks[i].Status = "unknown"
							d.Checks[i].Evidence = nil
						}
					}
					d.Requests = []EvidenceRequest{{Kind: "policy", FilePath: "tenant.java", Line: 1, EndLine: 1}}
				}
				return encodedChain(d), nil
			},
		}
		res := RunBusinessChainAudits(context.Background(), adapter, input)[0]
		// Round 0: 1 initial 6-dim empty truncation + 3x2-dim split = 4 calls (1 logical round call).
		// Round 1 (hadRoundTruncation=true): proactive 3+3 split = 2 calls (1 logical round call).
		// Total logical calls = 2 (< MaxCalls=3), so MaxCalls=3 is never exhausted by split sub-calls!
		if res.Status != "completed" || res.Calls != 6 || res.ProviderCalls != 6 {
			t.Fatalf("expected completed across 2 rounds under MaxCalls=3 (Calls=6, ProviderCalls=6), got %+v", res)
		}
	})

	t.Run("provider budget ceiling mid-split reports chain_provider_request_budget never invalid_check_contract", func(t *testing.T) {
		input := chainFixtureInput()
		input.BusinessChainLimits = BusinessChainLimits{MaxRounds: 4, MaxCalls: 6, MaxProviderCalls: 3, MaxReservedTokens: 512000}
		adapter := &customProviderChainAdapter{
			name: "fixture",
			reply: func(ctx context.Context, messages []Message, _ int) (string, error) {
				d, dims := incrementalReply(messages)
				if len(dims) == 6 {
					markCompletionTruncated(ctx)
					return "", nil
				}
				return encodedChain(d), nil
			},
		}
		res := RunBusinessChainAudits(context.Background(), adapter, input)[0]
		if res.Status == "completed" {
			t.Fatalf("expected incomplete when MaxProviderCalls=3 cannot finish 6 dimensions, got %+v", res)
		}
		if containsChainString(res.Gaps, "invalid_check_contract") {
			t.Fatalf("unqueried split dimensions misclassified as invalid_check_contract: %+v", res)
		}
		if !containsChainString(res.Gaps, "chain_provider_request_budget") {
			t.Fatalf("expected chain_provider_request_budget gap, got %+v", res)
		}
	})
}

func TestChain1202ProactiveHeavyPromptSplittingAndSyntaxRetry(t *testing.T) {
	t.Run("heavy prompt >32K tokens proactively evaluates in 3+3 slices", func(t *testing.T) {
		input := chainFixtureInput()
		heavyCode := "return service.read(key);\n// " + strings.Repeat("heavyContextTokenWord ", 9000)
		input.PrepareBusinessChain = func(context.Context, BusinessChainJob, int) BusinessChainPacket {
			return BusinessChainPacket{
				References: []RepositorySourceReference{
					{FilePath: "entry.java", Line: 1, EndLine: 2, Code: heavyCode},
				},
			}
		}
		var sliceSizes []int
		adapter := &customProviderChainAdapter{
			budget: NewPromptBudget(200000, 16384),
			reply: func(_ context.Context, messages []Message, _ int) (string, error) {
				d, dims := incrementalReply(messages)
				sliceSizes = append(sliceSizes, len(dims))
				return encodedChain(d), nil
			},
		}
		res := RunBusinessChainAudits(context.Background(), adapter, input)[0]
		if res.Status != "completed" || res.Calls != 2 || res.ProviderCalls != 2 {
			t.Fatalf("expected proactive 3+3 split (2 slice calls, 1 logical round), got %+v slices=%v", res, sliceSizes)
		}
		if len(sliceSizes) != 2 || sliceSizes[0] != 3 || sliceSizes[1] != 3 {
			t.Fatalf("expected slice sizes [3, 3], got %v", sliceSizes)
		}
	})

	t.Run("non-truncated syntax error in paired repair narrows to 1-dimension retry", func(t *testing.T) {
		input := chainFixtureInput()
		adapter := &customProviderChainAdapter{
			name: "fixture",
			reply: func(_ context.Context, messages []Message, call int) (string, error) {
				d, dims := incrementalReply(messages)
				switch call {
				case 1:
					// Initial 6-dim call has 2 invalid check IDs so paired repair (width=2) runs.
					d.Checks[0].Evidence[0].EvidenceID = "bad-id-1"
					d.Checks[1].Evidence[0].EvidenceID = "bad-id-2"
					return encodedChain(d), nil
				case 2:
					// Paired repair (width=2) hits a non-truncated syntax error!
					return `{"job_id":"test-chain","checks":[broken_syntax`, nil
				default:
					if len(dims) != 1 {
						t.Fatalf("expected narrowed single-dimension syntax retry on call %d, got dims=%v", call, dims)
					}
					return encodedChain(d), nil
				}
			},
		}
		res := RunBusinessChainAudits(context.Background(), adapter, input)[0]
		if res.Status != "completed" || len(res.Checks) != 6 {
			t.Fatalf("expected single-dimension syntax retry to recover and complete, got %+v", res)
		}
	})
}

func TestChain1202ResidualChainSourcePartialClosesDecidedChain(t *testing.T) {
	// Reproduces dd757e29 (coreApi.js:30): Round 0 broad search_files sets !Complete -> chain_source_partial,
	// Round 1 decides all 6 checks from supplied references with no remaining requests or continuations.
	input := chainFixtureInput()
	lookups := 0
	input.ResolveFindingEvidence = func(_ context.Context, _ FindingInput, _ []EvidenceRequest) EvidenceLookupResult {
		lookups++
		return EvidenceLookupResult{
			Complete: false, // broad directory search capped without specific source_window gap
			References: []RepositorySourceReference{
				{FilePath: "coreApi.js", Line: 30, EndLine: 31, Code: "export function listItems() {\n  return axios.get('/items');"},
			},
		}
	}
	adapter := &customProviderChainAdapter{
		name: "fixture",
		reply: func(_ context.Context, messages []Message, call int) (string, error) {
			d, _ := incrementalReply(messages)
			if call == 1 {
				d.Checks[0].Status = "unknown"
				d.Checks[0].Evidence = nil
				d.Requests = []EvidenceRequest{{Kind: "search_files", FilePath: "src", Symbol: "coreApi"}}
			}
			return encodedChain(d), nil
		},
	}
	res := RunBusinessChainAudits(context.Background(), adapter, input)[0]
	if res.Status != "completed" || res.CompletionBasis != "decided_within_packed_window" {
		t.Fatalf("expected completed with decided_within_packed_window, got %+v", res)
	}

	// Safety check: an unknown check with chain_source_partial must still fail with unclosed_business_checks.
	unknownAdapter := &customProviderChainAdapter{
		name: "fixture",
		reply: func(_ context.Context, messages []Message, call int) (string, error) {
			d, _ := incrementalReply(messages)
			d.Checks[0].Status = "unknown"
			d.Checks[0].Evidence = nil
			if call == 1 {
				d.Requests = []EvidenceRequest{{Kind: "search_files", FilePath: "src", Symbol: "coreApi"}}
			}
			return encodedChain(d), nil
		},
	}
	incompleteRes := RunBusinessChainAudits(context.Background(), unknownAdapter, input)[0]
	if incompleteRes.Status == "completed" || !containsChainString(incompleteRes.Gaps, "unclosed_business_checks") {
		t.Fatalf("unknown check with chain_source_partial must remain incomplete, got %+v", incompleteRes)
	}
}

func TestChain1202InStageDeadLetterDrainClosesResidualChains(t *testing.T) {
	input := chainFixtureInput()
	input.BusinessChainJobs = []BusinessChainJob{
		{ID: "trunc-chain", Entry: input.BusinessChainJobs[0].Entry},
		{ID: "contract-chain", Entry: input.BusinessChainJobs[0].Entry},
	}
	savedStates := map[string]BusinessChainState{}
	var stateMu sync.Mutex
	input.SaveBusinessChainState = func(s BusinessChainState) error {
		stateMu.Lock()
		savedStates[s.Result.JobID] = s
		stateMu.Unlock()
		return nil
	}
	var progressEvents []BusinessChainProgress
	input.BusinessChainProgress = func(p BusinessChainProgress) {
		progressEvents = append(progressEvents, p)
	}

	sawThinkingDisabled := map[string]bool{}
	adapter := &customProviderChainAdapter{
		name: "openai",
		reply: func(ctx context.Context, messages []Message, _ int) (string, error) {
			var payload struct {
				JobID string   `json:"job_id"`
				Dims  []string `json:"requested_dimensions"`
			}
			_ = json.Unmarshal([]byte(messages[len(messages)-1].Content), &payload)
			if thinkingDisabledRequested(ctx) && len(payload.Dims) == 1 {
				stateMu.Lock()
				sawThinkingDisabled[payload.JobID] = true
				stateMu.Unlock()
				d, _ := incrementalReply(messages)
				return encodedChain(d), nil
			}
			if payload.JobID == "trunc-chain" {
				markCompletionTruncated(ctx)
				return `{"job_id":"trunc-chain","checks":[`, nil
			}
			return `{"job_id":"contract-chain","checks":"wrong_shape"}`, nil
		},
	}

	results := RunBusinessChainAudits(context.Background(), adapter, input)
	for _, r := range results {
		if r.Status != "completed" || r.CompletionBasis != "dead_letter_drain" || len(r.Checks) != 6 {
			t.Fatalf("expected dead-letter drain to close %s, got %+v", r.JobID, r)
		}
		if !sawThinkingDisabled[r.JobID] {
			t.Fatalf("expected thinking-disabled 1-dim drain for %s", r.JobID)
		}
		if savedStates[r.JobID].Result.Status != "completed" {
			t.Fatalf("checkpoint not updated after drain for %s: %+v", r.JobID, savedStates[r.JobID].Result)
		}
	}
	lastProgress := progressEvents[len(progressEvents)-1]
	if lastProgress.Completed != 2 || lastProgress.Failed != 0 {
		t.Fatalf("expected final progress Completed=2 Failed=0, got %+v", lastProgress)
	}
}

func TestChain1202OptionAInconclusiveThresholdAndAdaptiveLimits(t *testing.T) {
	t.Run("AdaptiveBusinessChainLimits raises live defaults without breaking DefaultBusinessChainLimits", func(t *testing.T) {
		for _, name := range []string{"MAX_ROUNDS", "MAX_CALLS", "MAX_PROVIDER_CALLS", "MAX_RESERVED_TOKENS"} {
			t.Setenv("AICR_BUSINESS_CHAIN_"+name, "")
		}
		if def := DefaultBusinessChainLimits(); def != (BusinessChainLimits{12, 14, 42, 512000}) {
			t.Fatalf("DefaultBusinessChainLimits mutated: %+v", def)
		}
		adaptive := AdaptiveBusinessChainLimits(DefaultBusinessChainLimits(), `{}`, 128000)
		if adaptive != (BusinessChainLimits{MaxRounds: 12, MaxCalls: 16, MaxProviderCalls: 60, MaxReservedTokens: 2048000}) {
			t.Fatalf("unexpected AdaptiveBusinessChainLimits: %+v", adaptive)
		}
		explicit := AdaptiveBusinessChainLimits(BusinessChainLimits{MaxRounds: 12, MaxCalls: 10, MaxProviderCalls: 25, MaxReservedTokens: 512000}, `{"business_chain_limits":{"max_calls":10,"max_provider_calls":25}}`, 128000)
		if explicit.MaxCalls != 10 || explicit.MaxProviderCalls != 25 {
			t.Fatalf("explicit task overrides ignored: %+v", explicit)
		}
	})

	makeCohortInput := func(total int, completedIDs map[string]BusinessChainResult) AgentInput {
		in := chainFixtureInput()
		in.BusinessChainJobs = nil
		in.CompletedBusinessChains = completedIDs
		for i := 0; i < total; i++ {
			id := fmt.Sprintf("chain-%03d", i)
			in.BusinessChainJobs = append(in.BusinessChainJobs, BusinessChainJob{
				ID:    id,
				Entry: FunctionSecuritySummary{ID: id, FilePath: "entry.java", Line: 1},
			})
		}
		return in
	}

	t.Run("Option A satisfied (40 chains, 2 residual contract/output = 5%, 0 exec errors) -> Partial=false + notice + findings retained", func(t *testing.T) {
		done := map[string]BusinessChainResult{}
		for i := 0; i < 36; i++ {
			id := fmt.Sprintf("chain-%03d", i)
			done[id] = BusinessChainResult{JobID: id, Status: "completed"}
		}
		input := makeCohortInput(40, done)
		input.ResolveFindingEvidence = func(_ context.Context, _ FindingInput, _ []EvidenceRequest) EvidenceLookupResult {
			return EvidenceLookupResult{Complete: true} // triggers no_new_chain_source
		}
		adapter := &chainAuditFixture{
			respond: func(id string, _ BusinessChainPacket) string {
				switch id {
				case "chain-036", "chain-037":
					// 2 bounded evidence exhaustion stops (no_new_chain_source), one with a candidate finding!
					var findings []FindingInput
					firstStatus := "unknown"
					if id == "chain-036" {
						firstStatus = "candidate"
						findings = []FindingInput{{
							Title:       "对象归属校验缺失",
							Description: "发现疑似越权读取候选",
							FilePath:    "repo.java",
							LineNumber:  7,
							CodeSnippet: "return database.read(key);",
							CWE:         "CWE-639",
						}}
					}
					var resp map[string]interface{}
					_ = json.Unmarshal([]byte(chainFixtureReply(id, firstStatus, findings)), &resp)
					checks := resp["checks"].([]interface{})
					checks[1].(map[string]interface{})["status"] = "unknown"
					resp["evidence_requests"] = []EvidenceRequest{{Kind: "source", FilePath: "missing.java"}}
					raw, _ := json.Marshal(resp)
					return string(raw)
				default:
					// 2 residual contract failures (<= 2 and 2/40 = 5% <= 5%)
					return `{"job_id":"wrong-job","checks":[]}`
				}
			},
		}

		out, err := (&ScannerAgent{llm: adapter}).executeWithBusinessChains(context.Background(), input)
		if err != nil {
			t.Fatal(err)
		}
		if partial, _ := agentOutputPartial(out); partial {
			t.Fatalf("Option A cohort must not set partial=true: %+v", out.Metadata)
		}
		notice, _ := out.Metadata["business_chain_inconclusive_notice"].(string)
		if !strings.Contains(notice, "inconclusive") || !strings.Contains(notice, "90.0%") {
			t.Fatalf("expected business_chain_inconclusive_notice with 90.0%% closure rate, got %q", notice)
		}
		if len(out.Findings) != 1 {
			t.Fatalf("candidate finding from inconclusive chain was dropped: %+v", out.Findings)
		}
		audit := out.Metadata["business_chain_audit"].(map[string]interface{})
		if audit["status"] != "inconclusive" || audit["inconclusive_count"] != 4 || audit["execution_failed_count"] != 0 || audit["closure_rate"] != 0.9 {
			t.Fatalf("unexpected business_chain_audit metadata: %+v", audit)
		}
	})

	t.Run("Option A exceeded (>5% on 30 chains, >2 on 100 chains, or 1 request failure) -> Partial=true", func(t *testing.T) {
		// Case 1: 2/30 = 6.67% > 5%
		done30 := map[string]BusinessChainResult{}
		for i := 0; i < 28; i++ {
			id := fmt.Sprintf("chain-%03d", i)
			done30[id] = BusinessChainResult{JobID: id, Status: "completed"}
		}
		in30 := makeCohortInput(30, done30)
		adapterContract := &chainAuditFixture{respond: func(string, BusinessChainPacket) string { return `{"job_id":"wrong","checks":[]}` }}
		out30, err := (&ScannerAgent{llm: adapterContract}).executeWithBusinessChains(context.Background(), in30)
		if err != nil {
			t.Fatal(err)
		}
		if partial, _ := agentOutputPartial(out30); !partial {
			t.Fatalf("expected partial=true when 2/30 (6.67%% > 5%%) fail contract: %+v", out30.Metadata)
		}

		// Case 2: 3/100 = 3% <= 5%, but 3 > 2
		done100 := map[string]BusinessChainResult{}
		for i := 0; i < 97; i++ {
			id := fmt.Sprintf("chain-%03d", i)
			done100[id] = BusinessChainResult{JobID: id, Status: "completed"}
		}
		in100 := makeCohortInput(100, done100)
		out100, err := (&ScannerAgent{llm: adapterContract}).executeWithBusinessChains(context.Background(), in100)
		if err != nil {
			t.Fatal(err)
		}
		if partial, _ := agentOutputPartial(out100); !partial {
			t.Fatalf("expected partial=true when 3/100 (> 2 chains) fail contract: %+v", out100.Metadata)
		}

		// Case 3: 1/40 hard request failure
		done40 := map[string]BusinessChainResult{}
		for i := 0; i < 39; i++ {
			id := fmt.Sprintf("chain-%03d", i)
			done40[id] = BusinessChainResult{JobID: id, Status: "completed"}
		}
		in40 := makeCohortInput(40, done40)
		errAdapter := &customProviderChainAdapter{
			name: "fixture",
			reply: func(context.Context, []Message, int) (string, error) {
				return "", fmt.Errorf("provider request rejected: 400 invalid request")
			},
		}
		out40, err := (&ScannerAgent{llm: errAdapter}).executeWithBusinessChains(context.Background(), in40)
		if err != nil {
			t.Fatal(err)
		}
		if partial, _ := agentOutputPartial(out40); !partial {
			t.Fatalf("expected partial=true on 1/40 hard request failure: %+v", out40.Metadata)
		}
	})
}
