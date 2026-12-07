package ai

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"math"
	"strings"
)

// One replaceable checkpoint per job, bound to both source and audit policy.
// Packet is the exact bounded source window, not an entire repository copy.
type BusinessChainState struct {
	Limits            BusinessChainLimits   `json:"limits"`
	Policy            string                `json:"policy"`
	SourceFingerprint string                `json:"source_fingerprint"`
	Result            BusinessChainResult   `json:"result"`
	Round             int                   `json:"round"`
	Packet            BusinessChainPacket   `json:"packet"`
	Working           businessChainDecision `json:"working"`
	DecisionReady     bool                  `json:"decision_ready"`
	RoundRepairs      int                   `json:"round_repairs"`
	Seen              []string              `json:"seen,omitempty"`
	SourceGaps        []string              `json:"source_gaps,omitempty"`
	Feedback          []string              `json:"feedback,omitempty"`
	FeedbackSeen      []string              `json:"feedback_seen,omitempty"`
	Continuations     []EvidenceRequest     `json:"continuations,omitempty"`
	FeedbackUsed      bool                  `json:"feedback_used"`
	ReconcileUsed     bool                  `json:"reconcile_used"`
	PlanRepairUsed    bool                  `json:"plan_repair_used"`
	// FailedLookups holds request identities (kind|symbol|file) whose lookup
	// ended in a terminal local miss; they are never looked up again.
	FailedLookups      []string `json:"failed_lookups,omitempty"`
	HadRoundTruncation bool     `json:"had_round_truncation,omitempty"`
	SplitSubCalls      int      `json:"split_sub_calls,omitempty"`
}

// IsBusinessChainHardExecutionStop reports stop reasons caused by genuine
// execution, persistence, cancellation or verified missing-upload errors that
// must always mark the stage partial (completed_with_warnings).
func IsBusinessChainHardExecutionStop(primaryReason string) bool {
	switch primaryReason {
	case "request", "checkpoint", "interrupted", "source_not_in_scan", "source":
		return true
	default:
		return false
	}
}

// IsBusinessChainResidualContractOrOutputStop reports residual model truncation
// or contract validation stops remaining after in-stage dead-letter drain.
func IsBusinessChainResidualContractOrOutputStop(primaryReason string) bool {
	return primaryReason == "output" || primaryReason == "contract"
}

// BusinessChainCohortOptionAAllowsInconclusive enforces Option A: on cohorts of
// at least 20 chains with zero hard execution errors, bounded evidence stops
// plus at most 2 (and <= 5%) residual output/contract long-tail chains are
// surfaced as first-class inconclusive notices rather than stage-level warnings.
func BusinessChainCohortOptionAAllowsInconclusive(totalChains, executionFailures, residualContractOrTrunc int) bool {
	return totalChains >= 20 &&
		executionFailures == 0 &&
		residualContractOrTrunc <= 2 &&
		residualContractOrTrunc*20 <= totalChains
}

// BusinessChainClosureRate computes completed / (planned - external_only_incomplete)
// rounded to 4 decimal places.
func BusinessChainClosureRate(planned, completed, externalOnlyIncomplete int) float64 {
	if planned <= 0 {
		return 0
	}
	denomin := planned - externalOnlyIncomplete
	if denomin <= 0 {
		return 1
	}
	if completed <= 0 {
		return 0
	}
	if completed >= denomin {
		return 1
	}
	return math.Round(float64(completed)*10000/float64(denomin)) / 10000
}

type AuditFailure struct {
	Code       string `json:"code,omitempty"`
	Kind       string `json:"kind"`
	NextAction string `json:"next_action"`
	Retryable  bool   `json:"retryable"`
}

func classifyAuditFailure(gaps []string) *AuditFailure {
	for _, gap := range gaps {
		if businessChainGapCode(gap) == "provider_finish_content_filter" {
			return &AuditFailure{Code: businessChainGapCode(gap), Kind: "content_filter", NextAction: "review_provider_policy", Retryable: false}
		}
	}
	var codes []string
	for _, gap := range gaps {
		code, _, _ := strings.Cut(strings.TrimSpace(gap), ":")
		codes = append(codes, "_"+code+"_")
	}
	for _, rule := range []struct {
		match, kind, action string
		retry               bool
	}{
		{"checkpoint_write_failed", "checkpoint", "repair_checkpoint_storage", true},
		{"budget", "budget_exhausted", "review_remaining_evidence", false},
		{"round_limit", "budget_exhausted", "review_remaining_evidence", false},
		{"input_limit", "input_budget", "repack_source_window", true},
		{"interrupted", "interrupted", "resume_checkpoint", true},
		{"cancel", "interrupted", "resume_checkpoint", true},
		{"truncated", "output_truncated", "split_dimensions", true},
		{"contract", "contract", "repair_failed_dimensions", true},
		{"invalid", "contract", "repair_failed_dimensions", true},
		{"chain_source_not_in_scan", "source_not_in_scan", "provide_missing_source", false},
		{"no_new", "retrieval_stalled", "refine_source_target", false},
		{"unclosed", "unclosed_evidence", "needs_review", false},
		{"request", "request_failed", "retry_with_remaining_budget", true},
		{"provider", "provider_failed", "retry_with_remaining_budget", true},
		{"gateway", "transport", "retry_with_remaining_budget", true},
		{"queue", "queue", "retry_with_remaining_budget", true},
		{"chain_external_evidence_required", "external_evidence", "supply_external_evidence", false},
	} {
		for _, code := range codes {
			if strings.Contains(code, "_"+rule.match+"_") || rule.match == "cancel" && (code == "_lookup_cancelled_" || code == "_context_canceled_") {
				return &AuditFailure{Code: strings.Trim(code, "_"), Kind: rule.kind, NextAction: rule.action, Retryable: rule.retry}
			}
		}
	}
	if len(gaps) > 0 {
		// Legacy checkpoints may contain only raw external facts, possibly
		// alongside earlier-round navigation misses (reference_not_found /
		// inventory_not_found). Require at least one genuine external fact and
		// no blocking local misses before classifying as external_evidence.
		hasExternal := false
		allExternal := true
		externalCode := ""
		for i, gap := range gaps {
			code := businessChainGapCode(gap)
			if strings.HasPrefix(code, "runtime_") || strings.HasPrefix(code, "external_") || isVendorOutsideSelectionGap(gap) {
				hasExternal = true
				if externalCode == "" {
					externalCode = strings.Trim(codes[i], "_")
				}
				continue
			}
			if isHistoricalNavigationMissGap(gap) {
				continue
			}
			allExternal = false
			break
		}
		if allExternal && hasExternal {
			return &AuditFailure{Code: externalCode, Kind: "external_evidence", NextAction: "needs_review", Retryable: false}
		}
		return &AuditFailure{Code: strings.Trim(codes[0], "_"), Kind: "source_gap", NextAction: "inspect_missing_source", Retryable: false}
	}
	return nil
}

var errBusinessChainProviderBudget = errors.New("chain_provider_request_budget")
var errBusinessChainTokenBudget = errors.New("chain_token_budget")

// Count actual adapter attempts too, including transport/completion recovery.
// Reserve durably before sending so a process crash cannot reset spent budget.
const businessChainMaxProviderCalls = businessChainMaxCalls * 3
const businessChainMaxReservedTokens = 512000

type businessChainBudgetAdapter struct {
	LLMAdapter
	limits BusinessChainLimits
	result *BusinessChainResult
	save   func() error
}

func (a *businessChainBudgetAdapter) PromptBudget() PromptBudget {
	return AdapterPromptBudget(a.LLMAdapter)
}

func (a *businessChainBudgetAdapter) remainingBudget() int {
	return max(0, a.effectiveLimits().MaxReservedTokens-a.result.ReservedTokens)
}

// Plan against the same hard reservation enforced before each physical call.
// Keep completion capacity intact; trim navigation overhead before source.
func (a *businessChainBudgetAdapter) remainingInputBudget() int {
	b := AdapterPromptBudget(a.LLMAdapter)
	return max(0, min(b.MaxInput, a.remainingBudget()-b.MaxOutput))
}
func (a *businessChainBudgetAdapter) Chat(ctx context.Context, messages []Message) (string, error) {
	if a.LLMAdapter == nil {
		return "", errors.New("LLM adapter is nil")
	}
	if a.result.ProviderCalls >= a.effectiveLimits().MaxProviderCalls {
		return "", errBusinessChainProviderBudget
	}
	// Conservative upper bound, not billed usage: reserve prompt estimate plus
	// effective maximum completion for every physical attempt, including retries.
	// Completion recovery may raise the request limit above the configured one.
	inputEstimate := EstimateMessageTokens(messages)
	tokens := inputEstimate + requestCompletionTokens(ctx, AdapterPromptBudget(a.LLMAdapter).MaxOutput)
	if tokens > a.effectiveLimits().MaxReservedTokens-a.result.ReservedTokens {
		return "", errBusinessChainTokenBudget
	}
	a.result.ReservedTokens += tokens
	a.result.ProviderCalls++
	if err := a.save(); err != nil {
		return "", err
	}
	requestCtx, usage := observeBusinessChainUsage(ctx)
	response, err := a.LLMAdapter.Chat(requestCtx, messages)
	if observed, ok := ctx.Value(completionObservationContextKey{}).(*completionObservation); ok && observed.truncated && strings.TrimSpace(response) == "" && err == nil {
		err = errEmptyCompletionTruncated
	}
	truncated := false
	if observed, ok := ctx.Value(completionObservationContextKey{}).(*completionObservation); ok {
		truncated = observed.truncated
	}
	if err == nil && !truncated && strings.TrimSpace(response) != "" {
		if unused := usage.unusedReservation(tokens); unused > 0 {
			a.result.ReservedTokens -= unused
			if saveErr := a.save(); saveErr != nil {
				// A failed settlement must not create reusable in-memory credit.
				a.result.ReservedTokens += unused
				return "", saveErr
			}
		}
	}
	return response, err
}

func businessChainRequestFailure(err error) string {
	if errors.Is(err, errBusinessChainProviderBudget) {
		return "chain_provider_request_budget"
	}
	if errors.Is(err, errBusinessChainTokenBudget) {
		return "chain_token_budget"
	}
	if err != nil && strings.Contains(err.Error(), "checkpoint_write_failed") {
		return "checkpoint_write_failed"
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return "stage_interrupted"
	}
	return recoveryRequestFailureKind(err)
}

// Reasoning and JSON share the provider's output budget. Recover observed
// exhaustion before splitting dimensions; a smaller schema alone cannot fix
// a reply that spends the entire allowance on reasoning. Every recovery call
// still passes through the durable physical-attempt/token budget above.
func chatBusinessChainObserved(ctx context.Context, llm LLMAdapter, messages []Message) (string, error, bool) {
	if ctx == nil {
		ctx = context.Background()
	}
	meta := llmRequestMetadata(ctx)
	if meta.PromptPrefixTokens == 0 && len(messages) > 0 {
		if prefix := businessChainPromptPrefix(messages); prefix != "" {
			sum := sha256.Sum256([]byte(prefix))
			meta.PromptPrefixTokens = EstimateTextTokens(prefix)
			meta.PromptPrefixHash = fmt.Sprintf("%x", sum[:6])
			if meta.Stage == "" {
				meta.Stage = "business_chain_audit"
			}
			ctx = WithLLMRequestMetadata(ctx, meta)
		}
	}
	return chatWithCompletionRecoveryObserved(ctx, llm, messages, ChatWithTransientRetry)
}

func (a *businessChainBudgetAdapter) effectiveLimits() BusinessChainLimits {
	limits, _ := NormalizeBusinessChainLimits(a.limits)
	return limits
}
