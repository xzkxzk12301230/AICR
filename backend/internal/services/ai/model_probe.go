package ai

// Frozen first-response experiments deliberately bypass recovery, retrieval,
// caches and learned verdicts. They measure model output behavior, not full-scan
// recall. Production prompts and transport parsers remain shared.
import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

type ModelProbeCase struct {
	ID      string       `json:"id"`
	Stage   string       `json:"stage"`
	Finding FindingInput `json:"finding"`
}

type ModelProbePlan struct {
	Axis               string           `json:"axis,omitempty"`
	BaselineOutput     int              `json:"baseline_output_tokens,omitempty"`
	TreatmentOutput    int              `json:"treatment_output_tokens,omitempty"`
	Policy             string           `json:"policy"`
	SourceTasks        []string         `json:"source_tasks"`
	SourceFingerprints []string         `json:"source_fingerprints"`
	SourceConditions   json.RawMessage  `json:"source_conditions,omitempty"`
	Cases              []ModelProbeCase `json:"cases"`
	BaselineModel      string           `json:"baseline_model"`
	TreatmentModel     string           `json:"treatment_model"`
	MaxOutput          int              `json:"max_output_tokens"`
	ContextWindow      int              `json:"context_window"`
	Repeats            int              `json:"repeats"`
	MaxRequests        int              `json:"max_requests"`
}

type PreparedModelProbe struct {
	Plan              ModelProbePlan `json:"plan"`
	PlanSHA256        string         `json:"plan_sha256"`
	PromptSHA256      []string       `json:"prompt_sha256"`
	EstimatedInput    []int          `json:"estimated_input_tokens"`
	Requests          int            `json:"planned_requests"`
	MaxReservedTokens int64          `json:"maximum_reserved_tokens_estimate"`
	Messages          [][]Message    `json:"-"`
}

type ModelProbeObservation struct {
	OutputTokens            int    `json:"max_output_tokens"`
	ReportedInputTokens     *int   `json:"reported_input_tokens,omitempty"`
	ReportedOutputTokens    *int   `json:"reported_output_tokens,omitempty"`
	ReportedReasoningTokens *int   `json:"reported_reasoning_tokens,omitempty"`
	CaseID                  string `json:"case_id"`
	Stage                   string `json:"stage"`
	Arm                     string `json:"arm"`
	Model                   string `json:"model"`
	Repeat                  int    `json:"repeat"`
	Order                   int    `json:"order"`
	PromptSHA256            string `json:"prompt_sha256"`
	Outcome                 string `json:"outcome"`
	Milliseconds            int64  `json:"milliseconds"`
	BodyChars               int    `json:"body_chars"`
	ReasoningChars          int    `json:"reasoning_chars"`
	Decision                string `json:"raw_decision,omitempty"`
	GuardedDecision         string `json:"guarded_decision,omitempty"`
	GuardReason             string `json:"guard_reason,omitempty"`
	Response                string `json:"response,omitempty"`
	ErrorClass              string `json:"error_class,omitempty"`
}

type probeCapture struct {
	messages []Message
	cancel   context.CancelFunc
	budget   PromptBudget
}

func (a *probeCapture) Name() string               { return "probe_capture" }
func (a *probeCapture) PromptBudget() PromptBudget { return a.budget }
func (a *probeCapture) Chat(_ context.Context, m []Message) (string, error) {
	if a.messages == nil {
		a.messages = append([]Message(nil), m...)
	}
	a.cancel()
	return "", context.Canceled
}
func (a *probeCapture) ChatStream(ctx context.Context, m []Message, _ func(string)) error {
	_, err := a.Chat(ctx, m)
	return err
}

func probeHash(v interface{}) string {
	b, _ := json.Marshal(v)
	return fmt.Sprintf("%x", sha256.Sum256(b))
}

func PrepareModelProbe(plan ModelProbePlan) (PreparedModelProbe, error) {

	prepared := PreparedModelProbe{Plan: plan}
	if plan.Axis == "" {
		plan.Axis = "model"
	}
	if plan.BaselineOutput == 0 {
		plan.BaselineOutput = plan.MaxOutput
	}
	if plan.TreatmentOutput == 0 {
		plan.TreatmentOutput = plan.MaxOutput
	}
	axisValid := plan.Axis == "model" && plan.BaselineModel != plan.TreatmentModel && plan.BaselineOutput == plan.TreatmentOutput || plan.Axis == "output" && plan.BaselineModel == plan.TreatmentModel && plan.BaselineOutput != plan.TreatmentOutput
	if (plan.Policy != "frozen-verification-model-probe-v1" && plan.Policy != "frozen-verification-probe-v2") || !axisValid || len(plan.Cases) == 0 || len(plan.Cases) > 30 || plan.Repeats < 2 || plan.Repeats > 5 || plan.BaselineModel == "" || plan.TreatmentModel == "" || plan.BaselineOutput < 256 || plan.BaselineOutput > 65536 || plan.TreatmentOutput < 256 || plan.TreatmentOutput > 65536 || plan.ContextWindow < max(plan.BaselineOutput, plan.TreatmentOutput)*2 || plan.ContextWindow > 2000000 {
		return prepared, errors.New("invalid probe: choose one axis (distinct models/equal output OR same model/distinct output), 1..30 cases, 2..5 repeats, bounded token limits")
	}
	// Capture one prompt under the stricter input budget, then freeze it for
	// both arms. Changing output may not silently change source compaction.
	plan.MaxOutput = max(plan.BaselineOutput, plan.TreatmentOutput)
	plan.Cases = append([]ModelProbeCase(nil), plan.Cases...)
	prepared.Requests = len(plan.Cases) * plan.Repeats * 2
	if prepared.Requests > plan.MaxRequests || plan.MaxRequests > 300 {
		return prepared, errors.New("probe request ceiling exceeded")
	}
	budget := NewPromptBudget(plan.ContextWindow, plan.MaxOutput)
	ids := map[string]bool{}
	for i, c := range plan.Cases {
		if c.ID == "" || ids[c.ID] || (c.Stage != "analyzer" && c.Stage != "confirmer") {
			return prepared, errors.New("invalid/duplicate case or stage")
		}
		ids[c.ID] = true
		if c.Finding.RepositoryEvidence == nil || len(c.Finding.RepositoryEvidence.References) == 0 {
			return prepared, errors.New("probe requires host-owned source references")
		}
		// Apply the production blind allowlist to both arms, not a blacklist of
		// historical verdict fields. Generated source snippets are not trusted.
		f := blindConfirmationFinding(c.Finding)
		f.Severity = c.Finding.Severity
		f.Scanner = "ai_llm"
		plan.Cases[i].Finding = f
		input := AgentInput{Findings: []FindingInput{f}, ProjectPath: ".", Context: map[string]string{}, WorkerLimit: 1}
		ctx, cancel := context.WithCancel(context.Background())
		ctx = WithLLMTaskID(ctx, "offline-prompt-capture-no-provider")
		capture := &probeCapture{cancel: cancel, budget: budget}
		if c.Stage == "analyzer" {
			_, _ = (&AnalyzerAgent{llm: capture}).executeSingleFindingAnalysis(ctx, input, f)
		} else {
			// Admission only; blindConfirmationFinding removes this marker from
			// the actual confirmer prompt before the capture point.
			input.Findings[0].VerificationStatus = "confirmed"
			_, _ = (&ConfirmerAgent{llm: capture}).Execute(ctx, input)
		}
		cancel()
		if len(capture.messages) == 0 {
			return prepared, fmt.Errorf("case %s did not produce a verification prompt", c.ID)
		}
		messages, _ := prepareOutboundMessages(capture.messages)
		tokens := EstimateMessageTokens(messages)
		if tokens > budget.MaxInput {
			return prepared, fmt.Errorf("case %s exceeds fixed input budget", c.ID)
		}
		prepared.Messages = append(prepared.Messages, messages)
		prepared.PromptSHA256 = append(prepared.PromptSHA256, probeHash(messages))
		prepared.EstimatedInput = append(prepared.EstimatedInput, tokens)
		prepared.MaxReservedTokens += int64(2*tokens+plan.BaselineOutput+plan.TreatmentOutput) * int64(plan.Repeats)
	}
	prepared.Plan = plan
	prepared.PlanSHA256 = probeHash(plan)
	return prepared, nil
}

// RunModelProbe uses explicit credentials/route only. No global LLM settings,
// replay environment, project data or saved findings are modified. No retry or
// automatic output increase is allowed: each scheduled arm is one request.
func RunModelProbe(ctx context.Context, prepared PreparedModelProbe, runtime RuntimeConfig, emit func(ModelProbeObservation) error) error {
	if runtime.Provider != "openai" && runtime.Provider != SECLLMProvider {
		return errors.New("probe supports openai-compatible and sec_llm transports only")
	}
	if runtime.BaseURL == "" || strings.TrimSpace(runtime.APIKey) == "" || runtime.Timeout <= 0 {
		return errors.New("explicit model endpoint, credential and timeout required")
	}
	return runModelProbe(ctx, prepared, func(model string, output int) LLMAdapter {
		a := &OpenAIAdapter{provider: runtime.Provider, apiKey: runtime.APIKey, baseURL: runtime.BaseURL, model: model,
			timeout: time.Duration(runtime.Timeout) * time.Second, streamResponses: true, singleAttempt: true,
			params: llmParams{Temperature: 0, TopP: 1, MaxTokens: output}}
		// Avoid provider-specific JSON-format fallback resends in a one-call
		// experiment. Both arms still receive the same JSON output instructions.
		a.verificationJSONUnsupported.Store(true)
		return a
	}, emit)
}

func runModelProbe(ctx context.Context, p PreparedModelProbe, factory func(string, int) LLMAdapter, emit func(ModelProbeObservation) error) error {
	if probeHash(p.Plan) != p.PlanSHA256 || len(p.Messages) != len(p.Plan.Cases) || len(p.PromptSHA256) != len(p.Messages) {
		return errors.New("prepared probe changed or incomplete")
	}
	for i, messages := range p.Messages {
		if probeHash(messages) != p.PromptSHA256[i] {
			return errors.New("frozen prompt changed")
		}
	}
	order := 0
	for repeat := 0; repeat < p.Plan.Repeats; repeat++ {
		for i, c := range p.Plan.Cases {
			arms := []int{0, 1}
			if (repeat+i)%2 == 1 {
				arms = []int{1, 0}
			}
			for _, arm := range arms {
				if err := ctx.Err(); err != nil {
					return err
				}
				if order >= p.Plan.MaxRequests {
					return errors.New("request ceiling exceeded")
				}
				model, label, output := p.Plan.BaselineModel, "baseline", p.Plan.BaselineOutput
				if arm == 1 {
					model, label, output = p.Plan.TreatmentModel, "treatment", p.Plan.TreatmentOutput
				}
				order++
				callCtx := WithLLMRequestMetadata(ctx, LLMRequestMetadata{Stage: c.Stage, UnitID: c.ID, InputCount: 1})
				callCtx = context.WithValue(callCtx, completionTokensContextKey{}, output)
				callCtx, observation := observeCompletion(callCtx)
				started := time.Now()
				response, err := factory(model, output).Chat(callCtx, p.Messages[i])
				r := ModelProbeObservation{OutputTokens: output, ReportedInputTokens: observation.reportedInputTokens, ReportedOutputTokens: observation.reportedOutputTokens, ReportedReasoningTokens: observation.reportedReasoningTokens, CaseID: c.ID, Stage: c.Stage, Arm: label, Model: model, Repeat: repeat + 1, Order: order,
					PromptSHA256: p.PromptSHA256[i], Outcome: completionResponseOutcome(response, err, observation.truncated),
					Milliseconds: time.Since(started).Milliseconds(), BodyChars: len([]rune(response)), ReasoningChars: observation.reasoningChars, Response: response}
				if err != nil {
					r.ErrorClass = fmt.Sprintf("%T", err)
				}
				if d, ok := parseFindingVerificationDecision(response); ok && r.Outcome == "response_complete" {
					r.Decision = d.VerificationStatus
					guarded, reason := tightenVerificationDecisionForCoverage(c.Finding, d, AgentInput{Findings: []FindingInput{c.Finding}})
					r.GuardedDecision, r.GuardReason = guarded.VerificationStatus, reason
					if c.Stage == "confirmer" && (d.VerificationStatus == "confirmed" || d.VerificationStatus == "rejected") {
						if failures := confirmationContractErrors(c.Finding, d); len(failures) > 0 {
							r.GuardedDecision = "needs_review"
							r.GuardReason = strings.Join(failures, "; ")
						}
					}
				} else if r.Outcome == "response_complete" {
					r.GuardedDecision = "needs_review"
					r.GuardReason = "invalid_decision"
				}
				if err := emit(r); err != nil {
					return err
				}
				if ctx.Err() != nil {
					return ctx.Err()
				}
				if err != nil && IsFatalLLMProviderError(err) {
					return errors.New("model probe stopped after fatal provider error; check endpoint/credential configuration")
				}
			}
		}
	}
	return nil
}
