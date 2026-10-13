package ai

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
)

// High-impact review. A single temperature-0 confirmation cannot express the
// model's own uncertainty, so Critical/High confirmations get two further,
// independent checks before they are reported as confirmed:
//
//  1. Adversarial refutation: a skeptic prompt whose only job is to find a
//     source-bound reason the claimed path is NOT exploitable. A refutation
//     counts only when every counter node quotes the supplied original source
//     at its exact path/line.
//  2. Cross-model blind review: the identical blind confirmation prompt is
//     sent to a second, independently configured model. Disagreement keeps
//     the candidate for review instead of reporting it as confirmed.
//
// Neither check can reject a finding; they can only withhold "confirmed".
const HighImpactReviewPolicy = "high-impact-review-v1"

const (
	TagAdversarialReviewed      = "adversarial_reviewed"
	TagAdversarialRefuted       = "adversarial_refuted"
	TagSecondOpinionAgreed      = "second_opinion_agreed"
	TagSecondOpinionDisagreed   = "second_opinion_disagreed"
	TagSecondOpinionUnavailable = "second_opinion_unavailable"
)

// HighImpactReviewConfig is set by the scan coordinator.
type HighImpactReviewConfig struct {
	Adversarial   bool
	SecondOpinion LLMAdapter
}

// ConfigureHighImpactReview enables the extra checks on the confirmer.
func (o *Orchestrator) ConfigureHighImpactReview(config HighImpactReviewConfig) {
	if confirmer, ok := o.agents[AgentConfirmer].(*ConfirmerAgent); ok {
		confirmer.highImpact = config
	}
}

const adversarialRefutationPrompt = `You are AICR's adversarial security reviewer. Another reviewer CONFIRMED the vulnerability claim below. Your only job is to try to REFUTE it with original source evidence.
Look for the strongest concrete reason the claimed path is not exploitable: an effective guard/sanitizer/parameter binding/type coercion on this exact path, an authorization or ownership check that covers this route, a constant or server-controlled value, unreachable/dead/test-only code, a framework default that applies to this exact output, or a sink that does not perform the claimed operation.
Rules:
- Refute ONLY with statements quoted exactly from the supplied repository evidence, with their exact repository path and ORIGINAL line number. A guard elsewhere, a different method, a naming convention or general framework knowledge is not a refutation.
- If you cannot find such evidence, answer refuted=false. Do not invent code. Do not argue about severity.
Return exactly one JSON object:
{"refuted":true|false,"reason":"concise source-based reason","counter_nodes":[{"role":"defense|guard|state_check|source","name":"identifier","file_path":"exact path","line":1,"evidence":"exact original statement"}]}`

type adversarialDecision struct {
	Refuted      bool               `json:"refuted"`
	Reason       string             `json:"reason"`
	CounterNodes []FindingChainNode `json:"counter_nodes"`
}

func parseAdversarialDecision(raw string) (adversarialDecision, bool) {
	for _, candidate := range extractJSONCandidates(raw) {
		var decision adversarialDecision
		if json.Unmarshal([]byte(candidate), &decision) == nil {
			return decision, true
		}
	}
	return adversarialDecision{}, false
}

func findingHasTag(finding FindingInput, tag string) bool {
	for _, item := range finding.Tags {
		if item == tag {
			return true
		}
	}
	return false
}

func addFindingTag(finding *FindingInput, tag string) {
	if !findingHasTag(*finding, tag) {
		finding.Tags = append(finding.Tags, tag)
	}
}

// reviewHighImpactConfirmation runs after a blind confirmation decided
// "confirmed". confirmMessages is the exact blind prompt for cross-model use.
func (a *ConfirmerAgent) reviewHighImpactConfirmation(ctx context.Context, finding FindingInput, confirmMessages []Message, promptFinding FindingInput) FindingInput {
	if normalizeVerificationStatus(finding.VerificationStatus) != "confirmed" || !isHighRiskFinding(finding) {
		return finding
	}
	if a.highImpact.Adversarial {
		finding = a.adversarialRefutation(ctx, finding, promptFinding)
		if normalizeVerificationStatus(finding.VerificationStatus) != "confirmed" {
			return finding
		}
	}
	if a.highImpact.SecondOpinion != nil {
		finding = a.secondOpinionReview(ctx, finding, confirmMessages)
	}
	return finding
}

func (a *ConfirmerAgent) adversarialRefutation(ctx context.Context, finding FindingInput, promptFinding FindingInput) FindingInput {
	claim, _ := json.Marshal(map[string]interface{}{
		"claim":       firstNonEmpty(finding.CWE, finding.VulnerabilityType, finding.Title),
		"location":    fmt.Sprintf("%s:%d", finding.FilePath, finding.LineNumber),
		"chain_nodes": finding.ChainNodes,
		"reason":      compactFindingText(finding.VerificationReason, 400),
	})
	evidence, _ := json.Marshal(promptFinding)
	messages := []Message{
		{Role: "system", Content: "You are AICR's adversarial security reviewer. Return JSON only."},
		{Role: "user", Content: adversarialRefutationPrompt + "\n\nConfirmed claim:\n" + string(claim) + "\n\nRepository evidence (original source):\n" + string(evidence)},
	}
	unitID := "adversarial:" + firstNonEmpty(finding.CandidateID, fmt.Sprintf("%s:%d", finding.FilePath, finding.LineNumber))
	requestCtx := withVerificationJSON(WithLLMRequestMetadata(ctx, LLMRequestMetadata{Stage: string(AgentConfirmer), UnitID: unitID, InputCount: 1, BatchLimit: 1}))
	resp, err, _ := chatWithOverflowRetryObserved(requestCtx, a.llm, messages)
	if err != nil {
		return finding
	}
	decision, ok := parseAdversarialDecision(resp)
	addFindingTag(&finding, TagAdversarialReviewed)
	if !ok || !decision.Refuted || len(decision.CounterNodes) == 0 {
		return finding
	}
	var bound []string
	for _, node := range decision.CounterNodes {
		if _, _, ok := confirmationNodeSource(finding, node); !ok {
			// One unverifiable counter node voids the refutation: the judge
			// must not be overruled by invented or misplaced code.
			return finding
		}
		bound = append(bound, fmt.Sprintf("%s:%d", node.FilePath, node.Line))
	}
	addFindingTag(&finding, TagAdversarialRefuted)
	finding.VerificationStatus = "needs_review"
	finding.Status = "open"
	finding.VerificationMethod = "independent_blind_review+adversarial_refuted"
	appendFindingMissingEvidenceKey(&finding, "adversarial_refutation:"+strings.Join(bound, ","))
	finding.VerificationReason = strings.TrimSpace(finding.VerificationReason + "\n高危对抗复核提出了源码绑定的反证（" + strings.Join(bound, "，") + "）：" + compactFindingText(decision.Reason, 400) + "。需人工核对该防护是否覆盖本路径后再确认。")
	finding.ChainNodes = append(finding.ChainNodes, decision.CounterNodes...)
	return finding
}

func (a *ConfirmerAgent) secondOpinionReview(ctx context.Context, finding FindingInput, confirmMessages []Message) FindingInput {
	unitID := "second-opinion:" + firstNonEmpty(finding.CandidateID, fmt.Sprintf("%s:%d", finding.FilePath, finding.LineNumber))
	requestCtx := withVerificationJSON(WithLLMRequestMetadata(ctx, LLMRequestMetadata{Stage: string(AgentConfirmer), UnitID: unitID, InputCount: 1, BatchLimit: 1}))
	resp, err, _ := chatWithOverflowRetryObserved(requestCtx, a.highImpact.SecondOpinion, confirmMessages)
	if err != nil {
		// Availability of the second model is not evidence about the code.
		addFindingTag(&finding, TagSecondOpinionUnavailable)
		return finding
	}
	decision, ok := parseFindingVerificationDecision(resp)
	if !ok {
		addFindingTag(&finding, TagSecondOpinionUnavailable)
		return finding
	}
	decision = enforceConfirmationContract(finding, normalizeFindingVerificationDecision(decision))
	if normalizeVerificationStatus(decision.VerificationStatus) == "confirmed" {
		addFindingTag(&finding, TagSecondOpinionAgreed)
		return finding
	}
	addFindingTag(&finding, TagSecondOpinionDisagreed)
	finding.VerificationStatus = "needs_review"
	finding.Status = "open"
	appendFindingMissingEvidenceKey(&finding, "second_opinion_disagreement")
	finding.VerificationReason = strings.TrimSpace(finding.VerificationReason + "\n跨模型独立盲审结论为 " + firstNonEmpty(normalizeVerificationStatus(decision.VerificationStatus), "unknown") + "：" + compactFindingText(decision.VerificationReason, 400) + "。两个模型结论不一致，保留待复核。")
	return finding
}
