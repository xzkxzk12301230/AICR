package ai

// Regression cases recorded on 2026-10-13 (formerly high_impact_review_1013_test.go).

import (
	"context"
	"errors"
	"strings"
	"testing"
)

type scriptedReviewLLM struct {
	responses []string
	err       error
	calls     int
}

func (l *scriptedReviewLLM) Chat(ctx context.Context, messages []Message) (string, error) {
	l.calls++
	if l.err != nil {
		return "", l.err
	}
	if len(l.responses) == 0 {
		return "{}", nil
	}
	response := l.responses[0]
	l.responses = l.responses[1:]
	return response, nil
}

func (l *scriptedReviewLLM) ChatStream(ctx context.Context, messages []Message, onChunk func(string)) error {
	return nil
}

func (l *scriptedReviewLLM) Name() string { return "scripted" }

func highImpactFinding() FindingInput {
	code := "public List find(String name) {\n  if (!allowList.contains(name)) { throw new IllegalArgumentException(); }\n  return jdbcTemplate.queryForList(\"select * from t where n='\" + name + \"'\");\n}"
	return FindingInput{
		FilePath: "src/Dao.java", LineNumber: 3, Severity: "high", CWE: "CWE-89", Title: "SQL 注入",
		VerificationStatus: "confirmed", Status: "confirmed",
		RepositoryEvidence: &RepositoryEvidence{References: []RepositorySourceReference{{Kind: "method_source", FilePath: "src/Dao.java", Line: 1, EndLine: 4, Code: code}}},
	}
}

func TestAdversarialRefutationRequiresSourceBoundCounterNodes(t *testing.T) {
	invented := &scriptedReviewLLM{responses: []string{`{"refuted":true,"reason":"sanitized","counter_nodes":[{"role":"defense","file_path":"src/Dao.java","line":2,"evidence":"name = escape(name);"}]}`}}
	agent := &ConfirmerAgent{llm: invented, highImpact: HighImpactReviewConfig{Adversarial: true}}
	result := agent.reviewHighImpactConfirmation(context.Background(), highImpactFinding(), nil, highImpactFinding())
	if result.VerificationStatus != "confirmed" || findingHasTag(result, TagAdversarialRefuted) || !findingHasTag(result, TagAdversarialReviewed) {
		t.Fatalf("an invented counter node must not overturn the judge: %+v", result)
	}
	bound := &scriptedReviewLLM{responses: []string{`{"refuted":true,"reason":"allow list guard","counter_nodes":[{"role":"guard","name":"allowList","file_path":"src/Dao.java","line":2,"evidence":"if (!allowList.contains(name)) { throw new IllegalArgumentException(); }"}]}`}}
	agent = &ConfirmerAgent{llm: bound, highImpact: HighImpactReviewConfig{Adversarial: true}}
	result = agent.reviewHighImpactConfirmation(context.Background(), highImpactFinding(), nil, highImpactFinding())
	if result.VerificationStatus != "needs_review" || !findingHasTag(result, TagAdversarialRefuted) {
		t.Fatalf("a source-bound refutation withholds confirmation: %+v", result)
	}
	if !strings.Contains(strings.Join(result.MissingEvidence, ","), "adversarial_refutation:src/Dao.java:2") {
		t.Fatalf("refutation location must be recorded: %v", result.MissingEvidence)
	}
	low := highImpactFinding()
	low.Severity = "low"
	counting := &scriptedReviewLLM{}
	agent = &ConfirmerAgent{llm: counting, highImpact: HighImpactReviewConfig{Adversarial: true}}
	agent.reviewHighImpactConfirmation(context.Background(), low, nil, low)
	if counting.calls != 0 {
		t.Fatal("only Critical/High confirmations pay for extra review")
	}
}

func TestSecondOpinionAgreementAndDisagreement(t *testing.T) {
	base := &scriptedReviewLLM{}
	disagree := &scriptedReviewLLM{responses: []string{`{"verification_status":"rejected","verification_reason":"allow list blocks injection"}`}}
	agent := &ConfirmerAgent{llm: base, highImpact: HighImpactReviewConfig{SecondOpinion: disagree}}
	result := agent.reviewHighImpactConfirmation(context.Background(), highImpactFinding(), []Message{{Role: "user", Content: "blind prompt"}}, highImpactFinding())
	if result.VerificationStatus != "needs_review" || !findingHasTag(result, TagSecondOpinionDisagreed) {
		t.Fatalf("model disagreement must withhold confirmation: %+v", result)
	}
	down := &scriptedReviewLLM{err: errors.New("llm error 400: model not found")}
	agent = &ConfirmerAgent{llm: base, highImpact: HighImpactReviewConfig{SecondOpinion: down}}
	result = agent.reviewHighImpactConfirmation(context.Background(), highImpactFinding(), nil, highImpactFinding())
	if result.VerificationStatus != "confirmed" || !findingHasTag(result, TagSecondOpinionUnavailable) {
		t.Fatalf("an unavailable second model is not evidence about the code: %+v", result)
	}
}

func TestSecondOpinionRuntimeNeverLeaksSecretAcrossProviders(t *testing.T) {
	runtime := RuntimeConfig{Provider: "openai", Model: "gpt", BaseURL: "https://api.openai.com/v1", APIKey: "primary-secret"}
	if _, ok := SecondOpinionRuntimeConfig(runtime); ok {
		t.Fatal("no second model configured")
	}
	runtime.SecondOpinionModel = "gpt-alt"
	same, ok := SecondOpinionRuntimeConfig(runtime)
	if !ok || same.APIKey != "primary-secret" || same.Model != "gpt-alt" {
		t.Fatalf("same provider/endpoint may reuse the key: %+v", same)
	}
	runtime.SecondOpinionProvider = "deepseek"
	if other, ok := SecondOpinionRuntimeConfig(runtime); ok || other.APIKey == "primary-secret" {
		t.Fatalf("another provider must never receive the primary key: %+v", other)
	}
	runtime.SecondOpinionAPIKey = "deepseek-secret"
	other, ok := SecondOpinionRuntimeConfig(runtime)
	if !ok || other.APIKey != "deepseek-secret" || other.Provider != "deepseek" {
		t.Fatalf("explicit second key: %+v", other)
	}
}
