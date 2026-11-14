package ai

import (
	"context"
	"strings"
	"testing"
)

func verdictResumeCandidate(id, status string) FindingInput {
	return FindingInput{
		CandidateID: id, FilePath: "src/Dao.java", LineNumber: 11, Severity: "medium",
		Title: "SQL 注入", Category: "SQL 注入", CWE: "CWE-89", Scanner: "ai_llm",
		VerificationStatus: status, Status: status,
		Source: "id", Sink: "jdbcTemplate.queryForList",
		CodeSnippet:             `return jdbcTemplate.queryForList("SELECT * FROM users WHERE id=" + id);`,
		FunctionCode:            `String run(String id) { return jdbcTemplate.queryForList("SELECT * FROM users WHERE id=" + id); }`,
		ExternalControllability: "proven", VariableConnectivity: "proven", DangerousCall: "proven", DefenseEffectiveness: "absent",
	}
}

func TestSplitAgentResumedFindingsKeepsOnlyDecisiveVerdicts(t *testing.T) {
	findings := []FindingInput{
		verdictResumeCandidate("aicr-1", "confirmed"),
		verdictResumeCandidate("aicr-2", "needs_review"),
		verdictResumeCandidate("aicr-3", ""),
	}
	completed := map[string]FindingInput{
		"aicr-1": verdictResumeCandidate("aicr-1", "confirmed"),
		"aicr-2": verdictResumeCandidate("aicr-2", "needs_review"),
		"aicr-4": verdictResumeCandidate("aicr-4", "rejected"),
	}
	pending, restored := splitAgentResumedFindings(findings, completed)
	if len(restored) != 1 || restored[0].CandidateID != "aicr-1" {
		t.Fatalf("only the decisive verdict must be restored: %+v", restored)
	}
	if len(pending) != 2 || pending[0].CandidateID != "aicr-2" || pending[1].CandidateID != "aicr-3" {
		t.Fatalf("non-decisive and unknown candidates must stay pending: %+v", pending)
	}
	// Without completed candidates the input must pass through unchanged.
	pending, restored = splitAgentResumedFindings(findings, nil)
	if len(restored) != 0 || len(pending) != 3 {
		t.Fatalf("no completed map must keep every candidate pending: %d/%d", len(pending), len(restored))
	}
}

func TestAnalyzerExecuteRestoresDecisiveVerdictsWithoutLLM(t *testing.T) {
	// A failing provider proves the restored candidate never re-enters the
	// model: only the pending candidate's request may fail.
	analyzer := &AnalyzerAgent{llm: lifecycleFailingLLM{}}
	pendingFinding := verdictResumeCandidate("aicr-pending-1", "")
	restoredFinding := verdictResumeCandidate("aicr-restored-1", "confirmed")
	var saved []FindingInput
	input := AgentInput{
		Findings: []FindingInput{pendingFinding, restoredFinding},
		AnalyzerCompletedCandidates: map[string]FindingInput{
			restoredFinding.CandidateID: restoredFinding,
		},
		SaveAnalyzerVerdict: func(finding FindingInput) { saved = append(saved, finding) },
	}
	output, err := analyzer.Execute(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	if len(output.Findings) != 2 {
		t.Fatalf("restored and analyzed candidates must both be returned, got %d", len(output.Findings))
	}
	byID := map[string]FindingInput{}
	for _, finding := range output.Findings {
		byID[finding.CandidateID] = finding
	}
	if byID["aicr-restored-1"].VerificationStatus != "confirmed" {
		t.Fatalf("restored verdict must survive: %+v", byID["aicr-restored-1"])
	}
	if byID["aicr-pending-1"].VerificationStatus != "needs_review" {
		t.Fatalf("pending candidate must fail into needs_review, got %q", byID["aicr-pending-1"].VerificationStatus)
	}
	if len(saved) != 0 {
		t.Fatalf("needs_review must not be persisted as a resumable verdict, saved=%v", saved)
	}
	if !strings.Contains(output.Summary, "从检查点恢复 1 个已判定候选") {
		t.Fatalf("summary must report the resumed candidate: %s", output.Summary)
	}
}

func TestAnalyzerExecuteRestoresEveryCandidateWithoutLLM(t *testing.T) {
	analyzer := &AnalyzerAgent{llm: lifecycleFailingLLM{}}
	first := verdictResumeCandidate("aicr-all-1", "rejected")
	second := verdictResumeCandidate("aicr-all-2", "confirmed")
	input := AgentInput{
		Findings:                    []FindingInput{first, second},
		AnalyzerCompletedCandidates: map[string]FindingInput{first.CandidateID: first, second.CandidateID: second},
		SaveAnalyzerVerdict:         func(FindingInput) { t.Fatal("an all-restored execution must not save verdicts again") },
	}
	output, err := analyzer.Execute(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	if len(output.Findings) != 2 || output.NextAgent != AgentConfirmer {
		t.Fatalf("all-restored execution must shortcut to the confirmer: %d findings, next=%s", len(output.Findings), output.NextAgent)
	}
	if !strings.Contains(output.Summary, "未重复调用模型") {
		t.Fatalf("summary must state that no model call was repeated: %s", output.Summary)
	}
}

func TestAnalyzerExecuteSavesDecisiveVerdicts(t *testing.T) {
	llm := &budgetTestLLM{response: `[{
		"file_path":"src/Dao.java","line_number":11,"severity":"medium","dimension":"security",
		"category":"SQL 注入","title":"SQL 注入","description":"参数直接拼接。",
		"status":"confirmed","verification_status":"confirmed",
		"verification_reason":"普通用户输入直接拼接进查询且无参数绑定。",
		"confidence":0.9
	},{
		"file_path":"src/Const.java","line_number":7,"severity":"medium","dimension":"security",
		"category":"SQL 注入","title":"SQL 注入","description":"常量输入不可控。",
		"status":"false_positive","verification_status":"rejected",
		"verification_reason":"查询值是编译期常量，攻击者无法控制。",
		"confidence":0.9
	}]`}
	analyzer := &AnalyzerAgent{llm: llm}
	var saved []FindingInput
	first := verdictResumeCandidate("aicr-save-1", "")
	second := verdictResumeCandidate("aicr-save-2", "")
	// Point the second candidate at the constant-input file so the response
	// objects resolve to distinct candidates.
	second.FilePath, second.LineNumber = "src/Const.java", 7
	input := AgentInput{
		Files: []string{
			"File: src/Dao.java\nLine 11 | return jdbcTemplate.queryForList(\"SELECT * FROM users WHERE id=\" + id);",
			"File: src/Const.java\nLine 7 | return jdbcTemplate.queryForList(\"SELECT * FROM users WHERE id=1\");",
		},
		Context:             map[string]string{"output_language": "zh-CN"},
		Findings:            []FindingInput{first, second},
		SaveAnalyzerVerdict: func(finding FindingInput) { saved = append(saved, finding) },
	}
	output, err := analyzer.Execute(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	if len(output.Findings) != 2 {
		t.Fatalf("both analyzed candidates must be returned, got %d", len(output.Findings))
	}
	if len(saved) != 2 {
		t.Fatalf("both decisive verdicts must be persisted, saved=%d", len(saved))
	}
	savedStatus := map[string]string{}
	for _, finding := range saved {
		if strings.TrimSpace(finding.CandidateID) == "" {
			t.Fatalf("saved verdict must carry its candidate ID: %+v", finding)
		}
		savedStatus[finding.CandidateID] = finding.VerificationStatus
	}
	if len(savedStatus) != 2 {
		t.Fatalf("both candidates must be saved exactly once: %v", savedStatus)
	}
	statuses := map[string]bool{}
	for _, status := range savedStatus {
		statuses[status] = true
	}
	if !statuses["confirmed"] || !statuses["rejected"] {
		t.Fatalf("saved verdicts must keep their decisions: %v", savedStatus)
	}
}

func TestConfirmerExecuteRestoresDecisiveVerdictsWithoutLLM(t *testing.T) {
	base, decision := blindSQLFixture()
	base.CandidateID = "aicr-blind-restored"
	pending := base
	pending.CandidateID = "aicr-blind-pending"
	pending.VerificationStatus = "confirmed"
	restored := pending
	restored.CandidateID = "aicr-blind-restored"
	restored.VerificationStatus = "rejected"
	restored.Status = "false_positive"

	llm := &recoveryLLM{replies: []string{blindJSON(t, decision)}}
	confirmer := &ConfirmerAgent{llm: recoveryAdapter(llm)}
	var saved []string
	input := AgentInput{
		Findings:                     []FindingInput{pending, restored},
		ConfirmerCompletedCandidates: map[string]FindingInput{restored.CandidateID: restored},
		SaveConfirmerVerdict:         func(finding FindingInput) { saved = append(saved, finding.CandidateID) },
	}
	output, err := confirmer.Execute(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	if len(llm.prompts) != 1 {
		t.Fatalf("only the pending candidate may reach the model, calls=%d", len(llm.prompts))
	}
	if len(output.Findings) != 2 {
		t.Fatalf("restored and reviewed candidates must both be returned, got %d", len(output.Findings))
	}
	byID := map[string]FindingInput{}
	for _, finding := range output.Findings {
		byID[finding.CandidateID] = finding
	}
	if byID["aicr-blind-restored"].VerificationStatus != "rejected" || byID["aicr-blind-restored"].Status != "false_positive" {
		t.Fatalf("restored rejection must survive verbatim: %+v", byID["aicr-blind-restored"])
	}
	if byID["aicr-blind-pending"].VerificationStatus != "confirmed" {
		t.Fatalf("pending candidate must be reviewed by the model: %+v", byID["aicr-blind-pending"])
	}
	if len(saved) != 1 || saved[0] != "aicr-blind-pending" {
		t.Fatalf("only the newly decided candidate must be persisted, saved=%v", saved)
	}
	if output.NextAgent != AgentReporter {
		t.Fatalf("confirmer output must advance to the reporter, got %s", output.NextAgent)
	}
}
