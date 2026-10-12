package ai

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func blindSQLFixture() (FindingInput, findingVerificationDecision) {
	f := FindingInput{
		CandidateID: "sql-case", FilePath: "src/Dao.java", LineNumber: 11, Severity: "medium",
		Title: "SQL 注入", Category: "SQL 注入", CWE: "CWE-89", Scanner: "ai_llm",
		VerificationStatus: "confirmed", Status: "confirmed",
		ExternalControllability: "proven", VariableConnectivity: "proven", DangerousCall: "proven", DefenseEffectiveness: "absent",
		RepositoryEvidence: &RepositoryEvidence{Version: "host-index", Complete: true, References: []RepositorySourceReference{{
			FilePath: "src/Dao.java", Line: 10, EndLine: 11,
			Code: "String id = request.getParameter(\"id\");\nreturn jdbcTemplate.queryForList(\"SELECT * FROM users WHERE id=\" + id);",
		}}},
	}
	d := findingVerificationDecision{
		VerificationStatus: "confirmed", VerificationReason: "普通用户 id 改变查询语法；实际查询没有参数绑定。",
		ExternalControllability: "proven", VariableConnectivity: "proven", DangerousCall: "proven", DefenseEffectiveness: "absent",
		ChainNodes: []FindingChainNode{
			{Role: "source", Name: "id", FilePath: "src/Dao.java", Line: 10, Evidence: `String id = request.getParameter("id");`},
			{Role: "sink", Name: "jdbcTemplate.queryForList", FilePath: "src/Dao.java", Line: 11, Evidence: `return jdbcTemplate.queryForList("SELECT * FROM users WHERE id=" + id);`},
		},
	}
	return f, d
}

func blindJSON(t *testing.T, value any) string {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestBlindConfirmerAllSeveritiesSerialParallelAndCustomPrompt(t *testing.T) {
	for _, workers := range []int{1, 4} {
		for _, custom := range []bool{false, true} {
			t.Run(fmt.Sprintf("workers-%d-custom-%t", workers, custom), func(t *testing.T) {
				base, decision := blindSQLFixture()
				marker := "OLD_ANALYZER_CONCLUSION_DO_NOT_SEND"
				base.Title, base.Description, base.AIExplanation = marker, marker, marker
				base.VerificationReason, base.VerificationMethod = marker, marker
				base.Suggestion, base.FixCode, base.FixDescription = marker, marker, marker
				base.POC, base.POCCode, base.POCDescription, base.POCSteps = marker, marker, marker, []string{marker}
				base.Source, base.Sink, base.SourceVariable, base.DataFlow = marker, marker, marker, marker
				base.CodeSnippet, base.CodeContext, base.FunctionCode = marker, marker, marker
				base.Tags, base.References, base.MissingEvidence = []string{marker}, []string{marker}, []string{marker}
				base.ChainNodes = []FindingChainNode{{Role: "sink", Evidence: marker, FunctionCode: marker}}
				base.EvidenceRecovery = &EvidenceRecoveryTrace{StopReason: marker}
				base.Confidence = .999999
				// Even a contradictory first pass must not veto blind review.
				base.DefenseEffectiveness = "effective"
				input := AgentInput{WorkerLimit: workers, Context: map[string]string{
					"audit_info": marker, "knowledge_context": marker, "recon_plan": marker,
					"logic_context": marker, "rag_context": marker, "framework_profile": marker, "change_risk_profile": marker,
				}}
				if custom {
					input.Context["prompt.confirmer"] = "用户复核模板 {{finding_json}} {{audit_info}} {{framework_profile}} {{knowledge_context}}"
				}
				llm := &recoveryLLM{}
				for _, severity := range []string{"critical", "high", "medium", "low", "info"} {
					f := base
					f.CandidateID, f.Severity = severity, severity
					input.Findings = append(input.Findings, f)
					llm.replies = append(llm.replies, blindJSON(t, decision))
				}
				before := blindJSON(t, input)
				out, err := (&ConfirmerAgent{llm: recoveryAdapter(llm)}).Execute(context.Background(), input)
				if err != nil {
					t.Fatal(err)
				}
				if len(llm.prompts) != 5 || agentMetadataInt(out.Metadata, "reviewed") != 5 || len(out.Findings) != 5 {
					t.Fatalf("all severity admission failed: calls=%d metadata=%v", len(llm.prompts), out.Metadata)
				}
				for _, p := range llm.prompts {
					if strings.Contains(p, marker) || strings.Contains(p, "0.999999") {
						t.Fatal("prior conclusion leaked into blind prompt")
					}
					for _, required := range []string{"BLIND INDEPENDENT REVIEW", "SQL CONFIRMATION CONTRACT", "request.getParameter", "queryForList"} {
						if !strings.Contains(p, required) {
							t.Fatalf("missing blind contract/source: %s", required)
						}
					}
				}
				for _, f := range out.Findings {
					if f.VerificationStatus != "confirmed" || f.VerificationMethod != "independent_blind_review" || len(f.ChainNodes) != 2 {
						t.Fatalf("valid independent proof not retained: %+v", f)
					}
					if f.ChainNodes[0].FunctionCode != base.RepositoryEvidence.References[0].Code {
						t.Fatal("node context is not host source")
					}
				}
				if before != blindJSON(t, input) {
					t.Fatal("blind review mutated shared input")
				}
			})
		}
	}
}

func TestIndependentSourceContractRejectsFabricatedEvidence(t *testing.T) {
	mutations := []struct {
		name   string
		change func(*FindingInput, *findingVerificationDecision)
	}{
		{"wrong line", func(_ *FindingInput, d *findingVerificationDecision) { d.ChainNodes[1].Line = 10 }},
		{"wrong same basename", func(_ *FindingInput, d *findingVerificationDecision) { d.ChainNodes[1].FilePath = "other/Dao.java" }},
		{"missing path", func(_ *FindingInput, d *findingVerificationDecision) { d.ChainNodes[1].FilePath = "" }},
		{"invented quote", func(_ *FindingInput, d *findingVerificationDecision) {
			d.ChainNodes[1].Evidence = "jdbc.query(attackerSQL);"
		}},
		{"model snippet only", func(f *FindingInput, _ *findingVerificationDecision) {
			f.CodeSnippet = f.RepositoryEvidence.References[0].Code
			f.RepositoryEvidence = nil
		}},
		{"old chain only", func(f *FindingInput, d *findingVerificationDecision) { f.ChainNodes = d.ChainNodes; d.ChainNodes = nil }},
		{"contradictory verdict", func(_ *FindingInput, d *findingVerificationDecision) { d.DefenseEffectiveness = "effective" }},
		{"declaration instead of execution", func(f *FindingInput, d *findingVerificationDecision) {
			line := "public Result query(String input);"
			f.RepositoryEvidence.References[0].Code = d.ChainNodes[0].Evidence + "\n" + line
			d.ChainNodes[1].Evidence = line
		}},
		{"string example", func(f *FindingInput, d *findingVerificationDecision) {
			line := `String example = "db.query(userSQL)";`
			f.RepositoryEvidence.References[0].Code = d.ChainNodes[0].Evidence + "\n" + line
			d.ChainNodes[1].Evidence = line
		}},
		{"comment example", func(f *FindingInput, d *findingVerificationDecision) {
			line := "// db.query(userSQL);"
			f.RepositoryEvidence.References[0].Code = d.ChainNodes[0].Evidence + "\n" + line
			d.ChainNodes[1].Evidence = line
		}},
	}
	for _, tc := range mutations {
		t.Run(tc.name, func(t *testing.T) {
			f, d := blindSQLFixture()
			tc.change(&f, &d)
			if len(confirmationContractErrors(f, d)) == 0 {
				t.Fatal("fabricated proof accepted")
			}
			d = enforceConfirmationContract(f, d)
			got := applyFindingVerificationDecision(independentDecisionBase(f), d, AgentInput{}, false)
			got, _ = tightenFindingInputForCoverage(got, AgentInput{Context: map[string]string{"verification_source_complete": "true"}})
			if got.VerificationStatus != "needs_review" || got.Status != "open" {
				t.Fatal("missing proof became confirmed or rejected")
			}
		})
	}
}

func TestIndependentSQLBindingContrast(t *testing.T) {
	for _, tc := range []struct {
		line    string
		allowed bool
	}{
		{`return jdbc.query("SELECT * FROM t WHERE id=?", id);`, false},
		{`return jdbc.query("SELECT * FROM t");`, false},
		{`return jdbc.query("SELECT * FROM t WHERE id=" + id);`, true},
		{`return db.query(sql, id);`, true},
		{"return db.query(`SELECT * FROM t WHERE id=${id}`);", true},
		{`return $db->query("SELECT * FROM t WHERE id=$id");`, true},
	} {
		f, d := blindSQLFixture()
		f.RepositoryEvidence.References[0].Code = d.ChainNodes[0].Evidence + "\n" + tc.line
		d.ChainNodes[1].Evidence = tc.line
		if allowed := len(confirmationContractErrors(f, d)) == 0; allowed != tc.allowed {
			t.Errorf("operation %s allowed=%t", tc.line, allowed)
		}
		if !tc.allowed {
			d.VerificationStatus, d.DangerousCall, d.DefenseEffectiveness = "rejected", "disproven", "effective"
			if got := enforceConfirmationContract(f, d); got.VerificationStatus != "rejected" {
				t.Fatal("source-backed binding counterevidence was lost")
			}
		}
	}
}

func TestBlindRecoveryDoesNotReintroduceAnalyzerReason(t *testing.T) {
	f, _ := blindSQLFixture()
	f.Description, f.VerificationReason, f.POC = "OLD_PASS_SENTINEL", "OLD_PASS_SENTINEL", "OLD_PASS_SENTINEL"
	f.RepositoryEvidence = nil
	ref := RepositorySourceReference{FilePath: "src/Dao.java", Line: 11, EndLine: 11, Code: `return jdbc.query("SELECT * FROM t WHERE id=?", id);`}
	d := findingVerificationDecision{VerificationStatus: "rejected", VerificationReason: "实际执行点绑定参数", DangerousCall: "disproven", DefenseEffectiveness: "effective", ChainNodes: []FindingChainNode{{Role: "defense", Name: "jdbc.query", FilePath: ref.FilePath, Line: 11, Evidence: ref.Code}}}
	llm := &recoveryLLM{replies: []string{`{"verification_status":"needs_review","verification_reason":"需要执行点","evidence_requests":[{"kind":"source","file_path":"src/Dao.java","line":11}]}`, blindJSON(t, d)}}
	input := AgentInput{Findings: []FindingInput{f}, EvidenceRecoveryBudget: NewCandidateEvidenceRecoveryBudget(6), ResolveFindingEvidence: func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult {
		return EvidenceLookupResult{Complete: true, References: []RepositorySourceReference{ref}}
	}}
	out, err := (&ConfirmerAgent{llm: recoveryAdapter(llm)}).Execute(context.Background(), input)
	if err != nil || len(llm.prompts) != 2 || out.Findings[0].VerificationStatus != "rejected" {
		t.Fatalf("recovery failed: %v %+v", err, out)
	}
	for _, p := range llm.prompts {
		if strings.Contains(p, "OLD_PASS_SENTINEL") {
			t.Fatal("recovery leaked first pass")
		}
	}
}

func TestIndependentDecisionCannotInheritMissingProof(t *testing.T) {
	f, old := blindSQLFixture()
	f.ChainNodes = old.ChainNodes
	llm := &recoveryLLM{replies: []string{`{"verification_status":"confirmed","verification_reason":"同意"}`}}
	out, err := (&ConfirmerAgent{llm: recoveryAdapter(llm)}).Execute(context.Background(), AgentInput{Findings: []FindingInput{f}, Context: map[string]string{"verification_source_complete": "true"}})
	if err != nil {
		t.Fatal(err)
	}
	got := out.Findings[0]
	if got.VerificationStatus != "needs_review" || got.ExternalControllability != "unknown" || len(got.ChainNodes) != 0 {
		t.Fatalf("inherited old proof: %+v", got)
	}
}

func TestIndependentCategoryContractsRequireOriginalNodes(t *testing.T) {
	for _, tc := range []struct {
		name, cwe, code string
		roles           []string
	}{
		{"disclosure", "CWE-532", "const token = session.token;\nlogger.info(token);", []string{"source", "sink"}},
		{"authorization", "CWE-639", "function remove(req) {\nconst doc = repo.find(req.params.id);\nrepo.delete(doc);", []string{"entry", "object", "effect"}},
		{"business_state", "CWE-841", "function pay(req) {\nconst order = orders.find(req.id);\norder.total = req.total;", []string{"entry", "object", "commit"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, d := blindSQLFixture()
			f.FilePath, f.CWE, f.Title, f.Category = "handler.js", tc.cwe, tc.name, tc.name
			lines := strings.Split(tc.code, "\n")
			f.RepositoryEvidence = &RepositoryEvidence{References: []RepositorySourceReference{{FilePath: f.FilePath, Line: 1, EndLine: len(lines), Code: tc.code}}}
			d.ChainNodes = nil
			for i, role := range tc.roles {
				d.ChainNodes = append(d.ChainNodes, FindingChainNode{Role: role, Name: "actualIdentifier", FilePath: f.FilePath, Line: i + 1, Evidence: lines[i]})
			}
			if got := enforceConfirmationContract(f, d); got.VerificationStatus != "confirmed" {
				t.Fatalf("valid category shape rejected: %+v", got)
			}
			d.ChainNodes = d.ChainNodes[:len(d.ChainNodes)-1]
			if got := enforceConfirmationContract(f, d); got.VerificationStatus != "needs_review" {
				t.Fatal("missing effect accepted")
			}
			if p := blindVerificationPrompt("custom", f); !strings.Contains(p, "CONTRACT") || !strings.Contains(p, "counterexample") {
				t.Fatal("missing category counterevidence instructions")
			}
		})
	}
}

func TestHostNumberedSourcePreservesGapsAndOriginalOffsets(t *testing.T) {
	f, _ := blindSQLFixture()
	f.RepositoryEvidence = nil
	input := AgentInput{Files: []string{"File: src/Dao.java\nLine 9 | check(id);\nLine 11 | db.query(sql);"}}
	f = withConfirmationSource(input, f)
	if f.RepositoryEvidence == nil || len(f.RepositoryEvidence.References) != 2 {
		t.Fatal("noncontiguous source blocks collapsed or lost")
	}
	n := FindingChainNode{FilePath: f.FilePath, Line: 10, Evidence: "db.query(sql);"}
	if _, _, ok := confirmationNodeSource(f, n); ok {
		t.Fatal("invented row in excerpt gap")
	}
	n.Line = 11
	if _, _, ok := confirmationNodeSource(f, n); !ok {
		t.Fatal("original row missing")
	}
}

func TestIndependentRejectionRequiresSourceCounterevidence(t *testing.T) {
	f, _ := blindSQLFixture()
	d := findingVerificationDecision{VerificationStatus: "rejected", VerificationReason: "框架安全", DefenseEffectiveness: "effective"}
	if !stageEvidenceRecoveryNeeded(f, d, AgentConfirmer) {
		t.Fatal("unsupported rejection skipped source recovery")
	}
	if got := enforceConfirmationContract(f, d); got.VerificationStatus != "needs_review" {
		t.Fatal("model opinion became false positive")
	}
}

func TestBlindRejectionRepairsCounterevidenceWithRetainedSource(t *testing.T) {
	f, valid := blindSQLFixture()
	valid.ChainNodes[1].Evidence = `return jdbcTemplate.queryForList("SELECT * FROM users WHERE id=?", id);`
	f.RepositoryEvidence.References[0].Code = valid.ChainNodes[0].Evidence + "\n" + valid.ChainNodes[1].Evidence
	valid.VerificationStatus, valid.VerificationReason, valid.DangerousCall, valid.DefenseEffectiveness = "rejected", "实际查询使用固定 SQL 和绑定参数", "disproven", "effective"
	llm := &recoveryLLM{replies: []string{blindJSON(t, valid)}}
	input := AgentInput{EvidenceRecoveryBudget: NewCandidateEvidenceRecoveryBudget(6), ResolveFindingEvidence: func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult {
		return EvidenceLookupResult{Complete: true, References: f.RepositoryEvidence.References}
	}}
	updated, decision, _, err := recoverVerificationEvidence(context.Background(), recoveryAdapter(llm), input, f,
		findingVerificationDecision{VerificationStatus: "rejected", VerificationReason: "模型未给引用", DangerousCall: "disproven"}, AgentConfirmer, f)
	if err != nil || len(llm.prompts) != 1 || decision.VerificationStatus != "rejected" || updated.EvidenceRecovery.Blocked {
		t.Fatalf("unsupported rejection not repaired with retained source: calls=%d decision=%+v err=%v", len(llm.prompts), decision, err)
	}
	if !strings.Contains(llm.prompts[0], "HOST VALIDATION ERRORS") {
		t.Fatal("missing exact source repair diagnostics")
	}
}

func TestLowSeverityCannotSkipIndependentStageThroughPlanner(t *testing.T) {
	f, _ := blindSQLFixture()
	f.Severity = "low"
	next, _, err := NewOrchestrator(nil).planNextAgent(context.Background(), AgentAnalyzer, AgentReporter, []FindingInput{f}, "", map[AgentType]int{})
	if err != nil || next != AgentConfirmer {
		t.Fatalf("planner skipped low-severity confirmation: %s %v", next, err)
	}
	f.VerificationMethod = "exact_verdict_cache"
	if needsIndependentConfirmation(f) {
		t.Fatal("host exact cache counted as a fresh LLM review")
	}
}

func TestIndependentMapperSQLUsesOriginalStatementScope(t *testing.T) {
	for _, tc := range []struct {
		name, xml string
		line      int
		quote     string
		want      bool
	}{
		{"dynamic", "<mapper>\n<select id=\"find\">\nSELECT * FROM t WHERE id=${id}\n</select>\n</mapper>", 3, "SELECT * FROM t WHERE id=${id}", true},
		{"bound", "<mapper>\n<select id=\"find\">\nSELECT * FROM t WHERE id=#{id}\n</select>\n</mapper>", 3, "SELECT * FROM t WHERE id=#{id}", false},
		{"comment", "<mapper>\n<!--\n<select id=\"find\">SELECT * FROM t WHERE id=${id}</select>\n-->\n</mapper>", 3, `<select id="find">SELECT * FROM t WHERE id=${id}</select>`, false},
		{"dynamic-other-statement", "<mapper>\n<select id=\"safe\">SELECT * FROM t WHERE id=#{id}</select>\n<select id=\"unsafe\">SELECT * FROM t WHERE id=${id}</select>\n</mapper>", 2, `<select id="safe">SELECT * FROM t WHERE id=#{id}</select>`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, d := blindSQLFixture()
			f.RepositoryEvidence.References = append(f.RepositoryEvidence.References, RepositorySourceReference{FilePath: "mapper.xml", Line: 1, EndLine: strings.Count(tc.xml, "\n") + 1, Code: tc.xml})
			d.ChainNodes[1] = FindingChainNode{Role: "sink", Name: "find", FilePath: "mapper.xml", Line: tc.line, Evidence: tc.quote}
			if got := len(confirmationContractErrors(f, d)) == 0; got != tc.want {
				t.Fatalf("mapper check=%t errors=%v", got, confirmationContractErrors(f, d))
			}
		})
	}
}

func TestBlindFormatRepairKeepsOriginalSourceNotOldVerdict(t *testing.T) {
	f, d := blindSQLFixture()
	f.Description, f.POC, f.VerificationReason = "OLD_PASS_SENTINEL", "OLD_PASS_SENTINEL", "OLD_PASS_SENTINEL"
	llm := &sequenceLLM{responses: []string{"[]", blindJSON(t, d)}}
	out, err := (&ConfirmerAgent{llm: llm}).Execute(context.Background(), AgentInput{Findings: []FindingInput{f}})
	if err != nil || llm.calls != 2 || out.Findings[0].VerificationStatus != "confirmed" {
		t.Fatalf("format repair failed: %v %+v", err, out)
	}
	for _, messages := range llm.messages {
		for _, m := range messages {
			if strings.Contains(m.Content, "OLD_PASS_SENTINEL") {
				t.Fatal("format repair restored Analyzer verdict")
			}
		}
	}
}
