package ai

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
)

type fatalVerdict1206Error struct {
	msg string
}

func (e fatalVerdict1206Error) Error() string                 { return e.msg }
func (e fatalVerdict1206Error) IsFatalLLMProviderError() bool { return true }

type scriptedVerdict1206LLM struct {
	mu      sync.Mutex
	prompts []string
	fn      func(call int, prompt string) (string, error)
}

func (s *scriptedVerdict1206LLM) Name() string { return "scripted-verdict-1206" }

func (s *scriptedVerdict1206LLM) Chat(_ context.Context, messages []Message) (string, error) {
	var joined strings.Builder
	for _, m := range messages {
		joined.WriteString(m.Role)
		joined.WriteString(": ")
		joined.WriteString(m.Content)
		joined.WriteString("\n")
	}
	prompt := joined.String()
	s.mu.Lock()
	call := len(s.prompts)
	s.prompts = append(s.prompts, prompt)
	s.mu.Unlock()
	return s.fn(call, prompt)
}

func (s *scriptedVerdict1206LLM) ChatStream(ctx context.Context, messages []Message, onChunk func(string)) error {
	resp, err := s.Chat(ctx, messages)
	if err == nil && onChunk != nil {
		onChunk(resp)
	}
	return err
}

func (s *scriptedVerdict1206LLM) recordedPrompts() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.prompts...)
}

func mustVerdict1206JSON(t *testing.T, v interface{}) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal failed: %v", err)
	}
	return string(raw)
}

func TestHardeningVerdict1206TightenVerificationDecisionSideEffectFree(t *testing.T) {
	for _, completeCoverage := range []string{"false", "true"} {
		t.Run("coverage_complete_"+completeCoverage, func(t *testing.T) {
			input := AgentInput{
				Context: map[string]string{
					"scanner_coverage_complete":    completeCoverage,
					"source_scope_complete":        completeCoverage,
					"verification_source_complete": completeCoverage,
				},
			}
			sharedTrace := &EvidenceRecoveryTrace{
				Version:         EvidenceRecoveryPolicy,
				Stage:           string(AgentAnalyzer),
				Mode:            "confirmation_field_repair",
				StopReason:      "decision_reached",
				Blocked:         false,
				Steps:           []EvidenceRecoveryStep{{Round: 1, RepairKind: "source_retrieval", Outcome: "confirmed"}},
				Seen:            []string{"src_fp_1"},
				PendingRequests: []EvidenceRequest{{Kind: "source", FilePath: "src/OrderDao.java", Line: 28}},
				RemainingGaps:   []string{},
			}
			callerFinding := FindingInput{
				CandidateID:             "verdict-1206-shared-1",
				FilePath:                "src/OrderDao.java",
				LineNumber:              28,
				Severity:                "high",
				CWE:                     "CWE-89",
				Title:                   "SQL 注入",
				Category:                "SQL 注入",
				Status:                  "confirmed",
				VerificationStatus:      "confirmed",
				VerificationReason:      "用户输入拼接进 SQL 语句。",
				ExternalControllability: "proven",
				VariableConnectivity:    "unknown",
				DangerousCall:           "proven",
				DefenseEffectiveness:    "absent",
				EvidenceRecovery:        sharedTrace,
				RepositoryEvidence: &RepositoryEvidence{
					Version:  "host-index",
					Complete: completeCoverage == "true",
					References: []RepositorySourceReference{{
						Kind:     "method_source",
						FilePath: "src/OrderDao.java",
						Line:     26,
						EndLine:  30,
						Code: strings.Join([]string{
							"public List<Order> query(String orderBy) {",
							"  String sql = \"SELECT * FROM orders ORDER BY \" + orderBy;",
							"  return jdbcTemplate.queryForList(sql);",
							"}",
							"",
						}, "\n"),
					}},
				},
			}

			incompleteDecision := findingVerificationDecision{
				VerificationStatus:      "confirmed",
				VerificationReason:      "用户输入拼接进 SQL 语句。",
				MissingEvidence:         make([]string, 0, 4), // spare cap ensures backing slice isn't mutated either
				ExternalControllability: "proven",
				VariableConnectivity:    "unknown",
				DangerousCall:           "proven",
				DefenseEffectiveness:    "absent",
			}

			// 1. Direct tightenVerificationDecisionForCoverage MUST NOT mutate caller's EvidenceRecovery.
			tightenedDecision, outcome := tightenVerificationDecisionForCoverage(callerFinding, incompleteDecision, input)
			if outcome != "incomplete_confirmation_downgraded" || tightenedDecision.VerificationStatus != "needs_review" {
				t.Fatalf("unexpected tighten outcome=%q status=%q", outcome, tightenedDecision.VerificationStatus)
			}
			if sharedTrace.StopReason != "decision_reached" {
				t.Fatalf("tightenVerificationDecisionForCoverage mutated caller EvidenceRecovery.StopReason to %q", sharedTrace.StopReason)
			}
			if len(incompleteDecision.MissingEvidence) != 0 {
				t.Fatalf("tightenVerificationDecisionForCoverage mutated caller MissingEvidence slice: %v", incompleteDecision.MissingEvidence)
			}

			// 2. applyFindingVerificationDecision MUST clone EvidenceRecovery and set StopReason on the clone.
			applied := applyFindingVerificationDecision(callerFinding, tightenedDecision, input, true)
			if applied.EvidenceRecovery == nil || applied.EvidenceRecovery == sharedTrace {
				t.Fatalf("applyFindingVerificationDecision failed to clone EvidenceRecovery pointer")
			}
			if applied.EvidenceRecovery.StopReason != "incomplete_verification_fields" {
				t.Fatalf("expected cloned StopReason=incomplete_verification_fields, got %q", applied.EvidenceRecovery.StopReason)
			}
			applied.EvidenceRecovery.Steps[0].Outcome = "mutated_clone"
			if sharedTrace.StopReason != "decision_reached" || sharedTrace.Steps[0].Outcome != "confirmed" {
				t.Fatalf("applyFindingVerificationDecision shared Steps or mutated caller trace: %+v", sharedTrace)
			}

			// 3. tightenFindingInputForCoverage MUST also deep-copy EvidenceRecovery and set StopReason on the clone.
			tightenedFinding, inputOutcome := tightenFindingInputForCoverage(callerFinding, input)
			if inputOutcome != "incomplete_confirmation_downgraded" || tightenedFinding.VerificationStatus != "needs_review" {
				t.Fatalf("unexpected tightenFindingInputForCoverage outcome=%q finding=%+v", inputOutcome, tightenedFinding)
			}
			if tightenedFinding.EvidenceRecovery == nil || tightenedFinding.EvidenceRecovery == sharedTrace {
				t.Fatalf("tightenFindingInputForCoverage failed to clone EvidenceRecovery pointer")
			}
			if tightenedFinding.EvidenceRecovery.StopReason != "incomplete_verification_fields" {
				t.Fatalf("expected cloned StopReason=incomplete_verification_fields, got %q", tightenedFinding.EvidenceRecovery.StopReason)
			}
			tightenedFinding.EvidenceRecovery.Steps[0].Outcome = "mutated_tighten_clone"
			if sharedTrace.StopReason != "decision_reached" || sharedTrace.Steps[0].Outcome != "confirmed" {
				t.Fatalf("tightenFindingInputForCoverage shared Steps or mutated caller trace: %+v", sharedTrace)
			}
		})
	}

	t.Run("model_probe_shared_finding_across_repeats_and_models_not_mutated", func(t *testing.T) {
		probeFinding := FindingInput{
			CandidateID: "probe-shared-1206",
			FilePath:    "src/OrderDao.java",
			LineNumber:  28,
			Severity:    "high",
			CWE:         "CWE-89",
			Title:       "SQL 注入",
			Category:    "SQL 注入",
			RepositoryEvidence: &RepositoryEvidence{
				Version:  "host-index",
				Complete: false,
				References: []RepositorySourceReference{{
					Kind:     "method_source",
					FilePath: "src/OrderDao.java",
					Line:     26,
					EndLine:  29,
					Code: strings.Join([]string{
						"public List<Order> query(String orderBy) {",
						"  String sql = \"SELECT * FROM orders ORDER BY \" + orderBy;",
						"  return jdbcTemplate.queryForList(sql);",
						"}",
					}, "\n"),
				}},
			},
		}
		prepared, err := PrepareModelProbe(ModelProbePlan{
			Policy:         "frozen-verification-probe-v2",
			BaselineModel:  "model-baseline",
			TreatmentModel: "model-treatment",
			MaxOutput:      1024,
			ContextWindow:  16384,
			Repeats:        2,
			MaxRequests:    8,
			Cases: []ModelProbeCase{{
				ID:      "case-1",
				Stage:   "analyzer",
				Finding: probeFinding,
			}},
		})
		if err != nil {
			t.Fatalf("PrepareModelProbe failed: %v", err)
		}
		// Attach a shared EvidenceRecovery trace onto the frozen case finding and
		// re-freeze PlanSHA256 to verify runModelProbe's shared c.Finding is never mutated.
		probeTrace := &EvidenceRecoveryTrace{
			Stage:      string(AgentAnalyzer),
			StopReason: "decision_reached",
			Blocked:    false,
		}
		prepared.Plan.Cases[0].Finding.EvidenceRecovery = probeTrace
		prepared.PlanSHA256 = probeHash(prepared.Plan)

		var observations []ModelProbeObservation
		err = runModelProbe(context.Background(), prepared, func(model string, _ int) LLMAdapter {
			return &scriptedVerdict1206LLM{
				fn: func(_ int, _ string) (string, error) {
					if model == "model-baseline" {
						return mustVerdict1206JSON(t, findingVerificationDecision{
							VerificationStatus:      "confirmed",
							VerificationReason:      "SQL concatenated without variable_connectivity facet.",
							ExternalControllability: "proven",
							VariableConnectivity:    "unknown",
							DangerousCall:           "proven",
							DefenseEffectiveness:    "absent",
						}), nil
					}
					return mustVerdict1206JSON(t, findingVerificationDecision{
						VerificationStatus:      "confirmed",
						VerificationReason:      "All four facets proven.",
						ExternalControllability: "proven",
						VariableConnectivity:    "proven",
						DangerousCall:           "proven",
						DefenseEffectiveness:    "absent",
					}), nil
				},
			}
		}, func(obs ModelProbeObservation) error {
			observations = append(observations, obs)
			return nil
		})
		if err != nil {
			t.Fatalf("runModelProbe failed: %v", err)
		}
		if len(observations) != 4 {
			t.Fatalf("expected 4 probe observations (2 repeats * 2 arms), got %d", len(observations))
		}
		if probeTrace.StopReason != "decision_reached" {
			t.Fatalf("runModelProbe mutated shared c.Finding.EvidenceRecovery.StopReason to %q", probeTrace.StopReason)
		}
	})
}

func TestHardeningVerdict1206AnalyzerSingleShotFieldRepairBeforeDowngrade(t *testing.T) {
	sourceBlock := strings.Join([]string{
		"File: backend/src/controllers/appControllers/settingController/updateManySetting.js",
		"Line 17 | const updateManySetting = async (Model, req, res) => {",
		"Line 18 |   const { settings } = req.body;",
		"Line 19 |   for (const item of settings) {",
		"Line 20 |     const filter = { settingKey: item.settingKey };",
		"Line 21 |     await Model.updateMany(filter, { $set: item });",
		"Line 22 |   }",
		"Line 23 | };",
	}, "\n")

	makeCandidate := func() FindingInput {
		return FindingInput{
			CandidateID:        "nosql-update-many-1206",
			FilePath:           "backend/src/controllers/appControllers/settingController/updateManySetting.js",
			LineNumber:         21,
			Severity:           "high",
			Dimension:          "security",
			Scanner:            "semgrep",
			ToolRuleID:         "js-nosql-operator-injection",
			CWE:                "CWE-943",
			Title:              "NoSQL 注入",
			Category:           "NoSQL 注入",
			Description:        "req.body.settings 中的 item.settingKey 未经标量类型校验直接传入 Mongoose updateMany 查询条件。",
			CodeSnippet:        "await Model.updateMany(filter, { $set: item });",
			FunctionCode:       "const { settings } = req.body;\nfor (const item of settings) {\n  const filter = { settingKey: item.settingKey };\n  await Model.updateMany(filter, { $set: item });\n}",
			Status:             "open",
			VerificationStatus: "needs_review",
		}
	}

	t.Run("single_shot_field_repair_completes_unknown_variable_connectivity_and_confirms", func(t *testing.T) {
		llm := &scriptedVerdict1206LLM{
			fn: func(call int, prompt string) (string, error) {
				if call == 0 {
					// Initial pass: confirmed with clear vulnerability reasoning, but left variable_connectivity="unknown".
					return mustVerdict1206JSON(t, findingVerificationDecision{
						VerificationStatus:      "confirmed",
						VerificationReason:      "req.body.settings 元素直接构造 filter={settingKey:item.settingKey} 进入 Model.updateMany，可注入 {$ne:null} 修改全部配置。",
						ExternalControllability: "proven",
						VariableConnectivity:    "unknown",
						DangerousCall:           "proven",
						DefenseEffectiveness:    "absent",
						DataFlow:                "Source: const { settings } = req.body (line 18) -> Propagation: const filter = { settingKey: item.settingKey } (line 20) -> Sink: await Model.updateMany(filter, { $set: item }) (line 21)",
						Suggestion:              "校验 typeof item.settingKey === 'string' 并显式挑选允许更新的值字段。",
						ChainNodes: []FindingChainNode{
							{
								Role:     "source",
								Name:     "req.body",
								FilePath: "backend/src/controllers/appControllers/settingController/updateManySetting.js",
								Line:     18,
								Evidence: "const { settings } = req.body;",
							},
							{
								Role:     "sink",
								Name:     "Model.updateMany",
								FilePath: "backend/src/controllers/appControllers/settingController/updateManySetting.js",
								Line:     21,
								Evidence: "await Model.updateMany(filter, { $set: item });",
							},
						},
					}), nil
				}
				if call == 1 {
					if !strings.Contains(prompt, "SINGLE-SHOT VERIFICATION FIELD REPAIR") || !strings.Contains(prompt, "variable_connectivity") {
						t.Fatalf("expected single-shot field repair prompt listing missing variable_connectivity, got:\n%s", prompt)
					}
					if !strings.Contains(prompt, "Model.updateMany(filter, { $set: item })") {
						t.Fatalf("repair prompt omitted supplied source context:\n%s", prompt)
					}
					return mustVerdict1206JSON(t, findingVerificationDecision{
						VerificationStatus:      "confirmed",
						VerificationReason:      "req.body.settings 遍历得到 item，filter={settingKey:item.settingKey} 直接传入 Model.updateMany 且无标量校验。",
						ExternalControllability: "proven",
						VariableConnectivity:    "proven",
						DangerousCall:           "proven",
						DefenseEffectiveness:    "absent",
						ChainNodes: []FindingChainNode{
							{
								Role:     "source",
								Name:     "req.body",
								FilePath: "backend/src/controllers/appControllers/settingController/updateManySetting.js",
								Line:     18,
								Evidence: "const { settings } = req.body;",
							},
							{
								Role:     "propagation",
								Name:     "filter",
								FilePath: "backend/src/controllers/appControllers/settingController/updateManySetting.js",
								Line:     20,
								Evidence: "const filter = { settingKey: item.settingKey };",
							},
							{
								Role:     "sink",
								Name:     "Model.updateMany",
								FilePath: "backend/src/controllers/appControllers/settingController/updateManySetting.js",
								Line:     21,
								Evidence: "await Model.updateMany(filter, { $set: item });",
							},
						},
					}), nil
				}
				return "", errors.New("unexpected third LLM call")
			},
		}

		out, err := (&AnalyzerAgent{llm: llm}).Execute(context.Background(), AgentInput{
			Files:    []string{sourceBlock},
			Context:  map[string]string{"output_language": "zh-CN", "verification_source_complete": "true"},
			Findings: []FindingInput{makeCandidate()},
		})
		if err != nil {
			t.Fatalf("AnalyzerAgent failed: %v", err)
		}
		if gotCalls := len(llm.recordedPrompts()); gotCalls != 2 {
			t.Fatalf("expected exactly 2 LLM calls (1 initial + 1 single-shot field repair), got %d", gotCalls)
		}
		if len(out.Findings) != 1 {
			t.Fatalf("expected 1 finding, got %d", len(out.Findings))
		}
		got := out.Findings[0]
		if got.VerificationStatus != "confirmed" || got.Status != "confirmed" || got.VariableConnectivity != "proven" {
			t.Fatalf("expected confirmed finding with proven variable_connectivity, got %+v", got)
		}
		if downgraded, _ := out.Metadata["decision_downgraded"].(bool); downgraded {
			t.Fatalf("expected zero decision_downgraded after successful field repair, metadata=%+v", out.Metadata)
		}
		if strings.Contains(out.Summary, "incomplete_confirmation_downgraded") {
			t.Fatalf("unexpected incomplete_confirmation_downgraded in summary: %s", out.Summary)
		}
		if got.EvidenceRecovery == nil || !hasOutputRepairStep(got.EvidenceRecovery) || got.EvidenceRecovery.StopReason != "decision_reached" {
			t.Fatalf("expected EvidenceRecovery with output_repair step and decision_reached, got %+v", got.EvidenceRecovery)
		}
	})

	t.Run("does_not_repeat_output_repair_when_already_attempted_and_preserves_caller_trace", func(t *testing.T) {
		callerTrace := &EvidenceRecoveryTrace{
			Version:    EvidenceRecoveryPolicy,
			Stage:      string(AgentAnalyzer),
			Mode:       "confirmation_field_repair",
			StopReason: "decision_reached",
			Steps:      []EvidenceRecoveryStep{{Round: 1, RepairKind: "output_repair", Outcome: "incomplete_verification_fields"}},
		}
		cand := makeCandidate()
		cand.EvidenceRecovery = callerTrace

		llm := &scriptedVerdict1206LLM{
			fn: func(call int, _ string) (string, error) {
				if call > 0 {
					return "", errors.New("unexpected second output_repair call")
				}
				return mustVerdict1206JSON(t, findingVerificationDecision{
					VerificationStatus:      "confirmed",
					VerificationReason:      "Still missing variable_connectivity.",
					ExternalControllability: "proven",
					VariableConnectivity:    "unknown",
					DangerousCall:           "proven",
					DefenseEffectiveness:    "absent",
				}), nil
			},
		}

		out, err := (&AnalyzerAgent{llm: llm}).Execute(context.Background(), AgentInput{
			Files:    []string{sourceBlock},
			Context:  map[string]string{"output_language": "zh-CN", "verification_source_complete": "true"},
			Findings: []FindingInput{cand},
		})
		if err != nil {
			t.Fatalf("AnalyzerAgent failed: %v", err)
		}
		if gotCalls := len(llm.recordedPrompts()); gotCalls != 1 {
			t.Fatalf("expected 1 LLM call when output_repair already ran, got %d", gotCalls)
		}
		if out.Findings[0].VerificationStatus != "needs_review" || out.Findings[0].EvidenceRecovery == nil || out.Findings[0].EvidenceRecovery.StopReason != "incomplete_verification_fields" {
			t.Fatalf("expected downgraded needs_review with cloned StopReason=incomplete_verification_fields, got %+v", out.Findings[0])
		}
		if callerTrace.StopReason != "decision_reached" {
			t.Fatalf("caller EvidenceRecovery pointer was mutated: %+v", callerTrace)
		}
	})

	t.Run("propagates_fatal_provider_error_from_single_shot_field_repair", func(t *testing.T) {
		llm := &scriptedVerdict1206LLM{
			fn: func(call int, _ string) (string, error) {
				if call == 0 {
					return mustVerdict1206JSON(t, findingVerificationDecision{
						VerificationStatus:      "confirmed",
						VerificationReason:      "Confirmed with unknown variable_connectivity.",
						ExternalControllability: "proven",
						VariableConnectivity:    "unknown",
						DangerousCall:           "proven",
						DefenseEffectiveness:    "absent",
					}), nil
				}
				return "", fatalVerdict1206Error{msg: "401 unauthorized invalid API key"}
			},
		}
		_, err := (&AnalyzerAgent{llm: llm}).Execute(context.Background(), AgentInput{
			Files:    []string{sourceBlock},
			Context:  map[string]string{"output_language": "zh-CN"},
			Findings: []FindingInput{makeCandidate()},
		})
		if err == nil || !IsFatalLLMProviderError(err) {
			t.Fatalf("expected fatal provider error propagated, got %v", err)
		}
	})
}

func TestHardeningVerdict1206ConfirmerPureHostSourceSupplementationReReview(t *testing.T) {
	controllerRef := RepositorySourceReference{
		Kind:     "function_source",
		FilePath: "backend/src/controllers/coreControllers/adminAuth/resetPassword.js",
		Line:     26,
		EndLine:  33,
		Code: strings.Join([]string{
			"const resetPassword = async (req, res) => {",
			"  const { userId, resetToken, password } = req.body;",
			"  const tokenQuery = buildResetTokenFilter(userId, resetToken);",
			"  const userPassword = await UserPassword.findOne(tokenQuery);",
			"  if (!userPassword) return res.status(403).json({ success: false });",
			"  await UserPassword.updateOne({ _id: userPassword._id }, { password });",
			"  return res.status(200).json({ success: true });",
			"};",
		}, "\n"),
	}
	helperRef := RepositorySourceReference{
		Kind:     "function_source",
		FilePath: "backend/src/controllers/coreControllers/adminAuth/tokenHelper.js",
		Line:     10,
		EndLine:  14,
		Code: strings.Join([]string{
			"function buildResetTokenFilter(userId, resetToken) {",
			"  // Passes raw req.body.resetToken object directly into Mongo query filter",
			"  return { user: userId, resetToken: resetToken, removed: false };",
			"}",
			"module.exports = { buildResetTokenFilter };",
		}, "\n"),
	}

	forbiddenAnalyzerStrings := []string{
		"ANALYZER_SECRET_REASON_DO_NOT_LEAK_1206",
		"ANALYZER_SECRET_DATAFLOW_DO_NOT_LEAK_1206",
		"ANALYZER_SECRET_NODE_NAME_DO_NOT_LEAK_1206",
		"ANALYZER_SECRET_QUOTE_DO_NOT_LEAK_1206",
		"ANALYZER_SECRET_DESCRIPTION_DO_NOT_LEAK_1206",
	}

	makeAnalyzerConfirmedFinding := func(id string) FindingInput {
		return FindingInput{
			CandidateID:             id,
			FilePath:                controllerRef.FilePath,
			LineNumber:              29,
			Severity:                "critical",
			Dimension:               "security",
			Scanner:                 "semgrep",
			ToolRuleID:              "js-nosql-reset-bypass",
			CWE:                     "CWE-943",
			Title:                   "NoSQL 注入",
			Category:                "NoSQL 注入",
			Description:             "ANALYZER_SECRET_DESCRIPTION_DO_NOT_LEAK_1206",
			Status:                  "confirmed",
			VerificationStatus:      "confirmed",
			VerificationReason:      "ANALYZER_SECRET_REASON_DO_NOT_LEAK_1206",
			DataFlow:                "ANALYZER_SECRET_DATAFLOW_DO_NOT_LEAK_1206",
			ExternalControllability: "proven",
			VariableConnectivity:    "proven",
			DangerousCall:           "proven",
			DefenseEffectiveness:    "absent",
			ChainNodes: []FindingChainNode{
				{
					Role:     "source",
					Name:     "ANALYZER_SECRET_NODE_NAME_DO_NOT_LEAK_1206",
					FilePath: controllerRef.FilePath,
					Line:     27,
					Evidence: "ANALYZER_SECRET_QUOTE_DO_NOT_LEAK_1206",
				},
				{
					Role:     "propagation",
					Name:     "ANALYZER_SECRET_NODE_NAME_DO_NOT_LEAK_1206",
					FilePath: helperRef.FilePath,
					Line:     12,
					Evidence: "ANALYZER_SECRET_QUOTE_DO_NOT_LEAK_1206",
				},
				{
					Role:     "sink",
					Name:     "UserPassword.findOne",
					FilePath: controllerRef.FilePath,
					Line:     29,
					Evidence: "const userPassword = await UserPassword.findOne(tokenQuery);",
				},
			},
		}
	}

	for _, workerLimit := range []int{1, 2} {
		mode := "sequential"
		inputsCount := 1
		if workerLimit > 1 {
			mode = "parallel"
			inputsCount = 2
		}
		t.Run(mode+"_supplements_missing_cross_file_host_source_and_confirms_blindly", func(t *testing.T) {
			var lookupMu sync.Mutex
			var requestedCoords []EvidenceRequest

			llm := &scriptedVerdict1206LLM{
				fn: func(_ int, prompt string) (string, error) {
					for _, leak := range forbiddenAnalyzerStrings {
						if strings.Contains(prompt, leak) {
							t.Errorf("BLIND REVIEW VIOLATION: Confirmer prompt leaked Analyzer text %q:\n%s", leak, prompt)
						}
					}
					// Pass 1: helperRef is not yet in RepositoryEvidence, so Confirmer rejects/reviews based on incomplete local window.
					if !strings.Contains(prompt, "tokenHelper.js") {
						return mustVerdict1206JSON(t, findingVerificationDecision{
							VerificationStatus:      "rejected",
							VerificationReason:      "仅见 buildResetTokenFilter 调用，未见 resetToken 未经强类型转换直接进入查询对象。",
							ExternalControllability: "proven",
							VariableConnectivity:    "disproven",
							DangerousCall:           "disproven",
							DefenseEffectiveness:    "effective",
							ChainNodes: []FindingChainNode{{
								Role:     "defense",
								Name:     "buildResetTokenFilter",
								FilePath: controllerRef.FilePath,
								Line:     28,
								Evidence: "const tokenQuery = buildResetTokenFilter(userId, resetToken);",
							}},
						}), nil
					}
					// Re-Review Pass (after host source supplementation of tokenHelper.js:12):
					// Pure host code proves resetToken object flows directly into UserPassword.findOne!
					return mustVerdict1206JSON(t, findingVerificationDecision{
						VerificationStatus:      "confirmed",
						VerificationReason:      "req.body.resetToken 经 buildResetTokenFilter 原样放入查询对象 { resetToken } 并传入 UserPassword.findOne，攻击者可传 {$ne:null} 绕过重置令牌校验。",
						ExternalControllability: "proven",
						VariableConnectivity:    "proven",
						DangerousCall:           "proven",
						DefenseEffectiveness:    "absent",
						ChainNodes: []FindingChainNode{
							{
								Role:     "source",
								Name:     "req.body",
								FilePath: controllerRef.FilePath,
								Line:     27,
								Evidence: "const { userId, resetToken, password } = req.body;",
							},
							{
								Role:     "propagation",
								Name:     "buildResetTokenFilter",
								FilePath: helperRef.FilePath,
								Line:     12,
								Evidence: "return { user: userId, resetToken: resetToken, removed: false };",
							},
							{
								Role:     "sink",
								Name:     "UserPassword.findOne",
								FilePath: controllerRef.FilePath,
								Line:     29,
								Evidence: "const userPassword = await UserPassword.findOne(tokenQuery);",
							},
						},
					}), nil
				},
			}

			findings := make([]FindingInput, 0, inputsCount)
			for i := 0; i < inputsCount; i++ {
				f := makeAnalyzerConfirmedFinding("reset-pw-1206-" + string(rune('a'+i)))
				findings = append(findings, f)
			}

			input := AgentInput{
				WorkerLimit: workerLimit,
				Findings:    findings,
				Context: map[string]string{
					"output_language":              "zh-CN",
					"scanner_coverage_complete":    "true",
					"source_scope_complete":        "true",
					"verification_source_complete": "true",
				},
				// Simulate Confirmer's PrepareFindingEvidence initializing only the primary file's evidence.
				PrepareFindingEvidence: func(_ context.Context, list []FindingInput) []FindingInput {
					out := make([]FindingInput, len(list))
					for i := range list {
						out[i] = list[i]
						out[i].RepositoryEvidence = &RepositoryEvidence{
							Version:    "host-index",
							Complete:   true,
							References: []RepositorySourceReference{controllerRef},
						}
					}
					return out
				},
				ResolveFindingEvidence: func(_ context.Context, probe FindingInput, reqs []EvidenceRequest) EvidenceLookupResult {
					// Ensure even the FindingInput passed to ResolveFindingEvidence has been stripped of Analyzer reasoning.
					if probe.VerificationReason != "" || probe.DataFlow != "" {
						t.Errorf("ResolveFindingEvidence received non-blind FindingInput: %+v", probe)
					}
					lookupMu.Lock()
					requestedCoords = append(requestedCoords, reqs...)
					lookupMu.Unlock()
					var refs []RepositorySourceReference
					for _, req := range reqs {
						if req.Kind == "source" && agentCoveragePathsOverlap(req.FilePath, helperRef.FilePath) && req.Line == 12 {
							refs = append(refs, helperRef)
						}
					}
					return EvidenceLookupResult{Complete: true, References: refs}
				},
			}

			out, err := (&ConfirmerAgent{llm: NewBudgetedAdapter(llm, RuntimeConfig{ContextWindow: 32768, MaxTokens: 8192})}).Execute(context.Background(), input)
			if err != nil {
				t.Fatalf("ConfirmerAgent (%s) failed: %v", mode, err)
			}
			prompts := llm.recordedPrompts()
			// Each candidate does 1 initial blind review + 1 host-supplemented blind re-review = 2 calls per candidate.
			if len(prompts) != inputsCount*2 {
				t.Fatalf("expected %d LLM calls (%d per candidate), got %d", inputsCount*2, 2, len(prompts))
			}
			if len(requestedCoords) != inputsCount {
				t.Fatalf("expected %d missing coordinate host lookups, got %d (%+v)", inputsCount, len(requestedCoords), requestedCoords)
			}
			if len(out.Findings) != inputsCount {
				t.Fatalf("expected %d output findings, got %d", inputsCount, len(out.Findings))
			}
			for idx, got := range out.Findings {
				if got.VerificationStatus != "confirmed" || got.Status != "confirmed" || got.VerificationMethod != "independent_blind_review" {
					t.Fatalf("finding[%d] did not converge to confirmed in blind re-review: %+v", idx, got)
				}
				if len(got.ChainNodes) != 3 {
					t.Fatalf("finding[%d] expected 3 source-bound chain nodes, got %+v", idx, got.ChainNodes)
				}
				for _, leak := range forbiddenAnalyzerStrings {
					if leak == "ANALYZER_SECRET_DESCRIPTION_DO_NOT_LEAK_1206" {
						continue // immutable candidate Description stays on output report struct, never in Confirmer LLM prompt
					}
					if strings.Contains(got.VerificationReason, leak) || strings.Contains(got.DataFlow, leak) {
						t.Fatalf("finding[%d] inherited Analyzer verdict text %q: %+v", idx, leak, got)
					}
				}
			}
			if gotMeta := agentMetadataInt(out.Metadata, "host_source_supplemented_rereviews"); gotMeta != inputsCount {
				t.Fatalf("expected host_source_supplemented_rereviews=%d, got %d (metadata=%+v)", inputsCount, gotMeta, out.Metadata)
			}
		})
	}

	t.Run("no_rereview_when_all_analyzer_coordinates_already_covered", func(t *testing.T) {
		f := makeAnalyzerConfirmedFinding("already-covered-1206")
		f.RepositoryEvidence = &RepositoryEvidence{
			Version:    "host-index",
			Complete:   true,
			References: []RepositorySourceReference{controllerRef, helperRef},
		}
		llm := &scriptedVerdict1206LLM{
			fn: func(call int, _ string) (string, error) {
				if call > 0 {
					return "", errors.New("unexpected second Confirmer call when all coordinates were already covered")
				}
				return mustVerdict1206JSON(t, findingVerificationDecision{
					VerificationStatus:      "rejected",
					VerificationReason:      "Supplied code already covered; counterexample found.",
					ExternalControllability: "proven",
					VariableConnectivity:    "disproven",
					DangerousCall:           "disproven",
					DefenseEffectiveness:    "effective",
					ChainNodes: []FindingChainNode{{
						Role:     "defense",
						Name:     "resetPassword",
						FilePath: controllerRef.FilePath,
						Line:     28,
						Evidence: "const tokenQuery = buildResetTokenFilter(userId, resetToken);",
					}},
				}), nil
			},
		}
		out, err := (&ConfirmerAgent{llm: NewBudgetedAdapter(llm, RuntimeConfig{ContextWindow: 32768, MaxTokens: 8192})}).Execute(context.Background(), AgentInput{
			Findings: []FindingInput{f},
			Context:  map[string]string{"output_language": "zh-CN", "verification_source_complete": "true"},
		})
		if err != nil {
			t.Fatalf("ConfirmerAgent failed: %v", err)
		}
		if len(llm.recordedPrompts()) != 1 || out.Findings[0].VerificationStatus != "rejected" {
			t.Fatalf("expected 1 LLM call and rejected verdict without redundant re-review, calls=%d out=%+v", len(llm.recordedPrompts()), out.Findings[0])
		}
	})

	t.Run("supplements_from_overlapping_host_files_batch_on_needs_review_disagreement", func(t *testing.T) {
		f := makeAnalyzerConfirmedFinding("files-batch-supplement-1206")
		// Analyzer cited relative path without "backend/" prefix while input.Files carries "backend/..."
		f.ChainNodes[1].FilePath = "src/controllers/coreControllers/adminAuth/tokenHelper.js"

		llm := &scriptedVerdict1206LLM{
			fn: func(_ int, prompt string) (string, error) {
				for _, leak := range forbiddenAnalyzerStrings {
					if strings.Contains(prompt, leak) {
						t.Errorf("BLIND REVIEW VIOLATION: Confirmer prompt leaked Analyzer text %q", leak)
					}
				}
				if !strings.Contains(prompt, "tokenHelper.js") {
					return mustVerdict1206JSON(t, findingVerificationDecision{
						VerificationStatus:      "needs_review",
						VerificationReason:      "缺少 buildResetTokenFilter 实现源码。",
						MissingEvidence:         []string{"external_service:auth_helper_unknown"},
						ExternalControllability: "proven",
						VariableConnectivity:    "unknown",
						DangerousCall:           "unknown",
						DefenseEffectiveness:    "unknown",
					}), nil
				}
				return mustVerdict1206JSON(t, findingVerificationDecision{
					VerificationStatus:      "confirmed",
					VerificationReason:      "补齐宿主机源码后确认 req.body.resetToken 原样进入 UserPassword.findOne 查询过滤器。",
					ExternalControllability: "proven",
					VariableConnectivity:    "proven",
					DangerousCall:           "proven",
					DefenseEffectiveness:    "absent",
					ChainNodes: []FindingChainNode{
						{
							Role:     "source",
							Name:     "req.body",
							FilePath: controllerRef.FilePath,
							Line:     27,
							Evidence: "const { userId, resetToken, password } = req.body;",
						},
						{
							Role:     "propagation",
							Name:     "buildResetTokenFilter",
							FilePath: helperRef.FilePath,
							Line:     12,
							Evidence: "return { user: userId, resetToken: resetToken, removed: false };",
						},
						{
							Role:     "sink",
							Name:     "UserPassword.findOne",
							FilePath: controllerRef.FilePath,
							Line:     29,
							Evidence: "const userPassword = await UserPassword.findOne(tokenQuery);",
						},
					},
				}), nil
			},
		}

		hostHelperBatch := strings.Join([]string{
			"File: " + helperRef.FilePath,
			"Line 10 | function buildResetTokenFilter(userId, resetToken) {",
			"Line 11 |   // Passes raw req.body.resetToken object directly into Mongo query filter",
			"Line 12 |   return { user: userId, resetToken: resetToken, removed: false };",
			"Line 13 | }",
			"Line 14 | module.exports = { buildResetTokenFilter };",
		}, "\n")

		out, err := (&ConfirmerAgent{llm: NewBudgetedAdapter(llm, RuntimeConfig{ContextWindow: 32768, MaxTokens: 8192})}).Execute(context.Background(), AgentInput{
			Files:    []string{hostHelperBatch},
			Findings: []FindingInput{f},
			Context:  map[string]string{"output_language": "zh-CN", "verification_source_complete": "true"},
			PrepareFindingEvidence: func(_ context.Context, list []FindingInput) []FindingInput {
				out := append([]FindingInput(nil), list...)
				out[0].RepositoryEvidence = &RepositoryEvidence{
					Version:    "host-index",
					Complete:   true,
					References: []RepositorySourceReference{controllerRef},
				}
				return out
			},
		})
		if err != nil {
			t.Fatalf("ConfirmerAgent failed: %v", err)
		}
		if len(llm.recordedPrompts()) != 2 || out.Findings[0].VerificationStatus != "confirmed" {
			t.Fatalf("expected 2 LLM calls and confirmed verdict after host Files supplementation, calls=%d out=%+v", len(llm.recordedPrompts()), out.Findings[0])
		}
	})
}
