package ai

import (
	"context"
	"strings"
	"testing"
)

func Test1205LogicSemanticWeakRandomnessRoutesToIntrinsicAndConfirmsInAnalyzerAndBlindReview(t *testing.T) {
	phrases := []string{
		"随机数", "弱随机", "伪随机", "随机源",
		"prng", "math.random", "shortid", "insufficient entropy", "weak random", "predictable token",
	}
	for _, phrase := range phrases {
		f := FindingInput{
			FilePath: "backend/src/controllers/auth/reset.js",
			Scanner:  "logic_semantic",
			Title:    "安全风险: " + phrase,
			Category: phrase,
			Tags:     []string{"business_logic"},
		}
		if !legacyIntrinsicEvidence(f) || legacyLogicEvidence(f) || findingEvidenceContract(f) != "intrinsic" || !findingUsesIntrinsicEvidence(f) || findingUsesLogicEvidence(f) {
			t.Fatalf("phrase %q did not route deterministically to intrinsic contract: contract=%q", phrase, findingEvidenceContract(f))
		}
	}

	ref := RepositorySourceReference{
		FilePath: "backend/src/controllers/auth/resetPassword.js",
		Line:     12,
		EndLine:  16,
		Code: strings.Join([]string{
			"async function forgotPassword(req, res) {",
			"  const user = await User.findOne({ email: req.body.email });",
			"  const resetToken = shortid.generate();",
			"  await UserPassword.updateOne({ user: user._id }, { resetToken });",
			"}",
		}, "\n"),
	}
	seed := FindingInput{
		CandidateID:  "seed-weak-rng-1205",
		FilePath:     ref.FilePath,
		LineNumber:   14,
		Severity:     "high",
		Dimension:    "security",
		Scanner:      "logic_semantic",
		Tags:         []string{"business_logic"},
		Title:        "随机数安全性不足",
		Category:     "随机数安全性不足",
		CWE:          "",
		Description:  "密码重置令牌使用 shortid.generate() 生成，底层依赖 Math.random()，可被攻击者预测。",
		CodeSnippet:  "const resetToken = shortid.generate();",
		FunctionCode: ref.Code,
		RepositoryEvidence: &RepositoryEvidence{
			Version:  "host-index",
			Complete: true,
			References: []RepositorySourceReference{
				ref,
			},
		},
	}

	if gotCWE := InferFindingCWE(seed); gotCWE != "CWE-338" {
		t.Fatalf("InferFindingCWE(随机数安全性不足) = %q, want CWE-338", gotCWE)
	}
	blindView := blindConfirmationFinding(seed)
	if blindView.CWE != "CWE-338" || confirmationCategory(blindView) != "intrinsic" {
		t.Fatalf("blindConfirmationFinding lost CWE-338 or intrinsic contract: cwe=%q contract=%q", blindView.CWE, confirmationCategory(blindView))
	}
	if instr := categoryConfirmationInstruction(blindView); !strings.Contains(instr, "INTRINSIC CONFIRMATION CONTRACT") || !strings.Contains(instr, "external_controllability") {
		t.Fatalf("intrinsic confirmation instruction missing expected guidance: %s", instr)
	}

	analyzerDecision := findingVerificationDecision{
		VerificationStatus:      "confirmed",
		VerificationReason:      "forgotPassword 直接调用 shortid.generate() 生成密码重置令牌并持久化，shortid 基于非密码学安全的 Math.random()，无可替代防护。",
		ExternalControllability: "unknown",
		VariableConnectivity:    "unknown",
		DangerousCall:           "proven",
		DefenseEffectiveness:    "absent",
		DataFlow:                "Line 14 shortid.generate() -> Line 15 UserPassword.updateOne({ resetToken })",
		Suggestion:              "使用 crypto.randomBytes(32).toString('hex') 替代 shortid.generate()。",
		ChainNodes: []FindingChainNode{
			{
				Role:     "sink",
				Name:     "shortid.generate",
				FilePath: ref.FilePath,
				Line:     14,
				Evidence: "  const resetToken = shortid.generate();",
			},
		},
	}

	analyzerLLM := &recoveryLLM{replies: []string{blindJSON(t, analyzerDecision)}}
	analyzerInput := AgentInput{
		Findings: []FindingInput{seed},
		DependencyFacts: []RepositoryDependencyFact{
			{Manifest: "backend/package.json", Scope: "backend", Package: "shortid", Version: "^2.2.16", VersionKind: "declared_constraint"},
		},
		Context: map[string]string{
			"scanner_coverage_complete":    "true",
			"source_scope_complete":        "true",
			"verification_source_complete": "true",
		},
	}
	analyzedOut, err := (&AnalyzerAgent{llm: recoveryAdapter(analyzerLLM)}).Execute(context.Background(), analyzerInput)
	if err != nil {
		t.Fatalf("AnalyzerAgent failed: %v", err)
	}
	if len(analyzerLLM.prompts) != 1 {
		t.Fatalf("expected 1 analyzer call, got %d", len(analyzerLLM.prompts))
	}
	if !strings.Contains(analyzerLLM.prompts[0], "HOST EVIDENCE CONTRACT: intrinsic") || strings.Contains(analyzerLLM.prompts[0], "MANDATORY LOGIC OUTPUT:") {
		t.Fatalf("analyzer prompt used wrong evidence contract:\n%s", analyzerLLM.prompts[0])
	}
	if len(analyzedOut.Findings) != 1 {
		t.Fatalf("expected 1 analyzed finding, got %d", len(analyzedOut.Findings))
	}
	analyzed := analyzedOut.Findings[0]
	if analyzed.CWE != "CWE-338" || analyzed.VerificationStatus != "confirmed" || analyzed.Status != "confirmed" {
		t.Fatalf("expected Analyzer CWE-338 confirmed finding, got %+v", analyzed)
	}

	t.Run("confirmer_direct_confirmed_with_unknown_external_controllability", func(t *testing.T) {
		confirmerDecision := findingVerificationDecision{
			VerificationStatus:      "confirmed",
			VerificationReason:      "源码第 14 行使用 shortid.generate() 生成重置口令 token，shortid 非 CSPRNG 且无额外熵源混合。",
			ExternalControllability: "unknown",
			VariableConnectivity:    "unknown",
			DangerousCall:           "proven",
			DefenseEffectiveness:    "absent",
			ChainNodes: []FindingChainNode{
				{
					Role:     "sink",
					Name:     "shortid.generate",
					FilePath: ref.FilePath,
					Line:     14,
					Evidence: "  const resetToken = shortid.generate();",
				},
			},
		}
		confLLM := &recoveryLLM{replies: []string{blindJSON(t, confirmerDecision)}}
		confOut, err := (&ConfirmerAgent{llm: recoveryAdapter(confLLM)}).Execute(context.Background(), AgentInput{
			Findings:        []FindingInput{analyzed},
			DependencyFacts: analyzerInput.DependencyFacts,
			Context:         analyzerInput.Context,
		})
		if err != nil || len(confOut.Findings) != 1 {
			t.Fatalf("ConfirmerAgent failed: err=%v out=%+v", err, confOut)
		}
		got := confOut.Findings[0]
		if got.VerificationStatus != "confirmed" || got.Status != "confirmed" || got.CWE != "CWE-338" || got.VerificationMethod != "independent_blind_review" {
			t.Fatalf("expected blind review confirmation, got %+v", got)
		}
		if len(got.MissingEvidence) != 0 {
			t.Fatalf("expected empty MissingEvidence, got %v", got.MissingEvidence)
		}
	})

	t.Run("confirmer_needs_review_with_proven_dangerous_call_promotes_to_intrinsic_confirmed", func(t *testing.T) {
		hesitantDecision := findingVerificationDecision{
			VerificationStatus:      "needs_review",
			VerificationReason:      "shortid.generate() 已证实用于生成重置令牌且无防护，但外部可控性字段不适用。",
			MissingEvidence:         []string{"automated_verification_incomplete", "independent_confirmation_evidence_incomplete"},
			ExternalControllability: "unknown",
			VariableConnectivity:    "unknown",
			DangerousCall:           "proven",
			DefenseEffectiveness:    "absent",
			ChainNodes: []FindingChainNode{
				{
					Role:     "sink",
					Name:     "shortid.generate",
					FilePath: ref.FilePath,
					Line:     14,
					Evidence: "  const resetToken = shortid.generate();",
				},
			},
		}
		baseBlind := independentDecisionBase(seed)
		baseBlind.VerificationStatus = "needs_review"
		baseBlind.MissingEvidence = hesitantDecision.MissingEvidence
		baseBlind.ExternalControllability = "unknown"
		baseBlind.DangerousCall = "proven"
		baseBlind.DefenseEffectiveness = "absent"
		baseBlind.ChainNodes = bindIndependentDecisionNodes(seed, hesitantDecision)

		tightened, outcome := tightenFindingInputForCoverage(baseBlind, analyzerInput)
		if outcome != "intrinsic_review_confirmed" || tightened.VerificationStatus != "confirmed" || tightened.Status != "confirmed" || tightened.CWE != "CWE-338" {
			t.Fatalf("expected intrinsic_review_confirmed, got outcome=%q finding=%+v", outcome, tightened)
		}
		if len(tightened.MissingEvidence) != 0 {
			t.Fatalf("expected stale incomplete missing_evidence cleared, got %v", tightened.MissingEvidence)
		}

		// End-to-end ConfirmerAgent execution when blind reviewer returns needs_review
		// due to external_controllability="unknown" despite proven dangerous_call + absent defense.
		confLLM := &recoveryLLM{replies: []string{blindJSON(t, hesitantDecision)}}
		confOut, err := (&ConfirmerAgent{llm: recoveryAdapter(confLLM)}).Execute(context.Background(), AgentInput{
			Findings:        []FindingInput{analyzed},
			DependencyFacts: analyzerInput.DependencyFacts,
			Context:         analyzerInput.Context,
			ResolveFindingEvidence: func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult {
				return EvidenceLookupResult{Complete: true, References: []RepositorySourceReference{ref}}
			},
		})
		if err != nil || len(confOut.Findings) != 1 {
			t.Fatalf("end-to-end ConfirmerAgent failed: err=%v out=%+v", err, confOut)
		}
		if confOut.Findings[0].VerificationStatus != "confirmed" || confOut.Findings[0].Status != "confirmed" || len(confOut.Findings[0].MissingEvidence) != 0 {
			t.Fatalf("expected end-to-end ConfirmerAgent promotion to confirmed, got %+v", confOut.Findings[0])
		}

		// Negative check: external gap or missing source-bound node must NOT promote.
		withExternalGap := baseBlind
		withExternalGap.MissingEvidence = []string{"runtime_configuration:custom_entropy_provider"}
		keptGap, gapOutcome := tightenFindingInputForCoverage(withExternalGap, analyzerInput)
		if keptGap.VerificationStatus != "needs_review" || gapOutcome != "independent_review_incomplete" {
			t.Fatalf("external gap in blind review should remain needs_review/independent_review_incomplete, got %q/%q", keptGap.VerificationStatus, gapOutcome)
		}

		withoutNodes := baseBlind
		withoutNodes.ChainNodes = nil
		keptNoNodes, noNodeOutcome := tightenFindingInputForCoverage(withoutNodes, analyzerInput)
		if keptNoNodes.VerificationStatus != "needs_review" || noNodeOutcome != "independent_review_incomplete" {
			t.Fatalf("node-less blind review must not promote, got %q/%q", keptNoNodes.VerificationStatus, noNodeOutcome)
		}
	})
}

func Test1205DeterministicCryptoAndPRNGDependencyFacts(t *testing.T) {
	withShortID := AgentInput{
		Findings: []FindingInput{{FilePath: "backend/src/controllers/auth.js", CWE: "CWE-338", Title: "随机数安全性不足"}},
		DependencyFacts: []RepositoryDependencyFact{
			{Manifest: "backend/package.json", Scope: "backend", Package: "shortid", Version: "^2.2.16", VersionKind: "declared_constraint"},
			{Manifest: "backend/package.json", Scope: "backend", Package: "nanoid", Version: "^5.0.0", VersionKind: "declared_constraint"},
			{Manifest: "backend/package.json", Scope: "backend", Package: "uuid", Version: "^9.0.0", VersionKind: "declared_constraint"},
			{Manifest: "backend/package.json", Scope: "backend", Package: "bcryptjs", Version: "^2.4.3", VersionKind: "declared_constraint"},
			{Manifest: "backend/package.json", Scope: "backend", Package: "bcrypt", Version: "^5.1.1", VersionKind: "declared_constraint"},
		},
	}
	nav := dependencyNavigationForInput(withShortID)
	for _, want := range []string{
		"shortid: deprecated package using Math.random() internally",
		"NOT a CSPRNG",
		"CWE-338",
		"nanoid: v4/default random generator uses OS CSPRNG",
		"uuid: v4/default random generator uses OS CSPRNG",
		"bcryptjs: adaptive salted password hashing",
		"bcrypt: adaptive salted password hashing",
	} {
		if !strings.Contains(nav, want) {
			t.Fatalf("expected %q in dependency navigation, got:\n%s", want, nav)
		}
	}

	withoutShortID := AgentInput{
		Findings: []FindingInput{{FilePath: "backend/src/controllers/auth.js", CWE: "CWE-338", Title: "随机数安全性不足"}},
		DependencyFacts: []RepositoryDependencyFact{
			{Manifest: "backend/package.json", Scope: "backend", Package: "express", Version: "^4.19.2", VersionKind: "declared_constraint"},
			{Manifest: "frontend/package.json", Scope: "frontend", Package: "shortid", Version: "^2.2.16", VersionKind: "declared_constraint"},
		},
	}
	navAbsent := dependencyNavigationForInput(withoutShortID)
	for _, forbidden := range []string{"shortid", "Math.random()", "nanoid", "uuid", "bcryptjs", "Deterministic security primitive facts"} {
		if strings.Contains(navAbsent, forbidden) {
			t.Fatalf("unexpected %q leaked when package is absent from finding scope:\n%s", forbidden, navAbsent)
		}
	}
}

func Test1205ResolveVerificationEvidenceIDsExactQuoteSelfHealing(t *testing.T) {
	ref := RepositorySourceReference{
		FilePath: "backend/src/controllers/auth/resetPassword.js",
		Line:     12,
		EndLine:  16,
		Code: strings.Join([]string{
			"async function forgotPassword(req, res) {",
			"  const user = await User.findOne({ email: req.body.email });",
			"  const resetToken = shortid.generate();",
			"  await UserPassword.updateOne({ user: user._id }, { resetToken });",
			"}",
		}, "\n"),
	}
	f := FindingInput{
		FilePath:           ref.FilePath,
		LineNumber:         14,
		CWE:                "CWE-338",
		Title:              "随机数安全性不足",
		Category:           "随机数安全性不足",
		RepositoryEvidence: &RepositoryEvidence{Complete: true, References: []RepositorySourceReference{ref}},
	}

	t.Run("auto_heals_wrong_or_stale_evidence_id_and_numbered_prefix_on_unique_exact_quote", func(t *testing.T) {
		for _, badNode := range []FindingChainNode{
			{
				Role:       "sink",
				Name:       "shortid.generate",
				EvidenceID: "src_wrong_model_hallucinated_id",
				FilePath:   ref.FilePath,
				Line:       14,
				Evidence:   "Line 14 |   const resetToken = shortid.generate();",
			},
			{
				Role:           "sink",
				Name:           "shortid.generate",
				EvidenceID:     sourceEvidenceID(ref),
				EvidenceOffset: 14, // model confused 1-based line number with 0-based offset
				FilePath:       "./backend/src/controllers/auth/resetPassword.js",
				Line:           14,
				Evidence:       "const resetToken = shortid.generate();",
			},
			{
				Role:           "sink",
				Name:           "shortid.generate",
				EvidenceID:     "",
				EvidenceOffset: 99,
				FilePath:       ref.FilePath,
				Line:           14,
				Evidence:       "14: const resetToken = shortid.generate();",
			},
		} {
			d := findingVerificationDecision{
				VerificationStatus:   "confirmed",
				VerificationReason:   "shortid.generate() confirmed at line 14",
				DangerousCall:        "proven",
				DefenseEffectiveness: "absent",
				ChainNodes:           []FindingChainNode{badNode},
			}
			resolved := resolveVerificationEvidenceIDs(f, d)
			if resolved.VerificationStatus != "confirmed" || containsChainString(resolved.MissingEvidence, "invalid_evidence_id") {
				t.Fatalf("expected exact-quote self-healing to succeed, got %+v", resolved)
			}
			gotNode := resolved.ChainNodes[0]
			if gotNode.EvidenceID != sourceEvidenceID(ref) || gotNode.Line != 14 || gotNode.EvidenceOffset != 2 || strings.TrimSpace(gotNode.Evidence) != "const resetToken = shortid.generate();" {
				t.Fatalf("unexpected healed node: %+v", gotNode)
			}
			if errs := confirmationContractErrors(f, resolved); len(errs) != 0 {
				t.Fatalf("healed node failed confirmationContractErrors: %v", errs)
			}
		}
	})

	t.Run("flags_fabricated_quotes_wrong_lines_and_conflicting_refs", func(t *testing.T) {
		fabricated := findingVerificationDecision{
			VerificationStatus:   "confirmed",
			VerificationReason:   "invented statement",
			DangerousCall:        "proven",
			DefenseEffectiveness: "absent",
			ChainNodes: []FindingChainNode{{
				Role:       "sink",
				EvidenceID: "src_wrong_id",
				FilePath:   ref.FilePath,
				Line:       14,
				Evidence:   "const resetToken = Math.random().toString(36);",
			}},
		}
		gotFab := resolveVerificationEvidenceIDs(f, fabricated)
		if gotFab.VerificationStatus != "needs_review" || !containsChainString(gotFab.MissingEvidence, "invalid_evidence_id") {
			t.Fatalf("fabricated quote bypassed invalid_evidence_id: %+v", gotFab)
		}

		conflictingRef := ref
		conflictingRef.Code = strings.ReplaceAll(ref.Code, "shortid.generate()", "crypto.randomUUID()")
		conflictFinding := f
		conflictFinding.RepositoryEvidence = &RepositoryEvidence{
			Complete:   true,
			References: []RepositorySourceReference{ref, conflictingRef},
		}
		conflictDecision := findingVerificationDecision{
			VerificationStatus:   "confirmed",
			VerificationReason:   "conflicting refs",
			DangerousCall:        "proven",
			DefenseEffectiveness: "absent",
			ChainNodes: []FindingChainNode{{
				Role:       "sink",
				EvidenceID: "src_wrong_id",
				FilePath:   ref.FilePath,
				Line:       14,
				Evidence:   "const resetToken = shortid.generate();",
			}},
		}
		gotConflict := resolveVerificationEvidenceIDs(conflictFinding, conflictDecision)
		if gotConflict.VerificationStatus != "needs_review" || !containsChainString(gotConflict.MissingEvidence, "invalid_evidence_id") {
			t.Fatalf("conflicting references bypassed invalid_evidence_id: %+v", gotConflict)
		}
	})
}

func Test1205IncompleteConfirmationDowngradeRewritesDecisionReachedStopReason(t *testing.T) {
	for _, completeCoverage := range []string{"false", "true"} {
		t.Run("coverage_complete_"+completeCoverage, func(t *testing.T) {
			input := AgentInput{
				Context: map[string]string{
					"scanner_coverage_complete":    completeCoverage,
					"source_scope_complete":        completeCoverage,
					"verification_source_complete": completeCoverage,
				},
			}
			taintFinding := FindingInput{
				CandidateID:             "sql-incomplete-1205",
				FilePath:                "src/OrderDao.java",
				LineNumber:              28,
				Severity:                "high",
				CWE:                     "CWE-89",
				Title:                   "SQL 注入",
				Category:                "SQL 注入",
				Status:                  "confirmed",
				VerificationStatus:      "confirmed",
				VerificationReason:      "拼接 SQL 但未给出外部输入证据。",
				ExternalControllability: "unknown",
				VariableConnectivity:    "proven",
				DangerousCall:           "proven",
				DefenseEffectiveness:    "absent",
				EvidenceRecovery: &EvidenceRecoveryTrace{
					Stage:      string(AgentAnalyzer),
					StopReason: "decision_reached",
					Blocked:    false,
				},
			}

			tightened, outcome := tightenFindingInputForCoverage(taintFinding, input)
			if outcome != "incomplete_confirmation_downgraded" {
				t.Fatalf("outcome = %q, want incomplete_confirmation_downgraded", outcome)
			}
			if tightened.VerificationStatus != "needs_review" || tightened.Status != "open" {
				t.Fatalf("expected needs_review/open after downgrade, got %+v", tightened)
			}
			if !containsChainString(tightened.MissingEvidence, "automated_verification_incomplete") {
				t.Fatalf("expected automated_verification_incomplete in MissingEvidence, got %v", tightened.MissingEvidence)
			}
			if tightened.EvidenceRecovery == nil || tightened.EvidenceRecovery.StopReason != "incomplete_verification_fields" {
				t.Fatalf("expected StopReason rewritten to incomplete_verification_fields, got %+v", tightened.EvidenceRecovery)
			}
			// Original caller struct must not have been mutated in place by tightenFindingInputForCoverage.
			if taintFinding.EvidenceRecovery.StopReason != "decision_reached" {
				t.Fatalf("tightenFindingInputForCoverage mutated caller's EvidenceRecovery in-place")
			}

			// Direct tightenVerificationDecisionForCoverage + applyFindingVerificationDecision path (Analyzer single-finding flow).
			directBase := taintFinding
			directBase.EvidenceRecovery = &EvidenceRecoveryTrace{
				Stage:      string(AgentAnalyzer),
				StopReason: "decision_reached",
			}
			d, directOutcome := tightenVerificationDecisionForCoverage(directBase, findingVerificationDecision{
				VerificationStatus:      "confirmed",
				VerificationReason:      "拼接 SQL 但未给出外部输入证据。",
				ExternalControllability: "unknown",
				VariableConnectivity:    "proven",
				DangerousCall:           "proven",
				DefenseEffectiveness:    "absent",
			}, input)
			applied := applyFindingVerificationDecision(directBase, d, input, true)
			if directOutcome != "incomplete_confirmation_downgraded" || applied.EvidenceRecovery == nil || applied.EvidenceRecovery.StopReason != "incomplete_verification_fields" {
				t.Fatalf("direct Analyzer tightening path kept decision_reached: outcome=%q recovery=%+v", directOutcome, applied.EvidenceRecovery)
			}
		})
	}
}
