package ai

import (
	"context"
	"strings"
	"testing"
)

func TestAuthorizationBusinessRuleNonBlockingArchival(t *testing.T) {
	controllerRef := RepositorySourceReference{
		FilePath: "jshERP-boot/src/main/java/com/jsh/erp/controller/OrganizationController.java",
		Line:     65,
		EndLine:  72,
		Code:     "@PostMapping(\"/add\")\npublic String addOrg(Organization org) {\n  organizationService.insertOrganization(org);\n  return \"ok\";\n}",
	}
	authFilterRef := RepositorySourceReference{
		Kind:     "global_auth_config",
		FilePath: "jshERP-boot/src/main/java/com/jsh/erp/filter/LogCostFilter.java",
		Line:     15,
		EndLine:  25,
		Code:     "public void doFilter(ServletRequest req, ServletResponse res, FilterChain chain) { chain.doFilter(req, res); }",
	}

	t.Run("authorization RBAC business_rule archives cleanly when global auth inspected and no local requests remain", func(t *testing.T) {
		f := FindingInput{
			CandidateID: "jsh-org-68",
			FilePath:    controllerRef.FilePath,
			LineNumber:  68,
			CWE:         "CWE-862",
			Category:    "访问控制缺陷",
			Title:       "缺少功能级权限矩阵校验",
			Severity:    "medium",
			Scanner:     "ai_llm",
			Tags:        []string{"business_chain_audit"},
			RepositoryEvidence: &RepositoryEvidence{
				References: []RepositorySourceReference{controllerRef, authFilterRef},
			},
		}
		d := findingVerificationDecision{
			VerificationStatus: "needs_review",
			VerificationReason: "全局过滤链已检视，具体租户管理员/普通用户角色菜单矩阵属产品权限规则",
			MissingEvidence:    []string{"business_rule:organization_add_rbac_role_matrix"},
		}
		llm := &recoveryLLM{replies: []string{
			`{"verification_status":"needs_review","verification_reason":"全局过滤链已检视，RBAC 角色矩阵属于产品业务规则","missing_evidence":["business_rule:organization_add_rbac_role_matrix"],"evidence_requests":[]}`,
		}}
		input := AgentInput{
			EvidenceRecoveryBudget: NewCandidateEvidenceRecoveryBudget(6),
			ResolveFindingEvidence: func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult {
				return EvidenceLookupResult{Complete: true}
			},
		}
		gotF, gotD, _, err := recoverVerificationEvidence(context.Background(), recoveryAdapter(llm), input, f, d, AgentConfirmer, f)
		if err != nil || gotF.EvidenceRecovery == nil {
			t.Fatalf("unexpected error: err=%v trace=%+v", err, gotF.EvidenceRecovery)
		}
		if gotF.EvidenceRecovery.Blocked || gotF.EvidenceRecovery.StopReason != "external_or_business_rule_gap" || gotD.VerificationStatus != "needs_review" {
			t.Fatalf("expected non-blocking external_or_business_rule_gap for RBAC business_rule, got trace=%+v d=%+v", gotF.EvidenceRecovery, gotD)
		}
	})

	t.Run("authorization with uninspected global_auth_config request or local miss stays blocked", func(t *testing.T) {
		f := FindingInput{
			CandidateID: "jsh-mat-134",
			FilePath:    controllerRef.FilePath,
			LineNumber:  68,
			CWE:         "CWE-863",
			Category:    "访问控制缺陷",
			Title:       "物料接口越权",
			RepositoryEvidence: &RepositoryEvidence{
				References: []RepositorySourceReference{controllerRef},
			},
		}
		d := findingVerificationDecision{
			VerificationStatus: "needs_review",
			MissingEvidence:    []string{"business_rule:rbac_role_matrix"},
			EvidenceRequests:   []EvidenceRequest{{Kind: "global_auth_config"}},
		}
		llm := &recoveryLLM{replies: []string{
			`{"verification_status":"needs_review","verification_reason":"全局权限配置未找到","missing_evidence":["business_rule:rbac_role_matrix"],"evidence_requests":[{"kind":"global_auth_config"}]}`,
		}}
		input := AgentInput{
			EvidenceRecoveryBudget: NewCandidateEvidenceRecoveryBudget(6),
			ResolveFindingEvidence: func(_ context.Context, _ FindingInput, reqs []EvidenceRequest) EvidenceLookupResult {
				return EvidenceLookupResult{
					Missing:         []string{"local_lookup_unresolved:global_auth_config"},
					RequestStatuses: []EvidenceRequestStatus{{Request: reqs[0], Status: "not_found", Missing: []string{"local_lookup_unresolved:global_auth_config"}}},
				}
			},
		}
		gotF, _, _, err := recoverVerificationEvidence(context.Background(), recoveryAdapter(llm), input, f, d, AgentConfirmer, f)
		if err != nil || gotF.EvidenceRecovery == nil || !gotF.EvidenceRecovery.Blocked || gotF.EvidenceRecovery.StopReason != "no_new_evidence" {
			t.Fatalf("uninspected global_auth_config must stay blocked, got %+v err=%v", gotF.EvidenceRecovery, err)
		}
	})

	t.Run("taint finding cannot escape with business_rule", func(t *testing.T) {
		f := recoveryCandidate()
		f.RepositoryEvidence = &RepositoryEvidence{References: []RepositorySourceReference{{
			Kind: "requested_method", FilePath: "Controller.java", Line: 1, EndLine: 5, Code: "String run(String name) {\n  return service.search(name);\n}",
		}}}
		d := findingVerificationDecision{
			VerificationStatus: "needs_review",
			MissingEvidence:    []string{"business_rule:sql_rule"},
		}
		llm := &recoveryLLM{replies: []string{
			`{"verification_status":"needs_review","verification_reason":"需要规则","missing_evidence":["business_rule:sql_rule"],"evidence_requests":[]}`,
		}}
		input := AgentInput{
			EvidenceRecoveryBudget: NewCandidateEvidenceRecoveryBudget(6),
			ResolveFindingEvidence: func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult {
				return EvidenceLookupResult{Complete: true}
			},
		}
		gotF, _, _, err := recoverVerificationEvidence(context.Background(), recoveryAdapter(llm), input, f, d, AgentConfirmer, f)
		if err != nil || gotF.EvidenceRecovery == nil || !gotF.EvidenceRecovery.Blocked || gotF.EvidenceRecovery.StopReason != "no_new_evidence" {
			t.Fatalf("taint finding escaped via business_rule: %+v err=%v", gotF.EvidenceRecovery, err)
		}
	})
}

func TestCronScheduleRaceAllowsNotApplicableExternalControllability(t *testing.T) {
	cronRef := RepositorySourceReference{
		Kind:     "background_job",
		FilePath: "app/Console/Kernel.php",
		Line:     40,
		EndLine:  48,
		Code:     "protected function schedule(Schedule $schedule)\n{\n    $schedule->job(new UpdateLastConsultedDate)->daily();\n    $existing = Contact::find($id);\n    $existing->save();\n}",
	}
	for _, cwe := range []string{"CWE-362", "CWE-662"} {
		t.Run(cwe, func(t *testing.T) {
			f := FindingInput{
				CandidateID: "cron-" + cwe,
				FilePath:    cronRef.FilePath,
				LineNumber:  42,
				CWE:         cwe,
				Category:    "并发竞态条件",
				Title:       "定时任务并发更新缺少锁",
				RepositoryEvidence: &RepositoryEvidence{
					Complete:   true,
					References: []RepositorySourceReference{cronRef},
				},
			}
			raw := `{"verification_status":"confirmed","verification_reason":"Schedule::job 定时任务无锁并发读写导致状态覆盖","external_controllability":"not_applicable","variable_connectivity":"proven","dangerous_call":"proven","defense_effectiveness":"absent","chain_nodes":[{"role":"entry","name":"schedule","file_path":"app/Console/Kernel.php","line":42,"evidence":"$schedule->job(new UpdateLastConsultedDate)->daily();"},{"role":"state_check","name":"existing","file_path":"app/Console/Kernel.php","line":43,"evidence":"$existing = Contact::find($id);"},{"role":"commit","name":"save","file_path":"app/Console/Kernel.php","line":44,"evidence":"$existing->save();"}]}`
			d, ok := parseFindingVerificationDecision(raw)
			if !ok {
				t.Fatalf("failed to parse Cron race decision")
			}
			if d.ExternalControllability != "not_applicable" {
				t.Fatalf("normalizeVerificationFacet dropped not_applicable: %q", d.ExternalControllability)
			}
			if errs := verificationRepairErrors(f, d); len(errs) != 0 {
				t.Fatalf("unexpected verificationRepairErrors for Cron race: %v", errs)
			}
			if errs := confirmationContractErrors(f, d); len(errs) != 0 {
				t.Fatalf("unexpected confirmationContractErrors for Cron race: %v", errs)
			}
			if evidenceRecoveryNeeded(f, d) {
				t.Fatalf("verified Cron race should not trigger evidenceRecoveryNeeded")
			}
			enforced := enforceConfirmationContract(f, d)
			if enforced.VerificationStatus != "confirmed" {
				t.Fatalf("enforceConfirmationContract downgraded Cron race: %+v", enforced)
			}
		})
	}

	t.Run("non-schedule or SQL finding rejects external_controllability not_applicable", func(t *testing.T) {
		httpRef := RepositorySourceReference{
			FilePath: "app/Http/Controllers/OrderController.php",
			Line:     10,
			EndLine:  14,
			Code:     "public function update(Request $req) {\n    // $schedule->job(new Fake)->daily();\n    $order = Order::find($req->id);\n    $order->save();\n}",
		}
		raceHTTP := FindingInput{
			FilePath: httpRef.FilePath,
			CWE:      "CWE-362",
			RepositoryEvidence: &RepositoryEvidence{
				Complete:   true,
				References: []RepositorySourceReference{httpRef},
			},
		}
		d := findingVerificationDecision{
			VerificationStatus:      "confirmed",
			ExternalControllability: "not_applicable",
			VariableConnectivity:    "proven",
			DangerousCall:           "proven",
			DefenseEffectiveness:    "absent",
			ChainNodes: []FindingChainNode{
				{Role: "entry", FilePath: httpRef.FilePath, Line: 10, Evidence: "public function update(Request $req) {"},
				{Role: "state_check", FilePath: httpRef.FilePath, Line: 12, Evidence: "$order = Order::find($req->id);"},
				{Role: "commit", FilePath: httpRef.FilePath, Line: 13, Evidence: "$order->save();"},
			},
		}
		if errs := verificationRepairErrors(raceHTTP, d); len(errs) == 0 {
			t.Fatal("HTTP controller race with only commented Schedule::job accepted not_applicable")
		}

		sqlF, sqlD := blindSQLFixture()
		sqlD.ExternalControllability = "not_applicable"
		if errs := verificationRepairErrors(sqlF, sqlD); len(errs) == 0 {
			t.Fatal("SQL injection accepted external_controllability=not_applicable")
		}
	})

	t.Run("remainingRecoveryGaps filters receiver_type_unresolved and global_function_unresolved", func(t *testing.T) {
		got := remainingRecoveryGaps(
			[]string{"receiver_type_unresolved", "monica-main/app/Domains/Contact/ManageGroups/Services/AddContactToGroup.php:73 groupTypes receiver_type_unresolved", "actual_local_gap"},
			[]string{"global_function_unresolved", "monica-main/app/Services/BaseService.php:100 collect global_function_unresolved:collect", "outside_scan_selection:receiver_type_unresolved.php"},
		)
		if len(got) != 2 || got[0] != "actual_local_gap" || got[1] != "outside_scan_selection:receiver_type_unresolved.php" {
			t.Fatalf("unexpected remainingRecoveryGaps filtering result: %v", got)
		}
	})
}

func TestCommentOnlyRepairFollowUpRetrieval(t *testing.T) {
	vueRef := RepositorySourceReference{
		FilePath: "resources/js/Pages/PrivacyPolicy.vue",
		Line:     10,
		EndLine:  14,
		Code:     "<template>\n  <!-- <div v-html=\"policy\"></div> -->\n  <div v-html=\"policy\" />\n</template>",
	}
	ctrlRef := RepositorySourceReference{
		FilePath: "app/Http/Controllers/PrivacyPolicyController.php",
		Line:     15,
		EndLine:  22,
		Code:     "public function show() {\n  return Inertia::render('PrivacyPolicy', ['policy' => Str::markdown(file_get_contents($path))]);\n}",
	}

	t.Run("initial comment-only rejection repair returning needs_review with evidence_requests continues recovery", func(t *testing.T) {
		f := FindingInput{
			CandidateID: "privacy-vue",
			FilePath:    vueRef.FilePath,
			LineNumber:  12,
			CWE:         "CWE-79",
			Category:    "XSS",
			Title:       "v-html 输出",
			Severity:    "medium",
			RepositoryEvidence: &RepositoryEvidence{
				References: []RepositorySourceReference{vueRef},
			},
		}
		initial := findingVerificationDecision{
			VerificationStatus: "rejected",
			VerificationReason: "v-html 已被注释",
			ChainNodes: []FindingChainNode{
				{Role: "defense", FilePath: vueRef.FilePath, Line: 11, Evidence: "<!-- <div v-html=\"policy\"></div> -->"},
			},
		}
		llm := &recoveryLLM{replies: []string{
			// Integrity repair sees line 12 is active and requests controller producing `policy`.
			`{"verification_status":"needs_review","verification_reason":"line 12 存在真实 v-html 输出，需检索渲染控制器确认 policy 来源","missing_evidence":["controller_prop_source"],"evidence_requests":[{"kind":"source","file_path":"app/Http/Controllers/PrivacyPolicyController.php","line":15}]}`,
			// Follow-up recovery inspects controller and confirms or rejects cleanly.
			`{"verification_status":"rejected","verification_reason":"policy 来自本地静态 Markdown 文件而非用户输入","external_controllability":"disproven","variable_connectivity":"disproven","dangerous_call":"proven","defense_effectiveness":"effective","chain_nodes":[{"role":"defense","name":"show","file_path":"app/Http/Controllers/PrivacyPolicyController.php","line":16,"evidence":"return Inertia::render('PrivacyPolicy', ['policy' => Str::markdown(file_get_contents($path))]);"}]}`,
		}}
		lookups := 0
		input := AgentInput{
			EvidenceRecoveryBudget: NewCandidateEvidenceRecoveryBudget(6),
			ResolveFindingEvidence: func(_ context.Context, _ FindingInput, reqs []EvidenceRequest) EvidenceLookupResult {
				lookups++
				if len(reqs) > 0 && reqs[0].FilePath == ctrlRef.FilePath {
					return EvidenceLookupResult{Complete: true, References: []RepositorySourceReference{ctrlRef}}
				}
				return EvidenceLookupResult{Complete: true, References: []RepositorySourceReference{vueRef}}
			},
		}
		gotF, gotD, _, err := recoverVerificationEvidence(context.Background(), recoveryAdapter(llm), input, f, initial, AgentConfirmer)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(llm.prompts) != 2 || lookups < 2 {
			t.Fatalf("expected integrity repair + follow-up retrieval LLM call, got prompts=%d lookups=%d", len(llm.prompts), lookups)
		}
		if gotD.VerificationStatus != "rejected" || gotF.EvidenceRecovery == nil || gotF.EvidenceRecovery.Blocked || gotF.EvidenceRecovery.StopReason != "decision_reached" {
			t.Fatalf("expected follow-up recovery to reach decision_reached, got d=%+v trace=%+v", gotD, gotF.EvidenceRecovery)
		}
	})

	t.Run("post-recovery comment-only rejection repair returning needs_review with evidence_requests continues into next round", func(t *testing.T) {
		f := FindingInput{
			CandidateID: "privacy-vue-post",
			FilePath:    "app.js",
			LineNumber:  1,
			CWE:         "CWE-79",
			Category:    "XSS",
			Title:       "v-html 输出",
			Severity:    "medium",
			RepositoryEvidence: &RepositoryEvidence{
				References: []RepositorySourceReference{{FilePath: "app.js", Line: 1, EndLine: 2, Code: "mount(PrivacyPolicy);"}},
			},
		}
		initial := findingVerificationDecision{
			VerificationStatus: "needs_review",
			EvidenceRequests:   []EvidenceRequest{{Kind: "source", FilePath: vueRef.FilePath, Line: 10}},
		}
		llm := &recoveryLLM{replies: []string{
			// Round 1 returns comment-only rejection (with executable sink + comment defense).
			`{"verification_status":"rejected","verification_reason":"v-html 已被注释","dangerous_call":"disproven","defense_effectiveness":"effective","chain_nodes":[{"role":"sink","name":"v-html","file_path":"resources/js/Pages/PrivacyPolicy.vue","line":12,"evidence":"<div v-html=\"policy\" />"},{"role":"defense","name":"commented","file_path":"resources/js/Pages/PrivacyPolicy.vue","line":11,"evidence":"<!-- <div v-html=\"policy\"></div> -->"}]}`,
			// Integrity repair flips to needs_review requesting PrivacyPolicyController.
			`{"verification_status":"needs_review","verification_reason":"需确认服务端控制器传递的 policy 内容","evidence_requests":[{"kind":"source","file_path":"app/Http/Controllers/PrivacyPolicyController.php","line":15}]}`,
			// Round 2 retrieves controller and reaches final verdict.
			`{"verification_status":"rejected","verification_reason":"policy 来自受控本地 Markdown","external_controllability":"disproven","variable_connectivity":"disproven","dangerous_call":"proven","defense_effectiveness":"effective","chain_nodes":[{"role":"defense","name":"show","file_path":"app/Http/Controllers/PrivacyPolicyController.php","line":16,"evidence":"return Inertia::render('PrivacyPolicy', ['policy' => Str::markdown(file_get_contents($path))]);"}]}`,
		}}
		input := AgentInput{
			EvidenceRecoveryBudget: NewCandidateEvidenceRecoveryBudget(6),
			ResolveFindingEvidence: func(_ context.Context, _ FindingInput, reqs []EvidenceRequest) EvidenceLookupResult {
				if len(reqs) > 0 && reqs[0].FilePath == ctrlRef.FilePath {
					return EvidenceLookupResult{Complete: true, References: []RepositorySourceReference{ctrlRef}}
				}
				return EvidenceLookupResult{Complete: true, References: []RepositorySourceReference{vueRef}}
			},
		}
		gotF, gotD, _, err := recoverVerificationEvidence(context.Background(), recoveryAdapter(llm), input, f, initial, AgentConfirmer)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(llm.prompts) != 3 || gotD.VerificationStatus != "rejected" || gotF.EvidenceRecovery == nil || gotF.EvidenceRecovery.Blocked || gotF.EvidenceRecovery.StopReason != "decision_reached" {
			t.Fatalf("expected post-repair follow-up to close in round 2, got prompts=%d d=%+v trace=%+v", len(llm.prompts), gotD, gotF.EvidenceRecovery)
		}
	})

	t.Run("exhausted budget after comment-only repair stops with integrity_repair_incomplete", func(t *testing.T) {
		f := FindingInput{
			CandidateID:        "privacy-vue-exhausted",
			FilePath:           vueRef.FilePath,
			LineNumber:         12,
			CWE:                "CWE-79",
			RepositoryEvidence: &RepositoryEvidence{References: []RepositorySourceReference{vueRef}},
		}
		initial := findingVerificationDecision{
			VerificationStatus: "rejected",
			ChainNodes:         []FindingChainNode{{Role: "defense", FilePath: vueRef.FilePath, Line: 11, Evidence: "<!-- <div v-html=\"policy\"></div> -->"}},
		}
		budget := NewCandidateEvidenceRecoveryBudget(1)
		budget.reserveForStage(f, AgentConfirmer)
		llm := &recoveryLLM{replies: []string{
			`{"verification_status":"needs_review","verification_reason":"需确认控制器","evidence_requests":[{"kind":"source","file_path":"app/Http/Controllers/PrivacyPolicyController.php","line":15}]}`,
		}}
		input := AgentInput{
			EvidenceRecoveryBudget: budget,
			ResolveFindingEvidence: func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult {
				return EvidenceLookupResult{Complete: true, References: []RepositorySourceReference{vueRef}}
			},
		}
		gotF, gotD, _, err := recoverVerificationEvidence(context.Background(), recoveryAdapter(llm), input, f, initial, AgentConfirmer)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(llm.prompts) != 1 || gotD.VerificationStatus != "needs_review" || gotF.EvidenceRecovery == nil || !gotF.EvidenceRecovery.Blocked || gotF.EvidenceRecovery.StopReason != "integrity_repair_incomplete" {
			t.Fatalf("expected immediate stop with integrity_repair_incomplete when budget exhausted, got prompts=%d d=%+v trace=%+v", len(llm.prompts), gotD, gotF.EvidenceRecovery)
		}
	})
}

func TestSQLMapperQueryAutoFollowupAndProseHandling(t *testing.T) {
	serviceRef := RepositorySourceReference{
		FilePath: "src/main/java/com/jsh/erp/service/depotHead/DepotHeadService.java",
		Line:     415,
		EndLine:  422,
		Code:     "@Resource\nprivate DepotHeadMapperEx depotHeadMapperEx;\npublic List<DepotHeadVo4List> select(String type) {\n  String cond = request.getParameter(\"number\");\n  return depotHeadMapperEx.selectByConditionDepotHead(type, cond);\n}",
	}
	xmlRef := RepositorySourceReference{
		Kind:     "mybatis_statement",
		FilePath: "src/main/resources/mapper_xml/DepotHeadMapperEx.xml",
		Line:     20,
		EndLine:  24,
		Code:     "<mapper namespace=\"com.jsh.erp.datasource.mappers.DepotHeadMapperEx\">\n<select id=\"selectByConditionDepotHead\">\nSELECT * FROM jsh_depot_head WHERE number = '${number}'\n</select>\n</mapper>",
	}

	t.Run("auto-queues mapper_query when mapper_query validation fails without XML in packet", func(t *testing.T) {
		f := FindingInput{
			CandidateID: "jsh-sqli-420",
			FilePath:    serviceRef.FilePath,
			LineNumber:  419,
			CWE:         "CWE-89",
			Category:    "SQL 注入",
			Title:       "MyBatis SQL 注入",
			Severity:    "high",
			RepositoryEvidence: &RepositoryEvidence{
				References: []RepositorySourceReference{serviceRef},
			},
		}
		// Initial decision is needs_review -> Round 1 confirms without XML -> triggers auto mapper_query in Round 2!
		llm := &recoveryLLM{replies: []string{
			`{"verification_status":"confirmed","verification_reason":"参数传入 mapper 方法","external_controllability":"proven","variable_connectivity":"proven","dangerous_call":"proven","defense_effectiveness":"absent","chain_nodes":[{"role":"source","name":"cond","file_path":"src/main/java/com/jsh/erp/service/depotHead/DepotHeadService.java","line":418,"evidence":"String cond = request.getParameter(\"number\");"},{"role":"sink","name":"depotHeadMapperEx.selectByConditionDepotHead","file_path":"src/main/java/com/jsh/erp/service/depotHead/DepotHeadService.java","line":419,"evidence":"return depotHeadMapperEx.selectByConditionDepotHead(type, cond);"}]}`,
			`{"verification_status":"confirmed","verification_reason":"XML mapper 使用 ${number} 直接拼接 SQL","external_controllability":"proven","variable_connectivity":"proven","dangerous_call":"proven","defense_effectiveness":"absent","chain_nodes":[{"role":"source","name":"cond","file_path":"src/main/java/com/jsh/erp/service/depotHead/DepotHeadService.java","line":418,"evidence":"String cond = request.getParameter(\"number\");"},{"role":"sink","name":"selectByConditionDepotHead","file_path":"src/main/resources/mapper_xml/DepotHeadMapperEx.xml","line":22,"evidence":"SELECT * FROM jsh_depot_head WHERE number = '${number}'"}]}`,
		}}
		var requested []EvidenceRequest
		input := AgentInput{
			EvidenceRecoveryBudget: NewCandidateEvidenceRecoveryBudget(6),
			ResolveFindingEvidence: func(_ context.Context, _ FindingInput, reqs []EvidenceRequest) EvidenceLookupResult {
				requested = append(requested, reqs...)
				for _, q := range reqs {
					if q.Kind == "mapper_query" && q.Symbol == "DepotHeadMapperEx#selectByConditionDepotHead" {
						return EvidenceLookupResult{
							Complete:        true,
							References:      []RepositorySourceReference{xmlRef},
							RequestStatuses: []EvidenceRequestStatus{{Request: q, Status: "supplied"}},
						}
					}
				}
				return EvidenceLookupResult{Complete: true, References: []RepositorySourceReference{serviceRef}}
			},
		}
		initial := findingVerificationDecision{
			VerificationStatus: "needs_review",
			EvidenceRequests:   []EvidenceRequest{{Kind: "source", FilePath: serviceRef.FilePath, Line: 418}},
		}
		gotF, gotD, _, err := recoverVerificationEvidence(context.Background(), recoveryAdapter(llm), input, f, initial, AgentConfirmer, f)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		foundMapperLookup := false
		for _, q := range requested {
			if q.Kind == "mapper_query" && q.Symbol == "DepotHeadMapperEx#selectByConditionDepotHead" {
				foundMapperLookup = true
			}
		}
		if !foundMapperLookup {
			t.Fatalf("expected auto-queued mapper_query request for DepotHeadMapperEx#selectByConditionDepotHead, got %+v", requested)
		}
		if gotD.VerificationStatus != "confirmed" || gotF.EvidenceRecovery == nil || gotF.EvidenceRecovery.Blocked || gotF.EvidenceRecovery.StopReason != "decision_reached" {
			t.Fatalf("expected confirmed SQL verdict with XML sink after auto mapper_query followup, got d=%+v trace=%+v", gotD, gotF.EvidenceRecovery)
		}
	})

	t.Run("initial confirmed decision failing mapper_query auto-queues mapper_query on round 1", func(t *testing.T) {
		f := FindingInput{
			CandidateID: "jsh-sqli-init-420",
			FilePath:    serviceRef.FilePath,
			LineNumber:  419,
			CWE:         "CWE-89",
			Category:    "SQL 注入",
			Title:       "MyBatis SQL 注入",
			Severity:    "high",
			RepositoryEvidence: &RepositoryEvidence{
				References: []RepositorySourceReference{serviceRef},
			},
		}
		initial := findingVerificationDecision{
			VerificationStatus:      "confirmed",
			VerificationReason:      "参数传入 mapper 方法",
			ExternalControllability: "proven",
			VariableConnectivity:    "proven",
			DangerousCall:           "proven",
			DefenseEffectiveness:    "absent",
			ChainNodes: []FindingChainNode{
				{Role: "source", Name: "cond", FilePath: serviceRef.FilePath, Line: 418, Evidence: `String cond = request.getParameter("number");`},
				{Role: "sink", Name: "depotHeadMapperEx.selectByConditionDepotHead", FilePath: serviceRef.FilePath, Line: 419, Evidence: "return depotHeadMapperEx.selectByConditionDepotHead(type, cond);"},
			},
		}
		llm := &recoveryLLM{replies: []string{
			`{"verification_status":"confirmed","verification_reason":"XML mapper 使用 ${number} 直接拼接 SQL","external_controllability":"proven","variable_connectivity":"proven","dangerous_call":"proven","defense_effectiveness":"absent","chain_nodes":[{"role":"source","name":"cond","file_path":"src/main/java/com/jsh/erp/service/depotHead/DepotHeadService.java","line":418,"evidence":"String cond = request.getParameter(\"number\");"},{"role":"sink","name":"selectByConditionDepotHead","file_path":"src/main/resources/mapper_xml/DepotHeadMapperEx.xml","line":22,"evidence":"SELECT * FROM jsh_depot_head WHERE number = '${number}'"}]}`,
		}}
		var requested []EvidenceRequest
		input := AgentInput{
			EvidenceRecoveryBudget: NewCandidateEvidenceRecoveryBudget(6),
			ResolveFindingEvidence: func(_ context.Context, _ FindingInput, reqs []EvidenceRequest) EvidenceLookupResult {
				requested = append(requested, reqs...)
				for _, q := range reqs {
					if q.Kind == "mapper_query" && q.Symbol == "DepotHeadMapperEx#selectByConditionDepotHead" {
						return EvidenceLookupResult{
							Complete:        true,
							References:      []RepositorySourceReference{xmlRef},
							RequestStatuses: []EvidenceRequestStatus{{Request: q, Status: "supplied"}},
						}
					}
				}
				return EvidenceLookupResult{Complete: true}
			},
		}
		gotF, gotD, _, err := recoverVerificationEvidence(context.Background(), recoveryAdapter(llm), input, f, initial, AgentConfirmer, f)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(llm.prompts) != 1 || len(requested) == 0 || requested[0].Kind != "mapper_query" || requested[0].Symbol != "DepotHeadMapperEx#selectByConditionDepotHead" {
			t.Fatalf("expected round-1 auto mapper_query lookup, prompts=%d reqs=%+v", len(llm.prompts), requested)
		}
		if gotD.VerificationStatus != "confirmed" || gotF.EvidenceRecovery.Blocked || gotF.EvidenceRecovery.StopReason != "decision_reached" {
			t.Fatalf("expected round-1 closure after XML lookup, got d=%+v trace=%+v", gotD, gotF.EvidenceRecovery)
		}
	})

	t.Run("sanitizes natural-language prose symbol in database_constraint and search_schema requests", func(t *testing.T) {
		reqs := recoveryRequests(recoveryCandidate(), findingVerificationDecision{
			VerificationStatus: "needs_review",
			EvidenceRequests: []EvidenceRequest{
				{Kind: "database_constraint", Symbol: "请查询 group_contact 表是否存在针对 (group_id, contact_id) 的唯一索引"},
				{Kind: "search_schema", Symbol: "查询 group_contact 的表结构"},
				{Kind: "database_constraint", Symbol: "user_notification_channels.content 唯一约束"},
				{Kind: "database_constraint", Symbol: "生产库唯一索引配置"},
			},
		})
		if len(reqs) != 3 {
			t.Fatalf("expected 3 sanitized requests (pure prose dropped), got %+v", reqs)
		}
		if reqs[0].Kind != "database_constraint" || reqs[0].Symbol != "group_contact" {
			t.Fatalf("expected group_contact, got %+v", reqs[0])
		}
		if reqs[1].Kind != "search_schema" || reqs[1].Symbol != "group_contact" {
			t.Fatalf("expected search_schema group_contact, got %+v", reqs[1])
		}
		if reqs[2].Kind != "database_constraint" || reqs[2].Symbol != "user_notification_channels" {
			t.Fatalf("expected user_notification_channels (not column), got %+v", reqs[2])
		}
	})

	t.Run("final no_actionable_request categorizes unprefixed prose gap and sends guidance", func(t *testing.T) {
		f := recoveryCandidate()
		f.RepositoryEvidence = &RepositoryEvidence{Complete: true, References: []RepositorySourceReference{{
			Kind:     "requested_method",
			FilePath: "Controller.java",
			Line:     1,
			EndLine:  5,
			Code:     "String run(String name) {\n  return service.search(name);\n}",
		}}}
		llm := &recoveryLLM{replies: []string{
			`{"verification_status":"needs_review","verification_reason":"仍需核验权限","missing_evidence":["缺少跨租户隔离说明"],"evidence_requests":[]}`,
		}}
		lookupCalls := 0
		input := AgentInput{
			EvidenceRecoveryBudget: NewCandidateEvidenceRecoveryBudget(6),
			ResolveFindingEvidence: func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult {
				lookupCalls++
				return EvidenceLookupResult{Complete: true}
			},
		}
		gotF, gotD, _, err := recoverVerificationEvidence(context.Background(), recoveryAdapter(llm), input, f, findingVerificationDecision{
			VerificationStatus: "needs_review",
			MissingEvidence:    []string{"缺少跨租户隔离说明"},
		}, AgentConfirmer)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if lookupCalls != 0 {
			t.Fatalf("expected 0 lookups on no_actionable_request, got %d", lookupCalls)
		}
		if len(llm.prompts) != 1 || !strings.Contains(llm.prompts[0], "UNACTIONABLE PROSE GAPS") {
			t.Fatalf("expected UNACTIONABLE PROSE GAPS guidance in reconciliation prompt")
		}
		if !gotF.EvidenceRecovery.Blocked || gotF.EvidenceRecovery.StopReason != "no_new_evidence" {
			t.Fatalf("expected blocked no_new_evidence, got %+v", gotF.EvidenceRecovery)
		}
		if len(gotF.EvidenceRecovery.Steps) != 2 || gotF.EvidenceRecovery.Steps[1].RepairKind != "no_actionable_request" {
			t.Fatalf("expected final no_actionable_request step, got %+v", gotF.EvidenceRecovery.Steps)
		}
		if !containsRecoveryGap(gotF.EvidenceRecovery.RemainingGaps, "unactionable_prose_gap:缺少跨租户隔离说明") ||
			!containsRecoveryGap(gotD.MissingEvidence, "unactionable_prose_gap:缺少跨租户隔离说明") {
			t.Fatalf("expected unactionable_prose_gap categorization, got remaining=%v decision=%v", gotF.EvidenceRecovery.RemainingGaps, gotD.MissingEvidence)
		}
	})
}

func TestVerificationPromptsContainStandardFrameworkPrimitiveGuardrail(t *testing.T) {
	f := FindingInput{CWE: "CWE-639", FilePath: "app/Http/Controllers/OrderController.php", LineNumber: 10}
	for name, prompt := range map[string]string{
		"evidenceRecoveryInstruction":    evidenceRecoveryInstruction,
		"repositoryReviewInstruction":    repositoryReviewInstruction(AgentInput{Findings: []FindingInput{f}}),
		"verificationPromptForFinding":   verificationPromptForFinding("custom", f),
		"blindVerificationPrompt":        blindVerificationPrompt("custom", f),
		"appendAgentOutputContract(an)":  appendAgentOutputContract("", "prompt.analyzer", AgentInput{Findings: []FindingInput{f}}),
		"appendAgentOutputContract(cnf)": appendAgentOutputContract("", "prompt.confirmer", AgentInput{Findings: []FindingInput{f}}),
	} {
		for _, keyword := range []string{"find/findOrFail/update", "Migrator", "$emit/v-html", "React Hooks", "cross_repository:", "runtime_configuration:"} {
			if !strings.Contains(prompt, keyword) {
				t.Errorf("%s missing guardrail keyword %q", name, keyword)
			}
		}
	}
	cronPrompt := verificationPromptForFinding("custom", FindingInput{CWE: "CWE-362"})
	if !strings.Contains(cronPrompt, "not_applicable") || !strings.Contains(cronPrompt, "Schedule::job") {
		t.Fatalf("CWE-362 prompt missing Cron/Schedule::job not_applicable guidance: %s", cronPrompt)
	}
}
