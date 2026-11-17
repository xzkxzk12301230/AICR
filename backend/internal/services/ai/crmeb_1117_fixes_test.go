package ai

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestCRMEB1117BusinessDimensionConcreteIdentitiesAreSpecific(t *testing.T) {
	for _, dim := range businessChainDimensions {
		cwe := businessDimensionCWE(dim)
		zhCWE := LocalizedCWEIdentity(cwe, "zh-CN")
		if zhCWE == "" || !IsSpecificFindingIdentity(zhCWE) {
			t.Fatalf("dimension %s CWE %s lacks concrete zh-CN identity: %q", dim, cwe, zhCWE)
		}
		zhDim := businessDimensionConcreteIdentity(dim, "zh-CN")
		enDim := businessDimensionConcreteIdentity(dim, "en-US")
		if !IsSpecificFindingIdentity(zhDim) || !IsSpecificFindingIdentity(enDim) {
			t.Fatalf("dimension %s concrete identity rejected as generic: zh=%q en=%q", dim, zhDim, enDim)
		}
		contract := findingEvidenceContract(FindingInput{
			Dimension: "security",
			CWE:       cwe,
			Title:     zhDim,
			Category:  zhDim,
		})
		if contract != "authorization" && contract != "business_state" {
			t.Fatalf("dimension %s (%s) routed to unexpected contract %q", dim, cwe, contract)
		}
	}
}

func TestCRMEB1117SynthesizedBusinessChainCandidatePassesAnalyzerValidation(t *testing.T) {
	refs := []RepositorySourceReference{{
		Kind:     "business_chain_source",
		FilePath: "crmeb-service/src/main/java/com/zbkj/service/impl/OrderServiceImpl.java",
		Line:     40,
		EndLine:  45,
		Code:     "public Boolean refund(OrderRefundRequest req) {\n    BigDecimal refundPrice = req.getRefundPrice();\n    orderDao.updateById(order);\n    return Boolean.TRUE;\n}",
	}}
	raw := json.RawMessage(`{
		"job_id": "job-refund",
		"checks": [
			{"dimension": "object_ownership", "status": "not_applicable", "reason": "后台接口按角色鉴权", "evidence": [{"file_path": "crmeb-service/src/main/java/com/zbkj/service/impl/OrderServiceImpl.java", "line": 40, "evidence": "public Boolean refund(OrderRefundRequest req) {"}]},
			{"dimension": "tenant_isolation", "status": "not_applicable", "reason": "单商城部署模型", "evidence": [{"file_path": "crmeb-service/src/main/java/com/zbkj/service/impl/OrderServiceImpl.java", "line": 40, "evidence": "public Boolean refund(OrderRefundRequest req) {"}]},
			{"dimension": "amount_integrity", "status": "candidate", "reason": "直接使用请求中的 refundPrice 更新退款金额而未核对实付余额", "evidence": [{"file_path": "crmeb-service/src/main/java/com/zbkj/service/impl/OrderServiceImpl.java", "line": 41, "evidence": "BigDecimal refundPrice = req.getRefundPrice();"}]},
			{"dimension": "state_transition", "status": "not_applicable", "reason": "仅测试金额维度", "evidence": [{"file_path": "crmeb-service/src/main/java/com/zbkj/service/impl/OrderServiceImpl.java", "line": 40, "evidence": "public Boolean refund(OrderRefundRequest req) {"}]},
			{"dimension": "idempotency", "status": "not_applicable", "reason": "仅测试金额维度", "evidence": [{"file_path": "crmeb-service/src/main/java/com/zbkj/service/impl/OrderServiceImpl.java", "line": 40, "evidence": "public Boolean refund(OrderRefundRequest req) {"}]},
			{"dimension": "transaction_boundary", "status": "not_applicable", "reason": "仅测试金额维度", "evidence": [{"file_path": "crmeb-service/src/main/java/com/zbkj/service/impl/OrderServiceImpl.java", "line": 40, "evidence": "public Boolean refund(OrderRefundRequest req) {"}]}
		]
	}`)
	d, ok := parseBusinessChainDecisionFromRaw(raw, "job-refund")
	if !ok {
		t.Fatal("failed to parse business chain decision")
	}
	normalizeBusinessChainDecision(&d, refs)
	if len(d.Findings) != 1 {
		t.Fatalf("expected 1 synthesized candidate, got %d", len(d.Findings))
	}
	cand := d.Findings[0]
	if IsGenericFindingIdentity(cand.Title) || IsGenericFindingIdentity(cand.Category) {
		t.Fatalf("synthesized candidate still uses generic identity: %+v", cand)
	}
	input := AgentInput{
		Files: []string{"File: crmeb-service/src/main/java/com/zbkj/service/impl/OrderServiceImpl.java\nLine 40 | public Boolean refund(OrderRefundRequest req) {\nLine 41 |     BigDecimal refundPrice = req.getRefundPrice();\nLine 42 |     orderDao.updateById(order);"},
		Context: map[string]string{
			"output_language": "zh-CN",
		},
	}
	normalized, errs := validateFindingInputs([]FindingInput{cand}, input)
	if len(normalized) != 1 || len(errs) != 0 {
		t.Fatalf("synthesized candidate dropped by validateFindingInputs: normalized=%+v errs=%+v", normalized, errs)
	}
}

func TestCRMEB1117ExternalGapRoutingAllowsPageCappedAndNavigationWindowGaps(t *testing.T) {
	if hasBlockingExternalPacketGaps([]string{"source_window_capped:app/UpgradeController.php", "chain_navigation_window"}) {
		t.Fatal("non-actionable cap/window markers blocked external evidence routing")
	}
	if !hasBlockingExternalPacketGaps([]string{"source_window_capped:app/UpgradeController.php", "source_missing:config.java"}) {
		t.Fatal("real local source_missing gap failed to block external routing")
	}
	checks := []BusinessChainCheck{
		{
			Dimension:   "idempotency",
			Status:      "unknown",
			GapScope:    "external_or_deployment",
			MissingFact: "database_constraint:eb_store_order unique index on order_id and uid",
			Reason:      "本地代码未包含生产库唯一索引 DDL",
			Evidence:    []FindingChainNode{{FilePath: "OrderService.java", Line: 10, Evidence: "orderDao.insert(order);"}},
		},
		{
			Dimension:   "amount_integrity",
			Status:      "unknown",
			GapScope:    "external_or_deployment",
			MissingFact: "external_service:WeChatPay callback signature gateway verification rule",
			Reason:      "回调验签由外部网关侧完成",
			Evidence:    []FindingChainNode{{FilePath: "OrderService.java", Line: 11, Evidence: "payCallback(payload);"}},
		},
	}
	if got := businessChainExternalUnknowns(checks); got != 2 {
		t.Fatalf("expected 2 external unknowns for database_constraint and external_service, got %d", got)
	}
}

func TestCRMEB1117PageCapPrunesRecoveryContinuations(t *testing.T) {
	file := "app/adminapi/controller/UpgradeController.php"
	req := EvidenceRequest{Kind: "source", FilePath: file, Line: 1, EndLine: 2800}
	res := EvidenceLookupResult{
		Complete:      false,
		Missing:       []string{"lookup_page_cap:" + file, "lookup_source_continuation:" + file, "lookup_reference_window"},
		Continuations: []EvidenceRequest{{Kind: "source", FilePath: file, Line: 601, EndLine: 660}},
	}
	if next := lookupRecoveryContinuations([]EvidenceRequest{req}, res); len(next) != 0 {
		t.Fatalf("page-capped file still generated whole-file continuations: %+v", next)
	}
}

func TestCRMEB1117JavaMyBatisPlusAndMapperXMLConfirmation(t *testing.T) {
	javaFile := "crmeb-service/src/main/java/com/zbkj/service/impl/StoreProductServiceImpl.java"
	xmlFile := "crmeb-service/src/main/resources/mapper/product/StoreProductMapper.xml"

	t.Run("QueryWrapper.last dynamic order by", func(t *testing.T) {
		f, d := blindSQLFixture()
		f.FilePath = javaFile
		f.RepositoryEvidence.References = []RepositorySourceReference{{
			FilePath: javaFile,
			Line:     20,
			EndLine:  24,
			Code: strings.Join([]string{
				"String orderBy = request.getOrderBySql();",
				"LambdaQueryWrapper<StoreProduct> lqw = Wrappers.lambdaQuery();",
				`lqw.last(" order by " + orderBy);`,
				"return dao.selectPage(page, lqw);",
				"}",
			}, "\n"),
		}}
		d.ChainNodes = []FindingChainNode{
			{Role: "source", FilePath: javaFile, Line: 20, Evidence: "String orderBy = request.getOrderBySql();"},
			{Role: "sink", FilePath: javaFile, Line: 22, Evidence: `lqw.last(" order by " + orderBy);`},
		}
		if errs := confirmationContractErrors(f, d); len(errs) != 0 {
			t.Fatalf("expected MyBatis-Plus dynamic .last() + selectPage to satisfy SQL contract, got: %v", errs)
		}
	})

	t.Run("QueryWrapper.last static limit 1 is not dynamic SQL", func(t *testing.T) {
		f, d := blindSQLFixture()
		f.FilePath = javaFile
		f.RepositoryEvidence.References = []RepositorySourceReference{{
			FilePath: javaFile,
			Line:     30,
			EndLine:  33,
			Code: strings.Join([]string{
				"String keyword = request.getKeyword();",
				"lqw.eq(StoreProduct::getStoreName, keyword);",
				`lqw.last(" limit 1 ");`,
				"return dao.selectOne(lqw);",
			}, "\n"),
		}}
		d.ChainNodes = []FindingChainNode{
			{Role: "source", FilePath: javaFile, Line: 30, Evidence: "String keyword = request.getKeyword();"},
			{Role: "sink", FilePath: javaFile, Line: 32, Evidence: `lqw.last(" limit 1 ");`},
		}
		errs := strings.Join(confirmationContractErrors(f, d), "\n")
		if !strings.Contains(errs, "literal SQL structure") {
			t.Fatalf("static .last(\" limit 1 \") was treated as dynamic SQL injection: %s", errs)
		}
	})

	t.Run("Java Mapper call matched to supplied MyBatis XML dynamic statement", func(t *testing.T) {
		f, d := blindSQLFixture()
		f.FilePath = javaFile
		f.RepositoryEvidence.References = []RepositorySourceReference{
			{
				FilePath: javaFile,
				Line:     50,
				EndLine:  52,
				Code:     "String sort = request.getSort();\nreturn productMapper.findProductsBySort(sort);\n}",
			},
			{
				FilePath: xmlFile,
				Line:     10,
				EndLine:  14,
				Code:     "<mapper namespace=\"com.zbkj.dao.StoreProductMapper\">\n<select id=\"findProductsBySort\" resultType=\"StoreProduct\">\nSELECT * FROM eb_store_product ORDER BY ${sort}\n</select>\n</mapper>",
			},
		}
		d.ChainNodes = []FindingChainNode{
			{Role: "source", FilePath: javaFile, Line: 50, Evidence: "String sort = request.getSort();"},
			{Role: "sink", FilePath: javaFile, Line: 51, Evidence: "return productMapper.findProductsBySort(sort);"},
		}
		if errs := confirmationContractErrors(f, d); len(errs) != 0 {
			t.Fatalf("expected Java mapper call + supplied dynamic XML <select> to pass SQL contract, got: %v", errs)
		}
	})
}
