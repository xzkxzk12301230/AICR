package scan

import (
	"testing"

	"github.com/aicr/platform/internal/models"
)

func TestCuratedMallBenchmarkCatalogContainsPositiveAndNegativeClusters(t *testing.T) {
	tests := []struct {
		repository string
		positives  int
		negatives  int
	}{
		{"https://github.com/macrozheng/mall.git", 6, 1},
		{"git@github.com:macrozheng/mall-swarm.git", 6, 1},
		{"https://github.com/gz-yami/mall4j", 4, 2},
		{"https://github.com/gz-yami/mall4cloud.git", 4, 0},
		{"https://github.com/EastWorld/wechat-app-mall.git", 0, 2},
	}
	totalPositive := 0
	for _, test := range tests {
		catalog := curatedProjectBenchmarks[normalizedRepositoryKey(test.repository)]
		positive, negative := 0, 0
		for _, item := range catalog {
			if item.Expectation == "not_report" {
				negative++
			} else {
				positive++
			}
			if item.ClusterID == "" || item.Taxonomy == "" || item.EntryAnchor == "" || item.EffectAnchor == "" || item.SourceRevision == "" {
				t.Fatalf("catalog case is not cluster matchable: %#v", item)
			}
		}
		if positive != test.positives || negative != test.negatives {
			t.Fatalf("%s catalog positives=%d negatives=%d, want %d/%d", test.repository, positive, negative, test.positives, test.negatives)
		}
		totalPositive += positive
	}
	if totalPositive != 20 {
		t.Fatalf("curated acceptance catalog must contain 20 positive clusters, got %d", totalPositive)
	}
}

func TestBenchmarkClusterMatcherUsesAnchorsInsteadOfExactLine(t *testing.T) {
	item := models.BenchmarkCase{
		ClusterID: "MALL-001", Taxonomy: "payment_workflow", FilePath: "OmsPortalOrderController.java",
		EntryAnchor: "paySuccess|/order/paySuccess", EffectAnchor: "updateByPrimaryKeySelective|paySuccess",
	}
	findings := []models.Finding{{
		Base: models.Base{ID: "finding-1"}, FilePath: "mall-portal/src/main/java/com/macro/mall/portal/controller/OmsPortalOrderController.java",
		LineNumber: 999, Title: "支付状态可绕过可信回调直接推进", Category: "支付状态可绕过可信回调直接推进",
		VulnerabilityType: "payment_workflow", FunctionName: "paySuccess",
		DataFlow:     "entry paySuccess(orderId) -> effect orderMapper.updateByPrimaryKeySelective(order)",
		FunctionCode: "void paySuccess(Long orderId) { orderMapper.updateByPrimaryKeySelective(order); }",
	}}
	match := scanBenchmarkCaseMatched(item, findings)
	if match == nil || match.ID != "finding-1" {
		t.Fatalf("cluster matcher failed after line movement: %#v", match)
	}
}
