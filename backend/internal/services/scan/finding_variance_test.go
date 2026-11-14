package scan

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/models"
)

// TestCanonicalizeAIFindingIdentityTitleStabilityAcrossSentenceVariations tests:
// 1. LLM free-form Chinese sentences do NOT override canonical taxonomy identity.
// 2. Recognized specific Chinese weakness names (PBKDF2, MD5, JWT, etc.) are preserved.
func TestCanonicalizeAIFindingIdentityTitleStabilityAcrossSentenceVariations(t *testing.T) {
	sentences := []string{
		"订单接口未对当前用户进行归属校验导致越权",
		"订单查询未校验用户归属导致越权",
		"查询用户订单时未对订单归属进行验证造成越权访问",
		"缺少用户身份归属校验导致水平越权风险",
	}

	for _, s := range sentences {
		f := models.Finding{
			Scanner:           "ai_llm",
			CWE:               "CWE-862",
			Title:             s,
			VulnerabilityType: s,
			Dimension:         "object_ownership",
			Description:       "测试描述: " + s,
		}
		got, ok := canonicalizeAIFindingIdentity(f)
		if !ok {
			t.Fatalf("expected finding to be canonicalized: %s", s)
		}
		wantTitle := "对象级授权缺失（IDOR/BOLA）"
		if got.Title != wantTitle {
			t.Errorf("sentence %q overrode canonical identity: got %q, want %q", s, got.Title, wantTitle)
		}
		if got.Category != wantTitle {
			t.Errorf("category mismatch for %q: got %q, want %q", s, got.Category, wantTitle)
		}
	}

	specificWeaknesses := []struct {
		title    string
		cwe      string
		category string
		wantCat  string
	}{
		{
			title:    "PBKDF2 迭代次数过低",
			cwe:      "CWE-326",
			category: "Cryptography",
			wantCat:  "弱加密/密码学风险",
		},
		{
			title:    "MD5 弱哈希",
			cwe:      "CWE-328",
			category: "Cryptography",
			wantCat:  "弱加密/密码学风险",
		},
		{
			title:    "硬编码 JWT 密钥",
			cwe:      "CWE-798",
			category: "Secret Exposure",
			wantCat:  "敏感信息泄露",
		},
	}

	for _, tc := range specificWeaknesses {
		f := models.Finding{
			Scanner:           "ai_llm",
			CWE:               tc.cwe,
			Title:             tc.title,
			VulnerabilityType: tc.title,
			Category:          tc.category,
		}
		got, ok := canonicalizeAIFindingIdentity(f)
		if !ok {
			t.Fatalf("expected specific weakness %q to be canonicalized", tc.title)
		}
		if got.Title != tc.title {
			t.Errorf("specific weakness title was overwritten: got %q, want %q", got.Title, tc.title)
		}
		if got.Category != tc.wantCat {
			t.Errorf("specific weakness category: got %q, want %q", got.Category, tc.wantCat)
		}
	}
}

// TestFindingTaxonomyCWE862ObjectOwnershipKeywords tests:
// CWE-862, CWE-863, CWE-284 with object ownership keywords mapping to class:object_authorization
func TestFindingTaxonomyCWE862ObjectOwnershipKeywords(t *testing.T) {
	testCases := []struct {
		name      string
		finding   models.Finding
		wantKey   string
		wantLabel string
	}{
		{
			name: "CWE-862 with Dimension=object_ownership",
			finding: models.Finding{
				CWE:       "CWE-862",
				Dimension: "object_ownership",
				Title:     "Order lookup authorization check",
			},
			wantKey:   "class:object_authorization",
			wantLabel: "对象级授权缺失（IDOR/BOLA）",
		},
		{
			name: "CWE-862 with Title containing 水平越权",
			finding: models.Finding{
				CWE:   "CWE-862",
				Title: "订单接口存在水平越权访问漏洞",
			},
			wantKey:   "class:object_authorization",
			wantLabel: "对象级授权缺失（IDOR/BOLA）",
		},
		{
			name: "CWE-863 with Description containing idor",
			finding: models.Finding{
				CWE:         "CWE-863",
				Description: "Potential IDOR in user profile endpoint",
			},
			wantKey:   "class:object_authorization",
			wantLabel: "对象级授权缺失（IDOR/BOLA）",
		},
		{
			name: "CWE-284 with EvidenceJSON containing bola",
			finding: models.Finding{
				CWE:          "CWE-284",
				EvidenceJSON: `{"reason":"BOLA detected on account resource"}`,
			},
			wantKey:   "class:object_authorization",
			wantLabel: "对象级授权缺失（IDOR/BOLA）",
		},
		{
			name: "CWE-862 with Title containing 越权访问",
			finding: models.Finding{
				CWE:   "CWE-862",
				Title: "用户订单越权访问",
			},
			wantKey:   "class:object_authorization",
			wantLabel: "对象级授权缺失（IDOR/BOLA）",
		},
		{
			name: "CWE-862 without object ownership keywords defaults to authorization",
			finding: models.Finding{
				CWE:   "CWE-862",
				Title: "Missing Authorization",
			},
			wantKey:   "class:authorization",
			wantLabel: "访问控制缺陷",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			key, label := findingTaxonomy(tc.finding)
			if key != tc.wantKey || label != tc.wantLabel {
				t.Fatalf("findingTaxonomy() = (%q, %q), want (%q, %q)", key, label, tc.wantKey, tc.wantLabel)
			}
		})
	}
}

// TestMergeScanFindingsDoesNotRewriteTitleWithMergedCount tests:
// Title is NOT rewritten with "（归并 N 处）" when findings merge, and merged_count is in metadata.
func TestMergeScanFindingsDoesNotRewriteTitleWithMergedCount(t *testing.T) {
	evidence := `{"tool":"osv-scanner","finding_type":"dependency","package_name":"org.example:shared","installed_version":"1.2.3"}`
	input := []models.Finding{
		{
			FilePath:     "module-a/pom.xml",
			LineNumber:   10,
			CVE:          "CVE-2026-9999",
			Category:     "第三方依赖已知漏洞",
			Title:        "第三方依赖已知漏洞",
			Scanner:      "osv-scanner",
			Severity:     "high",
			EvidenceJSON: evidence,
			Description:  "First occurrence in module-a",
		},
		{
			FilePath:     "module-b/pom.xml",
			LineNumber:   20,
			CVE:          "CVE-2026-9999",
			Category:     "第三方依赖已知漏洞",
			Title:        "第三方依赖已知漏洞",
			Scanner:      "osv-scanner",
			Severity:     "high",
			EvidenceJSON: evidence,
			Description:  "Second occurrence in module-b",
		},
	}

	merged := mergeScanFindings(input)
	if len(merged) != 1 {
		t.Fatalf("expected 1 merged finding, got %d", len(merged))
	}

	if strings.Contains(merged[0].Title, "归并") {
		t.Errorf("title was rewritten with merge text: %q", merged[0].Title)
	}
	if merged[0].Title != "第三方依赖已知漏洞" {
		t.Errorf("title mismatch: got %q, want %q", merged[0].Title, "第三方依赖已知漏洞")
	}

	var meta map[string]interface{}
	if err := json.Unmarshal([]byte(merged[0].FindingMetadata), &meta); err != nil {
		t.Fatalf("failed to parse FindingMetadata: %v", err)
	}
	mergedCount, ok := meta["merged_count"]
	if !ok {
		t.Fatalf("merged_count not found in FindingMetadata: %s", merged[0].FindingMetadata)
	}
	if countFloat, ok := mergedCount.(float64); !ok || int(countFloat) != 2 {
		t.Fatalf("expected merged_count 2, got %v", mergedCount)
	}
}

// TestStableFindingOrderKeyNotFlippingBaseWhenTitleDiffers tests:
// FilePath, LineNumber, taxonomy key, scanner priority rank come before Title,
// so wording differences in Title do not flip which candidate is base.
func TestStableFindingOrderKeyNotFlippingBaseWhenTitleDiffers(t *testing.T) {
	toolFinding := models.Finding{
		FilePath:    "src/order.go",
		LineNumber:  25,
		EndLine:     30,
		CWE:         "CWE-862",
		Dimension:   "object_ownership",
		Scanner:     "semgrep",
		Title:       "ZZZ Semgrep Finding Title",
		Description: "semgrep desc",
		Severity:    "high",
	}

	aiFinding := models.Finding{
		FilePath:    "src/order.go",
		LineNumber:  25,
		EndLine:     30,
		CWE:         "CWE-862",
		Dimension:   "object_ownership",
		Scanner:     "ai_llm",
		Title:       "AAA AI Finding Title",
		Description: "ai desc",
		Severity:    "high",
	}

	toolKey := stableFindingOrderKey(toolFinding)
	aiKey := stableFindingOrderKey(aiFinding)

	if toolKey >= aiKey {
		t.Fatalf("expected tool finding to sort before AI finding: toolKey=%q, aiKey=%q", toolKey, aiKey)
	}

	firstOrder := mergeScanFindings([]models.Finding{toolFinding, aiFinding})
	reversedOrder := mergeScanFindings([]models.Finding{aiFinding, toolFinding})

	if len(firstOrder) != 1 || len(reversedOrder) != 1 {
		t.Fatalf("expected 1 merged finding, got %d and %d", len(firstOrder), len(reversedOrder))
	}

	if firstOrder[0].Scanner != reversedOrder[0].Scanner {
		t.Fatalf("base scanner flipped between orders: first=%s, reversed=%s", firstOrder[0].Scanner, reversedOrder[0].Scanner)
	}
}
