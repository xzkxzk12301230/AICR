package ai

import (
	"testing"
)

func TestGenericFindingIdentityBusinessChainRisk(t *testing.T) {
	genericCases := []string{
		"业务链安全风险: xxx",
		"业务链安全风险: payment_tampering",
		"业务链安全风险: object_ownership",
		"业务链安全风险：越权访问",
		"业务链安全风险",
		"业务链风险",
		"业务链风险: 订单篡改",
		"业务链: object_ownership",
		"业务链：流程异常",
		"业务链",
		"business_chain",
		"business_chain: object_ownership",
		"business chain risk: state_transition",
		"dimension: object_ownership",
		"object_ownership",
		"tenant_isolation",
		"amount_integrity",
		"state_transition",
		"idempotency",
		"transaction_boundary",
		"payment_tampering",
		"function_authorization",
		"workflow_bypass",
		"account_recovery",
		"race_replay",
	}

	for _, tc := range genericCases {
		if !IsGenericFindingIdentity(tc) {
			t.Errorf("expected IsGenericFindingIdentity(%q) to be true, got false", tc)
		}
		if IsSpecificFindingIdentity(tc) {
			t.Errorf("expected IsSpecificFindingIdentity(%q) to be false, got true", tc)
		}
	}

	specificCases := []string{
		"SQL 注入",
		"不安全的直接对象引用（IDOR）",
		"硬编码凭据",
		"服务端请求伪造（SSRF）",
		"跨站脚本（XSS）",
		"命令注入",
		"PBKDF2 迭代次数过低",
		"MD5 弱哈希",
	}

	for _, tc := range specificCases {
		if IsGenericFindingIdentity(tc) {
			t.Errorf("expected IsGenericFindingIdentity(%q) to be false, got true", tc)
		}
		if !IsSpecificFindingIdentity(tc) {
			t.Errorf("expected IsSpecificFindingIdentity(%q) to be true, got false", tc)
		}
	}
}

func TestBusinessChainDecisionSynthesizedFindingSeverity(t *testing.T) {
	tests := []struct {
		dimension        string
		expectedSeverity string
	}{
		// Critical
		{"payment_tampering", "critical"},
		{"command_injection", "critical"},
		{"rce", "critical"},
		{"sql_injection", "critical"},
		// High
		{"object_ownership", "high"},
		{"function_authorization", "high"},
		{"workflow_bypass", "high"},
		{"account_recovery", "high"},
		{"unrestricted_upload", "high"},
		{"race_replay", "high"},
		{"ssrf", "high"},
		// Medium
		{"information_disclosure", "medium"},
		{"weak_crypto", "medium"},
		// Default
		{"tenant_isolation", "medium"},
		{"amount_integrity", "medium"},
		{"state_transition", "medium"},
		{"idempotency", "medium"},
		{"transaction_boundary", "medium"},
		{"unknown_custom_dimension", "medium"},
	}

	for _, tt := range tests {
		t.Run(tt.dimension, func(t *testing.T) {
			codeRef := RepositorySourceReference{
				FilePath: "app/order.go",
				Line:     10,
				EndLine:  20,
				Code:     "func HandleOrder() {\n  return\n}",
			}
			decision := businessChainDecision{
				JobID: "test-job",
				Checks: []BusinessChainCheck{
					{
						Dimension: tt.dimension,
						Status:    "candidate",
						Reason:    "Potential weakness detected",
						Evidence: []FindingChainNode{
							{
								FilePath: "app/order.go",
								Line:     10,
								Evidence: "func HandleOrder() {",
							},
						},
					},
				},
				Findings: []FindingInput{},
			}

			normalizeBusinessChainDecision(&decision, []RepositorySourceReference{codeRef})

			if len(decision.Findings) != 1 {
				t.Fatalf("expected 1 synthesized finding, got %d", len(decision.Findings))
			}
			finding := decision.Findings[0]
			if finding.Severity != tt.expectedSeverity {
				t.Errorf("dimension %q: expected severity %q, got %q", tt.dimension, tt.expectedSeverity, finding.Severity)
			}
		})
	}
}

func TestMergeFindingInputSeverityRanking(t *testing.T) {
	testCases := []struct {
		name             string
		baseSeverity     string
		baseScanner      string
		incomingSeverity string
		expectedSeverity string
	}{
		{
			name:             "upgrade medium to critical",
			baseSeverity:     "medium",
			incomingSeverity: "critical",
			expectedSeverity: "critical",
		},
		{
			name:             "keep critical over medium",
			baseSeverity:     "critical",
			incomingSeverity: "medium",
			expectedSeverity: "critical",
		},
		{
			name:             "keep high over low",
			baseSeverity:     "high",
			incomingSeverity: "low",
			expectedSeverity: "high",
		},
		{
			name:             "upgrade low to high",
			baseSeverity:     "low",
			incomingSeverity: "high",
			expectedSeverity: "high",
		},
		{
			name:             "empty base adopts incoming",
			baseSeverity:     "",
			incomingSeverity: "high",
			expectedSeverity: "high",
		},
		{
			name:             "empty incoming preserves base",
			baseSeverity:     "high",
			incomingSeverity: "",
			expectedSeverity: "high",
		},
		{
			name:             "equal severity preserves base",
			baseSeverity:     "high",
			incomingSeverity: "high",
			expectedSeverity: "high",
		},
		{
			name:             "deterministic scanner base resists downgrade",
			baseSeverity:     "critical",
			baseScanner:      "semgrep",
			incomingSeverity: "low",
			expectedSeverity: "critical",
		},
		{
			name:             "deterministic scanner base allows upgrade",
			baseSeverity:     "medium",
			baseScanner:      "semgrep",
			incomingSeverity: "critical",
			expectedSeverity: "critical",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			base := FindingInput{
				Title:       "Original Title",
				Severity:    tc.baseSeverity,
				Scanner:     tc.baseScanner,
				Description: "Original Description",
			}
			incoming := FindingInput{
				Title:       "Incoming Title",
				Severity:    tc.incomingSeverity,
				Description: "Incoming Description",
			}

			merged := mergeFindingInput(base, incoming)
			if merged.Severity != tc.expectedSeverity {
				t.Errorf("case %q: expected severity %q, got %q", tc.name, tc.expectedSeverity, merged.Severity)
			}
		})
	}
}
