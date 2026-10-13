package ai

// Regression cases recorded on 2026-10-13 (formerly defense_profile_1013_test.go).

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestDefenseProfileReachesBlindConfirmerByCategory(t *testing.T) {
	profile := DefenseProfile{Version: DefenseProfilePolicy, Facts: []DefenseProfileFact{
		{ID: "thymeleaf", Kind: "auto_escape", Categories: []string{"xss"}, Engine: "Thymeleaf", Effect: "默认转义", Evidence: []string{"templates/a.html:3: <p th:utext=\"${x}\">"}},
		{ID: "spring-security", Kind: "defense", Categories: []string{"authorization"}, Effect: "过滤器链", Evidence: []string{"Sec.java:1: @EnableWebSecurity"}},
	}}
	raw, _ := json.Marshal(profile)
	input := AgentInput{Context: map[string]string{"defense_profile_json": string(raw), "audit_info": "previous verdict must not leak"}}
	xss := FindingInput{CWE: "CWE-79", Title: "反射型 XSS", FilePath: "a.java", LineNumber: 3}
	blind := blindConfirmationInput(input, xss)
	if blind.Context["audit_info"] != "" {
		t.Fatal("blind review must still strip prior-stage context")
	}
	rendered := renderDefenseProfileContext(blind, []FindingInput{xss})
	if !strings.Contains(rendered, "Thymeleaf") || strings.Contains(rendered, "@EnableWebSecurity") {
		t.Fatalf("confirmer must see only category-relevant facts:\n%s", rendered)
	}
	if renderDefenseProfileContext(blind, []FindingInput{{CWE: "CWE-327", Title: "弱加密"}}) != "" {
		t.Fatal("unrelated categories render nothing")
	}
}
