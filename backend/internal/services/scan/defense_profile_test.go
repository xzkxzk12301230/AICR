package scan

// Regression cases recorded on 2026-10-13 (formerly defense_profile_1013_test.go).

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
)

func defenseFixture(t *testing.T) (string, []string) {
	root := t.TempDir()
	files := writeTree(t, root, map[string]string{
		"src/main/java/app/SecurityConfig.java":    "@EnableWebSecurity\npublic class SecurityConfig {\n  SecurityFilterChain chain(HttpSecurity http) {\n    http.csrf().disable();\n    return http.build();\n  }\n}\n",
		"src/main/java/app/XssFilter.java":         "public class XssFilter implements Filter {}\n",
		"src/main/resources/templates/search.html": "<html>\n<p th:text=\"${q}\">x</p>\n</html>\n",
		"src/main/resources/templates/raw.html":    "<html>\n<div th:utext=\"${content}\"></div>\n</html>\n",
		"src/main/resources/mapper/UserMapper.xml": "<select id=\"q\">select * from t where id = #{id} order by ${sort}</select>\n",
		"src/main/java/app/SearchController.java": `@Controller
public class SearchController {
  @GetMapping("/search")
  public String search(@RequestParam String q, Model model) {
    model.addAttribute("q", q);
    return "search";
  }
  @GetMapping("/raw")
  public String raw(@RequestParam String content, Model model) {
    model.addAttribute("content", content);
    return "raw";
  }
}
`,
		"src/main/java/app/ApiController.java": `@RestController
public class ApiController {
  @GetMapping("/user")
  public Result<User> user(@RequestParam String name) {
    return Result.ok(service.find(name));
  }
  @GetMapping("/echo")
  public String echo(@RequestParam String name) {
    return "<b>" + name + "</b>";
  }
}
`,
	})
	return root, files
}

func TestDefenseProfileCollectsLocatedFacts(t *testing.T) {
	root, files := defenseFixture(t)
	profile := buildDefenseProfile(root, files, builtinSecurityModelLibrary())
	byID := map[string]ai.DefenseProfileFact{}
	for _, fact := range profile.Facts {
		byID[fact.ID] = fact
	}
	if fact, ok := byID["spring-security"]; !ok || len(fact.Evidence) == 0 || !strings.Contains(fact.Evidence[0], "SecurityConfig.java:1") {
		t.Fatalf("spring security registration must be located: %+v", fact)
	}
	if _, ok := byID["servlet-xss-filter"]; !ok {
		t.Fatal("global XSS filter must be detected")
	}
	if fact, ok := byID["spring-csrf/disabled"]; !ok || fact.Kind != "disabled_defense" {
		t.Fatalf("explicit csrf().disable() must be recorded: %+v", byID)
	}
	if fact, ok := byID["thymeleaf"]; !ok || fact.Stats["unescaped_outputs"] != 1 || fact.Stats["escaped_outputs"] != 1 {
		t.Fatalf("thymeleaf escaping usage must be counted: %+v", fact)
	}
	if fact, ok := byID["mybatis-interpolation"]; !ok || fact.Stats["raw_interpolations"] != 1 || fact.Stats["bound_parameters"] != 1 {
		t.Fatalf("mybatis interpolation must be counted: %+v", fact)
	}
	rendered := renderProfileForTest(profile, models.Finding{CWE: "CWE-79", Title: "反射型 XSS"})
	if !strings.Contains(rendered, "Thymeleaf") || strings.Contains(rendered, "MyBatis") {
		t.Fatalf("rendering must filter facts by the finding category:\n%s", rendered)
	}
}

func renderProfileForTest(profile ai.DefenseProfile, finding models.Finding) string {
	inputs := modelFindingsToAgentInputs([]models.Finding{finding})
	return profile.Render(ai.DefenseProfileCategoriesForFinding(inputs[0]), 24)
}

func xssCandidate(file string, line int, function string) models.Finding {
	return models.Finding{FilePath: file, LineNumber: line, CWE: "CWE-79", Title: "反射型 XSS", Scanner: "ai_llm", VerificationStatus: "unverified", FunctionCode: function}
}

func TestDefenseProfileTriageForXSSCandidates(t *testing.T) {
	root, files := defenseFixture(t)
	controller := filepath.ToSlash("src/main/java/app/SearchController.java")
	api := filepath.ToSlash("src/main/java/app/ApiController.java")
	findings := []models.Finding{
		xssCandidate("src/main/resources/templates/search.html", 2, ""),
		xssCandidate("src/main/resources/templates/raw.html", 2, ""),
		xssCandidate(controller, 5, "  @GetMapping(\"/search\")\n  public String search(@RequestParam String q, Model model) {\n    model.addAttribute(\"q\", q);\n    return \"search\";\n  }"),
		xssCandidate(controller, 10, "  public String raw(@RequestParam String content, Model model) {\n    model.addAttribute(\"content\", content);\n    return \"raw\";\n  }"),
		xssCandidate(api, 5, "  @GetMapping(\"/user\")\n  public Result<User> user(@RequestParam String name) {\n    return Result.ok(service.find(name));\n  }"),
		xssCandidate(api, 9, "  @GetMapping(\"/echo\")\n  public String echo(@RequestParam String name) {\n    return \"<b>\" + name + \"</b>\";\n  }"),
	}
	findings, counts := applyDefenseProfileTriage(root, files, findings, builtinSecurityModelLibrary())
	if findings[0].VerificationStatus != "rejected" || findings[0].VerificationMethod != "defense_profile" {
		t.Fatalf("escaped template interpolation must be rejected deterministically: %+v", findings[0])
	}
	if findings[1].VerificationStatus == "rejected" {
		t.Fatal("th:utext is unescaped output and must stay a candidate")
	}
	decision := func(f models.Finding) interface{} {
		section, _ := findingMetadataObject(f.FindingMetadata)["defense_profile_assessment"].(map[string]interface{})
		return section["decision"]
	}
	if decision(findings[2]) != defenseDecisionViewEscaped || findings[2].VerificationStatus == "rejected" {
		t.Fatalf("escaped view attribute is a reprioritization, not a verdict: %v %s", decision(findings[2]), findings[2].VerificationStatus)
	}
	if decision(findings[3]) != defenseDecisionViewUnescaped || defenseAssessmentPriorityDelta(findings[3]) <= 0 {
		t.Fatalf("unescaped view output must be prioritized: %v", decision(findings[3]))
	}
	if decision(findings[4]) != defenseDecisionJSONResponse || defenseAssessmentPriorityDelta(findings[4]) >= 0 {
		t.Fatalf("JSON object response must be deprioritized: %v", decision(findings[4]))
	}
	if decision(findings[5]) != nil {
		t.Fatal("a String return in a RestController can render as HTML; no assessment")
	}
	if counts[defenseDecisionTemplateEscaped] != 1 {
		t.Fatalf("counts=%v", counts)
	}
	inputs := modelFindingsToAgentInputs(findings[4:5])
	if !strings.Contains(inputs[0].DataFlow, "防御画像预判") {
		t.Fatal("assessment must be visible to the model as an observation")
	}
}

func TestTemplateEscapingIgnoresURLAndEventContexts(t *testing.T) {
	root := t.TempDir()
	files := writeTree(t, root, map[string]string{
		"web/App.vue":  "<template>\n  <a :href=\"profile.website\">{{ profile.name }}</a>\n  <p>{{ profile.bio }}</p>\n</template>\n",
		"web/Card.jsx": "export const Card = ({u}) => <a href={u.site}>{u.name}</a>\n",
	})
	findings := []models.Finding{xssCandidate("web/App.vue", 2, ""), xssCandidate("web/App.vue", 3, ""), xssCandidate("web/Card.jsx", 1, "")}
	findings, _ = applyDefenseProfileTriage(root, files, findings, builtinSecurityModelLibrary())
	if findings[0].VerificationStatus == "rejected" || findings[2].VerificationStatus == "rejected" {
		t.Fatal("href bindings are URL contexts (javascript: URLs) and must not be auto-rejected")
	}
	if findings[1].VerificationStatus != "rejected" {
		t.Fatal("plain Vue text interpolation is escaped")
	}
}
