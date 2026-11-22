package scan

import (
	"encoding/json"
	"fmt"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
)

const defenseProfileEvidencePerFact = 3

// buildDefenseProfile extracts project-wide protections once per scan from the
// security model library: registered global defenses (and explicit disables),
// template engines with their safe/unsafe output usage, and raw MyBatis
// interpolation. Every fact carries file:line evidence.
func buildDefenseProfile(rootPath string, files []string, library *securityModelLibrary) ai.DefenseProfile {
	profile := ai.DefenseProfile{Version: ai.DefenseProfilePolicy}
	if library == nil {
		return profile
	}
	type defenseHits struct {
		evidence, disabled []string
		count, disabledN   int
	}
	defenses := make([]defenseHits, len(library.Defenses))
	type escapeHits struct {
		files, safe, unsafe int
		detected            bool
		unsafeSamples       []string
	}
	escapes := make([]escapeHits, len(library.AutoEscape))
	dollar, hash := 0, 0
	var dollarSamples []string
	for _, file := range files {
		rel := relativeDisplayPath(rootPath, file)
		if ai.IsNonProductionPath(rel) || isGeneratedOrBundledSourcePath(rel) {
			continue
		}
		language := securityModelLanguage(rel)
		applicableDefense := false
		for _, defense := range library.Defenses {
			if securityModelLanguageMatches(defense.Languages, language) {
				applicableDefense = true
				break
			}
		}
		applicableEscape := make([]bool, len(library.AutoEscape))
		anyEscape := false
		for i, engine := range library.AutoEscape {
			if securityModelFileMatches(engine.Files, rel) {
				applicableEscape[i] = true
				anyEscape = true
			}
		}
		mapper := strings.HasSuffix(strings.ToLower(rel), "mapper.xml") || strings.HasSuffix(strings.ToLower(rel), "dao.xml")
		if (!applicableDefense || language == "") && !anyEscape && !mapper {
			continue
		}
		raw, reason := readAuditableSource(file)
		if reason != "" || len(raw) > 4<<20 {
			continue
		}
		content := string(raw)
		lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
		for i, engine := range library.AutoEscape {
			if !applicableEscape[i] {
				continue
			}
			if engine.detect != nil && !engine.detect.MatchString(content) && !engine.detect.MatchString(rel) {
				continue
			}
			escapes[i].files++
			escapes[i].detected = true
		}
		for number, line := range lines {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "*") || strings.HasPrefix(trimmed, "#") {
				continue
			}
			location := fmt.Sprintf("%s:%d: %s", rel, number+1, truncateSinkEvidence(trimmed))
			if language != "" {
				for i, defense := range library.Defenses {
					if !securityModelLanguageMatches(defense.Languages, language) {
						continue
					}
					if defense.re.MatchString(line) {
						defenses[i].count++
						if len(defenses[i].evidence) < defenseProfileEvidencePerFact {
							defenses[i].evidence = append(defenses[i].evidence, location)
						}
					}
					if defense.disabled != nil && defense.disabled.MatchString(line) {
						defenses[i].disabledN++
						if len(defenses[i].disabled) < defenseProfileEvidencePerFact {
							defenses[i].disabled = append(defenses[i].disabled, location)
						}
					}
				}
			}
			for i, engine := range library.AutoEscape {
				if !applicableEscape[i] || !escapes[i].detected {
					continue
				}
				if engine.unsafe != nil && engine.unsafe.MatchString(line) {
					escapes[i].unsafe++
					if len(escapes[i].unsafeSamples) < 5 {
						escapes[i].unsafeSamples = append(escapes[i].unsafeSamples, location)
					}
				} else if engine.safe.MatchString(line) {
					escapes[i].safe++
				}
			}
			if mapper {
				if strings.Contains(line, "${") {
					dollar++
					if len(dollarSamples) < 5 {
						dollarSamples = append(dollarSamples, location)
					}
				}
				hash += strings.Count(line, "#{")
			}
		}
	}
	for i, defense := range library.Defenses {
		hits := defenses[i]
		if hits.count > 0 {
			profile.Facts = append(profile.Facts, ai.DefenseProfileFact{ID: defense.ID, Kind: "defense", Categories: defense.Categories, Scope: defense.Scope, Effect: defense.Effect, Evidence: hits.evidence, Stats: map[string]int{"occurrences": hits.count}})
		}
		if hits.disabledN > 0 {
			profile.Facts = append(profile.Facts, ai.DefenseProfileFact{ID: defense.ID + "/disabled", Kind: "disabled_defense", Categories: defense.Categories, Scope: defense.Scope, Effect: "显式关闭：" + defense.Effect, Evidence: hits.disabled, Stats: map[string]int{"occurrences": hits.disabledN}})
		}
	}
	for i, engine := range library.AutoEscape {
		hits := escapes[i]
		if hits.files == 0 {
			continue
		}
		effect := "默认对文本插值进行 HTML 转义；非转义输出写法需逐处核对"
		profile.Facts = append(profile.Facts, ai.DefenseProfileFact{ID: engine.ID, Kind: "auto_escape", Categories: []string{"xss"}, Engine: engine.Engine, Effect: effect, Evidence: hits.unsafeSamples, Stats: map[string]int{"template_files": hits.files, "escaped_outputs": hits.safe, "unescaped_outputs": hits.unsafe}})
	}
	if dollar > 0 || hash > 0 {
		profile.Facts = append(profile.Facts, ai.DefenseProfileFact{ID: "mybatis-interpolation", Kind: "raw_interpolation", Categories: []string{"sql_injection"}, Effect: "MyBatis #{} 为参数绑定；${} 为原样拼接，需逐处核对来源与白名单", Evidence: dollarSamples, Stats: map[string]int{"bound_parameters": hash, "raw_interpolations": dollar}})
	}
	for _, sanitizer := range library.Sanitizers {
		if strings.HasPrefix(sanitizer.ID, "project:") {
			profile.Facts = append(profile.Facts, ai.DefenseProfileFact{ID: sanitizer.ID, Kind: "analyst_sanitizer", Categories: sanitizer.Categories, Effect: "分析员确认对该类别有效的净化函数（pattern: " + sanitizer.Pattern + "）；仍需核对返回值确实到达危险操作"})
		}
	}
	profile.Facts = append(profile.Facts, noopSanitizerDefenseFacts(buildNoopSanitizerIndex(rootPath, files))...)
	for _, defense := range library.Defenses {
		if strings.HasPrefix(defense.ID, "project:") && defenses[indexOfDefense(library, defense.ID)].count == 0 {
			// Analyst-approved defenses (learned from triage) are facts even when
			// their pattern describes a call site rather than a registration.
			profile.Facts = append(profile.Facts, ai.DefenseProfileFact{ID: defense.ID, Kind: "analyst_defense", Categories: defense.Categories, Scope: defense.Scope, Effect: defense.Effect, Evidence: defense.Paths})
		}
	}
	return profile
}

func indexOfDefense(library *securityModelLibrary, id string) int {
	for i := range library.Defenses {
		if library.Defenses[i].ID == id {
			return i
		}
	}
	return 0
}

func defenseProfileJSON(profile ai.DefenseProfile) string {
	if len(profile.Facts) == 0 {
		return ""
	}
	raw, err := json.Marshal(profile)
	if err != nil {
		return ""
	}
	return string(raw)
}

// Output contexts where template auto-escaping does not neutralize XSS:
// URL, event-handler, style and script attributes.
var templateDangerousAttributeContext = regexp.MustCompile(`(?i)\b(href|src|action|formaction|xlink:href|style|srcdoc|on[a-z]+)\s*=|<script\b|javascript:`)

const (
	defenseDecisionTemplateEscaped = "template_auto_escaped"
	defenseDecisionViewEscaped     = "view_auto_escaped"
	defenseDecisionViewUnescaped   = "view_unescaped_output"
	defenseDecisionJSONResponse    = "json_response"
)

type defenseAssessment struct {
	Decision string   `json:"decision"`
	Engine   string   `json:"engine,omitempty"`
	Reason   string   `json:"reason"`
	Evidence []string `json:"evidence,omitempty"`
	Policy   string   `json:"policy"`
}

// assessXSSFindingAgainstDefenses evaluates one XSS candidate. Only the
// template-line case is decisive; view and JSON assessments reprioritize and
// inform the model but never decide a verdict.
func assessXSSFindingAgainstDefenses(rootPath string, finding models.Finding, library *securityModelLibrary, templates *viewTemplateIndex) (defenseAssessment, bool) {
	rel := normalizeRelativePath(finding.FilePath)
	line := findingPrimarySourceLine(rootPath, finding)
	for _, engine := range library.AutoEscape {
		if !securityModelFileMatches(engine.Files, rel) {
			continue
		}
		if line == "" || templateDangerousAttributeContext.MatchString(line) {
			return defenseAssessment{}, false
		}
		if engine.unsafe != nil && engine.unsafe.MatchString(line) {
			return defenseAssessment{}, false
		}
		if engine.safe.MatchString(line) && !strings.Contains(line, "__${") {
			return defenseAssessment{Decision: defenseDecisionTemplateEscaped, Engine: engine.Engine, Policy: ai.DefenseProfilePolicy,
				Reason:   fmt.Sprintf("候选行是 %s 的默认转义文本插值，且不处于 URL/事件/样式/脚本上下文，也未使用非转义写法。", engine.Engine),
				Evidence: []string{fmt.Sprintf("%s:%d: %s", rel, finding.LineNumber, truncateSinkEvidence(strings.TrimSpace(line)))}}, true
		}
		return defenseAssessment{}, false
	}
	if !strings.EqualFold(filepath.Ext(rel), ".java") && !strings.EqualFold(filepath.Ext(rel), ".kt") {
		return defenseAssessment{}, false
	}
	function := finding.FunctionCode
	if strings.TrimSpace(function) == "" {
		return defenseAssessment{}, false
	}
	if assessment, ok := assessJSONResponse(rootPath, finding, function); ok {
		return assessment, true
	}
	if templates != nil {
		return templates.assessView(function, library)
	}
	return defenseAssessment{}, false
}

func findingPrimarySourceLine(rootPath string, finding models.Finding) string {
	file, ok := resolveFindingPath(rootPath, finding.FilePath)
	if !ok || finding.LineNumber <= 0 {
		return ""
	}
	line, complete := boundedToolSourceLine(file, finding.LineNumber, 0)
	if !complete {
		return ""
	}
	return line
}

var (
	javaMethodSignature   = regexp.MustCompile(`(?m)^\s*(?:@\w+(?:\([^)]*\))?\s*)*(?:public|protected|private)?\s*(?:static\s+)?([\w<>\[\], ?.]+?)\s+\w+\s*\(`)
	javaResponseBodyMark  = regexp.MustCompile(`@ResponseBody\b`)
	javaRestControllerTag = regexp.MustCompile(`@RestController\b`)
	javaProducesHTML      = regexp.MustCompile(`produces\s*=\s*[^)]*(TEXT_HTML|text/html)`)
)

// assessJSONResponse recognizes Spring handlers whose return value is
// serialized as JSON (non-String object types in a @RestController or
// @ResponseBody method). Browsers do not render application/json as HTML.
func assessJSONResponse(rootPath string, finding models.Finding, function string) (defenseAssessment, bool) {
	if javaProducesHTML.MatchString(function) {
		return defenseAssessment{}, false
	}
	responseBody := javaResponseBodyMark.MatchString(function)
	if !responseBody {
		file, ok := resolveFindingPath(rootPath, finding.FilePath)
		if !ok {
			return defenseAssessment{}, false
		}
		raw, reason := readAuditableSource(file)
		if reason != "" || !javaRestControllerTag.Match(raw) {
			return defenseAssessment{}, false
		}
	}
	match := javaMethodSignature.FindStringSubmatch(function)
	if len(match) < 2 {
		return defenseAssessment{}, false
	}
	returnType := strings.TrimSpace(match[1])
	switch {
	case returnType == "void", strings.Contains(returnType, "String"), strings.Contains(returnType, "CharSequence"),
		returnType == "Object", strings.Contains(returnType, "<?>"), strings.Contains(returnType, "<Object>"),
		strings.Contains(returnType, "byte[]"), strings.Contains(returnType, "Resource"), strings.Contains(returnType, "ModelAndView"):
		return defenseAssessment{}, false
	}
	return defenseAssessment{Decision: defenseDecisionJSONResponse, Policy: ai.DefenseProfilePolicy,
		Reason: fmt.Sprintf("处理方法返回 %s 对象并由 Spring 序列化为 JSON；浏览器不会将 application/json 渲染为 HTML（仍需核对前端是否把该数据写入 DOM）。", returnType)}, true
}

// viewTemplateIndex resolves Spring MVC view names to template files.
type viewTemplateIndex struct {
	rootPath string
	byStem   map[string][]string // lower-case view name -> template files
}

func buildViewTemplateIndex(rootPath string, files []string) *viewTemplateIndex {
	index := &viewTemplateIndex{rootPath: rootPath, byStem: map[string][]string{}}
	for _, file := range files {
		rel := filepath.ToSlash(relativeDisplayPath(rootPath, file))
		lower := strings.ToLower(rel)
		var stem string
		for _, marker := range []string{"/templates/", "/views/", "/web-inf/jsp/", "/web-inf/views/", "/web-inf/"} {
			if idx := strings.Index(lower, marker); idx >= 0 {
				stem = lower[idx+len(marker):]
				break
			}
		}
		if stem == "" {
			continue
		}
		switch path.Ext(stem) {
		case ".html", ".jsp", ".jspx", ".ftl", ".ftlh", ".vm":
		default:
			continue
		}
		stem = strings.TrimSuffix(stem, path.Ext(stem))
		index.byStem[stem] = append(index.byStem[stem], file)
	}
	return index
}

var (
	javaViewNameReturn  = regexp.MustCompile(`return\s+"([\w/.-]+)"\s*;|new\s+ModelAndView\s*\(\s*"([\w/.-]+)"|setViewName\s*\(\s*"([\w/.-]+)"`)
	javaModelAttributes = regexp.MustCompile(`\.(?:addAttribute|addObject|setAttribute|put)\s*\(\s*"(\w+)"`)
)

func (x *viewTemplateIndex) assessView(function string, library *securityModelLibrary) (defenseAssessment, bool) {
	viewMatch := javaViewNameReturn.FindStringSubmatch(function)
	if viewMatch == nil {
		return defenseAssessment{}, false
	}
	view := strings.ToLower(strings.TrimPrefix(firstNonEmpty(viewMatch[1], viewMatch[2], viewMatch[3]), "/"))
	if strings.HasPrefix(view, "redirect:") || strings.HasPrefix(view, "forward:") {
		return defenseAssessment{}, false
	}
	templates := x.byStem[view]
	if len(templates) == 0 {
		return defenseAssessment{}, false
	}
	var attributes []string
	for _, match := range javaModelAttributes.FindAllStringSubmatch(function, -1) {
		attributes = append(attributes, regexp.QuoteMeta(match[1]))
	}
	if len(attributes) == 0 {
		return defenseAssessment{}, false
	}
	sort.Strings(attributes)
	attributeUse := regexp.MustCompile(`[$*#]\{\s*(?:` + strings.Join(attributes, "|") + `)\b`)
	var safeEvidence, unsafeEvidence []string
	engineName := ""
	for _, template := range templates {
		rel := relativeDisplayPath(x.rootPath, template)
		var engine *securityModelAutoEscape
		for i := range library.AutoEscape {
			if securityModelFileMatches(library.AutoEscape[i].Files, rel) {
				engine = &library.AutoEscape[i]
				break
			}
		}
		raw, reason := readAuditableSource(template)
		if reason != "" {
			return defenseAssessment{}, false
		}
		for number, line := range strings.Split(string(raw), "\n") {
			if !attributeUse.MatchString(line) {
				continue
			}
			location := fmt.Sprintf("%s:%d: %s", rel, number+1, truncateSinkEvidence(strings.TrimSpace(line)))
			switch {
			case engine == nil:
				return defenseAssessment{}, false
			case (engine.unsafe != nil && engine.unsafe.MatchString(line)) || templateDangerousAttributeContext.MatchString(line):
				unsafeEvidence = append(unsafeEvidence, location)
			case engine.safe.MatchString(line):
				safeEvidence = append(safeEvidence, location)
			default:
				return defenseAssessment{}, false
			}
			engineName = engine.Engine
		}
	}
	if len(unsafeEvidence) > 0 {
		return defenseAssessment{Decision: defenseDecisionViewUnescaped, Engine: engineName, Policy: ai.DefenseProfilePolicy,
			Reason:   "视图模板以非转义写法或 URL/事件/样式上下文输出该模型属性；需重点核对是否可控。",
			Evidence: firstStrings(unsafeEvidence, 5)}, true
	}
	if len(safeEvidence) > 0 {
		return defenseAssessment{Decision: defenseDecisionViewEscaped, Engine: engineName, Policy: ai.DefenseProfilePolicy,
			Reason:   fmt.Sprintf("视图模板（%s）对该处理方法写入的全部模型属性均使用默认转义的文本输出。", engineName),
			Evidence: firstStrings(safeEvidence, 5)}, true
	}
	return defenseAssessment{}, false
}

// applyDefenseProfileTriage records defense assessments on XSS candidates.
// A template-escaped text interpolation is rejected deterministically (it
// never consumes a model call); every other assessment only reprioritizes.
func applyDefenseProfileTriage(rootPath string, files []string, findings []models.Finding, library *securityModelLibrary) ([]models.Finding, map[string]int) {
	counts := map[string]int{}
	triageBrowserStaticVendorFindings(rootPath, findings, counts)
	var templates *viewTemplateIndex
	for i := range findings {
		if library == nil || securityModelCategoryForFinding(findings[i]) != "xss" {
			continue
		}
		switch normalizeAgentVerificationStatus(findings[i].VerificationStatus) {
		case "confirmed", "rejected":
			continue
		}
		metadata := findingMetadataObject(findings[i].FindingMetadata)
		if section, ok := metadata["defense_profile_assessment"].(map[string]interface{}); ok && section["policy"] == ai.DefenseProfilePolicy {
			continue
		}
		if templates == nil {
			templates = buildViewTemplateIndex(rootPath, files)
		}
		assessment, ok := assessXSSFindingAgainstDefenses(rootPath, findings[i], library, templates)
		if !ok {
			continue
		}
		counts[assessment.Decision]++
		raw, _ := json.Marshal(assessment)
		var section map[string]interface{}
		_ = json.Unmarshal(raw, &section)
		metadata["defense_profile_assessment"] = section
		findings[i].FindingMetadata = marshalFindingObject(metadata)
		if assessment.Decision == defenseDecisionTemplateEscaped {
			findings[i].VerificationStatus = "rejected"
			findings[i].Status = "false_positive"
			findings[i].VerificationMethod = "defense_profile"
			findings[i].VerificationReason = assessment.Reason
		}
	}
	return findings, counts
}

// defenseAssessmentPriorityDelta adjusts AI review ordering.
func defenseAssessmentPriorityDelta(finding models.Finding) int {
	section, ok := findingMetadataObject(finding.FindingMetadata)["defense_profile_assessment"].(map[string]interface{})
	if !ok {
		return 0
	}
	switch section["decision"] {
	case defenseDecisionViewEscaped, defenseDecisionJSONResponse:
		return -600
	case defenseDecisionViewUnescaped:
		return 300
	}
	return 0
}

// defenseAssessmentPromptContext exposes the assessment to the model as a
// located observation, not a verdict.
func defenseAssessmentPromptContext(raw string) string {
	section, ok := findingMetadataObject(raw)["defense_profile_assessment"].(map[string]interface{})
	if !ok {
		return ""
	}
	encoded, _ := json.Marshal(section)
	return "防御画像预判（确定性观察，需核对是否覆盖本路径）：" + string(encoded)
}
