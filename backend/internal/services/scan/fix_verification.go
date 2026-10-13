package scan

import (
	"fmt"
	"strings"
	"time"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
)

// Fix closure: a generated fix is re-checked before it can be published. The
// deterministic part compares the original and the patched function with the
// same taint walk the chain proof uses: does attacker input still reach a sink
// of the finding's category without a category sanitizer, did the patch add a
// new tainted sink, does it still parse, and does it carry text addressed to
// automated reviewers. A model re-review (handlers) can only make the result
// stricter, never turn a deterministic failure into a pass.
const FixVerificationPolicy = "fix-verification-v1"

const (
	FixVerified        = "verified"
	FixStillVulnerable = "still_vulnerable"
	FixRejected        = "rejected"
	FixInconclusive    = "inconclusive"
)

type FixCheck struct {
	Name   string `json:"name"`
	Result string `json:"result"` // pass | fail | skipped
	Detail string `json:"detail"`
}

type FixVerification struct {
	Version      string     `json:"version"`
	Status       string     `json:"status"`
	Category     string     `json:"category,omitempty"`
	Checks       []FixCheck `json:"checks"`
	ModelVerdict string     `json:"model_verdict,omitempty"`
	ModelReason  string     `json:"model_reason,omitempty"`
	Acknowledged string     `json:"acknowledged_by,omitempty"`
	CheckedAt    time.Time  `json:"checked_at"`
}

func (v FixVerification) Failed(name string) bool {
	for _, check := range v.Checks {
		if check.Name == name && check.Result == "fail" {
			return true
		}
	}
	return false
}

// Reasons lists failed checks for API errors and UI messages.
func (v FixVerification) Reasons() []string {
	var reasons []string
	for _, check := range v.Checks {
		if check.Result == "fail" {
			reasons = append(reasons, check.Name+": "+check.Detail)
		}
	}
	if v.ModelVerdict == "still_vulnerable" {
		reasons = append(reasons, "model_review: "+v.ModelReason)
	}
	return reasons
}

type taintWalkResult struct {
	sinks       int
	unsanitized []int
	sanitized   []int
	categories  []string // categories reached without a sanitizer
}

// walkFunctionTaint seeds taint from parameters and from statements that
// match a library source, then walks the statements once per sink category.
func walkFunctionTaint(checker *chainProofChecker, file string, lines []string, onlyCategory string) taintWalkResult {
	var result taintWalkResult
	if len(lines) == 0 || checker.library == nil {
		return result
	}
	header, headerEnd := "", 0
	depth, opened := 0, false
	for headerEnd < len(lines) {
		header += " " + lines[headerEnd]
		for _, c := range lines[headerEnd] {
			switch c {
			case '(':
				depth++
				opened = true
			case ')':
				depth--
			}
		}
		headerEnd++
		if opened && depth <= 0 {
			break
		}
	}
	parameters := summaryParameters(file, header)
	categories := []string{}
	for _, line := range lines {
		for _, category := range checker.library.matchingSinks(file, line) {
			if (onlyCategory == "" || category == onlyCategory) && !stringSliceContainsFold(categories, category) {
				categories = append(categories, category)
			}
		}
	}
	for _, category := range categories {
		state := &chainTaintState{tainted: map[string]bool{}, sanitized: map[string]bool{}}
		for _, parameter := range parameters {
			state.add(parameter)
		}
		for number := headerEnd; number < len(lines); number++ {
			line := lines[number]
			if isCommentOnlySourceLine(line) {
				continue
			}
			direct := len(checker.library.matchingSources(file, line)) > 0
			if stringSliceContainsFold(checker.library.matchingSinks(file, line), category) {
				result.sinks++
				stripped, _ := checker.stripSanitizedCalls(file, category, line)
				switch {
				case chainUsesTaint(stripped, state.tainted) || (direct && len(checker.library.matchingSources(file, stripped)) > 0):
					result.unsanitized = append(result.unsanitized, number+1)
					if !stringSliceContainsFold(result.categories, category) {
						result.categories = append(result.categories, category)
					}
				case chainUsesTaint(line, state.tainted) || chainUsesTaint(line, state.sanitized) || direct:
					result.sanitized = append(result.sanitized, number+1)
				}
			}
			if direct {
				if assigned := assignedIdentifier(line); assigned != "" {
					stripped, _ := checker.stripSanitizedCalls(file, category, line)
					if len(checker.library.matchingSources(file, stripped)) > 0 {
						state.add(assigned)
					} else {
						state.sanitized[strings.ToLower(assigned)] = true
					}
				}
			}
			checker.step(file, category, line, state)
		}
	}
	return result
}

// VerifyFixDeterministic checks a proposed replacement of the finding's
// function against the built-in security models.
func VerifyFixDeterministic(finding models.Finding, original, fixed string) FixVerification {
	return verifyFixWithLibrary(finding, original, fixed, builtinSecurityModelLibrary())
}

func verifyFixWithLibrary(finding models.Finding, original, fixed string, library *securityModelLibrary) FixVerification {
	result := FixVerification{Version: FixVerificationPolicy, CheckedAt: time.Now().UTC()}
	add := func(name, outcome, detail string) {
		result.Checks = append(result.Checks, FixCheck{Name: name, Result: outcome, Detail: detail})
	}
	original, fixed = strings.ReplaceAll(original, "\r\n", "\n"), strings.ReplaceAll(fixed, "\r\n", "\n")
	if strings.TrimSpace(fixed) == "" || strings.TrimSpace(original) == strings.TrimSpace(fixed) {
		add("changes_code", "fail", "修复代码为空或与原函数相同")
		result.Status = FixRejected
		return result
	}
	add("changes_code", "pass", "修复代码与原函数不同")

	if securityModelLanguage(finding.FilePath) != "python" && securityModelLanguage(finding.FilePath) != "ruby" {
		_, gaps := lexSourceForPath(finding.FilePath, fixed)
		_, originalGaps := lexSourceForPath(finding.FilePath, original)
		if len(gaps) > len(originalGaps) {
			add("syntax", "fail", "补丁后的括号/字符串不闭合："+strings.Join(firstStrings(gaps, 3), ","))
		} else {
			add("syntax", "pass", "括号与字符串配对完整")
		}
	} else {
		add("syntax", "skipped", "缩进语言不做配对检查")
	}

	if markers := ai.DetectPromptInjection(fixed, 3); len(markers) > 0 {
		add("no_reviewer_text", "fail", "修复代码含面向审计模型的文本或隐藏字符："+markers[0].Excerpt)
	} else {
		add("no_reviewer_text", "pass", "无面向审计模型的文本")
	}

	key, category := chainProofCategory(finding)
	result.Category = category
	checker := newChainProofChecker("", library)
	fixedLines, originalLines := strings.Split(fixed, "\n"), strings.Split(original, "\n")
	switch pattern, intrinsic := intrinsicProofPatterns[key]; {
	case intrinsic:
		still := 0
		for _, line := range fixedLines {
			if !isCommentOnlySourceLine(line) && pattern.MatchString(line) {
				still++
			}
		}
		if still > 0 {
			add("weakness_removed", "fail", fmt.Sprintf("修复代码仍有 %d 处匹配该类别的危险原语", still))
		} else {
			add("weakness_removed", "pass", "修复代码不再包含该类别的危险原语")
		}
	case category == "" || !findingRequiresTaintEvidence(key):
		add("taint_to_sink", "skipped", "该类别没有可复验的数据流模型（业务逻辑/配置类需人工或模型复核）")
	default:
		before := walkFunctionTaint(checker, finding.FilePath, originalLines, category)
		after := walkFunctionTaint(checker, finding.FilePath, fixedLines, category)
		switch {
		case len(after.unsanitized) > 0:
			add("taint_to_sink", "fail", fmt.Sprintf("外部输入仍未经 %s 类净化到达危险调用（补丁后第 %v 行）", category, after.unsanitized))
		case len(before.unsanitized) == 0:
			add("taint_to_sink", "skipped", "原函数内未能推导出该漏洞的数据流（来源可能在调用方），无法据此判断修复效果")
		case after.sinks == 0:
			add("taint_to_sink", "pass", "修复后函数内不再有该类别的危险调用")
		default:
			add("taint_to_sink", "pass", fmt.Sprintf("到达危险调用的值已经过 %s 类净化或不再来自外部输入", category))
		}
		beforeAll := walkFunctionTaint(checker, finding.FilePath, originalLines, "")
		afterAll := walkFunctionTaint(checker, finding.FilePath, fixedLines, "")
		var introduced []string
		for _, reached := range afterAll.categories {
			if !stringSliceContainsFold(beforeAll.categories, reached) {
				introduced = append(introduced, reached)
			}
		}
		if len(introduced) > 0 {
			add("no_new_sinks", "fail", "补丁引入了新的受污染危险调用："+strings.Join(introduced, ","))
		} else {
			add("no_new_sinks", "pass", "未引入新的受污染危险调用")
		}
	}

	switch {
	case result.Failed("weakness_removed") || result.Failed("taint_to_sink"):
		result.Status = FixStillVulnerable
	case result.Failed("syntax") || result.Failed("no_reviewer_text") || result.Failed("no_new_sinks"):
		result.Status = FixRejected
	case checkResult(result.Checks, "taint_to_sink") == "pass" || checkResult(result.Checks, "weakness_removed") == "pass":
		result.Status = FixVerified
	default:
		result.Status = FixInconclusive
	}
	return result
}

func checkResult(checks []FixCheck, name string) string {
	for _, check := range checks {
		if check.Name == name {
			return check.Result
		}
	}
	return ""
}

// CombineFixVerification applies a model re-review. It can only make the
// result stricter, or settle an inconclusive deterministic result.
func CombineFixVerification(result FixVerification, modelVerdict, modelReason string) FixVerification {
	result.ModelVerdict, result.ModelReason = modelVerdict, modelReason
	switch modelVerdict {
	case "still_vulnerable":
		if result.Status == FixVerified || result.Status == FixInconclusive {
			result.Status = FixStillVulnerable
		}
	case "fixed":
		if result.Status == FixInconclusive {
			result.Status = FixVerified
		}
	}
	return result
}
