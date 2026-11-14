package ai

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

const genericJavaSource = "    @GetMapping(\"/greet\")\n    public String greet(@RequestParam String name, Model model) {\n        model.addAttribute(\"msg\", \"Hello \" + name);\n        return \"greet\";\n    }"

func genericJavaFixture() (RemediationSource, FindingInput) {
	source := RemediationSource{FilePath: "src/GreetController.java", Line: 20, EndLine: 24, Code: genericJavaSource, Complete: true}
	return source, FindingInput{FilePath: source.FilePath, VerificationStatus: "confirmed", Title: "反射型 XSS"}
}

func TestRepairNonJavaScriptSourceUsesImmutableDeclarationEnvelope(t *testing.T) {
	source, finding := genericJavaFixture()
	body := "\n        model.addAttribute(\"msg\", \"Hello \" + org.springframework.web.util.HtmlUtils.htmlEscape(name));\n        return \"greet\";\n    "
	llm := &sequenceLLM{responses: []string{remediationReply(map[string]string{"status": "ready", "fix_body": body, "fix_description": "输出前进行 HTML 转义。"})}}
	result, err := GenerateFindingRemediation(context.Background(), llm, finding, source)
	prefix := "    @GetMapping(\"/greet\")\n    public String greet(@RequestParam String name, Model model) {"
	if err != nil || result.Status != "ready" || result.FixCode != prefix+body+"}" {
		t.Fatalf("declaration-preserving body rejected: %#v %v", result, err)
	}
	var payload map[string]interface{}
	_ = json.Unmarshal([]byte(llm.messages[0][1].Content), &payload)
	if payload["replacement_mode"] != "function_body" || payload["immutable_function_prefix"] != prefix || payload["immutable_function_suffix"] != "}" {
		t.Fatalf("non-JavaScript source did not offer a body envelope: %#v", payload)
	}
}

func TestRepairFullCodeMovesImportsToDescriptionAndKeepsTrailingHelpers(t *testing.T) {
	source, finding := genericJavaFixture()
	fixed := "import org.springframework.web.util.HtmlUtils;\nimport java.util.Objects;\n\n    @GetMapping(\"/greet\")\n    public String greet(@RequestParam String name, Model model) {\n        model.addAttribute(\"msg\", \"Hello \" + escape(name));\n        return \"greet\";\n    }\n\n    private static String escape(String value) {\n        return HtmlUtils.htmlEscape(Objects.toString(value, \"\"));\n    }"
	llm := &sequenceLLM{responses: []string{remediationReply(map[string]string{"status": "ready", "fix_code": fixed, "fix_description": "输出前进行 HTML 转义。"})}}
	result, err := GenerateFindingRemediation(context.Background(), llm, finding, source)
	if err != nil || result.Status != "ready" || llm.calls != 1 {
		t.Fatalf("complete repair with imports and helper rejected: %#v %v", result, err)
	}
	if strings.Contains(result.FixCode, "import ") || !strings.HasPrefix(result.FixCode, "    @GetMapping") || !strings.Contains(result.FixCode, "private static String escape") {
		t.Fatalf("copyable code kept module lines or lost the helper: %q", result.FixCode)
	}
	if !strings.Contains(result.FixDescription, "import org.springframework.web.util.HtmlUtils;") || !strings.Contains(result.FixDescription, "import java.util.Objects;") {
		t.Fatalf("moved imports missing from description: %q", result.FixDescription)
	}
	if _, reason := ValidateRemediationReplacement(source, result.FixCode); reason != "" {
		t.Fatal("stored repair fails detail validation", reason)
	}
}

func TestRepairDeclarationEnvelopeStillRejectsNonCopyableShapes(t *testing.T) {
	source, _ := genericJavaFixture()
	changed := "    @GetMapping(\"/greet\")\n    public String greet(@RequestParam String name, Model model) {\n        model.addAttribute(\"msg\", \"Hello \" + escape(name));\n        return \"greet\";\n    }"
	helper := "\n\n    private static String escape(String value) {\n        return org.springframework.web.util.HtmlUtils.htmlEscape(value);\n    }"
	for code, want := range map[string]string{
		genericJavaSource + helper:                                                  "未实际修改原函数",
		strings.TrimPrefix(helper, "\n\n") + "\n\n" + changed:                       "放在原函数之后",
		strings.Replace(changed, "Model model)", "Model model, Principal user)", 1): "原始声明为：@GetMapping(\"/greet\") public String greet(@RequestParam String name, Model model)",
		"public class GreetController {\n" + changed + "\n}":                        "不要用类",
		changed + "\n\n以上代码对输出进行了转义。":                                               "不能包含说明文字",
		changed + helper + "\n\n" + changed:                                         "重复声明",
		strings.TrimSuffix(changed, "}"):                                            "花括号未闭合",
	} {
		if _, reason := ValidateRemediationReplacement(source, code); !strings.Contains(reason, want) {
			t.Fatalf("expected %q, got %q for:\n%s", want, reason, code)
		}
	}
}

func TestRepairRetryAsksForBodyWithoutLeakingHintToUser(t *testing.T) {
	source, finding := genericJavaFixture()
	wrong := "public String greet(String name, Model model) {\n  model.addAttribute(\"msg\", org.springframework.web.util.HtmlUtils.htmlEscape(name));\n  return \"greet\";\n}"
	reply := remediationReply(map[string]string{"status": "ready", "fix_code": wrong})
	llm := &sequenceLLM{responses: []string{reply, reply, reply}}
	result, err := GenerateFindingRemediation(context.Background(), llm, finding, source)
	if err != nil || result.Status != "unavailable" || llm.calls != 3 {
		t.Fatalf("changed declaration accepted: %#v %v", result, err)
	}
	var payload map[string]interface{}
	_ = json.Unmarshal([]byte(llm.messages[1][1].Content), &payload)
	feedback, _ := payload["previous_validation_error"].(string)
	if !strings.Contains(feedback, "fix_body") || !strings.Contains(feedback, "@GetMapping") {
		t.Fatalf("retry feedback is not actionable: %q", feedback)
	}
	if strings.Contains(result.Reason, "fix_body") || !strings.Contains(result.Reason, "原始声明为") {
		t.Fatalf("user-facing reason unclear: %q", result.Reason)
	}
}

func TestRepairGoAndTypedSourcesAcceptBodyAndHelpers(t *testing.T) {
	goSource := RemediationSource{FilePath: "handler.go", Line: 1, EndLine: 4, Complete: true, Code: "func (h *Handler) Download(w http.ResponseWriter, r *http.Request) {\n\tname := r.URL.Query().Get(\"file\")\n\thttp.ServeFile(w, r, filepath.Join(h.root, name))\n}"}
	goFixed := "func (h *Handler) Download(w http.ResponseWriter, r *http.Request) {\n\tname := r.URL.Query().Get(\"file\")\n\tif !safeName(name) {\n\t\thttp.Error(w, \"invalid file\", http.StatusBadRequest)\n\t\treturn\n\t}\n\thttp.ServeFile(w, r, filepath.Join(h.root, name))\n}\n\nfunc safeName(name string) bool {\n\treturn name != \"\" && filepath.Base(name) == name\n}"
	if _, reason := ValidateRemediationReplacement(goSource, goFixed); reason != "" {
		t.Fatal("Go repair with helper rejected", reason)
	}
	typed := RemediationSource{FilePath: "read.ts", Line: 1, EndLine: 3, Complete: true, Code: "export async function read(req: Request, res: Response): Promise<void> {\n  res.send(await Model.findById(req.query.id));\n}"}
	prefix, _, suffix, ok := remediationFunctionEnvelope(typed.FilePath, typed.Code)
	if !ok || prefix != "export async function read(req: Request, res: Response): Promise<void> {" || suffix != "}" {
		t.Fatalf("typed source has no envelope: %q %q %v", prefix, suffix, ok)
	}
	llm := &sequenceLLM{responses: []string{remediationReply(map[string]string{"status": "ready", "fix_code": "import { Types } from 'mongoose';\n\n" + prefix + "\n  res.send(await Model.findOne({ _id: new Types.ObjectId(String(req.query.id)), owner: req.user.id }));\n}"})}}
	result, err := GenerateFindingRemediation(context.Background(), llm, FindingInput{FilePath: typed.FilePath, VerificationStatus: "confirmed"}, typed)
	if err != nil || result.Status != "ready" || strings.Contains(result.FixCode, "import") || !strings.Contains(result.FixDescription, "import { Types } from 'mongoose';") {
		t.Fatalf("typed repair with import rejected: %#v %v", result, err)
	}
}

func TestRepairPythonEnvelopeHandlesMethodsMultilineHeadersAndComments(t *testing.T) {
	source := RemediationSource{FilePath: "views.py", Line: 10, EndLine: 16, Complete: true, Code: "    @app.route('/read')  # public\n    def read(\n        self,\n        name: str = 'a',\n    ) -> str:\n        path = os.path.join(BASE, name)\n        return open(path).read()"}
	prefix, _, suffix, ok := remediationFunctionEnvelope(source.FilePath, source.Code)
	if !ok || !strings.HasSuffix(prefix, ") -> str:\n") || suffix != "" {
		t.Fatalf("python method has no envelope: %q %v", prefix, ok)
	}
	body := "path = os.path.realpath(os.path.join(BASE, os.path.basename(name)))\nif not path.startswith(os.path.realpath(BASE) + os.sep):\n    raise ValueError('invalid path')\nreturn open(path).read()"
	llm := &sequenceLLM{responses: []string{remediationReply(map[string]string{"status": "ready", "fix_body": body})}}
	result, err := GenerateFindingRemediation(context.Background(), llm, FindingInput{FilePath: source.FilePath, VerificationStatus: "confirmed"}, source)
	if err != nil || result.Status != "ready" || !strings.Contains(result.FixCode, "\n        path = os.path.realpath") || !strings.Contains(result.FixCode, "\n            raise ValueError") {
		t.Fatalf("python body was not aligned with the original method: %#v %v", result, err)
	}
	commented := "# 修复：限制目录\n" + strings.Replace(source.Code, "os.path.join(BASE, name)", "os.path.join(BASE, os.path.basename(name))", 1) + "\n\n    def _unused(self):\n        return None"
	if _, reason := ValidateRemediationReplacement(source, commented); reason != "" {
		t.Fatal("leading comment or trailing helper rejected", reason)
	}
	renamed := strings.Replace(commented, "name: str = 'a'", "filename: str = 'a'", 1)
	if _, reason := ValidateRemediationReplacement(source, renamed); !strings.Contains(reason, "原始声明为") {
		t.Fatal("renamed python parameter accepted", reason)
	}
	unchanged := source.Code + "\n\n    def _helper(self):\n        return os.path.basename"
	if _, reason := ValidateRemediationReplacement(source, unchanged); !strings.Contains(reason, "未实际修改原函数") {
		t.Fatal("unchanged python function accepted", reason)
	}
}

func TestRepairPythonMultilineStringsDoNotEndTheFunction(t *testing.T) {
	source := RemediationSource{FilePath: "repo.py", Line: 1, EndLine: 6, Complete: true, Code: "def find(cursor, uid):\n    sql = \"\"\"\nSELECT * FROM users WHERE id = %s\n\"\"\" % uid\n    cursor.execute(sql)\n    return cursor.fetchall()"}
	fixed := "def find(cursor, uid):\n    sql = \"\"\"\nSELECT * FROM users WHERE id = %s\n\"\"\"\n    cursor.execute(sql, (uid,))\n    return cursor.fetchall()"
	if _, reason := ValidateRemediationReplacement(source, fixed); reason != "" {
		t.Fatal("repair after a column-0 SQL string rejected", reason)
	}
	body := "sql = \"\"\"\nSELECT * FROM users WHERE id = %s\n\"\"\"\ncursor.execute(sql, (uid,))\nreturn cursor.fetchall()"
	llm := &sequenceLLM{responses: []string{remediationReply(map[string]string{"status": "ready", "fix_body": body})}}
	result, err := GenerateFindingRemediation(context.Background(), llm, FindingInput{FilePath: source.FilePath, VerificationStatus: "confirmed"}, source)
	if err != nil || result.Status != "ready" || result.FixCode != fixed {
		t.Fatalf("body indentation changed string contents: %#v %v", result, err)
	}
}
