package ai

// Regression cases recorded on 2026-10-10 (formerly scan_1010_business_chain_regression_test.go).

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestBusinessChainNormalizesNestedSerializationBeforeTypedDecode(t *testing.T) {
	input := chainFixtureInput()
	packet := input.PrepareBusinessChain(context.Background(), input.BusinessChainJobs[0], 4096)
	good := chainFixtureReply("test-chain", "candidate", []FindingInput{{
		Title: "对象归属缺失", Description: "源码候选待独立验证", FilePath: "repo.java", LineNumber: 7,
		CodeSnippet: "return database.read(key);", ChainNodes: []FindingChainNode{{FilePath: "repo.java", Line: 7, Evidence: "return database.read(key);"}},
	}})
	for _, mode := range []string{"camel-case", "singleton-evidence", "dimension-map"} {
		t.Run(mode, func(t *testing.T) {
			var object map[string]interface{}
			_ = json.Unmarshal([]byte(good), &object)
			checks := object["checks"].([]interface{})
			switch mode {
			case "singleton-evidence":
				for _, value := range checks {
					check := value.(map[string]interface{})
					node := check["evidence"].([]interface{})[0].(map[string]interface{})
					node["line"] = "1"
					check["evidence"] = node
				}
			case "dimension-map":
				byDimension := map[string]interface{}{}
				for _, value := range checks {
					check := value.(map[string]interface{})
					dimension := check["dimension"].(string)
					delete(check, "dimension")
					byDimension[dimension] = check
				}
				object["checks"] = byDimension
			}
			object["evidence_requests"] = map[string]interface{}{"kind": "source", "filePath": "policy.java", "line": "4", "endLine": "9"}
			raw, _ := json.Marshal(object)
			if mode == "camel-case" {
				raw = []byte(strings.NewReplacer(`"job_id"`, `"jobId"`, `"file_path"`, `"filePath"`, `"line_number"`, `"lineNumber"`, `"code_snippet"`, `"codeSnippet"`, `"chain_nodes"`, `"chainNodes"`, `"evidence_requests"`, `"evidenceRequests"`).Replace(string(raw)))
			}
			d, ok := decodeBusinessChainDecision(string(raw), "test-chain")
			if !ok {
				t.Fatalf("serialization rejected: %s", mode)
			}
			normalizeBusinessChainDecision(&d, packet.References)
			if errors := businessChainContractErrors(d, packet.References); len(errors) != 0 {
				t.Fatalf("serialized source fields lost: %v", errors)
			}
			if len(d.Requests) != 1 || d.Requests[0].FilePath != "policy.java" || d.Requests[0].Line != 4 || d.Requests[0].EndLine != 9 || len(d.Findings[0].ChainNodes) != 1 || d.Findings[0].ChainNodes[0].FilePath != "repo.java" {
				t.Fatalf("nested source metadata lost: %+v", d)
			}
		})
	}
}

func TestBusinessChainRejectsAmbiguousAndWrongJobSerialization(t *testing.T) {
	good := chainFixtureReply("test-chain", "no_issue_observed", nil)
	wrong := strings.ReplaceAll(good, "test-chain", "other-chain")
	for name, raw := range map[string]string{
		"multiple-roots":             good + good,
		"multiple-fences":            "```json\n" + good + "\n```\n```json\n" + good + "\n```",
		"mixed-jobs":                 good + wrong,
		"multiple-jobs-in-array":     "[" + good + "," + wrong + "]",
		"competing-wrappers":         `{"result":` + good + `,"data":` + wrong + `}`,
		"direct-and-wrapped":         strings.TrimSuffix(good, "}") + `,"result":` + wrong + `}`,
		"duplicate-job-field":        strings.Replace(good, `"job_id":"test-chain"`, `"job_id":"other-chain","job_id":"test-chain"`, 1),
		"conflicting-job-alias":      strings.TrimSuffix(good, "}") + `,"jobId":"other-chain"}`,
		"conflicting-evidence-alias": strings.Replace(good, `"file_path":"entry.java"`, `"file_path":"entry.java","filePath":"other.java"`, 1),
		"placeholder-job":            strings.ReplaceAll(good, "test-chain", "exact job id"),
		"prefix-job":                 strings.ReplaceAll(good, "test-chain", "test-cha"),
		"wrapper-wrong-job":          `{"job_id":"other-chain","result":` + good + `}`,
		"truncated-wrapper":          `{"result":` + good,
	} {
		t.Run(name, func(t *testing.T) {
			if _, ok := decodeBusinessChainDecision(raw, "test-chain"); ok {
				t.Fatal("ambiguous or wrong job selected")
			}
		})
	}
	for name, raw := range map[string]string{
		"single-fence":     "```json\n" + good + "\n```",
		"singleton-array":  "[" + good + "]",
		"metadata-wrapper": `{"job_id":"test-chain","result":` + good + `}`,
		"trailing-comma":   strings.TrimSuffix(good, "}") + ",}",
	} {
		t.Run(name, func(t *testing.T) {
			if _, ok := decodeBusinessChainDecision(raw, "test-chain"); !ok {
				t.Fatal("single host-bound response rejected")
			}
		})
	}
}

func TestBusinessChainFirstUserContainsSourceAndFullRepairContract(t *testing.T) {
	input := chainFixtureInput()
	adapter := &chainContractLLM{reply: func(_ context.Context, messages []Message, call int) string {
		var user struct {
			Instruction string                `json:"audit_instruction"`
			Contract    businessChainDecision `json:"output_contract"`
			Packet      BusinessChainPacket   `json:"packet"`
			Errors      []string              `json:"repair_errors"`
		}
		if json.Unmarshal([]byte(messages[1].Content), &user) != nil || (call == 1 && len(user.Contract.Checks) != 6 || call > 1 && len(user.Contract.Checks) != 2) || user.Contract.JobID != "test-chain" || !strings.Contains(user.Instruction, "Every dimension must appear exactly once") || !strings.Contains(user.Packet.References[0].Code, "1 | return service.read(key);") {
			t.Fatal("first-user gateway would lose the contract or source")
		}
		if call == 1 {
			return `{"findings":[],"evidence_requests":[]}`
		}
		if len(user.Errors) == 0 || !strings.Contains(user.Instruction, "SOURCE-BOUND CONTRACT REPAIR") {
			t.Fatal("repair instruction only present outside first user")
		}
		return chainFixtureReply(user.Contract.JobID, "no_issue_observed", nil)
	}}
	got := RunBusinessChainAudits(context.Background(), adapter, input)[0]
	if got.Status != "completed" || got.Calls != 2 || got.Repairs != 1 {
		t.Fatalf("self-contained repair failed: %+v", got)
	}
}

func TestBusinessChainOutstandingSourceWindowCannotComplete(t *testing.T) {
	input := chainFixtureInput()
	prepare := input.PrepareBusinessChain
	input.PrepareBusinessChain = func(ctx context.Context, job BusinessChainJob, budget int) BusinessChainPacket {
		packet := prepare(ctx, job, budget)
		packet.Gaps = []string{"source_window:policy.java|40|50"}
		return packet
	}
	adapter := &chainAuditFixture{respond: func(id string, _ BusinessChainPacket) string {
		return chainFixtureReply(id, "no_issue_observed", nil)
	}}
	got := RunBusinessChainAudits(context.Background(), adapter, input)[0]
	if got.Status != "incomplete" || !containsChainString(got.Gaps, "source_window:policy.java|40|50") {
		t.Fatalf("omitted source reported complete: %+v", got)
	}
}

func TestBusinessChainContractRepairReportsItsOwnParseFailure(t *testing.T) {
	adapter := &chainContractLLM{reply: func(_ context.Context, _ []Message, call int) string {
		if call == 1 {
			return strings.ReplaceAll(chainFixtureReply("test-chain", "no_issue_observed", nil), "return service.read(key);", "invented();")
		}
		return "no JSON response"
	}}
	got := RunBusinessChainAudits(context.Background(), adapter, chainFixtureInput())[0]
	if got.Status != "incomplete" || len(got.ValidationErrors) != 1 || !strings.HasPrefix(got.ValidationErrors[0], "invalid_chain_response:") {
		t.Fatalf("repair failure mislabeled with preceding source error: %+v", got)
	}
}

func TestBusinessChainEmptyDimensionNeverBecomesOwnership(t *testing.T) {
	if normalizeBusinessChainDimension("") != "" {
		t.Fatal("empty dimension guessed as object ownership")
	}
}

func TestBusinessChainSourceQuoteRequiresExactOriginalLineAndUnambiguousFile(t *testing.T) {
	refs := []RepositorySourceReference{{FilePath: "src/policy.java", Line: 40, EndLine: 43, Code: "readObject();\ncheckOwner();\ncommit();\n}"}}
	for _, line := range []int{38, 39, 40, 42, 43, 44, 45} {
		if chainSourceQuote("src/policy.java", line, "checkOwner();", refs) {
			t.Fatalf("same excerpt quote accepted at wrong original line %d", line)
		}
	}
	if !chainSourceQuote("src/policy.java", 41, "41 | checkOwner();", refs) {
		t.Fatal("numbered original source serialization rejected")
	}
	refs = append(refs, RepositorySourceReference{FilePath: "other/policy.java", Line: 41, EndLine: 41, Code: "checkOwner();"})
	if chainSourceQuote("policy.java", 41, "checkOwner();", refs) {
		t.Fatal("shortened path arbitrarily selected one supplied file")
	}
	if !chainSourceQuote("src/policy.java", 41, "checkOwner();", refs) {
		t.Fatal("exact source path rejected")
	}
}

func TestBusinessChainQuoteCleanupPreservesSourceCharactersAndIdentifiers(t *testing.T) {
	for _, source := range []string{"lineCount = request.query.count;", "line42 | value;", "l.foo();", "'use strict';", `"use strict";`, "1 - amount;"} {
		if cleanChainQuote(source) != source {
			t.Fatalf("source text modified while stripping presentation: %q", source)
		}
	}
	for _, quote := range []string{"Line 42 | checkOwner();", "42 | checkOwner();", "L.42: checkOwner();", "`checkOwner();`"} {
		if cleanChainQuote(quote) != "checkOwner();" {
			t.Fatalf("source presentation prefix retained: %q", quote)
		}
	}
	refs := []RepositorySourceReference{{FilePath: "logic.js", Line: 42, EndLine: 42, Code: "42 | mask;"}}
	if cleanChainSourceQuote("logic.js", 42, "42 | mask;", refs) != "42 | mask;" {
		t.Fatal("literal numeric expression misread as excerpt numbering")
	}
}
