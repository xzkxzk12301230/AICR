package ai

import (
	"strings"
	"testing"
)

func TestRepairStructuredModuleAllowsImportsAndMiddlewareInsertion(t *testing.T) {
	original := "const express = require('express');\nconst adminAuth = require('./adminAuth');\nconst routes = require('./routes');\nconst app = express();\napp.use('/download', routes);\nmodule.exports = app;\n"
	fixed := strings.Replace(original, "app.use('/download', routes)", "app.use('/download', adminAuth.isValidAuthToken, routes)", 1)
	source := RemediationSource{FilePath: "app.js", Code: original, Complete: true}
	if _, valid := remediationCodeSignature(source.FilePath, original); !valid {
		t.Fatal("complete Express module was mistaken for a partial function")
	}
	if _, reason := ValidateRemediationReplacement(source, fixed); reason != "" {
		t.Fatal("route middleware insertion rejected:", reason)
	}
	for _, bad := range []string{
		strings.Replace(fixed, "module.exports = app;", "", 1),
		strings.Replace(fixed, "'/download'", "'/different'", 1),
		strings.Replace(fixed, ", routes)", ", otherRoutes)", 1),
		strings.Replace(fixed, "const routes = require('./routes');", "", 1),
		fixed + "Here is the repaired module.",
	} {
		if _, reason := ValidateRemediationReplacement(source, bad); reason == "" {
			t.Fatal("partial/changed module accepted:", bad)
		}
	}
	if _, _, _, ok := remediationFunctionEnvelope("app.js", original); ok {
		t.Fatal("module body-only generation would discard routes/imports")
	}
}

func TestRepairStructuredFunctionKeepsDestructuringDefaultsExportsAndNestedCallables(t *testing.T) {
	original := "module.exports = downloadPdf = async (req, res, { directory, id = 10 }) => {\n  const files = [id].map((file) => `${directory}/${file}`);\n  return readFile(files[0]);\n};"
	fixed := strings.Replace(original, "return readFile(files[0]);", "const path = require('node:path');\n  const root = path.resolve(directory);\n  const target = path.resolve(files[0]);\n  const relative = path.relative(root, target);\n  if (relative === '..' || relative.startsWith('..' + path.sep) || path.isAbsolute(relative)) return res.sendStatus(400);\n  return readFile(target);", 1)
	source := RemediationSource{FilePath: "download.js", Code: original, Complete: true}
	if _, reason := ValidateRemediationReplacement(source, fixed); reason != "" {
		t.Fatal(reason)
	}
	for _, bad := range []string{
		strings.Replace(fixed, "id = 10", "id = 11", 1),
		strings.Replace(fixed, "async (req", "(req", 1),
		strings.Replace(fixed, "module.exports = downloadPdf", "module.exports = other", 1),
		strings.Replace(fixed, "(file) =>", "(other) =>", 1),
		strings.Replace(fixed, "};", "", 1),
	} {
		if _, reason := ValidateRemediationReplacement(source, bad); reason == "" {
			t.Fatal("changed/incomplete source contract accepted", bad)
		}
	}
	prefix, body, suffix, ok := remediationFunctionEnvelope("download.js", original)
	if !ok || prefix+body+suffix != original || !strings.HasSuffix(prefix, "{") || suffix != "};" {
		t.Fatal("destructured parameter mistaken for function body", prefix, body, suffix, ok)
	}
}

func TestRepairStructuredFullFunctionSupportsNewImportsAndLegalSpread(t *testing.T) {
	original := "const read1 = async (req, res, ...options) => { return Model.findById(req.query.id); };"
	fixed := "import { isValidObjectId } from 'mongoose';\nconst read1 = async (req, res, ...options) => {\n  if (!isValidObjectId(req.query.id)) return res.sendStatus(400);\n  const filter = {\n    ...req.query,\n    _id: req.query.id,\n    owner: req.user._id\n  };\n  return Model.findOne(filter);\n};\n"
	if _, reason := ValidateRemediationReplacement(RemediationSource{FilePath: "read.mjs", Code: original, Complete: true}, fixed); reason != "" {
		t.Fatal(reason)
	}
}

func TestRepairStructuredLexerTreatsLiteralsAsDataAndRejectsUnclosedBodies(t *testing.T) {
	original := "function render2(input = 10) { const regex = /[{}()]/; const message = `value ${String(input)} }`; return message; }"
	fixed := strings.Replace(original, "String(input)", "String(input).replace(/[<>]/g, '')", 1)
	if _, reason := ValidateRemediationReplacement(RemediationSource{FilePath: "render.js", Code: original, Complete: true}, fixed); reason != "" {
		t.Fatal(reason)
	}
	for _, code := range []string{"function render2(input = 10) { return input;", "function render2(input = 10) { return 'missing; }", "function render2(input = 10) { return /missing; }"} {
		if _, valid := remediationCodeSignature("render.js", code); valid {
			t.Fatal("unclosed source accepted", code)
		}
	}
}

func TestRepairDotEnvDocumentIsConfigurationAndPreservesKeys(t *testing.T) {
	source := RemediationSource{FilePath: ".env", Code: "# local options\nNODE_ENV=production\nPUBLIC_SERVER_FILE=http://localhost:8888/\n", Complete: true}
	if _, reason := ValidateRemediationReplacement(source, "NODE_ENV=production\nPUBLIC_SERVER_FILE=https://example.test/\n"); reason != "" {
		t.Fatal(reason)
	}
	for _, code := range []string{"请使用 HTTPS", "PUBLIC_SERVER_FILE=https://example.test/\n", "NODE_ENV='production\nPUBLIC_SERVER_FILE=https://example.test/\n", source.Code + "# documentation only\n"} {
		if _, reason := ValidateRemediationReplacement(source, code); reason == "" {
			t.Fatal("invalid/partial dotenv accepted", code)
		}
	}
}

func TestRepairTypedReturnAnnotationKeepsLegacyExactHeaderGuard(t *testing.T) {
	original := "export async function read(req: Request, res: Response): Promise<Document> { return Model.findById(req.query.id); }"
	fixed := strings.Replace(original, "findById(req.query.id)", "findOne({ _id: req.query.id, owner: req.user._id })", 1)
	source := RemediationSource{FilePath: "read.ts", Code: original, Complete: true}
	if _, reason := ValidateRemediationReplacement(source, fixed); reason != "" {
		t.Fatal("typed function lost prior source contract support", reason)
	}
	if _, reason := ValidateRemediationReplacement(source, strings.Replace(fixed, "Promise<Document>", "Promise<Other>", 1)); reason == "" {
		t.Fatal("changed typed return contract accepted")
	}
}

func TestRepairNewHelperMustBeDeclaredImportedOrPresentInArchivedSource(t *testing.T) {
	source := repairSourceFixture()
	unknown := "const read = async (req, res) => { return enforceOwner(req.user, req.query.id); };"
	if _, reason := ValidateRemediationReplacement(source, unknown); !strings.Contains(reason, "enforceOwner") {
		t.Fatal("invented helper accepted", reason)
	}
	declared := "const read = async (req, res) => {\n function ownerFilter(user, id) { return { _id: id, owner: user._id }; }\n return Model.findOne(ownerFilter(req.user, req.query.id));\n};"
	if _, reason := ValidateRemediationReplacement(source, declared); reason != "" {
		t.Fatal("self-contained helper rejected", reason)
	}
	source.SupportingCode = []string{"export function enforceOwner(user, id) { return Model.findOne({ _id: id, owner: user._id }); }"}
	if _, reason := ValidateRemediationReplacement(source, unknown); reason != "" {
		t.Fatal("actual archived helper rejected", reason)
	}
}
