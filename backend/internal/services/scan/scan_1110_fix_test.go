package scan

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/services/ai"
)

func TestCopyrightCommentNotRecognizedAsFunction(t *testing.T) {
	commentLines := []string{
		" * Copyright (C) 2014-2023 Letrium Ltd.",
		" * Copyright (c) 2018-2022 CRMEB",
		"// Copyright (c) 2021",
		"/* Copyright notice (C) */",
		"# Copyright comment",
		"-- SQL comment",
	}
	for _, line := range commentLines {
		trimmed := strings.TrimSpace(line)
		isComment := strings.HasPrefix(trimmed, "*") || strings.HasPrefix(trimmed, "//") ||
			strings.HasPrefix(trimmed, "/*") || strings.HasPrefix(trimmed, "#") ||
			strings.HasPrefix(trimmed, "--")
		if !isComment && logicFunctionDeclaration.MatchString(line) {
			t.Fatalf("comment line %q matched as function declaration", line)
		}
		// Also verify logicFunctionName rejects "Copyright"
		fnName := logicFunctionName(line)
		if fnName == "Copyright" {
			t.Fatalf("logicFunctionName extracted %q from comment line %q", fnName, line)
		}
	}
}

func TestRouteGroupNotTreatedAsEndpointHandler(t *testing.T) {
	groupLines := []string{
		"Route::group('admin', function() {",
		"Route::group(function () {",
	}
	for _, line := range groupLines {
		if logicFunctionDeclaration.MatchString(line) {
			t.Fatalf("Route::group line %q matched logicFunctionDeclaration", line)
		}
		if logicRoutePattern.MatchString(line) {
			t.Fatalf("Route::group line %q matched logicRoutePattern", line)
		}
	}
	// Normal route endpoints MUST still match
	getRoute := "Route::get('order/list', 'Order@list')"
	if !logicFunctionDeclaration.MatchString(getRoute) {
		t.Fatalf("normal Route::get line %q failed to match logicFunctionDeclaration", getRoute)
	}
	if !logicRoutePattern.MatchString(getRoute) {
		t.Fatalf("normal Route::get line %q failed to match logicRoutePattern", getRoute)
	}
}

func TestPHPClosureHeaderNotTreatedAsOuterFunction(t *testing.T) {
	closureLines := []string{
		"return $this->transaction(function () use ($data) {",
		"return Db::transaction(function () {",
		"$res = $this->services->transaction(function () {",
		"return new File(localFile);",
	}
	for _, line := range closureLines {
		if completeFunctionHeader(line) {
			t.Fatalf("statement closure/return line %q was incorrectly accepted as completeFunctionHeader", line)
		}
	}

	validFunctionHeaders := []string{
		"public function createOrder(StoreOrderRequest $request)",
		"protected function getSpreadCountByUidAndMonth($uid, $month)",
		"function wechatTx($data)",
		"const onClickService = async () => {",
	}
	for _, line := range validFunctionHeaders {
		if !completeFunctionHeader(line) {
			t.Fatalf("valid function header %q was incorrectly rejected by completeFunctionHeader", line)
		}
	}
}

func TestCallerMethodIdentityMatchesPHPNamespace(t *testing.T) {
	m := &semanticMethod{
		id:   "app\\services\\pay\\PayTransferNotifyServices#wechatTx",
		name: "wechatTx",
		class: &semanticClass{
			name:      "PayTransferNotifyServices",
			qualified: "app\\services\\pay\\PayTransferNotifyServices",
			source:    &semanticSource{language: "php"},
		},
	}

	queries := []string{
		"app\\services\\pay\\PayTransferNotifyServices#wechatTx",
		"app/services/pay/PayTransferNotifyServices#wechatTx",
		"PayTransferNotifyServices#wechatTx",
		"pay\\PayTransferNotifyServices#wechatTx",
		"pay/PayTransferNotifyServices#wechatTx",
	}

	for _, q := range queries {
		if !callerMethodIdentityMatches(q, m) {
			t.Errorf("callerMethodIdentityMatches failed for query %q against %q", q, m.class.qualified)
		}
	}
}

func TestSearchFilesFallbackFindsJavaAnnotationAndMethodDeclarations(t *testing.T) {
	root := t.TempDir()
	controllerPath := filepath.Join(root, "src", "PersonController.java")
	if err := os.MkdirAll(filepath.Dir(controllerPath), 0700); err != nil {
		t.Fatal(err)
	}
	code := "package com.example;\npublic class PersonController {\n    @PatchMapping(\"/person/batchSetStatus\")\n    public String batchSetStatus(String ids) {\n        return ids;\n    }\n}\n"
	if err := os.WriteFile(controllerPath, []byte(code), 0600); err != nil {
		t.Fatal(err)
	}
	files := []string{controllerPath}
	r := newRepositoryEvidenceResolver(root, files, buildRepositorySemanticIndex(context.Background(), root, files))
	for _, req := range []ai.EvidenceRequest{
		{Kind: "search_files", Symbol: "PatchMapping"},
		{Kind: "search_files", Symbol: "@PatchMapping"},
		{Kind: "search_declarations", Symbol: "PatchMapping"},
	} {
		res := r.resolve(context.Background(), ai.FindingInput{FilePath: "src/PersonController.java", LineNumber: 3}, []ai.EvidenceRequest{req})
		if len(res.Missing) != 0 || len(res.RequestStatuses) == 0 || res.RequestStatuses[0].Status != "inventoried" || !strings.Contains(strings.Join(res.Feedback, "\n"), "PersonController.java") {
			t.Fatalf("expected %+v to resolve PersonController.java in inventory, got statuses=%+v feedback=%v missing=%v", req, res.RequestStatuses, res.Feedback, res.Missing)
		}
	}
}

func TestEndToEndPHPCallersWithFullNamespaceSymbol(t *testing.T) {
	root := t.TempDir()
	serviceFile := filepath.Join(root, "app", "services", "pay", "PayTransferNotifyServices.php")
	controllerFile := filepath.Join(root, "app", "controller", "PayNotifyController.php")
	if err := os.MkdirAll(filepath.Dir(serviceFile), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(controllerFile), 0700); err != nil {
		t.Fatal(err)
	}
	serviceCode := "<?php\nnamespace app\\services\\pay;\nclass PayTransferNotifyServices {\n    public function wechatTx($data) {\n        return $data;\n    }\n}\n"
	controllerCode := "<?php\nnamespace app\\controller;\nuse app\\services\\pay\\PayTransferNotifyServices;\nclass PayNotifyController {\n    public function notify(PayTransferNotifyServices $services) {\n        return $services->wechatTx(['id' => 1]);\n    }\n}\n"
	if err := os.WriteFile(serviceFile, []byte(serviceCode), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(controllerFile, []byte(controllerCode), 0600); err != nil {
		t.Fatal(err)
	}
	files := []string{serviceFile, controllerFile}
	r := newRepositoryEvidenceResolver(root, files, buildRepositorySemanticIndex(context.Background(), root, files))
	res := r.resolve(context.Background(), ai.FindingInput{
		FilePath:   "app/services/pay/PayTransferNotifyServices.php",
		LineNumber: 4,
	}, []ai.EvidenceRequest{
		{Kind: "callers", Symbol: "app\\services\\pay\\PayTransferNotifyServices#wechatTx"},
	})
	if !res.Complete || len(res.References) == 0 {
		t.Fatalf("expected callers query for PHP full namespace symbol to succeed, got complete=%v refs=%+v missing=%v", res.Complete, res.References, res.Missing)
	}
	foundCaller := false
	for _, ref := range res.References {
		if strings.HasSuffix(ref.FilePath, "PayNotifyController.php") {
			foundCaller = true
			break
		}
	}
	if !foundCaller {
		t.Fatalf("expected PayNotifyController.php in callers references, got %+v", res.References)
	}
}

func TestRouteGroupMultiLineInnerRoutesSplitIntoIndependentUnits(t *testing.T) {
	root := t.TempDir()
	routeFile := filepath.Join(root, "route", "admin.php")
	controllerFile := filepath.Join(root, "app", "controller", "v1", "diy", "Diy.php")
	if err := os.MkdirAll(filepath.Dir(routeFile), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(controllerFile), 0700); err != nil {
		t.Fatal(err)
	}
	routeCode := "<?php\nuse think\\facade\\Route;\nRoute::group('diy', function () {\n    Route::get('diy/get_list', 'v1.diy.Diy/getList')->option([\n        'real_name' => 'Diy模板列表',\n    ]);\n    Route::rule('diy/save', 'v1.diy.Diy/save')->option([\n        'real_name' => '保存Diy',\n    ]);\n});\n"
	controllerCode := "<?php\nnamespace app\\controller\\v1\\diy;\nclass Diy {\n    public function getList($id) {\n        return db()->where('id', $id)->find();\n    }\n    public function save($id) {\n        return db()->where('id', $id)->update(['status' => 1]);\n    }\n}\n"
	if err := os.WriteFile(routeFile, []byte(routeCode), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(controllerFile, []byte(controllerCode), 0600); err != nil {
		t.Fatal(err)
	}
	files := []string{routeFile, controllerFile}
	x := buildBusinessChainIndex(context.Background(), root, files, nil)
	routeSummaries := 0
	for _, s := range x.summaries {
		if s.FilePath == "route/admin.php" {
			routeSummaries++
			if s.EndLine-s.Line > 5 {
				t.Fatalf("expected multi-line route statement to end at its semicolon, got %d..%d", s.Line, s.EndLine)
			}
		}
	}
	if routeSummaries != 2 {
		t.Fatalf("expected 2 inner route summaries in route/admin.php (no Route::group wrapper), got %d: %+v", routeSummaries, x.summaries)
	}
}

func TestOversizedMethodSplitsOperationSubUnitsAndPreservesSourceWindowCoverage(t *testing.T) {
	root := t.TempDir()
	serviceFile := filepath.Join(root, "src", "DepotItemService.java")
	if err := os.MkdirAll(filepath.Dir(serviceFile), 0700); err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	b.WriteString("package com.jsh.erp;\npublic class DepotItemService {\n    public void saveItems(Long id, String data) {\n        mapper.updateById(id);\n")
	for i := 0; i < 290; i++ {
		fmt.Fprintf(&b, "        int step%d = %d;\n", i, i)
	}
	b.WriteString("        mapper.deleteById(id);\n")
	for i := 290; i < 340; i++ {
		fmt.Fprintf(&b, "        int step%d = %d;\n", i, i)
	}
	b.WriteString("    }\n}\n")
	if err := os.WriteFile(serviceFile, []byte(b.String()), 0600); err != nil {
		t.Fatal(err)
	}
	files := []string{serviceFile}
	x := buildBusinessChainIndex(context.Background(), root, files, nil)
	foundOp2 := false
	for _, job := range x.jobs {
		if strings.Contains(job.Entry.Name, "saveItems#op2") {
			foundOp2 = true
			break
		}
	}
	if !foundOp2 {
		t.Fatalf("expected oversized method saveItems to split out saveItems#op2 audit job, got jobs=%+v", x.jobs)
	}
}
