package scan

import (
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

func TestEntrySlicesRecognizeAdditionalFrameworks(t *testing.T) {
	root := t.TempDir()
	tree := map[string]string{
		"Api/UsersController.cs":               "public class UsersController : ControllerBase {\n    [HttpGet(\"users/{id}\")]\n    public IActionResult Get(int id) {\n        return Ok(id);\n    }\n}\n",
		"Api/Program.cs":                       "var app = builder.Build();\napp.MapGet(\"/health\", () => Results.Ok());\n",
		"shop/urls.py":                         "from django.urls import path\nfrom . import views\nurlpatterns = [\n    path('orders/<int:pk>/', views.order_detail),\n]\n",
		"shop/views.py":                        "from rest_framework.views import APIView\n\ndef order_detail(request, pk):\n    return pk\n\nclass OrderView(APIView):\n    def post(self, request):\n        return None\n",
		"app/controllers/orders_controller.rb": "class OrdersController < ApplicationController\n  def show\n    @order = Order.find(params[:id])\n  end\n\n  private\n\n  def helper\n  end\nend\n",
		"cmd/api/routes.go":                    "package main\n\nfunc routes(r chi.Router) {\n\tr.Get(\"/items/{id}\", getItem)\n}\n\nfunc getItem(w http.ResponseWriter, r *http.Request) {}\n",
		"rpc/server.go":                        "package rpc\n\nfunc (s *server) GetUser(ctx context.Context, in *pb.GetUserRequest) (*pb.User, error) {\n\treturn nil, nil\n}\n",
		"src/main.rs":                          "#[get(\"/files/{name}\")]\nasync fn download(path: web::Path<String>) -> impl Responder {\n    HttpResponse::Ok()\n}\n",
		"src/router.rs":                        "let app = Router::new().route(\"/notes\", get(list_notes));\nasync fn list_notes() {}\n",
		"public/search.php":                    "<?php\n$q = $_GET['q'];\necho $q;\n$p = $_POST['p'];\n",
		"web/view.jsp":                         "<% String id = request.getParameter(\"id\"); %>\n<%= id %>\n",
		"svc/UserServiceImpl.java":             "@DubboService\npublic class UserServiceImpl implements UserService {\n    public User find(String id) {\n        return null;\n    }\n}\n",
		"tool/main.c":                          "#include <stdlib.h>\nint main(int argc, char **argv) {\n    return system(argv[1]);\n}\n",
	}
	writeTree(t, root, tree)
	var files []string
	for name := range tree {
		files = append(files, filepath.Join(root, name))
	}
	sort.Strings(files)
	entries := newEntrySliceBuilder(root, files, nil).enumerate()
	got := map[string]bool{}
	for _, entry := range entries {
		got[entry.Framework+" "+entry.File] = true
	}
	for _, want := range []string{
		"aspnet Api/UsersController.cs", "aspnet Api/Program.cs", "django shop/urls.py", "django shop/views.py",
		"rails app/controllers/orders_controller.rb", "go-http cmd/api/routes.go", "grpc rpc/server.go",
		"actix/rocket src/main.rs", "axum src/router.rs", "php public/search.php", "jsp web/view.jsp",
		"dubbo svc/UserServiceImpl.java", "process tool/main.c",
	} {
		if !got[want] {
			t.Errorf("missing entry %q; got %v", want, got)
		}
	}
	for _, entry := range entries {
		if entry.File == "app/controllers/orders_controller.rb" && entry.Line > 5 {
			t.Errorf("private Rails method reported as an action: %+v", entry)
		}
		if entry.File == "public/search.php" && entry.Line != 2 {
			t.Errorf("file-level PHP entry must be recorded once at the first input: %+v", entry)
		}
		if entry.Framework == "django" && entry.File == "shop/urls.py" && entry.Handler != "views.order_detail" {
			t.Errorf("Django URLconf must name the view: %+v", entry)
		}
	}
}

func TestSecurityModelLanguageCoversSystemsLanguages(t *testing.T) {
	for file, want := range map[string]string{"a/b.c": "c", "x.h": "c", "y.cpp": "cpp", "z.hpp": "cpp", "m.rs": "rust", "r.rake": "ruby", "s.scala": "scala"} {
		if got := securityModelLanguage(file); got != want {
			t.Errorf("%s: %q want %q", file, got, want)
		}
	}
}

func TestBuiltinModelsCoverAdditionalLanguages(t *testing.T) {
	library := builtinSecurityModelLibrary()
	if len(library.Errors) != 0 {
		t.Fatalf("built-in model errors: %v", library.Errors)
	}
	cases := []struct{ file, line, category string }{
		{"app/models/user.rb", `User.where("name = '#{params[:name]}'")`, "sql_injection"},
		{"app/jobs/run.rb", "system(\"convert #{path}\")", "command_injection"},
		{"Api/Repo.cs", `var cmd = new SqlCommand("SELECT * FROM t WHERE id=" + id, conn);`, "sql_injection"},
		{"Api/Run.cs", `Process.Start("cmd.exe", args);`, "command_injection"},
		{"src/copy.c", `strcpy(buffer, input);`, "buffer_overflow"},
		{"src/log.c", `printf(message);`, "format_string"},
		{"src/main.rs", `let out = Command::new(program).output();`, "command_injection"},
	}
	for _, c := range cases {
		found := false
		for _, sink := range library.sinksFor(c.file) {
			if sink.Category == c.category && sink.re.MatchString(c.line) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("%s %q: no %s sink", c.file, c.line, c.category)
		}
	}
	for _, safe := range []string{`printf("%s", message);`, `snprintf(buf, sizeof buf, "%s", s);`} {
		for _, sink := range library.sinksFor("src/log.c") {
			if sink.Category == "format_string" && sink.re.MatchString(safe) {
				t.Errorf("literal format flagged: %q", safe)
			}
		}
	}
	if !strings.Contains(strings.Join(func() []string {
		var ids []string
		for _, sanitizer := range library.Sanitizers {
			ids = append(ids, sanitizer.ID)
		}
		return ids
	}(), ","), "ruby-shell-escape") {
		t.Fatal("ruby sanitizers missing")
	}
}

func TestLanguageCoverageWarnsAboutDegradedLanguages(t *testing.T) {
	root := t.TempDir()
	tree := map[string]string{}
	for i := 0; i < 6; i++ {
		tree[filepath.Join("ios", "View"+string(rune('A'+i))+".swift")] = "import UIKit\n"
		tree[filepath.Join("lib", "m"+string(rune('a'+i))+".dart")] = "void main() {}\n"
		tree[filepath.Join("src", "S"+string(rune('a'+i))+".java")] = "class S {}\n"
	}
	tree["test/OnlyTest.swift"] = "import XCTest\n"
	writeTree(t, root, tree)
	var files []string
	for name := range tree {
		files = append(files, filepath.Join(root, name))
	}
	entries, notice := languageCoverage(root, files)
	levels := map[string]string{}
	for _, entry := range entries {
		levels[entry.Language] = entry.Level
	}
	if levels["java"] != "full" || levels["swift"] != "llm_only" || levels["unsupported:dart"] != "unsupported" {
		t.Fatalf("levels=%v", levels)
	}
	if !strings.Contains(notice, "Swift 6 个文件") || !strings.Contains(notice, "Dart 6 个文件") || strings.Contains(notice, "Java") {
		t.Fatalf("notice=%q", notice)
	}
}
