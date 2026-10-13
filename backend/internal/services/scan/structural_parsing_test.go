package scan

import (
	"strings"
	"testing"
)

func TestJavaScriptLexerHandlesRegexLiteralsAndPrivateNames(t *testing.T) {
	source := "#!/usr/bin/env node\nclass A {\n  #secret = 1;\n  render(v) {\n    const x = a / b / c;\n    return String(v).replace(/\"/g, '&quot;').replace(/[/]/g, '');\n  }\n}\nconst el = <div>{x}</div>;\n"
	tokens, gaps := lexJavaScriptSource(source)
	if len(gaps) != 0 {
		t.Fatalf("regex quotes or private names broke delimiter pairing: %v", gaps)
	}
	var regexes, divisions int
	for _, token := range tokens {
		if token.kind == "literal" && strings.HasPrefix(token.text, "/") {
			regexes++
		}
		if token.text == "/" {
			divisions++
		}
	}
	if regexes != 2 || divisions < 2 {
		t.Fatalf("regexes=%d divisions=%d", regexes, divisions)
	}
	// Without JavaScript mode the quote inside the regex opens a string.
	if _, gaps := lexSemanticSource(source); len(gaps) == 0 {
		t.Fatal("precondition: the generic lexer cannot pair this source")
	}
}

func TestFunctionSourceSurvivesRegexWithQuotes(t *testing.T) {
	code := "function escapeHtml(value) {\n  return String(value)\n    .replace(/&/g, '&amp;')\n    .replace(/\"/g, '&quot;');\n}\n\nfunction other() {\n  return 1;\n}\n"
	source := extractCompleteFunctionSource("src/escape.js", code, 1, 3, true)
	if source.Status != "complete" || source.StartLine != 1 || source.EndLine != 5 || source.Name != "escapeHtml" {
		t.Fatalf("source=%+v", source)
	}
}

func TestRubyMethodBoundaries(t *testing.T) {
	code := strings.Join([]string{
		"class OrdersController < ApplicationController", // 1
		"  def show",                                              // 2
		"    @order = Order.find(params[:id])",                    // 3
		"    return head(:not_found) if @order.nil?",              // 4
		"    status = if @order.paid? then :ok else :pending end", // 5
		"    @order.items.each do |item|",                         // 6
		"      log(item) # end of item",                           // 7
		"    end",                                                 // 8
		"    render json: @order",                                 // 9
		"  end",                                                   // 10
		"",                                                        // 11
		"  def total = @order.total",                              // 12
		"",                                                        // 13
		"  def destroy",                                           // 14
		"    case params[:mode]",                                  // 15
		"    when 'soft' then @order.archive",                     // 16
		"    end",                                                 // 17
		"  end",                                                   // 18
		"end",                                                     // 19
	}, "\n")
	cases := []struct{ line, start, end int }{{7, 2, 10}, {9, 2, 10}, {12, 12, 12}, {16, 14, 18}}
	for _, c := range cases {
		source := extractCompleteFunctionSource("app/controllers/orders_controller.rb", code, 1, c.line, true)
		if source.Status != "complete" || source.StartLine != c.start || source.EndLine != c.end {
			t.Errorf("line %d: %+v", c.line, source)
		}
	}
	if source := extractCompleteFunctionSource("app/controllers/orders_controller.rb", code, 1, 13, true); source.Status == "complete" {
		t.Errorf("a blank line between methods belongs to no method: %+v", source)
	}
}

func TestBraceDefinitionsAcrossLanguages(t *testing.T) {
	cases := []struct {
		file, source string
		want         []string
	}{
		{"svc/user.go", "func (s *Service) Find(\n\tctx context.Context,\n\tid string,\n) (*User, error) {\n\tif id == \"\" {\n\t\treturn nil, nil\n\t}\n\treturn s.repo.Load(ctx, id)\n}\n", []string{"Find"}},
		{"Api/Repo.cs", "[HttpGet]\npublic async Task<User> Load(\n    int id,\n    CancellationToken token)\n{\n    return await db.Users.FindAsync(id);\n}\n", []string{"Load"}},
		{"src/app.ts", "export const handler = async (req: Request): Promise<Response> => {\n  return respond(req);\n};\nconst helpers = {\n  format: function (v) { return v; },\n  parse(v) { return v; },\n};\nfunction plain(a,\n  b) { return a + b; }\n", []string{"handler", "format", "parse", "plain"}},
		{"src/lib.rs", "pub async fn load_user(\n    pool: &PgPool,\n    id: i64,\n) -> Result<User, Error> {\n    sqlx::query_as(\"select\").fetch_one(pool).await\n}\n", []string{"load_user"}},
		{"src/io.c", "static int\nread_config(const char *path,\n            struct config *out)\n{\n    if (path == NULL) { return -1; }\n    return parse(path, out);\n}\n", []string{"read_config"}},
	}
	for _, c := range cases {
		tokens, _ := lexSourceForPath(c.file, c.source)
		var names []string
		for _, definition := range braceDefinitions(tokens) {
			names = append(names, definition.name)
		}
		if strings.Join(names, ",") != strings.Join(c.want, ",") {
			t.Errorf("%s: definitions=%v want %v", c.file, names, c.want)
		}
	}
}
