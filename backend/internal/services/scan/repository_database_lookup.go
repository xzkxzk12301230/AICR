package scan

import (
	"context"
	"encoding/xml"
	"path"
	"regexp"
	"sort"
	"strings"
	"unicode"

	"github.com/aicr/platform/internal/services/ai"
)

var evidenceTableName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)?$`)
var mapperTableReference = regexp.MustCompile("(?i)\\b(?:from|join|update|into)\\s+[`\"\\[]?([a-z_][a-z0-9_]*)")

var (
	ormPHPTablePropPattern      = regexp.MustCompile(`(?i)\b(?:protected|public|private|var)\s+(?:(?:\??[A-Za-z_\\][A-Za-z0-9_\\]*)\s+)?\$(?:table|name)\s*=\s*['"]([A-Za-z_][A-Za-z0-9_.]*)['"]\s*;`)
	ormJavaTableNamePattern     = regexp.MustCompile(`@(?:[A-Za-z0-9_.]*\.)?TableName\s*\(\s*(?:[^)]*\bvalue\s*=\s*)?["']([A-Za-z_][A-Za-z0-9_.]*)["']`)
	ormJavaJPATablePattern      = regexp.MustCompile(`@(?:[A-Za-z0-9_.]*\.)?Table\s*\([^)]*\bname\s*=\s*["']([A-Za-z_][A-Za-z0-9_.]*)["']`)
	ormClassDeclPattern         = regexp.MustCompile(`\bclass\s+([A-Za-z_][A-Za-z0-9_]*)`)
	proseDDLParenPattern        = regexp.MustCompile(`\([^)]*\)|（[^）]*）`)
	proseDDLPathPattern         = regexp.MustCompile(`(?:^|\s)(?:/[A-Za-z0-9_.-]+)+`)
	proseDDLKeywordTablePattern = regexp.MustCompile("(?i)\\b(?:table|on|for|of)\\s+[`\"']?([A-Za-z_][A-Za-z0-9_.]*)[`\"']?")
	proseDDLChineseTablePattern = regexp.MustCompile("[`\"']?([A-Za-z_][A-Za-z0-9_.]*)[`\"']?\\s*表")
	proseDDLQuotedIdentPattern  = regexp.MustCompile("[`\"']([a-z][a-z0-9_.]*)[`\"']")
	proseDDLLeadingIdentPattern = regexp.MustCompile("^[`\"']?([A-Za-z_][A-Za-z0-9_.]*)[`\"']?")
	proseDDLSnakeIdentPattern   = regexp.MustCompile(`\b([a-z][a-z0-9]*_[a-z0-9_]+(?:\.[a-z][a-z0-9_]*)?)\b`)
	proseDDLStrictIdent         = regexp.MustCompile(`^[a-z][a-z0-9_]{1,63}$`)
	proseDDLStopwords           = map[string]bool{
		"table": true, "tables": true, "unique": true, "index": true, "indexes": true,
		"indices": true, "constraint": true, "constraints": true, "primary": true,
		"foreign": true, "key": true, "keys": true, "column": true, "columns": true,
		"field": true, "fields": true, "schema": true, "database": true, "db": true,
		"ddl": true, "sql": true, "check": true, "on": true, "in": true, "of": true,
		"for": true, "by": true, "the": true, "and": true, "or": true, "with": true,
		"without": true, "missing": true, "absent": true, "exists": true, "exist": true,
		"no": true, "not": true, "is": true, "are": true, "to": true, "from": true,
		"if": true, "whether": true, "prevent": true, "duplicate": true, "duplicates": true,
		"idempotency": true, "idempotent": true, "production": true, "runtime": true,
		"live": true, "mysql": true, "postgres": true, "postgresql": true, "sqlite": true,
		"mariadb": true, "innodb": true, "api": true, "http": true, "has": true,
		"have": true, "does": true, "do": true, "can": true, "any": true, "that": true,
		"this": true, "model": true, "migration": true, "migrations": true, "pivot": true,
		"composite": true, "compound": true, "record": true, "records": true, "row": true,
		"rows": true, "entry": true, "entries": true, "insert": true, "update": true,
		"delete": true, "select": true, "create": true, "alter": true, "drop": true,
		"database_constraint": true, "unique_index": true, "unique_key": true,
		"unique_constraint": true, "primary_key": true, "foreign_key": true,
	}
)

type ormTableAlias struct {
	table    string
	filePath string
	line     int
	code     string
}

func (r *repositoryEvidenceResolver) candidateTableNames(f ai.FindingInput) []string {
	var tables []string
	if evidence := r.candidateLookupContext(f); evidence != nil {
		for _, ref := range evidence.References {
			if ref.Kind != "mybatis_statement" && ref.Kind != "mybatis_sql_fragment" {
				continue
			}
			query := ref.Code
			if strings.HasPrefix(strings.TrimSpace(query), "<") {
				decoder := xml.NewDecoder(strings.NewReader(query))
				var text strings.Builder
				for {
					token, err := decoder.Token()
					if err != nil {
						break
					}
					if data, ok := token.(xml.CharData); ok {
						text.Write(data)
						text.WriteByte(' ')
					}
				}
				query = text.String()
			}
			for _, m := range mapperTableReference.FindAllStringSubmatch(query, -1) {
				tables = appendUniqueString(tables, m[1])
			}
		}
	}
	return tables
}

// Look up actual DDL declarations rather than guessed migration paths or the
// first 160 lines of every migration. Deployment/version applicability remains
// a verification question; a CREATE TABLE declaration is not a live DB schema.
// Preserve a model's literal table mapping alongside its DDL. A configured
// prefix and the schema actually deployed still need their own evidence.
func (r *repositoryEvidenceResolver) modelTableMapping(q ai.EvidenceRequest) (ai.RepositorySourceReference, bool) {
	var empty ai.RepositorySourceReference
	if q.Kind != "database_constraint" || q.Symbol == "" || !strings.HasSuffix(q.FilePath, ".php") || q.EndLine > 0 {
		return empty, false
	}
	for _, property := range []string{"$name", "$table"} {
		members := r.memberDeclarationEvidence(ai.EvidenceRequest{Kind: "source", FilePath: q.FilePath, Symbol: property})
		for _, ref := range members {
			tokens, _ := lexSemanticSource(ref.Code)
			for i := 0; i+2 < len(tokens); i++ {
				if tokens[i].text == "=" && tokens[i+1].kind == "literal" && tokens[i+2].text == ";" && semanticUnquote(tokens[i+1].text) == q.Symbol {
					ref.Applicability = "literal model table mapping; verify the connection, table prefix and actual database constraints"
					return ref, true
				}
			}
		}
	}
	return empty, false
}

func (r *repositoryEvidenceResolver) tableConstraintEvidence(ctx context.Context, f ai.FindingInput, q ai.EvidenceRequest) []ai.RepositorySourceReference {
	return r.tableConstraintEvidenceWithDepth(ctx, f, q, 0)
}

func (r *repositoryEvidenceResolver) tableConstraintEvidenceWithDepth(ctx context.Context, f ai.FindingInput, q ai.EvidenceRequest, depth int) []ai.RepositorySourceReference {
	if q.Kind != "database_constraint" {
		return nil
	}
	if rawFile := strings.TrimSpace(q.FilePath); rawFile != "" {
		normFile := normalizeRelativePath(rawFile)
		if strings.Contains(normFile, "..") || path.IsAbs(rawFile) || strings.Contains(rawFile, ":") {
			return nil
		}
	}
	if q.Symbol == "" {
		var refs []ai.RepositorySourceReference
		for _, table := range r.candidateTableNames(f) {
			refs = append(refs, r.tableConstraintEvidenceWithDepth(ctx, f, ai.EvidenceRequest{Kind: q.Kind, Symbol: table, FilePath: q.FilePath}, depth)...)
		}
		return refs
	}
	if !evidenceTableName.MatchString(q.Symbol) {
		if depth > 0 {
			return nil
		}
		tables := sanitizeDatabaseConstraintTables(q.Symbol)
		if len(tables) == 0 {
			return nil
		}
		var refs []ai.RepositorySourceReference
		seen := map[string]bool{}
		for _, t := range tables {
			for _, ref := range r.tableConstraintEvidenceWithDepth(ctx, f, ai.EvidenceRequest{Kind: q.Kind, Symbol: t, FilePath: q.FilePath}, depth+1) {
				key := ai.EvidenceReferenceFingerprint(ref)
				if !seen[key] {
					seen[key] = true
					refs = append(refs, ref)
				}
			}
		}
		return refs
	}
	parts := strings.Split(q.Symbol, ".")
	table := parts[len(parts)-1]
	schema := ""
	if len(parts) == 2 {
		schema = parts[0]
	}
	exactSQL := normalizeRelativePath(q.FilePath)
	if !strings.EqualFold(path.Ext(exactSQL), ".sql") {
		exactSQL = ""
	}
	anchor := normalizeRelativePath(f.FilePath)
	prefix := ""
	if i := strings.IndexByte(anchor, '/'); i >= 0 {
		prefix = anchor[:i+1]
	}
	// In a selected multi-module repository the application Mapper may live in
	// ac-service while its exact table DDL lives in ac-boot. Allow that lookup
	// only for a table actually referenced by this candidate's Mapper evidence.
	for _, actual := range r.candidateTableNames(f) {
		if strings.EqualFold(actual, table) {
			prefix = ""
			break
		}
	}
	cacheKey := "@ddl:" + prefix + ":" + strings.ToLower(q.Symbol) + ":" + exactSQL
	if cached, ok := r.cache.Load(cacheKey); ok {
		return cached.([]ai.RepositorySourceReference)
	}
	var paths []string
	for p := range r.allowed {
		if (exactSQL != "" && p == exactSQL || exactSQL == "" && strings.HasPrefix(p, prefix)) && strings.EqualFold(path.Ext(p), ".sql") {
			paths = append(paths, p)
		}
	}
	sort.Strings(paths)
	var refs []ai.RepositorySourceReference
	for _, p := range paths {
		if ctx.Err() != nil {
			break
		}
		source := r.source(p)
		if source.reason != "" || !strings.Contains(strings.ToLower(source.code), strings.ToLower(table)) {
			continue
		}
		tokens, _ := lexSemanticSource(source.code)
		// SQL -- comments are not part of the Java/PHP lexer's grammar.
		// Mask only non-literal token boundaries and preserve original offsets.
		masked := []byte(source.code)
		for i := 0; i+1 < len(tokens); i++ {
			if tokens[i].text == "-" && tokens[i+1].text == "-" && tokens[i].end == tokens[i+1].start {
				for pos := tokens[i].start; pos < len(masked) && masked[pos] != '\n'; pos++ {
					masked[pos] = ' '
				}
			}
		}
		tokens, _ = lexSemanticSource(string(masked))
		for i := 0; i+3 < len(tokens); i++ {
			j, createTable := ddlTableStart(tokens, i)
			if j < 0 {
				continue
			}
			name, next := ddlQualifiedName(tokens, j)
			names := strings.Split(name, ".")
			if name == "" || !strings.EqualFold(names[len(names)-1], table) || schema != "" && (len(names) != 2 || !strings.EqualFold(names[0], schema)) {
				continue
			}
			if createTable && (next >= len(tokens) || tokens[next].text != "(" || tokens[next].pair <= next) {
				continue
			}
			end := next
			if createTable {
				end = tokens[next].pair
			}
			for end+1 < len(tokens) && tokens[end].text != ";" {
				n := tokens[end+1]
				if n.line > tokens[end].line && (strings.EqualFold(n.text, "GO") || strings.EqualFold(n.text, "create") || strings.EqualFold(n.text, "alter") || strings.EqualFold(n.text, "insert")) {
					break
				}
				end++
				if tokens[end].pair > end {
					end = tokens[end].pair
				}
			}
			if end >= len(tokens) {
				continue
			}
			refs = append(refs, ai.RepositorySourceReference{Kind: "database_table_definition", Symbol: name, FilePath: p, Line: tokens[i].line, EndLine: tokens[end].line, Code: strings.Clone(source.code[tokens[i].start:tokens[end].end]), Applicability: "exact CREATE/ALTER TABLE or UNIQUE INDEX source; verify dialect, migration order, active schema and ORM mapping independently; not a live database guarantee"})
			i = end
		}
	}
	if ctx.Err() == nil {
		// Older requests use table.column. Prefer a real schema.table first;
		// only interpret the alternate form when the column is actually declared
		// in the unqualified table, or when the left side is not a SQL schema
		// prefix and local DDL exists for that table.
		if len(refs) == 0 && len(parts) == 2 {
			columnRequest := q
			columnRequest.Symbol = parts[0]
			tableRefs := r.tableConstraintEvidenceWithDepth(ctx, f, columnRequest, depth+1)
			for _, ref := range tableRefs {
				if ddlDeclaresColumn(ref.Code, parts[1]) {
					refs = append(refs, ref)
				}
			}
			if len(refs) == 0 && !ddlIsSQLSchemaPrefix(parts[0]) && !ddlKnownFileExtSuffixes[strings.ToLower(parts[1])] {
				refs = append(refs, tableRefs...)
			}
		}
		// The selected set holds no exact SQL definition: search repository SQL
		// dumps and migrations (selected or not, including underscore-normalized
		// matching) for this table's statements first so exact table definitions
		// always outrank ORM alias expansion.
		if len(refs) == 0 && len(parts) == 1 {
			refs = r.ddlFallbackEvidence(ctx, f, table)
		}
		// Resolve ORM model table aliases ($table / @TableName / @Table) when
		// direct/underscore-normalized lookup found nothing (e.g. arbitrary
		// @TableName("jsh_depot_head") or custom protected $table), and attach
		// matching ORM alias declaration context when available.
		if len(parts) == 1 && depth == 0 {
			aliases := r.resolveORMTableAliases(ctx, table, normalizeRelativePath(q.FilePath))
			if len(refs) == 0 {
				for _, alias := range aliases {
					if strings.EqualFold(alias.table, table) {
						continue
					}
					aliasRefs := r.tableConstraintEvidenceWithDepth(ctx, f, ai.EvidenceRequest{Kind: q.Kind, Symbol: alias.table, FilePath: q.FilePath}, depth+1)
					if len(aliasRefs) == 0 {
						continue
					}
					for _, ref := range aliasRefs {
						ref.Applicability = "resolved via ORM table alias (" + table + " -> " + alias.table + " in " + alias.filePath + "); " + ref.Applicability
						refs = append(refs, ref)
					}
					if alias.filePath != "" && alias.line > 0 && alias.code != "" {
						refs = append(refs, ai.RepositorySourceReference{
							Kind:          "requested_member",
							Symbol:        alias.table,
							FilePath:      alias.filePath,
							Line:          alias.line,
							EndLine:       alias.line,
							Code:          alias.code,
							Applicability: "ORM model table alias mapping (" + table + " -> " + alias.table + "); verify active connection, prefix and deployed schema independently",
						})
					}
					break
				}
			} else {
				for _, alias := range aliases {
					if strings.EqualFold(alias.table, table) {
						continue
					}
					for i := range refs {
						if strings.EqualFold(refs[i].Symbol, alias.table) {
							refs[i].Applicability = "resolved via ORM table alias (" + table + " -> " + alias.table + " in " + alias.filePath + "); " + refs[i].Applicability
							if alias.filePath != "" && alias.line > 0 && alias.code != "" {
								refs = append(refs, ai.RepositorySourceReference{
									Kind:          "requested_member",
									Symbol:        alias.table,
									FilePath:      alias.filePath,
									Line:          alias.line,
									EndLine:       alias.line,
									Code:          alias.code,
									Applicability: "ORM model table alias mapping (" + table + " -> " + alias.table + "); verify active connection, prefix and deployed schema independently",
								})
							}
							break
						}
					}
				}
			}
		}
		r.cache.LoadOrStore(cacheKey, refs)
	}
	return refs
}

func ddlDeclaresColumn(code, column string) bool {
	tokens, _ := lexSemanticSource(code)
	for i := 1; i+1 < len(tokens); i++ {
		if tokens[i-1].text != "(" && tokens[i-1].text != "," {
			continue
		}
		name, end := ddlQualifiedName(tokens, i)
		if strings.EqualFold(name, column) && end < len(tokens) && evidenceTableName.MatchString(tokens[end].text) {
			return true
		}
	}
	// Laravel / Phinx PHP migrations declare columns as string literals inside
	// Blueprint method calls, e.g. $table->string('content') or $table->unique(['content']).
	if strings.Contains(code, "$table->") || strings.Contains(code, "Schema::") {
		colLower := strings.ToLower(strings.TrimSpace(column))
		for _, tok := range tokens {
			if tok.kind == "literal" && strings.EqualFold(semanticUnquote(tok.text), colLower) {
				return true
			}
		}
	}
	return false
}

func ddlTableStart(tokens []semanticToken, i int) (int, bool) {
	eq := func(offset int, s string) bool {
		return i+offset < len(tokens) && tokens[i+offset].kind != "literal" && strings.EqualFold(tokens[i+offset].text, s)
	}
	if (eq(0, "create") || eq(0, "alter")) && eq(1, "table") {
		j := i + 2
		if eq(2, "if") && eq(3, "not") && eq(4, "exists") {
			j += 3
		}
		return j, eq(0, "create")
	}
	if eq(0, "create") && eq(1, "unique") && eq(2, "index") {
		_, j := ddlQualifiedName(tokens, i+3)
		if j < len(tokens) && strings.EqualFold(tokens[j].text, "on") {
			return j + 1, false
		}
	}
	return -1, false
}

func ddlQualifiedName(tokens []semanticToken, start int) (string, int) {
	var parts []string
	j := start
	for len(parts) < 2 && j < len(tokens) {
		t := tokens[j]
		name := strings.Trim(t.text, "`\"")
		if t.text == "[" && t.pair == j+2 {
			name = tokens[j+1].text
			j += 2
		}
		if !evidenceTableName.MatchString(name) || strings.Contains(name, ".") {
			return "", start
		}
		parts = append(parts, name)
		j++
		if j >= len(tokens) || tokens[j].text != "." {
			break
		}
		j++
	}
	return strings.Join(parts, "."), j
}

func camelToSnake(name string) string {
	var b strings.Builder
	runes := []rune(strings.TrimSpace(name))
	for i, r := range runes {
		if unicode.IsUpper(r) {
			if i > 0 {
				prev := runes[i-1]
				nextLower := i+1 < len(runes) && unicode.IsLower(runes[i+1])
				if unicode.IsLower(prev) || unicode.IsDigit(prev) || (unicode.IsUpper(prev) && nextLower) {
					b.WriteByte('_')
				}
			}
			b.WriteRune(unicode.ToLower(r))
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func ormPluralForms(snake string) []string {
	if snake == "" {
		return nil
	}
	forms := []string{snake}
	if strings.HasSuffix(snake, "y") && len(snake) >= 2 && !strings.ContainsRune("aeiou", rune(snake[len(snake)-2])) {
		forms = append(forms, snake[:len(snake)-1]+"ies")
	} else if strings.HasSuffix(snake, "s") || strings.HasSuffix(snake, "x") || strings.HasSuffix(snake, "z") || strings.HasSuffix(snake, "ch") || strings.HasSuffix(snake, "sh") {
		forms = append(forms, snake+"es")
	}
	forms = append(forms, snake+"s")
	return forms
}

func extractORMTableDeclsFromSource(filePath, code string) []struct {
	className string
	alias     ormTableAlias
} {
	ext := strings.ToLower(path.Ext(filePath))
	if ext != ".php" && ext != ".java" {
		return nil
	}
	if ext == ".php" && !strings.Contains(code, "$table") && !strings.Contains(code, "$name") {
		return nil
	}
	if ext == ".java" && !strings.Contains(code, "@Table") && !strings.Contains(code, "TableName") {
		return nil
	}
	lines := strings.Split(strings.ReplaceAll(code, "\r\n", "\n"), "\n")
	className := ""
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "*") || strings.HasPrefix(trimmed, "/*") || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if m := ormClassDeclPattern.FindStringSubmatch(line); len(m) == 2 {
			className = m[1]
			break
		}
	}
	var out []struct {
		className string
		alias     ormTableAlias
	}
	inBlockComment := false
	for idx, rawLine := range lines {
		trimmed := strings.TrimSpace(rawLine)
		if inBlockComment {
			if strings.Contains(trimmed, "*/") {
				inBlockComment = false
			}
			continue
		}
		if strings.HasPrefix(trimmed, "/*") {
			if !strings.Contains(trimmed, "*/") {
				inBlockComment = true
			}
			continue
		}
		if strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "*") || (ext == ".php" && strings.HasPrefix(trimmed, "#") && !strings.HasPrefix(trimmed, "#[")) {
			continue
		}
		var matchedTable string
		switch ext {
		case ".php":
			if m := ormPHPTablePropPattern.FindStringSubmatch(rawLine); len(m) == 2 {
				matchedTable = m[1]
			}
		case ".java":
			if m := ormJavaTableNamePattern.FindStringSubmatch(rawLine); len(m) == 2 {
				matchedTable = m[1]
			} else if m := ormJavaJPATablePattern.FindStringSubmatch(rawLine); len(m) == 2 {
				matchedTable = m[1]
			}
		}
		if matchedTable == "" {
			continue
		}
		table := matchedTable
		if dot := strings.LastIndexByte(table, '.'); dot >= 0 {
			table = table[dot+1:]
		}
		table = strings.TrimSpace(table)
		if table == "" || !evidenceTableName.MatchString(table) {
			continue
		}
		out = append(out, struct {
			className string
			alias     ormTableAlias
		}{
			className: className,
			alias: ormTableAlias{
				table:    table,
				filePath: filePath,
				line:     idx + 1,
				code:     strings.TrimSpace(rawLine),
			},
		})
	}
	return out
}

func (r *repositoryEvidenceResolver) ormTableAliases(ctx context.Context) map[string][]ormTableAlias {
	if cached, ok := r.cache.Load("@orm-table-aliases"); ok {
		return cached.(map[string][]ormTableAlias)
	}
	aliases := map[string][]ormTableAlias{}
	addKey := func(key string, a ormTableAlias) {
		k := strings.ToLower(strings.TrimSpace(key))
		if k == "" {
			return
		}
		for _, existing := range aliases[k] {
			if strings.EqualFold(existing.table, a.table) && existing.filePath == a.filePath {
				return
			}
		}
		aliases[k] = append(aliases[k], a)
	}
	paths := make([]string, 0, len(r.allowed))
	for p := range r.allowed {
		ext := strings.ToLower(path.Ext(p))
		if ext == ".php" || ext == ".java" {
			paths = append(paths, p)
		}
	}
	sort.Strings(paths)
	for _, p := range paths {
		if ctx.Err() != nil {
			return nil
		}
		src := r.source(p)
		if src.reason != "" || src.code == "" {
			continue
		}
		for _, decl := range extractORMTableDeclsFromSource(p, src.code) {
			a := decl.alias
			lowerTable := strings.ToLower(a.table)
			addKey(lowerTable, a)
			if noUnder := strings.ReplaceAll(lowerTable, "_", ""); len(noUnder) >= 4 {
				addKey(noUnder, a)
			}
			if idx := strings.IndexByte(lowerTable, '_'); idx > 0 && idx <= 11 {
				short := lowerTable[idx+1:]
				addKey(short, a)
				if noUnder := strings.ReplaceAll(short, "_", ""); len(noUnder) >= 4 {
					addKey(noUnder, a)
				}
			}
			if decl.className != "" {
				snake := camelToSnake(decl.className)
				for _, form := range ormPluralForms(snake) {
					addKey(form, a)
					if noUnder := strings.ReplaceAll(form, "_", ""); len(noUnder) >= 4 {
						addKey(noUnder, a)
					}
				}
				addKey(decl.className, a)
			}
		}
	}
	if ctx.Err() == nil {
		r.cache.LoadOrStore("@orm-table-aliases", aliases)
	}
	return aliases
}

func (r *repositoryEvidenceResolver) resolveORMTableAliases(ctx context.Context, requested, modelPath string) []ormTableAlias {
	req := strings.ToLower(strings.TrimSpace(requested))
	if req == "" {
		return nil
	}
	var out []ormTableAlias
	seen := map[string]bool{}
	appendAlias := func(a ormTableAlias) {
		key := strings.ToLower(a.table)
		if key == "" || seen[key] || len(out) >= 6 {
			return
		}
		seen[key] = true
		out = append(out, a)
	}
	if modelPath != "" {
		if _, ok := r.allowed[modelPath]; ok {
			if src := r.source(modelPath); src.reason == "" {
				for _, decl := range extractORMTableDeclsFromSource(modelPath, src.code) {
					appendAlias(decl.alias)
				}
			}
		}
	}
	index := r.ormTableAliases(ctx)
	keys := []string{req}
	if noUnder := strings.ReplaceAll(req, "_", ""); len(noUnder) >= 4 && noUnder != req {
		keys = append(keys, noUnder)
	}
	if strings.HasSuffix(req, "s") && len(req) > 3 {
		keys = append(keys, strings.TrimSuffix(req, "s"))
	}
	for _, key := range keys {
		for _, a := range index[key] {
			appendAlias(a)
		}
	}
	return out
}

func normalizeProseDDLTableCandidate(raw string) (string, bool) {
	s := strings.Trim(strings.TrimSpace(raw), "`\"'[].,;:")
	if s == "" {
		return "", false
	}
	if strings.Contains(s, ".") {
		rawParts := strings.Split(s, ".")
		parts := make([]string, 0, len(rawParts))
		for _, part := range rawParts {
			p := strings.Trim(strings.TrimSpace(part), "`\"'[]")
			if p == "" {
				return "", false
			}
			parts = append(parts, p)
		}
		switch len(parts) {
		case 2:
			if ddlIsSQLSchemaPrefix(parts[0]) {
				s = parts[1]
			} else if ddlKnownFileExtSuffixes[strings.ToLower(parts[1])] {
				return "", false
			} else {
				s = parts[0]
			}
		case 3:
			if ddlIsSQLSchemaPrefix(parts[0]) {
				s = parts[1]
			} else {
				return "", false
			}
		default:
			return "", false
		}
	}
	if strings.ToLower(s) != s {
		if strings.ToUpper(s) == s && strings.Contains(s, "_") {
			s = strings.ToLower(s)
		} else {
			return "", false
		}
	}
	if !proseDDLStrictIdent.MatchString(s) || proseDDLStopwords[s] {
		return "", false
	}
	return s, true
}

// sanitizeDatabaseConstraintTables extracts valid table identifier(s) from a
// natural-language prose database_constraint/search_schema symbol (e.g.
// "contact_group table unique constraint on (contact_id, group_id)").
func sanitizeDatabaseConstraintTables(raw string) []string {
	cleaned := strings.TrimSpace(raw)
	if cleaned == "" {
		return nil
	}
	cleaned = strings.TrimSpace(strings.TrimPrefix(cleaned, "database_constraint:"))
	if t, ok := ddlTableSymbol(cleaned); ok {
		return []string{t}
	}
	cleaned = proseDDLParenPattern.ReplaceAllString(cleaned, " ")
	cleaned = proseDDLPathPattern.ReplaceAllString(cleaned, " ")
	cleaned = strings.TrimSpace(cleaned)
	if cleaned == "" {
		return nil
	}
	var tables []string
	seen := map[string]bool{}
	add := func(cand string) {
		if len(tables) >= 4 {
			return
		}
		if t, ok := normalizeProseDDLTableCandidate(cand); ok && !seen[t] {
			seen[t] = true
			tables = append(tables, t)
		}
	}
	if m := proseDDLLeadingIdentPattern.FindStringSubmatch(cleaned); len(m) == 2 {
		add(m[1])
	}
	for _, m := range proseDDLChineseTablePattern.FindAllStringSubmatch(cleaned, -1) {
		add(m[1])
	}
	for _, m := range proseDDLKeywordTablePattern.FindAllStringSubmatch(cleaned, -1) {
		add(m[1])
	}
	for _, m := range proseDDLQuotedIdentPattern.FindAllStringSubmatch(cleaned, -1) {
		add(m[1])
	}
	if len(tables) == 0 {
		var nonID, withID []string
		for _, m := range proseDDLSnakeIdentPattern.FindAllStringSubmatch(cleaned, -1) {
			t, ok := normalizeProseDDLTableCandidate(m[1])
			if !ok {
				continue
			}
			if strings.HasSuffix(t, "_id") {
				withID = append(withID, t)
			} else {
				nonID = append(nonID, t)
			}
		}
		pool := nonID
		if len(pool) == 0 {
			pool = withID
		}
		for _, t := range pool {
			add(t)
		}
	}
	return tables
}
