package scan

import (
	"context"
	"encoding/xml"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/aicr/platform/internal/services/ai"
)

var evidenceTableName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)?$`)
var mapperTableReference = regexp.MustCompile("(?i)\\b(?:from|join|update|into)\\s+[`\"\\[]?([a-z_][a-z0-9_]*)")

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
	if q.Kind != "database_constraint" {
		return nil
	}
	if q.Symbol == "" {
		var refs []ai.RepositorySourceReference
		for _, table := range r.candidateTableNames(f) {
			refs = append(refs, r.tableConstraintEvidence(ctx, f, ai.EvidenceRequest{Kind: q.Kind, Symbol: table, FilePath: q.FilePath})...)
		}
		return refs
	}
	if !evidenceTableName.MatchString(q.Symbol) {
		return nil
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
		// in the unqualified table, never by guessing from a dotted name.
		if len(refs) == 0 && len(parts) == 2 {
			columnRequest := q
			columnRequest.Symbol = parts[0]
			for _, ref := range r.tableConstraintEvidence(ctx, f, columnRequest) {
				if ddlDeclaresColumn(ref.Code, parts[1]) {
					refs = append(refs, ref)
				}
			}
		}
		// The selected set holds no definition: search repository SQL dumps
		// and migrations (selected or not) for this table's statement only.
		if len(refs) == 0 && len(parts) == 1 {
			refs = r.ddlFallbackEvidence(ctx, f, table)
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
