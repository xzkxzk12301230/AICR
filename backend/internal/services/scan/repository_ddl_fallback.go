package scan

import (
	"context"
	"io/fs"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/aicr/platform/internal/services/ai"
)

// Table DDL frequently lives outside the selected source set: a full SQL dump
// (CRMEB crmeb.sql), install/*.sql, or framework migrations
// (database/migrations, ThinkPHP/phinx migrations). A database_constraint or
// search_schema miss on a real table name used to end as
// local_lookup_unresolved / inventory_not_found and was counted as "no new
// local source". This fallback searches those files in the repository for the
// table's CREATE/ALTER TABLE, CREATE UNIQUE INDEX, Schema::create/table, or
// phinx table() statements and returns only bounded statement windows, never
// the whole dump. When nothing is found the caller reports
// external_evidence_required:database_constraint:<t>.

const (
	ddlFallbackMaxFiles      = 4000
	ddlFallbackMaxRefs       = 4
	ddlFallbackWindowBytes   = 128 << 10
	ddlFallbackMaxStatement  = 400 // lines
	externalDDLEvidenceCode  = "external_evidence_required:database_constraint:"
	ddlOutsideSelectionNotes = "repository DDL outside the scan selection (SQL dump/migration); "
)

var ddlFallbackStart = regexp.MustCompile(
	"(?i)" +
		"\\bcreate\\s+table\\s+(?:if\\s+not\\s+exists\\s+)?(?:[`\"\\[]?[A-Za-z_][A-Za-z0-9_]*[`\"\\]]?\\s*\\.\\s*)?[`\"\\[]?([A-Za-z_][A-Za-z0-9_]*)[`\"\\]]?\\s*\\(" +
		"|\\balter\\s+table\\s+(?:if\\s+exists\\s+)?(?:only\\s+)?(?:[`\"\\[]?[A-Za-z_][A-Za-z0-9_]*[`\"\\]]?\\s*\\.\\s*)?[`\"\\[]?[A-Za-z_][A-Za-z0-9_]*[`\"\\]]?\\s+rename\\s+(?:to|as)\\s+(?:[`\"\\[]?[A-Za-z_][A-Za-z0-9_]*[`\"\\]]?\\s*\\.\\s*)?[`\"\\[]?([A-Za-z_][A-Za-z0-9_]*)[`\"\\]]?(?:\\s|;|,|$)" +
		"|\\balter\\s+table\\s+(?:if\\s+exists\\s+)?(?:only\\s+)?(?:[`\"\\[]?[A-Za-z_][A-Za-z0-9_]*[`\"\\]]?\\s*\\.\\s*)?[`\"\\[]?([A-Za-z_][A-Za-z0-9_]*)[`\"\\]]?\\s+" +
		"|\\bcreate\\s+unique\\s+index\\s+(?:if\\s+not\\s+exists\\s+)?(?:[`\"\\[]?[A-Za-z_][A-Za-z0-9_]*[`\"\\]]?\\s*\\.\\s*)?[`\"\\[]?[A-Za-z_][A-Za-z0-9_]*[`\"\\]]?\\s+on\\s+(?:[`\"\\[]?[A-Za-z_][A-Za-z0-9_]*[`\"\\]]?\\s*\\.\\s*)?[`\"\\[]?([A-Za-z_][A-Za-z0-9_]*)[`\"\\]]?\\s*\\(" +
		"|\\brename\\s+table\\s+(?:[`\"\\[]?[A-Za-z_][A-Za-z0-9_]*[`\"\\]]?\\s*\\.\\s*)?[`\"\\[]?[A-Za-z_][A-Za-z0-9_]*[`\"\\]]?\\s+to\\s+(?:[`\"\\[]?[A-Za-z_][A-Za-z0-9_]*[`\"\\]]?\\s*\\.\\s*)?[`\"\\[]?([A-Za-z_][A-Za-z0-9_]*)[`\"\\]]?(?:\\s|;|,|$)" +
		"|\\bSchema\\s*::\\s*(?:connection\\s*\\([^)]*\\)\\s*->\\s*)?(?:create|table)\\s*\\(\\s*['\"]([A-Za-z_][A-Za-z0-9_]*)['\"]" +
		"|\\bSchema\\s*::\\s*(?:connection\\s*\\([^)]*\\)\\s*->\\s*)?rename\\s*\\(\\s*['\"][A-Za-z_][A-Za-z0-9_]*['\"]\\s*,\\s*['\"]([A-Za-z_][A-Za-z0-9_]*)['\"]" +
		"|\\$this\\s*->\\s*table\\s*\\(\\s*['\"]([A-Za-z_][A-Za-z0-9_]*)['\"]",
)

var ddlRenameSourcePattern = regexp.MustCompile(
	"(?i)" +
		"\\bSchema\\s*::\\s*(?:connection\\s*\\([^)]*\\)\\s*->\\s*)?rename\\s*\\(\\s*['\"]([A-Za-z_][A-Za-z0-9_]*)['\"]" +
		"|\\brename\\s+table\\s+(?:[`\"\\[]?[A-Za-z_][A-Za-z0-9_]*[`\"\\]]?\\s*\\.\\s*)?[`\"\\[]?([A-Za-z_][A-Za-z0-9_]*)[`\"\\]]?\\s+to\\b" +
		"|\\balter\\s+table\\s+(?:if\\s+exists\\s+)?(?:only\\s+)?(?:[`\"\\[]?[A-Za-z_][A-Za-z0-9_]*[`\"\\]]?\\s*\\.\\s*)?[`\"\\[]?([A-Za-z_][A-Za-z0-9_]*)[`\"\\]]?\\s+rename\\s+(?:to|as)\\b",
)

// maskDDLCommentsAndLiterals replaces SQL/PHP comments with spaces while
// preserving byte offsets and newlines, and records byte positions inside
// quoted string literals so statements embedded in INSERT values or comments
// are not mistaken for table DDL.
func maskDDLCommentsAndLiterals(code string) (string, []bool) {
	n := len(code)
	out := []byte(code)
	inLit := make([]bool, n)
	for i := 0; i < n; {
		c := code[i]
		if c == '\'' || c == '"' {
			quote := c
			inLit[i] = true
			i++
			for i < n {
				inLit[i] = true
				if code[i] == '\\' && i+1 < n {
					i++
					inLit[i] = true
					i++
					continue
				}
				if code[i] == quote {
					if i+1 < n && code[i+1] == quote {
						i++
						inLit[i] = true
						i++
						continue
					}
					i++
					break
				}
				i++
			}
			continue
		}
		if c == '`' {
			i++
			for i < n && code[i] != '`' {
				i++
			}
			if i < n {
				i++
			}
			continue
		}
		if c == '/' && i+1 < n && code[i+1] == '*' {
			out[i], out[i+1] = ' ', ' '
			i += 2
			for i < n {
				if code[i] == '*' && i+1 < n && code[i+1] == '/' {
					out[i], out[i+1] = ' ', ' '
					i += 2
					break
				}
				if out[i] != '\n' && out[i] != '\r' {
					out[i] = ' '
				}
				i++
			}
			continue
		}
		if c == '/' && i+1 < n && code[i+1] == '/' {
			for i < n && code[i] != '\n' && code[i] != '\r' {
				out[i] = ' '
				i++
			}
			continue
		}
		if c == '-' && i+1 < n && code[i+1] == '-' && (i == 0 || code[i-1] == '\n' || code[i-1] == '\r' || code[i-1] == ' ' || code[i-1] == '\t' || i+2 >= n || code[i+2] == ' ' || code[i+2] == '\t' || code[i+2] == '\n' || code[i+2] == '\r') {
			for i < n && code[i] != '\n' && code[i] != '\r' {
				out[i] = ' '
				i++
			}
			continue
		}
		if c == '#' && (i+1 >= n || code[i+1] != '[') {
			for i < n && code[i] != '\n' && code[i] != '\r' {
				out[i] = ' '
				i++
			}
			continue
		}
		i++
	}
	return string(out), inLit
}

func ddlMatchedTableName(code string, loc []int) string {
	for g := 1; 2*g+1 < len(loc); g++ {
		if loc[2*g] >= 0 {
			return code[loc[2*g]:loc[2*g+1]]
		}
	}
	return ""
}

// ddlCodeMatchesTable reports whether code contains a non-comment, non-literal
// table DDL statement (CREATE/ALTER TABLE, CREATE UNIQUE INDEX, Schema::create,
// Schema::table, or migration table()) targeting the requested table.
func ddlCodeMatchesTable(code, table string) bool {
	if strings.TrimSpace(code) == "" || strings.TrimSpace(table) == "" {
		return false
	}
	masked, inLit := maskDDLCommentsAndLiterals(code)
	for _, loc := range ddlFallbackStart.FindAllStringSubmatchIndex(masked, -1) {
		if loc[0] < len(inLit) && inLit[loc[0]] {
			continue
		}
		name := ddlMatchedTableName(masked, loc)
		if _, match := ddlTableNameMatch(name, table); match {
			return true
		}
	}
	return false
}

// phpMigrationDownRanges locates rollback down() method byte spans in PHP
// migrations that also declare up(), so rollback Schema::table drops do not
// displace forward schema-altering migrations within ddlFallbackMaxRefs.
func phpMigrationDownRanges(code string) [][2]int {
	lower := strings.ToLower(code)
	if !strings.Contains(lower, "function down") || !strings.Contains(lower, "function up") {
		return nil
	}
	tokens, _ := lexSemanticSource(code)
	hasUp := false
	var ranges [][2]int
	for i := 0; i+2 < len(tokens); i++ {
		if tokens[i].text != "function" || tokens[i+2].text != "(" || tokens[i+2].pair < i+2 {
			continue
		}
		if strings.EqualFold(tokens[i+1].text, "up") {
			hasUp = true
			continue
		}
		if !strings.EqualFold(tokens[i+1].text, "down") {
			continue
		}
		j := tokens[i+2].pair + 1
		for j < len(tokens) && tokens[j].text != "{" && tokens[j].text != ";" {
			j++
		}
		if j < len(tokens) && tokens[j].text == "{" && tokens[j].pair > j {
			ranges = append(ranges, [2]int{tokens[j].start, tokens[tokens[j].pair].end})
			i = tokens[j].pair
		}
	}
	if !hasUp {
		return nil
	}
	return ranges
}

func offsetInRanges(offset int, ranges [][2]int) bool {
	for _, r := range ranges {
		if offset >= r[0] && offset <= r[1] {
			return true
		}
	}
	return false
}

// Generic placeholder prefixes used in distributable dumps/migrations.
var ddlPlaceholderPrefixes = []string{"__prefix__", "prefix_", "{prefix}"}

// ddlTableNameMatch reports whether a declared table name denotes the
// requested table, allowing a short table prefix on either side
// (eb_store_order vs store_order) or a placeholder prefix in the DDL.
func ddlTableNameMatch(declared, requested string) (exact, ok bool) {
	d, t := strings.ToLower(strings.Trim(declared, "`\"[]")), strings.ToLower(strings.Trim(requested, "`\"[]"))
	if d == "" || t == "" {
		return false, false
	}
	if d == t {
		return true, true
	}
	shortPrefix := func(long, short string) bool {
		if !strings.HasSuffix(long, short) {
			return false
		}
		// One short prefix segment only: eb_, tp_, prefix_. "eb_store_" is
		// a different table family, not a prefix.
		prefix := long[:len(long)-len(short)]
		return len(prefix) >= 2 && len(prefix) <= 12 && strings.HasSuffix(prefix, "_") && strings.Count(prefix, "_") == 1
	}
	if shortPrefix(d, t) || shortPrefix(t, d) {
		return false, true
	}
	for _, placeholder := range ddlPlaceholderPrefixes {
		if rest, found := strings.CutPrefix(d, placeholder); found && rest != "" {
			if rest == t || shortPrefix(t, rest) {
				return false, true
			}
		}
	}
	// Underscore-normalized match (e.g. addressbook_subscriptions vs
	// address_book_subscriptions): exact matches above still take precedence.
	dNoUnder := strings.ReplaceAll(d, "_", "")
	tNoUnder := strings.ReplaceAll(t, "_", "")
	if len(dNoUnder) >= 4 && dNoUnder == tNoUnder {
		return false, true
	}
	return false, false
}

func ddlMigrationPath(p string) bool {
	lower := "/" + strings.ToLower(normalizeRelativePath(p))
	return strings.Contains(lower, "/migrations/") || strings.Contains(lower, "/migration/") || strings.Contains(lower, "/database/migrations")
}

func ddlCandidateFile(p string) bool {
	ext := strings.ToLower(path.Ext(p))
	return ext == ".sql" || ddlMigrationPath(p) && (ext == ".php" || ext == ".sql")
}

// repositoryDDLFiles lists every SQL/migration file under the repository root,
// selected or not, bounded and without following symlinks.
func (r *repositoryEvidenceResolver) repositoryDDLFiles(ctx context.Context) []string {
	if cached, ok := r.cache.Load("@ddl-files"); ok {
		return cached.([]string)
	}
	seen := map[string]bool{}
	var files []string
	for p := range r.allowed {
		if ddlCandidateFile(p) {
			seen[p] = true
			files = append(files, p)
		}
	}
	if r.root != "" {
		root := filepath.Clean(r.root)
		_ = filepath.WalkDir(root, func(abs string, d fs.DirEntry, err error) error {
			if err != nil || ctx.Err() != nil {
				return nil
			}
			if d.IsDir() {
				switch strings.ToLower(d.Name()) {
				case ".git", "node_modules", "vendor", ".idea", ".svn", "bower_components":
					if abs != root {
						return filepath.SkipDir
					}
				}
				return nil
			}
			if d.Type()&fs.ModeSymlink != 0 || !d.Type().IsRegular() {
				return nil
			}
			rel, relErr := filepath.Rel(root, abs)
			if relErr != nil {
				return nil
			}
			p := normalizeRelativePath(filepath.ToSlash(rel))
			if seen[p] || !ddlCandidateFile(p) {
				return nil
			}
			if len(files) >= ddlFallbackMaxFiles {
				return filepath.SkipAll
			}
			seen[p] = true
			files = append(files, p)
			return nil
		})
	}
	sort.Strings(files)
	if ctx.Err() == nil {
		r.cache.LoadOrStore("@ddl-files", files)
	}
	return files
}

// ddlSource reads a selected file through the resolver, or an unselected
// repository file with the same auditable-source safety checks.
func (r *repositoryEvidenceResolver) ddlSource(p string) (string, bool, bool) {
	if _, selected := r.allowed[p]; selected {
		s := r.source(p)
		return s.code, true, s.reason == ""
	}
	if r.root == "" || strings.Contains(p, "..") {
		return "", false, false
	}
	root, err := filepath.EvalSymlinks(filepath.Clean(r.root))
	if err != nil {
		return "", false, false
	}
	abs := filepath.Join(root, filepath.FromSlash(p))
	rel, err := filepath.Rel(root, abs)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", false, false
	}
	code, reason := readAuditableSource(abs)
	return string(code), false, reason == ""
}

// ddlStatementEnd returns the byte offset just past the statement beginning
// at start: the first top-level ';' (balanced brackets skipped), bounded.
func ddlStatementEnd(code string, start int) (int, bool) {
	window := code[start:min(len(code), start+ddlFallbackWindowBytes)]
	masked := []byte(window)
	// Mask SQL "--" and "#" line comments so quotes inside them cannot unbalance
	// the lexer; preserve offsets.
	for i := 0; i < len(masked); i++ {
		if (masked[i] == '-' && i+1 < len(masked) && masked[i+1] == '-' && (i == 0 || masked[i-1] == '\n' || masked[i-1] == ' ' || masked[i-1] == '\t')) ||
			(masked[i] == '#' && (i == 0 || masked[i-1] == '\n')) {
			for ; i < len(masked) && masked[i] != '\n'; i++ {
				masked[i] = ' '
			}
		}
	}
	tokens, _ := lexSemanticSource(string(masked))
	for i := 0; i < len(tokens); i++ {
		if tokens[i].text == ";" {
			return start + tokens[i].end, true
		}
		if tokens[i].pair > i {
			i = tokens[i].pair
		}
	}
	return 0, false
}

type ddlFallbackCandidate struct {
	ref           ai.RepositorySourceReference
	isCreate      bool
	isRename      bool
	hasConstraint bool
	renameFrom    string
}

func selectDDLFallbackRefs(candidates []ddlFallbackCandidate, limit int) []ai.RepositorySourceReference {
	if len(candidates) == 0 || limit <= 0 {
		return nil
	}
	if len(candidates) <= limit {
		refs := make([]ai.RepositorySourceReference, len(candidates))
		for i, c := range candidates {
			refs[i] = c.ref
		}
		return refs
	}
	chosen := make([]bool, len(candidates))
	count := 0
	pick := func(pred func(ddlFallbackCandidate) bool) {
		for i, c := range candidates {
			if count >= limit {
				break
			}
			if !chosen[i] && pred(c) {
				chosen[i] = true
				count++
			}
		}
	}
	pick(func(c ddlFallbackCandidate) bool { return c.isCreate })
	pick(func(c ddlFallbackCandidate) bool { return c.isRename })
	pick(func(c ddlFallbackCandidate) bool { return c.hasConstraint })
	pick(func(c ddlFallbackCandidate) bool { return true })
	refs := make([]ai.RepositorySourceReference, 0, count)
	for i, c := range candidates {
		if chosen[i] {
			refs = append(refs, c.ref)
		}
	}
	return refs
}

func ddlRenameSourceTable(head string) string {
	loc := ddlRenameSourcePattern.FindStringSubmatchIndex(head)
	if loc == nil {
		return ""
	}
	return ddlMatchedTableName(head, loc)
}

// ddlFallbackEvidence searches repository SQL/migration files for the table's
// definition and follow-up alter/index/rename statements. Exact table names win over
// prefixed matches, bounded by ddlFallbackMaxRefs and ddlFallbackMaxStatement.
func (r *repositoryEvidenceResolver) ddlFallbackEvidence(ctx context.Context, f ai.FindingInput, table string) []ai.RepositorySourceReference {
	return r.ddlFallbackEvidenceWithDepth(ctx, f, table, 0)
}

func (r *repositoryEvidenceResolver) ddlFallbackEvidenceWithDepth(ctx context.Context, f ai.FindingInput, table string, depth int) []ai.RepositorySourceReference {
	if !evidenceTableName.MatchString(table) || strings.Contains(table, ".") {
		return nil
	}
	cacheKey := "@ddl-fallback:" + strings.ToLower(table)
	if depth > 0 {
		cacheKey = "@ddl-fallback-d1:" + strings.ToLower(table)
	}
	if cached, ok := r.cache.Load(cacheKey); ok {
		return cached.([]ai.RepositorySourceReference)
	}
	files := r.repositoryDDLFiles(ctx)
	// Prefer the anchor's own top-level module in a multi-project repository.
	anchor := normalizeRelativePath(f.FilePath)
	module := ""
	if i := strings.IndexByte(anchor, '/'); i >= 0 {
		module = anchor[:i+1]
	}
	sort.SliceStable(files, func(i, j int) bool {
		return module != "" && strings.HasPrefix(files[i], module) && !strings.HasPrefix(files[j], module)
	})
	needle := strings.ToLower(table)
	stripped := needle
	if i := strings.IndexByte(needle, '_'); i > 0 && i <= 11 {
		stripped = needle[i+1:] // eb_store_order may be declared as store_order
	}
	noUnder := strings.ReplaceAll(needle, "_", "")
	const maxExactPool = ddlFallbackMaxRefs * 8
	const maxPrefixedPool = ddlFallbackMaxRefs * 4
	var exact, prefixed []ddlFallbackCandidate
	for _, p := range files {
		if ctx.Err() != nil || len(exact) >= maxExactPool {
			break
		}
		code, selected, ok := r.ddlSource(p)
		if !ok {
			continue
		}
		lower := strings.ToLower(code)
		if !strings.Contains(lower, needle) && !strings.Contains(lower, stripped) &&
			(len(noUnder) < 4 || !strings.Contains(strings.ReplaceAll(lower, "_", ""), noUnder)) {
			continue
		}
		masked, inLit := maskDDLCommentsAndLiterals(code)
		var downRanges [][2]int
		if strings.HasSuffix(strings.ToLower(p), ".php") {
			downRanges = phpMigrationDownRanges(code)
		}
		for _, loc := range ddlFallbackStart.FindAllStringSubmatchIndex(masked, -1) {
			if loc[0] < len(inLit) && inLit[loc[0]] {
				continue
			}
			if len(downRanges) > 0 && offsetInRanges(loc[0], downRanges) {
				continue
			}
			name := ddlMatchedTableName(code, loc)
			isExact, match := ddlTableNameMatch(name, table)
			if !match {
				continue
			}
			end, closed := ddlStatementEnd(code, loc[0])
			if !closed {
				continue
			}
			startLine := strings.Count(code[:loc[0]], "\n") + 1
			statement := code[loc[0]:end]
			truncated := false
			if lines := strings.Split(statement, "\n"); len(lines) > ddlFallbackMaxStatement {
				statement, truncated = strings.Join(lines[:ddlFallbackMaxStatement], "\n"), true
			}
			applicability := "exact table definition/alter statement only (CREATE/ALTER TABLE / CREATE UNIQUE INDEX / RENAME TABLE / Schema::create / Schema::table / Schema::rename / migration table()); verify dialect, migration order, active schema, table prefix and ORM mapping independently; not a live database guarantee"
			if !selected {
				applicability = ddlOutsideSelectionNotes + applicability
			}
			if !isExact {
				applicability = "table prefix differs from the requested name (" + name + " vs " + table + "); confirm the configured prefix; " + applicability
			}
			headLower := strings.ToLower(code[loc[0]:loc[1]])
			stmtLower := strings.ToLower(statement)
			isCreate := strings.HasPrefix(headLower, "create table") || strings.Contains(headLower, "::create") || strings.Contains(headLower, "->create")
			renameFrom := ddlRenameSourceTable(masked[loc[0]:loc[1]])
			isRename := renameFrom != ""
			hasConstraint := strings.Contains(stmtLower, "unique") || strings.Contains(stmtLower, "primary") || strings.Contains(stmtLower, "foreign") || strings.Contains(stmtLower, "constraint") || strings.Contains(stmtLower, "index") || strings.Contains(stmtLower, "check")
			cand := ddlFallbackCandidate{
				ref:           ai.RepositorySourceReference{Kind: "database_table_definition", Symbol: name, FilePath: p, Line: startLine, EndLine: startLine + strings.Count(statement, "\n"), Code: strings.Clone(statement), Truncated: truncated, Applicability: applicability},
				isCreate:      isCreate,
				isRename:      isRename,
				hasConstraint: hasConstraint,
				renameFrom:    renameFrom,
			}
			if isExact {
				if len(exact) < maxExactPool {
					exact = append(exact, cand)
				}
			} else if len(prefixed) < maxPrefixedPool {
				prefixed = append(prefixed, cand)
			}
		}
	}
	pool := exact
	if len(pool) == 0 {
		pool = prefixed
	}
	if depth == 0 && len(pool) > 0 && ctx.Err() == nil {
		seenOldTables := map[string]bool{strings.ToLower(table): true}
		var renameSources []string
		for _, c := range pool {
			if c.renameFrom == "" {
				continue
			}
			key := strings.ToLower(c.renameFrom)
			if !seenOldTables[key] {
				seenOldTables[key] = true
				renameSources = append(renameSources, c.renameFrom)
			}
		}
		if len(renameSources) > 0 {
			type refKey struct {
				path          string
				line, endLine int
			}
			seenRefs := map[refKey]bool{}
			for _, c := range pool {
				seenRefs[refKey{c.ref.FilePath, c.ref.Line, c.ref.EndLine}] = true
			}
			for _, oldTable := range renameSources {
				if ctx.Err() != nil {
					break
				}
				for _, oldRef := range r.ddlFallbackEvidenceWithDepth(ctx, f, oldTable, depth+1) {
					rk := refKey{oldRef.FilePath, oldRef.Line, oldRef.EndLine}
					if seenRefs[rk] {
						continue
					}
					seenRefs[rk] = true
					oldRef.Applicability = "resolved via table rename (" + oldTable + " -> " + table + "); " + oldRef.Applicability
					oldLower := strings.ToLower(oldRef.Code)
					trimmedLower := strings.TrimSpace(oldLower)
					pool = append(pool, ddlFallbackCandidate{
						ref:           oldRef,
						isCreate:      strings.HasPrefix(trimmedLower, "create table") || strings.Contains(oldLower, "::create") || strings.Contains(oldLower, "->create"),
						hasConstraint: strings.Contains(oldLower, "unique") || strings.Contains(oldLower, "primary") || strings.Contains(oldLower, "foreign") || strings.Contains(oldLower, "constraint") || strings.Contains(oldLower, "index") || strings.Contains(oldLower, "check"),
					})
				}
			}
		}
	}
	refs := selectDDLFallbackRefs(pool, ddlFallbackMaxRefs)
	if ctx.Err() == nil {
		r.cache.LoadOrStore(cacheKey, refs)
	}
	return refs
}

// externalDDLMissing is the missing code for a table whose definition is in
// no repository SQL/migration file: it requires deployment/database evidence.
func externalDDLMissing(table string) string { return externalDDLEvidenceCode + table }

var ddlKnownSQLSchemaPrefixes = map[string]bool{
	"public":             true,
	"dbo":                true,
	"main":               true,
	"information_schema": true,
	"pg_catalog":         true,
	"mysql":              true,
	"sys":                true,
}

var ddlKnownFileExtSuffixes = map[string]bool{
	"php": true, "java": true, "sql": true, "js": true, "ts": true,
	"jsx": true, "tsx": true, "vue": true, "xml": true, "json": true,
	"yml": true, "yaml": true, "go": true, "py": true, "rb": true,
	"cs": true, "kt": true,
}

func ddlIsSQLSchemaPrefix(s string) bool {
	return ddlKnownSQLSchemaPrefixes[strings.ToLower(strings.TrimSpace(s))]
}

// ddlTableSymbol reports whether a database_constraint/search_schema symbol is
// a table name (snake/lower case identifier, optionally schema-qualified or
// table.column qualified). For table.column, returns the table name (left side)
// unless the left identifier is a known SQL schema prefix.
func ddlTableSymbol(symbol string) (string, bool) {
	symbol = strings.Trim(strings.TrimSpace(symbol), "`\"'[]")
	if !evidenceTableName.MatchString(symbol) || strings.ToLower(symbol) != symbol {
		return "", false
	}
	parts := strings.Split(symbol, ".")
	if len(parts) == 2 {
		if ddlIsSQLSchemaPrefix(parts[0]) {
			return parts[1], true
		}
		if ddlKnownFileExtSuffixes[parts[1]] {
			return "", false
		}
		return parts[0], true
	}
	return parts[0], true
}
