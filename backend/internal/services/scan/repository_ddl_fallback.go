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
// table's CREATE TABLE / Schema::create / phinx table() statement and returns
// only that bounded statement window, never the whole dump. When nothing is
// found the caller reports external_evidence_required:database_constraint:<t>.

const (
	ddlFallbackMaxFiles      = 4000
	ddlFallbackMaxRefs       = 4
	ddlFallbackWindowBytes   = 128 << 10
	ddlFallbackMaxStatement  = 400 // lines
	externalDDLEvidenceCode  = "external_evidence_required:database_constraint:"
	ddlOutsideSelectionNotes = "repository DDL outside the scan selection (SQL dump/migration); "
)

var ddlFallbackStart = regexp.MustCompile("(?i)\\bcreate\\s+table\\s+(?:if\\s+not\\s+exists\\s+)?(?:[`\"\\[]?[A-Za-z_][A-Za-z0-9_]*[`\"\\]]?\\s*\\.\\s*)?[`\"\\[]?([A-Za-z_][A-Za-z0-9_]*)[`\"\\]]?\\s*\\(|\\bSchema\\s*::\\s*create\\s*\\(\\s*['\"]([A-Za-z_][A-Za-z0-9_]*)['\"]|\\$this\\s*->\\s*table\\s*\\(\\s*['\"]([A-Za-z_][A-Za-z0-9_]*)['\"]")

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

// ddlFallbackEvidence searches repository SQL/migration files for the table's
// definition statement. Exact table names win over prefixed matches.
func (r *repositoryEvidenceResolver) ddlFallbackEvidence(ctx context.Context, f ai.FindingInput, table string) []ai.RepositorySourceReference {
	if !evidenceTableName.MatchString(table) || strings.Contains(table, ".") {
		return nil
	}
	cacheKey := "@ddl-fallback:" + strings.ToLower(table)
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
	var exact, prefixed []ai.RepositorySourceReference
	for _, p := range files {
		if ctx.Err() != nil || len(exact) >= ddlFallbackMaxRefs {
			break
		}
		code, selected, ok := r.ddlSource(p)
		if !ok {
			continue
		}
		lower := strings.ToLower(code)
		if !strings.Contains(lower, needle) && !strings.Contains(lower, stripped) {
			continue
		}
		for _, loc := range ddlFallbackStart.FindAllStringSubmatchIndex(code, -1) {
			name := ""
			for g := 1; g <= 3; g++ {
				if loc[2*g] >= 0 {
					name = code[loc[2*g]:loc[2*g+1]]
				}
			}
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
			applicability := "exact table definition statement only (CREATE TABLE / Schema::create / migration table()); verify dialect, migration order, active schema, table prefix and ORM mapping independently; not a live database guarantee"
			if !selected {
				applicability = ddlOutsideSelectionNotes + applicability
			}
			if !isExact {
				applicability = "table prefix differs from the requested name (" + name + " vs " + table + "); confirm the configured prefix; " + applicability
			}
			ref := ai.RepositorySourceReference{Kind: "database_table_definition", Symbol: name, FilePath: p, Line: startLine, EndLine: startLine + strings.Count(statement, "\n"), Code: strings.Clone(statement), Truncated: truncated, Applicability: applicability}
			if isExact {
				exact = append(exact, ref)
			} else if len(prefixed) < ddlFallbackMaxRefs {
				prefixed = append(prefixed, ref)
			}
		}
	}
	refs := exact
	if len(refs) == 0 {
		refs = prefixed
	}
	if len(refs) > ddlFallbackMaxRefs {
		refs = refs[:ddlFallbackMaxRefs]
	}
	if ctx.Err() == nil {
		r.cache.LoadOrStore(cacheKey, refs)
	}
	return refs
}

// externalDDLMissing is the missing code for a table whose definition is in
// no repository SQL/migration file: it requires deployment/database evidence.
func externalDDLMissing(table string) string { return externalDDLEvidenceCode + table }

// ddlTableSymbol reports whether a database_constraint/search_schema symbol is
// a table name (snake/lower case identifier, optionally schema-qualified).
func ddlTableSymbol(symbol string) (string, bool) {
	symbol = strings.Trim(strings.TrimSpace(symbol), "`\"")
	if !evidenceTableName.MatchString(symbol) || strings.ToLower(symbol) != symbol {
		return "", false
	}
	parts := strings.Split(symbol, ".")
	return parts[len(parts)-1], true
}
