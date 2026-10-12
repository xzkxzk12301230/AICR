package scan

import (
	"path/filepath"
	"regexp"
	"strings"
)

type sinkSemanticDecision struct {
	Candidate bool
	Reason    string
	Call      string
}

var phpFunctionDeclarationPrefix = regexp.MustCompile(`(?i)\bfunction\s*&?\s*$`)
var typedSQLDeclarationPrefix = regexp.MustCompile(`^\s*(?:(?:public|private|protected|static|final|abstract|synchronized|native|default|override|async)\s+)*(?:<[\w\s,?.<>]+>\s+)?[A-Za-z_$][\w.$]*(?:\s*<[\w\s,?.<>]+>)?(?:\[\])*\s+$`)
var otherSQLDeclarationPrefix = regexp.MustCompile(`\b(?:function\s*\*?|func(?:\s+\([^)]*\))?)\s+$`)

var businessExecuteReceiver = regexp.MustCompile(`(?i)(?:\bapp\s*\(\s*[\w\\]+::class\s*\)|\(\s*new\s+[\w\\]+(?:\s*\([^)]*\))?\s*\))\s*->\s*execute\s*\(`)
var knownDatabaseReceiver = regexp.MustCompile(`(?i)\b(?:pdo|mysqli|connection|statement|preparedStatement|jdbcTemplate|entityManager|database|db)\b`)
var explicitSQLArgument = regexp.MustCompile(`(?i)(?:\$[\w]*(?:sql|query|statement)\b|\b(?:SELECT\s+.+\s+FROM|INSERT\s+INTO|UPDATE\s+.+\s+SET|DELETE\s+FROM)\b)`)

// Classify the direct API, not the safety of its transitive implementation.
// Unknown variable SQL and unresolved receivers remain candidates.
func classifySQLSink(filePath, statement string, callStart int, matchedCall string) sinkSemanticDecision {
	call := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(matchedCall), "("))
	method := call
	if index := strings.LastIndexAny(method, ".:"); index >= 0 {
		method = method[index+1:]
	}
	decision := sinkSemanticDecision{Candidate: true, Reason: "sql_argument_or_receiver_requires_analysis", Call: call}
	args := callArgumentsForName(statement[callStart:], call)
	php := strings.EqualFold(filepath.Ext(filePath), ".php")
	if php && phpFunctionDeclarationPrefix.MatchString(statement[:callStart]) || sqlMethodDeclaration(filePath, statement, callStart) {
		decision.Candidate, decision.Reason = false, "function_declaration_not_call"
		return decision
	}
	if php && strings.EqualFold(method, "execute") {
		// App service execute(array) is not a database API. Its callee's body
		// remains in the complete source scan and may contain real SQL sinks.
		for _, location := range businessExecuteReceiver.FindAllStringIndex(statement, -1) {
			if location[0] <= callStart && callStart < location[1] && args != nil &&
				!knownDatabaseReceiver.MatchString(statement[location[0]:callStart]) &&
				!explicitSQLArgument.MatchString(strings.Join(args, " ")) {
				decision.Candidate, decision.Reason = false, "business_service_execute"
				return decision
			}
		}
	}
	if php && strings.EqualFold(method, "query") && args != nil && len(args) == 0 && strings.HasSuffix(strings.TrimSpace(statement[:callStart]), "::") {
		decision.Candidate, decision.Reason = false, "query_builder_creation"
		return decision
	}
	if len(args) == 0 {
		return decision
	}
	argument := 0
	if strings.EqualFold(method, "mysqli_query") {
		argument = 1 // mysqli_query(connection, SQL)
	}
	if argument >= len(args) {
		return decision
	}
	// execute()/Exec() have language-dependent meanings. Only bypass calls
	// with an unambiguous SQL argument API, never a generic command/wrapper.
	unambiguous := strings.Contains(strings.ToLower(method), "query") ||
		strings.EqualFold(method, "prepare") || strings.EqualFold(method, "prepareStatement") ||
		strings.EqualFold(method, "raw") || strings.HasSuffix(strings.ToLower(method), "raw") ||
		strings.EqualFold(method, "executeUpdate") || strings.EqualFold(call, "jdbcTemplate.execute") || strings.EqualFold(call, "db.Exec")
	if unambiguous && isStaticSQLLiteral(args[argument], filePath) {
		decision.Candidate, decision.Reason = false, "literal_sql_or_bound_values"
	}
	return decision
}

func sqlMethodDeclaration(path, statement string, start int) bool {
	prefix := statement[:start]
	prefix = prefix[strings.LastIndex(prefix, "\n")+1:]
	if otherSQLDeclarationPrefix.MatchString(prefix) {
		return true
	}
	switch strings.ToLower(filepath.Ext(path)) {
	case ".java", ".cs":
	default:
		return false
	}
	if !typedSQLDeclarationPrefix.MatchString(prefix) || textContainsAny(strings.ToLower(strings.TrimSpace(prefix)), "return", "throw", "new", "await") {
		return false
	}
	// Declarations must have a typed prefix and a body/throws/abstract terminator
	// after their balanced parameter list. An invocation inside the same body
	// is checked separately, never suppressed with its containing declaration.
	masked := sinkCodeMask(statement[start:])
	depth := 0
	for i, c := range masked {
		if c == '(' {
			depth++
		} else if c == ')' {
			depth--
			if depth == 0 {
				tail := strings.TrimSpace(masked[i+1:])
				return strings.HasPrefix(tail, "{") || strings.HasPrefix(tail, ";") || strings.HasPrefix(tail, "throws ")
			}
		}
	}
	return false
}

func isStaticSQLLiteral(value, path string) bool {
	value = strings.TrimSpace(value)
	if len(value) < 2 || (value[0] != '\'' && value[0] != '"' && value[0] != '`') || value[len(value)-1] != value[0] {
		return false
	}
	quote := value[0]
	for i := 1; i < len(value)-1; i++ {
		if value[i] == '\\' {
			i++
			continue
		}
		if value[i] == quote {
			// Concatenation, multiple literal terms, or ambiguous escaping: keep.
			return false
		}
	}
	ext := strings.ToLower(filepath.Ext(path))
	if quote == '`' && ext != ".go" {
		return false
	}
	if ext == ".php" && quote == '"' && strings.Contains(value, "$") {
		return false
	}
	if ext == ".rb" && quote != '\'' && strings.Contains(value, "#{") {
		return false
	}
	return true
}

// Same byte and newline positions as the original. This prevents calls in
// comments/literals from generating candidates while preserving exact evidence.
func sinkCodeMask(source string) string {
	masked := []byte(source)
	quote := byte(0)
	block, line, escaped := false, false, false
	for i := 0; i < len(source); i++ {
		c := source[i]
		if c == '\n' {
			line = false
			continue
		}
		if line {
			masked[i] = ' '
			continue
		}
		if block {
			masked[i] = ' '
			if c == '*' && i+1 < len(source) && source[i+1] == '/' {
				masked[i+1] = ' '
				i++
				block = false
			}
			continue
		}
		if quote != 0 {
			masked[i] = ' '
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '\'' || c == '"' || c == '`' {
			quote = c
			masked[i] = ' '
		} else if c == '/' && i+1 < len(source) && (source[i+1] == '/' || source[i+1] == '*') {
			line, block = source[i+1] == '/', source[i+1] == '*'
			masked[i], masked[i+1] = ' ', ' '
			i++
		}
	}
	return string(masked)
}
