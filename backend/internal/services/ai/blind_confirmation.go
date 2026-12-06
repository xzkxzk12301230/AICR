package ai

import (
	"encoding/xml"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const BlindConfirmationPolicy = "blind-source-contract-v5-php-sql-arguments"

var blindConfirmationInstruction = promptText("blind_confirmation.md")

// Allowlist, not a blacklist: future finding fields must not silently leak a
// previous model's verdict into the independent judge. Source-owned references
// are retained; generated chain quotations/PoC/description are not source.
func blindConfirmationFinding(f FindingInput) FindingInput {
	cwe := InferFindingCWE(f)
	identity := firstNonEmpty(LocalizedCWEIdentity(cwe, "zh-CN"), f.VulnerabilityType, f.Category, f.Title)
	return FindingInput{
		CandidateID: f.CandidateID, FilePath: f.FilePath, LineNumber: f.LineNumber, EndLine: f.EndLine,
		Category: identity, VulnerabilityType: identity, Title: identity, CWE: cwe, CVE: f.CVE, Dimension: f.Dimension,
		FunctionName: f.FunctionName, ClassName: f.ClassName,
		RepositoryEvidence: f.RepositoryEvidence,
	}
}

func blindConfirmationInput(input AgentInput, f FindingInput) AgentInput {
	result := input
	result.Context = map[string]string{}
	// Learned AuditInfo, recon/logic hypotheses, retrieved narratives and risk
	// scores are not independent source evidence. Keep user configuration, not
	// findings from other stages. Concrete guards arrive in repository evidence.
	// Deterministic, source-located defense facts are not another stage's
	// verdict; they help the judge find the strongest applicable protection.
	for _, key := range []string{"prompt.confirmer", "output_language", "custom_rules", "defense_profile_json"} {
		result.Context[key] = input.Context[key]
	}
	result.Findings = []FindingInput{blindConfirmationFinding(f)}
	return result
}

// Build once per stage and share read-only across workers. Do not repeatedly
// split every source file for every candidate in a large repository.
func indexConfirmationSources(input AgentInput) AgentInput {
	if input.confirmationSourceBatches != nil {
		return input
	}
	input.confirmationSourceBatches = make(map[string][]string)
	for _, block := range input.Files {
		header, _, ok := strings.Cut(block, "\n")
		header = strings.TrimSpace(header)
		if !ok || !strings.HasPrefix(header, "File:") {
			continue
		}
		file := cleanValidatedAgentFilePath(strings.TrimSpace(strings.TrimPrefix(header, "File:")))
		if file != "" {
			input.confirmationSourceBatches[file] = append(input.confirmationSourceBatches[file], block)
		}
	}
	return input
}

// Only host-owned numbered source batches and repository references may back
// proof. FunctionCode/CodeSnippet and old chain nodes may have been generated
// by Scanner/Analyzer. Do not upgrade those strings to original source.
func withConfirmationSource(input AgentInput, f FindingInput) FindingInput {
	refs := &RepositoryEvidence{Version: BlindConfirmationPolicy}
	if f.RepositoryEvidence != nil {
		*refs = *f.RepositoryEvidence
		refs.References = append([]RepositorySourceReference(nil), f.RepositoryEvidence.References...)
	}
	wanted := map[string][]int{cleanValidatedAgentFilePath(f.FilePath): {f.LineNumber}}
	for _, n := range f.ChainNodes {
		p := cleanValidatedAgentFilePath(n.FilePath)
		wanted[p] = append(wanted[p], n.Line)
	}
	input = indexConfirmationSources(input)
	// Sorted paths keep prompt/cache fingerprints deterministic across runs.
	paths := make([]string, 0, len(wanted))
	for file := range wanted {
		paths = append(paths, file)
	}
	sort.Strings(paths)
	var blocks []string
	for _, file := range paths {
		blocks = append(blocks, input.confirmationSourceBatches[file]...)
	}
	for _, block := range blocks {
		lines := strings.Split(strings.ReplaceAll(block, "\r\n", "\n"), "\n")
		if len(lines) < 2 || !strings.HasPrefix(strings.TrimSpace(lines[0]), "File:") {
			continue
		}
		file := cleanValidatedAgentFilePath(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(lines[0]), "File:")))
		if file == "" || len(wanted[file]) == 0 {
			continue
		}
		var code []string
		start := 0
		flush := func() {
			if len(code) > 0 {
				for _, line := range wanted[file] {
					if line >= start-32 && line < start+len(code)+32 {
						refs.References = append(refs.References, RepositorySourceReference{Kind: "host_source_batch", FilePath: file, Line: start, EndLine: start + len(code) - 1, FocusLine: line, Code: strings.Join(code, "\n")})
						break
					}
				}
				code = nil
			}
		}
		for _, line := range lines[1:] {
			match := numberedStorageLine.FindStringSubmatch(line)
			if len(match) == 0 {
				flush()
				continue
			}
			n, err := strconv.Atoi(match[1])
			if err != nil || n < 1 {
				flush()
				continue
			}
			if len(code) > 0 && n != start+len(code) {
				flush()
			}
			if len(code) == 0 {
				start = n
			}
			code = append(code, match[2])
		}
		flush()
	}
	if len(refs.References) > 0 {
		f.RepositoryEvidence = refs
	}
	return f
}

func confirmationCategory(f FindingInput) string { return findingEvidenceContract(f) }

func categoryConfirmationInstruction(f FindingInput) string {
	switch confirmationCategory(f) {
	case "sql":
		return `SQL CONFIRMATION CONTRACT: provide source, any necessary propagation and final sink nodes. The sink must be the actual executed query, not a declaration or only SQL construction. Trace the particular SQL argument through wrappers/mapper statements. Distinguish SQL structure/dynamic identifiers from separately bound values; prepareStatement or a nearby parameterized method does not protect another concatenated query. State the permitted actor and unintended SQL capability; an intentionally authorized SQL console is not automatically injection. Inspect the exact sink's binding/allowlist and explain why it does or does not apply.`
	case "disclosure":
		return disclosureVerificationInstruction + ` Provide source (actual sensitive value) and sink (actual response/log/output recipient) nodes, even for intrinsic logging. Explain sensitivity and the unauthorized recipient's access. JDBC labels/URLs without credentials, public keys, field names and output to the authorized owner do not establish disclosure. Quote the value-bearing expression, not only a logging call or label.`
	case "authorization":
		return `AUTHORIZATION CONFIRMATION CONTRACT: provide entry, object and effect/commit nodes. Explain the concrete forbidden actor, protected object and unauthorized action. Inspect actual route/middleware registration, exclusions, invoked policy and object/tenant scope. Authentication alone does not establish ownership; a policy declaration alone does not establish enforcement. Public operations and intended admin capabilities are not missing authorization. For rejection cite the applicable guard or disproved protected operation, not an unrelated login check. Unknown route activation or actor/object policy needs exact local retrieval.`
	case "business_state":
		return `BUSINESS-STATE CONFIRMATION CONTRACT: provide entry, object/state_check and effect/commit nodes. State the concrete invariant and invalid transition/amount/object binding, not only a missing keyword. Trace trusted server recomputation, validation and the final write/commit on this exact path. User-supplied display totals or prices recomputed before persistence are not price manipulation; intentional authorized transitions are not workflow bypasses. Check transaction/locking/idempotency only when relevant to this claim; explain the actual counterexample and why protections fail. An unknown business requirement is not proof of a violation.`
	case "intrinsic":
		return `INTRINSIC CONFIRMATION CONTRACT: intrinsic weaknesses (weak PRNG CWE-330/338, weak cryptography, hard-coded secrets/credentials, cleartext storage, missing cookie/security flags, insecure configuration) are proven directly by the unsafe primitive/configuration and its security-sensitive usage in supplied source. They do NOT require attacker-controlled taint input or variable propagation, so external_controllability="unknown" (or "not_applicable") and variable_connectivity="unknown" MUST NOT block returning verification_status="confirmed" when dangerous_call="proven" and defense_effectiveness is "absent" or "bypassable". Provide at least one source-bound chain_node with role="sink", "effect", or "commit" quoting the exact unsafe primitive/configuration statement; do not invent attacker input. Evaluate the applicable counterexample (for example CSPRNG usage, non-security identifier context, or active encryption/flag enforcement) in verification_reason. For hard-coded credential claims decide whether the quoted value is a real secret: reject placeholders, sample/test/default-template values, public keys or certificates, hashes and non-secret identifiers; confirm only a value that grants access in a deployed component.`
	default:
		return "SOURCE CONFIRMATION CONTRACT: supply exact source-bound nodes for your decision. For intrinsic claims supply the actual unsafe operation/configuration as sink/effect; do not invent attacker input. Traditional taint confirmation requires source and sink. The reason must explain the relevant counterevidence, not merely repeat four positive flags. For hard-coded credential claims decide whether the quoted value is a real secret: reject placeholders, sample/test/default-template values, public keys or certificates, hashes and non-secret identifiers; confirm only a value that grants access in a deployed component."
	}
}

var confirmationSQLCall = regexp.MustCompile(`(?i)(?:\.|->|::)\s*(?:query\w*|execute\w*|exec|raw|selectOne|selectList|createNativeQuery)\s*\(`)
var confirmationLiteralSQL = regexp.MustCompile("(?is)^\\s*(\"(?:\\\\.|[^\"\\\\])*\"|'(?:\\\\.|[^'\\\\])*'|`[^`]*`)\\s*([,)])")
var confirmationSQLKeyword = regexp.MustCompile(`(?i)^\s*(?:SELECT|UPDATE|INSERT|DELETE|WITH|REPLACE|ALTER|DROP|CREATE)\b`)
var confirmationJavaMPExecCall = regexp.MustCompile(`(?i)(?:\.|\b)(?:selectList|selectOne|selectPage|selectMaps|selectMapsPage|selectCount|selectObjs|list|listMaps|page|pageMaps|getOne|getMap|count|update|delete|remove)\s*\(`)
var confirmationJavaMPRawFragment = regexp.MustCompile(`(?i)\.\s*(?:last|apply|inSql|notInSql|exists|notExists|having|orderBySql|groupBySql)\s*\(`)
var confirmationJavaMyBatisAnnotation = regexp.MustCompile(`(?is)@(?:Select|Update|Insert|Delete)\s*\((.*?)\)`)
var confirmationJavaIdent = regexp.MustCompile(`\b([A-Za-z_][A-Za-z0-9_]*)\s*\(`)

// ThinkPHP Db::raw (and analogous PHP ORM raw()) creates an expression. It
// does not execute SQL. Keep the execution requirement on query/execute/etc.;
// where/select and a raw expression alone cannot confirm an injection.
var confirmationPHPRawBuilder = regexp.MustCompile(`(?i)(?:->|::)\s*raw\s*\(`)
var mysqliQueryCall = regexp.MustCompile(`(?i)(?:^|[^\w\\:>$])(\\?mysqli_(?:query|real_query|multi_query|execute_query))\s*\(`)
var phpStringInterpolation = regexp.MustCompile(`(?:^|[^\\])(?:\\\\)*\$(?:[a-zA-Z_]|\{)`)
var phpSQLArgumentToken = regexp.MustCompile(`(?s)/\*.*?\*/|//[^\n]*|\#[^\n]*|'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*"`)

// Procedural MySQLi takes its connection first. Read only the SQL argument
// from the quoted call. Bindings and the connection may contain variables too.
func confirmationMySQLi(file, code, mask string) (executed, dynamic bool) {
	if !strings.HasSuffix(strings.ToLower(file), ".php") {
		return false, false
	}
	for _, call := range mysqliQueryCall.FindAllStringSubmatchIndex(mask, -1) {
		prefix := strings.TrimSpace(mask[:call[2]])
		decl := strings.TrimSpace(strings.TrimSuffix(prefix, "&"))
		if strings.HasSuffix(prefix, "->") || strings.HasSuffix(prefix, "::") || strings.HasSuffix(strings.ToLower(decl), "function") {
			continue
		}
		start, depth := -1, 0
		for i := call[1]; i < len(mask); i++ {
			c := mask[i]
			if depth == 0 && (c == ',' || c == ')') {
				if start >= 0 {
					arg := strings.TrimSpace(code[start:i])
					if arg != "" {
						executed = true
						// Literal/bound values alone are not dynamic SQL syntax.
						dynamic = dynamic || strings.Contains(mask[start:i], "$")
						for _, token := range phpSQLArgumentToken.FindAllString(arg, -1) {
							if token[0] == '"' && phpStringInterpolation.MatchString(token) {
								dynamic = true
							}
						}
					}
					break
				}
				if c == ')' {
					break
				}
				start = i + 1
			} else {
				switch c {
				case '(', '[', '{':
					depth++
				case ')', ']', '}':
					depth--
				}
			}
		}
	}
	return executed, dynamic
}

func confirmationSQLExecutionMask(filePath, mask string) string {
	if !strings.HasSuffix(strings.ToLower(filePath), ".php") {
		return mask
	}
	return confirmationPHPRawBuilder.ReplaceAllStringFunc(mask, func(match string) string {
		return strings.Map(func(r rune) rune {
			if r == '\n' || r == '\r' {
				return r
			}
			return ' '
		}, match)
	})
}

func confirmationHasDynamicSQLSink(code, mask string) bool {
	for _, loc := range confirmationSQLCall.FindAllStringIndex(mask, -1) {
		literal := confirmationLiteralSQL.FindStringSubmatch(code[loc[1]:])
		if len(literal) == 0 || (literal[1][0] != '\'' && strings.Contains(literal[1], "$")) ||
			!confirmationSQLKeyword.MatchString(literal[1][1:len(literal[1])-1]) {
			return true // variable/wrapper/unsupported syntax is unresolved, not safe
		}
		// SQL syntax is entirely a literal. Subsequent call arguments cannot
		// turn separately bound values into SQL syntax. No automatic rejection:
		// ask the model to reconcile this contradiction with the actual claim.
	}
	return false
}

// MyBatis SQL is executable source, even when the quoted node is a SQL line
// inside <select>, not the opening tag. XML decoding excludes comment examples
// and does not resolve external entities or contact a DTD server.
func confirmationMapperSQL(f FindingInput, n FindingChainNode) (execution, dynamic bool) {
	if f.RepositoryEvidence == nil || !strings.HasSuffix(strings.ToLower(n.FilePath), ".xml") {
		return false, false
	}
	for _, ref := range f.RepositoryEvidence.References {
		if !storageSameSourcePath(n.FilePath, ref.FilePath) || n.Line < ref.Line || n.Line > ref.EndLine {
			continue
		}
		decoder := xml.NewDecoder(strings.NewReader(ref.Code))
		depth, queryDepth, startLine := 0, 0, 0
		var body strings.Builder
		for {
			offset := int(decoder.InputOffset())
			token, err := decoder.Token()
			if err != nil {
				break
			}
			switch tok := token.(type) {
			case xml.StartElement:
				depth++
				if queryDepth == 0 {
					switch tok.Name.Local {
					case "select", "update", "insert", "delete":
						queryDepth, startLine = depth, ref.Line+strings.Count(ref.Code[:offset], "\n")
						body.Reset()
					}
				} else if tok.Name.Local == "include" {
					body.WriteString("<include>") // included SQL remains unresolved here
				}
			case xml.CharData:
				if queryDepth > 0 {
					body.Write(tok)
				}
			case xml.EndElement:
				if depth == queryDepth && queryDepth > 0 {
					endLine := ref.Line + strings.Count(ref.Code[:int(decoder.InputOffset())], "\n")
					if n.Line >= startLine && n.Line <= endLine && confirmationSQLKeyword.MatchString(body.String()) {
						return true, strings.Contains(body.String(), "${") || strings.Contains(body.String(), "<include>")
					}
					queryDepth = 0
				}
				depth--
			}
		}
	}
	return false, false
}

// confirmationJavaMyBatisSQL recognizes Java-only MyBatis / MyBatis-Plus SQL
// execution patterns (QueryWrapper/LambdaQueryWrapper raw fragments paired with
// BaseMapper/IService execution, @Select/@Update/@Insert/@Delete annotations,
// and Java Mapper interface invocations backed by supplied MyBatis XML).
// PHP/ThinkPHP query builders remain governed strictly by confirmationSQLExecutionMask.
func confirmationJavaMyBatisSQL(f FindingInput, n FindingChainNode, code, mask string) (execution, dynamic bool) {
	if !strings.HasSuffix(strings.ToLower(n.FilePath), ".java") {
		return false, false
	}
	if matches := confirmationJavaMyBatisAnnotation.FindAllStringSubmatch(code, -1); len(matches) > 0 {
		for _, m := range matches {
			body := m[1]
			if strings.Contains(body, "${") || strings.Contains(body, "+") {
				return true, true
			}
		}
		return true, false
	}
	rawLocs := confirmationJavaMPRawFragment.FindAllStringIndex(mask, -1)
	hasExecOnNode := confirmationJavaMPExecCall.MatchString(mask) || confirmationSQLCall.MatchString(mask)
	hasExecInWindow, hasRawInWindow, rawDynamicInWindow := false, false, false
	if f.RepositoryEvidence != nil {
		for _, ref := range f.RepositoryEvidence.References {
			if !storageSameSourcePath(n.FilePath, ref.FilePath) {
				continue
			}
			refMask := string(storageExecutionMask(ref.Code))
			if confirmationJavaMPExecCall.MatchString(refMask) || confirmationSQLCall.MatchString(refMask) {
				hasExecInWindow = true
			}
			for _, loc := range confirmationJavaMPRawFragment.FindAllStringIndex(refMask, -1) {
				hasRawInWindow = true
				literal := confirmationLiteralSQL.FindStringSubmatch(ref.Code[loc[1]:])
				if len(literal) == 0 || strings.Contains(literal[1], "${") || strings.Contains(literal[1], "%s") {
					rawDynamicInWindow = true
				}
			}
		}
	}
	if len(rawLocs) > 0 && (hasExecOnNode || hasExecInWindow) {
		for _, loc := range rawLocs {
			literal := confirmationLiteralSQL.FindStringSubmatch(code[loc[1]:])
			if len(literal) == 0 || strings.Contains(literal[1], "${") || strings.Contains(literal[1], "%s") {
				return true, true
			}
		}
		return true, false
	}
	if hasExecOnNode && hasRawInWindow {
		return true, rawDynamicInWindow
	}
	if f.RepositoryEvidence != nil {
		calledNames := map[string]bool{}
		for _, sub := range confirmationJavaIdent.FindAllStringSubmatch(mask, -1) {
			if len(sub) > 1 {
				calledNames[sub[1]] = true
			}
		}
		if len(calledNames) > 0 {
			for _, ref := range f.RepositoryEvidence.References {
				if !strings.HasSuffix(strings.ToLower(ref.FilePath), ".xml") {
					continue
				}
				if execXML, dynXML := confirmationXMLStatementByID(ref.Code, calledNames); execXML {
					return true, dynXML
				}
			}
		}
	}
	return false, false
}

func confirmationXMLStatementByID(xmlCode string, ids map[string]bool) (execution, dynamic bool) {
	decoder := xml.NewDecoder(strings.NewReader(xmlCode))
	depth, queryDepth := 0, 0
	matchedID := false
	var body strings.Builder
	for {
		token, err := decoder.Token()
		if err != nil {
			break
		}
		switch tok := token.(type) {
		case xml.StartElement:
			depth++
			if queryDepth == 0 {
				switch tok.Name.Local {
				case "select", "update", "insert", "delete":
					stmtID := ""
					for _, attr := range tok.Attr {
						if attr.Name.Local == "id" {
							stmtID = strings.TrimSpace(attr.Value)
							break
						}
					}
					if ids[stmtID] {
						queryDepth = depth
						matchedID = true
						body.Reset()
					}
				}
			} else if tok.Name.Local == "include" {
				body.WriteString("<include>")
			}
		case xml.CharData:
			if queryDepth > 0 && matchedID {
				body.Write(tok)
			}
		case xml.EndElement:
			if depth == queryDepth && queryDepth > 0 {
				if matchedID && confirmationSQLKeyword.MatchString(body.String()) {
					if strings.Contains(body.String(), "${") || strings.Contains(body.String(), "<include>") {
						return true, true
					}
					execution = true
				}
				queryDepth = 0
				matchedID = false
			}
			depth--
		}
	}
	return execution, false
}

func blindVerificationPrompt(prompt string, f FindingInput) string {
	prompt = verificationPromptForFinding(prompt, f)
	prompt += "\n" + blindConfirmationInstruction + "\n" + categoryConfirmationInstruction(f)
	if category := confirmationCategory(f); category == "authorization" || category == "business_state" {
		// Apply after every schema is appended. The independent-review schema
		// otherwise reintroduced source/sink roles after the logic contract.
		prompt = strings.ReplaceAll(prompt, `"role":"source|propagation|sink|defense"`, `"role":"entry|subject|object|guard|state_check|effect|commit"`)
	}
	return prompt
}

// These checks establish necessary source facts, NOT exploitability. Semantic
// actor/guard/alias validation remains the independent model + final sink gate.
// Never auto-reject because a fact is absent or a framework is unrecognized.
func confirmationContractErrors(f FindingInput, d findingVerificationDecision) []string {
	resolved := resolveVerificationEvidenceIDs(f, d)
	if containsChainString(resolved.MissingEvidence, "invalid_evidence_id") {
		return []string{"source: invalid or conflicting evidence_id"}
	}
	d = resolved
	d = normalizeFindingVerificationDecision(d)
	if d.VerificationStatus != "confirmed" && d.VerificationStatus != "rejected" {
		return nil
	}
	var errors []string
	roles := map[string]bool{}
	boundCount, sqlExecution, dynamicSQL := 0, false, false
	for _, n := range d.ChainNodes {
		role := normalizeChainRole(n.Role)
		code, mask, ok := confirmationNodeSource(f, n)
		if !ok {
			if confirmationNodeQuotesComment(f, n) {
				continue // a verbatim comment is context, neither proof nor a fabricated quote
			}
			errors = append(errors, fmt.Sprintf("source: node %s %s:%d must quote the supplied original statement at that exact path/line", role, n.FilePath, n.Line))
			continue
		}
		boundCount++
		roles[role] = true
		if role == "sink" {
			mapper, dynamicMapper := confirmationMapperSQL(f, n)
			javaMP, dynamicJavaMP := confirmationJavaMyBatisSQL(f, n, code, mask)
			mysqli, dynamicMySQLi := confirmationMySQLi(n.FilePath, code, mask)
			executionMask := confirmationSQLExecutionMask(n.FilePath, mask)
			sqlExecution = sqlExecution || mapper || javaMP || mysqli || confirmationSQLCall.MatchString(executionMask)
			dynamicSQL = dynamicSQL || dynamicJavaMP || dynamicMapper || dynamicMySQLi || confirmationHasDynamicSQLSink(code, executionMask)
		}
	}
	if boundCount == 0 {
		errors = append(errors, "source: no independently source-bound proof/counterevidence node; previous generated quotations are not proof")
	}
	if d.VerificationStatus == "rejected" {
		return errors
	}
	if d.DefenseEffectiveness == "effective" {
		errors = append(errors, "defense_effectiveness: confirmed contradicts effective protection; reconcile the actual guard and return a source-backed rejected decision or needs_review")
	}
	switch confirmationCategory(f) {
	case "authorization", "business_state":
		if !roles["entry"] && roles["source"] {
			roles["entry"] = true
		}
		if (!roles["effect"] && !roles["commit"]) && roles["sink"] {
			roles["effect"] = true
		}
		if !roles["entry"] || (!roles["object"] && !roles["state_check"]) || (!roles["effect"] && !roles["commit"]) {
			errors = append(errors, "source: confirmation requires source-bound entry, object/state_check and effect/commit")
		}
	case "intrinsic":
		if !roles["sink"] && !roles["effect"] && !roles["commit"] {
			errors = append(errors, "source: intrinsic confirmation requires the actual unsafe operation/configuration node")
		}
	default:
		if !roles["source"] && roles["entry"] {
			roles["source"] = true
		}
		if !roles["sink"] && (roles["effect"] || roles["commit"]) {
			roles["sink"] = true
		}
		if !roles["source"] || !roles["sink"] {
			errors = append(errors, "source: confirmation requires source-bound source and sink; labels/declarations alone do not prove a flow")
		}
	}
	if confirmationCategory(f) == "sql" && !sqlExecution {
		errors = append(errors, `mapper_query: missing original executed SQL operation in chain_nodes; include a source-bound chain_node with role="sink" quoting the supplied executed SQL/MyBatis (<select>/<update>/<insert>/<delete>) or JDBC statement, or request the real executor/mapper if not yet supplied`)
	}
	if confirmationCategory(f) == "sql" && sqlExecution && !dynamicSQL {
		errors = append(errors, "mapper_query: supplied sink uses a literal SQL structure; separately bound arguments do not prove injection, reconcile this counterevidence or identify the actual dynamic executor")
	}
	return errors
}

// Exact paths and original line intervals, no basename/suffix matching and no
// candidate/model quote fallback. Comments/quoted examples cannot manufacture
// an executable node. Preserve whitespace in literals when checking equality.
// 2026-10-14 scans: a judge cited the commented-out httpOnly cookie branch
// (authUser.js:34) and a "sample project" class comment (WebSecurityConfig:30)
// verbatim, beside source-bound code nodes. Comments prove nothing, so they
// never count as bound nodes, but a verbatim comment is not a fabricated
// quote either and must not void an otherwise source-bound decision.
func confirmationNodeQuotesComment(f FindingInput, n FindingChainNode) bool {
	_, _, quoted := confirmationNodeQuote(f, n)
	return quoted
}

// confirmationNodeSource returns the quoted window and its executable text
// when the node quotes executable supplied source at exactly its path/line.
func confirmationNodeSource(f FindingInput, n FindingChainNode) (string, string, bool) {
	window, executable, quoted := confirmationNodeQuote(f, n)
	if !quoted || strings.TrimSpace(executable) == "" {
		return "", "", false
	}
	return window, executable, true
}

// confirmationNodeQuote reports whether the node quotes supplied source
// verbatim at its path/line; executable is empty when the quoted lines are
// only comments.
func confirmationNodeQuote(f FindingInput, n FindingChainNode) (window, executable string, quoted bool) {
	if n.EvidenceID != "" && (f.RepositoryEvidence == nil || !resolveEvidenceNode(&n, f.RepositoryEvidence.References)) {
		return "", "", false
	}
	if f.RepositoryEvidence == nil || n.Line < 1 || strings.TrimSpace(n.Evidence) == "" {
		return "", "", false
	}
	evidence := strings.TrimSpace(strings.ReplaceAll(n.Evidence, "\r\n", "\n"))
	for _, ref := range f.RepositoryEvidence.References {
		if !storageSameSourcePath(n.FilePath, ref.FilePath) || ref.Line < 1 {
			continue
		}
		code := strings.ReplaceAll(ref.Code, "\r\n", "\n")
		lines := strings.Split(code, "\n")
		count := strings.Count(evidence, "\n") + 1
		quoteLines := strings.Split(evidence, "\n")
		i := n.Line - ref.Line
		if i < 0 || i+count > len(lines) || n.Line+count-1 > ref.EndLine {
			continue
		}
		matches := true
		for j, line := range lines[i : i+count] {
			sourceLine := strings.TrimSpace(line)
			quoteLine := strings.TrimSpace(quoteLines[j])
			if sourceLine != quoteLine && sourceLine != cleanChainQuote(quoteLine) {
				matches = false
				break
			}
		}
		if !matches {
			continue
		}
		window = strings.Join(lines[i:i+count], "\n")
		quoted = true
		masked := storageExecutionMask(code)
		// PHP/Python/shell comments and mapper XML comments are not Go lexical
		// comments. Mask them too, preserving original byte and line offsets.
		for start := 0; start < len(code); {
			i := strings.Index(code[start:], "<!--")
			if i < 0 {
				break
			}
			i += start
			end := strings.Index(code[i+4:], "-->")
			if end < 0 {
				end = len(code)
			} else {
				end += i + 7
			}
			for j := i; j < end; j++ {
				if masked[j] != '\n' {
					masked[j] = ' '
				}
			}
			start = end
		}
		mask := strings.Split(string(masked), "\n")
		allowHashComment := !strings.HasSuffix(strings.ToLower(ref.FilePath), ".xml") &&
			!strings.HasSuffix(strings.ToLower(ref.FilePath), ".java") &&
			!strings.HasSuffix(strings.ToLower(ref.FilePath), ".js") &&
			!strings.HasSuffix(strings.ToLower(ref.FilePath), ".jsx") &&
			!strings.HasSuffix(strings.ToLower(ref.FilePath), ".ts") &&
			!strings.HasSuffix(strings.ToLower(ref.FilePath), ".tsx") &&
			!strings.HasSuffix(strings.ToLower(ref.FilePath), ".vue") &&
			!strings.HasSuffix(strings.ToLower(ref.FilePath), ".jsp")
		for j, line := range mask {
			trimmedLine := strings.TrimSpace(line)
			if allowHashComment && strings.HasPrefix(trimmedLine, "#") && !strings.HasPrefix(trimmedLine, "#[") && !strings.HasPrefix(trimmedLine, "#{") {
				mask[j] = strings.Repeat(" ", len(line))
			}
		}
		executable = strings.Join(mask[i:i+count], "\n")
		if strings.TrimSpace(executable) == "" {
			continue
		}
		return window, executable, true
	}
	return window, "", quoted
}

func independentDecisionBase(f FindingInput) FindingInput {
	// A minimal decision must not silently inherit the Analyzer's chain or
	// positive facets when mergeVerificationUpdate skips empty fields.
	f.CWE = InferFindingCWE(f)
	f.Status, f.VerificationStatus, f.VerificationReason = "open", "", ""
	f.ExternalControllability, f.VariableConnectivity, f.DangerousCall, f.DefenseEffectiveness = "", "", "", ""
	f.MissingEvidence, f.ChainNodes = nil, nil
	f.DataFlow, f.Source, f.Sink, f.SourceVariable, f.AIExplanation = "", "", "", "", ""
	f.VerificationMethod = "independent_blind_review"
	return f
}

// Replace model-provided function context with the host's original interval.
// Final variable/binding checks must not operate on an invented function body.
func bindIndependentDecisionNodes(f FindingInput, d findingVerificationDecision) []FindingChainNode {
	d = resolveVerificationEvidenceIDs(f, d)
	var nodes []FindingChainNode
	for _, n := range d.ChainNodes {
		if _, _, ok := confirmationNodeSource(f, n); !ok {
			continue
		}
		n.Role = normalizeChainRole(n.Role)
		n.FunctionCode, n.FunctionStartLine = "", 0
		for _, ref := range f.RepositoryEvidence.References {
			one := f
			one.RepositoryEvidence = &RepositoryEvidence{References: []RepositorySourceReference{ref}}
			if _, _, ok := confirmationNodeSource(one, n); ok {
				n.FunctionCode, n.FunctionStartLine = ref.Code, ref.Line
				break
			}
		}
		nodes = append(nodes, n)
	}
	return nodes
}

func enforceConfirmationContract(f FindingInput, d findingVerificationDecision) findingVerificationDecision {
	d = resolveVerificationEvidenceIDs(f, d)
	d = normalizeFindingVerificationDecision(d)
	errors := confirmationContractErrors(f, d)
	if d.VerificationStatus == "confirmed" {
		errors = append(errors, verificationRepairErrors(f, d)...)
	}
	if len(errors) > 0 {
		d.VerificationStatus = "needs_review"
		d.MissingEvidence = normalizeMissingEvidence(append(d.MissingEvidence, "independent_confirmation_evidence_incomplete"))
		d.VerificationReason = "独立复核的源码引用、验证字段或该漏洞类型必要证据尚未齐全；该候选未被确认，也未被判为误报。校验详情：" + strings.Join(errors, "; ")
	}
	return d
}

func stageEvidenceRecoveryNeeded(f FindingInput, d findingVerificationDecision, stage AgentType) bool {
	if stage == AgentConfirmer && len(confirmationContractErrors(f, d)) > 0 {
		return true
	}
	if stage == AgentConfirmer && len(d.EvidenceRequests) == 0 {
		fNorm := f
		fNorm.CWE = InferFindingCWE(fNorm)
		resolved := normalizeFindingVerificationDecision(resolveVerificationEvidenceIDs(fNorm, d))
		if resolved.VerificationStatus == "needs_review" && canPromoteIntrinsicBlindReview(fNorm, resolved) {
			return false
		}
	}
	return evidenceRecoveryNeeded(f, d)
}

func stageVerificationRepairErrors(f FindingInput, d findingVerificationDecision, stage AgentType) []string {
	var errors []string
	if normalizeVerificationStatus(d.VerificationStatus) == "confirmed" {
		errors = verificationRepairErrors(f, d)
	}
	if stage == AgentConfirmer {
		errors = append(errors, confirmationContractErrors(f, d)...)
	}
	return errors
}
