package scan

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/aicr/platform/internal/models"
)

// Deterministic chain proof. A model "confirmed" verdict is re-derived on the
// host from the original source: every cited node must exist at (or next to)
// its cited line, taint must flow statement by statement inside each function
// (category sanitizers from the security model library stop it), and
// cross-function edges must be real call sites whose tainted argument maps to
// the callee parameter. Only a re-derived flow earns the "confirmed" tier; a
// definite break downgrades the verdict to needs_review with the break as an
// exact evidence request. Nothing here rejects a finding.
const (
	proofStatusVerified      = "verified"
	proofStatusBroken        = "broken"
	proofStatusUnknown       = "unknown"
	proofStatusNotApplicable = "not_applicable"
	chainProofVersion        = "chain-proof-v1"
)

type chainProofBreak struct {
	Kind   string `json:"kind"`
	Node   string `json:"node"`
	Detail string `json:"detail"`
}

type chainProofResult struct {
	Status       string           `json:"status"`
	Version      string           `json:"version"`
	Category     string           `json:"category"`
	Reason       string           `json:"reason"`
	Break        *chainProofBreak `json:"break,omitempty"`
	CheckedEdges int              `json:"checked_edges"`
	Sanitizers   []string         `json:"sanitizers,omitempty"`
}

type chainProofNode struct {
	Role, Name, File string
	Line             int
	Statement        string
	Function         FunctionSource
}

type chainProofChecker struct {
	root    string
	library *securityModelLibrary
	files   map[string][]string
	// noop names project functions that match a sanitizer model by name but
	// return their input unchanged; calling them does not stop taint.
	noop *noopSanitizerIndex
}

func newChainProofChecker(root string, library *securityModelLibrary) *chainProofChecker {
	return &chainProofChecker{root: root, library: library, files: map[string][]string{}}
}

func (c *chainProofChecker) lines(path string) ([]string, bool) {
	key := normalizeRelativePath(path)
	if cached, ok := c.files[key]; ok {
		return cached, cached != nil
	}
	file, ok := resolveFindingPath(c.root, path)
	if !ok {
		c.files[key] = nil
		return nil, false
	}
	raw, reason := readAuditableSource(file)
	if reason != "" {
		c.files[key] = nil
		return nil, false
	}
	lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	c.files[key] = lines
	return lines, true
}

func chainEvidenceHead(evidence string) string {
	for _, line := range strings.Split(strings.ReplaceAll(evidence, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		// Drop "12 | " numbering that tools and models prepend.
		if idx := strings.Index(line, "|"); idx > 0 && idx < 8 && strings.Trim(line[:idx], " 0123456789") == "" {
			line = strings.TrimSpace(line[idx+1:])
		}
		line = strings.TrimRight(line, "{;")
		if normalized := normalizeSourceText(line); len(normalized) >= 6 {
			if len(normalized) > 80 {
				normalized = normalized[:80]
			}
			return normalized
		}
	}
	return ""
}

// locate resolves a node to its real line: the cited line, a nearby line
// (models frequently miscount by a few lines), or elsewhere in the file.
func (c *chainProofChecker) locate(node chainProofNode) (chainProofNode, string) {
	lines, ok := c.lines(node.File)
	if !ok {
		return node, "unreadable"
	}
	head := chainEvidenceHead(node.Statement)
	if head == "" {
		return node, "empty_evidence"
	}
	matches := func(index int) bool {
		return index >= 0 && index < len(lines) && strings.Contains(normalizeSourceText(lines[index]), head)
	}
	if node.Line > 0 {
		for _, delta := range []int{0, -1, 1, -2, 2, -3, 3} {
			if matches(node.Line - 1 + delta) {
				node.Line += delta
				node.Statement = lines[node.Line-1]
				return node, ""
			}
		}
	}
	for index := range lines {
		if matches(index) {
			node.Line = index + 1
			node.Statement = lines[index]
			return node, ""
		}
	}
	return node, "not_in_source"
}

func (c *chainProofChecker) function(node chainProofNode) FunctionSource {
	lines, ok := c.lines(node.File)
	if !ok {
		return FunctionSource{}
	}
	source := extractCompleteFunctionSource(node.File, strings.Join(lines, "\n"), 1, node.Line, true)
	if source.Status != "complete" {
		return FunctionSource{}
	}
	if source.EndLine < source.StartLine {
		source.EndLine = source.StartLine + strings.Count(source.Code, "\n")
	}
	return source
}

var (
	chainAssignmentPattern  = regexp.MustCompile(`^\s*(?:(?:final|const|let|var|val|auto)\s+)?(?:[\w<>\[\],.?]+\s+)?([A-Za-z_$][\w$]*)\s*(?::=|=)\s*([^=].*)$`)
	chainMultiAssignPattern = regexp.MustCompile(`^\s*(?:(?:const|let|var)\s+)?\{?\s*([A-Za-z_$][\w$]*(?:\s*,\s*[A-Za-z_$][\w$]*)+)\s*\}?\s*(?::=|=)\s*(.+)$`)
	chainForEachPattern     = regexp.MustCompile(`\bfor\s*\(?\s*(?:[\w<>\[\],.?]+\s+)?([A-Za-z_$][\w$]*)\s*(?::|\bin\b|\bof\b)\s*([^){]+)|\bfor\s+(?:_\s*,\s*)?([A-Za-z_$][\w$]*)\s*:?=\s*range\s+(.+)`)
	chainLambdaPattern      = regexp.MustCompile(`([A-Za-z_$][\w$]*)\s*(?:->|=>)`)
	chainReceiverPattern    = regexp.MustCompile(`\b([A-Za-z_$][\w$]*)\s*\.\s*(?:set\w*|add\w*|put\w*|append|push|insert|concat|write|extend|update)\s*\(`)
)

// stripSanitizedCalls removes category sanitizer calls (with their argument
// lists) so taint inside them does not count; it reports the sanitizer ids.
func (c *chainProofChecker) stripSanitizedCalls(file, category, statement string) (string, []string) {
	if c.library == nil {
		return statement, nil
	}
	var used []string
	language := securityModelLanguage(file)
	for _, sanitizer := range c.library.Sanitizers {
		if !securityModelLanguageMatches(sanitizer.Languages, language) || !stringSliceContainsFold(sanitizer.Categories, category) {
			continue
		}
		offset := 0
		for guard := 0; guard < 8 && offset < len(statement); guard++ {
			location := sanitizer.re.FindStringIndex(statement[offset:])
			if location == nil {
				break
			}
			location[0], location[1] = location[0]+offset, location[1]+offset
			if c.noopSanitizerCall(statement, location) {
				offset = location[1]
				continue
			}
			end := location[1]
			if open := strings.Index(statement[location[0]:], "("); open >= 0 && location[0]+open < len(statement) {
				depth := 0
				for index := location[0] + open; index < len(statement); index++ {
					if statement[index] == '(' {
						depth++
					} else if statement[index] == ')' {
						depth--
						if depth == 0 {
							end = index + 1
							break
						}
					}
				}
			}
			if end <= location[0] {
				break
			}
			statement = statement[:location[0]] + " __sanitized__ " + statement[end:]
			offset = location[0] + len(" __sanitized__ ")
			used = appendUniqueString(used, sanitizer.ID)
		}
	}
	return statement, used
}

// noopSanitizerCall reports whether a name-only sanitizer match (no library
// receiver inside the matched text) calls a project no-op.
func (c *chainProofChecker) noopSanitizerCall(statement string, location []int) bool {
	if c.noop == nil {
		return false
	}
	matched := statement[location[0]:location[1]]
	if strings.Contains(matched, ".") || strings.Contains(matched, "::") || strings.Contains(matched, "->") {
		return false
	}
	name := strings.TrimSpace(strings.TrimRight(strings.TrimSpace(matched), "("))
	_, ok := c.noop.lookup(name)
	return ok
}

type chainTaintState struct {
	tainted    map[string]bool
	sanitized  map[string]bool
	sanitizers []string
}

func (s *chainTaintState) add(name string) {
	if name = strings.ToLower(strings.TrimSpace(name)); name != "" {
		s.tainted[name] = true
	}
}

// SQL parameter binding hands a value to the driver separately from the
// statement text; it must not taint the statement object (otherwise
// ps.setString(1, name); ps.executeQuery() reads as tainted SQL).
var chainSQLBindingCall = regexp.MustCompile(`\.(?:set(?:String|NString|Int|Long|Short|Byte|Boolean|Double|Float|BigDecimal|Date|Time|Timestamp|Object|Bytes|Null|Array|Blob|Clob)|bindValue|bindParam|bind_param|bindparam|setParameter|addValue|addParameter)\s*\(`)

// step applies one statement: assignments, loops, lambdas and receiver
// mutations propagate taint; sanitizer-wrapped values do not.
func (c *chainProofChecker) step(file, category, line string, state *chainTaintState) {
	if category == "sql_injection" && chainSQLBindingCall.MatchString(line) && chainAssignmentPattern.FindStringSubmatch(line) == nil {
		return
	}
	stripped, sanitizers := c.stripSanitizedCalls(file, category, line)
	usesRaw := chainUsesTaint(line, state.tainted)
	usesStripped := chainUsesTaint(stripped, state.tainted)
	if match := chainMultiAssignPattern.FindStringSubmatch(line); match != nil {
		if chainUsesTaint(match[2], state.tainted) {
			for _, name := range strings.Split(match[1], ",") {
				state.add(name)
			}
		}
	} else if match := chainAssignmentPattern.FindStringSubmatch(line); match != nil {
		lhs := strings.ToLower(match[1])
		rhsStripped, _ := c.stripSanitizedCalls(file, category, match[2])
		switch {
		case chainUsesTaint(rhsStripped, state.tainted):
			state.add(lhs)
		case chainUsesTaint(match[2], state.tainted):
			state.sanitized[lhs] = true
			for _, id := range sanitizers {
				state.sanitizers = appendUniqueString(state.sanitizers, id)
			}
		}
	}
	if match := chainForEachPattern.FindStringSubmatch(line); match != nil {
		name, collection := firstNonEmpty(match[1], match[3]), firstNonEmpty(match[2], match[4])
		if chainUsesTaint(collection, state.tainted) {
			state.add(name)
		}
	}
	if usesStripped {
		for _, match := range chainLambdaPattern.FindAllStringSubmatch(line, -1) {
			state.add(match[1])
		}
		for _, match := range chainReceiverPattern.FindAllStringSubmatch(stripped, -1) {
			state.add(match[1])
		}
	} else if usesRaw {
		for _, id := range sanitizers {
			state.sanitizers = appendUniqueString(state.sanitizers, id)
		}
	}
}

var (
	chainIdentifierPattern    = regexp.MustCompile(`[A-Za-z_$][\w$]*`)
	chainInterpolationPattern = regexp.MustCompile(`\$\{([^}]*)\}|\bf"[^"]*\{([A-Za-z_][\w.]*)|\bf'[^']*\{([A-Za-z_][\w.]*)|"[^"]*\$([A-Za-z_]\w*)`)
)

// chainUsesTaint is evidenceUsesTaint without a regexp compile per name:
// identifiers are tokenized once per statement.
func chainUsesTaint(statement string, tainted map[string]bool) bool {
	if len(tainted) == 0 {
		return false
	}
	normalized := strings.ToLower(normalizeSourceText(statement))
	// Identifiers inside string literals and comments are not variable uses
	// (single-letter names would otherwise match "q" in getParameter("q")).
	tokens := map[string]bool{}
	for _, token := range chainIdentifierPattern.FindAllString(strings.ToLower(sinkCodeMask(statement)), -1) {
		tokens[token] = true
	}
	// String interpolation is a real use: JS/Groovy ${x}, Python f"{x}",
	// PHP "$x".
	for _, match := range chainInterpolationPattern.FindAllStringSubmatch(statement, -1) {
		for _, token := range chainIdentifierPattern.FindAllString(strings.ToLower(firstNonEmpty(match[1], match[2], match[3], match[4])), -1) {
			tokens[token] = true
		}
	}
	for name := range tainted {
		if strings.ContainsAny(name, ".(") {
			if strings.Contains(normalized, name) {
				return true
			}
			continue
		}
		if tokens[name] {
			return true
		}
	}
	return false
}

func chainProofCategory(finding models.Finding) (string, string) {
	key, _ := findingTaxonomy(finding)
	return key, normalizeSecurityModelCategory(key)
}

var intrinsicProofPatterns = map[string]*regexp.Regexp{
	"class:cryptography":           regexp.MustCompile(`(?i)\b(MD5|SHA-?1|DESede|DES|RC4|RC2|Blowfish)\b|/ECB/|"ECB|NoPadding|PKCS1Padding|getInstance\s*\(\s*"(?:AES|DES)"\s*\)`),
	"class:weak_random":            regexp.MustCompile(`\bnew\s+Random\s*\(|Math\.random\s*\(|\brandom\.(?:random|randint|choice)\s*\(|\bmt_rand\s*\(|\brand\s*\(\s*\)|math/rand`),
	"class:certificate_validation": regexp.MustCompile(`(?i)TrustAll|X509TrustManager|checkServerTrusted|InsecureSkipVerify\s*:\s*true|verify\s*=\s*False|ALLOW_ALL_HOSTNAME_VERIFIER|NoopHostnameVerifier|rejectUnauthorized\s*:\s*false|CERT_NONE`),
	"class:cookie_security":        regexp.MustCompile(`(?i)setSecure\s*\(\s*false|setHttpOnly\s*\(\s*false|secure\s*[:=]\s*false|httpOnly\s*[:=]\s*false|SameSite\s*=\s*None`),
	"class:hardcoded_crypto_key":   regexp.MustCompile(`(?i)(SecretKeySpec|key|secret|iv)\s*[\(=:,]\s*["'][^"']{6,}["']|getBytes\s*\(`),
}

// verify computes the proof for one finding.
func (c *chainProofChecker) verify(finding models.Finding) chainProofResult {
	key, category := chainProofCategory(finding)
	result := chainProofResult{Status: proofStatusUnknown, Version: chainProofVersion, Category: category}
	if key == "class:secret_exposure" {
		if findingHasStableSecretToolEvidence(finding) {
			result.Status, result.Reason = proofStatusVerified, "专用敏感信息工具已证明凭据值位于报告行"
			return result
		}
		result.Reason = "缺少逐行凭据值证明"
		return result
	}
	if pattern, ok := intrinsicProofPatterns[key]; ok {
		node, problem := c.locate(chainProofNode{File: finding.FilePath, Line: finding.LineNumber, Statement: firstNonEmpty(finding.CodeSnippet, finding.Sink)})
		if problem == "" && pattern.MatchString(node.Statement) {
			result.Status, result.Reason = proofStatusVerified, fmt.Sprintf("固有弱点语句位于 %s:%d 并匹配该类别的危险原语", node.File, node.Line)
			return result
		}
		lines, ok := c.lines(finding.FilePath)
		if ok && finding.LineNumber > 0 && finding.LineNumber <= len(lines) && pattern.MatchString(lines[finding.LineNumber-1]) {
			result.Status, result.Reason = proofStatusVerified, fmt.Sprintf("固有弱点语句位于 %s:%d 并匹配该类别的危险原语", finding.FilePath, finding.LineNumber)
			return result
		}
		result.Reason = "报告行未匹配该类别的危险原语"
		return result
	}
	if !findingRequiresTaintEvidence(key) {
		result.Status, result.Reason = proofStatusNotApplicable, "非传统污点类别（业务逻辑/配置/依赖）不适用数据流证明"
		return result
	}
	var nodes []chainProofNode
	for _, raw := range modelChainNodesToAgent(finding.ChainNodes) {
		role := strings.ToLower(strings.TrimSpace(raw.Role))
		if role != "source" && role != "propagation" && role != "sink" {
			continue
		}
		nodes = append(nodes, chainProofNode{Role: role, Name: raw.Name, File: firstNonEmpty(raw.FilePath, finding.FilePath), Line: raw.Line, Statement: raw.Evidence})
	}
	if len(nodes) < 2 || nodes[0].Role != "source" || nodes[len(nodes)-1].Role != "sink" {
		result.Reason = "链路节点不完整（需要从 source 开始、以 sink 结束）"
		return result
	}
	for i := range nodes {
		located, problem := c.locate(nodes[i])
		switch problem {
		case "":
			nodes[i] = located
			nodes[i].Function = c.function(located)
		case "not_in_source":
			result.Status = proofStatusBroken
			result.Break = &chainProofBreak{Kind: "node_not_in_source", Node: fmt.Sprintf("%s %s:%d", nodes[i].Role, nodes[i].File, nodes[i].Line), Detail: truncateSinkEvidence(nodes[i].Statement)}
			result.Reason = "链路节点引用的语句在原始源码中不存在"
			return result
		default:
			result.Reason = "无法读取节点源码：" + problem
			return result
		}
	}
	source, sink := nodes[0], nodes[len(nodes)-1]
	sourceRecognized := defaultFlowSourcePattern.MatchString(source.Statement) || len(c.library.matchingSources(source.File, source.Statement)) > 0
	sinkRecognized := taintSinkEvidenceMatches(key, sink.Statement, sink.File) || stringSliceContainsFold(c.library.matchingSinks(sink.File, sink.Statement), category)
	state := &chainTaintState{tainted: map[string]bool{}, sanitized: map[string]bool{}}
	if assigned := assignedIdentifier(source.Statement); assigned != "" {
		state.add(assigned)
	}
	if looksLikeFunctionDeclaration(source.Statement) || strings.Contains(source.Statement, "@") {
		for _, parameter := range inferredParameterNames(source.Statement) {
			state.add(parameter)
		}
	}
	for _, identifier := range taintIdentifiers(source.Name) {
		state.add(identifier)
	}
	if normalized := strings.ToLower(normalizeSourceText(source.Name)); strings.Contains(normalized, "(") || strings.Contains(normalized, ".") {
		state.tainted[normalized] = true
	}
	for i := 0; i+1 < len(nodes); i++ {
		from, to := nodes[i], nodes[i+1]
		edge := fmt.Sprintf("%s:%d -> %s:%d", from.File, from.Line, to.File, to.Line)
		sameFunction := from.Function.Status == "complete" && to.Function.Status == "complete" &&
			normalizeRelativePath(from.File) == normalizeRelativePath(to.File) && from.Function.StartLine == to.Function.StartLine
		if !sameFunction {
			if !c.crossFunctionEdge(category, from, to, state) {
				result.Reason = "跨函数边未能由调用点实参映射证实：" + edge
				return result
			}
			from = chainProofNode{File: to.File, Line: to.Function.StartLine, Function: to.Function}
			if to.Function.Status != "complete" {
				result.Reason = "被调函数边界未知：" + edge
				return result
			}
		}
		lines, _ := c.lines(to.File)
		if to.Line < from.Line {
			result.Reason = "节点顺序与源码行序相反（可能经由循环），无法逐行证明：" + edge
			return result
		}
		for number := from.Line; number < to.Line && number <= len(lines); number++ {
			c.step(to.File, category, lines[number-1], state)
		}
		stripped, sanitizers := c.stripSanitizedCalls(to.File, category, to.Statement)
		if chainUsesTaint(stripped, state.tainted) {
			c.step(to.File, category, to.Statement, state)
			result.CheckedEdges++
			continue
		}
		if chainUsesTaint(to.Statement, state.tainted) || chainUsesTaint(to.Statement, state.sanitized) {
			for _, id := range sanitizers {
				state.sanitizers = appendUniqueString(state.sanitizers, id)
			}
			result.Status = proofStatusBroken
			result.Sanitizers = state.sanitizers
			result.Break = &chainProofBreak{Kind: "sanitized", Node: fmt.Sprintf("%s %s:%d", to.Role, to.File, to.Line), Detail: "到达该语句的值已经过该类别的净化函数：" + strings.Join(state.sanitizers, ",")}
			result.Reason = "外部输入在到达危险操作前经过了该漏洞类别的净化/强类型转换"
			return result
		}
		if findingTaintEvidenceStateFor(finding, key).Connected {
			// The model-cited propagation connects by identifiers; the
			// statement walk may have missed a construct. Not a definite break.
			result.Reason = "逐行推导与链路节点的标识符连通性结论不一致：" + edge
			return result
		}
		result.Status = proofStatusBroken
		result.Break = &chainProofBreak{Kind: "no_dataflow", Node: fmt.Sprintf("%s %s:%d", to.Role, to.File, to.Line), Detail: "函数体内逐行推导后，该语句未使用任何受污染变量：" + truncateSinkEvidence(strings.TrimSpace(to.Statement))}
		result.Reason = "同一函数内未能推导出从上一节点到该节点的数据流"
		return result
	}
	switch {
	case !sourceRecognized:
		result.Reason = "数据流已逐行证实，但 source 语句不匹配已知外部输入模型"
	case !sinkRecognized:
		result.Reason = "数据流已逐行证实，但 sink 语句不匹配该类别的危险操作模型"
	default:
		result.Status = proofStatusVerified
		result.Reason = fmt.Sprintf("已在原始源码中逐行证实 %d 条链路边，未经过该类别净化函数", result.CheckedEdges)
	}
	return result
}

// crossFunctionEdge maps a tainted call-site argument to the callee parameter.
func (c *chainProofChecker) crossFunctionEdge(category string, from, to chainProofNode, state *chainTaintState) bool {
	if to.Function.Status != "complete" {
		return false
	}
	declaration := strings.SplitN(strings.TrimSpace(to.Function.Code), "\n", 2)[0]
	for _, line := range strings.Split(to.Function.Code, "\n") {
		if strings.Contains(line, "(") {
			declaration = line
			break
		}
	}
	name := firstNonEmpty(to.Function.Name, inferredCallName(declaration))
	name = name[strings.LastIndex(name, ".")+1:]
	parameters := inferredParameterNames(declaration)
	if name == "" || len(parameters) == 0 {
		return false
	}
	args := callArgumentsForName(from.Statement, name)
	if len(args) == 0 || len(args) != len(parameters) {
		return false
	}
	mapped := false
	for i, arg := range args {
		stripped, _ := c.stripSanitizedCalls(to.File, category, arg)
		if chainUsesTaint(stripped, state.tainted) {
			state.add(parameters[i])
			mapped = true
		}
	}
	return mapped
}

// applyChainProofs records proofs on verdicts that claim a vulnerability and
// downgrades model confirmations whose chain is definitely broken.
func applyChainProofs(rootPath string, findings []models.Finding, library *securityModelLibrary, noop *noopSanitizerIndex) ([]models.Finding, map[string]int) {
	counts := map[string]int{}
	checker := newChainProofChecker(rootPath, library)
	checker.noop = noop
	for i := range findings {
		verification := normalizeAgentVerificationStatus(findings[i].VerificationStatus)
		if verification != "confirmed" && verification != "not_required" {
			continue
		}
		result := checker.verify(findings[i])
		counts[result.Status]++
		metadata := findingMetadataObject(findings[i].FindingMetadata)
		metadata["deterministic_proof"] = chainProofMetadata(result)
		findings[i].FindingMetadata = marshalFindingObject(metadata)
		if result.Status != proofStatusBroken || verification != "confirmed" || strings.TrimSpace(findings[i].VerificationMethod) == HumanReviewVerificationMethod {
			continue
		}
		counts["downgraded"]++
		findings[i].VerificationStatus = "needs_review"
		if strings.EqualFold(findings[i].Status, "confirmed") {
			findings[i].Status = "open"
		}
		findings[i].IsVerified = false
		request := fmt.Sprintf("chain_proof_break:%s:%s", result.Break.Kind, result.Break.Node)
		findings[i].MissingEvidence = marshalFindingList(appendUniqueFindingString(parseFindingStringList(findings[i].MissingEvidence), request))
		findings[i].VerificationReason = appendTextBlock(findings[i].VerificationReason, "确定性链路检查未通过（"+result.Reason+"）："+result.Break.Detail+"。需核对该节点的原始源码后再确认。")
	}
	return findings, counts
}

func chainProofMetadata(result chainProofResult) map[string]interface{} {
	section := map[string]interface{}{"status": result.Status, "version": result.Version, "category": result.Category, "reason": result.Reason, "checked_edges": result.CheckedEdges}
	if result.Break != nil {
		section["break"] = map[string]interface{}{"kind": result.Break.Kind, "node": result.Break.Node, "detail": result.Break.Detail}
	}
	if len(result.Sanitizers) > 0 {
		section["sanitizers"] = result.Sanitizers
	}
	return section
}
