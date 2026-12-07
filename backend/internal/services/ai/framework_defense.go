package ai

import "strings"

const FrameworkDefensePolicy = "path-context-guards-v1"

const frameworkDefenseContract = `FRAMEWORK DEFENSE APPLICABILITY (mandatory):
Before confirming, inspect the strongest relevant protection in the supplied original source, including inherited/global registrations when they actually apply. Before rejecting, show its activation, exact protected argument/object, control-flow order and matching sink/output context. A guard name, nearby return/throw, framework default or unrelated safe sibling is not proof. Preserve proven effective guards as defense/guard chain_nodes; explain bypasses against that exact guard. Unknown applicability requires a targeted source request, not an invented bypass or automatic confirmation.
SQL: PreparedStatement setters must bind the receiver that executes the fixed SQL. JdbcTemplate/ORM bound VALUES and MyBatis #{...} do not interpolate SQL; distinguish raw fragments, identifiers, ${...}, raw/unsafe APIs and included mapper fragments. Do not report injection solely because an input appears in a separately bound value. Examine generated SQL construction, not the method name.
XSS: check the final HTML-text, quoted-attribute, JavaScript, CSS or URL context AND that the encoded return value reaches that output without overwrite/decoding. Ignored sanitizer results and encoding another variable are ineffective. c:out/th:text/Vue text interpolation/Blade {{...}} can escape text; raw output, th:utext/v-html/{!!...!!}, URL schemes and JS contexts need their actual controls. CSP is defense in depth, not proof that injection is absent. Autoescape configuration alone does not prove that this template uses the safe primitive.
Path/URL: string prefix is not a directory boundary; normalization alone does not resolve symlinks. Check the exact path/URL used after validation, redirects and resolver/network boundaries as relevant. Do not reject based on a method named isSafe/isAllowed.
Test evidence: a generated PoC, a copied/reimplemented function, a failed request or no observed violation is not proof. Source-pinned isolated control/probe observations only support the tested route, actor, inputs and environment; they do not establish universal safety. Do not require running tests when original-source evidence already decides the claim.`

func frameworkDefenseSpecificAddenda(findings []FindingInput) string {
	// Route by SOURCE references, not model claims about the framework. These
	// are checks, never asserted facts or a generated protection verdict.
	var source strings.Builder
	for _, f := range findings {
		source.WriteString(f.FunctionCode)
		source.WriteByte('\n')
		source.WriteString(f.CodeSnippet)
		source.WriteByte('\n')
		if f.RepositoryEvidence != nil {
			for _, ref := range f.RepositoryEvidence.References {
				source.WriteString(ref.Kind)
				source.WriteByte('\n')
				source.WriteString(ref.Code)
				source.WriteByte('\n')
			}
		}
		for _, node := range f.ChainNodes {
			source.WriteString(node.FunctionCode)
			source.WriteByte('\n')
			source.WriteString(node.Evidence)
			source.WriteByte('\n')
		}
	}
	code := strings.ToLower(source.String())
	var parts []string
	if textContainsAnyAgent(code, "spring_security", "@preauthorize", "@secured", "@rolesallowed", "securityfilterchain", "@enablemethodsecurity") {
		parts = append(parts, "Spring: distinguish request matcher/filter-chain selection from method interception. Check enabled method-security annotation families, active configuration, inherited annotations, matcher ordering and proxy/self-invocation reachability. Authentication or a role annotation alone does not establish object/tenant ownership; an activated applicable authorization guard must not be ignored. Request only the missing activation/call-site evidence for this route.")
	}
	if textContainsAnyAgent(code, "laravel_", "policy_registration", "gate_registration", "available_policy", "route::", "$this->authorize", "authorizeresource") {
		parts = append(parts, "Laravel: trace the concrete route/group/controller middleware and only/except/withoutMiddleware exclusions to its handler. A Policy/Gate declaration is not invocation: inspect authorize/can/authorizeResource, binding and the actual authenticated subject and model instance. Include scoped queries/global scopes, explicit scope removal, route model binding and queued-job boundaries; do not mistake authentication for ownership.")
	}
	if textContainsAnyAgent(code, "router.use(", "app.use(", "express(", "express.router", "javascript_router") {
		parts = append(parts, "Express: reconstruct app/router mounts and their path prefixes in registration order, per-route handlers and next()/next('route')/error-handler branches. A middleware registered later, on another router/path or with a permissive branch does not guard this handler. Trace async error/return behavior and the exact subject/object check; a module exporting middleware is not evidence that it is mounted.")
	}
	if textContainsAnyAgent(code, "gin.default", "gin.engine", "echo.new", "r.use(", "e.use(") {
		parts = append(parts, "Go (Gin/Echo): distinguish global router middleware from route-specific handlers. Token/JWT extraction middleware must bind valid identity to request context; verify middleware binding before asserting unauthenticated access.")
	}
	if textContainsAnyAgent(code, "django", "fastapi", "flask", "login_required", "depends(") {
		parts = append(parts, "Python (Django/FastAPI): check middleware classes in settings.py, Depends() security schemes in FastAPI, and authentication decorators. CSRF middleware and ORM parameterized queries are active by default in Django unless raw SQL or csrf_exempt is used.")
	}
	if textContainsAnyAgent(code, "mybatis", "mapper", "selectbyid", "basemapper", "lambdaquery") {
		parts = append(parts, "MyBatis/MyBatis-Plus: LambdaQueryWrapper, QueryWrapper with eq/like, and #{...} XML parameters use JDBC PreparedStatement binding by default. Raw ${...} concatenation or manual string building requires tracing; do not flag #{...} or wrapper parameter values as injection.")
	}
	return strings.Join(parts, "\n")
}

func frameworkDefenseInstruction(findings []FindingInput) string {
	if addenda := frameworkDefenseSpecificAddenda(findings); addenda != "" {
		return frameworkDefenseContract + "\n" + addenda
	}
	return frameworkDefenseContract
}
