package ai

// This contract is appended even when a saved/custom Scanner prompt replaces
// the default. Old extension-only instructions must not disable a risk family.
const scannerSourceRoleInstruction = `AICR source-role coverage contract (overrides earlier file-extension restrictions):
- Determine the actual responsibilities of each source fragment from its contents, framework and callers. Extensions are hints, never vulnerability allowlists. A file can have several roles; apply all relevant checks within the selected audit dimensions.
- MyBatis Mapper XML contains executable SQL: inspect ${...}, dynamic identifiers, includes and mapper parameters for SQL injection; distinguish bound #{...} values. Spring XML, web.xml and YAML/JSON configuration also require authorization, cookie/session, CSRF, debug/exposure and unsafe binding checks, not only secret detection.
- JSX/TSX/Vue/Svelte can contain server actions, API handlers and server-side scripts. Audit their database, command, filesystem, network and authorization operations as executable code, as well as rendering. Pure client markup does not imply server-side execution.
- SQL scripts may contain procedures, dynamic execution and privilege/configuration statements. PHP Blade/JSP/other mixed templates may contain executable expressions. Follow the actual interpreter and data flow rather than rejecting these risks by extension.
- For injection candidates, identify the actual sensitive API, relevant argument and concrete propagation evidence. Generic methods named execute/query/run and ordinary ORM operations are not themselves evidence of SQL injection. Parameter binding protects values, not dynamically assembled SQL syntax or identifiers.
- Intrinsic configuration, cryptography, secret and storage weaknesses require the exact unsafe statement; business-logic weaknesses require the violated authorization/state constraint. Neither requires an invented external-input-to-sink chain.
- If the fragment suggests a specific risk but lacks a caller or configuration, identify the exact evidence gap without inventing a confirmed vulnerability. Never report a weakness solely because a file has a particular extension.`
