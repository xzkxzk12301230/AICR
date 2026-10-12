# Audit knowledge admission

Production audit guidance is defined in `internal/services/ai/audit_knowledge.go`.
It is selected by language, framework, requested dimension, file extension, and
incremental change-risk tags. Knowledge text is supporting guidance and must
never be treated as source-code evidence or reported as a finding.

## Admission workflow

1. Add new or imported material with admission status `pending`.
2. Record provenance, license, supported language/framework versions, reviewer,
   review date, and review notes.
3. Rewrite generic advice into an evidence contract: concrete checks, required
   evidence, and false-positive guards.
4. Add at least one `positive`, `negative`, and `framework_defense` benchmark.
5. Run `go test ./internal/services/ai ./internal/services/scan` and relevant
   project benchmark cases.
6. Change status to `approved` only after review. `pending` and `rejected`
   entries are excluded by `ValidateAuditKnowledgePack`.

When a language or framework major version changes, return affected packs to
`pending` until their `VersionScope`, examples, and framework-default defenses
have been revalidated.

## Initial admitted packs

- `go-core-review`
- `typescript-core-review`
- `react-review`
- `async-concurrency`
- `error-handling`
- `n-plus-one`
- `universal-quality`

The bundled security baseline in `security_knowledge.go` uses the same approval
metadata. Keyword retrieval excludes unmatched and unapproved entries.
