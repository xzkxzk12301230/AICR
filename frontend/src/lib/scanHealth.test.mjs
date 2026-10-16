import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import test from 'node:test'
import ts from 'typescript'

const source = await readFile(new URL('./scanHealth.ts', import.meta.url), 'utf8')
const { outputText } = ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } })
const { scanHealthReport, scanHealthLevelCounts, scanHealthHeadline, scanHealthVerdictRows } = await import(`data:text/javascript;base64,${Buffer.from(outputText).toString('base64')}`)

const verdict = (cls, confirmed, rejected, review, drifted = false) => ({ class: cls, confirmed, rejected, review, previous_confirmed: 0, previous_rejected: 0, previous_review: 0, drifted, previous_compared: true })

test('reads the report only from quality metrics that carry one', () => {
  assert.equal(scanHealthReport({}), null)
  assert.equal(scanHealthReport({ scan_health: { alerts: 'x' } }), null)
  assert.ok(scanHealthReport({ scan_health: { version: 'scan-health-v1', task_id: 't', alerts: [] } }))
})

test('headline counts unfinished recoveries and lookup violations', () => {
  const report = {
    alerts: [{ level: 'high', kind: 'verdict_drift', title: 'x' }, { level: 'medium', kind: 'chain_incomplete', title: 'y' }, { level: 'medium', kind: 'z', title: 'z' }],
    recovery_stops: [{ key: 'round_limit（未完成）', count: 3, previous: 0 }, { key: 'external_evidence_required', count: 22, previous: 1 }, { key: 'invalid_output（未完成）', count: 1, previous: 0 }],
    lookup_violations: [{ key: 'symbol_not_in_delivered_source', count: 4, previous: 0 }],
    business_chains: { total: 115, incomplete: 4, previous_incomplete: 18, calls: 542, previous_calls: 556 },
    verdict_change_count: 13,
  }
  assert.deepEqual(scanHealthLevelCounts(report), { high: 1, medium: 2, info: 0 })
  assert.deepEqual(scanHealthHeadline(report), { recoveryIncomplete: 4, chainsIncomplete: 4, chainsTotal: 115, lookupViolations: 4, verdictChanges: 13 })
})

test('drifted verdict classes come first', () => {
  const rows = scanHealthVerdictRows({ alerts: [], verdicts: [verdict('path_traversal', 0, 24, 0), verdict('object_authorization', 3, 5, 12, true), verdict('ssrf', 0, 17, 0)] }, 2)
  assert.deepEqual(rows.map((row) => row.class), ['object_authorization', 'path_traversal'])
})
