import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import test from 'node:test'
import ts from 'typescript'

const source = await readFile(new URL('./scanHealth.ts', import.meta.url), 'utf8')
const { outputText } = ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } })
const {
  scanHealthReport,
  scanHealthLevelCounts,
  scanHealthHeadline,
  scanHealthVerdictRows,
  scanHealthStageRows,
  scanHealthContractOverrides,
  scanHealthChecklistInvariants,
} = await import(`data:text/javascript;base64,${Buffer.from(outputText).toString('base64')}`)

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

test('stage rows split active minutes and surface upstream wait >= 5 minutes', () => {
  const rows = scanHealthStageRows({
    alerts: [],
    stages: [
      { name: 'Analyzer Agent', minutes: 94.2, active_minutes: 94.2, upstream_wait_minutes: 261.5, span_minutes: 355.7, previous_minutes: 88.0 },
      { name: 'Confirmer Agent', minutes: 31.4, active_minutes: 31.4, upstream_wait_minutes: 2.1, previous_minutes: 29.0 },
    ],
  })
  assert.equal(rows.length, 2)
  assert.equal(rows[0].activeMinutes, 94.2)
  assert.equal(rows[0].showUpstreamWait, true)
  assert.equal(rows[0].upstreamWaitLabel, '等待上游 261.5 分钟')
  assert.equal(rows[1].showUpstreamWait, false)
  assert.equal(rows[1].upstreamWaitLabel, '')
})

test('contract overrides and checklist invariants filter adopted rules cleanly', () => {
  assert.equal(scanHealthContractOverrides({ alerts: [], contract_overrides: { key: 'contract_overrides', count: 0, previous: 0 } }), null)
  const overrides = scanHealthContractOverrides({
    alerts: [],
    contract_overrides: { key: 'contract_overrides', count: 2, previous: 0, examples: ['invoiceController/create.js:51'] },
  })
  assert.equal(overrides?.count, 2)

  const report = {
    alerts: [],
    deployment_facts_checklist: [
      { fact_key: 'amount_positive', category: 'business_rule', affected_count: 3, suggested_invariant: '  订单金额必须大于 0  ' },
      { fact_key: 'dup', category: 'business_rule', affected_count: 1, suggested_invariant: '订单金额必须大于 0' },
      { fact_key: 'single_ledger', category: 'business_rule', affected_count: 5, suggested_invariant: '单公司管理员共享账本' },
    ],
  }
  assert.deepEqual(scanHealthChecklistInvariants(report), ['订单金额必须大于 0', '单公司管理员共享账本'])
  assert.deepEqual(scanHealthChecklistInvariants(report, new Set(['订单金额必须大于 0'])), ['单公司管理员共享账本'])
})
