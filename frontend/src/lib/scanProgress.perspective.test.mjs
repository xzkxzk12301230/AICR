import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import test from 'node:test'
import ts from 'typescript'

// Exercise the production helper without introducing a browser/test dependency.
const source = await readFile(new URL('./scanProgress.ts', import.meta.url), 'utf8')
const { outputText } = ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } })
const { scanLLMProgress } = await import(`data:text/javascript;base64,${Buffer.from(outputText).toString('base64')}`)
const event = (type, metadata, minute, agent = 'scanner') => ({ agent_id: agent, event_type: type, status: 'completed', metadata, created_at: `2026-10-13T08:${String(minute).padStart(2, '0')}:00Z` })

// 2026-10-13 java scan: 232/232 source chunks finished, then the perspective
// re-audit reported x/64 requests through the same scanner events, so the page
// showed "LLM 源码扫描 1/64" until the final agent_complete restored 232.
for (const [name, perspectiveType] of [['current backend', 'scanner_perspective'], ['older backend', 'scanner_batch']]) {
  test(`perspective requests never replace source chunk counters (${name})`, () => {
    const task = { agent_events: [
      event('scanner_batch', { unit_id: 'batch-15', planned_inputs: 232, completed_inputs: 232, findings_total: 45 }, 1),
      event(perspectiveType, { unit_id: 'perspective/authz/1/001', planned_inputs: 64, completed_inputs: 10, failed_inputs: 1, active_units: 5 }, 2),
    ] }
    const p = scanLLMProgress(task)
    assert.equal(p.stages.scanner.planned, 232)
    assert.equal(p.stages.scanner.processed, 232)
    assert.equal(p.stages.scanner.findings, 45)
    assert.equal(p.stages.perspective.planned, 64)
    assert.equal(p.stages.perspective.processed, 11)
    assert.equal(p.stages.perspective.label, 'LLM 专项视角补扫')
    assert.equal(p.current.key, 'perspective')
    assert.equal(p.stages.perspective.stageCompleted, false)

    task.agent_events.push(event(perspectiveType, { unit_id: 'perspective/authz/2/064', planned_inputs: 64, completed_inputs: 63, failed_inputs: 1 }, 3))
    assert.equal(scanLLMProgress(task).stages.perspective.stageCompleted, true)
    assert.equal(scanLLMProgress(task).stages.scanner.planned, 232)
  })
}

test('the scanner agent completing also completes an unfinished perspective pass', () => {
  const task = { agent_events: [
    event('scanner_perspective', { unit_id: 'perspective/injection/1/003', planned_inputs: 64, completed_inputs: 3 }, 1),
    event('agent_complete', { planned_inputs: 232 }, 2),
  ] }
  const p = scanLLMProgress(task)
  assert.equal(p.stages.perspective.stageCompleted, true)
  assert.equal(p.stages.scanner.planned, 232)
})
