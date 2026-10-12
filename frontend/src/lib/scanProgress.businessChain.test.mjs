import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import test from 'node:test'
import ts from 'typescript'

// Exercise the production helper without introducing a browser/test dependency.
const source = await readFile(new URL('./scanProgress.ts', import.meta.url), 'utf8')
const { outputText } = ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } })
const { scanLLMProgress } = await import(`data:text/javascript;base64,${Buffer.from(outputText).toString('base64')}`)
const event = (agent, metadata, minute, type = 'progress') => ({ agent_id: agent, event_type: type, status: 'running', metadata, created_at: `2026-10-08T01:${String(minute).padStart(2, '0')}:00Z` })

test('business-chain counters never replace source counters or report premature completion', () => {
  const task = { agent_events: [
    event('business_chain', { planned_inputs: 10, stage_finished: false }, 0),
    event('scanner', { planned_inputs: 100, completed_inputs: 100 }, 1),
    event('business_chain', { planned_inputs: 10, completed_inputs: 3, failed_inputs: 1, active_units: 2, stage_finished: false }, 2),
  ] }
  const p = scanLLMProgress(task)
  assert.equal(p.stages.scanner.completed, 100)
  assert.equal(p.stages.scanner.planned, 100)
  assert.equal(p.stages.business_chain.processed, 4)
  assert.equal(p.stages.business_chain.failed, 1)
  assert.equal(p.current.key, 'business_chain')
  assert.equal(p.stages.business_chain.stageCompleted, false)
  assert.ok(p.overallPercent < 60)
  task.agent_events.push(event('business_chain', { planned_inputs: 10, completed_inputs: 9, failed_inputs: 1, active_units: 0, stage_finished: true }, 3))
  const done = scanLLMProgress(task)
  assert.equal(done.stages.business_chain.stageCompleted, true)
  assert.equal(done.stages.business_chain.failed, 1)
  assert.equal(done.stages.business_chain.completed, 9)
})

test('old tasks retain the three-stage progress calculation', () => {
  const p = scanLLMProgress({ agent_events: [event('scanner', { planned_inputs: 100, completed_inputs: 50 }, 1)] })
  assert.equal(p.stages.business_chain.planned, 0)
  assert.equal(p.overallPercent, 51)
})
