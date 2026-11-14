import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import test from 'node:test'
import ts from 'typescript'

const source = await readFile(new URL('./scanProgress.ts', import.meta.url), 'utf8')
const { outputText } = ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } })
const { scanLLMProgress, scanOverallProgress } = await import(`data:text/javascript;base64,${Buffer.from(outputText).toString('base64')}`)

const event = (agent, type, metadata = {}, minute = 0, status = 'completed') => ({
  agent_id: agent,
  event_type: type,
  status,
  metadata,
  created_at: `2026-11-13T01:${String(minute).padStart(2, '0')}:00Z`,
})

test('multi-repo scanner/analyzer/confirmer re-entry unmarks stageCompleted after repo 1 completion', () => {
  const events = [
    event('scanner', 'agent_start', {}, 1, 'started'),
    event('scanner', 'scanner_batch', { planned_inputs: 50, completed_inputs: 50, active_units: 0 }, 2, 'completed'),
    event('scanner', 'agent_complete', { planned_inputs: 50 }, 3, 'completed'),
    event('analyzer', 'agent_start', {}, 4, 'started'),
    event('analyzer', 'analyzer_batch', { planned_inputs: 12, completed_inputs: 12, active_units: 0 }, 5, 'completed'),
    event('analyzer', 'agent_complete', {}, 6, 'completed'),
    event('confirmer', 'agent_start', {}, 7, 'started'),
    event('confirmer', 'confirmer_batch', { planned_inputs: 4, completed_inputs: 4, active_units: 0 }, 8, 'completed'),
    event('confirmer', 'agent_complete', {}, 9, 'completed'),
  ]

  const afterRepo1 = scanLLMProgress({ agent_events: events })
  assert.equal(afterRepo1.stages.scanner.stageCompleted, true)
  assert.equal(afterRepo1.stages.analyzer.stageCompleted, true)
  assert.equal(afterRepo1.stages.confirmer.stageCompleted, true)
  assert.equal(afterRepo1.overallPercent, 78)

  // Repo 2 starts scanner
  events.push(event('scanner', 'agent_start', {}, 10, 'started'))
  const repo2ScannerStart = scanLLMProgress({ agent_events: events })
  assert.equal(repo2ScannerStart.stages.scanner.stageCompleted, false)
  assert.ok(repo2ScannerStart.stages.scanner.percent < 100)
  assert.equal(repo2ScannerStart.current.key, 'scanner')
  assert.ok(repo2ScannerStart.overallPercent < 78)

  // Repo 2 emits scanner_batch with active progress (status 'completed' for the batch unit)
  events.push(event('scanner', 'scanner_batch', { planned_inputs: 40, completed_inputs: 10, active_units: 2 }, 11, 'completed'))
  const repo2ScannerBatch = scanLLMProgress({ agent_events: events })
  assert.equal(repo2ScannerBatch.stages.scanner.stageCompleted, false)
  assert.equal(repo2ScannerBatch.stages.scanner.planned, 40)
  assert.equal(repo2ScannerBatch.stages.scanner.processed, 10)
  assert.equal(repo2ScannerBatch.stages.scanner.percent, 25)
  assert.equal(repo2ScannerBatch.current.key, 'scanner')
  assert.equal(scanOverallProgress({ status: 'running', phase: 'analysis', agent_events: events }), 47)

  // Repo 2 finishes scanner, enters analyzer
  events.push(event('scanner', 'agent_complete', {}, 12, 'completed'))
  events.push(event('analyzer', 'agent_start', {}, 13, 'started'))
  events.push(event('analyzer', 'analyzer_batch', { planned_inputs: 20, completed_inputs: 5, active_units: 1 }, 14, 'running'))
  const repo2Analyzer = scanLLMProgress({ agent_events: events })
  assert.equal(repo2Analyzer.stages.scanner.stageCompleted, true)
  assert.equal(repo2Analyzer.stages.analyzer.stageCompleted, false)
  assert.equal(repo2Analyzer.stages.analyzer.percent, 25)
  assert.equal(repo2Analyzer.current.key, 'analyzer')
  assert.equal(repo2Analyzer.overallPercent, 63)

  // Repo 2 finishes analyzer, enters confirmer
  events.push(event('analyzer', 'agent_complete', {}, 15, 'completed'))
  events.push(event('confirmer', 'agent_start', {}, 16, 'started'))
  events.push(event('confirmer', 'confirmer_batch', { planned_inputs: 10, completed_inputs: 4, active_units: 2 }, 17, 'completed'))
  const repo2Confirmer = scanLLMProgress({ agent_events: events })
  assert.equal(repo2Confirmer.stages.analyzer.stageCompleted, true)
  assert.equal(repo2Confirmer.stages.confirmer.stageCompleted, false)
  assert.equal(repo2Confirmer.stages.confirmer.percent, 40)
  assert.equal(repo2Confirmer.current.key, 'confirmer')
  assert.equal(repo2Confirmer.overallPercent, 74)

  // Repo 2 finishes confirmer
  events.push(event('confirmer', 'agent_complete', {}, 18, 'completed'))
  const afterRepo2 = scanLLMProgress({ agent_events: events })
  assert.equal(afterRepo2.stages.confirmer.stageCompleted, true)
  assert.equal(afterRepo2.stages.confirmer.percent, 100)
  assert.equal(afterRepo2.overallPercent, 78)
})

test('multi-repo batch/progress events without agent_start unmark stageCompleted when work is active', () => {
  const events = [
    event('scanner', 'scanner_batch', { planned_inputs: 20, completed_inputs: 20, active_units: 0 }, 1, 'completed'),
    event('scanner', 'agent_complete', {}, 2, 'completed'),
    event('analyzer', 'analyzer_progress', { planned_inputs: 8, completed_inputs: 8, active_units: 0 }, 3, 'completed'),
    event('analyzer', 'agent_complete', {}, 4, 'completed'),
    event('confirmer', 'confirmer_progress', { planned_inputs: 4, completed_inputs: 4, active_units: 0 }, 5, 'completed'),
    event('confirmer', 'agent_complete', {}, 6, 'completed'),
  ]

  // Repo 2 scanner_batch arrives directly without agent_start
  events.push(event('scanner', 'scanner_batch', { planned_inputs: 30, completed_inputs: 6, active_units: 1 }, 7, 'completed'))
  const pScanner = scanLLMProgress({ agent_events: events })
  assert.equal(pScanner.stages.scanner.stageCompleted, false)
  assert.equal(pScanner.stages.scanner.percent, 20)
  assert.equal(pScanner.current.key, 'scanner')

  // Repo 2 analyzer_progress with total_dynamic=true unmarks analyzer even when completed == planned so far
  events.push(event('scanner', 'agent_complete', {}, 8, 'completed'))
  events.push(event('analyzer', 'analyzer_progress', { planned_inputs: 5, completed_inputs: 5, active_units: 0, total_dynamic: true }, 9, 'completed'))
  const pAnalyzer = scanLLMProgress({ agent_events: events })
  assert.equal(pAnalyzer.stages.analyzer.stageCompleted, false)
  assert.equal(pAnalyzer.stages.analyzer.percent, 99)
  assert.equal(pAnalyzer.current.key, 'analyzer')

  // Repo 2 confirmer_batch with remaining inputs unmarks confirmer
  events.push(event('analyzer', 'agent_complete', {}, 10, 'completed'))
  events.push(event('confirmer', 'confirmer_batch', { planned_inputs: 10, completed_inputs: 3 }, 11, 'completed'))
  const pConfirmer = scanLLMProgress({ agent_events: events })
  assert.equal(pConfirmer.stages.confirmer.stageCompleted, false)
  assert.equal(pConfirmer.stages.confirmer.percent, 30)
  assert.equal(pConfirmer.current.key, 'confirmer')
})

test('trailing status-only and final completed counter events after agent_complete keep stageCompleted true', () => {
  const p = scanLLMProgress({
    agent_events: [
      event('scanner', 'scanner_batch', { planned_inputs: 20, completed_inputs: 20, active_units: 0 }, 1, 'completed'),
      event('scanner', 'agent_complete', { planned_inputs: 20 }, 2, 'completed'),
      event('scanner', 'orchestrator_stage_checkpoint', { findings: 5 }, 3, 'completed'),
      event('scanner', 'status', {}, 4, 'running'),
      event('analyzer', 'analyzer_progress', { planned_inputs: 10, completed_inputs: 10, active_units: 0 }, 5, 'completed'),
      event('analyzer', 'agent_complete', {}, 6, 'completed'),
      event('analyzer', 'analyzer_progress', { planned_inputs: 10, completed_inputs: 10, active_units: 0 }, 7, 'completed'),
    ],
  })
  assert.equal(p.stages.scanner.stageCompleted, true)
  assert.equal(p.stages.scanner.percent, 100)
  assert.equal(p.stages.analyzer.stageCompleted, true)
  assert.equal(p.stages.analyzer.percent, 100)
})

test('multi-repo perspective re-entry resets prior scanner-driven completion until repo 2 completes', () => {
  const events = [
    event('scanner', 'scanner_perspective', { unit_id: 'perspective/authz/1/001', planned_inputs: 64, completed_inputs: 3 }, 1, 'completed'),
    event('scanner', 'agent_complete', { planned_inputs: 100 }, 2, 'completed'),
  ]
  assert.equal(scanLLMProgress({ agent_events: events }).stages.perspective.stageCompleted, true)

  events.push(event('scanner', 'agent_start', {}, 3, 'started'))
  events.push(event('scanner', 'scanner_batch', { planned_inputs: 20, completed_inputs: 20, active_units: 0 }, 4, 'completed'))
  events.push(event('scanner', 'scanner_perspective', { unit_id: 'perspective/authz/1/002', planned_inputs: 25, completed_inputs: 5, active_units: 1 }, 5, 'completed'))
  const repo2Perspective = scanLLMProgress({ agent_events: events })
  assert.equal(repo2Perspective.stages.perspective.stageCompleted, false)
  assert.equal(repo2Perspective.stages.perspective.percent, 20)
  assert.equal(repo2Perspective.current.key, 'perspective')

  events.push(event('scanner', 'agent_complete', { planned_inputs: 20 }, 6, 'completed'))
  assert.equal(scanLLMProgress({ agent_events: events }).stages.perspective.stageCompleted, true)
})
