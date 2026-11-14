import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import test from 'node:test'
import ts from 'typescript'

// Exercise the production helper without introducing a browser/test dependency.
const source = await readFile(new URL('./scanProgress.ts', import.meta.url), 'utf8')
const { outputText } = ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } })
const { scanOverallProgress } = await import(`data:text/javascript;base64,${Buffer.from(outputText).toString('base64')}`)

test('resumed scans keep the retained progress instead of restarting from zero', () => {
  // A resumed execution is queued as pending/resume_queued, but its retained
  // scanned/total counters must keep the pause-time progress on screen.
  const resumed = { status: 'pending', phase: 'resume_queued', total_files: 200, scanned_files: 150 }
  assert.equal(scanOverallProgress(resumed), 75)

  // Partial counters clamp into the retained-progress band instead of zero.
  const early = { status: 'pending', phase: 'resume_queued', total_files: 500, scanned_files: 5 }
  assert.equal(scanOverallProgress(early), 8)

  // A resume without counters yet falls back to the queue baseline.
  const queued = { status: 'pending', phase: 'resume_queued', total_files: 0, scanned_files: 0 }
  assert.equal(scanOverallProgress(queued), 0)

  // Resuming from the reporting phase stays in the reporting band.
  const reporting = { status: 'pending', phase: 'resume_reporting', total_files: 200, scanned_files: 200 }
  assert.equal(scanOverallProgress(reporting), 96)

  // A brand-new pending task still starts from zero.
  const fresh = { status: 'pending', phase: 'queued', total_files: 0, scanned_files: 0 }
  assert.equal(scanOverallProgress(fresh), 0)
})

test('paused scans keep the progress they had reached', () => {
  // Paused tasks keep their phase and counters, so their progress must not
  // drop to the fallback floor while the execution is winding down.
  const pausedAnalysis = { status: 'paused', phase: 'analysis', total_files: 200, scanned_files: 200, agent_events: [] }
  const analysisPercent = scanOverallProgress(pausedAnalysis)
  assert.ok(analysisPercent >= 42, `paused analysis progress must stay in the analysis band, got ${analysisPercent}`)

  const pausedSandbox = { status: 'paused', phase: 'sandbox', total_files: 200, scanned_files: 200 }
  assert.equal(scanOverallProgress(pausedSandbox), 80)
})
