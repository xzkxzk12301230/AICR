const PHASE_PROGRESS: Record<string, number> = {
  queued: 0,
  resume_queued: 0,
  planning: 5,
  source: 14,
  indexing: 28,
  rules: 38,
  scanning: 68,
  analysis: 68,
  sink_discovery: 62,
  chain_analysis: 72,
  sandbox: 80,
  verification: 90,
  verification_complete: 92,
  reporting: 96,
  resume_reporting: 96,
  completed: 100,
  warning: 100,
}

export type ScanProgressStatus = 'active' | 'exception' | 'success' | 'normal'
export type LLMStageKey = 'scanner' | 'perspective' | 'business_chain' | 'analyzer' | 'confirmer'

export interface LLMStageProgress {
  key: LLMStageKey
  label: string
  planned: number
  completed: number
  failed: number
  executionFailed: number
  inconclusive: number
  externalBlocked: number
  processed: number
  active: number
  providerActive: number
  providerQueued: number
  providerLimit: number
  findings: number
  unitIndex: number
  unitTotal: number
  percent: number
  totalDynamic: boolean
  stageCompleted: boolean
  stalled: boolean
  stalledSeconds: number
  startedAt?: string
  progressStartedAt?: string
  lastActivityAt?: string
  lastSuccessAt?: string
  throughputPerMinute?: number
  throughputCompleted: number
  throughputWindowSeconds: number
}

export interface LLMProgressSnapshot {
  available: boolean
  current?: LLMStageProgress
  stages: Record<LLMStageKey, LLMStageProgress>
  overallPercent?: number
  lastActivityAt?: string
}

const STAGE_LABELS: Record<LLMStageKey, string> = {
  scanner: 'LLM 源码扫描',
  perspective: 'LLM 专项视角补扫',
  business_chain: 'LLM 独立业务链审计',
  analyzer: 'LLM 候选分析',
  confirmer: 'LLM 独立复核',
}

function parseObject(value: any): Record<string, any> {
  if (!value) return {}
  if (typeof value === 'object' && !Array.isArray(value)) return value
  try {
    const parsed = JSON.parse(String(value))
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : {}
  } catch {
    return {}
  }
}

function eventMetadata(event: any): Record<string, any> {
  return parseObject(event?.metadata || event?.metadata_json)
}

function eventTime(event: any): number {
  const value = new Date(event?.created_at || 0).getTime()
  return Number.isFinite(value) ? value : 0
}

function taskEvents(task: any): any[] {
  const events = Array.isArray(task?.agent_events) ? task.agent_events : []
  return [...events].sort((left, right) => {
    const leftTime = eventTime(left)
    const rightTime = eventTime(right)
    if (leftTime !== rightTime) return leftTime - rightTime
    const leftSequence = Number(left?.sequence || 0)
    const rightSequence = Number(right?.sequence || 0)
    if (leftSequence !== rightSequence) return leftSequence - rightSequence
    return 0
  })
}

// The perspective re-audit reports through the Scanner agent after the source
// chunks, with its own request count. Older backends tagged it scanner_batch;
// its unit IDs still identify it, so x/64 requests never replace 232/232 chunks.
function perspectiveEvent(event: any, eventType: string): boolean {
  if (eventType === 'scanner_perspective') return true
  const metadata = eventMetadata(event)
  return metadata.pass === 'perspective' || String(metadata.unit_id || '').startsWith('perspective/')
}

function eventAgent(event: any): LLMStageKey | '' {
  const agent = String(event?.agent_id || event?.agent || '').trim().toLowerCase()
  const eventType = String(event?.event_type || event?.event || event?.type || '').trim().toLowerCase()
  if ((agent === 'scanner' || eventType.startsWith('scanner_')) && perspectiveEvent(event, eventType)) return 'perspective'
  if (agent === 'scanner' || agent === 'business_chain' || agent === 'analyzer' || agent === 'confirmer') return agent
  if (eventType.startsWith('scanner_')) return 'scanner'
  if (eventType === 'business_chain_audit') return 'business_chain'
  if (eventType.startsWith('analyzer_')) return 'analyzer'
  if (eventType.startsWith('confirmer_')) return 'confirmer'
  return ''
}

function numberValue(value: any): number {
  const parsed = Number(value || 0)
  return Number.isFinite(parsed) && parsed > 0 ? parsed : 0
}

const BOUNDED_INCONCLUSIVE_CHAIN_CODES = new Set([
  'chain_token_budget',
  'chain_request_budget',
  'chain_provider_request_budget',
  'chain_round_limit',
  'chain_call_limit',
  'chain_input_limit',
  'input_limit',
  'no_new_chain_source',
])

const HARD_EXECUTION_CHAIN_CODES = new Set([
  'checkpoint_write_failed',
  'stage_interrupted',
  'lookup_cancelled',
  'context_canceled',
  'queue_stalled',
  'provider_timeout',
  'gateway_or_transport',
  'provider_error',
  'chain_request_failed',
  'request_failed',
  'chain_source_not_in_scan',
  'chain_output_truncated',
  'invalid_chain_response',
  'invalid_check_contract',
])

function canonicalBusinessChainGapCode(rawGap: unknown): string {
  let code = String(rawGap || '').trim().split(':')[0].trim()
  while (code.startsWith('chain_repair_') || code.startsWith('chain_plan_')) {
    code = code.startsWith('chain_repair_')
      ? code.slice('chain_repair_'.length)
      : code.slice('chain_plan_'.length)
  }
  return code
}

function classifyBusinessChainJobGaps(gaps: unknown[]): 'external' | 'inconclusive' | 'execution_failed' {
  const codes = gaps
    .map((gap) => canonicalBusinessChainGapCode(gap))
    .filter((code) => code.length > 0)
  if (codes.length === 0) return 'execution_failed'
  if (codes.every((code) => code === 'chain_external_evidence_required' || code === 'external_evidence_required')) {
    return 'external'
  }
  if (codes.some((code) => code.startsWith('provider_finish_') || HARD_EXECUTION_CHAIN_CODES.has(code))) {
    return 'execution_failed'
  }
  if (codes.some((code) => BOUNDED_INCONCLUSIVE_CHAIN_CODES.has(code))) {
    return 'inconclusive'
  }
  if (codes.includes('chain_external_evidence_required') || codes.includes('external_evidence_required')) {
    return 'external'
  }
  return 'execution_failed'
}

function emptyStage(key: LLMStageKey): LLMStageProgress {
  return {
    key,
    label: STAGE_LABELS[key],
    planned: 0,
    completed: 0,
    failed: 0,
    executionFailed: 0,
    inconclusive: 0,
    externalBlocked: 0,
    processed: 0,
    active: 0,
    providerActive: 0,
    providerQueued: 0,
    providerLimit: 0,
    findings: 0,
    unitIndex: 0,
    unitTotal: 0,
    percent: 0,
    totalDynamic: false,
    stageCompleted: false,
    stalled: false,
    stalledSeconds: 0,
    throughputCompleted: 0,
    throughputWindowSeconds: 0,
  }
}

function isActiveStageEvent(
  eventType: string,
  status: string,
  metadata: Record<string, any>,
  hasCounters: boolean,
  stage: LLMStageProgress,
): boolean {
  if (eventType === 'agent_start') return true
  if (metadata.stage_finished === false) return true
  if (metadata.stage_finished === true || eventType === 'agent_complete') return false
  if (!hasCounters) return false
  if (status === 'running' || status === 'started' || status === 'stalled') return true
  if (stage.totalDynamic) return true
  if (stage.active > 0) return true
  if (stage.planned > stage.processed) return true
  return false
}

export function scanLLMProgress(task: any): LLMProgressSnapshot {
  const stages: Record<LLMStageKey, LLMStageProgress> = {
    scanner: emptyStage('scanner'),
    perspective: emptyStage('perspective'),
    business_chain: emptyStage('business_chain'),
    analyzer: emptyStage('analyzer'),
    confirmer: emptyStage('confirmer'),
  }
  const events = taskEvents(task)
  const progressSamples: Record<LLMStageKey, Array<{ processed: number; at: number }>> = {
    scanner: [],
    perspective: [],
    business_chain: [],
    analyzer: [],
    confirmer: [],
  }
  let available = false
  let lastActivityAt = ''
  let perspectiveCompletedByScanner = false
  const chainJobOutcomes = new Map<string, 'completed' | 'external' | 'inconclusive' | 'execution_failed'>()

  events.forEach((event) => {
    const key = eventAgent(event)
    if (!key) return
    const stage = stages[key]
    const metadata = eventMetadata(event)
    const eventType = String(event?.event_type || event?.event || event?.type || '').toLowerCase()
    const status = String(event?.event_status || event?.status || '').toLowerCase()
    const createdAt = event?.created_at ? String(event.created_at) : ''
    const wasCompleted = stage.stageCompleted
    if (!stage.startedAt && createdAt) stage.startedAt = createdAt
    if (createdAt) {
      stage.lastActivityAt = createdAt
      lastActivityAt = createdAt
    }
    if (status === 'completed' && createdAt) stage.lastSuccessAt = createdAt
    if (eventType === 'agent_complete') {
      stage.stageCompleted = true
      if (key === 'scanner') perspectiveCompletedByScanner = true
    }
    if (key === 'business_chain' && (eventType === 'agent_start' || (wasCompleted && metadata.stage_finished === false))) {
      chainJobOutcomes.clear()
    }
    if (key === 'business_chain') {
      const jobId = String(metadata.job_id || '').trim()
      if (jobId) {
        if (status === 'completed') {
          chainJobOutcomes.set(jobId, 'completed')
        } else if (status === 'incomplete' || status === 'failed' || (Array.isArray(metadata.gaps) && status !== 'running' && status !== 'started')) {
          const gaps = Array.isArray(metadata.gaps) ? metadata.gaps : []
          chainJobOutcomes.set(jobId, classifyBusinessChainJobGaps(gaps))
        }
      }
    }
    if (key === 'business_chain' && metadata.stage_finished === true) stage.stageCompleted = true
    if (key === 'business_chain' && metadata.stage_finished === false) stage.stageCompleted = false

    const hasExplicitSplitFailures = ['execution_failed_inputs', 'inconclusive_inputs', 'external_inputs']
      .some((field) => metadata[field] !== undefined)
    const hasCounters = ['planned_inputs', 'completed_inputs', 'failed_inputs', 'processed_inputs', 'active_units']
      .some((field) => metadata[field] !== undefined) || hasExplicitSplitFailures
    if (key === 'perspective' && (eventType === 'agent_start' || hasCounters)) {
      perspectiveCompletedByScanner = false
    }
    if (hasCounters) {
      available = true
      stage.planned = numberValue(metadata.planned_inputs)
      stage.completed = numberValue(metadata.completed_inputs)
      const rawFailed = numberValue(metadata.failed_inputs)
      if (hasExplicitSplitFailures) {
        stage.executionFailed = numberValue(metadata.execution_failed_inputs)
        stage.inconclusive = numberValue(metadata.inconclusive_inputs)
        stage.externalBlocked = numberValue(metadata.external_inputs)
      } else if (key === 'business_chain' && chainJobOutcomes.size > 0) {
        let trackedExternal = 0
        let trackedInconclusive = 0
        let trackedExecFailed = 0
        chainJobOutcomes.forEach((outcome) => {
          if (outcome === 'external') trackedExternal += 1
          else if (outcome === 'inconclusive') trackedInconclusive += 1
          else if (outcome === 'execution_failed') trackedExecFailed += 1
        })
        const trackedNonCompleted = trackedExternal + trackedInconclusive + trackedExecFailed
        stage.externalBlocked = trackedExternal
        stage.inconclusive = trackedInconclusive
        stage.executionFailed = trackedNonCompleted >= rawFailed
          ? trackedExecFailed
          : trackedExecFailed + (rawFailed - trackedNonCompleted)
      } else {
        stage.executionFailed = rawFailed
        stage.inconclusive = 0
        stage.externalBlocked = 0
      }
      stage.failed = stage.executionFailed
      const splitNonCompleted = stage.executionFailed + stage.inconclusive + stage.externalBlocked
      stage.processed = numberValue(metadata.processed_inputs) || (stage.completed + Math.max(rawFailed, splitNonCompleted))
      stage.active = numberValue(metadata.active_units)
      stage.providerActive = numberValue(metadata.provider_active)
      stage.providerQueued = numberValue(metadata.provider_queued)
      stage.providerLimit = numberValue(metadata.provider_limit)
      stage.findings = numberValue(metadata.findings_total)
      stage.unitIndex = numberValue(metadata.unit_index)
      stage.unitTotal = numberValue(metadata.unit_total)
      stage.totalDynamic = metadata.total_dynamic === true || String(metadata.total_dynamic).toLowerCase() === 'true'
      stage.stalled = status === 'stalled'
      stage.stalledSeconds = numberValue(metadata.stalled_seconds)
      if (!stage.progressStartedAt && createdAt) stage.progressStartedAt = createdAt
    }

    if (isActiveStageEvent(eventType, status, metadata, hasCounters, stage)) {
      stage.stageCompleted = false
      if (key === 'perspective') {
        stages.scanner.stageCompleted = false
      }
      if (wasCompleted) {
        progressSamples[key] = []
      }
    }

    if (hasCounters) {
      const at = eventTime(event)
      if (at > 0) progressSamples[key].push({ processed: stage.processed, at })
    }
  })

  // No agent_complete is emitted for the perspective pass itself: it is done
  // once every planned request reported, or when the Scanner agent completed.
  const perspective = stages.perspective
  if (perspective.planned > 0 && (perspective.processed >= perspective.planned || perspectiveCompletedByScanner || stages.scanner.stageCompleted)) {
    perspective.stageCompleted = true
  }

  (Object.keys(stages) as LLMStageKey[]).forEach((key) => {
    const stage = stages[key]
    if (stage.stageCompleted) {
      stage.percent = 100
      if (stage.planned === 0) stage.planned = stage.processed
    } else if (stage.planned > 0 && !stage.totalDynamic) {
      stage.percent = Math.max(0, Math.min(99, Math.round((stage.processed / stage.planned) * 100)))
    } else if (stage.planned > 0) {
      stage.percent = Math.max(0, Math.min(99, Math.round((stage.processed / stage.planned) * 100)))
    }

    // Throughput is based only on work completed inside a recent progress
    // window. Task elapsed time, lifecycle/queue time and restored checkpoints
    // must not turn one early completion into an absurd multi-year ETA.
    const samples = progressSamples[key]
    if (samples.length > 1) {
      const latest = samples[samples.length - 1]
      const cutoff = latest.at - 30 * 60 * 1000
      let baseline: { processed: number; at: number } | undefined
      for (let index = samples.length - 2; index >= 0; index -= 1) {
        const sample = samples[index]
        if (sample.at < cutoff) break
        if (sample.processed < latest.processed) baseline = sample
      }
      if (baseline) {
        const completed = latest.processed - baseline.processed
        const seconds = Math.max(1, (latest.at - baseline.at) / 1000)
        stage.throughputCompleted = completed
        stage.throughputWindowSeconds = seconds
        stage.throughputPerMinute = completed * 60 / seconds
      }
    }
  })

  let current: LLMStageProgress | undefined
  ;(['scanner', 'perspective', 'business_chain', 'analyzer', 'confirmer'] as LLMStageKey[]).forEach((key) => {
    const stage = stages[key]
    if (!stage.lastActivityAt || stage.stageCompleted) return
    if (!current || new Date(stage.lastActivityAt).getTime() >= new Date(current.lastActivityAt || 0).getTime()) current = stage
  })
  if (!current) {
    current = (['confirmer', 'analyzer', 'business_chain', 'perspective', 'scanner'] as LLMStageKey[]).map((key) => stages[key]).find((stage) => !!stage.lastActivityAt)
  }

  let overallPercent: number | undefined
  if (available) {
    const scanner = stages.scanner
    const chain = stages.business_chain
    const analyzer = stages.analyzer
    const confirmer = stages.confirmer
    if (!scanner.stageCompleted) {
      // New audits are part of discovery but have a distinct denominator.
      // Old tasks without chain work retain the existing weighting.
      const sourceShare = perspective.planned > 0
        ? scanner.percent * 0.08 + perspective.percent * 0.02
        : scanner.percent * 0.10
      overallPercent = chain.planned > 0
        ? 42 + Math.round(sourceShare + chain.percent * 0.08)
        : 42 + Math.round(scanner.percent * 0.18)
    } else if (chain.planned > 0 && !chain.stageCompleted) {
      overallPercent = 52 + Math.round(chain.percent * 0.08)
    } else if (!analyzer.stageCompleted) {
      overallPercent = 60 + Math.round(analyzer.percent * 0.12)
    } else if (!confirmer.stageCompleted) {
      overallPercent = 72 + Math.round(confirmer.percent * 0.06)
    } else {
      overallPercent = 78
    }
  }

  return { available, current, stages, overallPercent, lastActivityAt: lastActivityAt || undefined }
}

export function scanOverallProgress(task: any): number {
  if (!task) return 0
  const status = String(task.status || '').toLowerCase()
  if (status === 'completed' || status === 'completed_with_warnings') return 100
  if (status === 'failed' || status === 'cancelled') return 100

  const phase = String(task.phase || '').trim().toLowerCase()
  const total = Number(task.total_files || 0)
  const scanned = Number(task.scanned_files || 0)
  const filePercent = total > 0
    ? Math.max(0, Math.min(100, Math.round((scanned / total) * 100)))
    : 0

  // A resumed scan continues from its checkpoints: the retained counters keep
  // the pause-time progress on screen instead of looking like a restart from
  // zero while the queued execution waits to be dispatched.
  if (phase === 'resume_queued' || phase === 'resume_reporting') {
    if (phase === 'resume_reporting') return PHASE_PROGRESS.resume_reporting
    if (filePercent > 0) return Math.min(95, Math.max(8, filePercent))
    return PHASE_PROGRESS.resume_queued
  }
  if (status === 'pending') return 0

  if (phase === 'analysis' || phase === 'scanning') {
    const llmProgress = scanLLMProgress(task)
    if (llmProgress.overallPercent !== undefined) return Math.min(79, Math.max(42, llmProgress.overallPercent))
    return Math.min(59, Math.max(42, Math.round(42 + filePercent * 0.17)))
  }
  if (phase === 'indexing' && total > 0) {
    return Math.max(PHASE_PROGRESS.indexing, Math.min(36, filePercent))
  }
  if (PHASE_PROGRESS[phase] !== undefined) {
    return Math.min(99, PHASE_PROGRESS[phase])
  }
  // Paused tasks fall through with their retained counters, so a paused
  // execution keeps showing the progress it had reached.
  return Math.min(95, Math.max(8, filePercent))
}

export function scanProgressStatus(status?: string): ScanProgressStatus {
  if (status === 'failed') return 'exception'
  if (status === 'completed') return 'success'
  if (status === 'completed_with_warnings' || status === 'cancelled' || status === 'paused') return 'normal'
  return 'active'
}
