// Scan health report (backend: internal/services/scan/scan_health.go), stored
// in quality_metrics_json.scan_health when an agent scan finishes.

export type ScanHealthLevel = 'high' | 'medium' | 'info'

export interface ScanHealthAlert {
  level: ScanHealthLevel | string
  kind: string
  title: string
  detail?: string
  examples?: string[]
}

export interface ScanHealthCount {
  key: string
  count: number
  previous: number
  examples?: string[]
}

export interface ScanHealthVerdicts {
  class: string
  confirmed: number
  rejected: number
  review: number
  previous_confirmed: number
  previous_rejected: number
  previous_review: number
  drifted: boolean
  previous_compared: boolean
}

export interface ScanHealthStage {
  name: string
  minutes: number
  previous_minutes: number
  active_minutes?: number
  upstream_wait_minutes?: number
  span_minutes?: number
}

export interface ScanHealthStageRow {
  name: string
  activeMinutes: number
  previousMinutes: number
  upstreamWaitMinutes: number
  spanMinutes: number
  showUpstreamWait: boolean
  upstreamWaitLabel: string
}

export interface ScanHealthFactItem {
  fact_key: string
  category: string
  affected_count: number
  examples?: string[]
  suggested_invariant: string
}

export interface ScanHealthReport {
  version: string
  task_id: string
  previous_task_id?: string
  previous_hidden?: boolean
  alerts: ScanHealthAlert[]
  verdicts?: ScanHealthVerdicts[]
  recovery_stops?: ScanHealthCount[]
  business_chains?: { total: number; incomplete: number; previous_incomplete: number; calls: number; previous_calls: number }
  lookup_violations?: ScanHealthCount[]
  repeated_lookups?: ScanHealthCount
  open_gap_categories?: ScanHealthCount[]
  integrity_reopened?: ScanHealthCount
  contract_overrides?: ScanHealthCount
  deployment_facts_checklist?: ScanHealthFactItem[]
  verdict_change_count?: number
  stages?: ScanHealthStage[]
  markdown?: string
}

export function scanHealthReport(qualityMetrics: any): ScanHealthReport | null {
  const report = qualityMetrics?.scan_health
  if (!report || typeof report !== 'object' || !Array.isArray(report.alerts)) return null
  return report as ScanHealthReport
}

export function scanHealthLevelCounts(report: ScanHealthReport | null): Record<ScanHealthLevel, number> {
  const counts: Record<ScanHealthLevel, number> = { high: 0, medium: 0, info: 0 }
  for (const alert of report?.alerts || []) {
    if (alert.level === 'high' || alert.level === 'medium' || alert.level === 'info') counts[alert.level] += 1
  }
  return counts
}

// Headline numbers: unfinished recoveries end with "（未完成）" on the backend.
export function scanHealthHeadline(report: ScanHealthReport | null) {
  const sum = (items?: ScanHealthCount[]) => (items || []).reduce((total, item) => total + Number(item.count || 0), 0)
  return {
    recoveryIncomplete: sum((report?.recovery_stops || []).filter((item) => item.key.endsWith('（未完成）'))),
    chainsIncomplete: Number(report?.business_chains?.incomplete || 0),
    chainsTotal: Number(report?.business_chains?.total || 0),
    lookupViolations: sum(report?.lookup_violations),
    verdictChanges: Number(report?.verdict_change_count || 0),
  }
}

// Drifted classes first, then the largest; at most limit rows.
export function scanHealthVerdictRows(report: ScanHealthReport | null, limit = 12): ScanHealthVerdicts[] {
  const rows = [...(report?.verdicts || [])]
  const total = (row: ScanHealthVerdicts) => row.confirmed + row.rejected + row.review
  rows.sort((a, b) => Number(b.drifted) - Number(a.drifted) || total(b) - total(a) || a.class.localeCompare(b.class))
  return rows.slice(0, limit)
}

export function scanHealthStageRows(report: ScanHealthReport | null): ScanHealthStageRow[] {
  return (report?.stages || []).map((stage) => {
    const activeMinutes = typeof stage.active_minutes === 'number' ? stage.active_minutes : Number(stage.minutes || 0)
    const upstreamWaitMinutes = Number(stage.upstream_wait_minutes || 0)
    const previousMinutes = Number(stage.previous_minutes || 0)
    const spanMinutes = typeof stage.span_minutes === 'number' ? stage.span_minutes : activeMinutes + upstreamWaitMinutes
    const showUpstreamWait = upstreamWaitMinutes >= 5
    return {
      name: stage.name,
      activeMinutes,
      previousMinutes,
      upstreamWaitMinutes,
      spanMinutes,
      showUpstreamWait,
      upstreamWaitLabel: showUpstreamWait ? `等待上游 ${upstreamWaitMinutes.toFixed(1)} 分钟` : '',
    }
  })
}

export function scanHealthContractOverrides(report: ScanHealthReport | null): ScanHealthCount | null {
  const item = report?.contract_overrides
  if (!item || Number(item.count || 0) <= 0) return null
  return item
}

export function scanHealthChecklistInvariants(report: ScanHealthReport | null, adopted?: ReadonlySet<string>): string[] {
  const seen = new Set<string>()
  const out: string[] = []
  for (const item of report?.deployment_facts_checklist || []) {
    const text = String(item?.suggested_invariant || '').trim()
    if (!text || seen.has(text) || adopted?.has(text)) continue
    seen.add(text)
    out.push(text)
  }
  return out
}
