import { useEffect, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { Card, Table, Tag, Button, Progress, Space, Modal, Input, Form, Select, InputNumber, message, Steps, Row, Col, Statistic, Timeline, Tabs, Empty, Dropdown } from 'antd'
import { EyeOutlined, StopOutlined, PauseCircleOutlined, PlayCircleOutlined, ReloadOutlined, SearchOutlined, PlusOutlined, FileSearchOutlined, ClockCircleOutlined, ThunderboltOutlined, HourglassOutlined, BugOutlined, ApartmentOutlined, InfoCircleOutlined, DownloadOutlined, ScanOutlined } from '@ant-design/icons'
import PageHeader from '@/components/PageHeader'
import { LLMUsageCompact, TaskLLMUsage } from '@/components/LLMUsageSummary'
import { PageStats, StatusPill, TableToolbar } from '@/components/Pills'
import { consumeSSEStream, projectAPI, refreshAccessTokenSingleFlight, scanAPI } from '@/lib/api'
import { useAuthStore, canModifyProjects } from '@/store/auth'
import { useTranslation } from 'react-i18next'
import { DEFAULT_PAGE_SIZE_OPTIONS, useServerPagination } from '@/hooks/useServerPagination'
import { scanLLMProgress, scanOverallProgress } from '@/lib/scanProgress'

const phaseOrder = ['planning', 'source', 'indexing', 'rules', 'analysis', 'sandbox', 'verification', 'reporting', 'completed']

const scanPhasesByType: any = {
  quick: ['source', 'indexing', 'rules', 'analysis', 'verification', 'reporting', 'completed'],
  incremental: ['source', 'indexing', 'analysis', 'sandbox', 'verification', 'reporting', 'completed'],
}

const terminalStatuses = ['completed', 'completed_with_warnings', 'failed', 'cancelled']
const isCompletedStatus = (status?: string) => status === 'completed' || status === 'completed_with_warnings'

const reportFormats = {
  markdown: { label: 'Markdown', extension: 'md', contentType: 'text/markdown;charset=utf-8' },
  json: { label: 'JSON', extension: 'json', contentType: 'application/json' },
  html: { label: 'HTML', extension: 'html', contentType: 'text/html;charset=utf-8' },
  pdf: { label: 'PDF', extension: 'pdf', contentType: 'application/pdf' },
} as const

type ReportFormat = keyof typeof reportFormats

function downloadBlob(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob)
  const anchor = document.createElement('a')
  anchor.href = url
  anchor.download = filename
  document.body.appendChild(anchor)
  anchor.click()
  anchor.remove()
  URL.revokeObjectURL(url)
}

function parseJSONField(value: any) {
  if (!value) return null
  if (typeof value === 'object') return value
  try {
    return JSON.parse(String(value))
  } catch {
    return null
  }
}

function mergeScanStreamEvent(current: any, event: any) {
  if (!event || typeof event !== 'object') return current
  const eventName = String(event.event_type || event.event || event.type || '').toLowerCase()
  const isAgentEvent = String(event.scope || '').toLowerCase() === 'agent_event' || eventName.startsWith('tool_') || eventName.startsWith('phase_') || eventName === 'metrics' || eventName.startsWith('task_')
  const next = {
    ...current,
    ...event,
    scanned_files: event.scanned ?? current.scanned_files,
    total_files: event.total ?? current.total_files,
    findings: event.findings ?? current.findings,
  }
  if (!isAgentEvent) return next

  const eventRecord = {
    ...event,
    event_type: event.event_type || event.event || event.type,
    status: event.event_status || event.status,
    created_at: event.created_at || new Date().toISOString(),
  }
  const existing = Array.isArray(current?.agent_events) ? current.agent_events : []
  const isDuplicate = existing.some((item: any) => {
    if (!item) return false
    if (item.id && eventRecord.id && item.id === eventRecord.id) return true
    const itemSeq = Number(item.sequence || 0)
    const nextSeq = Number(eventRecord.sequence || 0)
    if (itemSeq > 0 && nextSeq > 0 && itemSeq === nextSeq) return true
    const itemKey = `${item.event_type || item.event || item.type || ''}|${item.created_at || ''}|${item.message || ''}`
    const nextKey = `${eventRecord.event_type || ''}|${eventRecord.created_at || ''}|${eventRecord.message || ''}`
    return itemKey === nextKey
  })
  return {
    ...next,
    // Tool completion is not scan completion. Keep the task status from the
    // last task-scoped event/GET response and append the event to the log.
    status: current.status,
    phase: event.phase || current.phase,
    agent_events: isDuplicate ? existing : [...existing, eventRecord],
  }
}

function localPreparationStages(scan: any): any[] {
  const stages = new Map<string, any>()
  for (const event of Array.isArray(scan?.agent_events) ? scan.agent_events : []) {
    if ((event.event_type || event.event) !== 'preparation_progress') continue
    const meta = parseJSONField(event.metadata_json ?? event.metadata) || {}
    if (!meta.stage) continue
    const previous = stages.get(meta.stage)
    if (previous && new Date(previous.updatedAt).getTime() > new Date(event.created_at).getTime()) continue
    stages.set(meta.stage, { ...meta, status: event.status || event.event_status, updatedAt: event.created_at })
  }
  return [...stages.values()]
}

function qualityMetricsText(task: any) {
  const metrics = parseJSONField(task?.quality_metrics_json)
  if (!metrics) return ''
  return [
    `Reportable: ${metrics.reportable_findings ?? '-'}`,
    `Sink Discovery: ${metrics.sink_discovery_findings ?? 0}`,
    `AI confirmed/rejected/review: ${metrics.ai_confirmed ?? 0}/${metrics.ai_rejected ?? 0}/${metrics.needs_review ?? 0}`,
    `AuditInfo hits: ${metrics.audit_info_hits ?? 0}`,
    `High-risk review coverage: ${Math.round(Number(metrics.review_coverage ?? 0) * 100)}%`,
  ].join('\n')
}

async function consumeScanStream(id: string, onEvent: (event: any) => void, signal: AbortSignal) {
  await consumeSSEStream({
    url: `/api/v1/scans/${encodeURIComponent(id)}/stream`,
    onEvent: (event: any) => onEvent(event),
    signal,
    getToken: () => useAuthStore.getState().token,
    refreshToken: refreshAccessTokenSingleFlight,
  })
}

export default function Scans() {
  // 安全运营只读：隐藏新建、暂停、继续、取消扫描
  const writer = canModifyProjects(useAuthStore((s) => s.user?.role))
  const { t } = useTranslation()
  const navigate = useNavigate()
  const [loading, setLoading] = useState(true)
  const [scans, setScans] = useState<any[]>([])
  const [total, setTotal] = useState(0)
  const { page, pageSize, setPage, handlePageChange } = useServerPagination(10)
  const [search, setSearch] = useState('')
  const [detailModal, setDetailModal] = useState<any>(null)
  const [createModalOpen, setCreateModalOpen] = useState(false)
  const [createSubmitting, setCreateSubmitting] = useState(false)
  const [exportingScanId, setExportingScanId] = useState<string | null>(null)
  const [, setClock] = useState(() => Date.now())
  const [projects, setProjects] = useState<any[]>([])
  const [createForm] = Form.useForm()

  const phaseInfo: any = {
    planning: { title: t('scans.phasePlanning', '任务准备'), description: t('scans.descPlanning', '初始化扫描任务'), percent: 5 },
    source: { title: t('scans.phaseSource', '代码准备'), description: t('scans.descSource', '拉取或读取项目源码'), percent: 14 },
    indexing: { title: t('scans.phaseIndexing', '文件索引'), description: t('scans.descIndexing', '收集待扫描文件'), percent: 28 },
    rules: { title: t('scans.phaseRules', '规则加载'), description: t('scans.descRules', '加载项目规则集'), percent: 38 },
    analysis: { title: t('scans.phaseAnalysis', '代码分析'), description: t('scans.descAnalysis', '执行规则与 AI 分析'), percent: 68 },
    sandbox: { title: t('scans.phaseSandbox', '沙箱扫描'), description: t('scans.descSandbox', '运行安全工具'), percent: 80 },
    verification: { title: t('scans.phaseVerification', '结果验证'), description: t('scans.descVerification', '校验和去重发现'), percent: 90 },
    reporting: { title: t('scans.phaseReporting', '报告汇总'), description: t('scans.descReporting', '统计风险与生成摘要'), percent: 96 },
    completed: { title: t('common.completed', '完成'), description: t('scans.descCompleted', '扫描任务已结束'), percent: 100 },
    warning: { title: t('common.warning', '有警告'), description: t('scans.descWarning', '扫描已完成，但部分能力降级或执行失败'), percent: 100 },
    failed: { title: t('common.failed', '失败'), description: t('scans.descFailed', '扫描执行失败'), percent: 100 },
    cancelled: { title: t('common.cancelled', '已取消'), description: t('scans.descCancelled', '扫描任务已取消'), percent: 100 },
    resume_queued: { title: t('scans.phaseResumeQueued', '等待继续'), description: t('scans.descResumeQueued', '已继续，等待从检查点恢复执行'), percent: 0 },
  }

  const scanTypeMap: any = {
    full: t('scan.full', '完整扫描'),
    quick: t('scan.quick', '快速扫描'),
    agent: t('scan.agent', 'Agent扫描'),
    incremental: t('scan.incremental', '增量扫描'),
  }

  const eventStatusText: any = {
    started: t('common.started', '开始'),
    running: t('common.running', '进行中'),
    completed: t('common.completed', '完成'),
    failed: t('common.failed', '失败'),
    warning: t('common.warning', '警告'),
    cancelled: t('common.cancelled', '已取消'),
    paused: t('common.paused', '已暂停'),
  }

  useEffect(() => {
    loadScans()
  }, [page, pageSize])

  useEffect(() => {
    loadProjects()
  }, [])
  useEffect(() => {
    const timer = window.setInterval(() => setClock(Date.now()), 1000)
    return () => window.clearInterval(timer)
  }, [])

  useEffect(() => {
    const hasActiveScans = scans.some((item) => ['pending', 'running'].includes(item.status))
    if (!hasActiveScans) return

    let stopped = false
    let refreshing = false
    let timer: number | undefined
    const scheduleRefresh = () => {
      if (stopped) return
      // Detail progress is already delivered through SSE. The list only needs a
      // coarse fallback refresh, especially for scans that can run for hours.
      const delay = document.visibilityState === 'visible' ? 10_000 : 60_000
      timer = window.setTimeout(refresh, delay)
    }
    const refresh = async () => {
      if (stopped || refreshing) return
      refreshing = true
      try {
        const res: any = await scanAPI.list({ page, page_size: pageSize, search }, { silentError: true })
        if (stopped) return
        setScans(res?.items || [])
        setTotal(res?.total || 0)
      } catch {
        // Keep the last known state. A later refresh will recover without
        // showing a misleading global "network error" toast.
      } finally {
        refreshing = false
        scheduleRefresh()
      }
    }
    const handleVisibilityChange = () => {
      if (document.visibilityState !== 'visible' || stopped || refreshing) return
      if (timer !== undefined) window.clearTimeout(timer)
      timer = window.setTimeout(refresh, 0)
    }
    document.addEventListener('visibilitychange', handleVisibilityChange)
    scheduleRefresh()
    return () => {
      stopped = true
      document.removeEventListener('visibilitychange', handleVisibilityChange)
      if (timer !== undefined) window.clearTimeout(timer)
    }
  }, [page, pageSize, search, scans.map((item) => `${item.id}:${item.status}`).join('|')])

  useEffect(() => {
    if (!detailModal?.id || isTerminalScan(detailModal)) return

    let stopped = false
    let consecutiveErrors = 0
    let timer: number | undefined
    const targetId = detailModal.id
    const refresh = async () => {
      if (stopped) return
      try {
        const latest: any = await scanAPI.getSummary(targetId, { silentError: true })
        if (stopped) return
        consecutiveErrors = 0
        setDetailModal((current: any) => current?.id === targetId ? {
          ...current,
          ...latest,
          agent_events: current.agent_events,
        } : current)
        if (isTerminalScan(latest)) {
          stopped = true
          return
        }
      } catch (err: any) {
        consecutiveErrors += 1
        const httpStatus = err?.response?.status ?? err?.status
        if (httpStatus === 404 || consecutiveErrors >= 3) {
          stopped = true
          return
        }
        // Keep the last SSE state visible when a refresh is temporarily unavailable.
      }
      if (!stopped) {
        timer = window.setTimeout(refresh, 10000)
      }
    }
    timer = window.setTimeout(refresh, 10000)
    return () => {
      stopped = true
      if (timer !== undefined) window.clearTimeout(timer)
    }
  }, [detailModal?.id, detailModal?.status])

  useEffect(() => {
    if (!detailModal?.id || !['pending', 'running'].includes(detailModal.status)) return
    const controller = new AbortController()
    consumeScanStream(detailModal.id, (event) => {
      setDetailModal((current: any) => current ? mergeScanStreamEvent(current, event) : current)
    }, controller.signal).catch((error) => {
      if (!controller.signal.aborted) {
        console.warn('scan stream failed:', error)
      }
    })
    return () => controller.abort()
  }, [detailModal?.id, detailModal?.status])

  const loadScans = async () => {
    setLoading(true)
    try {
      const res: any = await scanAPI.list({ page, page_size: pageSize, search })
      setScans(res?.items || [])
      setTotal(res?.total || 0)
    } catch {
      // The shared API interceptor reports the request error.
    } finally {
      setLoading(false)
    }
  }

  const loadProjects = async () => {
    try {
      const res: any = await projectAPI.list({ page: 1, page_size: 200 })
      setProjects(res?.items || [])
    } catch {
      // The shared API interceptor reports the request error.
    }
  }

  const handleCancel = async (id: string) => {
    try {
      await scanAPI.cancel(id)
      loadScans()
    } catch {
      // The shared API interceptor reports the request error.
    }
  }

  const handlePause = async (id: string) => {
    try {
      await scanAPI.pause(id)
      message.success(t('scans.pauseSuccess', '扫描已暂停'))
      loadScans()
    } catch {
      // The shared API interceptor reports the request error.
    }
  }

  const handleResume = async (id: string) => {
    try {
      await scanAPI.resume(id)
      message.success(t('scans.resumeSuccess', '扫描已继续，正在重新排队'))
      loadScans()
    } catch {
      // The shared API interceptor reports the request error.
    }
  }

  const handleViewDetail = async (id: string) => {
    try {
      const res: any = await scanAPI.get(id)
      setDetailModal(res)
    } catch {
      // The shared API interceptor reports the request error.
    }
  }

  const handleViewResults = (id: string) => {
    navigate(`/findings?scan_task_id=${encodeURIComponent(id)}`)
  }

  const handleExportReport = async (id: string, format: ReportFormat) => {
    setExportingScanId(id)
    try {
      const data: any = await scanAPI.downloadReport(id, format)
      const meta = reportFormats[format]
      const blob = data instanceof Blob ? data : new Blob([data], { type: meta.contentType })
      downloadBlob(blob, `aicr-report-${id.slice(0, 8)}.${meta.extension}`)
      message.success(t('reports.downloadSuccess', '报告下载成功'))
    } catch {
      // The shared API interceptor displays the request error.
    } finally {
      setExportingScanId(null)
    }
  }

  const handleOpenCreate = () => {
    createForm.setFieldsValue({
      scan_type: 'agent',
      priority: 0,
      logic_scan_mode: 'standard',
      logic_dynamic_validation: 'off',
      llm_execution_mode: 'auto',
    })
    setCreateModalOpen(true)
    if (projects.length === 0) {
      loadProjects()
    }
  }

  const handleCreateScan = async () => {
    if (createSubmitting) return
    try {
      const values = await createForm.validateFields()
      setCreateSubmitting(true)
      const config: any = {}
      if (values.base_ref) config.base_ref = values.base_ref
      if (values.head_ref) config.head_ref = values.head_ref
      if (values.target_files) config.target_files = values.target_files.split(/[\n,]+/).map((item: string) => item.trim()).filter(Boolean)
      if (values.exclude_patterns) config.exclude_patterns = values.exclude_patterns.split(/[\n,]+/).map((item: string) => item.trim()).filter(Boolean)
      config.dimensions = values.dimensions?.length ? values.dimensions : ['security', 'bug', 'performance', 'style', 'maintainability']
      config.logic_scan_mode = values.logic_scan_mode || 'standard'
      config.logic_dynamic_validation = values.logic_dynamic_validation || 'off'
      if (config.logic_dynamic_validation === 'isolated') {
        config.logic_test_profiles = JSON.parse(values.logic_test_profiles)
      }
      config.llm_execution_mode = values.llm_execution_mode || 'auto'
      if (values.business_invariants) {
        config.business_invariants = values.business_invariants
          .split(/\r?\n/)
          .map((item: string) => item.trim())
          .filter(Boolean)
      }
      if (values.changed_files) {
        config.changed_files = values.changed_files
          .split(/[\n,]+/)
          .map((item: string) => item.trim())
          .filter(Boolean)
      }
      await scanAPI.create({
        project_id: values.project_id,
        scan_type: values.scan_type,
        priority: values.priority || 0,
        config: JSON.stringify(config),
      })
      message.success(t('scans.scanStarted', '扫描已启动'))
      setCreateModalOpen(false)
      createForm.resetFields()
      if (page === 1) {
        loadScans()
      } else {
        setPage(1)
      }
    } catch {
      // Validation and request errors are presented by the form or API interceptor.
    } finally {
      setCreateSubmitting(false)
    }
  }

  const statusMap: any = {
    pending: { color: 'default', text: t('common.pending', '等待中') },
    running: { color: 'processing', text: t('common.running', '运行中') },
    paused: { color: 'gold', text: t('common.paused', '已暂停') },
    completed: { color: 'success', text: t('common.completed', '已完成') },
    completed_with_warnings: { color: 'warning', text: t('scans.completedWithWarnings', '完成（有警告）') },
    failed: { color: 'error', text: t('common.failed', '失败') },
    cancelled: { color: 'warning', text: t('common.cancelled', '已取消') },
  }

  const isTerminalScan = (scan: any) => terminalStatuses.includes(scan?.status)

  const getScanEvents = (scan: any) => {
    const events = Array.isArray(scan?.agent_events) ? scan.agent_events : []
    return [...events].sort((a, b) => {
      const aSeq = Number(a.sequence || 0)
      const bSeq = Number(b.sequence || 0)
      if (aSeq !== bSeq) return aSeq - bSeq
      return new Date(a.created_at || 0).getTime() - new Date(b.created_at || 0).getTime()
    })
  }

  const getCurrentPhase = (scan: any) => {
    const phase = String(scan?.phase || '').trim()
    if (phase) return phase
    if (scan?.status === 'pending') return 'planning'
    if (scan?.status === 'completed') return 'completed'
    if (scan?.status === 'completed_with_warnings') return 'warning'
    if (scan?.status === 'failed') return 'failed'
    if (scan?.status === 'cancelled') return 'cancelled'
    return 'analysis'
  }

  const phaseLabel = (phase?: string) => {
    if (!phase) return '-'
    return phaseInfo[phase]?.title || phase
  }

  const scanProgressPercent = (scan: any) => {
    if (!scan) return 0
    if (isCompletedStatus(scan.status)) return 100
    const total = Number(scan.total_files || 0)
    if (total <= 0) return 0
    return Math.max(0, Math.min(100, Math.round((Number(scan.scanned_files || 0) / total) * 100)))
  }

  const scanOverallProgressPercent = (scan: any) => {
    return scanOverallProgress(scan)
  }

  const progressStatus = (status: string): 'active' | 'exception' | 'success' | 'normal' => {
    if (status === 'failed') return 'exception'
    if (status === 'completed') return 'success'
    if (status === 'completed_with_warnings' || status === 'paused') return 'normal'
    return 'active'
  }

  const runningCount = scans.filter((scan) => ['running', 'pending'].includes(scan?.status)).length
  const completedCount = scans.filter((scan) => isCompletedStatus(scan?.status)).length
  const failedCount = scans.filter((scan) => scan?.status === 'failed').length
  const totalFindings = scans.reduce((sum, scan) => sum + (Number(scan?.findings) || 0), 0)

  const getElapsedMs = (scan: any) => {
    if (!scan?.started_at) return 0
    const start = new Date(scan.started_at).getTime()
    const end = scan.completed_at ? new Date(scan.completed_at).getTime() : Date.now()
    if (!Number.isFinite(start) || !Number.isFinite(end) || end <= start) return 0
    return end - start
  }

  const formatDuration = (ms: number) => {
    if (!ms || ms < 1000) return '-'
    const totalSeconds = Math.floor(ms / 1000)
    const hours = Math.floor(totalSeconds / 3600)
    const minutes = Math.floor((totalSeconds % 3600) / 60)
    const seconds = totalSeconds % 60
    if (hours > 0) return `${hours}${t('common.hour', '小时')}${minutes}${t('common.minute', '分')}`
    if (minutes > 0) return `${minutes}${t('common.minute', '分')}${seconds}${t('common.second', '秒')}`
    return `${seconds}${t('common.second', '秒')}`
  }

  const scanSpeedText = (scan: any) => {
    const llm = scanLLMProgress(scan)
    if (llm.available && llm.current) {
      const stage = llm.current
      if (!stage.throughputPerMinute || stage.throughputCompleted < 3) {
        return `正在采样（新完成 ${stage.throughputCompleted}）`
      }
      const speed = stage.throughputPerMinute
      const unit = stage.key === 'scanner' ? '分片/分钟' : stage.key === 'perspective' ? '请求/分钟' : stage.key === 'business_chain' ? '链路/分钟' : '候选/分钟'
      return `${speed >= 10 ? Math.round(speed) : speed.toFixed(1)} ${unit}`
    }
    const scanned = Number(scan?.scanned_files || 0)
    const elapsedMinutes = getElapsedMs(scan) / 60000
    if (!scanned || elapsedMinutes <= 0) return '-'
    const speed = scanned / elapsedMinutes
    return `${speed >= 10 ? Math.round(speed) : speed.toFixed(1)}${t('scans.filesPerMinute', ' 文件/分钟')}`
  }

  const etaText = (scan: any) => {
    if (!scan || scan.status !== 'running') return '-'
    const llm = scanLLMProgress(scan)
    if (llm.available && llm.current) {
      const stage = llm.current
      if (stage.totalDynamic) return t('scans.llmPlanning', '总量仍在规划，持续显示已完成数')
      if (stage.planned > stage.processed && stage.throughputCompleted < 3) {
        return `等待更多完成样本（${stage.throughputCompleted}/3）`
      }
      if (stage.planned > stage.processed && stage.throughputPerMinute) {
        return formatDuration(((stage.planned - stage.processed) / stage.throughputPerMinute) * 60 * 1000)
      }
      if (stage.active > 0) return t('scans.waitingLLMResponse', '等待当前 LLM 请求返回')
    }
    const scanned = Number(scan.scanned_files || 0)
    const total = Number(scan.total_files || 0)
    const elapsedSeconds = getElapsedMs(scan) / 1000
    if (total > scanned && scanned > 0 && elapsedSeconds > 0) {
      return formatDuration(((total - scanned) / (scanned / elapsedSeconds)) * 1000)
    }
    if (total > 0 && scanned >= total && !isTerminalScan(scan)) return t('scans.postProcessing', '后处理阶段')
    return '-'
  }

  const llmProgressText = (scan: any) => {
    const llm = scanLLMProgress(scan)
    const stage = llm.current
    if (!llm.available || !stage) return ''
    const total = stage.totalDynamic ? '动态规划中' : String(stage.planned)
    const parts = [`${stage.label}：已处理 ${stage.processed}/${total}`]
    if (stage.executionFailed > 0) parts.push(`异常 ${stage.executionFailed}`)
    if (stage.inconclusive > 0) parts.push(`有界未决 ${stage.inconclusive}`)
    if (stage.externalBlocked > 0) parts.push(`待外部证据 ${stage.externalBlocked}`)
    parts.push(`模型执行中 ${stage.providerActive}`, `排队 ${stage.providerQueued}`)
    return parts.join('，')
  }

  const llmLastActivityText = (scan: any) => {
    const llm = scanLLMProgress(scan)
    if (!llm.lastActivityAt) return '-'
    const elapsed = Math.max(0, Date.now() - new Date(llm.lastActivityAt).getTime())
    if (elapsed < 60_000) return t('scans.justNow', '刚刚')
    if (elapsed < 3_600_000) return `${Math.floor(elapsed / 60_000)} 分钟前`
    return new Date(llm.lastActivityAt).toLocaleString('zh-CN')
  }

  const buildPhaseSteps = (scan: any) => {
    const events = getScanEvents(scan)
    const phases = scanPhasesByType[scan?.scan_type] || phaseOrder
    const currentPhase = getCurrentPhase(scan)
    const currentIndex = Math.max(0, phases.indexOf(currentPhase))
    const phaseStatus: any = {}
    const phaseMessages: any = {}

    events.forEach((event) => {
      const phase = event.phase
      if (!phase) return
      phaseStatus[phase] = event.status || event.event_type || event.type
      phaseMessages[phase] = event.message
    })

    return phases.map((phase: string, index: number) => {
      const eventStatus = String(phaseStatus[phase] || '')
      let status: 'wait' | 'process' | 'finish' | 'error' = 'wait'
      if (isCompletedStatus(scan?.status) || eventStatus === 'completed' || index < currentIndex) {
        status = 'finish'
      }
      if (phase === currentPhase && scan?.status === 'running') {
        status = 'process'
      }
      if ((phase === currentPhase && ['failed', 'cancelled'].includes(scan?.status)) || eventStatus === 'failed') {
        status = 'error'
      }
      return {
        title: phaseLabel(phase),
        description: phaseMessages[phase] || phaseInfo[phase]?.description,
        status,
      }
    })
  }

  const formatEventMessage = (event: any) => {
    const text = String(event.message || event.event_type || event.type || '').trim()
    if (!text) return '-'
    if (text.length <= 600) return text
    return `${text.slice(0, 600)}...`
  }

  const eventTimelineItems = (scan: any) => {
    return getScanEvents(scan).map((event) => {
      const status = event.status || event.event_type || event.type
      const color = status === 'failed' ? 'red' : status === 'warning' ? 'orange' : status === 'completed' ? 'green' : 'blue'
      const tool = event.tool_name || event.tool
      const phase = phaseLabel(event.phase)
      return {
        color,
        children: (
          <div>
            <div className="text-xs text-gray-500">
              {event.created_at ? new Date(event.created_at).toLocaleTimeString('zh-CN') : ''}
              {phase !== '-' ? ` · ${phase}` : ''}
              {tool ? ` · ${tool}` : ''}
              {status ? ` · ${eventStatusText[status] || status}` : ''}
            </div>
            <div className="whitespace-pre-wrap text-sm">{formatEventMessage(event)}</div>
          </div>
        ),
      }
    })
  }

  return (
    <div>
      <PageHeader
        icon={<ScanOutlined />}
        title={t('scans.title', '扫描中心')}
        description={t('scans.pageDesc', '查看与跟踪所有扫描任务')}
        extra={
          writer ? <Button type="primary" icon={<PlusOutlined />} onClick={handleOpenCreate}>{t('scans.createScan', '新建扫描')}</Button> : undefined
        }
      />
      <PageStats
        items={[
          { label: t('common.running', '运行中'), value: runningCount, tone: 'blue' },
          { label: t('common.completed', '已完成'), value: completedCount, tone: 'green' },
          { label: t('common.failed', '失败'), value: failedCount, tone: 'red' },
          { label: t('scans.vulnerabilityTotal', '漏洞总数'), value: totalFindings, tone: 'amber' },
        ]}
      />
      <Card className="page-card">
        <TableToolbar
          left={
            <Input
              placeholder={t('scans.searchProject', '搜索项目名')}
              prefix={<SearchOutlined />}
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              onPressEnter={loadScans}
              style={{ width: 260 }}
            />
          }
          right={
            <Button icon={<ReloadOutlined />} onClick={loadScans} />
          }
        />
        <Table
          loading={loading}
          dataSource={scans}
          rowKey="id"
          pagination={{
            current: page,
            total,
            pageSize,
            showSizeChanger: true,
            pageSizeOptions: DEFAULT_PAGE_SIZE_OPTIONS,
            onChange: handlePageChange,
            showTotal: (tTotal) => t('common.totalItems', '共 {{total}} 条', { total: tTotal }),
          }}
          columns={[
            {
              title: t('common.project', '项目'),
              dataIndex: ['project', 'name'],
              key: 'project',
              render: (v: string) => <span className="table-main-link">{v}</span>,
            },
            {
              title: t('common.scanType', '扫描类型'),
              dataIndex: 'scan_type',
              key: 'scan_type',
              render: (v: string) => {
                return <Tag color="blue">{scanTypeMap[v] || v}</Tag>
              },
            },
            {
              title: t('common.status', '状态'),
              dataIndex: 'status',
              key: 'status',
              render: (v: string) => (
                <StatusPill
                  status={v === 'completed_with_warnings' ? 'warning' : v}
                  label={statusMap[v]?.text || v}
                />
              ),
            },
            {
              title: t('common.progress', '进度'),
              key: 'progress',
              render: (_: any, r: any) => {
                if (['pending', 'running', 'paused'].includes(r.status)) {
                  const pct = scanOverallProgressPercent(r)
                  return (
                    <div className="w-40">
                      <Progress percent={pct} size="small" status={progressStatus(r.status)} />
                      <span className="text-xs text-gray-500">
                        {phaseLabel(getCurrentPhase(r))} · {r.scanned_files || 0}/{r.total_files || 0}{t('common.files', ' 文件')}
                      </span>
                    </div>
                  )
                }
                return r.total_files ? `${r.scanned_files}/${r.total_files}` : '-'
              },
            },
            {
              title: t('scans.findings', '发现'),
              key: 'findings',
              render: (_: any, r: any) => (
                <Space size={4}>
                  {r.critical > 0 && <Tag color="red">{r.critical}</Tag>}
                  {r.high > 0 && <Tag color="orange">{r.high}</Tag>}
                  {r.medium > 0 && <Tag color="gold">{r.medium}</Tag>}
                  {r.low > 0 && <Tag color="blue">{r.low}</Tag>}
                  {r.info > 0 && <Tag color="default">{r.info}</Tag>}
                  {(r.findings || 0) === 0 && <span className="text-gray-400">{t('common.none', '无')}</span>}
                </Space>
              ),
            },
            {
              title: t('llmUsage.taskColumn', 'LLM 用量'),
              key: 'llm_usage',
              width: 170,
              render: (_: any, r: any) => <LLMUsageCompact usage={r.llm_usage} />,
            },
            {
              title: t('common.createdAt', '创建时间'),
              dataIndex: 'created_at',
              key: 'created_at',
              render: (v: string) => <span className="table-sub-text">{new Date(v).toLocaleString('zh-CN')}</span>,
            },
            {
              title: t('common.action', '操作'),
              key: 'action',
              width: 360,
              render: (_: any, r: any) => (
                <Space size={4} wrap>
                  <Button size="small" icon={<EyeOutlined />} onClick={() => handleViewDetail(r.id)}>{t('common.details', '详情')}</Button>
                  <Button size="small" icon={<BugOutlined />} onClick={() => handleViewResults(r.id)}>{t('scans.manageFindings', '漏洞处理')}</Button>
                  <Dropdown
                    trigger={['click']}
                    menu={{
                      items: Object.entries(reportFormats).map(([key, meta]) => ({ key, label: meta.label })),
                      onClick: ({ key }) => handleExportReport(r.id, key as ReportFormat),
                    }}
                  >
                    <Button
                      size="small"
                      icon={<DownloadOutlined />}
                      loading={exportingScanId === r.id}
                      disabled={exportingScanId !== null && exportingScanId !== r.id}
                    >
                      {t('scans.exportReport', '导出报告')}
                    </Button>
                  </Dropdown>
                  {writer && ['pending', 'running'].includes(r.status) && (
                    <Button size="small" icon={<PauseCircleOutlined />} onClick={() => handlePause(r.id)}>{t('scans.pause', '暂停')}</Button>
                  )}
                  {writer && (r.status === 'paused' || r.status === 'failed') && (
                    <Button size="small" type="primary" ghost icon={<PlayCircleOutlined />} onClick={() => handleResume(r.id)}>{t('scans.resume', '继续')}</Button>
                  )}
                  {writer && ['running', 'paused'].includes(r.status) && (
                    <Button size="small" danger icon={<StopOutlined />} onClick={() => handleCancel(r.id)} />
                  )}
                </Space>
              ),
            },
          ]}
        />
      </Card>

      <Modal
        title={t('scans.createScan', '新建扫描')}
        open={createModalOpen}
        onOk={handleCreateScan}
        confirmLoading={createSubmitting}
        onCancel={() => setCreateModalOpen(false)}
        width={560}
      >
        <Form form={createForm} layout="vertical">
          <Form.Item name="project_id" label={t('common.project', '项目')} rules={[{ required: true, message: t('scans.selectProjectMsg', '请选择项目') }]}>
            <Select
              showSearch
              placeholder={t('scans.selectProject', '选择项目')}
              optionFilterProp="label"
              options={projects.map((project) => ({ value: project.id, label: project.name }))}
            />
          </Form.Item>
          <Form.Item name="scan_type" label={t('common.scanType', '扫描类型')} rules={[{ required: true }]}>
            <Select
              options={[
                { value: 'full', label: t('scan.fullDesc', '完整扫描（规则 + 沙箱）') },
                { value: 'quick', label: t('scan.quickDesc', '快速扫描（规则）') },
                { value: 'agent', label: t('scan.agentDesc', 'Agent 扫描（规则 + RAG/AI + 沙箱）') },
                { value: 'incremental', label: t('scan.incrementalDesc', '增量扫描（变更文件）') },
              ]}
            />
          </Form.Item>
                    <Form.Item name="target_files" label="目标文件（可选，支持 glob）">
            <Input.TextArea rows={3} placeholder={'src/**\nconfig/*.yaml'} />
          </Form.Item>
          <Form.Item name="exclude_patterns" label="排除规则（可选，支持 glob）">
            <Input.TextArea rows={3} placeholder={'**/test/**\n**/*.generated.*'} />
          </Form.Item>
          <Form.Item name="dimensions" label="检测维度" initialValue={['security', 'bug', 'performance', 'style', 'maintainability']}>
            <Select mode="multiple" options={[{value:'security',label:'安全'},{value:'bug',label:'Bug'},{value:'performance',label:'性能'},{value:'style',label:'风格'},{value:'maintainability',label:'可维护性'}]} />
          </Form.Item>
          <Form.Item
            name="llm_execution_mode"
            label="LLM 执行模式"
            tooltip="生产模式允许复用同源码、同候选、同规则版本的精确判定；稳定性测试会强制实时复核，不复用历史 LLM 结论。"
          >
            <Select options={[
              { value: 'auto', label: '生产模式（自动，推荐）' },
              { value: 'stability', label: '稳定性测试（禁用历史 LLM 判定复用）' },
            ]} />
          </Form.Item>
          <Form.Item
            name="logic_scan_mode"
            label="逻辑漏洞扫描深度"
            tooltip="标准模式优先高置信入口；深度模式扩大源码、只读接口和跨入口差分分析范围。"
          >
            <Select options={[
              { value: 'off', label: '关闭逻辑漏洞扫描' },
              { value: 'standard', label: '标准（推荐）' },
              { value: 'deep', label: '深度' },
            ]} />
          </Form.Item>
          <Form.Item name="logic_dynamic_validation" label="隔离源码动态验证（逻辑/输入校验/编码/SQL）">
            <Select options={[
              { value: 'off', label: '关闭' },
              { value: 'plan', label: '生成隔离环境验证计划' },
              { value: 'isolated', label: '执行源码绑定的隔离测试（需准备夹具）' },
            ]} />
          </Form.Item>
          <Form.Item noStyle shouldUpdate={(prev, cur) => prev.logic_dynamic_validation !== cur.logic_dynamic_validation}>
            {({ getFieldValue }) => getFieldValue('logic_dynamic_validation') === 'isolated' ? (
              <Form.Item name="logic_test_profiles" label="隔离测试配置清单（JSON）"
                extra="仅使用测试账号及一次性数据库；每份配置需填写仓库内路径和 SHA256。支持 defense_assertions 显式防护断言、source_pins 防护源码指纹。无外网，不连接生产环境；缺少依赖或未触发漏洞均不会直接判为安全。"
                rules={[{ required: true, message: '请提供已检查的测试配置清单' }, { validator: async (_, value) => {
                  if (!value) return
                  try {
                    const items = JSON.parse(value)
                    if (!Array.isArray(items) || items.length < 1 || items.length > 8 || items.some((item: any) =>
                      typeof item.path !== 'string' || !item.path.trim() || typeof item.sha256 !== 'string' || !/^[a-f0-9]{64}$/i.test(item.sha256))) {
                      throw new Error('invalid')
                    }
                  } catch { throw new Error('请输入 1–8 个包含 path 和 64 位 sha256 的对象') }
                } }]}
              >
                <Input.TextArea rows={4} placeholder={'[{"path":".aicr/authorization-test.json","sha256":"填写配置文件的 SHA256"}]'} />
              </Form.Item>
            ) : null}
          </Form.Item>
          <Form.Item
            name="business_invariants"
            label="项目业务约束（可选，每行一条）"
            tooltip="例如：订单只能由创建人取消；退款只能从已支付状态发起；成交金额必须由服务端商品价格计算。"
          >
            <Input.TextArea rows={4} placeholder={'订单只能由创建人或管理员取消\n退款只能从已支付状态发起\n优惠券只能使用一次\n成交金额由服务端重新计算'} />
          </Form.Item>
          <Form.Item name="priority" label={t('common.priority', '优先级')}>
            <InputNumber min={0} max={10} style={{ width: '100%' }} />
          </Form.Item>
          <Form.Item noStyle shouldUpdate={(prev, cur) => prev.scan_type !== cur.scan_type}>
            {({ getFieldValue }) => getFieldValue('scan_type') === 'incremental' ? (
              <>
                <Form.Item label="Base Ref" name="base_ref">
                  <Input placeholder="main / base commit SHA" />
                </Form.Item>
                <Form.Item label="Head Ref" name="head_ref">
                  <Input placeholder="feature / head commit SHA" />
                </Form.Item>
                <Form.Item label="Changed Files" name="changed_files">
                  <Input.TextArea rows={4} placeholder={'src/app.ts\nbackend/main.go'} />
                </Form.Item>
              </>
            ) : null}
          </Form.Item>
        </Form>
      </Modal>

      <Modal
        title={detailModal ? (
          <div className="scan-detail-title">
            <span className="scan-detail-title-icon"><FileSearchOutlined /></span>
            <div>
              <div className="scan-detail-title-text">{t('scans.taskDetail', '扫描任务详情')}</div>
              <div className="scan-detail-title-subtitle">
                {detailModal.project?.name || t('common.unknownProject', '未知项目')}
                <span>·</span>
                {scanTypeMap[detailModal.scan_type] || detailModal.scan_type}
              </div>
            </div>
          </div>
        ) : t('scans.taskDetail', '扫描任务详情')}
        open={!!detailModal}
        onCancel={() => setDetailModal(null)}
        footer={null}
        width={1120}
        centered
        className="scan-detail-modal"
      >
        {detailModal && (
          <div className="scan-detail-body">
            <section className={`scan-detail-hero scan-detail-hero--${detailModal.status || 'pending'}`}>
              <div className="scan-detail-hero-heading">
                <div>
                  <div className="scan-detail-eyebrow">
                    <Tag color={statusMap[detailModal.status]?.color} bordered={false}>
                      {statusMap[detailModal.status]?.text || detailModal.status}
                    </Tag>
                    <span>{t('scans.currentPhase', '当前阶段')}</span>
                  </div>
                  <h2>
                    {phaseLabel(getCurrentPhase(detailModal))}
                    {scanLLMProgress(detailModal).current ? ` · ${scanLLMProgress(detailModal).current?.label}` : ''}
                  </h2>
                  <p>
                    {detailModal.status === 'running'
                      ? llmProgressText(detailModal) || t('scans.runningHint', '扫描任务正在执行，进度与日志将自动更新')
                      : detailModal.status === 'paused'
                        ? t('scans.pausedHint', '扫描已暂停，已保存的检查点会保留；继续后将从检查点恢复执行')
                        : t('scans.finishedHint', '扫描任务已结束，可查看完整执行记录与任务信息')}
                  </p>
                </div>
                <div className="scan-detail-percent">
                  {scanOverallProgressPercent(detailModal)}<span>%</span>
                </div>
              </div>
              <Progress
                percent={scanOverallProgressPercent(detailModal)}
                status={progressStatus(detailModal.status)}
                strokeColor={detailModal.status === 'running' ? { from: '#60a5fa', to: '#2563eb' } : undefined}
                trailColor="rgba(148, 163, 184, 0.2)"
                strokeWidth={10}
                showInfo={false}
              />
              <div className="scan-detail-progress-meta">
                {scanLLMProgress(detailModal).available && scanLLMProgress(detailModal).current ? (
                  <>
                    <span>
                      {scanLLMProgress(detailModal).current?.label} · 已处理 {scanLLMProgress(detailModal).current?.processed} /
                      {' '}{scanLLMProgress(detailModal).current?.totalDynamic ? '动态规划中' : scanLLMProgress(detailModal).current?.planned}
                    </span>
                    <strong>
                      {scanLLMProgress(detailModal).current?.totalDynamic
                        ? `${scanLLMProgress(detailModal).current?.processed} 已完成`
                        : `${scanLLMProgress(detailModal).current?.percent || 0}%`}
                    </strong>
                  </>
                ) : (
                  <>
                    <span>{t('scans.fileProgress', '文件进度')} · {detailModal.scanned_files || 0} / {detailModal.total_files || 0}</span>
                    <strong>{scanProgressPercent(detailModal)}%</strong>
                  </>
                )}
              </div>
            </section>

            <Row gutter={[12, 12]} className="scan-detail-metrics">
              {[
                { key: 'elapsed', icon: <ClockCircleOutlined />, tone: 'blue', title: t('scans.elapsedTime', '已耗时'), value: formatDuration(getElapsedMs(detailModal)) },
                { key: 'speed', icon: <ThunderboltOutlined />, tone: 'cyan', title: t('scans.scanSpeed', '扫描速度'), value: scanSpeedText(detailModal) },
                { key: 'eta', icon: <HourglassOutlined />, tone: 'violet', title: t('scans.eta', '预计剩余'), value: etaText(detailModal) },
                scanLLMProgress(detailModal).available
                  ? { key: 'llmActivity', icon: <BugOutlined />, tone: 'green', title: 'LLM 最近活动', value: llmLastActivityText(detailModal) }
                  : { key: 'findings', icon: <BugOutlined />, tone: Number(detailModal.findings || 0) > 0 ? 'orange' : 'green', title: t('scans.currentFindings', '当前发现'), value: detailModal.findings || 0 },
              ].map((metric) => (
                <Col xs={12} md={6} key={metric.key}>
                  <div className="scan-detail-metric-card">
                    <span className={`scan-detail-metric-icon scan-detail-metric-icon--${metric.tone}`}>{metric.icon}</span>
                    <Statistic title={metric.title} value={metric.value} />
                  </div>
                </Col>
              ))}
            </Row>

            <TaskLLMUsage usage={detailModal.llm_usage} />

            {localPreparationStages(detailModal).length > 0 && (
              <section className="scan-detail-panel" style={{ marginBottom: 16 }}>
                <div className="scan-detail-panel-heading">
                  <div><span className="scan-detail-panel-kicker">本地分析与编排 · 不计入模型处理速度</span><h3>编排阶段进度</h3></div>
                </div>
                {localPreparationStages(detailModal).map((stage) => {
                  const completed = stage.status === 'completed'
                  const running = ['running', 'pending', 'queued'].includes(detailModal.status) && !completed
                  const seconds = running && stage.started_at
                    ? Math.max(0, (Date.now() - new Date(stage.started_at).getTime()) / 1000)
                    : Number(stage.elapsed_seconds || 0)
                  return (
                    <div key={stage.stage} className="flex flex-wrap items-center justify-between gap-2 py-2 text-sm">
                      <span>{stage.label}</span>
                      <span className="text-gray-500">
                        {completed ? '已完成' : running ? '处理中' : '已停止'} · {formatDuration(seconds * 1000)}
                        {Number(stage.total) >= 0 ? ` · 已处理 ${stage.processed}/${stage.total}` : ' · 该阶段未提供单元计数'}
                        {stage.last_completed_at && ` · 最后完成单元：${new Date(stage.last_completed_at).toLocaleTimeString()}`}
                      </span>
                    </div>
                  )
                })}
                <div className="text-xs text-gray-500 mt-2">耗时更新只是运行状态，不代表已完成新单元。模型执行与排队数量见下方模型扫描进度。</div>
              </section>
            )}

            {scanLLMProgress(detailModal).available && (() => {
              const llm = scanLLMProgress(detailModal)
              return (
                <section className="scan-detail-panel" style={{ marginBottom: 16 }}>
                  <div className="scan-detail-panel-heading">
                    <div>
                      <span className="scan-detail-panel-kicker">LLM 实时工作量</span>
                      <h3>模型扫描进度</h3>
                    </div>
                    <span className="scan-detail-panel-count">最近更新：{llmLastActivityText(detailModal)}</span>
                  </div>
                  <Row gutter={[12, 12]}>
                    {(() => {
                      // Optional passes only get a card when they have planned work.
                      const visible = (['scanner', 'perspective', 'business_chain', 'analyzer', 'confirmer'] as const)
                        .filter((key) => (key !== 'business_chain' && key !== 'perspective') || llm.stages[key].planned > 0)
                      const span = Math.floor(24 / Math.min(visible.length, 4))
                      return visible.map((key) => {
                      const stage = llm.stages[key]
                      const totalText = stage.totalDynamic ? '动态规划中' : String(stage.planned || 0)
                      return (
                        <Col xs={24} md={span} key={key}>
                          <div className="scan-detail-metric-card" style={{ display: 'block' }}>
                            <div className="text-sm font-medium text-gray-700">{stage.label}</div>
                            <div className="mt-2 text-xl font-semibold text-gray-900">{stage.processed} / {totalText}</div>
                            <Progress
                              className="mt-2"
                              percent={stage.percent}
                              status={stage.executionFailed > 0 ? 'exception' : stage.stageCompleted ? 'success' : stage.active > 0 ? 'active' : 'normal'}
                              showInfo={!stage.totalDynamic}
                            />
                            <div className="mt-1 text-xs text-gray-500">
                              工作线程 {stage.active} · 模型执行中 {stage.providerActive} · 排队 {stage.providerQueued}
                              {stage.executionFailed > 0 ? ` · 异常 ${stage.executionFailed}` : ' · 失败 0'}
                              {stage.inconclusive > 0 ? ` · 有界未决 ${stage.inconclusive}` : ''}
                              {stage.externalBlocked > 0 ? ` · 待外部证据 ${stage.externalBlocked}` : ''}
                              {' · '}当前结果 {stage.findings}
                            </div>
                            {stage.stalled && (
                              <div className="mt-2 text-xs font-medium text-orange-600">
                                已连续 {Math.max(1, Math.floor(stage.stalledSeconds / 60))} 分钟无新结果；正在等待模型返回，单次请求超时后将自动缩小批次。
                              </div>
                            )}
                          </div>
                        </Col>
                      )
                      })
                    })()}
                  </Row>
                </section>
              )
            })()}

            {detailModal.error_msg && (
              <div className={`scan-detail-alert scan-detail-alert--${detailModal.status === 'completed_with_warnings' ? 'warning' : 'error'}`}>
                <InfoCircleOutlined />
                <div>
                  <strong>{t('scans.errorMsg', '错误信息')}</strong>
                  <span>{detailModal.error_msg}</span>
                </div>
              </div>
            )}

            <Tabs
              className="scan-detail-tabs"
              items={[
                {
                  key: 'activity',
                  label: (
                    <span className="scan-detail-tab-label"><ApartmentOutlined />{t('scans.executionActivity', '执行动态')}</span>
                  ),
                  children: (() => {
                    const steps = buildPhaseSteps(detailModal)
                    const activeIndex = steps.findIndex((item: any) => item.status === 'process' || item.status === 'error')
                    const finishedCount = steps.filter((item: any) => item.status === 'finish').length
                    const timelineItems = eventTimelineItems(detailModal)
                    return (
                      <Row gutter={[16, 16]}>
                        <Col xs={24} lg={9}>
                          <section className="scan-detail-panel scan-detail-phase-panel">
                            <div className="scan-detail-panel-heading">
                              <div>
                                <span className="scan-detail-panel-kicker">{t('scans.overallProgress', '总体进度')}</span>
                                <h3>{t('scans.phaseProgress', '阶段进度')}</h3>
                              </div>
                              <span className="scan-detail-panel-count">
                                {t('scans.completedPhases', '{{completed}} / {{total}} 已完成', { completed: finishedCount, total: steps.length })}
                              </span>
                            </div>
                            <div className="scan-detail-phase-scroll">
                              <Steps
                                direction="vertical"
                                size="small"
                                current={activeIndex >= 0 ? activeIndex : steps.length - 1}
                                items={steps}
                              />
                            </div>
                          </section>
                        </Col>
                        <Col xs={24} lg={15}>
                          <section className="scan-detail-panel scan-detail-log-panel">
                            <div className="scan-detail-panel-heading">
                              <div>
                                <span className="scan-detail-panel-kicker">{t('scans.executionRecord', '执行记录')}</span>
                                <h3>{t('scans.realtimeLogs', '实时日志')}</h3>
                              </div>
                              <div className="scan-detail-log-state">
                                {detailModal.status === 'running' && <i />}
                                {detailModal.status === 'running'
                                  ? t('scans.liveUpdating', '实时更新')
                                  : t('scans.logCount', '{{count}} 条记录', { count: timelineItems.length })}
                              </div>
                            </div>
                            <div className="scan-detail-log-scroll">
                              {timelineItems.length > 0
                                ? <Timeline className="scan-detail-log-list" items={timelineItems} />
                                : <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={t('scans.noLogs', '暂无执行日志')} />}
                            </div>
                          </section>
                        </Col>
                      </Row>
                    )
                  })(),
                },
                {
                  key: 'info',
                  label: (
                    <span className="scan-detail-tab-label"><InfoCircleOutlined />{t('scans.taskInfo', '任务信息')}</span>
                  ),
                  children: (
                    <div className="scan-detail-info-layout">
                      <section className="scan-detail-panel">
                        <div className="scan-detail-panel-heading">
                          <div>
                            <span className="scan-detail-panel-kicker">{t('scans.taskSnapshot', '任务快照')}</span>
                            <h3>{t('scans.basicInfo', '基础信息')}</h3>
                          </div>
                        </div>
                        <div className="scan-detail-info-grid">
                          {[
                            { label: t('scans.scanId', '扫描 ID'), value: detailModal.id, mono: true, wide: true },
                            { label: t('common.project', '项目'), value: detailModal.project?.name || '-' },
                            { label: t('common.scanType', '扫描类型'), value: scanTypeMap[detailModal.scan_type] || detailModal.scan_type || '-' },
                            { label: t('common.status', '状态'), value: <Tag color={statusMap[detailModal.status]?.color} bordered={false}>{statusMap[detailModal.status]?.text || detailModal.status}</Tag> },
                            { label: t('common.phase', '阶段'), value: phaseLabel(getCurrentPhase(detailModal)) },
                            { label: t('common.priority', '优先级'), value: detailModal.priority || 0 },
                            { label: t('scans.retryAttempts', '重试次数'), value: `${detailModal.attempts || 0} / ${detailModal.max_attempts || 2}` },
                            { label: t('scans.fileProgress', '文件进度'), value: `${detailModal.scanned_files || 0} / ${detailModal.total_files || 0}` },
                            { label: t('scans.totalFindings', '发现总数'), value: detailModal.findings || 0 },
                            { label: t('common.startedAt', '开始时间'), value: detailModal.started_at ? new Date(detailModal.started_at).toLocaleString('zh-CN') : '-' },
                            { label: t('common.completedAt', '完成时间'), value: detailModal.completed_at ? new Date(detailModal.completed_at).toLocaleString('zh-CN') : '-' },
                          ].map((item: any) => (
                            <div className={`scan-detail-info-item${item.wide ? ' scan-detail-info-item--wide' : ''}`} key={item.label}>
                              <span>{item.label}</span>
                              <strong className={item.mono ? 'scan-detail-mono' : ''}>{item.value}</strong>
                            </div>
                          ))}
                        </div>
                      </section>

                      <Row gutter={[16, 16]}>
                        <Col xs={24} lg={14}>
                          <section className="scan-detail-panel scan-detail-risk-panel">
                            <div className="scan-detail-panel-heading">
                              <div>
                                <span className="scan-detail-panel-kicker">{t('scans.severityStats', '严重级别统计')}</span>
                                <h3>{t('scans.riskDistribution', '风险分布')}</h3>
                              </div>
                            </div>
                            <div className="scan-detail-severity-grid">
                              {[
                                { key: 'critical', label: t('findings.sev.critical', '严重'), value: detailModal.critical || 0 },
                                { key: 'high', label: t('findings.sev.high', '高危'), value: detailModal.high || 0 },
                                { key: 'medium', label: t('findings.sev.medium', '中危'), value: detailModal.medium || 0 },
                                { key: 'low', label: t('findings.sev.low', '低危'), value: detailModal.low || 0 },
                                { key: 'info', label: t('findings.sev.info', '信息'), value: detailModal.info || 0 },
                              ].map((level) => (
                                <div className={`scan-detail-severity scan-detail-severity--${level.key}`} key={level.key}>
                                  <span>{level.label}</span>
                                  <strong>{level.value}</strong>
                                </div>
                              ))}
                            </div>
                          </section>
                        </Col>
                        <Col xs={24} lg={10}>
                          <section className="scan-detail-panel scan-detail-quality-panel">
                            <div className="scan-detail-panel-heading">
                              <div>
                                <span className="scan-detail-panel-kicker">{t('scans.scanQuality', '扫描质量')}</span>
                                <h3>{t('scans.qualityMetrics', '质量指标')}</h3>
                              </div>
                            </div>
                            {qualityMetricsText(detailModal)
                              ? <pre>{qualityMetricsText(detailModal)}</pre>
                              : <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={t('scans.noQualityMetrics', '暂无质量指标')} />}
                          </section>
                        </Col>
                      </Row>
                    </div>
                  ),
                },
              ]}
            />
          </div>
        )}
      </Modal>
    </div>
  )
}
