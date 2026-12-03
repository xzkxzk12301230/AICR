import { useEffect, useMemo, useRef, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { Alert, Badge, Button, Card, Empty, Form, Input, InputNumber, Modal, Pagination, Progress, Radio, Select, Space, Tag, Tooltip, message } from 'antd'
import {
  AppstoreOutlined,
  BugOutlined,
  ClockCircleOutlined,
  DownOutlined,
  DownloadOutlined,
  EyeOutlined,
  FolderOpenOutlined,
  HistoryOutlined,
  UnorderedListOutlined,
  UpOutlined,
} from '@ant-design/icons'
import { FindingProjectSummaryItem, scanAPI } from '@/lib/api'
import { findingIsTrivy, findingRemediationView } from '@/lib/findingSource'
import { useTranslation } from 'react-i18next'
import i18n from '@/i18n'
import PageHeader from '@/components/PageHeader'
import { SeverityPill, TableToolbar } from '@/components/Pills'
import FindingDetailModal, { findingDisplayTitle } from '@/pages/findings/FindingDetailModal'
import { CONFIDENCE_TIER_FILTERS, REVIEW_TAG_LABELS, confidenceTierMeta, findingTags } from '@/lib/confidenceTier'
import FalsePositiveFeedbackModal from '@/components/FalsePositiveFeedbackModal'
import FindingStatsView from '@/pages/findings/FindingStatsView'
import { useAuthStore, canModifyProjects, canViewFindingDetail, canEditFindingSeverity } from '@/store/auth'

const LATEST_AUTO_SCAN_VALUE = '__latest__'

const SEVERITY_MAP: any = {
  critical: { color: 'red', text: i18n.t('findings.sev.critical', '严重'), bg: '#fff1f0', border: '#ff4d4f', softBorder: '#ffccc7' },
  high: { color: 'orange', text: i18n.t('findings.sev.high', '高危'), bg: '#fff7e6', border: '#fa8c16', softBorder: '#ffd591' },
  medium: { color: 'gold', text: i18n.t('findings.sev.medium', '中危'), bg: '#fffbe6', border: '#faad14', softBorder: '#ffe58f' },
  low: { color: 'blue', text: i18n.t('findings.sev.low', '低危'), bg: '#e6f4ff', border: '#1677ff', softBorder: '#91caff' },
  info: { color: 'default', text: i18n.t('findings.sev.info', '信息'), bg: '#f5f5f5', border: '#8c8c8c', softBorder: '#d9d9d9' },
}

const STATUS_MAP: any = {
  open: { color: 'error', text: i18n.t('findings.status.open', '待处理') },
  confirmed: { color: 'warning', text: i18n.t('findings.status.confirmed', '已确认') },
  fixed: { color: 'success', text: i18n.t('findings.status.fixed', '已修复') },
  false_positive: { color: 'default', text: i18n.t('findings.status.fp', '误报') },
  ignored: { color: 'default', text: i18n.t('findings.status.ignored', '已忽略') },
}

const SCAN_STATUS_LABELS: Record<string, string> = {
  completed: i18n.t('dashboard.status.completed', '已完成'),
  completed_with_warnings: i18n.t('agentTasks.status.completed_with_warnings', '完成（有警告）'),
  running: i18n.t('dashboard.status.running', '运行中'),
  paused: i18n.t('dashboard.status.paused', '已暂停'),
  pending: i18n.t('dashboard.status.pending', '等待中'),
  failed: i18n.t('dashboard.status.failed', '已失败'),
  cancelled: i18n.t('dashboard.status.cancelled', '已取消'),
}

const VERIFICATION_MAP: any = {
  confirmed: { color: 'success', text: '已确认', rank: 4 },
  rejected: { color: 'default', text: '已驳回', rank: 5 },
  needs_review: { color: 'warning', text: '待人工复核', rank: 3 },
  not_required: { color: 'default', text: '不适用 LLM 复核', rank: 2 },
  unverified: { color: 'default', text: '尚未复核', rank: 1 },
}

const EVIDENCE_GRADE_MAP: any = {
  A: { color: 'green', text: '证据 A' },
  B: { color: 'blue', text: '证据 B' },
  C: { color: 'orange', text: '证据 C' },
  D: { color: 'red', text: '证据 D' },
}

const severityOrder = ['critical', 'high', 'medium', 'low', 'info']

function pad2(num: number) {
  return String(num).padStart(2, '0')
}

function formatShortTime(value?: string) {
  if (!value) return '-'
  const d = new Date(value)
  if (Number.isNaN(d.getTime())) return '-'
  return `${pad2(d.getMonth() + 1)}-${pad2(d.getDate())} ${pad2(d.getHours())}:${pad2(d.getMinutes())}`
}

function formatDateTime(value?: string) {
  if (!value) return '-'
  const d = new Date(value)
  if (Number.isNaN(d.getTime())) return '-'
  return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())} ${pad2(d.getHours())}:${pad2(d.getMinutes())}`
}

function scanStatusLabel(status?: string) {
  if (!status) return ''
  return SCAN_STATUS_LABELS[status] || status
}

function scannerColor(scanner?: string) {
  if (scanner === 'verified_merged') return 'green'
  if (scanner === 'ai_llm') return 'purple'
  if (scanner?.startsWith('rule:')) return 'cyan'
  if (scanner) return 'geekblue'
  return 'default'
}

function scannerLabel(scanner?: string) {
  if (scanner === 'verified_merged') return i18n.t('findings.scanner.verified', '已验证')
  if (!scanner) return 'unknown'
  return scanner
}

function findingScannerNames(finding: any): string[] {
  const names = new Set<string>()
  const add = (value: any) => {
    const name = String(value || '').trim()
    if (name && name !== 'verified_merged') names.add(name)
  }
  const collectEvidence = (value: any) => {
    if (!value || typeof value !== 'object') return
    add(value.tool)
    add(value.scanner)
    if (Array.isArray(value.evidence_scanners)) value.evidence_scanners.forEach(add)
    if (Array.isArray(value.evidence_sources)) value.evidence_sources.forEach(collectEvidence)
  }
  if (Array.isArray(finding?.evidence_scanners)) finding.evidence_scanners.forEach(add)
  collectEvidence(parseEvidenceJSON(finding?.evidence_json))
  if (names.size === 0) add(finding?.scanner)
  return Array.from(names).sort()
}

function firstNonEmpty(...values: any[]) {
  for (const value of values) {
    const text = String(value || '').trim()
    if (text) return text
  }
  return ''
}

function truncateText(value: string, max = 180) {
  const text = String(value || '').replace(/\s+/g, ' ').trim()
  if (text.length <= max) return text
  return `${text.slice(0, max)}...`
}

function findingLocation(finding: any) {
  const path = finding?.file_path || '-'
  const line = finding?.line_number ? `:${finding.line_number}` : ''
  return `${path}${line}`
}

function severityMeta(severity?: string) {
  return SEVERITY_MAP[severity || ''] || { color: 'default', text: severity || i18n.t('findings.unknown', '未知'), bg: '#f5f5f5', border: '#8c8c8c', softBorder: '#d9d9d9' }
}

function statusMeta(status?: string) {
  return STATUS_MAP[status || ''] || { color: 'default', text: status || i18n.t('findings.unknown', '未知') }
}

function normalizeVerificationStatus(status?: string) {
  return String(status || '').trim().toLowerCase().replace(/[-\s]+/g, '_')
}

function verificationMeta(status?: string) {
  const key = normalizeVerificationStatus(status)
  return VERIFICATION_MAP[key] || { color: 'default', text: key || '尚未复核', rank: 0 }
}

function evidenceGrade(finding: any) {
  const direct = String(finding?.evidence_grade || '').trim().toUpperCase()
  if (direct) return direct
  const evidence = parseEvidenceJSON(finding?.evidence_json)
  return String(evidence?.evidence_grade || '').trim().toUpperCase()
}

function parseEvidenceJSON(value: any): any {
  if (!value) return {}
  if (typeof value === 'object') return value
  try {
    return JSON.parse(String(value))
  } catch {
    return {}
  }
}

function evidenceGradeMeta(finding: any) {
  const grade = evidenceGrade(finding)
  return EVIDENCE_GRADE_MAP[grade] || { color: 'default', text: grade ? `Evidence ${grade}` : 'Evidence -' }
}

function formatConfidence(value: any) {
  const confidence = Number(value || 0)
  if (!confidence) return '-'
  return `${Math.round(Math.min(1, confidence) * 100)}%`
}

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

export default function Findings() {
  const role = useAuthStore((s) => s.user?.role)
  // 审计员只能看漏洞统计，不能看漏洞列表/详情/代码片段
  if (role && !canViewFindingDetail(role)) return <FindingStatsView />
  const canEditFinding = canModifyProjects(role)
  // 项目写角色在编辑表单里改严重级别；安全运营没有编辑表单，单独给严重级别下拉
  return <FindingsWorkbench canEditFinding={canEditFinding} canEditSeverity={!canEditFinding && canEditFindingSeverity(role)} />
}

function FindingsWorkbench({ canEditFinding, canEditSeverity }: { canEditFinding: boolean; canEditSeverity: boolean }) {
  const { t } = useTranslation()
  const [searchParams, setSearchParams] = useSearchParams()
  const urlProjectId = searchParams.get('project_id') || ''
  const scanTaskId = searchParams.get('scan_task_id') || ''
  const scanScope: 'latest' | 'all' = searchParams.get('scan_scope') === 'all' ? 'all' : 'latest'
  const component = searchParams.get('component') || ''
  const manifest = searchParams.get('manifest') || ''

  const [loading, setLoading] = useState(true)
  const [findings, setFindings] = useState<any[]>([])
  const [projectsSummary, setProjectsSummary] = useState<FindingProjectSummaryItem[]>([])
  const [showAllProjects, setShowAllProjects] = useState(false)
  const [scanOptions, setScanOptions] = useState<any[]>([])
  const [resolvedScanMeta, setResolvedScanMeta] = useState<any>(null)
  const scanOptionsReqRef = useRef(0)

  const [total, setTotal] = useState(0)
  const [page, setPage] = useState(1)
  const [pageSize, setPageSize] = useState(12)
  const [severity, setSeverity] = useState<string>('')
  const [status, setStatus] = useState<string>('')
  const [scanner, setScanner] = useState<string>('')
  const [category, setCategory] = useState<string>('')
  const [tier, setTier] = useState<string>('reportable')
  const [feedbackFinding, setFeedbackFinding] = useState<any>(null)
  const [keyword, setKeyword] = useState<string>('')
  const [keywordInput, setKeywordInput] = useState<string>('')
  const [detail, setDetail] = useState<any>(null)
  const [manualFindingOpen, setManualFindingOpen] = useState(false)
  const [editingFinding, setEditingFinding] = useState<any>(null)
  const [manualForm] = Form.useForm()

  const [summaryStats, setSummaryStats] = useState<any>(null)
  const [reviewQueue, setReviewQueue] = useState<any[]>([])
  const [reviewQueueTotal, setReviewQueueTotal] = useState(0)
  const [reviewQueueDeferredTotal, setReviewQueueDeferredTotal] = useState(0)
  const [reviewQueueDeferredReasons, setReviewQueueDeferredReasons] = useState<Record<string, number>>({})
  const [reviewQueuePage, setReviewQueuePage] = useState(1)
  const [reviewQueueLoading, setReviewQueueLoading] = useState(false)

  const projectSummaryById = useMemo(() => {
    const map: Record<string, FindingProjectSummaryItem> = {}
    for (const item of projectsSummary) {
      if (item?.project_id) map[item.project_id] = item
    }
    return map
  }, [projectsSummary])

  const latestScanIdByProject = useMemo(() => {
    const map: Record<string, string> = {}
    for (const item of projectsSummary) {
      if (item?.project_id && item?.latest_scan_id) {
        map[item.project_id] = item.latest_scan_id
      }
    }
    return map
  }, [projectsSummary])

  const inferredProjectId = useMemo(() => {
    if (urlProjectId || !scanTaskId) return ''
    const fromSummary = projectsSummary.find((p) => p.latest_scan_id === scanTaskId)?.project_id
    if (fromSummary) return fromSummary
    const matchedOption = scanOptions.find((s) => s.id === scanTaskId)
    const fromOptions = matchedOption?.project_id || matchedOption?.project?.id
    if (fromOptions) return fromOptions
    if (resolvedScanMeta?.id === scanTaskId) {
      const fromMeta = resolvedScanMeta.project_id || resolvedScanMeta.project?.id
      if (fromMeta) return fromMeta
    }
    const matchedFinding = findings.find((f) => f.scan_task_id === scanTaskId)
    return matchedFinding?.project_id || matchedFinding?.scan_task?.project_id || ''
  }, [urlProjectId, scanTaskId, projectsSummary, scanOptions, resolvedScanMeta, findings])

  const selectedProjectId = urlProjectId || inferredProjectId || ''
  const selectedProjectSummary = selectedProjectId ? projectSummaryById[selectedProjectId] : undefined

  const effectiveScanTaskId = scanTaskId || (selectedProjectId ? selectedProjectSummary?.latest_scan_id || '' : '')
  const isViewingHistoricalScan = Boolean(
    scanTaskId && selectedProjectSummary?.latest_scan_id && scanTaskId !== selectedProjectSummary.latest_scan_id
  )

  useEffect(() => {
    void loadProjectsSummary()
  }, [tier])

  useEffect(() => {
    void loadScanOptions(selectedProjectId)
  }, [selectedProjectId])

  useEffect(() => {
    if (!scanTaskId) {
      setResolvedScanMeta(null)
      return
    }
    const inOptions = scanOptions.some((s) => s.id === scanTaskId)
    if (inOptions || resolvedScanMeta?.id === scanTaskId) return
    let cancelled = false
    scanAPI
      .getSummary(scanTaskId, { silentError: true })
      .then((res: any) => {
        if (!cancelled && res) setResolvedScanMeta(res)
      })
      .catch(() => undefined)
    return () => {
      cancelled = true
    }
  }, [scanTaskId, scanOptions, resolvedScanMeta?.id])

  useEffect(() => {
    void loadFindings()
  }, [page, pageSize, severity, status, scanner, category, keyword, selectedProjectId, scanTaskId, scanScope, tier, component, manifest])

  useEffect(() => {
    void loadReviewQueue()
  }, [selectedProjectId, scanTaskId, scanScope, reviewQueuePage])

  useEffect(() => {
    setPage(1)
    setReviewQueuePage(1)
  }, [selectedProjectId, scanTaskId, scanScope])

  const loadProjectsSummary = async () => {
    try {
      const res: any = await scanAPI.getProjectsSummary({
        confidence_tier: tier !== 'all' ? tier : '',
      })
      setProjectsSummary(res?.items || [])
    } catch {
      // Keep workbench usable if projects-summary fails.
    }
  }

  const loadScanOptions = async (projectId?: string) => {
    const seq = ++scanOptionsReqRef.current
    try {
      const res: any = await scanAPI.list(
        {
          project_id: projectId || undefined,
          page: 1,
          page_size: 200,
          view: 'options',
        },
        { silentError: true }
      )
      if (seq !== scanOptionsReqRef.current) return
      setScanOptions(res?.items || [])
    } catch {
      // Scan filters remain usable when the optional scan-options request fails.
    }
  }

  const loadFindings = async () => {
    setLoading(true)
    try {
      const params: any = { page, page_size: pageSize, grouped: true }
      if (selectedProjectId) params.project_id = selectedProjectId
      if (scanTaskId) {
        params.scan_task_id = scanTaskId
      } else {
        params.scan_scope = scanScope
      }
      if (component) params.component = component
      if (manifest) params.manifest = manifest
      if (severity) params.severity = severity
      if (status) params.status = status
      if (scanner) params.scanner = scanner
      if (category) params.category = category
      if (keyword) params.search = keyword
      if (tier && tier !== 'all') params.confidence_tier = tier
      const res: any = await scanAPI.getAllFindings(params)
      setFindings(res?.items || [])
      setTotal(res?.total || 0)
      setSummaryStats(res?.stats || null)
    } finally {
      setLoading(false)
    }
  }

  const loadReviewQueue = async () => {
    setReviewQueueLoading(true)
    try {
      const params: any = { page: reviewQueuePage, page_size: 20 }
      if (selectedProjectId) params.project_id = selectedProjectId
      if (scanTaskId) {
        params.scan_task_id = scanTaskId
      } else {
        params.scan_scope = scanScope
      }
      const res: any = await scanAPI.getReviewQueue(params)
      setReviewQueue(res?.items || [])
      setReviewQueueTotal(res?.total || 0)
      setReviewQueueDeferredTotal(res?.deferred_total || 0)
      setReviewQueueDeferredReasons(res?.deferred_reasons || {})
    } finally {
      setReviewQueueLoading(false)
    }
  }

  const allProjectsTotals = useMemo(() => {
    let critical = 0
    let high = 0
    let openTotal = 0
    for (const item of projectsSummary) {
      critical += Number(item.critical || 0)
      high += Number(item.high || 0)
      openTotal += Number(item.open_total || 0)
    }
    return {
      projectCount: projectsSummary.length,
      critical,
      high,
      openTotal,
    }
  }, [projectsSummary])

  const visibleProjectCards = useMemo(() => {
    if (projectsSummary.length <= 5 || showAllProjects) return projectsSummary
    const topFive = projectsSummary.slice(0, 5)
    if (selectedProjectSummary && !topFive.some((item) => item.project_id === selectedProjectSummary.project_id)) {
      return [...projectsSummary.slice(0, 4), selectedProjectSummary]
    }
    return topFive
  }, [projectsSummary, showAllProjects, selectedProjectSummary])

  const activeScanMeta = useMemo(() => {
    if (!scanTaskId) return null
    const fromOptions = scanOptions.find((s) => s.id === scanTaskId)
    if (fromOptions) return fromOptions
    if (resolvedScanMeta?.id === scanTaskId) return resolvedScanMeta
    const fromFinding = findings.find((f) => f.scan_task_id === scanTaskId)?.scan_task
    return fromFinding || null
  }, [scanTaskId, scanOptions, resolvedScanMeta, findings])

  const historicalScanLabel = useMemo(() => {
    if (!scanTaskId) return ''
    if (!activeScanMeta) return scanTaskId.slice(0, 8)
    const timeStr = formatDateTime(activeScanMeta.completed_at || activeScanMeta.created_at)
    const rev = activeScanMeta.branch
      ? `${activeScanMeta.branch}${activeScanMeta.commit_sha ? '@' + String(activeScanMeta.commit_sha).slice(0, 7) : ''}`
      : ''
    return [timeStr !== '-' ? timeStr : '', activeScanMeta.scan_type || '', rev, `[${scanTaskId.slice(0, 8)}]`]
      .filter(Boolean)
      .join(' · ')
  }, [scanTaskId, activeScanMeta])

  const projectSelectOptions = useMemo(() => {
    const opts = projectsSummary.map((p) => ({
      value: p.project_id,
      label: p.project_name || p.project_id.slice(0, 8),
    }))
    if (selectedProjectId && !opts.some((o) => o.value === selectedProjectId)) {
      const fallbackName =
        activeScanMeta?.project?.name ||
        activeScanMeta?.project_name ||
        findings.find((f) => (f.project_id || f.scan_task?.project_id) === selectedProjectId)?.scan_task?.project?.name ||
        selectedProjectId.slice(0, 8)
      opts.unshift({ value: selectedProjectId, label: fallbackName })
    }
    return opts
  }, [projectsSummary, selectedProjectId, activeScanMeta, findings])

  const scanBatchOptions = useMemo(() => {
    const formatBatchItem = (scan: any, includeProjectPrefix: boolean) => {
      const projId = scan.project_id || scan.project?.id || ''
      const projName =
        scan.project?.name ||
        scan.project_name ||
        projectSummaryById[projId]?.project_name ||
        (projId ? projId.slice(0, 8) : '-')
      const latestId = selectedProjectId
        ? selectedProjectSummary?.latest_scan_id
        : projId
          ? latestScanIdByProject[projId]
          : ''
      const isLatest = Boolean(latestId && scan.id === latestId)
      const prefix = isLatest
        ? t('findings.filter.latestPrefix', '[最新] ')
        : t('findings.filter.historyPrefix', '[历史] ')
      const timeText = formatDateTime(scan.completed_at || scan.created_at)
      const statusText = scanStatusLabel(scan.status)
      const countText = t('findings.filter.findingsCount', '{{count}} 项', {
        count: scan.findings ?? scan.findings_count ?? 0,
      })
      const rev = `${scan.branch || '-'}${scan.commit_sha ? '@' + String(scan.commit_sha).slice(0, 7) : ''}`
      const coreLabel = `${prefix}${timeText} · ${scan.scan_type || '-'}${statusText ? ' · ' + statusText : ''} · ${countText} · ${rev} [${String(scan.id || '').slice(0, 8)}]`
      return {
        value: scan.id,
        label: includeProjectPrefix ? `${projName} · ${coreLabel}` : coreLabel,
      }
    }

    if (selectedProjectId) {
      const filteredScans = scanOptions.filter((s) => {
        const sProjId = s.project_id || s.project?.id
        return !sProjId || sProjId === selectedProjectId
      })
      const historyItems = filteredScans.map((s) => formatBatchItem(s, false))
      if (scanTaskId && !historyItems.some((item) => item.value === scanTaskId)) {
        historyItems.unshift(
          activeScanMeta
            ? formatBatchItem({ ...activeScanMeta, id: scanTaskId }, false)
            : { value: scanTaskId, label: `${t('findings.filter.historyPrefix', '[历史] ')}[${scanTaskId.slice(0, 8)}]` }
        )
      }
      const historyCount = Math.max(selectedProjectSummary?.total_scans || 0, historyItems.length)
      return [
        {
          value: LATEST_AUTO_SCAN_VALUE,
          label: t('findings.filter.latestAutoFollow', '✨ 最新完成扫描（自动跟随 · {{time}} · {{branch}}）', {
            time: formatShortTime(selectedProjectSummary?.latest_scan_at),
            branch: selectedProjectSummary?.branch || '-',
          }),
        },
        {
          label: t('findings.filter.historyGroup', '历史扫描记录（共 {{count}} 次）', { count: historyCount }),
          options: historyItems,
        },
      ]
    }

    const globalItems = scanOptions.map((s) => formatBatchItem(s, true))
    if (scanTaskId && !globalItems.some((item) => item.value === scanTaskId)) {
      globalItems.unshift(
        activeScanMeta
          ? formatBatchItem({ ...activeScanMeta, id: scanTaskId }, true)
          : { value: scanTaskId, label: `[${scanTaskId.slice(0, 8)}]` }
      )
    }
    return globalItems
  }, [
    selectedProjectId,
    selectedProjectSummary,
    scanOptions,
    scanTaskId,
    activeScanMeta,
    projectSummaryById,
    latestScanIdByProject,
    t,
  ])

  const scanSelectValue = useMemo(() => {
    if (scanTaskId) return scanTaskId
    if (selectedProjectId && scanScope === 'latest') return LATEST_AUTO_SCAN_VALUE
    return undefined
  }, [scanTaskId, selectedProjectId, scanScope])

  const pageStats = useMemo(() => {
    const severityCounts: Record<string, number> = summaryStats?.raw_severity || summaryStats?.severity || {}
    const statusCounts: Record<string, number> = summaryStats?.status || {}
    return { severityCounts, statusCounts }
  }, [summaryStats])

  const openManualFinding = (finding?: any) => {
    setEditingFinding(finding || null)
    manualForm.setFieldsValue(finding || { severity: 'medium', dimension: 'security', status: 'open', line_number: 1, confidence: 1 })
    setManualFindingOpen(true)
  }

  const saveManualFinding = async () => {
    const values = await manualForm.validateFields()
    if (editingFinding?.id) await scanAPI.updateFinding(editingFinding.id, values)
    else if (effectiveScanTaskId) await scanAPI.createManualFinding(effectiveScanTaskId, values)
    else {
      message.warning('Select a project or scan task first')
      return
    }
    message.success(editingFinding ? 'Finding updated' : 'Manual finding created')
    setManualFindingOpen(false)
    setEditingFinding(null)
    manualForm.resetFields()
    await Promise.all([loadFindings(), loadProjectsSummary()])
  }

  const downloadFixProposal = async (finding: any) => {
    const proposal: any = await scanAPI.createFixProposal(finding.id)
    const blob = new Blob([proposal.patch || ''], { type: 'text/x-diff' })
    const url = URL.createObjectURL(blob)
    const anchor = document.createElement('a')
    anchor.href = url
    anchor.download = `aicr-fix-${String(finding.id).slice(0, 8)}.patch`
    anchor.click()
    URL.revokeObjectURL(url)
    const reasons: string[] = proposal.verification_reasons || []
    switch (proposal.verification_status) {
      case 'verified':
        message.success('修复提案已生成，复验通过；审核后可发布为 GitHub PR 或 GitLab MR')
        break
      case 'still_vulnerable':
      case 'rejected':
        Modal.warning({
          title: '修复提案未通过复验',
          content: (
            <div>
              <p>补丁已下载，但复验认为它没有修复该漏洞或引入了新问题，发布前需要修改或由审核人确认：</p>
              <ul className="list-disc pl-5">{reasons.map((reason) => <li key={reason}>{reason}</li>)}</ul>
            </div>
          ),
        })
        break
      default:
        message.info('修复提案已生成；函数内无法确定性复验，发布前会再做一次模型复核')
    }
  }

  const handleUpdateStatus = async (target: any, newStatus: string) => {
    const id = target?.id
    if (!id) return
    const clusterId = target?.review_cluster_id
    const clusterSize = Number(target?.review_cluster_size || 0)
    if (clusterId && clusterSize > 1) {
      await new Promise<void>((resolve) => {
        Modal.confirm({
          title: `处理同组 ${clusterSize} 个候选`,
          content: '这些候选具有相同根因、依赖或调用链。本次人工结论将应用到整组，并作为后续扫描的最高优先级复核知识。',
          okText: '确认整组处理',
          cancelText: '取消',
          onOk: async () => {
            await scanAPI.updateReviewCluster(clusterId, newStatus)
            message.success(`已处理同组 ${clusterSize} 个候选`)
            setDetail(null)
            await Promise.all([loadFindings(), loadReviewQueue(), loadProjectsSummary()])
            resolve()
          },
          onCancel: () => resolve(),
        })
      })
      return
    }
    await scanAPI.updateFinding(id, { status: newStatus })
    setFindings((items) => items.map((item) => (item.id === id ? { ...item, status: newStatus } : item)))
    setDetail((item: any) => (item?.id === id ? { ...item, status: newStatus } : item))
    if (newStatus === 'false_positive') setFeedbackFinding(target)
    void loadFindings()
    void loadReviewQueue()
    void loadProjectsSummary()
  }

  const handleUpdateSeverity = async (target: any, nextSeverity: string) => {
    const id = target?.id
    if (!id) return
    await scanAPI.updateFinding(id, { severity: nextSeverity })
    setFindings((items) => items.map((item) => (item.id === id ? { ...item, severity: nextSeverity } : item)))
    setDetail((item: any) => (item?.id === id ? { ...item, severity: nextSeverity } : item))
    void loadFindings()
    void loadProjectsSummary()
  }

  const handleDownloadSARIF = async () => {
    if (!effectiveScanTaskId) {
      message.info('Please select a project or scan task first')
      return
    }
    const res: any = await scanAPI.downloadSARIF(effectiveScanTaskId)
    const blob = res instanceof Blob ? res : new Blob([JSON.stringify(res, null, 2)], { type: 'application/sarif+json' })
    downloadBlob(blob, `aicr-${effectiveScanTaskId.slice(0, 8)}.sarif`)
  }

  const handleCreateSuppression = (target: any) => {
    const id = target?.id
    if (!id) return
    Modal.confirm({
      title: 'Create suppression rule',
      content: 'Future findings with the same project signature will be ignored until the rule is disabled.',
      okText: 'Create',
      cancelText: 'Cancel',
      onOk: async () => {
        await scanAPI.createSuppression({ finding_id: id, reason: 'manual suppression from review workbench' })
        message.success('Suppression rule created')
        setDetail((item: any) => (item?.id === id ? { ...item, status: 'ignored' } : item))
        await Promise.all([loadFindings(), loadReviewQueue(), loadProjectsSummary()])
      },
    })
  }

  const resetFilters = () => {
    setTier('reportable')
    setSeverity('')
    setStatus('')
    setScanner('')
    setCategory('')
    setKeyword('')
    setKeywordInput('')
    setSearchParams({})
    setPage(1)
  }

  const handleSelectProject = (projectId?: string) => {
    const next = new URLSearchParams(searchParams)
    if (projectId) {
      if (urlProjectId && urlProjectId !== projectId) {
        next.delete('manifest')
      }
      next.set('project_id', projectId)
    } else {
      next.delete('project_id')
      next.delete('manifest')
    }
    next.delete('scan_task_id')
    next.delete('scan_scope')
    setSearchParams(next)
    setPage(1)
  }

  const handleScanBatchChange = (value?: string) => {
    const next = new URLSearchParams(searchParams)
    if (!value || value === LATEST_AUTO_SCAN_VALUE) {
      next.delete('scan_task_id')
      next.delete('scan_scope')
      if (selectedProjectId) {
        next.set('project_id', selectedProjectId)
      }
    } else {
      next.set('scan_task_id', value)
      next.delete('scan_scope')
      if (selectedProjectId) {
        next.set('project_id', selectedProjectId)
      } else {
        const picked = scanOptions.find((s) => s.id === value)
        const pickedProjectId = picked?.project_id || picked?.project?.id
        if (pickedProjectId) {
          next.set('project_id', pickedProjectId)
        }
      }
    }
    setSearchParams(next)
    setPage(1)
  }

  const handleScanScopeChange = (nextScope: 'latest' | 'all') => {
    const next = new URLSearchParams(searchParams)
    next.delete('scan_task_id')
    if (selectedProjectId) {
      next.set('project_id', selectedProjectId)
    }
    if (nextScope === 'all') {
      next.set('scan_scope', 'all')
    } else {
      next.delete('scan_scope')
    }
    setSearchParams(next)
    setPage(1)
  }

  const switchToLatestScan = () => {
    const next = new URLSearchParams(searchParams)
    next.delete('scan_task_id')
    next.delete('scan_scope')
    if (selectedProjectId) {
      next.set('project_id', selectedProjectId)
    }
    setSearchParams(next)
    setPage(1)
  }

  const handlePageChange = (nextPage: number, nextPageSize: number) => {
    if (nextPageSize !== pageSize) {
      setPageSize(nextPageSize)
      setPage(1)
      return
    }
    setPage(nextPage)
  }

  const isAllProjectsActive = !selectedProjectId && !scanTaskId

  return (
    <div className="space-y-4">
      <PageHeader
        icon={<BugOutlined />}
        title={t('findings.title.main', '漏洞发现')}
        description={component ? `${component}${manifest ? ' · ' + manifest : ''}` : t('findings.page.desc', '集中查看与处置全部漏洞发现')}
        extra={(
          <Space>
            <Button icon={<DownloadOutlined />} disabled={!effectiveScanTaskId} onClick={handleDownloadSARIF}>
              SARIF
            </Button>
            {canEditFinding && (
              <Button type="primary" disabled={!effectiveScanTaskId} onClick={() => openManualFinding()}>
                New manual finding
              </Button>
            )}
          </Space>
        )}
      />

      {/* Top Project Risk Quick-Cards Strip (形态 A) */}
      <div className="space-y-2">
        <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6">
          <button
            type="button"
            onClick={() => handleSelectProject(undefined)}
            className={`group flex flex-col justify-between rounded-xl border p-3 text-left transition ${
              isAllProjectsActive
                ? 'border-blue-500 bg-blue-50/70 shadow-sm ring-1 ring-blue-500/30'
                : 'border-slate-200 bg-white hover:border-blue-300 hover:shadow-sm'
            }`}
          >
            <div className="flex items-center justify-between gap-2">
              <span className="flex min-w-0 items-center gap-1.5 text-sm font-semibold text-slate-900">
                <AppstoreOutlined className={isAllProjectsActive ? 'text-blue-600' : 'text-slate-400'} />
                <span className="truncate">{t('findings.projectsCard.allProjectsTitle', '全部项目（最新扫描）')}</span>
              </span>
            </div>
            <div className="mt-1.5 text-xs text-slate-500">
              {t('findings.projectsCard.coveredProjects', '覆盖 {{count}} 个项目', { count: allProjectsTotals.projectCount })}
            </div>
            <div className="mt-2 flex flex-wrap items-center gap-1.5 text-xs">
              <span className="inline-flex items-center gap-1 rounded bg-rose-50 px-1.5 py-0.5 font-medium text-rose-600">
                {t('findings.projectsCard.critical', '严重')} <b className="tabular-nums">{allProjectsTotals.critical}</b>
              </span>
              <span className="inline-flex items-center gap-1 rounded bg-orange-50 px-1.5 py-0.5 font-medium text-orange-600">
                {t('findings.projectsCard.high', '高危')} <b className="tabular-nums">{allProjectsTotals.high}</b>
              </span>
              <span className="inline-flex items-center gap-1 rounded bg-slate-100 px-1.5 py-0.5 font-medium text-slate-700">
                {t('findings.projectsCard.open', '待处理')} <b className="tabular-nums">{allProjectsTotals.openTotal}</b>
              </span>
            </div>
          </button>

          {visibleProjectCards.map((proj) => {
            const isActive = selectedProjectId === proj.project_id
            return (
              <button
                key={proj.project_id}
                type="button"
                onClick={() => handleSelectProject(proj.project_id)}
                className={`group flex flex-col justify-between rounded-xl border p-3 text-left transition ${
                  isActive
                    ? 'border-blue-500 bg-blue-50/70 shadow-sm ring-1 ring-blue-500/30'
                    : 'border-slate-200 bg-white hover:border-blue-300 hover:shadow-sm'
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <Tooltip title={proj.project_name}>
                    <span className="flex min-w-0 items-center gap-1.5 text-sm font-semibold text-slate-900">
                      <FolderOpenOutlined className={isActive ? 'text-blue-600' : 'text-slate-400'} />
                      <span className="truncate">{proj.project_name}</span>
                    </span>
                  </Tooltip>
                  <span className="shrink-0 rounded bg-slate-100 px-1.5 py-0.5 text-[11px] text-slate-600 tabular-nums">
                    {t('findings.projectsCard.historyCount', '历史 {{count}} 次', { count: proj.total_scans || 0 })}
                  </span>
                </div>
                <div className="mt-1.5 flex items-center justify-between gap-2 text-[11px] text-slate-500">
                  <span className="inline-flex items-center gap-1 truncate">
                    <ClockCircleOutlined />
                    {formatShortTime(proj.latest_scan_at)}
                  </span>
                  {proj.branch && <code className="max-w-[84px] truncate text-[11px] text-slate-500">{proj.branch}</code>}
                </div>
                <div className="mt-2 flex flex-wrap items-center gap-1.5 text-xs">
                  <span className="inline-flex items-center gap-1 rounded bg-rose-50 px-1.5 py-0.5 font-medium text-rose-600">
                    {t('findings.projectsCard.critical', '严重')} <b className="tabular-nums">{proj.critical || 0}</b>
                  </span>
                  <span className="inline-flex items-center gap-1 rounded bg-orange-50 px-1.5 py-0.5 font-medium text-orange-600">
                    {t('findings.projectsCard.high', '高危')} <b className="tabular-nums">{proj.high || 0}</b>
                  </span>
                  <span className="inline-flex items-center gap-1 rounded bg-slate-100 px-1.5 py-0.5 font-medium text-slate-700">
                    {t('findings.projectsCard.open', '待处理')} <b className="tabular-nums">{proj.open_total || 0}</b>
                  </span>
                </div>
              </button>
            )
          })}
        </div>

        {projectsSummary.length > 5 && (
          <div className="flex justify-end">
            <Button
              size="small"
              type="link"
              icon={showAllProjects ? <UpOutlined /> : <DownOutlined />}
              onClick={() => setShowAllProjects((prev) => !prev)}
            >
              {showAllProjects
                ? t('findings.projectsCard.collapse', '收起')
                : t('findings.projectsCard.expandAll', '展开全部 ({{count}})', { count: projectsSummary.length })}
            </Button>
          </div>
        )}
      </div>

      <Card className="page-card">
        <TableToolbar
          left={(
            <Space wrap>
              <Select
                placeholder={t('findings.filter.project', '选择项目')}
                allowClear
                showSearch
                style={{ width: 190 }}
                value={selectedProjectId || undefined}
                onChange={(v) => handleSelectProject(v || undefined)}
                optionFilterProp="label"
                options={projectSelectOptions}
              />
              <Select
                placeholder={t('findings.filter.scanBatch', '扫描批次')}
                allowClear
                showSearch
                style={{ width: 340 }}
                popupMatchSelectWidth={460}
                value={scanSelectValue}
                onChange={handleScanBatchChange}
                optionFilterProp="label"
                options={scanBatchOptions as any}
              />
              <Radio.Group
                optionType="button"
                buttonStyle="solid"
                value={scanTaskId ? (isViewingHistoricalScan ? '' : 'latest') : scanScope}
                onChange={(e) => handleScanScopeChange(e.target.value)}
                options={[
                  { value: 'latest', label: t('findings.scope.latestOnly', '仅看最新扫描') },
                  { value: 'all', label: t('findings.scope.includeHistory', '包含历史批次') },
                ]}
              />
              <Select
                aria-label="可信度视图"
                style={{ width: 260 }}
                value={tier}
                onChange={(v) => { setTier(v || 'reportable'); setPage(1) }}
                options={CONFIDENCE_TIER_FILTERS}
              />
              <Select
                placeholder={t('findings.filter.severity', '严重程度')}
                allowClear
                style={{ width: 115 }}
                value={severity || undefined}
                onChange={(v) => { setSeverity(v || ''); setPage(1) }}
                options={Object.entries(SEVERITY_MAP).map(([k, v]: any) => ({ value: k, label: v.text }))}
              />
              <Select
                placeholder={t('findings.filter.status', '状态')}
                allowClear
                style={{ width: 115 }}
                value={status || undefined}
                onChange={(v) => { setStatus(v || ''); setPage(1) }}
                options={Object.entries(STATUS_MAP).map(([k, v]: any) => ({ value: k, label: v.text }))}
              />
              <Select
                placeholder={t('findings.filter.scanner', '扫描器')}
                allowClear
                style={{ width: 140 }}
                value={scanner || undefined}
                onChange={(v) => { setScanner(v || ''); setPage(1) }}
                options={[
                  { value: 'ai_llm', label: 'AI LLM' },
                  { value: 'semgrep', label: 'Semgrep' },
                  { value: 'bandit', label: 'Bandit' },
                  { value: 'gitleaks', label: 'Gitleaks' },
                  { value: 'trufflehog', label: 'TruffleHog' },
                  { value: 'trivy', label: 'Trivy' },
                  { value: 'osv-scanner', label: 'OSV-Scanner' },
                  { value: 'npm-audit', label: 'npm audit' },
                  { value: 'pip-audit', label: 'pip-audit' },
                  { value: 'gosec', label: 'gosec' },
                ]}
              />
              <Input
                allowClear
                placeholder={t('findings.filter.category', '类别')}
                style={{ width: 130 }}
                value={category}
                onChange={(e) => { setCategory(e.target.value); setPage(1) }}
              />
              <Input.Search
                allowClear
                placeholder={t('findings.filter.keyword', '标题/文件/描述')}
                style={{ width: 220 }}
                value={keywordInput}
                onChange={(e) => {
                  setKeywordInput(e.target.value)
                  if (!e.target.value) {
                    setKeyword('')
                    setPage(1)
                  }
                }}
                onSearch={(v) => { setKeyword(v.trim()); setPage(1) }}
              />
            </Space>
          )}
          right={(
            <Space wrap>
              <span className="table-sub-text">
                {effectiveScanTaskId ? `${t('findings.filter.scanBatch', '扫描批次')} ${effectiveScanTaskId.slice(0, 8)} · ` : ''}
                {t('findings.filter.totalSummary', '当前筛选共 {{total}} 个漏洞；本页显示 {{count}} 个', { total, count: findings.length })}
              </span>
              <Button onClick={resetFilters}>{t('findings.btn.reset', '重置')}</Button>
            </Space>
          )}
        />
      </Card>

      {isViewingHistoricalScan && (
        <Alert
          type="warning"
          showIcon
          icon={<HistoryOutlined />}
          message={t('findings.alert.historicalSnapshot', '当前正在查看历史扫描快照（{{label}}），非该项目最新扫描结果', {
            label: historicalScanLabel,
          })}
          action={(
            <Button size="small" type="link" onClick={switchToLatestScan}>
              {t('findings.alert.switchToLatest', '切换至最新扫描')}
            </Button>
          )}
        />
      )}

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-[minmax(0,1fr)_320px]">
        <main className="space-y-3">
          {loading ? (
            Array.from({ length: 5 }).map((_, index) => (
              <div key={index} className="h-32 animate-pulse rounded-md border border-gray-200 bg-white" />
            ))
          ) : findings.length === 0 ? (
            <div className="rounded-md border border-gray-200 bg-white py-12">
              <Empty description={t('findings.empty.noFindings', '暂无漏洞发现')} />
            </div>
          ) : (
            findings.map((finding) => {
              const sev = severityMeta(finding.severity)
              const stat = statusMeta(finding.status)
              const verify = verificationMeta(finding.verification_status)
              const evidence = evidenceGradeMeta(finding)
              const findingProjectId = finding.project_id || finding.scan_task?.project_id || ''
              const findingProjectName =
                finding.scan_task?.project?.name ||
                (findingProjectId ? projectSummaryById[findingProjectId]?.project_name : '') ||
                '-'
              const findingScanTime = formatShortTime(finding.scan_task?.completed_at || finding.scan_task?.created_at)
              const isHistoricalBatch = Boolean(
                (scanScope === 'all' &&
                  findingProjectId &&
                  latestScanIdByProject[findingProjectId] &&
                  finding.scan_task_id !== latestScanIdByProject[findingProjectId]) ||
                  isViewingHistoricalScan
              )
              return (
                <article
                  key={finding.id}
                  className="rounded-md border bg-white p-4 transition hover:border-blue-200 hover:shadow-sm"
                  style={{ borderLeft: `4px solid ${sev.border}` }}
                >
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div className="min-w-0 flex-1">
                      <div className="mb-2 flex flex-wrap items-center gap-2">
                        <SeverityPill severity={finding.severity} label={sev.text} />
                        <Badge status={stat.color as any} text={stat.text} />
                        {normalizeVerificationStatus(finding.verification_status) && <Tag color={verify.color}>{verify.text}</Tag>}
                        {confidenceTierMeta(finding.confidence_tier) && <Tooltip title={confidenceTierMeta(finding.confidence_tier)?.tip}><Tag color={confidenceTierMeta(finding.confidence_tier)?.color}>{confidenceTierMeta(finding.confidence_tier)?.text}</Tag></Tooltip>}
                        {findingTags(finding).filter((tag) => REVIEW_TAG_LABELS[tag]).map((tag) => <Tag key={tag} color={REVIEW_TAG_LABELS[tag].color}>{REVIEW_TAG_LABELS[tag].text}</Tag>)}
                        {evidenceGrade(finding) && <Tag color={evidence.color}>{evidence.text}</Tag>}
                        {finding.confidence > 0 && <Tag color="green">{t('findings.tag.confidence', '置信度')} {formatConfidence(finding.confidence)}</Tag>}
                      </div>
                      <h3 className="m-0 text-base font-semibold leading-6 text-slate-950">{findingDisplayTitle(finding)}</h3>
                      <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-slate-500">
                        {findingProjectId ? (
                          <button
                            type="button"
                            className="cursor-pointer border-0 bg-transparent p-0 text-xs font-medium text-blue-600 hover:text-blue-700 hover:underline"
                            onClick={() => handleSelectProject(findingProjectId)}
                          >
                            {findingProjectName}
                          </button>
                        ) : (
                          <span>{findingProjectName}</span>
                        )}
                        <Tag color="blue" className="m-0">{finding.scan_task?.scan_type || '-'}</Tag>
                        <code>{finding.scan_task_id?.slice(0, 8) || '-'}</code>
                        {findingScanTime !== '-' && (
                          <span className="inline-flex items-center gap-1">
                            <ClockCircleOutlined />
                            {findingScanTime}
                          </span>
                        )}
                        {isHistoricalBatch && (
                          <Tag color="gold" className="m-0">
                            {t('findings.tag.historicalBatch', '历史批次')}
                          </Tag>
                        )}
                      </div>
                    </div>
                    <Space>
                      <Button size="small" icon={<EyeOutlined />} onClick={() => setDetail(finding)}>{t('findings.btn.detail', '详情')}</Button>
                      {canEditSeverity && (
                        <Select
                          size="small"
                          value={String(finding.severity || 'info').toLowerCase()}
                          style={{ width: 90 }}
                          onChange={(v) => void handleUpdateSeverity(finding, v).then(() => message.success(t('findings.severityUpdated', '严重级别已更新')))}
                          options={Object.entries(SEVERITY_MAP).map(([k, v]: any) => ({ value: k, label: v.text }))}
                        />
                      )}
                      <Select
                        size="small"
                        value={finding.status}
                        style={{ width: 100 }}
                        onChange={(v) => handleUpdateStatus(finding, v)}
                        options={Object.entries(STATUS_MAP).map(([k, v]: any) => ({ value: k, label: v.text }))}
                      />
                    </Space>
                  </div>

                  <p className="mb-3 mt-3 text-sm leading-6 text-slate-700">
                    {truncateText(firstNonEmpty(finding.description, finding.data_flow, t('findings.empty.noDesc', '暂无漏洞描述')), 220)}
                  </p>

                  <div className="grid grid-cols-1 gap-2 text-sm md:grid-cols-[1.1fr_1fr]">
                    <div className="min-w-0 rounded border border-gray-100 bg-gray-50 px-3 py-2">
                      <div className="text-xs text-slate-500">{t('findings.tag.file', '文件')}</div>
                      <Tooltip title={findingLocation(finding)}>
                        <code className="block truncate text-slate-800">{findingLocation(finding)}</code>
                      </Tooltip>
                    </div>
                    <div className="flex flex-wrap items-center gap-2 rounded border border-gray-100 bg-gray-50 px-3 py-2">
                      {findingScannerNames(finding).length > 0
                        ? findingScannerNames(finding).map((name) => <Tag key={name} color={scannerColor(name)}>{scannerLabel(name)}</Tag>)
                        : <Tag color={scannerColor(finding.scanner)}>{scannerLabel(finding.scanner)}</Tag>}
                      {finding.category && <Tag>{finding.category}</Tag>}
                      {finding.cwe && <Tag color="volcano">{finding.cwe}</Tag>}
                      {finding.data_flow && <Tag color="cyan">{t('findings.tag.dataFlow', '数据流')}</Tag>}
                      {finding.poc && <Tag color="purple">POC</Tag>}
                      {!findingIsTrivy(finding) && findingRemediationView(finding).code && <Tag color="green">{t('findings.tag.fixCode', '修复代码')}</Tag>}
                    </div>
                  </div>
                </article>
              )
            })
          )}

          <div className="flex justify-end rounded-md border border-gray-200 bg-white px-4 py-3">
            <Pagination
              current={page}
              total={total}
              pageSize={pageSize}
              showSizeChanger
              pageSizeOptions={[12, 24, 50, 100]}
              showTotal={(t_val) => t('findings.pagination.total', '共 {{total}} 个正式漏洞', { total: t_val })}
              onChange={handlePageChange}
            />
          </div>
        </main>

        <aside className="space-y-5 xl:sticky xl:top-20 xl:self-start">
          <div className="rounded-md border border-gray-200 bg-white p-4">
            <div className="mb-3 flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 font-semibold text-slate-900">
                <UnorderedListOutlined className="text-orange-500" />
                复核队列
              </div>
              <Tag color={reviewQueueTotal > 0 ? 'orange' : 'default'} className="m-0 tabular-nums font-semibold">{reviewQueueTotal}</Tag>
            </div>
            {reviewQueueDeferredTotal > 0 && (
              <div className="mb-3 text-xs leading-5 text-slate-500">
                另有 {reviewQueueDeferredTotal} 条未确认候选不属于人工漏洞复核：
                {[
                  ['rerun_required', '补证重试'],
                  ['coverage_required', '源码补扫'],
                  ['review_capacity_required', '模型验证排队'],
                  ['evidence_acquisition_required', '本地证据定位'],
                ].filter(([key]) => reviewQueueDeferredReasons[key] > 0).map(([key, label]) => `${label} ${reviewQueueDeferredReasons[key]}`).join('、')}。
              </div>
            )}
            {reviewQueueLoading ? (
              <div className="max-h-[720px] space-y-2 overflow-y-auto pr-1">
                {Array.from({ length: 3 }).map((_, index) => (
                  <div key={index} className="h-16 animate-pulse rounded border border-gray-100 bg-gray-50" />
                ))}
              </div>
            ) : reviewQueue.length === 0 ? (
              <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={t('findings.empty.noReview', '暂无待复核项')} />
            ) : (
              <div className="space-y-2">
                {reviewQueue.map((item) => {
                  const sev = severityMeta(item.severity)
                  const evidence = evidenceGradeMeta(item)
                  return (
                    <button
                      key={item.id}
                      type="button"
                      className="block w-full rounded border border-gray-100 bg-gray-50 px-3 py-2 text-left transition hover:border-orange-200 hover:bg-orange-50"
                      onClick={() => setDetail(item)}
                    >
                      <div className="mb-1 truncate text-sm font-semibold text-slate-900">{findingDisplayTitle(item)}</div>
                      <div className="mb-2 line-clamp-2 text-xs leading-5 text-slate-500">{item.review_reason || '建议人工复核'}</div>
                      <div className="flex flex-wrap gap-1">
                        <SeverityPill severity={item.severity} label={sev.text} />
                        {evidenceGrade(item) && <Tag color={evidence.color} className="m-0">{evidence.text}</Tag>}
                        {Number(item.review_cluster_size || 0) > 1 && <Tag color="geekblue" className="m-0">同组 {item.review_cluster_size} 项</Tag>}
                      </div>
                    </button>
                  )
                })}
                {reviewQueueTotal > 20 && (
                  <Pagination size="small" current={reviewQueuePage} pageSize={20} total={reviewQueueTotal} onChange={setReviewQueuePage} showSizeChanger={false} />
                )}
              </div>
            )}
          </div>

          <div className="rounded-md border border-gray-200 bg-white p-4">
            <div className="mb-3 font-semibold text-slate-900">{t('findings.title.overview', '漏洞概览')}</div>
            <div className="mb-3 text-xs text-slate-500">当前筛选：原始记录 {summaryStats?.raw_total ?? total} 条，归并后 {total} 组。其中许可证合规项 {summaryStats?.compliance_total ?? 0} 条，不代表代码漏洞。与扫描中心对比时请选择同一扫描且清除其他筛选。</div>
            <div className="space-y-3">
              {severityOrder.map((key) => {
                const sev = severityMeta(key)
                const count = pageStats.severityCounts[key] || 0
                return (
                  <div key={key}>
                    <div className="mb-1 flex items-center justify-between text-sm">
                      <SeverityPill severity={key} label={sev.text} />
                      <strong className="tabular-nums">{count}</strong>
                    </div>
                    <Progress
                      percent={(summaryStats?.raw_total ?? total) ? Math.round((count / (summaryStats?.raw_total ?? total)) * 100) : 0}
                      showInfo={false}
                      strokeColor={sev.border}
                    />
                  </div>
                )
              })}
            </div>
          </div>

          <div className="rounded-md border border-gray-200 bg-white p-4">
            <div className="mb-3 font-semibold text-slate-900">{t('findings.title.status', '处理状态')}</div>
            <div className="space-y-2">
              {Object.entries(STATUS_MAP).map(([key, meta]: any) => (
                <div key={key} className="flex items-center justify-between rounded border border-gray-100 px-3 py-2 text-sm">
                  <Badge status={meta.color as any} text={meta.text} />
                  <strong className="tabular-nums">{pageStats.statusCounts[key] || 0}</strong>
                </div>
              ))}
            </div>
          </div>
        </aside>
      </div>

      <Modal title={editingFinding ? 'Edit finding' : 'New manual finding'} open={manualFindingOpen} onOk={saveManualFinding} onCancel={() => setManualFindingOpen(false)} width={720}>
        <Form form={manualForm} layout="vertical">
          <Form.Item name="title" label="Title" rules={[{ required: true }]}><Input /></Form.Item>
          <Form.Item name="file_path" label="File path" rules={[{ required: true }]}><Input /></Form.Item>
          <Space style={{ width: '100%' }}><Form.Item name="line_number" label="Line"><InputNumber min={1} /></Form.Item><Form.Item name="severity" label="Severity"><Select style={{width:130}} options={['critical','high','medium','low','info'].map(value=>({value,label:value}))} /></Form.Item><Form.Item name="dimension" label="Dimension"><Select style={{width:160}} options={['security','bug','performance','style','maintainability'].map(value=>({value,label:value}))} /></Form.Item><Form.Item name="status" label="Status"><Select style={{width:130}} options={['open','confirmed','fixed','false_positive','ignored'].map(value=>({value,label:value}))} /></Form.Item></Space>
          <Form.Item name="category" label="Category"><Input /></Form.Item>
          <Form.Item name="description" label="Description"><Input.TextArea rows={3} /></Form.Item>
          <Form.Item name="suggestion" label="Suggestion"><Input.TextArea rows={2} /></Form.Item>
          <Form.Item name="fix_code" label="Fix code"><Input.TextArea rows={5} /></Form.Item>
          <Form.Item name="cwe" label="CWE"><Input /></Form.Item>
        </Form>
      </Modal>
      <FalsePositiveFeedbackModal finding={feedbackFinding} onClose={() => setFeedbackFinding(null)} />
      <FindingDetailModal
        finding={detail}
        onClose={() => setDetail(null)}
        onEdit={(finding) => {
          setDetail(null)
          openManualFinding(finding)
        }}
        onSuppress={handleCreateSuppression}
        onStatusChange={handleUpdateStatus}
        onCreateFixProposal={downloadFixProposal}
        canEditFinding={canEditFinding}
        onSeverityChange={canEditSeverity ? handleUpdateSeverity : undefined}
      />
    </div>
  )
}
