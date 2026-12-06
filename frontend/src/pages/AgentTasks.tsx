import { useCallback, useEffect, useState } from 'react'
import type { Key } from 'react'
import { useSearchParams } from 'react-router-dom'
import { Button, Card, Empty, Form, Input, Modal, Progress, Select, Space, Table, Tabs, Tag, Tree, Row, Col, Statistic, message } from 'antd'
import {
  AlertOutlined,
  ApartmentOutlined,
  BarChartOutlined,
  BugOutlined,
  CheckCircleOutlined,
  DashboardOutlined,
  DownloadOutlined,
  EyeOutlined,
  FileTextOutlined,
  FlagOutlined,
  FolderOpenOutlined,
  NotificationOutlined,
  PauseCircleOutlined,
  PlayCircleOutlined,
  PlusOutlined,
  ReloadOutlined,
  RobotOutlined,
  SafetyCertificateOutlined,
  StopOutlined,
  ThunderboltOutlined,
} from '@ant-design/icons'
import { useTranslation } from 'react-i18next'
import PageHeader from '@/components/PageHeader'
import BenchmarkQuality, { benchmarkMetrics } from '@/components/BenchmarkQuality'
import ScanHealthPanel from '@/components/ScanHealthPanel'
import { LLMUsageCompact, TaskLLMUsage } from '@/components/LLMUsageSummary'
import { PageStats, StatusPill, TableToolbar } from '@/components/Pills'
import { agentTaskAPI, consumeSSEStream, projectAPI, refreshAccessTokenSingleFlight } from '@/lib/api'
import { scanOverallProgress, scanProgressStatus } from '@/lib/scanProgress'
import { scanHealthReport } from '@/lib/scanHealth'
import { useAuthStore, canModifyProjects, canEditFindingSeverity } from '@/store/auth'
import { DEFAULT_PAGE_SIZE_OPTIONS, useServerPagination } from '@/hooks/useServerPagination'

const statusColor: Record<string, string> = {
  pending: 'default',
  running: 'processing',
  paused: 'gold',
  completed: 'success',
  completed_with_warnings: 'warning',
  failed: 'error',
  cancelled: 'warning',
}

const verificationColor: Record<string, string> = {
  confirmed: 'success',
  rejected: 'default',
  needs_review: 'warning',
  not_required: 'default',
  unverified: 'default',
}

const severityColor: Record<string, string> = {
  critical: 'magenta',
  high: 'volcano',
  medium: 'gold',
  low: 'blue',
  info: 'default',
}

const eventStatusColor: Record<string, string> = {
  info: 'blue',
  pending: 'default',
  started: 'processing',
  running: 'processing',
  completed: 'success',
  success: 'success',
  warning: 'warning',
  failed: 'error',
  error: 'error',
  cancelled: 'warning',
  paused: 'gold',
}

function verificationStatus(value?: string) {
  return String(value || '').trim().toLowerCase().replace(/[-\s]+/g, '_')
}

function downloadBlob(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  a.click()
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

function isSameAgentEvent(existing: any, incoming: any): boolean {
  if (!existing || !incoming) return false
  if (existing.id && incoming.id && existing.id === incoming.id) return true
  const existingSeq = Number(existing.sequence || 0)
  const incomingSeq = Number(incoming.sequence || 0)
  if (existingSeq > 0 && incomingSeq > 0 && existingSeq === incomingSeq) return true
  const existingType = existing.event_type || existing.event || existing.type || ''
  const incomingType = incoming.event_type || incoming.event || incoming.type || ''
  return Boolean(
    existingType
    && existingType === incomingType
    && (existing.created_at || '') === (incoming.created_at || '')
    && (existing.message || '') === (incoming.message || '')
  )
}

function appendUniqueAgentEvent(list: any[], event: any): any[] {
  if (!Array.isArray(list)) return [event]
  return list.some((item) => isSameAgentEvent(item, event)) ? list : [...list, event]
}

async function consumeAgentStream(id: string, onEvent: (event: any) => void, signal: AbortSignal, initialSequence = 0) {
  let lastSequence = initialSequence
  await consumeSSEStream({
    url: () => {
      const base = `/api/v1/agent-tasks/${encodeURIComponent(id)}/stream`
      return lastSequence > 0 ? `${base}?after_sequence=${lastSequence}` : base
    },
    onEvent: (event: any, eventName: string) => {
      const seq = Number(event?.sequence || 0)
      if (seq > lastSequence) {
        lastSequence = seq
      }
      const normalized = eventName === 'agent_event' && event && !event.event && event.event_type
        ? { ...event, event: event.event_type }
        : event
      onEvent(normalized)
    },
    signal,
    getToken: () => useAuthStore.getState().token,
    refreshToken: refreshAccessTokenSingleFlight,
  })
}

export default function AgentTasks() {
  // 安全运营只读：隐藏新建、暂停、继续、取消扫描
  const role = useAuthStore((s) => s.user?.role)
  const writer = canModifyProjects(role)
  // 漏洞审计角色（含安全运营）可以在发现列表里改严重级别
  const severityEditable = canEditFindingSeverity(role)
  const { t, i18n } = useTranslation()
  const [searchParams, setSearchParams] = useSearchParams()
  const linkedTaskID = searchParams.get('task_id') || ''
  const [loading, setLoading] = useState(false)
  const [items, setItems] = useState<any[]>([])
  const [total, setTotal] = useState(0)
  const { page, pageSize, setPage, handlePageChange } = useServerPagination(10)
  const [projects, setProjects] = useState<any[]>([])
  const [modalOpen, setModalOpen] = useState(false)
  const [detail, setDetail] = useState<any>(null)
  const [events, setEvents] = useState<any[]>([])
  const [logs, setLogs] = useState<any[]>([])
  const [findings, setFindings] = useState<any[]>([])
  const [tree, setTree] = useState<any>(null)
  const [checkpoints, setCheckpoints] = useState<any[]>([])
  const [benchmarks, setBenchmarks] = useState<any[]>([])
  const [selectedRowKeys, setSelectedRowKeys] = useState<Key[]>([])
  const [checkpointDetail, setCheckpointDetail] = useState<any>(null)
  const [statusFilter, setStatusFilter] = useState('all')
  const [form] = Form.useForm()

  const load = async () => {
    setLoading(true)
    try {
      const res: any = await agentTaskAPI.list({ page, page_size: pageSize })
      setItems(res?.items || [])
      setTotal(res?.total || 0)
    } finally {
      setLoading(false)
    }
  }

  const loadProjects = async () => {
    const res: any = await projectAPI.list({ page: 1, page_size: 200 })
    setProjects(res?.items || [])
  }

  useEffect(() => {
    load()
  }, [page, pageSize])

  useEffect(() => {
    if (!items.some((item) => ['pending', 'running'].includes(item.status))) return
    let stopped = false
    const timer = window.setInterval(async () => {
      if (document.visibilityState !== 'visible') return
      try {
        const res: any = await agentTaskAPI.list({ page, page_size: pageSize }, { silentError: true })
        if (!stopped) {
          setItems(res?.items || [])
          setTotal(res?.total || 0)
        }
      } catch {
        // Preserve the last known task state and retry on the next interval.
      }
    }, 10_000)
    return () => {
      stopped = true
      window.clearInterval(timer)
    }
  }, [page, pageSize, items.map((item) => `${item.id}:${item.status}`).join('|')])

  useEffect(() => {
    loadProjects()
  }, [])

  useEffect(() => {
    if (!detail?.id || !['pending', 'running'].includes(detail.status)) {
      return
    }
    const controller = new AbortController()
    const initialSequence = Array.isArray(detail.agent_events)
      ? detail.agent_events.reduce((maxSeq: number, item: any) => Math.max(maxSeq, Number(item?.sequence || 0)), 0)
      : 0
    consumeAgentStream(detail.id, (event) => {
      setDetail((current: any) => {
        if (!current) return current
        if (!event.event || event.event === 'progress' || event.event === 'heartbeat') {
          return { ...current, ...event }
        }
        const currentEvents = Array.isArray(current.agent_events) ? current.agent_events : []
        return { ...current, ...event, agent_events: appendUniqueAgentEvent(currentEvents, event) }
      })
      if (event.event && event.event !== 'progress' && event.event !== 'heartbeat') {
        setEvents((current) => appendUniqueAgentEvent(current, event))
        setLogs((current) => appendUniqueAgentEvent(current, event))
      }
      if (['completed', 'completed_with_warnings', 'failed', 'cancelled'].includes(event.status)) {
        load()
        viewDetail(detail.id)
      }
    }, controller.signal, initialSequence).catch((error) => {
      if (!controller.signal.aborted) {
        console.warn('agent stream failed:', error)
      }
    })
    return () => controller.abort()
  }, [detail?.id, detail?.status])

  useEffect(() => {
    if (!detail?.id || !['pending', 'running'].includes(detail.status)) return
    let stopped = false
    const timer = window.setInterval(async () => {
      if (document.visibilityState !== 'visible') return
      try {
        const latest: any = await agentTaskAPI.get(detail.id, { silentError: true })
        if (!stopped) setDetail((current: any) => current?.id === detail.id ? { ...current, ...latest } : current)
      } catch {
        // Keep the last task state; the next refresh may recover.
      }
    }, 10_000)
    return () => { stopped = true; window.clearInterval(timer) }
  }, [detail?.id, detail?.status])

  const createTask = async () => {
    const values = await form.validateFields()
    const config = {
      target_files: String(values.target_files || '').split(/[\n,]+/).map((v) => v.trim()).filter(Boolean),
      exclude_patterns: String(values.exclude_patterns || '').split(/[\n,]+/).map((v) => v.trim()).filter(Boolean),
      dimensions: values.dimensions?.length ? values.dimensions : ['security', 'bug', 'performance', 'style', 'maintainability'],
    }
    await agentTaskAPI.create({ project_id: values.project_id, priority: values.priority || 0, config })
    message.success(t('agentTasks.createSuccess', 'Agent 任务已启动'))
    setModalOpen(false)
    form.resetFields()
    if (page === 1) load()
    else setPage(1)
  }

  const viewDetail = useCallback(async (id: string) => {
    const [task, eventRes, logRes, findingRes, treeRes, checkpointRes, benchmarkRes]: any[] = await Promise.all([
      agentTaskAPI.get(id),
      agentTaskAPI.events(id),
      agentTaskAPI.logs(id),
      agentTaskAPI.findings(id),
      agentTaskAPI.tree(id),
      agentTaskAPI.checkpoints(id),
      agentTaskAPI.benchmarkHistory(id, { limit: 12, scope: 'task' }),
    ])
    const taskEvents = eventRes?.items || []
    setDetail({ ...task, agent_events: taskEvents })
    setEvents(taskEvents)
    setLogs(logRes?.items || [])
    setFindings(findingRes?.items || [])
    setTree(treeRes?.root || null)
    setCheckpoints(checkpointRes?.items || [])
    setBenchmarks(benchmarkRes?.items || [])
  }, [])

  useEffect(() => {
    if (!linkedTaskID) return
    viewDetail(linkedTaskID).catch(() => undefined)
  }, [linkedTaskID, viewDetail])

  const closeDetail = () => {
    setDetail(null)
    if (!linkedTaskID) return
    const next = new URLSearchParams(searchParams)
    next.delete('task_id')
    setSearchParams(next, { replace: true })
  }

  const cancelTask = async (id: string) => {
    await agentTaskAPI.cancel(id)
    message.success(t('agentTasks.cancelSuccess', '任务已取消'))
    load()
  }

  // The detail's status drives its live stream, so refresh an open detail too.
  const pauseTask = async (id: string) => {
    await agentTaskAPI.pause(id)
    message.success(t('agentTasks.pauseSuccess', '任务已暂停'))
    load()
    if (detail?.id === id) viewDetail(id).catch(() => undefined)
  }

  const resumeTask = async (id: string) => {
    await agentTaskAPI.resume(id)
    message.success(t('agentTasks.resumeSuccess', '任务已继续，正在重新排队'))
    load()
    if (detail?.id === id) viewDetail(id).catch(() => undefined)
  }

  const downloadReport = async (id: string, format: string) => {
    const blob: any = await agentTaskAPI.downloadReport(id, format)
    downloadBlob(blob, `agent-report-${id.slice(0, 8)}.${format === 'markdown' ? 'md' : format}`)
  }

  const downloadMultiRepoReport = async (format: string) => {
    if (!selectedRowKeys.length) {
      message.warning(t('agentTasks.selectRequired', '请先选择 Agent 任务'))
      return
    }
    const blob: any = await agentTaskAPI.multiRepoReport({ task_ids: selectedRowKeys }, format)
    downloadBlob(blob, `agent-multi-repo.${format === 'markdown' ? 'md' : format}`)
  }

  const updateFindingStatus = async (findingId: string, status: string) => {
    if (!detail?.id) return
    await agentTaskAPI.updateFinding(detail.id, findingId, { status })
    message.success(t('agentTasks.findingStatusUpdated', '发现状态已更新'))
    viewDetail(detail.id)
  }

  const updateFindingSeverity = async (findingId: string, severity: string) => {
    if (!detail?.id) return
    await agentTaskAPI.updateFinding(detail.id, findingId, { severity })
    message.success(t('agentTasks.findingSeverityUpdated', '严重级别已更新'))
    viewDetail(detail.id)
  }

  const viewCheckpoint = async (checkpointId: string) => {
    if (!detail?.id) return
    const checkpoint = await agentTaskAPI.checkpoint(detail.id, checkpointId)
    setCheckpointDetail(checkpoint)
  }

  const downloadBenchmarkReport = async (taskId: string, format: string, runId: string) => {
    const blob: any = await agentTaskAPI.downloadBenchmarkReport(taskId, format, { run_id: runId })
    downloadBlob(blob, `agent-benchmark-${taskId.slice(0, 8)}.${format === 'markdown' ? 'md' : format}`)
  }

  const agentTreeTitle = (node: any, root = false) => (
    <div className={`agent-detail-tree-node${root ? ' agent-detail-tree-node--root' : ''}`}>
      <span className="agent-detail-tree-icon">{root ? <ApartmentOutlined /> : <RobotOutlined />}</span>
      <div className="agent-detail-tree-copy">
        <strong>{node.agent_name || node.name || node.agent_id || '-'}</strong>
        <span>{node.phase || node.agent_type || t('agentTasks.tree.orchestration', '任务编排')}</span>
      </div>
      <Tag color={statusColor[node.status] || 'default'} bordered={false}>
        {String(t(`agentTasks.status.${node.status}`, node.status || '-'))}
      </Tag>
    </div>
  )

  const treeData = tree ? [{
    key: tree.id,
    title: agentTreeTitle(tree, true),
    children: (tree.children || []).map((node: any) => ({
      key: node.id || node.agent_id,
      title: agentTreeTitle(node),
    })),
  }] : []

  const detailProgress = scanOverallProgress(detail)
  const detailQualityMetrics = parseJSONField(detail?.quality_metrics_json) || {}
  const detailHealth = scanHealthReport(detailQualityMetrics)
  const rawReviewCoverage = detailQualityMetrics.review_coverage
  const detailReviewCoverage = Math.max(0, Math.min(100, rawReviewCoverage == null
    ? Number(detail?.quality_score || 0)
    : Number(rawReviewCoverage) <= 1 ? Number(rawReviewCoverage) * 100 : Number(rawReviewCoverage)))
  const agentCount = tree ? 1 + (tree.children || []).length : 0
  const phaseCount = new Set(events.map((event) => event.phase).filter(Boolean)).size
  const toolCount = new Set(logs.map((log) => log.tool || log.tool_name).filter(Boolean)).size
  const formatDateTime = (value?: string) => value ? new Date(value).toLocaleString(i18n.language) : '-'

  const runningTaskCount = items.filter((item) => ['running', 'pending'].includes(item?.status)).length
  const completedTaskCount = items.filter((item) => ['completed', 'completed_with_warnings'].includes(item?.status)).length
  const failedTaskCount = items.filter((item) => item?.status === 'failed').length
  const filteredItems = statusFilter === 'all'
    ? items
    : items.filter((item) => statusFilter === 'completed'
      ? ['completed', 'completed_with_warnings'].includes(item?.status)
      : statusFilter === 'running'
        ? ['running', 'pending'].includes(item?.status)
        : item?.status === statusFilter)

  return (
    <div>
      <PageHeader
        icon={<SafetyCertificateOutlined />}
        title={t('agentTasks.title', 'Agent 任务中心')}
        description={t('agentTasks.pageDesc', 'AI 智能体审计任务全流程跟踪')}
        extra={
          <Space>
            <Button icon={<DownloadOutlined />} disabled={!selectedRowKeys.length} onClick={() => downloadMultiRepoReport('html')}>{t('agentTasks.multiRepoReport', '多仓报告')}</Button>
            {writer && <Button type="primary" icon={<PlusOutlined />} onClick={() => setModalOpen(true)}>{t('agentTasks.newTask', '新建 Agent 任务')}</Button>}
          </Space>
        }
      />
      <PageStats
        items={[
          { label: t('agentTasks.totalTasks', '任务总数'), value: items.length, tone: 'blue' },
          { label: t('common.running', '运行中'), value: runningTaskCount, tone: 'cyan' },
          { label: t('common.completed', '已完成'), value: completedTaskCount, tone: 'green' },
          { label: t('common.failed', '失败'), value: failedTaskCount, tone: 'red' },
        ]}
      />
      <Card className="page-card">
        <TableToolbar
          left={
            <Select
              value={statusFilter}
              onChange={setStatusFilter}
              style={{ width: 150 }}
              options={[
                { value: 'all', label: t('agentTasks.filterAllStatus', '全部状态') },
                { value: 'running', label: t('common.running', '运行中') },
                { value: 'paused', label: t('common.paused', '已暂停') },
                { value: 'completed', label: t('common.completed', '已完成') },
                { value: 'failed', label: t('common.failed', '失败') },
              ]}
            />
          }
          right={
            <Button icon={<ReloadOutlined />} onClick={load} />
          }
        />
        <Table
          loading={loading}
          dataSource={filteredItems}
          rowKey="id"
          rowSelection={{ selectedRowKeys, onChange: setSelectedRowKeys }}
          pagination={{
            current: page,
            total,
            pageSize,
            showSizeChanger: true,
            pageSizeOptions: DEFAULT_PAGE_SIZE_OPTIONS,
            onChange: handlePageChange,
          }}
          columns={[
            { title: t('agentTasks.columns.project', '项目'), dataIndex: ['project', 'name'], key: 'project', render: (_: any, r: any) => r.project?.name || r.project_id },
            { title: t('agentTasks.columns.status', '状态'), dataIndex: 'status', key: 'status', width: 110, render: (v: string) => <StatusPill status={v === 'completed_with_warnings' ? 'warning' : v} label={String(t(`agentTasks.status.${v}`, v))} /> },
            { title: t('agentTasks.columns.phase', '阶段'), dataIndex: 'phase', key: 'phase', width: 120 },
            {
              title: t('agentTasks.columns.progress', '进度'),
              key: 'progress',
              render: (_: any, r: any) => (
                <Progress
                  percent={scanOverallProgress(r)}
                  status={scanProgressStatus(r.status)}
                  size="small"
                />
              ),
            },
            { title: t('agentTasks.columns.findings', '发现'), dataIndex: 'findings', key: 'findings', width: 80 },
            { title: t('llmUsage.taskColumn', 'LLM 用量'), key: 'llm_usage', width: 170, render: (_: any, r: any) => <LLMUsageCompact usage={r.llm_usage} /> },
            { title: t('agentTasks.columns.risk', '风险'), dataIndex: 'risk_score', key: 'risk_score', width: 80, render: (v: number) => Number(v || 0).toFixed(1) },
            { title: t('agentTasks.columns.createdAt', '创建时间'), dataIndex: 'created_at', key: 'created_at', render: (v: string) => v ? <span className="table-sub-text">{new Date(v).toLocaleString(i18n.language)}</span> : '-' },
            {
              title: t('agentTasks.columns.action', '操作'),
              key: 'action',
              width: 260,
              render: (_: any, r: any) => (
                <Space>
                  <Button size="small" icon={<EyeOutlined />} onClick={() => viewDetail(r.id)}>{t('common.details', '详情')}</Button>
                  <Button size="small" icon={<DownloadOutlined />} onClick={() => downloadReport(r.id, 'html')}>HTML</Button>
                  <Button size="small" icon={<DownloadOutlined />} onClick={() => downloadReport(r.id, 'pdf')}>PDF</Button>
                  {writer && ['pending', 'running'].includes(r.status) && (
                    <Button size="small" icon={<PauseCircleOutlined />} onClick={() => pauseTask(r.id)} />
                  )}
                  {writer && (r.status === 'paused' || r.status === 'failed') && (
                    <Button size="small" type="primary" ghost icon={<PlayCircleOutlined />} title={t('agentTasks.resume', '继续')} onClick={() => resumeTask(r.id)} />
                  )}
                  {writer && ['pending', 'running', 'paused'].includes(r.status) && (
                    <Button size="small" danger icon={<StopOutlined />} onClick={() => cancelTask(r.id)} />
                  )}
                </Space>
              ),
            },
          ]}
        />
      </Card>

      <Modal title={t('agentTasks.newTask', '新建 Agent 任务')} open={modalOpen} onOk={createTask} onCancel={() => setModalOpen(false)} width={520}>
        <Form form={form} layout="vertical">
          <Form.Item name="project_id" label={t('agentTasks.columns.project', '项目')} rules={[{ required: true }]}>
            <Select showSearch optionFilterProp="label" options={projects.map((project) => ({ value: project.id, label: project.name }))} />
          </Form.Item>
          <Form.Item name="target_files" label="目标文件（可选，支持 glob）"><Input.TextArea rows={3} placeholder={'src/**\nconfig/*.yaml'} /></Form.Item>
          <Form.Item name="exclude_patterns" label="排除规则（可选，支持 glob）"><Input.TextArea rows={3} placeholder={'**/test/**\n**/*.generated.*'} /></Form.Item>
          <Form.Item name="dimensions" label="检测维度" initialValue={['security', 'bug', 'performance', 'style', 'maintainability']}><Select mode="multiple" options={[{value:'security',label:'安全'},{value:'bug',label:'Bug'},{value:'performance',label:'性能'},{value:'style',label:'风格'},{value:'maintainability',label:'可维护性'}]} /></Form.Item>          <Form.Item name="priority" label={t('agentTasks.priority', '优先级')} initialValue={0}>
            <Select options={[0, 1, 2, 3, 5, 8, 10].map((value) => ({ value, label: String(value) }))} />
          </Form.Item>
        </Form>
      </Modal>

      <Modal
        title={detail ? (
          <div className="scan-detail-title">
            <span className="scan-detail-title-icon agent-detail-title-icon"><RobotOutlined /></span>
            <div>
              <div className="scan-detail-title-text">{t('agentTasks.detailTitle', 'Agent 任务详情')}</div>
              <div className="scan-detail-title-subtitle">
                {detail.project?.name || detail.project_id || t('common.unknownProject', '未知项目')}
                <span>·</span>
                {String(detail.id || '').slice(0, 8)}
              </div>
            </div>
          </div>
        ) : t('agentTasks.detailTitle', 'Agent 任务详情')}
        open={!!detail}
        onCancel={closeDetail}
        footer={null}
        width={1180}
        centered
        className="scan-detail-modal agent-detail-modal"
      >
        {detail && (
          <div className="scan-detail-body agent-detail-body">
            <section className={`scan-detail-hero agent-detail-hero scan-detail-hero--${detail.status || 'pending'}`}>
              <div className="scan-detail-hero-heading">
                <div>
                  <div className="scan-detail-eyebrow">
                    <Tag color={statusColor[detail.status] || 'default'} bordered={false}>
                      {String(t(`agentTasks.status.${detail.status}`, detail.status))}
                    </Tag>
                    <span>{t('agentTasks.orchestration', '多 Agent 协同审计')}</span>
                  </div>
                  <h2>{detail.phase || t('agentTasks.waitingOrchestration', '等待任务编排')}</h2>
                  <p>
                    {detail.status === 'running'
                      ? t('agentTasks.runningHint', 'Agent 正在分析代码，任务数据将自动更新')
                      : detail.status === 'paused'
                        ? t('agentTasks.pausedHint', '任务已暂停，已保存的检查点会保留；继续后将从检查点恢复执行')
                        : t('agentTasks.finishedHint', '查看 Agent 的完整执行轨迹、发现与质量评估')}
                  </p>
                </div>
                <div className="agent-detail-hero-side">
                  <Space size={6} wrap>
                    <Button size="small" icon={<DownloadOutlined />} onClick={() => downloadReport(detail.id, 'html')}>HTML</Button>
                    <Button size="small" icon={<DownloadOutlined />} onClick={() => downloadReport(detail.id, 'pdf')}>PDF</Button>
                    {writer && ['pending', 'running'].includes(detail.status) && (
                      <Button size="small" icon={<PauseCircleOutlined />} onClick={() => pauseTask(detail.id)}>{t('agentTasks.pause', '暂停')}</Button>
                    )}
                    {writer && (detail.status === 'paused' || detail.status === 'failed') && (
                      <Button size="small" type="primary" ghost icon={<PlayCircleOutlined />} onClick={() => resumeTask(detail.id)}>{t('agentTasks.resume', '继续')}</Button>
                    )}
                    {writer && ['pending', 'running', 'paused'].includes(detail.status) && (
                      <Button size="small" danger icon={<StopOutlined />} onClick={() => cancelTask(detail.id)}>{t('common.cancel', '取消')}</Button>
                    )}
                  </Space>
                  <div className="scan-detail-percent">{detailProgress}<span>%</span></div>
                </div>
              </div>
              <Progress
                percent={detailProgress}
                status={scanProgressStatus(detail.status)}
                strokeColor={detail.status === 'running' ? { from: '#8b5cf6', to: '#2563eb' } : undefined}
                trailColor="rgba(148, 163, 184, 0.2)"
                strokeWidth={10}
                showInfo={false}
              />
              <div className="scan-detail-progress-meta">
                <span>{t('agentTasks.fileProgress', '文件进度')} · {detail.scanned_files || 0} / {detail.total_files || 0}</span>
                <strong>{events.length} {t('agentTasks.eventUnit', '个事件')} · {agentCount} {t('agentTasks.agentUnit', '个 Agent')}</strong>
              </div>
            </section>

            <Row gutter={[12, 12]} className="scan-detail-metrics agent-detail-metrics">
              {[
                { key: 'files', icon: <FolderOpenOutlined />, tone: 'blue', title: t('agentTasks.summary.files', '已扫描文件'), value: `${detail.scanned_files || 0} / ${detail.total_files || 0}` },
                { key: 'findings', icon: <BugOutlined />, tone: Number(detail.findings || 0) > 0 ? 'orange' : 'green', title: t('agentTasks.summary.findings', '安全发现'), value: detail.findings || 0 },
                { key: 'quality', icon: <SafetyCertificateOutlined />, tone: 'cyan', title: t('agentTasks.qualityScore', '质量评分'), value: Number(detail.quality_score || 0).toFixed(1) },
                { key: 'risk', icon: <ThunderboltOutlined />, tone: Number(detail.risk_score || 0) > 0 ? 'orange' : 'violet', title: t('agentTasks.riskScore', '风险评分'), value: Number(detail.risk_score || 0).toFixed(1) },
              ].map((metric) => (
                <Col xs={12} md={6} key={metric.key}>
                  <div className="scan-detail-metric-card">
                    <span className={`scan-detail-metric-icon scan-detail-metric-icon--${metric.tone}`}>{metric.icon}</span>
                    <Statistic title={metric.title} value={metric.value} />
                  </div>
                </Col>
              ))}
            </Row>

            <TaskLLMUsage usage={detail.llm_usage} />

            {detail.error_msg && (
              <div className={`scan-detail-alert scan-detail-alert--${detail.status === 'completed_with_warnings' ? 'warning' : 'error'}`}>
                <NotificationOutlined />
                <div>
                  <strong>{t('agentTasks.summary.error', '执行提示')}</strong>
                  <span>{detail.error_msg}</span>
                </div>
              </div>
            )}

            <Tabs
              className="agent-detail-tabs"
              items={[
                {
                  key: 'summary',
                  label: <span className="scan-detail-tab-label"><DashboardOutlined />{t('agentTasks.tabs.summary', '概览')}</span>,
                  children: (
                    <div className="agent-detail-tab-content">
                      <Row gutter={[16, 16]}>
                        <Col xs={24} lg={15}>
                          <section className="scan-detail-panel agent-detail-summary-panel">
                            <div className="agent-detail-panel-heading">
                              <div><span>{t('agentTasks.taskSnapshot', 'TASK SNAPSHOT')}</span><h3>{t('agentTasks.basicInfo', '任务信息')}</h3></div>
                              <Tag bordered={false}>{t('agentTasks.priorityLabel', '优先级')} P{detail.priority || 0}</Tag>
                            </div>
                            <div className="scan-detail-info-grid agent-detail-info-grid">
                              {[
                                { label: t('agentTasks.summary.taskId', '任务 ID'), value: detail.id, wide: true, mono: true },
                                { label: t('agentTasks.columns.project', '项目'), value: detail.project?.name || detail.project_id || '-' },
                                { label: t('agentTasks.summary.status', '状态'), value: <Tag color={statusColor[detail.status] || 'default'} bordered={false}>{String(t(`agentTasks.status.${detail.status}`, detail.status))}</Tag> },
                                { label: t('agentTasks.summary.phase', '当前阶段'), value: detail.phase || '-' },
                                { label: t('agentTasks.summary.files', '文件进度'), value: `${detail.scanned_files || 0} / ${detail.total_files || 0}` },
                                { label: t('agentTasks.createdAt', '创建时间'), value: formatDateTime(detail.created_at) },
                                { label: t('agentTasks.startedAt', '开始时间'), value: formatDateTime(detail.started_at) },
                                { label: t('agentTasks.completedAt', '完成时间'), value: formatDateTime(detail.completed_at) },
                              ].map((item: any) => (
                                <div className={`scan-detail-info-item${item.wide ? ' scan-detail-info-item--wide' : ''}`} key={item.label}>
                                  <span>{item.label}</span>
                                  <strong className={item.mono ? 'scan-detail-mono' : ''}>{item.value}</strong>
                                </div>
                              ))}
                            </div>
                          </section>
                        </Col>
                        <Col xs={24} lg={9}>
                          <section className="scan-detail-panel agent-detail-quality-panel">
                            <div className="agent-detail-panel-heading">
                              <div><span>{t('agentTasks.qualitySignals', 'QUALITY SIGNALS')}</span><h3>{t('agentTasks.summary.qualityMetrics', '质量信号')}</h3></div>
                            </div>
                            <div className="agent-detail-quality-score">
                              <div>
                                <strong>{Number(detail.quality_score || 0).toFixed(1)}</strong><span>/ 100</span>
                                <small>{t('agentTasks.qualityScore', '质量评分')}</small>
                              </div>
                              <Progress type="circle" size={70} percent={Math.round(detailReviewCoverage)} format={(percent) => `${percent}%`} />
                            </div>
                            <div className="agent-detail-quality-grid">
                              <div><span>{t('agentTasks.metrics.reportable', '可报告')}</span><strong>{detailQualityMetrics.reportable_findings ?? detail.findings ?? '-'}</strong></div>
                              <div><span>{t('agentTasks.metrics.sinkDiscovery', 'Sink 命中')}</span><strong>{detailQualityMetrics.sink_discovery_findings ?? 0}</strong></div>
                              <div><span>{t('agentTasks.metrics.auditInfoHits', '审计信息')}</span><strong>{detailQualityMetrics.audit_info_hits ?? 0}</strong></div>
                              <div><span>{t('agentTasks.metrics.needsReview', '待复核')}</span><strong>{detailQualityMetrics.needs_review ?? 0}</strong></div>
                            </div>
                          </section>
                        </Col>
                      </Row>

                      <section className="scan-detail-panel agent-detail-severity-panel">
                        <div className="agent-detail-panel-heading">
                          <div><span>{t('agentTasks.riskOverview', 'RISK OVERVIEW')}</span><h3>{t('agentTasks.riskDistribution', '风险分布')}</h3></div>
                          <span className="agent-detail-panel-meta">{detail.findings || 0} {t('agentTasks.findingUnit', '个发现')}</span>
                        </div>
                        <div className="scan-detail-severity-grid agent-detail-severity-grid">
                          {[
                            { key: 'critical', label: t('findings.sev.critical', '严重'), value: detail.critical || 0 },
                            { key: 'high', label: t('findings.sev.high', '高危'), value: detail.high || 0 },
                            { key: 'medium', label: t('findings.sev.medium', '中危'), value: detail.medium || 0 },
                            { key: 'low', label: t('findings.sev.low', '低危'), value: detail.low || 0 },
                            { key: 'info', label: t('findings.sev.info', '信息'), value: detail.info || 0 },
                          ].map((level) => (
                            <div className={`scan-detail-severity scan-detail-severity--${level.key}`} key={level.key}>
                              <span>{level.label}</span><strong>{level.value}</strong>
                            </div>
                          ))}
                        </div>
                      </section>
                    </div>
                  ),
                },
                {
                  key: 'health',
                  label: <span className="scan-detail-tab-label"><AlertOutlined />{t('agentTasks.tabs.health', '自检')}<i>{detailHealth ? detailHealth.alerts.length : '-'}</i></span>,
                  children: <ScanHealthPanel report={detailHealth} />,
                },
                {
                  key: 'events',
                  label: <span className="scan-detail-tab-label"><NotificationOutlined />{t('agentTasks.tabs.events', '事件')}<i>{events.length}</i></span>,
                  children: (
                    <section className="scan-detail-panel agent-detail-table-panel">
                      <div className="agent-detail-panel-heading">
                        <div><span>{t('agentTasks.eventStream', 'EVENT STREAM')}</span><h3>{t('agentTasks.eventHistory', '任务事件流')}</h3><p>{t('agentTasks.eventHistoryHint', '按执行顺序记录阶段变化、工具调用和任务状态')}</p></div>
                        {detail.status === 'running' && <span className="agent-detail-live"><i />{t('agentTasks.live', '实时')}</span>}
                      </div>
                      <Table className="agent-detail-table" size="middle" pagination={{ pageSize: 8, showSizeChanger: false }} scroll={{ x: 920 }} rowKey={(r) => r.id || `${r.sequence}-${r.type}`} dataSource={events} columns={[
                        { title: '#', dataIndex: 'sequence', key: 'sequence', width: 68, render: (v: number) => <span className="agent-detail-sequence">{v || '-'}</span> },
                        { title: t('agentTasks.events.type', '事件类型'), dataIndex: 'event_type', key: 'event_type', width: 170, render: (v: string, r: any) => <span className="agent-detail-code-tag">{v || r.type || '-'}</span> },
                        { title: t('agentTasks.events.phase', '阶段'), dataIndex: 'phase', key: 'phase', width: 120, render: (v: string) => <span className="agent-detail-phase-pill">{v || '-'}</span> },
                        { title: t('agentTasks.events.status', '状态'), dataIndex: 'status', key: 'status', width: 110, render: (v: string) => v ? <Tag color={eventStatusColor[v] || 'default'} bordered={false}>{v}</Tag> : '-' },
                        { title: t('agentTasks.events.message', '事件消息'), dataIndex: 'message', key: 'message', render: (v: string) => <div className="agent-detail-message">{v || '-'}</div> },
                        { title: t('agentTasks.columns.createdAt', '时间'), dataIndex: 'created_at', key: 'created_at', width: 170, render: formatDateTime },
                      ]} />
                    </section>
                  ),
                },
                {
                  key: 'logs',
                  label: <span className="scan-detail-tab-label"><FileTextOutlined />{t('agentTasks.tabs.logs', '日志')}<i>{logs.length}</i></span>,
                  children: (
                    <section className="scan-detail-panel agent-detail-table-panel">
                      <div className="agent-detail-panel-heading">
                        <div><span>{t('agentTasks.executionLogs', 'EXECUTION LOGS')}</span><h3>{t('agentTasks.agentExecutionLogs', 'Agent 执行日志')}</h3><p>{t('agentTasks.agentExecutionLogsHint', '查看每个 Agent 与工具的详细执行记录')}</p></div>
                        <span className="agent-detail-panel-meta">{toolCount} {t('agentTasks.toolUnit', '个工具')}</span>
                      </div>
                      <Table className="agent-detail-table" size="middle" pagination={{ pageSize: 8, showSizeChanger: false }} scroll={{ x: 880 }} rowKey={(r) => r.id || `${r.sequence}-${r.message}`} dataSource={logs} columns={[
                        { title: '#', dataIndex: 'sequence', key: 'sequence', width: 68, render: (v: number) => <span className="agent-detail-sequence">{v || '-'}</span> },
                        { title: t('agentTasks.logs.agent', 'Agent'), dataIndex: 'agent', key: 'agent', width: 170, render: (v: string) => <div className="agent-detail-agent-cell"><RobotOutlined /><span>{v || '-'}</span></div> },
                        { title: t('agentTasks.logs.tool', '工具'), dataIndex: 'tool', key: 'tool', width: 150, render: (v: string) => v ? <span className="agent-detail-code-tag">{v}</span> : '-' },
                        { title: t('agentTasks.events.phase', '阶段'), dataIndex: 'phase', key: 'phase', width: 120, render: (v: string) => <span className="agent-detail-phase-pill">{v || '-'}</span> },
                        { title: t('agentTasks.logs.message', '日志内容'), dataIndex: 'message', key: 'message', render: (v: string) => <div className="agent-detail-message">{v || '-'}</div> },
                        { title: t('agentTasks.columns.createdAt', '时间'), dataIndex: 'created_at', key: 'created_at', width: 170, render: formatDateTime },
                      ]} />
                    </section>
                  ),
                },
                {
                  key: 'tree',
                  label: <span className="scan-detail-tab-label"><ApartmentOutlined />{t('agentTasks.tabs.tree', 'Agent 树')}<i>{agentCount}</i></span>,
                  children: (
                    <Row gutter={[16, 16]}>
                      <Col xs={24} lg={17}>
                        <section className="scan-detail-panel agent-detail-tree-panel">
                          <div className="agent-detail-panel-heading">
                            <div><span>{t('agentTasks.agentTopology', 'AGENT TOPOLOGY')}</span><h3>{t('agentTasks.orchestrationTree', 'Agent 编排拓扑')}</h3><p>{t('agentTasks.orchestrationTreeHint', '展示主编排器与各专业 Agent 的协作关系')}</p></div>
                          </div>
                          {treeData.length ? <Tree className="agent-detail-tree" treeData={treeData} defaultExpandAll showLine={{ showLeafIcon: false }} /> : <Empty description={t('agentTasks.emptyTree', '暂无 Agent 编排数据')} />}
                        </section>
                      </Col>
                      <Col xs={24} lg={7}>
                        <section className="scan-detail-panel agent-detail-topology-stats">
                          <div className="agent-detail-panel-heading"><div><span>{t('agentTasks.orchestrationStats', 'ORCHESTRATION')}</span><h3>{t('agentTasks.collaborationOverview', '协作概览')}</h3></div></div>
                          <div><span><RobotOutlined /></span><p>{t('agentTasks.agentCount', 'Agent 数量')}<strong>{agentCount}</strong></p></div>
                          <div><span><FlagOutlined /></span><p>{t('agentTasks.phaseCount', '执行阶段')}<strong>{phaseCount}</strong></p></div>
                          <div><span><FileTextOutlined /></span><p>{t('agentTasks.eventCount', '执行事件')}<strong>{events.length}</strong></p></div>
                          <div><span><CheckCircleOutlined /></span><p>{t('agentTasks.checkpointCount', '检查点')}<strong>{checkpoints.length}</strong></p></div>
                        </section>
                      </Col>
                    </Row>
                  ),
                },
                {
                  key: 'findings',
                  label: <span className="scan-detail-tab-label"><BugOutlined />{t('agentTasks.tabs.findings', '发现')}<i>{findings.length}</i></span>,
                  children: (
                    <section className="scan-detail-panel agent-detail-table-panel">
                      <div className="agent-detail-panel-heading">
                        <div><span>{t('agentTasks.securityFindings', 'SECURITY FINDINGS')}</span><h3>{t('agentTasks.findingReview', '安全发现复核')}</h3><p>{t('agentTasks.findingReviewHint', '集中查看 AI 验证状态并进行人工确认')}</p></div>
                        <span className="agent-detail-panel-meta">{findings.length} {t('agentTasks.findingUnit', '个发现')}</span>
                      </div>
                      <Table className="agent-detail-table" size="middle" pagination={{ pageSize: 7, showSizeChanger: false }} scroll={{ x: 1040 }} rowKey="id" dataSource={findings} columns={[
                        { title: t('agentTasks.findings.severity', '严重程度'), dataIndex: 'severity', key: 'severity', width: 105, render: (v: string, record: any) => severityEditable
                          ? <Select size="small" style={{ width: 92 }} value={String(v || 'info').toLowerCase()} onChange={(value) => void updateFindingSeverity(record.id, value)} options={['critical', 'high', 'medium', 'low', 'info'].map((value) => ({ value, label: value }))} />
                          : <Tag color={severityColor[String(v || '').toLowerCase()] || 'default'} bordered={false}>{v || '-'}</Tag> },
                        { title: t('agentTasks.findings.title', '标题'), dataIndex: 'title', key: 'title', width: 230, render: (v: string) => <strong className="agent-detail-finding-title">{v || '-'}</strong> },
                        { title: t('agentTasks.findings.file', '文件位置'), dataIndex: 'file_path', key: 'file_path', width: 260, render: (v: string, r: any) => <span className="agent-detail-file-path">{v || '-'}{r.line_number ? `:${r.line_number}` : ''}</span> },
                        {
                          title: t('agentTasks.findings.aiVerification', 'AI 验证'), dataIndex: 'verification_status', key: 'verification_status', width: 145,
                          render: (v: string) => { const status = verificationStatus(v); return status ? <Tag color={verificationColor[status] || 'default'} bordered={false}>{status}</Tag> : '-' },
                        },
                        { title: t('agentTasks.findings.status', '状态'), dataIndex: 'status', key: 'status', width: 110, render: (v: string) => <span className="agent-detail-phase-pill">{v || '-'}</span> },
                        {
                          title: t('agentTasks.columns.action', '操作'), key: 'action', width: 170, fixed: 'right',
                          render: (_: any, record: any) => <Space><Button size="small" type="primary" ghost onClick={() => updateFindingStatus(record.id, 'confirmed')}>{t('agentTasks.findings.confirm', '确认')}</Button><Button size="small" onClick={() => updateFindingStatus(record.id, 'false_positive')}>{t('agentTasks.findings.falsePositive', '误报')}</Button></Space>,
                        },
                      ]} />
                    </section>
                  ),
                },
                {
                  key: 'checkpoints',
                  label: <span className="scan-detail-tab-label"><FlagOutlined />{t('agentTasks.tabs.checkpoints', '检查点')}<i>{checkpoints.length}</i></span>,
                  children: (
                    <section className="scan-detail-panel agent-detail-table-panel">
                      <div className="agent-detail-panel-heading">
                        <div><span>{t('agentTasks.resumePoints', 'RESUME POINTS')}</span><h3>{t('agentTasks.checkpointHistory', '执行检查点')}</h3><p>{t('agentTasks.checkpointHistoryHint', '用于查看 Agent 状态快照与恢复位置')}</p></div>
                        <span className="agent-detail-panel-meta">{checkpoints.length} {t('agentTasks.checkpointUnit', '个快照')}</span>
                      </div>
                      <Table className="agent-detail-table" size="middle" pagination={{ pageSize: 8, showSizeChanger: false }} scroll={{ x: 760 }} rowKey="id" dataSource={checkpoints} columns={[
                        { title: 'Agent', dataIndex: 'agent_name', key: 'agent_name', render: (v: string, r: any) => <div className="agent-detail-agent-cell"><RobotOutlined /><span>{v || r.name || '-'}</span></div> },
                        { title: t('agentTasks.checkpoints.phase', '阶段'), dataIndex: 'phase', key: 'phase', width: 150, render: (v: string) => <span className="agent-detail-phase-pill">{v || '-'}</span> },
                        { title: t('agentTasks.checkpoints.iteration', '迭代'), dataIndex: 'iteration', key: 'iteration', width: 100, render: (v: number) => <span className="agent-detail-sequence">{v ?? 0}</span> },
                        { title: t('agentTasks.columns.createdAt', '保存时间'), dataIndex: 'created_at', key: 'created_at', width: 190, render: formatDateTime },
                        { title: t('agentTasks.columns.action', '操作'), key: 'action', width: 100, render: (_: any, record: any) => <Button size="small" type="primary" ghost icon={<EyeOutlined />} onClick={() => viewCheckpoint(record.id)}>{t('common.view', '查看')}</Button> },
                      ]} />
                    </section>
                  ),
                },
                {
                  key: 'benchmark',
                  label: <span className="scan-detail-tab-label"><BarChartOutlined />Benchmark<i>{benchmarks.length}</i></span>,
                  children: (
                    <section className="scan-detail-panel agent-detail-table-panel">
                      <div className="agent-detail-panel-heading">
                        <div><span>{t('agentTasks.regressionQuality', 'REGRESSION QUALITY')}</span><h3>{t('agentTasks.benchmarkHistory', '基准评估历史')}</h3><p>查看已标注样本质量、复核工作量与 Token 成本；跨扫描对比请进入项目质量评估。</p></div>
                        <span className="agent-detail-panel-meta">{benchmarks.length} {t('agentTasks.runUnit', '次评估')}</span>
                      </div>
                      <BenchmarkQuality runs={benchmarks} scanId={detail.id} />
                      <Table className="agent-detail-table" size="middle" pagination={{ pageSize: 8, showSizeChanger: false }} scroll={{ x: 760 }} rowKey="id" dataSource={benchmarks} columns={[
                        { title: t('agentTasks.columns.createdAt', '评估时间'), dataIndex: 'created_at', key: 'created_at', width: 190, render: formatDateTime },
                        { title: t('agentTasks.benchmark.totalCases', '样本总数'), dataIndex: 'total_cases', key: 'total_cases', width: 120, render: (v: number) => <strong>{v || 0}</strong> },
                        { title: t('agentTasks.benchmark.matched', '命中样本'), dataIndex: 'matched_cases', key: 'matched_cases', width: 120, render: (v: number) => <strong className="text-green-600">{v || 0}</strong> },
                        { title: t('agentTasks.benchmark.recall', '召回率'), dataIndex: 'recall', key: 'recall', render: (v: number, record: any) => benchmarkMetrics(record).recall_available === false ? '不可计算' : <div className="agent-detail-recall"><Progress percent={Math.round(Number(v || 0) * 100)} size="small" showInfo={false} /><strong>{Math.round(Number(v || 0) * 100)}%</strong></div> },
                        {
                          title: t('agentTasks.benchmark.report', '评估报告'), key: 'report', width: 170,
                          render: (_: any, record: any) => <Space><Button size="small" icon={<DownloadOutlined />} onClick={() => downloadBenchmarkReport(record.scan_task_id || detail.id, 'html', record.id)}>HTML</Button><Button size="small" icon={<DownloadOutlined />} onClick={() => downloadBenchmarkReport(record.scan_task_id || detail.id, 'pdf', record.id)}>PDF</Button></Space>,
                        },
                      ]} />
                    </section>
                  ),
                },
              ]}
            />
          </div>
        )}
      </Modal>

      <Modal
        title={(
          <div className="scan-detail-title">
            <span className="scan-detail-title-icon agent-detail-title-icon"><FlagOutlined /></span>
            <div>
              <div className="scan-detail-title-text">{t('agentTasks.checkpoints.detailTitle', '检查点详情')}</div>
              <div className="scan-detail-title-subtitle">{checkpointDetail?.agent_name || checkpointDetail?.name || 'Agent Scan'}</div>
            </div>
          </div>
        )}
        open={!!checkpointDetail}
        onCancel={() => setCheckpointDetail(null)}
        footer={null}
        width={780}
        centered
        className="scan-detail-modal agent-checkpoint-modal"
      >
        {checkpointDetail && (
          <div className="agent-checkpoint-body">
            <div className="agent-checkpoint-meta">
              <div><span>{t('agentTasks.logs.agent', 'Agent')}</span><strong><RobotOutlined /> {checkpointDetail.agent_name || checkpointDetail.name || '-'}</strong></div>
              <div><span>{t('agentTasks.checkpoints.phase', '阶段')}</span><strong>{checkpointDetail.phase || '-'}</strong></div>
              <div><span>{t('agentTasks.checkpoints.iteration', '迭代')}</span><strong>{checkpointDetail.iteration ?? 0}</strong></div>
              <div><span>{t('agentTasks.columns.createdAt', '保存时间')}</span><strong>{formatDateTime(checkpointDetail.created_at)}</strong></div>
            </div>
            <div className="agent-checkpoint-code-heading">
              <span>{t('agentTasks.checkpoints.stateSnapshot', '状态快照')}</span>
              <code>JSON</code>
            </div>
            <pre>{JSON.stringify(checkpointDetail, null, 2)}</pre>
          </div>
        )}
      </Modal>
    </div>
  )
}
