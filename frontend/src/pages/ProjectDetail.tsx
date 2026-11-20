import { useEffect, useMemo, useState } from 'react'
import { useNavigate, useParams } from 'react-router-dom'
import { Alert, Badge, Button, Card, Checkbox, Col, Descriptions, Empty, Form, Input, InputNumber, Modal, Popconfirm, Progress, Row, Select, Space, Statistic, Table, Tabs, Tag, Tooltip, Upload, message } from 'antd'
import { ArrowLeftOutlined, BugOutlined, CheckCircleOutlined, DeleteOutlined, DownloadOutlined, ExperimentOutlined, FireOutlined, PlayCircleOutlined, PlusOutlined, ProjectOutlined, ReloadOutlined, RiseOutlined, SaveOutlined, UploadOutlined } from '@ant-design/icons'
import PageHeader from '@/components/PageHeader'
import BenchmarkQuality from '@/components/BenchmarkQuality'
import SecurityModelPanel from '@/components/SecurityModelPanel'
import { projectAPI, scanAPI } from '@/lib/api'
import { useTranslation } from 'react-i18next'
import { findingDisplayTitle } from '@/pages/findings/FindingDetailModal'
import { DEFAULT_PAGE_SIZE_OPTIONS, useServerPagination } from '@/hooks/useServerPagination'
import { useAuthStore, canModifyProjects } from '@/store/auth'

const inactiveFindingStatuses = new Set(['false_positive', 'ignored', 'fixed'])

function scanTime(scan: any) {
  return new Date(scan?.completed_at || scan?.updated_at || scan?.created_at || 0).getTime()
}

function completedScans(scans: any[]) {
  return [...scans]
    .filter((scan) => ['completed', 'completed_with_warnings'].includes(scan.status))
    .sort((a, b) => scanTime(b) - scanTime(a))
}

function formatDateTime(value?: string) {
  return value ? new Date(value).toLocaleString('zh-CN') : '-'
}

function normalizeToken(value: any) {
  return String(value || '')
    .trim()
    .toLowerCase()
    .replace(/\\/g, '/')
    .replace(/\s+/g, ' ')
}

function findingLocation(finding: any) {
  const path = String(finding?.file_path || '').trim().replace(/\\/g, '/')
  if (!path) return 'global'
  const line = Number(finding?.line_number || 0)
  return line > 0 ? `${path}:${line}` : path
}

function findingSignature(finding: any) {
  const category = normalizeToken(finding?.category || finding?.cwe || finding?.scanner || 'unknown')
  const title = normalizeToken(finding?.title)
  return [category, normalizeToken(findingLocation(finding)), title].join('|')
}

function activeFindings(items: any[]) {
  return items.filter((item) => !inactiveFindingStatuses.has(normalizeToken(item?.status)))
}

function countBy(items: any[], getter: (item: any) => string) {
  return items.reduce<Record<string, number>>((acc, item) => {
    const key = getter(item) || 'unknown'
    acc[key] = (acc[key] || 0) + 1
    return acc
  }, {})
}

export default function ProjectDetail() {
  const { t } = useTranslation()
  // 安全运营只读项目：隐藏上传、扫描、规则、仓库、成员、计划和评估等写操作入口
  const writer = canModifyProjects(useAuthStore((s) => s.user?.role))
  const { id = '' } = useParams()
  const navigate = useNavigate()
  const [project, setProject] = useState<any>(null)
  const [files, setFiles] = useState<any[]>([])
  const [rules, setRules] = useState<any[]>([])
  const [repos, setRepos] = useState<any[]>([])
  const [projectMembers, setProjectMembers] = useState<any[]>([])
  const [schedules, setSchedules] = useState<any[]>([])
  const [webhooks, setWebhooks] = useState<any[]>([])
  const [memberModalOpen, setMemberModalOpen] = useState(false)
  const [scheduleModalOpen, setScheduleModalOpen] = useState(false)
  const [webhookModalOpen, setWebhookModalOpen] = useState(false)
  const [webhookSecret, setWebhookSecret] = useState<any>(null)
  const [benchmarks, setBenchmarks] = useState<any[]>([])
  const [benchmarkRuns, setBenchmarkRuns] = useState<any[]>([])
  const [selectedQualityRunId, setSelectedQualityRunId] = useState<string>()
  const [scans, setScans] = useState<any[]>([])
  const [scanTotal, setScanTotal] = useState(0)
  const {
    page: scanPage,
    pageSize: scanPageSize,
    handlePageChange: handleScanPageChange,
  } = useServerPagination(20)
  const [findingSnapshots, setFindingSnapshots] = useState<Record<string, any>>({})
  const [findingLoading, setFindingLoading] = useState(false)
  const [benchmarkScanId, setBenchmarkScanId] = useState<string | undefined>()
  const [repoModalOpen, setRepoModalOpen] = useState(false)
  const [benchmarkModalOpen, setBenchmarkModalOpen] = useState(false)
  const [benchmarkImportOpen, setBenchmarkImportOpen] = useState(false)
  const [benchmarkImportFile, setBenchmarkImportFile] = useState<File | null>(null)
  const [benchmarkImporting, setBenchmarkImporting] = useState(false)
  const [repoForm] = Form.useForm()
  const [memberForm] = Form.useForm()
  const [scheduleForm] = Form.useForm()
  const [webhookForm] = Form.useForm()
  const [benchmarkForm] = Form.useForm()
  const [benchmarkImportForm] = Form.useForm()

  const severityMeta: Record<string, { label: string; color: string; stroke: string }> = {
    critical: { label: t('severity.critical', '严重'), color: 'red', stroke: '#dc2626' },
    high: { label: t('severity.high', '高危'), color: 'orange', stroke: '#ea580c' },
    medium: { label: t('severity.medium', '中危'), color: 'gold', stroke: '#d97706' },
    low: { label: t('severity.low', '低危'), color: 'blue', stroke: '#2563eb' },
    info: { label: t('severity.info', '提示'), color: 'default', stroke: '#6b7280' },
  }
  const severityOrder = ['critical', 'high', 'medium', 'low', 'info']

  const loadFindingSnapshots = async (scanItems: any[]) => {
    const targets = completedScans(scanItems).slice(0, 2)
    if (targets.length === 0) {
      setFindingSnapshots({})
      return
    }

    setFindingLoading(true)
    try {
      const results = await Promise.allSettled(
        targets.map((scan) => scanAPI.getFindings(scan.id, { page: 1, page_size: 500 }))
      )
      const next: Record<string, any> = {}
      results.forEach((result, index) => {
        const scan = targets[index]
        if (!scan || result.status !== 'fulfilled') return
        const payload: any = result.value || {}
        next[scan.id] = {
          scan,
          items: payload.items || [],
          total: payload.total || 0,
          stats: payload.stats || null,
        }
      })
      setFindingSnapshots(next)
    } finally {
      setFindingLoading(false)
    }
  }

  const load = async () => {
    const [projectRes, filesRes, rulesRes, repoRes, benchmarkRes, scanRes, latestScanRes, memberRes, scheduleRes, webhookRes, historyRes]: any[] = await Promise.all([
      projectAPI.get(id),
      projectAPI.getFiles(id, { limit: 1000 }),
      projectAPI.getRules(id),
      projectAPI.listRepositories(id),
      projectAPI.listBenchmarks(id),
      scanAPI.list({ project_id: id, page: scanPage, page_size: scanPageSize }),
      scanAPI.list({ project_id: id, page: 1, page_size: 2 }),
      projectAPI.listMembers(id),
      projectAPI.listSchedules(id),
      projectAPI.listWebhooks(id),
      projectAPI.benchmarkHistory(id, { limit: 100 }),
    ])
    setProject(projectRes)
    setFiles(filesRes?.items || [])
    setRules(rulesRes?.items || [])
    setRepos(repoRes?.items || [])
    setBenchmarks(benchmarkRes?.items || [])
    setBenchmarkRuns(historyRes?.items || [])
    setProjectMembers(memberRes?.items || [])
    setSchedules(scheduleRes?.items || [])
    setWebhooks(webhookRes?.items || [])
    const scanItems = scanRes?.items || []
    setScans(scanItems)
    setScanTotal(scanRes?.total || 0)
    loadFindingSnapshots(latestScanRes?.items || [])
  }

  useEffect(() => {
    if (id) load()
  }, [id, scanPage, scanPageSize])

  const saveRules = async () => {
    await projectAPI.updateRules(id, { enabled_rule_ids: rules.filter((rule) => rule.selected).map((rule) => rule.id) })
    message.success(t('projectDetail.rulesSaved', '项目规则已保存'))
    load()
  }

  const createRepo = async () => {
    const values = await repoForm.validateFields()
    await projectAPI.createRepository(id, values)
    message.success(t('projectDetail.repoAdded', '仓库已添加'))
    setRepoModalOpen(false)
    repoForm.resetFields()
    load()
  }

  const deleteRepo = async (repoId: string) => {
    await projectAPI.deleteRepository(id, repoId)
    message.success(t('projectDetail.repoDeleted', '仓库已删除'))
    load()
  }

  const createProjectMember = async () => { const values = await memberForm.validateFields(); await projectAPI.addMember(id, values); message.success('项目成员已添加'); setMemberModalOpen(false); memberForm.resetFields(); load() }
  const deleteProjectMember = async (memberId: string) => { await projectAPI.deleteMember(id, memberId); message.success('项目成员已移除'); load() }
  const createSchedule = async () => { const values = await scheduleForm.validateFields(); await projectAPI.createSchedule(id, { ...values, enabled: true, config: { dimensions: ['security','bug','performance','style','maintainability'] } }); message.success('定时扫描已创建'); setScheduleModalOpen(false); scheduleForm.resetFields(); load() }
  const deleteSchedule = async (scheduleId: string) => { await projectAPI.deleteSchedule(id, scheduleId); message.success('定时扫描已删除'); load() }
  const createWebhook = async () => { const values = await webhookForm.validateFields(); const result: any = await projectAPI.createWebhook(id, values); setWebhookSecret(result); setWebhookModalOpen(false); webhookForm.resetFields(); load() }
  const deleteWebhook = async (webhookId: string) => { await projectAPI.deleteWebhook(id, webhookId); message.success('Webhook 已删除'); load() }
  const createBenchmark = async () => {
    const values = await benchmarkForm.validateFields()
    await projectAPI.createBenchmark(id, values)
    message.success(t('projectDetail.benchmarkAdded', '样本已添加'))
    setBenchmarkModalOpen(false)
    benchmarkForm.resetFields()
    load()
  }

  const importBenchmarks = async () => {
    const values = await benchmarkImportForm.validateFields()
    if (!benchmarkImportFile) {
      message.error('请选择标注文件')
      return
    }
    const data = new FormData()
    data.append('file', benchmarkImportFile)
    data.append('format', values.format || 'auto')
    if (values.source_revision) data.append('source_revision', values.source_revision)
    if (values.path_prefix) data.append('path_prefix', values.path_prefix)
    setBenchmarkImporting(true)
    try {
      const result: any = await projectAPI.importBenchmarks(id, data)
      const warnings: string[] = result?.warnings || []
      message.success(`已导入 ${result?.created ?? 0} 个样本，跳过重复 ${result?.skipped_duplicates ?? 0} 个${warnings.length ? `，${warnings.length} 条警告` : ''}`)
      if (warnings.length) Modal.warning({ title: '导入警告（这些行未导入）', content: <div style={{ maxHeight: 320, overflow: 'auto' }}>{warnings.map((item) => <p key={item} className="m-0 text-xs">{item}</p>)}</div> })
      setBenchmarkImportOpen(false)
      setBenchmarkImportFile(null)
      benchmarkImportForm.resetFields()
      await load()
    } finally {
      setBenchmarkImporting(false)
    }
  }

  const deleteBenchmark = async (caseId: string) => {
    await projectAPI.deleteBenchmark(id, caseId)
    message.success(t('projectDetail.benchmarkDeleted', '样本已删除'))
    load()
  }

  const uploadZip = async (file: File) => {
    await projectAPI.uploadZip(id, file)
    message.success(t('projectDetail.zipUploaded', '源码包已上传'))
    load()
    return false
  }

  const uploadZipAndScan = async (file: File) => {
    await scanAPI.uploadZipAndScan(id, file, { scan_type: 'agent' })
    message.success(t('projectDetail.zipUploadScanStarted', '源码包已上传，扫描已启动'))
    load()
    return false
  }

  const scanStoredZip = async () => {
    await scanAPI.scanStoredZip({ project_id: id, scan_type: 'agent' })
    message.success(t('projects.scanStarted', '扫描已启动'))
    load()
  }

  const evaluateBenchmark = async () => {
    await projectAPI.evaluateBenchmark(id, benchmarkScanId ? { scan_id: benchmarkScanId } : undefined)
    message.success(t('projectDetail.evalCompleted', 'Benchmark 评估已完成'))
    load()
  }

  const downloadBenchmark = async (format: string) => {
    if (!selectedQualityRunId) return
    const blob: any = await projectAPI.downloadBenchmarkReport(id, format, { run_id: selectedQualityRunId, scan_id: benchmarkScanId })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `benchmark-${id.slice(0, 8)}.${format === 'markdown' ? 'md' : format}`
    a.click()
    URL.revokeObjectURL(url)
  }

  const securityOverview = useMemo(() => {
    const latestCompletedScans = completedScans(scans)
    const latestScan = latestCompletedScans[0]
    const previousScan = latestCompletedScans[1]
    const latestSnapshot = latestScan ? findingSnapshots[latestScan.id] : null
    const previousSnapshot = previousScan ? findingSnapshots[previousScan.id] : null
    const latestItems = activeFindings(latestSnapshot?.items || [])
    const previousItems = activeFindings(previousSnapshot?.items || [])
    const latestMap = new Map(latestItems.map((item) => [findingSignature(item), item]))
    const previousMap = new Map(previousItems.map((item) => [findingSignature(item), item]))
    const added = [...latestMap.entries()].filter(([key]) => !previousMap.has(key)).map(([, item]) => item)
    const fixed = [...previousMap.entries()].filter(([key]) => !latestMap.has(key)).map(([, item]) => item)
    const retained = [...latestMap.keys()].filter((key) => previousMap.has(key)).length
    const severityCounts = countBy(latestItems, (item) => normalizeToken(item?.severity || 'info'))
    const categoryCounts = Object.entries(countBy(latestItems, (item) => String(item?.category || item?.scanner || t('projectDetail.unclassified', '未分类'))))
      .sort((a, b) => b[1] - a[1])
      .slice(0, 6)
    const criticalHigh = (severityCounts.critical || 0) + (severityCounts.high || 0)
    return {
      latestScan,
      previousScan,
      latestItems,
      previousItems,
      added,
      fixed,
      retained,
      severityCounts,
      categoryCounts,
      criticalHigh,
      netChange: latestItems.length - previousItems.length,
      hasLatestSnapshot: Boolean(latestSnapshot),
      hasPreviousSnapshot: Boolean(previousSnapshot),
    }
  }, [scans, findingSnapshots, t])

  const renderFindingMiniList = (items: any[], emptyText: string) => {
    if (items.length === 0) {
      return <div className="rounded border border-dashed border-gray-200 px-3 py-4 text-center text-sm text-slate-500">{emptyText}</div>
    }
    return (
      <div className="space-y-2">
        {items.slice(0, 5).map((item) => {
          const sev = severityMeta[normalizeToken(item?.severity)] || severityMeta.info
          return (
            <div key={item.id || findingSignature(item)} className="rounded border border-gray-100 bg-gray-50 px-3 py-2">
              <div className="flex items-start justify-between gap-2">
                <div className="min-w-0">
                  <div className="truncate text-sm font-medium text-slate-900">{findingDisplayTitle(item)}</div>
                  <Tooltip title={findingLocation(item)}>
                    <div className="mt-0.5 truncate font-mono text-xs text-slate-500">{findingLocation(item)}</div>
                  </Tooltip>
                </div>
                <Tag color={sev.color} className="m-0 shrink-0">{sev.label}</Tag>
              </div>
            </div>
          )
        })}
        {items.length > 5 && <div className="text-xs text-slate-500">{t('projectDetail.othersHidden', '另有 {{count}} 个未展开', { count: items.length - 5 })}</div>}
      </div>
    )
  }

  return (
    <div className="space-y-5">
      <PageHeader
        icon={<ProjectOutlined />}
        title={project?.name || t('projectDetail.title', '项目详情')}
        description={[project?.repo_url, project?.repo_type, project?.language].filter(Boolean).join(' · ') || undefined}
        extra={
          <Space>
            <Button onClick={() => navigate(`/sbom?project_id=${id}`)}>SBOM</Button>
            <Button icon={<ArrowLeftOutlined />} onClick={() => navigate('/projects')}>{t('common.back', '返回')}</Button>
            <Button icon={<ReloadOutlined />} onClick={load}>{t('common.refresh', '刷新')}</Button>
            {writer && (
              <>
                <Upload beforeUpload={uploadZip} showUploadList={false} accept=".zip,.gz,.tgz">
                  <Button icon={<UploadOutlined />}>{t('projectDetail.uploadZip', '上传 ZIP')}</Button>
                </Upload>
                <Upload beforeUpload={uploadZipAndScan} showUploadList={false} accept=".zip,.gz,.tgz">
                  <Button icon={<PlayCircleOutlined />}>{t('projectDetail.uploadAndScan', '上传并扫描')}</Button>
                </Upload>
                <Button icon={<PlayCircleOutlined />} onClick={scanStoredZip}>{t('projectDetail.scanStored', '扫描已保存源码')}</Button>
              </>
            )}
          </Space>
        }
      />

      <Card className="page-card">
        <Descriptions column={2} bordered size="small" className="page-descriptions">
          <Descriptions.Item label={t('common.language', '语言')}>{project?.language || '-'}</Descriptions.Item>
          <Descriptions.Item label={t('projectDetail.source', '来源')}>{project?.repo_type || '-'}</Descriptions.Item>
          <Descriptions.Item label={t('projectDetail.repository', '仓库')}>{project?.repo_url || '-'}</Descriptions.Item>
          <Descriptions.Item label={t('projects.branch', '分支')}>{project?.repo_branch || '-'}</Descriptions.Item>
          <Descriptions.Item label={t('common.status', '状态')}><Tag>{project?.status}</Tag></Descriptions.Item>
          <Descriptions.Item label={t('common.description', '描述')}>{project?.description || '-'}</Descriptions.Item>
        </Descriptions>
      </Card>

      <Row gutter={[16, 16]}>
        <Col xs={24} sm={12} lg={6}>
          <Card hoverable loading={findingLoading} className="page-card">
            <Statistic
              title={t('projectDetail.currentFindings', '当前漏洞')}
              value={securityOverview.latestItems.length || Number(securityOverview.latestScan?.findings || 0)}
              suffix={t('common.countUnit', '个')}
              prefix={<BugOutlined className="text-red-500" />}
            />
          </Card>
        </Col>
        <Col xs={24} sm={12} lg={6}>
          <Card hoverable loading={findingLoading} className="page-card">
            <Statistic
              title={t('projectDetail.criticalHigh', '严重/高危')}
              value={securityOverview.criticalHigh}
              suffix={t('common.countUnit', '个')}
              prefix={<FireOutlined className="text-orange-500" />}
              valueStyle={{ color: securityOverview.criticalHigh > 0 ? '#ea580c' : undefined }}
            />
          </Card>
        </Col>
        <Col xs={24} sm={12} lg={6}>
          <Card hoverable loading={findingLoading} className="page-card">
            <Statistic
              title={t('projectDetail.newSinceLast', '较上次新增')}
              value={securityOverview.hasPreviousSnapshot ? securityOverview.added.length : 0}
              suffix={t('common.countUnit', '个')}
              prefix={<RiseOutlined className="text-red-500" />}
              valueStyle={{ color: securityOverview.added.length > 0 ? '#dc2626' : undefined }}
            />
          </Card>
        </Col>
        <Col xs={24} sm={12} lg={6}>
          <Card hoverable loading={findingLoading} className="page-card">
            <Statistic
              title={t('projectDetail.fixedSinceLast', '较上次修复')}
              value={securityOverview.hasPreviousSnapshot ? securityOverview.fixed.length : 0}
              suffix={t('common.countUnit', '个')}
              prefix={<CheckCircleOutlined className="text-green-600" />}
              valueStyle={{ color: securityOverview.fixed.length > 0 ? '#16a34a' : undefined }}
            />
          </Card>
        </Col>
      </Row>

      <Row gutter={[16, 16]}>
        <Col xs={24} lg={16}>
          <Card
            className="page-card"
            title={t('projectDetail.vulnChanges', '漏洞变化')}
            loading={findingLoading}
            extra={securityOverview.latestScan ? <Tag color="blue">{t('projectDetail.latestScan', '最新扫描')} {securityOverview.latestScan.id?.slice(0, 8)}</Tag> : null}
          >
            {!securityOverview.latestScan ? (
              <Empty description={t('projectDetail.noCompletedScans', '暂无完成的扫描，完成首次扫描后会展示漏洞概览和变化情况')} />
            ) : !securityOverview.hasLatestSnapshot ? (
              <Alert type="warning" showIcon message={t('projectDetail.cannotLoadLatest', '暂时无法加载最新扫描漏洞明细')} />
            ) : (
              <div className="space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-3 rounded bg-slate-50 px-4 py-3">
                  <div>
                    <div className="text-sm font-medium text-slate-900">
                      {t('projectDetail.latestPrefix', '最新：')}{formatDateTime(securityOverview.latestScan.completed_at || securityOverview.latestScan.created_at)}
                    </div>
                    <div className="text-xs text-slate-500">
                      {securityOverview.previousScan
                        ? `${t('projectDetail.compareLastPrefix', '对比上次：')}${formatDateTime(securityOverview.previousScan.completed_at || securityOverview.previousScan.created_at)}`
                        : t('projectDetail.noPrevScan', '暂无上一次完成扫描，本次结果将作为后续对比基线')}
                    </div>
                  </div>
                  <Space wrap>
                    <Badge status={securityOverview.netChange > 0 ? 'error' : securityOverview.netChange < 0 ? 'success' : 'default'} text={`${t('projectDetail.netChange', '净变化')} ${securityOverview.netChange > 0 ? '+' : ''}${securityOverview.netChange}`} />
                    <Badge status="processing" text={`${t('projectDetail.retained', '持续存在')} ${securityOverview.retained}`} />
                  </Space>
                </div>

                {securityOverview.previousScan && !securityOverview.hasPreviousSnapshot ? (
                  <Alert type="warning" showIcon message={t('projectDetail.prevScanFailed', '上次扫描漏洞明细未加载成功，暂无法计算新增和修复明细')} />
                ) : (
                  <Row gutter={[16, 16]}>
                    <Col xs={24} md={12}>
                      <div className="mb-2 flex items-center justify-between">
                        <span className="font-medium text-slate-900">{t('projectDetail.newVulns', '新增漏洞')}</span>
                        <Tag color={securityOverview.added.length > 0 ? 'red' : 'green'}>{securityOverview.added.length}</Tag>
                      </div>
                      {renderFindingMiniList(securityOverview.added, securityOverview.previousScan ? t('projectDetail.noNewVulns', '没有新增漏洞') : t('projectDetail.noNewCompareFirst', '首次扫描暂无新增对比'))}
                    </Col>
                    <Col xs={24} md={12}>
                      <div className="mb-2 flex items-center justify-between">
                        <span className="font-medium text-slate-900">{t('projectDetail.fixedVulns', '已修复漏洞')}</span>
                        <Tag color={securityOverview.fixed.length > 0 ? 'green' : 'default'}>{securityOverview.fixed.length}</Tag>
                      </div>
                      {renderFindingMiniList(securityOverview.fixed, securityOverview.previousScan ? t('projectDetail.noFixedVulns', '没有发现已修复漏洞') : t('projectDetail.noFixedCompareFirst', '首次扫描暂无修复对比'))}
                    </Col>
                  </Row>
                )}
              </div>
            )}
          </Card>
        </Col>
        <Col xs={24} lg={8}>
          <Card className="page-card" title={t('projectDetail.latestVulnDist', '最新漏洞分布')} loading={findingLoading}>
            {!securityOverview.latestScan ? (
              <Empty description={t('projectDetail.noVulnDist', '暂无漏洞分布')} />
            ) : (
              <div className="space-y-4">
                <div className="space-y-3">
                  {severityOrder.map((key) => {
                    const meta = severityMeta[key]
                    const count = securityOverview.severityCounts[key] || 0
                    const total = securityOverview.latestItems.length || 1
                    return (
                      <div key={key}>
                        <div className="mb-1 flex items-center justify-between text-sm">
                          <span>{meta.label}</span>
                          <strong>{count}</strong>
                        </div>
                        <Progress percent={Math.round((count / total) * 100)} showInfo={false} strokeColor={meta.stroke} />
                      </div>
                    )
                  })}
                </div>
                <div className="border-t border-gray-100 pt-3">
                  <div className="mb-2 text-sm font-medium text-slate-900">{t('projectDetail.vulnTypeTop', '漏洞类型 Top')}</div>
                  {securityOverview.categoryCounts.length > 0 ? (
                    <div className="space-y-2">
                      {securityOverview.categoryCounts.map(([category, count]) => (
                        <div key={category} className="flex items-center justify-between gap-3 text-sm">
                          <span className="truncate text-slate-600">{category}</span>
                          <Tag className="m-0">{count}</Tag>
                        </div>
                      ))}
                    </div>
                  ) : (
                    <div className="text-sm text-slate-500">{t('projectDetail.noCategoryData', '暂无分类数据')}</div>
                  )}
                </div>
              </div>
            )}
          </Card>
        </Col>
      </Row>

      <Tabs
        items={[
          {
            key: 'files',
            label: t('common.file', '文件'),
            children: <Card className="page-card"><Table rowKey="path" dataSource={files} columns={[
              { title: t('common.path', '路径'), dataIndex: 'path', key: 'path', ellipsis: true, render: (v: string) => <span className="table-sub-text">{v}</span> },
              { title: t('common.type', '类型'), dataIndex: 'is_dir', key: 'is_dir', width: 90, render: (v: boolean) => v ? <Tag>{t('common.directory', '目录')}</Tag> : <Tag color="blue">{t('common.file', '文件')}</Tag> },
              { title: t('common.size', '大小'), dataIndex: 'size', key: 'size', width: 120 },
            ]} /></Card>,
          },
          {
            key: 'rules',
            label: t('projectDetail.projectRules', '项目规则'),
            children: (
              <Card
                className="page-card"
                extra={writer ? <Button type="primary" icon={<SaveOutlined />} onClick={saveRules}>{t('projectDetail.saveRules', '保存规则')}</Button> : undefined}
              >
                <Table
                  rowKey="id"
                  dataSource={rules}
                  columns={[
                    {
                      title: t('common.enable', '启用'),
                      dataIndex: 'selected',
                      key: 'selected',
                      width: 80,
                      render: (value: boolean, record: any) => (
                        <Checkbox
                          checked={value}
                          onChange={(event) => setRules((current) => current.map((item) => item.id === record.id ? { ...item, selected: event.target.checked } : item))}
                        />
                      ),
                    },
                    { title: t('common.name', '名称'), dataIndex: 'name', key: 'name', ellipsis: true },
                    { title: t('common.category', '类别'), dataIndex: 'category', key: 'category', render: (v: string) => <Tag>{v}</Tag> },
                    { title: t('common.language', '语言'), dataIndex: 'language', key: 'language', width: 120 },
                    { title: t('common.severity', '严重程度'), dataIndex: 'severity', key: 'severity', width: 110 },
                  ]}
                />
              </Card>
            ),
          },
          {
            key: 'repos',
            label: t('projectDetail.repository', '仓库'),
            children: (
              <Card className="page-card" extra={writer ? <Button type="primary" icon={<PlusOutlined />} onClick={() => setRepoModalOpen(true)}>{t('projectDetail.addRepo', '添加仓库')}</Button> : undefined}>
                <Table rowKey="id" dataSource={repos} columns={[
                  { title: t('common.name', '名称'), dataIndex: 'name', key: 'name' },
                  { title: t('common.type', '类型'), dataIndex: 'repo_type', key: 'repo_type', width: 100 },
                  { title: t('projectDetail.address', '地址'), dataIndex: 'repo_url', key: 'repo_url', ellipsis: true, render: (v: string) => <span className="table-sub-text">{v}</span> },
                  { title: t('projects.branch', '分支'), dataIndex: 'branch', key: 'branch', width: 120 },
                  { title: t('common.action', '操作'), key: 'action', width: 90, render: (_: any, r: any) => (
                    <Popconfirm title={t('projectDetail.deleteRepoConfirm', '删除仓库？')} onConfirm={() => deleteRepo(r.id)}>
                      <Button size="small" danger icon={<DeleteOutlined />} />
                    </Popconfirm>
                  ) },
                ]} />
              </Card>
            ),
          },
          {
            key: 'benchmarks',
            label: '质量评估 / Benchmark',
            children: (
              <Card
                className="page-card"
                extra={
                  <Space>
                    <Select
                      allowClear
                      placeholder={t('projectDetail.selectScan', '选择扫描')}
                      style={{ width: 240 }}
                      value={benchmarkScanId}
                      onChange={setBenchmarkScanId}
                      options={scans
                        .filter((scan) => ['completed', 'completed_with_warnings'].includes(scan.status))
                        .map((scan) => ({
                          value: scan.id,
                          label: `${scan.scan_type || 'scan'} · ${scan.created_at ? new Date(scan.created_at).toLocaleString('zh-CN') : scan.id.slice(0, 8)}`,
                        }))}
                    />
                    {writer && <Button icon={<ExperimentOutlined />} onClick={evaluateBenchmark}>{t('projectDetail.runEval', '运行评估')}</Button>}
                    <Button icon={<DownloadOutlined />} disabled={!selectedQualityRunId} onClick={() => downloadBenchmark('html')}>HTML</Button>
                    <Button icon={<DownloadOutlined />} disabled={!selectedQualityRunId} onClick={() => downloadBenchmark('pdf')}>PDF</Button>
                    {writer && <Button icon={<UploadOutlined />} onClick={() => setBenchmarkImportOpen(true)}>导入标注集</Button>}
                    {writer && <Button type="primary" icon={<PlusOutlined />} onClick={() => setBenchmarkModalOpen(true)}>{t('projectDetail.addBenchmark', '添加样本')}</Button>}
                  </Space>
                }
              >
                <BenchmarkQuality runs={benchmarkRuns} projectId={id} scanId={benchmarkScanId} onRunChange={setSelectedQualityRunId} />
                <Alert
                  showIcon
                  type="info"
                  className="mb-4"
                  message={t('projectDetail.benchmarkDesc1', 'Benchmark 是项目级漏洞回归样本库')}
                  description="请录入已核验的真漏洞和安全负例；新样本仅用于评估，不会自动进入扫描提示词或抑制规则。已修复状态不等于原始源码无漏洞，标签必须对应具体源码版本。"
                />
                <Table
                  rowKey="id"
                  dataSource={benchmarks}
                  locale={{
                    emptyText: (
                      <Empty
                        description={t('projectDetail.noBenchmarks', '暂无 Benchmark 样本；可手动添加，也可以从漏洞详情中沉淀真漏洞或误报样本')}
                      />
                    ),
                  }}
                  columns={[
                    { title: t('common.title', '标题'), dataIndex: 'title', key: 'title' },
                    { title: t('common.file', '文件'), dataIndex: 'file_path', key: 'file_path', ellipsis: true, render: (v: string) => <span className="table-sub-text">{v}</span> },
                    { title: t('common.line', '行'), dataIndex: 'line_number', key: 'line_number', width: 80 },
                    { title: t('common.severity', '严重程度'), dataIndex: 'severity', key: 'severity', width: 110 },
                    { title: t('common.action', '操作'), key: 'action', width: 90, render: (_: any, r: any) => (
                      <Popconfirm title={t('projectDetail.deleteBenchmarkConfirm', '删除样本？')} onConfirm={() => deleteBenchmark(r.id)}>
                        <Button size="small" danger icon={<DeleteOutlined />} />
                      </Popconfirm>
                    ) },
                  ]}
                />
              </Card>
            ),
          },
          {
            key: 'security-models',
            label: '防御学习',
            children: <SecurityModelPanel projectId={id} />,
          },
          {
            key: 'collaboration',
            label: 'Members & Automation',
            children: <Space direction="vertical" size="large" style={{ width: '100%' }}>
              <Card className="page-card" title="Project members" extra={writer ? <Button type="primary" icon={<PlusOutlined />} onClick={() => setMemberModalOpen(true)}>Add member</Button> : undefined}>
                <Table rowKey="id" dataSource={projectMembers} columns={[{title:'User',render:(_:any,r:any)=>r.user?.email||r.user_id},{title:'Role',dataIndex:'role'},{title:'Action',render:(_:any,r:any)=><Popconfirm title="Remove member?" onConfirm={()=>deleteProjectMember(r.id)}><Button danger size="small" icon={<DeleteOutlined />}/></Popconfirm>}]} />
              </Card>
              <Card className="page-card" title="Scheduled scans" extra={writer ? <Button type="primary" icon={<PlusOutlined />} onClick={() => setScheduleModalOpen(true)}>New schedule</Button> : undefined}>
                <Table rowKey="id" dataSource={schedules} columns={[{title:'Name',dataIndex:'name'},{title:'Cron',dataIndex:'cron'},{title:'Type',dataIndex:'scan_type'},{title:'Next run',dataIndex:'next_run_at',render:(v:string)=>formatDateTime(v)},{title:'Action',render:(_:any,r:any)=><Popconfirm title="Delete schedule?" onConfirm={()=>deleteSchedule(r.id)}><Button danger size="small" icon={<DeleteOutlined />}/></Popconfirm>}]} />
              </Card>
              <Card className="page-card" title="PR / Push webhooks" extra={writer ? <Button type="primary" icon={<PlusOutlined />} onClick={() => setWebhookModalOpen(true)}>New webhook</Button> : undefined}>
                <Table rowKey="id" dataSource={webhooks} columns={[{title:'Provider',dataIndex:'provider'},{title:'Scan type',dataIndex:'scan_type'},{title:'Last trigger',dataIndex:'last_triggered_at',render:(v:string)=>formatDateTime(v)},{title:'Action',render:(_:any,r:any)=><Popconfirm title="Delete webhook?" onConfirm={()=>deleteWebhook(r.id)}><Button danger size="small" icon={<DeleteOutlined />}/></Popconfirm>}]} />
              </Card>
            </Space>,
          },          {
            key: 'scans',
            label: t('common.scan', '扫描'),
            children: <Card className="page-card"><Table rowKey="id" dataSource={scans} pagination={{
              current: scanPage,
              total: scanTotal,
              pageSize: scanPageSize,
              showSizeChanger: true,
              pageSizeOptions: DEFAULT_PAGE_SIZE_OPTIONS,
              onChange: handleScanPageChange,
            }} columns={[
              { title: t('common.type', '类型'), dataIndex: 'scan_type', key: 'scan_type' },
              { title: t('common.status', '状态'), dataIndex: 'status', key: 'status', render: (v: string) => <Tag>{v}</Tag> },
              { title: t('common.findings', '发现'), dataIndex: 'findings', key: 'findings' },
              { title: t('common.createdAt', '创建时间'), dataIndex: 'created_at', key: 'created_at', render: (v: string) => v ? <span className="table-sub-text">{new Date(v).toLocaleString('zh-CN')}</span> : '-' },
            ]} /></Card>,
          },
        ]}
      />

      <Modal title="添加项目成员" open={memberModalOpen} onOk={createProjectMember} onCancel={() => setMemberModalOpen(false)}><Form form={memberForm} layout="vertical"><Form.Item name="email" label="用户邮箱" rules={[{required:true,type:'email'}]}><Input /></Form.Item><Form.Item name="role" label="项目角色" initialValue="viewer"><Select options={[{value:'maintainer',label:'维护者'},{value:'editor',label:'编辑者'},{value:'viewer',label:'只读'}]} /></Form.Item></Form></Modal>
      <Modal title="新建定时扫描" open={scheduleModalOpen} onOk={createSchedule} onCancel={() => setScheduleModalOpen(false)}><Form form={scheduleForm} layout="vertical"><Form.Item name="name" label="名称" rules={[{required:true}]}><Input /></Form.Item><Form.Item name="cron" label="Cron（分 时 日 月 周）" initialValue="0 2 * * *" rules={[{required:true}]}><Input /></Form.Item><Form.Item name="scan_type" label="扫描类型" initialValue="full"><Select options={['full','quick','agent','incremental'].map(value=>({value,label:value}))} /></Form.Item><Form.Item name="priority" label="优先级" initialValue={0}><InputNumber min={0} max={10}/></Form.Item></Form></Modal>
      <Modal title="创建仓库 Webhook" open={webhookModalOpen} onOk={createWebhook} onCancel={() => setWebhookModalOpen(false)}><Form form={webhookForm} layout="vertical"><Form.Item name="provider" label="平台" initialValue="github"><Select options={[{value:'github',label:'GitHub'},{value:'gitlab',label:'GitLab'}]} /></Form.Item><Form.Item name="scan_type" label="扫描类型" initialValue="incremental"><Select options={[{value:'incremental',label:'增量扫描'},{value:'agent',label:'Agent 扫描'}]} /></Form.Item></Form></Modal>
      <Modal title="Webhook 已创建（密钥仅显示一次）" open={!!webhookSecret} onCancel={() => setWebhookSecret(null)} onOk={() => setWebhookSecret(null)}><Alert type="warning" showIcon message="请立即保存密钥" /><Descriptions column={1} bordered className="mt-4"><Descriptions.Item label="URL">{webhookSecret?.url}</Descriptions.Item><Descriptions.Item label="Secret"><code>{webhookSecret?.secret}</code></Descriptions.Item></Descriptions></Modal>
      <Modal title={t('projectDetail.addRepo', '添加仓库')} open={repoModalOpen} onOk={createRepo} onCancel={() => setRepoModalOpen(false)}>
        <Form form={repoForm} layout="vertical">
          <Form.Item name="name" label={t('common.name', '名称')} rules={[{ required: true }]}><Input /></Form.Item>
          <Form.Item name="repo_type" label={t('common.type', '类型')} initialValue="github"><Select options={[
            { value: 'github', label: 'GitHub' },
            { value: 'gitlab', label: 'GitLab' },
            { value: 'gitea', label: 'Gitea' },
          ]} /></Form.Item>
          <Form.Item name="repo_url" label={t('projectDetail.address', '地址')} rules={[{ required: true }]}><Input /></Form.Item>
          <Form.Item name="branch" label={t('projects.branch', '分支')} initialValue="main"><Input /></Form.Item>
        </Form>
      </Modal>

      <Modal title="导入评估标注集" open={benchmarkImportOpen} confirmLoading={benchmarkImporting} onOk={importBenchmarks} onCancel={() => setBenchmarkImportOpen(false)}>
        <Alert showIcon type="info" className="mb-3" message="导入的标签只用于质量评估，不进入扫描提示词、判定缓存或误报抑制。"
          description="支持 OWASP Benchmark expectedresults CSV、修复前/修复后提交对 JSON 或 CSV（列名兼容 CVEfixes、Vul4J 等数据集）、人工审计报告标签（JSON 或带表头 CSV：file_path,line,cwe,expectation,title）。分析员每次标记“确认/误报”也会自动沉淀为样本。" />
        <Form form={benchmarkImportForm} layout="vertical" initialValues={{ format: 'auto' }}>
          <Form.Item name="format" label="标注格式"><Select options={[
            { value: 'auto', label: '自动识别' },
            { value: 'owasp_benchmark_csv', label: 'OWASP Benchmark expectedresults CSV' },
            { value: 'fix_pairs_json', label: '漏洞修复对 JSON（修复前为正例、修复后为负例）' },
            { value: 'fix_pairs_csv', label: '漏洞修复对 CSV（CVEfixes / Vul4J 等修复提交数据集）' },
            { value: 'audit_labels', label: '人工审计标签 JSON / CSV' },
          ]} /></Form.Item>
          <Form.Item label="标注文件" required>
            <Upload maxCount={1} beforeUpload={(file) => { setBenchmarkImportFile(file); return false }} onRemove={() => setBenchmarkImportFile(null)}
              fileList={benchmarkImportFile ? [{ uid: '1', name: benchmarkImportFile.name, status: 'done' } as any] : []}>
              <Button icon={<UploadOutlined />}>选择文件</Button>
            </Upload>
          </Form.Item>
          <Form.Item name="source_revision" label="源码版本（可选，完整 Git SHA；用于绑定标签适用的版本）"><Input /></Form.Item>
          <Form.Item name="path_prefix" label="OWASP Benchmark 用例目录（可选）"><Input placeholder="src/main/java/org/owasp/benchmark/testcode/" /></Form.Item>
        </Form>
      </Modal>

      <Modal title={t('projectDetail.addBenchmark', '添加样本')} open={benchmarkModalOpen} onOk={createBenchmark} onCancel={() => setBenchmarkModalOpen(false)}>
        <Form form={benchmarkForm} layout="vertical">
          <Form.Item name="title" label={t('common.title', '标题')} rules={[{ required: true }]}><Input /></Form.Item>
          <Form.Item name="description" label={t('common.description', '描述')}><Input.TextArea rows={2} /></Form.Item>
          <Form.Item name="file_path" label={t('common.file', '文件')} rules={[{ required: true }]}><Input /></Form.Item>
          <Form.Item name="taxonomy" label="漏洞类型标识（如 sql_injection / CWE-89）"><Input /></Form.Item>
          <Form.Item name="entry_anchor" label="入口源码锚点"><Input /></Form.Item>
          <Form.Item name="effect_anchor" label="执行点源码锚点"><Input /></Form.Item>
          <Form.Item name="source_revision" label="源码版本（完整 Git SHA 或 source-sha256:指纹）"><Input /></Form.Item>
          <Form.Item name="line_number" label={t('common.lineNumber', '行号')}><InputNumber min={0} style={{ width: '100%' }} /></Form.Item>
          <Form.Item name="severity" label={t('common.severity', '严重程度')}><Select options={[
            { value: 'critical', label: t('severity.critical', '严重') },
            { value: 'high', label: t('severity.high', '高危') },
            { value: 'medium', label: t('severity.medium', '中危') },
            { value: 'low', label: t('severity.low', '低危') },
          ]} /></Form.Item>
          <Form.Item name="expected" label="人工标注的预期结果" rules={[{ required: true, message: '请选择明确标签，不用修复建议代替标签' }]}><Select options={[
            { value: 'report', label: '真漏洞：应报告' }, { value: 'not_report', label: '已核实安全 / 误报：不应报告' }, { value: 'review', label: '尚未定性：不计入准确率和召回分母' },
          ]} /></Form.Item>
        </Form>
      </Modal>
    </div>
  )
}
