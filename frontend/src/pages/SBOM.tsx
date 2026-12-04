import { useEffect, useMemo, useRef, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import {
  Alert,
  Button,
  Card,
  Descriptions,
  Drawer,
  Empty,
  Form,
  Input,
  Modal,
  Radio,
  Select,
  Space,
  Statistic,
  Table,
  Tabs,
  Tag,
  Tooltip,
  Typography,
  message,
} from 'antd'
import {
  AppstoreOutlined,
  CheckCircleOutlined,
  DownloadOutlined,
  FilterOutlined,
  HistoryOutlined,
  SafetyCertificateOutlined,
  SyncOutlined,
  WarningOutlined,
} from '@ant-design/icons'
import { useTranslation } from 'react-i18next'
import { canViewFindingDetail, useAuthStore } from '@/store/auth'
import api, { SBOMVulnMonitorOverview, sbomMonitorAPI } from '@/lib/api'
import PageHeader from '@/components/PageHeader'
import { SeverityPill, StatusPill } from '@/components/Pills'

type Params = Record<string, string>
type Page<T> = { items: T[]; total: number; snapshot?: Snapshot }
type Snapshot = {
  id: string
  project_id: string
  scan_id: string
  branch: string
  commit_sha: string
  created_at: string
  is_latest: boolean
  total_components: number
}
type ComponentManifestItem = {
  manifest_path: string
  usage_status: string
  dependency_type: string
  scope: string
}
type ComponentVulnerability = {
  id: string
  advisory_id: string
  title: string
  severity: string
  cvss_score: number
  epss_score: number
  in_kev: boolean
  fixed_version?: string
  confidence_level: string
  sources_json?: string
  match_kind: string
  origin: string
  priority_tier: string
}
type Component = {
  id: string
  repository: string
  name: string
  version: string
  version_constraint?: string
  ecosystem: string
  purl: string
  usage_status: string
  scope: string
  dependency_type: string
  usage_evidence: string[]
  manifest_path: string
  manifest_count?: number
  manifests?: ComponentManifestItem[]
  license_spdx: string
  license_raw: string
  license_source?: string
  license_risk: string
  project_id: string
  project_name: string
  owner: string
  department: string
  branch: string
  commit_sha: string
  vuln_count?: number
  potential_vuln_count?: number
  highest_vuln_severity?: string
  has_kev?: boolean
  has_newly_disclosed?: boolean
  vulnerabilities?: ComponentVulnerability[]
}
type Group = {
  name: string
  ecosystem: string
  project_count: number
  in_use_projects: number
  version_count: number
  vuln_count?: number
  potential_vuln_count?: number
  highest_vuln_severity?: string
  has_kev?: boolean
  has_newly_disclosed?: boolean
}
type License = { license_spdx: string; license_risk: string; component_count: number; project_count: number }
type Overview = { covered_projects: number; components: number; in_use_ratio: number; high: number; unknown: number }
type Policy = { allow: string[]; deny: string[] }

const risks = ['high', 'medium', 'low', 'unknown']
const usages = ['in_use', 'dev_only', 'declared_unused', 'transitive', 'unknown']
const colors: Record<string, string> = { high: 'red', medium: 'orange', low: 'green', in_use: 'blue', dev_only: 'purple' }
const vulnSeverityColors: Record<string, string> = {
  critical: 'red',
  high: 'orange',
  medium: 'gold',
  low: 'blue',
  info: 'default',
}

function formatDateTime(value?: string) {
  if (!value) return '—'
  const d = new Date(value)
  if (Number.isNaN(d.getTime())) return '—'
  return d.toLocaleString()
}

function parseSourcesList(sourcesJson?: string): string[] {
  if (!sourcesJson) return []
  try {
    const parsed = JSON.parse(sourcesJson)
    if (Array.isArray(parsed)) return parsed.map((x) => String(x || '').trim()).filter(Boolean)
  } catch {
    return sourcesJson
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean)
  }
  return []
}

function useResource<T>(url: string | undefined, params: Params = {}, refreshKey = 0) {
  const qs = new URLSearchParams(params).toString()
  const requestUrl = url ? (qs ? `${url}?${qs}` : url) : ''
  const cacheKey = requestUrl ? `${requestUrl}#${refreshKey}` : ''
  const [state, set] = useState<{ key: string; url: string; value?: T; error?: string }>({ key: '', url: '' })
  useEffect(() => {
    if (!requestUrl || !cacheKey) return
    const abort = new AbortController()
    api
      .get<T, T>(requestUrl, { signal: abort.signal, silentError: true } as Parameters<typeof api.get>[1])
      .then((value) => {
        if (!abort.signal.aborted) set({ key: cacheKey, url: requestUrl, value })
      })
      .catch((e) => {
        if (!abort.signal.aborted) set({ key: cacheKey, url: requestUrl, error: e.response?.data?.message || e.message })
      })
    return () => abort.abort()
  }, [requestUrl, cacheKey])
  const sameUrl = !!requestUrl && state.url === requestUrl
  return {
    data: state.key === cacheKey ? state.value : sameUrl ? state.value : undefined,
    error: state.key === cacheKey ? state.error : sameUrl ? state.error : undefined,
    loading: !!cacheKey && state.key !== cacheKey && !sameUrl,
  }
}

function useText() {
  const { t } = useTranslation()
  return (key: string, opts?: Record<string, any>) => t('sbom.' + key, opts)
}

async function download(params: Params, filename: string) {
  const blob = await api.get<Blob, Blob>('/sbom/export', { params, responseType: 'blob' })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  a.click()
  window.setTimeout(() => URL.revokeObjectURL(url), 1000)
}

function ExportButton({ params, format = 'csv' }: { params: Params; format?: string }) {
  const l = useText()
  const [busy, setBusy] = useState(false)
  return (
    <Button
      icon={<DownloadOutlined />}
      loading={busy}
      onClick={async () => {
        setBusy(true)
        try {
          await download({ ...params, format }, format === 'csv' ? 'sbom-components.csv' : 'sbom-' + (params.scan_id || params.project_id) + '.cdx.json')
        } catch {
          message.error(l('exportError'))
        } finally {
          setBusy(false)
        }
      }}
    >
      {format === 'csv' ? l('exportCsv') : 'CycloneDX 1.5 JSON'}
    </Button>
  )
}

function ProjectPicker({ value, onChange }: { value?: string; onChange?: (v?: string) => void }) {
  const l = useText()
  const [search, setSearch] = useState('')
  const list = useResource<Page<{ id: string; name: string }>>('/projects', { search, page_size: '100' })
  const selected = useResource<{ name: string }>(value && !list.data?.items.some((i) => i.id === value) ? '/projects/' + value : undefined)
  const options = (list.data?.items || []).map((p) => ({ label: p.name, value: p.id }))
  if (value && selected.data && !options.some((o) => o.value === value)) options.push({ value, label: selected.data.name })
  return (
    <Select
      aria-label={l('project')}
      style={{ minWidth: 220 }}
      showSearch
      allowClear
      value={value}
      placeholder={l('selectProject')}
      onSearch={setSearch}
      onChange={onChange}
      filterOption={false}
      loading={list.loading}
      options={options}
    />
  )
}

function VulnSummaryBadges({
  vulnCount,
  potentialCount,
  highestSeverity,
  hasKev,
  hasNewlyDisclosed,
}: {
  vulnCount?: number
  potentialCount?: number
  highestSeverity?: string
  hasKev?: boolean
  hasNewlyDisclosed?: boolean
}) {
  const { t } = useTranslation()
  const sevKey = String(highestSeverity || 'medium').toLowerCase()
  const sevLabel = t(`findings.sev.${sevKey}`, highestSeverity || '中危')

  if ((vulnCount || 0) > 0) {
    return (
      <Space size={4} wrap>
        <Tag color={vulnSeverityColors[sevKey] || 'orange'} className="m-0 font-medium">
          {sevLabel} · {t('sbom.vulnItemCount', '{{count}} 项', { count: vulnCount })}
        </Tag>
        {hasKev && (
          <Tag color="red" className="m-0 font-semibold">
            KEV
          </Tag>
        )}
        {hasNewlyDisclosed && (
          <Tag color="volcano" className="m-0">
            {t('sbom.newDisclosedTag', '新披露')}
          </Tag>
        )}
      </Space>
    )
  }

  if ((potentialCount || 0) > 0) {
    return (
      <Tag color="gold" className="m-0">
        {t('sbom.potentialAffectedTag', '可能受影响 ({{count}})', { count: potentialCount })}
      </Tag>
    )
  }

  return <span className="text-slate-400">{t('sbom.noKnownVulns', '无已知漏洞')}</span>
}

function Details({
  filters,
  project,
  refreshKey = 0,
  onSnapshot,
  onGroupByChange,
}: {
  filters: Params
  project?: boolean
  refreshKey?: number
  onSnapshot?: (s: Snapshot | undefined) => void
  onGroupByChange?: (mode: 'component_version' | 'raw') => void
}) {
  const { t } = useTranslation()
  const l = useText()
  const [page, setPage] = useState(1)
  const [groupMode, setGroupMode] = useState<'component_version' | 'raw'>(
    filters.group_by === 'raw' ? 'raw' : 'component_version'
  )

  useEffect(() => {
    setGroupMode(filters.group_by === 'raw' ? 'raw' : 'component_version')
  }, [filters.group_by])

  const queryParams = useMemo(() => {
    const next: Params = { ...filters, view: 'details', page: String(page) }
    delete next.group_by
    if (groupMode === 'component_version') {
      next.group_by = 'component_version'
    }
    return next
  }, [filters, page, groupMode])

  const result = useResource<Page<Component>>(
    project ? '/projects/' + filters.project_id + '/sbom' : '/sbom/components',
    queryParams,
    refreshKey
  )
  const snapshot = result.data?.snapshot
  useEffect(() => {
    onSnapshot?.(snapshot)
  }, [onSnapshot, snapshot])

  const handleGroupModeSwitch = (nextMode: 'component_version' | 'raw') => {
    setGroupMode(nextMode)
    setPage(1)
    onGroupByChange?.(nextMode)
  }

  return (
    <Space direction="vertical" size="middle" style={{ width: '100%' }}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <Radio.Group
          size="small"
          optionType="button"
          buttonStyle="solid"
          value={groupMode}
          onChange={(e) => handleGroupModeSwitch(e.target.value)}
          options={[
            { value: 'component_version', label: t('sbom.groupBy.merged', '合并同版本（默认）') },
            { value: 'raw', label: t('sbom.groupBy.raw', '按清单拆分') },
          ]}
        />
        {snapshot && (
          <Typography.Text type="secondary">
            {l('snapshot')} · {new Date(snapshot.created_at).toLocaleString()} · {snapshot.branch} {snapshot.commit_sha?.slice(0, 12)} · {snapshot.total_components} {l('entries')}
          </Typography.Text>
        )}
      </div>

      {result.error && <Alert type="warning" showIcon message={result.error} />}

      <Table<Component>
        rowKey={(r) => r.id || `${r.project_id}:${r.ecosystem}:${r.name}:${r.version}:${r.manifest_path}`}
        size="small"
        loading={result.loading}
        dataSource={result.data?.items}
        scroll={{ x: 1080 }}
        pagination={{ current: page, pageSize: 25, total: result.data?.total || 0, showSizeChanger: false, onChange: setPage }}
        expandable={{
          expandedRowRender: (row) => (
            <div className="space-y-3 py-1">
              <Descriptions
                bordered
                column={{ xs: 1, sm: 1, md: 2 }}
                size="small"
                items={[
                  { key: 'manifest', label: l('manifest'), children: row.manifest_path || '—' },
                  { key: 'purl', label: 'PURL', children: row.purl || '—' },
                  {
                    key: 'refs',
                    label: l('evidence'),
                    children: row.usage_evidence?.length
                      ? row.usage_evidence.map((p) => (
                          <div key={p}>
                            <code>{p}</code>
                          </div>
                        ))
                      : l('noEvidence'),
                  },
                  {
                    key: 'scope',
                    label: l('dependency'),
                    children: [l('kind.' + (row.dependency_type || 'unknown')), l('scope.' + (row.scope || 'unknown'))].join(' · '),
                  },
                  { key: 'license', label: l('raw'), children: row.license_raw || l('noLicenseDeclaration') },
                  ...(row.license_source ? [{ key: 'licenseSource', label: l('licenseSource'), children: row.license_source }] : []),
                  { key: 'branch', label: l('revision'), children: [row.repository, row.branch, row.commit_sha].filter(Boolean).join(' · ') || '—' },
                  { key: 'team', label: l('owner'), children: [row.owner, row.department].filter(Boolean).join(' · ') || '—' },
                  {
                    key: 'history',
                    label: l('findings'),
                    children: (
                      <Link
                        to={
                          '/findings?' +
                          new URLSearchParams({
                            project_id: row.project_id,
                            component: row.name,
                            ...(row.manifest_path && (row.manifest_count || 0) <= 1 ? { manifest: row.manifest_path } : {}),
                          }).toString()
                        }
                      >
                        {l('viewFindings')}
                      </Link>
                    ),
                  },
                ]}
              />

              {row.manifests && row.manifests.length > 1 && (
                <div className="rounded-md border border-slate-200 bg-white">
                  <div className="border-b border-slate-100 bg-slate-50 px-3 py-1.5 text-xs font-semibold text-slate-700">
                    {t('sbom.manifestBreakdown', '清单分布明细')} ({t('sbom.manifestCount', '共 {{count}} 处', { count: row.manifests.length })})
                  </div>
                  <div className="divide-y divide-slate-100">
                    {row.manifests.map((m, idx) => (
                      <div key={`${m.manifest_path}-${idx}`} className="flex flex-wrap items-center justify-between gap-2 px-3 py-2 text-xs">
                        <div className="flex flex-wrap items-center gap-2">
                          <code className="text-slate-800">{m.manifest_path}</code>
                          <span className="text-slate-400">→</span>
                          <Tag color={colors[m.usage_status]} className="m-0">
                            {l('status.' + (m.usage_status || 'unknown'))}
                          </Tag>
                          <span className="text-slate-500">
                            {l('kind.' + (m.dependency_type || 'unknown'))} / {l('scope.' + (m.scope || 'unknown'))}
                          </span>
                        </div>
                        <Link
                          to={
                            '/findings?' +
                            new URLSearchParams({
                              project_id: row.project_id,
                              component: row.name,
                              manifest: m.manifest_path,
                            }).toString()
                          }
                        >
                          {t('sbom.viewManifestFindings', '查看对应漏洞')}
                        </Link>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {row.vulnerabilities && row.vulnerabilities.length > 0 && (
                <div className="rounded-md border border-slate-200 bg-white">
                  <div className="border-b border-slate-100 bg-slate-50 px-3 py-1.5 text-xs font-semibold text-slate-700">
                    {t('sbom.matchedAdvisories', '命中漏洞情报')} ({row.vulnerabilities.length})
                  </div>
                  <div className="divide-y divide-slate-100">
                    {row.vulnerabilities.map((v) => {
                      const sevKey = String(v.severity || 'medium').toLowerCase()
                      const sevLabel = t(`findings.sev.${sevKey}`, v.severity || '中危')
                      const sources = parseSourcesList(v.sources_json)
                      const isDualSource =
                        v.confidence_level === 'high' ||
                        v.confidence_level === 'dual' ||
                        v.confidence_level === 'dual_source' ||
                        sources.length >= 2
                      const isNewOrigin =
                        v.origin === 'newly_disclosed' ||
                        v.origin === 'monitor' ||
                        v.origin === 'daily_monitor' ||
                        v.origin === 'post_scan'
                      return (
                        <div key={v.id || v.advisory_id} className="flex flex-wrap items-center justify-between gap-2 px-3 py-2 text-xs">
                          <div className="flex min-w-0 flex-wrap items-center gap-1.5">
                            <code className="font-semibold text-slate-900">{v.advisory_id}</code>
                            <SeverityPill severity={sevKey} label={sevLabel} />
                            {v.cvss_score > 0 && <Tag className="m-0 tabular-nums">CVSS {Number(v.cvss_score).toFixed(1)}</Tag>}
                            {v.in_kev && (
                              <Tag color="red" className="m-0 font-semibold">
                                KEV
                              </Tag>
                            )}
                            {v.epss_score > 0 && (
                              <Tag color="purple" className="m-0 tabular-nums">
                                EPSS {(Number(v.epss_score) * 100).toFixed(1)}%
                              </Tag>
                            )}
                            <Tag color={isDualSource ? 'green' : 'default'} className="m-0">
                              {isDualSource ? t('sbom.advisory.dualSource', '双源高置信') : t('sbom.advisory.singleSource', '单源')}
                              {sources.length > 0 ? ` (${sources.join('+')})` : ''}
                            </Tag>
                            <Tag color={isNewOrigin ? 'volcano' : 'blue'} className="m-0">
                              {isNewOrigin ? t('sbom.advisory.originNew', '新披露') : t('sbom.advisory.originScan', '扫描检出')}
                            </Tag>
                            {v.match_kind === 'potential_unpinned' && (
                              <Tag color="gold" className="m-0">
                                {t('sbom.advisory.potentialUnpinned', '可能受影响（无锁文件）')}
                              </Tag>
                            )}
                            {v.title && (
                              <Tooltip title={v.title}>
                                <span className="max-w-[340px] truncate text-slate-600">{v.title}</span>
                              </Tooltip>
                            )}
                          </div>
                          <span className="shrink-0 font-medium text-slate-700">
                            {t('sbom.advisory.fixedVersion', '修复版本: {{version}}', {
                              version: v.fixed_version || t('sbom.advisory.noPatch', '暂无补丁'),
                            })}
                          </span>
                        </div>
                      )
                    })}
                  </div>
                </div>
              )}
            </div>
          ),
        }}
        columns={[
          { title: l('name'), dataIndex: 'name' },
          {
            title: l('version'),
            render: (_, r) => r.version || (r.version_constraint ? l('declared') + ' ' + r.version_constraint : l('unresolvedVersion')),
          },
          ...(!project
            ? [{ title: l('project'), render: (_: unknown, r: Component) => <Link to={'/sbom?project_id=' + r.project_id}>{r.project_name}</Link> }]
            : []),
          {
            title: l('manifest'),
            render: (_, r) => (
              <Space size={4} wrap>
                <code className="text-xs">{r.manifest_path || '—'}</code>
                {(r.manifest_count || 0) > 1 && (
                  <Tag className="m-0">{t('sbom.manifestCount', '共 {{count}} 处', { count: r.manifest_count })}</Tag>
                )}
              </Space>
            ),
          },
          { title: l('usage'), render: (_, r) => <Tag color={colors[r.usage_status]}>{l('status.' + r.usage_status)}</Tag> },
          {
            title: t('sbom.componentVulns', '组件漏洞'),
            render: (_, r) => (
              <VulnSummaryBadges
                vulnCount={r.vuln_count}
                potentialCount={r.potential_vuln_count}
                highestSeverity={r.highest_vuln_severity}
                hasKev={r.has_kev}
                hasNewlyDisclosed={r.has_newly_disclosed}
              />
            ),
          },
          { title: l('license'), dataIndex: 'license_spdx' },
          { title: l('risk'), render: (_, r) => <Tag color={colors[r.license_risk]}>{l('riskLevel.' + r.license_risk)}</Tag> },
        ]}
      />
    </Space>
  )
}

function PolicyEditor({ close }: { close: () => void }) {
  const l = useText()
  const result = useResource<Policy>('/sbom/policy')
  const [form] = Form.useForm()
  const [busy, setBusy] = useState(false)
  useEffect(() => {
    if (result.data) form.setFieldsValue(result.data)
  }, [form, result.data])
  return (
    <Modal
      open
      title={l('policy')}
      onCancel={close}
      okButtonProps={{ disabled: !result.data }}
      confirmLoading={busy}
      onOk={async () => {
        setBusy(true)
        try {
          await api.put('/sbom/policy', form.getFieldsValue())
          message.success(l('saved'))
          close()
        } catch {
          /* API interceptor displays validation errors. */
        } finally {
          setBusy(false)
        }
      }}
    >
      <Typography.Paragraph>{l('policyHint')}</Typography.Paragraph>
      {result.error && <Alert type="error" message={result.error} />}
      <Form form={form} layout="vertical">
        {['allow', 'deny'].map((key) => (
          <Form.Item key={key} name={key} label={l(key)}>
            <Select mode="tags" tokenSeparators={[',', ' ']} placeholder="SPDX ID" />
          </Form.Item>
        ))}
      </Form>
    </Modal>
  )
}

function ScanHistory({ project, select, close }: { project: string; select: (id: string) => void; close: () => void }) {
  const l = useText()
  const [page, setPage] = useState(1)
  const result = useResource<Page<Snapshot>>('/projects/' + project + '/sbom', { view: 'snapshots', page: String(page) })
  return (
    <Modal open width={720} title={l('history')} footer={null} onCancel={close}>
      {result.error && <Alert type="error" message={result.error} />}
      <Table
        rowKey="id"
        dataSource={result.data?.items}
        loading={result.loading}
        size="small"
        pagination={{ pageSize: 25, current: page, onChange: setPage, total: result.data?.total, showSizeChanger: false }}
        columns={[
          {
            title: l('snapshot'),
            render: (_, r) => (
              <Button type="link" onClick={() => select(r.scan_id)}>
                {new Date(r.created_at).toLocaleString()}
              </Button>
            ),
          },
          { title: l('revision'), render: (_, r) => r.branch + ' ' + r.commit_sha.slice(0, 12) },
          { title: l('entries'), dataIndex: 'total_components' },
        ]}
      />
    </Modal>
  )
}

function Inventory() {
  const { t } = useTranslation()
  const l = useText()
  const role = useAuthStore((s) => s.user?.role)
  const canRunVulnMonitor = role === 'super_admin' || role === 'security_officer'
  const [url, setUrl] = useSearchParams()
  const encoded = url.toString()
  const tab = url.get('tab') || (url.has('project_id') ? 'project' : 'components')
  const [page, setPage] = useState(1)
  const [drawer, setDrawer] = useState<Group>()
  const [history, showHistory] = useState(false)
  const [advanced, setAdvanced] = useState(false)
  const [policy, showPolicy] = useState(false)
  const [snapshot, setSnapshot] = useState<Snapshot>()
  const [refreshSeq, setRefreshSeq] = useState(0)
  const [monitorPollSeq, setMonitorPollSeq] = useState(0)
  const [rematching, setRematching] = useState(false)
  const prevMonitorRunningRef = useRef(false)
  const prevCompletedAtRef = useRef<string | undefined>(undefined)
  const [form] = Form.useForm()

  useEffect(() => {
    const params = new URLSearchParams(encoded)
    if (['exact', 'version_range', 'license_spdx', 'project_id', 'department', 'ecosystem', 'purl'].some((k) => params.has(k))) {
      setAdvanced(true)
    }
  }, [encoded])

  const filters: Params = Object.fromEntries(url)
  delete filters.tab
  const view = filters.view || 'groups'
  const project = filters.project_id

  const monitorParams: Params = project ? { project_id: project } : {}
  const monitorRes = useResource<SBOMVulnMonitorOverview>('/sbom/vuln-monitor/overview', monitorParams, refreshSeq + monitorPollSeq)
  const monitor = monitorRes.data
  const overview = useResource<Overview>('/sbom/overview', {}, refreshSeq)
  const groups = useResource<Page<Group>>(tab === 'components' && view !== 'details' ? '/sbom/components' : undefined, { ...filters, page: String(page) }, refreshSeq)
  const licenses = useResource<Page<License>>(tab === 'licenses' ? '/sbom/licenses' : undefined, { ...filters, page: String(page) }, refreshSeq)

  useEffect(() => {
    if (!monitor?.running) return
    const timer = window.setInterval(() => {
      setMonitorPollSeq((s) => s + 1)
    }, 2500)
    return () => window.clearInterval(timer)
  }, [monitor?.running])

  useEffect(() => {
    if (!monitor) return
    const wasRunning = prevMonitorRunningRef.current
    const prevCompleted = prevCompletedAtRef.current
    const currCompleted = monitor.last_run?.completed_at
    prevMonitorRunningRef.current = Boolean(monitor.running)
    prevCompletedAtRef.current = currCompleted

    if ((wasRunning && !monitor.running) || (prevCompleted !== undefined && currCompleted && currCompleted !== prevCompleted)) {
      setRefreshSeq((s) => s + 1)
    }
  }, [monitor])

  useEffect(() => {
    form.resetFields()
    form.setFieldsValue(Object.fromEntries(new URLSearchParams(encoded)))
    setPage(1)
    setDrawer(undefined)
  }, [encoded, form])

  function update(nextTab: string, values: Record<string, string | undefined>) {
    const next = new URLSearchParams({ tab: nextTab })
    for (const [key, v] of Object.entries(values)) {
      if (v && key !== 'tab') next.set(key, v.trim())
    }
    setSnapshot(undefined)
    setPage(1)
    setUrl(next)
  }

  const handleRunMonitor = async () => {
    setRematching(true)
    try {
      const res = await sbomMonitorAPI.run()
      if (res?.completed) {
        message.success(
          t('sbom.monitor.rematchSuccess', '组件漏洞重匹配完成：新增 {{added}} 项，新披露 {{newlyDisclosed}} 项，已消除 {{resolved}} 项', {
            added: res.run?.added_count ?? 0,
            newlyDisclosed: res.run?.newly_disclosed_count ?? 0,
            resolved: res.run?.resolved_count ?? 0,
          })
        )
        setRefreshSeq((s) => s + 1)
      } else if (res?.running) {
        message.info(t('sbom.monitor.runInBackground', '后台正在执行组件漏洞重匹配，稍后刷新查看最新结果'))
        setRefreshSeq((s) => s + 1)
      } else {
        setRefreshSeq((s) => s + 1)
      }
    } finally {
      setRematching(false)
    }
  }

  const vulnFilterOptions = useMemo(
    () => [
      { value: '', label: t('sbom.vulnFilter.all', '全部组件') },
      { value: 'affected', label: t('sbom.vulnFilter.affected', '存在确认漏洞') },
      { value: 'production', label: t('sbom.vulnFilter.production', '生产环境受影响') },
      { value: 'kev', label: t('sbom.vulnFilter.kev', 'KEV 在野利用') },
      { value: 'newly_disclosed', label: t('sbom.vulnFilter.newly_disclosed', '新披露漏洞') },
      { value: 'potential', label: t('sbom.vulnFilter.potential', '未锁定可能受影响') },
    ],
    [t]
  )

  const feedTooltipContent = useMemo(() => {
    if (!monitor?.feeds?.length) return null
    return (
      <div className="space-y-1 text-xs">
        {monitor.feeds.map((f) => (
          <div key={f.feed_name} className="flex items-center justify-between gap-3">
            <span>{f.display_name || f.feed_name}</span>
            <span className={f.stale ? 'text-amber-300' : 'text-emerald-300'}>
              {f.last_success_at ? formatDateTime(f.last_success_at) : '—'}
              {f.stale ? ' (stale)' : ''}
            </span>
          </div>
        ))}
      </div>
    )
  }, [monitor?.feeds])

  const monitorPills = useMemo(() => {
    const activeStats = monitor?.active_stats
    return [
      {
        key: 'confirmed',
        label: t('sbom.monitor.pillConfirmed', '确认受影响组件'),
        count: activeStats?.confirmed_total ?? 0,
        tone: 'border-rose-200 bg-rose-50/70 text-rose-700 hover:border-rose-400',
        active: tab === 'components' && view === 'details' && filters.vuln_filter === 'affected' && !filters.usage_status,
        onClick: () => update('components', { view: 'details', vuln_filter: 'affected' }),
      },
      {
        key: 'production',
        label: t('sbom.monitor.pillProduction', '生产环境受影响'),
        count: activeStats?.production_affected ?? 0,
        tone: 'border-orange-200 bg-orange-50/70 text-orange-700 hover:border-orange-400',
        active: tab === 'components' && view === 'details' && filters.vuln_filter === 'production',
        onClick: () => update('components', { view: 'details', vuln_filter: 'production' }),
      },
      {
        key: 'kev',
        label: t('sbom.monitor.pillKev', 'KEV 在野利用'),
        count: activeStats?.kev_total ?? 0,
        tone: 'border-red-300 bg-red-50 text-red-700 hover:border-red-500',
        active: tab === 'components' && view === 'details' && filters.vuln_filter === 'kev',
        onClick: () => update('components', { view: 'details', vuln_filter: 'kev' }),
      },
      {
        key: 'newly_disclosed',
        label: t('sbom.monitor.pillNewlyDisclosed', '新披露漏洞'),
        count: activeStats?.newly_disclosed ?? 0,
        tone: 'border-amber-200 bg-amber-50/70 text-amber-800 hover:border-amber-400',
        active: tab === 'components' && view === 'details' && filters.vuln_filter === 'newly_disclosed',
        onClick: () => update('components', { view: 'details', vuln_filter: 'newly_disclosed' }),
      },
      {
        key: 'potential',
        label: t('sbom.monitor.pillPotential', '未锁定可能受影响'),
        count: activeStats?.potential_unpinned ?? 0,
        tone: 'border-slate-200 bg-slate-50 text-slate-700 hover:border-blue-300',
        active: tab === 'components' && view === 'details' && filters.vuln_filter === 'potential',
        onClick: () => update('components', { view: 'details', vuln_filter: 'potential' }),
      },
    ]
  }, [monitor?.active_stats, tab, view, filters.vuln_filter, filters.usage_status, t])

  const hasGroupVulnCol = useMemo(
    () => Boolean(groups.data?.items?.some((g) => g.vuln_count !== undefined || g.potential_vuln_count !== undefined)),
    [groups.data?.items]
  )

  const drawParams = drawer ? { ...filters, name: drawer.name, ecosystem: drawer.ecosystem, exact: 'true' } : undefined
  const stats = overview.data
  const options = (list: string[], prefix: string) => list.map((value) => ({ value, label: l(prefix + '.' + value) }))
  const findByRisk = (risk: string) => update('components', { license_risk: risk })

  return (
    <div className="space-y-4">
      <PageHeader title={l('title')} icon={<AppstoreOutlined />} />

      {/* Daily Continuous Vulnerability Monitor Panel */}
      <Card size="small" className="page-card">
        <div className="flex flex-col gap-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2">
              <span className="inline-flex items-center gap-1.5 text-sm font-semibold text-slate-900">
                <SafetyCertificateOutlined className="text-blue-600" />
                {t('sbom.monitor.title', '每日组件漏洞巡检')}
              </span>
              {(monitor?.running || rematching) && (
                <StatusPill status="running" label={t('sbom.monitor.runningTag', '巡检执行中')} pulse />
              )}
              <Tooltip title={feedTooltipContent}>
                <Tag
                  icon={monitor?.any_feed_stale ? <WarningOutlined /> : <CheckCircleOutlined />}
                  color={monitor?.any_feed_stale ? 'warning' : 'processing'}
                  className="m-0 cursor-default"
                >
                  {t('sbom.monitor.feedsLabel', 'OSV + Trivy DB + KEV + EPSS')}
                </Tag>
              </Tooltip>
              {monitor?.any_feed_stale && (
                <Tag color="warning" icon={<WarningOutlined />} className="m-0">
                  {t('sbom.monitor.feedStaleWarning', '部分漏洞情报源超过 48 小时未更新')}
                </Tag>
              )}
              <span className="text-xs text-slate-500">
                {monitor?.last_run?.completed_at
                  ? t('sbom.monitor.lastRunAt', '最近巡检：{{time}}', { time: formatDateTime(monitor.last_run.completed_at) })
                  : t('sbom.monitor.neverRun', '尚未执行巡检')}
              </span>
            </div>

            {canRunVulnMonitor && (
              <Button
                size="small"
                type="primary"
                ghost
                icon={<SyncOutlined spin={rematching} />}
                loading={rematching}
                onClick={() => void handleRunMonitor()}
              >
                {t('sbom.monitor.rematchBtn', '立即重匹配')}
              </Button>
            )}
          </div>

          <div className="grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-5">
            {monitorPills.map((pill) => (
              <button
                key={pill.key}
                type="button"
                onClick={pill.onClick}
                className={`flex items-center justify-between rounded-lg border px-3 py-2 text-left text-xs transition ${pill.tone} ${
                  pill.active ? 'ring-2 ring-blue-500/40 font-semibold shadow-sm' : ''
                }`}
              >
                <span className="truncate">{pill.label}</span>
                <b className="ml-2 text-sm tabular-nums">{pill.count}</b>
              </button>
            ))}
          </div>

          {monitor?.stale_snapshots && monitor.stale_snapshots.length > 0 && (
            <Alert
              type="info"
              showIcon
              message={(
                <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs">
                  <span>
                    {t(
                      'sbom.monitor.staleSnapshotsAlert',
                      '{{count}} 个项目的组件快照已超过 30 天未更新，清单可能过期，建议触发重新扫描',
                      { count: monitor.stale_snapshots.length }
                    )}
                    ：
                  </span>
                  {monitor.stale_snapshots.slice(0, 8).map((s) => (
                    <Link key={s.project_id} to={`/sbom?tab=project&project_id=${s.project_id}`} className="font-medium">
                      {s.project_name} ({t('sbom.monitor.daysAgo', '{{days}} 天', { days: s.age_days })})
                    </Link>
                  ))}
                  {monitor.stale_snapshots.length > 8 && (
                    <span className="text-slate-500">+{monitor.stale_snapshots.length - 8}</span>
                  )}
                </div>
              )}
            />
          )}
        </div>
      </Card>

      {overview.error && <Alert type="error" showIcon message={overview.error} />}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(150px, 1fr))', gap: 12 }}>
        {[
          [l('coverage'), stats?.covered_projects],
          [l('unique'), stats?.components],
          [l('ratio'), stats ? (stats.in_use_ratio * 100).toFixed(1) + '%' : undefined],
          [l('highEntries'), stats?.high, 'high'],
          [l('unknownEntries'), stats?.unknown, 'unknown'],
        ].map(([label, value, risk]) => (
          <Card key={String(label)} size="small">
            <Statistic
              title={
                risk ? (
                  <Button type="link" size="small" style={{ padding: 0 }} onClick={() => findByRisk(String(risk))}>
                    {label}
                  </Button>
                ) : (
                  label
                )
              }
              value={value ?? '—'}
            />
          </Card>
        ))}
      </div>

      <Card className="page-card">
        <Tabs activeKey={tab} onChange={(k) => update(k, {})} items={['components', 'licenses', 'project'].map((key) => ({ key, label: l('tab.' + key) }))} />
        {tab !== 'project' ? (
          <>
            <Form
              layout="inline"
              form={form}
              style={{ gap: 8, marginBottom: 16 }}
              onFinish={(v) => update(tab, { ...filters, ...v, vuln_filter: v.vuln_filter || undefined })}
            >
              {tab === 'components' && (
                <>
                  <Form.Item label={l('name')} name="name">
                    <Input allowClear style={{ width: 165 }} />
                  </Form.Item>
                  <Form.Item hidden={!advanced} label={l('match')} name="exact">
                    <Select allowClear style={{ width: 100 }} placeholder={l('fuzzy')} options={[{ label: l('exact'), value: 'true' }]} />
                  </Form.Item>
                  <Form.Item label={l('version')} name="version">
                    <Input allowClear style={{ width: 105 }} />
                  </Form.Item>
                  <Form.Item hidden={!advanced} label={l('range')} name="version_range">
                    <Input allowClear placeholder=">=2.0.0, <2.15.0" style={{ width: 165 }} />
                  </Form.Item>
                  <Form.Item label={l('usage')} name="usage_status">
                    <Select allowClear options={options(usages, 'status')} style={{ width: 140 }} />
                  </Form.Item>
                  <Form.Item label={t('sbom.vulnFilter.label', '漏洞状态')} name="vuln_filter">
                    <Select
                      allowClear
                      placeholder={t('sbom.vulnFilter.all', '全部组件')}
                      style={{ width: 160 }}
                      options={vulnFilterOptions}
                    />
                  </Form.Item>
                </>
              )}
              <Form.Item label={l('risk')} name="license_risk">
                <Select allowClear style={{ width: 110 }} options={options(risks, 'riskLevel')} />
              </Form.Item>
              <Form.Item hidden={!advanced} label="SPDX" name="license_spdx">
                <Input allowClear style={{ width: 150 }} />
              </Form.Item>
              <Form.Item hidden={!advanced} label={l('project')} name="project_id">
                <ProjectPicker />
              </Form.Item>
              <Form.Item hidden={!advanced} label={l('dept')} name="department">
                <Input allowClear style={{ width: 130 }} />
              </Form.Item>
              {tab === 'components' && (
                <>
                  <Form.Item hidden={!advanced} label={l('ecosystem')} name="ecosystem">
                    <Input allowClear style={{ width: 110 }} />
                  </Form.Item>
                  <Form.Item hidden={!advanced} label="PURL" name="purl">
                    <Input allowClear style={{ width: 190 }} />
                  </Form.Item>
                </>
              )}
              <Space wrap>
                <Button type="link" onClick={() => setAdvanced(!advanced)} aria-expanded={advanced}>
                  {l(advanced ? 'less' : 'more')}
                </Button>
                <Button htmlType="submit" type="primary" icon={<FilterOutlined />}>
                  {l('search')}
                </Button>
                <Button
                  onClick={() => {
                    form.resetFields()
                    update(tab, {})
                  }}
                >
                  {l('reset')}
                </Button>
              </Space>
            </Form>
            <Space wrap style={{ marginBottom: 12 }}>
              {tab === 'components' && (
                <Radio.Group
                  value={view}
                  onChange={(e) => update(tab, { ...filters, view: e.target.value })}
                  options={[
                    { value: 'groups', label: l('groups') },
                    { value: 'details', label: l('details') },
                  ]}
                  optionType="button"
                />
              )}
              <ExportButton params={filters} />
              {tab === 'licenses' && role === 'super_admin' && <Button onClick={() => showPolicy(true)}>{l('policy')}</Button>}
            </Space>
            {(groups.error || licenses.error) && <Alert type="error" message={groups.error || licenses.error} />}
            {tab === 'licenses' ? (
              <Table<License>
                rowKey={(r) => r.license_risk + r.license_spdx}
                scroll={{ x: 600 }}
                dataSource={licenses.data?.items}
                loading={licenses.loading}
                pagination={{ current: page, pageSize: 25, total: licenses.data?.total, showSizeChanger: false, onChange: setPage }}
                columns={[
                  { title: l('risk'), render: (_, r) => <Tag color={colors[r.license_risk]}>{l('riskLevel.' + r.license_risk)}</Tag> },
                  {
                    title: l('license'),
                    render: (_, r) => (
                      <Button type="link" onClick={() => update('components', { ...filters, license_risk: r.license_risk, license_spdx: r.license_spdx, view: 'details' })}>
                        {r.license_spdx}
                      </Button>
                    ),
                  },
                  { title: l('unique'), dataIndex: 'component_count' },
                  { title: l('projects'), dataIndex: 'project_count' },
                ]}
              />
            ) : view === 'details' ? (
              <Details
                key={encoded}
                filters={filters}
                refreshKey={refreshSeq}
                onGroupByChange={(mode) => update('components', { ...filters, view: 'details', group_by: mode === 'raw' ? 'raw' : undefined })}
              />
            ) : (
              <Table<Group>
                rowKey={(r) => r.ecosystem + '/' + r.name}
                scroll={{ x: 720 }}
                dataSource={groups.data?.items}
                loading={groups.loading}
                pagination={{ current: page, pageSize: 25, total: groups.data?.total, showSizeChanger: false, onChange: setPage }}
                columns={[
                  { title: l('name'), render: (_, r) => <Button type="link" onClick={() => setDrawer(r)}>{r.name}</Button> },
                  { title: l('ecosystem'), dataIndex: 'ecosystem' },
                  { title: l('versions'), dataIndex: 'version_count' },
                  { title: l('projects'), dataIndex: 'project_count' },
                  { title: l('inUseProjects'), dataIndex: 'in_use_projects' },
                  ...(hasGroupVulnCol
                    ? [
                        {
                          title: t('sbom.vulnRecords', '漏洞记录'),
                          render: (_: unknown, r: Group) => (
                            <VulnSummaryBadges
                              vulnCount={r.vuln_count}
                              potentialCount={r.potential_vuln_count}
                              highestSeverity={r.highest_vuln_severity}
                              hasKev={r.has_kev}
                              hasNewlyDisclosed={r.has_newly_disclosed}
                            />
                          ),
                        },
                      ]
                    : []),
                ]}
              />
            )}
          </>
        ) : (
          <>
            <Space wrap style={{ marginBottom: 16 }}>
              <ProjectPicker value={project} onChange={(id) => update(tab, { project_id: id, vuln_filter: filters.vuln_filter || undefined })} />
              <Select
                allowClear
                placeholder={t('sbom.vulnFilter.all', '全部组件')}
                style={{ width: 175 }}
                value={filters.vuln_filter || undefined}
                onChange={(v) => update(tab, { ...filters, project_id: project, vuln_filter: v || undefined })}
                options={vulnFilterOptions}
              />
              {project && (
                <Button icon={<HistoryOutlined />} onClick={() => showHistory(true)}>
                  {l('history')}
                </Button>
              )}
              {filters.scan_id && <Button onClick={() => update(tab, { project_id: project, vuln_filter: filters.vuln_filter || undefined })}>{l('latest')}</Button>}
              {project && snapshot?.project_id === project && snapshot && (!filters.scan_id || snapshot.scan_id === filters.scan_id) && (
                <ExportButton format="cyclonedx" params={{ project_id: project, scan_id: snapshot.scan_id }} />
              )}
            </Space>
            {project ? (
              <Details
                key={encoded}
                project
                filters={filters}
                refreshKey={refreshSeq}
                onSnapshot={setSnapshot}
                onGroupByChange={(mode) => update('project', { ...filters, project_id: project, group_by: mode === 'raw' ? 'raw' : undefined })}
              />
            ) : (
              <Empty description={l('selectProject')} />
            )}
          </>
        )}
      </Card>
      <Drawer open={!!drawer} title={drawer?.name} width="min(100vw, 1120px)" onClose={() => setDrawer(undefined)} extra={drawParams && <ExportButton params={drawParams} />}>
        {drawParams && <Details key={JSON.stringify(drawParams)} filters={drawParams} refreshKey={refreshSeq} />}
      </Drawer>
      {policy && <PolicyEditor close={() => showPolicy(false)} />}
      {history && project && (
        <ScanHistory
          project={project}
          close={() => showHistory(false)}
          select={(id) => {
            showHistory(false)
            update('project', { project_id: project, scan_id: id })
          }}
        />
      )}
    </div>
  )
}

export default function SBOM() {
  const role = useAuthStore((s) => s.user?.role)
  const l = useText()
  return canViewFindingDetail(role) ? <Inventory /> : <Alert type="warning" message={l('forbidden')} />
}
