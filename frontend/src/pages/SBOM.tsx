import { useEffect, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { Alert, Button, Card, Descriptions, Drawer, Empty, Form, Input, Modal, Radio, Select, Space, Statistic, Table, Tabs, Tag, Typography, message } from 'antd'
import { AppstoreOutlined, DownloadOutlined, FilterOutlined, HistoryOutlined } from '@ant-design/icons'
import { useTranslation } from 'react-i18next'
import { canViewFindingDetail, useAuthStore } from '@/store/auth'
import api from '@/lib/api'
import PageHeader from '@/components/PageHeader'

type Params = Record<string, string>
type Page<T> = { items: T[]; total: number; snapshot?: Snapshot }
type Snapshot = { id: string; project_id: string; scan_id: string; branch: string; commit_sha: string; created_at: string; is_latest: boolean; total_components: number }
type Component = { id: string; repository: string; name: string; version: string; version_constraint?: string; ecosystem: string; purl: string; usage_status: string; scope: string; dependency_type: string; usage_evidence: string[]; manifest_path: string; license_spdx: string; license_raw: string; license_source?: string; license_risk: string; project_id: string; project_name: string; owner: string; department: string; branch: string; commit_sha: string }
type Group = { name: string; ecosystem: string; project_count: number; in_use_projects: number; version_count: number }
type License = { license_spdx: string; license_risk: string; component_count: number; project_count: number }
type Overview = { covered_projects: number; components: number; in_use_ratio: number; high: number; unknown: number }
type Policy = { allow: string[]; deny: string[] }
const risks = ['high', 'medium', 'low', 'unknown']
const usages = ['in_use', 'dev_only', 'declared_unused', 'transitive', 'unknown']
const colors: Record<string, string> = { high: 'red', medium: 'orange', low: 'green', in_use: 'blue', dev_only: 'purple' }

function useResource<T>(url: string | undefined, params: Params = {}) {
  const key = url ? url + '?' + new URLSearchParams(params).toString() : ''
  const [state, set] = useState<{ key: string; value?: T; error?: string }>({ key: '' })
  useEffect(() => {
    if (!key) return
    const abort = new AbortController()
    api.get<T, T>(key, { signal: abort.signal, silentError: true } as Parameters<typeof api.get>[1])
      .then(value => { if (!abort.signal.aborted) set({ key, value }) })
      .catch(e => { if (!abort.signal.aborted) set({ key, error: e.response?.data?.message || e.message }) })
    return () => abort.abort()
  }, [key])
  return { data: state.key === key ? state.value : undefined, error: state.key === key ? state.error : undefined, loading: !!key && state.key !== key }
}

function useText() {
  const { t } = useTranslation()
  return (key: string) => t('sbom.' + key)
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
  return <Button icon={<DownloadOutlined />} loading={busy} onClick={async () => {
    setBusy(true)
    try { await download({ ...params, format }, format === 'csv' ? 'sbom-components.csv' : 'sbom-' + (params.scan_id || params.project_id) + '.cdx.json') }
    catch { message.error(l('exportError')) }
    finally { setBusy(false) }
  }}>{format === 'csv' ? l('exportCsv') : 'CycloneDX 1.5 JSON'}</Button>
}

function ProjectPicker({ value, onChange }: { value?: string; onChange?: (v?: string) => void }) {
  const l = useText()
  const [search, setSearch] = useState('')
  const list = useResource<Page<{ id: string; name: string }>>('/projects', { search, page_size: '100' })
  const selected = useResource<{ name: string }>(value && !list.data?.items.some(i => i.id === value) ? '/projects/' + value : undefined)
  const options = (list.data?.items || []).map(p => ({ label: p.name, value: p.id }))
  if (value && selected.data && !options.some(o => o.value === value)) options.push({ value, label: selected.data.name })
  return <Select aria-label={l('project')} style={{ minWidth: 220 }} showSearch allowClear value={value} placeholder={l('selectProject')}
    onSearch={setSearch} onChange={onChange} filterOption={false} loading={list.loading} options={options} />
}

function Details({ filters, project, onSnapshot }: { filters: Params; project?: boolean; onSnapshot?: (s: Snapshot | undefined) => void }) {
  const l = useText()
  const [page, setPage] = useState(1)
  const result = useResource<Page<Component>>(project ? '/projects/' + filters.project_id + '/sbom' : '/sbom/components', { ...filters, view: 'details', page: String(page) })
  const snapshot = result.data?.snapshot
  useEffect(() => { onSnapshot?.(snapshot) }, [onSnapshot, snapshot])
  return <Space direction="vertical" size="middle" style={{ width: '100%' }}>
    {result.error && <Alert type="warning" showIcon message={result.error} />}
    {snapshot && <Typography.Text type="secondary">{l('snapshot')} · {new Date(snapshot.created_at).toLocaleString()} · {snapshot.branch} {snapshot.commit_sha?.slice(0, 12)} · {snapshot.total_components} {l('entries')}</Typography.Text>}
    <Table<Component> rowKey="id" size="small" loading={result.loading} dataSource={result.data?.items} scroll={{ x: 880 }}
      pagination={{ current: page, pageSize: 25, total: result.data?.total || 0, showSizeChanger: false, onChange: setPage }}
      expandable={{ expandedRowRender: row => <Descriptions bordered column={{ xs: 1, sm: 1, md: 2 }} size="small" items={[
        { key: 'manifest', label: l('manifest'), children: row.manifest_path },
        { key: 'purl', label: 'PURL', children: row.purl || '—' },
        { key: 'refs', label: l('evidence'), children: row.usage_evidence?.length ? row.usage_evidence.map(p => <div key={p}><code>{p}</code></div>) : l('noEvidence') },
        { key: 'scope', label: l('dependency'), children: [l('kind.' + row.dependency_type), l('scope.' + row.scope)].join(' · ') },
        { key: 'license', label: l('raw'), children: row.license_raw || l('noLicenseDeclaration') },
        ...(row.license_source ? [{ key: 'licenseSource', label: l('licenseSource'), children: row.license_source }] : []),
        { key: 'branch', label: l('revision'), children: [row.repository, row.branch, row.commit_sha].filter(Boolean).join(' · ') || '—' },
        { key: 'team', label: l('owner'), children: [row.owner, row.department].filter(Boolean).join(' · ') || '—' },
        { key: 'history', label: l('findings'), children: <Link to={'/findings?' + new URLSearchParams({ project_id: row.project_id, component: row.name, manifest: row.manifest_path })}>{l('viewFindings')}</Link> },
      ]} /> }}
      columns={[
        { title: l('name'), dataIndex: 'name' }, { title: l('version'), render: (_, r) => r.version || (r.version_constraint ? l('declared') + ' ' + r.version_constraint : l('unresolvedVersion')) },
        ...(!project ? [{ title: l('project'), render: (_: unknown, r: Component) => <Link to={'/sbom?project_id=' + r.project_id}>{r.project_name}</Link> }] : []),
        { title: l('usage'), render: (_, r) => <Tag color={colors[r.usage_status]}>{l('status.' + r.usage_status)}</Tag> },
        { title: l('license'), dataIndex: 'license_spdx' },
        { title: l('risk'), render: (_, r) => <Tag color={colors[r.license_risk]}>{l('riskLevel.' + r.license_risk)}</Tag> },
      ]} />
  </Space>
}

function PolicyEditor({ close }: { close: () => void }) {
  const l = useText()
  const result = useResource<Policy>('/sbom/policy')
  const [form] = Form.useForm()
  const [busy, setBusy] = useState(false)
  useEffect(() => { if (result.data) form.setFieldsValue(result.data) }, [form, result.data])
  return <Modal open title={l('policy')} onCancel={close} okButtonProps={{ disabled: !result.data }} confirmLoading={busy} onOk={async () => {
    setBusy(true)
    try { await api.put('/sbom/policy', form.getFieldsValue()); message.success(l('saved')); close() }
    catch { /* API interceptor displays validation errors. */ }
    finally { setBusy(false) }
  }}>
    <Typography.Paragraph>{l('policyHint')}</Typography.Paragraph>
    {result.error && <Alert type="error" message={result.error} />}
    <Form form={form} layout="vertical">{['allow', 'deny'].map(key => <Form.Item key={key} name={key} label={l(key)}>
      <Select mode="tags" tokenSeparators={[',', ' ']} placeholder="SPDX ID" />
    </Form.Item>)}</Form>
  </Modal>
}

function ScanHistory({ project, select, close }: { project: string; select: (id: string) => void; close: () => void }) {
  const l = useText()
  const [page, setPage] = useState(1)
  const result = useResource<Page<Snapshot>>('/projects/' + project + '/sbom', { view: 'snapshots', page: String(page) })
  return <Modal open width={720} title={l('history')} footer={null} onCancel={close}>
    {result.error && <Alert type="error" message={result.error} />}
    <Table rowKey="id" dataSource={result.data?.items} loading={result.loading} size="small"
      pagination={{ pageSize: 25, current: page, onChange: setPage, total: result.data?.total, showSizeChanger: false }}
      columns={[{ title: l('snapshot'), render: (_,r) => <Button type="link" onClick={() => select(r.scan_id)}>{new Date(r.created_at).toLocaleString()}</Button> },
        { title: l('revision'), render: (_,r) => r.branch + ' ' + r.commit_sha.slice(0,12) }, { title: l('entries'), dataIndex: 'total_components' }]} />
  </Modal>
}

function Inventory() {
  const l = useText()
  const role = useAuthStore(s => s.user?.role)
  const [url, setUrl] = useSearchParams()
  const encoded = url.toString()
  const tab = url.get('tab') || (url.has('project_id') ? 'project' : 'components')
  const [page, setPage] = useState(1)
  const [drawer, setDrawer] = useState<Group>()
  const [history, showHistory] = useState(false)
  const [advanced, setAdvanced] = useState(false)
  const [policy, showPolicy] = useState(false)
  const [snapshot, setSnapshot] = useState<Snapshot>()
  const [form] = Form.useForm()
  useEffect(() => {
    const params = new URLSearchParams(encoded)
    if (['exact','version_range','license_spdx','project_id','department','ecosystem','purl'].some(k => params.has(k))) setAdvanced(true)
  }, [encoded])
  const filters: Params = Object.fromEntries(url)
  delete filters.tab
  const view = filters.view || 'groups'
  const project = filters.project_id
  const overview = useResource<Overview>('/sbom/overview')
  const groups = useResource<Page<Group>>(tab === 'components' && view !== 'details' ? '/sbom/components' : undefined, { ...filters, page: String(page) })
  const licenses = useResource<Page<License>>(tab === 'licenses' ? '/sbom/licenses' : undefined, { ...filters, page: String(page) })
  useEffect(() => { form.resetFields(); form.setFieldsValue(Object.fromEntries(new URLSearchParams(encoded))); setPage(1); setDrawer(undefined) }, [encoded, form])
  function update(nextTab: string, values: Record<string, string | undefined>) {
    const next = new URLSearchParams({ tab: nextTab })
    for (const [key, v] of Object.entries(values)) if (v && key !== 'tab') next.set(key, v.trim())
    setSnapshot(undefined); setPage(1); setUrl(next)
  }
  const drawParams = drawer ? { ...filters, name: drawer.name, ecosystem: drawer.ecosystem, exact: 'true' } : undefined
  const stats = overview.data
  const options = (list: string[], prefix: string) => list.map(value => ({ value, label: l(prefix + '.' + value) }))
  const findByRisk = (risk: string) => update('components', { license_risk: risk })
  return <div className="space-y-5">
    <PageHeader title={l('title')} icon={<AppstoreOutlined />} />
    {overview.error && <Alert type="error" showIcon message={overview.error} />}
    <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(150px, 1fr))', gap: 12 }}>{[
      [l('coverage'), stats?.covered_projects], [l('unique'), stats?.components], [l('ratio'), stats ? (stats.in_use_ratio * 100).toFixed(1) + '%' : undefined],
      [l('highEntries'), stats?.high, 'high'], [l('unknownEntries'), stats?.unknown, 'unknown'],
    ].map(([label, value, risk]) => <Card key={label} size="small"><Statistic title={risk ? <Button type="link" size="small" style={{ padding: 0 }} onClick={() => findByRisk(String(risk))}>{label}</Button> : label} value={value ?? '—'} /></Card>)}</div>
    <Card className="page-card">
      <Tabs activeKey={tab} onChange={k => update(k, {})} items={['components','licenses','project'].map(key => ({ key, label: l('tab.' + key) }))} />
      {tab !== 'project' ? <>
        <Form layout="inline" form={form} style={{ gap: 8, marginBottom: 16 }} onFinish={v => update(tab, { ...filters, ...v })}>
          {tab === 'components' && <>
            <Form.Item label={l('name')} name="name"><Input allowClear style={{ width: 170 }} /></Form.Item>
            <Form.Item hidden={!advanced} label={l('match')} name="exact"><Select allowClear style={{ width: 100 }} placeholder={l('fuzzy')} options={[{ label: l('exact'), value: 'true' }]} /></Form.Item>
            <Form.Item label={l('version')} name="version"><Input allowClear style={{ width: 110 }} /></Form.Item>
            <Form.Item hidden={!advanced} label={l('range')} name="version_range"><Input allowClear placeholder=">=2.0.0, <2.15.0" style={{ width: 165 }} /></Form.Item>
            <Form.Item label={l('usage')} name="usage_status"><Select allowClear options={options(usages,'status')} style={{ width: 145 }} /></Form.Item>
          </>}
          <Form.Item label={l('risk')} name="license_risk"><Select allowClear style={{ width: 110 }} options={options(risks,'riskLevel')} /></Form.Item>
          <Form.Item hidden={!advanced} label="SPDX" name="license_spdx"><Input allowClear style={{ width: 150 }} /></Form.Item>
          <Form.Item hidden={!advanced} label={l('project')} name="project_id"><ProjectPicker /></Form.Item>
          <Form.Item hidden={!advanced} label={l('dept')} name="department"><Input allowClear style={{ width: 130 }} /></Form.Item>
          {tab === 'components' && <>
            <Form.Item hidden={!advanced} label={l('ecosystem')} name="ecosystem"><Input allowClear style={{ width: 110 }} /></Form.Item>
            <Form.Item hidden={!advanced} label="PURL" name="purl"><Input allowClear style={{ width: 190 }} /></Form.Item>
          </>}
          <Space wrap><Button type="link" onClick={() => setAdvanced(!advanced)} aria-expanded={advanced}>{l(advanced ? 'less' : 'more')}</Button><Button htmlType="submit" type="primary" icon={<FilterOutlined />}>{l('search')}</Button><Button onClick={() => { form.resetFields(); update(tab, {}) }}>{l('reset')}</Button></Space>
        </Form>
        <Space wrap style={{ marginBottom: 12 }}>
          {tab === 'components' && <Radio.Group value={view} onChange={e => update(tab, { ...filters, view: e.target.value })} options={[{ value: 'groups', label: l('groups') },{ value: 'details', label: l('details') }]} optionType="button" />}
          <ExportButton params={filters} />
          {tab === 'licenses' && role === 'super_admin' && <Button onClick={() => showPolicy(true)}>{l('policy')}</Button>}
        </Space>
        {(groups.error || licenses.error) && <Alert type="error" message={groups.error || licenses.error} />}
        {tab === 'licenses' ? <Table<License> rowKey={r => r.license_risk + r.license_spdx} scroll={{ x: 600 }} dataSource={licenses.data?.items} loading={licenses.loading}
          pagination={{ current: page, pageSize: 25, total: licenses.data?.total, showSizeChanger: false, onChange: setPage }}
          columns={[{ title: l('risk'), render: (_,r) => <Tag color={colors[r.license_risk]}>{l('riskLevel.' + r.license_risk)}</Tag> },
            { title: l('license'), render: (_,r) => <Button type="link" onClick={() => update('components',{ ...filters, license_risk: r.license_risk, license_spdx: r.license_spdx, view: 'details' })}>{r.license_spdx}</Button> },
            { title: l('unique'), dataIndex: 'component_count' },{ title: l('projects'), dataIndex: 'project_count' }]} />
          : view === 'details' ? <Details key={encoded} filters={filters} /> : <Table<Group> rowKey={r => r.ecosystem + '/' + r.name} scroll={{ x: 640 }} dataSource={groups.data?.items} loading={groups.loading}
            pagination={{ current: page, pageSize: 25, total: groups.data?.total, showSizeChanger: false, onChange: setPage }}
            columns={[{ title: l('name'), render: (_,r) => <Button type="link" onClick={() => setDrawer(r)}>{r.name}</Button> },{ title: l('ecosystem'), dataIndex:'ecosystem' },
              { title:l('versions'), dataIndex:'version_count' },{ title:l('projects'), dataIndex:'project_count' },{ title:l('inUseProjects'), dataIndex:'in_use_projects' }]} />}
      </> : <>
        <Space wrap style={{ marginBottom: 16 }}>
          <ProjectPicker value={project} onChange={id => update(tab, { project_id: id })} />
          {project && <Button icon={<HistoryOutlined />} onClick={() => showHistory(true)}>{l('history')}</Button>}
          {filters.scan_id && <Button onClick={() => update(tab,{ project_id: project })}>{l('latest')}</Button>}
          {project && snapshot?.project_id === project && snapshot && (!filters.scan_id || snapshot.scan_id === filters.scan_id) && <ExportButton format="cyclonedx" params={{ project_id: project, scan_id: snapshot.scan_id }} />}
        </Space>
        {project ? <Details key={encoded} project filters={filters} onSnapshot={setSnapshot} /> : <Empty description={l('selectProject')} />}
      </>}
    </Card>
    <Drawer open={!!drawer} title={drawer?.name} width="min(100vw, 1060px)" onClose={() => setDrawer(undefined)} extra={drawParams && <ExportButton params={drawParams} />}>
      {drawParams && <Details key={JSON.stringify(drawParams)} filters={drawParams} />}
    </Drawer>
    {policy && <PolicyEditor close={() => showPolicy(false)} />}
    {history && project && <ScanHistory project={project} close={() => showHistory(false)} select={id => { showHistory(false); update('project',{ project_id:project, scan_id:id }) }} />}
  </div>
}

export default function SBOM() {
  const role = useAuthStore(s => s.user?.role)
  const l = useText()
  return canViewFindingDetail(role) ? <Inventory /> : <Alert type="warning" message={l('forbidden')} />
}

