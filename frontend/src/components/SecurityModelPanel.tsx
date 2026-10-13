import { useEffect, useState } from 'react'
import { Alert, Button, Card, Form, Input, Modal, Popconfirm, Select, Space, Table, Tag, message } from 'antd'
import { CheckOutlined, CloseOutlined, DeleteOutlined, PlusOutlined, ReloadOutlined } from '@ant-design/icons'
import { projectAPI } from '@/lib/api'

const KIND_LABELS: Record<string, string> = {
  sanitizer: '净化函数', defense: '全局防护', path_rule: '路径规则', source: '外部输入源', sink: '危险操作', auto_escape: '模板自动转义',
}
const STATUS_META: Record<string, { color: string; text: string }> = {
  pending: { color: 'gold', text: '待审批' }, approved: { color: 'green', text: '已生效' }, rejected: { color: 'default', text: '已拒绝' },
}
const ENTRY_EXAMPLES: Record<string, string> = {
  sanitizer: '{"id":"company-clean","categories":["sql_injection"],"pattern":"\\\\bSqlGuard\\\\.clean\\\\s*\\\\("}',
  defense: '{"id":"tenant-filter","categories":["object_authorization"],"scope":"global","effect":"租户过滤器","pattern":"\\\\bTenantFilter\\\\b"}',
  path_rule: '{"id":"demo","kind":"not_production","paths":["demo/**"],"reason":"演示模块不发布"}',
  source: '{"id":"rpc-input","languages":["java"],"kind":"rpc_parameter","pattern":"@DubboService"}',
  sink: '{"id":"raw-dao","languages":["java"],"category":"sql_injection","pattern":"\\\\bRawDao\\\\.run\\\\s*\\\\("}',
  auto_escape: '{"id":"custom-tpl","engine":"Custom","files":["*.tpl"],"safe":"\\\\{\\\\{[^}]*\\\\}\\\\}","unsafe":"\\\\{\\\\{\\\\{"}',
}

function entrySummary(raw: string) {
  try {
    const entry = JSON.parse(raw || '{}')
    const parts = [entry.id, entry.category || (entry.categories || []).join(','), entry.pattern, (entry.paths || []).join(', '), entry.kind].filter(Boolean)
    return parts.join(' · ')
  } catch {
    return raw
  }
}

// Project security-model entries: analyst-learned and manual defenses that
// apply to later scans only after approval.
export default function SecurityModelPanel({ projectId }: { projectId: string }) {
  const [items, setItems] = useState<any[]>([])
  const [status, setStatus] = useState<string>('pending')
  const [loading, setLoading] = useState(false)
  const [createOpen, setCreateOpen] = useState(false)
  const [form] = Form.useForm()
  const kind = Form.useWatch('kind', form)

  const load = async () => {
    setLoading(true)
    try {
      const res: any = await projectAPI.listSecurityModels(projectId, status ? { status } : undefined)
      setItems(res?.items || [])
    } finally {
      setLoading(false)
    }
  }
  useEffect(() => { load() }, [projectId, status])

  const review = async (id: string, decision: 'approve' | 'reject') => {
    await projectAPI.reviewSecurityModel(projectId, id, decision)
    message.success(decision === 'approve' ? '已生效：下次扫描起应用，并已作废该项目的自动判定缓存' : '已拒绝')
    load()
  }
  const remove = async (id: string) => {
    await projectAPI.deleteSecurityModel(projectId, id)
    message.success('已删除')
    load()
  }
  const create = async () => {
    const values = await form.validateFields()
    let entry: any
    try {
      entry = JSON.parse(values.entry)
    } catch {
      message.error('条目必须是合法 JSON')
      return
    }
    await projectAPI.createSecurityModel(projectId, { kind: values.kind, entry, reason: values.reason || '' })
    message.success('已创建，待审批后生效')
    setCreateOpen(false)
    form.resetFields()
    setStatus('pending')
    load()
  }

  return (
    <Card className="page-card" extra={<Space>
      <Select style={{ width: 140 }} value={status} onChange={setStatus} options={[{ value: 'pending', label: '待审批' }, { value: 'approved', label: '已生效' }, { value: 'rejected', label: '已拒绝' }, { value: '', label: '全部' }]} />
      <Button icon={<ReloadOutlined />} onClick={load}>刷新</Button>
      <Button type="primary" icon={<PlusOutlined />} onClick={() => setCreateOpen(true)}>手工添加</Button>
    </Space>}>
      <Alert className="mb-4" type="info" showIcon message="项目防御学习"
        description="分析员标记误报时选择的可复用原因（有效净化函数、全局过滤器、非生产路径、不可达组件）会在这里生成待审批条目。审批通过后，链路检查器、防御画像和路径规则在后续扫描中对同类代码统一生效；仓库内 .aicr/security-models.yaml 也可定义同样的条目。" />
      <Table rowKey="id" loading={loading} dataSource={items} pagination={{ pageSize: 10 }} scroll={{ x: 800 }} columns={[
        { title: '类型', dataIndex: 'kind', width: 110, render: (v: string) => KIND_LABELS[v] || v },
        { title: '条目', dataIndex: 'entry_json', render: (v: string) => <code className="break-all text-xs">{entrySummary(v)}</code> },
        { title: '来源', dataIndex: 'origin', width: 110, render: (v: string) => (v === 'triage_feedback' ? '误报反馈' : '手工') },
        { title: '原因', dataIndex: 'reason', ellipsis: true },
        { title: '状态', dataIndex: 'status', width: 90, render: (v: string) => <Tag color={STATUS_META[v]?.color}>{STATUS_META[v]?.text || v}</Tag> },
        { title: '操作', width: 170, render: (_: any, row: any) => <Space>
          {row.status !== 'approved' && <Button size="small" icon={<CheckOutlined />} onClick={() => review(row.id, 'approve')}>生效</Button>}
          {row.status === 'pending' && <Button size="small" icon={<CloseOutlined />} onClick={() => review(row.id, 'reject')}>拒绝</Button>}
          <Popconfirm title="删除该条目？" onConfirm={() => remove(row.id)}><Button size="small" danger icon={<DeleteOutlined />} /></Popconfirm>
        </Space> },
      ]} />
      <Modal title="手工添加安全模型条目" open={createOpen} onOk={create} onCancel={() => setCreateOpen(false)} width={680}>
        <Form form={form} layout="vertical" initialValues={{ kind: 'sanitizer' }}>
          <Form.Item name="kind" label="类型" rules={[{ required: true }]}>
            <Select options={Object.entries(KIND_LABELS).map(([value, label]) => ({ value, label }))} onChange={(value) => form.setFieldValue('entry', ENTRY_EXAMPLES[value])} />
          </Form.Item>
          <Form.Item name="entry" label="条目（JSON，pattern 为 RE2 正则）" initialValue={ENTRY_EXAMPLES.sanitizer} rules={[{ required: true }]} extra={kind ? `示例：${ENTRY_EXAMPLES[kind]}` : undefined}>
            <Input.TextArea rows={5} className="font-mono" />
          </Form.Item>
          <Form.Item name="reason" label="说明">
            <Input />
          </Form.Item>
        </Form>
      </Modal>
    </Card>
  )
}
