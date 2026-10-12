import { useEffect, useState } from 'react'
import { Alert, Button, Card, Form, Input, Space, message } from 'antd'
import { DeleteOutlined, PlusOutlined } from '@ant-design/icons'
import { systemAPI } from '@/lib/api'

type Row = { host: string; cidrs?: string }

export default function GitAccessSettings() {
  const [form] = Form.useForm<{ entries: Row[] }>()
  const [loading, setLoading] = useState(true)
  const [ready, setReady] = useState(false)
  const [saving, setSaving] = useState(false)
  const load = async () => {
    setLoading(true)
    setReady(false)
    try {
      const data: any = await systemAPI.getRepositoryAccess()
      form.setFieldsValue({ entries: data.entries.map((entry: any) => ({ host: entry.host, cidrs: (entry.cidrs || []).join(', ') })) })
      setReady(true)
    } catch { /* Shared interceptor reports errors; do not enable save on load failure. */ }
    finally { setLoading(false) }
  }
  useEffect(() => { void load() }, [])
  const save = async (values: { entries: Row[] }) => {
    setSaving(true)
    try {
      await systemAPI.updateRepositoryAccess({ entries: (values.entries || []).map(row => ({
        host: row.host.trim(),
        cidrs: (row.cidrs || '').split(/[\s,]+/).filter(Boolean),
      })) })
      message.success('Git 白名单已保存，后续仓库访问立即生效，无须重启')
      await load()
    } catch { /* Shared interceptor reports errors. */ }
    finally { setSaving(false) }
  }
  return <Card title="Git 访问白名单" loading={loading}>
    <Alert type="info" showIcon className="mb-4" message="仅超级管理员可查看和修改" description="内网仓库和使用非标准端口的仓库需添加到白名单。同一域名、端口下的所有仓库共用一条配置，不必填写仓库路径。" />
    <Alert type="warning" showIcon className="mb-4" message="只添加由可信管理方控制的 Git 域名" description="CIDR 留空时自动使用域名解析结果，无须维护 IP，但意味着信任该域名的 DNS 管理方。填写 CIDR 可进一步限制目标地址。本机、云元数据等特殊地址始终禁止。保存空列表会清空放行规则；已建立的连接不会被强制断开。" />
    <Form form={form} layout="vertical" onFinish={save} disabled={!ready || saving} initialValues={{ entries: [] }}>
      <Form.List name="entries">{(fields, { add, remove }) => <>
        {fields.map(field => <Space key={field.key} align="start" wrap className="mb-2">
          <Form.Item name={[field.name, 'host']} label="Git 域名及端口" rules={[
            { required: true, message: '请填写域名:端口' },
            { pattern: /^[a-zA-Z0-9][a-zA-Z0-9.-]*:[0-9]+$/, message: '格式如 dev.redxun.cn:18080，不填协议、路径或通配符' },
          ]}>
            <Input style={{ width: 310 }} placeholder="dev.redxun.cn:18080" />
          </Form.Item>
          <Form.Item name={[field.name, 'cidrs']} label="IP/CIDR 限制（可选，留空无需维护 IP）">
            <Input style={{ width: 360 }} placeholder="可选：10.20.30.40/32，多个用逗号分隔" />
          </Form.Item>
          <Button style={{ marginTop: 30 }} danger icon={<DeleteOutlined />} onClick={() => remove(field.name)}>删除</Button>
        </Space>)}
        <Form.Item><Button icon={<PlusOutlined />} onClick={() => add({ host: '', cidrs: '' })}>添加 Git 服务</Button></Form.Item>
      </>}</Form.List>
      <Space><Button type="primary" htmlType="submit" loading={saving} disabled={!ready}>保存白名单</Button><Button onClick={() => void load()} disabled={saving}>重新加载</Button></Space>
    </Form>
    {!ready && !loading && <Alert className="mt-4" type="error" message="配置加载失败，已禁止保存。请重新加载或检查数据库连接。" />}
  </Card>
}
