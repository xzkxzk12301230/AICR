import { useEffect, useState } from 'react'
import { Button, Card, Form, Input, Modal, Popconfirm, Select, Space, Switch, Table, Tag, message } from 'antd'
import { DeleteOutlined, EditOutlined, ExperimentOutlined, FileTextOutlined, PlusOutlined, ReloadOutlined, StarOutlined } from '@ant-design/icons'
import PageHeader from '@/components/PageHeader'
import { PageStats } from '@/components/Pills'
import { promptAPI } from '@/lib/api'
import { useTranslation } from 'react-i18next'
import { useAuthStore } from '@/store/auth'

const languageOptions = ['multi', 'python', 'javascript', 'typescript', 'java', 'go'].map((value) => ({ value, label: value }))

export default function Prompts() {
  const { t } = useTranslation()
  const canManage = useAuthStore((s) => s.user?.role === 'super_admin')
  const [loading, setLoading] = useState(false)
  const [items, setItems] = useState<any[]>([])
  const [modalOpen, setModalOpen] = useState(false)
  const [testOpen, setTestOpen] = useState(false)
  const [testResult, setTestResult] = useState('')
  const [editing, setEditing] = useState<any>(null)
  const [form] = Form.useForm()
  const [testForm] = Form.useForm()

  const load = async () => {
    setLoading(true)
    try {
      const res: any = await promptAPI.list()
      setItems(res?.items || [])
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    load()
  }, [])

  const openCreate = () => {
    setEditing(null)
    form.setFieldsValue({ language: 'multi', category: 'agent', is_active: true, is_default: false })
    setModalOpen(true)
  }

  const openEdit = (record: any) => {
    setEditing(record)
    form.setFieldsValue(record)
    setModalOpen(true)
  }

  const submit = async () => {
    const values = await form.validateFields()
    if (editing) {
      await promptAPI.update(editing.id, values)
      message.success(t('prompts.templateUpdated', '模板已更新'))
    } else {
      await promptAPI.create(values)
      message.success(t('prompts.templateCreated', '模板已创建'))
    }
    setModalOpen(false)
    load()
  }

  const remove = async (id: string) => {
    await promptAPI.delete(id)
    message.success(t('prompts.templateDeleted', '模板已删除'))
    load()
  }

  const setDefault = async (id: string) => {
    await promptAPI.setDefault(id)
    message.success(t('prompts.defaultTemplateUpdated', '默认模板已更新'))
    load()
  }

  const testPrompt = async () => {
    const values = await testForm.validateFields()
    const variables = Object.fromEntries(
      String(values.variables || '')
        .split('\n')
        .map((line) => line.split('=').map((part) => part.trim()))
        .filter((parts) => parts[0])
    )
    const formatBudget = (payload: any) => {
      const budget = payload?.token_budget
      return budget
        ? `Token budget: estimated input ${Number(payload?.estimated_input_tokens || 0).toLocaleString()} / safe input ${Number(budget.max_input_tokens || 0).toLocaleString()}, context window ${Number(budget.context_window || 0).toLocaleString()}, reserved output ${Number(budget.max_output_tokens || 0).toLocaleString()}\n\n`
        : ''
    }
    try {
      const res: any = await promptAPI.test({ template_id: values.template_id, content: values.content, variables })
      setTestResult(res?.executed ? (formatBudget(res) + '模型响应：\n' + (res?.response || '') + '\n\n渲染后的提示词：\n' + (res?.rendered || '')) : (res?.rendered || ''))
    } catch (error: any) {
      const payload = error?.response?.data || {}
      setTestResult(formatBudget(payload) + (payload?.message || error?.message || 'Prompt test failed'))
    }
  }

  return (
    <div className="space-y-5">
      <PageHeader
        icon={<FileTextOutlined />}
        title={t('prompts.promptTemplates', '提示词模板')}
        description={t('prompts.pageDesc', '管理 AI 审计提示词模板')}
        extra={
          <Space>
            <Button icon={<ReloadOutlined />} onClick={load}>{t('common.refresh', '刷新')}</Button>
            {canManage && <Button icon={<ExperimentOutlined />} onClick={() => setTestOpen(true)}>{t('common.test', '测试')}</Button>}
            {canManage && <Button type="primary" icon={<PlusOutlined />} onClick={openCreate}>{t('prompts.newTemplate', '新建模板')}</Button>}
          </Space>
        }
      />
      <PageStats
        items={[
          { label: t('prompts.totalTemplates', '模板总数'), value: items.length, tone: 'blue' },
          { label: t('prompts.enabledTemplates', '已启用'), value: items.filter((p) => p?.is_active).length, tone: 'green' },
          { label: t('prompts.builtinTemplates', '内置模板'), value: items.filter((p) => p?.is_builtin).length, tone: 'slate' },
        ]}
      />
      <Card className="page-card">
        <Table
          loading={loading}
          dataSource={items}
          rowKey="id"
          columns={[
            { title: t('common.name', '名称'), dataIndex: 'name', key: 'name', ellipsis: true, render: (v: string) => <span className="table-main-link">{v}</span> },
            { title: t('common.category', '类别'), dataIndex: 'category', key: 'category', render: (v: string) => <Tag>{v || '-'}</Tag> },
            { title: t('common.language', '语言'), dataIndex: 'language', key: 'language', width: 110 },
            { title: t('common.default', '默认'), dataIndex: 'is_default', key: 'is_default', width: 80, render: (v: boolean) => v ? <Tag color="gold">{t('common.default', '默认')}</Tag> : '-' },
            { title: t('common.builtin', '内置'), dataIndex: 'is_builtin', key: 'is_builtin', width: 80, render: (v: boolean) => v ? <Tag color="purple">{t('common.builtin', '内置')}</Tag> : <Tag>{t('common.custom', '自定义')}</Tag> },
            { title: t('common.enable', '启用'), dataIndex: 'is_active', key: 'is_active', width: 80, render: (v: boolean) => <Switch checked={v} disabled /> },
            {
              title: t('common.action', '操作'),
              key: 'action',
              width: 180,
              render: (_: any, record: any) => canManage ? (
                <Space>
                  <Button size="small" icon={<StarOutlined />} onClick={() => setDefault(record.id)} />
                  <Button size="small" icon={<EditOutlined />} onClick={() => openEdit(record)} />
                  <Popconfirm title={t('prompts.deleteConfirm', '删除此模板？')} onConfirm={() => remove(record.id)} disabled={record.is_builtin}>
                    <Button size="small" danger icon={<DeleteOutlined />} disabled={record.is_builtin} />
                  </Popconfirm>
                </Space>
              ) : <span>只读</span>,
            },
          ]}
        />
      </Card>

      <Modal title={editing ? t('prompts.editTemplate', '编辑模板') : t('prompts.newTemplate', '新建模板')} open={modalOpen} onOk={submit} onCancel={() => setModalOpen(false)} width={820}>
        <Form form={form} layout="vertical">
          <Form.Item name="name" label={t('common.name', '名称')} rules={[{ required: true }]}><Input /></Form.Item>
          <Form.Item name="description" label={t('common.description', '描述')}><Input.TextArea rows={2} /></Form.Item>
          <Space style={{ width: '100%' }} size="middle">
            <Form.Item name="category" label={t('common.category', '类别')} style={{ width: 220 }}><Input /></Form.Item>
            <Form.Item name="language" label={t('common.language', '语言')} style={{ width: 180 }}><Select options={languageOptions} /></Form.Item>
            <Form.Item name="is_active" label={t('common.enable', '启用')} valuePropName="checked"><Switch /></Form.Item>
            <Form.Item name="is_default" label={t('common.default', '默认')} valuePropName="checked"><Switch /></Form.Item>
          </Space>
          <Form.Item name="content" label={t('prompts.templateContent', '模板内容')} rules={[{ required: true }]}><Input.TextArea rows={12} /></Form.Item>
        </Form>
      </Modal>

      <Modal title={t('prompts.testPrompt', '测试提示词')} open={testOpen} onOk={testPrompt} onCancel={() => setTestOpen(false)} width={820}>
        <Form form={testForm} layout="vertical">
          <Form.Item name="template_id" label={t('prompts.template', '模板')}>
            <Select allowClear options={items.map((item) => ({ value: item.id, label: item.name }))} />
          </Form.Item>
          <Form.Item name="content" label={t('prompts.tempTemplateContent', '临时模板内容')}><Input.TextArea rows={5} /></Form.Item>
          <Form.Item name="variables" label={t('prompts.variables', '变量（每行 key=value）')}><Input.TextArea rows={4} /></Form.Item>
        </Form>
        {testResult && <Input.TextArea value={testResult} rows={8} readOnly />}
      </Modal>
    </div>
  )
}
