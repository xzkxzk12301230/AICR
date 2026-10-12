import { useEffect, useState } from 'react'
import { Button, Card, Form, Input, Modal, Popconfirm, Select, Space, Switch, Table, Tabs, Tag, Upload, message } from 'antd'
import { BookOutlined, DeleteOutlined, DownloadOutlined, EditOutlined, PlusOutlined, ReloadOutlined, UploadOutlined } from '@ant-design/icons'
import PageHeader from '@/components/PageHeader'
import { PageStats, SeverityPill, TableToolbar } from '@/components/Pills'
import { ruleAPI } from '@/lib/api'
import { useTranslation } from 'react-i18next'

const languageOptions = ['multi', 'python', 'javascript', 'typescript', 'java', 'go', 'php', 'rust'].map((value) => ({ value, label: value }))

function downloadJSON(data: any, filename: string) {
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  a.click()
  URL.revokeObjectURL(url)
}

export default function Rules() {
  const { t } = useTranslation()
  const [loading, setLoading] = useState(false)
  const [items, setItems] = useState<any[]>([])
  const [sets, setSets] = useState<any[]>([])
  const [modalOpen, setModalOpen] = useState(false)
  const [ruleSetModalOpen, setRuleSetModalOpen] = useState(false)
  const [editing, setEditing] = useState<any>(null)
  const [editingSet, setEditingSet] = useState<any>(null)
  const [form] = Form.useForm()
  const [setForm] = Form.useForm()

  const severityOptions = [
    { value: 'critical', label: t('severity.critical', '严重') },
    { value: 'high', label: t('severity.high', '高危') },
    { value: 'medium', label: t('severity.medium', '中危') },
    { value: 'low', label: t('severity.low', '低危') },
    { value: 'info', label: t('severity.info', '信息') },
  ]

  const load = async () => {
    setLoading(true)
    try {
      const [ruleRes, setRes]: any[] = await Promise.all([ruleAPI.list(), ruleAPI.listSets()])
      setItems(ruleRes?.items || [])
      setSets(setRes?.items || [])
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    load()
  }, [])

  const openCreate = () => {
    setEditing(null)
    form.setFieldsValue({ severity: 'medium', language: 'multi', rule_type: 'regex', is_active: true })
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
      await ruleAPI.update(editing.id, values)
      message.success(t('rules.ruleUpdated', '规则已更新'))
    } else {
      await ruleAPI.create(values)
      message.success(t('rules.ruleCreated', '规则已创建'))
    }
    setModalOpen(false)
    load()
  }

  const submitSet = async () => {
    const values = await setForm.validateFields()
    if (editingSet) {
      await ruleAPI.updateSet(editingSet.id, values)
      message.success(t('rules.ruleSetUpdated', '规则集已更新'))
    } else {
      await ruleAPI.createSet(values)
      message.success(t('rules.ruleSetCreated', '规则集已创建'))
    }
    setRuleSetModalOpen(false)
    load()
  }

  const exportRules = async () => {
    const data = await ruleAPI.exportRules()
    downloadJSON(data, `audit-rules-${Date.now()}.json`)
  }

  const importFile = async (file: File) => {
    const text = await file.text()
    await ruleAPI.importRules(JSON.parse(text))
    message.success(t('rules.rulesImported', '规则已导入'))
    load()
    return false
  }

  return (
    <div className="space-y-5">
      <PageHeader
        icon={<BookOutlined />}
        title={t('rules.title', '规则管理')}
        description={t('rules.description', '审计规则库管理')}
        extra={
          <Space>
            <Button icon={<ReloadOutlined />} onClick={load}>{t('common.refresh', '刷新')}</Button>
            <Button icon={<DownloadOutlined />} onClick={exportRules}>{t('common.export', '导出')}</Button>
            <Upload beforeUpload={importFile} showUploadList={false} accept=".json">
              <Button icon={<UploadOutlined />}>{t('common.import', '导入')}</Button>
            </Upload>
            <Button type="primary" icon={<PlusOutlined />} onClick={openCreate}>{t('rules.createRule', '新建规则')}</Button>
          </Space>
        }
      />
      <PageStats
        items={[
          { label: t('rules.totalRules', '规则总数'), value: items.length, tone: 'blue' },
          { label: t('rules.totalRuleSets', '规则集数'), value: sets.length, tone: 'cyan' },
          { label: t('rules.builtinRules', '内置规则'), value: items.filter((r) => r?.is_builtin).length, tone: 'slate' },
          { label: t('rules.enabledRules', '已启用'), value: items.filter((r) => r?.is_active).length, tone: 'green' },
        ]}
      />
      <Card className="page-card">
        <Tabs
          items={[
            {
              key: 'rules',
              label: t('rules.rules', '规则'),
              children: (
                <Table
                  loading={loading}
                  dataSource={items}
                  rowKey="id"
                  columns={[
                    { title: t('common.name', '名称'), dataIndex: 'name', key: 'name', ellipsis: true, render: (v: string) => <span className="table-main-link">{v}</span> },
                    { title: t('rules.ruleSet', '规则集'), dataIndex: 'rule_set_id', key: 'rule_set_id', render: (v: string) => sets.find((s) => s.id === v)?.name || '-' },
                    { title: t('common.category', '类别'), dataIndex: 'category', key: 'category', render: (v: string) => <Tag>{v || '-'}</Tag> },
                    { title: t('common.language', '语言'), dataIndex: 'language', key: 'language', width: 110 },
                    {
                      title: t('rules.severity', '严重程度'),
                      dataIndex: 'severity',
                      key: 'severity',
                      width: 110,
                      render: (v: string) => {
                        const option = severityOptions.find((o) => o.value === v)
                        return <SeverityPill severity={v} label={option ? option.label : v} />
                      },
                    },
                    { title: t('common.type', '类型'), dataIndex: 'rule_type', key: 'rule_type', width: 90 },
                    { title: t('common.enable', '启用'), dataIndex: 'is_active', key: 'is_active', width: 80, render: (v: boolean, r: any) => <Switch checked={v} onChange={() => ruleAPI.toggle(r.id).then(load)} /> },
                    {
                      title: t('common.action', '操作'),
                      key: 'action',
                      width: 130,
                      render: (_: any, record: any) => (
                        <Space>
                          <Button size="small" icon={<EditOutlined />} onClick={() => openEdit(record)} />
                          <Popconfirm title={t('rules.confirmDeleteRule', '删除此规则？')} onConfirm={() => ruleAPI.delete(record.id).then(load)} disabled={record.is_builtin}>
                            <Button size="small" danger icon={<DeleteOutlined />} disabled={record.is_builtin} />
                          </Popconfirm>
                        </Space>
                      ),
                    },
                  ]}
                />
              ),
            },
            {
              key: 'sets',
              label: t('rules.ruleSet', '规则集'),
              children: (
                <Card size="small">
                  <TableToolbar
                    right={
                      <Button icon={<PlusOutlined />} onClick={() => { setEditingSet(null); setForm.resetFields(); setRuleSetModalOpen(true) }}>{t('rules.createRuleSet', '新建规则集')}</Button>
                    }
                  />
                  <Table
                    rowKey="id"
                    dataSource={sets}
                    columns={[
                      { title: t('common.name', '名称'), dataIndex: 'name', key: 'name', render: (v: string) => <span className="table-main-link">{v}</span> },
                      { title: t('common.language', '语言'), dataIndex: 'language', key: 'language', width: 120 },
                      { title: t('common.category', '类别'), dataIndex: 'category', key: 'category', width: 140 },
                      { title: t('rules.ruleCount', '规则数'), dataIndex: 'rules', key: 'rules', width: 90, render: (v: any[]) => v?.length || 0 },
                      {
                        title: t('common.action', '操作'),
                        key: 'action',
                        width: 130,
                        render: (_: any, record: any) => (
                          <Space>
                            <Button size="small" icon={<EditOutlined />} onClick={() => { setEditingSet(record); setRuleSetModalOpen(true); setForm.setFieldsValue(record) }} />
                            <Popconfirm title={t('rules.confirmDeleteRuleSet', '删除规则集？')} onConfirm={() => ruleAPI.deleteSet(record.id).then(load)} disabled={record.is_builtin}>
                              <Button size="small" danger icon={<DeleteOutlined />} disabled={record.is_builtin} />
                            </Popconfirm>
                          </Space>
                        ),
                      },
                    ]}
                  />
                </Card>
              ),
            },
          ]}
        />
      </Card>

      <Modal title={editing ? t('rules.editRule', '编辑规则') : t('rules.createRule', '新建规则')} open={modalOpen} onOk={submit} onCancel={() => setModalOpen(false)} width={760}>
        <Form form={form} layout="vertical">
          <Form.Item name="name" label={t('common.name', '名称')} rules={[{ required: true }]}><Input /></Form.Item>
          <Form.Item name="description" label={t('common.description', '描述')}><Input.TextArea rows={2} /></Form.Item>
          <Space style={{ width: '100%' }} size="middle">
            <Form.Item name="rule_set_id" label={t('rules.ruleSet', '规则集')} style={{ width: 180 }}>
              <Select allowClear options={sets.map((set) => ({ value: set.id, label: set.name }))} />
            </Form.Item>
            <Form.Item name="category" label={t('common.category', '类别')} style={{ width: 150 }}><Input /></Form.Item>
            <Form.Item name="severity" label={t('rules.severity', '严重程度')} rules={[{ required: true }]} style={{ width: 130 }}><Select options={severityOptions} /></Form.Item>
            <Form.Item name="language" label={t('common.language', '语言')} rules={[{ required: true }]} style={{ width: 130 }}><Select options={languageOptions} /></Form.Item>
          </Space>
          <Form.Item name="rule_type" label={t('common.type', '类型')}><Select options={[{ value: 'regex', label: 'regex' }, { value: 'llm', label: 'llm' }, { value: 'hybrid', label: 'hybrid' }]} /></Form.Item>
          <Form.Item name="pattern" label={t('rules.pattern', '匹配规则')}><Input.TextArea rows={4} /></Form.Item>
          <Form.Item name="cwe" label="CWE"><Input /></Form.Item>
          <Form.Item name="is_active" label={t('common.enable', '启用')} valuePropName="checked"><Switch /></Form.Item>
        </Form>
      </Modal>

      <Modal title={editingSet ? t('rules.editRuleSet', '编辑规则集') : t('rules.createRuleSet', '新建规则集')} open={ruleSetModalOpen} onOk={submitSet} onCancel={() => setRuleSetModalOpen(false)}>
        <Form form={setForm} layout="vertical">
          <Form.Item name="name" label={t('common.name', '名称')} rules={[{ required: true }]}><Input /></Form.Item>
          <Form.Item name="description" label={t('common.description', '描述')}><Input.TextArea rows={2} /></Form.Item>
          <Form.Item name="language" label={t('common.language', '语言')} initialValue="multi"><Select options={languageOptions} /></Form.Item>
          <Form.Item name="category" label={t('common.category', '类别')}><Input /></Form.Item>
          <Form.Item name="is_active" label={t('common.enable', '启用')} valuePropName="checked" initialValue><Switch /></Form.Item>
        </Form>
      </Modal>
    </div>
  )
}
