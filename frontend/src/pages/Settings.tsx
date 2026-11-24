import { useEffect, useState } from 'react'
import { Card, Tabs, Form, Input, Switch, Button, message, Select, InputNumber, Upload, Descriptions, Tag, Divider, AutoComplete, Alert, Table, Row, Col, Space, Tooltip, Popconfirm, Modal } from 'antd'
import { UploadOutlined, SafetyCertificateOutlined, CheckCircleOutlined, ExclamationCircleOutlined, ThunderboltOutlined, PlusOutlined, DeleteOutlined, EditOutlined, KeyOutlined, SettingOutlined } from '@ant-design/icons'
import PageHeader from '@/components/PageHeader'
import { StatusPill, TableToolbar } from '@/components/Pills'
import SettingsShell from '@/components/SettingsShell'
import GitAccessSettings from '@/components/GitAccessSettings'
import { useTranslation } from 'react-i18next'
import { DEFAULT_PAGE_SIZE_OPTIONS, useServerPagination } from '@/hooks/useServerPagination'
import { systemAPI, llmAPI, gitCredentialAPI } from '@/lib/api'
import { useLanguageStore } from '@/store/language'
import { useAuthStore } from '@/store/auth'

const autoMaxOutputTokens = (contextWindow: number) =>
  Math.max(512, Math.min(4096, Math.floor((contextWindow > 0 ? contextWindow : 32768) / 4)))

// 设置分区卡片标题：主标题 + 副描述
const sectionTitle = (main: string, desc?: string) => (
  <div className="settings-section-title">
    <span className="settings-section-title-main">{main}</span>
    {desc ? <span className="settings-section-title-desc">{desc}</span> : null}
  </div>
)

export default function Settings() {
  const { t } = useTranslation()
  const { user } = useAuthStore()
  const isSuperAdmin = user?.role === 'super_admin'
  const [activeTab, setActiveTab] = useState(isSuperAdmin ? 'general' : 'llm')
  const [license, setLicense] = useState<any>(null)
  const [authSettings, setAuthSettings] = useState<any>(null)
  const [loading, setLoading] = useState(false)

  useEffect(() => {
    if (isSuperAdmin) {
      loadLicense()
      loadAuthSettings()
    }
    if (!isSuperAdmin && activeTab === 'general') {
      setActiveTab('llm')
    }
  }, [isSuperAdmin])

  const loadLicense = async () => {
    try {
      const res: any = await systemAPI.getLicense()
      setLicense(res)
    } catch {
      // The shared API interceptor reports the request error.
    }
  }

  const loadAuthSettings = async () => {
    try {
      const res: any = await systemAPI.getAuthSettings()
      setAuthSettings(res)
    } catch {
      // The shared API interceptor reports the request error.
    }
  }

  const handleUploadLicense = async (file: File) => {
    setLoading(true)
    try {
      await systemAPI.uploadLicense(file)
      message.success(t('settings.uploadLicense') + ' OK')
      loadLicense()
    } catch {
      // The shared API interceptor reports the request error.
    } finally {
      setLoading(false)
    }
    return false
  }

  return (
    <div>
      <PageHeader
        icon={<SettingOutlined />}
        title={t('settings.title', '系统设置')}
        description={t('settings.pageDescription', '平台运行参数与集成配置')}
      />
      <Card className="page-card">
      <Tabs
        activeKey={activeTab}
        onChange={setActiveTab}
        items={[
          ...(isSuperAdmin ? [
            {
              key: 'repository-access',
              label: 'Git 访问白名单',
              children: <GitAccessSettings />,
            },
            {
              key: 'general',
              label: t('settings.general'),
              children: <GeneralSettingsTab />,
            },
            {
              key: 'license',
              label: t('settings.license'),
              children: (
              <div style={{ maxWidth: 600 }}>
                {license?.valid ? (
                  <Card className="mb-4" style={{ borderColor: '#16a34a' }}>
                    <div className="flex items-center gap-3 mb-4">
                      <CheckCircleOutlined className="text-2xl text-green-500" />
                      <span className="text-lg font-medium">{t('settings.licenseValid')}</span>
                    </div>
                    <Descriptions column={1} size="small">
                      <Descriptions.Item label="Customer">{license.license?.customer_name || '-'}</Descriptions.Item>
                      <Descriptions.Item label="Type">{license.license?.type || '-'}</Descriptions.Item>
                      <Descriptions.Item label="Edition">{license.license?.edition || '-'}</Descriptions.Item>
                      <Descriptions.Item label="Expires">
                        {license.license?.expires_at ? new Date(license.license.expires_at).toLocaleString() : 'Permanent'}
                      </Descriptions.Item>
                      <Descriptions.Item label="Max Users">{license.license?.max_users || 'Unlimited'}</Descriptions.Item>
                      <Descriptions.Item label="Max Projects">{license.license?.max_projects || 'Unlimited'}</Descriptions.Item>
                    </Descriptions>
                  </Card>
                ) : (
                  <Card className="mb-4" style={{ borderColor: '#dc2626' }}>
                    <div className="flex items-center gap-3">
                      <ExclamationCircleOutlined className="text-2xl text-red-500" />
                      <span className="text-lg font-medium">{t('settings.licenseInvalid')}</span>
                    </div>
                  </Card>
                )}

                <Divider />

                <Upload
                  accept=".lic,.dat,.bin"
                  beforeUpload={handleUploadLicense}
                  showUploadList={false}
                >
                  <Button type="primary" icon={<UploadOutlined />} loading={loading}>
                    {t('settings.uploadLicense')}
                  </Button>
                </Upload>
              </div>
              ),
            },
            {
              key: 'auth',
              label: t('settings.auth'),
              children: <AuthSettingsTab authSettings={authSettings} />,
            },
          ] : []),
          {
            key: 'git-credentials',
            label: t('settings.gitCredentials'),
            children: <GitCredentialsTab />,
          },
          {
            key: 'llm',
            label: t('settings.llm'),
            children: <LLMConfigTab />,
          },
          ...(isSuperAdmin ? [{
            key: 'audit',
            label: t('settings.audit'),
            children: <AuditLogTab />,
          }] : []),
          {
            key: 'sandbox',
            label: t('settings.sandbox'),
            children: <SandboxTab />,
          },
        ]}
      />
    </Card>
    </div>
  )
}

// 基本设置组件
function GeneralSettingsTab() {
  const { t } = useTranslation()
  const [form] = Form.useForm()
  const [saving, setSaving] = useState(false)
  const [scanConcurrencyLimit, setScanConcurrencyLimit] = useState(3)
  const [aiGlobalConcurrencyMax, setAiGlobalConcurrencyMax] = useState(50)
  const { language, setLanguage } = useLanguageStore()

  useEffect(() => {
    loadSettings()
  }, [])

  const loadSettings = async () => {
    try {
      const res: any = await systemAPI.getSettings()
      const settings = res?.settings || res || {}
      setScanConcurrencyLimit(res?.scan_config?.concurrency_limit ?? 3)
      setAiGlobalConcurrencyMax(res?.scan_config?.ai_agent_global_concurrency_max ?? 50)
      form.setFieldsValue({
        app_name: settings.app_name || 'AICR',
        app_description: settings.app_description || '',
        default_language: settings.default_language || language,
        scan_concurrency: res?.scan_config?.concurrency ?? 3,
        ai_agent_global_concurrency: res?.scan_config?.ai_agent_global_concurrency ?? 8,
        ai_agent_max_file_inputs: res?.scan_config?.ai_agent_max_file_inputs ?? 2000,
      })
    } catch {
      form.setFieldsValue({
        app_name: 'AICR',
        default_language: language,
        scan_concurrency: 3,
        ai_agent_global_concurrency: 8,
        ai_agent_max_file_inputs: 2000,
      })
    }
  }

  const handleSave = async (values: any) => {
    setSaving(true)
    try {
      await systemAPI.updateSettings({
        app_name: values.app_name,
        app_description: values.app_description || '',
        default_language: values.default_language,
        scan_concurrency: String(values.scan_concurrency ?? 3),
        ai_agent_global_concurrency: String(values.ai_agent_global_concurrency ?? 8),
        ai_agent_max_file_inputs: String(values.ai_agent_max_file_inputs ?? 2000),
      })
      // 立即应用语言切换
      setLanguage(values.default_language)
      window.dispatchEvent(new CustomEvent('aicr-settings-updated'))
      message.success(t('common.success'))
    } catch {
      message.error(t('common.error'))
    } finally {
      setSaving(false)
    }
  }

  return (
    <Form
      form={form}
      layout="vertical"
      style={{ maxWidth: 600 }}
      onFinish={handleSave}
    >
      <Form.Item label={t('settings.appName')} name="app_name">
        <Input />
      </Form.Item>
      <Form.Item label={t('settings.appDescription')} name="app_description">
        <Input.TextArea rows={2} placeholder="AI Code Review Platform" />
      </Form.Item>
      <Form.Item label={t('settings.defaultLanguage')} name="default_language">
        <Select
          options={[
            { value: 'zh-CN', label: '简体中文' },
            { value: 'en-US', label: 'English' },
          ]}
        />
      </Form.Item>
      <Form.Item
        label={t('settings.scanConcurrency')}
        name="scan_concurrency"
        extra={t('settings.scanConcurrencyHint', { max: scanConcurrencyLimit })}
      >
        <InputNumber min={1} max={scanConcurrencyLimit} style={{ width: '100%' }} />
      </Form.Item>
      <Form.Item
        label="Agent 全局最大并发上限"
        name="ai_agent_global_concurrency"
        extra={`控制同一模型凭证及单次扫描在 Agent 阶段允许的最高 LLM 并发请求数（范围 1-${aiGlobalConcurrencyMax}）。用户模型配置中的并发数超过此上限时会被自动封顶。`}
      >
        <InputNumber min={1} max={aiGlobalConcurrencyMax} precision={0} style={{ width: '100%' }} />
      </Form.Item>
      <Form.Item
        label={t('settings.aiDeepReviewFileInputs')}
        name="ai_agent_max_file_inputs"
        extra={t('settings.aiDeepReviewFileInputsHint')}
      >
        <InputNumber min={1} max={5000} step={100} precision={0} style={{ width: '100%' }} />
      </Form.Item>
      <Form.Item
        label={t('settings.aiDeepReviewFindings')}
        extra={t('settings.aiDeepReviewFindingsHint')}
      >
        <Input value={t('settings.aiDeepReviewAllCandidates')} readOnly />
      </Form.Item>
      <Form.Item>
        <Button type="primary" htmlType="submit" loading={saving}>
          {t('common.save')}
        </Button>
      </Form.Item>
    </Form>
  )
}

// 审计日志组件
export function AuditLogTab() {
  const [logs, setLogs] = useState<any[]>([])
  const [loading, setLoading] = useState(true)
  const { page, pageSize, setPage, handlePageChange } = useServerPagination(20)
  const [total, setTotal] = useState(0)
  const [filters, setFilters] = useState<any>({})
  const [filterForm] = Form.useForm()

  useEffect(() => {
    loadLogs()
  }, [page, pageSize, filters])

  const loadLogs = async () => {
    setLoading(true)
    try {
      const res: any = await systemAPI.getAuditLogs({ page, page_size: pageSize, ...filters })
      setLogs(res?.items || [])
      setTotal(res?.total || 0)
    } catch {
      // The shared API interceptor reports the request error.
    } finally {
      setLoading(false)
    }
  }

  const applyFilters = async () => {
    const values = await filterForm.validateFields()
    const next = Object.fromEntries(
      Object.entries(values).filter(([, value]) => value !== undefined && value !== null && String(value).trim() !== ''),
    )
    setPage(1)
    setFilters(next)
  }

  const resetFilters = () => {
    filterForm.resetFields()
    setPage(1)
    setFilters({})
  }

  const exportLogs = async () => {
    const blob: any = await systemAPI.exportAuditLogs(filters)
    const url = URL.createObjectURL(blob instanceof Blob ? blob : new Blob([blob], { type: 'text/csv;charset=utf-8' }))
    const a = document.createElement('a')
    a.href = url
    a.download = `audit-logs-${Date.now()}.csv`
    a.click()
    URL.revokeObjectURL(url)
  }

  return (
    <div className="space-y-5">
      <Card className="page-card" styles={{ body: { padding: '14px 16px' } }}>
        <Form form={filterForm} layout="inline" className="inline-filter">
          <Space wrap size={12}>
            <Form.Item name="keyword" className="!mb-0">
              <Input allowClear placeholder="Keyword" style={{ width: 150 }} />
            </Form.Item>
            <Form.Item name="action" className="!mb-0">
              <Input allowClear placeholder="Action" style={{ width: 130 }} />
            </Form.Item>
            <Form.Item name="resource" className="!mb-0">
              <Input allowClear placeholder="Resource" style={{ width: 130 }} />
            </Form.Item>
            <Form.Item name="resource_id" className="!mb-0">
              <Input allowClear placeholder="Resource ID" style={{ width: 140 }} />
            </Form.Item>
            <Form.Item name="date_from" className="!mb-0">
              <Input allowClear placeholder="From YYYY-MM-DD" style={{ width: 150 }} />
            </Form.Item>
            <Form.Item name="date_to" className="!mb-0">
              <Input allowClear placeholder="To YYYY-MM-DD" style={{ width: 150 }} />
            </Form.Item>
            <Form.Item className="!mb-0">
              <Space>
                <Button type="primary" onClick={applyFilters}>Search</Button>
                <Button onClick={resetFilters}>Reset</Button>
                <Button onClick={exportLogs}>Export CSV</Button>
              </Space>
            </Form.Item>
          </Space>
        </Form>
      </Card>
      <Card className="page-card table-flush" styles={{ body: { padding: 0 } }}>
        <Table
          loading={loading}
          dataSource={logs}
          rowKey="id"
          size="small"
          scroll={{ x: 'max-content' }}
          pagination={{
            current: page,
            total,
            pageSize,
            showSizeChanger: true,
            pageSizeOptions: DEFAULT_PAGE_SIZE_OPTIONS,
            onChange: handlePageChange,
          }}
          columns={[
            {
              title: 'Time',
              dataIndex: 'created_at',
              key: 'created_at',
              width: 180,
              ellipsis: true,
              render: (v: string) => <span className="table-sub-text">{new Date(v).toLocaleString()}</span>,
            },
            { title: 'User', dataIndex: ['user', 'username'], key: 'user', width: 120, ellipsis: true },
            {
              title: 'Action',
              dataIndex: 'action',
              key: 'action',
              width: 140,
              render: (v: string) => <Tag>{v}</Tag>,
            },
            { title: 'Resource', dataIndex: 'resource', key: 'resource', width: 120, ellipsis: true },
            { title: 'Resource ID', dataIndex: 'resource_id', key: 'resource_id', width: 200, ellipsis: true },
            { title: 'IP', dataIndex: 'ip', key: 'ip', width: 140, ellipsis: true },
            { title: 'Details', dataIndex: 'detail', key: 'detail', ellipsis: true },
          ]}
        />
      </Card>
    </div>
  )
}

// AI 引擎配置组件（权限分级：超管全局/个人、部门管理员本部门、普通用户仅个人）
function LLMConfigTab() {
  const { t } = useTranslation()
  const { user } = useAuthStore()
  const [form] = Form.useForm()
  const [providers, setProviders] = useState<any[]>([])
  const [currentProvider, setCurrentProvider] = useState<any>(null)
  const [loading, setLoading] = useState(true)
  const [saving, setSaving] = useState(false)
  const [testing, setTesting] = useState(false)
  const [testingEmb, setTestingEmb] = useState(false)
  const [scope, setScope] = useState<string>('personal')
  const [effectiveConfig, setEffectiveConfig] = useState<any>(null)
  const [existingConfigs, setExistingConfigs] = useState<any[]>([])
  const [loadedConfig, setLoadedConfig] = useState<any>(null)

  const role = user?.role || 'member'
  // 权限判断
  const isSuperAdmin = role === 'super_admin'
  const isDeptAdmin = role === 'dept_admin'

  useEffect(() => {
    loadData()
  }, [])

  const applyConfigToForm = (config: any, providerRes: any) => {
    const providerValue = config?.provider || providerRes.current
    const providerList = providerRes?.providers || providers
    const providerInfo = providerList.find((p: any) => p.value === providerValue)
    if (providerInfo) {
      setCurrentProvider(providerInfo)
    }
    setLoadedConfig(config || null)
    form.setFieldsValue({
      llm_provider: providerValue,
      llm_model: config?.model || providerRes.current_model,
      llm_base_url: config?.base_url || providerRes.current_base_url,
      llm_api_key: '',
      llm_concurrent: config?.concurrent ?? 5,
      llm_timeout: config?.timeout ?? 150,
      llm_stream: config?.stream ?? false,
      llm_temperature: config?.temperature ?? 0,
      llm_context_window: Number(config?.context_window) > 0 ? Number(config.context_window) : 32768,
      llm_top_p: config?.top_p ?? 1.0,
      llm_frequency_penalty: config?.frequency_penalty ?? 0,
      llm_presence_penalty: config?.presence_penalty ?? 0,
      scanner_model: config?.scanner_model || '',
      analyzer_model: config?.analyzer_model || '',
      confirmer_model: config?.confirmer_model || '',
      agent_per_task_concurrent: Number(config?.agent_per_task_concurrent) > 0
        ? Number(config.agent_per_task_concurrent)
        : Math.min(Number(config?.concurrent) || 5, 3),
      agent_per_task_burst: Number(config?.agent_per_task_burst) > 0
        ? Number(config.agent_per_task_burst)
        : Math.min(Number(config?.concurrent) || 5, 6),
      agent_requests_per_second: Number(config?.agent_requests_per_second) > 0 ? Number(config.agent_requests_per_second) : 6,
      scanner_batch_max: Number(config?.scanner_batch_max) > 0 ? Number(config.scanner_batch_max) : 16,
      adversarial_review: !config?.adversarial_review_disabled,
      second_opinion_provider: config?.second_opinion_provider || '',
      second_opinion_model: config?.second_opinion_model || '',
      second_opinion_base_url: config?.second_opinion_base_url || '',
      second_opinion_api_key: '',
      embedding_model: config?.embedding_model || 'text-embedding-3-small',
      embedding_base_url: config?.embedding_base_url || '',
      embedding_api_key: '',
      embedding_dimensions: config?.embedding_dimensions ?? 0,
      embedding_concurrent: Number(config?.embedding_concurrent) > 0 ? Number(config.embedding_concurrent) : 2,
      rag_chunk_size: config?.rag_chunk_size ?? 1500,
      rag_chunk_overlap: config?.rag_chunk_overlap ?? 200,
      rag_top_k: config?.rag_top_k ?? 10,
    })
  }

  const loadData = async (preferredScope?: string) => {
    setLoading(true)
    try {
      const [providerRes, configRes]: any[] = await Promise.all([
        llmAPI.getProviders(),
        llmAPI.getConfig(),
      ])

      setProviders(providerRes?.providers || [])
      const current = (providerRes?.providers || []).find(
        (p: any) => p.value === providerRes.current,
      )
      setCurrentProvider(current || null)

      // 加载权限分级配置
      const configs = configRes?.configs || []
      setExistingConfigs(configs)
      setEffectiveConfig(configRes?.effective || null)

      // 默认 scope 选择
      let selectedScope = preferredScope || scope
      if (!preferredScope && isSuperAdmin) {
        // 超管优先选 global
        const hasGlobal = configs.find((c: any) => c.scope === 'global')
        selectedScope = hasGlobal ? 'global' : 'personal'
      } else if (!preferredScope && isDeptAdmin) {
        selectedScope = 'department'
      } else if (!preferredScope) {
        selectedScope = 'personal'
      }
      setScope(selectedScope)

      // 表单按当前编辑作用域回填；没有该作用域配置时才使用生效配置/环境默认值。
      const editableConfig = configs.find((c: any) => c.scope === selectedScope)
      const eff = configRes?.effective
      if (editableConfig || eff) {
        applyConfigToForm(editableConfig || eff, providerRes)
      } else {
        // 回退到 systemAPI 旧配置
        const settingsRes: any = await systemAPI.getSettings()
        const llm = settingsRes?.llm_config || {}
        const emb = settingsRes?.embedding_config || {}
        applyConfigToForm({
          provider: llm.provider,
          model: llm.model,
          base_url: llm.base_url,
          concurrent: llm.concurrent,
          timeout: llm.timeout,
          stream: llm.stream,
          temperature: llm.temperature,
          context_window: llm.context_window,
          top_p: llm.top_p,
          frequency_penalty: llm.frequency_penalty,
          presence_penalty: llm.presence_penalty,
          embedding_model: emb.model,
          embedding_base_url: emb.base_url,
          embedding_dimensions: emb.dimensions,
          embedding_concurrent: Number(emb.concurrent) > 0 ? Number(emb.concurrent) : 2,
          rag_chunk_size: emb.chunk_size,
          rag_chunk_overlap: emb.chunk_overlap,
          rag_top_k: emb.top_k,
        }, providerRes)
      }
    } catch {
      // The shared API interceptor reports the request error.
    } finally {
      setLoading(false)
    }
  }

  // 切换 scope 时加载对应配置到表单
  const handleScopeChange = (newScope: string) => {
    setScope(newScope)
    const target = existingConfigs.find((c: any) => c.scope === newScope)
    if (target) {
      applyConfigToForm(target, { current: form.getFieldValue('llm_provider'), current_model: form.getFieldValue('llm_model'), current_base_url: form.getFieldValue('llm_base_url') })
    } else {
      setLoadedConfig(null)
      form.setFieldsValue({ llm_api_key: '', embedding_api_key: '' })
    }
  }

  const handleProviderChange = (value: string) => {
    const info = providers.find((p) => p.value === value)
    if (info) {
      setCurrentProvider(info)
      form.setFieldsValue({
        llm_model: info.default_model,
        llm_base_url: info.base_url,
        ...(value === 'sec_llm' || currentProvider?.value === 'sec_llm'
          ? { llm_api_key: '', scanner_model: '', analyzer_model: '', confirmer_model: '' }
          : {}),
      })
    }
  }

  const handleSave = async (values: any) => {
    setSaving(true)
    try {
      const res: any = await llmAPI.saveConfig({
        scope,
        provider: values.llm_provider,
        model: values.llm_model,
        base_url: values.llm_base_url,
        api_key: values.llm_api_key || '',
        concurrent: values.llm_concurrent ?? 5,
        timeout: values.llm_timeout ?? 150,
        stream: values.llm_provider === 'sec_llm' && !!values.llm_stream,
        temperature: values.llm_temperature ?? 0,
        context_window: values.llm_context_window ?? 32768,
        top_p: values.llm_top_p ?? 1.0,
        frequency_penalty: values.llm_frequency_penalty ?? 0,
        presence_penalty: values.llm_presence_penalty ?? 0,
        scanner_model: values.scanner_model || '',
        analyzer_model: values.analyzer_model || '',
        confirmer_model: values.confirmer_model || '',
        agent_per_task_concurrent: values.agent_per_task_concurrent ?? 3,
        agent_per_task_burst: values.agent_per_task_burst ?? 6,
        agent_requests_per_second: values.agent_requests_per_second ?? 6,
        scanner_batch_max: values.scanner_batch_max ?? 16,
        adversarial_review: values.adversarial_review !== false,
        second_opinion_provider: values.second_opinion_provider || '',
        second_opinion_model: values.second_opinion_model || '',
        second_opinion_base_url: values.second_opinion_base_url || '',
        second_opinion_api_key: values.second_opinion_api_key || '',
        embedding_model: values.embedding_model || '',
        embedding_base_url: values.embedding_base_url || '',
        embedding_api_key: values.embedding_api_key || '',
        embedding_dimensions: values.embedding_dimensions ?? 0,
        embedding_concurrent: Number(values.embedding_concurrent) > 0 ? Number(values.embedding_concurrent) : 2,
        rag_chunk_size: values.rag_chunk_size ?? 1500,
        rag_chunk_overlap: values.rag_chunk_overlap ?? 200,
        rag_top_k: values.rag_top_k ?? 10,
      })
      message.success(t('settings.configSaved'))
      if (res?.config) {
        const saved = res.config
        setLoadedConfig(saved)
        setExistingConfigs((prev) => {
          const rest = prev.filter((item) => !(item.scope === saved.scope && (item.target_id || '') === (saved.target_id || '')))
          return [...rest, saved]
        })
        form.setFieldsValue({
          ...values,
          llm_api_key: '',
          embedding_api_key: '',
        })
      }
      await loadData(scope)
    } catch (err: any) {
      const msg = err?.response?.data?.message || t('common.error')
      message.error(msg)
    } finally {
      setSaving(false)
    }
  }

  // 测试连接
  const handleTestConnection = async (mode: 'quick' | 'scan' = 'quick') => {
    const values = form.getFieldsValue(true)
    const provider = (values.llm_provider || currentProvider?.value || 'openai').trim()
    const model = (values.llm_model || '').trim()
    if (!model) {
      message.error(t('settings.modelNameEmpty', '模型名称不能为空'))
      return
    }
    setTesting(true)
    try {
      const res: any = await llmAPI.testConnection({
        mode,
        timeout: values.llm_timeout ?? 150,
        context_window: values.llm_context_window,
        stream: provider === 'sec_llm' && !!values.llm_stream,
        scope,
        provider,
        model,
        base_url: values.llm_base_url || '',
        api_key: values.llm_api_key || '',
      })
      if (res?.success) {
        message.success(
          `${t('settings.testSuccess')} (${res.latency_ms}ms)${res.response ? ' → ' + res.response : ''}`,
          8,
        )
      } else {
        message.error(`${t('settings.testFailed')}: ${res?.message || 'Unknown error'}`, 8)
      }
    } catch (err: any) {
      const msg = err?.response?.data?.message || err?.message || 'Network error'
      message.error(`${t('settings.testFailed')}: ${msg}`, 8)
    } finally {
      setTesting(false)
    }
  }

  // 测试 Embedding 连接
  const handleTestEmbedding = async () => {
    const values = form.getFieldsValue(true)
    const model = (values.embedding_model || '').trim()
    const baseURL = (values.embedding_base_url || '').trim()
    const apiKey = (values.embedding_api_key || '').trim()
    if (!baseURL && !values.llm_base_url) {
      message.error('请先配置 Embedding Base URL 或 LLM Base URL')
      return
    }
    setTestingEmb(true)
    try {
      const res: any = await llmAPI.testEmbedding({
        scope,
        embedding_model: model,
        embedding_base_url: baseURL,
        embedding_api_key: apiKey,
      })
      if (res?.success) {
        message.success(`${res.message || 'Embedding 连接成功'}${res.endpoint ? ' → ' + res.endpoint : ''}`, 8)
      } else {
        message.error(`${res?.message || 'Embedding 连接失败'}${res.endpoint ? ' (端点: ' + res.endpoint + ')' : ''}`, 10)
      }
    } catch (err: any) {
      const msg = err?.response?.data?.message || err?.message || 'Network error'
      message.error(`Embedding 连接失败: ${msg}`, 10)
    } finally {
      setTestingEmb(false)
    }
  }

  const providerOptions = providers.map((p) => ({
    value: p.value,
    label: p.label,
  }))

  const modelOptions = currentProvider?.models || []

  // 构建可选 scope 列表
  const scopeOptions: { value: string; label: string }[] = []
  if (isSuperAdmin) {
    scopeOptions.push({ value: 'global', label: t('settings.scopeGlobal') })
    scopeOptions.push({ value: 'personal', label: t('settings.scopePersonal') })
  } else if (isDeptAdmin) {
    scopeOptions.push({ value: 'department', label: t('settings.scopeDepartment') })
    scopeOptions.push({ value: 'personal', label: t('settings.scopePersonal') })
  } else {
    scopeOptions.push({ value: 'personal', label: t('settings.scopePersonal') })
  }

  return (
    <Form
      form={form}
      layout="vertical"
      onFinish={handleSave}
    >
      <SettingsShell
        groups={[
          {
            key: 'llm-scope',
            label: t('settings.configScope'),
            children: (
              <Card
                className="page-card settings-section"
                title={sectionTitle(
                  t('settings.configScope'),
                  isSuperAdmin
                    ? t('settings.scopeHintSuperAdmin')
                    : isDeptAdmin
                      ? t('settings.scopeHintDeptAdmin')
                      : t('settings.scopeHintMember'),
                )}
              >
                <div className="settings-inline-bar">
                  <Space size={12}>
                    <span className="settings-field-label">{t('settings.selectScope')}</span>
                    <Tooltip title={t('settings.scopeTooltip')}>
                      <Select
                        value={scope}
                        onChange={handleScopeChange}
                        options={scopeOptions}
                        style={{ width: 220 }}
                      />
                    </Tooltip>
                  </Space>
                  {effectiveConfig && (
                    <span className="scope-effective-chip">
                      <i />
                      {t('settings.effectiveConfig')}：
                      <b>
                        {effectiveConfig.scope === 'global'
                          ? t('settings.scopeGlobal')
                          : effectiveConfig.scope === 'department'
                            ? t('settings.scopeDepartment')
                            : t('settings.scopePersonal')}
                      </b>
                      &nbsp;→ {effectiveConfig.provider || '-'} / {effectiveConfig.model || '-'}
                    </span>
                  )}
                </div>
              </Card>
            ),
          },
          {
            key: 'llm-basic',
            label: t('settings.llmBasic'),
            children: (
              <Card
                className="page-card settings-section"
                title={sectionTitle(t('settings.llmBasic'), t('settings.llmBasicDesc', '提供商、模型与连接凭证'))}
              >
                <Form.Item
                  label={t('settings.llmProvider')}
                  name="llm_provider"
                  extra={currentProvider?.help_text}
                >
                  <Select
                    loading={loading}
                    options={providerOptions}
                    onChange={handleProviderChange}
                    placeholder={t('settings.llmProvider')}
                  />
                </Form.Item>

                {currentProvider?.value === 'sec_llm' && (
                  <Alert
                    type="warning"
                    showIcon
                    style={{ marginBottom: 16 }}
                    message="内部网关地址与传输安全"
                    description={<div>
                      <p>文档中的测试/生产地址使用 HTTP，密钥和扫描源码不会被传输加密。仅在公司批准的可信网络使用，或填写公司提供的 HTTPS 代理地址。</p>
                      <Space wrap>
                        {(currentProvider.endpoint_presets || []).map((endpoint: any) => (
                          <Button key={endpoint.base_url} onClick={() => form.setFieldsValue({ llm_base_url: endpoint.base_url, llm_api_key: '' })}>
                            使用{endpoint.label}
                          </Button>
                        ))}
                        <Button onClick={() => form.setFieldsValue({ embedding_model: 'bge-large-zh-v1.5', embedding_base_url: String(form.getFieldValue('llm_base_url') || currentProvider.base_url).replace(/\/+$/, '').replace(/\/chat\/completions$/, '').replace(/(?:\/v1)?$/, '/v1'), embedding_dimensions: 0 })}>
                          使用内部向量模型
                        </Button>
                      </Space>
                      <p className="mb-0 mt-2 text-xs">切换测试地址后请填写对应密钥。向量服务密钥请在 Embedding 页签单独配置；bge-reranker-v2-m3 是重排模型，不能用于漏洞对话。</p>
                    </div>}
                  />
                )}

                <Row gutter={16}>
                  <Col xs={24} sm={12}>
                    <Form.Item label={t('settings.modelName')} name="llm_model">
                      <AutoComplete
                        options={modelOptions.map((m: string) => ({ value: m }))}
                        placeholder={t('settings.modelName')}
                        filterOption={(input, option) =>
                          String(option?.value || '').toLowerCase().includes(input.toLowerCase())
                        }
                      >
                        <Input />
                      </AutoComplete>
                    </Form.Item>
                  </Col>
                  <Col xs={24} sm={12}>
                    <Form.Item label={t('settings.apiBaseUrl')} name="llm_base_url">
                      <Input placeholder={currentProvider?.base_url || 'https://api.openai.com/v1'} />
                    </Form.Item>
                  </Col>
                </Row>

                <Form.Item
                  label={t('settings.apiKey')}
                  name="llm_api_key"
                  extra={
                    currentProvider?.value === 'baidu'
                      ? 'Baidu API Key format: api_key:secret_key'
                      : currentProvider?.value === 'sec_llm' ? '32 位小写字母或数字；只填写密钥，系统自动添加 Bearer 前缀。' : undefined
                  }
                >
                  <Input.Password
                    placeholder={
                    currentProvider?.value === 'ollama' ? 'No API Key needed for local model' : currentProvider?.value === 'sec_llm' ? '内部网关的 32 位 API Key' : 'sk-...'
                    }
                  />
                </Form.Item>
                <Form.Item noStyle shouldUpdate={(prev, next) => prev.llm_provider !== next.llm_provider}>
                  {({ getFieldValue }) => getFieldValue('llm_provider') === 'sec_llm' ? (
                    <Form.Item label="流式响应（SSE）" name="llm_stream" valuePropName="checked"
                      extra="开启后，SEC 连接测试和新扫描任务使用真实流式请求；完整接收后再解析漏洞。可缓解网关空闲超时，但不能绕过网关硬性总时限。保存后对新任务生效。">
                      <Switch checkedChildren="开启" unCheckedChildren="关闭" />
                    </Form.Item>
                  ) : null}
                </Form.Item>
                <Form.Item noStyle shouldUpdate={(prev, next) => prev.llm_api_key !== next.llm_api_key}>
                  {({ getFieldValue }) => (
                    loadedConfig?.api_key_masked && !getFieldValue('llm_api_key') ? (
                      <Alert
                        type="success"
                        showIcon
                        style={{ marginBottom: 16 }}
                        message={`${t('settings.apiKey')}: ${loadedConfig.api_key_masked}`}
                      />
                    ) : null
                  )}
                </Form.Item>

                <Row gutter={16}>
                  <Col xs={24} sm={12}>
                    <Form.Item label={t('settings.concurrent')} name="llm_concurrent">
                      <InputNumber min={1} max={50} style={{ width: '100%' }} />
                    </Form.Item>
                  </Col>
                  <Col xs={24} sm={12}>
                    <Form.Item label={t('settings.timeout')} name="llm_timeout" extra="单次请求总超时，开启流式响应后仍然生效。推理模型的单次输出上限按此推算（以高负载时约 18 毫秒/token 计）：600 秒为 32K token，900 秒约 48K token，1200 秒约 64K token。">
                      <InputNumber min={30} max={1200} style={{ width: '100%' }} />
                    </Form.Item>
                  </Col>
                </Row>

                <Alert
                  type="info"
                  showIcon
                  style={{ marginBottom: 16 }}
                  message="Agent 分阶段模型与自适应并发"
                  description="留空表示继承上方默认模型。Scanner 可使用快速大上下文模型，Analyzer/Confirmer 使用更强的审计模型；不会减少扫描文件或候选数量。"
                />
                <Row gutter={16}>
                  {[
                    { name: 'scanner_model', label: 'Scanner 快速召回模型' },
                    { name: 'analyzer_model', label: 'Analyzer 深度分析模型' },
                    { name: 'confirmer_model', label: 'Confirmer 独立复核模型' },
                  ].map((item) => (
                    <Col xs={24} md={8} key={item.name}>
                      <Form.Item label={item.label} name={item.name}>
                        <AutoComplete
                          allowClear
                          options={modelOptions.map((m: string) => ({ value: m }))}
                          placeholder="留空继承默认模型"
                          filterOption={(input, option) => String(option?.value || '').toLowerCase().includes(input.toLowerCase())}
                        >
                          <Input />
                        </AutoComplete>
                      </Form.Item>
                    </Col>
                  ))}
                </Row>
                <Row gutter={16}>
                  <Col xs={24} sm={12} md={6}>
                    <Form.Item label="多任务每任务保底并发" name="agent_per_task_concurrent">
                      <InputNumber min={1} max={50} precision={0} style={{ width: '100%' }} />
                    </Form.Item>
                  </Col>
                  <Col xs={24} sm={12} md={6}>
                    <Form.Item label="单任务最大突发并发" name="agent_per_task_burst">
                      <InputNumber min={1} max={50} precision={0} style={{ width: '100%' }} />
                    </Form.Item>
                  </Col>
                  <Col xs={24} sm={12} md={6}>
                    <Form.Item label="Agent 请求/秒" name="agent_requests_per_second">
                      <InputNumber min={0.1} max={100} step={0.5} style={{ width: '100%' }} />
                    </Form.Item>
                  </Col>
                  <Col xs={24} sm={12} md={6}>
                    <Form.Item label="Scanner 自适应批次上限" name="scanner_batch_max" tooltip="上下文不足、超时或截断时会自动缩小，不丢弃分片">
                      <InputNumber min={1} max={32} precision={0} style={{ width: '100%' }} />
                    </Form.Item>
                  </Col>
                </Row>
                <Alert
                  type="info"
                  showIcon
                  style={{ marginBottom: 16 }}
                  message="高危复核（Critical / High）"
                  description="模型确认的严重/高危发现会再经过一次对抗反驳：只有引用原始源码精确行的反证才会撤回“已确认”，改为待复核。可另配一个不同厂商的模型做同题独立盲审，两者结论一致才保持确认；第二模型不可用时不影响结果。两项检查都不会把发现判为误报。"
                />
                <Row gutter={16}>
                  <Col xs={24} md={6}>
                    <Form.Item label="对抗反驳复核" name="adversarial_review" valuePropName="checked">
                      <Switch />
                    </Form.Item>
                  </Col>
                  <Col xs={24} md={6}>
                    <Form.Item label="第二模型提供方" name="second_opinion_provider" tooltip="留空表示与默认模型同一提供方">
                      <Input placeholder="如 deepseek / openai / claude" />
                    </Form.Item>
                  </Col>
                  <Col xs={24} md={6}>
                    <Form.Item label="第二模型名称" name="second_opinion_model" tooltip="留空则不启用跨模型盲审">
                      <Input placeholder="留空不启用" />
                    </Form.Item>
                  </Col>
                  <Col xs={24} md={6}>
                    <Form.Item label="第二模型 Base URL" name="second_opinion_base_url">
                      <Input placeholder="留空使用提供方默认地址" />
                    </Form.Item>
                  </Col>
                  <Col xs={24} md={12}>
                    <Form.Item label="第二模型 API Key" name="second_opinion_api_key" tooltip="不同提供方必须单独填写；同一提供方与地址时可留空沿用默认密钥">
                      <Input.Password placeholder={loadedConfig?.second_opinion_api_key_masked ? `已保存 ${loadedConfig.second_opinion_api_key_masked}，留空保持不变` : '不同提供方时必填'} autoComplete="new-password" />
                    </Form.Item>
                  </Col>
                </Row>
              </Card>
            ),
          },
          {
            key: 'llm-advanced',
            label: t('settings.llmAdvanced'),
            children: (
              <Card
                className="page-card settings-section"
                title={sectionTitle(t('settings.llmAdvanced'), t('settings.llmAdvancedDesc', '采样与上下文窗口参数'))}
              >
                <Row gutter={16}>
                  <Col xs={24} sm={12}>
                    <Form.Item
                      label={t('settings.temperature')}
                      name="llm_temperature"
                      tooltip="0=deterministic, 2=highly random. Code audit: 0.1-0.3"
                    >
                      <InputNumber min={0} max={2} step={0.1} style={{ width: '100%' }} />
                    </Form.Item>
                  </Col>
                  <Col xs={24} sm={12}>
                    <Form.Item
                      label={t('settings.contextWindow', 'Context Window')}
                      name="llm_context_window"
                      tooltip={t('settings.contextWindowHelp', 'Total model tokens shared by input and output')}
                      rules={[{ required: true, type: 'number', min: 4096, message: t('settings.contextWindowInvalid', 'Context Window must be at least 4096 tokens') }]}
                    >
                      <InputNumber min={4096} max={4000000} step={1024} style={{ width: '100%' }} />
                    </Form.Item>
                  </Col>
                </Row>
                <Form.Item noStyle shouldUpdate={(prev, next) => prev.llm_context_window !== next.llm_context_window}>
                  {({ getFieldValue }) => {
                    const contextWindow = Number(getFieldValue('llm_context_window') || 32768)
                    const maxOutput = autoMaxOutputTokens(contextWindow)
                    const safety = Math.max(1024, Math.floor(contextWindow / 10))
                    const maxInput = Math.max(0, contextWindow - maxOutput - safety)
                    return (
                      <Alert
                        type="info"
                        showIcon
                        style={{ marginBottom: 16 }}
                        message={t('settings.autoTokenBudget', 'Automatic token budget')}
                        description={t('settings.autoTokenBudgetSummary', {
                          output: maxOutput.toLocaleString(),
                          safety: safety.toLocaleString(),
                          input: maxInput.toLocaleString(),
                        })}
                      />
                    )
                  }}
                </Form.Item>
                <Row gutter={16}>
                  <Col xs={24} sm={8}>
                    <Form.Item
                      label={t('settings.topP')}
                      name="llm_top_p"
                      tooltip="Nucleus sampling, use with temperature, 1.0=no limit"
                    >
                      <InputNumber min={0} max={1} step={0.1} style={{ width: '100%' }} />
                    </Form.Item>
                  </Col>
                  <Col xs={24} sm={8}>
                    <Form.Item
                      label={t('settings.frequencyPenalty')}
                      name="llm_frequency_penalty"
                      tooltip="Reduce token repetition, -2 to 2, 0=none"
                    >
                      <InputNumber min={-2} max={2} step={0.1} style={{ width: '100%' }} />
                    </Form.Item>
                  </Col>
                  <Col xs={24} sm={8}>
                    <Form.Item
                      label={t('settings.presencePenalty')}
                      name="llm_presence_penalty"
                      tooltip="Encourage new topics, -2 to 2, 0=none"
                    >
                      <InputNumber min={-2} max={2} step={0.1} style={{ width: '100%' }} />
                    </Form.Item>
                  </Col>
                </Row>
              </Card>
            ),
          },
          {
            key: 'llm-embedding',
            label: t('settings.embeddingConfig'),
            children: (
              <Card
                className="page-card settings-section"
                title={sectionTitle(t('settings.embeddingConfig'), t('settings.embeddingDesc', '向量化模型与并发配置'))}
              >
                <Row gutter={16}>
                  <Col xs={24} sm={12}>
                    <Form.Item label={t('settings.embeddingModel')} name="embedding_model">
                      <Input placeholder="text-embedding-3-small" />
                    </Form.Item>
                  </Col>
                  <Col xs={24} sm={12}>
                    <Form.Item
                      label={t('settings.embeddingBaseUrl')}
                      name="embedding_base_url"
                      tooltip="Leave empty to use LLM Base URL"
                    >
                      <Input placeholder="https://api.openai.com/v1" />
                    </Form.Item>
                  </Col>
                </Row>

                <Form.Item label={t('settings.embeddingApiKey')} name="embedding_api_key">
                  <Input.Password placeholder="Leave empty to use LLM API Key" />
                </Form.Item>
                <Form.Item noStyle shouldUpdate={(prev, next) => prev.embedding_api_key !== next.embedding_api_key}>
                  {({ getFieldValue }) => (
                    loadedConfig?.embedding_api_key_masked && !getFieldValue('embedding_api_key') ? (
                      <Alert
                        type="success"
                        showIcon
                        style={{ marginBottom: 16 }}
                        message={`${t('settings.embeddingApiKey')}: ${loadedConfig.embedding_api_key_masked}`}
                      />
                    ) : null
                  )}
                </Form.Item>

                <Row gutter={16}>
                  <Col xs={24} sm={12}>
                    <Form.Item
                      label={t('settings.embeddingDimensions')}
                      name="embedding_dimensions"
                      tooltip="0=use model default dimensions"
                    >
                      <InputNumber min={0} max={8192} step={128} style={{ width: '100%' }} />
                    </Form.Item>
                  </Col>
                  <Col xs={24} sm={12}>
                    <Form.Item
                      label={t('settings.embeddingConcurrent')}
                      name="embedding_concurrent"
                      tooltip={t('settings.embeddingConcurrentHelp')}
                      rules={[{ required: true, message: t('settings.embeddingConcurrentHelp') }]}
                    >
                      <InputNumber min={1} max={50} step={1} precision={0} style={{ width: '100%' }} />
                    </Form.Item>
                  </Col>
                </Row>
              </Card>
            ),
          },
          {
            key: 'llm-rag',
            label: t('settings.ragConfig'),
            children: (
              <Card
                className="page-card settings-section"
                title={sectionTitle(t('settings.ragConfig'), t('settings.ragDesc', '知识库分块与检索参数'))}
              >
                <Row gutter={16}>
                  <Col xs={24} sm={8}>
                    <Form.Item label={t('settings.chunkSize')} name="rag_chunk_size">
                      <InputNumber min={500} max={5000} step={100} style={{ width: '100%' }} />
                    </Form.Item>
                  </Col>
                  <Col xs={24} sm={8}>
                    <Form.Item
                      label={t('settings.chunkOverlap')}
                      name="rag_chunk_overlap"
                      tooltip="Overlap chars between chunks for context continuity"
                    >
                      <InputNumber min={0} max={1000} step={50} style={{ width: '100%' }} />
                    </Form.Item>
                  </Col>
                  <Col xs={24} sm={8}>
                    <Form.Item
                      label={t('settings.topK')}
                      name="rag_top_k"
                      tooltip="Number of most relevant chunks to retrieve"
                    >
                      <InputNumber min={1} max={50} style={{ width: '100%' }} />
                    </Form.Item>
                  </Col>
                </Row>
              </Card>
            ),
          },
        ]}
      />

      <div className="settings-actions">
        <span className="settings-actions-hint">{t('settings.llmActionsHint', '保存后配置将按作用域生效，建议先测试连接')}</span>
        <div className="settings-actions-left">
          <Button type="primary" htmlType="submit" loading={saving} icon={<SafetyCertificateOutlined />}>
            {t('settings.saveConfig')}
          </Button>
          <Tooltip title="Send a test message to verify the LLM connection">
            <Button
              icon={<ThunderboltOutlined />}
              loading={testing}
              onClick={() => handleTestConnection()}
            >
              {t('settings.testConnection')}
            </Button>
          </Tooltip>
          {currentProvider?.value === 'sec_llm' && (
            <Tooltip title="使用当前所选模型、默认思考行为、流式开关与扫描输出预算审计合成代码并验证 JSON。可能耗时数分钟，不发送项目源码，不代表完整项目压力测试。">
              <Button loading={testing} onClick={() => handleTestConnection('scan')}>扫描式测试</Button>
            </Tooltip>
          )}
          <Tooltip title="测试 Embedding/RAG 向量服务是否可用">
            <Button
              icon={<ThunderboltOutlined />}
              loading={testingEmb}
              onClick={handleTestEmbedding}
            >
              测试 Embedding
            </Button>
          </Tooltip>
        </div>
      </div>
    </Form>
  )
}

// 认证设置组件（栅格布局 + 卡片分区）
function AuthSettingsTab({ authSettings }: { authSettings: any }) {
  const { t } = useTranslation()
  const [form] = Form.useForm()
  const [saving, setSaving] = useState(false)

  // 监听开关状态：关闭时淡化对应卡片内容
  const ldapEnabled = Form.useWatch('ldap_enabled', form)
  const oauthEnabled = Form.useWatch('oauth_enabled', form)
  const twoFaEnabled = Form.useWatch('two_fa_enabled', form)

  useEffect(() => {
    if (authSettings) {
      form.setFieldsValue({
        local_enabled: authSettings.local?.enabled ?? true,
        ldap_enabled: authSettings.ldap?.enabled ?? false,
        ldap_server: authSettings.ldap?.server || '',
        ldap_port: authSettings.ldap?.port ?? 389,
        ldap_base_dn: authSettings.ldap?.base_dn || '',
        ldap_bind_dn: authSettings.ldap?.bind_dn || '',
        ldap_bind_pass: '',
        ldap_use_tls: authSettings.ldap?.use_tls ?? false,
        oauth_enabled: authSettings.oauth?.enabled ?? false,
        google_client_id: authSettings.oauth?.google_client_id || '',
        ms_client_id: authSettings.oauth?.ms_client_id || '',
        two_fa_enabled: authSettings.two_fa?.enabled ?? false,
        totp_enabled: authSettings.two_fa?.totp_enabled ?? true,
        email_2fa_enabled: authSettings.two_fa?.email_enabled ?? true,
        smtp_host: authSettings.smtp?.host || '',
        smtp_port: authSettings.smtp?.port ?? 587,
        smtp_user: authSettings.smtp?.user || '',
        smtp_from: authSettings.smtp?.from || '',
        smtp_password: '',
      })
    }
  }, [authSettings, form])

  const handleSave = async (values: any) => {
    setSaving(true)
    try {
      await systemAPI.updateAuthSettings(values)
      message.success(t('common.success'))
    } catch {
      message.error(t('common.error'))
    } finally {
      setSaving(false)
    }
  }

  return (
    <Form form={form} layout="vertical" onFinish={handleSave}>
      <SettingsShell
        groups={[
          {
            key: 'auth-local',
            label: t('settings.localAuth'),
            children: (
              <Card
                className="page-card settings-section settings-section--toggle"
                title={sectionTitle(t('settings.localAuth'), t('settings.localAuthDesc', '使用平台内置账号密码登录'))}
                extra={
                  <Form.Item name="local_enabled" valuePropName="checked" noStyle>
                    <Switch />
                  </Form.Item>
                }
              />
            ),
          },
          {
            key: 'auth-ldap',
            label: t('settings.ldapAuth'),
            children: (
              <Card
                className={`page-card settings-section${ldapEnabled ? '' : ' settings-section--off'}`}
                title={sectionTitle(t('settings.ldapAuth'), t('settings.ldapAuthDesc', '连接企业 LDAP / AD 目录服务'))}
                extra={
                  <Form.Item name="ldap_enabled" valuePropName="checked" noStyle>
                    <Switch />
                  </Form.Item>
                }
              >
                <Row gutter={16}>
                  <Col xs={24} sm={16}>
                    <Form.Item label={t('settings.ldapServer')} name="ldap_server">
                      <Input placeholder="ldap://example.com" />
                    </Form.Item>
                  </Col>
                  <Col xs={24} sm={8}>
                    <Form.Item label={t('settings.port')} name="ldap_port">
                      <InputNumber min={1} max={65535} style={{ width: '100%' }} />
                    </Form.Item>
                  </Col>
                </Row>
                <Form.Item label={t('settings.baseDn')} name="ldap_base_dn">
                  <Input placeholder="dc=example,dc=com" />
                </Form.Item>
                <Row gutter={16}>
                  <Col xs={24} sm={12}>
                    <Form.Item label="Bind DN" name="ldap_bind_dn">
                      <Input placeholder="cn=readonly,dc=example,dc=com" />
                    </Form.Item>
                  </Col>
                  <Col xs={24} sm={12}>
                    <Form.Item label="Bind Password" name="ldap_bind_pass">
                      <Input.Password placeholder={t('settings.leaveEmptyNotModify', '留空表示不修改')} />
                    </Form.Item>
                  </Col>
                </Row>
                <Form.Item label={t('settings.enableTls')} name="ldap_use_tls" valuePropName="checked">
                  <Switch />
                </Form.Item>
              </Card>
            ),
          },
          {
            key: 'auth-oauth',
            label: t('settings.oauthAuth'),
            children: (
              <Card
                className={`page-card settings-section${oauthEnabled ? '' : ' settings-section--off'}`}
                title={sectionTitle(t('settings.oauthAuth'), t('settings.oauthAuthDesc', 'Google / Microsoft 第三方登录'))}
                extra={
                  <Form.Item name="oauth_enabled" valuePropName="checked" noStyle>
                    <Switch />
                  </Form.Item>
                }
              >
                <Row gutter={16}>
                  <Col xs={24} sm={12}>
                    <Form.Item label="Google Client ID" name="google_client_id">
                      <Input placeholder="Google OAuth Client ID" />
                    </Form.Item>
                  </Col>
                  <Col xs={24} sm={12}>
                    <Form.Item label="Google Client Secret" name="google_client_secret">
                      <Input.Password placeholder="Leave empty to keep the saved secret" />
                    </Form.Item>
                  </Col>
                </Row>
                <Row gutter={16}>
                  <Col xs={24} sm={12}>
                    <Form.Item label="Microsoft Client ID" name="ms_client_id">
                      <Input placeholder="Microsoft OAuth Client ID" />
                    </Form.Item>
                  </Col>
                  <Col xs={24} sm={12}>
                    <Form.Item label="Microsoft Client Secret" name="ms_client_secret">
                      <Input.Password placeholder="Leave empty to keep the saved secret" />
                    </Form.Item>
                  </Col>
                </Row>
              </Card>
            ),
          },
          {
            key: 'auth-2fa',
            label: t('settings.twoFa'),
            children: (
              <Card
                className={`page-card settings-section${twoFaEnabled ? '' : ' settings-section--off'}`}
                title={sectionTitle(t('settings.twoFa'), t('settings.twoFaDesc', 'TOTP 与邮箱验证码双因素认证'))}
                extra={
                  <Form.Item name="two_fa_enabled" valuePropName="checked" noStyle>
                    <Switch />
                  </Form.Item>
                }
              >
                <Row gutter={16}>
                  <Col xs={24} sm={12}>
                    <Form.Item label={t('settings.totp')} name="totp_enabled" valuePropName="checked">
                      <Switch />
                    </Form.Item>
                  </Col>
                  <Col xs={24} sm={12}>
                    <Form.Item label={t('settings.emailCode')} name="email_2fa_enabled" valuePropName="checked">
                      <Switch />
                    </Form.Item>
                  </Col>
                </Row>
              </Card>
            ),
          },
          {
            key: 'auth-smtp',
            label: t('settings.smtpConfig'),
            children: (
              <Card
                className="page-card settings-section"
                title={sectionTitle(t('settings.smtpConfig'), t('settings.smtpDesc', '邮件发送服务（用于邮箱验证码）'))}
              >
                <Row gutter={16}>
                  <Col xs={24} sm={12}>
                    <Form.Item label={t('settings.smtpServer')} name="smtp_host">
                      <Input placeholder="smtp.example.com" />
                    </Form.Item>
                  </Col>
                  <Col xs={24} sm={8}>
                    <Form.Item label={t('settings.port')} name="smtp_port">
                      <InputNumber min={1} max={65535} style={{ width: '100%' }} />
                    </Form.Item>
                  </Col>
                </Row>
                <Row gutter={16}>
                  <Col xs={24} sm={12}>
                    <Form.Item label={t('settings.username')} name="smtp_user">
                      <Input placeholder="noreply@example.com" />
                    </Form.Item>
                  </Col>
                  <Col xs={24} sm={12}>
                    <Form.Item label="From" name="smtp_from">
                      <Input placeholder="noreply@example.com" />
                    </Form.Item>
                  </Col>
                </Row>
                <Form.Item label={t('settings.password')} name="smtp_password">
                  <Input.Password placeholder={t('settings.leaveEmptyNotModify', '留空表示不修改')} />
                </Form.Item>
              </Card>
            ),
          },
        ]}
      />

      <div className="settings-actions">
        <span className="settings-actions-hint">{t('settings.authActionsHint', '修改认证配置后保存即时生效')}</span>
        <Button type="primary" htmlType="submit" loading={saving} icon={<SafetyCertificateOutlined />}>
          {t('settings.saveSettings')}
        </Button>
      </div>
    </Form>
  )
}

// Git 凭证管理组件（每用户独立，加密存储）
function GitCredentialsTab() {
  const { t } = useTranslation()
  const [credentials, setCredentials] = useState<any[]>([])
  const [loading, setLoading] = useState(true)
  const [modalOpen, setModalOpen] = useState(false)
  const [editing, setEditing] = useState<any>(null)
  const [form] = Form.useForm()
  const [testForm] = Form.useForm()
  const [saving, setSaving] = useState(false)
  const [testModalOpen, setTestModalOpen] = useState(false)
  const [testingCredential, setTestingCredential] = useState<any>(null)
  const [testingCredentialLoading, setTestingCredentialLoading] = useState(false)

  useEffect(() => {
    loadCredentials()
  }, [])

  const loadCredentials = async () => {
    setLoading(true)
    try {
      const res: any = await gitCredentialAPI.list()
      setCredentials(res?.items || [])
    } catch {
      // The shared API interceptor reports the request error.
    } finally {
      setLoading(false)
    }
  }

  const handleCreate = () => {
    setEditing(null)
    form.resetFields()
    setModalOpen(true)
  }

  const handleEdit = (record: any) => {
    setEditing(record)
    form.setFieldsValue({
      platform: record.platform,
      base_url: record.base_url,
      username: record.username,
      token: '', // 编辑时不回显 token
    })
    setModalOpen(true)
  }

  const handleDelete = async (id: string) => {
    try {
      await gitCredentialAPI.delete(id)
      message.success(t('common.success'))
      loadCredentials()
    } catch {
      // The shared API interceptor reports the request error.
    }
  }

  const handleOpenTest = (record: any) => {
    setTestingCredential(record)
    testForm.resetFields()
    setTestModalOpen(true)
  }

  const handleCredentialTest = async () => {
    if (!testingCredential?.id) return
    try {
      const values = await testForm.validateFields()
      setTestingCredentialLoading(true)
      const res: any = await gitCredentialAPI.test(testingCredential.id, { repo_url: values.repo_url })
      const branches = Array.isArray(res?.items) ? res.items.slice(0, 5).join(', ') : ''
      message.success(branches ? `${t('settings.credVerifySuccessWithBranch', '凭证验证成功，读取到分支：')}${branches}` : t('settings.credVerifySuccess', '凭证验证成功'))
      setTestModalOpen(false)
    } catch (err: any) {
      message.error(err?.response?.data?.message || t('settings.credVerifyFailed', '凭证验证失败'))
    } finally {
      setTestingCredentialLoading(false)
    }
  }

  const handleSubmit = async () => {
    try {
      const values = await form.validateFields()
      setSaving(true)
      if (editing) {
        const updateData: any = {}
        if (values.token) updateData.token = values.token
        if (values.base_url !== undefined) updateData.base_url = values.base_url
        if (values.username !== undefined) updateData.username = values.username
        await gitCredentialAPI.update(editing.id, updateData)
      } else {
        await gitCredentialAPI.create(values)
      }
      message.success(t('common.success'))
      setModalOpen(false)
      loadCredentials()
    } catch {
      // Validation and request errors are presented by the form or API interceptor.
    } finally {
      setSaving(false)
    }
  }

  const platformLabels: Record<string, string> = {
    github: 'GitHub',
    gitlab: 'GitLab',
    gitea: 'Gitea',
  }

  const platformColors: Record<string, string> = {
    github: 'black',
    gitlab: 'orange',
    gitea: 'green',
  }

  return (
    <div>
      <Alert
        message={t('settings.gitCredentialsHint')}
        type="info"
        showIcon
        style={{ marginBottom: 16 }}
      />
      <Card
        className="page-card"
        title={
          <Space>
            <KeyOutlined />
            {t('settings.gitCredentials')}
          </Space>
        }
        extra={
          <Button type="primary" icon={<PlusOutlined />} onClick={handleCreate}>
            {t('common.create')}
          </Button>
        }
      >
        <Table
          loading={loading}
          dataSource={credentials}
          rowKey="id"
          pagination={false}
          columns={[
            {
              title: t('settings.gitPlatform'),
              dataIndex: 'platform',
              key: 'platform',
              width: 120,
              render: (v: string) => <Tag color={platformColors[v] || 'default'}>{platformLabels[v] || v}</Tag>,
            },
            {
              title: 'Token',
              dataIndex: 'token_masked',
              key: 'token_masked',
              width: 150,
              render: (v: string) => <code>{v || '****'}</code>,
            },
            {
              title: t('settings.gitBaseURL'),
              dataIndex: 'base_url',
              key: 'base_url',
              render: (v: string) => v ? <span className="table-sub-text">{v}</span> : <Tag>{t('settings.officialDefault', '官方默认')}</Tag>,
            },
            { title: t('settings.username'), dataIndex: 'username', key: 'username', width: 120, render: (v: string) => <span className="table-sub-text">{v}</span> },
            {
              title: t('common.edit'),
              key: 'action',
              width: 170,
              render: (_: any, r: any) => (
                <Space>
                  <Button size="small" icon={<ThunderboltOutlined />} onClick={() => handleOpenTest(r)} />
                  <Button size="small" icon={<EditOutlined />} onClick={() => handleEdit(r)} />
                  <Popconfirm title={t('common.delete') + '?'} onConfirm={() => handleDelete(r.id)}>
                    <Button size="small" danger icon={<DeleteOutlined />} />
                  </Popconfirm>
                </Space>
              ),
            },
          ]}
        />
      </Card>

      <Modal
        title={editing ? t('common.edit') + ' ' + platformLabels[editing.platform] : t('common.create')}
        open={modalOpen}
        onOk={handleSubmit}
        onCancel={() => setModalOpen(false)}
        confirmLoading={saving}
        width={500}
      >
        <Form form={form} layout="vertical">
          <Form.Item
            name="platform"
            label={t('settings.gitPlatform')}
            rules={[{ required: true }]}
          >
            <Select
              disabled={!!editing}
              options={[
                { value: 'github', label: 'GitHub' },
                { value: 'gitlab', label: 'GitLab' },
                { value: 'gitea', label: 'Gitea' },
              ]}
              placeholder={t('settings.gitPlatform')}
            />
          </Form.Item>
          <Form.Item noStyle shouldUpdate={(prev, cur) => prev.platform !== cur.platform}>
            {({ getFieldValue }) => {
              const platform = getFieldValue('platform')
              if (platform === 'gitea' || platform === 'gitlab') {
                return (
                  <Form.Item
                    name="base_url"
                    label={t('settings.gitBaseURL')}
                    tooltip={t('settings.selfHostedUrlTooltip', '自托管平台的访问地址，GitHub 官方可留空')}
                  >
                    <Input placeholder="https://gitlab.example.com" />
                  </Form.Item>
                )
              }
              return null
            }}
          </Form.Item>
          <Form.Item name="username" label={t('settings.username')}>
            <Input placeholder={t('settings.gitUserOptional', 'Git 用户名（可选）')} />
          </Form.Item>
          <Form.Item
            name="token"
            label="API Token / PAT"
            rules={[{ required: !editing, message: t('settings.pleaseInputToken', '请输入 Token') }]}
            tooltip="Personal Access Token，将加密存储"
            extra={editing ? t('settings.leaveEmptyNotModifyToken', '留空表示不修改 Token') : undefined}
          >
            <Input.Password placeholder="ghp_xxxx / glpat-xxxx" />
          </Form.Item>
          <Alert
            message={t('settings.gitTokenSecurity')}
            type="warning"
            showIcon
          />
        </Form>
      </Modal>

      <Modal
        title={t('settings.testGitCred', '测试 Git 凭证')}
        open={testModalOpen}
        onOk={handleCredentialTest}
        onCancel={() => setTestModalOpen(false)}
        confirmLoading={testingCredentialLoading}
        width={560}
      >
        <Form form={testForm} layout="vertical">
          <Alert
            message={t('settings.testGitCredDesc', '请输入一个使用该凭证访问的仓库地址，系统会尝试读取远端分支。')}
            type="info"
            showIcon
            style={{ marginBottom: 16 }}
          />
          <Form.Item
            name="repo_url"
            label={t('settings.repoUrl', '仓库地址')}
            rules={[{ required: true, message: t('settings.pleaseFillRepoUrl', '请填写仓库地址') }]}
          >
            <Input placeholder="https://github.com/user/repo.git" />
          </Form.Item>
        </Form>
      </Modal>
    </div>
  )
}

// 沙箱配置组件
const mergeSandboxToolVersions = (currentRows: any[] = [], checkedRows: any[] = []) => {
  const currentByName = new Map(currentRows.map((row: any) => [row.name, row]))
  const checkedByName = new Map(checkedRows.map((row: any) => [row.name, row]))
  const names = Array.from(new Set([...currentByName.keys(), ...checkedByName.keys()]))
  return names.map((name) => {
    const current: any = currentByName.get(name) || {}
    const checked: any = checkedByName.get(name) || {}
    return {
      ...checked,
      ...current,
      name,
      current: current.current || checked.current || '',
      latest: checked.latest || current.latest || '',
      source: checked.source || current.source || '',
      current_error: current.current_error || checked.current_error || '',
      error: checked.error || current.error || '',
    }
  })
}

const sandboxToolVersionState = (row: any) => {
  if (row?.current_error || !row?.current) return 'current_unknown'
  if (row?.error) return 'latest_unknown'
  if (!row?.latest) return 'installed'
  const current = String(row.current).replace(/^v/i, '')
  const latest = String(row.latest).replace(/^v/i, '')
  if (current === latest) return 'up_to_date'
  if (row?.status === 'ahead') return 'ahead'
  return 'update_available'
}

export function SandboxTab() {
  const { t } = useTranslation()
  const { user } = useAuthStore()
  const isSuperAdmin = user?.role === 'super_admin'
  const [status, setStatus] = useState<any>(null)
  const [loading, setLoading] = useState(false)
  const [testing, setTesting] = useState(false)
  const [testResult, setTestResult] = useState<any>(null)
  const [versions, setVersions] = useState<any[]>([])
  const [checkingVersions, setCheckingVersions] = useState(false)
  const [updateStatus, setUpdateStatus] = useState<any>(null)
  const [startingUpdate, setStartingUpdate] = useState(false)
  const [updatingDB, setUpdatingDB] = useState(false)
  const [sandboxTimeout, setSandboxTimeout] = useState(120)
  const [savingTimeout, setSavingTimeout] = useState(false)

  const buildRunning = ['queued', 'checking', 'building', 'testing', 'publishing'].includes(updateStatus?.state)

  const loadStatus = async () => {
    setLoading(true)
    try {
      const res: any = await systemAPI.getSandboxStatus()
      setStatus(res)
      if (Number(res?.timeout) > 0) setSandboxTimeout(Number(res.timeout))
      if (res?.image_update) setUpdateStatus(res.image_update)
      if (Array.isArray(res?.tool_versions)) {
        setVersions(mergeSandboxToolVersions(res.tool_versions, res?.image_update?.versions || []))
      }
    } catch {
      message.error(t('common.error'))
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    loadStatus()
  }, [])

  useEffect(() => {
    if (!isSuperAdmin || !buildRunning) return
    const timer = window.setInterval(async () => {
      try {
        const res: any = await systemAPI.getSandboxUpdateStatus()
        setUpdateStatus(res)
        if (Array.isArray(res?.versions) && res.versions.length > 0) {
          setVersions((current) => mergeSandboxToolVersions(current, res.versions))
        }
        if (res?.state === 'succeeded') {
          message.success(t('settings.sandboxUpdateSuccess', 'Sandbox 镜像更新成功'))
          loadStatus()
        } else if (res?.state === 'failed') {
          message.error(t('settings.sandboxUpdateFailed', 'Sandbox 镜像构建或测试失败'))
        }
      } catch {
        // Polling will retry while the sandbox image update is still in progress.
      }
    }, 2500)
    return () => window.clearInterval(timer)
  }, [buildRunning, isSuperAdmin])

  useEffect(() => {
    if (!status?.trivy_db?.running) return
    const timer = window.setInterval(loadStatus, 4000)
    return () => window.clearInterval(timer)
  }, [status?.trivy_db?.running])

  const handleCheckVersions = async () => {
    setCheckingVersions(true)
    try {
      const res: any = await systemAPI.getSandboxToolVersions()
      setVersions(res?.versions || [])
      if (!res?.success) message.warning(res?.error || t('common.error'))
    } catch {
      message.error(t('common.error'))
    } finally {
      setCheckingVersions(false)
    }
  }

  const handleStartUpdate = async () => {
    setStartingUpdate(true)
    try {
      const res: any = await systemAPI.startSandboxUpdate()
      setUpdateStatus(res?.status)
      message.info(t('settings.sandboxUpdateStarted', '已开始后台构建，页面将自动刷新状态'))
    } catch (err: any) {
      message.error(err?.response?.data?.message || t('settings.sandboxUpdateFailed', 'Sandbox 更新启动失败'))
    } finally {
      setStartingUpdate(false)
    }
  }

  const handleUpdateTrivyDB = async () => {
    setUpdatingDB(true)
    try {
      await systemAPI.updateTrivyDB()
      message.info(t('settings.trivyDBUpdateStarted', 'Trivy DB 更新已启动'))
      window.setTimeout(loadStatus, 3000)
    } catch (err: any) {
      message.error(err?.response?.data?.message || t('common.error'))
    } finally {
      setUpdatingDB(false)
    }
  }

  const handleSaveTimeout = async () => {
    setSavingTimeout(true)
    try {
      const res: any = await systemAPI.updateSandboxSettings({ timeout: sandboxTimeout })
      setStatus((current: any) => ({ ...current, timeout: res?.timeout || sandboxTimeout }))
      message.success(t('settings.sandboxTimeoutSaved', '沙箱超时时长已保存并立即生效'))
    } catch (err: any) {
      message.error(err?.response?.data?.message || t('common.error'))
    } finally {
      setSavingTimeout(false)
    }
  }

  const handleTest = async () => {
    setTesting(true)
    setTestResult(null)
    try {
      const res: any = await systemAPI.testSandbox()
      setTestResult(res)
      if (res.success) {
        message.success(t('settings.sandboxTestSuccess'))
      } else {
        message.error(t('settings.sandboxTestFailed'))
      }
    } catch (err: any) {
      setTestResult({ success: false, error: err?.response?.data?.message || err.message })
      message.error(t('settings.sandboxTestFailed'))
    } finally {
      setTesting(false)
    }
  }

  const versionStates = versions.map(sandboxToolVersionState)
  const unknownCurrentCount = versionStates.filter((state) => state === 'current_unknown').length
  const updateAvailableCount = versionStates.filter((state) => state === 'update_available').length
  const latestCheckFailedCount = versionStates.filter((state) => state === 'latest_unknown').length
  const latestChecked = versions.some((row) => row?.latest || row?.error)

  const renderToolVersionStatus = (_: any, row: any) => {
    switch (sandboxToolVersionState(row)) {
      case 'current_unknown':
        return <Tooltip title={row.current_error}><StatusPill status="failed" label={t('settings.versionUnknown', '当前版本未知')} /></Tooltip>
      case 'latest_unknown':
        return <Tooltip title={row.error}><StatusPill status="failed" label={t('settings.versionCheckFailed', '检查失败')} /></Tooltip>
      case 'update_available':
        return <StatusPill status="warning" label={t('settings.updateAvailable', '可更新')} />
      case 'ahead':
        return <StatusPill status="warning" label={t('settings.versionAhead', '当前版本较新')} />
      case 'up_to_date':
        return <StatusPill status="completed" label={t('settings.upToDate', '已是最新版')} />
      default:
        return <StatusPill status="default" label={t('settings.installed', '已安装')} />
    }
  }

  return (
    <div className="space-y-5" style={{ maxWidth: 700 }}>
      <Card
        className="page-card"
        title={t('settings.sandboxStatus')}
        extra={
          <Space>
            <Button onClick={loadStatus} loading={loading}>
              {t('common.refresh', '刷新')}
            </Button>
            <Button type="primary" onClick={handleTest} loading={testing} disabled={!status?.available}>
              {t('settings.sandboxTest')}
            </Button>
          </Space>
        }
      >
        <Descriptions column={1} bordered size="small">
          <Descriptions.Item label={t('settings.sandboxAvailable')}>
            {status?.available ? (
              <StatusPill status="completed" label={t('settings.sandboxAvailableYes')} />
            ) : (
              <StatusPill status="failed" label={t('settings.sandboxAvailableNo')} />
            )}
          </Descriptions.Item>
          <Descriptions.Item label={t('settings.sandboxDiagnosis')}>
            {status?.diagnosis || '-'}
          </Descriptions.Item>
          <Descriptions.Item label={t('settings.sandboxImage')}>
            {status?.image || '-'}
          </Descriptions.Item>
          <Descriptions.Item label={t('settings.sandboxMemory')}>
            {status?.memory_limit || '-'}
          </Descriptions.Item>
          <Descriptions.Item label={t('settings.sandboxCPU')}>
            {status?.cpu_limit || '-'}
          </Descriptions.Item>
          <Descriptions.Item label={t('settings.sandboxTimeout')}>
            {status?.timeout || '-'}s
          </Descriptions.Item>
          <Descriptions.Item label={t('settings.sandboxRuntimeMode', '运行方式')}>
            {status?.runtime_mode === 'ephemeral_per_command'
              ? t('settings.sandboxEphemeralMode', '按需启动临时容器，执行后自动删除')
              : status?.runtime_mode || '-'}
          </Descriptions.Item>
          <Descriptions.Item label={t('settings.trivyDBStatus', 'Trivy DB')}>
            <Space direction="vertical" size={0}>
              <span>
                {status?.trivy_db?.running
                  ? <StatusPill status="running" label={t('settings.updating', '更新中')} />
                  : status?.trivy_db?.error || status?.trivy_db?.stale
                    ? <StatusPill status="failed" label={t('common.failed', '失败')} />
                    : <StatusPill status="completed" label={t('common.ready', '就绪')} />}
              </span>
              <span>{t('settings.downloadedAt', '下载时间')}: {status?.trivy_db?.downloaded_at || '-'}</span>
              {status?.trivy_db?.error && <span style={{ color: '#cf1322' }}>{status.trivy_db.error}</span>}
              {status?.trivy_db?.stale && <span style={{ color: '#cf1322' }}>{t('settings.trivyDBStale', '数据库超过 26 小时未更新')}</span>}
            </Space>
          </Descriptions.Item>
        </Descriptions>
      </Card>

      {isSuperAdmin && (
        <Card title={t('settings.sandboxRuntimeSettings', 'Sandbox 运行参数')} className="page-card" size="small">
          <Space wrap align="start">
            <div>
              <div className="mb-1 text-sm font-medium">
                {t('settings.sandboxTimeout', '沙箱超时时长')}（SANDBOX_TIMEOUT）
              </div>
              <InputNumber
                min={Number(status?.timeout_min || 30)}
                max={Number(status?.timeout_max || 3600)}
                step={30}
                value={sandboxTimeout}
                addonAfter={t('common.seconds', '秒')}
                onChange={(value) => setSandboxTimeout(Number(value || status?.timeout_min || 30))}
                style={{ width: 180 }}
              />
            </div>
            <Button type="primary" loading={savingTimeout} onClick={handleSaveTimeout} style={{ marginTop: 25 }}>
              {t('common.save', '保存')}
            </Button>
          </Space>
          <Alert
            className="mt-3"
            type="info"
            showIcon
            message={t('settings.sandboxTimeoutHint', '保存后，后续启动的外部扫描工具立即使用新时长；已经运行中的单个工具保持原截止时间。')}
          />
        </Card>
      )}

      {isSuperAdmin && (
        <Card
          title={t('settings.sandboxMaintenance', 'Sandbox 工具与镜像更新')}
          className="page-card mt-4"
          extra={
            <Space wrap>
              <Popconfirm
                title={t('settings.confirmSandboxUpdate', '将下载最新版工具并在后台构建、测试和发布镜像，是否继续？')}
                onConfirm={handleStartUpdate}
              >
                <Button type="primary" loading={startingUpdate || buildRunning} disabled={buildRunning}>
                  {t('settings.buildSandboxUpdate', '构建并发布更新')}
                </Button>
              </Popconfirm>
              <Button onClick={handleUpdateTrivyDB} loading={updatingDB || status?.trivy_db?.running}>
                {t('settings.updateTrivyDB', '立即更新 Trivy DB')}
              </Button>
            </Space>
          }
        >
          <Alert
            type={updateStatus?.state === 'failed' ? 'error' : updateStatus?.state === 'succeeded' ? 'success' : buildRunning ? 'info' : 'warning'}
            showIcon
            message={`${t('settings.buildStatus', '构建状态')}: ${updateStatus?.state || 'idle'}`}
            description={updateStatus?.error || updateStatus?.message || t('settings.noBuildRunning', '当前没有构建任务')}
          />

          {versions.length > 0 && (
            <Alert
              className="mt-4"
              showIcon
              type={unknownCurrentCount > 0 || latestCheckFailedCount > 0 || updateAvailableCount > 0 ? 'warning' : latestChecked ? 'success' : 'info'}
              message={
                unknownCurrentCount > 0
                  ? t('settings.currentVersionUnknownSummary', '{{count}} 个工具无法识别当前版本，请查看状态详情。', { count: unknownCurrentCount })
                  : latestCheckFailedCount > 0
                    ? t('settings.latestVersionFailedSummary', '{{count}} 个工具检查最新版失败。', { count: latestCheckFailedCount })
                    : updateAvailableCount > 0
                      ? t('settings.updateAvailableSummary', '发现 {{count}} 个工具可以更新。', { count: updateAvailableCount })
                      : latestChecked
                        ? t('settings.allToolsUpToDate', '所有工具均已是最新版。')
                        : t('settings.currentVersionsLoaded', '已读取当前镜像中的工具版本；点击“检查最新版本”可判断是否需要更新。')
              }
            />
          )}

          <TableToolbar
            right={
              <Button onClick={handleCheckVersions} loading={checkingVersions} disabled={buildRunning}>
                {t('settings.checkToolVersions', '检查最新版本')}
              </Button>
            }
          />

          {versions.length > 0 && (
            <Table
              size="small"
              pagination={false}
              rowKey="name"
              dataSource={versions}
              columns={[
                { title: t('settings.toolName', '工具'), dataIndex: 'name' },
                {
                  title: t('settings.currentVersion', '当前版本'),
                  dataIndex: 'current',
                  render: (v: string, row: any) => v
                    ? <code>{v}</code>
                    : <Tooltip title={row.current_error}><StatusPill status="failed" label={t('settings.notDetected', '未识别')} /></Tooltip>,
                },
                {
                  title: t('settings.latestVersion', '最新版本'),
                  dataIndex: 'latest',
                  render: (v: string, row: any) => v
                    ? <code>{v}</code>
                    : row.error
                      ? <Tooltip title={row.error}><StatusPill status="failed" label={t('common.failed', '失败')} /></Tooltip>
                      : <StatusPill status="default" label={t('settings.notChecked', '尚未检查')} />,
                },
                { title: t('settings.versionSource', '版本来源'), dataIndex: 'source' },
                { title: t('common.status', '状态'), render: renderToolVersionStatus },
              ]}
            />
          )}

          {updateStatus?.images?.length > 0 && (
            <Descriptions className="mt-4" column={1} size="small" bordered>
              <Descriptions.Item label={t('settings.retainedImages', '保留的版本镜像')}>
                {updateStatus.images.map((image: string) => <Tag key={image}>{image}</Tag>)}
              </Descriptions.Item>
            </Descriptions>
          )}

          {updateStatus?.log && (
            <pre style={{ marginTop: 16, maxHeight: 320, overflow: 'auto', background: '#111', color: '#ddd', padding: 12, borderRadius: 4, fontSize: 12, whiteSpace: 'pre-wrap' }}>
              {updateStatus.log}
            </pre>
          )}
        </Card>
      )}

      {testResult && (
        <Card title={t('settings.sandboxTestResult')} className="page-card mt-4" size="small">
          {testResult.success ? (
            <Alert
              message={t('settings.sandboxTestSuccess')}
              type="success"
              showIcon
              description={
                <div>
                  <div>stdout: <code>{testResult.stdout}</code></div>
                  <div>exit_code: {testResult.exit_code}</div>
                </div>
              }
            />
          ) : (
            <Alert
              message={t('settings.sandboxTestFailed')}
              type="error"
              showIcon
              description={testResult.error || testResult.stderr || 'Unknown error'}
            />
          )}
        </Card>
      )}

      <Card title={t('settings.sandboxHelp')} className="page-card" size="small">
        <div style={{ lineHeight: 1.8, color: '#666' }}>
          <p>{t('settings.sandboxHelpDesc')}</p>
          <ul style={{ paddingLeft: 20 }}>
            <li>{t('sandbox.descSemgrep', 'Semgrep - 多语言静态分析')}</li>
            <li>{t('sandbox.descBandit', 'Bandit - Python 安全扫描')}</li>
            <li>{t('sandbox.descGitleaks', 'Gitleaks - 密钥泄露检测')}</li>
            <li>{t('sandbox.descTrufflehog', 'TruffleHog - 密钥扫描')}</li>
            <li>{t('sandbox.descTrivy', 'Trivy - 依赖、IaC、密钥与许可证扫描')}</li>
            <li>{t('sandbox.descOsv', 'OSV-Scanner - 依赖漏洞扫描')}</li>
            <li>{t('sandbox.descNpm', 'npm audit - Node.js 依赖漏洞')}</li>
          </ul>
          <p>{t('settings.sandboxHelpBuild')}</p>
          <pre style={{ background: '#f5f5f5', padding: 12, borderRadius: 4, fontSize: 12 }}>
{`${t('settings.sandboxColdHelp', 'Sandbox 镜像保持冷态；扫描时按需创建隔离容器，完成后自动删除。')}
${t('settings.sandboxUpdateHelp', '超级管理员可在上方检查官方版本，并触发后台构建、测试和发布；仅保留最近三个成功版本。')}`}
          </pre>
        </div>
      </Card>
    </div>
  )
}
