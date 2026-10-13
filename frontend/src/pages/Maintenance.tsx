import { useEffect, useRef, useState } from 'react'
import { Alert, Button, Card, Descriptions, Form, Input, InputNumber, Modal, Space, Switch, Upload, message } from 'antd'
import { DatabaseOutlined, ReloadOutlined, ToolOutlined, UploadOutlined } from '@ant-design/icons'
import PageHeader from '@/components/PageHeader'
import { StatusPill } from '@/components/Pills'
import { systemAPI } from '@/lib/api'
import { useTranslation } from 'react-i18next'

export default function Maintenance() {
  const { t } = useTranslation()
  const [stats, setStats] = useState<any>(null)
  const [health, setHealth] = useState<any>(null)
  const [cleanupStats, setCleanupStats] = useState<any>(null)
  const [form] = Form.useForm()
  const [clearOpen, setClearOpen] = useState(false)
  const [clearForm] = Form.useForm()
  const [clearing, setClearing] = useState(false)
  const [clearError, setClearError] = useState('')
  const clearInFlight = useRef(false)

  const load = async () => {
    const [statsRes, healthRes, cleanupCfg, cleanupStatRes]: any[] = await Promise.all([
      systemAPI.databaseStats(),
      systemAPI.databaseHealth(),
      systemAPI.getCleanupConfig(),
      systemAPI.cleanupStats(),
    ])
    setStats(statsRes?.counts || {})
    setHealth(healthRes)
    setCleanupStats(cleanupStatRes)
    form.setFieldsValue(cleanupCfg)
  }

  useEffect(() => {
    load()
  }, [])

  const saveCleanup = async () => {
    const values = await form.validateFields()
    await systemAPI.updateCleanupConfig(values)
    message.success(t('maintenance.configSaved', '清理配置已保存'))
    load()
  }

  const runCleanup = async () => {
    const res: any = await systemAPI.runCleanup()
    message.success(t('maintenance.cleanedCount', '已清理 {{count}} 个扫描任务', { count: res.deleted_scan_tasks || 0 }))
    load()
  }

  const exportData = async () => {
    const data: any = await systemAPI.databaseExport()
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `aicr-export-${Date.now()}.json`
    a.click()
    URL.revokeObjectURL(url)
  }

  const importData = async (file: File) => {
    await systemAPI.databaseImportFile(file)
    message.success(t('maintenance.dataImported', '配置数据已导入'))
    load()
    return false
  }

  const clearData = async () => {
    if (clearInFlight.current) return
    clearInFlight.current = true
    setClearing(true)
    setClearError('')
    try {
      const values = await clearForm.validateFields()
      const result: any = await systemAPI.databaseClear(values)
      message.success(result?.message || t('maintenance.dataCleared', '数据已清理'))
      setClearOpen(false)
      clearForm.resetFields()
      load().catch(() => message.warning(t('maintenance.refreshAfterClearFailed', '数据已清理，但统计刷新失败，请点击刷新。')))
    } catch (error: any) {
      if (error?.errorFields) return
      setClearError(error?.response?.data?.message || error?.response?.data?.error || t('maintenance.clearFailed', '清理未完成，请检查连接并刷新任务状态后重试。'))
    } finally {
      clearInFlight.current = false
      setClearing(false)
    }
  }

  return (
    <div className="space-y-5">
      <PageHeader
        icon={<ToolOutlined />}
        title={t('maintenance.title', '系统维护')}
        description={t('maintenance.description', '系统维护与数据管理')}
        extra={<Button icon={<ReloadOutlined />} onClick={load}>{t('common.refresh', '刷新')}</Button>}
      />
      <Card
        className="page-card"
        title={t('maintenance.dbMaintenance', '数据库维护')}
      >
        <Descriptions column={3} bordered size="small">
          <Descriptions.Item label={t('maintenance.healthStatus', '健康状态')}>
            <StatusPill status={health?.ok ? 'completed' : 'failed'} label={health?.ok ? t('maintenance.normal', '正常') : t('maintenance.abnormal', '异常')} />
          </Descriptions.Item>
          <Descriptions.Item label={t('maintenance.projects', '项目')}>{stats?.projects || 0}</Descriptions.Item>
          <Descriptions.Item label={t('maintenance.scanTasks', '扫描任务')}>{stats?.scan_tasks || 0}</Descriptions.Item>
          <Descriptions.Item label={t('maintenance.findings', '发现')}>{stats?.findings || 0}</Descriptions.Item>
          <Descriptions.Item label={t('maintenance.rules', '规则')}>{stats?.audit_rules || 0}</Descriptions.Item>
          <Descriptions.Item label={t('maintenance.ruleSets', '规则集')}>{stats?.audit_rule_sets || 0}</Descriptions.Item>
          <Descriptions.Item label={t('maintenance.prompts', '提示词')}>{stats?.prompt_templates || 0}</Descriptions.Item>
          <Descriptions.Item label={t('maintenance.benchmarks', 'Benchmark')}>{stats?.benchmark_runs || 0}</Descriptions.Item>
          <Descriptions.Item label={t('maintenance.agentEvents', 'Agent 事件')}>{stats?.agent_events || 0}</Descriptions.Item>
        </Descriptions>
        <Space className="mt-4">
          <Button icon={<DatabaseOutlined />} onClick={exportData} disabled={clearing}>{t('maintenance.exportData', '导出配置数据')}</Button>
          <Upload beforeUpload={importData} showUploadList={false} accept=".json,application/json" disabled={clearing}>
            <Button icon={<UploadOutlined />} disabled={clearing}>{t('maintenance.importData', '导入配置数据')}</Button>
          </Upload>
          <Button danger loading={clearing} onClick={() => { setClearError(''); setClearOpen(true) }}>{t('maintenance.clearAnalysisData', '清理分析数据')}</Button>
        </Space>
      </Card>

      <Card className="page-card" title={t('maintenance.autoCleanup', '自动清理')} extra={<Button type="primary" icon={<ToolOutlined />} onClick={saveCleanup}>{t('maintenance.saveConfig', '保存配置')}</Button>}>
        <Form form={form} layout="vertical">
          <Form.Item name="enabled" label={t('maintenance.enableCleanup', '启用清理')} valuePropName="checked">
            <Switch />
          </Form.Item>
          <Form.Item
            name="delete_source_after_scan"
            label={t('maintenance.deleteSourceAfterScan', '扫描完成后删除上传源码')}
            valuePropName="checked"
            extra={t('maintenance.deleteSourceExtra', '仅影响 upload 类型项目；Git 仓库扫描使用临时克隆，完成后本来会自动清理。')}
          >
            <Switch />
          </Form.Item>
          <Space size="large">
            <Form.Item name="retain_completed_days" label={t('maintenance.retainCompletedDays', '保留已完成扫描（天）')} rules={[{ required: true }]}>
              <InputNumber min={1} max={3650} />
            </Form.Item>
            <Form.Item name="retain_failed_days" label={t('maintenance.retainFailedDays', '保留失败/取消扫描（天）')} rules={[{ required: true }]}>
              <InputNumber min={1} max={3650} />
            </Form.Item>
          </Space>
        </Form>
        <Alert
          type="info"
          showIcon
          message={t('maintenance.cleanupStatus', '当前可清理：已完成 {{completed}} 个，失败/取消 {{failed}} 个', { completed: cleanupStats?.eligible_completed || 0, failed: cleanupStats?.eligible_failed || 0 })}
        />
        <Button className="mt-4" danger onClick={runCleanup} disabled={clearing}>{t('maintenance.runCleanupNow', '立即执行清理')}</Button>
      </Card>

      <Modal title={t('maintenance.confirmClear', '确认清理')} open={clearOpen} onOk={clearData} confirmLoading={clearing} cancelButtonProps={{ disabled: clearing }} closable={!clearing} maskClosable={!clearing} keyboard={!clearing} onCancel={() => { if (!clearing) setClearOpen(false) }}>
        <Alert type="warning" showIcon message={t('maintenance.clearWarning', '此操作会取消运行和排队中的扫描，等待执行退出后清理扫描中心 Agent 任务、即时分析、漏洞发现及其调用链和修复建议：清理后页面不再展示，原始记录仍保留在数据库中。项目、忽略规则、扫描计划及配置不受影响；若等待退出超时，不会清理分析数据。请输入 CLEAR 确认。')} />
        {clearing && <Alert className="mt-3" type="info" showIcon message={t('maintenance.clearInProgress', '正在取消并等待扫描退出，然后清理数据，请勿重复提交。')} />}
        {clearError && <Alert className="mt-3" type="error" showIcon message={clearError} />}
        <Form form={clearForm} layout="vertical" className="mt-4">
          <Form.Item name="scope" label={t('maintenance.scope', '范围')} initialValue="analysis">
            <Input disabled />
          </Form.Item>
          <Form.Item name="confirm" label={t('maintenance.confirmText', '确认文本')} rules={[{ required: true }, { pattern: /^CLEAR$/, message: t('maintenance.enterClear', '请输入 CLEAR') }]}>
            <Input placeholder="CLEAR" disabled={clearing} />
          </Form.Item>
        </Form>
      </Modal>
    </div>
  )
}
