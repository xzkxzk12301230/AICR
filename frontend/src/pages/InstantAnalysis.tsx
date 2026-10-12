import { useEffect, useRef, useState } from 'react'
import { Alert, Button, Card, Descriptions, Form, Input, Modal, Select, Space, Table, Tag, message } from 'antd'
import { DeleteOutlined, DownloadOutlined, EyeOutlined, PlayCircleOutlined, ReloadOutlined, ThunderboltOutlined } from '@ant-design/icons'
import { instantAPI } from '@/lib/api'
import { useTranslation } from 'react-i18next'
import i18n from '@/i18n'
import PageHeader from '@/components/PageHeader'
import { TableToolbar } from '@/components/Pills'
import { DEFAULT_PAGE_SIZE_OPTIONS, useServerPagination } from '@/hooks/useServerPagination'

const SEVERITY_MAP: Record<string, { color: string; text: string }> = {
  critical: { color: 'red', text: i18n.t('instant.sev.critical', '严重') },
  high: { color: 'orange', text: i18n.t('instant.sev.high', '高危') },
  medium: { color: 'gold', text: i18n.t('instant.sev.medium', '中危') },
  low: { color: 'blue', text: i18n.t('instant.sev.low', '低危') },
  info: { color: 'default', text: i18n.t('instant.sev.info', '信息') },
}

function scannerColor(scanner?: string) {
  if (scanner === 'ai_llm') return 'purple'
  if (scanner?.startsWith('rule:')) return 'cyan'
  if (scanner) return 'geekblue'
  return 'default'
}

const ANALYSIS_STATUS_MAP: Record<string, { color: string; text: string }> = {
  running: { color: 'processing', text: i18n.t('instant.status.running', '分析中') },
  completed: { color: 'success', text: i18n.t('instant.status.completed', '已完成') },
  partial: { color: 'warning', text: i18n.t('instant.status.partial', '部分完成') },
  failed: { color: 'error', text: i18n.t('instant.status.failed', '失败') },
}

function analysisStatusMeta(status?: string) {
  return ANALYSIS_STATUS_MAP[status || ''] || { color: 'default', text: status || i18n.t('instant.status.unknown', '未知') }
}

function isInstantRunning(status?: string) {
  return status === 'running' || status === 'pending'
}

function parseInstantFindings(item: any) {
  if (Array.isArray(item?.findings)) return item.findings
  if (!item?.findings_json) return []
  try {
    const parsed = JSON.parse(item.findings_json)
    return Array.isArray(parsed) ? parsed : []
  } catch {
    return []
  }
}

function normalizeInstantResult(item: any) {
  if (!item) return null
  return { ...item, findings: parseInstantFindings(item) }
}

export default function InstantAnalysis() {
  const { t } = useTranslation()
  const [form] = Form.useForm()
  const [result, setResult] = useState<any>(null)
  const [history, setHistory] = useState<any[]>([])
  const [historyTotal, setHistoryTotal] = useState(0)
  const {
    page: historyPage,
    pageSize: historyPageSize,
    handlePageChange: handleHistoryPageChange,
  } = useServerPagination(20)
  const [loading, setLoading] = useState(false)
  const [pollingId, setPollingId] = useState('')
  const [detail, setDetail] = useState<any>(null)
  const pollTimerRef = useRef<number | null>(null)

  const loadHistory = async () => {
    const res: any = await instantAPI.history({ page: historyPage, page_size: historyPageSize })
    setHistory(res?.items || [])
    setHistoryTotal(res?.total || 0)
  }

  const stopPolling = () => {
    if (pollTimerRef.current) {
      window.clearTimeout(pollTimerRef.current)
      pollTimerRef.current = null
    }
  }

  const pollAnalysis = (id: string) => {
    stopPolling()
    setPollingId(id)
    const tick = async () => {
      try {
        const res: any = await instantAPI.get(id)
        const next = normalizeInstantResult(res)
        setResult(next)
        await loadHistory()
        if (isInstantRunning(next?.status)) {
          pollTimerRef.current = window.setTimeout(tick, 3000)
          return
        }
        setPollingId('')
        if (next?.status === 'failed') {
          message.error(t('instant.msg.failed', '即时分析失败'))
        } else if (next?.status === 'partial') {
          message.warning(t('instant.msg.partial', '即时分析完成，但 AI 分析返回警告'))
        } else {
          message.success(t('instant.msg.completed', '即时分析完成'))
        }
      } catch {
        setPollingId('')
        message.error(t('instant.msg.syncFailed', '同步即时分析结果失败'))
      }
    }
    pollTimerRef.current = window.setTimeout(tick, 1500)
  }

  useEffect(() => {
    loadHistory()
  }, [historyPage, historyPageSize])

  useEffect(() => stopPolling, [])

  const run = async () => {
    const values = await form.validateFields()
    setLoading(true)
    try {
      const res: any = await instantAPI.run(values)
      const next = normalizeInstantResult(res)
      setResult(next)
      message.success(t('instant.msg.started', '即时分析已加入历史，后台正在执行'))
      await loadHistory()
      if (isInstantRunning(next?.status) && next?.id) {
        pollAnalysis(next.id)
      }
    } finally {
      setLoading(false)
    }
  }

  const viewHistory = async (record: any) => {
    const next = normalizeInstantResult(record)
    setResult(next)
    if (isInstantRunning(record?.status) && record?.id) {
      pollAnalysis(record.id)
      return
    }
    stopPolling()
    setPollingId('')
  }

  const download = async (id: string, format: string) => {
    const blob: any = await instantAPI.downloadReport(id, format)
    const type = format === 'html' ? 'text/html' : format === 'pdf' ? 'application/pdf' : 'text/markdown'
    const url = URL.createObjectURL(new Blob([blob], { type }))
    const a = document.createElement('a')
    a.href = url
    a.download = `instant-${id}.${format === 'markdown' ? 'md' : format}`
    a.click()
    URL.revokeObjectURL(url)
  }

  const remove = async (id: string) => {
    await instantAPI.delete(id)
    message.success(t('instant.msg.deleted', '历史已删除'))
    loadHistory()
  }

  return (
    <div className="space-y-5">
      <PageHeader
        icon={<ThunderboltOutlined />}
        title={t('instant.title.main', '即时分析')}
        description={t('instant.page.desc', '粘贴代码片段，即刻获得 AI 审计结论')}
      />

      <Card className="page-card code-input">
        <Form form={form} layout="vertical">
          <TableToolbar
            left={(
              <Space size="middle" wrap>
                <Form.Item name="title" label={t('instant.field.title', '标题')} style={{ flex: 1, marginBottom: 0 }}>
                  <Input placeholder={t('instant.placeholder.optional', '可选')} />
                </Form.Item>
                <Form.Item name="language" label={t('instant.field.language', '语言')} initialValue="multi" style={{ width: 180, marginBottom: 0 }}>
                  <Select
                    options={[
                      { value: 'multi', label: t('instant.lang.multi', '多语言') },
                      { value: 'python', label: 'Python' },
                      { value: 'javascript', label: 'JavaScript' },
                      { value: 'typescript', label: 'TypeScript' },
                      { value: 'java', label: 'Java' },
                      { value: 'go', label: 'Go' },
                    ]}
                  />
                </Form.Item>
              </Space>
            )}
            right={(
              <Button type="primary" icon={<PlayCircleOutlined />} loading={loading} onClick={run}>
                {t('instant.btn.start', '开始分析')}
              </Button>
            )}
          />
          <Form.Item name="code" label={t('instant.field.code', '代码')} rules={[{ required: true }]}>
            <Input.TextArea rows={14} />
          </Form.Item>
        </Form>
      </Card>

      {result && (
        <Card
          className="page-card"
          title={(
            <Space>
              {t('instant.title.result', '分析结果')}
              <Tag color={analysisStatusMeta(result.status).color}>{analysisStatusMeta(result.status).text}</Tag>
              {pollingId === result.id && <Tag color="processing">{t('instant.tag.syncing', '自动同步中')}</Tag>}
            </Space>
          )}
        >
          {isInstantRunning(result.status) && (
            <Alert
              type="info"
              showIcon
              message={t('instant.alert.runningTitle', '分析已进入历史')}
              description={t('instant.alert.runningDesc', '后台分析完成后，这里会自动同步结果。')}
              style={{ marginBottom: 16 }}
            />
          )}
          {result.status === 'partial' && (
            <Alert
              type="warning"
              showIcon
              message={t('instant.alert.warningTitle', 'AI 分析警告')}
              description={result.summary}
              style={{ marginBottom: 16 }}
            />
          )}
          {result.status === 'failed' && (
            <Alert
              type="error"
              showIcon
              message={t('instant.alert.failedTitle', '即时分析失败')}
              description={result.summary}
              style={{ marginBottom: 16 }}
            />
          )}
          <Table
            rowKey={(_, index) => String(index)}
            dataSource={result.findings || []}
            pagination={false}
            columns={[
              {
                title: t('instant.table.severity', '严重程度'),
                dataIndex: 'severity',
                key: 'severity',
                render: (v: string) => (
                  <Tag color={SEVERITY_MAP[v]?.color || 'default'}>
                    {SEVERITY_MAP[v]?.text || v}
                  </Tag>
                ),
              },
              { title: t('instant.table.title', '标题'), dataIndex: 'title', key: 'title', className: 'table-main-link' },
              {
                title: t('instant.table.scanner', '扫描器'),
                dataIndex: 'scanner',
                key: 'scanner',
                width: 140,
                render: (v: string) => <Tag color={scannerColor(v)}>{v || 'unknown'}</Tag>,
              },
              {
                title: t('instant.table.line', '行'),
                dataIndex: 'line_number',
                key: 'line_number',
                width: 80,
                render: (v: number) => <span className="table-sub-text">{v ?? '-'}</span>,
              },
              {
                title: t('instant.table.code', '代码'),
                dataIndex: 'code_snippet',
                key: 'code_snippet',
                ellipsis: true,
                render: (v: string) => v ? <span className="table-sub-text">{v}</span> : '-',
              },
              {
                title: t('instant.table.action', '操作'),
                key: 'action',
                width: 90,
                render: (_: any, record: any) => (
                  <Button size="small" icon={<EyeOutlined />} onClick={() => setDetail(record)}>
                    详情
                  </Button>
                ),
              },
            ]}
          />
        </Card>
      )}

      <Card
        className="page-card"
        title={t('instant.title.history', '即时分析历史')}
        extra={<Button icon={<ReloadOutlined />} onClick={loadHistory} />}
      >
        <Table
          rowKey="id"
          dataSource={history}
          pagination={{
            current: historyPage,
            total: historyTotal,
            pageSize: historyPageSize,
            showSizeChanger: true,
            pageSizeOptions: DEFAULT_PAGE_SIZE_OPTIONS,
            onChange: handleHistoryPageChange,
          }}
          columns={[
            { title: t('instant.table.title', '标题'), dataIndex: 'title', key: 'title', className: 'table-main-link' },
            { title: t('instant.table.language', '语言'), dataIndex: 'language', key: 'language', width: 120 },
            {
              title: t('instant.table.status', '状态'),
              dataIndex: 'status',
              key: 'status',
              width: 110,
              render: (v: string) => <Tag color={analysisStatusMeta(v).color}>{analysisStatusMeta(v).text}</Tag>,
            },
            { title: t('instant.table.summary', '摘要'), dataIndex: 'summary', key: 'summary' },
            {
              title: t('instant.table.createdAt', '创建时间'),
              dataIndex: 'created_at',
              key: 'created_at',
              render: (v: string) => v ? <span className="table-sub-text">{new Date(v).toLocaleString('zh-CN')}</span> : '-',
            },
            {
              title: t('instant.table.action', '操作'),
              key: 'action',
              width: 330,
              render: (_: any, record: any) => {
                const running = isInstantRunning(record.status)
                return (
                  <Space>
                    <Button size="small" icon={<EyeOutlined />} onClick={() => viewHistory(record)}>{t('instant.btn.result', '结果')}</Button>
                    <Button size="small" disabled={running} icon={<DownloadOutlined />} onClick={() => download(record.id, 'markdown')}>MD</Button>
                    <Button size="small" disabled={running} icon={<DownloadOutlined />} onClick={() => download(record.id, 'html')}>HTML</Button>
                    <Button size="small" disabled={running} icon={<DownloadOutlined />} onClick={() => download(record.id, 'pdf')}>PDF</Button>
                    <Button size="small" danger icon={<DeleteOutlined />} onClick={() => remove(record.id)} />
                  </Space>
                )
              },
            },
          ]}
        />
      </Card>

      <Modal
        title={detail?.title || t('instant.title.detail', '漏洞详情')}
        open={!!detail}
        onCancel={() => setDetail(null)}
        footer={null}
        width={920}
      >
        {detail && (
          <div className="space-y-4">
            <Descriptions column={2} bordered size="small" className="page-descriptions">
              <Descriptions.Item label={t('instant.field.severity', '严重程度')}>
                <Tag color={SEVERITY_MAP[detail.severity]?.color || 'default'}>
                  {SEVERITY_MAP[detail.severity]?.text || detail.severity || '-'}
                </Tag>
              </Descriptions.Item>
              <Descriptions.Item label={t('instant.field.scanner', '扫描器')}>
                <Tag color={scannerColor(detail.scanner)}>{detail.scanner || 'unknown'}</Tag>
              </Descriptions.Item>
              <Descriptions.Item label={t('instant.field.category', '类别')}>{detail.category || '-'}</Descriptions.Item>
              <Descriptions.Item label="CWE">{detail.cwe || '-'}</Descriptions.Item>
              <Descriptions.Item label={t('instant.field.lineNumber', '行号')}>{detail.line_number || '-'}</Descriptions.Item>
              <Descriptions.Item label={t('instant.field.confidence', '置信度')}>
                {detail.confidence ? `${(detail.confidence * 100).toFixed(0)}%` : '-'}
              </Descriptions.Item>
            </Descriptions>

            <section>
              <h4 className="font-medium mb-2">{t('instant.field.desc', '漏洞描述')}</h4>
              <p className="text-gray-600 whitespace-pre-wrap">{detail.description || '-'}</p>
            </section>

            {detail.data_flow && (
              <section>
                <h4 className="font-medium mb-2">{t('instant.field.dataFlow', '数据流')}</h4>
                <p className="text-gray-600 whitespace-pre-wrap">{detail.data_flow}</p>
              </section>
            )}

            {(detail.function_code || detail.code_snippet) && (
              <section>
                <h4 className="font-medium mb-2">{t('instant.field.problemCode', '问题代码')}</h4>
                <pre className="bg-gray-900 text-gray-100 p-4 rounded-lg overflow-x-auto text-sm">
                  <code>{detail.function_code || detail.code_snippet}</code>
                </pre>
              </section>
            )}

            {detail.suggestion && (
              <section>
                <h4 className="font-medium mb-2">{t('instant.field.suggestion', '修复建议')}</h4>
                <p className="text-gray-600 whitespace-pre-wrap">{detail.suggestion}</p>
              </section>
            )}

            {detail.fix_code && (
              <section>
                <h4 className="font-medium mb-2">{t('instant.field.fixCode', '修复代码参考')}</h4>
                <pre className="bg-green-50 text-green-900 p-4 rounded-lg overflow-x-auto text-sm border border-green-200">
                  <code>{detail.fix_code}</code>
                </pre>
              </section>
            )}

            {detail.poc && (
              <section>
                <h4 className="font-medium mb-2">{t('instant.field.poc', 'POC / 验证方式')}</h4>
                <p className="text-gray-600 whitespace-pre-wrap">{detail.poc}</p>
              </section>
            )}
          </div>
        )}
      </Modal>
    </div>
  )
}
