import { useEffect, useState } from 'react'
import { Card, Table, Tag, Button, Space, message } from 'antd'
import { DownloadOutlined, FileTextOutlined } from '@ant-design/icons'
import { scanAPI } from '@/lib/api'
import { useTranslation } from 'react-i18next'
import PageHeader from '@/components/PageHeader'
import { PageStats } from '@/components/Pills'
import { DEFAULT_PAGE_SIZE_OPTIONS, useServerPagination } from '@/hooks/useServerPagination'

export default function Reports() {
  const { t } = useTranslation()
  const [loading, setLoading] = useState(true)
  const [scans, setScans] = useState<any[]>([])
  const [total, setTotal] = useState(0)
  const { page, pageSize, handlePageChange } = useServerPagination(10)

  useEffect(() => {
    loadScans()
  }, [page, pageSize])

  const loadScans = async () => {
    setLoading(true)
    try {
      const res: any = await scanAPI.list({ page, page_size: pageSize, status: 'completed' })
      setScans(res?.items || [])
      setTotal(res?.total || 0)
    } catch {
      // The shared API interceptor reports the request error.
    } finally {
      setLoading(false)
    }
  }

  const handleDownload = async (id: string, format: string) => {
    try {
      const res: any = await scanAPI.downloadReport(id, format)
      const typeMap: any = { json: 'application/json', html: 'text/html', pdf: 'application/pdf', markdown: 'text/markdown' }
      const extMap: any = { json: 'json', html: 'html', pdf: 'pdf', markdown: 'md' }
      const blob = new Blob([res], { type: typeMap[format] || 'text/markdown' })
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = `aicr-report-${id}.${extMap[format] || 'md'}`
      a.click()
      URL.revokeObjectURL(url)
      message.success(t('reports.downloadSuccess', '报告下载成功'))
    } catch {
      // The shared API interceptor reports the request error.
    }
  }

  const todayText = new Date().toDateString()
  const todayCount = scans.filter((s: any) => s?.created_at && new Date(s.created_at).toDateString() === todayText).length
  const hasSeverityData = scans.some((s: any) => s?.critical != null || s?.high != null)
  const highRiskCount = scans.filter((s: any) => (Number(s?.critical) || 0) + (Number(s?.high) || 0) > 0).length

  return (
    <div className="space-y-5">
      <PageHeader
        icon={<FileTextOutlined />}
        title={t('reports.title', '报告中心')}
        description={t('reports.page.desc', '生成与导出专业审计报告')}
      />

      <PageStats
        items={[
          { label: t('reports.stats.total', '报告总数'), value: total, tone: 'blue' },
          { label: t('reports.stats.today', '今日新增'), value: todayCount, tone: 'green' },
          ...(hasSeverityData
            ? [{ label: t('reports.stats.highRisk', '高危项目数'), value: highRiskCount, tone: 'red' as const }]
            : []),
        ]}
      />

      <Card className="page-card">
        <Table
        loading={loading}
        dataSource={scans}
        rowKey="id"
        pagination={{
          current: page,
          total,
          pageSize,
          showSizeChanger: true,
          pageSizeOptions: DEFAULT_PAGE_SIZE_OPTIONS,
          onChange: handlePageChange,
        }}
        columns={[
          { title: t('common.project', '项目'), dataIndex: ['project', 'name'], key: 'project', className: 'table-main-link' },
          {
            title: t('common.scanType', '扫描类型'),
            dataIndex: 'scan_type',
            key: 'scan_type',
            render: (v: string) => {
              const map: any = { full: t('scan.full', '完整扫描'), quick: t('scan.quick', '快速扫描'), agent: t('scan.agent', 'Agent扫描') }
              return <Tag color="blue">{map[v] || v}</Tag>
            },
          },
          {
            title: t('reports.vulnerabilityStats', '漏洞统计'),
            key: 'stats',
            render: (_: any, r: any) => (
              <Space size={4}>
                {r.critical > 0 && <Tag color="red">{`${t('severity.critical', '严重')} ${r.critical}`}</Tag>}
                {r.high > 0 && <Tag color="orange">{`${t('severity.high', '高危')} ${r.high}`}</Tag>}
                {r.medium > 0 && <Tag color="gold">{`${t('severity.medium', '中危')} ${r.medium}`}</Tag>}
                {r.low > 0 && <Tag color="blue">{`${t('severity.low', '低危')} ${r.low}`}</Tag>}
                {(r.findings || 0) === 0 && <Tag color="success">{t('reports.noVulnerabilities', '无漏洞')}</Tag>}
              </Space>
            ),
          },
          {
            title: t('reports.completedTime', '完成时间'),
            dataIndex: 'completed_at',
            key: 'completed_at',
            render: (v: string) => v ? <span className="table-sub-text">{new Date(v).toLocaleString('zh-CN')}</span> : '-',
          },
          {
            title: t('common.action', '操作'),
            key: 'action',
            width: 200,
            render: (_: any, r: any) => (
              <Space>
                <Button size="small" icon={<FileTextOutlined />} onClick={() => handleDownload(r.id, 'markdown')}>
                  Markdown
                </Button>
                <Button size="small" icon={<DownloadOutlined />} onClick={() => handleDownload(r.id, 'json')}>
                  JSON
                </Button>
                <Button size="small" icon={<DownloadOutlined />} onClick={() => handleDownload(r.id, 'html')}>
                  HTML
                </Button>
                <Button size="small" icon={<DownloadOutlined />} onClick={() => handleDownload(r.id, 'pdf')}>
                  PDF
                </Button>
              </Space>
            ),
          },
        ]}
        />
      </Card>
    </div>
  )
}
