import { useEffect, useState } from 'react'
import { Card, Col, Row, Statistic, Table, Tag } from 'antd'
import { BugOutlined } from '@ant-design/icons'
import { useTranslation } from 'react-i18next'
import PageHeader from '@/components/PageHeader'
import { projectAPI, scanAPI } from '@/lib/api'
import { useAuthStore, canListProjectNamesOnly } from '@/store/auth'

interface FindingStats {
  scope: string
  total: number
  by_severity: Record<string, number>
  by_status: Record<string, number>
  closed: { false_positive: number; ignored: number }
  pending_review: number
  remediation: { fixed: number; unfixed: number; fix_rate: number }
}

// GET /projects 对审计员只返回精简字段
interface ProjectNameItem {
  id: string
  name: string
  department_name?: string
  created_at?: string
}

const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'info']
const SEVERITY_COLOR: Record<string, string> = { critical: 'red', high: 'volcano', medium: 'orange', low: 'blue', info: 'default' }

// 漏洞统计视图（只含计数）：审计员看不到漏洞列表、详情、代码片段和报告正文
export default function FindingStatsView() {
  const { t } = useTranslation()
  const [stats, setStats] = useState<FindingStats | null>(null)
  const [loading, setLoading] = useState(true)
  const showProjectNames = canListProjectNamesOnly(useAuthStore((s) => s.user?.role))
  const [projects, setProjects] = useState<ProjectNameItem[]>([])
  const [projectTotal, setProjectTotal] = useState(0)
  const [projectsLoading, setProjectsLoading] = useState(false)

  useEffect(() => {
    if (!showProjectNames) return
    let active = true
    setProjectsLoading(true)
    projectAPI
      .list({ page: 1, page_size: 500 })
      .then((res: any) => {
        if (!active) return
        setProjects(res?.items || [])
        setProjectTotal(res?.total || 0)
      })
      .catch(() => {
        // The shared API interceptor reports the request error.
      })
      .finally(() => {
        if (active) setProjectsLoading(false)
      })
    return () => {
      active = false
    }
  }, [showProjectNames])

  useEffect(() => {
    let active = true
    scanAPI
      .getFindingStats()
      .then((res: any) => {
        if (active) setStats(res)
      })
      .catch(() => {
        // The shared API interceptor reports the request error.
      })
      .finally(() => {
        if (active) setLoading(false)
      })
    return () => {
      active = false
    }
  }, [])

  const severityRows = SEVERITY_ORDER.map((key) => ({ key, count: stats?.by_severity?.[key] || 0 }))
  const statusRows = Object.entries(stats?.by_status || {}).map(([key, count]) => ({ key, count }))

  return (
    <div className="space-y-5">
      <PageHeader
        icon={<BugOutlined />}
        title={t('menu.findingStats', '漏洞统计')}
        description={t('findings.statsOnly', '仅展示数量与分布，不含漏洞详情')}
      />
      <Row gutter={[16, 16]}>
        <Col xs={12} md={6}><Card loading={loading}><Statistic title={t('findings.stats.total', '正式漏洞')} value={stats?.total || 0} /></Card></Col>
        <Col xs={12} md={6}><Card loading={loading}><Statistic title={t('findings.stats.fixed', '已修复')} value={stats?.remediation?.fixed || 0} /></Card></Col>
        <Col xs={12} md={6}><Card loading={loading}><Statistic title={t('findings.stats.fixRate', '修复率')} value={((stats?.remediation?.fix_rate || 0) * 100).toFixed(1)} suffix="%" /></Card></Col>
        <Col xs={12} md={6}><Card loading={loading}><Statistic title={t('findings.stats.pendingReview', '待复核候选')} value={stats?.pending_review || 0} /></Card></Col>
      </Row>
      <Row gutter={[16, 16]}>
        <Col xs={24} md={12}>
          <Card title={t('findings.stats.bySeverity', '按严重级别')} loading={loading}>
            <Table rowKey="key" size="small" pagination={false} dataSource={severityRows}
              columns={[
                { title: t('findings.severity', '严重级别'), dataIndex: 'key', render: (v: string) => <Tag color={SEVERITY_COLOR[v]}>{v}</Tag> },
                { title: t('findings.count', '数量'), dataIndex: 'count' },
              ]} />
          </Card>
        </Col>
        <Col xs={24} md={12}>
          <Card title={t('findings.stats.byStatus', '按状态')} loading={loading}>
            <Table rowKey="key" size="small" pagination={false}
              dataSource={[
                ...statusRows,
                { key: 'false_positive', count: stats?.closed?.false_positive || 0 },
                { key: 'ignored', count: stats?.closed?.ignored || 0 },
              ]}
              columns={[
                { title: t('findings.status', '状态'), dataIndex: 'key' },
                { title: t('findings.count', '数量'), dataIndex: 'count' },
              ]} />
          </Card>
        </Col>
      </Row>
      {showProjectNames && (
        <Card
          title={t('findings.stats.projectNames', '项目名称（只读）')}
          extra={<span className="table-sub-text">{t('findings.stats.projectTotal', '共 {{count}} 个项目', { count: projectTotal })}</span>}
          loading={projectsLoading}
        >
          {/* 只展示名称、部门和创建时间，不能点进项目详情 */}
          <Table<ProjectNameItem>
            rowKey="id"
            size="small"
            dataSource={projects}
            pagination={{ pageSize: 20, showSizeChanger: false }}
            columns={[
              { title: t('projects.name', '项目名称'), dataIndex: 'name' },
              { title: t('members.department', '部门'), dataIndex: 'department_name', render: (v?: string) => v || '-' },
              { title: t('common.createdAt', '创建时间'), dataIndex: 'created_at', render: (v?: string) => (v ? new Date(v).toLocaleString('zh-CN') : '-') },
            ]}
          />
        </Card>
      )}
    </div>
  )
}
