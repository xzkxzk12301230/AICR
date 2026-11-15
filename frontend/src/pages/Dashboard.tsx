import { useEffect, useState, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { useNavigate } from 'react-router-dom'
import { Row, Col, Card, Table, Tag, Progress, Spin, Button } from 'antd'
import {
  ProjectOutlined,
  ScanOutlined,
  BugOutlined,
  ThunderboltOutlined,
  FireOutlined,
  WarningOutlined,
  PlusOutlined,
  RocketOutlined,
  CalendarOutlined,
} from '@ant-design/icons'
import { PieChart, Pie, Cell, ResponsiveContainer, XAxis, YAxis, Tooltip, CartesianGrid, AreaChart, Area, Legend } from 'recharts'
import { systemAPI, scanAPI } from '@/lib/api'
import { StatusPill } from '@/components/Pills'
import { formatMTokens, tokensToMillions } from '@/components/LLMUsageSummary'
import { useAuthStore, canViewFindingDetail } from '@/store/auth'
import { scanOverallProgress, scanProgressStatus } from '@/lib/scanProgress'

const SEVERITY_COLORS = {
  critical: '#e11d48',
  high: '#ea580c',
  medium: '#d97706',
  low: '#2b5cff',
  info: '#6b7280',
}

// 统计卡配置：图标 / 渐变 / 光晕色
const STAT_CARDS = [
  {
    key: 'total_projects',
    icon: <ProjectOutlined />,
    gradient: 'linear-gradient(135deg, #2b5cff, #6ea1ff)',
    glow: 'rgba(43, 92, 255, 0.1)',
    color: '#2b5cff',
  },
  {
    key: 'total_scans',
    icon: <ScanOutlined />,
    gradient: 'linear-gradient(135deg, #0891b2, #22d3ee)',
    glow: 'rgba(8, 145, 178, 0.1)',
    color: '#0891b2',
  },
  {
    key: 'total_findings',
    icon: <BugOutlined />,
    gradient: 'linear-gradient(135deg, #e11d48, #fb7185)',
    glow: 'rgba(225, 29, 72, 0.09)',
    color: '#e11d48',
  },
  {
    key: 'running_scans',
    icon: <ThunderboltOutlined />,
    gradient: 'linear-gradient(135deg, #d97706, #fbbf24)',
    glow: 'rgba(217, 119, 6, 0.1)',
    color: '#d97706',
  },
]

// 图表 Tooltip 容器样式
const tooltipContentStyle = {
  borderRadius: 10,
  border: '1px solid #e8edf4',
  boxShadow: '0 8px 24px rgba(16, 24, 40, 0.1)',
  fontSize: 12,
  padding: '8px 12px',
}

export default function Dashboard() {
  const { t, i18n } = useTranslation()
  const navigate = useNavigate()
  const user = useAuthStore((s) => s.user)
  const [loading, setLoading] = useState(true)
  const [stats, setStats] = useState<any>(null)
  const [recentScans, setRecentScans] = useState<any[]>([])
  const [llmUsage, setLLMUsage] = useState<any>(null)
  const [llmUsageError, setLLMUsageError] = useState(false)

  useEffect(() => {
    loadData()
  }, [])

  useEffect(() => {
    let mounted = true
    let pending = false
    const refreshUsage = async () => {
      if (pending || document.visibilityState === 'hidden') return
      pending = true
      try {
        const result: any = await systemAPI.getLLMUsage(7)
        if (mounted) {
          setLLMUsage(result)
          setLLMUsageError(false)
        }
      } catch {
        if (mounted) setLLMUsageError(true)
      } finally {
        pending = false
      }
    }
    refreshUsage()
    const timer = window.setInterval(refreshUsage, 5000)
    document.addEventListener('visibilitychange', refreshUsage)
    return () => {
      mounted = false
      window.clearInterval(timer)
      document.removeEventListener('visibilitychange', refreshUsage)
    }
  }, [])

  const loadData = async () => {
    try {
      // 审计员不能看扫描列表，只取统计
      const [dashRes, scanRes]: any = await Promise.all([
        systemAPI.getDashboard(),
        canViewFindingDetail(useAuthStore.getState().user?.role) ? scanAPI.list({ page: 1, page_size: 5 }) : Promise.resolve({ items: [] }),
      ])
      setStats(dashRes)
      setRecentScans(scanRes?.items || [])
    } catch {
      // The shared API interceptor reports the request error.
    } finally {
      setLoading(false)
    }
  }

  if (loading) {
    return (
      <div className="flex items-center justify-center h-96">
        <Spin size="large" />
      </div>
    )
  }

  const s = stats?.stats || {}
  const totalFindings = s.total_findings || 0
  const pieData = [
    { key: 'critical', name: t('dashboard.severity.critical'), value: s.critical_count || 0, color: SEVERITY_COLORS.critical },
    { key: 'high', name: t('dashboard.severity.high'), value: s.high_count || 0, color: SEVERITY_COLORS.high },
    { key: 'medium', name: t('dashboard.severity.medium'), value: s.medium_count || 0, color: SEVERITY_COLORS.medium },
    { key: 'low', name: t('dashboard.severity.low'), value: s.low_count || 0, color: SEVERITY_COLORS.low },
  ]

  const trendData = (stats?.daily_trend || []).map((d: any) => ({
    date: d.date?.slice(5) || '',
    scans: d.scans || 0,
    findings: d.findings || 0,
  })).reverse()
  const tokenToday = llmUsage?.today || {}
  const tokenDaily = (llmUsage?.daily || []).map((day: any) => ({
    date: String(day.date || '').slice(5),
    input: tokensToMillions(day.input_tokens),
    output: tokensToMillions(day.output_tokens),
  }))

  const statValues: Record<string, number> = {
    total_projects: s.total_projects || 0,
    total_scans: s.total_scans || 0,
    total_findings: totalFindings,
    running_scans: s.running_scans || 0,
  }

  const statTitles: Record<string, string> = {
    total_projects: t('dashboard.stats.totalProjects'),
    total_scans: t('dashboard.stats.totalScans'),
    total_findings: t('dashboard.stats.findings'),
    running_scans: t('dashboard.stats.runningScans'),
  }

  // 统计卡副指标
  const statSubs: Record<string, ReactNode> = {
    total_projects: (
      <>
        <span>{t('dashboard.stats.projectsSub', '持续守护审计防线')}</span>
      </>
    ),
    total_scans: (
      <span>
        {t('dashboard.stats.scansSub', '{{count}} 个进行中', { count: statValues.running_scans })}
      </span>
    ),
    total_findings: (
      <span>
        {t('dashboard.stats.findingsSub', '严重 {{critical}} · 高危 {{high}}', { critical: s.critical_count || 0, high: s.high_count || 0 })}
      </span>
    ),
    running_scans: (
      <span>{t('dashboard.stats.runningSub', '实时任务监控')}</span>
    ),
  }

  const todayText = new Date().toLocaleDateString(i18n.language === 'en-US' ? 'en-US' : 'zh-CN', {
    month: 'long',
    day: 'numeric',
    weekday: 'long',
  })

  return (
    <div className="space-y-5">
      {/* 欢迎横幅 */}
      <div className="dashboard-welcome welcome-banner-grid">
        <div>
          <div className="flex items-center gap-2 mb-2 text-white/55 text-xs">
            <CalendarOutlined />
            <span>{todayText}</span>
          </div>
          <h2>{t('dashboard.welcome', { name: user?.full_name || user?.username || '' })}</h2>
          <p>{t('dashboard.welcomeDesc', '这里是您的安全审计概览，随时掌握项目风险状况。')}</p>
        </div>
        <div className="welcome-actions">
          <Button
            ghost
            icon={<PlusOutlined />}
            onClick={() => navigate('/projects')}
            className="welcome-btn"
          >
            {t('dashboard.quickNewProject', '新建项目')}
          </Button>
          <Button
            ghost
            icon={<RocketOutlined />}
            onClick={() => navigate('/scans')}
            className="welcome-btn"
          >
            {t('dashboard.quickNewScan', '发起扫描')}
          </Button>
          <Button
            type="primary"
            icon={<ThunderboltOutlined />}
            onClick={() => navigate('/instant')}
          >
            {t('dashboard.quickInstant', '即时分析')}
          </Button>
        </div>
      </div>

      {/* Stats Cards */}
      <Row gutter={[16, 16]}>
        {STAT_CARDS.map((card) => (
          <Col xs={24} sm={12} lg={6} key={card.key}>
            <Card className="stat-card" styles={{ body: { padding: '20px 22px' } }}
              style={{ ['--stat-glow' as any]: card.glow }}
            >
              <div className="flex items-center gap-4">
                <div
                  className="stat-icon text-white"
                  style={{ background: card.gradient, filter: 'drop-shadow(0 4px 8px ' + card.glow + ')' }}
                >
                  {card.icon}
                </div>
                <div className="min-w-0">
                  <div className="text-[13px] text-slate-500 mb-1">{statTitles[card.key]}</div>
                  <div
                    className="text-[28px] font-bold text-slate-800 leading-none tracking-tight tabular-nums"
                    style={{ fontVariantNumeric: 'tabular-nums' }}
                  >
                    {statValues[card.key]}
                  </div>
                </div>
              </div>
              <div className="stat-sub">{statSubs[card.key]}</div>
            </Card>
          </Col>
        ))}
      </Row>

      <Card
        className="page-card"
        title={<span className="chart-card-title">{t('dashboard.llmUsage.title')}</span>}
        extra={<Tag color={llmUsageError ? 'red' : 'blue'}>{t(llmUsageError ? 'dashboard.llmUsage.unavailable' : 'dashboard.llmUsage.live')}</Tag>}
      >
        <div className="text-xs text-slate-500 mb-4">{t('dashboard.llmUsage.timezone')}</div>
        {llmUsage?.updated_at && <div className="text-xs text-slate-500 mb-3">{t('dashboard.llmUsage.updatedAt', { time: new Date(llmUsage.updated_at).toLocaleTimeString(i18n.language === 'en-US' ? 'en-US' : 'zh-CN') })}</div>}
        {!llmUsage && llmUsageError ? <div className="text-center text-red-500 py-12">{t('dashboard.llmUsage.unavailable')}</div> : <>
        <Row gutter={[16, 16]} className="mb-4">
          <Col xs={24} sm={8}>
            <div className="rounded-xl border border-slate-200 bg-blue-50/50 p-4">
              <div className="text-sm text-slate-500">{t('dashboard.llmUsage.todayInput')}</div>
              <div className="text-2xl font-bold text-blue-700 tabular-nums">{Number(tokenToday.estimated_input_tokens || 0) > 0 ? '≈' : ''}{formatMTokens(tokenToday.input_tokens, i18n.language)}</div>
            </div>
          </Col>
          <Col xs={24} sm={8}>
            <div className="rounded-xl border border-slate-200 bg-cyan-50/50 p-4">
              <div className="text-sm text-slate-500">{t('dashboard.llmUsage.todayOutput')}</div>
              <div className="text-2xl font-bold text-cyan-700 tabular-nums">{Number(tokenToday.estimated_output_tokens || 0) > 0 ? '≈' : ''}{formatMTokens(tokenToday.output_tokens, i18n.language)}</div>
            </div>
          </Col>
          <Col xs={24} sm={8}>
            <div className="rounded-xl border border-slate-200 bg-slate-50 p-4">
              <div className="text-sm text-slate-500">{t('dashboard.llmUsage.todayTotal')}</div>
              <div className="text-2xl font-bold text-slate-800 tabular-nums">{Number(tokenToday.estimated_input_tokens || 0) + Number(tokenToday.estimated_output_tokens || 0) > 0 ? '≈' : ''}{formatMTokens(Number(tokenToday.input_tokens || 0) + Number(tokenToday.output_tokens || 0), i18n.language)}</div>
              <div className="text-xs text-slate-500 mt-1">{t('dashboard.llmUsage.requests', { count: Number(tokenToday.requests || 0) })}</div>
            </div>
          </Col>
        </Row>
        {(Number(tokenToday.estimated_input_tokens || 0) > 0 || Number(tokenToday.estimated_output_tokens || 0) > 0) && (
          <div className="text-xs text-amber-700 mb-3">{t('dashboard.llmUsage.estimatedHint')}</div>
        )}
        {tokenDaily.length > 0 ? (
          <ResponsiveContainer width="100%" height={230}>
            <AreaChart data={tokenDaily} margin={{ top: 8, right: 12, left: 4, bottom: 0 }}>
              <CartesianGrid strokeDasharray="4 4" stroke="#eef1f6" vertical={false} />
              <XAxis dataKey="date" tickLine={false} axisLine={false} tick={{ fill: '#94a3b8', fontSize: 12 }} />
              <YAxis tickLine={false} axisLine={false} tick={{ fill: '#94a3b8', fontSize: 12 }} width={60} tickFormatter={(value) => Number(value) > 0 && Number(value) < 0.01 ? '<0.01' : Number(value).toLocaleString(i18n.language, { minimumFractionDigits: 2, maximumFractionDigits: 2 })} />
              <Tooltip contentStyle={tooltipContentStyle} formatter={(value) => formatMTokens(Number(value || 0) * 1_000_000, i18n.language)} />
              <Legend iconType="circle" iconSize={8} wrapperStyle={{ fontSize: 12 }} />
              <Area type="monotone" dataKey="input" name={t('dashboard.llmUsage.input')} stroke="#2563eb" fill="#bfdbfe" fillOpacity={0.55} />
              <Area type="monotone" dataKey="output" name={t('dashboard.llmUsage.output')} stroke="#0891b2" fill="#a5f3fc" fillOpacity={0.55} />
            </AreaChart>
          </ResponsiveContainer>
        ) : <div className="text-center text-slate-400 py-12">{t('dashboard.charts.noData')}</div>}
        </>}
      </Card>

      {/* Charts Area */}
      <Row gutter={[16, 16]}>
        <Col xs={24} lg={9}>
          <Card title={<span className="chart-card-title">{t('dashboard.charts.severityDistribution')}</span>} className="h-full page-card">
            {totalFindings > 0 ? (
              <div className="flex items-center gap-2">
                <div className="relative flex-1 min-w-0">
                  <ResponsiveContainer width="100%" height={280}>
                    <PieChart>
                      <Pie
                        data={pieData}
                        cx="50%"
                        cy="50%"
                        innerRadius={70}
                        outerRadius={100}
                        paddingAngle={4}
                        cornerRadius={5}
                        dataKey="value"
                        stroke="none"
                      >
                        {pieData.map((entry, index) => (
                          <Cell key={`cell-${index}`} fill={entry.color} />
                        ))}
                      </Pie>
                      <Tooltip contentStyle={tooltipContentStyle} />
                    </PieChart>
                  </ResponsiveContainer>
                  {/* 中心总数 */}
                  <div className="pie-center">
                    <div className="pie-center-value tabular-nums">{totalFindings}</div>
                    <div className="pie-center-label">{t('dashboard.totalFindings', '漏洞总数')}</div>
                  </div>
                </div>
                <div className="pie-legend">
                  {pieData.map((item) => (
                    <div key={item.key} className="pie-legend-item">
                      <span className="pie-legend-name">
                        <i className="pie-legend-dot" style={{ background: item.color }} />
                        {item.name}
                      </span>
                      <span className="flex items-baseline gap-2">
                        <span className="pie-legend-value">{item.value}</span>
                        <span className="pie-legend-percent">
                          {totalFindings > 0 ? Math.round((item.value / totalFindings) * 100) : 0}%
                        </span>
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            ) : (
              <div className="flex items-center justify-center h-72 text-gray-400">
                {t('dashboard.charts.noData')}
              </div>
            )}
          </Card>
        </Col>

        <Col xs={24} lg={15}>
          <Card title={<span className="chart-card-title">{t('dashboard.charts.scanTrend')}</span>} className="h-full page-card">
            {trendData.length > 0 ? (
              <ResponsiveContainer width="100%" height={316}>
                <AreaChart data={trendData} margin={{ top: 8, right: 8, left: 0, bottom: 0 }}>
                  <defs>
                    <linearGradient id="scansGradient" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="0%" stopColor="#2b5cff" stopOpacity={0.28} />
                      <stop offset="100%" stopColor="#2b5cff" stopOpacity={0} />
                    </linearGradient>
                    <linearGradient id="findingsGradient" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="0%" stopColor="#e11d48" stopOpacity={0.2} />
                      <stop offset="100%" stopColor="#e11d48" stopOpacity={0} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="4 4" stroke="#eef1f6" vertical={false} />
                  <XAxis dataKey="date" tickLine={false} axisLine={false} tick={{ fill: '#94a3b8', fontSize: 12 }} dy={6} />
                  <YAxis tickLine={false} axisLine={false} tick={{ fill: '#94a3b8', fontSize: 12 }} width={32} allowDecimals={false} />
                  <Tooltip contentStyle={tooltipContentStyle} />
                  <Legend iconType="circle" iconSize={8} wrapperStyle={{ fontSize: 12, paddingTop: 8 }} />
                  <Area type="monotone" dataKey="scans" name={t('dashboard.charts.scans')} stroke="#2b5cff" strokeWidth={2.5} fill="url(#scansGradient)" dot={false} activeDot={{ r: 4 }} />
                  <Area type="monotone" dataKey="findings" name={t('dashboard.charts.findings')} stroke="#e11d48" strokeWidth={2.5} fill="url(#findingsGradient)" dot={false} activeDot={{ r: 4 }} />
                </AreaChart>
              </ResponsiveContainer>
            ) : (
              <div className="flex items-center justify-center h-72 text-gray-400">
                {t('dashboard.charts.noData')}
              </div>
            )}
          </Card>
        </Col>
      </Row>

      <Card title={<span className="chart-card-title">{t('dashboard.recentScans.title')}</span>} className="page-card">
        <Table
          dataSource={recentScans}
          rowKey="id"
          pagination={false}
          columns={[
            {
              title: t('dashboard.recentScans.project'),
              dataIndex: ['project', 'name'],
              key: 'project',
              render: (v: string) => <span className="table-main-link">{v || '-'}</span>,
            },
            {
              title: t('dashboard.recentScans.scanType'),
              dataIndex: 'scan_type',
              key: 'scan_type',
              render: (v: string) => {
                const map: any = {
                  full: t('dashboard.scanTypes.full'),
                  quick: t('dashboard.scanTypes.quick'),
                  agent: t('dashboard.scanTypes.agent'),
                  incremental: t('dashboard.scanTypes.incremental')
                }
                return <Tag>{map[v] || v}</Tag>
              },
            },
            {
              title: t('dashboard.recentScans.status'),
              dataIndex: 'status',
              key: 'status',
              render: (v: string) => {
                const map: any = {
                  pending: t('dashboard.status.pending'),
                  running: t('dashboard.status.running'),
                  paused: t('dashboard.status.paused'),
                  completed: t('dashboard.status.completed'),
                  completed_with_warnings: t('scans.completedWithWarnings', '完成（有警告）'),
                  failed: t('dashboard.status.failed'),
                  cancelled: t('dashboard.status.cancelled'),
                }
                return (
                  <StatusPill
                    status={v === 'completed_with_warnings' ? 'warning' : v}
                    label={map[v] || v}
                  />
                )
              },
            },
            {
              title: t('dashboard.recentScans.findings'),
              dataIndex: 'findings',
              key: 'findings',
              render: (v: number) => v ? <span className="text-red-500 font-semibold tabular-nums">{v}</span> : <span className="text-slate-400">0</span>,
            },
            {
              title: t('dashboard.recentScans.severity'),
              key: 'severity',
              render: (_: any, r: any) => (
                <div className="flex gap-1.5">
                  {r.critical > 0 && <Tag color="red" icon={<FireOutlined />}>{r.critical}</Tag>}
                  {r.high > 0 && <Tag color="orange" icon={<WarningOutlined />}>{r.high}</Tag>}
                  {r.medium > 0 && <Tag color="gold">{r.medium}</Tag>}
                  {r.low > 0 && <Tag color="blue">{r.low}</Tag>}
                </div>
              ),
            },
            {
              title: t('dashboard.recentScans.progress'),
              key: 'progress',
              render: (_: any, r: any) => {
                if (r.status !== 'running') return null
                return (
                  <Progress
                    percent={scanOverallProgress(r)}
                    status={scanProgressStatus(r.status)}
                    size="small"
                    style={{ width: 120 }}
                  />
                )
              },
            },
            {
              title: t('dashboard.recentScans.createdAt'),
              dataIndex: 'created_at',
              key: 'created_at',
              render: (v: string) => {
                const d = new Date(v)
                return <span className="table-sub-text">{i18n.language === 'en-US' ? d.toLocaleString('en-US') : d.toLocaleString('zh-CN')}</span>
              },
            },
          ]}
        />
      </Card>
    </div>
  )
}
