import { Button, Empty, Table, Tag } from 'antd'
import { DownloadOutlined } from '@ant-design/icons'
import { useTranslation } from 'react-i18next'
import type { ScanHealthReport, ScanHealthVerdicts } from '@/lib/scanHealth'
import { scanHealthHeadline, scanHealthLevelCounts, scanHealthVerdictRows } from '@/lib/scanHealth'

const levelColor: Record<string, string> = { high: 'red', medium: 'orange', info: 'blue' }
const levelLabel: Record<string, string> = { high: '高', medium: '中', info: '提示' }

function downloadMarkdown(report: ScanHealthReport) {
  const blob = new Blob([report.markdown || ''], { type: 'text/markdown;charset=utf-8' })
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = `scan-health-${report.task_id}.md`
  link.click()
  URL.revokeObjectURL(url)
}

// Renders the scan health report a finished agent scan stores in
// quality_metrics_json.scan_health.
export default function ScanHealthPanel({ report }: { report: ScanHealthReport | null }) {
  const { t } = useTranslation()
  if (!report) {
    return (
      <section className="scan-detail-panel agent-detail-table-panel">
        <Empty description={t('agentTasks.health.empty', '该任务没有自检报告：扫描尚未完成，或由旧版本执行')} />
      </section>
    )
  }
  const levels = scanHealthLevelCounts(report)
  const headline = scanHealthHeadline(report)
  const previous = (row: ScanHealthVerdicts) => row.previous_compared ? `${row.previous_confirmed}/${row.previous_rejected}/${row.previous_review}` : '-'
  return (
    <section className="scan-detail-panel agent-detail-table-panel">
      <div className="agent-detail-panel-heading">
        <div>
          <span>{t('agentTasks.health.kicker', 'SCAN HEALTH')}</span>
          <h3>{t('agentTasks.health.title', '扫描自检')}</h3>
          <p>
            {report.previous_task_id
              ? t('agentTasks.health.compared', '已与同项目上一次扫描对比：') + report.previous_task_id
                + (report.previous_hidden ? t('agentTasks.health.previousHidden', '（该扫描已被“清理分析数据”隐藏，记录仍在数据库中）') : '')
              : t('agentTasks.health.firstScan', '同项目没有可对比的上一次扫描')}
          </p>
        </div>
        <Button size="small" icon={<DownloadOutlined />} disabled={!report.markdown} onClick={() => downloadMarkdown(report)}>
          {t('agentTasks.health.download', '下载报告')}
        </Button>
      </div>

      <div className="mb-4 grid grid-cols-2 gap-2 sm:grid-cols-4">
        {[
          { label: t('agentTasks.health.alerts', '需要关注'), value: `${report.alerts.length}`, hint: `高 ${levels.high} · 中 ${levels.medium} · 提示 ${levels.info}` },
          { label: t('agentTasks.health.recovery', '补证未完成'), value: `${headline.recoveryIncomplete}` },
          { label: t('agentTasks.health.chains', '业务链未完成'), value: `${headline.chainsIncomplete} / ${headline.chainsTotal}` },
          { label: t('agentTasks.health.lookups', '检索违例'), value: `${headline.lookupViolations}` },
        ].map((item) => (
          <div key={item.label} className="rounded border border-slate-200 px-3 py-2">
            <div className="text-xs text-slate-500">{item.label}</div>
            <div className="text-lg font-semibold tabular-nums">{item.value}</div>
            {item.hint && <div className="text-xs text-slate-400">{item.hint}</div>}
          </div>
        ))}
      </div>

      {report.alerts.length === 0 ? (
        <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={t('agentTasks.health.clean', '没有发现需要关注的问题')} />
      ) : (
        <div className="mb-4 space-y-2">
          {report.alerts.map((alert, index) => (
            <div key={`${alert.kind}-${index}`} className="rounded border border-slate-200 px-3 py-2">
              <div className="flex flex-wrap items-center gap-2">
                <Tag color={levelColor[alert.level] || 'default'} bordered={false}>{levelLabel[alert.level] || alert.level}</Tag>
                <strong className="break-all">{alert.title}</strong>
              </div>
              {alert.detail && <div className="mt-1 text-xs leading-5 text-slate-500">{alert.detail}</div>}
              {!!alert.examples?.length && (
                <ul className="mt-1 list-disc space-y-0.5 pl-5 text-xs leading-5 text-slate-600">
                  {alert.examples.map((example) => <li key={example} className="break-all">{example}</li>)}
                </ul>
              )}
            </div>
          ))}
        </div>
      )}

      <Table
        className="agent-detail-table"
        size="small"
        pagination={false}
        scroll={{ x: 560 }}
        rowKey="class"
        dataSource={scanHealthVerdictRows(report)}
        columns={[
          { title: t('agentTasks.health.class', '类别'), dataIndex: 'class', key: 'class', render: (v: string, row: ScanHealthVerdicts) => <span>{v}{row.drifted && <Tag color="red" bordered={false} className="ml-2">{t('agentTasks.health.drift', '漂移')}</Tag>}</span> },
          { title: t('agentTasks.health.confirmed', '确认'), dataIndex: 'confirmed', key: 'confirmed', width: 70 },
          { title: t('agentTasks.health.rejected', '驳回'), dataIndex: 'rejected', key: 'rejected', width: 70 },
          { title: t('agentTasks.health.review', '待复核'), dataIndex: 'review', key: 'review', width: 80 },
          { title: t('agentTasks.health.previous', '上次（确认/驳回/待复核）'), key: 'previous', width: 170, render: (_: unknown, row: ScanHealthVerdicts) => previous(row) },
        ]}
      />
    </section>
  )
}
