import { useEffect, useMemo, useState } from 'react'
import { Button, Empty, Table, Tag, message } from 'antd'
import { CheckCircleOutlined, DownloadOutlined, PlusOutlined } from '@ant-design/icons'
import { useTranslation } from 'react-i18next'
import api, { scanAPI } from '@/lib/api'
import type { ScanHealthReport, ScanHealthVerdicts } from '@/lib/scanHealth'
import {
  scanHealthChecklistInvariants,
  scanHealthContractOverrides,
  scanHealthHeadline,
  scanHealthLevelCounts,
  scanHealthStageRows,
  scanHealthVerdictRows,
} from '@/lib/scanHealth'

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

export interface ScanHealthPanelProps {
  report: ScanHealthReport | null
  projectId?: string
}

// Renders the scan health report a finished agent scan stores in
// quality_metrics_json.scan_health.
export default function ScanHealthPanel({ report, projectId }: ScanHealthPanelProps) {
  const { t } = useTranslation()
  const [resolvedProjectId, setResolvedProjectId] = useState<string>('')
  const [adoptedInvariants, setAdoptedInvariants] = useState<string[]>([])
  const [adoptingKey, setAdoptingKey] = useState<string | null>(null)
  const [batchAdopting, setBatchAdopting] = useState<boolean>(false)
  const [inlineNotice, setInlineNotice] = useState<string>('')

  const explicitProjectId = (projectId || '').trim()
  const effectiveProjectId = explicitProjectId || resolvedProjectId
  const checklistCount = report?.deployment_facts_checklist?.length || 0

  useEffect(() => {
    setInlineNotice('')
    if (explicitProjectId) {
      setResolvedProjectId('')
      return
    }
    const taskId = (report?.task_id || '').trim()
    if (!taskId || checklistCount === 0) {
      setResolvedProjectId('')
      return
    }
    let cancelled = false
    scanAPI.getSummary(taskId, { silentError: true })
      .then((task: any) => {
        if (!cancelled && task?.project_id) {
          setResolvedProjectId(String(task.project_id).trim())
        }
      })
      .catch(() => {
        // Project ID resolution is best-effort when not passed explicitly.
      })
    return () => {
      cancelled = true
    }
  }, [explicitProjectId, report?.task_id, checklistCount])

  useEffect(() => {
    if (!effectiveProjectId || checklistCount === 0) {
      setAdoptedInvariants([])
      return
    }
    let cancelled = false
    api.get(`/projects/${effectiveProjectId}/business-invariants`, { silentError: true } as any)
      .then((res: any) => {
        if (!cancelled && Array.isArray(res?.invariants)) {
          setAdoptedInvariants(res.invariants.map((item: unknown) => String(item || '').trim()).filter(Boolean))
        }
      })
      .catch(() => {
        // Read-only users or offline tests still render checklist text normally.
      })
    return () => {
      cancelled = true
    }
  }, [effectiveProjectId, checklistCount])

  const adoptedSet = useMemo(() => new Set(adoptedInvariants), [adoptedInvariants])
  const pendingInvariants = useMemo(
    () => scanHealthChecklistInvariants(report, adoptedSet),
    [report, adoptedSet],
  )

  const submitInvariants = async (invariants: string[], itemKey?: string) => {
    if (!effectiveProjectId || invariants.length === 0) return
    if (itemKey) setAdoptingKey(itemKey)
    else setBatchAdopting(true)
    try {
      const res: any = await api.post(`/projects/${effectiveProjectId}/business-invariants`, { invariants })
      const nextList = Array.isArray(res?.invariants)
        ? res.invariants.map((item: unknown) => String(item || '').trim()).filter(Boolean)
        : Array.from(new Set([...adoptedInvariants, ...invariants]))
      setAdoptedInvariants(nextList)
      const countText = invariants.length > 1 ? `已批量采纳 ${invariants.length} 条建议写入项目业务规则` : '已采纳并写入项目业务规则，后续扫描自动生效'
      setInlineNotice(countText)
      message.success(countText)
    } finally {
      if (itemKey) setAdoptingKey(null)
      else setBatchAdopting(false)
    }
  }

  if (!report) {
    return (
      <section className="scan-detail-panel agent-detail-table-panel">
        <Empty description={t('agentTasks.health.empty', '该任务没有自检报告：扫描尚未完成，或由旧版本执行')} />
      </section>
    )
  }

  const levels = scanHealthLevelCounts(report)
  const headline = scanHealthHeadline(report)
  const stageRows = scanHealthStageRows(report)
  const contractOverrides = scanHealthContractOverrides(report)
  const checklist = report.deployment_facts_checklist || []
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

      {contractOverrides && (
        <div className="mb-4 rounded border border-blue-100 bg-blue-50/50 px-3 py-2 text-xs text-slate-600">
          <div className="flex flex-wrap items-center gap-2">
            <Tag color="blue" bordered={false}>{t('agentTasks.health.contractOverrides', '契约保护')}</Tag>
            <span>
              {t('agentTasks.health.contractOverridesDetail', '双审确认候选静态连接未完全闭合，已安全保留至待复核：')}
              <strong className="ml-1 tabular-nums">{contractOverrides.count}</strong> 项
            </span>
          </div>
          {!!contractOverrides.examples?.length && (
            <ul className="mt-1 list-disc space-y-0.5 pl-5 text-slate-500">
              {contractOverrides.examples.map((ex) => <li key={ex} className="break-all">{ex}</li>)}
            </ul>
          )}
        </div>
      )}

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

      {stageRows.length > 0 && (
        <div className="mb-4 rounded border border-slate-200 px-3 py-2">
          <div className="mb-2 text-xs font-medium text-slate-600">{t('agentTasks.health.stages', '阶段活跃耗时')}</div>
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3">
            {stageRows.map((stage) => (
              <div key={stage.name} className="flex items-center justify-between gap-2 rounded bg-slate-50 px-2.5 py-1.5 text-xs">
                <span className="truncate font-medium text-slate-700">{stage.name}</span>
                <span className="flex shrink-0 items-center gap-1.5 tabular-nums text-slate-600">
                  <strong>{stage.activeMinutes.toFixed(1)} 分钟</strong>
                  {stage.previousMinutes > 0 && <span className="text-slate-400">（上次 {stage.previousMinutes.toFixed(1)}m）</span>}
                  {stage.showUpstreamWait && (
                    <span className="rounded bg-slate-200/70 px-1.5 py-0.5 text-[11px] text-slate-500">
                      {stage.upstreamWaitLabel}
                    </span>
                  )}
                </span>
              </div>
            ))}
          </div>
        </div>
      )}

      {checklist.length > 0 && (
        <div className="mb-4 rounded border border-slate-200 px-3 py-2.5">
          <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
            <div>
              <div className="text-xs font-semibold text-slate-700">
                {t('agentTasks.health.checklistTitle', '待确认部署与业务事实清单')}
              </div>
              <div className="text-xs text-slate-500">
                {t('agentTasks.health.checklistHint', '确认符合项目实际业务约束后，可一键采纳写入项目默认业务不变量，后续扫描自动注入审计上下文')}
              </div>
            </div>
            {effectiveProjectId && (
              <Button
                size="small"
                type="primary"
                ghost
                icon={<PlusOutlined />}
                loading={batchAdopting}
                disabled={pendingInvariants.length === 0 || adoptingKey !== null}
                onClick={() => submitInvariants(pendingInvariants)}
              >
                {pendingInvariants.length === 0
                  ? t('agentTasks.health.allAdopted', '全部建议规则已采纳')
                  : t('agentTasks.health.adoptAll', '一键采纳全部建议规则')}
              </Button>
            )}
          </div>

          {inlineNotice && (
            <div className="mb-2 flex items-center gap-1.5 rounded border border-emerald-200 bg-emerald-50 px-2.5 py-1.5 text-xs text-emerald-700">
              <CheckCircleOutlined />
              <span>{inlineNotice}</span>
            </div>
          )}

          <div className="space-y-2">
            {checklist.map((item) => {
              const invariant = String(item.suggested_invariant || '').trim()
              const isAdopted = invariant !== '' && adoptedSet.has(invariant)
              return (
                <div key={`${item.category}-${item.fact_key}`} className="rounded border border-slate-100 bg-slate-50/70 px-3 py-2 text-xs">
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <Tag bordered={false}>{item.category}</Tag>
                        <strong className="break-all text-slate-700">{item.fact_key}</strong>
                        <span className="text-slate-400">· 影响 {item.affected_count} 项</span>
                      </div>
                      {invariant && (
                        <div className="mt-1 break-all text-slate-600">{invariant}</div>
                      )}
                      {!!item.examples?.length && (
                        <div className="mt-1 text-slate-400">示例：{item.examples.join('、')}</div>
                      )}
                    </div>
                    {effectiveProjectId && invariant && (
                      <div className="shrink-0">
                        {isAdopted ? (
                          <Tag color="success" bordered={false} icon={<CheckCircleOutlined />}>
                            {t('agentTasks.health.adopted', '已写入项目规则')}
                          </Tag>
                        ) : (
                          <Button
                            size="small"
                            loading={adoptingKey === item.fact_key}
                            disabled={batchAdopting}
                            onClick={() => submitInvariants([invariant], item.fact_key)}
                          >
                            {t('agentTasks.health.adoptOne', '采纳写入项目规则')}
                          </Button>
                        )}
                      </div>
                    )}
                  </div>
                </div>
              )
            })}
          </div>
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
