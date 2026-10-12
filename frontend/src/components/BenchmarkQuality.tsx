import { useEffect, useState } from 'react'
import { Alert, Descriptions, Empty, Select, Space, Table, Tag } from 'antd'
import { projectAPI } from '@/lib/api'
import { formatMTokens } from './LLMUsageSummary'

export function benchmarkMetrics(run: any): Record<string, any> {
  if (run?.metrics_json && typeof run.metrics_json === 'object') return run.metrics_json
  try { return JSON.parse(run?.metrics_json || '{}') } catch { return {} }
}

const ratio = (value: unknown, available: unknown) => available === true && typeof value === 'number' ? `${(value * 100).toFixed(2)}%` : '不可计算'
const count = (value: unknown) => typeof value === 'number' ? String(value) : '—'
const runLabel = (run: any) => `${String(run.scan_task_id || '').slice(0, 8)} · ${run.created_at ? new Date(run.created_at).toLocaleString('zh-CN') : '评估记录'}`
const outcomeNames: Record<string, string> = {
  missed: '正式未命中', candidate_matched: '仅候选命中', confirmed_matched: '正式命中', suppressed: '未报告已知负例',
  false_positive_regression: '已知负例进入候选', confirmed_false_positive_regression: '已知负例被正式误报',
  review_matched: '未定性样本命中', source_revision_unverified: '源码版本不适用', unlabeled_sample: '缺少明确标签', annotation_conflict: '标签冲突',
}

const funnelStageNames: Record<string, string> = {
  confirmed: '确定性确认', human_confirmed: '人工确认', likely: '模型确认（较可信）', pending_review: '待复核未闭合',
  external_evidence_gap: '外部证据缺口', budget_deferred: '预算延期未验证', suppressed: '被抑制规则忽略',
  confirmer_rejected: '独立复核驳回', cache_rejected: '判定缓存驳回', analyzer_rejected: '分析阶段驳回',
  human_rejected: '人工驳回', not_generated: '未产生候选',
}
const funnelStageOrder = ['confirmed', 'human_confirmed', 'likely', 'pending_review', 'external_evidence_gap', 'budget_deferred', 'suppressed', 'confirmer_rejected', 'cache_rejected', 'analyzer_rejected', 'human_rejected', 'not_generated']

function FunnelStages({ stages, negative }: { stages: Record<string, number>; negative?: boolean }) {
  const entries = funnelStageOrder.filter((key) => Number(stages?.[key] || 0) > 0)
  if (!entries.length) return <span>—</span>
  return <Space wrap size={[4, 4]}>{entries.map((key) => {
    const reported = ['confirmed', 'human_confirmed', 'likely'].includes(key)
    const color = negative ? (reported ? 'red' : key.includes('rejected') || key === 'not_generated' ? 'green' : 'default') : (reported ? 'green' : key === 'not_generated' || key.includes('rejected') ? 'red' : 'gold')
    return <Tag key={key} color={color}>{funnelStageNames[key] || key}：{stages[key]}</Tag>
  })}</Space>
}

export default function BenchmarkQuality({ runs, projectId, scanId, onRunChange }: { runs: any[]; projectId?: string; scanId?: string; onRunChange?: (id: string | undefined) => void }) {
  const [selected, setSelected] = useState<string>()
  const [baselineId, setBaselineId] = useState<string>()
  const [comparison, setComparison] = useState<any>(null)
  const [comparing, setComparing] = useState(false)
  const [compareError, setCompareError] = useState('')
  const available = scanId ? runs.filter((run) => run.scan_task_id === scanId) : runs
  const current = available.find((run) => run.id === selected) || available[0]
  const metrics = benchmarkMetrics(current)
  const baselineOptions = runs.filter((run) => run.scan_task_id !== current?.scan_task_id)
  const baseline = baselineOptions.find((run) => run.id === baselineId)

  useEffect(() => { onRunChange?.(current?.id) }, [current?.id, onRunChange])

  useEffect(() => {
    let cancelled = false
    setComparison(null); setCompareError('')
    if (!projectId || !current?.id || !baseline?.id) { setComparing(false); return }
    setComparing(true)
    projectAPI.compareBenchmarks(projectId, current.id, baseline.id)
      .then((response) => { if (!cancelled) setComparison(response) })
      .catch(() => { if (!cancelled) setCompareError('比较失败，请重新选择基线重试；未将失败当作无退化。') })
      .finally(() => { if (!cancelled) setComparing(false) })
    return () => { cancelled = true }
  }, [projectId, current?.id, baseline?.id])

  if (!current) return <Empty className="mb-4" description="已加载历史中暂无匹配的质量评估。完成扫描或点击“运行评估”后查看；没有样本也会记录复核工作量和 Token 成本。" />
  const counts = metrics.workload?.counts || {}
  const cost = metrics.cost || {}
  const seedless = metrics.seedless_business_chains || {}
  const hasCost = cost.available === true
  const estimated = Number(cost.estimated_input_tokens || 0) + Number(cost.estimated_output_tokens || 0) > 0
  const byTaxonomy = Object.entries(metrics.by_taxonomy || {}).map(([name, value]: [string, any]) => ({ name, ...value }))
  const delta = comparison?.delta || {}
  const change = (key: string, percent = false) => typeof delta[key] === 'number' ? `${delta[key] > 0 ? '+' : ''}${(delta[key] * (percent ? 100 : 1)).toFixed(percent ? 2 : 0)}${percent ? ' 个百分点' : ''}` : '—'
  return <div className="mb-5 space-y-4">
    <Space wrap>
      <span className="font-semibold">扫描质量与误报回归</span>
      <Select aria-label="当前质量评估" style={{ minWidth: 300 }} value={current.id} onChange={setSelected}
        options={available.map((run) => ({ value: run.id, label: runLabel(run) }))} />
      {projectId && <Select aria-label="对比基线评估" allowClear loading={comparing} placeholder="选择另一次扫描作为对比基线" style={{ minWidth: 300 }}
        value={baseline?.id} onChange={setBaselineId} options={baselineOptions.map((run) => ({ value: run.id, label: runLabel(run) }))} />}
    </Space>
    {!['benchmark-v3-quality', 'benchmark-v4-seedless-quality'].includes(metrics.metric_version) ? <Alert type="warning" showIcon message="这是旧口径评估，请重新运行评估以获取准确率、复核成本及可靠对比。" /> : <>
      <Alert type={metrics.provisional ? 'warning' : 'info'} showIcon
        message={metrics.provisional ? '任务尚未完成：这里只是阶段评估，不能作为最终效果结论' : '准确率仅针对已标注样本，不代表全项目准确率'}
        description={`基线外正式发现 ${count(metrics.unlabeled_confirmed_findings)} 项，不自动算误报；不适用样本 ${count(metrics.inapplicable_cases)} 项、未标注样本 ${count(metrics.unlabeled_cases)} 项、标签冲突 ${count(metrics.annotation_conflicts)} 项。Token 消耗不是供应商账单。`} />
      {Number(metrics.learning_visible_cases || 0) > 0 && <Alert type="warning" showIcon message={`其中 ${metrics.learning_visible_cases} 个历史样本可能参与过规则学习，仅能用于回归检查，不能作为独立盲测准确率。新录入样本已默认与学习隔离。`} />}
      {metrics.has_warnings === true && <Alert type="warning" showIcon message="本次扫描有执行告警，请结合覆盖和补证完整性评估结果，不能仅凭问题数量减少判定优化有效。" />}
      <Descriptions bordered size="small" column={{ xs: 1, sm: 2, lg: 3 }}>
        <Descriptions.Item label="已标注样本准确率">{ratio(metrics.labeled_precision, metrics.labeled_precision_available)}</Descriptions.Item>
        <Descriptions.Item label="候选召回率">{ratio(metrics.candidate_recall, metrics.recall_available)}</Descriptions.Item>
        <Descriptions.Item label="正式召回率">{ratio(metrics.confirmed_recall, metrics.recall_available)}</Descriptions.Item>
        <Descriptions.Item label="已知负例正式误报">{count(metrics.confirmed_negative_regressions)} / {count(metrics.negative_cases)}</Descriptions.Item>
        <Descriptions.Item label="人工复核记录 / 分组">{count(counts.human_review)} / {count(metrics.workload?.human_review_clusters)}</Descriptions.Item>
        <Descriptions.Item label="自动待补证 / 其他未决">{count(counts.automatic_followup)} / {count(counts.unresolved)}</Descriptions.Item>
        <Descriptions.Item label="输入 Token">{hasCost ? `${cost.estimated_input_tokens > 0 ? '≈ ' : ''}${formatMTokens(cost.input_tokens)}` : '暂无计量数据'}</Descriptions.Item>
        <Descriptions.Item label="输出 Token">{hasCost ? `${cost.estimated_output_tokens > 0 ? '≈ ' : ''}${formatMTokens(cost.output_tokens)}` : '暂无计量数据'}</Descriptions.Item>
        <Descriptions.Item label="已计量请求 / 执行时长">{hasCost ? count(cost.requests) : '—'} / {typeof metrics.elapsed_seconds === 'number' ? `${(metrics.elapsed_seconds / 60).toFixed(2)} 分钟` : '—'}</Descriptions.Item>
      </Descriptions>
      {seedless.available === true && <Descriptions title="无先验候选的业务链基准" bordered size="small" column={{ xs: 1, sm: 2, lg: 3 }}>
        <Descriptions.Item label="发现召回率">{ratio(seedless.discovery_recall, true)}</Descriptions.Item>
        <Descriptions.Item label="确认召回率">{ratio(seedless.confirmed_recall, true)}</Descriptions.Item>
        <Descriptions.Item label="独立业务链命中 / 正例">{count(seedless.chain_origin_cases)} / {count(seedless.positive_cases)}</Descriptions.Item>
        <Descriptions.Item label="安全对照进入候选 / 总数">{count(seedless.candidate_false_positives)} / {count(seedless.safe_controls)}</Descriptions.Item>
        <Descriptions.Item label="安全对照被正式误报">{count(seedless.confirmed_false_positives)}</Descriptions.Item>
        <Descriptions.Item label="评估范围">仅已标注跨文件样本，不代表全项目召回率</Descriptions.Item>
      </Descriptions>}
      {metrics.funnel && Number(metrics.funnel.positive_cases || 0) + Number(metrics.funnel.negative_cases || 0) > 0 && <Descriptions title="分阶段漏斗归因（含已驳回候选）" bordered size="small" column={1}>
        <Descriptions.Item label="正例最终停留阶段"><FunnelStages stages={metrics.funnel.positive_stages || {}} /></Descriptions.Item>
        <Descriptions.Item label="负例到达阶段"><FunnelStages negative stages={metrics.funnel.negative_stages || {}} /></Descriptions.Item>
        <Descriptions.Item label="候选生成召回 / 验证误杀率 / 待复核率">{ratio(metrics.funnel.generation_recall, typeof metrics.funnel.generation_recall === 'number')} / {ratio(metrics.funnel.verification_loss_rate, typeof metrics.funnel.verification_loss_rate === 'number')} / {ratio(metrics.funnel.pending_rate, typeof metrics.funnel.pending_rate === 'number')}</Descriptions.Item>
        <Descriptions.Item label="各候选来源命中正例（独有）">{Object.entries(metrics.funnel.generator_hits || {}).sort((a: any, b: any) => b[1] - a[1]).map(([name, hits]: [string, any]) => `${name} ${hits}（${metrics.funnel.generator_unique_hits?.[name] || 0}）`).join('；') || '—'}</Descriptions.Item>
      </Descriptions>}
      {estimated && <p className="text-xs text-slate-500">≈ 表示包含估算 Token，估算与供应商返回值均保留来源，缺少计量不会显示为 0。</p>}
    </>}
    {compareError && <Alert type="error" showIcon message={compareError} />}
    {comparison && <Alert showIcon type={!comparison.comparable || comparison.quality_gate !== 'no_known_regression' ? 'warning' : 'info'}
      message={!comparison.comparable ? comparison.reason : comparison.quality_gate === 'no_known_regression' ? '在当前已标注正负例上未观察到退化；不代表误报清零' : '对比发现退化或评估条件不足'}
      description={comparison.comparable && <div className="space-y-1">
        <p className="m-0">候选召回 {change('candidate_recall', true)}；正式召回 {change('confirmed_recall', true)}；已知误报 {change('confirmed_negative_regressions')}；人工复核 {change('human_review')}；自动补证 {change('automatic_followup')}。</p>
        {typeof delta.seedless_discovery_recall === 'number' && <p className="m-0">无先验候选业务链：发现召回 {change('seedless_discovery_recall', true)}；安全对照误报 {change('seedless_candidate_false_positives')}。</p>}
        {typeof delta.total_tokens === 'number' && <p className="m-0">总 Token 变化：{delta.total_tokens > 0 ? '+' : delta.total_tokens < 0 ? '-' : ''}{formatMTokens(Math.abs(delta.total_tokens))}；耗时变化：{typeof delta.elapsed_seconds === 'number' ? `${delta.elapsed_seconds > 0 ? '+' : ''}${(delta.elapsed_seconds / 60).toFixed(2)} 分钟` : '—'}。</p>}
        {!comparison.controlled_conditions && <p className="m-0">模型、配置、限制或策略版本不同：仅作同源码对照，不能断言变化由单一修复导致。</p>}
        {(comparison.regressions || []).map((reason: string) => <p className="m-0" key={reason}>{reason}</p>)}
      </div>} />}
    {byTaxonomy.length > 0 && <Table size="small" rowKey="name" dataSource={byTaxonomy} pagination={{ pageSize: 8, showSizeChanger: false }} scroll={{ x: 600 }} columns={[
      { title: '漏洞类型', dataIndex: 'name' }, { title: '正例数', dataIndex: 'reportable_cases' }, { title: '负例数', dataIndex: 'negative_cases' },
      { title: '正式召回', render: (_, row) => ratio(row.confirmed_recall, row.recall_available) },
      { title: '已标注准确率', render: (_, row) => ratio(row.labeled_precision, row.labeled_precision_available) },
      { title: '正式误报数', dataIndex: 'confirmed_negative_regressions' },
    ]} />}
    {Array.isArray(metrics.cases) && metrics.cases.length > 0 && <Table size="small" rowKey={(row) => row.id || `${row.cluster_id}:${row.file_path}:${row.title}`} dataSource={metrics.cases}
      pagination={{ defaultPageSize: 10, showSizeChanger: true, pageSizeOptions: [10, 20, 50] }} scroll={{ x: 650 }} columns={[
        { title: '回归样本', dataIndex: 'title' }, { title: '源码位置', render: (_, row) => `${row.file_path || '—'}${row.line_number ? `:${row.line_number}` : ''}` },
        { title: '评估结果', render: (_, row) => <Tag color={String(row.outcome).includes('false_positive') ? 'red' : 'default'}>{outcomeNames[row.outcome] || row.outcome}</Tag> },
      ]} />}
  </div>
}
