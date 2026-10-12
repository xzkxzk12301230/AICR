import { useTranslation } from 'react-i18next'

export interface LLMUsageSummaryData {
  input_tokens: number
  output_tokens: number
  estimated_input_tokens: number
  estimated_output_tokens: number
  requests: number
}

export function tokensToMillions(value: number | undefined | null): number {
  return Number(value || 0) / 1_000_000
}

export function formatMTokens(value: number | undefined | null, locale = 'zh-CN'): string {
  const millions = tokensToMillions(value)
  if (millions > 0 && millions < 0.01) return '<0.01 M token'
  return `${millions.toLocaleString(locale, { minimumFractionDigits: 2, maximumFractionDigits: 2 })} M token`
}

export function LLMUsageCompact({ usage }: { usage?: LLMUsageSummaryData | null }) {
  const { t, i18n } = useTranslation()
  if (!usage) return <span className="text-slate-400">—</span>
  const approximate = usage.estimated_input_tokens > 0 || usage.estimated_output_tokens > 0
  const total = usage.input_tokens + usage.output_tokens
  return (
    <span title={String(t('llmUsage.taskBreakdown', '输入 {{input}} · 输出 {{output}} · {{requests}} 次请求', {
      input: formatMTokens(usage.input_tokens, i18n.language),
      output: formatMTokens(usage.output_tokens, i18n.language),
      requests: usage.requests,
    }))}>
      {approximate ? '≈' : ''}{formatMTokens(total, i18n.language)}
    </span>
  )
}

export function TaskLLMUsage({ usage }: { usage?: LLMUsageSummaryData | null }) {
  const { t, i18n } = useTranslation()
  const total = Number(usage?.input_tokens || 0) + Number(usage?.output_tokens || 0)
  const approximate = Number(usage?.estimated_input_tokens || 0) + Number(usage?.estimated_output_tokens || 0) > 0
  return (
    <section className="scan-detail-panel" style={{ marginBottom: 16 }}>
      <div className="scan-detail-panel-heading">
        <div>
          <span className="scan-detail-panel-kicker">LLM TOKEN</span>
          <h3>{t('llmUsage.taskTitle', '本任务模型用量')}</h3>
        </div>
        {usage && <span className="scan-detail-panel-count">{t('llmUsage.requests', '{{count}} 次模型请求', { count: usage.requests })}</span>}
      </div>
      {!usage ? (
        <div className="text-sm text-slate-500">{t('llmUsage.noTaskData', '暂无计量记录；仅统计新版本部署后的模型调用。')}</div>
      ) : (
        <>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
            <div className="rounded-lg border border-slate-200 p-3">
              <div className="text-xs text-slate-500">{t('llmUsage.input', '输入')}</div>
              <strong className="tabular-nums">{usage.estimated_input_tokens > 0 ? '≈' : ''}{formatMTokens(usage.input_tokens, i18n.language)}</strong>
            </div>
            <div className="rounded-lg border border-slate-200 p-3">
              <div className="text-xs text-slate-500">{t('llmUsage.output', '输出')}</div>
              <strong className="tabular-nums">{usage.estimated_output_tokens > 0 ? '≈' : ''}{formatMTokens(usage.output_tokens, i18n.language)}</strong>
            </div>
            <div className="rounded-lg border border-slate-200 p-3">
              <div className="text-xs text-slate-500">{t('llmUsage.total', '合计')}</div>
              <strong className="tabular-nums">{approximate ? '≈' : ''}{formatMTokens(total, i18n.language)}</strong>
            </div>
          </div>
          {approximate && <div className="mt-2 text-xs text-amber-700">{t('llmUsage.estimatedHint', '≈ 表示部分模型请求未返回精确 token 用量，已估算；账单以服务商为准。')}</div>}
        </>
      )}
    </section>
  )
}
