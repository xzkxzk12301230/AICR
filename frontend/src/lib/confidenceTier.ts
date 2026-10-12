// Confidence tiers separate deterministic proof from model-only agreement.
export const CONFIDENCE_TIER_META: Record<string, { color: string; text: string; tip: string }> = {
  confirmed: { color: 'green', text: '确定性确认', tip: '源码链路已由主机逐行复核，或有确定性工具证据 / 人工确认' },
  likely: { color: 'blue', text: '模型确认', tip: '模型确认，但确定性链路检查未覆盖该类别或未完全证实' },
  needs_review: { color: 'orange', text: '待复核', tip: '证据未闭合，需要补证或人工判断' },
  informational: { color: 'default', text: '组件风险', tip: '依赖不可达或仅开发依赖；不计入漏洞总数，仍建议升级' },
  rejected: { color: 'red', text: '已排除', tip: '已被驳回或人工标记误报/忽略' },
}

export const CONFIDENCE_TIER_FILTERS = [
  { value: 'reportable', label: '报告视图：确定性确认 + 严重/高危模型确认' },
  { value: 'all', label: '全部正式发现' },
  { value: 'confirmed', label: '仅确定性确认' },
  { value: 'likely', label: '仅模型确认' },
  { value: 'informational', label: '组件风险（不可达/开发依赖）' },
]

export function confidenceTierMeta(tier?: string) {
  return CONFIDENCE_TIER_META[String(tier || '').toLowerCase()]
}

export const REVIEW_TAG_LABELS: Record<string, { color: string; text: string }> = {
  adversarial_reviewed: { color: 'cyan', text: '已通过对抗复核' },
  adversarial_refuted: { color: 'volcano', text: '对抗复核提出反证' },
  second_opinion_agreed: { color: 'green', text: '第二模型一致' },
  second_opinion_disagreed: { color: 'volcano', text: '第二模型不一致' },
  second_opinion_unavailable: { color: 'default', text: '第二模型不可用' },
  secret_live_verified: { color: 'red', text: '凭据在线验证有效' },
  component_risk: { color: 'default', text: '组件风险' },
}

export function findingTags(finding: any): string[] {
  const raw = finding?.tags
  if (Array.isArray(raw)) return raw.map(String)
  try {
    const parsed = JSON.parse(raw || '[]')
    return Array.isArray(parsed) ? parsed.map(String) : []
  } catch {
    return []
  }
}
