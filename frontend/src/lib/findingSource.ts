// Source is copied exactly as supplied, including its indentation and final
// newline. Display line numbers are added by the view and never to clipboard.
export function findingSourceText(...values: unknown[]): string {
  for (const value of values) {
    if (typeof value === 'string' && value.trim()) return value
  }
  return ''
}

export function findingIsTrivy(finding: any): boolean {
  let evidence = finding?.evidence_json
  if (typeof evidence === 'string') {
    try { evidence = JSON.parse(evidence) } catch { evidence = null }
  }
  return [finding?.scanner, evidence?.tool].some(
    (value) => typeof value === 'string' && value.trim().toLowerCase() === 'trivy',
  )
}

function findingSourceRecord(value: unknown): Record<string, any> {
  if (typeof value === 'string') {
    try { value = JSON.parse(value) } catch { return {} }
  }
  return value && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, any> : {}
}

export type FindingRemediationView = {
  status: 'ready' | 'not_generated' | 'unavailable' | 'failed' | 'not_applicable'
  code: string
  description: string
  reason: string
  retryable: boolean
}

export function findingRemediationView(finding: any, result?: any, requestError = ''): FindingRemediationView {
  const stored = findingSourceRecord(findingSourceRecord(finding?.finding_metadata).remediation)
  const reason = findingSourceText(requestError, result?.reason, stored.reason).trim()
  const candidate = findingSourceText(result?.status === 'ready' ? result.fix_code : '', finding?.fix_code)
  const text = candidate.trim()
  const isReason = Boolean(text) && (
    [result?.reason, stored.reason, requestError].some((value) => typeof value === 'string' && value.trim() === text)
    || /^(?:模型未返回(?:完整|有效|可复制)|未能生成(?:完整|有效|可复制)|修复代码生成失败|未返回可复制的修复代码)/.test(text)
  )
  // Top-level code has already passed the detail endpoint's source contract.
  // Never recover code from metadata: the endpoint may have cleared it after
  // validation. Valid code takes precedence over stale failure metadata.
  if (candidate && !isReason) {
    return { status: 'ready', code: candidate, description: findingSourceText(result?.fix_description, finding?.fix_description), reason: '', retryable: false }
  }
  const rawStatus = String(result?.status || stored.status || '').trim().toLowerCase()
  const status = requestError || rawStatus === 'failed' || rawStatus === 'error'
    ? 'failed'
    : rawStatus === 'not_applicable'
      ? 'not_applicable'
      : rawStatus === 'unavailable' || rawStatus === 'ready' || reason || isReason
        ? 'unavailable'
        : 'not_generated'
  return { status, code: '', description: '', reason: reason || (isReason ? text : ''), retryable: status !== 'not_applicable' }
}
