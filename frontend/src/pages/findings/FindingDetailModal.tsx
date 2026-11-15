import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import {
  Alert,
  Button,
  Collapse,
  Divider,
  Dropdown,
  Modal,
  Select,
  Skeleton,
  Tag,
  Tooltip,
  message,
} from 'antd'
import {
  AlertOutlined,
  BranchesOutlined,
  CheckCircleOutlined,
  CodeOutlined,
  CopyOutlined,
  EditOutlined,
  FileSearchOutlined,
  SafetyCertificateOutlined,
  StopOutlined,
  ToolOutlined,
} from '@ant-design/icons'
import { useTranslation } from 'react-i18next'
import { scanAPI, projectAPI, type FindingFixCodeResult } from '@/lib/api'
import { findingIsTrivy, findingRemediationView, findingSourceText } from '@/lib/findingSource'
import i18n from '@/i18n'
import { SeverityPill } from '@/components/Pills'
import { REVIEW_TAG_LABELS, confidenceTierMeta, findingTags } from '@/lib/confidenceTier'

type FlowRole = 'source' | 'propagation' | 'sink' | ''

type FlowStep = {
  label: string
  detail?: string
  code?: string
  file?: string
  line?: number
  functionCode?: string
  functionName?: string
  functionStartLine?: number
  functionEndLine?: number
  functionSourceStatus?: string
  functionSourceReason?: string
  role: FlowRole
}

type FindingLocation = {
  filePath: string
  lineStart?: number
  lineEnd?: number
}

type FindingDetailModalProps = {
  finding: any | null
  onClose: () => void
  onEdit: (finding: any) => void
  onSuppress: (finding: any) => void | Promise<void>
  onStatusChange: (finding: any, status: string) => void | Promise<void>
  onCreateFixProposal: (finding: any) => void | Promise<void>
  // false 时只保留漏洞审计操作（确认、标记误报），隐藏编辑、抑制、修复与评估样本（安全运营）
  canEditFinding?: boolean
  // 提供时在底部显示严重级别下拉（安全运营：不能编辑漏洞内容，但可以改严重级别）
  onSeverityChange?: (finding: any, severity: string) => void | Promise<void>
}

const severityMap: Record<string, { color: string; text: string }> = {
  critical: { color: 'red', text: '严重' },
  high: { color: 'orange', text: '高危' },
  medium: { color: 'gold', text: '中危' },
  low: { color: 'blue', text: '低危' },
  info: { color: 'default', text: '信息' },
}

const statusMap: Record<string, { color: string; text: string }> = {
  open: { color: 'error', text: '待处理' },
  confirmed: { color: 'warning', text: '已确认' },
  fixed: { color: 'success', text: '已修复' },
  false_positive: { color: 'default', text: '误报' },
  ignored: { color: 'default', text: '已忽略' },
}

const verificationMap: Record<string, { color: string; text: string }> = {
  confirmed: { color: 'success', text: 'AI 已确认' },
  rejected: { color: 'default', text: 'AI 已排除' },
  needs_review: { color: 'warning', text: '待人工复核' },
  not_required: { color: 'default', text: '无需复核' },
  unverified: { color: 'default', text: '尚未验证' },
}

const evidenceGradeMap: Record<string, { color: string; text: string }> = {
  A: { color: 'green', text: '证据 A' },
  B: { color: 'blue', text: '证据 B' },
  C: { color: 'orange', text: '证据 C' },
  D: { color: 'red', text: '证据 D' },
}

const functionKeywords = new Set([
  'if',
  'for',
  'while',
  'switch',
  'catch',
  'return',
  'new',
  'throw',
  'typeof',
  'sizeof',
  'source',
  'sink',
  'propagation',
  'security',
  'vulnerability',
  'risk',
])

const genericFindingLabels = new Set([
  'general',
  'generic',
  'general issue',
  'generic issue',
  'general security issue',
  'security',
  'security risk',
  'security finding',
  'security issue',
  'security vulnerability',
  'unknown vulnerability',
  'potential vulnerability',
  'unknown issue',
  'unidentified issue',
  'finding',
  'vulnerability',
  'risk',
  'source',
  'sink',
  'propagation',
  'dangerous function',
  'dangerous call',
  'entry point',
  '安全',
  '安全风险',
  '安全问题',
  '安全漏洞',
  '安全发现',
  '漏洞',
  '风险',
  '通用',
  '一般',
  '通用问题',
  '一般问题',
  '通用安全问题',
  '未识别具体漏洞名称',
  'unidentified vulnerability name',
  '污点源',
  '污点源头',
  '污点参数',
  '外部输入',
  '危险函数',
  '危险调用',
  '执行函数',
  '传播函数',
  'ai candidate invalid: unidentified vulnerability type',
  'ai 候选无效：未识别具体漏洞类型',
])

const genericFindingContextLabels = new Set([
  'template', 'templating', 'configuration', 'config',
  'json', 'yaml', 'yml', 'xml', 'html', 'css',
  'javascript', 'typescript', 'java', 'python', 'golang', 'go',
  'source', 'source code', 'code', 'script', 'style', 'page',
  'frontend', 'backend', 'client', 'server', 'application', 'app',
  'api', 'endpoint', 'route', 'controller', 'service',
  'function', 'method', 'class', 'module', 'package',
  'file', 'directory', 'dependency', 'library', 'component', 'framework',
  'input', 'output', 'data', 'context', 'file type', 'language', 'layer',
  'authentication', 'authorization', 'access control', 'cryptography', 'crypto',
  'database', 'network', 'storage', 'logging', 'session', 'cookie', 'header',
  'request', 'response', 'upload', 'redirect', 'serialization', 'deserialization', 'injection',
  'semgrep', 'bandit', 'gosec', 'trivy', 'gitleaks', 'trufflehog', 'osv', 'osv scanner', 'scanner', 'tool',
  'critical', 'high', 'medium', 'low', 'info', 'informational',
  'index', 'main', 'default', 'base', 'common', 'core', 'misc', 'other', 'others', 'test', 'example', 'sample',
  'bug', 'quality', 'performance', 'style', 'maintainability', 'logic', 'business logic',
  'unsafe', 'insecure', 'weak', 'improper', 'missing', 'error',
  '模板', '配置', '文件', '文件类型', '代码', '源码', '脚本', '样式', '页面',
  '前端', '后端', '客户端', '服务端', '应用', '接口', '路由', '控制器', '服务',
  '函数', '方法', '类', '模块', '包', '依赖', '库', '组件', '框架',
  '输入', '输出', '数据', '上下文', '语言', '层级',
  '认证', '鉴权', '授权', '访问控制', '密码学', '加密', '数据库', '网络', '存储', '日志',
  '会话', '请求', '响应', '上传', '重定向', '序列化', '反序列化', '注入',
  '扫描器', '工具', '严重', '高危', '中危', '低危', '信息',
  '默认', '基础', '公共', '核心', '其他', '示例', '样例', '测试', '缺陷', '质量', '性能',
  '样式', '可维护性', '逻辑', '业务逻辑', '不安全', '薄弱', '不当', '缺失', '错误',
])

const localizedCWEName: Record<string, string> = {
  '20': '输入验证不当',
  '22': '路径遍历',
  '77': '命令注入',
  '78': '操作系统命令注入',
  '79': '跨站脚本（XSS）',
  '89': 'SQL 注入',
  '94': '代码注入',
  '200': '敏感信息泄露',
  '287': '身份认证不当',
  '295': '证书验证不当',
  '306': '关键功能缺少身份认证',
  '312': '敏感信息明文存储',
  '319': '敏感信息明文传输',
  '326': '加密强度不足',
  '327': '使用不安全的加密算法',
  '352': '跨站请求伪造（CSRF）',
  '400': '资源消耗未受限制',
  '434': '危险文件上传限制不当',
  '462': '关联列表重复键风险',
  '476': '空指针解引用',
  '502': '不安全反序列化',
  '521': '密码强度要求不足',
  '522': '凭据保护不足',
  '532': '日志中写入敏感信息',
  '601': '开放重定向',
  '611': 'XML 外部实体注入（XXE）',
  '639': '不安全的直接对象引用（IDOR）',
  '732': '关键资源权限分配不当',
  '770': '资源分配缺少限制',
  '776': 'XML 实体递归扩展限制不当',
  '787': '越界写入',
  '798': '硬编码凭据',
  '829': '引入不可信来源的功能',
  '862': '缺少授权检查',
  '863': '授权检查错误',
  '918': '服务端请求伪造（SSRF）',
  '943': '数据查询注入',
}

const negativeFindingLabels = new Set([
  'no vulnerability',
  'no vulnerabilities',
  'not vulnerable',
  'not a vulnerability',
  'no security issue',
  'no security issues',
  'no security risk',
  'no risk',
  'no issue',
  'safe',
  'safe code',
  'code is safe',
  'secure',
  'false positive',
  '无漏洞',
  '没有漏洞',
  '不存在漏洞',
  '未发现漏洞',
  '非漏洞',
  '不是漏洞',
  '无安全问题',
  '无安全风险',
  '不存在安全风险',
  '未发现安全风险',
  '无风险',
  '安全代码',
  '代码安全',
  '确认安全',
  '误报',
])

function normalizedFindingLabel(value: unknown) {
  return textValue(value)
    .replace(/\s+/g, ' ')
    .trim()
    .toLowerCase()
    .replace(/^[-_/.,;:：()（）[\]{}<>`'"]+|[-_/.,;:：()（）[\]{}<>`'"]+$/g, '')
    .trim()
}

export function isNegativeFindingLabel(value: unknown) {
  const label = normalizedFindingLabel(value)
  return negativeFindingLabels.has(label) || /^误报[:：].*未发现/.test(label)
}

export function isGenericFindingLabel(value: unknown) {
  const label = normalizedFindingLabel(value)
  if (!label || negativeFindingLabels.has(label) || genericFindingLabels.has(label)) return true
  if (genericFindingContextLabels.has(label)) return true
  for (const suffix of [
    ' issue', ' risk', ' finding', ' vulnerability', ' problem', ' security issue', ' security risk',
    '问题', '风险', '发现', '漏洞', '安全问题', '安全风险', '安全漏洞',
  ]) {
    if (label.endsWith(suffix) && genericFindingContextLabels.has(label.slice(0, -suffix.length).trim())) return true
  }
  if (/^(?:security(?:\s+(?:risk|finding|issue|flaw|vulnerability))?|安全(?:漏洞|风险|问题|发现)?)[\s\-_:：()（）[\]{}]*(?:cwe[-_ ]?\d+)?[\s()（）[\]{}]*$/i.test(label)) return true
  return /^cwe[-_ ]?\d+(?:\s*[,/;、]\s*cwe[-_ ]?\d+)*(?:\s*(?:risk|finding|vulnerability|issue|风险|漏洞|问题))?$/i.test(label)
}

function findingCWEName(finding: any) {
  const text = [finding?.cwe, finding?.title, finding?.category, finding?.vulnerability_type]
    .map(textValue)
    .join(' ')
  const match = text.match(/\bcwe[-_ ]?(\d+)\b/i)
  return match ? (localizedCWEName[match[1]] ?? '') : ''
}

function findingHasOnlyGenericIdentity(finding: any) {
  if (findingCWEName(finding)) return false
  const identities = [finding?.title, finding?.category, finding?.vulnerability_type]
    .map(textValue)
    .filter(Boolean)
  return identities.length > 0 && identities.every(isGenericFindingLabel)
}

export function findingDisplayTitle(finding: any) {
  if ([finding?.title, finding?.category, finding?.vulnerability_type].some(isNegativeFindingLabel)) {
    const issue = [finding?.category, finding?.vulnerability_type]
      .map(textValue)
      .find((value) => !isNegativeFindingLabel(value) && !isGenericFindingLabel(value))
    return issue ? `误报：未发现“${issue}”` : '误报：未发现可报告的安全漏洞'
  }
  const cweName = findingCWEName(finding)
  if (cweName && isGenericFindingLabel(finding?.title)) return cweName
  if (findingHasOnlyGenericIdentity(finding)) return '误报：未识别具体漏洞类型'
  for (const value of [finding?.title, finding?.vulnerability_type, finding?.category]) {
    const label = textValue(value)
    if (!isGenericFindingLabel(label)) return label
  }
  if (cweName) return cweName
  const cwe = textValue(finding?.cwe)
  return cwe
    ? `${cwe}（具体漏洞名称缺失，请重新扫描）`
    : '未识别具体漏洞类型（结果无效）'
}

export function findingDisplayCategory(finding: any) {
  const cweName = findingCWEName(finding)
  if (cweName && isGenericFindingLabel(finding?.category)) return cweName
  if (findingHasOnlyGenericIdentity(finding)) return '无有效漏洞分类'
  return textValue(finding?.category)
}

function asRecord(value: unknown): Record<string, any> | null {
  return value && typeof value === 'object' && !Array.isArray(value)
    ? value as Record<string, any>
    : null
}

function parseJSON(value: unknown): unknown {
  if (typeof value !== 'string') return value
  const text = value.trim()
  if (!text) return null
  try {
    return JSON.parse(text)
  } catch {
    return value
  }
}

function textValue(value: unknown): string {
  if (typeof value === 'string') return value.trim()
  if (typeof value === 'number' || typeof value === 'boolean') return String(value)
  return ''
}

function numberValue(value: unknown): number | undefined {
  if (typeof value === 'number' && Number.isFinite(value)) return value
  if (typeof value === 'string' && value.trim()) {
    const parsed = Number(value)
    if (Number.isFinite(parsed)) return parsed
  }
  return undefined
}

function firstText(...values: unknown[]) {
  for (const value of values) {
    const text = textValue(value)
    if (text) return text
  }
  return ''
}

function firstConcreteFlowText(...values: unknown[]) {
  for (const value of values) {
    if (!isGenericFindingLabel(value)) return textValue(value)
  }
  return ''
}

function normalizedVerificationStatus(value: unknown) {
  return textValue(value).toLowerCase().replace(/[-\s]+/g, '_')
}

function detectRole(value: unknown): FlowRole {
  const text = textValue(value).toLowerCase()
  if (/source|污点源|污点参数|外部输入/.test(text)) return 'source'
  if (/sink|执行点|危险函数|最终执行|触发/.test(text)) return 'sink'
  if (/propagat|传播|中间|经过|传递/.test(text)) return 'propagation'
  return ''
}

function normalizeFlowSteps(value: unknown, finding: any): FlowStep[] {
  const parsed = parseJSON(value)
  if (!parsed) return []

  if (typeof parsed === 'string') {
    return parsed
      .split(/\r?\n|->|=>|→/)
      .map((item) => item.trim())
      .filter((item) => Boolean(item) && !isGenericFindingLabel(item))
      .map((label) => ({
        label,
        detail: label,
        role: detectRole(label),
      }))
  }

  const record = asRecord(parsed)
  if (record) {
    const nested = record.steps ?? record.path ?? record.dataflow ?? record.flow ?? record.chain_nodes ?? record.nodes
    if (nested && nested !== parsed) return normalizeFlowSteps(nested, finding)
  }

  if (!Array.isArray(parsed)) return []

  return parsed
    .map((item, index): FlowStep | null => {
      if (typeof item === 'string') {
        if (isGenericFindingLabel(item)) return null
        return { label: item, detail: item, role: detectRole(item) }
      }
      const node = asRecord(item)
      if (!node) return null

      const role = detectRole(node.role ?? node.kind ?? node.type ?? node.stage)
      const label = firstConcreteFlowText(
        node.name,
        node.function,
        node.method,
        node.label,
        node.step,
        node.stage,
      ) || (role === 'source' ? '污点源' : role === 'sink' ? '危险函数' : `步骤 ${index + 1}`)
      const detail = firstConcreteFlowText(node.description, node.detail, node.evidence, node.statement)
      const code = findingSourceText(node.code, node.code_snippet, node.snippet)
      return {
        label,
        detail: detail || undefined,
        code: code || undefined,
        file: firstText(node.file_path, node.file, finding?.file_path) || undefined,
        line: numberValue(node.line ?? node.line_number ?? node.line_start),
        functionCode: findingSourceText(node.function_code, node.functionCode) || undefined,
        functionName: firstText(node.function_name, node.functionName) || undefined,
        functionStartLine: numberValue(node.function_start_line ?? node.functionStartLine),
        functionEndLine: numberValue(node.function_end_line ?? node.functionEndLine),
        functionSourceStatus: firstText(node.function_source_status, node.source_status) || undefined,
        functionSourceReason: firstText(node.function_source_reason, node.source_reason) || undefined,
        role: role || detectRole(`${label} ${detail}`),
      }
    })
    .filter((step): step is FlowStep => Boolean(step))
}

function flowStepsForFinding(finding: any, remoteNodes: unknown): FlowStep[] {
  const remote = normalizeFlowSteps(remoteNodes, finding)
  if (remote.length > 0) return remote

  const embedded = normalizeFlowSteps(finding?.chain_nodes, finding)
  if (embedded.length > 0) return embedded

  const evidence = asRecord(parseJSON(finding?.evidence_json))
  const chainGraph = asRecord(evidence?.chain_graph)
  const evidenceNodes = normalizeFlowSteps(chainGraph?.chain_nodes, finding)
  if (evidenceNodes.length > 0) return evidenceNodes

  return normalizeFlowSteps(finding?.dataflow_path ?? finding?.data_flow, finding)
}

function evidenceRecord(finding: any) {
  return asRecord(parseJSON(finding?.evidence_json)) ?? {}
}

function findingUsesTaintFlow(finding: any, evidence: Record<string, any>) {
  if ([finding?.title, finding?.category, finding?.vulnerability_type].some(isNegativeFindingLabel)) return false
  if (findingHasOnlyGenericIdentity(finding)) return false
  const findingType = firstText(evidence.finding_type).toLowerCase()
  if (['dependency', 'misconfiguration', 'secret', 'license'].includes(findingType)) return false

  const vulnerabilityType = firstText(finding?.vulnerability_type).toLowerCase()
  if (/配置基线|第三方依赖|许可证合规|misconfiguration|dependency|license/.test(vulnerabilityType)) return false

  const scanner = firstText(evidence.tool, finding?.scanner).toLowerCase()
  const ruleID = firstText(evidence.rule_id, finding?.matched_rule_code).toUpperCase()
  if (scanner === 'trivy' && /^(?:AVD-)?DS-/.test(ruleID)) return false
  return true
}

function findingIsConfigurationIssue(finding: any, evidence: Record<string, any>) {
  if (firstText(evidence.finding_type).toLowerCase() === 'misconfiguration') return true
  if (/配置基线|misconfiguration/.test(firstText(finding?.vulnerability_type).toLowerCase())) return true
  const scanner = firstText(evidence.tool, finding?.scanner).toLowerCase()
  const ruleID = firstText(evidence.rule_id, finding?.matched_rule_code).toUpperCase()
  return scanner === 'trivy' && /^(?:AVD-)?DS-/.test(ruleID)
}

const PROOF_STATUS_TEXT: Record<string, { type: 'success' | 'warning' | 'info'; text: string }> = {
  verified: { type: 'success', text: '确定性链路检查：已在原始源码中逐行证实' },
  broken: { type: 'warning', text: '确定性链路检查：发现断点' },
  unknown: { type: 'info', text: '确定性链路检查：未能完全证实（不代表误报）' },
}

// Host-side deterministic observations: chain proof, dependency reachability
// and defense-profile assessment. They explain the confidence tier.
function DeterministicChecks({ metadata }: { metadata: Record<string, any> }) {
  const proof = asRecord(metadata.deterministic_proof)
  const reachability = asRecord(metadata.dependency_reachability)
  const defense = asRecord(metadata.defense_profile_assessment)
  const proofStatus = PROOF_STATUS_TEXT[textValue(proof?.status)]
  if (!proofStatus && !reachability && !defense) return null
  const proofBreak = asRecord(proof?.break)
  return (
    <section className="space-y-2">
      {proofStatus && (
        <Alert
          type={proofStatus.type}
          showIcon
          message={proofStatus.text}
          description={[textValue(proof?.reason), proofBreak ? `断点：${textValue(proofBreak.node)} — ${textValue(proofBreak.detail)}` : ''].filter(Boolean).join('；')}
        />
      )}
      {reachability && (
        <Alert
          type={['unreachable', 'dev_only'].includes(textValue(reachability.status)) ? 'info' : 'warning'}
          showIcon
          message={`依赖可达性：${({ reachable: '调用可达', imported: '业务代码已导入', unreachable: '不可达（组件风险）', dev_only: '仅开发依赖（组件风险）', unknown: '无法判定' } as Record<string, string>)[textValue(reachability.status)] || textValue(reachability.status)}`}
          description={[textValue(reachability.reason), textValue(reachability.evidence)].filter(Boolean).join('；')}
        />
      )}
      {defense && (
        <Alert
          type="info"
          showIcon
          message={`防御画像预判：${textValue(defense.engine) || textValue(defense.decision)}`}
          description={[textValue(defense.reason), ...(Array.isArray(defense.evidence) ? defense.evidence.map(textValue) : [])].filter(Boolean).join('；')}
        />
      )}
    </section>
  )
}

function findingMetadataRecord(finding: any) {
  return asRecord(parseJSON(finding?.finding_metadata)) ?? {}
}

function verificationResultRecord(finding: any) {
  return asRecord(parseJSON(finding?.verification_result)) ?? {}
}

function decisionCardRecord(finding: any) {
  const direct = asRecord(parseJSON(finding?.decision_card))
  if (direct) return direct
  return asRecord(findingMetadataRecord(finding).decision_card) ?? {}
}

function reviewReason(finding: any) {
  const evidence = evidenceRecord(finding)
  const verification = asRecord(evidence.ai_verification)
  const verificationResult = verificationResultRecord(finding)
  const metadata = findingMetadataRecord(finding)
  const contract = asRecord(metadata.evidence_contract)
  const decision = decisionCardRecord(finding)
  return firstText(
    finding?.review_reason,
    finding?.verification_reason,
    verificationResult.reason,
    decision.final_reason,
    contract?.reason,
    verification?.reason,
    evidence.review_reason,
    evidence.verification_reason,
  )
}

function sourceVariable(finding: any, steps: FlowStep[]) {
  const evidence = evidenceRecord(finding)
  const chainGraph = asRecord(evidence.chain_graph)
  const explicit = firstConcreteFlowText(
    finding?.source_variable,
    evidence.source_variable,
    evidence.variable_name,
    evidence.tainted_variable,
    chainGraph?.source_variable,
  )
  if (explicit) return explicit

  const sourceStep = steps.find((step) => step.role === 'source')
  if (sourceStep?.label && !isGenericFindingLabel(sourceStep.label) && !/^(source|污点源|污点参数|外部输入)$/i.test(sourceStep.label)) {
    return sourceStep.label
  }

  const searchable = [
    sourceStep?.detail,
    finding?.data_flow,
    finding?.description,
  ].filter(Boolean).join('\n')
  const patterns = [
    /(?:参数|变量|parameter|param|variable)\s*[:：]?\s*[`'"]?([A-Za-z_$][\w$.-]*)/i,
    /(?:getParameter|@RequestParam|@PathVariable)\s*\(?\s*[`'"]?([A-Za-z_$][\w$.-]*)/i,
    /\$\{\s*([A-Za-z_$][\w$.-]*)\s*\}/,
  ]
  for (const pattern of patterns) {
    const match = searchable.match(pattern)
    if (match?.[1]) return match[1]
  }
  return ''
}

function taintSource(finding: any, steps: FlowStep[]) {
  const step = steps.find((item) => item.role === 'source')
  return firstConcreteFlowText(finding?.source, step?.detail, step?.label)
}

function dangerousSink(finding: any, steps: FlowStep[]) {
  const step = [...steps].reverse().find((item) => item.role === 'sink')
  return firstConcreteFlowText(finding?.sink, step?.label, step?.detail)
}

function affectedFunctions(finding: any, steps: FlowStep[]) {
  const names = new Set<string>()
  const add = (value: unknown) => {
    const name = textValue(value)
    if (name && !isGenericFindingLabel(name) && !functionKeywords.has(name.toLowerCase()) && name.length <= 120) names.add(name)
  }

  for (const step of steps) {
    if (step.role === 'propagation' || step.role === 'sink') add(step.label)
  }
  add(finding?.function_name)

  const searchable = [
    finding?.data_flow,
    finding?.description,
    finding?.code_snippet,
    ...steps.flatMap((step) => [step.label, step.detail, step.code]),
  ].filter(Boolean).join('\n')
  for (const match of searchable.matchAll(/\b([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)?)\s*\(/g)) {
    const name = match[1]
    const baseName = name.split('.').pop() ?? name
    if (!functionKeywords.has(baseName.toLowerCase())) add(name)
  }
  return [...names].slice(0, 8)
}

function normalizeLocations(finding: any): FindingLocation[] {
  const evidence = evidenceRecord(finding)
  const raw = finding?.member_findings
    ?? finding?.affected_locations
    ?? evidence.merged_locations
    ?? evidence.affected_locations
  const locations: FindingLocation[] = []
  const seen = new Set<string>()

  const add = (value: any) => {
    if (typeof value === 'string') {
      const key = value.trim()
      if (key && !seen.has(key)) {
        seen.add(key)
        locations.push({ filePath: key })
      }
      return
    }
    const record = asRecord(value)
    if (!record) return
    const filePath = firstText(record.file_path, record.file, finding?.file_path)
    const lineStart = numberValue(record.line_number ?? record.line_start ?? record.line)
    const lineEnd = numberValue(record.end_line ?? record.line_end)
    const key = `${filePath}:${lineStart ?? ''}:${lineEnd ?? ''}`
    if (!filePath || seen.has(key)) return
    seen.add(key)
    locations.push({ filePath, lineStart, lineEnd })
  }

  if (Array.isArray(raw)) raw.forEach(add)
  if (locations.length === 0) {
    add({
      file_path: finding?.file_path,
      line_number: finding?.line_number,
      end_line: finding?.end_line,
    })
  }
  return locations
}

function locationLabel(location: FindingLocation) {
  if (!location.lineStart) return location.filePath || '-'
  if (location.lineEnd && location.lineEnd !== location.lineStart) {
    return `${location.filePath}:${location.lineStart}-${location.lineEnd}`
  }
  return `${location.filePath}:${location.lineStart}`
}

function scannerNames(finding: any) {
  const names = new Set<string>()
  const add = (value: unknown) => {
    const name = textValue(value)
    if (name && name !== 'verified_merged') names.add(name)
  }
  const collect = (value: unknown) => {
    const record = asRecord(value)
    if (!record) return
    add(record.tool)
    add(record.scanner)
    if (Array.isArray(record.evidence_scanners)) record.evidence_scanners.forEach(add)
    if (Array.isArray(record.evidence_sources)) record.evidence_sources.forEach(collect)
  }
  collect(evidenceRecord(finding))
  add(finding?.scanner)
  return [...names]
}

function scannerColor(scanner: string) {
  if (scanner === 'ai_llm') return 'purple'
  if (scanner.startsWith('rule:')) return 'cyan'
  if (scanner) return 'geekblue'
  return 'default'
}

function confidenceLabel(value: unknown) {
  const confidence = numberValue(value)
  if (confidence == null) return '-'
  return `${Math.round(Math.min(1, Math.max(0, confidence)) * 100)}%`
}

function isCodeLike(value: string) {
  return /[{}();=<>]|\b(?:function|class|return|public|private|protected|const|let|var|def|func|import|SELECT|UPDATE|INSERT|DELETE)\b/i.test(value)
}

function embeddedCodeStartLine(value: string) {
  const lines = value.split(/\r?\n/)
  const numbered = lines
    .map((line) => line.match(/^\s*(\d+)\s*\|\s?/))
    .filter(Boolean)
  if (numbered.length < 2 || numbered.length < Math.ceil(lines.length * 0.6)) return 0
  return Number(numbered[0]?.[1] || 0)
}

function normalizeStoredCode(value: string, fallbackStartLine: number) {
  const embeddedStart = embeddedCodeStartLine(value)
  if (!embeddedStart) return { code: value, startLine: fallbackStartLine }
  return {
    code: value
      .split(/\r?\n/)
      .map((line) => line.replace(/^\s*\d+\s*\|\s?/, ''))
      .join('\n'),
    startLine: embeddedStart,
  }
}

async function copyText(value: string) {
  if (!value) return
  try {
    await navigator.clipboard.writeText(value)
    message.success(i18n.t('findings.copy.success', '已复制'))
  } catch {
    message.error(i18n.t('findings.copy.fail', '复制失败'))
  }
}

function SectionTitle({ icon, children }: { icon: ReactNode; children: ReactNode }) {
  return (
    <div className="mb-2 flex items-center gap-2 text-sm font-bold uppercase text-slate-900">
      <span className="text-orange-500">{icon}</span>
      {children}
    </div>
  )
}

function CopyableBlock({
  value,
  code = false,
  startLine,
}: {
  value: string
  code?: boolean
  startLine?: number
}) {
  const { t } = useTranslation()
  if (!value.trim()) return null
  const displayValue = code && startLine
    ? value
      .split(/\r?\n/)
      .map((line, index) => `${String(startLine + index).padStart(4, ' ')} | ${line}`)
      .join('\n')
    : value
  return (
    <div className="relative rounded border border-slate-200 bg-slate-50 p-3 pr-12">
      <Tooltip title={t('findings.btn.copy', '复制')}>
        <Button
          size="small"
          icon={<CopyOutlined />}
          className="absolute right-2 top-2"
          aria-label={t('findings.btn.copy', '复制')}
          onClick={() => void copyText(value)}
        />
      </Tooltip>
      {code ? (
        <pre className="m-0 max-h-80 overflow-auto whitespace-pre text-xs leading-6 text-slate-800">
          <code>{displayValue}</code>
        </pre>
      ) : (
        <div className="whitespace-pre-wrap break-words text-sm leading-6 text-slate-700">{value}</div>
      )}
    </div>
  )
}

function DetailSection({
  title,
  value,
  code = false,
  startLine,
}: {
  title: string
  value: string
  code?: boolean
  startLine?: number
}) {
  if (!value.trim()) return null
  return (
    <section>
      <SectionTitle icon={code ? <CodeOutlined /> : <FileSearchOutlined />}>{title}</SectionTitle>
      <CopyableBlock value={value} code={code} startLine={startLine} />
    </section>
  )
}

export default function FindingDetailModal({
  finding: selectedFinding,
  onClose,
  onEdit,
  onSuppress,
  onStatusChange,
  onCreateFixProposal,
  canEditFinding = true,
  onSeverityChange,
}: FindingDetailModalProps) {
  const { t } = useTranslation()
  const [remoteFinding, setRemoteFinding] = useState<any | null>(null)
  const [remoteNodes, setRemoteNodes] = useState<unknown[]>([])
  const [chainLoading, setChainLoading] = useState(false)
  const [action, setAction] = useState('')
  const [fixLoading, setFixLoading] = useState(false)
  const [fixResult, setFixResult] = useState<FindingFixCodeResult | null>(null)
  const [fixError, setFixError] = useState('')
  const selectedID = useRef<string | undefined>(selectedFinding?.id)
  const fixController = useRef<AbortController | null>(null)
  selectedID.current = selectedFinding?.id
  const finding = useMemo(
    () => selectedFinding ? { ...selectedFinding, ...(remoteFinding || {}) } : null,
    [selectedFinding, remoteFinding],
  )

  useEffect(() => {
    let active = true
    setRemoteFinding(null)
    setRemoteNodes([])
    setFixResult(null)
    setFixError('')
    setFixLoading(false)
    if (!selectedFinding?.id) return () => { active = false }

    setChainLoading(true)
    const loadDetail = async () => {
      try {
        const response: any = await scanAPI.getFindingDetail(selectedFinding.id, { silentError: true })
        if (!active) return
        setRemoteFinding((current: any) => ({
          ...response,
          ...(findingRemediationView(current).code && !findingRemediationView(response).code
            ? { fix_code: current.fix_code, fix_description: current.fix_description }
            : {}),
        }))
        setRemoteNodes(Array.isArray(response?.chain_nodes) ? response.chain_nodes : [])
      } catch {
        try {
          const response: any = await scanAPI.getFindingChain(selectedFinding.id, { silentError: true })
          if (active) setRemoteNodes(Array.isArray(response?.nodes) ? response.nodes : [])
        } catch {
          // Embedded chain_nodes remains the fallback for historical findings.
        }
      } finally {
        if (active) setChainLoading(false)
      }
    }
    void loadDetail()
    return () => {
      active = false
      fixController.current?.abort()
      fixController.current = null
    }
  }, [selectedFinding?.id])

  const flowSteps = useMemo(
    () => flowStepsForFinding(finding, remoteNodes),
    [finding, remoteNodes],
  )
  const locations = useMemo(() => normalizeLocations(finding), [finding])
  const functions = useMemo(() => affectedFunctions(finding, flowSteps), [finding, flowSteps])
  const evidence = useMemo(() => evidenceRecord(finding), [finding])
  const isTrivy = useMemo(() => findingIsTrivy(finding), [finding])
  const remediation = useMemo(() => findingRemediationView(finding, fixResult, fixError), [finding, fixResult, fixError])
  const fixCode = remediation.code
  const usesTaintFlow = useMemo(() => findingUsesTaintFlow(finding, evidence), [finding, evidence])
  const isConfigurationIssue = useMemo(() => findingIsConfigurationIssue(finding, evidence), [finding, evidence])
  const metadata = useMemo(() => findingMetadataRecord(finding), [finding])
  const verificationResult = useMemo(() => verificationResultRecord(finding), [finding])
  const decisionCard = useMemo(() => decisionCardRecord(finding), [finding])
  const verification = normalizedVerificationStatus(
    finding?.verification_status || verificationResult.status || asRecord(evidence.ai_verification)?.status,
  )
  const reason = reviewReason(finding)
  const grade = firstText(
    finding?.evidence_grade,
    decisionCard.evidence_grade,
    metadata.evidence_grade,
    evidence.evidence_grade,
  ).toUpperCase()
  const currentSeverity = severityMap[finding?.severity] ?? {
    color: 'default',
    text: finding?.severity || '未知',
  }
  const currentStatus = statusMap[finding?.status] ?? {
    color: 'default',
    text: finding?.status || '未知',
  }
  const currentVerification = !usesTaintFlow && verification === 'not_required'
    ? { color: 'default', text: '无需传播链复核' }
    : verificationMap[verification] ?? {
      color: 'default',
      text: verification || '尚未验证',
    }
  const currentGrade = evidenceGradeMap[grade] ?? {
    color: 'default',
    text: grade ? `证据 ${grade}` : '证据 -',
  }
  const primaryLocation = locations[0]
    ? locationLabel(locations[0])
    : firstText(finding?.file_path, '-')
  const storedCode = normalizeStoredCode(
    firstText(finding?.code_snippet, finding?.function_code),
    Math.max(1, numberValue(finding?.line_number) ?? 1),
  )
  const dynamicValidation = asRecord(evidence.dynamic_validation)
  const logicResult = asRecord(dynamicValidation?.result)
  const logicObservations = Array.isArray(logicResult?.observations) ? logicResult.observations : []
  const logicPlan = asRecord(evidence.logic_validation_plan)
  const evidenceRecovery = asRecord(findingMetadataRecord(finding).evidence_recovery)
  const recoverySteps = Array.isArray(evidenceRecovery?.steps) ? evidenceRecovery.steps : []
  const auditInfo = Array.isArray(evidence.audit_info) ? evidence.audit_info : []
  const learningDecision = asRecord(decisionCard.learning_decision)
  const missingEvidence = Array.isArray(decisionCard.missing_evidence)
    ? decisionCard.missing_evidence
      .map(textValue)
      .filter((item) => Boolean(item) && (usesTaintFlow || !['source', 'sink', 'dataflow_path'].includes(item)))
    : []
  const pocSteps = Array.isArray(parseJSON(finding?.poc_steps))
    ? parseJSON(finding?.poc_steps) as unknown[]
    : []

  const runAction = async (key: string, callback: () => void | Promise<void>, success?: string) => {
    setAction(key)
    try {
      await callback()
      if (success) message.success(success)
    } catch {
      message.error('操作失败，请稍后重试')
    } finally {
      setAction('')
    }
  }

  const generateFixCode = async () => {
    const id = finding?.id
    if (!id || isTrivy || fixLoading) return
    const controller = new AbortController()
    fixController.current = controller
    setFixLoading(true)
    setFixError('')
    try {
      const result = await scanAPI.generateFindingFixCode(id, { silentError: true, signal: controller.signal }) as unknown as FindingFixCodeResult
      if (controller.signal.aborted || selectedID.current !== id) return
      setFixResult(result)
      const generated = findingRemediationView({ fix_code: result.fix_code }, result)
      if (result.status === 'ready' && generated.code) {
        setRemoteFinding((current: any) => ({
          ...(current || {}),
          fix_code: result.fix_code,
          fix_description: result.fix_description,
        }))
      } else if (result.status === 'ready') {
        setFixError(generated.reason || t('findings.detail.fixEmptyResponse', '未返回可复制的修复代码，请重试。'))
      }
    } catch (error: any) {
      if (controller.signal.aborted || selectedID.current !== id) return
      const detail = firstText(error?.response?.data?.message, error?.response?.data?.error)
      setFixError(detail || t('findings.detail.fixRequestFailed', '修复代码生成失败，请稍后重试。'))
    } finally {
      if (!controller.signal.aborted && selectedID.current === id) setFixLoading(false)
      if (fixController.current === controller) fixController.current = null
    }
  }

  return (
    <Modal
      title={null}
      open={Boolean(finding)}
      onCancel={onClose}
      footer={null}
      width={980}
      style={{ top: 20 }}
      destroyOnHidden
      className="scan-detail-modal"
      styles={{ body: { padding: 0 } }}
    >
      {finding && (
        <div className="flex max-h-[calc(100vh-80px)] flex-col overflow-hidden">
          <header className="shrink-0 border-b border-slate-200 bg-slate-50 px-6 py-4">
            <div className="flex items-start justify-between gap-4 pr-8">
              <div className="min-w-0">
                <h2 className="m-0 break-words text-lg font-bold leading-7 text-slate-950">
                  {findingDisplayTitle(finding)}
                </h2>
                <div className="mt-2 flex flex-wrap items-center gap-2 text-xs text-slate-600">
                  <code className="break-all rounded border border-slate-200 bg-white px-2 py-1">
                    {primaryLocation}
                  </code>
                  {locations.length > 1 && <Tag color="blue">合并 {locations.length} 处</Tag>}
                  {findingDisplayCategory(finding) && <span>{findingDisplayCategory(finding)}</span>}
                </div>
              </div>
              <span className="m-0 shrink-0">
                <SeverityPill severity={finding.severity} label={currentSeverity.text} />
              </span>
            </div>
            <div className="mt-3 flex flex-wrap items-center gap-2">
              <Tag color={currentStatus.color}>{currentStatus.text}</Tag>
              {verification && <Tag color={currentVerification.color}>{currentVerification.text}</Tag>}
              {confidenceTierMeta(finding.confidence_tier) && (
                <Tooltip title={confidenceTierMeta(finding.confidence_tier)?.tip}>
                  <Tag color={confidenceTierMeta(finding.confidence_tier)?.color}>{confidenceTierMeta(finding.confidence_tier)?.text}</Tag>
                </Tooltip>
              )}
              {findingTags(finding).filter((tag) => REVIEW_TAG_LABELS[tag]).map((tag) => (
                <Tag key={tag} color={REVIEW_TAG_LABELS[tag].color}>{REVIEW_TAG_LABELS[tag].text}</Tag>
              ))}
              {grade && <Tag color={currentGrade.color}>{currentGrade.text}</Tag>}
              {finding.cwe && <Tag color="volcano">{finding.cwe}</Tag>}
              {finding.cve && <Tag color="red">{finding.cve}</Tag>}
              {scannerNames(finding).map((scanner) => (
                <Tag key={scanner} color={scannerColor(scanner)}>{scanner}</Tag>
              ))}
            </div>
          </header>

          <div className="min-h-0 flex-1 overflow-y-auto">
            <div className="space-y-5 p-6">
              {verification === 'needs_review' && (
                <Alert
                  type="warning"
                  showIcon
                  icon={<AlertOutlined />}
                  message={evidenceRecovery?.blocked === true ? '自动补证未完成，需重跑受影响阶段' : '待人工复核'}
                  description={reason || '证据尚未达到正式报告门槛，请结合代码上下文确认。'}
                />
              )}

              <DeterministicChecks metadata={metadata} />

              {locations.length > 1 && (
                <section>
                  <SectionTitle icon={<FileSearchOutlined />}>命中位置</SectionTitle>
                  <div className="max-h-52 overflow-auto rounded border border-slate-200 bg-slate-50">
                    {locations.map((location, index) => (
                      <div
                        key={`${locationLabel(location)}:${index}`}
                        className="border-b border-slate-200 px-3 py-2 last:border-b-0"
                      >
                        <code className="break-all text-xs text-slate-800">{locationLabel(location)}</code>
                      </div>
                    ))}
                  </div>
                </section>
              )}

				{usesTaintFlow && (
				<section className="grid grid-cols-1 gap-3 md:grid-cols-3">
                <div className="rounded border border-slate-200 bg-slate-50 p-3">
                  <div className="mb-1 flex items-center gap-2 text-xs font-bold uppercase text-slate-500">
                    <BranchesOutlined />
                    {t('findings.detail.sourceVar', '源头变量')}
                  </div>
                  <p className="m-0 break-words font-mono text-sm text-slate-900">
                    {sourceVariable(finding, flowSteps) || '未提取'}
                  </p>
                </div>
                <div className="rounded border border-slate-200 bg-slate-50 p-3">
                  <div className="mb-1 flex items-center gap-2 text-xs font-bold uppercase text-slate-500">
                    <BranchesOutlined />
                    {t('findings.detail.taintSource', '污点源头')}
                  </div>
                  <p className="m-0 whitespace-pre-wrap break-words font-mono text-sm text-slate-900">
                    {taintSource(finding, flowSteps) || '未提供'}
                  </p>
                </div>
                <div className="rounded border border-slate-200 bg-slate-50 p-3">
                  <div className="mb-1 flex items-center gap-2 text-xs font-bold uppercase text-slate-500">
                    <SafetyCertificateOutlined />
                    {t('findings.detail.dangerousSink', '危险函数')}
                  </div>
                  <p className="m-0 whitespace-pre-wrap break-words font-mono text-sm text-slate-900">
                    {dangerousSink(finding, flowSteps) || '未提供'}
                  </p>
                </div>
				</section>
				)}

              {(verification || reason || grade) && (
                <section>
                  <SectionTitle icon={<SafetyCertificateOutlined />}>
                    {t('findings.detail.decision', '判定解释')}
                  </SectionTitle>
                  <div className="space-y-3 rounded border border-slate-200 bg-slate-50 p-3">
                    <div className="grid grid-cols-2 gap-3 text-xs md:grid-cols-4">
                      <div>
                        <p className="m-0 text-slate-500">处理状态</p>
                        <p className="m-0 mt-1 font-mono font-bold text-slate-900">{currentStatus.text}</p>
                      </div>
                      <div>
                        <p className="m-0 text-slate-500">{usesTaintFlow ? 'AI 复核' : '证据复核'}</p>
                        <p className="m-0 mt-1 font-mono font-bold text-slate-900">{currentVerification.text}</p>
                      </div>
                      <div>
                        <p className="m-0 text-slate-500">证据等级</p>
                        <p className="m-0 mt-1 font-mono font-bold text-slate-900">{currentGrade.text}</p>
                      </div>
                      <div>
                        <p className="m-0 text-slate-500">置信度</p>
                        <p className="m-0 mt-1 font-mono font-bold text-slate-900">
                          {confidenceLabel(finding.confidence)}
                        </p>
                      </div>
                    </div>
                    {reason && (
                      <p className="m-0 whitespace-pre-wrap break-words text-sm leading-6 text-slate-600">{reason}</p>
                    )}
                    {missingEvidence.length > 0 && (
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-xs font-semibold text-slate-500">缺失证据</span>
                        {missingEvidence.map((item) => <Tag key={item} color="orange">{item}</Tag>)}
                      </div>
                    )}
                    <div className="flex flex-wrap gap-2">
                      {learningDecision?.matched === true && (
                        <Tag color={learningDecision.verdict === 'confirmed' ? 'green' : learningDecision.verdict === 'false_positive' ? 'red' : 'blue'}>
                          学习判定：{firstText(learningDecision.verdict, learningDecision.source, 'matched')}
                        </Tag>
                      )}
                      {(dynamicValidation?.confirmed === true || dynamicValidation?.vulnerable === true || dynamicValidation?.exploited === true) && (
                        <Tag color="green">动态验证通过</Tag>
                      )}
                      {auditInfo.map((item: any, index: number) => (
                        <Tag
                          key={`${firstText(item?.signature, item?.title, 'audit')}:${index}`}
                          color={item?.verdict === 'true_positive' ? 'green' : item?.verdict === 'false_positive' ? 'red' : 'blue'}
                        >
                          {item?.verdict === 'true_positive'
                            ? '历史真阳命中'
                            : item?.verdict === 'false_positive'
                              ? '历史误报命中'
                              : firstText(item?.verdict, '历史审计信息')}
                        </Tag>
                      ))}
                    </div>
                  </div>
                </section>
              )}

              {evidenceRecovery && (
                <section>
                  <SectionTitle icon={<FileSearchOutlined />}>自动补证记录</SectionTitle>
                  <div className="space-y-2 rounded border border-slate-200 bg-slate-50 p-3 text-sm">
                    <p className="m-0">
                      {evidenceRecovery.blocked === true ? '本地补证未完成，不应直接交给人工判断或标记误报。' : '本轮补证已结束；是否为漏洞仍以最终证据判定为准。'}
                    </p>
                    {recoverySteps.map((raw, index) => {
                      const step = asRecord(raw)
                      const requests = Array.isArray(step?.requests) ? step.requests : []
                      return <div key={index} className="break-words text-xs text-slate-600">
                        第 {index + 1} 轮 · 新增源码证据 {numberValue(step?.added_references) ?? 0} 段
                        {requests.map((request) => {
                          const item = asRecord(request)
                          return firstText(item?.symbol, item?.file_path)
                        }).filter(Boolean).map((name, i) => <Tag key={i}>{name}</Tag>)}
                      </div>
                    })}
                    <p className="m-0 text-xs text-slate-500">停止原因：{({ decision_reached: '已得到判定', no_new_evidence: '无新增源码', no_new_evidence_after_compaction: '输入窗口内无新增源码', input_budget_exhausted: '输入空间不足', request_budget_exhausted: '任务补证预算已用完', request_failed: '模型请求失败', invalid_output: '模型返回无效', round_limit: '已达本轮补证次数上限', external_evidence_required: '仍需外部证据' } as Record<string, string>)[firstText(evidenceRecovery.stop_reason)] ?? '详见任务日志'}</p>
                  </div>
                </section>
              )}

              {(logicPlan || dynamicValidation?.type === 'isolated_logic_scenario') && (
                <section>
                  <SectionTitle icon={<SafetyCertificateOutlined />}>隔离源码对照测试</SectionTitle>
                  <div className="space-y-2 rounded border border-slate-200 bg-slate-50 p-3 text-sm">
                    <p className="m-0">{dynamicValidation?.conflicts_with_static_verdict === true
                      ? '动态观察与静态排除结论冲突，已保留原结论，需检查测试夹具与证据。'
                      : dynamicValidation?.vulnerable === true ? '正常对照和利用前提成立，已观察到业务不变量被破坏。'
                        : logicResult?.success === false ? '隔离测试未完整执行；环境或断言失败不能视为漏洞，也不能证明安全。'
                          : dynamicValidation?.protection_observed === true ? '正常对照、利用前提、不变量和显式防护断言均通过：本次场景已观察到防护生效，但不代表所有输入均安全。'
                          : logicObservations.length > 0 ? '本轮未取得有效违规证明，不代表不存在漏洞。'
                            : '尚未执行：需要操作者选定与源码对应的隔离测试夹具、测试账号及状态断言。'}</p>
                    {logicObservations.map((raw, index) => {
                      const row = asRecord(raw)
                      const violated = Array.isArray(row?.violated_invariants) ? row.violated_invariants : []
                      return <div key={index} className="rounded border border-slate-200 bg-white p-2 text-xs">
                        <p className="m-0 font-semibold">{firstText(row?.id, `场景 ${index + 1}`)} · {({ authorization: '双账号授权对照', sequence: '业务步骤变更', replay: '重复请求', concurrency: '并发请求', input_validation: '输入校验对照', output_encoding: '输出编码对照', parameter_binding: 'SQL 参数绑定对照' } as Record<string, string>)[firstText(row?.kind)] ?? '源码测试'}</p>
                        <p className="m-0 mt-1">正常对照：{row?.control_passed === true ? '通过' : '未通过/未完成'} · 利用前提：{row?.preconditions_passed === true ? '通过' : '未通过/未完成'}</p>
                        <p className="m-0 mt-1">已观察响应：对照 {numberValue(row?.control_responses) ?? 0} 个 / 探测 {numberValue(row?.probe_responses) ?? 0} 个 · 未满足的不变量：{violated.map((n) => `第 ${Number(n) + 1} 项`).join('、') || '无'}</p>
                        <p className="m-0 mt-1">显式防护断言：{(numberValue(row?.defense_assertions_checked) ?? 0) === 0 ? '未配置，不能据此判定防护生效' : row?.defense_assertions_passed === true ? '通过' : '未通过/未完成'}</p>
                      </div>
                    })}
                    {dynamicValidation?.requires_scope_comparison === true && <p className="m-0 text-xs text-amber-700">本次防护观察与静态漏洞结论的适用输入可能不同，已保留两份证据，未以单次未触发结果自动排除漏洞。</p>}
                    {dynamicValidation?.profile_sha256 && <p className="m-0 break-all font-mono text-xs text-slate-500">配置指纹：{textValue(dynamicValidation.profile_sha256)}</p>}
                  </div>
                </section>
              )}

              {usesTaintFlow && (
                <>
              <section>
                <SectionTitle icon={<BranchesOutlined />}>
                  {t('findings.detail.dataFlowPath', '数据流路径')}
                </SectionTitle>
                {chainLoading && flowSteps.length === 0 ? (
                  <div className="rounded border border-slate-200 p-3"><Skeleton active paragraph={{ rows: 2 }} /></div>
                ) : flowSteps.length > 0 ? (
                  <Collapse
                    items={flowSteps.map((step, index) => ({
                      key: String(index),
                      label: (
                        <div className="flex flex-wrap items-center gap-2 pr-4 text-left">
                          <Tag className="m-0">{index + 1}</Tag>
                          {step.role && (
                            <Tag
                              className="m-0"
                              color={step.role === 'source' ? 'red' : step.role === 'sink' ? 'orange' : 'blue'}
                            >
                              {step.role === 'source' ? '污点源' : step.role === 'sink' ? '执行点' : '传播函数'}
                            </Tag>
                          )}
                          <span className="break-words font-mono text-sm font-semibold text-slate-900">{step.label}</span>
                          {step.file && (
                            <span className="max-w-64 truncate text-xs text-slate-500" title={step.file}>
                              {step.file.split(/[/\\]/).pop()}
                            </span>
                          )}
                          {step.line && <span className="text-xs text-slate-500">:{step.line}</span>}
                        </div>
                      ),
                      children: (
                        <div className="space-y-3">
                          <div className="space-y-1 text-xs text-slate-600">
                            <div className="break-all font-mono">{step.file || t('findings.detail.fileUnavailable', '未提供文件路径')}{step.functionStartLine ? `:${step.functionStartLine}${step.functionEndLine ? `-${step.functionEndLine}` : ''}` : ''}</div>
                            {step.functionName && <div className="break-words font-mono font-semibold">{step.functionName}</div>}
                          </div>
                          {step.detail && (
                            <div className="rounded border border-blue-100 bg-blue-50/40 p-3">
                              <div className="mb-1 text-xs font-semibold text-slate-700">证据语句</div>
                              <pre className="m-0 whitespace-pre-wrap break-words font-mono text-xs leading-6 text-slate-700">
                                {step.detail}
                              </pre>
                            </div>
                          )}
                          {step.functionCode && step.functionSourceStatus === 'complete' ? (
                            <div>
                              <div className="mb-2 text-xs font-semibold text-slate-700">{t('findings.detail.completeFunction', '完整函数源码')}</div>
                              <CopyableBlock value={step.functionCode} code startLine={step.functionStartLine} />
                            </div>
                          ) : (
                            <Alert
                              type="info"
                              showIcon
                              message={t('findings.detail.functionUnavailable', '未取得该节点的完整函数源码')}
                              description={step.functionSourceReason || t('findings.detail.functionUnavailableReason', '该节点没有可验证的完整函数边界，以下保留已取得的源码证据。')}
                            />
                          )}
                          {step.functionSourceStatus !== 'complete' && step.code && <div>
                            <div className="mb-2 text-xs font-semibold text-slate-700">{t('findings.detail.evidenceSnippet', '已保存的源码证据片段')}</div>
                            <CopyableBlock value={step.code} code startLine={step.line} />
                          </div>}
                        </div>
                      ),
                    }))}
                  />
                ) : (
                  <p className="m-0 rounded border border-slate-200 bg-slate-50 p-3 text-sm text-slate-500">
                    {finding.data_flow || '未提供完整数据流路径'}
                  </p>
                )}
				</section>

				<section>
                <SectionTitle icon={<CodeOutlined />}>
                  {t('findings.detail.affectedFuncs', '影响函数')}
                </SectionTitle>
                {functions.length > 0 ? (
                  <div className="flex flex-wrap gap-2">
                    {functions.map((name) => <Tag key={name} color="cyan">{name}</Tag>)}
                  </div>
                ) : (
                  <p className="m-0 text-sm text-slate-500">未提取</p>
                )}
				</section>
				</>
				)}

              <Divider className="my-0" />

              <section>
                  <SectionTitle icon={<FileSearchOutlined />}>
                    {isConfigurationIssue ? '配置问题详情' : t('findings.detail.findingDetail', '漏洞详情')}
                </SectionTitle>
                <div className="space-y-3 text-sm text-slate-600">
                  <p className="m-0 whitespace-pre-wrap break-words leading-6">
                    {finding.description || finding.ai_explanation || '-'}
                  </p>
                  {finding.verification_method && (
                    <p className="m-0">
                      <span className="font-bold text-slate-800">验证方式：</span>
                      {finding.verification_method}
                    </p>
                  )}
                  {finding.confidence != null && (
                    <p className="m-0">
                      <span className="font-bold text-slate-800">置信度：</span>
                      {confidenceLabel(finding.confidence)}
                    </p>
                  )}
                </div>
              </section>

              {!isTrivy && (
                <section className={`rounded border p-4 ${fixCode ? 'border-green-200 bg-green-50/40' : 'border-slate-200 bg-slate-50/40'}`}>
                  <SectionTitle icon={<ToolOutlined />}>
                    {fixCode ? t('findings.evidence.copyableFixCode', '可复制修复代码') : t('findings.evidence.remediationCode', '修复代码')}
                  </SectionTitle>
                  {fixCode ? (
                    <div className="space-y-3">
                      <p className="m-0 text-xs text-slate-600">{t('findings.detail.fixReviewNote', '修复代码基于扫描时的源码生成，提交前请结合业务流程和测试确认。')}</p>
                      {remediation.description && <p className="m-0 whitespace-pre-wrap break-words text-sm text-slate-700">{remediation.description}</p>}
                      <CopyableBlock value={fixCode} code />
                    </div>
                  ) : (
                    <div className="space-y-3">
                      <Alert
                        type={remediation.status === 'failed' ? 'error' : remediation.status === 'unavailable' ? 'warning' : 'info'}
                        showIcon
                        message={remediation.status === 'failed'
                          ? t('findings.detail.fixFailedStatus', '修复代码生成失败')
                          : remediation.status === 'unavailable'
                            ? t('findings.detail.fixUnavailableStatus', '尚未取得有效的修复代码')
                            : remediation.status === 'not_applicable'
                              ? t('findings.detail.fixNotApplicableStatus', '该结果不适用源码修复')
                              : t('findings.detail.fixNotGeneratedStatus', '尚未生成修复代码')}
                        description={remediation.reason || t('findings.detail.fixNotGenerated', '这条结果尚未保存修复代码，可依据扫描源码生成。')}
                      />
                      {canEditFinding && remediation.retryable && finding.id && <Button
                        type="primary"
                        ghost
                        icon={<ToolOutlined />}
                        loading={fixLoading}
                        onClick={() => void generateFixCode()}
                      >{fixLoading ? t('findings.detail.generatingFixCode', '正在生成修复代码') : remediation.status !== 'not_generated' ? t('findings.detail.retryFixCode', '重新生成修复代码') : t('findings.detail.generateFixCode', '生成修复代码')}</Button>}
                    </div>
                  )}
                </section>
              )}

              <DetailSection
                title={t('findings.title.codeSnippet', '代码片段')}
                value={storedCode.code}
                code
                startLine={storedCode.startLine}
              />

              {(finding.poc || finding.poc_description || finding.poc_code || pocSteps.length > 0) && (
                <section className="space-y-3">
                  <SectionTitle icon={<SafetyCertificateOutlined />}>
                    {t('findings.evidence.poc', 'POC / 漏洞验证方式')}
                  </SectionTitle>
                  {firstText(finding.poc_description, finding.poc) && (
                    <CopyableBlock
                      value={firstText(finding.poc_description, finding.poc)}
                      code={isCodeLike(firstText(finding.poc_description, finding.poc))}
                    />
                  )}
                  {pocSteps.length > 0 && (
                    <ol className="m-0 space-y-2 rounded border border-slate-200 bg-slate-50 px-8 py-3 text-sm text-slate-700">
                      {pocSteps.map((step, index) => (
                        <li key={`${textValue(step)}:${index}`} className="whitespace-pre-wrap break-words">
                          {typeof step === 'string' ? step : JSON.stringify(step)}
                        </li>
                      ))}
                    </ol>
                  )}
                  {finding.poc_code && (
                    <CopyableBlock value={String(finding.poc_code)} code />
                  )}
                </section>
              )}

              {finding.suggestion && (
                <DetailSection
                  title={t('findings.evidence.suggestion', '修复建议')}
                  value={String(finding.suggestion)}
                />
              )}

            </div>
          </div>

          <footer className="shrink-0 border-t border-slate-200 bg-slate-50 px-6 py-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              {canEditFinding ? (
                <Button icon={<EditOutlined />} onClick={() => onEdit(finding)}>
                  {isConfigurationIssue ? '编辑配置问题' : '编辑漏洞'}
                </Button>
              ) : onSeverityChange && finding.id ? (
                <span className="flex items-center gap-2 text-sm text-slate-600">
                  严重级别
                  <Select
                    size="small"
                    style={{ width: 110 }}
                    value={String(finding.severity || 'info').toLowerCase()}
                    loading={action === 'severity'}
                    disabled={action === 'severity'}
                    onChange={(value) => void runAction('severity', async () => {
                      await onSeverityChange(finding, value)
                      setRemoteFinding((current: any) => ({ ...(current || {}), severity: value }))
                    }, '严重级别已更新')}
                    options={Object.entries(severityMap).map(([value, meta]) => ({ value, label: meta.text }))}
                  />
                </span>
              ) : <span />}
              <div className="flex flex-wrap justify-end gap-2">
                {canEditFinding && finding.project_id && <Dropdown menu={{ items: [
                  { key: 'report', label: '真漏洞正例：应报告' },
                  { key: 'not_report', label: '已核实误报负例：不应报告' },
                  { key: 'review', label: '未定性样本：不计入准确率' },
                ], onClick: ({ key }) => {
                  const labels: Record<string, string> = { report: '真漏洞正例', not_report: '已核实误报负例', review: '未定性样本' }
                  Modal.confirm({
                    title: `加入${labels[key]}评估样本？`,
                    content: '请依据人工核验结果选择，而不是直接照抄 AI 判定。样本将绑定本次源码版本及具体位置，仅用于评估，不自动改变漏洞状态或抑制后续发现；已修复状态也不代表旧源码是安全负例。',
                    okText: '确认标注并保存', cancelText: '取消',
                    onOk: async () => {
                      await projectAPI.createBenchmarkFromFinding(finding.project_id, { finding_id: finding.id, expectation: key })
                      message.success('已保存版本绑定的评估样本，可在项目“质量评估”中查看')
                    },
                  })
                } }}><Button>加入评估样本</Button></Dropdown>}
                {canEditFinding && (
                  <Button
                    onClick={() => void runAction('suppress', () => onSuppress(finding))}
                    loading={action === 'suppress'}
                  >
                    抑制相似项
                  </Button>
                )}
                {finding.status !== 'false_positive' && (
                  <Button
                    danger
                    icon={<StopOutlined />}
                    onClick={() => void runAction(
                      'false_positive',
                      () => onStatusChange(finding, 'false_positive'),
                      '已标记为误报',
                    )}
                    loading={action === 'false_positive'}
                  >
                    标记误报
                  </Button>
                )}
                {finding.status !== 'confirmed' && finding.status !== 'fixed' && (
                  <Button
                    type="primary"
                    icon={<CheckCircleOutlined />}
                    onClick={() => void runAction(
                      'confirmed',
                      () => onStatusChange(finding, 'confirmed'),
							isConfigurationIssue ? '配置问题已确认' : '漏洞已确认',
                    )}
                    loading={action === 'confirmed'}
                  >
					{isConfigurationIssue ? '确认配置问题' : '确认漏洞'}
                  </Button>
                )}
                {canEditFinding && !isTrivy && fixCode && (
                  <Button
                    type="primary"
                    ghost
                    icon={<ToolOutlined />}
                    onClick={() => void runAction(
                      'fix',
                      () => onCreateFixProposal(finding),
                    )}
                    loading={action === 'fix'}
                  >
                    生成修复提案
                  </Button>
                )}
              </div>
            </div>
          </footer>
        </div>
      )}
    </Modal>
  )
}
