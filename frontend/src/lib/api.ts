import axios, { AxiosError } from 'axios'
import { message } from 'antd'
import { useAuthStore } from '@/store/auth'
import i18n from '@/i18n'

type APIRequestOptions = {
  silentError?: boolean
  signal?: AbortSignal
}

export type FindingChainNode = {
  role?: string
  name?: string
  file_path?: string
  line?: number
  evidence?: string
  function_name?: string
  function_code?: string
  function_start_line?: number
  function_end_line?: number
  function_source_status?: 'complete' | 'unavailable'
  function_source_reason?: string
}

export type FindingFixCodeResult = {
  status: 'ready' | 'unavailable' | 'not_applicable'
  fix_code?: string
  fix_description?: string
  reason?: string
  source_fingerprint?: string
}

export type FindingProjectSummaryItem = {
  project_id: string
  project_name: string
  latest_scan_id: string
  latest_scan_type: string
  latest_scan_status: string
  latest_scan_at?: string
  branch?: string
  commit_sha?: string
  total_scans: number
  critical: number
  high: number
  medium: number
  low: number
  info: number
  open_total: number
}

export type SBOMVulnFeedStatus = {
  feed_name: string
  display_name: string
  feed_version?: string
  last_success_at?: string
  last_error?: string
  stale: boolean
}

export type SBOMVulnMonitorOverview = {
  feeds: SBOMVulnFeedStatus[]
  any_feed_stale: boolean
  running: boolean
  last_run?: {
    id: string
    status: string
    completed_at?: string
    duration_ms: number
    covered_projects: number
    unique_pinned_components: number
    active_confirmed_count: number
    production_affected_count: number
    kev_affected_count: number
    added_count: number
    newly_disclosed_count: number
    kev_escalated_count: number
    resolved_count: number
  }
  active_stats?: {
    confirmed_total: number
    production_affected: number
    kev_total: number
    newly_disclosed: number
    potential_unpinned: number
  }
  stale_snapshots?: Array<{
    project_id: string
    project_name: string
    snapshot_created_at: string
    age_days: number
  }>
}

export type SBOMVulnMonitorRunResult = {
  completed: boolean
  running?: boolean
  run?: SBOMVulnMonitorOverview['last_run']
}

const api = axios.create({
  baseURL: '/api/v1',
  timeout: 30000,
})

let refreshAccessTokenPromise: Promise<string | null> | null = null

export async function refreshAccessTokenSingleFlight(): Promise<string | null> {
  if (refreshAccessTokenPromise) {
    return refreshAccessTokenPromise
  }

  const refreshToken = useAuthStore.getState().refreshToken
  if (!refreshToken) {
    return null
  }

  refreshAccessTokenPromise = (async () => {
    try {
      const refreshResponse = await axios.post('/api/v1/auth/refresh', { refresh_token: refreshToken })
      const nextAccessToken = refreshResponse.data?.access_token
      const nextRefreshToken = refreshResponse.data?.refresh_token
      const nextUser = refreshResponse.data?.user
      if (!nextAccessToken) {
        return null
      }
      useAuthStore.getState().updateTokens(nextAccessToken, nextRefreshToken)
      if (nextUser) useAuthStore.getState().updateUser(nextUser)
      return nextAccessToken
    } catch (err: any) {
      const status = err?.response?.status
      if (status === 401 || status === 403) {
        useAuthStore.getState().logout()
      }
      return null
    } finally {
      refreshAccessTokenPromise = null
    }
  })()

  return refreshAccessTokenPromise
}

export interface ConsumeSSEStreamOptions {
  url: string | (() => string)
  onEvent: (event: any, eventName: string) => void
  signal: AbortSignal
  getToken?: () => string | null
  refreshToken?: () => Promise<string | null>
  maxAuthRetries?: number
  maxTransientRetries?: number
  retryDelayMs?: number
}

function waitForStreamRetry(delayMs: number, signal: AbortSignal): Promise<boolean> {
  if (signal.aborted) return Promise.resolve(false)
  return new Promise((resolve) => {
    const timer = setTimeout(() => {
      signal.removeEventListener('abort', onAbort)
      resolve(!signal.aborted)
    }, delayMs)
    const onAbort = () => {
      clearTimeout(timer)
      signal.removeEventListener('abort', onAbort)
      resolve(false)
    }
    signal.addEventListener('abort', onAbort, { once: true })
  })
}

export async function consumeSSEStream({
  url,
  onEvent,
  signal,
  getToken = () => useAuthStore.getState().token,
  refreshToken = refreshAccessTokenSingleFlight,
  maxAuthRetries = 1,
  maxTransientRetries = 5,
  retryDelayMs = 1500,
}: ConsumeSSEStreamOptions): Promise<void> {
  let token = getToken()
  if (!token) {
    token = await refreshToken()
    if (!token || signal.aborted) return
  }

  let authRetries = 0
  let transientRetries = 0

  while (!signal.aborted) {
    const targetUrl = typeof url === 'function' ? url() : url
    let response: Response
    try {
      response = await fetch(targetUrl, {
        headers: { Authorization: `Bearer ${token}`, Accept: 'text/event-stream' },
        signal,
      })
    } catch (error) {
      if (signal.aborted) return
      transientRetries += 1
      if (transientRetries > maxTransientRetries) throw error
      const delay = Math.min(10000, retryDelayMs * transientRetries)
      if (!(await waitForStreamRetry(delay, signal))) return
      token = getToken() || token
      continue
    }

    if (signal.aborted) return

    if (response.status === 401) {
      if (authRetries >= maxAuthRetries) {
        throw new Error(`stream failed: ${response.status}`)
      }
      authRetries += 1
      const nextToken = await refreshToken()
      if (signal.aborted) return
      if (!nextToken) {
        throw new Error(`stream failed: ${response.status}`)
      }
      token = nextToken
      continue
    }

    if (!response.ok || !response.body) {
      if (response.status >= 500 || response.status === 429 || !response.body) {
        transientRetries += 1
        if (transientRetries > maxTransientRetries) {
          throw new Error(`stream failed: ${response.status}`)
        }
        const delay = Math.min(10000, retryDelayMs * transientRetries)
        if (!(await waitForStreamRetry(delay, signal))) return
        token = getToken() || token
        continue
      }
      throw new Error(`stream failed: ${response.status}`)
    }

    authRetries = 0
    const connectedAt = Date.now()
    let streamDone = false
    let serverRotated = false

    const reader = response.body.getReader()
    const decoder = new TextDecoder()
    let buffer = ''

    const processFrame = (frame: string) => {
      const lines = frame.split(/\r?\n/)
      let eventName = ''
      const dataLines: string[] = []
      for (const line of lines) {
        if (line.startsWith('event:')) {
          eventName = line.slice(6).trim().toLowerCase()
        } else if (line.startsWith('data:')) {
          dataLines.push(line.slice(5).trim())
        }
      }
      if (!dataLines.length) return
      const rawData = dataLines.join('\n')
      let parsed: any
      try {
        parsed = JSON.parse(rawData)
      } catch {
        return
      }
      if (eventName === 'heartbeat') return
      if (eventName === 'timeout' || (eventName === 'error' && parsed?.message === 'timeout')) {
        serverRotated = true
        return
      }
      if (eventName === 'done') {
        streamDone = true
      }
      onEvent(parsed, eventName)
    }

    try {
      while (!signal.aborted) {
        const { value, done } = await reader.read()
        if (done) {
          buffer += decoder.decode()
          if (buffer.trim()) processFrame(buffer)
          break
        }
        buffer += decoder.decode(value, { stream: true })
        const frames = buffer.split(/\r?\n\r?\n/)
        buffer = frames.pop() || ''
        for (const frame of frames) {
          processFrame(frame)
        }
        if (streamDone || serverRotated) break
      }
    } catch (error) {
      if (signal.aborted) return
      if (Date.now() - connectedAt >= 15000) {
        transientRetries = 0
      }
      transientRetries += 1
      if (transientRetries > maxTransientRetries) throw error
      const delay = Math.min(10000, retryDelayMs * transientRetries)
      if (!(await waitForStreamRetry(delay, signal))) return
      token = getToken() || token
      continue
    } finally {
      reader.cancel().catch(() => undefined)
    }

    if (signal.aborted || streamDone) return

    if (serverRotated || Date.now() - connectedAt >= 15000) {
      transientRetries = 0
    } else {
      transientRetries += 1
      if (transientRetries > maxTransientRetries) return
    }
    const delay = serverRotated ? 200 : Math.min(10000, retryDelayMs * Math.max(1, transientRetries))
    if (!(await waitForStreamRetry(delay, signal))) return
    token = getToken() || token
  }
}

function getAuthorizationHeader(headers: any): string {
  if (!headers) return ''
  const raw = typeof headers.get === 'function'
    ? headers.get('Authorization')
    : (headers.Authorization ?? headers.authorization)
  return typeof raw === 'string' ? raw : ''
}

function setAuthorizationHeader(config: any, token: string) {
  if (typeof config.headers?.set === 'function') {
    config.headers.set('Authorization', `Bearer ${token}`)
  } else {
    config.headers = config.headers || {}
    config.headers.Authorization = `Bearer ${token}`
  }
}

// 请求拦截器 - 添加 Token
api.interceptors.request.use(
  (config) => {
    const token = useAuthStore.getState().token
    if (token) {
      config.headers.Authorization = `Bearer ${token}`
    }
    return config
  },
  (error) => Promise.reject(error)
)

// 响应拦截器 - 统一错误处理
api.interceptors.response.use(
  (response) => response.data,
  async (error: AxiosError<{ error?: string; message?: string; code?: string; requires_2fa?: boolean }>) => {
    const originalRequest = error.config as any
    const silentError = Boolean(originalRequest?.silentError)

    // Aborted background refreshes are expected during navigation and must not
    // be presented to the user as a broken network connection.
    if (axios.isCancel(error)) {
      return Promise.reject(error)
    }

    if (error.response) {
      const { status, data } = error.response
      const msg = data?.message || data?.error || i18n.t('api.requestFailed', '请求失败')

      // TOTP 双因素认证需要：不登出，让调用方处理
      if (data?.requires_2fa || data?.error === 'totp_required') {
        return Promise.reject(error)
      }

      if (status === 401 && originalRequest && !originalRequest._retry && !String(originalRequest.url || '').includes('/auth/refresh')) {
        const currentToken = useAuthStore.getState().token
        const sentAuth = getAuthorizationHeader(originalRequest.headers)
        if (currentToken && sentAuth && sentAuth !== `Bearer ${currentToken}`) {
          originalRequest._retry = true
          setAuthorizationHeader(originalRequest, currentToken)
          return api(originalRequest)
        }
        if (useAuthStore.getState().refreshToken) {
          originalRequest._retry = true
          const nextAccessToken = await refreshAccessTokenSingleFlight()
          if (nextAccessToken) {
            setAuthorizationHeader(originalRequest, nextAccessToken)
            return api(originalRequest)
          }
        }
      }

      switch (status) {
        case 401:
          message.error(i18n.t('api.sessionExpired', '登录已过期，请重新登录'))
          useAuthStore.getState().logout()
          window.location.href = '/login'
          break
        case 403:
          if (data?.error === 'license_invalid' || data?.code === 'LICENSE_REQUIRED') {
            if (window.location.pathname !== '/activate') window.location.href = '/activate'
          } else if (data?.error === 'setup_required' || data?.code === 'SETUP_REQUIRED') {
            if (window.location.pathname !== '/setup') window.location.href = '/setup'
          } else if (!silentError) {
            message.error(i18n.t('api.noPermission', '无权限执行此操作'))
          }
          break
        case 404:
          if (!silentError) message.error(i18n.t('api.notFound', '资源不存在'))
          break
        case 429:
          if (!silentError) message.error(i18n.t('api.tooManyRequests', '请求过于频繁，请稍后再试'))
          break
        default:
          if (!silentError) message.error(msg)
      }
    } else if (error.request && !silentError) {
      message.error(i18n.t('api.networkError', '网络错误，请检查连接'))
    }
    return Promise.reject(error)
  }
)

// ==================== 认证 API ====================
export const authAPI = {
  login: (email: string, password: string, totpCode?: string) =>
    api.post('/auth/login', { email, password, totp_code: totpCode }),
  register: (data: any) => api.post('/auth/register', data),
  logout: () => api.post('/auth/logout'),
  me: () => api.get('/auth/me'),
  updateMe: (data: { full_name?: string; phone?: string; avatar_url?: string }) => api.put('/auth/me', data),
  changePassword: (data: { old_password: string; new_password: string }) => api.put('/auth/password', data),
  refresh: (refreshToken: string) => api.post('/auth/refresh', { refresh_token: refreshToken }),
  setup2FA: () => api.post('/auth/2fa/totp/setup'),
  verify2FA: (code: string, enable = true) => api.post('/auth/2fa/totp/verify', { code, enable }),
  disable2FA: (code: string) => api.post('/auth/2fa/disable', { code }),
  ldapLogin: (username: string, password: string, totpCode?: string) =>
    api.post('/auth/ldap/login', { username, password, totp_code: totpCode }),
}

// ==================== 系统初始化 API ====================
export const setupAPI = {
  getStatus: () => api.get('/setup/status'),
  setupAdmin: (data: { password: string; confirm_password: string; email: string; full_name?: string }) =>
    api.post('/setup/admin', data),
}

// ==================== License API ====================
export const licenseAPI = {
  getStatus: () => api.get('/license/status'),
  getMachineCode: () => api.get('/license/machine-code'),
  activate: (file: File) => {
    const formData = new FormData()
    formData.append('license', file)
    return api.post('/license/activate', formData, {
      headers: { 'Content-Type': 'multipart/form-data' },
    })
  },
  upload: (file: File) => {
    const formData = new FormData()
    formData.append('license', file)
    return api.post('/license/upload', formData, {
      headers: { 'Content-Type': 'multipart/form-data' },
    })
  },
}

// ==================== 项目 API ====================
export const projectAPI = {
  list: (params?: any) => api.get('/projects', { params }),
  deleted: () => api.get('/projects/deleted'),
  get: (id: string) => api.get(`/projects/${id}`),
  create: (data: any) => api.post('/projects', data),
  update: (id: string, data: any) => api.put(`/projects/${id}`, data),
  delete: (id: string) => api.delete(`/projects/${id}`),
  restore: (id: string) => api.post(`/projects/${id}/restore`),
  permanentDelete: (id: string) => api.delete(`/projects/${id}/permanent`),
  uploadCode: (id: string, file: File) => {
    const formData = new FormData()
    formData.append('file', file)
    return api.post(`/projects/${id}/upload`, formData, {
      headers: { 'Content-Type': 'multipart/form-data' },
      timeout: 7200000,
    })
  },
  getRules: (id: string) => api.get(`/projects/${id}/rules`),
  updateRules: (id: string, rules: any) => api.put(`/projects/${id}/rules`, rules),
  getFiles: (id: string, params?: any) => api.get(`/projects/${id}/files`, { params }),
  getBranches: (id: string) => api.get(`/projects/${id}/branches`),
  previewBranches: (data: { repo_type: string; repo_url: string; username?: string; token?: string }) =>
    api.post('/projects/branches/preview', data, { timeout: 45000 }),
  startScan: (id: string, data: any) => api.post(`/projects/${id}/scan`, data),
  listRepositories: (id: string) => api.get(`/projects/${id}/repositories`),
  createRepository: (id: string, data: any) => api.post(`/projects/${id}/repositories`, data),
  updateRepository: (id: string, repoId: string, data: any) => api.put(`/projects/${id}/repositories/${repoId}`, data),
  deleteRepository: (id: string, repoId: string) => api.delete(`/projects/${id}/repositories/${repoId}`),
  listMembers: (id: string) => api.get(`/projects/${id}/members`),
  addMember: (id: string, data: any) => api.post(`/projects/${id}/members`, data),
  updateMember: (id: string, memberId: string, data: any) => api.put(`/projects/${id}/members/${memberId}`, data),
  deleteMember: (id: string, memberId: string) => api.delete(`/projects/${id}/members/${memberId}`),
  listSchedules: (id: string) => api.get(`/projects/${id}/schedules`),
  createSchedule: (id: string, data: any) => api.post(`/projects/${id}/schedules`, data),
  updateSchedule: (id: string, scheduleId: string, data: any) => api.put(`/projects/${id}/schedules/${scheduleId}`, data),
  deleteSchedule: (id: string, scheduleId: string) => api.delete(`/projects/${id}/schedules/${scheduleId}`),
  listWebhooks: (id: string) => api.get(`/projects/${id}/webhooks`),
  createWebhook: (id: string, data: any) => api.post(`/projects/${id}/webhooks`, data),
  deleteWebhook: (id: string, webhookId: string) => api.delete(`/projects/${id}/webhooks/${webhookId}`),
  listBenchmarks: (id: string) => api.get(`/projects/${id}/benchmarks`),
  createBenchmark: (id: string, data: any) => api.post(`/projects/${id}/benchmarks`, data),
  createBenchmarkFromFinding: (id: string, data: any) => api.post(`/projects/${id}/benchmarks/from-finding`, data),
  listSecurityModels: (id: string, params?: any) => api.get(`/projects/${id}/security-models`, { params }),
  createSecurityModel: (id: string, data: any) => api.post(`/projects/${id}/security-models`, data),
  reviewSecurityModel: (id: string, entryId: string, decision: 'approve' | 'reject') => api.post(`/projects/${id}/security-models/${entryId}/review`, { decision }),
  deleteSecurityModel: (id: string, entryId: string) => api.delete(`/projects/${id}/security-models/${entryId}`),
  importBenchmarks: (id: string, data: FormData) => api.post(`/projects/${id}/benchmarks/import`, data, { headers: { 'Content-Type': 'multipart/form-data' } }),
  deleteBenchmark: (id: string, caseId: string) => api.delete(`/projects/${id}/benchmarks/${caseId}`),
  evaluateBenchmark: (id: string, params?: any) => api.post(`/projects/${id}/benchmarks/evaluate`, null, { params }),
  benchmarkHistory: (id: string, params?: any) => api.get(`/projects/${id}/benchmarks/history`, { params }),
  compareBenchmarks: (id: string, current: string, baseline: string) => api.get(`/projects/${id}/benchmarks/compare`, { params: { current, baseline } }),
  downloadBenchmarkReport: (id: string, format = 'markdown', params?: any) =>
    api.get(`/projects/${id}/benchmarks/report`, { params: { format, ...(params || {}) }, responseType: 'blob' }),
  getZip: (id: string) => api.get(`/projects/${id}/zip`),
  uploadZip: (id: string, file: File) => {
    const formData = new FormData()
    formData.append('file', file)
    return api.post(`/projects/${id}/zip`, formData, { headers: { 'Content-Type': 'multipart/form-data' }, timeout: 7200000 })
  },
  deleteZip: (id: string) => api.delete(`/projects/${id}/zip`),
}

// ==================== 扫描 API ====================
export const scanAPI = {
  list: (params?: any, options?: APIRequestOptions) => api.get('/scans', { params, ...(options || {}) } as any),
  get: (id: string, options?: APIRequestOptions) => api.get(`/scans/${id}`, { ...(options || {}) } as any),
  getSummary: (id: string, options?: APIRequestOptions) => api.get(`/scans/${id}`, { params: { view: 'summary' }, ...(options || {}) } as any),
  create: (data: any, options?: APIRequestOptions) => api.post('/scans', data, { ...(options || {}) } as any),
  cancel: (id: string) => api.post(`/scans/${id}/cancel`),
  pause: (id: string) => api.post(`/scans/${id}/pause`),
  resume: (id: string) => api.post(`/scans/${id}/resume`),
  getLog: (id: string) => api.get(`/scans/${id}/stream`),
  getFindings: (id: string, params?: any) => api.get(`/scans/${id}/findings`, { params }),
  getAllFindings: (params?: any) => api.get('/findings', { params }),
  getProjectsSummary: (params?: any) => api.get<{ items: FindingProjectSummaryItem[] }, { items: FindingProjectSummaryItem[] }>('/findings/projects-summary', { params }),
  // 仅计数（按严重级别/状态/修复情况），审计员可用
  getFindingStats: (params?: any) => api.get('/findings/stats', { params }),
  getReviewQueue: (params?: any) => api.get('/findings/review-queue', { params }),
  updateReviewCluster: (clusterId: string, status: string) =>
    api.put(`/finding-review-clusters/${clusterId}/status`, { status }),
  getFindingDetail: (id: string, options?: APIRequestOptions) =>
    api.get(`/findings/${id}`, { ...(options || {}) } as any),
  getFindingChain: (id: string, options?: APIRequestOptions) =>
    api.get(`/findings/${id}/chain`, { ...(options || {}) } as any),
  generateFindingFixCode: (id: string, options?: APIRequestOptions) =>
    api.post(`/findings/${id}/fix-code`, {}, { timeout: 660000, ...(options || {}) } as any),
  updateFinding: (id: string, data: any) => api.put(`/findings/${id}`, data),
  submitFalsePositiveFeedback: (id: string, data: any) => api.post(`/findings/${id}/false-positive-feedback`, data),
  createManualFinding: (scanId: string, data: any) => api.post(`/scans/${scanId}/findings/manual`, data),
  deleteManualFinding: (id: string) => api.delete(`/findings/${id}`),
  createFixProposal: (id: string) => api.post(`/findings/${id}/fix-proposals`),
  updateFixProposalStatus: (proposalId: string, status: string) => api.put(`/fix-proposals/${proposalId}/status`, { status }),
  publishFixProposal: (proposalId: string, data?: any) => api.post(`/fix-proposals/${proposalId}/publish`, data || {}),
  verifyFixProposal: (proposalId: string) => api.post(`/fix-proposals/${proposalId}/verify`),
  getReport: (id: string) => api.get(`/scans/${id}/report`),
  downloadReport: (id: string, format: string) =>
    api.get(`/scans/${id}/report/download`, { params: { format }, responseType: 'blob' }),
  downloadSARIF: (id: string) => api.get(`/scans/${id}/sarif`, { responseType: 'blob' }),
  listSuppressions: (params?: any) => api.get('/finding-suppressions', { params }),
  createSuppression: (data: any) => api.post('/finding-suppressions', data),
  disableSuppression: (id: string) => api.delete(`/finding-suppressions/${id}`),
  uploadZipAndScan: (projectId: string, file: File, data?: any) => {
    const formData = new FormData()
    formData.append('project_id', projectId)
    formData.append('file', file)
    if (data?.scan_type) formData.append('scan_type', data.scan_type)
    if (data?.scan_config) formData.append('scan_config', JSON.stringify(data.scan_config))
    return api.post('/scan/upload-zip', formData, { headers: { 'Content-Type': 'multipart/form-data' }, timeout: 7200000 })
  },
  scanStoredZip: (data: any) => api.post('/scan/scan-stored-zip', data),
}

export const sbomMonitorAPI = {
  getOverview: (options?: APIRequestOptions) =>
    api.get<SBOMVulnMonitorOverview, SBOMVulnMonitorOverview>('/sbom/vuln-monitor/overview', { ...(options || {}) } as any),
  run: (options?: APIRequestOptions) =>
    api.post<SBOMVulnMonitorRunResult, SBOMVulnMonitorRunResult>('/sbom/vuln-monitor/run', {}, { timeout: 120000, ...(options || {}) } as any),
}

export const instantAPI = {
  run: (data: any) => api.post('/scan/instant', data, { timeout: 10000 }),
  history: (params?: any) => api.get('/scan/instant/history', { params }),
  get: (id: string) => api.get(`/scan/instant/history/${id}`),
  delete: (id: string) => api.delete(`/scan/instant/history/${id}`),
  clear: () => api.delete('/scan/instant/history'),
  downloadReport: (id: string, format = 'markdown') =>
    api.get(`/scan/instant/history/${id}/report`, { params: { format }, responseType: 'blob' }),
}

export const agentTaskAPI = {
  list: (params?: any, options?: APIRequestOptions) => api.get('/agent-tasks', { params, ...(options || {}) } as any),
  create: (data: any) => api.post('/agent-tasks', data),
  get: (id: string, options?: APIRequestOptions) => api.get(`/agent-tasks/${id}`, { ...(options || {}) } as any),
  cancel: (id: string) => api.post(`/agent-tasks/${id}/cancel`),
  pause: (id: string) => api.post(`/agent-tasks/${id}/pause`),
  resume: (id: string) => api.post(`/agent-tasks/${id}/resume`),
  logs: (id: string) => api.get(`/agent-tasks/${id}/logs`),
  events: (id: string) => api.get(`/agent-tasks/${id}/events`),
  findings: (id: string) => api.get(`/agent-tasks/${id}/findings`),
  findingChain: (id: string, findingId: string) => api.get(`/agent-tasks/${id}/findings/${findingId}/chain`),
  updateFinding: (id: string, findingId: string, data: any) => api.patch(`/agent-tasks/${id}/findings/${findingId}`, data),
  summary: (id: string) => api.get(`/agent-tasks/${id}/summary`),
  tree: (id: string) => api.get(`/agent-tasks/${id}/agent-tree`),
  checkpoints: (id: string) => api.get(`/agent-tasks/${id}/checkpoints`),
  checkpoint: (id: string, checkpointId: string) => api.get(`/agent-tasks/${id}/checkpoints/${checkpointId}`),
  benchmarkHistory: (id: string, params?: any) => api.get(`/agent-tasks/${id}/benchmark/history`, { params }),
  downloadBenchmarkReport: (id: string, format = 'markdown', params?: any) =>
    api.get(`/agent-tasks/${id}/benchmark/report`, { params: { ...params, format }, responseType: 'blob' }),
  multiRepoReport: (data: any, format = 'markdown') =>
    api.post('/agent-tasks/reports/multi-repo', data, { params: { format }, responseType: 'blob' }),
  downloadReport: (id: string, format = 'markdown') =>
    api.get(`/agent-tasks/${id}/report`, { params: { format }, responseType: 'blob' }),
}

export const notificationAPI = {
  list: (params?: any, options?: APIRequestOptions) => api.get('/notifications', { params, ...(options || {}) } as any),
  markRead: (id: string) => api.patch(`/notifications/${id}/read`),
  markAllRead: () => api.post('/notifications/read-all'),
}

export const ruleAPI = {
  list: (params?: any) => api.get('/audit-rules', { params }),
  get: (id: string) => api.get(`/audit-rules/${id}`),
  create: (data: any) => api.post('/audit-rules', data),
  update: (id: string, data: any) => api.put(`/audit-rules/${id}`, data),
  toggle: (id: string) => api.put(`/audit-rules/${id}/toggle`),
  delete: (id: string) => api.delete(`/audit-rules/${id}`),
  exportRules: () => api.get('/audit-rules/export'),
  importRules: (data: any) => api.post('/audit-rules/import', data),
  listSets: () => api.get('/audit-rule-sets'),
  createSet: (data: any) => api.post('/audit-rule-sets', data),
  updateSet: (id: string, data: any) => api.put(`/audit-rule-sets/${id}`, data),
  listSetVersions: (id: string) => api.get(`/audit-rule-sets/${id}/versions`),
  deleteSet: (id: string) => api.delete(`/audit-rule-sets/${id}`),
}

export const promptAPI = {
  list: () => api.get('/prompt-templates'),
  get: (id: string) => api.get(`/prompt-templates/${id}`),
  create: (data: any) => api.post('/prompt-templates', data),
  update: (id: string, data: any) => api.put(`/prompt-templates/${id}`, data),
  test: (data: any) => api.post('/prompt-templates/test', data),
  setDefault: (id: string) => api.post(`/prompt-templates/${id}/set-default`),
  delete: (id: string) => api.delete(`/prompt-templates/${id}`),
}

// ==================== 成员 API ====================
export const memberAPI = {
  list: (params?: any) => api.get('/members', { params }),
  get: (id: string) => api.get(`/members/${id}`),
  create: (data: any) => api.post('/members', data),
  update: (id: string, data: any) => api.put(`/members/${id}`, data),
  delete: (id: string) => api.delete(`/members/${id}`),
  updateStatus: (id: string, isActive: boolean) => api.put(`/members/${id}/status`, { is_active: isActive }),
  resetPassword: (id: string) => api.post(`/members/${id}/reset-password`),
  resetPasswordWithValue: (id: string, password?: string) => api.post(`/members/${id}/reset-password`, { password }),
  listDepartments: () => api.get('/departments'),
  createDepartment: (data: any) => api.post('/departments', data),
  updateDepartment: (id: string, data: any) => api.put(`/departments/${id}`, data),
  deleteDepartment: (id: string) => api.delete(`/departments/${id}`),
  listTokens: () => api.get('/api-tokens'),
  createToken: (data: any) => api.post('/api-tokens', data),
  deleteToken: (id: string) => api.delete(`/api-tokens/${id}`),
  rotateToken: (id: string, data: { grace_days?: number; expires_days?: number; name?: string }) => api.post(`/api-tokens/${id}/rotate`, data),
}

// ==================== 系统 API ====================
export const systemAPI = {
  getRepositoryAccess: () => api.get('/settings/repository-access'),
  updateRepositoryAccess: (data: { entries: { host: string; cidrs: string[] }[] }) => api.put('/settings/repository-access', data),
  getPublicSettings: () => api.get('/settings/public'),
  getSettings: () => api.get('/settings'),
  updateSettings: (data: any) => api.put('/settings', data),
  getAuthSettings: () => api.get('/settings/auth'),
  updateAuthSettings: (data: any) => api.put('/settings/auth', data),
  getDashboard: () => api.get('/dashboard/stats'),
  getLLMUsage: (days = 7) => api.get('/dashboard/llm-usage', { params: { days } }),
  getAuditLogs: (params?: any) => api.get('/audit-logs', { params }),
  exportAuditLogs: (params?: any) => api.get('/audit-logs', { params: { ...params, format: 'csv' }, responseType: 'blob' }),
  getLicense: () => api.get('/license/status'),
  uploadLicense: (file: File) => {
    const formData = new FormData()
    formData.append('license', file)
    return api.post('/license/upload', formData, { headers: { 'Content-Type': 'multipart/form-data' } })
  },
  // The first status request may need the backend's bounded 45s image probe.
  // Keep this above that bound so the global 30s timeout does not cause 499s.
  getSandboxStatus: () => api.get('/sandbox/status', { timeout: 60000 }),
  testSandbox: () => api.post('/sandbox/test'),
  // A forced refresh runs the local probe before 20s-bounded release checks.
  getSandboxToolVersions: () => api.get('/sandbox/versions', { params: { force: true }, timeout: 90000 }),
  startSandboxUpdate: () => api.post('/sandbox/update'),
  getSandboxUpdateStatus: () => api.get('/sandbox/update/status'),
  updateTrivyDB: () => api.post('/sandbox/trivy-db/update'),
  updateSandboxSettings: (data: { timeout: number }) => api.put('/sandbox/settings', data),
  databaseExport: () => api.get('/database/export'),
  databaseImport: (data: any) => api.post('/database/import', data),
  databaseImportFile: (file: File) => {
    const formData = new FormData()
    formData.append('file', file)
    return api.post('/database/import', formData, { headers: { 'Content-Type': 'multipart/form-data' } })
  },
  databaseClear: (data: any) => api.delete('/database/clear', { data, timeout: 90000, silentError: true } as any),
  databaseStats: () => api.get('/database/stats'),
  databaseHealth: () => api.get('/database/health'),
  getCleanupConfig: () => api.get('/cleanup/config'),
  updateCleanupConfig: (data: any) => api.put('/cleanup/config', data),
  cleanupStats: () => api.get('/cleanup/stats'),
  runCleanup: () => api.post('/cleanup/run'),
}

// ==================== LLM 供应商 API ====================
export const llmAPI = {
  getProviders: () => api.get('/llm/providers'),
  getProviderInfo: (provider: string) => api.get(`/llm/providers/${provider}`),
  testConnection: (data: { provider: string; model: string; base_url: string; api_key: string; scope?: string; stream?: boolean; mode?: 'quick' | 'scan'; timeout?: number; context_window?: number }) =>
    api.post('/llm/test-connection', data, { timeout: data.mode === 'scan' ? 1230000 : 45000 }),
  testEmbedding: (data: { embedding_model?: string; embedding_base_url?: string; embedding_api_key?: string; scope?: string }) =>
    api.post('/llm/test-embedding', data, { timeout: 45000 }),
  getConfig: () => api.get('/llm/config'),
  saveConfig: (data: any) => api.post('/llm/config', data),
  deleteConfig: (id: string) => api.delete(`/llm/config/${id}`),
}

// ==================== Git 凭证 API ====================
export const gitCredentialAPI = {
  list: () => api.get('/git-credentials'),
  create: (data: { platform: string; token: string; base_url?: string; username?: string }) =>
    api.post('/git-credentials', data),
  update: (id: string, data: { token?: string; base_url?: string; username?: string }) =>
    api.put(`/git-credentials/${id}`, data),
  test: (id: string, data: { repo_url: string }) => api.post(`/git-credentials/${id}/test`, data, { timeout: 45000 }),
  delete: (id: string) => api.delete(`/git-credentials/${id}`),
}

export const sshCredentialAPI = {
  list: () => api.get('/ssh-credentials'),
  generate: (bits = 4096) => api.post('/ssh-credentials/generate', { bits }),
  create: (data: any) => api.post('/ssh-credentials', data),
  test: (id: string) => api.post(`/ssh-credentials/${id}/test`),
  clearKnownHosts: () => api.delete('/ssh-credentials/known-hosts'),
  delete: (id: string) => api.delete(`/ssh-credentials/${id}`),
}

// ==================== CI/CD API ====================
export const cicdAPI = {
  triggerScan: (data: any) =>
    api.post('/cicd/scan', data, { headers: { 'X-AICR-Token': localStorage.getItem('cicd_token') || '' } }),
  getScanStatus: (id: string) =>
    api.get(`/cicd/scan/${id}`, { headers: { 'X-AICR-Token': localStorage.getItem('cicd_token') || '' } }),
  getFindings: (id: string) =>
    api.get(`/cicd/scan/${id}/findings`, { headers: { 'X-AICR-Token': localStorage.getItem('cicd_token') || '' } }),
  downloadSARIF: (id: string) =>
    api.get(`/cicd/scan/${id}/sarif`, { headers: { 'X-AICR-Token': localStorage.getItem('cicd_token') || '' }, responseType: 'blob' }),
  registerCallback: (id: string, data: any) =>
    api.post(`/cicd/scan/${id}/callback`, data, { headers: { 'X-AICR-Token': localStorage.getItem('cicd_token') || '' } }),
}

export default api
