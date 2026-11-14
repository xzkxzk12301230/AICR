import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import test from 'node:test'
import ts from 'typescript'

const rawSource = await readFile(new URL('./api.ts', import.meta.url), 'utf8')
const { outputText } = ts.transpileModule(rawSource, {
  compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
})

const stubModule = (body) =>
  `data:text/javascript;base64,${Buffer.from(`const h = globalThis.__API_TEST_HARNESS__;\n${body}`).toString('base64')}`

const axiosStub = stubModule(`
const axiosFn = (config) => h.apiInstance(config);
axiosFn.create = () => h.apiInstance;
axiosFn.post = (...args) => h.axiosPost(...args);
axiosFn.isCancel = (err) => Boolean(err?.__cancelled);
export default axiosFn;
export class AxiosError extends Error {}
`)

const antdStub = stubModule(`
export const message = { error: (msg) => h.messageErrors.push(msg) };
`)

const authStub = stubModule(`
export const useAuthStore = { getState: () => h.authState };
`)

const i18nStub = stubModule(`
export default { t: (_key, fallback) => fallback || _key };
`)

const rewritten = outputText
  .replace(/from\s+['"]axios['"]/g, `from '${axiosStub}'`)
  .replace(/from\s+['"]antd['"]/g, `from '${antdStub}'`)
  .replace(/from\s+['"]@\/store\/auth['"]/g, `from '${authStub}'`)
  .replace(/from\s+['"]@\/i18n['"]/g, `from '${i18nStub}'`)

function makeAuthState() {
  return {
    token: 'access-1',
    refreshToken: 'refresh-1',
    user: { id: 'u1' },
    logoutCalls: 0,
    updateTokenCalls: [],
    updateUserCalls: [],
    updateTokens(token, refreshToken) {
      this.updateTokenCalls.push({ token, refreshToken })
      this.token = token
      if (refreshToken) this.refreshToken = refreshToken
    },
    updateUser(user) {
      this.updateUserCalls.push(user)
      this.user = { ...this.user, ...user }
    },
    logout() {
      this.logoutCalls += 1
      this.token = null
      this.refreshToken = null
      this.user = null
    },
  }
}

let reqInterceptor = null
let resSuccess = null
let resError = null

const harness = {
  authState: makeAuthState(),
  messageErrors: [],
  axiosPostCalls: [],
  apiRequestCalls: [],
  axiosPostImpl: async () => ({ data: { access_token: 'access-2', refresh_token: 'refresh-2' } }),
  axiosCallImpl: async (config) => ({ data: { ok: true, config } }),
  axiosPost: async (url, data) => {
    harness.axiosPostCalls.push({ url, data })
    return harness.axiosPostImpl(url, data)
  },
  axiosCall: async (config) => {
    harness.apiRequestCalls.push(config)
    return harness.axiosCallImpl(config)
  },
  apiInstance: Object.assign(
    async (config) => {
      const prepared = reqInterceptor ? reqInterceptor({ ...config, headers: { ...(config.headers || {}) } }) : config
      try {
        const response = await harness.axiosCall(prepared)
        return resSuccess ? resSuccess(response) : response
      } catch (err) {
        return resError ? resError(err) : Promise.reject(err)
      }
    },
    {
      interceptors: {
        request: {
          use: (onFulfilled) => { reqInterceptor = onFulfilled },
        },
        response: {
          use: (onFulfilled, onRejected) => {
            resSuccess = onFulfilled
            resError = onRejected
          },
        },
      },
      get: (url, cfg = {}) => harness.apiInstance({ ...cfg, method: 'get', url }),
      post: (url, data, cfg = {}) => harness.apiInstance({ ...cfg, method: 'post', url, data }),
    },
  ),
}

globalThis.__API_TEST_HARNESS__ = harness
globalThis.window = { location: { href: '/scans', pathname: '/scans' } }

const apiMod = await import(`data:text/javascript;base64,${Buffer.from(rewritten).toString('base64')}`)
const { default: api, refreshAccessTokenSingleFlight, consumeSSEStream } = apiMod

function resetHarness() {
  harness.authState = makeAuthState()
  harness.messageErrors = []
  harness.axiosPostCalls = []
  harness.apiRequestCalls = []
  harness.axiosPostImpl = async () => ({ data: { access_token: 'access-2', refresh_token: 'refresh-2' } })
  harness.axiosCallImpl = async (config) => ({ data: { ok: true, config } })
  globalThis.window.location = { href: '/scans', pathname: '/scans' }
  return harness
}

test('403 forbidden never triggers /auth/refresh or logout', async () => {
  const h = resetHarness()
  h.axiosCallImpl = async () => {
    const err = new Error('forbidden')
    err.response = { status: 403, data: { error: 'forbidden' } }
    throw err
  }

  await assert.rejects(() => api.get('/projects'), (err) => err.response?.status === 403)
  assert.equal(h.axiosPostCalls.length, 0)
  assert.equal(h.authState.logoutCalls, 0)
  assert.deepEqual(h.messageErrors, ['无权限执行此操作'])
})

test('concurrent 401 responses share one single-flight /auth/refresh and retry cleanly without logging out', async () => {
  const h = resetHarness()
  let resolveRefresh
  const refreshGate = new Promise((resolve) => { resolveRefresh = resolve })

  h.axiosPostImpl = async () => {
    await refreshGate
    return { data: { access_token: 'access-2', refresh_token: 'refresh-2', user: { id: 'u1', role: 'admin' } } }
  }

  let attempts = 0
  h.axiosCallImpl = async (config) => {
    attempts += 1
    if (config.headers.Authorization === 'Bearer access-1') {
      const err = new Error('unauthorized')
      err.response = { status: 401, data: { error: 'unauthorized' } }
      err.config = config
      throw err
    }
    return { data: { url: config.url, auth: config.headers.Authorization } }
  }

  const p1 = api.get('/projects')
  const p2 = api.get('/scans')
  const p3 = api.get('/agent-tasks')

  // Allow all three initial 401s to enter the interceptor before resolving refresh.
  await new Promise((r) => setTimeout(r, 15))
  assert.equal(h.axiosPostCalls.length, 1)
  resolveRefresh()

  const [r1, r2, r3] = await Promise.all([p1, p2, p3])
  assert.equal(h.axiosPostCalls.length, 1)
  assert.equal(h.authState.updateTokenCalls.length, 1)
  assert.equal(h.authState.logoutCalls, 0)
  assert.equal(attempts, 6)
  assert.equal(r1.auth, 'Bearer access-2')
  assert.equal(r2.auth, 'Bearer access-2')
  assert.equal(r3.auth, 'Bearer access-2')
})

test('refreshAccessTokenSingleFlight logs out once and returns null when /auth/refresh fails', async () => {
  const h = resetHarness()
  h.axiosPostImpl = async () => {
    const err = new Error('invalid refresh token')
    err.response = { status: 401, data: { error: 'invalid_refresh_token' } }
    throw err
  }

  const [t1, t2] = await Promise.all([
    refreshAccessTokenSingleFlight(),
    refreshAccessTokenSingleFlight(),
  ])
  assert.equal(t1, null)
  assert.equal(t2, null)
  assert.equal(h.axiosPostCalls.length, 1)
  assert.equal(h.authState.logoutCalls, 1)
})

test('consumeSSEStream refreshes expired JWT on 401, retries with fresh token, and respects abort', async () => {
  const h = resetHarness()
  h.axiosPostImpl = async () => ({ data: { access_token: 'access-fresh', refresh_token: 'refresh-2' } })

  const originalFetch = globalThis.fetch
  const fetchCalls = []
  try {
    const encoder = new TextEncoder()
    globalThis.fetch = async (url, init) => {
      fetchCalls.push({ url, auth: init.headers.Authorization })
      if (init.headers.Authorization === 'Bearer access-1') {
        return new Response(null, { status: 401 })
      }
      const stream = new ReadableStream({
        start(controller) {
          controller.enqueue(encoder.encode('event: progress\ndata: {"status":"running","scanned":5}\n\n'))
          controller.enqueue(encoder.encode('event: done\ndata: {"status":"completed","scanned":10}\n\n'))
          controller.close()
        },
      })
      return new Response(stream, { status: 200 })
    }

    const received = []
    const controller = new AbortController()
    await consumeSSEStream({
      url: '/api/v1/scans/scan-1/stream',
      onEvent: (event, eventName) => received.push({ event, eventName }),
      signal: controller.signal,
    })

    assert.equal(fetchCalls.length, 2)
    assert.equal(fetchCalls[0].auth, 'Bearer access-1')
    assert.equal(fetchCalls[1].auth, 'Bearer access-fresh')
    assert.equal(h.axiosPostCalls.length, 1)
    assert.deepEqual(received, [
      { event: { status: 'running', scanned: 5 }, eventName: 'progress' },
      { event: { status: 'completed', scanned: 10 }, eventName: 'done' },
    ])
  } finally {
    globalThis.fetch = originalFetch
  }
})

test('consumeSSEStream bounds 401 retries and recovers from transient mid-stream disconnects', async () => {
  resetHarness()
  const originalFetch = globalThis.fetch
  const encoder = new TextEncoder()
  try {
    // 1. Bounded 401 retry: if fresh token still gets 401, reject after maxAuthRetries=1
    let authAttempt = 0
    globalThis.fetch = async () => {
      authAttempt += 1
      return new Response(null, { status: 401 })
    }
    await assert.rejects(
      () => consumeSSEStream({
        url: '/api/v1/scans/scan-2/stream',
        onEvent: () => {},
        signal: new AbortController().signal,
        maxAuthRetries: 1,
      }),
      /stream failed: 401/,
    )
    assert.equal(authAttempt, 2)

    // 2. Transient disconnect recovery without dropping events
    resetHarness()
    let streamCount = 0
    globalThis.fetch = async () => {
      streamCount += 1
      if (streamCount === 1) {
        let pulls = 0
        const brokenStream = new ReadableStream({
          pull(controller) {
            pulls += 1
            if (pulls === 1) {
              controller.enqueue(encoder.encode('event: progress\ndata: {"status":"running","sequence":1}\n\n'))
            } else {
              controller.error(new Error('network reset'))
            }
          },
        })
        return new Response(brokenStream, { status: 200 })
      }
      const recoveredStream = new ReadableStream({
        start(controller) {
          controller.enqueue(encoder.encode('event: done\ndata: {"status":"completed","sequence":2}\n\n'))
          controller.close()
        },
      })
      return new Response(recoveredStream, { status: 200 })
    }

    const events = []
    await consumeSSEStream({
      url: '/api/v1/agent-tasks/task-1/stream',
      onEvent: (event) => events.push(event),
      signal: new AbortController().signal,
      retryDelayMs: 5,
    })
    assert.equal(streamCount, 2)
    assert.deepEqual(events, [
      { status: 'running', sequence: 1 },
      { status: 'completed', sequence: 2 },
    ])

    // 3. Aborted signal stops retries immediately
    const abortController = new AbortController()
    let abortedCalls = 0
    globalThis.fetch = async () => {
      abortedCalls += 1
      abortController.abort()
      throw new Error('aborted')
    }
    await consumeSSEStream({
      url: '/api/v1/scans/scan-3/stream',
      onEvent: () => {},
      signal: abortController.signal,
      retryDelayMs: 5,
    })
    assert.equal(abortedCalls, 1)
  } finally {
    globalThis.fetch = originalFetch
  }
})
