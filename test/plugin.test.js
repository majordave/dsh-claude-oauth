import { test } from 'node:test'
import assert from 'node:assert'
import crypto from 'node:crypto'
import fs from 'node:fs'
import http from 'node:http'
import os from 'node:os'
import path from 'node:path'
import vm from 'node:vm'
import { getClientId, getClaudeCodeVersion, claudeCodeHeaders, name, inject, escapeHtml, CLAUDE_SCOPE, apply, toDshModel, sameModels } from '../lib/index.js'

test('plugin metadata', () => {
  assert.strictEqual(name, 'dsh-claude-oauth')
  assert.ok(Array.isArray(inject))
  assert.ok(inject.includes('credentials'))
  assert.ok(inject.includes('settings'))
})

test('client id resolution', () => {
  const id = getClientId()
  assert.strictEqual(id, '9d1c250a-e61b-44d9-88ed-5944d1962f5e')
})

test('claude code version discovery', async () => {
  const v = await getClaudeCodeVersion()
  assert.ok(typeof v === 'string')
  assert.ok(/^\d+\.\d+/.test(v))
})

test('claude code request headers', async () => {
  const token = 'sk-ant-test-token-12345'
  const betas = ['oauth-2025-04-20', 'claude-code-20250219']
  const headers = await claudeCodeHeaders(token, betas)

  assert.strictEqual(headers.authorization, `Bearer ${token}`)
  assert.strictEqual(headers['anthropic-version'], '2023-06-01')
  assert.strictEqual(headers['anthropic-beta'], 'oauth-2025-04-20,claude-code-20250219')
  assert.strictEqual(headers['anthropic-dangerous-direct-browser-access'], 'true')
  assert.ok(headers['user-agent'].startsWith('claude-cli/'))
})

test('pkce verifier and challenge generation', () => {
  const verifier = crypto.randomBytes(32).toString('base64url')
  const challenge = crypto.createHash('sha256').update(verifier).digest('base64url')

  assert.strictEqual(verifier.length, 43)
  assert.strictEqual(challenge.length, 43)
  assert.ok(!verifier.includes('+') && !verifier.includes('/') && !verifier.includes('='))
  assert.ok(!challenge.includes('+') && !challenge.includes('/') && !challenge.includes('='))
})


test('callback response escapes untrusted error and profile markup', () => {
  assert.strictEqual(escapeHtml('<img src=x onerror="alert(1)">&'), '&lt;img src=x onerror=&quot;alert(1)&quot;&gt;&amp;')
  assert.strictEqual(escapeHtml("O'Reilly"), 'O&#39;Reilly')
  assert.strictEqual(escapeHtml(null), '')
  assert.strictEqual(escapeHtml('normal@example.com'), 'normal@example.com')
})

test('scopes enforce least privilege without org api key creation', () => {
  assert.ok(!CLAUDE_SCOPE.includes('org:create_api_key'), 'Must not request org:create_api_key scope')
  assert.ok(CLAUDE_SCOPE.includes('user:profile'))
  assert.ok(CLAUDE_SCOPE.includes('user:inference'))
})

const supported = (value) => ({ supported: value })
const apiModel = (id, { levels = [], adaptive = false, disabled = false } = {}) => ({
  id,
  display_name: id,
  max_input_tokens: 1000000,
  max_tokens: 128000,
  capabilities: {
    thinking: { supported: true, types: { adaptive: supported(adaptive), disabled: supported(disabled) } },
    effort: {
      supported: levels.length > 0,
      ...Object.fromEntries(['low', 'medium', 'high', 'xhigh', 'max'].map((l) => [l, supported(levels.includes(l))])),
    },
  },
})

test('adaptive model declares its reported levels as reasoningEfforts', () => {
  const model = toDshModel(apiModel('claude-opus-5-6', { levels: ['low', 'medium', 'high', 'xhigh', 'max'], adaptive: true }))
  assert.deepStrictEqual(model, {
    id: 'claude-opus-5-6',
    name: 'claude-opus-5-6',
    contextWindow: 1000000,
    maxTokens: 128000,
    reasoningEfforts: { low: 'low', medium: 'medium', high: 'high', xhigh: 'xhigh', max: 'max' },
    compat: { forceAdaptiveThinking: true },
  })
})

test('adaptive model that can disable thinking also offers off, and omits unreported levels', () => {
  const model = toDshModel(apiModel('claude-opus-4-6', { levels: ['low', 'medium', 'high', 'max'], adaptive: true, disabled: true }))
  assert.deepStrictEqual(model.reasoningEfforts, { off: null, low: 'low', medium: 'medium', high: 'high', max: 'max' })
})

test('models without adaptive thinking keep the DSH catalog capability', () => {
  for (const row of [
    apiModel('claude-opus-4-5', { levels: ['low', 'medium', 'high'], disabled: true }),
    apiModel('claude-haiku-4-5', { disabled: true }),
    { id: 'claude-unknown' },
  ]) {
    const model = toDshModel(row)
    assert.ok(!('reasoningEfforts' in model), row.id)
    assert.ok(!('compat' in model), row.id)
  }
})

test('image input is declared only for models that report it', () => {
  const row = (capabilities) => toDshModel({ id: 'm', capabilities })
  assert.deepStrictEqual(row({ image_input: supported(true) }).input, ['text', 'image'])
  assert.ok(!('input' in row({ image_input: supported(false) })))
  assert.ok(!('input' in row(undefined)))
})

test('model comparison ignores key order and empty schema defaults, but detects real changes', () => {
  const ours = [toDshModel(apiModel('m', { levels: ['low', 'max'], adaptive: true, disabled: true }))]
  const stored = [{
    compat: { chatTemplateKwargs: {}, forceAdaptiveThinking: true },
    reasoningEfforts: { max: 'max', low: 'low', off: null },
    input: [], maxTokens: 128000, contextWindow: 1000000, name: 'm', id: 'm',
  }]
  assert.ok(sameModels(stored, ours))
  assert.ok(!sameModels([{ ...stored[0], reasoningEfforts: { low: 'low', max: 'max' } }], ours), 'losing off is a change')
  assert.ok(!sameModels([{ ...stored[0], effortLevels: ['low', 'max'] }], ours), 'legacy field must be rewritten')
  assert.ok(!sameModels(undefined, ours))
})

test('unchanged model list is written to settings only once, without touching provider compat', async () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'claude-oauth-test-'))
  fs.mkdirSync(path.join(home, '.claude'))
  fs.writeFileSync(path.join(home, '.claude', '.credentials.json'), JSON.stringify({
    claudeAiOauth: { accessToken: 'test-access', refreshToken: 'test-refresh', expiresAt: Date.now() + 3600_000 },
  }))
  const saved = { HOME: process.env.HOME, USERPROFILE: process.env.USERPROFILE, fetch: globalThis.fetch }
  process.env.HOME = home
  process.env.USERPROFILE = home
  let quotaProbes = 0
  globalThis.fetch = async (url) => {
    if (String(url).includes('/v1/models')) {
      return new Response(JSON.stringify({ data: [apiModel('claude-opus-5-6', { levels: ['low', 'max'], adaptive: true })] }))
    }
    quotaProbes++
    return new Response('{}')
  }

  // Same surface as DSH's settings service: describe() and update(), no get().
  const updates = []
  let stored = { compat: { supportsTemperature: false } }
  const settings = {
    describe: () => [{ ns: 'llm-pi-ai', value: { providers: { anthropic: stored } } }],
    update: async (ns, patch) => {
      updates.push(patch)
      stored = { ...stored, ...patch.providers.anthropic }
    },
  }
  const services = { settings, credentials: { set: async () => {} } }
  // The quota probe is the last step of a pass, so it marks the pass as finished.
  const runOnePass = async () => {
    const disposers = []
    const target = quotaProbes + 1
    apply({ get: (key) => services[key], effect: (fn) => disposers.push(fn()) })
    const deadline = Date.now() + 15000
    while (quotaProbes < target && Date.now() < deadline) await new Promise((r) => setTimeout(r, 20))
    for (const dispose of disposers) if (typeof dispose === 'function') dispose()
    assert.strictEqual(quotaProbes, target, 'pass must finish')
  }
  try {
    await runOnePass()
    await runOnePass()
  } finally {
    globalThis.fetch = saved.fetch
    for (const key of ['HOME', 'USERPROFILE']) {
      if (saved[key] === undefined) delete process.env[key]
      else process.env[key] = saved[key]
    }
    fs.rmSync(home, { recursive: true, force: true })
  }
  assert.strictEqual(updates.length, 1)
  assert.deepStrictEqual(stored.compat, { supportsTemperature: false })
  assert.deepStrictEqual(stored.models[0].reasoningEfforts, { low: 'low', max: 'max' })
})

// Boots the plugin against stub DSH services, an isolated HOME and a fake Anthropic API.
async function withPlugin({ loggedIn = true, oauth = {}, credentials = { set: async () => {} }, stored, modelsResponse, env = {} }, run) {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'claude-oauth-test-'))
  fs.mkdirSync(path.join(home, '.claude'))
  fs.writeFileSync(path.join(home, '.claude', '.credentials.json'), JSON.stringify(loggedIn
    ? { claudeAiOauth: { accessToken: 'test-access', refreshToken: 'test-refresh', expiresAt: Date.now() + 3600_000, ...oauth } }
    : {}))
  await getClaudeCodeVersion() // cached before env changes such as an empty PATH
  const overrides = { HOME: home, USERPROFILE: home, ...env }
  const savedEnv = Object.fromEntries(Object.keys(overrides).map((key) => [key, process.env[key]]))
  const savedFetch = globalThis.fetch
  Object.assign(process.env, overrides)
  let quotaProbes = 0
  globalThis.fetch = async (url) => {
    if (String(url).includes('/v1/models')) return modelsResponse()
    quotaProbes++
    return new Response('{}')
  }
  const updates = []
  const routes = new Map()
  const disposers = []
  const services = {
    credentials,
    settings: {
      describe: () => [{ ns: 'llm-pi-ai', value: { providers: stored ? { anthropic: stored } : {} } }],
      update: async (ns, patch) => { updates.push(patch) },
    },
    webServer: { register: (route) => { routes.set(route.path, route.handler); return () => {} } },
  }
  const requestJson = async (url) => {
    let body
    const res = { setHeader() {}, writeHead() {}, end: (text) => { body = text } }
    await routes.get(url.split('?')[0])({ url, method: 'GET', headers: { accept: 'application/json' } }, res)
    return JSON.parse(body)
  }
  const dispose = () => {
    for (const fn of disposers.splice(0)) if (typeof fn === 'function') fn()
  }
  const passFinished = async () => {
    const deadline = Date.now() + 15000
    while (!quotaProbes && Date.now() < deadline) await new Promise((r) => setTimeout(r, 20))
    assert.ok(quotaProbes, 'pass must finish')
  }
  try {
    apply({ get: (key) => services[key], effect: (fn) => disposers.push(fn()) })
    await run({ updates, requestJson, dispose, passFinished })
  } finally {
    dispose()
    globalThis.fetch = savedFetch
    for (const [key, value] of Object.entries(savedEnv)) {
      if (value === undefined) delete process.env[key]
      else process.env[key] = value
    }
    fs.rmSync(home, { recursive: true, force: true })
  }
}

const freePort = () => new Promise((resolve) => {
  const server = http.createServer()
  server.listen(0, '127.0.0.1', () => {
    const { port } = server.address()
    server.close(() => resolve(port))
  })
})

// Status code of a callback request, or null when nothing listens on the port.
const callbackStatus = (port, query) => new Promise((resolve) => {
  http.get({ host: '127.0.0.1', port, path: '/callback?' + query, agent: false }, (res) => {
    res.resume()
    res.on('end', () => resolve(res.statusCode))
  }).on('error', () => resolve(null))
})

const redirectPort = (authUrl) => Number(new URL(new URL(authUrl).searchParams.get('redirect_uri')).port)
const LOGIN = '/api/anthropic-oauth/login?open=0'
const modelsDown = () => new Response('unavailable', { status: 503 })

test('failed model discovery keeps the models already stored', async () => {
  const stored = { models: [{ id: 'claude-opus-5-6', name: 'Claude Opus 5.6' }] }
  await withPlugin({ stored, modelsResponse: modelsDown }, async ({ updates, passFinished }) => {
    await passFinished()
    assert.deepStrictEqual(updates, [])
  })
})

test('failed model discovery seeds the default models when none are stored', async () => {
  await withPlugin({ modelsResponse: modelsDown }, async ({ updates, passFinished }) => {
    await passFinished()
    assert.strictEqual(updates.length, 1)
    assert.ok(updates[0].providers.anthropic.models.length > 0)
  })
})

test('login uses the configured redirect port and reports why it was denied', async () => {
  const port = await freePort()
  await withPlugin({ loggedIn: false, env: { CLAUDE_OAUTH_PORT: String(port) } }, async ({ requestJson }) => {
    const { authUrl } = await requestJson(LOGIN)
    assert.strictEqual(redirectPort(authUrl), port)
    assert.strictEqual(await callbackStatus(port, 'error=access_denied'), 400)
    const { lastLogin } = await requestJson('/api/anthropic-oauth/status')
    assert.strictEqual(lastLogin.stage, 'denied')
    assert.strictEqual(lastLogin.error, 'access_denied')
  })
})

test('requesting the login link again extends the lifetime of the same attempt', async (t) => {
  const port = await freePort()
  await withPlugin({ loggedIn: false, env: { CLAUDE_OAUTH_PORT: String(port) } }, async ({ requestJson }) => {
    t.mock.timers.enable({ apis: ['setTimeout', 'Date'], now: Date.now() })
    const first = await requestJson(LOGIN)
    t.mock.timers.tick(4 * 60_000)
    assert.strictEqual((await requestJson(LOGIN)).authUrl, first.authUrl)
    t.mock.timers.tick(4 * 60_000)
    assert.strictEqual(await callbackStatus(port, 'error=still_listening'), 400)
    t.mock.timers.reset() // so that unloading clears the plugin's real timers
  })
})

test('a failed login attempt does not expire the next one', async (t) => {
  const port = await freePort()
  await withPlugin({ loggedIn: false, env: { CLAUDE_OAUTH_PORT: String(port) } }, async ({ requestJson }) => {
    t.mock.timers.enable({ apis: ['setTimeout', 'Date'], now: Date.now() })
    await requestJson(LOGIN)
    await callbackStatus(port, 'error=access_denied')
    t.mock.timers.tick(2 * 60_000)
    const second = await requestJson(LOGIN)
    t.mock.timers.tick(4 * 60_000)
    assert.strictEqual((await requestJson(LOGIN)).authUrl, second.authUrl)
    t.mock.timers.reset()
  })
})

test('unloading the plugin releases the login port', async () => {
  const port = await freePort()
  await withPlugin({ loggedIn: false, env: { CLAUDE_OAUTH_PORT: String(port) } }, async ({ requestJson, dispose }) => {
    await requestJson(LOGIN)
    dispose()
    assert.strictEqual(await callbackStatus(port, 'error=x'), null)
  })
})

test('missing browser command is reported instead of crashing the host', async () => {
  const port = await freePort()
  await withPlugin({ loggedIn: false, env: { CLAUDE_OAUTH_PORT: String(port), PATH: '' } }, async ({ requestJson }) => {
    assert.strictEqual((await requestJson('/api/anthropic-oauth/login')).opened, false)
  })
})

const oneModel = () => new Response(JSON.stringify({ data: [{ id: 'claude-opus-5-6' }] }))

test('mirrored access token without refresh token is bridged until it expires', async () => {
  await withPlugin({ oauth: { refreshToken: undefined }, modelsResponse: oneModel }, async ({ updates, requestJson, passFinished }) => {
    await passFinished()
    assert.strictEqual(updates.length, 1)
    assert.strictEqual((await requestJson('/api/anthropic-oauth/status')).authenticated, true)
  })
})

test('expired mirrored token reports that it is waiting for a new one', async () => {
  const oauth = { refreshToken: undefined, expiresAt: Date.now() - 1000 }
  await withPlugin({ oauth, modelsResponse: oneModel }, async ({ updates, requestJson }) => {
    let status
    const deadline = Date.now() + 5000
    do {
      await new Promise((r) => setTimeout(r, 20))
      status = await requestJson('/api/anthropic-oauth/status')
    } while (status.message === 'initializing' && Date.now() < deadline)
    assert.strictEqual(status.authenticated, false)
    assert.match(status.message, /expired.*no refresh token/i)
    assert.deepStrictEqual(updates, [])
  })
})

test('credentials are written only when the access token changes', async () => {
  const values = new Map([['ANTHROPIC_OAUTH_TOKEN', 'test-access'], ['CLAUDE_CODE_OAUTH_TOKEN', 'old-access']])
  const writes = []
  const credentials = {
    resolve: async (ref) => ({ value: values.get(ref) }),
    set: async (ref, value) => { writes.push([ref, value]) },
  }
  await withPlugin({ credentials, modelsResponse: oneModel }, async ({ passFinished }) => {
    await passFinished()
    assert.deepStrictEqual(writes, [['CLAUDE_CODE_OAUTH_TOKEN', 'test-access']])
  })
})

// DSH 0.4.0-alpha.2 renamed the `timer` service to `std:timer`; a plugin that injects a missing service never activates.
test('host half does not require a DSH timer service', () => {
  assert.deepStrictEqual(inject.filter((key) => key.includes('timer')), [])
})

test('client half registers its slots without a DSH timer service', () => {
  let definition
  const element = () => ({ style: {}, dataset: {}, setAttribute() {}, appendChild() {}, querySelectorAll: () => [], querySelector: () => null })
  const document = { ...element(), head: element(), body: element(), documentElement: element(), createElement: element, getElementById: () => null, addEventListener() {} }
  const window = { __ModuleLoader__: { load: (value) => { definition = value } }, document, addEventListener() {} }
  class MutationObserver { observe() {} disconnect() {} }
  const source = fs.readFileSync(new URL('../lib/client.js', import.meta.url), 'utf8')
  vm.runInNewContext(source, { window, document, MutationObserver, setTimeout() {}, setInterval() {}, clearInterval() {}, requestAnimationFrame() {} })
  const client = definition.factory(() => ({ createElement: () => null }))
  assert.deepStrictEqual([...client.inject], ['slots'])

  const registered = []
  client.apply({
    get: () => undefined,
    get timer() { throw new Error('timer is not injected') },
    slots: { inject: (_name, register) => register(), register: ({ name }) => registered.push(name) },
  })
  assert.deepStrictEqual(registered, ['conversation.input.right', 'conversation.composer.dock', 'settings.section'])
})
