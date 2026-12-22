import { test } from 'node:test'
import assert from 'node:assert'
import crypto from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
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
