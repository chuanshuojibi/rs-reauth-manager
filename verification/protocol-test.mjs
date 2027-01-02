import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { randomUUID } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { createScheduler, encodeFrame } from './rpc-scheduler.mjs'

const binary = process.argv[2] || fileURLToPath(new URL(`../backend/target/debug/reauth-manager${process.platform === 'win32' ? '.exe' : ''}`, import.meta.url))
const python = process.env.RS_REAUTH_TEST_PYTHON || process.env.PYTHON || (process.platform === 'win32' ? 'python' : 'python3')
const worker = fileURLToPath(new URL('./fake-worker.py', import.meta.url))
const stateSchema = JSON.parse(readFileSync(new URL('../plugin.json', import.meta.url), 'utf8')).state[0].schema
const innerAuthorization = 'https://auth.openai.com/oauth/authorize?' + new URLSearchParams({ response_type: 'code', client_id: 'fixture', redirect_uri: 'http://127.0.0.1:1455/auth/callback', state: 'fixture', code_challenge: 'a'.repeat(43), code_challenge_method: 'S256' })
const nativeAuthorization = 'https://chatgpt.com/codex/desktop-auth?' + new URLSearchParams({ authorize_url: innerAuthorization, codex_streamlined_login: 'true', no_universal_links: '1' })
const make = (id, prefix = id) => ({ id, provider: 'openai', name: `team+${prefix}@example.com+workspace3`, email: `${prefix}@example.com`, authenticationKind: 'oauth', enabled: id !== 'disabled', planType: 'team', status: 'error', notes: `${prefix}@example.com----fixture-password----GEZDGNBVGY3TQOJQ`, outboundProxyEndpoint: 'http://127.0.0.1:21001', accountId: 'original-workspace', groups: [{ id: 'g1', name: 'Team' }], weight: 3, concurrencyLimit: null, modelAccess: { mode: 'all' }, quotaLimits: { weekly: 90 }, hasRefreshToken: true, accessTokenExpiresAt: '2026-10-23T00:00:00Z', addedAt: '2026-10-01T00:00:00Z', updatedAt: '2026-10-20T00:00:00Z', capacity: { usedSlots: 0, totalSlots: null } })
const accounts = [make('good'), make('disabled'), make('slow'), make('failed'), make('direct_null'), make('bad_notes'), make('changed'), make('active'), make('uncertain')]
accounts.find(a => a.id === 'direct_null').outboundProxyEndpoint = null
accounts.find(a => a.id === 'bad_notes').notes = 'different@example.com----fixture-password----GEZDGNBVGY3TQOJQ'
accounts.find(a => a.id === 'active').capacity.usedSlots = 1
const free = make('free'); free.planType = ' Free '; accounts.push(free)
accounts.push(make('credential_changed'))
const apiKey = make('api_key'); apiKey.authenticationKind = 'api_key'; accounts.push(apiKey)
const otherProvider = make('other_provider'); otherProvider.provider = 'other'; accounts.push(otherProvider)
accounts[0].groups.push({ id: 'g2', name: 'Shared Group', privateField: 'fixture-password' })
free.groups = []
const revisions = new Map(accounts.map(a => [a.id, 1]))
const records = new Map(), handles = new Map(), starts = [], completes = []
const disables = [], enables = [], saves = [], credentials = new Map()
const proxies = [{ name: 'Fixture Proxy', hasAuthentication: true, id: 'proxy_default', endpoint: 'http://127.0.0.1:21001', enabled: true, revision: 1 }]
const accountProxies = new Map()
const importFlows = new Map(), importTransports = new Map(), importUpdates = []
let importCompleteFailure = false, importUpdateFailure = false
let failEmailConfirmationSave = false
const groups = [{ id: 'g1', name: 'Team' }, { id: 'g2', name: 'Shared Group' }]
let proxyPageSize = 200, memberPageSize = 200, invalidProxyPage = false
function pageOf(items, requested, size) {
  return { items: items.slice((requested - 1) * size, requested * size), page: { page: requested, totalPages: Math.ceil(items.length / size) } }
}
function credential(a) {
  const material = {
    schema_version: 2, installation_id: '3d07c9c6-3b57-4a12-a51d-1e21df254477', transport: 'http',
    principal: { oauth_subject: 'original-subject', poid: null },
    access_token: 'old-access', refresh_token: 'old-secret-rt', id_token: 'old-id',
    client_id: 'fixture', scopes: ['openid'],
    cookies: [{ name: 'fixture', value: 'fixture-cookie', domain: 'chatgpt.com', path: '/', host_only: true, secure: true, expires_at: null }]
  }
  return { account_id: a.id, provider_id: 'openai', credential_revision: revisions.get(a.id), facts: { name: a.name, authentication_kind: 'oauth', material, email: a.email, upstream_user_id: a.userId, upstream_account_id: a.accountId, plan_type: a.planType, has_refresh_token: true, access_token_expires_at_ms: null, next_refresh_at_ms: null } }
}
let child, buffer, pending, ready, scheduler, sequence = 99, errors = '', failComplete = false
function send(input, payload = Buffer.alloc(0)) {
  if (!Buffer.isBuffer(payload)) payload = Buffer.from(JSON.stringify(payload))
  child.stdin.write(encodeFrame(input, payload))
}
const proxyCalls = []
const result = (id, value = {}, payload) => send({ type: 'result', id, result: value }, payload)
async function callback(meta, payload) {
  if (meta.method === 'host.http.proxy') {
    const { proxy_id, request } = meta.params
    assert.ok(proxies.some(p => p.id === proxy_id && p.enabled))
    proxyCalls.push(proxy_id)
    const headers = Object.fromEntries(request.headers.map(([k,v]) => [k, Buffer.from(v, 'base64').toString()]))
    for (const name of ['connection', 'host', 'content-length', 'proxy-authorization']) assert.ok(!(name in headers))
    if (proxy_id === 'broken') return result(meta.id, { invalid: 'fixture-password' })
    const first = request.method === 'POST'
    if (first) {
      assert.equal(request.url, 'https://auth.openai.com/fixture')
      assert.equal(payload.toString(), 'demo=1')
    } else {
      assert.equal(request.method, 'GET')
      assert.equal(request.url, 'https://auth.openai.com/next')
      assert.equal(headers.cookie, 'one=fixture-cookie; two=2')
    }
    const replyHeaders = first ? [['location', '/next'], ['set-cookie', 'one=fixture-cookie; Path=/'], ['set-cookie', 'two=2; Path=/']] : [['content-type', 'application/json']]
    const stream = randomUUID()
    handles.set(stream, first ? [] : [Buffer.from('{"ok":'), Buffer.from('true}')])
    return result(meta.id, { status: first ? 302 : 200, http_version: 'HTTP/1.1', stream, trailers: [], headers: replyHeaders.map(([k,v]) => [k, Buffer.from(v).toString('base64')]) })
  }
  if (meta.method === 'host.http.stream_read') {
    const chunk = handles.get(meta.params.stream).shift()
    if (!chunk) handles.delete(meta.params.stream)
    return result(meta.id, { eof: !chunk }, chunk)
  }
  const data = payload.length ? JSON.parse(payload.toString()) : meta.params
  if (meta.method === 'host.auth.get_runtime') {
    assert.ok(payload.length); assert.deepEqual(meta.params, {})
    const expiry = data.account_id === 'activate_stale_token' ? Date.now() - 1000 : data.account_id === 'activate_missing_expiry' ? null : Date.now() + 3600000
    return result(meta.id, {}, { account_id: data.account_id, provider_id: 'openai', credential_revision: revisions.get(data.account_id), credential_state: ['same_expired', 'activate_expired'].includes(data.account_id) ? 'expired' : 'ready', access_token_expires_at_ms: expiry })
  }
  if (meta.method === 'host.auth.get') {
    assert.ok(payload.length); assert.deepEqual(meta.params, {}); assert.deepEqual(Object.keys(data), ['account_id'])
    const a = accounts.find(a => a.id === data.account_id)
    if (!credentials.has(a.id)) credentials.set(a.id, credential(a))
    return result(meta.id, {}, credentials.get(a.id))
  }
  if (meta.method === 'host.auth.save') {
    assert.ok(payload.length); assert.deepEqual(meta.params, {}); assert.equal(data.action, 'replace')
    const a = accounts.find(a => a.id === data.account_id), old = credentials.get(a.id)
    assert.equal(a.enabled, a.id.startsWith('same_') && !['same_disabled', 'same_activate'].includes(a.id)); assert.equal(a.capacity.usedSlots, 0); assert.equal(data.credential_revision, revisions.get(a.id))
    for (const key of ['schema_version', 'installation_id', 'transport', 'cookies', 'client_id', 'scopes', 'oauth_client_id', 'oauth_scope']) assert.deepEqual(data.facts.material[key], old.facts.material[key])
    assert.equal(data.facts.email, old.facts.email); assert.equal(data.facts.upstream_user_id, old.facts.upstream_user_id)
    assert.ok(data.facts.name.trim() && Buffer.byteLength(data.facts.name) <= 200 && !/\p{Cc}/u.test(data.facts.name))
    if (old.facts.name.trim()) assert.equal(data.facts.name, old.facts.name)
    assert.equal(data.facts.plan_type, a.id.startsWith('force_') || a.id.startsWith('same_') ? 'plus' : 'free'); assert.equal(data.facts.upstream_account_id, a.id.startsWith('same_') ? 'original-workspace' : a.id.startsWith('force_') ? 'alternate-workspace' : 'personal-workspace'); assert.equal(data.facts.material.refresh_token, 'fallback-private-rt')
    saves.push(a.id)
    if (a.id === 'same_conflict') return send({ type: 'error', id: meta.id, error: { code: 'conflict', send_state: 'not_sent', message: '数据已更新，请刷新后再操作' } })
    if (a.id === 'fb_save_failure' || a.id === 'same_review') return result(meta.id, {}, {})
    a.accountId = data.facts.upstream_account_id; a.planType = data.facts.plan_type; a.name = data.facts.name; a.status = 'normal'
    if (a.id === 'same_quota') a.status = 'quota_exhausted'
    if (a.id === 'same_disabled') a.status = 'disabled'
    const revision = revisions.get(a.id) + 1; revisions.set(a.id, revision)
    credentials.set(a.id, { ...old, credential_revision: revision, facts: structuredClone(data.facts) })
    if (a.id === 'fb_uncertain') return result(meta.id, {}, {})
    if (a.id === 'same_lost_receipt') return send({ type: 'error', id: meta.id, error: { code: 'fault', send_state: 'ambiguous', message: 'fixture-password fallback-private-rt' } })
    if (a.id === 'same_other_tokens') {
      credentials.get(a.id).facts.material.refresh_token = old.facts.material.refresh_token
      return result(meta.id, {}, {})
    }
    if (a.id === 'fb_postcheck') a.enabled = true
    return result(meta.id, {}, { account_id: a.id, credential_revision: revision })
  }
  if (meta.method === 'host.state.get') return result(meta.id, { record: records.get(data.key) || null })
  if (meta.method === 'host.state.put') {
    assert.equal(stateSchema.type, 'object')
    assert.ok(data.value !== null && typeof data.value === 'object' && !Array.isArray(data.value), 'host.state.put must match the manifest object schema')
    if (failEmailConfirmationSave && data.key === 'email-changes' && data.value.records.some(r => r.status === 'verifying')) return result(meta.id, {})
    const old = records.get(data.key)
    assert.equal(data.expected_version, old?.version ?? null)
    const version = (old?.version || 0) + 1
    const serialized = JSON.stringify(data.value)
    assert.doesNotMatch(serialized, /120255501(23|45|46)|"054321"|Please use another number|Too many SMS requests|smsError/)
    assert.ok(Buffer.byteLength(serialized) <= 262144, 'Private state exceeds the manifest value limit')
    for (const secret of ['fixture-password', 'fixture:pass', 'secret-code', 'refreshToken', 'authorizationUrl', 'callbackUrl', 'fallback-private-rt', 'access_token', 'id_token', 'refresh_token', 'fixture-cookie']) {
      if (data.key === 'email-changes' && secret === 'fixture-password') {
        for (const record of data.value.records) {
          assert.ok(!JSON.stringify({ ...record, credentials: null }).includes(secret))
          if (record.credentials) assert.ok(['verifying', 'success', 'review'].includes(record.status))
        }
      } else assert.ok(!serialized.includes(secret), `Persistent state leaked ${secret}`)
    }
    records.set(data.key, { value: structuredClone(data.value), version, schema_version: 1 })
    return result(meta.id, { version })
  }
  if (meta.method === 'host.http.dispatch') {
    const url = new URL(meta.params.uri, 'http://mock.invalid')
    let dataReply, status = 200, code = 200
    if (url.pathname === '/api/admin/proxies') {
      assert.equal(meta.params.method, 'GET'); assert.equal(url.searchParams.get('pageSize'), '200')
      dataReply = pageOf(proxies, Number(url.searchParams.get('page')), proxyPageSize)
      if (invalidProxyPage) dataReply.page.totalPages = 101
    }
    else if (url.pathname === '/api/admin/proxies/accounts') {
      assert.equal(meta.params.method, 'GET'); assert.equal(url.searchParams.get('pageSize'), '200')
      const members = accounts.filter(a => (accountProxies.get(a.id) ?? 'proxy_default') === url.searchParams.get('proxyId') && (a.email.includes(url.searchParams.get('search') || '') || a.name.includes(url.searchParams.get('search') || '')))
      dataReply = pageOf(members.map(({ id, provider, authenticationKind, name, email }) =>
        ({ id, provider, authenticationKind, name, email })), Number(url.searchParams.get('page')), memberPageSize)
    }
    else if (url.pathname === '/api/admin/account-groups/options') dataReply = pageOf(groups, Number(url.searchParams.get('page')), 200)
    else if (url.pathname === '/api/admin/accounts') {
      assert.equal(meta.params.method, 'GET')
      dataReply = pageOf(accounts, Number(url.searchParams.get('page')), Number(url.searchParams.get('pageSize')))
    }
    else if (url.pathname === '/api/admin/accounts/detail') { assert.equal(meta.params.method, 'GET'); dataReply = { account: accounts.find(a => a.id === url.searchParams.get('accountId')), credentialConfiguration: { transport: importTransports.get(url.searchParams.get('accountId')) || 'http' } } }
    else if (url.pathname === '/api/admin/accounts/export') assert.fail('Platform proxies must never export accounts')
    else if (url.pathname === '/api/admin/accounts/oauth/start') {
      assert.equal(meta.params.method, 'POST'); starts.push(structuredClone(data)); status = 201
      if ('accountId' in data) { assert.deepEqual(Object.keys(data).sort(), ['accountId', 'name', 'provider']); dataReply = { flowId: `flow_${data.accountId}`, authorizationUrl: nativeAuthorization } }
      else { assert.deepEqual(Object.keys(data).sort(), ['name', 'outboundProxyId', 'provider']); const flowId = `import_flow_${importFlows.size}`; importFlows.set(flowId, data); dataReply = { flowId, authorizationUrl: nativeAuthorization } }
    }
    else if (url.pathname === '/api/admin/accounts/batch-update' && data.quotaSettings) {
      const a = accounts.find(a => a.id === data.accountIds[0])
      assert.equal(a.enabled, false)
      a.quotaSettings = data.quotaSettings
      a.autoUseQuotaCredits = data.autoUseQuotaCredits
      dataReply = {}
    }
    else if (url.pathname === '/api/admin/accounts/batch-update') {
      assert.equal(meta.params.method, 'POST'); assert.deepEqual(Object.keys(data).sort(), ['accountIds', 'enabled']); assert.equal(data.accountIds.length, 1); assert.equal(typeof data.enabled, 'boolean')
      const a = accounts.find(a => a.id === data.accountIds[0]); assert.equal(a.capacity.usedSlots, 0)
      dataReply = {}
      if (data.enabled) {
        assert.equal(a.enabled, false)
        assert.ok(revisions.get(a.id) > 1)
        assert.ok(completes.some(c => c.flowId === `flow_${a.id}`) || saves.includes(a.id))
        enables.push(a.id)
        if (a.id === 'activate_rejected') { status = 502; code = 50201 }
        else if (a.id !== 'activate_not_written') a.enabled = true
      } else {
        disables.push(a.id)
        if (a.id === 'fb_disable_failure') { status = 502; code = 50201 }
        else { a.enabled = false; if (a.id === 'fb_disable_race') revisions.set(a.id, revisions.get(a.id) + 1); if (a.id === 'fb_inflight_race') a.capacity.usedSlots = 1 }
      }
    }
    else if (url.pathname === '/api/admin/accounts/update') {
      importUpdates.push(structuredClone(data)); const a = accounts.find(a => a.id === data.accountId); assert.ok(a)
      if (importUpdateFailure) { status = 502; code = 50201; dataReply = null }
      else {
        for (const k of ['notes', 'enabled', 'concurrencyLimit', 'weight', 'modelAccess', 'name', 'platformIcon']) {
          if (k in data) a[k] = structuredClone(data[k])
        }
        a.groups = groups.filter(g => data.groupIds.includes(g.id))
        if (data.connection) importTransports.set(a.id, data.connection.transport)
        dataReply = {}
      }
    }
    else if (url.pathname === '/api/admin/accounts/oauth/complete' && importFlows.has(data.flowId)) {
      assert.equal(data.provider, 'openai'); assert.equal(data.settings.enabled, false); completes.push(structuredClone(data))
      if (importCompleteFailure) { status = 502; code = 50201; dataReply = null }
      else if (['email_platform_source_merge@bb.com', 'email_platform_source_auto@bb.com'].includes(importFlows.get(data.flowId).name)) {
        // CPR upserts on (provider, upstream user, upstream workspace) before the plugin reads the result.
        const a = accounts.find(a => a.id === importFlows.get(data.flowId).name.replace('@bb.com', ''))
        assert.equal(data.settings.notes, null)
        assert.deepEqual(data.settings.groupIds, a.groups.map(g => g.id))
        for (const field of ['platformIcon', 'weight', 'concurrencyLimit', 'modelAccess']) {
          assert.deepEqual(data.settings[field], a[field])
        }
        a.name = data.settings.name
        a.email = importFlows.get(data.flowId).name
        a.enabled = data.settings.enabled
        revisions.set(a.id, revisions.get(a.id) + 1)
        dataReply = { accountId: a.id }
        status = 201
      } else {
        const flow = importFlows.get(data.flowId), id = `acct_import_${importFlows.size}`, a = make(id)
        if (flow.name.startsWith('email_platform_source')) {
          a.userId = 'new-user'
          a.accountId = 'new-workspace'
          a.quotaSettings = {}
          a.autoUseQuotaCredits = false
          assert.equal(data.settings.notes, null)
        }
        a.email = flow.name; a.name = flow.name; a.enabled = false; a.status = 'normal'; a.planType = 'free'
        a.notes = data.settings.notes; a.weight = data.settings.weight; a.concurrencyLimit = data.settings.concurrencyLimit; a.modelAccess = structuredClone(data.settings.modelAccess); a.groups = groups.filter(g => data.settings.groupIds.includes(g.id))
        a.outboundProxyEndpoint = flow.outboundProxyId ? 'http://127.0.0.1:21001' : null
        accounts.push(a); revisions.set(id, 1); accountProxies.set(id, flow.outboundProxyId); dataReply = { accountId: id }; status = 201
      }
    }
    else if (url.pathname === '/api/admin/plugins/personal.modeltrace-health/management/api/jobs') {
      assert.equal(meta.params.method, 'GET'); dataReply = { jobs: [] }
    }
    else if (url.pathname === '/api/admin/plugins/personal.modeltrace-health/management/api/submit') {
      assert.equal(meta.params.method, 'POST'); assert.equal(data.allowDisabled, true)
      dataReply = { submitted: [`recheck-${data.accountIds[0]}`] }
    }
    else if (url.pathname === '/api/admin/plugins/personal.modeltrace-health/management/api/dispatch') {
      assert.equal(meta.params.method, 'POST'); dataReply = { ok: true }
    }
    else if (url.pathname === '/api/admin/plugins/personal.quota-manager/management/api/ops/accounts') {
      assert.equal(meta.params.method, 'GET')
      dataReply = {
        at: 1798800000000,
        total: 1,
        items: [{
          id: 'good',
          expires: 1799900000000,
          subscription: {
            expiresAt: 1799900000000,
            graceEndsAt: 1800000000000,
            isDelinquent: true,
            willRenew: false,
            observedAt: 1798799000000,
            upstream: { secret: 'must-not-leak' },
          },
        }],
      }
    }
    else if (url.pathname === '/api/admin/accounts/oauth/complete') {
      assert.equal(meta.params.method, 'POST'); assert.deepEqual(Object.keys(data).sort(), ['callbackUrl', 'flowId', 'provider']); completes.push(structuredClone(data)); const a = accounts.find(a => `flow_${a.id}` === data.flowId)
      assert.ok(a); a.status = 'normal'; a.accessTokenExpiresAt = '2026-10-24T00:00:00Z'; dataReply = { accountId: a.id }; status = 201
      if (failComplete || a.id === 'activate_failed') { status = 502; code = 50201; dataReply = null }
      else if ((a.id.startsWith('activate_') && a.id !== 'activate_no_revision') || a.id.startsWith('logout_')) revisions.set(a.id, revisions.get(a.id) + 1)
      if (a.id === 'activate_busy') a.capacity.usedSlots = 1
    } else throw new Error(`Unexpected route ${url.pathname}`)
    const handle = randomUUID(); handles.set(handle, Buffer.from(JSON.stringify({ code, message: code === 200 ? 'ok' : 'secret-code fixture-password', data: dataReply })))
    return result(meta.id, { status, version: 'HTTP/1.1', headers: [], body: { kind: 'handle', handle }, response: null, session: false })
  }
  if (meta.method === 'host.http.body_read') {
    const { handle, maximum_bytes } = meta.params
    const value = handles.get(handle)
    if (!value) return result(meta.id, { eof: true, trailers: null })
    if (value.length > maximum_bytes) handles.set(handle, value.subarray(maximum_bytes))
    else handles.delete(handle)
    return result(meta.id, { eof: false, trailers: null }, value.subarray(0, maximum_bytes))
  }
  if (meta.method === 'host.http.body_close') { handles.delete(meta.params.handle); return result(meta.id) }
  throw new Error(`Unexpected callback ${meta.method}`)
}
function parse() {
  while (buffer.length >= 12) {
    const m = buffer.readUInt32BE(), p = Number(buffer.readBigUInt64BE(4)), total = 12 + m + p
    if (buffer.length < total) break
    const meta = JSON.parse(buffer.subarray(12, 12 + m).toString())
    const contextBytes = meta.context_bytes ?? 0, dataBytes = meta.data_bytes ?? 0
    assert.ok(contextBytes + dataBytes <= p)
    assert.ok(!('params' in meta) && !('result' in meta), 'RPC v9 business JSON must be outside control metadata')
    const dataStart = 12 + m + contextBytes
    if (['callback', 'result', 'error'].includes(meta.type)) {
      assert.ok(dataBytes > 0, 'RPC v9 callbacks/results/errors require a business JSON segment')
      meta[meta.type === 'callback' ? 'params' : meta.type] = JSON.parse(buffer.subarray(dataStart, dataStart + dataBytes).toString())
    }
    const payload = buffer.subarray(dataStart + dataBytes, total); buffer = buffer.subarray(total)
    if (scheduler.handle(meta)) continue
    if (meta.type === 'ready') { assert.equal(meta.protocol_version, 9); assert.deepEqual(meta.call_budgets, {}); ready.resolve() }
    else if (meta.type === 'callback') callback(meta, payload).catch(e => { ready.reject(e); for (const w of pending.values()) w.reject(e) })
    else { const w = pending.get(meta.id); if (w) { pending.delete(meta.id); if (meta.type === 'result') w.resolve({ result: meta.result, payload }); else w.reject(new Error(JSON.stringify(meta.error))) } }
  }
}
async function start() {
  scheduler = createScheduler(send)
  ready = Promise.withResolvers(); pending = new Map(); buffer = Buffer.alloc(0); errors = ''
  child = spawn(binary, [], { env: { ...process.env, RS_REAUTH_TEST_PYTHON: python, RS_REAUTH_TEST_WORKER: worker }, stdio: ['pipe', 'pipe', 'pipe'] })
  child.stdout.on('data', data => { buffer = Buffer.concat([buffer, data]); parse() }); child.stderr.on('data', data => errors += data)
  child.on('error', e => ready.reject(e))
  child.on('exit', code => { if (code) { const e = new Error(`Plugin exit ${code}: ${errors}`); ready.reject(e); for (const w of pending.values()) w.reject(e) } })
  send({ type: 'hello', handshake: { protocol_version: 9, artifact_sha256: 'a'.repeat(64), plugin_id: 'personal.reauth-manager', instance_id: 'test_instance', generation: 1, incarnation: 'fixture', configuration: {}, contributes: { management: { id: 'personal.reauth-manager.management', version: 2, stages: ['management'] }, maintenance: { id: 'personal.reauth-manager.maintenance', version: 1, stages: ['maintenance'] } } } })
  await ready.promise
}
async function stop() { const exited = new Promise(resolve => child.once('exit', resolve)); send({ type: 'shutdown' }); child.stdin.end(); await exited; scheduler.verify(false) }
async function call(method, params = {}, payload = Buffer.alloc(0), stage = 'management', entry) {
  const id = sequence += 2, w = Promise.withResolvers(); pending.set(id, w)
  const request = entry ?? (stage === 'management' ? { method: params.method, uri: `/plugin/${params.path}`, http_version: 'HTTP/1.1', headers: [{ name: 'authorization', value: Buffer.from('fixture-private-context').toString('base64') }], peer_addr: '127.0.0.1:12345', client_ip: '127.0.0.1' } : undefined)
  send({ type: 'call', id, method, params, context: { call_id: id, instance_id: 'test_instance', generation: 1, incarnation: 'fixture', stage, timeout_ms: stage === 'registration' ? 5000 : 120000, resource_stream: false, resource_scope_id: `scope_${id}`, ...(request ? { request } : {}) } }, payload)
  return Promise.race([w.promise, new Promise((_, reject) => setTimeout(() => reject(new Error(`Timeout ${method}`)), 10000).unref())])
}
async function request(path, data) { const r = await call('management.handle', { method: data === undefined ? 'GET' : 'POST', path: `api/${path}`, query: '', content_type: data === undefined ? null : 'application/json', headers: [] }, data === undefined ? Buffer.alloc(0) : data); return { status: r.result.status, value: JSON.parse(r.payload.toString()) } }
const submit = (ids, requestId = randomUUID()) => request('submit', { accountIds: ids, requestId })
const tick = () => request('tick', {})
const job = id => records.get('queue').value.jobs.filter(j => j.accountId === id).at(-1)
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms))
async function finish(id) { for (let i = 0; i < 60; i++) { await tick(); if (!['queued', 'running'].includes(job(id).status)) return job(id); await sleep(60) } throw new Error('Job did not finish: ' + JSON.stringify(job(id))) }
let passed = 0
const check = name => { passed++; console.log(`PASS ${name}`) }
try {
  await start()
  check('RPC v9 handshake uses SDK default stage budgets')
  const reg = JSON.parse((await call('management.register', {}, Buffer.alloc(0), 'registration')).payload.toString()); assert.equal(reg.resources.length, 3); assert.equal(reg.routes.length, 37); assert.ok(reg.routes.some(r => r.method === 'GET' && r.path === 'api/logs')); assert.ok(reg.routes.some(r => r.method === 'POST' && r.path === 'api/log-detail')); assert.ok(reg.routes.some(r => r.method === 'POST' && r.path === 'api/logs-clear')); assert.ok(reg.routes.some(r => r.method === 'POST' && r.path === 'api/omnimail-check')); assert.ok(reg.routes.some(r => r.method === 'POST' && r.path === 'api/import-phone')); assert.ok(reg.routes.some(r => r.method === 'POST' && r.path === 'api/workspace-detect')); assert.ok(reg.routes.some(r => r.method === 'POST' && r.path === 'api/logout')); assert.ok(reg.routes.some(r => r.method === 'POST' && r.path === 'api/import-batch')); assert.ok(reg.routes.some(r => r.path === 'api/email-begin')); assert.ok(reg.routes.some(r => r.method === 'POST' && r.path === 'api/reauth-email-code')); assert.ok(!reg.resources.some(r => r.path.includes('runtime'))); check('Only UI resources are exposed, protocol runtime stays private')
  const largeContext = { method: 'GET', uri: '/plugin/api/jobs', http_version: 'HTTP/1.1', headers: [{ name: 'x-fixture', value: Buffer.alloc(70000, 'x').toString('base64') }], peer_addr: null, client_ip: null }
  const contextual = await call('management.handle', { method: 'GET', path: 'api/jobs', query: '', content_type: null, headers: [] }, Buffer.alloc(0), 'management', largeContext)
  assert.equal(contextual.result.status, 200); assert.ok(!contextual.payload.includes('fixture-private-context')); check('RPC v9 carries large request context separately from metadata and business JSON')
  scheduler.verify(); check('RPC v9 waits for execution grants and releases consumed callback results')
  await call('plugin.reconcile', {}, Buffer.alloc(0), 'maintenance'); check('Maintenance v1 runs without an entry request context with the RPC v9 120-second budget')
  assert.equal((await request('ops-focus',{id:'good'})).status,200)
  assert.equal((await request('ops-focus')).value.id,'good')
  assert.equal((await request('ops-summary')).value.version,1)
  assert.equal(starts.length,0)
  check('Operations focus is a selection hint only')
  const beforeProbe = records.get('queue')?.value.jobs.length ?? 0; assert.deepEqual((await request('runtime-check', {})).value, { ready: true }); assert.equal(starts.length, 0); assert.equal(completes.length, 0); assert.equal(records.get('queue')?.value.jobs.length ?? 0, beforeProbe); check('Runtime preflight never queues an account or starts native authorization')
  const listing = await request('accounts'); assert.equal(listing.status, 200); assert.equal(listing.value.accounts.length, 11); assert.ok(listing.value.accounts.some(a => a.id === 'free')); assert.ok(!listing.value.accounts.some(a => ['api_key', 'other_provider'].includes(a.id))); for (const a of listing.value.accounts) { assert.ok(!('notes' in a)); assert.ok(!('refreshToken' in a)); assert.ok(!JSON.stringify(a).includes('fixture-password')) } check('All OpenAI OAuth plans including Free are listed without leaking credentials')
  assert.equal(listing.value.accounts.find(a => a.id === 'bad_notes').notesValid, false); check('Notes must match original account email')
  assert.equal(listing.value.accounts.find(a => a.id === 'good').addedAt, '2026-10-01T00:00:00Z')
  assert.equal(listing.value.accounts.find(a => a.id === 'good').updatedAt, '2026-10-20T00:00:00Z')
  assert.deepEqual(listing.value.accounts.find(a => a.id === 'good').subscription, { expiresAt: 1799900000000, graceEndsAt: 1800000000000, isDelinquent: true, willRenew: false, observedAt: 1798799000000 })
  assert.ok(!JSON.stringify(listing.value).includes('must-not-leak'))
  assert.deepEqual(listing.value.accounts.find(a => a.id === 'good').groups, [{ id: 'g1', name: 'Team' }, { id: 'g2', name: 'Shared Group' }]); assert.deepEqual(listing.value.accounts.find(a => a.id === 'free').groups, []); check('RS group names and multiple memberships are returned without leaking unrelated fields')
  assert.equal((await submit(['good', 'good'])).status, 400); assert.equal((await submit(['../escape'])).status, 400); assert.equal((await submit([])).status, 400); check('Reject duplicate, malformed and empty selections')
  const requestId = randomUUID(); await submit(['good'], requestId); await submit(['good'], requestId); assert.equal(records.get('queue').value.jobs.length, 1); assert.equal(starts.length, 0); check('Submission is idempotent and GET/submission never starts a login')
  assert.equal((await submit(['good'])).status, 400); check('Concurrent submissions cannot duplicate an account')
  const before = structuredClone(accounts.find(a => a.id === 'good')); await tick(); assert.equal(starts.length, 1, job('good').message); assert.equal(completes.length, 0); const done = await finish('good'); assert.equal(done.status, 'success'); const after = accounts.find(a => a.id === 'good'); for (const k of ['enabled', 'groups', 'notes', 'weight', 'concurrencyLimit', 'outboundProxyEndpoint', 'name', 'accountId', 'quotaLimits']) assert.deepEqual(after[k], before[k]); check('Real SDK process completes native OAuth start/complete and verifies unchanged configuration')
  await submit(['disabled']); assert.equal((await finish('disabled')).status, 'success'); assert.equal(accounts.find(a => a.id === 'disabled').enabled, false); check('Disabled account remains disabled after reauthorization')
  const freeBefore = structuredClone(free); const freeStarts = starts.length, freeCompletes = completes.length; await submit(['free']); assert.equal((await finish('free')).status, 'success'); assert.equal(starts.length, freeStarts + 1); assert.equal(completes.length, freeCompletes + 1); for (const k of ['id', 'enabled', 'groups', 'notes', 'outboundProxyEndpoint', 'name', 'accountId', 'planType']) assert.deepEqual(free[k], freeBefore[k]); check('Free account completes original-account authorization while preserving proxy and configuration')
  for (const id of ['bad_notes', 'active', 'api_key', 'other_provider']) { const old = starts.length; await submit([id]); assert.equal((await finish(id)).status, 'failed'); assert.equal(starts.length, old) } check('Invalid notes, active requests and unsupported credentials stop before login')
  assert.match(job('active').message, /1 个在途请求/)
  const unknownCapacity = make('unknown_capacity'); unknownCapacity.capacity.usedSlots = null; accounts.push(unknownCapacity); revisions.set(unknownCapacity.id, 1)
  const beforeUnknownCapacity = starts.length; await submit([unknownCapacity.id]); assert.equal((await finish(unknownCapacity.id)).status, 'failed'); assert.match(job(unknownCapacity.id).message, /无法读取账号实时并发状态/); assert.equal(starts.length, beforeUnknownCapacity)
  assert.equal(job(unknownCapacity.id).logs.at(-1).message, job(unknownCapacity.id).message)
  check('Busy and unknown capacity have distinct diagnostics and neither starts authorization')
  const proxyAccount = id => { const a = make(id); accounts.push(a); revisions.set(id, 1); return a }
  const directEmpty = proxyAccount('direct_empty'); directEmpty.outboundProxyEndpoint = ''
  for (const a of [accounts.find(a => a.id === 'direct_null'), directEmpty]) {
    const before = structuredClone(a); await submit([a.id]); assert.equal((await finish(a.id)).status, 'success')
    for (const key of ['id', 'enabled', 'groups', 'notes', 'outboundProxyEndpoint', 'name', 'accountId', 'quotaLimits']) assert.deepEqual(a[key], before[key])
  }
  check('Null and empty proxy settings complete reauthorization through direct workers without exporting credentials or changing settings')
  for (const value of [undefined, false]) {
    const a = proxyAccount(`invalid_proxy_${String(value)}`); a.outboundProxyEndpoint = value
    const old = starts.length; await submit([a.id]); assert.equal((await finish(a.id)).status, 'failed'); assert.equal(starts.length, old)
  }
  check('Missing or malformed proxy state is not treated as permission to connect directly')
  const noAuth = proxyAccount('proxy_no_auth')
  proxies[0].hasAuthentication = false
  await submit([noAuth.id])
  assert.equal((await finish(noAuth.id)).status, 'success')
  proxies[0].hasAuthentication = true
  check('An unauthenticated proxy uses its bound endpoint without exporting sensitive accounts')
  const directChanged = proxyAccount('direct_changed'); directChanged.outboundProxyEndpoint = null
  await submit([directChanged.id]); await tick(); directChanged.outboundProxyEndpoint = proxies[0].endpoint
  const beforeDirectChange = completes.length; assert.equal((await finish(directChanged.id)).status, 'review'); assert.equal(completes.length, beforeDirectChange)
  check('Switching a direct account to a proxy during login prevents stale writeback')
  const offProxy = { ...proxies[0], id: 'proxy_disabled', enabled: false }; proxies.unshift(offProxy)
  const exact = proxyAccount('proxy_exact_binding'); await submit([exact.id]); assert.equal((await finish(exact.id)).status, 'success'); check('Same endpoint with different proxy credentials is resolved by exact account membership')
  assert.deepEqual(proxyCalls, ['proxy_default', 'proxy_default'])
  const off = proxyAccount('proxy_disabled_account'); accountProxies.set(off.id, offProxy.id)
  const beforeDisabled = starts.length; await submit([off.id]); assert.equal((await finish(off.id)).status, 'failed'); assert.match(job(off.id).message, /代理已禁用/); assert.equal(starts.length, beforeDisabled); check('Disabled managed proxy blocks login even while the account still exposes its endpoint')
  const unknown = proxyAccount('proxy_unknown_binding'); accountProxies.set(unknown.id, 'unknown_proxy')
  const beforeUnknown = starts.length; await submit([unknown.id]); assert.equal((await finish(unknown.id)).status, 'failed'); assert.equal(starts.length, beforeUnknown); check('Unknown proxy binding stops before native authorization')
  const changedProxy = proxyAccount('proxy_revision_change'); await submit([changedProxy.id]); await tick(); proxies.find(p => p.id === 'proxy_default').revision++
  const beforeProxyChange = completes.length; assert.equal((await finish(changedProxy.id)).status, 'review'); assert.equal(completes.length, beforeProxyChange); check('Proxy revision changes during login block stale credential writeback')
  const disabledDuringLogin = proxyAccount('proxy_disabled_during_login'); await submit([disabledDuringLogin.id]); await tick(); proxies.find(p => p.id === 'proxy_default').enabled = false
  const beforeProxyDisable = completes.length; assert.equal((await finish(disabledDuringLogin.id)).status, 'review'); assert.equal(completes.length, beforeProxyDisable); proxies.find(p => p.id === 'proxy_default').enabled = true; check('Proxy disabled during login blocks native completion without a direct fallback')
  const paged = proxyAccount('proxy_paged', 'shared-proxy'); paged.email = accounts[0].email; paged.notes = accounts[0].notes
  proxyPageSize = 1; memberPageSize = 1; await submit([paged.id]); assert.equal((await finish(paged.id)).status, 'success'); proxyPageSize = 200; memberPageSize = 200; check('Proxy catalog and exact account membership both traverse pagination')
  const invalidPage = proxyAccount('proxy_invalid_page'); invalidProxyPage = true; const beforeInvalidPage = starts.length; await submit([invalidPage.id]); assert.equal((await finish(invalidPage.id)).status, 'failed'); assert.equal(starts.length, beforeInvalidPage); invalidProxyPage = false; check('Unbounded or malformed proxy pagination fails before login')
  await submit(['failed']); assert.equal((await finish('failed')).status, 'failed'); assert.match(job('failed').message, /密码/); check('Password rejection returns a safe actionable error')
  await submit(['changed']); await tick(); accounts.find(a => a.id === 'changed').enabled = false; const count = completes.length; assert.equal((await finish('changed')).status, 'review'); assert.equal(completes.length, count); check('Configuration changes during login block credential writeback')
  const quotaChanged = proxyAccount('quota_limits_changed'); await submit([quotaChanged.id]); await tick(); quotaChanged.quotaLimits.weekly = 75
  const beforeQuotaChange = completes.length; assert.equal((await finish(quotaChanged.id)).status, 'review'); assert.equal(completes.length, beforeQuotaChange); check('Concurrent quota limit changes block OAuth writeback without overwriting the new policy')
  const quotaPolicyAccount = proxyAccount('quota_policy_changed')
  quotaPolicyAccount.quotaSettings = { weekly: { limitPercent: 90 } }
  quotaPolicyAccount.autoUseQuotaCredits = false
  await submit([quotaPolicyAccount.id]); await tick()
  quotaPolicyAccount.quotaSettings.weekly.limitPercent = 80
  const beforePolicyChange = completes.length
  assert.equal((await finish(quotaPolicyAccount.id)).status, 'review')
  assert.equal(completes.length, beforePolicyChange)
  check('CPR 3.70 quotaSettings changes prevent stale writes')
  await submit(['credential_changed']); await tick(); revisions.set('credential_changed', 2); const previous = completes.length; assert.equal((await finish('credential_changed')).status, 'review'); assert.equal(completes.length, previous); check('Concurrent credential rotation blocks stale OAuth writeback')
  await submit(['slow', 'good']); await tick(); const startsBefore = starts.length; const c = completes.length; await request('cancel', { requestId: null }); await tick(); assert.equal(job('slow').status, 'cancelled'); assert.equal(job('good').status, 'cancelled'); assert.equal(starts.length, startsBefore); assert.equal(completes.length, c); check('Cancel kills current helper and stops all later accounts without writeback')
  failComplete = true; await submit(['uncertain']); assert.equal((await finish('uncertain')).status, 'review'); const committed = completes.length; await tick(); await tick(); assert.equal(completes.length, committed); failComplete = false; check('Uncertain native commit is never automatically replayed')
  await submit(['slow', 'good']); await tick(); await stop(); await start(); await request('jobs'); assert.equal(job('slow').status, 'interrupted'); assert.equal(job('good').status, 'interrupted'); const prior = starts.length; await tick(); assert.equal(starts.length, prior); check('Restart interrupts all queued/running tasks without automatic credential submission')
  function fallbackAccount(id) { const a = make(id); a.userId = 'original-user'; accounts.push(a); revisions.set(id, 1); return a }
  for (const id of ['same_good', 'same_legacy', 'same_legacy_wrong_subject', 'same_wrong_user', 'same_wrong_workspace', 'same_wrong_subject', 'same_missing_subject']) {
    const a = fallbackAccount(id), original = structuredClone(a), beforeSave = saves.length, beforeDisable = disables.length, beforeComplete = completes.length
    const previous = credential(a)
    if (id.startsWith('same_legacy') || id === 'same_missing_subject') {
      delete previous.facts.material.principal
      if (id.startsWith('same_legacy')) {
        const subject = id === 'same_legacy' ? 'original-subject' : 'other-original-subject'
        previous.facts.material.id_token = `fixture.${Buffer.from(JSON.stringify({ sub: subject, exp: 1 })).toString('base64url')}.signature`
      }
    } else previous.facts.material.principal.poid = 'original-poid'
    credentials.set(id, previous)
    await submit([id]); await tick(); await finish(id)
    assert.equal(disables.length, beforeDisable); assert.equal(completes.length, beforeComplete)
    if (id === 'same_good' || id === 'same_legacy') {
      assert.equal(job(id).status, 'success', job(id).message); assert.equal(saves.length, beforeSave + 1); assert.equal(a.enabled, true); assert.equal(a.accountId, original.accountId)
      assert.deepEqual(credentials.get(id).facts.material.principal, { oauth_subject: 'original-subject', poid: id === 'same_good' ? 'original-poid' : null })
      for (const key of ['id', 'email', 'userId', 'name', 'groups', 'notes', 'outboundProxyEndpoint', 'weight', 'concurrencyLimit', 'modelAccess']) assert.deepEqual(a[key], original[key])
    } else { assert.equal(job(id).status, 'review'); assert.equal(saves.length, beforeSave); assert.deepEqual(a, original) }
  }
  check('Verified original-workspace tokens write without disabling; subject must match the principal or previously saved ID token')
  assert.match(job('same_missing_subject').message, /无法.*确认 OAuth 主体/)
  assert.match(job('same_wrong_subject').message, /OAuth 主体与原账号不一致/)
  {
    const a = fallbackAccount('same_schema_v1'), previous = credential(a)
    const material = previous.facts.material
    material.schema_version = 1
    material.oauth_client_id = material.client_id
    material.oauth_scope = material.scopes.join(' ')
    delete material.client_id
    delete material.scopes
    credentials.set(a.id, previous)
    await submit([a.id])
    assert.equal((await finish(a.id)).status, 'success')
    assert.equal(credentials.get(a.id).facts.material.schema_version, 1)
    assert.equal(credentials.get('same_good').facts.material.schema_version, 2)
  }
  check('CPR 3.66 and legacy OAuth credentials retain their original schema and registration fields')
  for (const [id, version] of [['fb_future_schema', 3], ['same_missing_schema', undefined], ['same_invalid_schema', '2']]) {
    const a = fallbackAccount(id), original = structuredClone(a), previous = credential(a)
    previous.facts.material.schema_version = version
    credentials.set(id, previous)
    const calls = [saves.length, disables.length, completes.length]
    await submit([id])
    const done = await finish(id)
    assert.equal(done.status, 'review')
    assert.match(done.message, /凭据格式版本.*未提交凭据/)
    assert.deepEqual([saves.length, disables.length, completes.length], calls)
    assert.deepEqual(a, original)
  }
  check('Unknown or malformed credential schemas stop before disabling or saving the account')
  const longEmail = `same_long_email@${'a'.repeat(61)}.${'b'.repeat(61)}.${'c'.repeat(61)}.example.com`
  for (const [id, initialName, email, expectedName] of [
    ['same_unnamed', '', 'same_unnamed@example.com', 'same_unnamed@example.com'],
    ['same_long_email', ' ', longEmail, 'OpenAI OAuth'],
  ]) {
    const a = fallbackAccount(id)
    a.name = initialName; a.email = email; a.notes = `${email}----fixture-password----GEZDGNBVGY3TQOJQ`
    const before = structuredClone(a), calls = [saves.length, disables.length, importUpdates.length]
    await submit([id]); const done = await finish(id)
    assert.equal(done.status, 'success', done.message)
    assert.deepEqual(a, { ...before, name: expectedName, planType: 'plus', status: 'normal' })
    assert.equal(credentials.get(id).facts.name, expectedName)
    assert.deepEqual([saves.length, disables.length, importUpdates.length], [calls[0] + 1, calls[1], calls[2]])
  }
  check('Blank names use the account email or a bounded fallback in the same credential save')
  for (const [id, status, message] of [
    ['same_quota', 'success', /新授权已写回/],
    ['same_disabled', 'success', /新授权已写回/],
    ['same_expired', 'review', /凭据状态.*未就绪/],
    ['same_review', 'review', /回执格式不符.*凭据版本未变化/],
    ['same_conflict', 'review', /凭据版本已变化（conflict）.*读回时凭据版本未变化/],
    ['same_lost_receipt', 'success', /新授权已写回/],
    ['same_other_tokens', 'review', /回执格式不符.*读回的凭据或身份不一致/],
  ]) {
    const a = fallbackAccount(id); if (id === 'same_disabled') a.enabled = false
    if (id === 'same_conflict' || id === 'same_lost_receipt') a.name = ''
    const attempts = saves.length
    await submit([id]); const done = await finish(id)
    assert.equal(done.status, status); assert.match(done.message, message)
    assert.deepEqual(done.workspaceChoices, [{ id: 'original-workspace' }, { id: 'alternate-workspace' }])
    if (id === 'same_conflict') { assert.equal(a.name, ''); assert.equal(revisions.get(id), 1) }
    if (id === 'same_lost_receipt') {
      assert.equal(a.name, a.email)
      assert.ok(done.logs.some(log => /宿主保存出错（fault）.*已读回核实/.test(log.message)))
    }
    await tick(); assert.equal(saves.length, attempts + 1)
  }
  check('Writeback reconciles failed receipts through credential readback, identifies conflicts without leaking fault text, and never replays a save')
  for (const [id, workspaceId, confirmation] of [
    ['same_manual', 'original-workspace', 'reauth_original_workspace'],
    ['force_manual', 'alternate-workspace', 'replace_workspace_and_disable'],
  ]) {
    const a = fallbackAccount(id), s = saves.length, d = disables.length, c = completes.length
    const detection = { accountIds: [id], requestId: randomUUID() }
    assert.equal((await request('workspace-detect', detection)).status, 200)
    assert.equal((await request('workspace-detect', detection)).status, 200)
    const source = await finish(id)
    assert.equal(source.step, 'workspace_detected')
    assert.deepEqual(source.workspaceChoices, [{ id: 'original-workspace', name: 'Current Team' }, { id: 'alternate-workspace', name: 'Other Team' }])
    assert.deepEqual([saves.length, disables.length, completes.length], [s, d, c])
    const payload = { sourceRequestId: source.requestId, workspaceId, requestId: randomUUID(), confirmation }
    const mismatch = id === 'same_manual' ? 'alternate-workspace' : 'original-workspace'
    assert.equal((await request('force-submit', { ...payload, workspaceId: mismatch })).status, 400)
    assert.equal((await request('force-submit', payload)).status, 200)
    assert.equal((await finish(id)).status, 'success')
    assert.equal(a.accountId, workspaceId); assert.equal(a.enabled, id === 'same_manual')
    assert.deepEqual([saves.length, disables.length, completes.length], [s + 1, d + (a.enabled ? 0 : 1), c])
  }
  check('Detection never writes credentials and explicit choices apply the correct scheduling behavior')
  for (const id of ['fb_good', 'fb_disabled', 'fb_already_free']) {
    const a = fallbackAccount(id)
    if (id === 'fb_disabled') a.enabled = false
    if (id === 'fb_already_free') a.planType = 'free'
    const before = structuredClone(a), oldCompletes = completes.length, d = disables.length
    await submit([id]); const done = await finish(id)
    assert.equal(done.status, 'success'); assert.equal(done.step, 'free'); assert.match(done.message, /原工作区已失效.*已切回 Free.*已停止调度/)
    assert.equal(a.enabled, false); assert.equal(a.planType, 'free'); assert.equal(a.accountId, 'personal-workspace'); assert.equal(a.status, 'normal')
    for (const k of ['id', 'email', 'userId', 'name', 'groups', 'notes', 'outboundProxyEndpoint', 'weight', 'concurrencyLimit', 'modelAccess']) assert.deepEqual(a[k], before[k])
    assert.equal(completes.length, oldCompletes); assert.equal(disables.length, d + (before.enabled ? 1 : 0)); assert.equal(saves.at(-1), id)
    check(`${id}: verified Free recovery replaces original ID via SDK CAS, preserves settings, and stops scheduling`)
  }
  for (const id of ['fb_user', 'fb_workspace', 'fb_plan', 'fb_email', 'fb_expired', 'fb_proof', 'fb_rt', 'fb_old_workspace', 'fb_missing_user']) {
    const a = fallbackAccount(id); if (id === 'fb_missing_user') a.userId = null
    const old = structuredClone(a), d = disables.length, s = saves.length
    await submit([id]); assert.equal((await finish(id)).status, 'review'); assert.equal(disables.length, d); assert.equal(saves.length, s); assert.deepEqual(a, old)
  }
  check('Wrong user/email/workspace/plan, stale token, missing proof/RT/original identity never disable or write')
  for (const id of ['fb_changed', 'fb_revision', 'fb_active']) {
    const a = fallbackAccount(id), d = disables.length, s = saves.length
    await submit([id]); await tick()
    if (id === 'fb_changed') a.weight = 4
    if (id === 'fb_revision') revisions.set(id, 2)
    if (id === 'fb_active') a.capacity.usedSlots = 1
    assert.equal((await finish(id)).status, 'review'); assert.equal(disables.length, d); assert.equal(saves.length, s)
  }
  check('Concurrent settings/credential changes and in-flight work stop before Free recovery mutations')
  for (const id of ['fb_disable_failure', 'fb_disable_race', 'fb_inflight_race', 'fb_save_failure', 'fb_uncertain', 'fb_postcheck']) {
    const a = fallbackAccount(id), s = saves.length
    await submit([id]); const done = await finish(id)
    assert.equal(done.status, id === 'fb_uncertain' ? 'success' : 'review')
    if (!['fb_disable_failure', 'fb_postcheck'].includes(id)) assert.equal(a.enabled, false)
    if (['fb_disable_failure', 'fb_disable_race', 'fb_inflight_race'].includes(id)) assert.equal(saves.length, s)
    const count = saves.length, d = disables.length; await tick(); await tick(); assert.equal(saves.length, count); assert.equal(disables.length, d)
    check(`${id}: partial results are reconciled without replaying any mutation`)
  }
  for (const id of ['force_good', 'force_wrong_user', 'force_wrong_workspace', 'force_changed', 'force_disabled', 'force_no_confirmation']) {
    const a = fallbackAccount(id); if (id === 'force_disabled') a.enabled = false
    const original = structuredClone(a), saved = saves.length, disabled = disables.length
    await submit([id]); assert.equal((await finish(id)).step, 'workspace')
    assert.equal(saves.length, saved); assert.equal(disables.length, disabled)
    const source = structuredClone(job(id))
    assert.deepEqual(source.workspaceChoices, [{ id: 'alternate-workspace' }, { id: 'second-workspace' }])
    const payload = { sourceRequestId: source.requestId, workspaceId: 'alternate-workspace', requestId: randomUUID(), confirmation: 'replace_workspace_and_disable' }
    assert.equal((await request('force-submit', { ...payload, confirmation: '' })).status, 400)
    assert.equal((await request('force-submit', { ...payload, workspaceId: 'unknown-workspace' })).status, 400)
    assert.equal((await request('force-submit', payload)).status, 200)
    assert.equal((await request('force-submit', payload)).status, 200)
    assert.equal((await request('force-submit', { ...payload, requestId: randomUUID() })).status, 400)
    await tick()
    if (id === 'force_changed') a.weight = 5
    const done = await finish(id)
    if (['force_good', 'force_disabled'].includes(id)) {
      assert.equal(done.status, 'success'); assert.match(done.message, /管理员已确认.*已停止调度/)
      assert.equal(a.accountId, 'alternate-workspace'); assert.equal(a.planType, 'plus'); assert.equal(a.enabled, false)
      for (const key of ['id', 'email', 'userId', 'name', 'groups', 'notes', 'outboundProxyEndpoint', 'weight', 'concurrencyLimit', 'modelAccess']) assert.deepEqual(a[key], original[key])
      const count = saves.length; await tick(); assert.equal(saves.length, count)
    } else { assert.equal(done.status, 'review'); assert.equal(saves.length, saved); assert.equal(disables.length, disabled) }
    check(`${id}: explicit workspace selection and confirmation, identity/CAS guards and scheduling policy`)
  }
  {
    const id = 'free_fallback_no_candidates'; const a = fallbackAccount(id); const saved = saves.length; const disabled = disables.length
    await submit([id]); assert.equal((await finish(id)).status, 'failed'); assert.equal(job(id).step, 'workspace'); assert.deepEqual(job(id).workspaceChoices, [])
    const sourceRequestId = job(id).requestId
    assert.equal((await request('free-fallback', { sourceRequestId, requestId: randomUUID(), confirmation: '' })).status, 400)
    const fallbackRequestId = randomUUID(); const freeResult = await request('free-fallback', { sourceRequestId, requestId: fallbackRequestId, confirmation: 'fallback_free_and_disable' }); if (freeResult.status !== 200) console.log(JSON.stringify(freeResult)); assert.equal(freeResult.status, 200)
    assert.equal((await request('free-fallback', { sourceRequestId, requestId: fallbackRequestId, confirmation: 'fallback_free_and_disable' })).status, 200)
    await tick(); const done = await finish(id); assert.equal(done.status, 'success'); assert.equal(done.step, 'free'); assert.match(done.message, /退回同一用户的 Free/)
    assert.equal(a.planType, 'free'); assert.equal(a.enabled, false); assert.equal(saves.at(-1), id); assert.equal(disables.length, disabled + 1); assert.ok(saves.length > saved)
    check('No-candidate failure requires explicit Free fallback confirmation and writes the verified Free token')
  }
  for (const [id, expected] of [['diagnostic_session', /再次要求登录或 2FA.*不重复提交/], ['diagnostic_issue', /创建 2FA 验证挑战.*HTTP 403/], ['diagnostic_limit', /限制登录频率.*HTTP 429/], ['diagnostic_transport', /密码验证.*请求超时/], ['diagnostic_unsafe', /未取得可公开的具体错误/]]) {
    const a = make(id); accounts.push(a); revisions.set(id, 1)
    const before = structuredClone(a), saved = saves.length, completed = completes.length
    await submit([id]); const done = await finish(id)
    assert.equal(done.status, 'failed'); assert.match(done.message, expected)
    assert.ok(done.logs.length > 1 && done.logs.length <= 100)
    assert.ok(done.logs.some(entry => entry.message.includes('HTTP 200') && entry.message.includes('授权确认')))
    assert.ok(done.logs.every(entry => Number.isSafeInteger(entry.at) && typeof entry.message === 'string'))
    for (const secret of ['fixture-password', 'fallback-private-rt', 'private-host']) assert.ok(!done.message.includes(secret))
    for (const secret of ['fixture-password', 'fallback-private-rt', 'private-host']) assert.ok(!JSON.stringify(done.logs).includes(secret))
    assert.equal(saves.length, saved); assert.equal(completes.length, completed); assert.deepEqual(a, before)
    check(`${id}: specific diagnostics survive SDK transport without credential leakage or account changes`)
  }
  await submit(['slow', 'good']); await tick()
  assert.equal(job('slow').status, 'running'); assert.equal(job('good').status, 'queued')
  const startedBeforeClose = starts.length, completedBeforeClose = completes.length
  assert.equal((await request('config', { enabled: 'false' })).status, 400)
  assert.equal((await request('config', { enabled: false, extra: true })).status, 400)
  assert.equal((await request('config', { enabled: false })).value.enabled, false)
  assert.equal(job('slow').status, 'cancelled'); assert.equal(job('good').status, 'cancelled')
  assert.equal((await request('jobs')).value.enabled, false)
  for (const [route, body] of [['submit', { accountIds: ['good'], requestId: randomUUID() }], ['force-submit', {}], ['free-fallback', {}]]) {
    const response = await request(route, body); assert.equal(response.status, 400); assert.match(response.value.error.message, /插件已关闭/)
  }
  await tick(); await call('plugin.reconcile', {}, Buffer.alloc(0), 'maintenance')
  assert.equal(starts.length, startedBeforeClose); assert.equal(completes.length, completedBeforeClose)
  check('Closing cancels running and queued jobs, blocks all submission modes and maintenance writeback')
  await stop(); await start(); assert.equal((await request('jobs')).value.enabled, false)
  await tick(); assert.equal(starts.length, startedBeforeClose)
  assert.equal((await request('config', { enabled: true })).value.enabled, true)
  await tick(); assert.equal(starts.length, startedBeforeClose)
  await submit(['good']); assert.equal((await finish('good')).status, 'success')
  check('Switch survives plugin restart and reopening only allows explicitly submitted new jobs')

  const reauthEmail = make('reauth_email')
  accounts.push(reauthEmail); revisions.set(reauthEmail.id, 1)
  async function waitForReauthEmail() {
    await submit([reauthEmail.id]); await tick()
    for (let i = 0; i < 60; i++) {
      await tick()
      if (job(reauthEmail.id).step === 'reauth_email_code') return job(reauthEmail.id).requestId
      await sleep(25)
    }
    throw new Error('Reauthorization did not wait for an email code')
  }
  const beforeEmailComplete = completes.length, beforeEmailStart = starts.length
  let emailRequestId = await waitForReauthEmail()
  assert.equal(completes.length, beforeEmailComplete)
  assert.equal((await request('reauth-email-code', { requestId: emailRequestId, code: 'no' })).status, 400)
  assert.equal((await request('reauth-email-code', { requestId: 'stale', code: '654321' })).status, 400)
  assert.deepEqual((await request('reauth-email-code', { requestId: emailRequestId, code: '654321' })).value, { ok: true })
  assert.equal((await request('reauth-email-code', { requestId: emailRequestId, code: '654321' })).status, 400)
  const emailResult = await finish(reauthEmail.id)
  assert.equal(emailResult.status, 'success')
  assert.equal(completes.length, beforeEmailComplete + 1); assert.equal(starts.length, beforeEmailStart + 1)
  assert.ok(!JSON.stringify(emailResult).includes('654321'))
  emailRequestId = await waitForReauthEmail()
  assert.equal((await request('cancel', { requestId: emailRequestId })).status, 200)
  assert.equal((await request('reauth-email-code', { requestId: emailRequestId, code: '654321' })).status, 400)
  assert.equal(job(reauthEmail.id).status, 'cancelled'); assert.equal(completes.length, beforeEmailComplete + 1)
  accounts.splice(accounts.indexOf(reauthEmail), 1); revisions.delete(reauthEmail.id)
  check('Reauthorization waits for its own email code, submits it once, and rejects codes after cancellation')

  const importPayload = (label, overrides = {}) => ({ requestId: randomUUID(), email: `${label}@example.com`, name: `${label}@example.com`, password: 'fixture-password', totpSecret: 'GEZDGNBVGY3TQOJQ', workspaceId: '', transport: 'prefer_websocket', outboundProxyId: 'proxy_default', loginProxyUrl: '', saveLoginNotes: false, settings: { notes: 'Imported account', enabled: true, concurrencyLimit: 12, weight: 42, modelAccess: { mode: 'allowlist', models: ['gpt-5', 'gpt-5-mini'] }, groupIds: ['g1', 'g2'] }, ...overrides })
  async function finishImport(requestId, suffix = ':import') {
    for (let i = 0; i < 100; i++) { await tick(); const j = records.get('queue').value.jobs.find(j => j.requestId === `${requestId}${suffix}`); if (!['queued', 'running'].includes(j.status)) return j; await new Promise(r => setTimeout(r, 20)) }
    throw new Error('Import did not finish')
  }
  for (const id of ['unbound', 'broken']) proxies.push({ ...proxies.find(p => p.id === 'proxy_default'), id, accountCount: 0 })
  const unbound = importPayload('managed-unbound', { outboundProxyId: 'unbound' })
  assert.equal((await request('import', unbound)).status, 200)
  assert.equal((await finishImport(unbound.requestId)).status, 'success')
  assert.deepEqual(proxyCalls.slice(-2), ['unbound', 'unbound'])
  const stale = importPayload('managed-stale', { outboundProxyId: 'unbound' })
  const beforeStale = proxyCalls.length
  assert.equal((await request('import', stale)).status, 200)
  proxies.find(p => p.id === 'unbound').revision++
  const staleJob = await finishImport(stale.requestId)
  assert.equal(staleJob.status, 'failed')
  assert.match(staleJob.message, /CPR 代理/)
  assert.equal(proxyCalls.length, beforeStale)
  check('A changed proxy revision stops the worker before the next HTTP call')
  const beforeBroken = completes.length
  const broken = importPayload('managed-broken', { outboundProxyId: 'broken' })
  assert.equal((await request('import', broken)).status, 200)
  const stopped = await finishImport(broken.requestId)
  assert.equal(stopped.status, 'failed'); assert.match(stopped.message, /CPR 代理/)
  assert.equal(proxyCalls.filter(id => id === 'broken').length, 1)
  assert.equal(completes.length, beforeBroken)
  const manual = importPayload('manual-import', { loginProxyUrl: 'http://fixture:pass@127.0.0.1:21001' })
  const beforeManual = proxyCalls.length
  assert.equal((await request('import', manual)).status, 200)
  assert.equal((await finishImport(manual.requestId)).status, 'success')
  assert.equal(proxyCalls.length, beforeManual)
  check('Unbound CPR proxy handles redirect cookies and response streams, transport failure stops, manual override stays local')
  const phoneImport = importPayload('diagnostic_phone'), beforePhoneImport = completes.length
  assert.equal((await request('import', phoneImport)).status, 200)
  const phoneJob = await finishImport(phoneImport.requestId)
  assert.equal(phoneJob.status, 'failed'); assert.match(phoneJob.message, /手机验证.*不支持短信验证/)
  assert.ok(!phoneJob.message.includes('2FA 验证流程未完成'))
  assert.equal(phoneJob.logs.filter(entry => entry.message.includes('仅一次')).length, 1)
  assert.ok(phoneJob.logs.some(entry => entry.message.includes('2FA 验证已通过')))
  assert.ok(!JSON.stringify(phoneJob).includes('fixture-password')); assert.equal(completes.length, beforePhoneImport)
  assert.ok(!accounts.some(a => a.email === phoneImport.email))
  check('Import reports a persistent phone requirement after a single session continuation, without creating an account or leaking credentials')
  const optionReply = await request('options'); assert.equal(optionReply.status, 200); assert.deepEqual(optionReply.value.groups, groups); assert.ok(!JSON.stringify(optionReply.value).includes('fixture:pass'))
  const payload = importPayload('import-success'), startsBeforeImport = starts.length
  assert.equal((await request('import', payload)).status, 200)
  assert.equal((await request('import', payload)).status, 200); assert.equal(starts.length, startsBeforeImport + 1)
  assert.equal((await request('import', importPayload('import-concurrent'))).status, 400)
  const imported = await finishImport(payload.requestId); assert.equal(imported.status, 'success')
  const created = accounts.find(a => a.id === imported.accountId)
  assert.equal(created.email, payload.email); assert.equal(created.enabled, true); assert.equal(importTransports.get(created.id), 'prefer_websocket')
  for (const k of ['notes', 'weight', 'concurrencyLimit', 'modelAccess']) assert.deepEqual(created[k], payload.settings[k])
  assert.deepEqual(created.groups, groups); assert.equal(importUpdates.at(-2).enabled, false); assert.equal(importUpdates.at(-1).enabled, true)
  assert.equal((await request('import', importPayload('import-success'))).status, 400)
  check('Import uses native OAuth, reuses authenticated proxy, verifies all official settings and deduplicates request/email')
  const direct = importPayload('import-direct', { outboundProxyId: '', settings: { ...payload.settings, enabled: false, notes: '', modelAccess: { mode: 'allowlist', models: ['codex-auto-review'] } } })
  assert.equal((await request('import', direct)).status, 200); const directDone = await finishImport(direct.requestId); assert.equal(directDone.status, 'success'); assert.equal(accounts.find(a => a.id === directDone.accountId).enabled, false)
  check('Direct import and disabled scheduling preserve empty notes and a single allowed model')
  for (const invalid of [{ settings: { ...payload.settings, weight: 101 } }, { settings: { ...payload.settings, concurrencyLimit: 0 } }, { settings: { ...payload.settings, modelAccess: { mode: 'allowlist', models: [] } } }, { settings: { ...payload.settings, modelAccess: { mode: 'all', models: [] } } }, { settings: { ...payload.settings, modelAccess: { mode: 'denylist', models: ['gpt-5'] } } }, { outboundProxyId: 'unknown' }, { loginProxyUrl: 'http://wrong.example:21001' }]) {
    const old = starts.length; assert.equal((await request('import', importPayload('import-invalid', invalid))).status, 400); assert.equal(starts.length, old)
  }
  check('Invalid scheduling, models, missing proxy and mismatched login proxy stop before OAuth')
  importUpdateFailure = true
  const partial = importPayload('import-partial'); assert.equal((await request('import', partial)).status, 200)
  const partialDone = await finishImport(partial.requestId); assert.equal(partialDone.status, 'review'); assert.ok(partialDone.accountId); assert.equal(accounts.find(a => a.id === partialDone.accountId).enabled, false)
  const previousImportCompletes = completes.length; await tick(); await tick(); assert.equal(completes.length, previousImportCompletes); importUpdateFailure = false
  check('Partial import retains created account ID, leaves scheduling disabled and never replays completion')
  importCompleteFailure = true
  const uncertainImport = importPayload('import-uncertain'); assert.equal((await request('import', uncertainImport)).status, 200)
  assert.equal((await finishImport(uncertainImport.requestId)).status, 'review'); const cImport = completes.length; await tick(); assert.equal(completes.length, cImport); importCompleteFailure = false
  check('Uncertain OAuth creation remains review without automatic retries')
  const changedImport = importPayload('import-proxy-change'); assert.equal((await request('import', changedImport)).status, 200)
  const proxyForImport = proxies.find(p => p.id === 'proxy_default'); proxyForImport.revision++
  const beforeChangedImport = completes.length; assert.equal((await finishImport(changedImport.requestId)).status, 'review'); assert.equal(completes.length, beforeChangedImport)
  check('Changing selected proxy during import stops before account creation')
  const batch = (...labels) => ({ requestId: randomUUID(), accounts: labels.map(label => importPayload(label)) })
  async function waitForPhone(requestId, step) {
    for (let i = 0; i < 100; i++) {
      await tick()
      if (records.get('queue').value.jobs.find(j => j.requestId === requestId)?.step === step) return
      await sleep(20)
    }
    throw new Error('Missing SMS step ' + step)
  }
  const smsBatch = batch('sms-import-cancel', 'sms-import-success')
  assert.equal((await request('import-batch', smsBatch)).status, 200)
  const [firstId, secondId] = [0, 1].map(i => `${smsBatch.requestId}:import:${i}`)
  const sendPhone = (requestId, value = '+12025550123') => request('import-phone', { requestId, action: 'send', value })
  const verifyPhone = (requestId, value = '054321') => request('import-phone', { requestId, action: 'verify', value })
  await waitForPhone(firstId, 'import_phone')
  assert.equal((await sendPhone(secondId)).status, 400)
  assert.equal((await sendPhone(firstId, '+01234')).status, 400)
  assert.equal((await verifyPhone(firstId)).status, 400)
  assert.equal((await sendPhone(firstId)).status, 200)
  assert.equal((await sendPhone(firstId)).status, 400)
  await waitForPhone(firstId, 'import_sms_code')
  assert.equal((await request('cancel', { requestId: firstId })).status, 200)
  await waitForPhone(secondId, 'import_phone')
  assert.equal((await sendPhone(secondId)).status, 200)
  for (const [attempt, value] of [[1, '+12025550145'], [2, '+12025550146']]) {
    let current
    for (let i = 0; i < 100; i++) {
      await tick()
      current = (await request('jobs')).value.jobs.find(j => j.requestId === secondId)
      if (current.phoneAttempt === attempt) break
      await sleep(20)
    }
    assert.equal(current.step, 'import_phone')
    assert.equal(current.phoneAttempt, attempt)
    assert.match(current.smsError, /手机号格式无效.*HTTP 400/)
    assert.doesNotMatch(current.smsError, /Please use another number/)
    assert.equal((await request('import-phone', { requestId: secondId, action: 'send', value, attempt: attempt - 1 })).status, 400)
    assert.equal((await verifyPhone(secondId)).status, 400)
    assert.equal((await request('import-phone', { requestId: secondId, action: 'send', value, attempt })).status, 200)
  }
  await waitForPhone(secondId, 'import_sms_code')
  assert.equal((await request('jobs')).value.jobs.find(j => j.requestId === secondId).smsError, undefined)
  assert.equal((await verifyPhone(firstId)).status, 400)
  assert.equal((await verifyPhone(secondId, '1234ab')).status, 400)
  assert.equal((await request('reauth-email-code', { requestId: secondId, code: '054321' })).status, 400)
  assert.equal((await verifyPhone(secondId)).status, 200)
  assert.equal((await verifyPhone(secondId)).status, 400)
  assert.equal((await finishImport(smsBatch.requestId, ':import:1')).status, 'success')
  assert.ok(!accounts.some(a => a.email === smsBatch.accounts[0].email))
  check('Manual SMS input stays bound to one active import and step across cancellation and batch continuation')
  const limitedSms = importPayload('sms-import-limited')
  assert.equal((await request('import', limitedSms)).status, 200)
  const limitedId = limitedSms.requestId + ':import'
  await waitForPhone(limitedId, 'import_phone')
  assert.equal((await sendPhone(limitedId)).status, 200)
  assert.equal((await finishImport(limitedSms.requestId)).status, 'failed')
  const limitedMessage = (await request('jobs')).value.jobs.find(j => j.requestId === limitedId).message
  assert.match(limitedMessage, /限制登录频率.*HTTP 429/)
  assert.doesNotMatch(limitedMessage, /Too many SMS requests/)
  assert.equal((await sendPhone(limitedId)).status, 400)
  check('Repeated SMS rejections are transient and stale retries are refused, rate limiting ends the session')
  const badBatch = batch('batch-valid', 'batch-invalid'); badBatch.accounts[1].totpSecret = 'not-base32!'
  const beforeBadBatch = starts.length, beforeBadJobs = records.get('queue').value.jobs.length
  for (const value of [badBatch, { requestId: randomUUID(), accounts: [] }, batch('batch-duplicate', 'batch-duplicate'), batch('import-success'), { requestId: randomUUID(), accounts: Array.from({ length: 101 }, (_, i) => importPayload(`over-limit-${i}`)) }]) assert.equal((await request('import-batch', value)).status, 400)
  assert.equal(starts.length, beforeBadBatch); assert.equal(records.get('queue').value.jobs.length, beforeBadJobs)
  check('Batch format, count, duplicate emails and existing accounts are rejected atomically before queueing')
  const serial = batch('import-batch-first', 'failed-batch-second', 'import-batch-third'), beforeSerial = starts.length
  assert.equal((await request('import-batch', serial)).status, 200); assert.equal(starts.length, beforeSerial)
  assert.equal((await request('import-batch', serial)).status, 200)
  assert.equal((await request('import-batch', { ...serial, accounts: serial.accounts.slice(1) })).status, 400)
  assert.equal(records.get('queue').value.jobs.filter(j => j.requestId.startsWith(serial.requestId + ':')).length, 3)
  assert.equal((await request('import', importPayload('batch-concurrent'))).status, 400)
  await tick(); assert.equal(starts.length, beforeSerial + 1)
  assert.equal((await finishImport(serial.requestId, ':import:0')).status, 'success')
  assert.equal((await finishImport(serial.requestId, ':import:1')).status, 'failed')
  assert.equal((await finishImport(serial.requestId, ':import:2')).status, 'success')
  assert.deepEqual(starts.slice(beforeSerial).map(s => s.name), serial.accounts.map(a => a.email))
  for (let i = 0; i < 3; i++) assert.equal(records.get('queue').value.jobs.find(j => j.requestId === `${serial.requestId}:import:${i}`).label, serial.accounts[i].email)
  check('Batch imports are idempotent, serial, labelled per account and continue after a single login failure without persisting credentials')
  const cancelBatch = batch('slow-batch-cancel', 'import-batch-cancel-next'), beforeCancelBatch = starts.length
  await request('import-batch', cancelBatch); await tick(); assert.equal(starts.length, beforeCancelBatch + 1)
  await request('cancel', { requestId: null }); await tick(); assert.equal(starts.length, beforeCancelBatch + 1)
  for (let i = 0; i < 2; i++) assert.equal(records.get('queue').value.jobs.find(j => j.requestId === `${cancelBatch.requestId}:import:${i}`).status, 'cancelled')
  check('Cancelling a batch stops its worker and drops all queued login material without starting subsequent accounts')
  const closeBatch = batch('import-batch-close-a', 'import-batch-close-b'), beforeCloseBatch = starts.length
  await request('import-batch', closeBatch); await request('config', { enabled: false }); await request('config', { enabled: true }); await tick(); assert.equal(starts.length, beforeCloseBatch)
  check('Closing and reopening the plugin does not replay queued batch credentials')
  const restartBatch = batch('slow-batch-restart', 'import-batch-restart-next'), beforeRestartBatch = starts.length
  await request('import-batch', restartBatch); await tick(); await stop(); await start(); await request('jobs'); await tick()
  assert.equal(starts.length, beforeRestartBatch + 1)
  for (let i = 0; i < 2; i++) assert.equal(records.get('queue').value.jobs.find(j => j.requestId === `${restartBatch.requestId}:import:${i}`).status, 'interrupted')
  check('Plugin restart interrupts running and queued batch jobs without replaying lost secrets')
  const staleBatch = batch('import-batch-stale'), beforeStaleBatch = starts.length
  await request('import-batch', staleBatch)
  const preexisting = make('batch-external-created'); preexisting.email = staleBatch.accounts[0].email; accounts.push(preexisting); revisions.set(preexisting.id, 1)
  assert.equal((await finishImport(staleBatch.requestId, ':import:0')).status, 'failed'); assert.equal(starts.length, beforeStaleBatch)
  check('Queued batch accounts are rechecked for duplicates immediately before starting OAuth')
  const reviewBatch = batch('import-batch-review', 'import-batch-after-review')
  await request('import-batch', reviewBatch); importUpdateFailure = true
  assert.equal((await finishImport(reviewBatch.requestId, ':import:0')).status, 'review'); importUpdateFailure = false
  assert.equal((await finishImport(reviewBatch.requestId, ':import:1')).status, 'success')
  const afterReview = starts.length; await tick(); assert.equal(starts.length, afterReview)
  check('A partial batch import requires review without automatic retry while later accounts continue safely')
  const fullBatch = batch(...Array.from({ length: 100 }, (_, i) => `batch-full-${i}`)), beforeFullBatch = starts.length
  assert.equal((await request('import-batch', fullBatch)).status, 200)
  assert.equal(records.get('queue').value.jobs.filter(j => j.requestId.startsWith(fullBatch.requestId + ':')).length, 100)
  assert.equal(starts.length, beforeFullBatch); await request('cancel', { requestId: null }); await tick(); assert.equal(starts.length, beforeFullBatch)
  check('A full 100-account batch fits state capacity and can be cancelled before any OAuth flow starts')
  const autoConfig = { enabled: true, intervalMinutes: 1, cooldownMinutes: 1440, retryCount: 0, allGroups: false, groupIds: ['g2'], includeUngrouped: false, statuses: ['error'], allPlans: false, plans: ['free'], enabledOnly: true }
  const autoAccount = make('automatic-selected'); autoAccount.groups = [groups[1]]; autoAccount.planType = ' Free '; accounts.push(autoAccount); revisions.set(autoAccount.id, 1)
  const skipped = make('automatic-wrong-plan'); skipped.groups = [groups[1]]; accounts.push(skipped); revisions.set(skipped.id, 1)
  assert.equal((await request('config', { enabled: true, automation: { ...autoConfig, statuses: [] } })).status, 400)
  assert.equal((await request('config', { enabled: true, automation: autoConfig })).status, 200)
  const startAuto = starts.length; await call('plugin.reconcile', {}, Buffer.alloc(0), 'maintenance')
  assert.equal(starts.length, startAuto + 1); assert.equal(starts.at(-1).accountId, autoAccount.id)
  assert.equal(job(autoAccount.id).automatic, true); assert.equal((await finish(autoAccount.id)).status, 'success')
  // Reset only the scan clock and status to exercise cooldown without wall-clock sleeps.
  autoAccount.status = 'error'; records.get('queue').value.last_scan_at = 0
  await tick(); assert.equal(starts.length, startAuto + 1)
  await stop(); await start(); assert.equal((await request('jobs')).value.automation.enabled, true)
  records.get('queue').value.last_scan_at = 0; await tick(); assert.equal(starts.length, startAuto + 1)
  delete records.get('queue').value.auto_attempts[autoAccount.id]; records.get('queue').value.last_scan_at = 0
  failComplete = true; await tick(); assert.equal((await finish(autoAccount.id)).status, 'review'); failComplete = false
  const blockedStarts = starts.length; records.get('queue').value.last_scan_at = 0; await tick(); assert.equal(starts.length, blockedStarts)
  check('Uncertain automatic completion blocks future scans even when the scan clock advances')
  await submit([autoAccount.id]); assert.equal((await finish(autoAccount.id)).status, 'success')
  autoAccount.status = 'error'; delete records.get('queue').value.auto_attempts[autoAccount.id]; records.get('queue').value.last_scan_at = 0
  const afterManual = starts.length; await tick(); assert.equal(starts.length, afterManual + 1); assert.equal((await finish(autoAccount.id)).status, 'success')
  check('Successful manual verification clears the automatic block despite an older review record')
  assert.equal((await request('config', { enabled: true, automation: { ...autoConfig, enabled: false } })).status, 200)
  check('Maintenance scans intersect group/status/plan, persist configuration/cooldown and avoid duplicate authorization after restart')
  // Isolate the revision race from other automation fixtures, including normal accounts.
  const raceConfig = { ...autoConfig, cooldownMinutes: 1, groupIds: ['race'], allPlans: true, statuses: ['error', 'normal'] }
  const queueState = () => records.get('queue').value
  const rescan = async () => { queueState().last_scan_at = 0; await tick() }
  const blocked = async id => (await request('jobs')).value.blockedAccountIds.includes(id)
  await request('config', { enabled: true, automation: raceConfig })
  for (const id of ['same_deferred', 'same_rotated', 'same_recovered', 'same_expiry_changed', 'same_no_deferral']) {
    const a = fallbackAccount(id)
    a.groups = [{ id: 'race', name: 'Race' }]
    revisions.set(id, 5)
    const old = credential(a)
    old.facts.next_refresh_at_ms = Date.now() - 10000
    credentials.set(id, old)
    const saved = saves.length, started = starts.length
    await rescan()
    assert.equal(starts.at(-1).accountId, id)
    revisions.set(id, 6)
    old.credential_revision = 6
    if (id !== 'same_no_deferral') old.facts.next_refresh_at_ms += 30000
    if (id === 'same_rotated') old.facts.material.refresh_token = 'rotated-private-rt'
    if (id === 'same_recovered') a.status = 'normal'
    if (id === 'same_expiry_changed') old.facts.access_token_expires_at_ms = Date.now()
    const done = await finish(id)
    assert.equal(starts.length, started + 1)
    if (id === 'same_deferred') {
      assert.equal(done.status, 'success', done.message)
      assert.equal(saves.length, saved + 1)
      assert.equal(revisions.get(id), 7)
      assert.ok(done.logs.some(entry => /刷新延期.*从 5 更新为 6/.test(entry.message)))
    } else {
      assert.equal(done.step, 'revision_conflict', done.message)
      assert.equal(saves.length, saved)
    }
    assert.doesNotMatch(JSON.stringify(queueState()), /old-secret-rt|rotated-private-rt/)
    accounts.splice(accounts.indexOf(a), 1)
  }
  check('Automatic original-workspace saves follow a deferred refresh only with unchanged credentials and an unresolved error')
  for (const id of ['same_auto_refresh', 'auto_refresh_again', 'auto_config_change', 'fb_auto_change', 'auto_host_recovered']) {
    const a = fallbackAccount(id)
    a.groups = [{ id: 'race', name: 'Race' }]
    const saved = saves.length, completed = completes.length, disabled = disables.length, started = starts.length
    await rescan()
    assert.equal(starts.at(-1).accountId, id)
    const first = job(id).requestId
    revisions.set(id, 2)
    if (id === 'same_auto_refresh') {
      credentials.get(id).credential_revision = 2
      credentials.get(id).facts.material.access_token = 'rotated-access'
      credentials.get(id).facts.next_refresh_at_ms = Date.now() + 20000
    }
    if (id === 'auto_config_change') a.weight++
    const conflict = await finish(id)
    assert.equal(saves.length, saved); assert.equal(completes.length, completed); assert.equal(disables.length, disabled)
    if (id === 'auto_config_change' || id === 'fb_auto_change') {
      assert.equal(conflict.status, 'review'); assert.ok(await blocked(id))
      if (id === 'auto_config_change') assert.match(conflict.message, /账号配置发生变化/)
      await rescan(); assert.equal(starts.length, started + 1)
    } else {
      assert.equal(conflict.step, 'revision_conflict', conflict.message)
      assert.match(conflict.message, /从 1 变为 2.*重新登录一次/)
      assert.equal(await blocked(id), false)
      await stop(); await start(); await rescan(); assert.equal(starts.length, started + 1)
      queueState().auto_attempts[id].at = Date.now() - 61000
      if (id === 'auto_host_recovered') {
        a.status = 'normal'; await rescan(); assert.equal(starts.length, started + 1)
        assert.equal(queueState().auto_attempts[id], undefined)
        accounts.splice(accounts.indexOf(a), 1)
        check('Host recovery retires the pending conflict without logging in again')
        continue
      }
      await rescan(); assert.equal(starts.length, started + 2)
      assert.notEqual(job(id).requestId, first)
      if (id === 'same_auto_refresh') {
        assert.equal((await finish(id)).status, 'success')
        assert.equal(saves.length, saved + 1); assert.equal(revisions.get(id), 3)
        assert.equal(typeof queueState().auto_attempts[id], 'number')
        check('Workspace revision race discards the stale result and reauthenticates once after restart, cooldown and matching error')
      } else {
        revisions.set(id, 3)
        assert.equal((await finish(id)).status, 'review'); assert.ok(await blocked(id))
        await rescan(); assert.equal(starts.length, started + 2); assert.equal(completes.length, completed)
        await submit([id]); assert.equal((await finish(id)).status, 'success'); assert.equal(await blocked(id), false)
        check('Repeated native revision races require manual recovery, with no stale callback replay')
      }
    }
    accounts.splice(accounts.indexOf(a), 1)
  }
  await request('config', { enabled: true, automation: { ...raceConfig, enabled: false } })
  check('Concurrent configuration changes and workspace switches remain blocked even if the revision also advanced')
  const quotaPaused = proxyAccount('quota_paused'); quotaPaused.status = 'quota_paused'; quotaPaused.planType = 'free'; quotaPaused.groups = [{ id: 'quota-only', name: 'Quota only' }]
  const quotaConfig = { ...autoConfig, groupIds: ['quota-only'] }
  assert.equal((await request('accounts')).value.accounts.find(a => a.id === quotaPaused.id).status, 'quota_paused')
  await request('config', { enabled: true, automation: quotaConfig }); records.get('queue').value.last_scan_at = 0; const beforeQuotaScan = starts.length
  await call('plugin.reconcile', {}, Buffer.alloc(0), 'maintenance'); assert.equal(starts.length, beforeQuotaScan)
  assert.equal((await request('config', { enabled: true, automation: { ...quotaConfig, statuses: ['quota_paused'] } })).status, 200)
  records.get('queue').value.last_scan_at = 0; await call('plugin.reconcile', {}, Buffer.alloc(0), 'maintenance')
  assert.equal(starts.length, beforeQuotaScan + 1); assert.equal(starts.at(-1).accountId, quotaPaused.id)
  assert.equal((await finish(quotaPaused.id)).status, 'success'); assert.deepEqual(quotaPaused.quotaLimits, { weekly: 90 })
  await request('config', { enabled: true, automation: { ...quotaConfig, enabled: false } })
  check('Quota-paused accounts are listed, excluded by default, explicitly selectable for automation, and retain quota limits')
  const directAuto = proxyAccount('direct_auto'); directAuto.outboundProxyEndpoint = null; directAuto.planType = 'free'; directAuto.groups = [{ id: 'direct-only', name: 'Direct only' }]
  const directConfig = { ...autoConfig, allGroups: false, groupIds: ['direct-only'], includeUngrouped: false, intervalMinutes: 1 }
  await request('config', { enabled: true, automation: directConfig })
  const directStarts = starts.length; await call('plugin.reconcile', {}, Buffer.alloc(0), 'maintenance')
  assert.equal(starts.length, directStarts + 1); assert.equal(job(directAuto.id).automatic, true); assert.equal((await finish(directAuto.id)).status, 'success')
  directAuto.status = 'error'; records.get('queue').value.last_scan_at = 0; await tick(); assert.equal(starts.length, directStarts + 1)
  await request('config', { enabled: true, automation: { ...directConfig, enabled: false } })
  check('One-minute maintenance scans reauthorize direct accounts and preserve cooldown protection')

  const logoutStartCount = starts.length, logoutCompleteCount = completes.length, logoutSaveCount = saves.length
  for (const id of ['logout_good', 'logout_direct', 'logout_rejected', 'logout_uncertain', 'logout_changed', 'logout_slow', 'logout_next', 'logout_no_token', 'logout_busy']) {
    const a = make(id); a.notes = ''; accounts.push(a); revisions.set(id, 1)
  }
  const logoutRequest = (ids, requestId = randomUUID(), confirmation = 'logout_all_and_disable') => request('logout', { accountIds: ids, requestId, confirmation })
  const directLogout = accounts.find(a => a.id === 'logout_direct'); directLogout.outboundProxyEndpoint = null
  await logoutRequest([directLogout.id]); assert.equal((await finish(directLogout.id)).step, 'logged_out')
  assert.equal(directLogout.enabled, false); assert.equal(directLogout.outboundProxyEndpoint, null)
  check('Direct logout uses existing credentials, stops scheduling and preserves the direct connection setting')
  assert.equal((await logoutRequest(['logout_good'], randomUUID(), '')).status, 400)
  assert.equal((await logoutRequest(['logout_good', 'logout_good'])).status, 400)
  await request('config', { enabled: false }); assert.equal((await logoutRequest(['logout_good'])).status, 400); await request('config', { enabled: true })
  check('Logout requires explicit confirmation, valid selections and an enabled plugin')
  const logoutBefore = structuredClone(accounts.find(a => a.id === 'logout_good'))
  const logoutKey = randomUUID()
  assert.equal((await logoutRequest(['logout_good'], logoutKey)).status, 200)
  assert.equal((await logoutRequest(['logout_good'], logoutKey)).status, 200)
  assert.equal(records.get('queue').value.jobs.filter(j => j.requestId === `${logoutKey}:logout_good`).length, 1)
  assert.equal((await submit(['logout_good'], logoutKey)).status, 400)
  assert.equal((await submit(['logout_good'])).status, 400)
  assert.equal((await finish('logout_good')).step, 'logged_out')
  const loggedOut = accounts.find(a => a.id === 'logout_good'); assert.equal(loggedOut.enabled, false)
  for (const key of ['notes', 'groups', 'weight', 'concurrencyLimit', 'name', 'accountId', 'outboundProxyEndpoint']) assert.deepEqual(loggedOut[key], logoutBefore[key])
  assert.equal(starts.length, logoutStartCount); assert.equal(completes.length, logoutCompleteCount); assert.equal(saves.length, logoutSaveCount)
  assert.equal(records.get('queue').value.auto_attempts.logout_good, 9007199254740990)
  check('Logout uses stored credentials without notes or OAuth login, disables scheduling, preserves settings and deduplicates requests across action types')
  for (const [id, expected] of [['logout_rejected', 'failed'], ['logout_uncertain', 'review']]) {
    await logoutRequest([id]); const done = await finish(id); assert.equal(done.status, expected); assert.equal(accounts.find(a => a.id === id).enabled, false)
    assert.ok(!JSON.stringify(done).includes('old-access')); assert.ok(!JSON.stringify(done).includes('fixture-cookie'))
  }
  check('Rejected and uncertain logout responses keep scheduling disabled and never persist upstream secrets')
  await logoutRequest(['logout_changed']); await tick(); accounts.find(a => a.id === 'logout_changed').enabled = true
  assert.equal((await finish('logout_changed')).status, 'review')
  check('Concurrent account changes after logout are reported for review without overwriting the new settings')
  const noToken = accounts.find(a => a.id === 'logout_no_token'), busyLogout = accounts.find(a => a.id === 'logout_busy')
  const withoutToken = credential(noToken); delete withoutToken.facts.material.access_token; credentials.set(noToken.id, withoutToken)
  busyLogout.capacity.usedSlots = 1
  const disabledBeforeGuard = disables.length
  for (const a of [noToken, busyLogout]) { await logoutRequest([a.id]); assert.equal((await finish(a.id)).status, 'review'); assert.equal(a.enabled, true) }
  assert.equal(disables.length, disabledBeforeGuard)
  check('Missing access token and active account stop before scheduling changes and logout')
  await logoutRequest(['logout_slow', 'logout_next']); await tick()
  assert.equal(job('logout_slow').status, 'running')
  const nextBefore = accounts.find(a => a.id === 'logout_next').enabled
  await request('cancel', { requestId: null }); await tick()
  assert.equal(job('logout_slow').status, 'cancelled'); assert.equal(job('logout_next').status, 'cancelled'); assert.equal(accounts.find(a => a.id === 'logout_next').enabled, nextBefore)
  check('Stopping logout kills the running worker and prevents subsequent queued accounts from being changed')
  loggedOut.groups = [{ id: 'logout-only', name: 'Logout only' }]
  const logoutAutoConfig = { ...autoConfig, allGroups: false, groupIds: ['logout-only'], includeUngrouped: false, allPlans: true, plans: [], enabledOnly: false }
  await request('config', { enabled: true, automation: logoutAutoConfig })
  const beforeLogoutAuto = starts.length; records.get('queue').value.last_scan_at = 0; await tick()
  assert.equal(job('logout_good').kind, 'logout'); assert.equal(starts.length, beforeLogoutAuto)
  await request('config', { enabled: true, automation: { ...logoutAutoConfig, enabled: false } })
  await stop(); await start(); assert.equal(records.get('queue').value.auto_attempts.logout_good, 9007199254740990)
  check('Logout intent blocks automatic relogin, including disabled-account scans and plugin restart')

  assert.deepEqual((await request('email-settings')).value, { emailSuffix: '' })
  assert.equal((await request('email-settings', { emailSuffix: '', omniMailHost: 'user@mail.example' })).status, 400)
  const mailSettings = { emailSuffix: 'custom.example', omniMailHost: 'mail.example' }
  assert.deepEqual((await request('email-settings', mailSettings)).value, mailSettings)
  assert.deepEqual((await request('email-settings', { emailSuffix: '' })).value, { ...mailSettings, emailSuffix: '' })
  assert.deepEqual((await request('email-settings', { emailSuffix: '', omniMailHost: '' })).value, { emailSuffix: '' })
  const beforeSettings = records.get('email-settings')
  for (const value of ['abc@bb.com', 'https://bb.com', 'bb.com/path', 'bb..com', '-bb.com', 'bb.\ncom']) {
    assert.equal((await request('email-settings', { emailSuffix: value })).status, 400)
    assert.equal(records.get('email-settings'), beforeSettings)
  }
  assert.deepEqual((await request('email-settings', { emailSuffix: ' @BB.COM ' })).value, { emailSuffix: 'bb.com' })
  assert.deepEqual(records.get('email-settings').value, { emailSuffix: 'bb.com' })
  await stop(); await start()
  assert.deepEqual((await request('email-settings')).value, { emailSuffix: 'bb.com' })
  check('Email suffix settings use the manifest object schema, reject invalid domains, normalize input and survive restart')

  const probe = { host: 'mail.example', timeoutSeconds: 6 }
  const mailApiSettings = { ...mailSettings, omniMailTimeoutSeconds: 6 }
  assert.deepEqual((await request('email-settings', mailApiSettings)).value, mailApiSettings)
  assert.equal((await request('email-settings', { ...mailApiSettings, accessToken: 'om_at_fixture' })).status, 400)
  assert.equal((await request('email-settings', { ...mailApiSettings, omniMailTimeoutSeconds: 11 })).status, 400)
  assert.deepEqual((await request('email-settings', { emailSuffix: 'bb.com' })).value, { ...mailApiSettings, emailSuffix: 'bb.com' })
  const persisted = records.get('email-settings')
  for (const invalid of [{ host: '127.0.0.1' }, { host: 'mail.example/api' }, { timeoutSeconds: 0 }, { accessToken: 'om_rt_fixture' }, { accessToken: 'om_at_a\n' }, { path: '/custom' }])
    assert.equal((await request('omnimail-check', { ...probe, ...invalid })).status, 400)
  assert.deepEqual((await request('omnimail-check', probe)).value, { mailRefreshInterval: 30 })
  assert.deepEqual((await request('omnimail-check', { ...probe, accessToken: 'om_at_fixture' })).value, { domains: ['example.com'] })
  const mailLogin = { email: 'admin@mail.example', password: ' mail password ', deviceName: 'Example', mfaCode: '123456' }
  assert.equal((await request('omnimail-check', { ...probe, timeoutSeconds: 8 })).status, 400)
  const oversized = await request('omnimail-check', { ...probe, login: mailLogin, remember: true, timeoutSeconds: 7 })
  assert.equal(oversized.status, 400)
  assert.match(oversized.value.error.message, /256/)
  assert.doesNotMatch(JSON.stringify(oversized), /om_at_|om_rt_|d256\.example/)
  assert.equal(records.has('omnimail-session'), false)
  check('Rust rejects unsupported intervals and oversized catalogs before saving a session')
  assert.deepEqual((await request('omnimail-check', { ...probe, login: mailLogin })).value, { domains: ['example.com'] })
  assert.equal((await request('omnimail-check', { ...probe, login: mailLogin, accessToken: 'om_at_fixture' })).status, 400)
  assert.equal((await request('omnimail-check', { ...probe, login: { ...mailLogin, password: '' } })).status, 400)
  assert.equal(records.get('email-settings'), persisted)
  assert.ok(!JSON.stringify(persisted).includes('om_at_fixture'))
  check('OmniMail checks use temporary credentials, validate timeouts and preserve settings on suffix updates')

  assert.equal((await request('email-settings', { emailSuffix: 'bb.com', omniMailHost: '' })).status, 200)
  assert.deepEqual((await request('omnimail-check', { ...probe, login: mailLogin, remember: true })).value, { domains: ['example.com'] })
  assert.equal((await request('email-settings')).value.omniMailHost, 'mail.example')
  assert.equal((await request('email-settings')).value.omniMailTimeoutSeconds, 6)
  const savedSession = records.get('omnimail-session')
  assert.doesNotMatch(JSON.stringify(savedSession), /om_at_|om_rt_|mail password|123456/)
  await stop(); await start()
  assert.deepEqual((await request('omnimail-session', { action: 'status' })).value, { site: 'mail.example' })
  const emailBody = (prefix = 'email_login') => ({ requestId: randomUUID(), email: `${prefix}@example.com`, password: 'fixture-password', totpSecret: 'GEZDGNBVGY3TQOJQ', newEmail: `${prefix}_new@example.com`, proxyUrl: 'http://fixture:pass@127.0.0.1:21001' })
  const emailRecord = id => records.get('email-changes').value.records.find(r => r.requestId === id)
  async function emailWait(id, predicate) {
    for (let i = 0; i < 70; i++) { await tick(); if (predicate(emailRecord(id))) return emailRecord(id); await sleep(25) }
    throw new Error('Email flow did not reach expected state: ' + JSON.stringify({ ...emailRecord(id), credentials: null }))
  }
  assert.equal((await request('email-begin', { ...emailBody(), newEmail: 'bad' })).status, 400)
  assert.equal((await request('email-begin', { ...emailBody(), proxyUrl: 'ftp://invalid' })).status, 400)
  assert.equal((await request('email-begin', { ...emailBody(), proxyUrl: '', outboundProxyId: 'missing-proxy' })).status, 400)
  const source = proxyAccount('email_platform_source')
  Object.assign(source, { name: source.email, userId: 'source-user', quotaSettings: { weekly: { limitPercent: 77, warmup: { model: 'example' } } }, autoUseQuotaCredits: true, modelAccess: { mode: 'allowlist', models: ['example', 'sample'] }, weight: 29, concurrencyLimit: 3 })
  importTransports.set(source.id, 'prefer_websocket')
  const original = structuredClone(source)
  const bound = { ...emailBody(source.id), proxyUrl: '', sourceAccount: { id: source.id, endpoint: source.outboundProxyEndpoint }, newEmail: source.id + '@bb.com' }
  delete bound.password
  delete bound.totpSecret
  source.notes = 'other@example.com----fixture-password----GEZDGNBVGY3TQOJQ'
  assert.equal((await request('email-begin', { ...bound, password: 'override', totpSecret: 'AAAA' })).status, 400)
  source.notes = original.notes
  for (const change of [
    { proxyUrl: 'http://127.0.0.1:21001' }, { outboundProxyId: 'proxy_default' },
    { newEmail: 'other@bb.com' }, { newEmail: source.id + '@unknown.example' },
    { sourceAccount: { id: source.id, endpoint: '' } }, { sourceAccount: { ...bound.sourceAccount, id: 'good' } },
  ]) assert.equal((await request('email-begin', { ...bound, ...change })).status, 400)
  accountProxies.set(source.id, 'unavailable')
  assert.equal((await request('email-begin', bound)).status, 400)
  accountProxies.delete(source.id)
  assert.equal((await request('email-begin', bound)).status, 200)
  await emailWait(bound.requestId, r => r.step === 'email_code')
  assert.equal(emailRecord(bound.requestId).sourceAccountId, source.id)
  assert.deepEqual(proxyCalls.slice(-2), ['proxy_default', 'proxy_default'])
  const codeLookup = { action: 'code', requestId: bound.requestId }
  assert.equal((await request('omnimail-session', { ...codeLookup, requestId: randomUUID() })).status, 400)
  assert.deepEqual((await request('omnimail-session', codeLookup)).value, { code: '445566' })
  assert.notEqual(records.get('omnimail-session').value.sealed, savedSession.value.sealed)
  assert.doesNotMatch(JSON.stringify(records.get('omnimail-session')), /om_at_|om_rt_|445566/)
  assert.deepEqual((await request('omnimail-session', { action: 'forget' })).value, { revoked: true })
  assert.equal((await request('omnimail-session', codeLookup)).status, 400)
  check('OmniMail encrypted authorization survives restart, rotates and only reads the active target until revoked')
  const sourceCode = { requestId: bound.requestId, code: '445566' }
  await request('email-settings', { emailSuffix: 'changed.example' })
  assert.equal((await request('email-code', sourceCode)).status, 400)
  await request('email-settings', { emailSuffix: 'bb.com' })
  source.outboundProxyEndpoint = null
  assert.equal((await request('email-code', sourceCode)).status, 400)
  source.outboundProxyEndpoint = original.outboundProxyEndpoint
  assert.equal(emailRecord(bound.requestId).credentials, null)
  assert.equal((await request('email-code', sourceCode)).status, 200)
  await emailWait(bound.requestId, r => r.status === 'success')
  assert.deepEqual(source, original)
  const afterChange = { requestId: randomUUID(), changeRequestId: bound.requestId }
  assert.equal((await request('import', { ...afterChange, changeRequestId: randomUUID() })).status, 400)
  // A previously uncertain completion without an account can be retried explicitly.
  const uncertainChange = { ...afterChange, requestId: randomUUID() }
  importCompleteFailure = true
  assert.equal((await request('import', uncertainChange)).status, 200)
  const uncertainChangeJob = await finishImport(uncertainChange.requestId)
  assert.equal(uncertainChangeJob.status, 'review')
  assert.match(uncertainChangeJob.message, /CPR 交换令牌并导入账号/)
  assert.equal(uncertainChangeJob.accountId, '')
  importCompleteFailure = false
  const unreportedAccount = make('unreported_changed_account')
  unreportedAccount.email = bound.newEmail
  accounts.push(unreportedAccount)
  const beforeDuplicateEmail = starts.length
  assert.equal((await request('import', { ...afterChange, requestId: randomUUID() })).status, 400)
  assert.equal(starts.length, beforeDuplicateEmail)
  accounts.pop()
  // A partial creation cannot be submitted again while its new record exists.
  const partialChange = { ...afterChange, requestId: randomUUID() }
  importUpdateFailure = true
  assert.equal((await request('import', partialChange)).status, 200)
  const partialChangeJob = await finishImport(partialChange.requestId)
  assert.equal(partialChangeJob.status, 'review')
  assert.ok(partialChangeJob.accountId)
  assert.equal(accounts.find(a => a.id === partialChangeJob.accountId).enabled, false)
  importUpdateFailure = false
  const beforeBlockedRetry = starts.length
  assert.equal((await request('import', { ...afterChange, requestId: randomUUID() })).status, 400)
  assert.equal(starts.length, beforeBlockedRetry)
  // Simulate the administrator removing the incomplete new record after review.
  accounts.splice(accounts.findIndex(a => a.id === partialChangeJob.accountId), 1)
  revisions.delete(partialChangeJob.accountId)
  accountProxies.delete(partialChangeJob.accountId)
  assert.equal((await request('import', afterChange)).status, 200)
  const migratedJob = await finishImport(afterChange.requestId)
  assert.equal(migratedJob.status, 'success', migratedJob.message)
  assert.equal(migratedJob.changeRequestId, bound.requestId)
  const beforeRepeat = starts.length
  assert.equal((await request('import', { ...afterChange, requestId: randomUUID() })).status, 200)
  assert.equal(starts.length, beforeRepeat)
  const migrated = accounts.find(a => a.id === migratedJob.accountId)
  assert.equal(migrated.userId, 'new-user')
  assert.equal(migrated.accountId, 'new-workspace')
  for (const key of ['quotaSettings', 'autoUseQuotaCredits', 'modelAccess', 'concurrencyLimit', 'weight', 'enabled', 'groups', 'outboundProxyEndpoint']) assert.deepEqual(migrated[key], original[key])
  assert.equal(migrated.notes, bound.newEmail + '----fixture-password----GEZDGNBVGY3TQOJQ')
  assert.equal(importTransports.get(migrated.id), 'prefer_websocket')
  assert.deepEqual(source, original)
  check('Post-change import uses a fresh workspace and user identity, inherits settings, and retries review only when no duplicate account exists')
  const merged = proxyAccount('email_platform_source_merge')
  Object.assign(merged, { name: merged.email, userId: 'same-user', platformIcon: 'icon', weight: 37, concurrencyLimit: 4,
    modelAccess: { mode: 'all', models: [] }, quotaSettings: {}, autoUseQuotaCredits: false })
  const mergeChange = { ...emailBody(merged.id), proxyUrl: '', sourceAccount: { id: merged.id, endpoint: merged.outboundProxyEndpoint }, newEmail: merged.id + '@bb.com' }
  assert.equal((await request('email-begin', mergeChange)).status, 200)
  await emailWait(mergeChange.requestId, r => r.step === 'email_code')
  assert.equal((await request('email-code', { requestId: mergeChange.requestId, code: '445566' })).status, 200)
  await emailWait(mergeChange.requestId, r => r.status === 'success')
  const mergeImport = { requestId: randomUUID(), changeRequestId: mergeChange.requestId }
  const expectedMerged = { ...structuredClone(merged), name: mergeChange.newEmail, email: mergeChange.newEmail, notes: mergeChange.newEmail + '----fixture-password----GEZDGNBVGY3TQOJQ' }
  const countBeforeMerge = accounts.length
  assert.equal((await request('import', mergeImport)).status, 200)
  const mergedJob = await finishImport(mergeImport.requestId)
  assert.equal(mergedJob.status, 'success', mergedJob.message)
  assert.equal(mergedJob.accountId, merged.id)
  assert.equal(accounts.length, countBeforeMerge)
  assert.deepEqual(merged, expectedMerged)
  check('An OAuth import that updates the same CPR row retains settings and verifies the new email and login notes')

  // Reproduce a v0.14.47 review with an already committed OAuth result and missing notes.
  const legacy = job(merged.id)
  legacy.status = legacy.step = 'review'
  const repair = { ...mergeImport, requestId: randomUUID(), repairJobId: legacy.requestId }
  const startsBeforeRepair = starts.length
  const updatesBeforeRepair = importUpdates.length
  Object.assign(merged, { enabled: false, weight: 1, concurrencyLimit: null, groups: [], platformIcon: null, notes: 'manual notes' })
  assert.equal((await request('import', repair)).status, 400)
  merged.notes = ''
  merged.email = 'unrelated@example.com'
  assert.equal((await request('import', repair)).status, 400)
  merged.email = mergeChange.newEmail
  assert.equal((await request('import', { ...repair, repairJobId: migratedJob.requestId })).status, 400)
  assert.equal(importUpdates.length, updatesBeforeRepair)
  const expectedRepair = { ...structuredClone(merged), notes: expectedMerged.notes }
  assert.equal((await request('import', repair)).status, 200)
  assert.equal(job(merged.id).status, 'success')
  assert.deepEqual(merged, expectedRepair)
  assert.equal((await request('import', repair)).status, 200)
  assert.equal(importUpdates.length, updatesBeforeRepair + 1)
  assert.equal(starts.length, startsBeforeRepair)
  assert.doesNotMatch(JSON.stringify(job(merged.id)), /fixture-password|GEZDGNBV/)
  check('Legacy same-row review restores missing notes once with no OAuth replay or scheduling changes')
  const directSource = proxyAccount('email_direct_source')
  directSource.outboundProxyEndpoint = null
  const directChange = { ...emailBody(directSource.id), proxyUrl: '', sourceAccount: { id: directSource.id, endpoint: '' }, newEmail: directSource.id + '@bb.com' }
  const callsBeforeDirect = proxyCalls.length
  assert.equal((await request('email-begin', directChange)).status, 200)
  await emailWait(directChange.requestId, r => r.step === 'email_code')
  assert.equal(proxyCalls.length, callsBeforeDirect)
  await request('email-cancel', { requestId: directChange.requestId })
  const autoSource = proxyAccount('email_platform_source_auto')
  Object.assign(autoSource, { name: autoSource.email, userId: 'same-user', platformIcon: 'icon', weight: 19, concurrencyLimit: 2,
    modelAccess: { mode: 'all', models: [] }, quotaSettings: {}, autoUseQuotaCredits: false })
  assert.equal((await request('email-settings', { emailSuffix: 'bb.com', autoImportAfterChange: true })).value.autoImportAfterChange, true)
  const autoChange = { ...emailBody(autoSource.id), proxyUrl: '', sourceAccount: { id: autoSource.id, endpoint: autoSource.outboundProxyEndpoint }, newEmail: autoSource.id + '@bb.com' }
  assert.equal((await request('email-begin', autoChange)).status, 200)
  await emailWait(autoChange.requestId, r => r.step === 'email_code')
  assert.equal((await request('email-code', { requestId: autoChange.requestId, code: '445566' })).status, 200)
  await emailWait(autoChange.requestId, r => r.status === 'success')
  const autoJob = await (async () => {
    for (let i = 0; i < 80; i++) {
      await tick()
      const found = records.get('queue').value.jobs.find(j => j.kind === 'import' && j.changeRequestId === autoChange.requestId)
      if (found && ['success', 'failed', 'review', 'interrupted', 'cancelled'].includes(found.status)) return found
      await sleep(25)
    }
    throw new Error('Auto-import job after email change did not finish')
  })()
  assert.equal(autoJob.status, 'success', autoJob.message)
  assert.equal(autoSource.email, autoChange.newEmail)
  assert.ok(emailRecord(autoChange.requestId).logs.some(l => l.message.includes('已自动发起新邮箱登录')))
  assert.equal((await request('email-settings', { emailSuffix: 'bb.com', autoImportAfterChange: false })).value.autoImportAfterChange, undefined)
  assert.equal((await request('email-settings', { emailSuffix: 'bb.com', targetMode: 'invalid' })).status, 400)
  assert.equal((await request('email-settings', { emailSuffix: 'bb.com', targetMode: 'icloud' })).value.targetMode, 'icloud')
  assert.equal((await request('email-settings', { emailSuffix: 'bb.com' })).value.targetMode, 'icloud')
  assert.equal((await request('email-settings', { emailSuffix: 'bb.com', targetMode: 'suffix' })).value.targetMode, undefined)
  assert.equal((await request('email-settings', { emailSuffix: 'bb.com', autoSubmitCode: false })).value.autoSubmitCode, false)
  assert.equal((await request('email-settings', { emailSuffix: 'bb.com' })).value.autoSubmitCode, false)
  assert.equal((await request('email-settings', { emailSuffix: 'bb.com', autoSubmitCode: true })).value.autoSubmitCode, undefined)
  assert.deepEqual((await request('email-settings', { emailSuffix: 'bb.com', defaultImportGroupIds: ['g2', 'g1', 'g1'] })).value.defaultImportGroupIds, ['g1', 'g2'])
  assert.equal((await request('email-settings', { emailSuffix: 'bb.com', defaultImportGroupIds: [] })).value.defaultImportGroupIds, undefined)
  check('Auto-login after bound email change automatically imports with the new email and syncs OmniMail host on authorization')
  check('Account dialog enforces the configured target and exact original proxy or direct route, with confirmation-time checks')
  const platformEmail = { ...emailBody('email_platform'), proxyUrl: '', outboundProxyId: 'proxy_default' }
  assert.equal((await request('email-begin', platformEmail)).status, 200)
  await emailWait(platformEmail.requestId, r => r.step === 'email_code')
  assert.ok(emailRecord(platformEmail.requestId).logs.some(l => l.message.includes('获取网页 CSRF') && l.message.includes('HTTP 200')))
  assert.ok(emailRecord(platformEmail.requestId).logs.some(l => l.message.includes('耗时 ms 123')))
  proxies.find(p => p.id === 'proxy_default').revision++
  assert.equal((await request('email-code', { requestId: platformEmail.requestId, code: '445566' })).status, 400)
  assert.equal(emailRecord(platformEmail.requestId).credentials, null)
  proxies.find(p => p.id === 'proxy_default').revision--
  await request('email-cancel', { requestId: platformEmail.requestId })
  check('Email change resolves authenticated platform proxies and persists safe detailed stage/status/timing logs')
  const emailStart = emailBody()
  assert.equal((await request('email-begin', emailStart)).status, 200)
  assert.equal((await request('email-begin', emailStart)).status, 200)
  assert.equal((await request('email-begin', emailBody('email_other'))).status, 400)
  assert.equal((await submit(['good'])).status, 400)
  await emailWait(emailStart.requestId, r => r.step === 'email_code')
  assert.equal(emailRecord(emailStart.requestId).credentials, null)
  assert.equal((await request('email-code', { requestId: emailStart.requestId, code: 'bad' })).status, 400)
  failEmailConfirmationSave = true
  assert.equal((await request('email-code', { requestId: emailStart.requestId, code: '445566' })).status, 400)
  assert.equal(emailRecord(emailStart.requestId).status, 'running'); assert.equal(emailRecord(emailStart.requestId).credentials, null)
  failEmailConfirmationSave = false
  assert.equal((await request('email-code', { requestId: emailStart.requestId, code: '445566' })).status, 200)
  await emailWait(emailStart.requestId, r => r.status === 'success')
  const savedEmail = `${emailStart.newEmail}----fixture-password----GEZDGNBVGY3TQOJQ`
  assert.equal(emailRecord(emailStart.requestId).credentials, savedEmail)
  const emailList = await request('email-changes')
  assert.ok(!JSON.stringify(emailList).includes('fixture-password')); assert.ok(!JSON.stringify(emailList).includes('GEZDGNBVGY3TQOJQ'))
  assert.equal((await request('email-reveal', { requestId: emailStart.requestId })).value.credentials, savedEmail)
  assert.equal((await request('email-code', { requestId: emailStart.requestId, code: '445566' })).status, 400)
  check('Email change waits only for the new email code after password/TOTP login, saves credentials and hides secrets from listings')
  await stop(); await start()
  assert.equal((await request('email-reveal', { requestId: emailStart.requestId })).value.credentials, savedEmail)
  const lostEmail = emailBody('email_lost')
  await request('email-begin', lostEmail); await emailWait(lostEmail.requestId, r => r.step === 'email_code')
  await request('email-code', { requestId: lostEmail.requestId, code: '445566' })
  await emailWait(lostEmail.requestId, r => r.status === 'review')
  assert.ok(emailRecord(lostEmail.requestId).credentials)
  assert.ok(!JSON.stringify((await request('email-changes')).value).includes('fixture-password'))
  check('Lost confirmation response preserves new credentials for review and never replays the change')
  const restartEmail = emailBody('email_restart')
  await request('email-begin', restartEmail); await emailWait(restartEmail.requestId, r => r.step === 'email_code')
  await request('email-code', { requestId: restartEmail.requestId, code: '445566' })
  await stop(); await start(); await request('email-changes')
  assert.equal(emailRecord(restartEmail.requestId).status, 'review'); assert.ok(emailRecord(restartEmail.requestId).credentials)
  const cancelEmail = emailBody('email_cancel')
  await request('email-begin', cancelEmail); await emailWait(cancelEmail.requestId, r => r.step === 'email_code')
  assert.equal((await request('email-delete', { requestId: cancelEmail.requestId })).status, 400)
  await request('config', { enabled: false })
  assert.equal(emailRecord(cancelEmail.requestId).status, 'cancelled'); assert.equal(emailRecord(cancelEmail.requestId).credentials, null)
  assert.equal((await request('email-code', { requestId: cancelEmail.requestId, code: '445566' })).status, 400)
  await request('email-delete', { requestId: emailStart.requestId }); assert.equal(emailRecord(emailStart.requestId), undefined)
  check('Email records survive restart, pending confirmation becomes review, disabling kills the session, and completed records can be deleted')
  assert.deepEqual((await request('email-settings', { emailSuffix: '' })).value, { ...mailApiSettings, emailSuffix: '' })
  assert.ok(records.get('email-changes').value.records.some(r => r.requestId === lostEmail.requestId && r.credentials))
  check('Clearing the saved suffix while disabled preserves existing email-change history and credentials')

  assert.equal((await request('jobs')).value.enableAfterReauth, false)
  assert.equal((await request('config', { enabled: true, enableAfterReauth: 'true' })).status, 400)
  assert.equal((await request('config', { enabled: true, enableAfterReauth: true })).value.enableAfterReauth, true)
  await stop(); await start()
  assert.equal((await request('jobs')).value.enableAfterReauth, true)
  assert.equal((await request('config', { enabled: true })).value.enableAfterReauth, true)
  check('Enable-after-reauth defaults off, requires a boolean, survives restart and is preserved by old config requests')

  const paused = id => { const a = proxyAccount(id); a.enabled = false; return a }
  const firstActivated = paused('activate_single')
  const preserved = structuredClone(firstActivated)
  const secondActivated = fallbackAccount('same_activate')
  secondActivated.enabled = false
  await submit([firstActivated.id, secondActivated.id])
  for (const account of [firstActivated, secondActivated]) {
    const result = await finish(account.id)
    assert.equal(result.status, 'success')
    assert.match(result.message, /已启用调度/)
    assert.equal(account.enabled, true)
  }
  for (const k of ['id', 'name', 'groups', 'notes', 'weight', 'concurrencyLimit', 'modelAccess', 'quotaLimits', 'outboundProxyEndpoint', 'accountId']) assert.deepEqual(firstActivated[k], preserved[k])
  assert.deepEqual(enables, ['activate_single', 'same_activate'])
  check('Normal native and same-workspace credential writeback in one batch only enable verified accounts, preserving other settings')

  const already = proxyAccount('activate_already')
  const previouslyLoggedOut = accounts.find(a => a.id === 'logout_good')
  previouslyLoggedOut.notes = make('logout_good').notes
  await submit([already.id, previouslyLoggedOut.id])
  assert.equal((await finish(already.id)).status, 'success'); assert.ok(already.enabled)
  assert.match((await finish(previouslyLoggedOut.id)).message, /手动启用/); assert.equal(previouslyLoggedOut.enabled, false)
  const automatic = proxyAccount('activate_auto')
  const excluded = paused('activate_excluded')
  excluded.status = 'disabled'
  automatic.groups = excluded.groups = [{ id: 'activate-only', name: 'Activate test' }]
  const activateAuto = { ...logoutAutoConfig, groupIds: ['activate-only'], statuses: ['error'], enabledOnly: false }
  assert.equal((await request('config', { enabled: true, automation: activateAuto })).status, 200)
  const scan = await tick()
  assert.equal(scan.status, 200, JSON.stringify(scan.value))
  assert.equal(job(automatic.id)?.status, 'running')
  assert.equal(job(excluded.id), undefined)
  assert.equal((await finish(automatic.id)).status, 'success'); assert.equal(automatic.enabled, true)
  assert.equal(job(automatic.id).automatic, true)
  assert.equal(excluded.enabled, false)
  await request('config', { enabled: true, automation: { ...activateAuto, enabled: false } })
  assert.deepEqual(enables, ['activate_single', 'same_activate'])
  check('The new setting does not expand automatic scan matches, rewrite enabled accounts, or remove logout holds')

  const nativeFailures = ['activate_failed', 'activate_busy', 'activate_expired', 'activate_stale_token', 'activate_missing_expiry', 'activate_no_revision']
  for (const id of nativeFailures) {
    const a = paused(id)
    await submit([id])
    const result = await finish(id)
    assert.equal(result.status, 'review')
    assert.equal(a.enabled, false)
  }
  assert.equal(enables.length, 2)
  for (const id of ['activate_rejected', 'activate_not_written']) {
    const a = paused(id); await submit([id])
    const beforeEnable = enables.length
    assert.equal((await finish(id)).status, 'review')
    assert.equal(a.enabled, false)
    await tick(); await tick()
    assert.equal(enables.length, beforeEnable + 1)
  }
  const switchedOff = paused('activate_disabled_midflight'); await submit([switchedOff.id]); await tick()
  assert.equal(job(switchedOff.id).status, 'running')
  await request('config', { enabled: true, enableAfterReauth: false })
  assert.equal((await finish(switchedOff.id)).status, 'success'); assert.equal(switchedOff.enabled, false)
  const switchedOn = paused('activate_enabled_midflight'); await submit([switchedOn.id]); await tick()
  assert.equal(job(switchedOn.id).status, 'running')
  await request('config', { enabled: true, enableAfterReauth: true })
  assert.equal((await finish(switchedOn.id)).status, 'success'); assert.equal(switchedOn.enabled, false)
  const changed = paused('activate_changed'); await submit([changed.id]); await tick(); changed.weight++
  assert.equal((await finish(changed.id)).status, 'review'); assert.equal(changed.enabled, false)
  assert.equal(enables.length, 4)
  check('Failed or uncertain writebacks, busy accounts, runtime changes and policy changes do not enable an unverified account or replay')

  const freeWithSetting = fallbackAccount('fb_enable_policy')
  await submit([freeWithSetting.id]); assert.equal((await finish(freeWithSetting.id)).step, 'free'); assert.equal(freeWithSetting.enabled, false)
  const forcedFree = fallbackAccount('free_fallback_no_candidates_policy')
  await submit([forcedFree.id]); assert.equal((await finish(forcedFree.id)).status, 'failed')
  assert.equal((await request('free-fallback', { sourceRequestId: job(forcedFree.id).requestId, requestId: randomUUID(), confirmation: 'fallback_free_and_disable' })).status, 200)
  assert.equal((await finish(forcedFree.id)).step, 'free'); assert.equal(forcedFree.enabled, false)
  const forceWithSetting = fallbackAccount('force_enable_policy')
  await submit([forceWithSetting.id]); assert.equal((await finish(forceWithSetting.id)).status, 'failed')
  assert.equal((await request('force-submit', { sourceRequestId: job(forceWithSetting.id).requestId, workspaceId: 'alternate-workspace', requestId: randomUUID(), confirmation: 'replace_workspace_and_disable' })).status, 200)
  assert.equal((await finish(forceWithSetting.id)).status, 'success'); assert.equal(forceWithSetting.enabled, false)
  assert.equal(enables.length, 4)
  check('Free fallback and administrator-confirmed workspace replacement still disable scheduling with the setting on')

  const importWithSetting = importPayload('import-keep-disabled', { settings: { ...payload.settings, enabled: false } })
  assert.equal((await request('import', importWithSetting)).status, 200)
  const importResult = await finishImport(importWithSetting.requestId)
  assert.equal(importResult.status, 'success')
  assert.equal(accounts.find(a => a.id === importResult.accountId).enabled, false)
  assert.equal(enables.length, 4)
  check('Enabling reauth scheduling never overrides the account import setting')

  const options = ['enableAfterLogoutReauth', 'enableAfterReviewReauth', 'enableAfterFreeFallback', 'enableAfterWorkspaceChange']
  const initial = (await request('jobs')).value
  for (const option of options) {
    assert.equal(initial[option], false)
    assert.equal((await request('config', { enabled: true, [option]: 'true' })).status, 400)
  }
  const policy = async key => {
    const flags = Object.fromEntries(['enableAfterReauth', ...options].map(name => [name, name === key]))
    const saved = await request('config', { enabled: true, ...flags })
    assert.equal(saved.status, 200)
    for (const [name, value] of Object.entries(flags)) assert.equal(saved.value[name], value)
  }
  await policy('enableAfterLogoutReauth')
  const trimmed = proxyAccount('activate_trimmed_logout')
  await logoutRequest([trimmed.id]); assert.equal((await finish(trimmed.id)).step, 'logged_out')
  queueState().jobs = queueState().jobs.filter(j => j.accountId !== trimmed.id)
  // Simulate the shared v0.14.35 block with and without a retained logout result.
  queueState().auto_attempts[directLogout.id] = Number.MAX_SAFE_INTEGER
  const unknownHold = paused('activate_unknown_hold')
  queueState().auto_attempts[unknownHold.id] = Number.MAX_SAFE_INTEGER
  await stop(); await start()
  const partialUpdate = (await request('config', { enabled: true })).value
  assert.equal(partialUpdate.enableAfterLogoutReauth, true)
  assert.equal(partialUpdate.enableAfterReauth, false)
  const held = (await request('jobs')).value.blockedAccountIds
  assert.ok(held.includes(trimmed.id) && held.includes(directLogout.id))
  directLogout.notes = make(directLogout.id).notes
  const untouched = paused('activate_normal_off')
  await submit([trimmed.id, directLogout.id, unknownHold.id, untouched.id])
  for (const a of [trimmed, directLogout]) {
    assert.match((await finish(a.id)).message, /已启用调度/)
    assert.equal(a.enabled, true)
  }
  for (const a of [unknownHold, untouched]) {
    assert.equal((await finish(a.id)).status, 'success')
    assert.equal(a.enabled, false)
  }
  check('Logout-only scheduling handles legacy logout records and trimmed new history without enabling ordinary or unknown holds')

  await policy('enableAfterReviewReauth')
  const reviewAccount = accounts.find(a => a.id === 'logout_uncertain')
  reviewAccount.notes = make(reviewAccount.id).notes
  const guarded = paused('activate_guarded')
  failComplete = true
  await submit([guarded.id]); assert.equal((await finish(guarded.id)).status, 'review')
  assert.equal(guarded.enabled, false)
  failComplete = false
  await submit([reviewAccount.id, guarded.id])
  for (const a of [reviewAccount, guarded]) {
    assert.match((await finish(a.id)).message, /已启用调度/)
    assert.equal(a.enabled, true)
  }
  check('Review opt-in only enables after a new verified writeback, never during an uncertain attempt')

  await policy('enableAfterFreeFallback')
  const freeAuto = fallbackAccount('fb_auto_on')
  await submit([freeAuto.id]); assert.equal((await finish(freeAuto.id)).step, 'free')
  assert.equal(freeAuto.enabled, true)
  const freeManual = fallbackAccount('free_fallback_no_candidates_on')
  await submit([freeManual.id]); assert.equal((await finish(freeManual.id)).status, 'failed')
  assert.equal((await request('free-fallback', { sourceRequestId: job(freeManual.id).requestId, requestId: randomUUID(), confirmation: 'fallback_free_and_disable' })).status, 200)
  assert.match((await finish(freeManual.id)).message, /已启用调度/)
  assert.equal(freeManual.enabled, true)
  const changeWorkspace = async id => {
    const a = fallbackAccount(id)
    await submit([id]); assert.equal((await finish(id)).status, 'failed')
    assert.equal((await request('force-submit', { sourceRequestId: job(id).requestId, workspaceId: 'alternate-workspace', requestId: randomUUID(), confirmation: 'replace_workspace_and_disable' })).status, 200)
    assert.equal((await finish(id)).status, 'success')
    return a
  }
  assert.equal((await changeWorkspace('force_only_free')).enabled, false)
  check('Free-only scheduling covers automatic and confirmed fallback while workspace replacement stays disabled')

  await policy('enableAfterWorkspaceChange')
  assert.equal((await changeWorkspace('force_policy_on')).enabled, true)
  const freeOff = fallbackAccount('fb_only_workspace')
  await submit([freeOff.id]); assert.equal((await finish(freeOff.id)).step, 'free')
  assert.equal(freeOff.enabled, false)
  const midflight = fallbackAccount('fb_midflight')
  await policy('enableAfterFreeFallback')
  await submit([midflight.id]); await tick()
  assert.equal(job(midflight.id).status, 'running')
  await request('config', { enabled: true, enableAfterFreeFallback: false })
  assert.equal((await finish(midflight.id)).step, 'free')
  assert.equal(midflight.enabled, false)
  check('Workspace-only scheduling is independent and disabling fallback during a job prevents enabling')

  await request('config', { enabled: true, automation: { ...autoConfig, enabled: false, enabledOnly: true, statuses: ['error'] } })
  assert.equal((await request('degrade-config', { enabled: true, cooldownHours: 50, degradedGroupId: '', normalGroupId: '', jzjcPluginId: 'personal.modeltrace-health', maxRecheckRetries: 1, maxRounds: 0 })).status, 200)
  const degradeManual = paused('degrade_reauth_manual'); degradeManual.status = 'normal'
  const degradeAuto = paused('degrade_reauth_auto'); degradeAuto.status = 'normal'
  records.set(`degrade-account/${degradeManual.id}`, { schema_version: 1, version: 1, value: { accountId: degradeManual.id, state: 'review', cycleId: randomUUID(), round: 1, totalDegraded: 1, totalRecovered: 0, lastError: '账号已不符合自动授权条件，已跳过', timeline: [] } })
  records.set(`degrade-account/${degradeAuto.id}`, { schema_version: 1, version: 1, value: { accountId: degradeAuto.id, state: 'cooling', cycleId: randomUUID(), round: 1, totalDegraded: 1, totalRecovered: 0, cooldownUntil: Date.now() - 1000, timeline: [] } })
  records.set('degrade-index', { schema_version: 1, version: 1, value: { accountIds: [degradeManual.id, degradeAuto.id], lastGroupScanAt: Date.now() } })
  const degradeManualRes = await request('degrade-action', { accountId: degradeManual.id, action: 'trigger_now', requestId: randomUUID() })
  assert.equal(degradeManualRes.status, 200, JSON.stringify(degradeManualRes))
  const degradeManualJob = job(degradeManual.id)
  assert.equal(degradeManualJob.automatic, false)
  const degradeManualDone = await finish(degradeManual.id)
  assert.equal(degradeManualDone.status, 'success', degradeManualDone.message)
  assert.equal(degradeManual.enabled, false)
  assert.equal(records.get(`degrade-account/${degradeManual.id}`).value.state, 'rechecking')
  assert.equal(records.get(`degrade-account/${degradeManual.id}`).value.recheckJobId, `recheck-${degradeManual.id}`)
  // 模拟任务离开队列后仍可从持久归档读取完整日志
  const archivedReqId = degradeManualJob.requestId
  queueState().jobs = queueState().jobs.filter(j => j.requestId !== archivedReqId)
  const logsRes = await request('logs')
  assert.equal(logsRes.status, 200)
  assert.ok(logsRes.value.entries.some(e => e.requestId === archivedReqId && e.source === 'archive' && e.degrade === true && e.logCount > 0))
  const detailRes = await request('log-detail', { requestId: archivedReqId })
  assert.equal(detailRes.status, 200)
  assert.ok(detailRes.value.logs.length > 0)
  const clearRes = await request('logs-clear', { confirmation: 'clear_logs' })
  assert.equal(clearRes.status, 200)
  assert.ok(clearRes.value.cleared >= 1)
  // 模拟冷却到期入队（含存量已排队的 automatic=true 闭环任务）且途中修改普通自动授权配置
  const legacyReq = `degrade-reauth-${randomUUID()}:${degradeAuto.id}`
  records.get(`degrade-account/${degradeAuto.id}`).value.state = 'reauthing'
  records.get(`degrade-account/${degradeAuto.id}`).value.reauthRequestId = legacyReq
  queueState().jobs.push({ requestId: legacyReq, accountId: degradeAuto.id, status: 'queued', step: 'queued', message: '', startedAt: null, finishedAt: null, kind: 'reauth', automatic: true, logs: [] })
  await request('config', { enabled: true, automation: { ...autoConfig, enabled: false, enabledOnly: true, statuses: ['error'] } })
  const degradeAutoDone = await finish(degradeAuto.id)
  assert.equal(degradeAutoDone.status, 'success', degradeAutoDone.message)
  assert.equal(degradeAuto.enabled, false)
  assert.equal(records.get(`degrade-account/${degradeAuto.id}`).value.state, 'rechecking')
  check('Degrade cycle manual and automatic reauth bypass normal automation filters, survive automation config saves, and stay disabled for recheck')

  await stop(); assert.equal(errors, ''); console.log(`Verified ${passed} protocol scenarios`)
} catch (error) { child?.kill(); console.error(error); process.exitCode = 1 }
