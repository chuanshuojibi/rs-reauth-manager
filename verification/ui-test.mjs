import { fileURLToPath } from 'node:url'
const { chromium } = await import(process.env.RS_REAUTH_PLAYWRIGHT_MODULE || 'playwright')
import assert from 'node:assert/strict'
import { createTheme, createThemeVars } from '../frontend/node_modules/@codex-proxy/ui/dist/theme/index.js'
import { mkdir, readFile } from 'node:fs/promises'
import { resolve, extname } from 'node:path'
const root = fileURLToPath(new URL('..', import.meta.url))
const pastedSecret = 'GEZDGNBVGY3TQOJQ'
const paste = (scope, label, value) => scope.getByLabel(label, { exact: true }).evaluate((element, text) => {
  const clipboardData = new DataTransfer()
  clipboardData.setData('text/plain', text)
  element.dispatchEvent(new ClipboardEvent('paste', { clipboardData, bubbles: true, cancelable: true }))
}, value)
// Production assets under an HTTP sandbox iframe, with an in-memory mock host only
await mkdir(resolve(root, '.cache/reauth-ui'), { recursive: true })
const browser = await chromium.launch({ headless: true, ...(process.env.RS_REAUTH_CHROMIUM ? { executablePath: process.env.RS_REAUTH_CHROMIUM } : {}), args: ['--no-sandbox'] })
try {
  for (const width of [1440, 390]) {
    const page = await browser.newPage({ viewport: { width, height: 1000 } })
    const errors = []
    page.on('pageerror', e => errors.push(e.message))
    await page.addInitScript(tokens => {
      document.addEventListener('DOMContentLoaded', () => { for (const [key, value] of Object.entries(tokens)) document.documentElement.style.setProperty(key, value) })
      let enabled = true, jobs = []
      const scheduling = { enableAfterReauth: false, enableAfterLogoutReauth: false, enableAfterReviewReauth: false, enableAfterFreeFallback: false, enableAfterWorkspaceChange: false }
      const emailRecords = [], emailSecrets = new Map()
      window.__emailRecords = emailRecords
      let emailSuffix = '', omniMailHost = '', omniMailTimeoutSeconds = 5
      let automation = { enabled: false, intervalMinutes: 15, cooldownMinutes: 1440, retryCount: 0, allGroups: true, groupIds: [], includeUngrouped: true, statuses: ['error'], allPlans: true, plans: [], enabledOnly: true }
      const account = { id: 'fixture', name: 'fixture', email: 'fixture@example.com', enabled: true, planType: 'free', status: 'error', accessTokenExpiresAt: null, proxy: null, notesValid: true, groups: [{ id: 'g1', name: '测试组' }, { id: 'g2', name: '共享组' }] }
      const accounts = [account, { ...account, id: 'second', email: 'second@example.com', status: 'quota_paused', groups: [{ id: 'g2', name: '共享组' }] }, { ...account, id: 'ungrouped', email: 'ungrouped@example.com', groups: [] }]
      window.__calls = []
      window.codexProxyPlugin = { version: 2, theme: 'light', async request(input) {
        window.__calls.push(input)
        const data = input.body ? JSON.parse(input.body) : {}
        let result
        if (input.path === 'api/accounts') result = { accounts }
        else if (input.path === 'api/jobs') result = { jobs, enabled, automation, ...scheduling }
        else if (input.path === 'api/email-changes') result = { records: emailRecords }
        else if (input.path === 'api/email-settings') {
          if (input.method === 'POST') emailSuffix = data.emailSuffix
          if (input.method === 'POST' && data.omniMailHost !== undefined) omniMailHost = data.omniMailHost
          if (input.method === 'POST' && data.omniMailTimeoutSeconds !== undefined) omniMailTimeoutSeconds = data.omniMailTimeoutSeconds
          result = { emailSuffix, omniMailHost, omniMailTimeoutSeconds }
        }
        else if (input.path === 'api/omnimail-session') {
          if (data.action === 'status') result = { site: '' }
          else if (data.action === 'code') result = { code: emailRecords.some(r => r.requestId === data.requestId && r.sourceAccountId === 'fixture') ? '123456' : '' }
          else throw new Error('Unexpected OmniMail action')
        }
        else if (input.path === 'api/omnimail-check') {
          if (data.host !== 'mail.example' || data.timeoutSeconds !== 6) throw new Error('Unexpected API address or timeout')
          result = data.accessToken || data.login ? { domains: ['custom.example', 'other.example'] } : { mailRefreshInterval: 30 }
        }
        else if (input.path === 'api/email-begin') {
          emailRecords.push({ requestId: data.requestId, sourceAccountId: data.sourceAccount?.id, email: data.email, newEmail: data.newEmail, status: 'running', step: 'email_code', message: '换绑验证码已发送，请输入新邮箱收到的验证码', createdAt: Date.now(), hasCredentials: false, logs: Array.from({ length: 60 }, (_, i) => ({ at: i + 1, message: `阶段 ${i} · 收到响应 · HTTP 200 · 耗时 ms 123` })) })
          emailSecrets.set(data.requestId, `${data.newEmail}----${data.password}----${data.totpSecret}`)
          result = { records: emailRecords }
        }
        else if (input.path === 'api/email-code') {
          const record = emailRecords.find(r => r.requestId === data.requestId)
          record.status = 'success'; record.step = 'email_verify'; record.message = '邮箱换绑成功，新邮箱、原密码与原 2FA 密钥已保存'; record.hasCredentials = true
          result = { records: emailRecords }
        }
        else if (input.path === 'api/email-reveal') result = { credentials: emailSecrets.get(data.requestId) }
        else if (input.path === 'api/email-delete') {
          emailRecords.splice(emailRecords.findIndex(r => r.requestId === data.requestId), 1); emailSecrets.delete(data.requestId)
          result = { records: emailRecords }
        }
        else if (input.path === 'api/config') {
          if (window.__failConfig) throw new Error('保存开关失败')
          enabled = data.enabled
          if (data.automation) automation = data.automation
          for (const key of Object.keys(scheduling)) if (typeof data[key] === 'boolean') scheduling[key] = data[key]
          if (!enabled) for (const j of jobs) { j.status = 'cancelled'; j.finishedAt = 2 }
          result = { enabled, automation, ...scheduling }
        }
        else if (input.path === 'api/logout') {
          jobs.push(...data.accountIds.map(id => ({ requestId: `${data.requestId}:${id}`, accountId: id, kind: 'logout', status: 'queued', step: 'queued', message: '', startedAt: null, finishedAt: null }))); result = { jobs }
        }
        else if (input.path === 'api/submit') {
          jobs = [{ requestId: `${data.requestId}:fixture`, accountId: 'fixture', status: 'queued', step: 'queued', message: '', startedAt: null, finishedAt: null }]
          result = { jobs }
        }
        else if (input.path === 'api/options') result = { groups: [{ id: 'g1', name: '测试组' }], proxies: [{ id: 'p1', name: '测试代理', endpoint: 'http://127.0.0.1:21001', enabled: true, hasAuthentication: true, accountCount: 0 }] }
        else if (input.path === 'api/import' && data.changeRequestId) {
          const change = emailRecords.find(r => r.requestId === data.changeRequestId && r.status === 'success')
          if (data.repairJobId) {
            const pending = jobs.find(j => j.requestId === data.repairJobId && j.status === 'review')
            Object.assign(pending, { status: 'success', step: 'success', message: '已核对登录备注' })
            account.notesValid = true
          } else if (window.__legacyMerge) {
            account.email = change.newEmail
            account.notesValid = false
            jobs.push({ requestId: data.requestId + ':import', changeRequestId: data.changeRequestId, label: change.newEmail, accountId: account.id, kind: 'import', status: 'review', step: 'review', message: '确认 CPR 创建了独立的新账号记录失败', startedAt: Date.now(), finishedAt: Date.now() })
          } else {
            jobs.push({ requestId: data.requestId + ':import', changeRequestId: data.changeRequestId, label: change.newEmail, accountId: 'new-account', kind: 'import', status: 'success', step: 'success', message: '已核对导入配置', startedAt: Date.now(), finishedAt: Date.now() })
          }
          result = { jobs }
        }
        else if (input.path === 'api/import') {
          jobs.push({ requestId: `${data.requestId}:import`, label: data.email, accountId: '', kind: 'import', status: 'running', logs: Array.from({ length: 40 }, (_, i) => ({ at: 1, message: '阶段 ' + i })), step: 'import_phone', message: '', startedAt: 1, finishedAt: null }); result = { jobs }
        }
        else if (input.path === 'api/import-phone') {
          const job = jobs.find(j => j.requestId === data.requestId)
          if (data.action === 'send' && !data.attempt) {
            job.smsError = '发送短信验证码：手机号格式无效（最后响应 HTTP 400）'
            job.phoneAttempt = 1
          } else if (data.action === 'send') {
            delete job.smsError
            delete job.phoneAttempt
            job.step = 'import_sms_code'
          }
          else Object.assign(job, { accountId: 'imported-account', status: 'success', step: 'success', message: '账号已导入 CPR，参数校验通过', finishedAt: 2, logs: [{ at: 1, message: '授权确认 · 收到响应 · HTTP 200' }] })
          result = { ok: true }
        }
        else if (input.path === 'api/import-batch') {
          jobs.push(...data.accounts.map((a, i) => ({ requestId: `${data.requestId}:import:${i}`, label: a.email, accountId: `batch-account-${i}`, kind: 'import', status: 'success', step: 'success', message: '账号已导入 CPR，参数校验通过', startedAt: 1, finishedAt: 2 }))); result = { jobs }
        }
        else if (input.path === 'api/tick') {
          for (const j of jobs.filter(j => j.kind === 'logout' && j.status === 'queued')) { j.status = 'success'; j.step = 'logged_out'; j.message = '上游已确认退出所有登录，已停止调度'; j.startedAt = 1; j.finishedAt = 2; j.logs = [{ at: 1, message: '退出所有登录 · 发起请求 · POST' }, { at: 2, message: '退出所有登录 · 收到响应 · HTTP 200' }]; accounts.find(a => a.id === j.accountId).enabled = false }
          result = { ok: true }
        }
        else throw Error('Unexpected route')
        return { status: 200, contentType: 'application/json', body: new TextEncoder().encode(JSON.stringify(result)).buffer }
      } }
    }, { ...createThemeVars(createTheme({ scheme: 'light' }).tokens), '--z-font-family': 'system-ui, sans-serif', '--z-font-family-code': 'monospace' })
    await page.route('http://plugin.test/**', async route => {
      const url = new URL(route.request().url())
      if (url.pathname === '/host.html') return route.fulfill({ contentType: 'text/html', body: '<iframe src="/" sandbox="allow-scripts" style="width:100%;height:970px;border:0"></iframe>' })
      const file = resolve(root, 'frontend/dist', url.pathname === '/' ? 'index.html' : '.' + url.pathname)
      await route.fulfill({ body: await readFile(file), contentType: { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css' }[extname(file)] })
    })
    await page.goto('http://plugin.test/host.html')
    const scope = page.frameLocator('iframe')
    const child = page.frames().find(f => f !== page.mainFrame())
    await scope.getByText('插件已开启', { exact: true }).waitFor()
    await scope.getByText('直连（不使用代理）', { exact: true }).first().waitFor()
    await scope.getByText('额度暂停', { exact: true }).first().waitFor()
    if (process.argv.includes('--import-only')) {
      await verifyImport(page, scope, child, width, errors)
      await page.close()
      continue
    }
    const changeButton = scope.getByRole('button', { name: '换绑 fixture@example.com', exact: true })
    const changeDialog = scope.getByRole('dialog', { name: '账户邮箱换绑', exact: true })
    const frame = page.locator('iframe')
    await frame.evaluate(e => { e.style.height = '3200px' })
    await changeButton.click()
    await changeDialog.getByText(/请先在.*保存邮箱后缀/).waitFor()
    for (const y of [450, 1300]) {
      await page.evaluate(y => window.scrollTo(0, y), y)
      const center = page.viewportSize().height / 2
      const frameBox = await frame.boundingBox()
      await child.waitForFunction(expected => {
        const rect = document.querySelector('[role=dialog]').getBoundingClientRect()
        return Math.abs(rect.top + rect.height / 2 - expected) < 2
      }, center - frameBox.y, { timeout: 3000 })
      const box = await changeDialog.boundingBox()
      assert.ok(Math.abs(box.y + box.height / 2 - center) < 2, JSON.stringify(box))
    }
    await page.locator('iframe').evaluate(e => { e.style.height = '970px' })
    await page.evaluate(() => window.scrollTo(0, 0))
    assert.equal(await child.evaluate(() => window.__calls.filter(c => c.path === 'api/email-begin').length), 0)
    await changeDialog.getByRole('button', { name: '关闭窗口' }).click()
    await changeDialog.waitFor({ state: 'hidden' })
    const directReauth = scope.getByRole('button', { name: '重新授权 fixture@example.com', exact: true })
    assert.equal(await directReauth.isEnabled(), true)
    await directReauth.click()
    const reauthDialog = scope.getByRole('dialog', { name: '确认重新授权', exact: true })
    await reauthDialog.getByRole('button', { name: '取消', exact: true }).click()
    assert.equal(await child.evaluate(() => window.__calls.filter(c => c.path === 'api/submit').length), 0)
    for (const scheme of ['dark', 'light']) {
      const colors = await child.evaluate(({ scheme, tokens }) => {
        for (const [key, value] of Object.entries(tokens)) document.documentElement.style.setProperty(key, value)
        window.codexProxyPlugin.theme = scheme
        window.dispatchEvent(new Event('codex-proxy-themechange'))
        const root = document.documentElement
        const text = getComputedStyle(root).getPropertyValue('--z-color-text').trim()
        const probe = document.createElement('span')
        probe.style.color = text
        document.body.append(probe)
        const expected = getComputedStyle(probe).color
        probe.remove()
        return { theme: root.dataset.theme, text, expected, actual: getComputedStyle(root).color }
      }, { scheme, tokens: createThemeVars(createTheme({ scheme }).tokens) })
      assert.equal(colors.theme, scheme)
      assert.ok(colors.text)
      assert.equal(colors.actual, colors.expected, `Host ${scheme} theme must reach plugin styles`)
    }
    const chooseGroup = async label => {
      await scope.getByRole('combobox', { name: '账号分组筛选', exact: true }).click()
      await scope.getByRole('option', { name: label, exact: true }).click()
    }
    await chooseGroup('测试组（1）')
    assert.equal(await scope.locator('.accounts-page').getByText('fixture@example.com', { exact: true }).count(), 1)
    assert.equal(await scope.locator('.accounts-page').getByText('second@example.com', { exact: true }).count(), 0)
    await chooseGroup('共享组（2）')
    assert.equal(await scope.locator('.accounts-page').getByText('fixture@example.com', { exact: true }).count(), 1)
    assert.equal(await scope.locator('.accounts-page').getByText('second@example.com', { exact: true }).count(), 1)
    await chooseGroup('未分组（1）')
    assert.equal(await scope.locator('.accounts-page').getByText('ungrouped@example.com', { exact: true }).count(), 1)
    assert.equal(await scope.locator('.accounts-page').getByText('fixture@example.com', { exact: true }).count(), 0)
    await chooseGroup('全部分组（3）')
    const logoutButton = scope.getByRole('button', { name: '退出所有登录 fixture@example.com', exact: true })
    await logoutButton.click()
    const dialog = scope.getByRole('dialog', { name: '确认退出所有登录', exact: true })
    await dialog.getByRole('button', { name: '取消', exact: true }).click()
    assert.equal(await child.evaluate(() => window.__calls.filter(c => c.path === 'api/logout').length), 0)
    await logoutButton.click()
    await dialog.getByRole('button', { name: '确认退出并停止调度', exact: true }).click()
    await scope.getByText('已退出', { exact: true }).first().waitFor()
    await dialog.waitFor({ state: 'hidden' })
    const logoutBody = await child.evaluate(() => JSON.parse(window.__calls.find(c => c.path === 'api/logout').body))
    assert.deepEqual(logoutBody.accountIds, ['fixture']); assert.equal(logoutBody.confirmation, 'logout_all_and_disable')
    assert.deepEqual(Object.keys(logoutBody).sort(), ['accountIds', 'confirmation', 'requestId'])
    const actionCell = logoutButton.locator('xpath=ancestor::td')
    const actions = actionCell.getByRole('button')
    assert.equal(await actions.count(), 4)
    const [cellBounds, ...actionBounds] = await Promise.all([actionCell.boundingBox(), ...(await actions.all()).map(action => action.boundingBox())])
    for (const action of actionBounds) {
      assert.ok(Math.abs(action.y + action.height / 2 - actionBounds[0].y - actionBounds[0].height / 2) < 2, 'Account actions must share a row')
      assert.ok(action.x >= cellBounds.x - 1 && action.x + action.width <= cellBounds.x + cellBounds.width + 1, 'Account actions must fit within the cell')
    }
    await scope.getByRole('button', { name: '查看日志', exact: true }).first().click()
    const logDialog = scope.getByRole('dialog', { name: '任务详细日志', exact: true })
    const logText = logDialog.getByLabel('任务详细日志', { exact: true })
    await logText.waitFor()
    assert.match(await logText.innerText(), /收到响应.*HTTP 200/)
    await logText.click(); await page.keyboard.press('Escape'); await logDialog.waitFor({ state: 'hidden' })
    await page.screenshot({ path: resolve(root, `.cache/reauth-ui/accounts-${width}.png`), fullPage: true, animations: 'disabled' })
    await scope.getByRole('button', { name: '参数配置', exact: true }).click()
    await scope.getByRole('button', { name: '保存配置', exact: true }).waitFor()
    const toggleSize = await scope.getByRole('switch', { name: '开启自动重新授权', exact: true }).locator('..').boundingBox()
    assert.ok(toggleSize.width < 250, `Switch stretched: ${toggleSize.width}`)
    await scope.getByRole('switch', { name: '开启自动重新授权', exact: true }).locator('..').click()
    await scope.getByRole('checkbox', { name: '全部分组（包含未分组）', exact: true }).locator('..').click()
    await scope.getByRole('checkbox', { name: '测试组', exact: true }).locator('..').click()
    await scope.getByRole('checkbox', { name: '未分组', exact: true }).locator('..').click()
    await scope.getByRole('checkbox', { name: '全部订阅', exact: true }).locator('..').click()
    await scope.getByRole('checkbox', { name: 'Free', exact: true }).locator('..').click()
    await scope.getByRole('spinbutton', { name: '扫描间隔（分钟）', exact: true }).fill('30')
    await scope.getByLabel('同一账号冷却时间（分钟）', { exact: true }).fill('1')
    await scope.getByLabel('网络重试次数', { exact: true }).fill('2')
    const rules = {
      enableAfterReauth: '普通停用账号', enableAfterLogoutReauth: '此前已退出登录',
      enableAfterReviewReauth: '历史待核对账号', enableAfterFreeFallback: '退回 Free',
      enableAfterWorkspaceChange: '强制更换工作区'
    }
    const ruleSwitch = key => scope.getByRole('switch', { name: rules[key], exact: true })
    const saveConfig = scope.getByRole('button', { name: '保存配置', exact: true })
    const saveRules = async selected => {
      await saveConfig.click()
      await scope.getByText('配置已保存', { exact: true }).waitFor()
      const saved = await child.evaluate(() => JSON.parse(window.__calls.filter(c => c.path === 'api/config').at(-1).body))
      for (const key of Object.keys(rules)) assert.equal(saved[key], selected.includes(key))
      return saved
    }
    for (const key of Object.keys(rules)) assert.equal(await ruleSwitch(key).isChecked(), false)
    await ruleSwitch('enableAfterLogoutReauth').press('Space')
    const savedSettings = await saveRules(['enableAfterLogoutReauth'])
    assert.ok(await child.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth + 1))
    const savedConfig = savedSettings.automation
    assert.deepEqual(savedConfig, { enabled: true, intervalMinutes: 30, cooldownMinutes: 1, retryCount: 2, allGroups: false, groupIds: ['g1'], includeUngrouped: false, statuses: ['error'], allPlans: false, plans: ['free'], enabledOnly: true })
    await child.evaluate(() => window.scrollTo(0, 0))
    await page.screenshot({ path: resolve(root, `.cache/reauth-ui/config-${width}.png`), fullPage: true })
    await scope.getByRole('button', { name: '账号重新授权', exact: true }).click()
    await scope.getByRole('button', { name: '参数配置', exact: true }).click()
    await ruleSwitch('enableAfterLogoutReauth').waitFor()
    for (const key of Object.keys(rules)) {
      assert.equal(await ruleSwitch(key).isChecked(), key === 'enableAfterLogoutReauth')
      await ruleSwitch(key).press('Space')
    }
    await saveRules(Object.keys(rules).filter(key => key !== 'enableAfterLogoutReauth'))
    console.log(`PASS group filters, logout confirmation and reauth scheduling configuration at ${width}px`)
    const mailAddress = scope.getByLabel('OmniMail API 地址', { exact: true })
    const mailToken = scope.getByLabel('OmniMail Access Token', { exact: true })
    await mailAddress.fill('https://MAIL.example/api/')
    await scope.getByLabel('OmniMail 请求超时').fill('6')
    await scope.getByRole('button', { name: '测试连接', exact: true }).click()
    await scope.getByText(/公开接口连接成功.*30/).waitFor()
    await scope.getByLabel('OmniMail 登录邮箱').fill('admin@mail.example')
    await scope.getByLabel('OmniMail 邮箱密码').fill(' mail password ')
    await scope.getByLabel('OmniMail 设备名称').fill('Example')
    await scope.getByLabel('OmniMail MFA 验证码').fill('123456')
    await scope.getByRole('button', { name: '登录并读取可用域名' }).click()
    await scope.getByText('授权已保存，请确认收件域名并保存邮箱配置').waitFor()
    assert.deepEqual(await child.evaluate(() => JSON.parse(window.__calls.filter(c => c.path === 'api/omnimail-check').at(-1).body).login),
      { email: 'admin@mail.example', password: ' mail password ', deviceName: 'Example', mfaCode: '123456' })
    assert.equal(await scope.getByLabel('OmniMail 邮箱密码').inputValue(), '')
    assert.equal(await scope.getByLabel('OmniMail MFA 验证码').inputValue(), '')
    await scope.getByRole('radio', { name: 'Access Token' }).click()
    await mailToken.fill('om_rt_invalid')
    await scope.getByRole('button', { name: '读取可用域名' }).click()
    await scope.getByText(/请填写以 om_at_/).waitFor()
    assert.equal(await mailToken.inputValue(), '')
    assert.equal(await child.evaluate(() => window.__calls.filter(c => c.path === 'api/omnimail-check').length), 2)
    await mailToken.fill('om_at_fixture')
    await scope.getByRole('button', { name: '读取可用域名' }).click()
    await scope.getByRole('combobox', { name: '已启用的域名' }).click()
    await scope.getByRole('option', { name: 'custom.example', exact: true }).click()
    assert.equal(await mailToken.inputValue(), '')
    assert.equal(await scope.getByLabel('收件域名', { exact: true }).inputValue(), 'custom.example')
    await scope.getByRole('button', { name: '保存邮箱配置' }).click()
    await scope.getByText('邮箱配置已保存', { exact: true }).waitFor()
    assert.deepEqual(await child.evaluate(() => JSON.parse(window.__calls.find(c => c.path === 'api/email-settings' && c.method === 'POST').body)), { emailSuffix: 'custom.example', omniMailHost: 'mail.example', omniMailTimeoutSeconds: 6 })
    assert.ok(await child.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth + 1))
    console.log(`PASS OmniMail API test, temporary token, receiving domain selection and persistence at ${width}px`)
    await verifyImport(page, scope, child, width, errors)
    await scope.getByRole('button', { name: '账户邮箱换绑', exact: true }).click()
    await scope.getByRole('button', { name: '登录并发送换绑验证码', exact: true }).waitFor({ state: 'visible' })
    assert.equal(await scope.getByLabel('换绑原邮箱', { exact: true }).inputValue(), '')
    await scope.getByText(/OmniMail 站点.*mail.example/).waitFor()
    assert.equal(await scope.getByLabel('换绑邮箱后缀', { exact: true }).inputValue(), 'custom.example')
    await page.screenshot({ path: resolve(root, `.cache/reauth-ui/email-${width}.png`), animations: 'disabled' })
    await scope.getByLabel('换绑邮箱后缀', { exact: true }).fill(' @BB.COM ')
    await scope.getByRole('button', { name: '保存邮箱后缀', exact: true }).click()
    await scope.getByText('邮箱后缀已保存为 bb.com', { exact: true }).waitFor()
    await scope.getByLabel('换绑原邮箱', { exact: true }).fill('abc@icloud.com')
    assert.equal(await scope.getByLabel('换绑新邮箱', { exact: true }).inputValue(), 'abc@bb.com')
    await scope.getByRole('button', { name: '账号重新授权', exact: true }).click()
    await scope.getByRole('button', { name: '账户邮箱换绑', exact: true }).click()
    await scope.getByLabel('换绑邮箱后缀', { exact: true }).waitFor()
    await scope.getByLabel('换绑原邮箱', { exact: true }).fill('abc+tag@icloud.com')
    await scope.getByText('已保存：bb.com', { exact: true }).waitFor()
    assert.equal(await scope.getByLabel('换绑新邮箱', { exact: true }).inputValue(), 'abc+tag@bb.com')
    await paste(scope, '粘贴换绑登录资料', `old@example.com---- private password ----${pastedSecret}`)
    assert.equal(await scope.getByLabel('换绑原邮箱', { exact: true }).inputValue(), 'old@example.com')
    assert.equal(await scope.getByLabel('换绑账号密码', { exact: true }).inputValue(), ' private password ')
    assert.equal(await scope.getByLabel('换绑新邮箱', { exact: true }).inputValue(), 'old@bb.com')
    await scope.getByLabel('换绑新邮箱', { exact: true }).fill('new@example.com')
    await scope.getByRole('combobox', { name: '换绑代理选择', exact: true }).click()
    await scope.getByRole('option', { name: '测试代理 · http://127.0.0.1:21001', exact: true }).click()
    await scope.getByRole('combobox', { name: '换绑代理选择', exact: true }).click()
    await scope.getByRole('option', { name: '手动输入代理', exact: true }).click()
    await scope.getByLabel('换绑 IP 代理', { exact: true }).fill('socks5://fixture:pass@127.0.0.1:21001')
    await scope.getByRole('button', { name: '登录并发送换绑验证码', exact: true }).click()
    await scope.getByLabel('邮箱验证码', { exact: true }).waitFor()
    const changeBody = await child.evaluate(() => JSON.parse(window.__calls.find(c => c.path === 'api/email-begin').body))
    assert.equal(changeBody.newEmail, 'new@example.com'); assert.equal(changeBody.proxyUrl, 'socks5://fixture:pass@127.0.0.1:21001')
    await scope.getByRole('button', { name: '账号重新授权', exact: true }).click()
    await scope.getByRole('button', { name: '账户邮箱换绑', exact: true }).click()
    await scope.getByLabel('邮箱验证码', { exact: true }).fill('445566')
    await scope.getByRole('button', { name: '确认换绑并保存资料', exact: true }).click()
    await scope.getByText('换绑成功 ·', { exact: false }).first().waitFor()
    assert.equal(await scope.getByLabel('换绑账号密码', { exact: true }).inputValue(), '')
    assert.equal(await scope.getByLabel('换绑账号 2FA 密钥', { exact: true }).inputValue(), '')
    assert.ok(!(await scope.getByRole('region', { name: '账户邮箱换绑', exact: true }).innerText()).includes('private password'))
    assert.equal(await child.evaluate(() => window.__calls.filter(c => c.path === 'api/email-reveal').length), 0)
    const panelLayout = await child.evaluate(() => {
      const panels = [...document.querySelectorAll('.email-panel')].map(e => e.getBoundingClientRect().toJSON())
      const form = document.querySelector('.email-form-column').getBoundingClientRect().toJSON()
      const scrolls = [...document.querySelectorAll('.email-panel-scroll')].map(e => ({ height: e.clientHeight, scroll: e.scrollHeight, overflow: getComputedStyle(e).overflowY }))
      const config = document.querySelector('.email-config').getBoundingClientRect().toJSON()
      return { panels, form, scrolls, config }
    })
    assert.equal(panelLayout.panels.length, 2)
    assert.ok(panelLayout.panels.every(p => p.height > 390 && p.height < 500))
    assert.equal(panelLayout.scrolls[0].overflow, 'auto'); assert.ok(panelLayout.scrolls[0].scroll > panelLayout.scrolls[0].height)
    if (width === 1440) {
      assert.ok(panelLayout.panels[0].x > panelLayout.form.x)
      assert.ok(panelLayout.panels[0].width <= 430)
      assert.ok(panelLayout.config.x > panelLayout.panels[0].right)
      assert.ok(Math.abs(panelLayout.config.y - panelLayout.panels[0].y) < 2)
    } else assert.ok(panelLayout.config.y > panelLayout.panels[1].bottom)
    assert.ok(await child.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth + 1))
    await child.evaluate(() => { const r = window.__emailRecords[0]; window.__emailRecords.push({ ...r, requestId: 'older-attempt', status: 'failed', hasCredentials: false, createdAt: r.createdAt - 1000, logs: [{ at: 1, message: '历史失败阶段 · HTTP 403' }] }) })
    await scope.getByRole('button', { name: '刷新记录', exact: true }).click()
    assert.equal(await scope.getByLabel('换绑记录列表', { exact: true }).locator('article').count(), 1)
    await scope.getByRole('combobox', { name: 'old@example.com 的尝试记录', exact: true }).click()
    await scope.getByRole('option', { name: /未完成/ }).click()
    await scope.getByText('历史失败阶段 · HTTP 403', { exact: false }).waitFor()
    await scope.getByRole('button', { name: '删除记录', exact: true }).click()
    await scope.getByRole('dialog', { name: '删除换绑记录', exact: true }).getByRole('button', { name: '确认删除', exact: true }).click()
    await scope.getByRole('button', { name: '查看已保存资料', exact: true }).click()
    assert.equal(await scope.getByLabel('已保存换绑资料', { exact: true }).inputValue(), `new@example.com---- private password ----${pastedSecret}`)
    await scope.getByRole('button', { name: '隐藏资料', exact: true }).click()
    await scope.getByRole('button', { name: '删除记录', exact: true }).click()
    await scope.getByRole('dialog', { name: '删除换绑记录', exact: true }).getByRole('button', { name: '确认删除', exact: true }).click()
    await scope.getByText('暂无换绑记录', { exact: true }).waitFor()
    await scope.getByLabel('换绑邮箱后缀', { exact: true }).fill('')
    await scope.getByRole('button', { name: '保存邮箱后缀', exact: true }).click()
    await scope.getByText('邮箱后缀已清除，新邮箱可手动填写', { exact: true }).waitFor()
    const emailSize = await child.evaluate(() => ({ width: document.documentElement.clientWidth, scroll: document.documentElement.scrollWidth }))
    assert.ok(emailSize.scroll <= emailSize.width + 1, JSON.stringify(emailSize)); assert.deepEqual(errors, [])
    console.log(`PASS email change paste, proxy, manual code, session resume, saved credential reveal/hide/delete at ${width}px`)

    await scope.getByLabel('换绑邮箱后缀', { exact: true }).fill('mail.example')
    await scope.getByRole('button', { name: '保存邮箱后缀', exact: true }).click()
    await scope.getByText('邮箱后缀已保存为 mail.example', { exact: true }).waitFor()
    await scope.getByRole('button', { name: '账号重新授权', exact: true }).click()
    const search = scope.getByLabel('搜索账号', { exact: true })
    await search.fill('fixture')
    await changeButton.click()
    await changeDialog.getByText(/沿用原账号代理.*直连/).waitFor()
    assert.equal(await changeDialog.getByLabel('换绑新邮箱', { exact: true }).inputValue(), 'fixture@mail.example')
    assert.ok(await changeDialog.getByLabel('换绑新邮箱', { exact: true }).evaluate(e => e.readOnly))
    assert.equal(await changeDialog.getByLabel('换绑代理选择').count(), 0)
    assert.equal(await scope.locator('.email-side-column').count(), 0)
    assert.equal(await changeDialog.locator('input[type=password]').count(), 0)
    await changeDialog.getByText(/自动从原账号备注读取/).waitFor()
    await changeDialog.getByRole('button', { name: '登录并发送换绑验证码' }).click()
    await changeDialog.getByRole('log', { name: '换绑进度日志' }).waitFor()
    const begin = await child.evaluate(() => JSON.parse(window.__calls.filter(c => c.path === 'api/email-begin').at(-1).body))
    assert.deepEqual(begin.sourceAccount, { id: 'fixture', endpoint: '' })
    assert.ok(!('password' in begin || 'totpSecret' in begin))
    assert.equal(begin.proxyUrl, '')
    assert.equal(begin.outboundProxyId, '')
    await changeDialog.getByRole('button', { name: '关闭窗口' }).click()
    await changeDialog.waitFor({ state: 'hidden' })
    assert.equal(await search.inputValue(), 'fixture')
    await changeButton.click()
    await changeDialog.getByText(/已自动填入验证码/).waitFor()
    assert.equal(await changeDialog.getByLabel('邮箱验证码', { exact: true }).inputValue(), '123456')
    await changeDialog.getByRole('button', { name: '确认换绑并保存资料' }).click()
    await changeDialog.getByText('换绑成功', { exact: true }).waitFor()
    assert.equal(await changeDialog.locator('input[type=password]').count(), 0)
    if (width === 390) await child.evaluate(() => { window.__legacyMerge = true })
    await changeDialog.getByRole('button', { name: '确认导入并同步配置' }).click()
    await changeDialog.getByText(width === 390 ? /独立的新账号记录失败/ : /已核对导入配置/).waitFor()
    const imported = await child.evaluate(() => JSON.parse(window.__calls.filter(c => c.path === 'api/import').at(-1).body))
    assert.deepEqual(Object.keys(imported).sort(), ['changeRequestId', 'requestId'])
    if (width === 390) {
      await changeDialog.getByRole('button', { name: '关闭窗口' }).click()
      await changeDialog.waitFor({ state: 'hidden' })
      await scope.getByRole('button', { name: '换绑 fixture@mail.example', exact: true }).click()
      await changeDialog.getByRole('button', { name: '核对新邮箱并补写登录备注' }).click()
      await changeDialog.getByText(/已核对登录备注/).waitFor()
      const repair = await child.evaluate(() => JSON.parse(window.__calls.filter(c => c.path === 'api/import').at(-1).body))
      assert.equal(repair.repairJobId, imported.requestId + ':import')
    }
    await changeDialog.getByRole('button', { name: '关闭窗口' }).click()
    await changeDialog.waitFor({ state: 'hidden' })
    assert.equal(await search.inputValue(), 'fixture')
    assert.deepEqual(errors, [])
    console.log(`PASS account dialog, saved target, proxy lock, session resume and confirmed configuration import at ${width}px`)
    await page.close()
  }
} catch (error) { for (const p of browser.contexts().flatMap(c => c.pages())) { await p.screenshot({ path: resolve(root, '.cache/reauth-ui/failure.png'), fullPage: true }).catch(() => {}); console.log(await p.frames().at(-1).locator('body').innerText().catch(() => 'no page')) } throw error } finally { await browser.close() }

async function verifyImport(page, scope, child, width, errors) {
  await scope.getByRole('button', { name: '账号导入', exact: true }).click()
  const importer = scope.getByRole('region', { name: '账号导入', exact: true })
  const singleMode = importer.getByRole('radio', { name: '单个导入' })
  const batchMode = importer.getByRole('radio', { name: '批量导入' })
  const submit = importer.getByRole('button', { name: '登录并导入 CPR', exact: true })
  const email = importer.getByLabel('导入账号邮箱', { exact: true })
  const modelList = importer.getByLabel('导入账号模型列表')
  const modelSummary = importer.locator('summary').filter({ hasText: '模型权限' })
  const savedNotes = importer.getByRole('checkbox', { name: '将登录资料保存到 CPR 账号备注，供后续自动重新授权使用' })
  await submit.waitFor()
  const idlePhone = importer.locator('.import-phone[aria-disabled="true"]')
  async function checkIdlePhone() {
    await idlePhone.waitFor()
    assert.equal(await idlePhone.evaluate(el => getComputedStyle(el).filter), 'grayscale(1)')
    assert.ok(await idlePhone.getByLabel('导入验证手机号').isDisabled())
    assert.equal(await idlePhone.locator('button:enabled').count(), 0)
  }
  await checkIdlePhone()
  const submitSize = await submit.boundingBox()
  assert.ok(submitSize.height >= 44 && submitSize.width >= 44)
  assert.ok(await singleMode.isChecked())
  assert.equal(await importer.getByRole('radiogroup', { name: '导入方式' }).count(), 1)
  await page.screenshot({ path: resolve(root, `.cache/reauth-ui/import-form-${width}.png`), animations: 'disabled' })
  assert.ok(!await modelList.isVisible())
  if (width === 1440) {
    const optionsBox = await importer.locator('.import-options').boundingBox()
    const actionsBox = await importer.locator('.import-actions').boundingBox()
    assert.ok(actionsBox.x >= optionsBox.x + optionsBox.width)
  }
  const settings = importer.locator('button[aria-controls="import-options"]')
  if (width < 640) {
    assert.equal(await settings.getAttribute('aria-expanded'), 'false')
    await settings.click()
    assert.equal(await settings.getAttribute('aria-expanded'), 'true')
  }
  await singleMode.press('ArrowRight')
  assert.ok(await batchMode.isChecked())
  assert.ok(await importer.getByLabel('批量登录资料', { exact: true }).isVisible())
  await batchMode.press('ArrowLeft')
  await submit.click()
  assert.ok(await email.evaluate(el => el === document.activeElement))
  assert.equal(await email.getAttribute('aria-invalid'), 'true')
  assert.ok(await importer.getByRole('alert').filter({ hasText: '请填写邮箱' }).isVisible())
  assert.equal(await child.evaluate(() => window.__calls.filter(c => c.path === 'api/import').length), 0)
  await savedNotes.locator('..').click()
  assert.ok(await importer.getByLabel('导入账号备注', { exact: true }).isVisible())
  await savedNotes.locator('..').click()
  assert.equal(await importer.getByLabel('导入账号备注', { exact: true }).count(), 0)
  assert.ok(await scope.getByLabel('导入手机验证').isVisible())
  assert.equal(await scope.getByLabel('导入工作区 ID', { exact: true }).getAttribute('placeholder'), '留空默认使用返回列表中的首个工作区')
  assert.ok((await scope.getByLabel('导入账号模型列表').inputValue()).split('\n').includes('gpt-6.3-astra'))
  const pastedEmail = 'fixture+import@icloud.com', pastedPassword = 'fixture&password@@ value '
  assert.equal(await scope.getByRole('spinbutton', { name: '导入账号权重', exact: true }).inputValue(), '5')
  assert.equal(await scope.getByRole('switch', { name: '导入完成后启用调度', exact: true }).isChecked(), true)
  assert.equal(await scope.getByRole('checkbox', { name: '将登录资料保存到 CPR 账号备注，供后续自动重新授权使用', exact: true }).isChecked(), true)
  for (const label of ['粘贴登录资料', '导入账号邮箱']) {
    for (const [prefix, suffix] of [['', ''], ['', ' '], [' \r\n', '\r\n\t\u00a0']]) {
      await paste(scope, label, `${prefix}${pastedEmail}----${pastedPassword}----${pastedSecret}${suffix}`)
      assert.equal(await scope.getByLabel('导入账号邮箱', { exact: true }).inputValue(), pastedEmail)
      assert.equal(await scope.getByLabel('导入账号密码', { exact: true }).inputValue(), pastedPassword)
      assert.equal(await scope.getByLabel('导入账号 2FA 密钥', { exact: true }).inputValue(), pastedSecret)
      assert.equal(await scope.getByText('登录资料已填入，请核对后导入', { exact: true }).isVisible(), true)
    }
  }
  for (const invalid of [`${pastedEmail}----bad----not-base32!`, `${pastedEmail}----bad\npassword----${pastedSecret}`, `${pastedEmail}----bad----${pastedSecret}\r\nother@example.com----bad----${pastedSecret}`]) {
    await paste(scope, '粘贴登录资料', invalid)
    await scope.getByRole('alert').filter({ hasText: '粘贴格式无效' }).waitFor()
    assert.equal(await scope.getByLabel('导入账号密码', { exact: true }).inputValue(), pastedPassword)
  }
  await paste(scope, '粘贴登录资料', `${pastedEmail}----${pastedPassword}----${pastedSecret}`)
  assert.equal(await email.getAttribute('aria-invalid'), null)
  const originalModels = await modelList.inputValue()
  await modelSummary.click()
  await modelList.fill('abc,abc，def')
  assert.match(await modelSummary.innerText(), /仅允许 2 个模型/)
  await modelList.fill('')
  await modelSummary.click()
  if (width < 640) await settings.click()
  await submit.click()
  assert.ok(await modelList.isVisible())
  assert.ok(await modelList.evaluate(el => el === document.activeElement))
  assert.equal(await child.evaluate(() => window.__calls.filter(c => c.path === 'api/import').length), 0)
  await modelList.fill(originalModels)
  await importer.getByRole('spinbutton', { name: '导入账号权重' }).fill('101')
  if (width < 640) await settings.click()
  await submit.click()
  assert.ok(await importer.getByRole('spinbutton', { name: '导入账号权重' }).evaluate(el => el === document.activeElement))
  await importer.getByRole('spinbutton', { name: '导入账号权重' }).fill('5')
  await modelSummary.click()
  assert.equal(await importer.getByRole('alert').count(), 0)
  await scope.getByRole('checkbox', { name: '测试组', exact: true }).locator('..').click()
  assert.ok(await importer.getByText('已选 1 个', { exact: true }).isVisible())
  await scope.getByRole('combobox', { name: '导入账号出站代理', exact: true }).click()
  await scope.getByRole('option', { name: '测试代理 · http://127.0.0.1:21001', exact: true }).click()
  await scope.getByText('CPR 自动处理代理认证，无需绑定账号或填写密码').waitFor()
  assert.equal(await scope.getByLabel('代理密码', { exact: true }).count(), 0)
  const manualProxy = scope.getByRole('checkbox', { name: '本次登录手动填写代理认证' }).locator('..')
  await manualProxy.click()
  await scope.getByLabel('代理密码', { exact: true }).fill('discard-me')
  await manualProxy.click()
  await scope.getByRole('button', { name: '登录并导入 CPR', exact: true }).click()
  await importer.locator('.import-actions').getByText('导入任务已提交，可在下方查看进度', { exact: true }).waitFor()
  assert.equal(await scope.getByLabel('导入账号密码', { exact: true }).inputValue(), '')
  assert.equal(await scope.getByLabel('导入账号 2FA 密钥', { exact: true }).inputValue(), '')
  const imported = await child.evaluate(() => JSON.parse(window.__calls.find(c => c.path === 'api/import').body))
  assert.equal(imported.outboundProxyId, 'p1'); assert.equal(imported.loginProxyUrl, '')
  assert.equal(imported.email, pastedEmail); assert.equal(imported.password, pastedPassword); assert.equal(imported.totpSecret, pastedSecret)
  assert.equal(imported.settings.weight, 5); assert.equal(imported.settings.enabled, true); assert.equal(imported.workspaceId, '')
  assert.deepEqual(imported.settings.groupIds, ['g1']); assert.equal(imported.saveLoginNotes, true); assert.equal(imported.transport, 'prefer_websocket')
  const phone = scope.getByLabel('导入验证手机号')
  const sms = scope.getByLabel('六位短信验证码')
  const send = scope.getByRole('button', { name: '发送短信验证码' })
  await idlePhone.waitFor({ state: 'detached' })
  await phone.waitFor()
  assert.ok(await phone.isEnabled())
  const live = importer.getByLabel('实时导入日志')
  assert.equal(await importer.locator('#import-live-title').innerText(), '导入状态')
  assert.match(await live.locator('.log-warning').innerText(), /等待填写手机号/)
  assert.match(await live.innerText(), /阶段 39/)
  assert.ok(await live.evaluate(el => el.scrollTop > 0 && el.scrollHeight - el.clientHeight - el.scrollTop < 2))
  assert.equal(await importer.locator('.import-result').count(), 0)
  assert.equal(await sms.count(), 0)
  const actionCard = await importer.locator('.import-actions').boundingBox()
  const phoneCard = await importer.locator('.import-phone').boundingBox()
  assert.equal(actionCard.width, phoneCard.width)
  assert.ok(actionCard.y + actionCard.height <= phoneCard.y)
  const phoneBox = await phone.boundingBox(), emailBox = await scope.getByLabel('导入账号邮箱').boundingBox()
  assert.ok(width > 920 ? phoneBox.x > emailBox.x + emailBox.width : phoneBox.y < emailBox.y)
  assert.equal(await phone.inputValue(), '+')
  await phone.fill('')
  assert.equal(await phone.inputValue(), '')
  await phone.fill('1234')
  assert.equal(await send.isDisabled(), true)
  await phone.fill('+1 202 555 0123')
  await send.click()
  const rejected = scope.getByRole('alert').filter({ hasText: '手机号格式无效' })
  await rejected.waitFor()
  assert.match(await live.locator('.danger').innerText(), /手机号格式无效/)
  assert.match(await rejected.innerText(), /手机号格式无效.*HTTP 400/)
  assert.equal(await sms.count(), 0)
  assert.equal(await phone.inputValue(), '+')
  const retry = scope.getByRole('button', { name: '换号重试', exact: true })
  assert.equal(await retry.isDisabled(), true)
  await phone.fill('+1 202 555 0145')
  await retry.click()
  await sms.waitFor()
  assert.equal(await sms.inputValue(), '')
  assert.equal(await rejected.count(), 0)
  assert.equal(await phone.count(), 0)
  const verify = scope.getByRole('button', { name: '验证并继续导入' })
  await sms.fill('12345')
  assert.equal(await verify.isDisabled(), true)
  await sms.fill('012345')
  await verify.click()
  await sms.waitFor({ state: 'detached' })
  await checkIdlePhone()
  await importer.locator('.import-result').first().waitFor()
  assert.match(await live.innerText(), /暂无正在进行/)
  assert.equal(await importer.locator('.import-live + .import-history').count(), 1)
  const logBox = await importer.locator('.import-live').boundingBox()
  const historyBox = await importer.locator('.import-history').boundingBox()
  assert.equal(logBox.width, historyBox.width)
  assert.ok(logBox.y + logBox.height <= historyBox.y)
  assert.deepEqual(await child.evaluate(() => window.__calls.filter(c => c.path === 'api/import-phone').map(c => JSON.parse(c.body))), [
    { requestId: `${imported.requestId}:import`, action: 'send', value: '+12025550123' },
    { requestId: `${imported.requestId}:import`, action: 'send', value: '+12025550145', attempt: 1 },
    { requestId: `${imported.requestId}:import`, action: 'verify', value: '012345' }
  ])
  await scope.getByText('详细日志（1）', { exact: true }).click()
  const importLog = scope.getByLabel('任务详细日志', { exact: true })
  await importLog.waitFor(); assert.match(await importLog.innerText(), /授权确认.*HTTP 200/)
  assert.ok(!(await importLog.innerText()).includes(pastedPassword))
  await batchMode.click()
  const batchInput = scope.getByLabel('批量登录资料', { exact: true })
  const firstLine = `batch-first@example.com---- batch password ----${pastedSecret}`
  await batchInput.fill(`${firstLine}\ninvalid-row`)
  await scope.getByRole('button', { name: '批量登录并导入 CPR', exact: true }).click()
  await scope.getByRole('alert').filter({ hasText: '第 2 行格式无效' }).waitFor()
  assert.ok(await batchInput.evaluate(el => el === document.activeElement))
  assert.equal(await child.evaluate(() => window.__calls.filter(c => c.path === 'api/import-batch').length), 0)
  await batchInput.fill(`\r\n${firstLine}\r\n\r\nbatch-second@example.com----second-password----${pastedSecret}\n`)
  await scope.getByRole('button', { name: '批量登录并导入 CPR', exact: true }).click()
  await scope.getByText('2 个导入任务已排队，可在下方逐项查看进度', { exact: true }).waitFor()
  assert.equal(await batchInput.inputValue(), '')
  const batchPayload = await child.evaluate(() => JSON.parse(window.__calls.find(c => c.path === 'api/import-batch').body))
  assert.equal(batchPayload.accounts.length, 2); assert.equal(batchPayload.accounts[0].password, ' batch password ')
  assert.deepEqual(batchPayload.accounts.map(a => a.name), ['batch-first@example.com', 'batch-second@example.com'])
  for (const a of batchPayload.accounts) { assert.equal(a.workspaceId, ''); assert.deepEqual(a.settings.groupIds, ['g1']); assert.equal('line' in a, false) }
  await scope.getByText('batch-first@example.com', { exact: true }).waitFor()
  await scope.getByText('batch-second@example.com', { exact: true }).waitFor()
  assert.ok(!(await scope.getByRole('region', { name: '账号导入', exact: true }).innerText()).includes('batch password'))
  const size = await child.evaluate(() => ({ width: document.documentElement.clientWidth, scroll: document.documentElement.scrollWidth }))
  assert.ok(size.scroll <= size.width + 1, JSON.stringify(size)); assert.deepEqual(errors, [])
  await page.screenshot({ path: resolve(root, `.cache/reauth-ui/import-${width}.png`), fullPage: true })
  console.log(`PASS import layout, keyboard navigation, field feedback, payload and secret clearing at ${width}px`)
}
