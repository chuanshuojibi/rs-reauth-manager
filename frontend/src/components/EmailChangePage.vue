<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue'
import { ZButton } from '@codex-proxy/ui/button'
import { ZCard } from '@codex-proxy/ui/card'
import { ZCheckbox } from '@codex-proxy/ui/checkbox'
import { ZInput } from '@codex-proxy/ui/input'
import { ZTextarea } from '@codex-proxy/ui/textarea'
import { ZSelect } from '@codex-proxy/ui/select'
import { ZDialog } from '@codex-proxy/ui/dialog'
import { ZSegmented } from '@codex-proxy/ui/segmented'
import { ZSwitch } from '@codex-proxy/ui/switch'
import { centerInFrame } from '../utilities/centerInFrame'
import ChangedEmailImport from './ChangedEmailImport.vue'
import Notice from './Notice.vue'
import ProxyAuthFields from './ProxyAuthFields.vue'
import { api } from '../api'
import type { Account, AccountGroup, EmailChangeRecord, Job, ImportProxy } from '../types'
import { requestId } from '../utilities/requestId'
import { parseImportCredentials } from '../utilities/importCredentials'
import { displayTime, isActive, planLabel } from '../format'
import { emailWithSuffix, normalizeEmailSuffix } from '../utilities/emailSuffix'

const proxyAuth = ref<InstanceType<typeof ProxyAuthFields> | null>(null)
const props = defineProps<{ enabled: boolean; jobs: Job[]; sourceAccount?: Account }>()
const emit = defineEmits<{ submitted: [] }>()
const omniMailHost = ref('')
const authorizedMailSite = ref('')
const autoImportAfterChange = ref(false)
const autoSubmitCode = ref(true)
const autoSubmittedFor = ref('')
const defaultImportGroupIds = ref<string[]>([])
const groups = ref<AccountGroup[]>([])
const configPanel = ref<HTMLElement | null>(null)
const email = ref(props.sourceAccount?.email || ''), password = ref(''), secret = ref(''), newEmail = ref(''), proxy = ref(''), code = ref('')
const proxies = ref<ImportProxy[]>([]), proxyMode = ref(''), optionsLoaded = ref(false)
const selectedProxy = computed(() => proxies.value.find(p => p.id === proxyMode.value))
const proxyOptions = computed(() => [{ value: '', label: '直连' }, { value: 'manual', label: '手动输入代理' }, ...proxies.value.filter(p => p.enabled).map(p => ({ value: p.id, label: `${p.name} · ${p.endpoint}` }))])
watch(proxyMode, () => { proxy.value = '' })
const suffix = ref(''), settingsLoaded = ref(false), savedSuffix = ref(''), suffixMessage = ref('')
const targetMode = ref<'suffix' | 'icloud'>('suffix')
const savedTargetMode = ref<'suffix' | 'icloud'>('suffix')
const targetModeOptions = [
  { value: 'suffix', label: '自定义域名后缀' },
  { value: 'icloud', label: 'iCloud 随机隐藏邮箱' },
]
const aliasBusy = ref(false)
const aliasMessage = ref('')
const suffixPreview = computed(() => emailWithSuffix(email.value || 'abc@icloud.com', suffix.value))
watch([email, suffix, targetMode], ([currentEmail, currentSuffix, currentMode], [oldEmail, oldSuffix, oldMode]) => {
  if (currentMode === 'icloud') {
    if (oldMode === 'suffix' && newEmail.value === emailWithSuffix(oldEmail, oldSuffix)) newEmail.value = ''
    return
  }
  const generated = emailWithSuffix(currentEmail, currentSuffix)
  if (generated) newEmail.value = generated
  else if (newEmail.value === emailWithSuffix(oldEmail, oldSuffix)) newEmail.value = ''
}, { flush: 'sync' })
const records = ref<EmailChangeRecord[]>([]), busy = ref(false), loading = ref(false), ready = ref(false), error = ref('')
const revealed = ref(''), revealId = ref(''), deleteId = ref('')
const showDelete = computed({ get: () => !!deleteId.value, set: value => { if (!value) deleteId.value = '' } })
const attempts = ref<Record<string, string>>({})
const accounts = computed(() => {
  const groups = new Map<string, EmailChangeRecord[]>()
  for (const record of [...records.value].sort((a, b) => b.createdAt - a.createdAt)) {
    const key = record.email.toLowerCase()
    groups.set(key, [...(groups.get(key) || []), record])
  }
  return [...groups].map(([key, history]) => ({ key, history, record: history.find(r => r.requestId === attempts.value[key]) || history[0], saved: history.find(r => r.hasCredentials) }))
})
const savedAccounts = computed(() => accounts.value.filter(a => a.saved))
const trackedId = ref('')
const session = computed(() => records.value.find(r => ['running', 'verifying'].includes(r.status)))
const matchesSource = (record: EmailChangeRecord) =>
  record.sourceAccountId === props.sourceAccount?.id && record.email.toLowerCase() === email.value.toLowerCase()
function pendingRepair(record: EmailChangeRecord) {
  if (record.status !== 'success' || record.sourceAccountId !== props.sourceAccount?.id ||
      record.newEmail.toLowerCase() !== email.value.toLowerCase()) return false
  const job = [...props.jobs].reverse().find(j => j.kind === 'import' && j.changeRequestId === record.requestId)
  return job?.accountId === record.sourceAccountId && job?.status === 'review'
}
const active = computed(() => !props.sourceAccount || (session.value && matchesSource(session.value)) ? session.value : undefined)
const otherSession = computed(() => !!session.value && !active.value)
const result = computed(() => props.sourceAccount && !active.value
  ? records.value.find(r => r.requestId === trackedId.value || pendingRepair(r) ||
    (matchesSource(r) && ['success', 'review'].includes(r.status)))
  : undefined)
const progressRecord = computed(() => active.value || result.value)
const logPanel = ref<HTMLElement | null>(null)
watch(() => progressRecord.value?.logs?.at(-1)?.at, () => {
  if (logPanel.value) logPanel.value.scrollTop = logPanel.value.scrollHeight
}, { flush: 'post' })
watch(active, current => {
  if (current && props.sourceAccount) trackedId.value = current.requestId
}, { flush: 'sync' })
const syncError = ref('')
let revision = 0
watch(busy, value => { if (value) revision++ }, { flush: 'sync' })
const waiting = computed(() => active.value?.step === 'email_code' && active.value.status === 'running')
const mailStatus = ref('')
watch(() => waiting.value && props.enabled ? active.value?.requestId : undefined, (id, _, cleanup) => {
  code.value = ''
  mailStatus.value = ''
  if (!id) return
  if (!omniMailHost.value) {
    mailStatus.value = authorizedMailSite.value
      ? `已授权 OmniMail（${authorizedMailSite.value}），但未保存站点地址，请到“参数配置”点击“保存邮箱配置”`
      : '未配置 OmniMail 站点，请手动输入验证码'
    return
  }
  let cancelled = false
  let retry: ReturnType<typeof setTimeout> | undefined
  cleanup(() => { cancelled = true; clearTimeout(retry) })
  const deadline = Date.now() + 120000
  const stopped = () => cancelled || !!code.value || busy.value
  async function readCode(requestId: string) {
    if (cancelled || code.value) return
    mailStatus.value = '正在通过 OmniMail 获取验证码，也可手动输入'
    try {
      const result = await api.mailCode(requestId)
      if (stopped()) return
      if (result) {
        code.value = result
        if (autoSubmitCode.value && autoSubmittedFor.value !== requestId) {
          autoSubmittedFor.value = requestId
          mailStatus.value = `已自动获取验证码 ${result}，正在自动确认换绑…`
          void confirmCode()
        } else {
          mailStatus.value = '已自动填入验证码，请核对新邮箱后确认换绑'
        }
      } else if (Date.now() >= deadline) {
        mailStatus.value = '暂未收到匹配的验证码，请手动输入'
      } else {
        retry = setTimeout(() => readCode(requestId), 5000)
      }
    } catch (e) {
      if (!stopped()) mailStatus.value = (e as Error).message + '，可手动输入验证码'
    }
  }
  void readCode(id)
})
const stageTitle = computed(() => {
  if (!props.sourceAccount) return '当前换绑会话'
  if (waiting.value) return '等待邮箱验证码'
  if (active.value?.status === 'verifying') return '正在确认换绑'
  return active.value?.step === 'email_begin' ? '正在发送验证码' : '正在登录'
})
const targetError = computed(() => {
  if (!props.sourceAccount || !ready.value) return ''
  if (!props.sourceAccount.notesValid) return '请先将原账号备注更新为 原邮箱----密码----2FA 密钥，再刷新账号列表'
  if (savedTargetMode.value === 'icloud') return ''
  if (!savedSuffix.value) return '请先在“账户邮箱换绑 → 一键换绑配置”保存邮箱后缀，再重新打开窗口。'
  if (!newEmail.value || newEmail.value.length > 254 || newEmail.value.toLowerCase() === email.value.toLowerCase())
    return '当前后缀生成的新邮箱无效或与原邮箱相同，请修改一键换绑配置。'
  return ''
})
const queueActive = computed(() => props.jobs.some(isActive))
const statusLabels: Record<string, string> = { running: '进行中', verifying: '正在确认', success: '换绑成功', failed: '未完成', review: '需要核对', interrupted: '已中断', cancelled: '已取消' }
let timer: ReturnType<typeof setTimeout> | undefined
let disposed = false
let retryId = ''

function paste(event: ClipboardEvent) {
  if (props.sourceAccount) return
  const text = event.clipboardData?.getData('text/plain') || ''
  if (!text.includes('----')) return
  event.preventDefault()
  try {
    const rows = parseImportCredentials(text)
    if (rows.length !== 1) throw new Error('每次只能换绑一个账号')
    email.value = rows[0].email
    password.value = rows[0].password; secret.value = rows[0].totpSecret
    error.value = ''; retryId = ''
  } catch (e) { error.value = (e as Error).message }
}
async function refresh() {
  if (loading.value || busy.value) return
  const started = revision
  loading.value = true
  try {
    if (!settingsLoaded.value) {
      const [settings, site] = await Promise.all([api.emailSettings(), api.mailSite().catch(() => '')])
      if (disposed) return
      suffix.value = savedSuffix.value = settings.emailSuffix
      targetMode.value = savedTargetMode.value = settings.targetMode === 'icloud' ? 'icloud' : 'suffix'
      omniMailHost.value = settings.omniMailHost || ''
      autoImportAfterChange.value = !!settings.autoImportAfterChange
      autoSubmitCode.value = settings.autoSubmitCode !== false
      defaultImportGroupIds.value = settings.defaultImportGroupIds ? [...settings.defaultImportGroupIds] : []
      authorizedMailSite.value = site
      settingsLoaded.value = true
    }
    if (!props.sourceAccount && !optionsLoaded.value) {
      const opts = await api.options()
      proxies.value = opts.proxies
      groups.value = opts.groups
      optionsLoaded.value = true
    }
    if (disposed) return
    await api.tick()
    if (disposed || revision !== started) return
    const data = await api.emailChanges()
    if (!disposed && started === revision) {
      records.value = data.records
      if (props.sourceAccount && result.value && pendingRepair(result.value)) trackedId.value = result.value.requestId
      ready.value = true
      syncError.value = ''
    }
  } catch (e) { if (!disposed && started === revision) syncError.value = (e as Error).message }
  finally { loading.value = false }
}
async function syncAuthorizedSite() {
  if (busy.value || !authorizedMailSite.value) return
  busy.value = true; error.value = ''; suffixMessage.value = ''
  try {
    const settings = await api.saveEmailSettings(savedSuffix.value, authorizedMailSite.value, undefined, autoImportAfterChange.value, savedTargetMode.value)
    omniMailHost.value = settings.omniMailHost || authorizedMailSite.value
    suffixMessage.value = `已同步 OmniMail 站点：https://${omniMailHost.value}`
  } catch (e) { error.value = (e as Error).message }
  finally { busy.value = false }
}
async function saveSuffix() {
  if (busy.value || !settingsLoaded.value) return
  busy.value = true; error.value = ''; suffixMessage.value = ''
  try {
    const settings = await api.saveEmailSettings(normalizeEmailSuffix(suffix.value), undefined, undefined, autoImportAfterChange.value, targetMode.value)
    suffix.value = savedSuffix.value = settings.emailSuffix
    targetMode.value = savedTargetMode.value = settings.targetMode === 'icloud' ? 'icloud' : 'suffix'
    autoImportAfterChange.value = !!settings.autoImportAfterChange
    suffixMessage.value = settings.emailSuffix ? `换绑配置已保存（后缀 ${settings.emailSuffix}）` : '换绑配置已保存，邮箱后缀已清除'
  } catch (e) { error.value = (e as Error).message }
  finally { busy.value = false }
}
async function changeTargetMode(value: string | number) {
  const mode = value === 'icloud' ? 'icloud' : 'suffix'
  if (busy.value || !settingsLoaded.value || mode === savedTargetMode.value) return
  const prev = targetMode.value
  targetMode.value = mode
  busy.value = true; error.value = ''; suffixMessage.value = ''
  try {
    const settings = await api.saveEmailSettings(savedSuffix.value, undefined, undefined, autoImportAfterChange.value, mode)
    targetMode.value = savedTargetMode.value = settings.targetMode === 'icloud' ? 'icloud' : 'suffix'
    suffixMessage.value = mode === 'icloud' ? '已切换为 iCloud 随机隐藏邮箱模式' : '已切换为自定义域名后缀模式'
  } catch (e) {
    targetMode.value = prev
    error.value = (e as Error).message
  } finally { busy.value = false }
}
async function generateIcloudAlias() {
  if (busy.value || aliasBusy.value || !props.enabled || !authorizedMailSite.value) return
  aliasBusy.value = true; error.value = ''; aliasMessage.value = ''
  try {
    const created = await api.createIcloudAlias(email.value.trim() || undefined)
    newEmail.value = created
    aliasMessage.value = `已生成并预留随机隐藏邮箱：${created}`
  } catch (e) {
    error.value = (e as Error).message
  } finally { aliasBusy.value = false }
}
async function toggleAutoSubmitCode(value: boolean) {
  if (busy.value || !settingsLoaded.value) return
  const prev = autoSubmitCode.value
  autoSubmitCode.value = value
  busy.value = true; error.value = ''; suffixMessage.value = ''
  try {
    const settings = await api.saveEmailSettings(savedSuffix.value, undefined, undefined, autoImportAfterChange.value, savedTargetMode.value, value)
    autoSubmitCode.value = settings.autoSubmitCode !== false
    suffixMessage.value = value ? '已开启：自动获取验证码后立即提交确认' : '已关闭：自动填入验证码后需手动确认'
  } catch (e) {
    autoSubmitCode.value = prev
    error.value = (e as Error).message
  } finally { busy.value = false }
}
async function toggleDefaultGroup(groupId: string, checked: boolean) {
  if (busy.value || !settingsLoaded.value) return
  const prev = [...defaultImportGroupIds.value]
  const next = checked
    ? [...new Set([...prev, groupId])]
    : prev.filter(id => id !== groupId)
  defaultImportGroupIds.value = next
  busy.value = true; error.value = ''; suffixMessage.value = ''
  try {
    const settings = await api.saveEmailSettings(savedSuffix.value, undefined, undefined, autoImportAfterChange.value, savedTargetMode.value, autoSubmitCode.value, next)
    defaultImportGroupIds.value = settings.defaultImportGroupIds ? [...settings.defaultImportGroupIds] : []
    suffixMessage.value = defaultImportGroupIds.value.length ? `已保存新导入默认分组（${defaultImportGroupIds.value.length} 个）` : '已清空新导入默认分组'
  } catch (e) {
    defaultImportGroupIds.value = prev
    error.value = (e as Error).message
  } finally { busy.value = false }
}
async function toggleAutoImport(value: boolean) {
  if (busy.value || !settingsLoaded.value) return
  const prev = autoImportAfterChange.value
  autoImportAfterChange.value = value
  busy.value = true; error.value = ''; suffixMessage.value = ''
  try {
    const settings = await api.saveEmailSettings(savedSuffix.value, undefined, undefined, value, savedTargetMode.value, autoSubmitCode.value)
    autoImportAfterChange.value = !!settings.autoImportAfterChange
    suffixMessage.value = value ? '已开启：换绑成功后自动登录并同步配置' : '已关闭：换绑成功后需手动确认导入'
  } catch (e) {
    autoImportAfterChange.value = prev
    error.value = (e as Error).message
  } finally { busy.value = false }
}
async function poll() {
  await refresh()
  if (!disposed && !result.value) timer = setTimeout(poll, props.sourceAccount ? 1000 : 2500)
}
function resetAttempt() {
  clearTimeout(timer)
  timer = setTimeout(poll, 1000)
  trackedId.value = ''
  error.value = ''
  retryId = ''
  password.value = ''
  secret.value = ''
  code.value = ''
}
async function submit() {
  if (busy.value || targetError.value || !props.enabled || !ready.value || session.value || result.value || queueActive.value) return
  error.value = ''
  const validEmail = /^[^\s@]+@[^\s@]+$/
  if (!validEmail.test(email.value.trim()) || !validEmail.test(newEmail.value.trim()) || email.value.trim().toLowerCase() === newEmail.value.trim().toLowerCase()) {
    error.value = '请检查新旧邮箱，新旧邮箱不能相同'; return
  }
  if (props.sourceAccount && savedTargetMode.value === 'icloud' && !/@(?:icloud|me|mac)\.com$/i.test(newEmail.value.trim())) {
    error.value = '当前模式为 iCloud 随机隐藏邮箱，请先点击“随机生成 iCloud”或填入 @icloud.com 地址'; return
  }
  if (!props.sourceAccount && (!password.value || !/^[A-Z2-7]+=*$/i.test(secret.value.trim().replace(/ /g, '')))) {
    error.value = '请填写密码和 Base32 2FA 密钥'; return
  }
  if (proxyMode.value === 'manual' && !proxy.value.trim()) { error.value = '请填写手动代理地址'; return }
  let proxyUrl: string
  try { proxyUrl = proxyMode.value === 'manual' ? proxy.value.trim() : proxyAuth.value?.resolve() ?? '' }
  catch (e) { error.value = (e as Error).message; return }
  busy.value = true
  try {
    // Keep the ID after a lost response so a second click cannot replay the request
    retryId ||= requestId()
    trackedId.value = retryId
    records.value = (await api.emailBegin({
      requestId: retryId, email: email.value.trim(),
      newEmail: newEmail.value.trim(), proxyUrl, outboundProxyId: proxyMode.value === 'manual' ? '' : proxyMode.value,
      ...(props.sourceAccount
        ? { sourceAccount: { id: props.sourceAccount.id, endpoint: props.sourceAccount.proxy || '' } }
        : { password: password.value, totpSecret: secret.value }),
    })).records
    password.value = ''; secret.value = ''; proxy.value = ''; proxyAuth.value?.clear(); code.value = ''; retryId = ''
  } catch (e) { error.value = `${(e as Error).message}，请先刷新检查换绑记录，勿直接重新发起` }
  finally { busy.value = false }
}
async function confirmCode() {
  if (!active.value || !waiting.value || busy.value || !props.enabled) return
  if (!/^[0-9]{6}$/.test(code.value.trim())) { error.value = '请输入六位邮箱验证码'; return }
  busy.value = true; error.value = ''
  try {
    records.value = (await api.emailCode(active.value.requestId, code.value.trim())).records
    code.value = ''
  } catch (e) { error.value = `${(e as Error).message}，请刷新核对当前状态` }
  finally { busy.value = false }
}
async function cancel() {
  if (!active.value || busy.value) return
  busy.value = true; error.value = ''
  try { records.value = (await api.emailCancel(active.value.requestId)).records }
  catch (e) { error.value = (e as Error).message }
  finally { busy.value = false; code.value = '' }
}
async function reveal(record: EmailChangeRecord) {
  if (busy.value) return
  if (revealId.value === record.requestId) { revealed.value = ''; revealId.value = ''; return }
  busy.value = true; error.value = ''; revealed.value = ''; revealId.value = ''
  try { revealed.value = await api.emailReveal(record.requestId); revealId.value = record.requestId }
  catch (e) { error.value = (e as Error).message }
  finally { busy.value = false }
}
async function remove() {
  if (!deleteId.value || busy.value) return
  busy.value = true; error.value = ''
  try {
    records.value = (await api.emailDelete(deleteId.value)).records
    if (revealId.value === deleteId.value) { revealed.value = ''; revealId.value = '' }
    deleteId.value = ''
  } catch (e) { error.value = (e as Error).message }
  finally { busy.value = false }
}
const page = ref<HTMLElement | null>(null)
let stopCentering: (() => void) | undefined
onMounted(() => {
  if (props.sourceAccount && page.value) stopCentering = centerInFrame(page.value)
  void poll()
})
onUnmounted(() => stopCentering?.())
onUnmounted(() => { disposed = true; clearTimeout(timer); password.value = ''; secret.value = ''; proxy.value = ''; proxyAuth.value?.clear(); code.value = ''; revealed.value = '' })
</script>

<template>
  <section ref="page" class="settings-page email-page" aria-label="账户邮箱换绑">
    <div v-if="!sourceAccount"><h2 class="page-title">账户邮箱换绑</h2><p class="muted">使用原邮箱、密码与 2FA 登录，将账户换绑到新邮箱，已授权 OmniMail 时可自动获取新邮箱验证码</p></div>
    <Notice v-if="!props.enabled" tone="warning">请先开启页面顶部的插件总开关</Notice>
    <Notice v-if="syncError" tone="warning" role="alert">进度同步失败，正在重试。{{ syncError }}</Notice>
    <Notice v-if="error" tone="danger" role="alert">{{ error }}</Notice>
    <Notice v-if="queueActive && !result" tone="info">授权队列正在处理，请等待队列结束后发起换绑</Notice>
    <div :class="{ 'email-layout': !sourceAccount }">
    <div class="email-form-column">
    <p v-if="sourceAccount && !ready" class="muted" role="status">正在读取 {{ email }} 的换绑状态…</p>
    <Notice v-else-if="otherSession" tone="warning">另一个账号正在换绑，请先在“账户邮箱换绑”页完成或取消当前会话。</Notice>
    <ZCard v-else-if="active" as="div" class="settings-card" :title="stageTitle">
      <div class="settings-fields">
        <p>{{ active.email }} → {{ active.newEmail }}</p>
        <Notice :tone="active.status === 'verifying' ? 'warning' : 'info'" role="status">{{ active.message }}</Notice>
        <form v-if="waiting" class="settings-fields" autocomplete="off" @submit.prevent="confirmCode">
          <p v-if="mailStatus" class="muted">{{ mailStatus }}<template v-if="omniMailHost">　https://{{ omniMailHost }}</template></p>
          <label class="field-label">新邮箱换绑验证码<ZInput v-model="code" :maxlength="6" autocomplete="one-time-code" inputmode="numeric" :disabled="busy || !props.enabled" aria-label="邮箱验证码" /></label>
          <ZButton type="primary" :disabled="busy || !props.enabled" :loading="busy" @click="confirmCode">确认换绑并保存资料</ZButton>
        </form>
        <div class="form-actions"><ZButton :disabled="busy" @click="cancel">取消会话</ZButton><span class="muted">会话最长 15 分钟，刷新页面后可继续输入，插件重启后会话结束</span></div>
      </div>
    </ZCard>
    <ZCard v-else-if="result" as="div" class="settings-card" :title="statusLabels[result.status]">
      <p>{{ result.email }} → {{ result.newEmail }}</p>
      <Notice :tone="result.status === 'success' ? 'success' : 'warning'" role="status">{{ result.message }}</Notice>
      <p v-if="result.hasCredentials" class="muted">请在“账户邮箱换绑”页的“保存资料”中查看详情。</p>
      <ChangedEmailImport v-if="result.status === 'success'" :key="result.requestId" :record="result" :jobs="jobs" :enabled="enabled" @submitted="emit('submitted')" />
      <ZButton v-if="!['success', 'review'].includes(result.status)" @click="resetAttempt">重试换绑</ZButton>
    </ZCard>
    <Notice v-else-if="targetError" tone="warning" role="alert">{{ email }} · {{ targetError }}</Notice>
    <form v-else autocomplete="off" @submit.prevent="submit">
      <fieldset class="settings-fields" :disabled="busy || !ready || !props.enabled">
        <ZCard as="div" class="settings-card" title="登录资料">
          <div class="settings-fields">
            <div class="form-actions">
              <span class="muted">{{ savedTargetMode === 'icloud' ? '目标模式：iCloud 随机隐藏邮箱' : savedSuffix ? `已保存后缀：@${savedSuffix}` : '未设置邮箱后缀，可手动填写新邮箱' }}</span>
              <ZButton v-if="!sourceAccount" size="small" @click.prevent="configPanel?.scrollIntoView({ block: 'center' })">设置换绑模式</ZButton>
              <ZButton v-if="authorizedMailSite && (savedTargetMode === 'icloud' || !sourceAccount)" size="small" :loading="aliasBusy" :disabled="busy || aliasBusy || !props.enabled" @click.prevent="generateIcloudAlias">随机生成 iCloud</ZButton>
            </div>
            <Notice v-if="aliasMessage" tone="success" role="status">{{ aliasMessage }}</Notice>
            <label v-if="!sourceAccount" class="field-label">粘贴登录资料<ZInput :model-value="''" type="password" autocomplete="new-password" placeholder="原邮箱----密码----2FA 密钥" aria-label="粘贴换绑登录资料" @paste.prevent="paste" /></label>
            <div class="form-grid">
              <label class="field-label">原邮箱<ZInput v-model="email" :readonly="!!sourceAccount" type="email" :maxlength="254" aria-label="换绑原邮箱" @paste="paste" /></label>
              <label class="field-label">新邮箱<ZInput v-model="newEmail" :readonly="!!sourceAccount && savedTargetMode !== 'icloud'" type="email" :maxlength="254" :placeholder="savedTargetMode === 'icloud' ? '点击“随机生成 iCloud”或粘贴隐藏邮箱' : ''" aria-label="换绑新邮箱" /></label>
              <label v-if="!sourceAccount" class="field-label">密码<ZInput v-model="password" type="password" autocomplete="new-password" aria-label="换绑账号密码" /></label>
              <label v-if="!sourceAccount" class="field-label">2FA 密钥<ZInput v-model="secret" type="password" autocomplete="new-password" placeholder="Base32 验证器密钥，非六位动态码" aria-label="换绑账号 2FA 密钥" /></label>
            </div>
            <div v-if="sourceAccount" class="source-details">
              <p>{{ planLabel(sourceAccount.planType || 'unknown') }} · {{ sourceAccount.groups.map(g => g.name).join('、') || '未分组' }} · {{ sourceAccount.enabled ? '调度已启用' : '调度已停用' }}</p>
              <p>沿用原账号代理　{{ sourceAccount.proxy || '直连（不使用代理）' }}</p>
            </div>
            <label v-else class="field-label">IP 代理<ZSelect v-model="proxyMode" :options="proxyOptions" :disabled="!optionsLoaded" aria-label="换绑代理选择" /><small>可选择平台中已启用的代理，整个登录与换绑会话使用同一代理</small></label>
            <label v-if="proxyMode === 'manual'" class="field-label">IP 代理<ZInput v-model="proxy" type="password" autocomplete="new-password" placeholder="http://用户:密码@IP:端口 或 socks5://IP:端口" aria-label="换绑 IP 代理" /><small>手动代理须填写完整地址</small></label>
            <ProxyAuthFields v-if="selectedProxy?.hasAuthentication" :key="selectedProxy.id + selectedProxy.endpoint" ref="proxyAuth" :proxy="selectedProxy" />
            <Notice v-if="sourceAccount" tone="info">登录时自动从原账号备注读取密码和 2FA 密钥，换绑成功后可在此窗口确认导入。同一用户和工作区会由 CPR 更新原账号。</Notice>
            <Notice v-else tone="info">换绑成功后，插件私有记录保存 新邮箱----原密码----原2FA密钥，可在“账户邮箱换绑”页的“保存资料”中查看并复制，确认结果不确定时保留待核对资料，密码和 2FA 密钥沿用原值</Notice>
            <p v-if="!sourceAccount" class="muted">此页面可处理尚未导入 CPR 的账户，已有 CPR 账户的备注与 OAuth 授权需在换绑后另行更新</p>
            <div class="form-actions"><ZButton type="primary" :loading="busy" :disabled="busy || !ready || !props.enabled || queueActive" @click="submit">登录并发送换绑验证码</ZButton></div>
          </div>
        </ZCard>
      </fieldset>
    </form>
    <template v-if="sourceAccount && !otherSession && progressRecord">
      <div v-if="progressRecord.logs?.length" ref="logPanel" class="email-logs live-logs" role="log" aria-label="换绑进度日志" tabindex="0">
        <p v-for="(log, index) in progressRecord.logs" :key="index">[{{ displayTime(log.at) }}] {{ log.message }}</p>
      </div>
      <p v-if="active" class="muted">关闭窗口不会取消换绑。再次点击该账号的“换绑”可继续查看。</p>
    </template>
    </div>
    <aside v-if="!sourceAccount" class="email-side-column" aria-label="换绑结果">
      <ZCard as="div" class="email-panel" title="换绑记录">
        <div class="email-panel-body">
          <div class="form-actions"><span class="muted">每个原账号一条 · 共 {{ accounts.length }} 个账号</span><ZButton :loading="loading" :disabled="busy" @click="refresh">刷新记录</ZButton></div>
          <div class="email-panel-scroll" aria-label="换绑记录列表" tabindex="0">
            <p v-if="!accounts.length" class="muted">暂无换绑记录</p>
            <article v-for="account in accounts" :key="account.key" class="email-account-record">
              <strong>{{ account.record.email }}</strong>
              <label v-if="account.history.length > 1" class="field-label">尝试记录<ZSelect :model-value="account.record.requestId" :options="account.history.map(r => ({ value: r.requestId, label: `${displayTime(r.createdAt)} · ${statusLabels[r.status]}` }))" :aria-label="`${account.record.email} 的尝试记录`" @update:model-value="value => attempts[account.key] = String(value)" /></label>
              <small class="mono">请求 ID {{ account.record.requestId }}</small>
              <p class="muted">{{ account.record.newEmail }}<br>{{ statusLabels[account.record.status] }} · {{ displayTime(account.record.createdAt) }}</p>
              <Notice :tone="account.record.status === 'success' ? 'success' : ['review', 'interrupted', 'failed'].includes(account.record.status) ? 'warning' : 'info'">{{ account.record.message }}</Notice>
              <div class="email-logs" role="log" :aria-label="`${account.record.email} 换绑详细日志`">
                <p v-for="(log, index) in account.record.logs || []" :key="index">[{{ displayTime(log.at) }}] {{ log.message }}</p>
                <p v-if="!account.record.logs?.length" class="muted">此历史记录未保存详细日志</p>
              </div>
              <ZButton v-if="!['running', 'verifying'].includes(account.record.status)" :disabled="busy" @click="deleteId = account.record.requestId">删除记录</ZButton>
            </article>
          </div>
        </div>
      </ZCard>
      <ZCard as="div" class="email-panel" title="保存资料">
        <div class="email-panel-body">
          <p class="muted">按原账号展示最新保存资料，待核对资料请先确认实际换绑结果</p>
          <div class="email-panel-scroll" aria-label="保存资料列表" tabindex="0">
            <p v-if="!savedAccounts.length" class="muted">暂无已保存资料</p>
            <article v-for="account in savedAccounts" :key="account.key" class="email-account-record">
              <strong>{{ account.saved!.email }} → {{ account.saved!.newEmail }}</strong>
              <p>{{ statusLabels[account.saved!.status] }} · {{ displayTime(account.saved!.createdAt) }}</p>
              <ZButton :disabled="busy" @click="reveal(account.saved!)">{{ revealId === account.saved!.requestId ? '隐藏资料' : '查看已保存资料' }}</ZButton>
              <label v-if="revealId === account.saved!.requestId" class="field-label">{{ account.saved!.status === 'success' ? '换绑后登录资料（可选中复制）' : '待核对资料（先确认实际换绑结果）' }}<ZTextarea :model-value="revealed" readonly :rows="4" aria-label="已保存换绑资料" /></label>
            </article>
          </div>
        </div>
      </ZCard>
    </aside>
    <div v-if="!sourceAccount" ref="configPanel" class="email-config">
      <ZCard as="div" class="settings-card" title="一键换绑配置">
        <div class="settings-fields">
          <p class="muted">保存后缀后，从账号重新授权页点击“换绑”可自动生成目标地址并使用原账号备注登录，输入新邮箱验证码完成换绑后，可在弹窗中确认导入</p>
          <p v-if="omniMailHost" class="muted">OmniMail 站点　https://{{ omniMailHost }}（在参数配置中修改）</p>
          <Notice v-else-if="authorizedMailSite" tone="warning">
            <div class="form-actions">
              <span>已授权 OmniMail（{{ authorizedMailSite }}），但尚未保存站点配置</span>
              <ZButton size="small" :disabled="busy" @click="syncAuthorizedSite">立即同步站点</ZButton>
            </div>
          </Notice>
          <label class="field-label">目标邮箱模式
            <ZSegmented :model-value="targetMode" :options="targetModeOptions" :disabled="busy || !settingsLoaded" aria-label="换绑目标邮箱模式" @update:model-value="changeTargetMode" />
          </label>
          <template v-if="targetMode === 'suffix'">
            <label class="field-label">换绑后缀<ZInput v-model="suffix" :maxlength="254" :disabled="busy || !settingsLoaded" placeholder="例如 bb.com，留空可取消自动填写" aria-label="换绑邮箱后缀" /><small>保留原邮箱 @ 前的部分，自动生成新邮箱，生成后仍可手动修改</small></label>
            <p v-if="suffixPreview" class="muted">预览：{{ email || 'abc@icloud.com' }} → {{ suffixPreview }}</p>
            <div class="form-actions"><ZButton :loading="busy" :disabled="busy || !settingsLoaded" @click="saveSuffix">保存邮箱后缀</ZButton><span class="muted">{{ suffix !== savedSuffix ? '后缀尚未保存' : savedSuffix ? `已保存：${savedSuffix}` : '未设置自动换绑后缀' }}</span></div>
          </template>
          <Notice v-else tone="info">从账号列表点击“换绑”时不再按原前缀拼接后缀，改为一键调用 OmniMail 创建全新 iCloud Hide My Email 随机地址（原邮箱本身为 @icloud.com 也适用）。需在 OmniMail 连接已开通 iCloud+ 且配置有效 Cookie 的账号。</Notice>
          <label class="form-actions">
            <span>自动提交已获取的验证码</span>
            <ZSwitch :model-value="autoSubmitCode" :disabled="busy || !settingsLoaded" aria-label="自动提交已获取的验证码" @update:model-value="toggleAutoSubmitCode" />
          </label>
          <small class="muted">默认开启。OmniMail / iCloud 拉到 6 位验证码后立即自动提交确认；仅 Cookie 的 Web 摘要模式无 To 头，请保持单账号串行换绑。</small>
          <label class="form-actions">
            <span>换绑成功后自动登录并同步配置</span>
            <ZSwitch :model-value="autoImportAfterChange" :disabled="busy || !settingsLoaded" aria-label="换绑成功后自动登录并同步配置" @update:model-value="toggleAutoImport" />
          </label>
          <small class="muted">原邮箱已在 CPR 登录（唯一匹配且备注有效）时自动更新并沿用原配置；原邮箱未在 CPR 登录时自动按所选默认分组新导入。</small>
          <div v-if="autoImportAfterChange" class="settings-fields">
            <span class="field-label">新导入默认分组（原邮箱未登录 CPR 时使用）</span>
            <p v-if="!optionsLoaded" class="muted">正在读取分组列表…</p>
            <p v-else-if="!groups.length" class="muted">暂无可用分组，新导入账号将保持未分组</p>
            <div v-else class="form-actions" style="flex-wrap: wrap">
              <ZCheckbox v-for="g in groups" :key="g.id" :model-value="defaultImportGroupIds.includes(g.id)" :disabled="busy || !settingsLoaded" :label="g.name" @update:model-value="checked => toggleDefaultGroup(g.id, !!checked)" />
            </div>
          </div>
          <Notice v-if="suffixMessage" tone="success" role="status">{{ suffixMessage }}</Notice>
        </div>
      </ZCard>
    </div>
    </div>
    <ZDialog v-if="!sourceAccount" v-model="showDelete" title="删除换绑记录" :show-close="!busy" :close-on-click-modal="!busy" :close-on-press-escape="!busy">
      <p>删除后无法恢复已保存的登录资料，请先复制需要保留的资料</p>
      <template #footer><ZButton :disabled="busy" @click="deleteId = ''">取消</ZButton><ZButton type="danger" :loading="busy" @click="remove">确认删除</ZButton></template>
    </ZDialog>
  </section>
</template>

<style scoped>
.email-page { max-width: 1480px; }
.email-layout { display: grid; grid-template-columns: minmax(0, 1.4fr) minmax(0, 1fr) minmax(0, .94fr); gap: 20px; align-items: start; }
.email-form-column, .email-side-column { display: grid; gap: 20px; min-width: 0; }
.email-config { min-width: 0; overflow-wrap: anywhere; }
.email-panel { min-width: 0; overflow: hidden; }
.email-panel-body { height: 390px; display: flex; flex-direction: column; gap: 12px; min-width: 0; }
.email-panel-scroll { min-height: 0; overflow: auto; flex: 1; overflow-wrap: anywhere; scrollbar-gutter: stable; }
.email-account-record { display: grid; gap: 12px; padding: 12px 4px; border-bottom: 1px solid var(--z-color-border); }
.email-account-record p { margin: 0; }
.source-details { padding: 10px 12px; border-radius: var(--z-border-radius-sm); background: var(--z-color-fill-quaternary); overflow-wrap: anywhere; }
.live-logs { max-height: 12rem; overflow: auto; padding: 12px; background: var(--z-color-fill-quaternary); border-radius: var(--z-border-radius-sm); }
.live-logs p { font-size: inherit; }
.email-logs { font-family: var(--z-font-family-code); font-size: 12px; line-height: 1.7; white-space: pre-wrap; overflow-wrap: anywhere; }
@media (max-width: 1130px) {
  .email-layout { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .email-form-column { grid-column: 1 / -1; }
}
@media (max-width: 700px) { .email-layout { grid-template-columns: minmax(0, 1fr); } }
</style>
