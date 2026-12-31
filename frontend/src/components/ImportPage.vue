<script setup lang="ts">
import { computed, nextTick, onMounted, onUnmounted, ref, watch } from 'vue'
import { ZButton } from '@codex-proxy/ui/button'
import { ZCard } from '@codex-proxy/ui/card'
import { ZSegmented } from '@codex-proxy/ui/segmented'
import { ChevronRight, ClipboardPaste, History, LockKeyhole, RefreshCw, SquareTerminal, SlidersHorizontal, UserRound, UsersRound } from '@lucide/vue'
import ImportPhone from './ImportPhone.vue'
import Notice from './Notice.vue'
import ProxyAuthFields from './ProxyAuthFields.vue'
import { ZCheckbox } from '@codex-proxy/ui/checkbox'
import { ZInput } from '@codex-proxy/ui/input'
import { ZSelect } from '@codex-proxy/ui/select'
import { ZSwitch } from '@codex-proxy/ui/switch'
import { ZTextarea } from '@codex-proxy/ui/textarea'
import { api } from '../api'
import { requestId } from '../utilities/requestId'
import { parseImportCredentials } from '../utilities/importCredentials'
import { displayTime, isActive, progress } from '../format'
import type { ImportRequest, Job, Options } from '../types'
import JobLogs from './JobLogs.vue'
const proxyAuth = ref<InstanceType<typeof ProxyAuthFields> | null>(null)
const props = defineProps<{ enabled: boolean; jobs: Job[] }>()
const emit = defineEmits<{ submitted: []; openLogs: [] }>()
const options = ref<Options>({ groups: [], proxies: [] }), ready = ref(false), loading = ref(false), busy = ref(false), error = ref(''), message = ref('')
const email = ref(''), password = ref(''), secret = ref(''), name = ref(''), workspace = ref(''), proxyId = ref('')
const transport = ref<'http' | 'prefer_websocket'>('prefer_websocket'), enabled = ref(true), saveLogin = ref(true), notes = ref(''), groupIds = ref<string[]>([])
const concurrency = ref(''), weight = ref('5')
const DEFAULT_MODELS = ['gpt-6.2-sol', 'gpt-6.1-sol', 'gpt-5.6-sol', 'gpt-6.3-astra', 'gpt-6.2-astra', 'gpt-6-astra', 'gpt-5.6-terra', 'gpt-6.1-terra', 'gpt-6-sol', 'codex-auto-review']
const models = ref(DEFAULT_MODELS.join('\n'))
const modeOptions = [
  { value: 'single', label: '单个导入', icon: UserRound },
  { value: 'batch', label: '批量导入', icon: UsersRound },
]
const mode = ref('single')
const batchMode = computed(() => mode.value === 'batch')
const batchText = ref(''), batchPrefix = ref('')
const modelIds = computed(() => [...new Set(models.value.split(/[\s,，]+/).filter(Boolean))].sort())
const modelPanel = ref<HTMLDetailsElement>()
const settingsExpanded = ref(false)
const workspaceField = ref<InstanceType<typeof ZInput>>()
const pasted = ref(false)
type Field = 'paste' | 'email' | 'password' | 'secret' | 'batch' | 'proxy' | 'concurrency' | 'weight' | 'models'
const issue = ref<{ field: Field; text: string }>()
const loginIssue = computed(() => issue.value && ['paste', 'email', 'password', 'secret', 'batch'].includes(issue.value.field))
function report(field: Field, text: string) {
  issue.value = { field, text }
  if (!loginIssue.value) settingsExpanded.value = true
  if (field === 'models' && modelPanel.value) modelPanel.value.open = true
  nextTick(() => {
    const target = document.getElementById('import-' + field)
    target?.focus()
    target?.scrollIntoView({ block: 'center' })
  })
}
function clearIssue(field: Field) {
  if (issue.value?.field === field) issue.value = undefined
}
function clearLoginFeedback() {
  pasted.value = false
  if (loginIssue.value) issue.value = undefined
}
watch(mode, clearLoginFeedback)
watch(proxyId, () => clearIssue('proxy'))
function chooseWorkspace(id: string) {
  workspace.value = id
  workspaceField.value?.focus()
}
const batchJobs = computed(() => batchPrefix.value ? props.jobs.filter(j => j.requestId.startsWith(batchPrefix.value)) : [])
const batchSummary = computed(() => ({ total: batchJobs.value.length, success: batchJobs.value.filter(j => j.status === 'success').length, pending: batchJobs.value.filter(isActive).length }))
const pending = computed(() => props.jobs.some(isActive))
const phoneJob = computed(() => props.jobs.find(j => props.enabled && j.kind === 'import' && j.status === 'running'
  && ['import_phone', 'import_sms_sending', 'import_sms_code', 'import_sms_verifying'].includes(j.step)))
watch(phoneJob, (current, previous) => {
  if (!previous || current) return
  const result = props.jobs.find(job => job.requestId === previous.requestId)
  if (result && ['failed', 'review', 'interrupted'].includes(result.status)) {
    message.value = ''
    error.value = [result.label, result.message].filter(Boolean).join(' · ')
  }
})
const imports = computed(() => props.jobs.filter(j => j.kind === 'import'))
const completed = computed(() => imports.value.filter(j => !isActive(j)).reverse().slice(0, 100))
const running = computed(() => imports.value.filter(j => j.status === 'running'))
const queued = computed(() => imports.value.filter(j => j.status === 'queued').length)
const terminal = ref<HTMLElement>()
function logTone(message: string) {
  if (/HTTP [45]\d\d\b|失败|异常|超时|拒绝|错误/.test(message)) return 'danger'
  if (/等待|重试|需要核对/.test(message)) return 'log-warning'
  if (/HTTP 2\d\d\b|成功|校验通过/.test(message)) return 'success'
  return ''
}
const lines = computed<{ text: string; tone: string; time?: string }[]>(() => running.value.flatMap(job => [
  { text: job.label || job.requestId, tone: 'log-account' },
  ...(job.logs || []).map(log => ({ time: displayTime(log.at), text: log.message, tone: logTone(log.message) })),
  { text: [progress(job), job.message].filter(Boolean).join(' · '),
    tone: ['import_phone', 'import_sms_code'].includes(job.step) ? 'log-warning' : 'log-progress' },
  ...(job.smsError ? [{ text: job.smsError, tone: 'danger' }] : []),
]))
watch([() => JSON.stringify(lines.value), terminal], () => {
  if (terminal.value) terminal.value.scrollTop = terminal.value.scrollHeight
}, { flush: 'post' })
const proxyOptions = computed(() => [{ value: '', label: '直连（不使用代理）' }, ...options.value.proxies.map(p => ({ value: p.id, label: `${p.name} · ${p.endpoint}${p.enabled ? '' : '（已禁用）'}`, disabled: !p.enabled }))])
const selectedProxy = computed(() => options.value.proxies.find(p => p.id === proxyId.value))
function selectGroup(id: string, checked: boolean) { groupIds.value = checked ? [...new Set([...groupIds.value, id])] : groupIds.value.filter(v => v !== id) }
function pasteCredentials(event: ClipboardEvent) {
  const text = (event.clipboardData?.getData('text/plain') || '').trim()
  if (!text.includes('----')) return
  event.preventDefault()
  const parts = text.split('----')
  if (parts.length !== 3 || !/^[^\s@]+@[^\s@]+$/.test(parts[0].trim()) || !parts[1] || /[\r\n\u0000]/.test(text) || !/^[A-Z2-7]+=*$/i.test(parts[2].trim().replace(/ /g, ''))) {
    pasted.value = false
    return report((event.currentTarget as HTMLElement)?.id === 'import-email' ? 'email' : 'paste', '粘贴格式无效，请使用 邮箱----密码----Base32 2FA 密钥，每次一个账号')
  }
  email.value = parts[0].trim()
  password.value = parts[1]
  secret.value = parts[2].trim().toUpperCase().replace(/ /g, '')
  error.value = ''; message.value = ''; issue.value = undefined; pasted.value = true
}
async function load() {
  loading.value = true; error.value = ''; ready.value = false
  try { options.value = await api.options(); ready.value = true }
  catch (e) { error.value = (e as Error).message }
  finally { loading.value = false }
}
async function submit() {
  if (busy.value || !ready.value || !props.enabled || pending.value) return
  error.value = ''; message.value = ''; issue.value = undefined; pasted.value = false
  let loginProxyUrl: string
  try { loginProxyUrl = proxyAuth.value?.resolve() ?? '' }
  catch (e) { return report('proxy', (e as Error).message) }
  const limit = concurrency.value.trim() === '' ? null : Number(concurrency.value), w = Number(weight.value)
  if (!batchMode.value && (!email.value.trim() || !password.value || !secret.value.trim())) {
    return report(!email.value.trim() ? 'email' : !password.value ? 'password' : 'secret', '请填写邮箱、密码和 2FA 验证器密钥')
  }
  let entries
  try { entries = batchMode.value ? parseImportCredentials(batchText.value) : [{ email: email.value.trim(), password: password.value, totpSecret: secret.value }] }
  catch (e) { return report('batch', (e as Error).message) }
  if (limit !== null && (!Number.isSafeInteger(limit) || limit < 1 || limit > 4294967295)) return report('concurrency', '并发限制请留空或填写 1–4294967295 的整数')
  if (!Number.isSafeInteger(w) || w < 1 || w > 100) return report('weight', '权重请填写 1–100 的整数')
  const allowedModels = modelIds.value
  if (!allowedModels.length || allowedModels.length > 256) return report('models', '模型列表需包含 1–256 个精确模型 ID')
  if (allowedModels.some(s => s.startsWith('__') || s.includes('*') || new TextEncoder().encode(s).length > 256 || /[\u0000-\u001f\u007f]/.test(s))) return report('models', '模型 ID 不支持通配符、控制字符及保留前缀，最多 256 字节')
  busy.value = true
  try {
    const id = requestId()
    const bodies: ImportRequest[] = entries.map(({ email, password, totpSecret }) => ({ requestId: batchMode.value ? requestId() : id, email, password, totpSecret, name: batchMode.value ? email : name.value.trim() || email, workspaceId: workspace.value.trim(), transport: transport.value, outboundProxyId: proxyId.value, loginProxyUrl, saveLoginNotes: saveLogin.value, settings: { notes: notes.value, enabled: enabled.value, concurrencyLimit: limit, weight: w, modelAccess: { mode: 'allowlist', models: allowedModels }, groupIds: [...groupIds.value] } }))
    if (new TextEncoder().encode(JSON.stringify({ requestId: id, accounts: bodies })).length > 131072) throw new Error('本批资料超过请求容量，请减少账号数量后提交')
    if (batchMode.value) { await api.importBatch(id, bodies); batchPrefix.value = `${id}:import:` }
    else { await api.importAccount(bodies[0]); batchPrefix.value = '' }
    password.value = ''; secret.value = ''; proxyAuth.value?.clear(); batchText.value = ''
    message.value = batchMode.value ? `${bodies.length} 个导入任务已排队，可在下方逐项查看进度` : '导入任务已提交，可在下方查看进度'
    emit('submitted')
    await api.tick()
    emit('submitted')
  } catch (e) { error.value = `${(e as Error).message}，若请求已发送，请先检查下方任务及 CPR 账号，勿直接重复提交`; emit('submitted') }
  finally { busy.value = false }
}
onMounted(load)
async function stopQueue() {
  try { await api.cancel(); emit('submitted') }
  catch (e) { error.value = (e as Error).message }
}
onUnmounted(() => { password.value = ''; secret.value = ''; proxyAuth.value?.clear(); batchText.value = '' })
</script>
<template>
  <section class="settings-page import-page" :class="{ 'import-verification': phoneJob }" aria-label="账号导入">
    <div class="import-layout">
      <form autocomplete="off" @submit.prevent="submit">
        <fieldset class="settings-fields import-form" :disabled="busy || loading || !props.enabled">
          <ZCard padding="none" class="import-card" aria-labelledby="import-login-title">
            <header class="import-row">
              <h3 id="import-login-title"><LockKeyhole :size="18" aria-hidden="true" />登录资料</h3>
              <ZSegmented v-model="mode" class="import-mode" size="large" :options="modeOptions" aria-label="导入方式" :disabled="busy || !ready || !props.enabled" />
            </header>
            <div class="settings-fields" @input="clearLoginFeedback">
              <label v-if="batchMode" class="field-label">批量登录资料
                <ZTextarea id="import-batch" v-model="batchText" :rows="8" :maxlength="131072" autocomplete="off" spellcheck="false"
                  placeholder="邮箱----密码----Base32 2FA 密钥，每行一个账号" aria-label="批量登录资料"
                  :aria-invalid="issue?.field === 'batch'" aria-describedby="import-batch-hint import-login-feedback" />
                <small id="import-batch-hint">每行一个账号，最多 100 个，忽略空行和首尾空白，共用账号参数，名称使用各自邮箱</small>
              </label>
              <template v-else>
                <label class="field-label">粘贴登录资料
                  <ZInput id="import-paste" :model-value="''" type="password" autocomplete="new-password"
                    placeholder="邮箱----密码----2FA 密钥" aria-label="粘贴登录资料" @paste.prevent="pasteCredentials"
                    :aria-invalid="issue?.field === 'paste'" aria-describedby="import-paste-hint import-login-feedback">
                    <template #prefix><ClipboardPaste :size="16" aria-hidden="true" /></template>
                  </ZInput>
                  <small id="import-paste-hint">在这里或邮箱栏粘贴整行，也可以分项填写</small>
                </label>
                <div class="form-grid">
                  <label class="field-label">邮箱
                    <ZInput id="import-email" v-model="email" type="email" autocomplete="off" aria-label="导入账号邮箱"
                      :aria-invalid="issue?.field === 'email'" aria-describedby="import-login-feedback" @paste="pasteCredentials" />
                  </label>
                  <label class="field-label">账号名称
                    <ZInput v-model="name" placeholder="留空使用邮箱" aria-label="导入账号名称" />
                  </label>
                  <label class="field-label">密码
                    <ZInput id="import-password" v-model="password" type="password" autocomplete="new-password"
                      :aria-invalid="issue?.field === 'password'" aria-describedby="import-login-feedback" aria-label="导入账号密码" />
                  </label>
                  <label class="field-label">2FA 密钥
                    <ZInput id="import-secret" v-model="secret" type="password" autocomplete="new-password" placeholder="Base32 密钥，非六位动态码"
                      :aria-invalid="issue?.field === 'secret'" aria-describedby="import-login-feedback" aria-label="导入账号 2FA 密钥" />
                  </label>
                </div>
              </template>
              <div id="import-login-feedback" v-show="loginIssue || pasted">
                <Notice v-if="loginIssue" role="alert" tone="danger">{{ issue?.text }}</Notice>
                <Notice v-else-if="pasted" role="status" tone="success">登录资料已填入，请核对后导入</Notice>
              </div>
            </div>
            <div class="settings-fields import-divider">
              <label class="field-label">工作区 ID（可选）
                <ZInput ref="workspaceField" v-model="workspace" placeholder="留空默认使用返回列表中的首个工作区" aria-label="导入工作区 ID" />
                <small>默认不区分 Team 或个人套餐，填写后优先使用指定 ID</small>
              </label>
            </div>
          </ZCard>

          <ZCard padding="none" class="import-card import-options" aria-labelledby="import-options-title">
            <header class="import-row">
              <h3 id="import-options-title"><SlidersHorizontal :size="18" aria-hidden="true" />账号参数</h3>
              <ZButton native-type="button" variant="plain" :loading="loading" :disabled="busy || loading" @click="load">
                <template #icon><RefreshCw :size="15" aria-hidden="true" /></template>
                刷新分组与代理
              </ZButton>
            </header>
            <ZSwitch v-model="enabled" label="导入完成后启用调度" aria-label="导入完成后启用调度" />
            <ZButton class="import-toggle" variant="plain" size="large" aria-controls="import-options"
              :aria-expanded="settingsExpanded" @click="settingsExpanded = !settingsExpanded">
              <span>{{ transport === 'http' ? 'SSE' : 'WS' }} · {{ proxyId ? selectedProxy?.name || '已选代理' : '直连' }} · {{ modelIds.length }} 个模型</span>
              <span class="import-detail">{{ settingsExpanded ? '收起' : '展开' }}<ChevronRight :size="16" aria-hidden="true" /></span>
            </ZButton>
            <div id="import-options" class="settings-fields" :class="{ collapsed: !settingsExpanded }" @invalid.capture="settingsExpanded = true">
              <div class="settings-fields">
                <div class="form-grid">
                  <label class="field-label">上游传输方式
                    <ZSelect v-model="transport" :options="[{ value: 'prefer_websocket', label: 'WS' }, { value: 'http', label: 'SSE' }]" aria-label="上游传输方式" />
                  </label>
                  <label class="field-label">出站代理
                    <ZSelect v-model="proxyId" :options="proxyOptions" aria-label="导入账号出站代理" />
                  </label>
                </div>
                <div v-if="selectedProxy?.hasAuthentication" id="import-proxy" class="settings-fields" tabindex="-1" @input="clearIssue('proxy')">
                  <ProxyAuthFields :key="selectedProxy.id + selectedProxy.endpoint" ref="proxyAuth" :proxy="selectedProxy" />
                  <Notice v-if="issue?.field === 'proxy'" role="alert" tone="danger">{{ issue.text }}</Notice>
                </div>
                <div class="form-grid">
                  <label class="field-label">并发限制
                    <ZInput id="import-concurrency" v-model="concurrency" type="number" min="1" max="4294967295" placeholder="留空使用默认值"
                      aria-label="导入账号并发限制" :aria-invalid="issue?.field === 'concurrency'" :aria-describedby="issue?.field === 'concurrency' ? 'import-limit-error' : undefined" @input="clearIssue('concurrency')" />
                  </label>
                  <label class="field-label">权重（1–100）
                    <ZInput id="import-weight" v-model="weight" type="number" min="1" max="100" aria-label="导入账号权重"
                      :aria-invalid="issue?.field === 'weight'" :aria-describedby="issue?.field === 'weight' ? 'import-limit-error' : undefined" @input="clearIssue('weight')" />
                  </label>
                </div>
                <Notice v-if="issue?.field === 'concurrency' || issue?.field === 'weight'" id="import-limit-error" role="alert" tone="danger">{{ issue.text }}</Notice>
              </div>
              <div class="import-divider" role="group" aria-labelledby="import-groups-title">
                <div class="import-row">
                  <strong id="import-groups-title">所属分组</strong>
                  <span v-if="options.groups.length" class="import-detail">{{ groupIds.length ? '已选 ' + groupIds.length + ' 个' : '未分组' }}</span>
                </div>
                <div class="choice-grid">
                  <ZCheckbox v-for="g in options.groups" :key="g.id" :model-value="groupIds.includes(g.id)" :label="g.name" @change="selectGroup(g.id, $event)" />
                  <span v-if="!options.groups.length" class="muted">{{ loading ? '正在读取分组…' : '暂无分组，导入为未分组账号' }}</span>
                </div>
              </div>
              <details ref="modelPanel" class="import-divider import-models">
                <summary class="import-row">
                  <strong>模型权限</strong>
                  <span class="import-detail">仅允许 {{ modelIds.length }} 个模型 <ChevronRight :size="16" aria-hidden="true" /></span>
                </summary>
                <div class="settings-fields">
                  <label class="field-label">模型 ID
                    <ZTextarea id="import-models" v-model="models" :rows="6" spellcheck="false" placeholder="每行一个精确模型 ID，不支持通配符"
                      aria-label="导入账号模型列表" :aria-invalid="issue?.field === 'models'" :aria-describedby="issue?.field === 'models' ? 'import-model-hint import-model-error' : 'import-model-hint'" @input="clearIssue('models')" />
                    <small id="import-model-hint">每行一个精确模型 ID，只允许列表中的模型，不支持通配符</small>
                  </label>
                  <Notice v-if="issue?.field === 'models'" id="import-model-error" role="alert" tone="danger">{{ issue.text }}</Notice>
                </div>
              </details>
            </div>
          </ZCard>

          <ZCard as="div" padding="none" class="import-card import-review">
            <div class="settings-fields">
              <div class="import-notes">
                <ZCheckbox v-model="saveLogin" label="将登录资料保存到 CPR 账号备注，供后续自动重新授权使用" aria-describedby="import-privacy" />
                <p id="import-privacy" :class="{ 'import-warning': saveLogin }">
                  {{ saveLogin ? '备注含邮箱、密码和 2FA 密钥，最长 500 字' : '不将登录资料写入备注' }}，提交成功或离开后清空表单中的密码和密钥
                </p>
              </div>
              <label v-if="!saveLogin" class="field-label">自定义备注
                <ZTextarea v-model="notes" :rows="3" :maxlength="500" placeholder="最多 500 字" aria-label="导入账号备注" />
              </label>
              <p v-if="batchMode" class="muted">按行依次导入，单个失败不影响后续账号，结果不确定时不自动重试，刷新页面后队列继续，插件重启后剩余资料失效</p>
            </div>
          </ZCard>
        </fieldset>
      </form>
      <div class="import-sidebar">
        <ZCard padding="none" class="import-card import-actions" aria-label="导入操作与状态">
          <ZButton type="primary" size="large" :loading="busy" :disabled="busy || pending || !ready || !props.enabled" @click="submit">
            {{ batchMode ? '批量登录并导入 CPR' : '登录并导入 CPR' }}
          </ZButton>
          <Notice v-if="!props.enabled" tone="warning">请先开启页面顶部的插件总开关</Notice>
          <Notice v-if="error" role="alert" tone="danger">{{ error }}</Notice>
          <Notice v-else-if="message" role="status" tone="success">{{ message }}</Notice>
          <Notice v-else-if="pending && !phoneJob" tone="info">当前有授权任务正在执行，请等待队列结束后导入</Notice>
          <Notice v-if="batchSummary.total" tone="info">本批 {{ batchSummary.total }} 个，成功 {{ batchSummary.success }} 个，待处理 {{ batchSummary.pending }} 个，其他结果 {{ batchSummary.total - batchSummary.success - batchSummary.pending }} 个</Notice>
          <ZButton v-if="pending" type="danger" variant="plain" :disabled="busy" @click="stopQueue">停止导入及当前队列</ZButton>
        </ZCard>
        <ImportPhone :key="phoneJob ? phoneJob.requestId + ':' + phoneJob.step + ':' + (phoneJob.phoneAttempt ?? 0) : 'idle'" :job="phoneJob" @submitted="emit('submitted')" />
      </div>
    </div>
    <ZCard padding="none" class="import-card import-live" aria-labelledby="import-live-title">
      <header class="import-row">
        <h3 id="import-live-title"><SquareTerminal :size="18" aria-hidden="true" />导入状态</h3>
        <span v-if="queued" class="import-detail log-warning">排队中 {{ queued }} 个</span>
      </header>
      <div ref="terminal" class="import-scroll import-terminal" tabindex="0" role="log" aria-label="实时导入日志">
        <div v-for="(line, index) in lines" :key="index" :class="line.tone">
          <time v-if="line.time">[{{ line.time }}] </time>{{ line.text }}
        </div>
        <span v-if="!lines.length" class="muted">{{ queued ? '等待开始导入…' : '暂无正在进行的导入任务' }}</span>
      </div>
    </ZCard>

    <ZCard v-if="completed.length" padding="none" class="import-card import-history" aria-labelledby="import-history-title">
      <header class="import-row">
        <h3 id="import-history-title"><History :size="18" aria-hidden="true" />最近导入任务</h3>
        <ZButton size="small" variant="plain" @click="emit('openLogs')">查看全部日志</ZButton>
      </header>
      <div class="import-scroll" tabindex="0" aria-label="已结束的导入任务">
        <article v-for="j in completed" :key="j.requestId" class="import-result">
          <span v-if="j.label">{{ j.label }}</span>
          <strong :class="{ danger: ['review', 'failed', 'interrupted'].includes(j.status), success: j.status === 'success' }">{{ progress(j) }}</strong>
          <span>{{ j.message || '已结束' }}</span>
          <ZButton v-for="choice in j.workspaceChoices || []" :key="choice.id" size="small" :disabled="busy" @click="chooseWorkspace(choice.id)">
            使用工作区 {{ choice.name ? choice.name + '（' + choice.id + '）' : choice.id }}
          </ZButton>
          <code v-if="j.accountId" class="mono">{{ j.accountId }}</code>
          <time>{{ displayTime(j.finishedAt || j.startedAt) }}</time>
          <JobLogs :job="j" />
        </article>
      </div>
    </ZCard>
  </section>
</template>

<style scoped src="./import-page.css"></style>
