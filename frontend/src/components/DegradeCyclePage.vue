<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { RefreshCw, Play, LogOut, Ban, CheckCircle2, Save, Trash2, ChevronDown, ChevronRight, ScrollText } from '@lucide/vue'
import { ZButton } from '@codex-proxy/ui/button'
import { ZCard } from '@codex-proxy/ui/card'
import { ZInput } from '@codex-proxy/ui/input'
import { ZSelect } from '@codex-proxy/ui/select'
import { ZSwitch } from '@codex-proxy/ui/switch'
import { ZTag } from '@codex-proxy/ui/tag'
import Notice from './Notice.vue'
import { api } from '../api'
import type { Account, DegradeConfig, DegradeCycle, DegradeManualAction, GroupOption } from '../types'
import { defaultDegradeConfig } from '../types'
import { requestId } from '../utilities/requestId'

const props = defineProps<{ enabled: boolean; accounts: Account[] }>()
const emit = defineEmits<{ openLogs: [] }>()
const config = ref<DegradeConfig>(defaultDegradeConfig())
const cycles = ref<DegradeCycle[]>([])
const groups = ref<GroupOption[]>([])
const serverNow = ref(Date.now())
const loading = ref(false)
const busy = ref(false)
const error = ref('')
const notice = ref('')
const expanded = ref<Record<string, boolean>>({})

const hasAccount = (id: string) => props.accounts.some(x => x.id === id)
const isActiveState = (s: DegradeCycle['state']) => ['logging_out', 'cooling', 'reauthing', 'rechecking'].includes(s)
const toggleTimeline = (id: string) => { expanded.value = { ...expanded.value, [id]: !expanded.value[id] } }
const formatTime = (at: number) => new Date(at).toLocaleString('zh-CN', { hour12: false })

const accountLabel = (id: string) => {
  const a = props.accounts.find(x => x.id === id)
  return a?.email || a?.name || id
}

const stateLabel: Record<DegradeCycle['state'], string> = {
  normal: '正常',
  logging_out: '退登中',
  cooling: '冷却中',
  reauthing: '重登中',
  rechecking: '复检中',
  review: '待核对',
  cancelled: '已取消',
}

const stateTone = (s: DegradeCycle['state']) => {
  if (s === 'normal') return 'success'
  if (s === 'cooling' || s === 'reauthing' || s === 'rechecking' || s === 'logging_out') return 'warning'
  if (s === 'review') return 'danger'
  return 'default'
}

function countdown(until: number | null): string {
  if (!until) return '—'
  const remainMs = until - serverNow.value
  if (remainMs <= 0) return '即将触发'
  const totalMinutes = Math.ceil(remainMs / 60000)
  const h = Math.floor(totalMinutes / 60)
  const m = totalMinutes % 60
  return h > 0 ? `${h}h ${m}m` : `${m}m`
}

// ZInput 的 model 是 string，数字字段用 computed 代理转换（与 AutomationPage 一致）
const numberField = (key: 'cooldownHours' | 'maxRecheckRetries' | 'maxRounds') => computed({
  get: () => String(config.value[key]),
  set: (value: string) => { config.value[key] = Number(value) },
})
const cooldownHours = numberField('cooldownHours')
const maxRecheckRetries = numberField('maxRecheckRetries')
const maxRounds = numberField('maxRounds')

// 分组下拉：显示分组名、存 ID，已保存的旧 ID 不在列表中时保留为一项，不静默清空
const groupOptions = (emptyLabel: string, current: string) => {
  const options = [{ value: '', label: emptyLabel }, ...groups.value.map(g => ({ value: g.id, label: g.name }))]
  if (current && !options.some(o => o.value === current)) options.push({ value: current, label: `已保存的分组（${current}）` })
  return options
}
const degradedGroupOptions = computed(() => groupOptions('留空（仅接收事件推送）', config.value.degradedGroupId))
const normalGroupOptions = computed(() => groupOptions('留空（原地重新启用）', config.value.normalGroupId))

const recheckEnableTemporarily = computed({
  get: () => !!config.value.recheckEnableTemporarily,
  set: (value: boolean) => { config.value.recheckEnableTemporarily = value },
})

const activeCount = computed(() => cycles.value.filter(c => ['logging_out', 'cooling', 'reauthing', 'rechecking'].includes(c.state)).length)

async function load() {
  loading.value = true
  error.value = ''
  try {
    const res = await api.degradeCycles()
    config.value = res.config
    cycles.value = res.cycles
    groups.value = res.groups ?? []
    serverNow.value = res.now || Date.now()
  } catch (e) {
    error.value = (e as Error).message
  } finally {
    loading.value = false
  }
}

async function saveConfig() {
  busy.value = true
  error.value = ''
  notice.value = ''
  try {
    const res = await api.saveDegradeConfig(config.value)
    config.value = res.config
    notice.value = res.imported ? `降智闭环配置已保存，已导入 ${res.imported} 个存量降智账号` : '降智闭环配置已保存'
    if (res.imported) await load()
  } catch (e) {
    error.value = (e as Error).message
  } finally {
    busy.value = false
  }
}

async function importExisting() {
  busy.value = true
  error.value = ''
  notice.value = ''
  try {
    const res = await api.degradeImport()
    await load()
    notice.value = res.imported ? `已导入 ${res.imported} 个存量降智账号，开始退登冷却` : '没有待导入的存量降智账号'
  } catch (e) {
    error.value = (e as Error).message
  } finally {
    busy.value = false
  }
}

async function runAction(accountId: string, action: DegradeManualAction) {
  busy.value = true
  error.value = ''
  notice.value = ''
  try {
    await api.degradeAction(accountId, action, requestId())
    await load()
    notice.value = '操作已提交'
  } catch (e) {
    error.value = (e as Error).message
  } finally {
    busy.value = false
  }
}

onMounted(load)
</script>

<template>
  <section class="settings-page" aria-label="降智闭环冷却管理">
    <div class="toolbar">
      <div>
        <h2 class="page-title">降智冷却闭环</h2>
        <p class="muted">降智 → 停用并退登（保留 notes）→ 冷却 {{ config.cooldownHours }} 小时 → 自动重登（保持停用）→ 复检归位（当前活跃：{{ activeCount }}）</p>
      </div>
      <div style="display: flex; gap: 8px; flex-wrap: wrap;">
        <ZButton variant="plain" @click="emit('openLogs')"><template #icon><ScrollText :size="15" /></template>查看总日志</ZButton>
        <ZButton :loading="loading" :disabled="busy" @click="load"><template #icon><RefreshCw :size="15" /></template>刷新</ZButton>
      </div>
    </div>

    <Notice v-if="!props.enabled" tone="warning">插件总开关已关闭，闭环调度暂停</Notice>
    <Notice v-if="error" tone="danger" role="alert">{{ error }}</Notice>
    <Notice v-if="notice" tone="success" role="status">{{ notice }}</Notice>

    <ZCard as="div" class="settings-card" title="闭环参数">
      <div class="settings-fields">
        <ZSwitch v-model="config.enabled" label="开启降智退登冷却闭环" />
        <ZSwitch v-model="recheckEnableTemporarily" label="复检时临时启用账号（仅复检期间启用，仍降智或异常自动停用回原状）" />
        <div class="form-grid">
          <label class="field-label">冷却时间（小时）<ZInput v-model="cooldownHours" type="number" min="1" max="168" /></label>
          <label class="field-label">降智信号分组（方案 A）<ZSelect v-model="config.degradedGroupId" :options="degradedGroupOptions" aria-label="降智信号分组" /></label>
          <label class="field-label">恢复后归位分组<ZSelect v-model="config.normalGroupId" :options="normalGroupOptions" aria-label="恢复后归位分组" /></label>
          <label class="field-label">cpr-jzjc 插件 ID<ZInput v-model="config.jzjcPluginId" /></label>
          <label class="field-label">复检异常重试次数<ZInput v-model="maxRecheckRetries" type="number" min="0" max="5" /></label>
          <label class="field-label">最大循环轮数（0=不限）<ZInput v-model="maxRounds" type="number" min="0" max="100" /></label>
        </div>
        <div class="form-actions">
          <ZButton type="primary" :loading="busy" @click="saveConfig"><template #icon><Save :size="15" /></template>保存闭环配置</ZButton>
        </div>
      </div>
    </ZCard>

    <ZCard as="div" class="settings-card" title="账号闭环状态">
      <p v-if="!cycles.length" class="muted">暂无降智闭环记录</p>
      <div v-for="c in cycles" :key="c.accountId" class="cycle-row" style="padding: 12px 0; border-bottom: 1px solid var(--border-color, #e5e7eb);">
        <div style="display: flex; flex-wrap: wrap; gap: 12px; align-items: center; justify-content: space-between;">
          <div>
            <strong>{{ accountLabel(c.accountId) }}</strong>
            <ZTag :type="stateTone(c.state)" size="small" style="margin-left: 8px">{{ stateLabel[c.state] }}</ZTag>
            <ZTag v-if="c.recheckTempEnabled" type="info" size="small" style="margin-left: 6px">临时启用复检中</ZTag>
            <ZTag v-if="!hasAccount(c.accountId)" size="small" style="margin-left: 6px">已不在列表</ZTag>
            <div class="muted" style="font-size: 12px; margin-top: 4px">
              轮次 {{ c.round }} · 累计降智 {{ c.totalDegraded }} / 恢复 {{ c.totalRecovered }} · 剩余冷却 {{ countdown(c.cooldownUntil) }}
              <span v-if="c.lastVerdict"> · 上次结论：{{ c.lastVerdict }}</span>
              <button v-if="c.timeline?.length" type="button" style="margin-left: 8px; background: none; border: none; padding: 0; color: inherit; cursor: pointer; display: inline-flex; align-items: center; gap: 2px; font-size: 12px; text-decoration: underline;" @click="toggleTimeline(c.accountId)">
                <component :is="expanded[c.accountId] ? ChevronDown : ChevronRight" :size="13" />
                闭环记录（{{ c.timeline.length }}）
              </button>
            </div>
            <div v-if="c.lastError" class="danger" style="font-size: 12px">{{ c.lastError }}</div>
          </div>
          <div class="account-actions" style="display: flex; gap: 6px; flex-wrap: wrap;">
            <ZButton size="small" type="primary" variant="plain" :disabled="busy || !['cooling', 'review'].includes(c.state)" @click="runAction(c.accountId, 'trigger_now')"><template #icon><Play :size="14" /></template>立即重登复检</ZButton>
            <ZButton size="small" type="danger" variant="plain" :disabled="busy || !['review', 'cooling', 'cancelled'].includes(c.state)" @click="runAction(c.accountId, 'retry_logout')"><template #icon><LogOut :size="14" /></template>重新退登</ZButton>
            <ZButton size="small" variant="plain" :disabled="busy || c.state === 'normal' || c.state === 'cancelled'" @click="runAction(c.accountId, 'cancel')"><template #icon><Ban :size="14" /></template>取消冷却</ZButton>
            <ZButton size="small" type="success" variant="plain" :disabled="busy || !hasAccount(c.accountId)" @click="runAction(c.accountId, 'force_enable')"><template #icon><CheckCircle2 :size="14" /></template>强制启用</ZButton>
            <ZButton v-if="!isActiveState(c.state)" size="small" variant="plain" :disabled="busy" @click="runAction(c.accountId, 'remove')"><template #icon><Trash2 :size="14" /></template>移除</ZButton>
          </div>
        </div>
        <div v-if="expanded[c.accountId] && c.timeline?.length" style="margin-top: 8px; padding: 8px 10px; border-radius: 6px; background: var(--bg-subtle, #f8fafc); border: 1px solid var(--border-color, #e5e7eb); max-height: 240px; overflow: auto;">
          <div v-for="(ev, idx) in [...c.timeline].reverse()" :key="idx" style="font-size: 12px; line-height: 1.6; display: flex; flex-wrap: wrap; gap: 6px; align-items: baseline;">
            <span class="muted">[{{ formatTime(ev.at) }}]</span>
            <ZTag size="small" :type="stateTone(ev.state)">{{ stateLabel[ev.state] }}</ZTag>
            <span class="muted">R{{ ev.round }}</span>
            <span>{{ ev.message }}</span>
          </div>
        </div>
      </div>
    </ZCard>
  </section>
</template>
