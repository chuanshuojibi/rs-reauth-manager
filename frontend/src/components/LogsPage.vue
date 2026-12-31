<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { Copy, RefreshCw, Search, Trash2, ChevronDown, ChevronRight } from '@lucide/vue'
import { ZButton } from '@codex-proxy/ui/button'
import { ZCard } from '@codex-proxy/ui/card'
import { ZInput } from '@codex-proxy/ui/input'
import { ZSelect } from '@codex-proxy/ui/select'
import { ZTag } from '@codex-proxy/ui/tag'
import Notice from './Notice.vue'
import { api } from '../api'
import { displayTime } from '../format'
import type { Account, LogSummary } from '../types'

const props = defineProps<{ accounts: Account[] }>()
const entries = ref<LogSummary[]>([])
const maxArchived = ref(160)
const loading = ref(false)
const clearing = ref(false)
const error = ref('')
const notice = ref('')
const search = ref('')
const kindFilter = ref('all')
const statusFilter = ref('all')
const expandedId = ref('')
const detailLogs = ref<Record<string, { at: number; message: string }[]>>({})
const detailLoading = ref('')
const confirmClear = ref(false)

const kindOptions = [
  { value: 'all', label: '全部类型' },
  { value: 'reauth', label: '重新授权' },
  { value: 'logout', label: '退出登录' },
  { value: 'import', label: '账号导入' },
  { value: 'workspace', label: '检测工作区' },
  { value: 'degrade', label: '降智闭环' },
]

const statusOptions = [
  { value: 'all', label: '全部状态' },
  { value: 'active', label: '进行中' },
  { value: 'success', label: '成功' },
  { value: 'failed', label: '失败' },
  { value: 'review', label: '待核对' },
  { value: 'cancelled', label: '已取消' },
  { value: 'interrupted', label: '已中断' },
]

const accountLabel = (entry: LogSummary) => {
  if (entry.label) return entry.label
  const found = props.accounts.find(a => a.id === entry.accountId)
  return found?.email || found?.name || entry.accountId || '—'
}

const kindLabel = (entry: LogSummary) => {
  if (entry.kind === 'logout') return '退出登录'
  if (entry.kind === 'import') return '账号导入'
  if (entry.kind === 'workspace') return '检测工作区'
  return '重新授权'
}

const statusLabel = (s: string) => ({
  queued: '排队中',
  running: '运行中',
  success: '成功',
  failed: '失败',
  review: '待核对',
  cancelled: '已取消',
  interrupted: '已中断',
} as Record<string, string>)[s] || s

const statusTone = (s: string): 'default' | 'primary' | 'success' | 'info' | 'warning' | 'danger' => {
  if (s === 'success') return 'success'
  if (s === 'queued' || s === 'running') return 'info'
  if (s === 'failed' || s === 'review' || s === 'interrupted') return 'danger'
  return 'default'
}

const counts = computed(() => ({
  total: entries.value.length,
  active: entries.value.filter(e => e.status === 'queued' || e.status === 'running').length,
  success: entries.value.filter(e => e.status === 'success').length,
  issue: entries.value.filter(e => ['failed', 'review', 'interrupted'].includes(e.status)).length,
}))

const filtered = computed(() => {
  const q = search.value.trim().toLowerCase()
  return entries.value.filter(e => {
    if (kindFilter.value === 'degrade' && !e.degrade) return false
    if (kindFilter.value !== 'all' && kindFilter.value !== 'degrade' && e.kind !== kindFilter.value) return false
    if (statusFilter.value === 'active' && !['queued', 'running'].includes(e.status)) return false
    if (statusFilter.value !== 'all' && statusFilter.value !== 'active' && e.status !== statusFilter.value) return false
    if (!q) return true
    return [accountLabel(e), e.accountId, e.requestId, e.message, e.step].some(v => v.toLowerCase().includes(q))
  })
})

async function load() {
  loading.value = true
  error.value = ''
  try {
    const res = await api.logs()
    entries.value = res.entries
    maxArchived.value = res.maxArchived
  } catch (e) {
    error.value = (e as Error).message
  } finally {
    loading.value = false
  }
}

async function toggleDetail(entry: LogSummary) {
  if (expandedId.value === entry.requestId) {
    expandedId.value = ''
    return
  }
  expandedId.value = entry.requestId
  if (entry.source !== 'queue' && detailLogs.value[entry.requestId]) return
  detailLoading.value = entry.requestId
  error.value = ''
  try {
    const detail = await api.logDetail(entry.requestId)
    detailLogs.value = { ...detailLogs.value, [entry.requestId]: detail.logs }
  } catch (e) {
    error.value = (e as Error).message
  } finally {
    detailLoading.value = ''
  }
}

function logText(entry: LogSummary) {
  const logs = detailLogs.value[entry.requestId] || []
  return [
    `任务 ${entry.requestId}`,
    `账号 ${accountLabel(entry)} (${entry.accountId || '—'})`,
    `类型 ${kindLabel(entry)}${entry.degrade ? ' · 降智闭环' : ''}${entry.automatic ? ' · 自动' : ''} · 状态 ${statusLabel(entry.status)}`,
    ...logs.map(l => `[${displayTime(l.at)}] ${l.message}`),
    ...(!logs.length ? ['暂无详细日志记录'] : []),
    ...(entry.message ? [`结果 ${entry.message}`] : []),
  ].join('\n')
}

async function copyLog(entry: LogSummary) {
  notice.value = ''
  try {
    await navigator.clipboard.writeText(logText(entry))
    notice.value = '已复制该任务日志'
  } catch {
    error.value = '复制失败，请手动选中日志内容复制'
  }
}

async function clearArchive() {
  clearing.value = true
  error.value = ''
  notice.value = ''
  try {
    const res = await api.clearLogs()
    confirmClear.value = false
    detailLogs.value = {}
    expandedId.value = ''
    await load()
    notice.value = `已清理 ${res.cleared} 条历史归档日志（进行中的任务不受影响）`
  } catch (e) {
    error.value = (e as Error).message
  } finally {
    clearing.value = false
  }
}

onMounted(load)
</script>

<template>
  <section class="settings-page" aria-label="运行日志">
    <div class="toolbar">
      <div>
        <h2 class="page-title">运行日志</h2>
        <p class="muted">汇总重新授权、退出登录、账号导入、工作区检测与降智闭环任务；任务离开队列后仍持久保留最近 {{ maxArchived }} 条脱敏日志（总计 {{ counts.total }} · 进行中 {{ counts.active }} · 成功 {{ counts.success }} · 异常/待核对 {{ counts.issue }}）</p>
      </div>
      <div style="display: flex; gap: 8px; flex-wrap: wrap;">
        <ZButton :loading="loading" :disabled="clearing" @click="load"><template #icon><RefreshCw :size="15" /></template>刷新</ZButton>
        <ZButton v-if="!confirmClear" type="danger" variant="plain" :disabled="clearing || !entries.length" @click="confirmClear = true"><template #icon><Trash2 :size="15" /></template>清理归档</ZButton>
        <template v-else>
          <ZButton type="danger" :loading="clearing" @click="clearArchive">确认清理</ZButton>
          <ZButton :disabled="clearing" @click="confirmClear = false">取消</ZButton>
        </template>
      </div>
    </div>

    <Notice v-if="error" tone="danger" role="alert">{{ error }}</Notice>
    <Notice v-if="notice" tone="success" role="status">{{ notice }}</Notice>

    <ZCard as="div" padding="compact" class="panel">
      <div class="toolbar">
        <ZInput v-model="search" class="search" placeholder="搜索邮箱、账号 ID、请求 ID 或报错" clearable aria-label="搜索日志"><template #prefix><Search :size="16" /></template></ZInput>
        <ZSelect v-model="kindFilter" class="filter" :options="kindOptions" aria-label="任务类型筛选" />
        <ZSelect v-model="statusFilter" class="filter" :options="statusOptions" aria-label="任务状态筛选" />
      </div>
      <p v-if="!filtered.length" class="muted" style="padding: 16px 0">暂无匹配的日志记录</p>
      <div v-for="entry in filtered" :key="entry.requestId" style="border-bottom: 1px solid var(--border-color, #e5e7eb); padding: 10px 0;">
        <div style="display: flex; flex-wrap: wrap; gap: 8px; align-items: center; justify-content: space-between; cursor: pointer;" @click="toggleDetail(entry)">
          <div style="display: flex; flex-wrap: wrap; gap: 6px; align-items: center; min-width: 0; flex: 1;">
            <component :is="expandedId === entry.requestId ? ChevronDown : ChevronRight" :size="15" />
            <strong>{{ accountLabel(entry) }}</strong>
            <ZTag size="small" :type="statusTone(entry.status)">{{ statusLabel(entry.status) }}</ZTag>
            <ZTag size="small">{{ kindLabel(entry) }}</ZTag>
            <ZTag v-if="entry.degrade" size="small" type="warning">降智闭环</ZTag>
            <ZTag v-if="entry.automatic" size="small">自动</ZTag>
            <span class="muted" style="font-size: 12px">{{ displayTime(entry.finishedAt || entry.startedAt) }}</span>
            <span class="muted" style="font-size: 12px">· {{ entry.logCount }} 条</span>
          </div>
          <span class="muted" style="font-size: 12px">{{ entry.source === 'archive' ? '已归档' : '队列中' }}</span>
        </div>
        <div v-if="entry.message" :class="['failed', 'review', 'interrupted'].includes(entry.status) ? 'danger' : 'muted'" style="font-size: 12px; margin: 4px 0 0 21px;">
          {{ entry.message }}
        </div>
        <div v-if="expandedId === entry.requestId" style="margin: 8px 0 0 21px;">
          <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px; gap: 8px;">
            <code class="mono muted" style="font-size: 12px">{{ entry.requestId }}</code>
            <ZButton size="small" variant="plain" :disabled="detailLoading === entry.requestId" @click.stop="copyLog(entry)"><template #icon><Copy :size="13" /></template>复制日志</ZButton>
          </div>
          <p v-if="detailLoading === entry.requestId" class="muted" style="font-size: 12px">正在加载日志详情…</p>
          <pre v-else tabindex="0" aria-label="归档任务详细日志" style="margin: 0; max-height: 320px; overflow: auto; padding: 10px 12px; border-radius: 6px; background: var(--bg-subtle, #f8fafc); border: 1px solid var(--border-color, #e5e7eb); font-size: 12px; line-height: 1.5; white-space: pre-wrap; word-break: break-word;">{{ logText(entry) }}</pre>
        </div>
      </div>
    </ZCard>
  </section>
</template>
