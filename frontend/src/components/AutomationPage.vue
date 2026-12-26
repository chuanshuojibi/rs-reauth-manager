<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { ZButton } from '@codex-proxy/ui/button'
import { ZCard } from '@codex-proxy/ui/card'
import Notice from './Notice.vue'
import { ZCheckbox } from '@codex-proxy/ui/checkbox'
import { ZSelect } from '@codex-proxy/ui/select'
import { ZInput } from '@codex-proxy/ui/input'
import { ZSwitch } from '@codex-proxy/ui/switch'
import OmniMailSettings from './OmniMailSettings.vue'
import { api } from '../api'
import { defaultAutomation, schedulingPolicy } from '../types'
import type { Account, AccountGroup, EmailCodePolicy } from '../types'
import { planKey, planLabel, statusText } from '../format'
const props = defineProps<{ enabled: boolean; accounts: Account[] }>()
const emit = defineEmits<{ saved: [] }>()
const config = ref(defaultAutomation()), groups = ref<AccountGroup[]>([])
const ready = ref(false), loading = ref(true), saving = ref(false), error = ref(''), saved = ref(false)
const emailCodePolicy = ref<EmailCodePolicy>('wait')
const scheduling = ref(schedulingPolicy())
const schedulingOptions = [
  { key: 'enableAfterReauth', label: '普通停用账号', hint: '原工作区重新授权成功后启用，已启用的账号保持原状态' },
  { key: 'enableAfterLogoutReauth', label: '此前已退出登录', hint: '通过插件退出所有登录后，手动重新授权成功时启用，不会自动重新登录' },
  { key: 'enableAfterReviewReauth', label: '历史待核对账号', hint: '上次结果不明、任务中断或自动重试已停止，本次重新授权核验通过后启用' },
  { key: 'enableAfterFreeFallback', label: '退回 Free', hint: '原工作区失效后自动切回 Free 或手动确认退回 Free 时适用' },
  { key: 'enableAfterWorkspaceChange', label: '强制更换工作区', hint: '手动选择其他工作区并确认替换后适用，选择当前工作区仍按原账号状态处理' },
] as const
const interval = ref('15'), cooldown = ref('1440'), retries = ref('0')
const statuses = ['error', 'normal', 'quota_paused', 'quota_exhausted', 'rate_limited'].map(value => ({ value, label: statusText({ status: value, enabled: true } as Account) }))
const plans = computed(() => [...new Set(['free', 'plus', 'pro', 'team', 'business', 'unknown', ...props.accounts.map(a => planKey(a.planType)), ...config.value.plans])])
function toggle(key: 'groupIds' | 'statuses' | 'plans', value: string, checked: boolean) { config.value[key] = checked ? [...new Set([...config.value[key], value])] : config.value[key].filter(v => v !== value); saved.value = false }
const matches = computed(() => props.accounts.filter(a => {
  const c = config.value
  return (!c.enabledOnly || a.enabled) && c.statuses.includes(a.status) && (c.allPlans || c.plans.includes(planKey(a.planType))) && (c.allGroups || !a.groups.length && c.includeUngrouped || a.groups.some(g => c.groupIds.includes(g.id)))
}))
async function load() {
  loading.value = true; error.value = ''; ready.value = false
  try {
    const [state, options] = await Promise.all([api.jobs(), api.options()])
    emailCodePolicy.value = state.emailCodePolicy
    scheduling.value = schedulingPolicy(state)
    config.value = state.automation || defaultAutomation(); groups.value = options.groups
    interval.value = String(config.value.intervalMinutes); cooldown.value = String(config.value.cooldownMinutes); retries.value = String(config.value.retryCount); ready.value = true
  } catch (e) { error.value = (e as Error).message }
  finally { loading.value = false }
}
async function save() {
  if (saving.value || loading.value || !ready.value) return
  error.value = ''; saved.value = false
  const minutes = Number(interval.value), cooldownMinutes = Number(cooldown.value), retryCount = Number(retries.value), c = config.value
  if (!Number.isInteger(minutes) || minutes < 1 || minutes > 1440 || !Number.isInteger(cooldownMinutes) || cooldownMinutes < 1 || cooldownMinutes > 10080) { error.value = '扫描间隔为 1–1440 分钟，冷却时间为 1–10080 分钟'; return }
  if (!String(retries.value).trim() || !Number.isInteger(retryCount) || retryCount < 0 || retryCount > 3) { error.value = '网络重试次数为 0–3 次'; return }
  if (!c.statuses.length || !c.allGroups && !c.groupIds.length && !c.includeUngrouped || !c.allPlans && !c.plans.length) { error.value = '请至少选择一种状态、一个分组范围和一种订阅'; return }
  saving.value = true
  try {
    const result = await api.setConfig(props.enabled, { ...c, intervalMinutes: minutes, cooldownMinutes, retryCount }, { emailCodePolicy: emailCodePolicy.value, ...scheduling.value })
    if (result.automation) config.value = result.automation
    scheduling.value = schedulingPolicy(result)
    saved.value = true
    emit('saved')
  }
  catch (e) { error.value = (e as Error).message }
  finally { saving.value = false }
}
onMounted(load)
</script>
<template>
  <section class="settings-page" aria-label="重新授权参数配置">
    <div><h2 class="page-title">参数配置</h2><p class="muted">配置 OmniMail 邮箱 API、重新授权规则和自动扫描范围</p></div>
    <Notice v-if="!enabled" tone="warning">插件总开关已关闭，保存配置后，仍须开启总开关才能执行</Notice>
    <Notice v-if="error" tone="danger" role="alert">{{ error }}</Notice>
    <div v-if="loading || error"><ZButton :loading="loading" @click="load">读取配置与分组</ZButton></div>
    <OmniMailSettings />
    <form v-if="!loading" @submit.prevent="save">
      <fieldset :disabled="saving || !ready" class="settings-fields">
        <ZCard as="div" class="settings-card" title="重新授权后启用账号">
          <p class="muted">分别选择哪些账号在授权写回并核验成功后启用调度，保存后对新任务生效</p>
          <div class="scheduling-options">
            <div v-for="option in schedulingOptions" :key="option.key" class="scheduling-option">
              <ZSwitch v-model="scheduling[option.key]" :label="option.label" :aria-describedby="option.key + '-help'" @change="saved = false" />
              <p :id="option.key + '-help'" class="muted">{{ option.hint }}</p>
            </div>
          </div>
          <p class="muted">退回 Free 或强制更换工作区时，写回前先停止调度，成功后只按对应开关处理，本次结果未确认时不会启用</p>
        </ZCard>
        <ZCard as="div" class="settings-card" title="重新授权邮箱验证码">
          <label class="field-label">要求邮箱验证码时<ZSelect v-model="emailCodePolicy" :options="[{ value: 'wait', label: '等待手动输入验证码' }, { value: 'stop', label: '直接停止任务' }]" aria-label="重新授权邮箱验证码处理方式" /></label>
          <p class="muted">适用于手动和自动重新授权，保存后对新启动的任务生效，等待模式下，在账号重新授权页输入验证码，仍受单号 420 秒超时限制，停止模式下结束当前任务并继续队列</p>
        </ZCard>
        <ZCard as="div" class="settings-card" title="自动重新授权" description="自动授权默认关闭，更新插件不会自动登录">
          <div class="settings-fields">
            <ZSwitch v-model="config.enabled" label="开启自动重新授权" aria-label="开启自动重新授权" />
            <div class="form-grid">
              <label class="field-label">扫描间隔（分钟）<ZInput v-model="interval" type="number" min="1" max="1440" aria-label="扫描间隔（分钟）" /><small>1–1440 分钟</small></label>
              <label class="field-label">同一账号冷却时间（分钟）<ZInput v-model="cooldown" type="number" min="1" max="10080" aria-label="同一账号冷却时间（分钟）" /><small>1–10080 分钟，默认 1440 分钟</small></label>
              <label class="field-label">网络重试次数<ZInput v-model="retries" type="number" min="0" max="3" aria-label="网络重试次数" /><small>0–3 次，0 表示不重试</small></label>
            </div>
            <p class="muted">网络重试仅适用于登录前的临时网络故障，冷却结束后，下一次扫描仍匹配才会重试，次数用完或认证失败后，请核对并手动授权</p>
            <p class="muted">自动授权写回前若仅凭据版本前进，插件会丢弃本次结果，冷却后账号仍异常且匹配规则时，最多重新登录一次，此次数独立于网络重试，再次冲突时，请核对后手动授权</p>
            <ZCheckbox v-model="config.enabledOnly" label="仅处理已启用调度的账号" />
          </div>
        </ZCard>
        <ZCard as="div" class="settings-card" title="匹配范围" description="三项条件同时满足的账号才会被处理">
          <div class="settings-fields">
            <div class="field-block"><h3>分组范围</h3><ZCheckbox v-model="config.allGroups" label="全部分组（包含未分组）" /><div v-if="!config.allGroups" class="choice-grid"><ZCheckbox :model-value="config.includeUngrouped" label="未分组" @change="config.includeUngrouped = $event" /><ZCheckbox v-for="g in groups" :key="g.id" :model-value="config.groupIds.includes(g.id)" :label="g.name" @change="toggle('groupIds', g.id, $event)" /><span v-for="id in config.groupIds.filter(id => !groups.some(g => g.id === id))" :key="id" class="danger">已删除分组：{{ id }} <ZButton size="small" @click="toggle('groupIds', id, false)">移除</ZButton></span></div></div>
            <div class="field-block"><h3>账号状态</h3><div class="choice-grid"><ZCheckbox v-for="s in statuses" :key="s.value" :model-value="config.statuses.includes(s.value)" :label="s.label" @change="toggle('statuses', s.value, $event)" /></div><p class="muted">默认仅异常，选择正常、限流或额度耗尽状态也会触发重新登录</p></div>
            <div class="field-block"><h3>订阅范围</h3><ZCheckbox v-model="config.allPlans" label="全部订阅" /><div v-if="!config.allPlans" class="choice-grid"><ZCheckbox v-for="p in plans" :key="p" :model-value="config.plans.includes(p)" :label="planLabel(p)" @change="toggle('plans', p, $event)" /></div></div>
          </div>
        </ZCard>
        <Notice tone="info">当前条件匹配 {{ matches.length }} 个账号，其中 {{ matches.filter(a => a.notesValid).length }} 个登录资料齐全，按账号原出站设置直连或使用代理，实际执行还会检查账号空闲、冷却及在途任务</Notice>
        <p class="muted">后台扫描由 CPR 维护回调推进，页面关闭后继续生效，写回结果不确定或进程中断的账号不会自动重试，请先手动核对并重新授权，更新配置会取消尚未执行的自动任务</p>
        <div class="form-actions"><ZButton type="primary" :loading="saving" @click="save">保存配置</ZButton><span v-if="saved" class="success" role="status">配置已保存</span></div>
      </fieldset>
    </form>
  </section>
</template>
