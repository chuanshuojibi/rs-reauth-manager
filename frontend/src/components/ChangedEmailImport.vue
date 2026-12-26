<script setup lang="ts">
import { computed, ref } from 'vue'
import { ZButton } from '@codex-proxy/ui/button'
import { api } from '../api'
import { isActive, progress } from '../format'
import type { EmailChangeRecord, Job } from '../types'
import { requestId } from '../utilities/requestId'
import ImportPhone from './ImportPhone.vue'
import Notice from './Notice.vue'

const props = defineProps<{ record: EmailChangeRecord; jobs: Job[]; enabled: boolean }>()
const emit = defineEmits<{ submitted: [] }>()
const error = ref('')
const busy = ref(false)
const job = computed(() => [...props.jobs].reverse().find(j => j.kind === 'import' &&
  j.changeRequestId === props.record.requestId))
const repairJob = computed(() => job.value?.status === 'review' && job.value.accountId === props.record.sourceAccountId
  ? job.value : undefined)
const disabled = computed(() => !props.enabled || busy.value || props.jobs.some(isActive))
async function submit() {
  if (disabled.value) return
  busy.value = true
  error.value = ''
  try {
    await api.importChangedEmail(requestId(), props.record.requestId, repairJob.value?.requestId)
  } catch (e) {
    error.value = (e as Error).message + '，请先核对导入任务再重试'
  } finally {
    busy.value = false
    emit('submitted')
  }
}
</script>
<template>
  <div class="settings-fields">
    <h3>沿用原账号配置导入</h3>
    <Notice v-if="job" :tone="job.status === 'success' ? 'success' : isActive(job) ? 'info' : 'warning'" role="status">
      {{ progress(job) }} · {{ job.message }}
    </Notice>
    <ImportPhone v-if="job && isActive(job) && ['import_phone', 'import_sms_sending', 'import_sms_code'].includes(job.step)"
      :key="job.requestId + job.step + job.phoneAttempt" :job="job" @submitted="emit('submitted')" />
    <template v-if="repairJob">
      <Notice tone="warning">CPR 返回了原账号记录。可用已保存的换绑资料补写登录备注，保留当前设置。请核对分组、权重、并发、图标和调度开关。</Notice>
      <ZButton type="primary" :disabled="disabled" :loading="busy" @click="submit">核对新邮箱并补写登录备注</ZButton>
    </template>
    <template v-else-if="!job || ['failed', 'cancelled', 'review', 'interrupted'].includes(job.status)">
      <Notice v-if="job?.status === 'review' || job?.accountId" tone="warning">请先在 CPR 账号列表核对上次导入结果。已有新邮箱账号时，插件会阻止重复导入。</Notice>
      <p class="muted">使用新邮箱登录并自动选择工作区。CPR 会在用户和工作区相同时更新原账号，其他情况创建新账号。导入后同步配置和登录备注。</p>
      <ZButton type="primary" :disabled="disabled" :loading="busy" @click="submit">确认导入并同步配置</ZButton>
    </template>
    <Notice v-if="error" tone="danger" role="alert">{{ error }}</Notice>
  </div>
</template>
