<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { ZButton } from '@codex-proxy/ui/button'
import { ZCard } from '@codex-proxy/ui/card'
import { ZInput } from '@codex-proxy/ui/input'
import { api } from '../api'
import type { Job } from '../types'
import Notice from './Notice.vue'

const props = defineProps<{ job?: Job }>()
const emit = defineEmits<{ submitted: [] }>()
const panel = ref<HTMLElement>()
const input = ref(props.job?.step === 'import_phone' ? '+' : ''), error = ref('')
const busy = ref(false), submitted = ref(false)
const sending = computed(() => props.job?.step === 'import_phone')
const verifying = computed(() => props.job?.step === 'import_sms_code')
const value = computed(() => sending.value ? input.value.replace(/[ ()-]/g, '') : input.value.trim())
const valid = computed(() => sending.value ? /^\+[1-9][0-9]{7,14}$/.test(value.value) : verifying.value && /^[0-9]{6}$/.test(value.value))
const waitingForSms = computed(() => sending.value || props.job?.step === 'import_sms_sending')

onMounted(() => {
  if (props.job) panel.value?.scrollIntoView({ block: 'nearest' })
})

async function submit(cancel = false) {
  if (!props.job || busy.value || (!cancel && (submitted.value || !valid.value))) return
  busy.value = true
  error.value = ''
  try {
    if (cancel) await api.cancel(props.job.requestId)
    else await api.importPhone(props.job.requestId, sending.value ? 'send' : 'verify', value.value, props.job.phoneAttempt)
    submitted.value = true
    input.value = ''
    emit('submitted')
  } catch (e) {
    error.value = (e as Error).message
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <aside ref="panel" class="import-phone" :aria-disabled="!job" aria-label="导入手机验证">
    <ZCard as="div" title="手机验证">
      <div class="settings-fields">
        <p>{{ job ? job.label || '当前导入账号' : '当前无需手机验证' }}</p>
        <template v-if="!job || (!submitted && (sending || verifying))">
          <Notice v-if="sending && job?.smsError" tone="danger" role="alert">短信发送失败 · OpenAI · {{ job?.smsError }}</Notice>
          <label v-if="!job || sending" class="field-label">手机号
            <ZInput v-model="input" @keydown.enter.prevent="submit()" :disabled="!job" type="tel" inputmode="tel" :maxlength="28" autocomplete="off" placeholder="+86 138 0000 0000" aria-label="导入验证手机号" />
            <small v-if="job?.smsError">请换用其他本人手机号，填写国际区号后手动重试，无需重新登录</small>
            <small v-else>请填写本人手机号，包含 + 和国家或地区代码，共 8 至 15 位数字</small>
          </label>
          <label v-else class="field-label">短信验证码
            <ZInput v-model="input" @keydown.enter.prevent="submit()" inputmode="numeric" :maxlength="6" autocomplete="one-time-code" placeholder="请输入六位数字" aria-label="六位短信验证码" />
            <small role="status">短信已发送，请输入收到的验证码</small>
          </label>
          <ZButton type="primary" @click="submit()" :loading="busy" :disabled="!job || busy || !valid">{{ verifying ? '验证并继续导入' : job?.smsError ? '换号重试' : '发送短信验证码' }}</ZButton>
        </template>
        <p v-else role="status">{{ waitingForSms ? '正在请求短信验证码…' : '正在验证并继续导入…' }}</p>
        <Notice v-if="error" tone="danger" role="alert">{{ error }}</Notice>
        <ZButton native-type="button" :disabled="!job || busy" @click="submit(true)">取消当前导入</ZButton>
      </div>
    </ZCard>
  </aside>
</template>

<style scoped>
.import-phone[aria-disabled="true"] {
  filter: grayscale(1);
  opacity: 0.65;
}
</style>
