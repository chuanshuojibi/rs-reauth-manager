<script setup lang="ts">
import { ref } from 'vue'
import { ZCheckbox } from '@codex-proxy/ui/checkbox'
import { ZInput } from '@codex-proxy/ui/input'
import type { ImportProxy } from '../types'
import { proxyAddress } from '../utilities/proxyAuth'

const props = defineProps<{ proxy: ImportProxy }>()
const manual = ref(false)
const username = ref(''), password = ref(''), fullUrl = ref('')
function resolve() {
  if (!manual.value) return ''
  if (!username.value && !password.value && !fullUrl.value.trim()) throw new Error('请填写认证信息或取消手动填写')
  return proxyAddress(props.proxy, username.value, password.value, fullUrl.value)
}
function clear() { manual.value = false; username.value = ''; password.value = ''; fullUrl.value = '' }
defineExpose({ resolve, clear })
</script>
<template>
  <div class="settings-fields">
    <small v-if="!manual">CPR 自动处理代理认证，无需绑定账号或填写密码</small>
    <ZCheckbox v-model="manual" label="本次登录手动填写代理认证" @change="checked => { if (!checked) clear() }" />
    <template v-if="manual">
      <div class="form-grid">
        <label class="field-label">代理用户名<ZInput v-model="username" autocomplete="off" aria-label="代理用户名" /></label>
        <label class="field-label">代理密码<ZInput v-model="password" type="password" autocomplete="new-password" aria-label="代理密码" /></label>
      </div>
      <label class="field-label">或填写完整认证地址<ZInput v-model="fullUrl" type="password" autocomplete="new-password" placeholder="协议、主机和端口须与所选代理一致" aria-label="登录代理认证地址" /><small>认证信息仅用于本次任务，切换代理后清空</small></label>
    </template>
  </div>
</template>
