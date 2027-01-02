import type { Account, Job } from './types'

export function resultMessage(job?: Job): string {
  const message = job?.message || ''
  if (message === '2FA 验证未通过，请检查原账号备注') return '历史记录：2FA 流程未完成，未记录具体原因，不能据此判断密钥错误'
  if (message === '协议登录未完成，请检查账号或代理后重试') return '历史记录：协议登录未完成，未记录具体失败阶段'
  return message
}

export const isActive = (job?: Job) => !!job && ['queued', 'running'].includes(job.status)
export const needsReauth = (account: Account) => account.status === 'error'
export const isUnfinished = (job?: Job) => !!job && ['failed', 'review', 'interrupted'].includes(job.status)
export function planKey(value: string | null) { return value?.trim().toLowerCase() || 'unknown' }
export function planLabel(value: string) { return ({ team: 'Team', business: 'Business', plus: 'Plus', pro: 'Pro', free: 'Free', unknown: '未知' } as Record<string, string>)[planKey(value)] || value }
export function planType(value: string | null): 'success' | 'info' | 'primary' | 'default' {
  const plan = value?.trim().toLowerCase()
  return plan === 'team' || plan === 'business' ? 'success' : plan === 'plus' ? 'info' : plan?.startsWith('pro') ? 'primary' : 'default'
}
export function displayTime(value?: number | string | null) {
  if (value == null) return '-'
  const date = new Date(value)
  return Number.isFinite(date.getTime()) ? date.toLocaleString('zh-CN', { hour12: false }) : '-'
}
export function statusText(a: Account) { return !a.enabled ? '已停用' : ({ normal: '正常', error: '异常', quota_paused: '额度暂停', quota_exhausted: '额度耗尽', rate_limited: '限流' } as Record<string, string>)[a.status] || a.status }
export function progress(job?: Job) {
  if (job?.kind === 'logout') return ({ queued: '等待退出', preparing: '核对账号', logout: '退出中', logged_out: '已退出', success: '已退出', failed: '退出失败', review: '需要核对', interrupted: '已中断', cancelled: '已取消' } as Record<string, string>)[job.step] || '退出中'
  if (job?.step === 'workspace_detected') return '已检测工作区'
  if (job?.kind === 'workspace' && job.status === 'failed') return '检测工作区失败'
  return !job ? '未执行' : ({ queued: '等待处理', preparing: '核对资料', session: '建立会话', login: '协议登录', mfa: '验证 2FA', import_phone: '等待填写手机号', import_sms_sending: '正在发送短信', import_sms_code: '等待短信验证码', import_sms_verifying: '正在验证短信验证码', reauth_email_code: '等待邮箱验证码', reauth_email_verifying: '验证邮箱验证码', saving: '写回授权', revision_conflict: '凭据版本冲突', success: '已写回', free: '登录成功', failed: '登录失败', workspace: '工作区不匹配', review: '需要核对', interrupted: '已中断', cancelled: '已取消' } as Record<string, string>)[job.step] || '登录中'
}

export type Tone = 'default' | 'primary' | 'success' | 'info' | 'warning' | 'danger'
export function statusTone(a: Account): Tone {
  if (!a.enabled) return 'default'
  return ({ normal: 'success', error: 'danger', quota_paused: 'warning', quota_exhausted: 'warning', rate_limited: 'warning' } as Record<string, Tone>)[a.status] || 'default'
}
export function jobTone(job?: Job): Tone {
  if (!job) return 'default'
  if (job.status === 'success') return 'success'
  if (isUnfinished(job)) return 'danger'
  return isActive(job) ? 'info' : 'default'
}
export function expiryInfo(value: string | null, now = Date.now()): { text: string; tone: Tone; title: string } {
  const at = value ? new Date(value).getTime() : NaN
  if (!Number.isFinite(at)) return { text: '未知', tone: 'default', title: '' }
  const left = at - now, title = displayTime(value)
  if (left <= 0) return { text: '已过期', tone: 'danger', title }
  const hours = left / 3600000
  if (hours < 1) return { text: `${Math.max(1, Math.round(left / 60000))} 分钟后到期`, tone: 'warning', title }
  if (hours < 24) return { text: `${Math.floor(hours)} 小时后到期`, tone: 'warning', title }
  return { text: `${Math.floor(hours / 24)} 天后到期`, tone: 'default', title }
}
export function ageInfo(addedAt?: string | null, updatedAt?: string | null, now = Date.now()): { text: string; date: string; title: string; ms: number | null } {
  const at = addedAt ? new Date(addedAt).getTime() : NaN
  if (!Number.isFinite(at)) return { text: '未知', date: '', title: '', ms: null }
  const d = new Date(at)
  const date = `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`
  const elapsed = Math.max(0, now - at)
  const hours = elapsed / 3600000
  const text = hours < 1
    ? `${Math.max(1, Math.floor(elapsed / 60000))} 分钟前`
    : hours < 24
      ? `${Math.floor(hours)} 小时前`
      : `${Math.floor(hours / 24)} 天前`
  const parts = [`加入/授权时间：${displayTime(addedAt)}`]
  if (updatedAt && updatedAt !== addedAt && Number.isFinite(new Date(updatedAt).getTime())) {
    parts.push(`最近更新：${displayTime(updatedAt)}`)
  }
  return { text, date, title: parts.join('\n'), ms: at }
}
function shortDate(ms: number) {
  const d = new Date(ms)
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`
}
export function subInfo(sub?: Account['subscription'], now = Date.now()): { text: string; tone: Tone; title: string } | null {
  if (!sub) return null
  const tips: string[] = []
  if (sub.graceEndsAt) tips.push(`宽限截止：${displayTime(sub.graceEndsAt)}`)
  if (sub.expiresAt) tips.push(`本期结束：${displayTime(sub.expiresAt)}`)
  if (sub.isDelinquent === true) tips.push('状态：付款逾期')
  if (sub.willRenew === false) tips.push('自动续费：已关闭')
  else if (sub.willRenew === true) tips.push('自动续费：已开启')
  if (sub.observedAt) tips.push(`查询于（重置插件）：${displayTime(sub.observedAt)}`)
  const title = tips.join('\n')
  const target = sub.graceEndsAt ?? sub.expiresAt ?? null
  if (!target) {
    return sub.isDelinquent === true ? { text: '订阅付款逾期', tone: 'danger', title } : null
  }
  const label = sub.graceEndsAt ? '宽限' : '订阅'
  const left = target - now
  const days = Math.floor(Math.abs(left) / 86400000)
  const rel = left <= 0
    ? (sub.graceEndsAt ? '已过宽限' : '已到期')
    : days < 1
      ? `${Math.max(1, Math.floor(left / 3600000))} 小时后`
      : `${days} 天后`
  const tone: Tone = sub.isDelinquent === true || left <= 0
    ? 'danger'
    : sub.graceEndsAt || left < 3 * 86400000
      ? 'warning'
      : 'default'
  return { text: `${label} ${shortDate(target)}（${rel}）`, tone, title }
}
