import type { Account, Job, EmailCodePolicy, AutomationConfig, Options, EmailChangeRecord, LogSummary, LogDetail } from '../../types'
import { schedulingKeys, schedulingPolicy, type SchedulingPolicy } from '../../types'
import { normalizeEmailSuffix } from '../../utilities/emailSuffix'
import { isRecord } from '../request'

function parseEmailCodePolicy(value: unknown): EmailCodePolicy {
  if (value === undefined) return 'wait'
  if (value !== 'wait' && value !== 'stop') throw new Error('邮箱验证码处理配置无效')
  return value
}

function parseScheduling(value: Record<string, unknown>): SchedulingPolicy {
  const policy = schedulingPolicy()
  for (const key of schedulingKeys) {
    const flag = value[key]
    if (flag === undefined) continue
    if (typeof flag !== 'boolean') throw new Error('重新授权后启用账号配置无效')
    policy[key] = flag
  }
  return policy
}

export function parseConfig(value: unknown): { enabled: boolean; automation?: AutomationConfig; emailCodePolicy: EmailCodePolicy } & SchedulingPolicy {
  if (!isRecord(value) || typeof value.enabled !== 'boolean') throw new Error('插件开关状态无效')
  return { emailCodePolicy: parseEmailCodePolicy(value.emailCodePolicy), ...parseScheduling(value), enabled: value.enabled, ...(value.automation === undefined ? {} : { automation: parseAutomation(value.automation) }) }
}

const nullableString = (value: unknown) => value === null || typeof value === 'string'
const nullableTime = (value: unknown) => value === null || typeof value === 'number' && Number.isFinite(value) && value >= 0
function subscription(value: unknown): boolean {
  if (value === undefined || value === null) return true
  if (!isRecord(value)) return false
  return ['expiresAt', 'graceEndsAt', 'observedAt'].every(k => value[k] === undefined || nullableTime(value[k]))
    && ['isDelinquent', 'willRenew'].every(k => value[k] === undefined || value[k] === null || typeof value[k] === 'boolean')
}
function account(value: unknown): value is Account {
  return isRecord(value) && typeof value.id === 'string' && typeof value.name === 'string'
    && nullableString(value.email) && nullableString(value.planType) && nullableString(value.proxy)
    && nullableString(value.accessTokenExpiresAt) && typeof value.enabled === 'boolean'
    && (value.addedAt === undefined || nullableString(value.addedAt))
    && (value.updatedAt === undefined || nullableString(value.updatedAt))
    && subscription(value.subscription)
    && (value.workspaceId === undefined || nullableString(value.workspaceId))
    && typeof value.notesValid === 'boolean' && typeof value.status === 'string'
    && Array.isArray(value.groups) && value.groups.every(group => isRecord(group) && typeof group.id === 'string' && typeof group.name === 'string')
}
function job(value: unknown): value is Job {
  return isRecord(value) && typeof value.requestId === 'string' && typeof value.accountId === 'string'
    && typeof value.message === 'string' && typeof value.step === 'string'
    && (value.changeRequestId === undefined || typeof value.changeRequestId === 'string')
    && (value.smsError === undefined || typeof value.smsError === 'string' && value.smsError.length <= 800)
    && (value.phoneAttempt === undefined || typeof value.phoneAttempt === 'number' && Number.isSafeInteger(value.phoneAttempt) && value.phoneAttempt >= 0)
    && (value.label === undefined || typeof value.label === 'string' && value.label.length <= 254)
    && typeof value.status === 'string' && ['queued', 'running', 'success', 'failed', 'review', 'interrupted', 'cancelled'].includes(value.status)
    && nullableTime(value.startedAt) && nullableTime(value.finishedAt)
    && (value.kind === undefined || typeof value.kind === 'string' && ['', 'reauth', 'import', 'logout', 'workspace'].includes(value.kind))
    && (value.workspaceChoices === undefined || Array.isArray(value.workspaceChoices) && value.workspaceChoices.length <= 30 && value.workspaceChoices.every(w => isRecord(w) && typeof w.id === 'string' && /^[A-Za-z0-9_-]{1,128}$/.test(w.id) && (w.name === undefined || typeof w.name === 'string' && [...w.name].length <= 80)))
    && (value.forceWorkspaceId === undefined || nullableString(value.forceWorkspaceId))
    && (value.logs === undefined || Array.isArray(value.logs) && value.logs.length <= 100 && value.logs.every(log => isRecord(log) && typeof log.at === 'number' && Number.isSafeInteger(log.at) && log.at >= 0 && typeof log.message === 'string' && log.message.length <= 1000))
}
export function parseAccounts(value: unknown): { accounts: Account[] } {
  if (!isRecord(value) || !Array.isArray(value.accounts) || !value.accounts.every(account))
    throw new Error('插件账号列表格式无效')
  return { accounts: value.accounts }
}
export function parseJobs(value: unknown): { jobs: Job[]; blockedAccountIds: string[]; enabled?: boolean; automation?: AutomationConfig; emailCodePolicy: EmailCodePolicy } & SchedulingPolicy {
  if (!isRecord(value) || !Array.isArray(value.jobs) || !value.jobs.every(job))
    throw new Error('插件任务列表格式无效')
  if (value.enabled !== undefined && typeof value.enabled !== 'boolean') throw new Error('插件开关状态无效')
  const blockedAccountIds = value.blockedAccountIds === undefined ? [] : value.blockedAccountIds
  if (!Array.isArray(blockedAccountIds) || !blockedAccountIds.every(id => typeof id === 'string')) throw new Error('自动授权阻止列表格式无效')
  return { emailCodePolicy: parseEmailCodePolicy(value.emailCodePolicy), ...parseScheduling(value), jobs: value.jobs, blockedAccountIds, ...(value.enabled === undefined ? {} : { enabled: value.enabled }), ...(value.automation === undefined ? {} : { automation: parseAutomation(value.automation) }) }
}
export function parseTick(value: unknown): { ok: true } {
  if (!isRecord(value) || value.ok !== true) throw new Error('插件任务推进结果无效')
  return { ok: true }
}

export function parseAutomation(value: unknown): AutomationConfig {
  if (!isRecord(value) || !['enabled', 'allGroups', 'includeUngrouped', 'allPlans', 'enabledOnly'].every(k => typeof value[k] === 'boolean')
    || !['intervalMinutes', 'cooldownMinutes'].every(k => typeof value[k] === 'number' && Number.isSafeInteger(value[k]) && Number(value[k]) > 0)
    || Number(value.intervalMinutes) > 1440 || Number(value.cooldownMinutes) > 10080
    || typeof value.retryCount !== 'number' || !Number.isInteger(value.retryCount) || value.retryCount < 0 || value.retryCount > 3
    || !['groupIds', 'statuses', 'plans'].every(k => Array.isArray(value[k]) && value[k].every((v: unknown) => typeof v === 'string')))
    throw new Error('自动授权配置格式无效')
  return value as unknown as AutomationConfig
}
export function parseOptions(value: unknown): Options {
  if (!isRecord(value) || !Array.isArray(value.groups) || !value.groups.every(g => isRecord(g) && typeof g.id === 'string' && typeof g.name === 'string')
    || !Array.isArray(value.proxies) || !value.proxies.every(p => isRecord(p) && ['id', 'name', 'endpoint'].every(k => typeof p[k] === 'string') && typeof p.enabled === 'boolean' && typeof p.hasAuthentication === 'boolean' && (p.accountCount == null || (typeof p.accountCount === 'number' && Number.isSafeInteger(p.accountCount) && p.accountCount >= 0))))
    throw new Error('导入选项格式无效')
  return value as unknown as Options
}

export function parseEmailChanges(value: unknown): { records: EmailChangeRecord[] } {
  if (!isRecord(value) || !Array.isArray(value.records) || value.records.length > 100 || !value.records.every(r => isRecord(r)
    && (r.sourceAccountId === undefined || nullableString(r.sourceAccountId))
    && ['requestId', 'email', 'newEmail', 'step', 'message'].every(k => typeof r[k] === 'string')
    && typeof r.status === 'string' && ['running', 'verifying', 'success', 'failed', 'review', 'interrupted', 'cancelled'].includes(r.status)
    && typeof r.createdAt === 'number' && Number.isSafeInteger(r.createdAt) && r.createdAt >= 0 && typeof r.hasCredentials === 'boolean'
    && (r.logs === undefined || Array.isArray(r.logs) && r.logs.length <= 100 && r.logs.every(log => isRecord(log) && typeof log.at === 'number' && Number.isSafeInteger(log.at) && log.at >= 0 && typeof log.message === 'string' && log.message.length <= 1000))))
    throw new Error('邮箱换绑记录格式无效')
  return value as unknown as { records: EmailChangeRecord[] }
}
export function parseEmailCredentials(value: unknown): string {
  if (!isRecord(value) || typeof value.credentials !== 'string' || value.credentials.length > 2000) throw new Error('换绑资料格式无效')
  return value.credentials
}
export function parseEmailSettings(value: unknown) {
  if (!isRecord(value) || typeof value.emailSuffix !== 'string' || value.emailSuffix.length > 253) throw new Error('邮箱后缀设置格式无效')
  const { emailSuffix, omniMailHost, omniMailTimeoutSeconds, autoImportAfterChange, targetMode, autoSubmitCode, defaultImportGroupIds } = value
  if (omniMailHost !== undefined && (typeof omniMailHost !== 'string' || omniMailHost.length > 253))
    throw new Error('OmniMail 站点域名无效')
  if (omniMailTimeoutSeconds !== undefined && (typeof omniMailTimeoutSeconds !== 'number' || !Number.isInteger(omniMailTimeoutSeconds) || omniMailTimeoutSeconds < 2 || omniMailTimeoutSeconds > 10))
    throw new Error('OmniMail 超时设置无效')
  if (autoImportAfterChange !== undefined && typeof autoImportAfterChange !== 'boolean')
    throw new Error('换绑后自动登录配置无效')
  if (targetMode !== undefined && targetMode !== 'suffix' && targetMode !== 'icloud')
    throw new Error('换绑目标模式配置无效')
  if (autoSubmitCode !== undefined && typeof autoSubmitCode !== 'boolean')
    throw new Error('自动提交验证码配置无效')
  if (defaultImportGroupIds !== undefined && (!Array.isArray(defaultImportGroupIds) || !defaultImportGroupIds.every(id => typeof id === 'string')))
    throw new Error('默认导入分组配置无效')
  return { emailSuffix, ...(omniMailHost !== undefined && { omniMailHost }), ...(omniMailTimeoutSeconds !== undefined && { omniMailTimeoutSeconds }), ...(autoImportAfterChange !== undefined && { autoImportAfterChange }), ...(targetMode !== undefined && { targetMode }), ...(autoSubmitCode !== undefined && { autoSubmitCode }), ...(defaultImportGroupIds !== undefined && { defaultImportGroupIds }) }
}

export function parseMailConfig(value: unknown) {
  if (!isRecord(value) || typeof value.mailRefreshInterval !== 'number' || ![0, 5, 10, 30, 60, 120].includes(value.mailRefreshInterval))
    throw new Error('OmniMail 公开配置格式无效')
  return value.mailRefreshInterval
}

export function parseMailDomains(value: unknown): string[] {
  if (!isRecord(value) || !Array.isArray(value.domains) || value.domains.length > 256 ||
      !value.domains.every(d => typeof d === 'string' && d && normalizeEmailSuffix(d) === d))
    throw new Error('OmniMail 收件域名格式无效')
  return value.domains
}

function logSummary(value: unknown): value is LogSummary {
  return isRecord(value) && typeof value.requestId === 'string' && typeof value.accountId === 'string'
    && typeof value.label === 'string' && typeof value.kind === 'string'
    && typeof value.automatic === 'boolean' && typeof value.degrade === 'boolean'
    && typeof value.status === 'string' && typeof value.step === 'string' && typeof value.message === 'string'
    && nullableTime(value.startedAt) && nullableTime(value.finishedAt)
    && typeof value.logCount === 'number' && Number.isSafeInteger(value.logCount) && value.logCount >= 0
    && (value.source === 'queue' || value.source === 'archive')
}
export function parseLogs(value: unknown): { entries: LogSummary[]; maxArchived: number; now: number } {
  if (!isRecord(value) || !Array.isArray(value.entries) || !value.entries.every(logSummary))
    throw new Error('运行日志列表格式无效')
  return {
    entries: value.entries,
    maxArchived: typeof value.maxArchived === 'number' ? value.maxArchived : 160,
    now: typeof value.now === 'number' ? value.now : Date.now(),
  }
}
export function parseLogDetail(value: unknown): LogDetail {
  if (!isRecord(value) || !logSummary(value.entry) || !Array.isArray(value.logs)
    || !value.logs.every(log => isRecord(log) && typeof log.at === 'number' && Number.isSafeInteger(log.at) && log.at >= 0 && typeof log.message === 'string'))
    throw new Error('任务日志详情格式无效')
  return value as unknown as LogDetail
}
