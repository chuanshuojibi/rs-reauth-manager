import type { SchedulingPolicy, EmailCodePolicy, AutomationConfig, ImportRequest, EmailChangeRequest, DegradeConfig, DegradeCycle, DegradeManualAction, GroupOption } from '../../types'
import { request, isRecord } from '../request'
import { parseAccounts, parseConfig, parseJobs, parseTick, parseOptions, parseEmailChanges, parseEmailCredentials, parseEmailSettings, parseMailConfig, parseMailDomains, parseLogs, parseLogDetail } from '../schemas/reauth'

export const api = {
  emailSettings: () => request('GET', 'api/email-settings').then(parseEmailSettings),
  saveEmailSettings: (emailSuffix: string, omniMailHost?: string, omniMailTimeoutSeconds?: number, autoImportAfterChange?: boolean, targetMode?: 'suffix' | 'icloud', autoSubmitCode?: boolean, defaultImportGroupIds?: string[]) =>
    request('POST', 'api/email-settings', { emailSuffix, omniMailHost, omniMailTimeoutSeconds, autoImportAfterChange, targetMode, autoSubmitCode, defaultImportGroupIds }).then(parseEmailSettings),
  checkMailConfig: (host: string, timeoutSeconds: number) =>
    request('POST', 'api/omnimail-check', { host, timeoutSeconds }).then(parseMailConfig),
  mailDomains: (host: string, timeoutSeconds: number, accessToken: string) =>
    request('POST', 'api/omnimail-check', { host, timeoutSeconds, accessToken }).then(parseMailDomains),
  mailDomainsWithLogin: (host: string, timeoutSeconds: number, login: { email: string; password: string; deviceName: string; mfaCode?: string }, remember = false) =>
    request('POST', 'api/omnimail-check', { host, timeoutSeconds, login, remember }).then(parseMailDomains),
  mailSite: async () => {
    const data = await request('POST', 'api/omnimail-session', { action: 'status' })
    if (!isRecord(data) || typeof data.site !== 'string') throw new Error('读取 OmniMail 授权失败')
    return data.site
  },
  forgetMail: async () => {
    const data = await request('POST', 'api/omnimail-session', { action: 'forget' })
    return isRecord(data) && data.revoked === true
  },
  mailCode: async (requestId: string, kind?: 'email_change' | 'reauth') => {
    const data = await request('POST', 'api/omnimail-session', { action: 'code', requestId, ...(kind ? { kind } : {}) })
    if (!isRecord(data) || typeof data.code !== 'string' || !/^(?:[0-9]{6})?$/.test(data.code))
      throw new Error('OmniMail 验证码响应无效')
    return data.code
  },
  createIcloudAlias: async (label?: string) => {
    const data = await request('POST', 'api/omnimail-session', { action: 'createIcloudAlias', ...(label ? { label } : {}) })
    if (!isRecord(data) || typeof data.email !== 'string' || !/^[^\s@]+@icloud\.com$/i.test(data.email))
      throw new Error('OmniMail 返回的隐藏邮箱地址无效')
    return data.email
  },
  emailChanges: () => request('GET', 'api/email-changes').then(parseEmailChanges),
  emailBegin: (input: EmailChangeRequest) => request('POST', 'api/email-begin', input).then(parseEmailChanges),
  emailCode: (requestId: string, code: string) => request('POST', 'api/email-code', { requestId, code }).then(parseEmailChanges),
  emailCancel: (requestId: string) => request('POST', 'api/email-cancel', { requestId }).then(parseEmailChanges),
  emailReveal: (requestId: string) => request('POST', 'api/email-reveal', { requestId }).then(parseEmailCredentials),
  emailDelete: (requestId: string) => request('POST', 'api/email-delete', { requestId }).then(parseEmailChanges),
  setConfig: (enabled: boolean, automation?: AutomationConfig, policy?: Partial<SchedulingPolicy> & { emailCodePolicy?: EmailCodePolicy }) => request('POST', 'api/config', { enabled, ...policy, ...(automation ? { automation } : {}) }).then(parseConfig),
  options: () => request('GET', 'api/options').then(parseOptions),
  importAccount: (input: ImportRequest) => request('POST', 'api/import', input).then(parseJobs),
  importChangedEmail: (requestId: string, changeRequestId: string, repairJobId?: string) =>
    request('POST', 'api/import', { requestId, changeRequestId, repairJobId }).then(parseJobs),
  importPhone: (requestId: string, action: 'send' | 'verify', value: string, attempt?: number) => request('POST', 'api/import-phone', { requestId, action, value, attempt }).then(parseTick),
  importBatch: (requestId: string, accounts: ImportRequest[]) => request('POST', 'api/import-batch', { requestId, accounts }).then(parseJobs),
  accounts: () => request('GET', 'api/accounts').then(parseAccounts),
  jobs: () => request('GET', 'api/jobs').then(parseJobs),
  submit: (accountIds: string[], requestId: string) => request('POST', 'api/submit', { accountIds, requestId }).then(parseJobs),
  reauthEmailCode: (requestId: string, code: string) => request('POST', 'api/reauth-email-code', { requestId, code }).then(parseTick),
  logout: (accountIds: string[], requestId: string) => request('POST', 'api/logout', { accountIds, requestId, confirmation: 'logout_all_and_disable' }).then(parseJobs),
  cancel: (requestId: string | null = null) => request('POST', 'api/cancel', { requestId }).then(parseJobs),
  tick: () => request('POST', 'api/tick', {}).then(parseTick),
  detectWorkspaces: (accountId: string, requestId: string) => request('POST', 'api/workspace-detect', { accountIds: [accountId], requestId }).then(parseJobs),
  forceSubmit: (sourceRequestId: string, workspaceId: string, requestId: string, originalWorkspace = false) => request('POST', 'api/force-submit', { sourceRequestId, workspaceId, requestId, confirmation: originalWorkspace ? 'reauth_original_workspace' : 'replace_workspace_and_disable' }).then(parseJobs),
  freeFallback: (sourceRequestId: string, requestId: string) => request('POST', 'api/free-fallback', { sourceRequestId, requestId, confirmation: 'fallback_free_and_disable' }).then(parseJobs),
  degradeCycles: () => request('GET', 'api/degrade-cycles') as Promise<{ config: DegradeConfig; cycles: DegradeCycle[]; groups?: GroupOption[]; now: number }>,
  saveDegradeConfig: (config: DegradeConfig) => request('POST', 'api/degrade-config', config) as Promise<{ config: DegradeConfig; imported?: number }>,
  degradeImport: () => request('POST', 'api/degrade-import', {}) as Promise<{ imported: number }>,
  degradeAction: (accountId: string, action: DegradeManualAction, requestId: string) => request('POST', 'api/degrade-action', { accountId, action, requestId }) as Promise<{ cycle: DegradeCycle }>,
  logs: () => request('GET', 'api/logs').then(parseLogs),
  logDetail: (requestId: string) => request('POST', 'api/log-detail', { requestId }).then(parseLogDetail),
  clearLogs: () => request('POST', 'api/logs-clear', { confirmation: 'clear_logs' }) as Promise<{ cleared: number }>,
}
