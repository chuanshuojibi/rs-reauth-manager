import type { SchedulingPolicy, EmailCodePolicy, AutomationConfig, ImportRequest, EmailChangeRequest, DegradeConfig, DegradeCycle, DegradeManualAction, GroupOption } from '../../types'
import { request } from '../request'
import { parseAccounts, parseConfig, parseJobs, parseTick, parseOptions, parseEmailChanges, parseEmailCredentials, parseEmailSettings } from '../schemas/reauth'

export const api = {
  emailSettings: () => request('GET', 'api/email-settings').then(parseEmailSettings),
  saveEmailSettings: (emailSuffix: string) => request('POST', 'api/email-settings', { emailSuffix }).then(parseEmailSettings),
  emailChanges: () => request('GET', 'api/email-changes').then(parseEmailChanges),
  emailBegin: (input: EmailChangeRequest) => request('POST', 'api/email-begin', input).then(parseEmailChanges),
  emailCode: (requestId: string, code: string) => request('POST', 'api/email-code', { requestId, code }).then(parseEmailChanges),
  emailCancel: (requestId: string) => request('POST', 'api/email-cancel', { requestId }).then(parseEmailChanges),
  emailReveal: (requestId: string) => request('POST', 'api/email-reveal', { requestId }).then(parseEmailCredentials),
  emailDelete: (requestId: string) => request('POST', 'api/email-delete', { requestId }).then(parseEmailChanges),
  setConfig: (enabled: boolean, automation?: AutomationConfig, policy?: Partial<SchedulingPolicy> & { emailCodePolicy?: EmailCodePolicy }) => request('POST', 'api/config', { enabled, ...policy, ...(automation ? { automation } : {}) }).then(parseConfig),
  options: () => request('GET', 'api/options').then(parseOptions),
  importAccount: (input: ImportRequest) => request('POST', 'api/import', input).then(parseJobs),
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
}
