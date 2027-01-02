export interface AccountGroup { id: string; name: string }
export interface AccountSubscription { expiresAt?: number | null; graceEndsAt?: number | null; isDelinquent?: boolean | null; willRenew?: boolean | null; observedAt?: number | null }
export interface Account { id: string; name: string; email: string | null; enabled: boolean; planType: string | null; status: string; accessTokenExpiresAt: string | null; addedAt?: string | null; updatedAt?: string | null; subscription?: AccountSubscription | null; proxy: string | null; notesValid: boolean; groups: AccountGroup[]; workspaceId?: string | null }
export interface Job { changeRequestId?: string; kind?: string; smsError?: string; phoneAttempt?: number; label?: string; automatic?: boolean; requestId: string; accountId: string; status: string; step: string; message: string; startedAt: number | null; finishedAt: number | null; workspaceChoices?: { id: string; name?: string }[]; forceWorkspaceId?: string | null; logs?: { at: number; message: string }[] }
export interface Bridge { readonly version: 2; readonly theme: 'light' | 'dark'; request(input: { method: 'GET' | 'POST'; path: string; contentType?: string; body?: string }): Promise<{ status: number; contentType: string; body: ArrayBuffer }> }
declare global { interface Window { codexProxyPlugin?: Bridge } }

export type EmailCodePolicy = 'wait' | 'stop'

export const schedulingKeys = [
  'enableAfterReauth', 'enableAfterLogoutReauth', 'enableAfterReviewReauth',
  'enableAfterFreeFallback', 'enableAfterWorkspaceChange',
] as const
export type SchedulingPolicy = Record<typeof schedulingKeys[number], boolean>
export function schedulingPolicy(source?: SchedulingPolicy): SchedulingPolicy {
  const policy = {} as SchedulingPolicy
  for (const key of schedulingKeys) policy[key] = source?.[key] ?? false
  return policy
}

export interface AutomationConfig {
  enabled: boolean; intervalMinutes: number; cooldownMinutes: number; retryCount: number
  allGroups: boolean; groupIds: string[]; includeUngrouped: boolean
  statuses: string[]; allPlans: boolean; plans: string[]; enabledOnly: boolean
}
export const defaultAutomation = (): AutomationConfig => ({ enabled: false, intervalMinutes: 15, cooldownMinutes: 1440, retryCount: 0, allGroups: true, groupIds: [], includeUngrouped: true, statuses: ['error'], allPlans: true, plans: [], enabledOnly: true })
export interface ImportSettings {
  notes: string; enabled: boolean; concurrencyLimit: number | null; weight: number
  modelAccess: { mode: 'all' | 'allowlist' | 'denylist'; models: string[] }; groupIds: string[]
}
export interface ImportRequest {
  requestId: string; email: string; password: string; totpSecret: string; name: string
  workspaceId: string; transport: 'http' | 'prefer_websocket'; outboundProxyId: string
  loginProxyUrl: string; saveLoginNotes: boolean; settings: ImportSettings
}
export interface ImportProxy { id: string; name: string; endpoint: string; enabled: boolean; hasAuthentication: boolean; accountCount?: number | null }
export interface Options { groups: AccountGroup[]; proxies: ImportProxy[] }
export type EmailChangeRequest = { requestId: string; email: string; newEmail: string; proxyUrl: string; outboundProxyId?: string } & (
  | { sourceAccount: { id: string; endpoint: string } }
  | { password: string; totpSecret: string }
)
export interface EmailChangeRecord {
  sourceAccountId?: string | null
  requestId: string; email: string; newEmail: string; status: 'running' | 'verifying' | 'success' | 'failed' | 'review' | 'interrupted' | 'cancelled'
  step: string; message: string; createdAt: number; hasCredentials: boolean; logs?: { at: number; message: string }[]
}
export type DegradeCycleState = 'normal' | 'logging_out' | 'cooling' | 'reauthing' | 'rechecking' | 'review' | 'cancelled'
export type DegradeManualAction = 'trigger_now' | 'retry_logout' | 'cancel' | 'force_enable' | 'remove'
export interface GroupOption { id: string; name: string }
export interface DegradeConfig {
  enabled: boolean; cooldownHours: number; degradedGroupId: string; normalGroupId: string
  jzjcPluginId: string; maxRecheckRetries: number; maxRounds: number; recheckEnableTemporarily?: boolean
}
export const defaultDegradeConfig = (): DegradeConfig => ({
  enabled: false, cooldownHours: 50, degradedGroupId: '', normalGroupId: '',
  jzjcPluginId: 'personal.modeltrace-health', maxRecheckRetries: 1, maxRounds: 0, recheckEnableTemporarily: false,
})
export interface DegradeTimelineEvent { at: number; round: number; event: string; state: DegradeCycleState; message: string }
export interface DegradeCycle {
  accountId: string; state: DegradeCycleState; cycleId: string; round: number
  totalDegraded: number; totalRecovered: number; degradedAt: number | null; loggedOutAt: number | null
  cooldownUntil: number | null; lastVerdict: string | null; lastError: string | null
  recheckTempEnabled?: boolean; updatedAt: number; timeline: DegradeTimelineEvent[]
}
export interface LogSummary {
  requestId: string; accountId: string; label: string; kind: string
  automatic: boolean; degrade: boolean; status: string; step: string; message: string
  startedAt: number | null; finishedAt: number | null; logCount: number; source: 'queue' | 'archive'
}
export interface LogDetail {
  entry: LogSummary
  logs: { at: number; message: string }[]
}
