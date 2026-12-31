export interface PluginBridge {
  version: number
  theme: string
  request(input: {
    method: string
    path: string
    query?: string
    contentType?: string
    body?: string
  }): Promise<{
    status: number
    contentType: string
    body: ArrayBuffer
  }>
}

declare global {
  interface Window {
    codexProxyPlugin?: PluginBridge
  }
}

export type EntryStatus = 'standby' | 'online' | 'relogin_needed' | 'needs_human' | 'disabled'

export type LoginFlowMode = 'direct_oauth' | 'web_legacy'
export type WatermarkMode = 'count' | 'concurrency' | 'both'
export type ConcurrencyThresholdType = 'slots' | 'percent'

export interface PoolSettings {
  workerUrl: string
  workerToken: string
  workerProxyUrl: string
  loginFlowMode: LoginFlowMode
  forceIpv4: boolean
  targetGroupIds: string[]
  defaultProxyIds: string[]
  defaultWeight: number
  defaultConcurrency: number | null
  autoRenameOnOnboard: boolean
  nameTemplate: string
  autoConcurrencyByPlan: boolean
  planConcurrency: Record<string, number>
  autoRelogin401: boolean
  reloginCooldownMinutes: number
  maxConsecutiveFailures: number
  watermarkEnabled: boolean
  watermarkMode: WatermarkMode
  minOnlineTeams: number
  concurrencyThresholdType: ConcurrencyThresholdType
  concurrencyThreshold: number
  concurrencyAddCount: number
  concurrencyCooldownMinutes: number
  maxReplenishPerHour: number
  autoBindSiwc: boolean
}

export interface TeamPoolLiveStats {
  onlineTeams: number
  usedSlots: number
  totalSlots: number
  usagePercent: number
}

export interface CprAccount {
  id: string
  name: string
  email?: string | null
  planType?: string | null
  status: string
  errorReason?: string | null
  errorMessage?: string | null
  enabled: boolean
  weight: number
  concurrencyLimit?: number | null
  usedSlots?: number
  totalSlots?: number | null
  outboundProxyId?: string | null
  outboundProxyName?: string | null
  outboundProxyEndpoint?: string | null
  groupIds: string[]
  groupNames: string[]
}

export interface CredentialItem {
  id: string
  email: string
  hasPassword: boolean
  hasTotp: boolean
  totpCode?: string | null
  totpRemaining?: number | null
  outboundProxyId?: string | null
  workerProxyUrl?: string | null
  notes: string
  status: EntryStatus
  cprAccountId?: string | null
  cprAccount?: CprAccount | null
  is401?: boolean
  lastActionAtMs?: number | null
  lastSuccessAtMs?: number | null
  lastError?: string | null
  consecutiveFailures: number
  reloginCount: number
  createdAtMs: number
  updatedAtMs: number
}

export interface CprGroup {
  id: string
  name: string
}

export interface CprProxy {
  id: string
  name: string
  endpoint: string
  enabled: boolean
  hasAuthentication: boolean
  country?: string | null
  accountCount: number
}

export interface ActivityEvent {
  id: string
  atMs: number
  kind: string
  email: string
  accountId?: string | null
  ok: boolean
  message: string
}

export interface BuiltinRuntimeStatus {
  state: 'idle' | 'preparing' | 'ready' | 'unavailable'
  version: string
  message: string
  downloadedBytes: number
  totalBytes: number
  runtimeDir?: string | null
  supported: boolean
}

export interface BootstrapData {
  version: string
  engineMode?: 'builtin' | 'external'
  builtinRuntime?: BuiltinRuntimeStatus
  runningIds?: string[]
  syncWarning?: string | null
  settings: PoolSettings
  teamLiveStats?: TeamPoolLiveStats
  recentReplenishCount?: number
  summary: {
    total: number
    online: number
    standby: number
    reloginNeeded: number
    needsHuman: number
    cpr401Unmanaged: number
  }
  items: CredentialItem[]
  groups: CprGroup[]
  proxies: CprProxy[]
  logs: ActivityEvent[]
}

export interface ProxyPreflightItem {
  proxyDisplay: string
  isDirect: boolean
  ok: boolean
  blocked: boolean
  status?: number | null
  latencyMs: number
  landedPath?: string | null
  message: string
  usedCurlCffi: boolean
}

export interface ManualStartResult {
  flowId: string
  authorizationUrl: string
  expiresAt?: string | null
  isRelogin: boolean
  outboundProxyId?: string | null
  email: string
  password: string
  totpCode?: string | null
  totpRemaining?: number | null
}
