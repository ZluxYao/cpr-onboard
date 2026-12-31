import type { BootstrapData, BuiltinRuntimeStatus, ManualStartResult, PoolSettings, ProxyPreflightItem } from './types'

async function request<T>(method: 'GET' | 'POST', path: string, body?: unknown): Promise<T> {
  const host = window.codexProxyPlugin
  if (!host || host.version !== 2 || typeof host.request !== 'function') {
    throw new Error('请从 Codex Proxy RS 的插件管理页面打开本扩展')
  }
  const [rawRoute, rawQuery] = path.split('?')
  const route = rawRoute.replace(/^\/+/, '')
  const reply = await host.request({
    method,
    path: route,
    query: rawQuery ?? '',
    ...(method === 'POST'
      ? { contentType: 'application/json', body: JSON.stringify(body ?? {}) }
      : {}),
  })
  const text = new TextDecoder().decode(reply.body)
  let parsed: Record<string, unknown> = {}
  try {
    parsed = text ? JSON.parse(text) : {}
  } catch {
    throw new Error(`接口返回非 JSON（HTTP ${reply.status}）`)
  }
  const errObj = parsed.error
  const errMsg = typeof errObj === 'string'
    ? errObj
    : (errObj && typeof errObj === 'object' && typeof (errObj as Record<string, unknown>).message === 'string')
      ? String((errObj as Record<string, unknown>).message)
      : (typeof parsed.message === 'string' && reply.status >= 400 ? parsed.message : '')
  if (reply.status < 200 || reply.status >= 300 || errMsg) {
    throw new Error(errMsg || `请求失败（HTTP ${reply.status}）`)
  }
  return parsed as T
}

export const api = {
  bootstrap: () => request<BootstrapData>('GET', 'api/bootstrap'),
  saveSettings: (settings: PoolSettings) =>
    request<{ ok: boolean; settings: PoolSettings; builtinRuntime?: BuiltinRuntimeStatus }>('POST', 'api/settings', settings),
  prepareRuntime: () =>
    request<{ ok: boolean; builtinRuntime: BuiltinRuntimeStatus }>('POST', 'api/runtime/prepare', {}),
  testWorker: (workerUrl: string, workerToken: string, workerProxyUrl?: string) =>
    request<{ ok: boolean; url?: string; status?: number; mode?: string; builtinRuntime?: BuiltinRuntimeStatus; detail?: Record<string, unknown> }>('POST', 'api/worker/test', { workerUrl, workerToken, workerProxyUrl }),
  preflightProxies: (payload: { workerProxyUrl: string; defaultProxyIds?: string[]; loginFlowMode: string; forceIpv4: boolean }) =>
    request<{ ok: boolean; loginFlowMode: string; forceIpv4: boolean; items: ProxyPreflightItem[] }>('POST', 'api/proxies/preflight', payload),
  importPool: (payload: { text: string; outboundProxyId?: string }) =>
    request<{ ok: boolean; added: number; updated: number; errors: string[] }>('POST', 'api/pool/import', payload),
  updateEntry: (payload: Record<string, unknown>) =>
    request<{ ok: boolean }>('POST', 'api/pool/update', payload),
  deleteEntries: (ids: string[]) =>
    request<{ ok: boolean; deleted: number }>('POST', 'api/pool/delete', { ids }),
  revealSecret: (id: string) =>
    request<{ id: string; email: string; password: string; totpSecret: string; totpCode?: string | null; totpRemaining?: number | null }>('POST', 'api/pool/secret', { id }),
  onboard: (ids: string[]) =>
    request<{ ok: boolean; succeeded: number; failed: number; results: { id: string; email: string; ok: boolean; error?: string }[] }>('POST', 'api/pool/onboard', { ids }),
  manualStart: (payload: { id: string; outboundProxyId?: string }) =>
    request<ManualStartResult>('POST', 'api/pool/manual/start', payload),
  manualComplete: (payload: { id: string; flowId: string; callbackUrl: string; isRelogin: boolean }) =>
    request<{ ok: boolean; accountId?: string; message: string }>('POST', 'api/pool/manual/complete', payload),
  applyProfile: (settings?: PoolSettings) =>
    request<{ ok: boolean; updated: number; skipped: number; failed: number; error?: string | null }>('POST', 'api/pool/apply-profile', settings ? { settings } : {}),
  tickNow: () => request<{ ok: boolean; relogged: number; replenished: number; failed: number; needReloginCount: number }>('POST', 'api/pool/tick', {}),
  clearLogs: () => request<{ ok: boolean }>('POST', 'api/logs/clear', {}),
}
