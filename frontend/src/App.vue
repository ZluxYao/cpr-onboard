<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue'
import { ZButton } from '@codex-proxy/ui/button'
import { ZCheckbox } from '@codex-proxy/ui/checkbox'
import { ZInput } from '@codex-proxy/ui/input'
import { ZSelect } from '@codex-proxy/ui/select'
import { ZSwitch } from '@codex-proxy/ui/switch'
import {
  CheckCircle2,
  CircleAlert,
  Copy,
  ExternalLink,
  KeyRound,
  Pencil,
  Play,
  Plus,
  RefreshCw,
  ScrollText,
  Settings as SettingsIcon,
  ShieldCheck,
  Trash2,
  Zap,
} from '@lucide/vue'
import ViewportDialog from './components/ViewportDialog.vue'
import { api } from './api'
import { copyText, selectElementText } from './clipboard'
import type {
  BootstrapData,
  CredentialItem,
  EntryStatus,
  ManualStartResult,
  PoolSettings,
  ProxyPreflightItem,
} from './types'

const data = ref<BootstrapData | null>(null)
const loading = ref(false)
const pending = ref('')
const batchProgress = ref('')
const notice = ref('')
const error = ref('')
const tab = ref<'pool' | 'logs'>('pool')
const keyword = ref('')
const statusFilter = ref<'all' | EntryStatus>('all')
const selectedIds = ref<string[]>([])
const copiedKey = ref('')
const tickOffsetSecs = ref(0)

// Batch import modal
const importOpen = ref(false)
const importText = ref('')
const importProxyId = ref('')
const importError = ref('')

// Manual auth / relogin fallback modal
const manualOpen = ref(false)
const manualItem = ref<CredentialItem | null>(null)
const manualProxyId = ref('')
const manualFlow = ref<ManualStartResult | null>(null)
const manualCallback = ref('')
const manualError = ref('')

// Edit entry modal
const editOpen = ref(false)
const editDraft = ref({
  id: '',
  email: '',
  password: '',
  totpSecret: '',
  outboundProxyId: '',
  workerProxyUrl: '',
  notes: '',
  status: 'standby' as EntryStatus,
})
const editError = ref('')

// Delete confirmation modal
const deleteOpen = ref(false)
const deleteTargets = ref<CredentialItem[]>([])

const DEFAULT_PLAN_CONCURRENCY: Record<string, number> = {
  team5x: 20,
  team: 5,
  pro500: 8,
  pro200: 4,
  pro100: 2,
  plus: 1,
}

const PLAN_CONCURRENCY_TIERS = [
  { key: 'team5x', label: 'Team 5x' },
  { key: 'team', label: 'Team 1x' },
  { key: 'pro500', label: 'Pro 500' },
  { key: 'pro200', label: 'Pro 200' },
  { key: 'pro100', label: 'Pro 100' },
  { key: 'plus', label: 'Plus' },
] as const

// Settings modal
const settingsOpen = ref(false)
const settingsTab = ref<'onboard' | 'auto' | 'engine'>('onboard')
const settingsDraft = ref<PoolSettings>({
  workerUrl: '',
  workerToken: '',
  workerProxyUrl: '',
  loginFlowMode: 'direct_oauth',
  forceIpv4: true,
  targetGroupIds: [],
  defaultProxyIds: [],
  defaultWeight: 100,
  defaultConcurrency: null,
  autoRenameOnOnboard: true,
  nameTemplate: '{状态码}-{档位码}-{套餐}-{邮箱}',
  autoConcurrencyByPlan: true,
  planConcurrency: { ...DEFAULT_PLAN_CONCURRENCY },
  autoRelogin401: true,
  reloginCooldownMinutes: 30,
  maxConsecutiveFailures: 3,
  watermarkEnabled: false,
  watermarkMode: 'count',
  minOnlineTeams: 0,
  concurrencyThresholdType: 'slots',
  concurrencyThreshold: 15,
  concurrencyAddCount: 1,
  concurrencyCooldownMinutes: 5,
  maxReplenishPerHour: 5,
  autoBindSiwc: false,
})
const settingsWeightInput = ref('100')
const settingsConcInput = ref('')
const settingsPlanConcInputs = ref<Record<string, string>>({
  team5x: '20',
  team: '5',
  pro500: '8',
  pro200: '4',
  pro100: '2',
  plus: '1',
})
const settingsCooldownInput = ref('30')
const settingsMaxFailInput = ref('3')
const settingsMinOnlineInput = ref('0')
const settingsConcThresholdInput = ref('15')
const settingsConcAddInput = ref('1')
const settingsConcCooldownInput = ref('5')
const settingsMaxHourInput = ref('5')
const settingsError = ref('')
const workerTestMsg = ref('')
const profileApplyMsg = ref('')
const preflightItems = ref<ProxyPreflightItem[]>([])

const concurrencyThresholdTypeOptions = [
  { value: 'slots', label: '在跑并发数 > 阈值（推荐）' },
  { value: 'percent', label: '并发占用率 ≥ 阈值 %' },
]

const replenishRulePreview = computed(() => {
  if (!settingsDraft.value.watermarkEnabled) return ''
  const mode = settingsDraft.value.watermarkMode
  const minN = Math.max(0, Number(settingsMinOnlineInput.value) || 0)
  const th = Math.max(0, Number(settingsConcThresholdInput.value) || 0)
  const addN = Math.min(5, Math.max(1, Number(settingsConcAddInput.value) || 1))
  const cd = Math.max(0, Number(settingsConcCooldownInput.value) || 0)
  const maxH = Math.max(1, Number(settingsMaxHourInput.value) || 5)
  const parts: string[] = []
  if (mode === 'count' || mode === 'both') {
    parts.push(`目标组健康 Team < ${minN} 号时自动补齐至 ${minN} 号`)
  }
  if (mode === 'concurrency' || mode === 'both') {
    const cond = settingsDraft.value.concurrencyThresholdType === 'percent'
      ? `并发占用率 ≥ ${Math.min(100, Math.max(1, th))}%`
      : `当前在跑并发 > ${th}`
    parts.push(`${cond} 时自动加 ${addN} 个号（冷却 ${cd} 分钟）`)
  }
  return `${parts.join('；或 ')}；每小时最多加 ${maxH} 个号。`
})

const nameTemplatePreview = computed(() => {
  const tpl = (settingsDraft.value.nameTemplate || '').trim() || '{状态码}-{档位码}-{套餐}-{邮箱}'
  return tpl
    .replace(/\{状态码\}/g, '0')
    .replace(/\{通道码\}/g, '0')
    .replace(/\{状态\}/g, '正常')
    .replace(/\{档位码\}/g, '0')
    .replace(/\{套餐\}/g, 'team5x')
    .replace(/\{邮箱\}/g, 'demo@icloud.com')
    .replace(/\{邮箱前缀\}/g, 'demo')
})

const loginFlowOptions = [
  { value: 'direct_oauth', label: '直连 auth.openai.com OAuth（推荐，跳过 chatgpt.com 首页）' },
  { value: 'web_legacy', label: '经典 chatgpt.com Web 流程（兼容模式）' },
]

function parseProxyLines(raw?: string | null): string[] {
  const seen = new Set<string>()
  const out: string[] = []
  for (const line of (raw || '').split(/\r?\n/)) {
    const trimmed = line.trim()
    if (!trimmed || trimmed.startsWith('#')) continue
    if (!seen.has(trimmed)) {
      seen.add(trimmed)
      out.push(trimmed)
    }
  }
  return out
}

const settingsProxyCount = computed(() => parseProxyLines(settingsDraft.value.workerProxyUrl).length)

const collator = new Intl.Collator('zh-CN', { numeric: true, sensitivity: 'base' })

const proxyOptions = computed(() => {
  const list = data.value?.proxies ?? []
  return [
    { value: '', label: '自动 / 跟随设置' },
    ...list.map(p => ({
      value: p.id,
      label: `${p.country ? `[${p.country}] ` : ''}${p.name}${p.hasAuthentication ? ' [带鉴权]' : ''}${p.enabled ? '' : ' [已停用]'}`,
    })),
  ]
})

const filteredItems = computed(() => {
  const rows = data.value?.items ?? []
  const kw = keyword.value.trim().toLowerCase()
  return [...rows]
    .filter(item => {
      if (statusFilter.value !== 'all' && item.status !== statusFilter.value) return false
      if (!kw) return true
      const hay = [
        item.email,
        item.notes,
        item.cprAccount?.name,
        item.cprAccount?.outboundProxyName,
        ...(item.cprAccount?.groupNames ?? []),
      ]
        .filter(Boolean)
        .join(' ')
        .toLowerCase()
      return hay.includes(kw)
    })
    .sort((a, b) => {
      const rank = (s: EntryStatus) =>
        s === 'relogin_needed' ? 0 : s === 'needs_human' ? 1 : s === 'standby' ? 2 : s === 'online' ? 3 : 4
      const rDiff = rank(a.status) - rank(b.status)
      if (rDiff !== 0) return rDiff
      return collator.compare(a.email, b.email)
    })
})

const allFilteredSelected = computed(() => {
  if (!filteredItems.value.length) return false
  return filteredItems.value.every(i => selectedIds.value.includes(i.id))
})

function toggleSelectAll(checked: boolean) {
  if (checked) {
    selectedIds.value = Array.from(new Set([...selectedIds.value, ...filteredItems.value.map(i => i.id)]))
  } else {
    const visible = new Set(filteredItems.value.map(i => i.id))
    selectedIds.value = selectedIds.value.filter(id => !visible.has(id))
  }
}

function toggleSelectOne(id: string, checked: boolean) {
  selectedIds.value = checked
    ? Array.from(new Set([...selectedIds.value, id]))
    : selectedIds.value.filter(x => x !== id)
}

function statusMeta(item: CredentialItem): { text: string; tone: string } {
  switch (item.status) {
    case 'online':
      return { text: '已在线', tone: 'tone-green' }
    case 'relogin_needed':
      return { text: '401 需重登', tone: 'tone-danger' }
    case 'needs_human':
      return { text: '需人工介入', tone: 'tone-warning' }
    case 'disabled':
      return { text: '已停用', tone: '' }
    default:
      return { text: '候补待上号', tone: 'tone-info' }
  }
}

function maskProxyUrl(raw?: string | null): string {
  const s = (raw || '').trim()
  if (!s) return ''
  try {
    const u = new URL(s)
    u.username = ''
    u.password = ''
    return u.toString().replace(/\/$/, '')
  } catch {
    return '已配置登录代理'
  }
}

function loginProxyMeta(item: CredentialItem): { text: string; warn: boolean } {
  const entryPool = parseProxyLines(item.workerProxyUrl)
  if (entryPool.length > 1) {
    return { text: `单号代理池 ${entryPool.length} 条轮换（首条 ${maskProxyUrl(entryPool[0])}）`, warn: false }
  }
  if (entryPool.length === 1) {
    return { text: `登录出口：${maskProxyUrl(entryPool[0])}`, warn: false }
  }
  const globalPool = parseProxyLines(data.value?.settings.workerProxyUrl)
  if (globalPool.length > 1) {
    return { text: `代理池 ${globalPool.length} 条轮换（首条 ${maskProxyUrl(globalPool[0])}）`, warn: false }
  }
  if (globalPool.length === 1) {
    return { text: `登录出口：${maskProxyUrl(globalPool[0])}`, warn: false }
  }
  const chosenId = item.cprAccount?.outboundProxyId || item.outboundProxyId || (data.value?.settings.defaultProxyIds[0] || '')
  if (chosenId) {
    const p = data.value?.proxies.find(x => x.id === chosenId && x.enabled)
    if (p?.hasAuthentication) {
      return { text: `自动走 CPR 宿主通道（免填账密）`, warn: false }
    }
    if (p?.endpoint) {
      return { text: `登录复用：${maskProxyUrl(p.endpoint)}`, warn: false }
    }
  }
  return { text: '登录出口：服务器直连', warn: false }
}

function proxyNameOf(item: CredentialItem): string {
  if (item.cprAccount?.outboundProxyName) return item.cprAccount.outboundProxyName
  if (item.outboundProxyId) {
    const p = data.value?.proxies.find(x => x.id === item.outboundProxyId)
    if (p) return p.name
  }
  return '自动分配 / 直连'
}

function formatTime(ms?: number | null): string {
  if (!ms) return '—'
  return new Date(ms).toLocaleString('zh-CN', { hour12: false })
}

function totpCountdown(rem?: number | null): number | null {
  if (rem == null) return null
  const left = rem - tickOffsetSecs.value
  return left > 0 ? left : 0
}

async function copyField(key: string, val?: string | null) {
  if (!val) return
  const ok = await copyText(val)
  if (ok) {
    copiedKey.value = key
    setTimeout(() => {
      if (copiedKey.value === key) copiedKey.value = ''
    }, 1800)
  } else {
    error.value = '复制失败，请手动选中文本复制。'
  }
}

async function loadBootstrap(silent = false) {
  if (!silent) {
    loading.value = true
    error.value = ''
  }
  try {
    data.value = await api.bootstrap()
    tickOffsetSecs.value = 0
    const existing = new Set((data.value?.items ?? []).map(i => i.id))
    selectedIds.value = selectedIds.value.filter(id => existing.has(id))
  } catch (e) {
    if (!silent) error.value = (e as Error).message
  } finally {
    if (!silent) loading.value = false
  }
}

async function runTickNow() {
  error.value = ''
  notice.value = ''
  pending.value = 'tick'
  try {
    const res = await api.tickNow()
    await loadBootstrap(true)
    notice.value = `巡检完成：401 自动重登 ${res.relogged} 个、水位补位 ${res.replenished} 个、失败 ${res.failed} 个（当前待重登 ${res.needReloginCount} 个）。`
  } catch (e) {
    error.value = (e as Error).message
  } finally {
    pending.value = ''
  }
}

function openImport() {
  importText.value = ''
  importProxyId.value = ''
  importError.value = ''
  importOpen.value = true
}

async function submitImport() {
  if (!importText.value.trim()) {
    importError.value = '请粘贴至少一行凭据（格式：邮箱----密码----2FA）。'
    return
  }
  importError.value = ''
  pending.value = 'import'
  try {
    const res = await api.importPool({
      text: importText.value,
      outboundProxyId: importProxyId.value || undefined,
    })
    importOpen.value = false
    await loadBootstrap(true)
    notice.value = `导入完成：新增 ${res.added} 个、更新 ${res.updated} 个${res.errors.length ? `（跳过 ${res.errors.length} 行无效格式）` : ''}。`
  } catch (e) {
    importError.value = (e as Error).message
  } finally {
    pending.value = ''
  }
}

function isEntryRunning(id: string): boolean {
  return pending.value === `onboard:${id}` || (data.value?.runningIds ?? []).includes(id)
}

async function runWorkerOnboard(ids: string[]) {
  if (!ids.length) return
  error.value = ''
  notice.value = ''
  batchProgress.value = ''
  const engineLabel = data.value?.engineMode === 'external' ? '外部 Worker' : '内置 2FA 引擎'
  let succeeded = 0
  let failed = 0
  let firstErr = ''
  try {
    for (let idx = 0; idx < ids.length; idx += 1) {
      const id = ids[idx]
      const email = data.value?.items.find(i => i.id === id)?.email || id
      pending.value = ids.length === 1 ? `onboard:${id}` : 'onboard:batch'
      if (ids.length > 1) {
        batchProgress.value = `正在使用${engineLabel}上号（${idx + 1}/${ids.length}）：${email}…`
      }
      try {
        const res = await api.onboard([id])
        succeeded += res.succeeded
        failed += res.failed
        if (!firstErr && res.failed > 0) {
          firstErr = res.results.find(r => !r.ok)?.error || '请查看日志详情'
        }
      } catch (e) {
        failed += 1
        if (!firstErr) firstErr = (e as Error).message
      }
      await loadBootstrap(true)
    }
    if (failed === 0) {
      notice.value = `${engineLabel}执行成功：完成 ${succeeded} 个账号的上号/重登。`
    } else {
      error.value = `成功 ${succeeded} 个，失败 ${failed} 个：${firstErr || '请查看日志详情'}`
    }
  } finally {
    pending.value = ''
    batchProgress.value = ''
  }
}

function openManualModal(item: CredentialItem) {
  manualItem.value = item
  manualProxyId.value = item.outboundProxyId || ''
  manualFlow.value = null
  manualCallback.value = ''
  manualError.value = ''
  manualOpen.value = true
}

async function startManualFlow() {
  if (!manualItem.value) return
  manualError.value = ''
  pending.value = 'manual-start'
  try {
    manualFlow.value = await api.manualStart({
      id: manualItem.value.id,
      outboundProxyId: manualProxyId.value || undefined,
    })
    tickOffsetSecs.value = 0
  } catch (e) {
    manualError.value = (e as Error).message
  } finally {
    pending.value = ''
  }
}

async function refreshManualTotp() {
  if (!manualItem.value || !manualFlow.value) return
  try {
    const sec = await api.revealSecret(manualItem.value.id)
    manualFlow.value = {
      ...manualFlow.value,
      totpCode: sec.totpCode,
      totpRemaining: sec.totpRemaining,
    }
    tickOffsetSecs.value = 0
  } catch { /* ignore */ }
}

function openManualTab() {
  if (!manualFlow.value?.authorizationUrl) return
  window.open(manualFlow.value.authorizationUrl, '_blank', 'noopener,noreferrer')
}

async function submitManualCallback() {
  if (!manualItem.value || !manualFlow.value) return
  if (!manualCallback.value.trim()) {
    manualError.value = '请粘贴浏览器跳转后的完整回调 URL。'
    return
  }
  manualError.value = ''
  pending.value = 'manual-complete'
  try {
    const res = await api.manualComplete({
      id: manualItem.value.id,
      flowId: manualFlow.value.flowId,
      callbackUrl: manualCallback.value.trim(),
      isRelogin: manualFlow.value.isRelogin,
    })
    manualOpen.value = false
    await loadBootstrap(true)
    notice.value = `${manualItem.value.email}：${res.message}`
  } catch (e) {
    manualError.value = (e as Error).message
  } finally {
    pending.value = ''
  }
}

async function openEditModal(item: CredentialItem) {
  editError.value = ''
  editDraft.value = {
    id: item.id,
    email: item.email,
    password: '',
    totpSecret: '',
    outboundProxyId: item.outboundProxyId || '',
    workerProxyUrl: item.workerProxyUrl || '',
    notes: item.notes || '',
    status: item.status,
  }
  editOpen.value = true
}

async function submitEdit() {
  editError.value = ''
  pending.value = 'edit'
  try {
    await api.updateEntry({ ...editDraft.value })
    editOpen.value = false
    await loadBootstrap(true)
    notice.value = `已更新 ${editDraft.value.email} 凭据配置。`
  } catch (e) {
    editError.value = (e as Error).message
  } finally {
    pending.value = ''
  }
}

function requestDelete(items: CredentialItem[]) {
  if (!items.length) return
  deleteTargets.value = items
  deleteOpen.value = true
}

async function confirmDelete() {
  const ids = deleteTargets.value.map(i => i.id)
  if (!ids.length) return
  error.value = ''
  notice.value = ''
  pending.value = 'delete'
  try {
    const res = await api.deleteEntries(ids)
    deleteOpen.value = false
    deleteTargets.value = []
    await loadBootstrap(true)
    notice.value = `已从候补池移除 ${res.deleted} 条凭据（不影响 CPR 中已存在的账号）。`
  } catch (e) {
    error.value = (e as Error).message
  } finally {
    pending.value = ''
  }
}

function openSettings() {
  const cur = data.value?.settings
  const planMap = cur?.planConcurrency ? { ...cur.planConcurrency } : { ...DEFAULT_PLAN_CONCURRENCY }
  settingsDraft.value = {
    workerUrl: cur?.workerUrl || '',
    workerToken: cur?.workerToken || '',
    workerProxyUrl: cur?.workerProxyUrl || '',
    loginFlowMode: cur?.loginFlowMode === 'web_legacy' ? 'web_legacy' : 'direct_oauth',
    forceIpv4: cur?.forceIpv4 ?? true,
    targetGroupIds: [...(cur?.targetGroupIds ?? [])],
    defaultProxyIds: [...(cur?.defaultProxyIds ?? [])],
    defaultWeight: cur?.defaultWeight ?? 100,
    defaultConcurrency: cur?.defaultConcurrency ?? null,
    autoRenameOnOnboard: cur?.autoRenameOnOnboard ?? true,
    nameTemplate: cur?.nameTemplate || '{状态码}-{档位码}-{套餐}-{邮箱}',
    autoConcurrencyByPlan: cur?.autoConcurrencyByPlan ?? true,
    planConcurrency: planMap,
    autoRelogin401: cur?.autoRelogin401 ?? true,
    reloginCooldownMinutes: cur?.reloginCooldownMinutes ?? 30,
    maxConsecutiveFailures: cur?.maxConsecutiveFailures ?? 3,
    watermarkEnabled: cur?.watermarkEnabled ?? false,
    watermarkMode: cur?.watermarkMode ?? 'count',
    minOnlineTeams: cur?.minOnlineTeams ?? 0,
    concurrencyThresholdType: cur?.concurrencyThresholdType ?? 'slots',
    concurrencyThreshold: cur?.concurrencyThreshold ?? 15,
    concurrencyAddCount: cur?.concurrencyAddCount ?? 1,
    concurrencyCooldownMinutes: cur?.concurrencyCooldownMinutes ?? 5,
    maxReplenishPerHour: cur?.maxReplenishPerHour ?? 5,
    autoBindSiwc: cur?.autoBindSiwc ?? false,
  }
  settingsWeightInput.value = String(settingsDraft.value.defaultWeight)
  settingsConcInput.value = settingsDraft.value.defaultConcurrency != null ? String(settingsDraft.value.defaultConcurrency) : ''
  const tierInputs: Record<string, string> = {}
  for (const t of PLAN_CONCURRENCY_TIERS) {
    const v = planMap[t.key]
    tierInputs[t.key] = v != null && v > 0 ? String(v) : ''
  }
  settingsPlanConcInputs.value = tierInputs
  settingsCooldownInput.value = String(settingsDraft.value.reloginCooldownMinutes)
  settingsMaxFailInput.value = String(settingsDraft.value.maxConsecutiveFailures)
  settingsMinOnlineInput.value = String(settingsDraft.value.minOnlineTeams)
  settingsConcThresholdInput.value = String(settingsDraft.value.concurrencyThreshold)
  settingsConcAddInput.value = String(settingsDraft.value.concurrencyAddCount)
  settingsConcCooldownInput.value = String(settingsDraft.value.concurrencyCooldownMinutes)
  settingsMaxHourInput.value = String(settingsDraft.value.maxReplenishPerHour)
  settingsError.value = ''
  workerTestMsg.value = ''
  profileApplyMsg.value = ''
  preflightItems.value = []
  settingsOpen.value = true
}

async function runProxyPreflight() {
  settingsError.value = ''
  preflightItems.value = []
  pending.value = 'preflight-proxies'
  try {
    const res = await api.preflightProxies({
      workerProxyUrl: settingsDraft.value.workerProxyUrl,
      defaultProxyIds: settingsDraft.value.defaultProxyIds,
      loginFlowMode: settingsDraft.value.loginFlowMode,
      forceIpv4: settingsDraft.value.forceIpv4,
    })
    preflightItems.value = res.items
  } catch (e) {
    settingsError.value = (e as Error).message
  } finally {
    pending.value = ''
  }
}

function toggleGroupSelection(id: string) {
  const list = settingsDraft.value.targetGroupIds
  settingsDraft.value.targetGroupIds = list.includes(id)
    ? list.filter(x => x !== id)
    : [...list, id]
}

function toggleProxySelection(id: string) {
  const list = settingsDraft.value.defaultProxyIds
  settingsDraft.value.defaultProxyIds = list.includes(id)
    ? list.filter(x => x !== id)
    : [...list, id]
}

async function triggerPrepareRuntime() {
  error.value = ''
  pending.value = 'prepare-runtime'
  try {
    const res = await api.prepareRuntime()
    if (data.value) {
      data.value = { ...data.value, builtinRuntime: res.builtinRuntime }
    }
    notice.value = res.builtinRuntime.state === 'ready'
      ? '内置 2FA 引擎已就绪，可直接点击一键上号。'
      : res.builtinRuntime.message
  } catch (e) {
    error.value = (e as Error).message
  } finally {
    pending.value = ''
  }
}

async function runWorkerHealthCheck() {
  workerTestMsg.value = ''
  settingsError.value = ''
  pending.value = 'test-worker'
  try {
    const res = await api.testWorker(
      settingsDraft.value.workerUrl,
      settingsDraft.value.workerToken,
      settingsDraft.value.workerProxyUrl,
    )
    if (res.mode === 'builtin' && res.builtinRuntime) {
      if (data.value) {
        data.value = { ...data.value, builtinRuntime: res.builtinRuntime }
      }
      workerTestMsg.value = res.builtinRuntime.message
    } else {
      workerTestMsg.value = `外部 Worker 连通正常（HTTP ${res.status} · ${res.url}）`
    }
  } catch (e) {
    settingsError.value = (e as Error).message
  } finally {
    pending.value = ''
  }
}

function buildValidatedSettings(): PoolSettings | null {
  settingsError.value = ''
  const weight = Number(settingsWeightInput.value.trim())
  if (!Number.isInteger(weight) || weight < 1 || weight > 100) {
    settingsError.value = '默认权重须为 1–100 的整数。'
    return null
  }
  const concRaw = settingsConcInput.value.trim()
  const conc = concRaw ? Number(concRaw) : null
  if (conc !== null && (!Number.isInteger(conc) || conc < 1)) {
    settingsError.value = '兜底默认并发上限须为正整数或留空。'
    return null
  }
  const planConc: Record<string, number> = {}
  for (const t of PLAN_CONCURRENCY_TIERS) {
    const raw = (settingsPlanConcInputs.value[t.key] || '').trim()
    if (!raw) continue
    const num = Number(raw)
    if (!Number.isInteger(num) || num < 1) {
      settingsError.value = `${t.label} 并发上限须为正整数或留空。`
      return null
    }
    planConc[t.key] = num
  }
  const tpl = (settingsDraft.value.nameTemplate || '').trim()
  if (settingsDraft.value.autoRenameOnOnboard && !tpl) {
    settingsError.value = '开启上号后自动改名时，命名模板不能为空。'
    return null
  }
  const rawConcTh = Number(settingsConcThresholdInput.value)
  const concThreshold = settingsDraft.value.concurrencyThresholdType === 'percent'
    ? Math.min(100, Math.max(1, Number.isFinite(rawConcTh) ? Math.round(rawConcTh) : 80))
    : Math.min(10000, Math.max(0, Number.isFinite(rawConcTh) ? Math.round(rawConcTh) : 15))
  const concAdd = Math.min(5, Math.max(1, Number(settingsConcAddInput.value) || 1))
  const concCooldown = Math.min(1440, Math.max(0, Number.isFinite(Number(settingsConcCooldownInput.value)) ? Math.round(Number(settingsConcCooldownInput.value)) : 5))
  return {
    ...settingsDraft.value,
    defaultWeight: weight,
    defaultConcurrency: conc,
    nameTemplate: tpl || '{状态码}-{档位码}-{套餐}-{邮箱}',
    planConcurrency: planConc,
    reloginCooldownMinutes: Math.max(1, Number(settingsCooldownInput.value) || 30),
    maxConsecutiveFailures: Math.max(1, Number(settingsMaxFailInput.value) || 3),
    minOnlineTeams: Math.max(0, Number(settingsMinOnlineInput.value) || 0),
    concurrencyThreshold: concThreshold,
    concurrencyAddCount: concAdd,
    concurrencyCooldownMinutes: concCooldown,
    maxReplenishPerHour: Math.max(1, Number(settingsMaxHourInput.value) || 5),
  }
}

async function runApplyProfileToOnline() {
  profileApplyMsg.value = ''
  const validated = buildValidatedSettings()
  if (!validated) return
  pending.value = 'apply-profile'
  try {
    await api.saveSettings(validated)
    const res = await api.applyProfile(validated)
    await loadBootstrap(true)
    if (res.failed > 0) {
      settingsError.value = `已更新 ${res.updated} 个、跳过 ${res.skipped} 个，失败 ${res.failed} 个：${res.error || '请稍后重试'}`
    } else {
      profileApplyMsg.value = `已保存并套用到池内在线号：更新 ${res.updated} 个、无需改动 ${res.skipped} 个。`
    }
  } catch (e) {
    settingsError.value = (e as Error).message
  } finally {
    pending.value = ''
  }
}

async function submitSettings() {
  const validated = buildValidatedSettings()
  if (!validated) return
  pending.value = 'save-settings'
  try {
    await api.saveSettings(validated)
    settingsOpen.value = false
    await loadBootstrap(true)
    notice.value = '已保存 Team 上号、自动改名与并发配置。'
  } catch (e) {
    settingsError.value = (e as Error).message
  } finally {
    pending.value = ''
  }
}

async function clearLogsNow() {
  pending.value = 'clear-logs'
  try {
    await api.clearLogs()
    await loadBootstrap(true)
  } finally {
    pending.value = ''
  }
}

let secTimer: number | undefined
let runtimePollCounter = 0
onMounted(() => {
  void loadBootstrap()
  secTimer = window.setInterval(() => {
    tickOffsetSecs.value += 1
    // Auto-refresh TOTP codes cleanly when the 30s window rolls over.
    const anyExpired = (data.value?.items ?? []).some(
      i => i.totpRemaining != null && i.totpRemaining - tickOffsetSecs.value <= 0,
    )
    const isPreparing = data.value?.engineMode !== 'external' && data.value?.builtinRuntime?.state === 'preparing'
    if (isPreparing) {
      runtimePollCounter += 1
    } else {
      runtimePollCounter = 0
    }
    if ((anyExpired || (isPreparing && runtimePollCounter % 2 === 0)) && !pending.value) {
      void loadBootstrap(true)
    }
  }, 1000)
})
onUnmounted(() => {
  if (secTimer !== undefined) window.clearInterval(secTimer)
})
</script>

<template>
  <main class="page">
    <header class="topbar">
      <div>
        <div class="title-block">
          <h1>CPR Team 上号</h1>
          <span v-if="data" class="ver-tag">v{{ data.version }}</span>
          <span
            v-if="data && data.engineMode === 'external'"
            class="tag-chip tone-info"
          >
            外部 Worker 模式
          </span>
          <span
            v-else-if="data?.builtinRuntime?.state === 'ready'"
            class="tag-chip tone-green"
            :title="data.builtinRuntime.message"
          >
            ● 内置 2FA 引擎就绪
          </span>
          <span
            v-else-if="data?.builtinRuntime?.state === 'preparing'"
            class="tag-chip tone-info"
          >
            ● {{ data.builtinRuntime.message }}
          </span>
          <span
            v-else-if="data?.builtinRuntime"
            class="tag-chip tone-warning"
            :title="data.builtinRuntime.message"
          >
            ● 内置引擎未就绪
          </span>
          <span v-if="data" class="tag-chip" :title="data.settings.loginFlowMode === 'web_legacy' ? '经典 chatgpt.com Web 登录入口' : '直连 auth.openai.com/oauth/authorize（跳过 chatgpt.com 首页）'">
            {{ data.settings.loginFlowMode === 'web_legacy' ? 'Web 流程' : '直连 OAuth' }}{{ data.settings.forceIpv4 ? ' · IPv4' : '' }}
          </span>
        </div>
        <p class="subtitle">
          内置无浏览器 2FA 引擎（安装即用、免配外部 Worker）：免加密口令、Team 401 自动原地重登、实时 6 位 2FA 手工兜底，SIWC 默认不启用。
        </p>
      </div>
      <div class="topbar-actions">
        <ZButton :loading="pending === 'tick'" :disabled="!!pending" @click="runTickNow">
          <template #icon><Zap :size="15" /></template>
          立即巡检 401
        </ZButton>
        <ZButton type="primary" :disabled="!!pending" @click="openImport">
          <template #icon><Plus :size="15" /></template>
          批量导入
        </ZButton>
        <ZButton :disabled="!!pending" @click="openSettings">
          <template #icon><SettingsIcon :size="15" /></template>
          设置
        </ZButton>
        <ZButton :loading="loading" :disabled="!!pending" @click="loadBootstrap()">
          <template #icon><RefreshCw :size="15" /></template>
          刷新
        </ZButton>
      </div>
    </header>

    <div
      v-if="data && data.engineMode !== 'external' && data.builtinRuntime && data.builtinRuntime.state === 'unavailable'"
      class="notice tone-warning"
      role="status"
    >
      <CircleAlert :size="16" />
      <span>{{ data.builtinRuntime.message }}</span>
      <div class="notice-actions">
        <ZButton v-if="data.builtinRuntime.supported" size="small" :loading="pending === 'prepare-runtime'" :disabled="!!pending" @click="triggerPrepareRuntime">
          重试准备
        </ZButton>
        <ZButton size="small" :disabled="!!pending" @click="openSettings">配置代理 / 外部 Worker</ZButton>
      </div>
    </div>

    <div v-if="batchProgress" class="notice tone-info" role="status">
      <RefreshCw :size="16" class="spin-icon" />
      <span>{{ batchProgress }}</span>
    </div>

    <div v-if="data?.syncWarning" class="notice tone-warning" role="status">
      <CircleAlert :size="16" />
      <span>同步 CPR 账号列表时出现瞬时异常（已保留本地池状态，未覆盖）：{{ data.syncWarning }}</span>
    </div>

    <div v-if="notice" class="notice tone-success" role="status">
      <CheckCircle2 :size="16" />
      <span>{{ notice }}</span>
      <button type="button" class="notice-close" aria-label="关闭提示" @click="notice = ''">×</button>
    </div>

    <div v-if="error" class="notice tone-danger" role="alert">
      <CircleAlert :size="16" />
      <span>{{ error }}</span>
      <button type="button" class="notice-close" aria-label="关闭错误" @click="error = ''">×</button>
    </div>

    <div v-if="data && data.summary.cpr401Unmanaged > 0" class="notice tone-info" role="status">
      <CircleAlert :size="16" />
      <span>
        检测到 CPR 中另有 <b>{{ data.summary.cpr401Unmanaged }}</b> 个 401/凭据失效账号尚未导入本池；点「批量导入」填入其 <code>邮箱----密码----2FA</code> 后即可自动关联并触发原地重登。
      </span>
    </div>

    <section v-if="data" class="kpi-grid">
      <button type="button" class="kpi-card" :class="{ active: statusFilter === 'all' }" @click="tab = 'pool'; statusFilter = 'all'">
        <span class="kpi-label">凭据总数</span>
        <strong class="kpi-val">{{ data.summary.total }}</strong>
        <span class="kpi-sub">CPR 私有状态托管</span>
      </button>
      <button type="button" class="kpi-card" :class="{ active: statusFilter === 'online' }" @click="tab = 'pool'; statusFilter = 'online'">
        <span class="kpi-label">已在线绑定</span>
        <strong class="kpi-val tone-green">{{ data.summary.online }}</strong>
        <span class="kpi-sub">401 自动守护中</span>
      </button>
      <button type="button" class="kpi-card" :class="{ active: statusFilter === 'standby' }" @click="tab = 'pool'; statusFilter = 'standby'">
        <span class="kpi-label">候补待上号</span>
        <strong class="kpi-val tone-teal">{{ data.summary.standby }}</strong>
        <span class="kpi-sub">可一键上号或自动补位</span>
      </button>
      <button type="button" class="kpi-card" :class="{ active: statusFilter === 'relogin_needed' }" @click="tab = 'pool'; statusFilter = 'relogin_needed'">
        <span class="kpi-label">401 需重登</span>
        <strong class="kpi-val tone-red">{{ data.summary.reloginNeeded }}</strong>
        <span class="kpi-sub">{{ data.settings.autoRelogin401 ? '后台自动重登已开启' : '自动重登已关闭' }}</span>
      </button>
      <button type="button" class="kpi-card" :class="{ active: statusFilter === 'needs_human' }" @click="tab = 'pool'; statusFilter = 'needs_human'">
        <span class="kpi-label">需人工介入</span>
        <strong class="kpi-val tone-warn">{{ data.summary.needsHuman }}</strong>
        <span class="kpi-sub">人机校验或超失败上限</span>
      </button>
    </section>

    <section class="card-panel">
      <div class="toolbar">
        <div class="toolbar-row">
          <div class="filter-pills" role="tablist">
            <button type="button" class="filter-pill" :class="{ active: tab === 'pool' }" @click="tab = 'pool'">Team 凭据池</button>
            <button type="button" class="filter-pill" :class="{ active: tab === 'logs' }" @click="tab = 'logs'">
              <ScrollText :size="13" /> 上号与重登日志（{{ data?.logs.length ?? 0 }}）
            </button>
          </div>
          <template v-if="tab === 'pool'">
            <div class="search-box">
              <ZInput v-model="keyword" placeholder="搜索邮箱、备注、分组或代理…" clearable />
            </div>
            <div class="toolbar-right">
              <ZButton
                v-if="selectedIds.length"
                type="primary"
                size="small"
                :loading="pending === 'onboard:batch'"
                :disabled="!!pending"
                @click="runWorkerOnboard(selectedIds)"
              >
                <template #icon><Play :size="13" /></template>
                批量上号 / 重登（{{ selectedIds.length }}）
              </ZButton>
              <ZButton
                v-if="selectedIds.length"
                type="danger"
                size="small"
                :disabled="!!pending"
                @click="requestDelete((data?.items ?? []).filter(i => selectedIds.includes(i.id)))"
              >
                <template #icon><Trash2 :size="13" /></template>
                移出池（{{ selectedIds.length }}）
              </ZButton>
              <span v-if="data" class="ver-tag">匹配 {{ filteredItems.length }} / {{ data.items.length }}</span>
            </div>
          </template>
          <template v-else>
            <div class="toolbar-right">
              <ZButton size="small" :disabled="!!pending || !(data?.logs.length)" @click="clearLogsNow">清空日志</ZButton>
            </div>
          </template>
        </div>
      </div>

      <!-- Pool Table (Desktop) + Responsive Cards (Mobile) -->
      <div v-if="tab === 'pool'">
        <template v-if="filteredItems.length">
          <div class="table-wrap desktop-only">
            <table class="pool-table">
              <thead>
                <tr>
                  <th style="width: 36px">
                    <ZCheckbox :model-value="allFilteredSelected" @update:model-value="toggleSelectAll(Boolean($event))" />
                  </th>
                  <th>Team 账号 / 备注</th>
                  <th>状态与 CPR 绑定</th>
                  <th>实时 2FA 验证码</th>
                  <th>出口代理</th>
                  <th>操作</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="item in filteredItems" :key="item.id">
                  <td>
                    <ZCheckbox
                      :model-value="selectedIds.includes(item.id)"
                      @update:model-value="toggleSelectOne(item.id, Boolean($event))"
                    />
                  </td>
                  <td class="col-email">
                    <div class="acct-main">{{ item.email }}</div>
                    <div class="acct-sub">
                      <span v-if="item.cprAccount?.name && item.cprAccount.name !== item.email" class="mono">{{ item.cprAccount.name }}</span>
                      <span v-if="item.notes">{{ item.notes }}</span>
                      <span v-if="item.reloginCount > 0" class="tag-chip">已自动重登 {{ item.reloginCount }} 次</span>
                      <span v-if="!item.hasPassword" class="tag-chip tone-warning">未填密码</span>
                    </div>
                  </td>
                  <td>
                    <div class="pill-row">
                      <span class="tag-chip" :class="statusMeta(item).tone">{{ statusMeta(item).text }}</span>
                      <span v-if="isEntryRunning(item.id)" class="tag-chip tone-info">登录中…</span>
                      <span v-for="g in (item.cprAccount?.groupNames ?? []).slice(0, 2)" :key="g" class="tag-chip">{{ g }}</span>
                      <span v-if="item.cprAccount" class="tag-chip">权 {{ item.cprAccount.weight }}</span>
                      <span v-if="item.cprAccount?.concurrencyLimit" class="tag-chip">并发 {{ item.cprAccount.concurrencyLimit }}</span>
                    </div>
                    <div v-if="item.lastError" class="err-hint">{{ item.lastError }}</div>
                    <div v-else-if="item.lastSuccessAtMs" class="meta-sub">最近成功：{{ formatTime(item.lastSuccessAtMs) }}</div>
                  </td>
                  <td>
                    <div v-if="item.totpCode" class="totp-box">
                      <code class="totp-code">{{ item.totpCode }}</code>
                      <span class="totp-rem">{{ totpCountdown(item.totpRemaining) }}s</span>
                      <button
                        type="button"
                        class="mini-copy"
                        :title="`复制 ${item.email} 当前 6 位 2FA 验证码`"
                        @click="copyField(`totp:${item.id}`, item.totpCode)"
                      >
                        <Copy :size="12" />
                        {{ copiedKey === `totp:${item.id}` ? '已复制' : '' }}
                      </button>
                    </div>
                    <span v-else class="meta-sub">{{ item.hasTotp ? '密钥格式无效' : '未配置 2FA' }}</span>
                  </td>
                  <td>
                    <span class="tag-chip">{{ proxyNameOf(item) }}</span>
                    <div :class="loginProxyMeta(item).warn ? 'proxy-warn' : 'meta-sub'">{{ loginProxyMeta(item).text }}</div>
                  </td>
                  <td>
                    <div class="row-actions">
                      <ZButton
                        size="small"
                        type="primary"
                        :loading="isEntryRunning(item.id)"
                        :disabled="!!pending || isEntryRunning(item.id) || !item.hasPassword"
                        :title="item.status === 'relogin_needed' ? '自动原地重登该 401 账号' : '使用内置 2FA 引擎一键上号'"
                        @click="runWorkerOnboard([item.id])"
                      >
                        <template #icon><Play :size="13" /></template>
                        {{ item.cprAccountId ? '重登' : '一键上号' }}
                      </ZButton>
                      <ZButton size="small" :disabled="!!pending" @click="openManualModal(item)">
                        <template #icon><KeyRound :size="13" /></template>
                        手工授权
                      </ZButton>
                      <ZButton size="small" :disabled="!!pending" title="编辑凭据" @click="openEditModal(item)">
                        <template #icon><Pencil :size="13" /></template>
                      </ZButton>
                      <ZButton size="small" type="danger" :disabled="!!pending" title="从池中移除（不删 CPR 账号）" @click="requestDelete([item])">
                        <template #icon><Trash2 :size="13" /></template>
                      </ZButton>
                    </div>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>

          <div class="mobile-only mobile-card-list">
            <div class="mobile-select-bar">
              <label class="mobile-select-all">
                <ZCheckbox :model-value="allFilteredSelected" @update:model-value="toggleSelectAll(Boolean($event))" />
                <span>全选当前 {{ filteredItems.length }} 项</span>
              </label>
            </div>
            <article v-for="item in filteredItems" :key="`m-${item.id}`" class="mobile-entry-card">
              <div class="mobile-card-head">
                <ZCheckbox
                  :model-value="selectedIds.includes(item.id)"
                  @update:model-value="toggleSelectOne(item.id, Boolean($event))"
                />
                <div class="mobile-card-title">
                  <div class="acct-main">{{ item.email }}</div>
                  <div v-if="item.cprAccount?.name && item.cprAccount.name !== item.email" class="meta-sub mono">{{ item.cprAccount.name }}</div>
                  <div v-if="item.notes" class="meta-sub">{{ item.notes }}</div>
                </div>
              </div>
              <div class="pill-row">
                <span class="tag-chip" :class="statusMeta(item).tone">{{ statusMeta(item).text }}</span>
                <span v-if="isEntryRunning(item.id)" class="tag-chip tone-info">登录中…</span>
                <span v-for="g in (item.cprAccount?.groupNames ?? []).slice(0, 2)" :key="`mg-${g}`" class="tag-chip">{{ g }}</span>
                <span v-if="item.cprAccount" class="tag-chip">权 {{ item.cprAccount.weight }}</span>
                <span v-if="item.cprAccount?.concurrencyLimit" class="tag-chip">并发 {{ item.cprAccount.concurrencyLimit }}</span>
                <span v-if="item.reloginCount > 0" class="tag-chip">已重登 {{ item.reloginCount }} 次</span>
                <span v-if="!item.hasPassword" class="tag-chip tone-warning">未填密码</span>
              </div>
              <div v-if="item.lastError" class="err-hint mobile-err">{{ item.lastError }}</div>
              <div v-else-if="item.lastSuccessAtMs" class="meta-sub">最近成功：{{ formatTime(item.lastSuccessAtMs) }}</div>
              <div class="mobile-card-meta">
                <div v-if="item.totpCode" class="totp-box">
                  <code class="totp-code">{{ item.totpCode }}</code>
                  <span class="totp-rem">{{ totpCountdown(item.totpRemaining) }}s</span>
                  <button
                    type="button"
                    class="mini-copy"
                    :title="`复制 ${item.email} 当前 6 位 2FA 验证码`"
                    @click="copyField(`totp:${item.id}`, item.totpCode)"
                  >
                    <Copy :size="12" />
                    {{ copiedKey === `totp:${item.id}` ? '已复制' : '复制' }}
                  </button>
                </div>
                <span v-else class="meta-sub">{{ item.hasTotp ? '2FA 密钥格式无效' : '未配置 2FA' }}</span>
                <span class="tag-chip">代理：{{ proxyNameOf(item) }}</span>
                <span :class="loginProxyMeta(item).warn ? 'proxy-warn' : 'meta-sub'">{{ loginProxyMeta(item).text }}</span>
              </div>
              <div class="mobile-card-actions">
                <ZButton
                  size="small"
                  type="primary"
                  :loading="isEntryRunning(item.id)"
                  :disabled="!!pending || isEntryRunning(item.id) || !item.hasPassword"
                  @click="runWorkerOnboard([item.id])"
                >
                  <template #icon><Play :size="13" /></template>
                  {{ item.cprAccountId ? '重登' : '一键上号' }}
                </ZButton>
                <ZButton size="small" :disabled="!!pending" @click="openManualModal(item)">
                  <template #icon><KeyRound :size="13" /></template>
                  手工授权
                </ZButton>
                <ZButton size="small" :disabled="!!pending" @click="openEditModal(item)">
                  <template #icon><Pencil :size="13" /></template>
                  编辑
                </ZButton>
                <ZButton size="small" type="danger" :disabled="!!pending" @click="requestDelete([item])">
                  <template #icon><Trash2 :size="13" /></template>
                  移出
                </ZButton>
              </div>
            </article>
          </div>
        </template>
        <div v-else class="empty-box">
          {{ loading ? '正在读取 Team 凭据池…' : '暂无凭据，点击右上角「批量导入」粘贴 邮箱----密码----2FA 即可开始。' }}
        </div>
      </div>

      <!-- Logs Table (Desktop) + Cards (Mobile) -->
      <div v-else>
        <template v-if="data?.logs.length">
          <div class="table-wrap desktop-only">
            <table class="pool-table">
              <thead>
                <tr>
                  <th>时间</th>
                  <th>类型</th>
                  <th>账号</th>
                  <th>结果</th>
                  <th>说明</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="ev in data.logs" :key="ev.id">
                  <td class="mono" style="white-space: nowrap">{{ formatTime(ev.atMs) }}</td>
                  <td><span class="tag-chip">{{ ev.kind }}</span></td>
                  <td class="acct-main">{{ ev.email }}</td>
                  <td>
                    <span class="tag-chip" :class="ev.ok ? 'tone-green' : 'tone-danger'">{{ ev.ok ? '成功' : '失败' }}</span>
                  </td>
                  <td class="meta-sub">{{ ev.message }}</td>
                </tr>
              </tbody>
            </table>
          </div>
          <div class="mobile-only mobile-card-list">
            <article v-for="ev in data.logs" :key="`ml-${ev.id}`" class="mobile-entry-card">
              <div class="pill-row">
                <span class="tag-chip" :class="ev.ok ? 'tone-green' : 'tone-danger'">{{ ev.ok ? '成功' : '失败' }}</span>
                <span class="tag-chip">{{ ev.kind }}</span>
                <span class="meta-sub mono">{{ formatTime(ev.atMs) }}</span>
              </div>
              <div class="acct-main">{{ ev.email }}</div>
              <div :class="ev.ok ? 'meta-sub' : 'err-hint mobile-err'">{{ ev.message }}</div>
            </article>
          </div>
        </template>
        <div v-else class="empty-box">暂无上号或 401 重登日志。</div>
      </div>
    </section>

    <!-- Batch Import Modal -->
    <ViewportDialog v-model="importOpen" title="批量导入 Team 账号凭据" width="38rem">
      <div class="dlg-body">
        <p class="dlg-help">
          每行一条，支持 <code>----</code>、<code>|</code>、Tab 或逗号分隔：
          <code>邮箱----密码----2FA密钥[----备注[----Worker登录代理URL]]</code>。
          2FA 支持原始 Base32 或 <code>otpauth://</code> 链接；同邮箱自动合并更新，不重复建条。
        </p>
        <div class="dlg-field">
          <label class="dlg-label">批量凭据文本</label>
          <textarea
            v-model="importText"
            class="cb-textarea"
            rows="7"
            placeholder="team1@example.com----MyPass123----JBSWY3DPEHPK3PXP----美区批次1&#10;team2@example.com----MyPass456----GEZDGNBVGY3TQOJQ"
          />
        </div>
        <div class="dlg-field">
          <label class="dlg-label">默认绑定 CPR 出口代理（可选）</label>
          <ZSelect v-model="importProxyId" :options="proxyOptions" />
        </div>
      </div>
      <template #footer>
        <div class="dlg-footer-stack">
          <div v-if="importError" class="notice tone-danger"><CircleAlert :size="15" /><span>{{ importError }}</span></div>
          <div class="dlg-footer-btns">
            <ZButton :disabled="!!pending" @click="importOpen = false">取消</ZButton>
            <ZButton type="primary" :loading="pending === 'import'" :disabled="!!pending" @click="submitImport">导入凭据池</ZButton>
          </div>
        </div>
      </template>
    </ViewportDialog>

    <!-- Manual Fallback Auth Modal -->
    <ViewportDialog v-model="manualOpen" :title="manualItem ? `手工授权 / 重登 · ${manualItem.email}` : '手工授权'" width="40rem">
      <div v-if="manualItem" class="dlg-body">
        <p class="dlg-help">
          当未部署 Worker 或遇到人机校验时，用本弹窗直接手工完成 OAuth 授权（已有 CPR 账号会自动原地刷新，不丢失原分组与代理）。
        </p>
        <div class="step-box">
          <div class="step-title"><span>第 1 步：选择代理并生成 CPR 授权链接</span></div>
          <div class="dlg-field">
            <ZSelect v-model="manualProxyId" :options="proxyOptions" />
          </div>
          <div>
            <ZButton type="primary" size="small" :loading="pending === 'manual-start'" :disabled="!!pending" @click="startManualFlow">
              {{ manualFlow ? '重新生成授权链接' : '生成授权链接' }}
            </ZButton>
          </div>
          <template v-if="manualFlow">
            <div class="url-box" title="点击一键全选" @click="selectElementText">{{ manualFlow.authorizationUrl }}</div>
            <div class="pill-row">
              <ZButton size="small" @click="copyField('manual-url', manualFlow.authorizationUrl)">
                <template #icon><Copy :size="13" /></template>{{ copiedKey === 'manual-url' ? '已复制链接' : '复制授权链接' }}
              </ZButton>
              <ZButton size="small" @click="openManualTab">
                <template #icon><ExternalLink :size="13" /></template>新窗口打开
              </ZButton>
              <span class="tag-chip" :class="manualFlow.isRelogin ? 'tone-warning' : 'tone-info'">
                {{ manualFlow.isRelogin ? '401 原地重授权' : '新建 OpenAI OAuth 账号' }}
              </span>
            </div>
            <div class="cred-quick-bar">
              <ZButton size="small" @click="copyField('manual-email', manualFlow.email)">
                <template #icon><Copy :size="12" /></template>{{ copiedKey === 'manual-email' ? '已复制邮箱' : '复制邮箱' }}
              </ZButton>
              <ZButton v-if="manualFlow.password" size="small" @click="copyField('manual-pw', manualFlow.password)">
                <template #icon><Copy :size="12" /></template>{{ copiedKey === 'manual-pw' ? '已复制密码' : '复制密码' }}
              </ZButton>
              <ZButton v-if="manualFlow.totpCode" size="small" type="primary" @click="copyField('manual-totp', manualFlow.totpCode)">
                <template #icon><ShieldCheck :size="12" /></template>
                {{ copiedKey === 'manual-totp' ? '已复制 2FA' : `复制 2FA：${manualFlow.totpCode} (${totpCountdown(manualFlow.totpRemaining)}s)` }}
              </ZButton>
              <ZButton v-if="manualFlow.totpCode" size="small" @click="refreshManualTotp">刷新 2FA</ZButton>
            </div>
          </template>
        </div>

        <div v-if="manualFlow" class="step-box">
          <div class="step-title"><span>第 2 步：粘贴浏览器回跳的完整回调 URL</span></div>
          <textarea
            v-model="manualCallback"
            class="cb-textarea"
            rows="3"
            placeholder="http://localhost:1455/auth/callback?code=...&state=..."
          />
        </div>
      </div>
      <template #footer>
        <div class="dlg-footer-stack">
          <div v-if="manualError" class="notice tone-danger"><CircleAlert :size="15" /><span>{{ manualError }}</span></div>
          <div class="dlg-footer-btns">
            <ZButton :disabled="!!pending" @click="manualOpen = false">取消</ZButton>
            <ZButton
              type="primary"
              :loading="pending === 'manual-complete'"
              :disabled="!manualFlow || !manualCallback.trim() || !!pending"
              @click="submitManualCallback"
            >
              完成授权并写回 CPR
            </ZButton>
          </div>
        </div>
      </template>
    </ViewportDialog>

    <!-- Edit Entry Modal -->
    <ViewportDialog v-model="editOpen" title="编辑凭据条目" width="34rem">
      <div class="dlg-body">
        <div class="dlg-field">
          <label class="dlg-label">邮箱</label>
          <ZInput v-model="editDraft.email" />
        </div>
        <div class="dlg-field">
          <label class="dlg-label">新密码（留空不修改）</label>
          <ZInput v-model="editDraft.password" type="password" placeholder="留空保持原密码" />
        </div>
        <div class="dlg-field">
          <label class="dlg-label">新 2FA 密钥（留空不修改）</label>
          <ZInput v-model="editDraft.totpSecret" placeholder="Base32 或 otpauth:// 链接，留空不变" />
        </div>
        <div class="dlg-field">
          <label class="dlg-label">指定 CPR 出口代理</label>
          <ZSelect v-model="editDraft.outboundProxyId" :options="proxyOptions" />
        </div>
        <div class="dlg-field">
          <label class="dlg-label">单号登录代理（可选，覆盖全局代理池，支持单条或多行）</label>
          <textarea
            v-model="editDraft.workerProxyUrl"
            class="cb-textarea"
            rows="2"
            placeholder="如 http://user:pass@host:port 或 socks5h://user:pass@host:port"
          />
        </div>
        <div class="dlg-field">
          <label class="dlg-label">备注</label>
          <ZInput v-model="editDraft.notes" placeholder="如：美区 Team 批次 A" />
        </div>
        <div class="dlg-field">
          <label class="dlg-label">条目状态</label>
          <ZSelect
            v-model="editDraft.status"
            :options="[
              { value: 'standby', label: '候补待上号（清零失败计数）' },
              { value: 'online', label: '已在线绑定（清零报错）' },
              { value: 'relogin_needed', label: '标记为 401 待重登' },
              { value: 'needs_human', label: '需人工介入' },
              { value: 'disabled', label: '停用（不参与自动巡检）' },
            ]"
          />
        </div>
      </div>
      <template #footer>
        <div class="dlg-footer-stack">
          <div v-if="editError" class="notice tone-danger"><CircleAlert :size="15" /><span>{{ editError }}</span></div>
          <div class="dlg-footer-btns">
            <ZButton :disabled="!!pending" @click="editOpen = false">取消</ZButton>
            <ZButton type="primary" :loading="pending === 'edit'" :disabled="!!pending" @click="submitEdit">保存修改</ZButton>
          </div>
        </div>
      </template>
    </ViewportDialog>

    <!-- Settings & Worker Modal (Tabbed for Clean Layout) -->
    <ViewportDialog v-model="settingsOpen" title="Team 上号与自动维护配置" width="42rem">
      <div class="dlg-body">
        <div class="set-tabs" role="tablist" aria-label="设置分组">
          <button
            type="button"
            role="tab"
            class="set-tab"
            :class="{ active: settingsTab === 'onboard' }"
            :aria-selected="settingsTab === 'onboard'"
            @click="settingsTab = 'onboard'"
          >
            上号与规则
          </button>
          <button
            type="button"
            role="tab"
            class="set-tab"
            :class="{ active: settingsTab === 'auto' }"
            :aria-selected="settingsTab === 'auto'"
            @click="settingsTab = 'auto'"
          >
            自动维护（401 / 补位）
          </button>
          <button
            type="button"
            role="tab"
            class="set-tab"
            :class="{ active: settingsTab === 'engine' }"
            :aria-selected="settingsTab === 'engine'"
            @click="settingsTab = 'engine'"
          >
            登录与代理池
          </button>
        </div>

        <!-- Tab 1: Onboarding & Profile Rules -->
        <template v-if="settingsTab === 'onboard'">
          <div class="step-box">
            <div class="step-title">
              <span>默认分组、出口代理与权重</span>
            </div>
            <div class="dlg-field">
              <label class="dlg-label">目标分组（点击多选）</label>
              <div class="chip-grid">
                <button
                  v-for="g in data?.groups ?? []"
                  :key="g.id"
                  type="button"
                  class="pick-chip"
                  :class="{ active: settingsDraft.targetGroupIds.includes(g.id) }"
                  @click="toggleGroupSelection(g.id)"
                >
                  {{ g.name }}
                </button>
              </div>
            </div>
            <div class="dlg-field">
              <label class="dlg-label">默认轮询 CPR 出口代理（优先选最少号代理）</label>
              <div class="chip-grid">
                <button
                  v-for="p in (data?.proxies ?? []).filter(x => x.enabled)"
                  :key="p.id"
                  type="button"
                  class="pick-chip"
                  :class="{ active: settingsDraft.defaultProxyIds.includes(p.id) }"
                  @click="toggleProxySelection(p.id)"
                >
                  {{ p.name }} ({{ p.accountCount }})
                </button>
              </div>
            </div>
            <div class="dlg-grid2">
              <div class="dlg-field">
                <label class="dlg-label">默认调度权重（1–100，Team 推荐 100）</label>
                <ZInput v-model="settingsWeightInput" type="number" min="1" max="100" />
              </div>
              <div class="dlg-field">
                <label class="dlg-label">兜底默认并发上限（留空不限）</label>
                <ZInput v-model="settingsConcInput" type="number" min="1" placeholder="留空表示不限" />
              </div>
            </div>
          </div>

          <div class="step-box">
            <div class="step-title">
              <span>自动改名与按套餐设并发</span>
              <ZButton size="small" :loading="pending === 'apply-profile'" :disabled="!!pending" @click="runApplyProfileToOnline">
                套用到已在线号
              </ZButton>
            </div>
            <div class="switch-row compact">
              <div class="switch-row-text">
                <b>上号后自动改名（对齐 CPR 哨兵命名）</b>
                <span>按识别到的套餐自动改名；401 原地重登保留原名与哨兵状态前缀。</span>
              </div>
              <ZSwitch v-model="settingsDraft.autoRenameOnOnboard" />
            </div>
            <div v-if="settingsDraft.autoRenameOnOnboard" class="dlg-field">
              <label class="dlg-label">命名模板</label>
              <ZInput v-model="settingsDraft.nameTemplate" placeholder="{状态码}-{档位码}-{套餐}-{邮箱}" />
              <p class="dlg-help">预览：<code class="mono">{{ nameTemplatePreview }}</code> · 变量：<code>{状态码}</code> <code>{档位码}</code> <code>{套餐}</code> <code>{邮箱}</code> <code>{邮箱前缀}</code></p>
            </div>
            <div class="switch-row compact">
              <div class="switch-row-text">
                <b>上号后按套餐自动设并发</b>
                <span>按识别到的套餐写入并发上限，留空回退上方兜底默认并发。</span>
              </div>
              <ZSwitch v-model="settingsDraft.autoConcurrencyByPlan" />
            </div>
            <div v-if="settingsDraft.autoConcurrencyByPlan" class="dlg-grid3">
              <div v-for="t in PLAN_CONCURRENCY_TIERS" :key="t.key" class="dlg-field">
                <label class="dlg-label">{{ t.label }} 并发</label>
                <ZInput v-model="settingsPlanConcInputs[t.key]" type="number" min="1" placeholder="跟随默认" />
              </div>
            </div>
            <div v-if="profileApplyMsg" class="notice tone-success"><CheckCircle2 :size="15" /><span>{{ profileApplyMsg }}</span></div>
          </div>
        </template>

        <!-- Tab 2: Auto Maintenance (401 Relogin & Dual-Mode Auto-Replenish) -->
        <template v-else-if="settingsTab === 'auto'">
          <div v-if="data?.teamLiveStats" class="live-stats-bar">
            <div class="ls-item">
              <span class="ls-label">目标组健康 Team</span>
              <b class="ls-val tabular">{{ data.teamLiveStats.onlineTeams }} 号</b>
            </div>
            <div class="ls-item">
              <span class="ls-label">当前实时并发</span>
              <b class="ls-val tabular">
                {{ data.teamLiveStats.usedSlots }}<template v-if="data.teamLiveStats.totalSlots > 0"> / {{ data.teamLiveStats.totalSlots }}（{{ data.teamLiveStats.usagePercent }}%）</template>
              </b>
            </div>
            <div class="ls-item">
              <span class="ls-label">近 1 小时已自动加号</span>
              <b class="ls-val tabular">{{ data.recentReplenishCount ?? 0 }} / {{ settingsDraft.maxReplenishPerHour }}</b>
            </div>
          </div>

          <div class="step-box">
            <div class="step-title">
              <span>Team 401 自动原地重登</span>
              <ZSwitch v-model="settingsDraft.autoRelogin401" />
            </div>
            <p class="dlg-help">后台巡检发现池内账号报 401 / credential_expired 时自动原地刷新凭据，保留原名、分组与出口代理。</p>
            <div class="dlg-grid2">
              <div class="dlg-field">
                <label class="dlg-label">单号重登冷却（分钟）</label>
                <ZInput v-model="settingsCooldownInput" type="number" min="1" max="1440" />
              </div>
              <div class="dlg-field">
                <label class="dlg-label">连续失败暂停上限</label>
                <ZInput v-model="settingsMaxFailInput" type="number" min="1" max="20" />
              </div>
            </div>
          </div>

          <div class="step-box">
            <div class="step-title">
              <span>自动补位加号（支持按数量 / 按并发阈值）</span>
              <ZSwitch v-model="settingsDraft.watermarkEnabled" />
            </div>
            <p class="dlg-help">开启后，后台巡检满足触发条件时自动从候补池抽号上号顶班（默认关闭）。</p>

            <template v-if="settingsDraft.watermarkEnabled">
              <div class="dlg-field">
                <label class="dlg-label">触发模式</label>
                <div class="mode-pills" role="radiogroup" aria-label="自动补位模式">
                  <button
                    type="button"
                    class="mode-pill"
                    :class="{ active: settingsDraft.watermarkMode === 'count' }"
                    @click="settingsDraft.watermarkMode = 'count'"
                  >
                    按在线数量
                  </button>
                  <button
                    type="button"
                    class="mode-pill"
                    :class="{ active: settingsDraft.watermarkMode === 'concurrency' }"
                    @click="settingsDraft.watermarkMode = 'concurrency'"
                  >
                    按并发阈值自动加号
                  </button>
                  <button
                    type="button"
                    class="mode-pill"
                    :class="{ active: settingsDraft.watermarkMode === 'both' }"
                    @click="settingsDraft.watermarkMode = 'both'"
                  >
                    双条件（任一触发）
                  </button>
                </div>
              </div>

              <div v-if="settingsDraft.watermarkMode === 'count' || settingsDraft.watermarkMode === 'both'" class="sub-panel">
                <div class="sub-panel-title">按在线数量补位</div>
                <div class="dlg-grid2">
                  <div class="dlg-field">
                    <label class="dlg-label">最少在线 Team 数</label>
                    <ZInput v-model="settingsMinOnlineInput" type="number" min="0" placeholder="例如：3" />
                  </div>
                  <div v-if="settingsDraft.watermarkMode === 'count'" class="dlg-field">
                    <label class="dlg-label">每小时加号上限</label>
                    <ZInput v-model="settingsMaxHourInput" type="number" min="1" max="60" />
                  </div>
                </div>
              </div>

              <div v-if="settingsDraft.watermarkMode === 'concurrency' || settingsDraft.watermarkMode === 'both'" class="sub-panel">
                <div class="sub-panel-title">按并发阈值自动加号</div>
                <div class="dlg-grid2">
                  <div class="dlg-field">
                    <label class="dlg-label">判断方式</label>
                    <ZSelect v-model="settingsDraft.concurrencyThresholdType" :options="concurrencyThresholdTypeOptions" />
                  </div>
                  <div class="dlg-field">
                    <label class="dlg-label">
                      {{ settingsDraft.concurrencyThresholdType === 'percent' ? '触发占用率阈值（%）' : '触发并发阈值（在跑并发 > N）' }}
                    </label>
                    <ZInput
                      v-model="settingsConcThresholdInput"
                      type="number"
                      :min="settingsDraft.concurrencyThresholdType === 'percent' ? 1 : 0"
                      :max="settingsDraft.concurrencyThresholdType === 'percent' ? 100 : 10000"
                      :placeholder="settingsDraft.concurrencyThresholdType === 'percent' ? '例如：80' : '例如：15'"
                    />
                  </div>
                </div>
                <div class="dlg-grid3">
                  <div class="dlg-field">
                    <label class="dlg-label">单次加号数（1–5）</label>
                    <ZInput v-model="settingsConcAddInput" type="number" min="1" max="5" />
                  </div>
                  <div class="dlg-field">
                    <label class="dlg-label">加号冷却（分钟）</label>
                    <ZInput v-model="settingsConcCooldownInput" type="number" min="0" max="1440" />
                  </div>
                  <div class="dlg-field">
                    <label class="dlg-label">每小时加号上限</label>
                    <ZInput v-model="settingsMaxHourInput" type="number" min="1" max="60" />
                  </div>
                </div>
              </div>

              <div v-if="replenishRulePreview" class="rule-preview">
                <b>当前生效规则：</b>{{ replenishRulePreview }}
              </div>
            </template>
          </div>
        </template>

        <!-- Tab 3: Login Engine & Proxy Pool -->
        <template v-else>
          <div class="step-box">
            <div class="step-title">
              <span>2FA 登录引擎（默认内置免配置）</span>
              <ZButton size="small" :loading="pending === 'test-worker'" :disabled="!!pending" @click="runWorkerHealthCheck">
                {{ settingsDraft.workerUrl.trim() ? '测试外部 Worker' : '检查 / 准备内置引擎' }}
              </ZButton>
            </div>
            <p class="dlg-help">
              留空外部 Worker 即自动使用<b>内置托管无浏览器 2FA 引擎</b>（首次自动下载校验约 75 MB 便携包，之后秒就绪）。
            </p>
            <div class="dlg-field">
              <label class="dlg-label">登录入口模式</label>
              <ZSelect v-model="settingsDraft.loginFlowMode" :options="loginFlowOptions" />
            </div>
            <div class="switch-row compact">
              <div class="switch-row-text">
                <b>强制 IPv4 出站（CURL_CFFI_IP_FAMILY=4）</b>
                <span>避免部分 SOCKS5 / 双栈代理访问 IPv6 报 TLS 握手异常；纯 IPv6 代理请关闭。</span>
              </div>
              <ZSwitch v-model="settingsDraft.forceIpv4" />
            </div>
            <div v-if="workerTestMsg" class="notice tone-success"><CheckCircle2 :size="15" /><span>{{ workerTestMsg }}</span></div>
          </div>

          <div class="step-box">
            <div class="field-head-row">
              <span class="step-title">登录 / 下载代理池（可选，每行一条轮换）</span>
              <div class="pill-row">
                <span v-if="settingsProxyCount > 0" class="tag-chip tone-info">已填 {{ settingsProxyCount }} 条</span>
                <ZButton size="small" :loading="pending === 'preflight-proxies'" :disabled="!!pending" @click="runProxyPreflight">
                  {{ settingsProxyCount > 0 ? '检测代理池' : ((data?.proxies ?? []).some(x => x.enabled) ? '检测 CPR 代理' : '检测直连连通性') }}
                </ZButton>
              </div>
            </div>
            <textarea
              v-model="settingsDraft.workerProxyUrl"
              class="cb-textarea"
              rows="3"
              placeholder="可留空（已选 CPR 代理将自动通过宿主通道复用，免填密码）；&#10;若需启用 curl_cffi Chrome 指纹或多条轮换，每行填一条完整代理：&#10;http://user:pass@ip:port"
            />
            <p class="dlg-help">留空自动复用已选 CPR 代理（免填账密）；填写完整地址时启用 curl_cffi Chrome TLS 指纹并支持多条轮换（仅网络异常切换；风控立即停止）。</p>
            <div v-if="preflightItems.length" class="preflight-list">
              <div v-for="(pf, idx) in preflightItems" :key="`pf-${idx}`" class="preflight-row">
                <div class="preflight-main">
                  <span class="tag-chip" :class="pf.ok ? 'tone-green' : (pf.blocked ? 'tone-warning' : 'tone-danger')">
                    {{ pf.ok ? '可连通' : (pf.blocked ? '触发风控' : '连接失败') }}
                  </span>
                  <code class="mono">{{ pf.proxyDisplay }}</code>
                  <span class="meta-sub">{{ pf.latencyMs }}ms{{ pf.usedCurlCffi ? '' : ' · 基础探针' }}</span>
                </div>
                <div class="preflight-msg">{{ pf.message }}</div>
              </div>
            </div>
          </div>

          <details class="adv-box" :open="Boolean(settingsDraft.workerUrl.trim())">
            <summary>高级：外部 Worker 配置（留空默认用内置引擎）</summary>
            <div class="dlg-grid2" style="margin-top: 8px;">
              <div class="dlg-field">
                <label class="dlg-label">外部 Worker URL</label>
                <ZInput v-model="settingsDraft.workerUrl" placeholder="留空即使用内置 2FA 引擎" />
              </div>
              <div class="dlg-field">
                <label class="dlg-label">外部 Worker Token（可选）</label>
                <ZInput v-model="settingsDraft.workerToken" placeholder="仅配置外部 Worker 时需要" />
              </div>
            </div>
          </details>
        </template>

        <p class="dlg-help">
          按轻量级 Team 方案设计：本插件仅创建或原地刷新原生 Codex OAuth 账号（SIWC 默认不启用）。
        </p>
      </div>
      <template #footer>
        <div class="dlg-footer-stack">
          <div v-if="settingsError" class="notice tone-danger"><CircleAlert :size="15" /><span>{{ settingsError }}</span></div>
          <div class="dlg-footer-btns">
            <ZButton :disabled="!!pending" @click="settingsOpen = false">取消</ZButton>
            <ZButton type="primary" :loading="pending === 'save-settings'" :disabled="!!pending" @click="submitSettings">保存配置</ZButton>
          </div>
        </div>
      </template>
    </ViewportDialog>

    <!-- Delete Confirmation Modal -->
    <ViewportDialog v-model="deleteOpen" title="确认从候补池移除凭据" width="30rem">
      <div class="dlg-body">
        <p class="dlg-help">
          确定从候补池移除以下 <b>{{ deleteTargets.length }}</b> 条凭据？移除后不会删除 CPR 中已存在的 OpenAI OAuth 账号，仅停止自动 401 重登守护。
        </p>
        <div class="pill-row">
          <span v-for="t in deleteTargets.slice(0, 8)" :key="t.id" class="tag-chip">{{ t.email }}</span>
          <span v-if="deleteTargets.length > 8" class="tag-chip">等共 {{ deleteTargets.length }} 个</span>
        </div>
      </div>
      <template #footer>
        <div class="dlg-footer-btns">
          <ZButton :disabled="!!pending" @click="deleteOpen = false">取消</ZButton>
          <ZButton type="danger" :loading="pending === 'delete'" :disabled="!!pending" @click="confirmDelete">确认移除</ZButton>
        </div>
      </template>
    </ViewportDialog>
  </main>
</template>
