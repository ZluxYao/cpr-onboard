//! 凭据候补池、插件配置与操作日志持久化（直接存入 CPR 插件私有 state，无需加密口令）

use crate::{
    host::{state_get, state_put},
    totp::{generate_totp, normalize_totp_secret},
};
use gateway_plugin_sdk::{PluginFault, client::HostClient};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use uuid::Uuid;

pub const NS_POOL: &str = "pool";
pub const NS_LOGS: &str = "logs";
const KEY_SETTINGS: &str = "settings";
const KEY_ENTRIES: &str = "entries";
const KEY_LOGS: &str = "events";
const MAX_LOGS: usize = 200;

pub const LOGIN_FLOW_DIRECT_OAUTH: &str = "direct_oauth";
pub const LOGIN_FLOW_WEB_LEGACY: &str = "web_legacy";

pub const WATERMARK_MODE_COUNT: &str = "count";
pub const WATERMARK_MODE_CONCURRENCY: &str = "concurrency";
pub const WATERMARK_MODE_BOTH: &str = "both";

pub const CONCURRENCY_THRESHOLD_SLOTS: &str = "slots";
pub const CONCURRENCY_THRESHOLD_PERCENT: &str = "percent";

fn default_watermark_mode() -> String {
    WATERMARK_MODE_COUNT.to_owned()
}

fn default_concurrency_threshold_type() -> String {
    CONCURRENCY_THRESHOLD_SLOTS.to_owned()
}

fn default_concurrency_threshold() -> u32 {
    15
}

fn default_concurrency_add_count() -> u32 {
    1
}

fn default_concurrency_cooldown_minutes() -> u32 {
    5
}

fn default_login_flow_mode() -> String {
    LOGIN_FLOW_DIRECT_OAUTH.to_owned()
}

fn default_force_ipv4() -> bool {
    true
}

/// 将 `socks5://` 归一为 `socks5h://`（避免服务器本地 DNS 污染）
pub fn normalize_proxy_url(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("socks5://") {
        format!("socks5h://{rest}")
    } else if let Some(rest) = trimmed.strip_prefix("SOCKS5://") {
        format!("socks5h://{rest}")
    } else {
        trimmed.to_owned()
    }
}

/// 解析多行登录代理池（支持 `#` 注释与空行，自动将 `socks5://` 归一为 `socks5h://` 并按顺序去重）
pub fn parse_login_proxy_pool(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let normalized = normalize_proxy_url(trimmed);
        if !out.contains(&normalized) {
            out.push(normalized);
        }
    }
    out
}

pub const DEFAULT_NAME_TEMPLATE: &str = "{状态码}-{档位码}-{套餐}-{邮箱}";

fn default_true() -> bool {
    true
}

fn default_name_template() -> String {
    DEFAULT_NAME_TEMPLATE.to_owned()
}

pub fn default_plan_concurrency() -> BTreeMap<String, u32> {
    [
        ("team5x", 20),
        ("team", 5),
        ("pro500", 8),
        ("pro200", 4),
        ("pro100", 2),
        ("plus", 1),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_owned(), v))
    .collect()
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct PoolSettings {
    /// 外部或本机轻量 2FA 登录 Worker 的接口地址（如 http://127.0.0.1:18790/login）
    pub worker_url: String,
    /// Worker 可选 Bearer Token
    pub worker_token: String,
    /// 给 2FA 引擎使用的默认登录 / 下载代理池（支持单条或多行轮换，兼容历史单行配置）
    pub worker_proxy_url: String,
    /// 登录入口模式：`direct_oauth`（直连 auth.openai.com/oauth/authorize，跳过 chatgpt.com）或 `web_legacy`（经典 chatgpt.com Web）
    #[serde(default = "default_login_flow_mode")]
    pub login_flow_mode: String,
    /// 强制 curl_cffi 走 IPv4（CURL_CFFI_IP_FAMILY=4），避免部分 SOCKS5 / 双栈代理 IPv6 握手异常
    #[serde(default = "default_force_ipv4")]
    pub force_ipv4: bool,
    /// 新号上号后自动加入的 CPR 分组 ID 列表
    pub target_group_ids: Vec<String>,
    /// 新号上号时自动轮询分配的 CPR 出口代理 ID 列表
    pub default_proxy_ids: Vec<String>,
    /// 新号默认调度权重（CPR 范围 1–100，Team 推荐 100）
    pub default_weight: u16,
    /// 新号兜底默认并发上限（留空则不限制）
    pub default_concurrency: Option<u32>,
    /// 新号上号后自动按套餐改名（与 CPR 哨兵三态命名规则一致）
    #[serde(default = "default_true")]
    pub auto_rename_on_onboard: bool,
    /// 新号自动改名模板（支持 {状态码} {档位码} {套餐} {邮箱} {邮箱前缀}）
    #[serde(default = "default_name_template")]
    pub name_template: String,
    /// 新号上号后按识别到的套餐自动设置并发上限
    #[serde(default = "default_true")]
    pub auto_concurrency_by_plan: bool,
    /// 按套餐档位设置的并发上限（team5x/team/pro500/pro200/pro100/plus，缺失时回退 default_concurrency）
    #[serde(default = "default_plan_concurrency")]
    pub plan_concurrency: BTreeMap<String, u32>,
    /// Team 账号出现 401 / credential_expired 时自动原地重新登录（保留原分组/权重/代理）
    pub auto_relogin_401: bool,
    /// 单号自动重登冷却时长（分钟）
    pub relogin_cooldown_minutes: u32,
    /// 连续失败达上限后自动暂停该凭据，避免死循环烧号
    pub max_consecutive_failures: u32,
    /// 是否开启自动补位加号（默认关闭）
    pub watermark_enabled: bool,
    /// 自动补位模式：`count`（按在线数量）/ `concurrency`（按并发阈值）/ `both`（任一满足即加号）
    #[serde(default = "default_watermark_mode")]
    pub watermark_mode: String,
    /// 目标正常组最少保持在线的 Team 账号数量（`count` / `both` 模式使用）
    pub min_online_teams: u32,
    /// 并发阈值类型：`slots`（当前在跑并发数 > 阈值）或 `percent`（并发占用率 ≥ 阈值%）
    #[serde(default = "default_concurrency_threshold_type")]
    pub concurrency_threshold_type: String,
    /// 并发触发阈值（`slots` 模式下为并发数，`percent` 模式下为 1–100%）
    #[serde(default = "default_concurrency_threshold")]
    pub concurrency_threshold: u32,
    /// 并发触发时单次自动加号数（1–5）
    #[serde(default = "default_concurrency_add_count")]
    pub concurrency_add_count: u32,
    /// 并发触发加号后的冷却时间（分钟，避免短时流量尖峰连续重复加号）
    #[serde(default = "default_concurrency_cooldown_minutes")]
    pub concurrency_cooldown_minutes: u32,
    /// 每小时自动补位上限
    pub max_replenish_per_hour: u32,
    /// 上号后是否尝试联动 cpr-siwc 绑定 SIWC（按用户要求默认关闭）
    pub auto_bind_siwc: bool,
}

impl Default for PoolSettings {
    fn default() -> Self {
        Self {
            worker_url: String::new(),
            worker_token: String::new(),
            worker_proxy_url: String::new(),
            login_flow_mode: default_login_flow_mode(),
            force_ipv4: default_force_ipv4(),
            target_group_ids: Vec::new(),
            default_proxy_ids: Vec::new(),
            default_weight: 100,
            default_concurrency: None,
            auto_rename_on_onboard: true,
            name_template: default_name_template(),
            auto_concurrency_by_plan: true,
            plan_concurrency: default_plan_concurrency(),
            auto_relogin_401: true,
            relogin_cooldown_minutes: 30,
            max_consecutive_failures: 3,
            watermark_enabled: false,
            watermark_mode: default_watermark_mode(),
            min_online_teams: 0,
            concurrency_threshold_type: default_concurrency_threshold_type(),
            concurrency_threshold: default_concurrency_threshold(),
            concurrency_add_count: default_concurrency_add_count(),
            concurrency_cooldown_minutes: default_concurrency_cooldown_minutes(),
            max_replenish_per_hour: 5,
            auto_bind_siwc: false,
        }
    }
}

impl PoolSettings {
    pub fn normalize(mut self) -> Self {
        self.worker_url = self.worker_url.trim().to_owned();
        self.worker_token = self.worker_token.trim().to_owned();
        self.worker_proxy_url = self
            .worker_proxy_url
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .collect::<Vec<_>>()
            .join("\n");
        self.login_flow_mode = match self.login_flow_mode.trim() {
            LOGIN_FLOW_WEB_LEGACY => LOGIN_FLOW_WEB_LEGACY.to_owned(),
            _ => LOGIN_FLOW_DIRECT_OAUTH.to_owned(),
        };
        self.target_group_ids.retain(|s| !s.trim().is_empty());
        self.default_proxy_ids.retain(|s| !s.trim().is_empty());
        self.default_weight = self.default_weight.clamp(1, 100);
        self.default_concurrency = self.default_concurrency.filter(|&v| v > 0);
        self.name_template = self.name_template.trim().chars().take(128).collect();
        if self.name_template.is_empty() {
            self.name_template = default_name_template();
        }
        self.plan_concurrency
            .retain(|k, v| !k.trim().is_empty() && *v > 0);
        self.relogin_cooldown_minutes = self.relogin_cooldown_minutes.clamp(1, 1440);
        self.max_consecutive_failures = self.max_consecutive_failures.clamp(1, 20);
        self.watermark_mode = match self.watermark_mode.trim() {
            WATERMARK_MODE_CONCURRENCY => WATERMARK_MODE_CONCURRENCY.to_owned(),
            WATERMARK_MODE_BOTH => WATERMARK_MODE_BOTH.to_owned(),
            _ => WATERMARK_MODE_COUNT.to_owned(),
        };
        self.concurrency_threshold_type = match self.concurrency_threshold_type.trim() {
            CONCURRENCY_THRESHOLD_PERCENT => CONCURRENCY_THRESHOLD_PERCENT.to_owned(),
            _ => CONCURRENCY_THRESHOLD_SLOTS.to_owned(),
        };
        self.concurrency_threshold =
            if self.concurrency_threshold_type == CONCURRENCY_THRESHOLD_PERCENT {
                self.concurrency_threshold.clamp(1, 100)
            } else {
                self.concurrency_threshold.min(10_000)
            };
        self.concurrency_add_count = self.concurrency_add_count.clamp(1, 5);
        self.concurrency_cooldown_minutes = self.concurrency_cooldown_minutes.min(1440);
        self.max_replenish_per_hour = self.max_replenish_per_hour.clamp(1, 60);
        self
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum EntryStatus {
    #[default]
    Standby,
    Online,
    ReloginNeeded,
    NeedsHuman,
    Disabled,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct CredentialEntry {
    pub id: String,
    pub email: String,
    pub password: String,
    pub totp_secret: String,
    pub outbound_proxy_id: Option<String>,
    pub worker_proxy_url: Option<String>,
    pub notes: String,
    pub status: EntryStatus,
    pub cpr_account_id: Option<String>,
    pub last_action_at_ms: Option<u64>,
    pub last_success_at_ms: Option<u64>,
    pub last_error: Option<String>,
    pub consecutive_failures: u32,
    pub relogin_count: u32,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

impl Default for CredentialEntry {
    fn default() -> Self {
        Self {
            id: String::new(),
            email: String::new(),
            password: String::new(),
            totp_secret: String::new(),
            outbound_proxy_id: None,
            worker_proxy_url: None,
            notes: String::new(),
            status: EntryStatus::Standby,
            cpr_account_id: None,
            last_action_at_ms: None,
            last_success_at_ms: None,
            last_error: None,
            consecutive_failures: 0,
            relogin_count: 0,
            created_at_ms: 0,
            updated_at_ms: 0,
        }
    }
}

impl CredentialEntry {
    /// 前端列表投影（默认隐藏明文密码与 2FA 密钥，仅附带实时 6 位 TOTP 验证码）
    pub fn to_view(&self, now_secs: u64) -> Value {
        let (totp_code, totp_remaining) = if self.totp_secret.is_empty() {
            (None, None)
        } else {
            match generate_totp(&self.totp_secret, now_secs) {
                Some((code, rem)) => (Some(code), Some(rem)),
                None => (None, None),
            }
        };
        json!({
            "id": self.id,
            "email": self.email,
            "hasPassword": !self.password.is_empty(),
            "hasTotp": !self.totp_secret.is_empty(),
            "totpCode": totp_code,
            "totpRemaining": totp_remaining,
            "outboundProxyId": self.outbound_proxy_id,
            "workerProxyUrl": self.worker_proxy_url,
            "notes": self.notes,
            "status": self.status,
            "cprAccountId": self.cpr_account_id,
            "lastActionAtMs": self.last_action_at_ms,
            "lastSuccessAtMs": self.last_success_at_ms,
            "lastError": self.last_error,
            "consecutiveFailures": self.consecutive_failures,
            "reloginCount": self.relogin_count,
            "createdAtMs": self.created_at_ms,
            "updatedAtMs": self.updated_at_ms,
        })
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct PoolSnapshot {
    pub items: Vec<CredentialEntry>,
    /// 最近 1 小时自动补位时间戳（ms），用于防烧号限速
    pub recent_replenish_ms: Vec<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActivityEvent {
    pub id: String,
    pub at_ms: u64,
    pub kind: String,
    pub email: String,
    pub account_id: Option<String>,
    pub ok: bool,
    pub message: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct LogSnapshot {
    pub events: Vec<ActivityEvent>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedImportLine {
    pub email: String,
    pub password: String,
    pub totp_secret: String,
    pub notes: String,
    pub worker_proxy_url: Option<String>,
}

/// 解析批量导入文本，支持 `----`、`|`、`\t`、`,` 分隔：
/// `邮箱----密码----2FA[----备注[----代理URL]]`
pub fn parse_import_lines(raw: &str) -> (Vec<ParsedImportLine>, Vec<String>) {
    let mut parsed = Vec::new();
    let mut errors = Vec::new();
    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = if trimmed.contains("----") {
            trimmed.split("----").map(str::trim).collect()
        } else if trimmed.contains('\t') {
            trimmed.split('\t').map(str::trim).collect()
        } else if trimmed.contains('|') {
            trimmed.split('|').map(str::trim).collect()
        } else if trimmed.contains(',') {
            trimmed.split(',').map(str::trim).collect()
        } else {
            vec![trimmed]
        };
        let email = parts.first().copied().unwrap_or("").trim();
        if !email.contains('@') || email.len() < 5 {
            errors.push(format!("第 {} 行邮箱格式无效：{trimmed}", idx + 1));
            continue;
        }
        let password = parts.get(1).copied().unwrap_or("").trim().to_owned();
        let totp_raw = parts.get(2).copied().unwrap_or("").trim();
        let totp_secret = normalize_totp_secret(totp_raw);
        let mut notes = String::new();
        let mut worker_proxy_url: Option<String> = None;
        for extra in parts.iter().skip(3) {
            let e = extra.trim();
            if e.is_empty() {
                continue;
            }
            if worker_proxy_url.is_none()
                && (e.starts_with("http://")
                    || e.starts_with("https://")
                    || e.starts_with("socks5://")
                    || e.starts_with("socks5h://"))
            {
                worker_proxy_url = Some(e.to_owned());
            } else if notes.is_empty() {
                notes = e.to_owned();
            } else {
                notes.push_str(" · ");
                notes.push_str(e);
            }
        }
        parsed.push(ParsedImportLine {
            email: email.to_owned(),
            password,
            totp_secret,
            notes,
            worker_proxy_url,
        });
    }
    (parsed, errors)
}

pub async fn load_settings(host: &HostClient) -> Result<PoolSettings, PluginFault> {
    let Some(r) = state_get(host, NS_POOL, KEY_SETTINGS).await? else {
        return Ok(PoolSettings::default());
    };
    let s: PoolSettings = serde_json::from_value(r.value).unwrap_or_default();
    Ok(s.normalize())
}

pub async fn save_settings(
    host: &HostClient,
    settings: &PoolSettings,
) -> Result<PoolSettings, PluginFault> {
    let clean = settings.clone().normalize();
    state_put(host, NS_POOL, KEY_SETTINGS, &clean).await?;
    Ok(clean)
}

pub async fn load_pool(host: &HostClient) -> Result<PoolSnapshot, PluginFault> {
    let Some(r) = state_get(host, NS_POOL, KEY_ENTRIES).await? else {
        return Ok(PoolSnapshot::default());
    };
    Ok(serde_json::from_value(r.value).unwrap_or_default())
}

pub async fn save_pool(host: &HostClient, pool: &PoolSnapshot) -> Result<(), PluginFault> {
    state_put(host, NS_POOL, KEY_ENTRIES, pool).await?;
    Ok(())
}

pub async fn load_logs(host: &HostClient) -> Result<LogSnapshot, PluginFault> {
    let Some(r) = state_get(host, NS_LOGS, KEY_LOGS).await? else {
        return Ok(LogSnapshot::default());
    };
    Ok(serde_json::from_value(r.value).unwrap_or_default())
}

pub async fn save_logs(host: &HostClient, logs: &LogSnapshot) -> Result<(), PluginFault> {
    state_put(host, NS_LOGS, KEY_LOGS, logs).await?;
    Ok(())
}

pub async fn append_log(
    host: &HostClient,
    at_ms: u64,
    kind: &str,
    email: &str,
    account_id: Option<String>,
    ok: bool,
    message: impl Into<String>,
) {
    let mut logs = load_logs(host).await.unwrap_or_default();
    logs.events.insert(
        0,
        ActivityEvent {
            id: Uuid::new_v4().to_string(),
            at_ms,
            kind: kind.to_owned(),
            email: email.to_owned(),
            account_id,
            ok,
            message: message.into(),
        },
    );
    if logs.events.len() > MAX_LOGS {
        logs.events.truncate(MAX_LOGS);
    }
    let _ = save_logs(host, &logs).await;
}

/// 按邮箱（忽略大小写）合并导入凭据，返回 `(新增数, 更新数)`
pub fn upsert_import_entries(
    pool: &mut PoolSnapshot,
    lines: Vec<ParsedImportLine>,
    default_outbound_proxy_id: Option<String>,
    now_ms: u64,
) -> (usize, usize) {
    let mut index: BTreeMap<String, usize> = pool
        .items
        .iter()
        .enumerate()
        .map(|(i, e)| (e.email.to_ascii_lowercase(), i))
        .collect();
    let mut added = 0usize;
    let mut updated = 0usize;
    for line in lines {
        let key = line.email.to_ascii_lowercase();
        if let Some(&pos) = index.get(&key) {
            let entry = &mut pool.items[pos];
            if !line.password.is_empty() {
                entry.password = line.password;
            }
            if !line.totp_secret.is_empty() {
                entry.totp_secret = line.totp_secret;
            }
            if !line.notes.is_empty() {
                entry.notes = line.notes;
            }
            if line.worker_proxy_url.is_some() {
                entry.worker_proxy_url = line.worker_proxy_url;
            }
            if entry.outbound_proxy_id.is_none() && default_outbound_proxy_id.is_some() {
                entry.outbound_proxy_id = default_outbound_proxy_id.clone();
            }
            if entry.status == EntryStatus::NeedsHuman {
                entry.consecutive_failures = 0;
            }
            entry.updated_at_ms = now_ms;
            updated += 1;
        } else {
            let pos = pool.items.len();
            pool.items.push(CredentialEntry {
                id: format!("cred_{}", Uuid::new_v4().simple()),
                email: line.email,
                password: line.password,
                totp_secret: line.totp_secret,
                outbound_proxy_id: default_outbound_proxy_id.clone(),
                worker_proxy_url: line.worker_proxy_url,
                notes: line.notes,
                status: EntryStatus::Standby,
                cpr_account_id: None,
                last_action_at_ms: None,
                last_success_at_ms: None,
                last_error: None,
                consecutive_failures: 0,
                relogin_count: 0,
                created_at_ms: now_ms,
                updated_at_ms: now_ms,
            });
            index.insert(key, pos);
            added += 1;
        }
    }
    (added, updated)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_batch_lines_and_dedups_by_email() {
        let raw = "\
# 注释行
team1@example.com----pass123----GEZD GNBV GY3T QOJQ----批次A----http://u:p@1.2.3.4:8080
team2@example.com|pass456|otpauth://totp/x?secret=JBSWY3DPEHPK3PXP
bad-line-without-at
";
        let (lines, errs) = parse_import_lines(raw);
        assert_eq!(lines.len(), 2);
        assert_eq!(errs.len(), 1);
        assert_eq!(lines[0].totp_secret, "GEZDGNBVGY3TQOJQ");
        assert_eq!(lines[0].notes, "批次A");
        assert_eq!(
            lines[0].worker_proxy_url.as_deref(),
            Some("http://u:p@1.2.3.4:8080")
        );
        assert_eq!(lines[1].totp_secret, "JBSWY3DPEHPK3PXP");

        let mut pool = PoolSnapshot::default();
        let (a1, u1) = upsert_import_entries(&mut pool, lines.clone(), None, 1000);
        assert_eq!((a1, u1), (2, 0));
        let (a2, u2) = upsert_import_entries(&mut pool, lines, None, 2000);
        assert_eq!((a2, u2), (0, 2));
        assert_eq!(pool.items.len(), 2);
    }
}
