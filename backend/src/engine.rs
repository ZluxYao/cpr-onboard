//! 核心上号引擎、Team 401 自动原地重登检测与可选水位补位逻辑

use crate::{
    host::{
        CprAccount, CprProxy, CreateAccountSettings, call_worker_login, complete_oauth, fault,
        get_account_detail, import_oauth_tokens, list_openai_accounts, list_proxies, now_ms,
        now_secs, patch_account_name_and_concurrency, set_account_enabled, start_oauth,
    },
    host_proxy_bridge::{HostProxyBridge, b64_decode},
    runtime::{BuiltinRuntimeManager, LoginRunOptions},
    store::{
        CredentialEntry, EntryStatus, LOGIN_FLOW_WEB_LEGACY, PoolSettings, PoolSnapshot,
        append_log, load_pool, load_settings, normalize_proxy_url, parse_login_proxy_pool,
        save_pool,
    },
    totp::generate_totp,
};
use gateway_plugin_sdk::{PluginFault, client::HostClient};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

const ONE_HOUR_MS: u64 = 60 * 60 * 1000;
const MAX_AUTO_ACTIONS_PER_TICK: usize = 2;
const MAX_PROXY_FAILOVER_ATTEMPTS: usize = 3;

/// 判定 CPR 中的 OpenAI 账号是否处于 401 / 凭据失效需要自动重新登录的状态。
/// 明确排除限流（rate_limited）、额度暂停/耗尽（quota_paused / quota_exhausted）。
pub fn is_account_401_expired(acct: &CprAccount) -> bool {
    if matches!(
        acct.status.as_str(),
        "rate_limited" | "quota_paused" | "quota_exhausted"
    ) {
        return false;
    }
    if acct
        .error_reason
        .as_deref()
        .is_some_and(|r| r.eq_ignore_ascii_case("credential_expired"))
    {
        return true;
    }
    if acct.status == "error"
        && let Some(msg) = acct.error_message.as_deref()
    {
        let lower = msg.to_ascii_lowercase();
        return lower.contains("401")
            || lower.contains("unauthorized")
            || lower.contains("token_revoked")
            || lower.contains("token_expired")
            || lower.contains("invalid_grant")
            || lower.contains("refresh_token_reused")
            || lower.contains("account_deactivated")
            || lower.contains("credential_expired");
    }
    false
}

pub fn is_team_plan(plan: Option<&str>) -> bool {
    let Some(raw) = plan else {
        return false;
    };
    let norm = raw.trim().to_ascii_lowercase();
    norm.contains("team") || norm.contains("business") || norm.contains("enterprise")
}

/// 与 CPR 哨兵完全一致的套餐档位归类（Team 5x/1x 优先于个人 Pro/ProLite）
pub fn normalize_plan_key(plan_type: Option<&str>) -> String {
    let raw = plan_type.unwrap_or_default().trim().to_ascii_lowercase();
    if raw.is_empty() {
        return "unknown".into();
    }
    let compact: String = raw
        .chars()
        .filter(|c| !matches!(c, ' ' | '_' | '-'))
        .collect();
    if compact.contains("business") || compact.contains("team") {
        if compact.contains("prolite")
            || compact.contains("premium")
            || compact.contains("5x")
            || compact.contains("pro")
        {
            return "team5x".into();
        }
        return "team".into();
    }
    if compact.contains("500") || compact.contains("promax") {
        return "pro500".into();
    }
    if compact.contains("200") || compact == "chatgptpro" {
        return "pro200".into();
    }
    if compact.contains("100") || compact.contains("prolite") {
        return "pro100".into();
    }
    if compact.contains("pro") {
        return "pro".into();
    }
    if compact.contains("plus") {
        return "plus".into();
    }
    if compact.contains("enterprise") || compact == "ent26" || compact == "hc" {
        return "team".into();
    }
    if compact == "go" || compact.contains("chatgptgo") {
        return "go".into();
    }
    if compact.contains("free") {
        return "free".into();
    }
    raw
}

fn plan_tier_code_and_label(plan_key: &str) -> (&'static str, &str) {
    match plan_key {
        "team5x" => ("0", "team5x"),
        "team" => ("0", "team"),
        "pro500" => ("1", "pro500"),
        "pro200" => ("2", "pro200"),
        "pro" => ("2", "pro"),
        "pro100" => ("3", "pro100"),
        "plus" => ("4", "plus"),
        "go" => ("6", "go"),
        "free" => ("9", "free"),
        "unknown" => ("8", "unknown"),
        other => ("8", other),
    }
}

/// 按模板渲染新上号（或在线号）名称（对齐 CPR 哨兵命名规范：`{状态码}-{档位码}-{套餐}-{邮箱}`）
pub fn render_onboard_name(
    template: &str,
    state_code: &str,
    plan_type: Option<&str>,
    email: &str,
) -> Option<String> {
    let tpl = template.trim();
    if tpl.is_empty() {
        return None;
    }
    let key = normalize_plan_key(plan_type);
    let (tier_code, tier_label) = plan_tier_code_and_label(&key);
    let email_full = email.trim();
    if email_full.is_empty() {
        return None;
    }
    let email_prefix = email_full
        .split('@')
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or(email_full);
    let state_label = match state_code {
        "1" => "观察",
        "2" => "降智",
        _ => "正常",
    };
    let rendered = tpl
        .replace("{状态码}", state_code)
        .replace("{通道码}", state_code)
        .replace("{状态}", state_label)
        .replace("{档位码}", tier_code)
        .replace("{套餐}", tier_label)
        .replace("{邮箱}", email_full)
        .replace("{邮箱前缀}", email_prefix);
    let trimmed = rendered.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(trimmed.chars().take(120).collect())
}

/// 根据识别到的套餐计算目标并发上限（按套餐表优先，未配置时回退 `default_concurrency`）
pub fn resolve_onboard_concurrency(
    settings: &PoolSettings,
    plan_type: Option<&str>,
) -> Option<u32> {
    if settings.auto_concurrency_by_plan {
        let key = normalize_plan_key(plan_type);
        let mapped = settings
            .plan_concurrency
            .get(&key)
            .copied()
            .or_else(|| {
                if key == "pro" {
                    settings.plan_concurrency.get("pro200").copied()
                } else if key == "pro200" {
                    settings.plan_concurrency.get("pro").copied()
                } else if key == "team5x" {
                    settings.plan_concurrency.get("team").copied()
                } else {
                    None
                }
            })
            .filter(|&v| v > 0);
        if mapped.is_some() {
            return mapped;
        }
    }
    settings.default_concurrency.filter(|&v| v > 0)
}

fn decode_jwt_plan_type(jwt: &str) -> Option<String> {
    let payload_b64url = jwt.split('.').nth(1)?;
    let mut std_b64 = payload_b64url.replace('-', "+").replace('_', "/");
    while !std_b64.len().is_multiple_of(4) {
        std_b64.push('=');
    }
    let bytes = b64_decode(&std_b64).ok()?;
    let claims: Value = serde_json::from_slice(&bytes).ok()?;
    claims
        .get("https://api.openai.com/auth")
        .and_then(|a| a.get("chatgpt_plan_type"))
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
}

/// 从 OAuth 输出 JSON 中尽力提取 `chatgpt_plan_type`（作为 CPR 详情 `planType` 的备份）
pub fn extract_plan_type_from_tokens(doc: &Value) -> Option<String> {
    let creds = doc
        .get("accounts")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .and_then(|a| a.get("credentials"))
        .or_else(|| doc.get("credentials"))
        .unwrap_or(doc);
    creds
        .get("id_token")
        .and_then(Value::as_str)
        .and_then(decode_jwt_plan_type)
        .or_else(|| {
            creds
                .get("access_token")
                .and_then(Value::as_str)
                .and_then(decode_jwt_plan_type)
        })
}

#[derive(Clone, Debug)]
pub struct PostOnboardProfileResult {
    pub changed: bool,
    pub applied_name: Option<String>,
    pub applied_concurrency: Option<u32>,
}

/// 新上号完成后（或手动一键套用在线号时），按识别出的套餐自动改名与设置并发上限。
/// 若 `preserve_sentinel_state_prefix` 为 true 且当前账号名已有 `1-`/`2-` 前缀，则保留原状态码不覆写哨兵状态。
pub async fn apply_post_onboard_profile(
    host: &HostClient,
    account_id: &str,
    email: &str,
    settings: &PoolSettings,
    fallback_plan_type: Option<&str>,
    preserve_sentinel_state_prefix: bool,
) -> Result<PostOnboardProfileResult, PluginFault> {
    if account_id.trim().is_empty()
        || (!settings.auto_rename_on_onboard
            && !settings.auto_concurrency_by_plan
            && settings.default_concurrency.is_none())
    {
        return Ok(PostOnboardProfileResult {
            changed: false,
            applied_name: None,
            applied_concurrency: None,
        });
    }
    let acct = get_account_detail(host, account_id).await?;
    let detail_plan = acct["planType"]
        .as_str()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let effective_plan = detail_plan
        .as_deref()
        .or(fallback_plan_type)
        .map(str::to_owned);

    let current_name = acct["name"].as_str().unwrap_or_default().trim();
    let state_code = if preserve_sentinel_state_prefix && current_name.starts_with("1-") {
        "1"
    } else if preserve_sentinel_state_prefix && current_name.starts_with("2-") {
        "2"
    } else {
        "0"
    };
    let effective_email = acct["email"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(email);

    let desired_name = if settings.auto_rename_on_onboard {
        render_onboard_name(
            &settings.name_template,
            state_code,
            effective_plan.as_deref(),
            effective_email,
        )
    } else {
        None
    };
    let desired_concurrency =
        if settings.auto_concurrency_by_plan || settings.default_concurrency.is_some() {
            resolve_onboard_concurrency(settings, effective_plan.as_deref()).map(Some)
        } else {
            None
        };

    let patched = patch_account_name_and_concurrency(
        host,
        &acct,
        account_id,
        desired_name.as_deref(),
        desired_concurrency,
    )
    .await?;
    Ok(PostOnboardProfileResult {
        changed: patched.changed,
        applied_name: desired_name.map(|_| patched.applied_name),
        applied_concurrency: patched.applied_concurrency,
    })
}

/// 同步候补池与 CPR 账号映射关系（按 ID 或邮箱自动关联，并同步 401 待重登状态）
pub fn sync_pool_with_cpr(pool: &mut PoolSnapshot, accounts: &[CprAccount]) -> bool {
    let mut by_id: BTreeMap<&str, &CprAccount> = BTreeMap::new();
    let mut by_email: BTreeMap<String, &CprAccount> = BTreeMap::new();
    for a in accounts {
        by_id.insert(a.id.as_str(), a);
        if let Some(email) = a.email.as_deref() {
            by_email.insert(email.to_ascii_lowercase(), a);
        }
    }

    let mut dirty = false;
    for entry in &mut pool.items {
        if entry.status == EntryStatus::Disabled {
            continue;
        }
        let matched = entry
            .cpr_account_id
            .as_deref()
            .and_then(|id| by_id.get(id).copied())
            .or_else(|| by_email.get(&entry.email.to_ascii_lowercase()).copied());

        if let Some(acct) = matched {
            if entry.cpr_account_id.as_deref() != Some(acct.id.as_str()) {
                entry.cpr_account_id = Some(acct.id.clone());
                dirty = true;
            }
            if is_account_401_expired(acct) {
                if entry.status != EntryStatus::ReloginNeeded
                    && entry.status != EntryStatus::NeedsHuman
                {
                    entry.status = EntryStatus::ReloginNeeded;
                    entry.last_error = acct
                        .error_message
                        .clone()
                        .or_else(|| acct.error_reason.clone())
                        .or_else(|| Some("CPR 账号 401 凭据失效，等待自动重登".into()));
                    dirty = true;
                }
            } else if acct.enabled && acct.status != "error" && entry.status != EntryStatus::Online
            {
                entry.status = EntryStatus::Online;
                entry.last_error = None;
                entry.consecutive_failures = 0;
                dirty = true;
            }
        } else if entry.cpr_account_id.is_some() {
            // CPR 账号已被手动删除，回到候补状态（保留凭据随时可重新上号）
            entry.cpr_account_id = None;
            if matches!(
                entry.status,
                EntryStatus::Online | EntryStatus::ReloginNeeded
            ) {
                entry.status = EntryStatus::Standby;
                dirty = true;
            }
        }
    }
    dirty
}

/// 为新号挑选负载最低的 CPR 出口代理
pub fn pick_outbound_proxy(
    entry: &CredentialEntry,
    settings: &PoolSettings,
    proxies: &[CprProxy],
) -> Option<String> {
    if let Some(pid) = entry.outbound_proxy_id.as_deref().filter(|s| !s.is_empty())
        && proxies.iter().any(|p| p.id == pid && p.enabled)
    {
        return Some(pid.to_owned());
    }
    let enabled_defaults: Vec<&CprProxy> = settings
        .default_proxy_ids
        .iter()
        .filter_map(|id| proxies.iter().find(|p| p.id == *id && p.enabled))
        .collect();
    if let Some(best) = enabled_defaults.into_iter().min_by_key(|p| p.account_count) {
        return Some(best.id.clone());
    }
    None
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LoginRouteKind {
    ExplicitUrl(String),
    CprPublicEndpoint(String),
    CprHostProxy { proxy_id: String, name: String },
    Direct,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoginProxyCandidate {
    pub route: LoginRouteKind,
    pub route_label: String,
}

impl LoginProxyCandidate {
    pub fn explicit_or_public_url(&self) -> Option<&str> {
        match &self.route {
            LoginRouteKind::ExplicitUrl(u) | LoginRouteKind::CprPublicEndpoint(u) => {
                Some(u.as_str())
            }
            LoginRouteKind::CprHostProxy { .. } | LoginRouteKind::Direct => None,
        }
    }
}

/// 脱敏展示代理出口地址（严禁暴露用户名/密码）
pub fn mask_proxy_for_display(raw: &str) -> String {
    if let Ok(mut parsed) = url::Url::parse(raw.trim()) {
        let _ = parsed.set_username("");
        let _ = parsed.set_password(None);
        return parsed.as_str().trim_end_matches('/').to_owned();
    }
    "<已配置代理>".to_owned()
}

/// 按轮询游标将代理列表旋转，使连续上号均匀分散到代理池各条出口
fn build_rotated_candidates(
    urls: Vec<String>,
    prefix: &str,
    cursor: &AtomicUsize,
) -> Vec<LoginProxyCandidate> {
    let total = urls.len();
    if total == 0 {
        return Vec::new();
    }
    let start = if total > 1 {
        cursor.fetch_add(1, Ordering::Relaxed) % total
    } else {
        0
    };
    (0..total)
        .map(|offset| {
            let idx = (start + offset) % total;
            let url = urls[idx].clone();
            let masked = mask_proxy_for_display(&url);
            let route_label = if total > 1 {
                format!("{prefix} {masked} ({}/{total})", idx + 1)
            } else {
                format!("代理 {masked}")
            };
            LoginProxyCandidate {
                route: LoginRouteKind::ExplicitUrl(url),
                route_label,
            }
        })
        .collect()
}

/// 决定传给 2FA 引擎的登录代理列表：
/// 1) 单号登录代理（支持多行）> 2) 设置代理池（多行轮询）
/// 3) 所选 CPR 代理：无鉴权直接复用 endpoint（curl_cffi）；带账密鉴权自动走 CPR 官方 `host.http.proxy` 宿主通道（免填密码！）
/// 4) 未选代理时服务器直连。
pub fn resolve_login_proxy_candidates(
    entry: &CredentialEntry,
    settings: &PoolSettings,
    chosen_proxy_id: Option<&str>,
    proxies: &[CprProxy],
    proxy_cursor: &AtomicUsize,
) -> Vec<LoginProxyCandidate> {
    if let Some(raw) = entry.worker_proxy_url.as_deref() {
        let entry_pool = parse_login_proxy_pool(raw);
        if !entry_pool.is_empty() {
            return build_rotated_candidates(entry_pool, "单号代理池", proxy_cursor);
        }
    }
    let settings_pool = parse_login_proxy_pool(&settings.worker_proxy_url);
    if !settings_pool.is_empty() {
        return build_rotated_candidates(settings_pool, "代理池", proxy_cursor);
    }
    if let Some(pid) = chosen_proxy_id
        && let Some(p) = proxies.iter().find(|p| p.id == pid && p.enabled)
    {
        if p.has_authentication {
            let ep = if p.endpoint.trim().is_empty() {
                String::new()
            } else {
                format!(" · {}", mask_proxy_for_display(&p.endpoint))
            };
            return vec![LoginProxyCandidate {
                route: LoginRouteKind::CprHostProxy {
                    proxy_id: p.id.clone(),
                    name: p.name.clone(),
                },
                route_label: format!("CPR 代理「{}」(宿主通道{ep})", p.name),
            }];
        }
        if !p.endpoint.trim().is_empty() {
            let url = normalize_proxy_url(&p.endpoint);
            let label = format!("CPR 代理 {} ({})", p.name, mask_proxy_for_display(&url));
            return vec![LoginProxyCandidate {
                route: LoginRouteKind::CprPublicEndpoint(url),
                route_label: label,
            }];
        }
    }
    vec![LoginProxyCandidate {
        route: LoginRouteKind::Direct,
        route_label: "服务器直连".to_owned(),
    }]
}

/// 仅对纯网络/代理传输异常允许自动切换代理池下一条；
/// 任何风控/人机校验（security_check/CAPTCHA/Turnstile）、密码错误、2FA 错误或账号封禁均立刻停止，绝不绕过人机校验。
pub fn is_proxy_transport_failure(msg: &str, needs_human: bool) -> bool {
    if needs_human {
        return false;
    }
    let lower = msg.to_ascii_lowercase();
    for stop_kw in [
        "security_check",
        "proxy_risk_control",
        "captcha",
        "turnstile",
        "arkose",
        "challenge",
        "password_rejected",
        "totp_rejected",
        "mfa_required",
        "email_otp_required",
        "phone_verification_required",
        "account_deactivated",
        "account_deleted",
        "account_retired",
    ] {
        if lower.contains(stop_kw) {
            return false;
        }
    }
    [
        "transport_error",
        "proxy_connection_retry",
        "网络或代理连接失败",
        "登录请求超时",
        "登录超时",
        "timed out",
        "timeout",
        "econnrefused",
        "econnreset",
        "enotfound",
        "etimedout",
        "wrong_version_number",
        "could not connect",
        "failed to connect",
        "connection refused",
        "connection reset",
        "proxyconnect",
        "socks",
        "unexpected eof",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
}

/// 执行单条凭据的一键上号或 401 原地重登（默认使用内置托管 2FA 引擎；若配置了外部 Worker 地址则优先走外部 Worker）
#[allow(clippy::too_many_arguments)]
pub async fn execute_entry_via_worker(
    host: &HostClient,
    runtime: &Arc<BuiltinRuntimeManager>,
    proxy_cursor: &AtomicUsize,
    entry: &mut CredentialEntry,
    settings: &PoolSettings,
    accounts: &[CprAccount],
    proxies: &[CprProxy],
    trigger_kind: &str,
) -> Result<Value, PluginFault> {
    let ts = now_ms();
    if entry.password.trim().is_empty() {
        return Err(fault(format!(
            "{} 缺少登录密码，无法自动上号（可使用手工授权）",
            entry.email
        )));
    }

    let existing = entry
        .cpr_account_id
        .as_deref()
        .and_then(|id| accounts.iter().find(|a| a.id == id))
        .or_else(|| {
            accounts.iter().find(|a| {
                a.email
                    .as_deref()
                    .is_some_and(|e| e.eq_ignore_ascii_case(&entry.email))
            })
        });
    let is_relogin = existing.is_some();
    let reauth_id = existing.map(|a| a.id.as_str());
    let chosen_proxy_id = existing
        .and_then(|a| a.outbound_proxy_id.clone())
        .or_else(|| pick_outbound_proxy(entry, settings, proxies));
    let acct_name = existing
        .map(|a| a.name.clone())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| entry.email.clone());

    let candidates = resolve_login_proxy_candidates(
        entry,
        settings,
        chosen_proxy_id.as_deref(),
        proxies,
        proxy_cursor,
    );

    let use_external = !settings.worker_url.trim().is_empty();
    let flow_label = if settings.login_flow_mode == LOGIN_FLOW_WEB_LEGACY {
        "Web 流程"
    } else {
        "直连 OAuth"
    };

    if !use_external && runtime.status().state != "ready" {
        let first_proxy = candidates
            .first()
            .and_then(|c| c.explicit_or_public_url())
            .map(str::to_owned);
        runtime.ensure_background(first_proxy, false);
        let st = runtime.status();
        return Err(fault(format!(
            "内置 2FA 引擎准备中（{}），请稍候顶部变为「引擎就绪」后再点一键上号",
            st.message
        )));
    }

    let started = if use_external {
        Some(start_oauth(host, &acct_name, chosen_proxy_id.as_deref(), reauth_id).await?)
    } else {
        None
    };

    let max_tries = candidates.len().clamp(1, MAX_PROXY_FAILOVER_ATTEMPTS);
    let mut final_route = String::new();
    let mut used_host_proxy_name: Option<String> = None;
    let mut final_outcome: Option<Result<crate::host::WorkerLoginOutcome, PluginFault>> = None;
    let mut tried_count = 0usize;

    for candidate in candidates.iter().take(max_tries) {
        tried_count += 1;
        let is_host_proxy = matches!(candidate.route, LoginRouteKind::CprHostProxy { .. });
        let ipv4_suffix = if settings.force_ipv4 && !is_host_proxy {
            " · IPv4"
        } else {
            ""
        };
        final_route = format!("{}{} · {flow_label}", candidate.route_label, ipv4_suffix);
        entry.last_action_at_ms = Some(ts);
        entry.updated_at_ms = ts;

        let out = if let Some(ref oauth_start) = started {
            if let LoginRouteKind::CprHostProxy { ref name, .. } = candidate.route {
                Err(fault(format!(
                    "外部 Worker 模式无法直接调用 CPR 宿主通道复用带鉴权代理「{name}」；请清空外部 Worker URL 改用内置引擎（自动免填账密），或在「设置 → 登录代理池」填入该代理完整地址。"
                )))
            } else {
                let totp_code = if entry.totp_secret.is_empty() {
                    None
                } else {
                    generate_totp(&entry.totp_secret, now_secs()).map(|(c, _)| c)
                };
                call_worker_login(
                    host,
                    &settings.worker_url,
                    &settings.worker_token,
                    json!({
                        "authorizeUrl": oauth_start.authorization_url,
                        "email": entry.email,
                        "accountName": acct_name,
                        "password": entry.password,
                        "totpSecret": entry.totp_secret,
                        "totpCode": totp_code,
                        "proxyUrl": candidate.explicit_or_public_url(),
                        "loginFlowMode": settings.login_flow_mode,
                        "forceIpv4": settings.force_ipv4,
                        "mode": if is_relogin { "relogin" } else { "onboard" },
                    }),
                )
                .await
            }
        } else if let LoginRouteKind::CprHostProxy {
            ref proxy_id,
            ref name,
        } = candidate.route
        {
            used_host_proxy_name = Some(name.clone());
            match HostProxyBridge::start(host.clone(), proxy_id.clone()).await {
                Ok(bridge) => {
                    let run_opts = LoginRunOptions {
                        login_flow_mode: &settings.login_flow_mode,
                        force_ipv4: settings.force_ipv4,
                        host_bridge: Some((bridge.port(), bridge.token())),
                    };
                    let res = runtime
                        .run_login(
                            &entry.email,
                            &acct_name,
                            &entry.password,
                            &entry.totp_secret,
                            None,
                            run_opts,
                        )
                        .await;
                    drop(bridge);
                    res
                }
                Err(e) => Err(e),
            }
        } else {
            used_host_proxy_name = None;
            let run_opts = LoginRunOptions {
                login_flow_mode: &settings.login_flow_mode,
                force_ipv4: settings.force_ipv4,
                host_bridge: None,
            };
            runtime
                .run_login(
                    &entry.email,
                    &acct_name,
                    &entry.password,
                    &entry.totp_secret,
                    candidate.explicit_or_public_url(),
                    run_opts,
                )
                .await
        };

        let should_failover = match &out {
            Ok(res) if res.callback_url.is_some() || res.tokens.is_some() => false,
            Ok(res) => {
                tried_count < max_tries && is_proxy_transport_failure(&res.message, res.needs_human)
            }
            Err(err) => tried_count < max_tries && is_proxy_transport_failure(&err.message, false),
        };
        final_outcome = Some(out);
        if !should_failover {
            break;
        }
    }

    let started_flow_id = started.map(|s| s.flow_id);
    let outcome = final_outcome.expect("candidates is non-empty");
    let route_label = if tried_count > 1 {
        format!("{final_route}，已故障切换 {tried_count} 条代理")
    } else {
        final_route
    };

    match outcome {
        Ok(res) if res.callback_url.is_some() || res.tokens.is_some() => {
            let create_cfg = if is_relogin {
                None
            } else {
                Some(CreateAccountSettings {
                    name: &acct_name,
                    notes: &entry.notes,
                    group_ids: &settings.target_group_ids,
                    weight: settings.default_weight,
                    concurrency_limit: settings.default_concurrency,
                })
            };
            let fallback_plan_type = res.tokens.as_ref().and_then(extract_plan_type_from_tokens);
            let acct_id = if let Some(cb) = res.callback_url {
                let flow_id = started_flow_id
                    .as_deref()
                    .ok_or_else(|| fault("缺少 OAuth flowId，无法提交回调"))?;
                complete_oauth(host, flow_id, &cb, create_cfg).await?
            } else {
                let tok = res.tokens.unwrap();
                let mut doc = if tok.get("accounts").is_some() || tok.get("credentials").is_some() {
                    tok
                } else {
                    json!({
                        "accounts": [{
                            "name": acct_name,
                            "type": "oauth",
                            "credentials": tok,
                        }]
                    })
                };
                // 保持已有 CPR 账号名（如 0-0-team5x-...），避免 401 原地重登把账号名覆写回裸邮箱
                if let Some(first) = doc
                    .get_mut("accounts")
                    .and_then(Value::as_array_mut)
                    .and_then(|arr| arr.first_mut())
                    .and_then(Value::as_object_mut)
                {
                    first.insert("name".into(), Value::String(acct_name.clone()));
                } else if let Some(obj) = doc.as_object_mut()
                    && obj.contains_key("credentials")
                {
                    obj.insert("name".into(), Value::String(acct_name.clone()));
                }
                // 401 原地重登且 CPR 原账号已绑代理时传 None，由 CPR upsert coalesce 保留原代理，避免原代理停用导致重登失败
                let import_proxy = if is_relogin
                    && existing
                        .and_then(|a| a.outbound_proxy_id.as_deref())
                        .is_some()
                {
                    None
                } else {
                    chosen_proxy_id.as_deref()
                };
                import_oauth_tokens(host, import_proxy, create_cfg, doc).await?
            };
            let final_id = if !acct_id.is_empty() {
                acct_id
            } else {
                reauth_id.unwrap_or_default().to_owned()
            };
            let mut post_summary = String::new();
            if is_relogin && !final_id.is_empty() {
                let _ = set_account_enabled(host, &final_id, true).await;
                entry.relogin_count = entry.relogin_count.saturating_add(1);
            } else if !is_relogin && !final_id.is_empty() {
                // 新号上号后自动按套餐改名与设置并发上限（失败不影响上号成功结果，仅附带提醒）
                match apply_post_onboard_profile(
                    host,
                    &final_id,
                    &entry.email,
                    settings,
                    fallback_plan_type.as_deref(),
                    false,
                )
                .await
                {
                    Ok(pr) => {
                        let mut parts = Vec::new();
                        if let Some(n) = pr.applied_name {
                            parts.push(format!("已改名 {n}"));
                        }
                        if let Some(c) = pr.applied_concurrency {
                            parts.push(format!("并发 {c}"));
                        }
                        if !parts.is_empty() {
                            post_summary = format!("（{}）", parts.join(" · "));
                        }
                    }
                    Err(e) => {
                        post_summary = format!("（自动改名/并发跳过：{}）", e.message);
                    }
                }
            }
            if !final_id.is_empty() {
                entry.cpr_account_id = Some(final_id.clone());
            }
            if entry.outbound_proxy_id.is_none() {
                entry.outbound_proxy_id = chosen_proxy_id;
            }
            entry.status = EntryStatus::Online;
            entry.last_error = None;
            entry.consecutive_failures = 0;
            entry.last_success_at_ms = Some(now_ms());
            entry.updated_at_ms = now_ms();

            let msg = if is_relogin {
                format!(
                    "401 原地重登成功（第 {} 次，保留原名/分组与代理，登录出口：{route_label}）",
                    entry.relogin_count
                )
            } else {
                format!("一键上号成功并已加入目标分组{post_summary}（登录出口：{route_label}）")
            };
            append_log(
                host,
                now_ms(),
                trigger_kind,
                &entry.email,
                entry.cpr_account_id.clone(),
                true,
                &msg,
            )
            .await;

            Ok(json!({
                "ok": true,
                "mode": if is_relogin { "relogin" } else { "onboard" },
                "accountId": entry.cpr_account_id,
                "message": msg,
            }))
        }
        Ok(res) => {
            let host_tls_hint = if res.needs_human
                && res.message.contains("security_check")
                && let Some(ref pname) = used_host_proxy_name
            {
                format!(
                    "（已自动走 CPR 代理「{pname}」宿主通道，但宿主通道不含 Chrome TLS 指纹；若需启用 curl_cffi Chrome 指纹，可在「设置 → 登录代理池」填入该代理完整地址，或点「手工授权」）"
                )
            } else {
                String::new()
            };
            let full_msg = format!("{}{host_tls_hint} [登录出口：{route_label}]", res.message);
            entry.last_error = Some(full_msg.clone());
            if res.needs_human {
                entry.status = EntryStatus::NeedsHuman;
            } else {
                entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
                if entry.consecutive_failures >= settings.max_consecutive_failures {
                    entry.status = EntryStatus::NeedsHuman;
                }
            }
            entry.updated_at_ms = now_ms();
            append_log(
                host,
                now_ms(),
                trigger_kind,
                &entry.email,
                entry.cpr_account_id.clone(),
                false,
                &full_msg,
            )
            .await;
            Err(fault(full_msg))
        }
        Err(err) => {
            let full_msg = format!("{} [登录出口：{route_label}]", err.message);
            entry.last_error = Some(full_msg.clone());
            entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
            if entry.consecutive_failures >= settings.max_consecutive_failures {
                entry.status = EntryStatus::NeedsHuman;
            }
            entry.updated_at_ms = now_ms();
            append_log(
                host,
                now_ms(),
                trigger_kind,
                &entry.email,
                entry.cpr_account_id.clone(),
                false,
                &full_msg,
            )
            .await;
            Err(fault(full_msg))
        }
    }
}

#[derive(Clone, Debug, Default, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TeamPoolLiveStats {
    pub online_teams: u32,
    pub used_slots: u64,
    pub total_slots: u64,
    pub usage_percent: u32,
}

/// 统计目标分组内当前健康可调度 Team 账号的在线数与实时并发占用。
pub fn compute_team_live_stats(
    accounts: &[CprAccount],
    target_group_ids: &[String],
) -> TeamPoolLiveStats {
    let mut online_teams = 0u32;
    let mut used_slots = 0u64;
    let mut total_slots = 0u64;
    for a in accounts {
        let healthy = a.enabled
            && !matches!(
                a.status.as_str(),
                "error" | "quota_paused" | "quota_exhausted"
            )
            && !is_account_401_expired(a)
            && is_team_plan(a.plan_type.as_deref())
            && (target_group_ids.is_empty()
                || a.group_ids.iter().any(|g| target_group_ids.contains(g)));
        if !healthy {
            continue;
        }
        online_teams = online_teams.saturating_add(1);
        used_slots = used_slots.saturating_add(a.used_slots);
        let cap = a
            .total_slots
            .or_else(|| a.concurrency_limit.map(u64::from))
            .unwrap_or(0);
        total_slots = total_slots.saturating_add(cap);
    }
    let usage_percent = used_slots
        .saturating_mul(100)
        .checked_div(total_slots)
        .map_or(0, |p| p.min(100) as u32);
    TeamPoolLiveStats {
        online_teams,
        used_slots,
        total_slots,
        usage_percent,
    }
}

/// 按补位模式计算本次巡检需要自动加号的数量与触发原因。
pub fn compute_replenish_plan(
    settings: &PoolSettings,
    stats: &TeamPoolLiveStats,
    recent_replenish_ms: &[u64],
    now: u64,
) -> (u32, &'static str) {
    if !settings.watermark_enabled {
        return (0, "");
    }
    let mode = settings.watermark_mode.as_str();
    let check_count =
        mode == crate::store::WATERMARK_MODE_COUNT || mode == crate::store::WATERMARK_MODE_BOTH;
    let check_conc = mode == crate::store::WATERMARK_MODE_CONCURRENCY
        || mode == crate::store::WATERMARK_MODE_BOTH;

    let count_deficit = if check_count && settings.min_online_teams > 0 {
        settings.min_online_teams.saturating_sub(stats.online_teams)
    } else {
        0
    };

    let mut conc_deficit = 0u32;
    if check_conc {
        let cooldown_ms = u64::from(settings.concurrency_cooldown_minutes) * 60_000;
        let in_cooldown = cooldown_ms > 0
            && recent_replenish_ms
                .iter()
                .copied()
                .max()
                .is_some_and(|last| now.saturating_sub(last) < cooldown_ms);
        if !in_cooldown {
            let triggered = if settings.concurrency_threshold_type
                == crate::store::CONCURRENCY_THRESHOLD_PERCENT
            {
                stats.total_slots > 0
                    && stats.used_slots.saturating_mul(100)
                        >= stats
                            .total_slots
                            .saturating_mul(u64::from(settings.concurrency_threshold))
            } else {
                stats.used_slots > u64::from(settings.concurrency_threshold)
            };
            if triggered {
                conc_deficit = settings.concurrency_add_count.clamp(1, 5);
            }
        }
    }

    if count_deficit == 0 && conc_deficit == 0 {
        (0, "")
    } else if conc_deficit > count_deficit {
        (conc_deficit, "concurrency_replenish")
    } else if count_deficit > 0 && conc_deficit > 0 {
        (count_deficit, "watermark_replenish")
    } else if conc_deficit > 0 {
        (conc_deficit, "concurrency_replenish")
    } else {
        (count_deficit, "watermark_replenish")
    }
}

/// 后台巡检（及手动「立即巡检 401」）：
/// 1. 同步 CPR 账号状态，标出 401 待重登账号
/// 2. 未配外部 Worker 时自动确保内置 2FA 引擎就绪；开启 `autoRelogin401` 且引擎就绪时自动原地重登 401 Team 账号
/// 3. 开启 `watermarkEnabled` 时，按所选模式（在线数量水位 / 并发阈值 / 双条件）从候补池自动加号
pub async fn run_reconcile_tick(
    host: &HostClient,
    runtime: &Arc<BuiltinRuntimeManager>,
    proxy_cursor: &AtomicUsize,
    state_lock: &tokio::sync::Mutex<()>,
    in_flight: &tokio::sync::Mutex<std::collections::BTreeSet<String>>,
) -> Result<Value, PluginFault> {
    let settings = load_settings(host).await?;
    let accounts = list_openai_accounts(host).await?;
    let now = now_ms();

    let (candidates_relogin, need_replenish_budget, mut pool_snapshot) = {
        let _guard = state_lock.lock().await;
        let mut pool = load_pool(host).await?;
        let mut dirty = sync_pool_with_cpr(&mut pool, &accounts);
        let before_len = pool.recent_replenish_ms.len();
        pool.recent_replenish_ms
            .retain(|&t| now.saturating_sub(t) < ONE_HOUR_MS);
        if pool.recent_replenish_ms.len() != before_len {
            dirty = true;
        }
        if dirty {
            save_pool(host, &pool).await?;
        }
        let cooldown_ms = u64::from(settings.relogin_cooldown_minutes) * 60_000;
        let busy = in_flight.lock().await;
        let relogin_ids: Vec<String> = if settings.auto_relogin_401 {
            pool.items
                .iter()
                .filter(|e| {
                    !busy.contains(&e.id)
                        && e.status == EntryStatus::ReloginNeeded
                        && !e.password.trim().is_empty()
                        && e.consecutive_failures < settings.max_consecutive_failures
                        && e.last_action_at_ms
                            .is_none_or(|t| now.saturating_sub(t) >= cooldown_ms)
                })
                .take(MAX_AUTO_ACTIONS_PER_TICK)
                .map(|e| e.id.clone())
                .collect()
        } else {
            vec![]
        };
        let replenish_allowed = settings.watermark_enabled
            && (settings.watermark_mode == crate::store::WATERMARK_MODE_CONCURRENCY
                || settings.watermark_mode == crate::store::WATERMARK_MODE_BOTH
                || settings.min_online_teams > 0);
        (relogin_ids, replenish_allowed, pool)
    };

    let mut relogged = 0usize;
    let mut replenished = 0usize;
    let mut failed = 0usize;

    let use_external = !settings.worker_url.trim().is_empty();
    if !use_external {
        let proxy_opt = parse_login_proxy_pool(&settings.worker_proxy_url)
            .into_iter()
            .next();
        runtime.ensure_background(proxy_opt, false);
    }
    let engine_ready = use_external || runtime.status().state == "ready";

    if engine_ready {
        let proxies = list_proxies(host).await.unwrap_or_default();
        let cooldown_ms = u64::from(settings.relogin_cooldown_minutes) * 60_000;
        let mut actions_done = 0usize;

        // 阶段 1：Team 401 自动原地重登（每次执行不持 state_lock，完成后立即落盘）
        for entry_id in candidates_relogin {
            if actions_done >= MAX_AUTO_ACTIONS_PER_TICK {
                break;
            }
            {
                let mut busy = in_flight.lock().await;
                if !busy.insert(entry_id.clone()) {
                    continue;
                }
            }
            let mut working = match pool_snapshot
                .items
                .iter()
                .find(|e| e.id == entry_id)
                .cloned()
            {
                Some(e) => e,
                None => {
                    in_flight.lock().await.remove(&entry_id);
                    continue;
                }
            };
            actions_done += 1;
            let res = execute_entry_via_worker(
                host,
                runtime,
                proxy_cursor,
                &mut working,
                &settings,
                &accounts,
                &proxies,
                "auto_relogin_401",
            )
            .await;
            {
                let _guard = state_lock.lock().await;
                if let Ok(mut latest) = load_pool(host).await {
                    if let Some(slot) = latest.items.iter_mut().find(|e| e.id == entry_id) {
                        *slot = working;
                    }
                    let _ = save_pool(host, &latest).await;
                    pool_snapshot = latest;
                }
            }
            in_flight.lock().await.remove(&entry_id);
            match res {
                Ok(_) => relogged += 1,
                Err(_) => failed += 1,
            }
        }

        // 阶段 2：可选自动补位加号（支持按在线数量 / 按并发阈值 / 双条件）
        if need_replenish_budget && actions_done < MAX_AUTO_ACTIONS_PER_TICK {
            let live_stats = compute_team_live_stats(&accounts, &settings.target_group_ids);
            let (mut deficit, replenish_reason) = compute_replenish_plan(
                &settings,
                &live_stats,
                &pool_snapshot.recent_replenish_ms,
                now,
            );
            while deficit > 0
                && actions_done < MAX_AUTO_ACTIONS_PER_TICK
                && (pool_snapshot.recent_replenish_ms.len() as u32)
                    < settings.max_replenish_per_hour
            {
                let next_entry = {
                    let busy = in_flight.lock().await;
                    pool_snapshot
                        .items
                        .iter()
                        .find(|e| {
                            !busy.contains(&e.id)
                                && e.status == EntryStatus::Standby
                                && e.cpr_account_id.is_none()
                                && !e.password.trim().is_empty()
                                && e.consecutive_failures < settings.max_consecutive_failures
                                && e.last_action_at_ms
                                    .is_none_or(|t| now.saturating_sub(t) >= cooldown_ms)
                        })
                        .cloned()
                };
                let Some(mut working) = next_entry else {
                    break;
                };
                let entry_id = working.id.clone();
                {
                    let mut busy = in_flight.lock().await;
                    if !busy.insert(entry_id.clone()) {
                        break;
                    }
                }
                actions_done += 1;
                let res = execute_entry_via_worker(
                    host,
                    runtime,
                    proxy_cursor,
                    &mut working,
                    &settings,
                    &accounts,
                    &proxies,
                    replenish_reason,
                )
                .await;
                let ok = res.is_ok();
                {
                    let _guard = state_lock.lock().await;
                    if let Ok(mut latest) = load_pool(host).await {
                        if let Some(slot) = latest.items.iter_mut().find(|e| e.id == entry_id) {
                            *slot = working;
                        }
                        if ok {
                            latest.recent_replenish_ms.push(now_ms());
                        }
                        let _ = save_pool(host, &latest).await;
                        pool_snapshot = latest;
                    }
                }
                in_flight.lock().await.remove(&entry_id);
                if ok {
                    replenished += 1;
                    deficit = deficit.saturating_sub(1);
                } else {
                    failed += 1;
                    break;
                }
            }
        }
    }

    let need_relogin_count = pool_snapshot
        .items
        .iter()
        .filter(|e| e.status == EntryStatus::ReloginNeeded)
        .count();
    Ok(json!({
        "ok": true,
        "relogged": relogged,
        "replenished": replenished,
        "failed": failed,
        "needReloginCount": need_relogin_count,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_acct(status: &str, reason: Option<&str>, msg: Option<&str>, enabled: bool) -> CprAccount {
        CprAccount {
            id: "acc_1".into(),
            name: "0-0-team5x-a".into(),
            email: Some("team@example.com".into()),
            plan_type: Some("self_serve_business_prolite".into()),
            status: status.into(),
            error_reason: reason.map(str::to_owned),
            error_message: msg.map(str::to_owned),
            enabled,
            weight: 100,
            concurrency_limit: Some(20),
            used_slots: 0,
            total_slots: Some(20),
            outbound_proxy_id: None,
            outbound_proxy_name: None,
            outbound_proxy_endpoint: None,
            group_ids: vec!["grp_1".into()],
            group_names: vec!["正常".into()],
        }
    }

    #[test]
    fn detects_401_expired_and_ignores_rate_limit_or_quota_pause() {
        assert!(is_account_401_expired(&mk_acct(
            "error",
            Some("credential_expired"),
            None,
            false
        )));
        assert!(is_account_401_expired(&mk_acct(
            "error",
            None,
            Some("HTTP 401 token_revoked"),
            false
        )));
        assert!(!is_account_401_expired(&mk_acct(
            "quota_paused",
            Some("credential_expired"),
            None,
            true
        )));
        assert!(!is_account_401_expired(&mk_acct(
            "rate_limited",
            None,
            Some("429 too many requests"),
            true
        )));
        assert!(!is_account_401_expired(&mk_acct(
            "normal", None, None, true
        )));
    }

    #[test]
    fn sync_links_by_email_and_flips_401_to_relogin_needed() {
        let mut pool = PoolSnapshot {
            items: vec![CredentialEntry {
                id: "c1".into(),
                email: "TEAM@example.com".into(),
                password: "pw".into(),
                status: EntryStatus::Standby,
                ..Default::default()
            }],
            recent_replenish_ms: vec![],
        };
        let acct = mk_acct("error", Some("credential_expired"), Some("401"), false);
        assert!(sync_pool_with_cpr(&mut pool, &[acct]));
        assert_eq!(pool.items[0].cpr_account_id.as_deref(), Some("acc_1"));
        assert_eq!(pool.items[0].status, EntryStatus::ReloginNeeded);

        let recovered = mk_acct("normal", None, None, true);
        assert!(sync_pool_with_cpr(&mut pool, &[recovered]));
        assert_eq!(pool.items[0].status, EntryStatus::Online);
    }

    #[test]
    fn resolve_login_proxy_candidates_uses_host_proxy_for_auth_rotates_pool_and_limits_failover() {
        let proxies = vec![
            CprProxy {
                id: "px_auth".into(),
                name: "代理-001".into(),
                endpoint: "http://1.2.3.4:8080".into(),
                enabled: true,
                has_authentication: true,
                country: Some("US".into()),
                account_count: 1,
            },
            CprProxy {
                id: "px_open".into(),
                name: "Open Socks".into(),
                endpoint: "socks5://5.6.7.8:1080".into(),
                enabled: true,
                has_authentication: false,
                country: Some("US".into()),
                account_count: 0,
            },
        ];
        let cursor = AtomicUsize::new(0);
        let entry = CredentialEntry::default();
        let mut settings = PoolSettings::default();
        // Authenticated CPR proxy automatically routes via CPR official host.http.proxy (zero password re-entry)
        let host_plan =
            resolve_login_proxy_candidates(&entry, &settings, Some("px_auth"), &proxies, &cursor);
        assert_eq!(host_plan.len(), 1);
        assert_eq!(
            host_plan[0].route,
            LoginRouteKind::CprHostProxy {
                proxy_id: "px_auth".into(),
                name: "代理-001".into(),
            }
        );
        assert!(host_plan[0].route_label.contains("宿主通道"));

        let open_plan =
            resolve_login_proxy_candidates(&entry, &settings, Some("px_open"), &proxies, &cursor);
        assert_eq!(open_plan.len(), 1);
        assert_eq!(
            open_plan[0].explicit_or_public_url(),
            Some("socks5h://5.6.7.8:1080")
        );

        // Multi-line pool overrides CPR host channel, rotates starting proxy, and normalizes socks5:// -> socks5h://
        settings.worker_proxy_url =
            "# residential pool\nsocks5://alice:secret@9.9.9.9:1080\nhttp://bob:pw@8.8.8.8:8080\n"
                .into();
        let plan1 =
            resolve_login_proxy_candidates(&entry, &settings, Some("px_auth"), &proxies, &cursor);
        let plan2 =
            resolve_login_proxy_candidates(&entry, &settings, Some("px_auth"), &proxies, &cursor);
        assert_eq!(plan1.len(), 2);
        assert_eq!(
            plan1[0].explicit_or_public_url(),
            Some("socks5h://alice:secret@9.9.9.9:1080")
        );
        assert_eq!(
            plan2[0].explicit_or_public_url(),
            Some("http://bob:pw@8.8.8.8:8080")
        );
        assert!(
            !plan1[0].route_label.contains("alice") && !plan1[0].route_label.contains("secret")
        );

        // Failover applies ONLY to transport errors, never to Cloudflare/Turnstile/security_check or wrong password
        assert!(is_proxy_transport_failure(
            "PROXY_CONNECTION_RETRY: TLS WRONG_VERSION_NUMBER",
            false
        ));
        assert!(is_proxy_transport_failure(
            "网络或代理连接失败（阶段：oauth_authorize，原因：transport_error）",
            false
        ));
        assert!(!is_proxy_transport_failure(
            "触发 OpenAI / Cloudflare 风控校验（原因：security_check）",
            true
        ));
        assert!(!is_proxy_transport_failure(
            "PROXY_RISK_CONTROL: GET https://auth.openai.com/oauth/authorize returned HTTP 403",
            false
        ));
        assert!(!is_proxy_transport_failure(
            "密码被 OpenAI 拒绝（password_rejected）",
            false
        ));

        let masked = mask_proxy_for_display("socks5h://alice:secret@9.9.9.9:1080");
        assert_eq!(masked, "socks5h://9.9.9.9:1080");
    }

    #[test]
    fn renders_sentinel_compatible_names_and_resolves_plan_concurrency() {
        let settings = PoolSettings::default();
        assert_eq!(
            render_onboard_name(
                &settings.name_template,
                "0",
                Some("self_serve_business_prolite"),
                "team@icloud.com"
            )
            .as_deref(),
            Some("0-0-team5x-team@icloud.com")
        );
        assert_eq!(
            render_onboard_name(&settings.name_template, "0", Some("team"), "t1@icloud.com")
                .as_deref(),
            Some("0-0-team-t1@icloud.com")
        );
        assert_eq!(
            render_onboard_name(&settings.name_template, "0", Some("pro"), "p@icloud.com")
                .as_deref(),
            Some("0-2-pro-p@icloud.com")
        );
        assert_eq!(
            render_onboard_name(&settings.name_template, "0", Some("plus"), "u@icloud.com")
                .as_deref(),
            Some("0-4-plus-u@icloud.com")
        );
        assert_eq!(
            resolve_onboard_concurrency(&settings, Some("self_serve_business_prolite")),
            Some(20)
        );
        assert_eq!(
            resolve_onboard_concurrency(&settings, Some("team")),
            Some(5)
        );
        assert_eq!(resolve_onboard_concurrency(&settings, Some("pro")), Some(4));
        assert_eq!(
            resolve_onboard_concurrency(&settings, Some("plus")),
            Some(1)
        );
        assert_eq!(resolve_onboard_concurrency(&settings, Some("free")), None);

        // Extract chatgpt_plan_type from JWT id_token fallback
        let payload = crate::host_proxy_bridge::b64_encode(
            br#"{"https://api.openai.com/auth":{"chatgpt_plan_type":"self_serve_business_prolite"}}"#,
        )
        .replace('+', "-")
        .replace('/', "_")
        .trim_end_matches('=')
        .to_owned();
        let doc = json!({
            "accounts": [{ "credentials": { "id_token": format!("hdr.{payload}.sig") } }]
        });
        assert_eq!(
            extract_plan_type_from_tokens(&doc).as_deref(),
            Some("self_serve_business_prolite")
        );
    }

    #[test]
    fn computes_team_live_stats_and_count_or_concurrency_replenish_modes() {
        let mut a1 = mk_acct("normal", None, None, true);
        a1.used_slots = 12;
        a1.total_slots = Some(20);
        let mut a2 = mk_acct("normal", None, None, true);
        a2.id = "acc_2".into();
        a2.used_slots = 6;
        a2.total_slots = Some(20);
        // Quota paused / disabled / wrong group accounts must not count as healthy capacity
        let mut paused = mk_acct("quota_paused", None, None, true);
        paused.id = "acc_3".into();
        paused.used_slots = 10;
        let mut other_grp = mk_acct("normal", None, None, true);
        other_grp.id = "acc_4".into();
        other_grp.group_ids = vec!["grp_other".into()];
        other_grp.used_slots = 15;

        let stats = compute_team_live_stats(&[a1, a2, paused, other_grp], &["grp_1".into()]);
        assert_eq!(stats.online_teams, 2);
        assert_eq!(stats.used_slots, 18);
        assert_eq!(stats.total_slots, 40);
        assert_eq!(stats.usage_percent, 45);

        // Mode 1: count watermark
        let mut s = PoolSettings {
            watermark_enabled: true,
            watermark_mode: crate::store::WATERMARK_MODE_COUNT.into(),
            min_online_teams: 4,
            ..Default::default()
        };
        assert_eq!(
            compute_replenish_plan(&s, &stats, &[], 1_000_000),
            (2, "watermark_replenish")
        );

        // Mode 2a: concurrency slots (> threshold)
        s.watermark_mode = crate::store::WATERMARK_MODE_CONCURRENCY.into();
        s.concurrency_threshold_type = crate::store::CONCURRENCY_THRESHOLD_SLOTS.into();
        s.concurrency_threshold = 18;
        s.concurrency_add_count = 2;
        assert_eq!(compute_replenish_plan(&s, &stats, &[], 1_000_000), (0, ""));
        s.concurrency_threshold = 17;
        assert_eq!(
            compute_replenish_plan(&s, &stats, &[], 1_000_000),
            (2, "concurrency_replenish")
        );
        // Cooldown blocks repeated concurrency burst triggers
        assert_eq!(
            compute_replenish_plan(&s, &stats, &[900_000], 1_000_000),
            (0, "")
        );
        // Once cooldown elapsed (5 min = 300_000ms), triggers again
        assert_eq!(
            compute_replenish_plan(&s, &stats, &[600_000], 1_000_000),
            (2, "concurrency_replenish")
        );

        // Mode 2b: concurrency percent (>= threshold%)
        s.concurrency_threshold_type = crate::store::CONCURRENCY_THRESHOLD_PERCENT.into();
        s.concurrency_threshold = 50;
        assert_eq!(compute_replenish_plan(&s, &stats, &[], 1_000_000), (0, ""));
        s.concurrency_threshold = 45;
        assert_eq!(
            compute_replenish_plan(&s, &stats, &[], 1_000_000),
            (2, "concurrency_replenish")
        );

        // Mode 3: both (whichever triggers)
        s.watermark_mode = crate::store::WATERMARK_MODE_BOTH.into();
        s.min_online_teams = 3;
        s.concurrency_threshold = 80;
        assert_eq!(
            compute_replenish_plan(&s, &stats, &[], 1_000_000),
            (1, "watermark_replenish")
        );
    }
}
