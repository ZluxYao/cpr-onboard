//! 核心上号引擎、Team 401 自动原地重登检测与可选水位补位逻辑

use crate::{
    host::{
        CprAccount, CprProxy, CreateAccountSettings, call_worker_login, complete_oauth, fault,
        import_oauth_tokens, list_openai_accounts, list_proxies, now_ms, now_secs,
        set_account_enabled, start_oauth,
    },
    runtime::BuiltinRuntimeManager,
    store::{
        CredentialEntry, EntryStatus, PoolSettings, PoolSnapshot, append_log, load_pool,
        load_settings, save_pool,
    },
    totp::generate_totp,
};
use gateway_plugin_sdk::{PluginFault, client::HostClient};
use serde_json::{Value, json};
use std::{collections::BTreeMap, sync::Arc};

const ONE_HOUR_MS: u64 = 60 * 60 * 1000;
const MAX_AUTO_ACTIONS_PER_TICK: usize = 2;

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
pub enum ResolvedLoginProxy {
    ExplicitUrl(String),
    CprPublicEndpoint { name: String, url: String },
    CprProxyNeedsAuth { name: String },
    Direct,
}

/// 将 `socks5://` 归一为 `socks5h://`（与 CPR 自身策略一致，避免服务器本地 DNS 污染）
pub fn normalize_login_proxy_url(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("socks5://") {
        format!("socks5h://{rest}")
    } else if let Some(rest) = trimmed.strip_prefix("SOCKS5://") {
        format!("socks5h://{rest}")
    } else {
        trimmed.to_owned()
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

/// 决定传给 2FA 引擎的登录代理：单号指定 > 设置默认登录代理 > 无鉴权 CPR 代理 endpoint；
/// 若所选 CPR 代理带账密鉴权且未填登录代理 URL，则显式返回 `CprProxyNeedsAuth`，绝不静默回退到服务器直连。
pub fn resolve_worker_proxy(
    entry: &CredentialEntry,
    settings: &PoolSettings,
    chosen_proxy_id: Option<&str>,
    proxies: &[CprProxy],
) -> ResolvedLoginProxy {
    if let Some(u) = entry
        .worker_proxy_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return ResolvedLoginProxy::ExplicitUrl(normalize_login_proxy_url(u));
    }
    if !settings.worker_proxy_url.trim().is_empty() {
        return ResolvedLoginProxy::ExplicitUrl(normalize_login_proxy_url(
            &settings.worker_proxy_url,
        ));
    }
    if let Some(pid) = chosen_proxy_id
        && let Some(p) = proxies.iter().find(|p| p.id == pid && p.enabled)
    {
        if p.has_authentication {
            return ResolvedLoginProxy::CprProxyNeedsAuth {
                name: p.name.clone(),
            };
        }
        if !p.endpoint.trim().is_empty() {
            return ResolvedLoginProxy::CprPublicEndpoint {
                name: p.name.clone(),
                url: normalize_login_proxy_url(&p.endpoint),
            };
        }
    }
    ResolvedLoginProxy::Direct
}

/// 执行单条凭据的一键上号或 401 原地重登（默认使用内置托管 2FA 引擎；若配置了外部 Worker 地址则优先走外部 Worker）
pub async fn execute_entry_via_worker(
    host: &HostClient,
    runtime: &Arc<BuiltinRuntimeManager>,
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

    let resolved_proxy = resolve_worker_proxy(entry, settings, chosen_proxy_id.as_deref(), proxies);
    let (worker_proxy, route_label) = match resolved_proxy {
        ResolvedLoginProxy::ExplicitUrl(url) => {
            let label = format!("代理 {}", mask_proxy_for_display(&url));
            (Some(url), label)
        }
        ResolvedLoginProxy::CprPublicEndpoint { name, url } => {
            let label = format!("CPR 代理 {name} ({})", mask_proxy_for_display(&url));
            (Some(url), label)
        }
        ResolvedLoginProxy::CprProxyNeedsAuth { name } => {
            let msg = format!(
                "已选 CPR 代理「{name}」带有账密鉴权，CPR 接口不会向插件暴露代理密码，无法在登录阶段自动复用。请点「设置 → 默认登录 / 下载代理 URL」（或本行「编辑 → 单号登录代理 URL」）填入完整代理地址（如 http://user:pass@ip:port 或 socks5h://...），保存后再点一键上号。"
            );
            entry.last_error = Some(msg.clone());
            entry.updated_at_ms = now_ms();
            append_log(
                host,
                now_ms(),
                trigger_kind,
                &entry.email,
                entry.cpr_account_id.clone(),
                false,
                &msg,
            )
            .await;
            return Err(fault(msg));
        }
        ResolvedLoginProxy::Direct => (None, "服务器直连".to_owned()),
    };
    let use_external = !settings.worker_url.trim().is_empty();

    let (started_flow_id, outcome) = if use_external {
        let started = start_oauth(host, &acct_name, chosen_proxy_id.as_deref(), reauth_id).await?;
        let totp_code = if entry.totp_secret.is_empty() {
            None
        } else {
            generate_totp(&entry.totp_secret, now_secs()).map(|(c, _)| c)
        };
        entry.last_action_at_ms = Some(ts);
        entry.updated_at_ms = ts;
        let out = call_worker_login(
            host,
            &settings.worker_url,
            &settings.worker_token,
            json!({
                "authorizeUrl": started.authorization_url,
                "email": entry.email,
                "accountName": acct_name,
                "password": entry.password,
                "totpSecret": entry.totp_secret,
                "totpCode": totp_code,
                "proxyUrl": worker_proxy,
                "mode": if is_relogin { "relogin" } else { "onboard" },
            }),
        )
        .await;
        (Some(started.flow_id), out)
    } else {
        // 默认内置托管无浏览器 2FA 引擎：未就绪时不计入账号失败次数
        if runtime.status().state != "ready" {
            runtime.ensure_background(worker_proxy.clone(), false);
            let st = runtime.status();
            return Err(fault(format!(
                "内置 2FA 引擎准备中（{}），请稍候顶部变为「引擎就绪」后再点一键上号",
                st.message
            )));
        }
        entry.last_action_at_ms = Some(ts);
        entry.updated_at_ms = ts;
        let out = runtime
            .run_login(
                &entry.email,
                &acct_name,
                &entry.password,
                &entry.totp_secret,
                worker_proxy.as_deref(),
            )
            .await;
        (None, out)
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
            if is_relogin && !final_id.is_empty() {
                let _ = set_account_enabled(host, &final_id, true).await;
                entry.relogin_count = entry.relogin_count.saturating_add(1);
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
                    "401 原地重登成功（第 {} 次，保留原分组与代理，登录出口：{route_label}）",
                    entry.relogin_count
                )
            } else {
                format!("一键上号成功并已加入目标分组（登录出口：{route_label}）")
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
            let full_msg = format!("{} [登录出口：{route_label}]", res.message);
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

/// 后台巡检（及手动「立即巡检 401」）：
/// 1. 同步 CPR 账号状态，标出 401 待重登账号
/// 2. 未配外部 Worker 时自动确保内置 2FA 引擎就绪；开启 `autoRelogin401` 且引擎就绪时自动原地重登 401 Team 账号
/// 3. 开启 `watermarkEnabled` 时，目标分组在线 Team 数低于水位则从候补池自动补位
pub async fn run_reconcile_tick(
    host: &HostClient,
    runtime: &Arc<BuiltinRuntimeManager>,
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
        let replenish_allowed = settings.watermark_enabled && settings.min_online_teams > 0;
        (relogin_ids, replenish_allowed, pool)
    };

    let mut relogged = 0usize;
    let mut replenished = 0usize;
    let mut failed = 0usize;

    let use_external = !settings.worker_url.trim().is_empty();
    if !use_external {
        let proxy_opt = (!settings.worker_proxy_url.trim().is_empty())
            .then(|| settings.worker_proxy_url.trim().to_owned());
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

        // 阶段 2：可选水位自动补位（默认关闭）
        if need_replenish_budget && actions_done < MAX_AUTO_ACTIONS_PER_TICK {
            let online_teams = accounts
                .iter()
                .filter(|a| {
                    a.enabled
                        && a.status != "error"
                        && !is_account_401_expired(a)
                        && is_team_plan(a.plan_type.as_deref())
                        && (settings.target_group_ids.is_empty()
                            || a.group_ids
                                .iter()
                                .any(|g| settings.target_group_ids.contains(g)))
                })
                .count() as u32;
            let mut deficit = settings.min_online_teams.saturating_sub(online_teams);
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
                    &mut working,
                    &settings,
                    &accounts,
                    &proxies,
                    "watermark_replenish",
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
    fn resolve_worker_proxy_never_silently_drops_auth_proxy_and_masks_secrets() {
        let proxies = vec![
            CprProxy {
                id: "px_auth".into(),
                name: "Imported proxy 5fb68cdd".into(),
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
        let entry = CredentialEntry::default();
        let mut settings = PoolSettings::default();
        assert_eq!(
            resolve_worker_proxy(&entry, &settings, Some("px_auth"), &proxies),
            ResolvedLoginProxy::CprProxyNeedsAuth {
                name: "Imported proxy 5fb68cdd".into()
            }
        );
        assert_eq!(
            resolve_worker_proxy(&entry, &settings, Some("px_open"), &proxies),
            ResolvedLoginProxy::CprPublicEndpoint {
                name: "Open Socks".into(),
                url: "socks5h://5.6.7.8:1080".into(),
            }
        );
        settings.worker_proxy_url = "socks5://alice:secret@9.9.9.9:1080".into();
        let resolved = resolve_worker_proxy(&entry, &settings, Some("px_auth"), &proxies);
        assert_eq!(
            resolved,
            ResolvedLoginProxy::ExplicitUrl("socks5h://alice:secret@9.9.9.9:1080".into())
        );
        let masked = mask_proxy_for_display("socks5h://alice:secret@9.9.9.9:1080");
        assert_eq!(masked, "socks5h://9.9.9.9:1080");
        assert!(!masked.contains("alice") && !masked.contains("secret"));
    }
}
