//! CPR Team 上号插件主入口：注册 management v2 与 maintenance 后台 401 自动重登巡检

mod engine;
mod host;
mod host_proxy_bridge;
mod runtime;
mod store;
mod totp;

use crate::{
    engine::{
        apply_post_onboard_profile, execute_entry_via_worker, is_account_401_expired,
        pick_outbound_proxy, run_reconcile_tick, sync_pool_with_cpr,
    },
    host::{
        CreateAccountSettings, complete_oauth, fault, list_groups, list_openai_accounts,
        list_proxies, now_ms, now_secs, set_account_enabled, start_oauth, test_worker_health,
    },
    runtime::{BuiltinRuntimeManager, preflight_cpr_host_proxies},
    store::{
        EntryStatus, PoolSettings, append_log, load_logs, load_pool, load_settings,
        parse_import_lines, parse_login_proxy_pool, save_logs, save_pool, save_settings,
        upsert_import_entries,
    },
    totp::{generate_totp, normalize_totp_secret},
};
use gateway_plugin_sdk::{
    CallBudgets, Manifest, PluginFault, Stage,
    call::management::{
        ManagementPage, ManagementRegistration, ManagementRequest, ManagementResource,
        ManagementResponse, ManagementRoute,
    },
    client::{
        Empty, HostClient, PluginBuilder, PluginSession, SessionConfig, TypedCall, TypedReply,
        methods,
    },
};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, atomic::AtomicUsize},
};
use tokio::sync::Mutex;

struct Runtime {
    /// 短临界区状态读写锁（绝不跨越 15–90s 网络登录持有，确保页面刷新与 2FA 读取零卡顿）
    state_lock: Mutex<()>,
    /// 正在登录/重登中的凭据 ID 集合，防止同一账号并发重复登录
    in_flight: Mutex<BTreeSet<String>>,
    /// 防止重叠的后台巡检同时执行
    reconcile_lock: Mutex<()>,
    /// 登录代理池轮询游标
    proxy_cursor: AtomicUsize,
    builtin: Arc<BuiltinRuntimeManager>,
}

fn management_registration() -> ManagementRegistration {
    let routes = [
        ("GET", "api/bootstrap"),
        ("POST", "api/settings"),
        ("POST", "api/worker/test"),
        ("POST", "api/proxies/preflight"),
        ("POST", "api/runtime/prepare"),
        ("POST", "api/pool/import"),
        ("POST", "api/pool/update"),
        ("POST", "api/pool/delete"),
        ("POST", "api/pool/secret"),
        ("POST", "api/pool/onboard"),
        ("POST", "api/pool/manual/start"),
        ("POST", "api/pool/manual/complete"),
        ("POST", "api/pool/apply-profile"),
        ("POST", "api/pool/tick"),
        ("POST", "api/logs/clear"),
    ]
    .into_iter()
    .map(|(method, path)| ManagementRoute {
        method: method.into(),
        path: path.into(),
        request_content_types: if method == "GET" {
            vec![]
        } else {
            vec!["application/json".into()]
        },
        response_content_types: vec!["application/json".into()],
    })
    .collect();

    ManagementRegistration {
        routes,
        resources: ["web/index.html", "web/app.js", "web/app.css"]
            .into_iter()
            .map(|p| ManagementResource {
                path: p.into(),
                public: false,
            })
            .collect(),
        pages: vec![ManagementPage {
            id: "cpr-onboard".into(),
            title: "Team 上号".into(),
            description: Some(concat!("v", env!("CARGO_PKG_VERSION")).into()),
            entry: "web/index.html".into(),
            icon: None,
        }],
        callbacks: vec![],
    }
}

fn json_reply(status: u16, value: Value) -> TypedReply<ManagementResponse> {
    let bytes = serde_json::to_vec(&value).unwrap_or_else(|_| b"{}".to_vec());
    TypedReply::new(ManagementResponse {
        status,
        content_type: "application/json".into(),
        headers: vec![],
    })
    .with_payload(bytes)
}

fn parse_body(payload: &[u8]) -> Result<Value, PluginFault> {
    if payload.is_empty() {
        return Ok(json!({}));
    }
    serde_json::from_slice(payload).map_err(|_| fault("请求体不是有效 JSON"))
}

async fn handle_management(
    rt: Arc<Runtime>,
    call: TypedCall<ManagementRequest>,
) -> Result<TypedReply<ManagementResponse>, PluginFault> {
    let res = dispatch_route(rt, &call.host, &call.request, &call.payload).await;
    match res {
        Ok(val) => Ok(json_reply(200, val)),
        Err(err) => Ok(json_reply(400, json!({ "error": err.message }))),
    }
}

async fn dispatch_route(
    rt: Arc<Runtime>,
    host: &HostClient,
    req: &ManagementRequest,
    payload: &[u8],
) -> Result<Value, PluginFault> {
    let route = (req.method.as_str(), req.path.as_str());

    if route == ("GET", "api/bootstrap") {
        let settings = load_settings(host).await?;
        let logs = load_logs(host).await?;
        let accounts_res = list_openai_accounts(host).await;
        let groups = list_groups(host).await.unwrap_or_default();
        let proxies = list_proxies(host).await.unwrap_or_default();
        let sync_warning = accounts_res.as_ref().err().map(|e| e.message.clone());
        let accounts = accounts_res.unwrap_or_default();

        let pool = {
            let _guard = rt.state_lock.lock().await;
            let mut pool = load_pool(host).await?;
            // 仅在 CPR 账号列表拉取成功时才执行同步，避免瞬时查询失败误把所有在线号清空回候补状态
            if sync_warning.is_none() && sync_pool_with_cpr(&mut pool, &accounts) {
                let _ = save_pool(host, &pool).await;
            }
            pool
        };
        let running_ids: Vec<String> = rt.in_flight.lock().await.iter().cloned().collect();
        let by_id: BTreeMap<&str, _> = accounts.iter().map(|a| (a.id.as_str(), a)).collect();
        let secs = now_secs();

        let mut online = 0usize;
        let mut standby = 0usize;
        let mut relogin = 0usize;
        let mut needs_human = 0usize;
        let items: Vec<Value> = pool
            .items
            .iter()
            .map(|e| {
                match e.status {
                    EntryStatus::Online => online += 1,
                    EntryStatus::Standby => standby += 1,
                    EntryStatus::ReloginNeeded => relogin += 1,
                    EntryStatus::NeedsHuman => needs_human += 1,
                    EntryStatus::Disabled => {}
                }
                let mut v = e.to_view(secs);
                if let Some(acct) = e.cpr_account_id.as_deref().and_then(|id| by_id.get(id)) {
                    v["cprAccount"] = serde_json::to_value(acct).unwrap_or(Value::Null);
                    v["is401"] = Value::Bool(is_account_401_expired(acct));
                }
                v
            })
            .collect();

        let cpr_401_unmanaged = accounts
            .iter()
            .filter(|a| {
                is_account_401_expired(a)
                    && !pool.items.iter().any(|e| {
                        e.cpr_account_id.as_deref() == Some(a.id.as_str())
                            || a.email
                                .as_deref()
                                .is_some_and(|em| em.eq_ignore_ascii_case(&e.email))
                    })
            })
            .count();

        if settings.worker_url.trim().is_empty() {
            let proxy_opt = parse_login_proxy_pool(&settings.worker_proxy_url)
                .into_iter()
                .next();
            rt.builtin.ensure_background(proxy_opt, false);
        }

        let team_live_stats =
            engine::compute_team_live_stats(&accounts, &settings.target_group_ids);
        let one_hour_ago = now_ms().saturating_sub(3_600_000);
        let recent_replenish_count = pool
            .recent_replenish_ms
            .iter()
            .filter(|&&ts| ts >= one_hour_ago)
            .count();

        return Ok(json!({
            "version": env!("CARGO_PKG_VERSION"),
            "engineMode": if settings.worker_url.trim().is_empty() { "builtin" } else { "external" },
            "builtinRuntime": rt.builtin.status(),
            "runningIds": running_ids,
            "syncWarning": sync_warning,
            "settings": settings,
            "teamLiveStats": team_live_stats,
            "recentReplenishCount": recent_replenish_count,
            "summary": {
                "total": pool.items.len(),
                "online": online,
                "standby": standby,
                "reloginNeeded": relogin,
                "needsHuman": needs_human,
                "cpr401Unmanaged": cpr_401_unmanaged,
            },
            "items": items,
            "groups": groups,
            "proxies": proxies,
            "logs": logs.events,
        }));
    }

    if route == ("POST", "api/settings") {
        let body = parse_body(payload)?;
        let next: PoolSettings =
            serde_json::from_value(body).map_err(|e| fault(format!("设置格式无效：{e}")))?;
        let saved = save_settings(host, &next).await?;
        if saved.worker_url.trim().is_empty() {
            let proxy_opt = parse_login_proxy_pool(&saved.worker_proxy_url)
                .into_iter()
                .next();
            rt.builtin.ensure_background(proxy_opt, false);
        }
        return Ok(json!({
            "ok": true,
            "settings": saved,
            "builtinRuntime": rt.builtin.status(),
        }));
    }

    if route == ("POST", "api/proxies/preflight") {
        let body = parse_body(payload)?;
        let cur = load_settings(host).await?;
        let raw_proxies = body["workerProxyUrl"]
            .as_str()
            .unwrap_or(&cur.worker_proxy_url);
        let flow_mode = body["loginFlowMode"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&cur.login_flow_mode);
        let force_ipv4 = body["forceIpv4"].as_bool().unwrap_or(cur.force_ipv4);
        let pool = parse_login_proxy_pool(raw_proxies);
        let items = if !pool.is_empty() {
            rt.builtin
                .preflight_proxies(&pool, flow_mode, force_ipv4)
                .await?
        } else {
            // 未手填代理池时，自动通过 CPR 官方 `host.http.proxy` 预检已选 CPR 代理（免填密码）
            let req_proxy_ids: Vec<String> = body["defaultProxyIds"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_else(|| cur.default_proxy_ids.clone());
            let all_proxies = list_proxies(host).await.unwrap_or_default();
            let selected_cpr: Vec<_> = if !req_proxy_ids.is_empty() {
                all_proxies
                    .into_iter()
                    .filter(|p| p.enabled && req_proxy_ids.contains(&p.id))
                    .collect()
            } else {
                all_proxies
                    .into_iter()
                    .filter(|p| p.enabled)
                    .take(5)
                    .collect()
            };
            if !selected_cpr.is_empty() {
                preflight_cpr_host_proxies(host, &selected_cpr, flow_mode).await
            } else {
                rt.builtin
                    .preflight_proxies(&[], flow_mode, force_ipv4)
                    .await?
            }
        };
        return Ok(json!({
            "ok": true,
            "loginFlowMode": flow_mode,
            "forceIpv4": force_ipv4,
            "items": items,
        }));
    }

    if route == ("POST", "api/runtime/prepare") {
        let cur = load_settings(host).await?;
        let proxy_opt = parse_login_proxy_pool(&cur.worker_proxy_url)
            .into_iter()
            .next();
        rt.builtin.ensure_background(proxy_opt, true);
        return Ok(json!({
            "ok": true,
            "builtinRuntime": rt.builtin.status(),
        }));
    }

    if route == ("POST", "api/worker/test") {
        let body = parse_body(payload)?;
        let cur = load_settings(host).await?;
        let url = body["workerUrl"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&cur.worker_url);
        if url.trim().is_empty() {
            let proxy_opt = body["workerProxyUrl"]
                .as_str()
                .and_then(|s| parse_login_proxy_pool(s).into_iter().next())
                .or_else(|| {
                    parse_login_proxy_pool(&cur.worker_proxy_url)
                        .into_iter()
                        .next()
                });
            let mut st = rt.builtin.status();
            if st.state == "ready" {
                match rt.builtin.verify_ready_dir().await {
                    Ok(info) => {
                        st.message = format!("内置 2FA 引擎自检通过（{info}）");
                        return Ok(json!({
                            "ok": true,
                            "mode": "builtin",
                            "builtinRuntime": st,
                        }));
                    }
                    Err(err) => {
                        return Err(fault(err));
                    }
                }
            }
            rt.builtin.ensure_background(proxy_opt, true);
            st = rt.builtin.status();
            return Ok(json!({
                "ok": st.state == "ready",
                "mode": "builtin",
                "builtinRuntime": st,
            }));
        }
        let token = body["workerToken"]
            .as_str()
            .map(str::trim)
            .unwrap_or(&cur.worker_token);
        return test_worker_health(host, url, token).await;
    }

    if route == ("POST", "api/pool/import") {
        let body = parse_body(payload)?;
        let text = body["text"]
            .as_str()
            .ok_or_else(|| fault("请粘贴至少一行账号凭据"))?;
        let default_proxy = body["outboundProxyId"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let (lines, parse_errors) = parse_import_lines(text);
        if lines.is_empty() {
            return Err(fault(parse_errors.first().cloned().unwrap_or_else(|| {
                "未识别到有效账号行（格式：邮箱----密码----2FA）".into()
            })));
        }
        let accounts = list_openai_accounts(host).await.ok();
        let (added, updated) = {
            let _guard = rt.state_lock.lock().await;
            let mut pool = load_pool(host).await?;
            let (added, updated) = upsert_import_entries(&mut pool, lines, default_proxy, now_ms());
            if let Some(ref accts) = accounts {
                sync_pool_with_cpr(&mut pool, accts);
            }
            save_pool(host, &pool).await?;
            (added, updated)
        };
        append_log(
            host,
            now_ms(),
            "import",
            &format!("批量导入 {added} 新增 / {updated} 更新"),
            None,
            true,
            format!("成功导入 {added} 条新凭据、更新 {updated} 条"),
        )
        .await;
        return Ok(json!({
            "ok": true,
            "added": added,
            "updated": updated,
            "errors": parse_errors,
        }));
    }

    if route == ("POST", "api/pool/update") {
        let body = parse_body(payload)?;
        let id = body["id"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| fault("缺少凭据 ID"))?;
        let _guard = rt.state_lock.lock().await;
        let mut pool = load_pool(host).await?;
        let entry = pool
            .items
            .iter_mut()
            .find(|e| e.id == id)
            .ok_or_else(|| fault("凭据不存在"))?;
        if let Some(email) = body["email"]
            .as_str()
            .map(str::trim)
            .filter(|s| s.contains('@'))
        {
            entry.email = email.to_owned();
        }
        if let Some(pw) = body["password"].as_str()
            && !pw.trim().is_empty()
        {
            entry.password = pw.trim().to_owned();
        }
        if let Some(totp) = body["totpSecret"].as_str() {
            let trimmed = totp.trim();
            if !trimmed.is_empty() {
                entry.totp_secret = normalize_totp_secret(trimmed);
            }
        }
        if let Some(notes) = body["notes"].as_str() {
            entry.notes = notes.trim().to_owned();
        }
        if let Some(v) = body.get("outboundProxyId") {
            entry.outbound_proxy_id = v
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
        }
        if let Some(v) = body.get("workerProxyUrl") {
            entry.worker_proxy_url = v
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
        }
        if let Some(st) = body["status"].as_str() {
            match st {
                "standby" => {
                    entry.status = EntryStatus::Standby;
                    entry.consecutive_failures = 0;
                    entry.last_error = None;
                }
                "online" => {
                    entry.status = EntryStatus::Online;
                    entry.consecutive_failures = 0;
                    entry.last_error = None;
                }
                "disabled" => entry.status = EntryStatus::Disabled,
                "relogin_needed" => {
                    entry.status = EntryStatus::ReloginNeeded;
                    entry.consecutive_failures = 0;
                }
                "needs_human" => entry.status = EntryStatus::NeedsHuman,
                _ => {}
            }
        }
        entry.updated_at_ms = now_ms();
        let view = entry.to_view(now_secs());
        save_pool(host, &pool).await?;
        return Ok(json!({ "ok": true, "item": view }));
    }

    if route == ("POST", "api/pool/delete") {
        let body = parse_body(payload)?;
        let ids: Vec<String> = if let Some(arr) = body["ids"].as_array() {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        } else if let Some(id) = body["id"].as_str() {
            vec![id.to_owned()]
        } else {
            return Err(fault("缺少要删除的凭据 ID"));
        };
        let _guard = rt.state_lock.lock().await;
        let mut pool = load_pool(host).await?;
        let before = pool.items.len();
        pool.items.retain(|e| !ids.contains(&e.id));
        let deleted = before.saturating_sub(pool.items.len());
        save_pool(host, &pool).await?;
        return Ok(json!({ "ok": true, "deleted": deleted }));
    }

    if route == ("POST", "api/pool/secret") {
        let body = parse_body(payload)?;
        let id = body["id"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| fault("缺少凭据 ID"))?;
        let pool = load_pool(host).await?;
        let entry = pool
            .items
            .iter()
            .find(|e| e.id == id)
            .ok_or_else(|| fault("凭据不存在"))?;
        let (totp_code, totp_remaining) = if entry.totp_secret.is_empty() {
            (None, None)
        } else {
            match generate_totp(&entry.totp_secret, now_secs()) {
                Some((c, r)) => (Some(c), Some(r)),
                None => (None, None),
            }
        };
        return Ok(json!({
            "id": entry.id,
            "email": entry.email,
            "password": entry.password,
            "totpSecret": entry.totp_secret,
            "totpCode": totp_code,
            "totpRemaining": totp_remaining,
        }));
    }

    if route == ("POST", "api/pool/onboard") {
        let body = parse_body(payload)?;
        let ids: Vec<String> = if let Some(arr) = body["ids"].as_array() {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        } else if let Some(id) = body["id"].as_str() {
            vec![id.to_owned()]
        } else {
            return Err(fault("请选择要上号/重登的凭据"));
        };
        let settings = load_settings(host).await?;
        let accounts = list_openai_accounts(host).await?;
        let proxies = list_proxies(host).await.unwrap_or_default();
        {
            let _guard = rt.state_lock.lock().await;
            let mut pool = load_pool(host).await?;
            if sync_pool_with_cpr(&mut pool, &accounts) {
                save_pool(host, &pool).await?;
            }
        }

        let mut results = Vec::new();
        let mut succeeded = 0usize;
        let mut failed = 0usize;
        for id in ids {
            {
                let mut busy = rt.in_flight.lock().await;
                if !busy.insert(id.clone()) {
                    failed += 1;
                    results.push(json!({
                        "id": id,
                        "email": "",
                        "ok": false,
                        "error": "该账号正在登录中，请勿重复点击",
                    }));
                    continue;
                }
            }
            let entry_opt = {
                let _guard = rt.state_lock.lock().await;
                let pool = load_pool(host).await?;
                pool.items.into_iter().find(|e| e.id == id)
            };
            let Some(mut working) = entry_opt else {
                rt.in_flight.lock().await.remove(&id);
                continue;
            };
            working.consecutive_failures = 0;
            let email = working.email.clone();
            let exec_res = execute_entry_via_worker(
                host,
                &rt.builtin,
                &rt.proxy_cursor,
                &mut working,
                &settings,
                &accounts,
                &proxies,
                "manual_worker",
            )
            .await;
            {
                let _guard = rt.state_lock.lock().await;
                let mut latest = load_pool(host).await?;
                if let Some(slot) = latest.items.iter_mut().find(|e| e.id == id) {
                    *slot = working;
                }
                save_pool(host, &latest).await?;
            }
            rt.in_flight.lock().await.remove(&id);
            match exec_res {
                Ok(r) => {
                    succeeded += 1;
                    results.push(json!({ "id": id, "email": email, "ok": true, "detail": r }));
                }
                Err(e) => {
                    failed += 1;
                    results
                        .push(json!({ "id": id, "email": email, "ok": false, "error": e.message }));
                }
            }
        }
        return Ok(json!({
            "ok": failed == 0,
            "succeeded": succeeded,
            "failed": failed,
            "results": results,
        }));
    }

    if route == ("POST", "api/pool/manual/start") {
        let body = parse_body(payload)?;
        let id = body["id"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| fault("缺少凭据 ID"))?;
        let settings = load_settings(host).await?;
        let pool = load_pool(host).await?;
        let entry = pool
            .items
            .iter()
            .find(|e| e.id == id)
            .ok_or_else(|| fault("凭据不存在"))?;
        let accounts = list_openai_accounts(host).await?;
        let proxies = list_proxies(host).await.unwrap_or_default();
        let existing = entry
            .cpr_account_id
            .as_deref()
            .and_then(|aid| accounts.iter().find(|a| a.id == aid))
            .or_else(|| {
                accounts.iter().find(|a| {
                    a.email
                        .as_deref()
                        .is_some_and(|em| em.eq_ignore_ascii_case(&entry.email))
                })
            });
        let proxy_id = body["outboundProxyId"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or_else(|| existing.and_then(|a| a.outbound_proxy_id.clone()))
            .or_else(|| pick_outbound_proxy(entry, &settings, &proxies));
        let name = existing
            .map(|a| a.name.clone())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| entry.email.clone());
        let started = start_oauth(
            host,
            &name,
            proxy_id.as_deref(),
            existing.map(|a| a.id.as_str()),
        )
        .await?;
        let (totp_code, totp_remaining) = if entry.totp_secret.is_empty() {
            (None, None)
        } else {
            match generate_totp(&entry.totp_secret, now_secs()) {
                Some((c, r)) => (Some(c), Some(r)),
                None => (None, None),
            }
        };
        return Ok(json!({
            "flowId": started.flow_id,
            "authorizationUrl": started.authorization_url,
            "expiresAt": started.expires_at,
            "isRelogin": existing.is_some(),
            "outboundProxyId": proxy_id,
            "email": entry.email,
            "password": entry.password,
            "totpCode": totp_code,
            "totpRemaining": totp_remaining,
        }));
    }

    if route == ("POST", "api/pool/manual/complete") {
        let body = parse_body(payload)?;
        let id = body["id"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| fault("缺少凭据 ID"))?;
        let flow_id = body["flowId"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| fault("缺少 flowId，请先生成授权链接"))?;
        let callback_url = body["callbackUrl"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| fault("请粘贴浏览器回跳的完整回调 URL"))?;
        let is_relogin = body["isRelogin"].as_bool().unwrap_or(false);

        let settings = load_settings(host).await?;
        let entry_snapshot = {
            let _guard = rt.state_lock.lock().await;
            let pool = load_pool(host).await?;
            pool.items
                .into_iter()
                .find(|e| e.id == id)
                .ok_or_else(|| fault("凭据不存在"))?
        };
        let create_cfg = if is_relogin {
            None
        } else {
            Some(CreateAccountSettings {
                name: &entry_snapshot.email,
                notes: &entry_snapshot.notes,
                group_ids: &settings.target_group_ids,
                weight: settings.default_weight,
                concurrency_limit: settings.default_concurrency,
            })
        };
        let acct_id = complete_oauth(host, flow_id, callback_url, create_cfg).await?;
        let mut post_summary = String::new();
        if is_relogin {
            let target_id = if !acct_id.is_empty() {
                acct_id.clone()
            } else {
                entry_snapshot.cpr_account_id.clone().unwrap_or_default()
            };
            if !target_id.is_empty() {
                let _ = set_account_enabled(host, &target_id, true).await;
            }
        } else if !acct_id.is_empty() {
            match apply_post_onboard_profile(
                host,
                &acct_id,
                &entry_snapshot.email,
                &settings,
                None,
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
        let (email, aid) = {
            let _guard = rt.state_lock.lock().await;
            let mut pool = load_pool(host).await?;
            let entry = pool
                .items
                .iter_mut()
                .find(|e| e.id == id)
                .ok_or_else(|| fault("凭据不存在"))?;
            if is_relogin {
                entry.relogin_count = entry.relogin_count.saturating_add(1);
            }
            if !acct_id.is_empty() {
                entry.cpr_account_id = Some(acct_id);
            }
            entry.status = EntryStatus::Online;
            entry.last_error = None;
            entry.consecutive_failures = 0;
            entry.last_action_at_ms = Some(now_ms());
            entry.last_success_at_ms = Some(now_ms());
            entry.updated_at_ms = now_ms();
            let email = entry.email.clone();
            let aid = entry.cpr_account_id.clone();
            save_pool(host, &pool).await?;
            (email, aid)
        };
        let msg = if is_relogin {
            "手工重登成功并已恢复启用".to_owned()
        } else {
            format!("手工上号成功并已加入目标分组{post_summary}")
        };
        append_log(
            host,
            now_ms(),
            "manual_browser",
            &email,
            aid.clone(),
            true,
            &msg,
        )
        .await;
        return Ok(json!({ "ok": true, "accountId": aid, "message": msg }));
    }

    if route == ("POST", "api/pool/apply-profile") {
        let body = parse_body(payload)?;
        let saved = load_settings(host).await?;
        let effective_settings: PoolSettings = if body.get("settings").is_some_and(Value::is_object)
        {
            serde_json::from_value(body["settings"].clone())
                .map(PoolSettings::normalize)
                .unwrap_or(saved)
        } else {
            saved
        };
        let pool = load_pool(host).await?;
        let targets: Vec<(String, String)> = pool
            .items
            .iter()
            .filter_map(|e| {
                e.cpr_account_id
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .map(|aid| (aid.to_owned(), e.email.clone()))
            })
            .collect();
        let mut updated = 0usize;
        let mut skipped = 0usize;
        let mut failed = 0usize;
        let mut first_err: Option<String> = None;
        for (aid, email) in targets {
            match apply_post_onboard_profile(host, &aid, &email, &effective_settings, None, true)
                .await
            {
                Ok(pr) if pr.changed => updated += 1,
                Ok(_) => skipped += 1,
                Err(e) => {
                    failed += 1;
                    if first_err.is_none() {
                        first_err = Some(e.message);
                    }
                }
            }
        }
        return Ok(json!({
            "ok": failed == 0,
            "updated": updated,
            "skipped": skipped,
            "failed": failed,
            "error": first_err,
        }));
    }

    if route == ("POST", "api/pool/tick") {
        let _guard = rt.reconcile_lock.lock().await;
        return run_reconcile_tick(
            host,
            &rt.builtin,
            &rt.proxy_cursor,
            &rt.state_lock,
            &rt.in_flight,
        )
        .await;
    }

    if route == ("POST", "api/logs/clear") {
        save_logs(host, &store::LogSnapshot::default()).await?;
        return Ok(json!({ "ok": true }));
    }

    Err(fault(format!("未知管理接口：{} {}", req.method, req.path)))
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut session = PluginSession::accept(
        tokio::io::stdin(),
        tokio::io::stdout(),
        SessionConfig::default(),
    )
    .await?;
    let manifest = Manifest::from_author_slice(include_bytes!("../../plugin.json"))?;
    let hs = session.handshake().clone();
    if hs.plugin_id != manifest.plugin_id()? || hs.contributes != manifest.contributes {
        return Err("插件握手身份不匹配".into());
    }
    session.set_call_budgets(CallBudgets::from([
        (Stage::Maintenance, 120_000),
        (Stage::Management, 120_000),
    ]))?;
    let rt = Arc::new(Runtime {
        state_lock: Mutex::new(()),
        in_flight: Mutex::new(BTreeSet::new()),
        reconcile_lock: Mutex::new(()),
        proxy_cursor: AtomicUsize::new(0),
        builtin: BuiltinRuntimeManager::new(),
    });
    // 插件启动即在后台准备内置 2FA 便携引擎（已缓存则 0ms 直接就绪）
    rt.builtin.ensure_background(None, false);

    let rt_mgmt = rt.clone();
    let rt_maint = rt.clone();
    let plugin = PluginBuilder::from_json(include_bytes!("../../plugin.json"))?
        .management(management_registration(), move |call| {
            handle_management(rt_mgmt.clone(), call)
        })?
        .on(methods::RECONCILE, move |call| {
            let rt = rt_maint.clone();
            async move {
                let Ok(_guard) = rt.reconcile_lock.try_lock() else {
                    return Ok(TypedReply::new(Empty {}));
                };
                let _ = run_reconcile_tick(
                    &call.host,
                    &rt.builtin,
                    &rt.proxy_cursor,
                    &rt.state_lock,
                    &rt.in_flight,
                )
                .await;
                Ok(TypedReply::new(Empty {}))
            }
        })?
        .build()?;

    session.run(plugin).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn management_registration_exposes_all_onboard_routes() {
        let reg = management_registration();
        assert_eq!(reg.pages.len(), 1);
        assert_eq!(reg.pages[0].id, "cpr-onboard");
        for (m, p) in [
            ("GET", "api/bootstrap"),
            ("POST", "api/settings"),
            ("POST", "api/worker/test"),
            ("POST", "api/proxies/preflight"),
            ("POST", "api/runtime/prepare"),
            ("POST", "api/pool/import"),
            ("POST", "api/pool/update"),
            ("POST", "api/pool/delete"),
            ("POST", "api/pool/secret"),
            ("POST", "api/pool/onboard"),
            ("POST", "api/pool/manual/start"),
            ("POST", "api/pool/manual/complete"),
            ("POST", "api/pool/apply-profile"),
            ("POST", "api/pool/tick"),
            ("POST", "api/logs/clear"),
        ] {
            assert!(
                reg.routes.iter().any(|r| r.method == m && r.path == p),
                "missing route {m} {p}"
            );
        }
    }
}
