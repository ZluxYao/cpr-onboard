//! CPR Team 上号插件主入口：注册 management v2 与 maintenance 后台 401 自动重登巡检

mod engine;
mod host;
mod runtime;
mod store;
mod totp;

use crate::{
    engine::{
        execute_entry_via_worker, is_account_401_expired, pick_outbound_proxy, run_reconcile_tick,
        sync_pool_with_cpr,
    },
    host::{
        CreateAccountSettings, complete_oauth, fault, list_groups, list_openai_accounts,
        list_proxies, now_ms, now_secs, set_account_enabled, start_oauth, test_worker_health,
    },
    runtime::BuiltinRuntimeManager,
    store::{
        EntryStatus, PoolSettings, append_log, load_logs, load_pool, load_settings,
        parse_import_lines, save_logs, save_pool, save_settings, upsert_import_entries,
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
use std::{collections::BTreeMap, sync::Arc};
use tokio::sync::Mutex;

struct Runtime {
    op_lock: Mutex<()>,
    builtin: Arc<BuiltinRuntimeManager>,
}

fn management_registration() -> ManagementRegistration {
    let routes = [
        ("GET", "api/bootstrap"),
        ("POST", "api/settings"),
        ("POST", "api/worker/test"),
        ("POST", "api/runtime/prepare"),
        ("POST", "api/pool/import"),
        ("POST", "api/pool/update"),
        ("POST", "api/pool/delete"),
        ("POST", "api/pool/secret"),
        ("POST", "api/pool/onboard"),
        ("POST", "api/pool/manual/start"),
        ("POST", "api/pool/manual/complete"),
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
        let _guard = rt.op_lock.lock().await;
        let settings = load_settings(host).await?;
        let mut pool = load_pool(host).await?;
        let logs = load_logs(host).await?;
        let accounts = list_openai_accounts(host).await.unwrap_or_default();
        let groups = list_groups(host).await.unwrap_or_default();
        let proxies = list_proxies(host).await.unwrap_or_default();

        if sync_pool_with_cpr(&mut pool, &accounts) {
            let _ = save_pool(host, &pool).await;
        }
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
            let proxy_opt = (!settings.worker_proxy_url.trim().is_empty())
                .then(|| settings.worker_proxy_url.trim().to_owned());
            rt.builtin.ensure_background(proxy_opt, false);
        }

        return Ok(json!({
            "version": env!("CARGO_PKG_VERSION"),
            "engineMode": if settings.worker_url.trim().is_empty() { "builtin" } else { "external" },
            "builtinRuntime": rt.builtin.status(),
            "settings": settings,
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
            let proxy_opt = (!saved.worker_proxy_url.trim().is_empty())
                .then(|| saved.worker_proxy_url.trim().to_owned());
            rt.builtin.ensure_background(proxy_opt, false);
        }
        return Ok(json!({
            "ok": true,
            "settings": saved,
            "builtinRuntime": rt.builtin.status(),
        }));
    }

    if route == ("POST", "api/runtime/prepare") {
        let cur = load_settings(host).await?;
        let proxy_opt = (!cur.worker_proxy_url.trim().is_empty())
            .then(|| cur.worker_proxy_url.trim().to_owned());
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
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .or_else(|| {
                    (!cur.worker_proxy_url.trim().is_empty())
                        .then(|| cur.worker_proxy_url.trim().to_owned())
                });
            rt.builtin.ensure_background(proxy_opt, true);
            let st = rt.builtin.status();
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
        let _guard = rt.op_lock.lock().await;
        let mut pool = load_pool(host).await?;
        let (added, updated) = upsert_import_entries(&mut pool, lines, default_proxy, now_ms());
        let accounts = list_openai_accounts(host).await.unwrap_or_default();
        sync_pool_with_cpr(&mut pool, &accounts);
        save_pool(host, &pool).await?;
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
        let _guard = rt.op_lock.lock().await;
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
                "disabled" => entry.status = EntryStatus::Disabled,
                "relogin_needed" => {
                    entry.status = EntryStatus::ReloginNeeded;
                    entry.consecutive_failures = 0;
                }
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
        let _guard = rt.op_lock.lock().await;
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
        let _guard = rt.op_lock.lock().await;
        let settings = load_settings(host).await?;
        let mut pool = load_pool(host).await?;
        let accounts = list_openai_accounts(host).await?;
        let proxies = list_proxies(host).await.unwrap_or_default();
        sync_pool_with_cpr(&mut pool, &accounts);

        let mut results = Vec::new();
        let mut succeeded = 0usize;
        let mut failed = 0usize;
        for id in ids {
            let Some(pos) = pool.items.iter().position(|e| e.id == id) else {
                continue;
            };
            pool.items[pos].consecutive_failures = 0;
            let email = pool.items[pos].email.clone();
            match execute_entry_via_worker(
                host,
                &rt.builtin,
                &mut pool.items[pos],
                &settings,
                &accounts,
                &proxies,
                "manual_worker",
            )
            .await
            {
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
        save_pool(host, &pool).await?;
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

        let _guard = rt.op_lock.lock().await;
        let settings = load_settings(host).await?;
        let mut pool = load_pool(host).await?;
        let entry = pool
            .items
            .iter_mut()
            .find(|e| e.id == id)
            .ok_or_else(|| fault("凭据不存在"))?;
        let create_cfg = if is_relogin {
            None
        } else {
            Some(CreateAccountSettings {
                name: &entry.email,
                notes: &entry.notes,
                group_ids: &settings.target_group_ids,
                weight: settings.default_weight,
                concurrency_limit: settings.default_concurrency,
            })
        };
        let acct_id = complete_oauth(host, flow_id, callback_url, create_cfg).await?;
        if is_relogin {
            let target_id = if !acct_id.is_empty() {
                acct_id.clone()
            } else {
                entry.cpr_account_id.clone().unwrap_or_default()
            };
            if !target_id.is_empty() {
                let _ = set_account_enabled(host, &target_id, true).await;
            }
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
        let msg = if is_relogin {
            "手工重登成功并已恢复启用"
        } else {
            "手工上号成功并已加入目标分组"
        };
        append_log(
            host,
            now_ms(),
            "manual_browser",
            &email,
            aid.clone(),
            true,
            msg,
        )
        .await;
        return Ok(json!({ "ok": true, "accountId": aid, "message": msg }));
    }

    if route == ("POST", "api/pool/tick") {
        let _guard = rt.op_lock.lock().await;
        return run_reconcile_tick(host, &rt.builtin).await;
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
        op_lock: Mutex::new(()),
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
                let _guard = rt.op_lock.lock().await;
                let _ = run_reconcile_tick(&call.host, &rt.builtin).await;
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
            ("POST", "api/runtime/prepare"),
            ("POST", "api/pool/import"),
            ("POST", "api/pool/update"),
            ("POST", "api/pool/delete"),
            ("POST", "api/pool/secret"),
            ("POST", "api/pool/onboard"),
            ("POST", "api/pool/manual/start"),
            ("POST", "api/pool/manual/complete"),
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
