//! CPR Admin API（账号/分组/代理/OAuth 开始与完成）及轻量 2FA Worker HTTP 封装

use gateway_plugin_sdk::{
    ErrorCode, PluginFault,
    call::{
        host::{
            self, HttpRequest, StateGetRequest, StateGetResult, StatePutRequest, StatePutResult,
        },
        middleware::{MiddlewareHeader, http::Version},
    },
    client::{HostClient, HostHttpBody, HttpBody, HttpFrame, HttpRequest as DispatchRequest},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_HTTP_BODY: usize = 512 * 1024;

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn now_secs() -> u64 {
    now_ms() / 1000
}

pub fn fault(msg: impl Into<String>) -> PluginFault {
    PluginFault::new(ErrorCode::Rejected, msg.into())
}

pub async fn meta<I: Serialize, O: DeserializeOwned>(
    host: &HostClient,
    method: &str,
    input: I,
) -> Result<O, PluginFault> {
    let reply = host
        .call(
            method,
            serde_json::to_value(input).map_err(|_| fault("宿主请求编码失败"))?,
            vec![],
        )
        .await
        .map_err(|e| e.into_plugin_fault())?;
    if !reply.payload.is_empty() {
        return Err(fault("宿主元数据返回格式无效"));
    }
    serde_json::from_value(reply.result).map_err(|_| fault("宿主返回解码失败"))
}

pub async fn state_get(
    host: &HostClient,
    ns: &str,
    key: &str,
) -> Result<Option<host::StateRecord>, PluginFault> {
    let r: StateGetResult = meta(
        host,
        host::STATE_GET,
        StateGetRequest {
            namespace: ns.into(),
            key: key.into(),
        },
    )
    .await?;
    Ok(r.record)
}

pub async fn state_put<T: Serialize>(
    host: &HostClient,
    ns: &str,
    key: &str,
    value: &T,
) -> Result<u64, PluginFault> {
    const MAX_STATE_BYTES: usize = 240 * 1024;
    let encoded = serde_json::to_value(value).map_err(|_| fault("状态编码失败"))?;
    if serde_json::to_vec(&encoded).unwrap_or_default().len() > MAX_STATE_BYTES {
        return Err(fault(
            "凭据池或日志体积超出单条状态上限（240KB），请先清理旧日志或移除不再使用的凭据",
        ));
    }
    for attempt in 0..3 {
        let expected_version = state_get(host, ns, key).await?.map(|r| r.version);
        match meta::<_, StatePutResult>(
            host,
            host::STATE_PUT,
            StatePutRequest {
                namespace: ns.into(),
                key: key.into(),
                value: encoded.clone(),
                expected_version,
            },
        )
        .await
        {
            Ok(r) => return Ok(r.version),
            Err(err)
                if attempt < 2
                    && err.message.to_ascii_lowercase().contains("version")
                    && err.message.to_ascii_lowercase().contains("conflict") =>
            {
                continue;
            }
            Err(err) => return Err(err),
        }
    }
    Err(fault("状态写入版本冲突，请重试"))
}

pub async fn read_all_bounded(body: &mut HostHttpBody, max: usize) -> Result<Vec<u8>, PluginFault> {
    let mut buf = Vec::new();
    while let Some(chunk) = body.read().await? {
        if buf.len().saturating_add(chunk.len()) > max {
            let _ = body.close().await;
            return Err(fault("响应体超出安全大小上限"));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

pub async fn admin_json(
    host: &HostClient,
    method: &str,
    path: &str,
    body: Option<Value>,
) -> Result<Value, PluginFault> {
    let http_body = body
        .map(|v| HttpBody::from_bytes(serde_json::to_vec(&v).unwrap_or_default()))
        .unwrap_or_else(HttpBody::empty);
    let mut r = host
        .dispatch_http(DispatchRequest {
            settings: Value::Null,
            method: method.into(),
            uri: path.into(),
            version: Version::Http11,
            headers: vec![MiddlewareHeader {
                name: "content-type".into(),
                value: b"application/json".to_vec(),
            }],
            timeout_ms: Some(30_000),
            body: http_body,
        })
        .await?;
    let mut bytes = Vec::new();
    while let Some(frame) = r.body.read().await? {
        if let HttpFrame::Data(chunk) = frame {
            if bytes.len().saturating_add(chunk.len()) > 2 * 1024 * 1024 {
                let _ = r.body.close().await;
                return Err(fault("宿主管理接口响应过大"));
            }
            bytes.extend_from_slice(&chunk);
        }
    }
    let parsed: Value = serde_json::from_slice(&bytes).unwrap_or_else(|_| json!({}));
    if !(200..300).contains(&r.status) {
        let msg = parsed["error"]["message"]
            .as_str()
            .or_else(|| parsed["message"].as_str())
            .unwrap_or("CPR 管理接口返回错误");
        return Err(fault(format!("CPR {method} {path} ({}): {msg}", r.status)));
    }
    if let Some(data) = parsed.get("data") {
        Ok(data.clone())
    } else {
        Ok(parsed)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CprAccount {
    pub id: String,
    pub name: String,
    pub email: Option<String>,
    pub plan_type: Option<String>,
    pub status: String,
    pub error_reason: Option<String>,
    pub error_message: Option<String>,
    pub enabled: bool,
    pub weight: u16,
    pub concurrency_limit: Option<u32>,
    pub used_slots: u64,
    pub total_slots: Option<u64>,
    pub outbound_proxy_id: Option<String>,
    pub outbound_proxy_name: Option<String>,
    pub outbound_proxy_endpoint: Option<String>,
    pub group_ids: Vec<String>,
    pub group_names: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CprGroup {
    pub id: String,
    pub name: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CprProxy {
    pub id: String,
    pub name: String,
    pub endpoint: String,
    pub enabled: bool,
    pub has_authentication: bool,
    pub country: Option<String>,
    pub account_count: u64,
}

pub async fn list_openai_accounts(host: &HostClient) -> Result<Vec<CprAccount>, PluginFault> {
    let mut out = Vec::new();
    for page in 1..=50u32 {
        let data = admin_json(
            host,
            "GET",
            &format!("/api/admin/accounts?page={page}&pageSize=100"),
            None,
        )
        .await?;
        let items = data["items"].as_array().cloned().unwrap_or_default();
        if items.is_empty() {
            break;
        }
        for a in &items {
            if a["provider"].as_str() != Some("openai") {
                continue;
            }
            let id = a["id"].as_str().unwrap_or_default().to_owned();
            if id.is_empty() {
                continue;
            }
            let mut group_ids = Vec::new();
            let mut group_names = Vec::new();
            if let Some(arr) = a["groups"].as_array() {
                for g in arr {
                    if let Some(gid) = g["id"].as_str() {
                        group_ids.push(gid.to_owned());
                    }
                    if let Some(gn) = g["name"].as_str() {
                        group_names.push(gn.to_owned());
                    }
                }
            }
            out.push(CprAccount {
                id,
                name: a["name"].as_str().unwrap_or_default().to_owned(),
                email: a["email"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned),
                plan_type: a["planType"]
                    .as_str()
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|s| !s.is_empty()),
                status: a["status"].as_str().unwrap_or("unknown").to_owned(),
                error_reason: a["errorReason"].as_str().map(str::to_owned),
                error_message: a["errorMessage"].as_str().map(str::to_owned),
                enabled: a["enabled"].as_bool().unwrap_or(false),
                weight: a["weight"].as_u64().unwrap_or(1).clamp(1, 100) as u16,
                concurrency_limit: a["concurrencyLimit"]
                    .as_u64()
                    .and_then(|v| u32::try_from(v).ok())
                    .filter(|&v| v > 0),
                used_slots: a["capacity"]["usedSlots"].as_u64().unwrap_or(0),
                total_slots: a["capacity"]["totalSlots"]
                    .as_u64()
                    .filter(|&v| v > 0)
                    .or_else(|| a["concurrencyLimit"].as_u64().filter(|&v| v > 0)),
                outbound_proxy_id: a["outboundProxyId"].as_str().map(str::to_owned),
                outbound_proxy_name: a["outboundProxySummary"]["name"]
                    .as_str()
                    .or_else(|| a["outboundProxyName"].as_str())
                    .map(str::to_owned),
                outbound_proxy_endpoint: a["outboundProxyEndpoint"].as_str().map(str::to_owned),
                group_ids,
                group_names,
            });
        }
        let total_pages = data["page"]["totalPages"].as_u64().unwrap_or(1);
        if u64::from(page) >= total_pages || items.len() < 100 {
            break;
        }
    }
    Ok(out)
}

pub async fn list_groups(host: &HostClient) -> Result<Vec<CprGroup>, PluginFault> {
    let mut out = Vec::new();
    for page in 1..=20u32 {
        let data = admin_json(
            host,
            "GET",
            &format!("/api/admin/account-groups/options?page={page}&pageSize=200"),
            None,
        )
        .await?;
        let items = data["items"].as_array().cloned().unwrap_or_default();
        if items.is_empty() {
            break;
        }
        for g in &items {
            if let Some(id) = g["id"].as_str() {
                let name = g["name"].as_str().unwrap_or(id).to_owned();
                out.push(CprGroup {
                    id: id.to_owned(),
                    name,
                });
            }
        }
        let total_pages = data["page"]["totalPages"].as_u64().unwrap_or(1);
        if u64::from(page) >= total_pages || items.len() < 200 {
            break;
        }
    }
    Ok(out)
}

pub async fn list_proxies(host: &HostClient) -> Result<Vec<CprProxy>, PluginFault> {
    let mut out = Vec::new();
    for page in 1..=20u32 {
        let data = admin_json(
            host,
            "GET",
            &format!("/api/admin/proxies?page={page}&pageSize=100"),
            None,
        )
        .await?;
        let items = data["items"].as_array().cloned().unwrap_or_default();
        if items.is_empty() {
            break;
        }
        for p in &items {
            let Some(id) = p["id"].as_str() else {
                continue;
            };
            out.push(CprProxy {
                id: id.to_owned(),
                name: p["name"].as_str().unwrap_or(id).to_owned(),
                endpoint: p["endpoint"].as_str().unwrap_or_default().to_owned(),
                enabled: p["enabled"].as_bool().unwrap_or(false),
                has_authentication: p["hasAuthentication"].as_bool().unwrap_or(false),
                country: p["detectedLocation"]["countryCode"]
                    .as_str()
                    .or_else(|| p["location"]["countryCode"].as_str())
                    .map(str::to_owned),
                account_count: p["accountCount"].as_u64().unwrap_or(0),
            });
        }
        let total_pages = data["page"]["totalPages"].as_u64().unwrap_or(1);
        if u64::from(page) >= total_pages || items.len() < 100 {
            break;
        }
    }
    Ok(out)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OAuthStartResult {
    pub flow_id: String,
    pub authorization_url: String,
    pub expires_at: Option<String>,
}

pub async fn start_oauth(
    host: &HostClient,
    name: &str,
    outbound_proxy_id: Option<&str>,
    reauth_account_id: Option<&str>,
) -> Result<OAuthStartResult, PluginFault> {
    let mut body = json!({
        "provider": "openai",
        "name": name,
        "outboundProxyId": outbound_proxy_id,
        "accountId": reauth_account_id,
    });
    if outbound_proxy_id.is_none() {
        body.as_object_mut().unwrap().remove("outboundProxyId");
    }
    if reauth_account_id.is_none() {
        body.as_object_mut().unwrap().remove("accountId");
    }
    let data = admin_json(host, "POST", "/api/admin/accounts/oauth/start", Some(body)).await?;
    let flow_id = data["flowId"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| fault("CPR oauth/start 未返回 flowId"))?
        .to_owned();
    let authorization_url = data["authorizationUrl"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| fault("CPR oauth/start 未返回 authorizationUrl"))?
        .to_owned();
    Ok(OAuthStartResult {
        flow_id,
        authorization_url,
        expires_at: data["expiresAt"].as_str().map(str::to_owned),
    })
}

pub struct CreateAccountSettings<'a> {
    pub name: &'a str,
    pub notes: &'a str,
    pub group_ids: &'a [String],
    pub weight: u16,
    pub concurrency_limit: Option<u32>,
}

pub async fn complete_oauth(
    host: &HostClient,
    flow_id: &str,
    callback_url: &str,
    create_settings: Option<CreateAccountSettings<'_>>,
) -> Result<String, PluginFault> {
    let settings = create_settings.map(|s| {
        json!({
            "name": s.name,
            "notes": if s.notes.trim().is_empty() { Value::Null } else { Value::String(s.notes.trim().to_owned()) },
            "enabled": true,
            "concurrencyLimit": s.concurrency_limit,
            "weight": s.weight.clamp(1, 100),
            "modelAccess": null,
            "groupIds": s.group_ids,
        })
    });
    let body = json!({
        "provider": "openai",
        "flowId": flow_id,
        "callbackUrl": callback_url,
        "settings": settings,
    });
    let data = admin_json(
        host,
        "POST",
        "/api/admin/accounts/oauth/complete",
        Some(body),
    )
    .await?;
    let account_id = data["account"]["id"]
        .as_str()
        .or_else(|| data["id"].as_str())
        .or_else(|| data["accountId"].as_str())
        .unwrap_or_default()
        .to_owned();
    Ok(account_id)
}

pub async fn import_oauth_tokens(
    host: &HostClient,
    outbound_proxy_id: Option<&str>,
    create_settings: Option<CreateAccountSettings<'_>>,
    tokens_doc: Value,
) -> Result<String, PluginFault> {
    let settings = create_settings.map(|s| {
        json!({
            "name": s.name,
            "notes": if s.notes.trim().is_empty() { Value::Null } else { Value::String(s.notes.trim().to_owned()) },
            "enabled": true,
            "concurrencyLimit": s.concurrency_limit,
            "weight": s.weight.clamp(1, 100),
            "modelAccess": null,
            "groupIds": s.group_ids,
        })
    });
    let mut body = json!({
        "provider": "openai",
        "data": tokens_doc,
        "settings": settings,
    });
    if let Some(pid) = outbound_proxy_id.filter(|s| !s.is_empty()) {
        body["outboundProxyId"] = Value::String(pid.to_owned());
    }
    let data = admin_json(host, "POST", "/api/admin/accounts/import", Some(body)).await?;
    let account_id = data["accountIds"]
        .as_array()
        .and_then(|arr| arr.first())
        .and_then(Value::as_str)
        .or_else(|| data["accountId"].as_str())
        .or_else(|| data["account"]["id"].as_str())
        .unwrap_or_default()
        .to_owned();
    Ok(account_id)
}

pub async fn set_account_enabled(
    host: &HostClient,
    account_id: &str,
    enabled: bool,
) -> Result<(), PluginFault> {
    admin_json(
        host,
        "POST",
        "/api/admin/accounts/batch-update",
        Some(json!({ "accountIds": [account_id], "enabled": enabled })),
    )
    .await?;
    Ok(())
}

/// 读取 CPR 单账号完整详情（用于安全改名/改并发，保留原有分组、代理、RPM、图标等设置）
pub async fn get_account_detail(host: &HostClient, account_id: &str) -> Result<Value, PluginFault> {
    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("accountId", account_id)
        .finish();
    let data = admin_json(
        host,
        "GET",
        &format!("/api/admin/accounts/detail?{query}"),
        None,
    )
    .await?;
    let acct = data.get("account").cloned().unwrap_or(data);
    if acct["id"].as_str() != Some(account_id) {
        return Err(fault("宿主返回了不同账号详情，已终止自动更新"));
    }
    Ok(acct)
}

#[derive(Clone, Debug)]
pub struct AccountProfilePatchResult {
    pub changed: bool,
    pub applied_name: String,
    pub applied_concurrency: Option<u32>,
}

/// 基于 CPR 完整详情安全更新账号名称 / 并发上限（仅在确有变更时调用 `/api/admin/accounts/update`）
pub async fn patch_account_name_and_concurrency(
    host: &HostClient,
    acct: &Value,
    account_id: &str,
    new_name: Option<&str>,
    new_concurrency: Option<Option<u32>>,
) -> Result<AccountProfilePatchResult, PluginFault> {
    let current_name = acct["name"].as_str().unwrap_or_default().trim().to_owned();
    let target_name = new_name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| current_name.clone());
    let current_conc = acct["concurrencyLimit"]
        .as_u64()
        .and_then(|v| u32::try_from(v).ok())
        .filter(|&v| v > 0);
    let target_conc = new_concurrency.unwrap_or(current_conc);
    if target_name == current_name && target_conc == current_conc {
        return Ok(AccountProfilePatchResult {
            changed: false,
            applied_name: target_name,
            applied_concurrency: target_conc,
        });
    }

    let group_ids: Vec<String> = acct["groups"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|g| g["id"].as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    let mut payload = json!({
        "accountId": account_id,
        "name": target_name,
        "notes": acct.get("notes").cloned().unwrap_or(Value::Null),
        "enabled": acct["enabled"].as_bool().unwrap_or(true),
        "concurrencyLimit": target_conc,
        "weight": acct["weight"].as_u64().filter(|&w| (1..=100).contains(&w)).unwrap_or(1),
        "groupIds": group_ids,
    });
    if let Some(icon) = acct
        .get("platformIcon")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        payload["platformIcon"] = json!(icon);
    }
    if let Some(rpm) = acct.get("rpmLimit") {
        payload["rpmLimit"] = rpm.clone();
    }
    if let Some(ma) = acct.get("modelAccess").filter(|v| !v.is_null()) {
        payload["modelAccess"] = ma.clone();
    }
    if let Some(proxy_id) = acct.get("outboundProxyId").and_then(Value::as_str) {
        payload["outboundProxyId"] = json!(proxy_id);
    }
    admin_json(host, "POST", "/api/admin/accounts/update", Some(payload)).await?;
    Ok(AccountProfilePatchResult {
        changed: true,
        applied_name: target_name,
        applied_concurrency: target_conc,
    })
}

#[derive(Clone, Debug)]
pub struct WorkerLoginOutcome {
    pub callback_url: Option<String>,
    pub tokens: Option<Value>,
    pub needs_human: bool,
    pub message: String,
}

/// 调用外部或本机轻量 2FA 登录 Worker：
/// POST {worker_url} with JSON `{ authorizeUrl, email, password, totpSecret, totpCode, proxyUrl, mode }`
/// 兼容两种成功响应：
/// 1) `{ ok: true, callbackUrl: "..." }`（配合 CPR oauth/complete）
/// 2) `{ ok: true, tokens: { access_token, refresh_token, id_token, ... } }`（兼容 sub2api-z toSub2 输出，经 CPR accounts/import 落库/原地更新）
pub async fn call_worker_login(
    host: &HostClient,
    worker_url: &str,
    worker_token: &str,
    payload: Value,
) -> Result<WorkerLoginOutcome, PluginFault> {
    let url = worker_url.trim();
    if url.is_empty() {
        return Err(fault(
            "尚未配置 2FA Worker 地址（请先在「配置与 Worker」填入地址，或点击「手工授权」兜底）",
        ));
    }
    let mut headers = vec![
        ("content-type".into(), b"application/json".to_vec()),
        ("accept".into(), b"application/json".to_vec()),
    ];
    if !worker_token.trim().is_empty() {
        headers.push((
            "authorization".into(),
            format!("Bearer {}", worker_token.trim()).into_bytes(),
        ));
    }
    let body_bytes = serde_json::to_vec(&payload).unwrap_or_default();
    let mut resp = host
        .http(
            HttpRequest {
                method: "POST".into(),
                url: url.to_owned(),
                headers,
            },
            body_bytes,
        )
        .await
        .map_err(|e| fault(format!("连接 2FA Worker 失败：{}", e.message)))?;
    let raw = read_all_bounded(&mut resp.body, MAX_HTTP_BODY).await?;
    let parsed: Value = serde_json::from_slice(&raw).unwrap_or_else(|_| json!({}));
    let needs_human = parsed["needsHuman"].as_bool().unwrap_or(false)
        || parsed["needs_human"].as_bool().unwrap_or(false)
        || parsed["captcha"].as_bool().unwrap_or(false);
    let callback_url = parsed["callbackUrl"]
        .as_str()
        .or_else(|| parsed["callback_url"].as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let tokens = parsed
        .get("tokens")
        .or_else(|| parsed.get("credentials"))
        .filter(|v| v.is_object())
        .cloned()
        .or_else(|| {
            (parsed["access_token"].as_str().is_some()
                || parsed["refresh_token"].as_str().is_some())
            .then(|| parsed.clone())
        });
    if (200..300).contains(&resp.status) && (callback_url.is_some() || tokens.is_some()) {
        return Ok(WorkerLoginOutcome {
            callback_url,
            tokens,
            needs_human: false,
            message: parsed["message"].as_str().unwrap_or("ok").to_owned(),
        });
    }
    let err = parsed["error"]
        .as_str()
        .or_else(|| parsed["message"].as_str())
        .filter(|s| !s.trim().is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| format!("Worker 返回 HTTP {}", resp.status));
    let lower = err.to_ascii_lowercase();
    let human_flag = needs_human
        || lower.contains("captcha")
        || lower.contains("turnstile")
        || lower.contains("arkose")
        || lower.contains("otp")
        || lower.contains("verification code")
        || lower.contains("human");
    Ok(WorkerLoginOutcome {
        callback_url: None,
        tokens: None,
        needs_human: human_flag,
        message: err,
    })
}

pub async fn test_worker_health(
    host: &HostClient,
    worker_url: &str,
    worker_token: &str,
) -> Result<Value, PluginFault> {
    let trimmed = worker_url.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(fault("请先填写 Worker 地址"));
    }
    let health_url = if let Some(base) = trimmed.strip_suffix("/login") {
        format!("{base}/health")
    } else {
        format!("{trimmed}/health")
    };
    let mut headers = vec![("accept".into(), b"application/json".to_vec())];
    if !worker_token.trim().is_empty() {
        headers.push((
            "authorization".into(),
            format!("Bearer {}", worker_token.trim()).into_bytes(),
        ));
    }
    let mut resp = host
        .http(
            HttpRequest {
                method: "GET".into(),
                url: health_url.clone(),
                headers,
            },
            Vec::new(),
        )
        .await
        .map_err(|e| fault(format!("无法连接 {health_url}：{}", e.message)))?;
    let raw = read_all_bounded(&mut resp.body, 64 * 1024).await?;
    let parsed: Value = serde_json::from_slice(&raw).unwrap_or_else(|_| json!({}));
    if !(200..300).contains(&resp.status) {
        return Err(fault(format!(
            "Worker 健康检查失败（HTTP {}）：{}",
            resp.status,
            parsed["error"].as_str().unwrap_or("请检查地址与 Token")
        )));
    }
    Ok(json!({
        "ok": true,
        "url": health_url,
        "status": resp.status,
        "detail": parsed,
    }))
}
