//! 临时本机环回桥接：将内置 2FA 引擎子进程的 HTTP 请求转发至 CPR 官方 `host.http.proxy` RPC。
//! 这样当用户选择了带账密鉴权的 CPR 代理（如「代理-001」）且未在插件内重复填写代理密码时，
//! 可由 CPR 宿主本身带账密转发流量，既免去用户重复填写，又不越权读取 CPR 代理密码。

use gateway_plugin_sdk::{
    PluginFault,
    call::host::{HttpRequest, ProxyHttpRequest},
    client::HostClient,
};
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    sync::oneshot,
};
use uuid::Uuid;

const MAX_BRIDGE_LINE_BYTES: usize = 8 * 1024 * 1024;
const MAX_BRIDGE_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BridgeRequest {
    token: String,
    method: String,
    url: String,
    #[serde(default)]
    headers: Vec<(String, String)>,
    #[serde(default)]
    body_base64: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BridgeResponse {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<u16>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    headers: Vec<(String, String)>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    body_base64: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

/// 存活期绑定单次登录任务的本机环回桥接句柄；Drop 时立即停止监听任务。
pub struct HostProxyBridge {
    port: u16,
    token: String,
    shutdown: Option<oneshot::Sender<()>>,
}

impl HostProxyBridge {
    pub async fn start(host: HostClient, proxy_id: String) -> Result<Self, PluginFault> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| crate::host::fault(format!("启动 CPR 代理桥接监听失败：{e}")))?;
        let port = listener
            .local_addr()
            .map_err(|e| crate::host::fault(format!("读取桥接端口失败：{e}")))?
            .port();
        let token = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
        let expected_token = token.clone();
        let (tx, mut rx) = oneshot::channel::<()>();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut rx => break,
                    accept = listener.accept() => {
                        let Ok((stream, _)) = accept else { break; };
                        let host_c = host.clone();
                        let pid = proxy_id.clone();
                        let tok = expected_token.clone();
                        tokio::spawn(async move {
                            let _ = handle_conn(stream, host_c, pid, tok).await;
                        });
                    }
                }
            }
        });

        Ok(Self {
            port,
            token,
            shutdown: Some(tx),
        })
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn token(&self) -> &str {
        &self.token
    }
}

impl Drop for HostProxyBridge {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
    }
}

fn is_forbidden_host_http_header(name_lower: &str) -> bool {
    matches!(
        name_lower,
        "host"
            | "connection"
            | "content-length"
            | "transfer-encoding"
            | "proxy-authorization"
            | "upgrade"
            | "te"
            | "trailer"
    )
}

pub fn sanitize_bridge_headers(raw: Vec<(String, String)>) -> Vec<(String, Vec<u8>)> {
    let mut out: Vec<(String, Vec<u8>)> = Vec::with_capacity(raw.len() + 1);
    for (name, value) in raw {
        let lower = name.trim().to_ascii_lowercase();
        if lower.is_empty() || is_forbidden_host_http_header(&lower) {
            continue;
        }
        // Restrict accept-encoding to gzip/deflate so Python stdlib always decodes cleanly
        // (avoids br/zstd responses if optional decoders aren't installed).
        if lower == "accept-encoding" {
            continue;
        }
        out.push((lower, value.into_bytes()));
    }
    out.push(("accept-encoding".to_owned(), b"gzip, deflate".to_vec()));
    out
}

async fn handle_conn(
    stream: TcpStream,
    host: HostClient,
    proxy_id: String,
    expected_token: String,
) -> std::io::Result<()> {
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);
    let mut line = Vec::new();
    let n = read_bounded_line(&mut reader, &mut line, MAX_BRIDGE_LINE_BYTES).await?;
    if n == 0 {
        return Ok(());
    }
    let resp = match serde_json::from_slice::<BridgeRequest>(&line) {
        Err(e) => BridgeResponse {
            ok: false,
            status: None,
            headers: vec![],
            body_base64: String::new(),
            error: Some(format!("invalid bridge request: {e}")),
        },
        Ok(req) if !constant_time_eq(req.token.as_bytes(), expected_token.as_bytes()) => {
            BridgeResponse {
                ok: false,
                status: None,
                headers: vec![],
                body_base64: String::new(),
                error: Some("unauthorized bridge token".into()),
            }
        }
        Ok(req) => forward_via_host_proxy(&host, &proxy_id, req).await,
    };
    let mut bytes = serde_json::to_vec(&resp).unwrap_or_else(|_| b"{\"ok\":false}\n".to_vec());
    bytes.push(b'\n');
    write_half.write_all(&bytes).await?;
    write_half.shutdown().await?;
    Ok(())
}

async fn read_bounded_line<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_bytes: usize,
) -> std::io::Result<usize> {
    let mut total = 0usize;
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return Ok(total);
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if total + take > max_bytes {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "bridge request exceeds size limit",
                ));
            }
            buf.extend_from_slice(&available[..take]);
            reader.consume(take);
            return Ok(total + take);
        }
        let len = available.len();
        if total + len > max_bytes {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "bridge request exceeds size limit",
            ));
        }
        buf.extend_from_slice(available);
        reader.consume(len);
        total += len;
    }
}

async fn forward_via_host_proxy(
    host: &HostClient,
    proxy_id: &str,
    req: BridgeRequest,
) -> BridgeResponse {
    let body = match b64_decode(&req.body_base64) {
        Ok(b) => b,
        Err(e) => {
            return BridgeResponse {
                ok: false,
                status: None,
                headers: vec![],
                body_base64: String::new(),
                error: Some(format!("invalid body base64: {e}")),
            };
        }
    };
    let headers = sanitize_bridge_headers(req.headers);
    let proxy_req = ProxyHttpRequest {
        proxy_id: proxy_id.to_owned(),
        request: HttpRequest {
            method: req.method,
            url: req.url,
            headers,
        },
    };
    match host.proxy_http(proxy_req, body).await {
        Ok(resp) => {
            let status = resp.status;
            let resp_headers: Vec<(String, String)> = resp
                .headers
                .into_iter()
                .map(|(k, v)| (k, String::from_utf8_lossy(&v).into_owned()))
                .collect();
            match resp.body.collect(MAX_BRIDGE_RESPONSE_BYTES).await {
                Ok(bytes) => BridgeResponse {
                    ok: true,
                    status: Some(status),
                    headers: resp_headers,
                    body_base64: b64_encode(&bytes),
                    error: None,
                },
                Err(e) => BridgeResponse {
                    ok: false,
                    status: None,
                    headers: vec![],
                    body_base64: String::new(),
                    error: Some(format!(
                        "PROXY_CONNECTION_RETRY: host.http.proxy read failed: {}",
                        e.message
                    )),
                },
            }
        }
        Err(e) => BridgeResponse {
            ok: false,
            status: None,
            headers: vec![],
            body_base64: String::new(),
            error: Some(format!(
                "PROXY_CONNECTION_RETRY: host.http.proxy failed: {}",
                e.message
            )),
        },
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

const B64_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn b64_encode(input: &[u8]) -> String {
    if input.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_ALPHABET[((n >> 18) & 0x3f) as usize] as char);
        out.push(B64_ALPHABET[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(B64_ALPHABET[((n >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(B64_ALPHABET[(n & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

pub fn b64_decode(input: &str) -> Result<Vec<u8>, &'static str> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let bytes: Vec<u8> = trimmed
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    let (chunks, rem) = bytes.as_chunks::<4>();
    if !rem.is_empty() {
        return Err("invalid length");
    }
    let mut out = Vec::with_capacity(chunks.len() * 3);
    for chunk in chunks {
        let v0 = b64_val(chunk[0])?;
        let v1 = b64_val(chunk[1])?;
        let pad2 = chunk[2] == b'=';
        let pad3 = chunk[3] == b'=';
        let v2 = if pad2 { 0 } else { b64_val(chunk[2])? };
        let v3 = if pad3 { 0 } else { b64_val(chunk[3])? };
        out.push((v0 << 2) | (v1 >> 4));
        if !pad2 {
            out.push(((v1 & 0x0f) << 4) | (v2 >> 2));
        }
        if !pad3 {
            out.push(((v2 & 0x03) << 6) | v3);
        }
    }
    Ok(out)
}

fn b64_val(b: u8) -> Result<u8, &'static str> {
    match b {
        b'A'..=b'Z' => Ok(b - b'A'),
        b'a'..=b'z' => Ok(b - b'a' + 26),
        b'0'..=b'9' => Ok(b - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err("invalid character"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_roundtrip_and_header_sanitization() {
        for sample in [b"".as_slice(), b"a", b"ab", b"abc", b"hello\x00\xffworld!"] {
            let enc = b64_encode(sample);
            let dec = b64_decode(&enc).unwrap();
            assert_eq!(dec, sample);
        }
        let cleaned = sanitize_bridge_headers(vec![
            ("Host".into(), "auth.openai.com".into()),
            ("Connection".into(), "keep-alive".into()),
            ("Proxy-Authorization".into(), "Basic abc".into()),
            ("Accept-Encoding".into(), "br, zstd, gzip".into()),
            ("User-Agent".into(), "Chrome/146".into()),
            ("Cookie".into(), "oai-did=123".into()),
        ]);
        let names: Vec<&str> = cleaned.iter().map(|(k, _)| k.as_str()).collect();
        assert!(!names.contains(&"host"));
        assert!(!names.contains(&"connection"));
        assert!(!names.contains(&"proxy-authorization"));
        assert!(names.contains(&"user-agent"));
        assert!(names.contains(&"cookie"));
        assert!(
            cleaned
                .iter()
                .any(|(k, v)| k == "accept-encoding" && v == b"gzip, deflate")
        );
    }
}
