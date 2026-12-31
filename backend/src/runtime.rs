//! 内置托管无浏览器 2FA 登录引擎（自动下载、SHA-256 校验并运行 sub2api-reauth 便携运行包）
//! 安装插件后零配置即可直接点击「一键上号」及后台「Team 401 自动原地重登」。

use crate::{
    engine::mask_proxy_for_display,
    host::{CprProxy, WorkerLoginOutcome, fault, now_ms},
    store::{LOGIN_FLOW_DIRECT_OAUTH, LOGIN_FLOW_WEB_LEGACY},
};
use flate2::read::GzDecoder;
use futures_util::StreamExt;
use gateway_plugin_sdk::{
    PluginFault,
    call::host::{HttpRequest as HostHttpReq, ProxyHttpRequest},
    client::HostClient,
};
use ring::digest::{Context as DigestContext, SHA256};
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    fs::{self, File},
    io::Write,
    path::{Component, Path, PathBuf},
    process::Stdio,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tar::{Archive, EntryType};
use tokio::process::Command;
use uuid::Uuid;

pub const PINNED_RUNTIME_VERSION: &str = "0.2.32-z.31";
const PINNED_LINUX_AMD64_URL: &str = "https://github.com/ZluxYao/sub2api-z/releases/download/v0.2.32-z.31/sub2api-reauth_0.2.32-z.31_linux_amd64.tar.gz";
const PINNED_LINUX_AMD64_SHA256: &str =
    "70e525c5713ddba334978dc09539bfe0330f2d69ab32aeba7aee2f0d4a182631";
const MAX_ARCHIVE_BYTES: u64 = 256 * 1024 * 1024;
const MAX_EXTRACTED_BYTES: u64 = 768 * 1024 * 1024;
const LOGIN_TIMEOUT_SECS: u64 = 95;
const PREFLIGHT_TIMEOUT_SECS: u64 = 45;
const RETRY_BACKOFF_MS: u64 = 30_000;
const SAFE_PATH_ENV: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
const DIRECT_OAUTH_MJS: &str = include_str!("direct_oauth_patch.mjs");
const HOST_PROXY_SESSION_PY: &str = include_str!("host_proxy_session.py");

#[derive(Clone, Copy, Debug)]
pub struct LoginRunOptions<'a> {
    pub login_flow_mode: &'a str,
    pub force_ipv4: bool,
    pub host_bridge: Option<(u16, &'a str)>,
}

impl Default for LoginRunOptions<'static> {
    fn default() -> Self {
        Self {
            login_flow_mode: LOGIN_FLOW_DIRECT_OAUTH,
            force_ipv4: true,
            host_bridge: None,
        }
    }
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyPreflightItem {
    pub proxy_display: String,
    pub is_direct: bool,
    pub ok: bool,
    pub blocked: bool,
    pub status: Option<u16>,
    pub latency_ms: u64,
    pub landed_path: Option<String>,
    pub message: String,
    pub used_curl_cffi: bool,
}

const RUNNER_PY: &str = r#"
import os, re, shutil, subprocess, sys
from pathlib import Path

rt = Path(os.getcwd())
sys.path.insert(0, str(rt))
from openai_codex_oauth_adapter import prepare_codex_runtime

tosub2_root = Path(os.environ["TOSUB2_ROOT"])
node_bin = os.environ["NODE_EXECUTABLE"]
work_dir = Path(os.environ["TMPDIR"])
email = os.environ["CPR_ONBOARD_EMAIL"]
account_name = os.environ.get("CPR_ONBOARD_ACCOUNT_NAME", "").strip() or email
out_path = Path(os.environ["CPR_ONBOARD_OUT"])
proxy_url = os.environ.get("CPR_ONBOARD_PROXY", "").strip()
err_detail_path = Path(os.environ["CPR_ONBOARD_ERR_DETAIL"])
login_flow = os.environ.get("CPR_ONBOARD_LOGIN_FLOW", "direct_oauth").strip() or "direct_oauth"
direct_mjs_src = os.environ.get("CPR_ONBOARD_DIRECT_MJS_PATH", "").strip()
host_session_py_src = os.environ.get("CPR_ONBOARD_HOST_SESSION_PY_PATH", "").strip()

def redact(text: str) -> str:
    if not text:
        return ""
    out = text
    for key in ("CHATGPT_LOGIN_PASSWORD", "CHATGPT_TOTP_SECRET", "CPR_ONBOARD_EMAIL", "CPR_ONBOARD_HOST_BRIDGE_TOKEN"):
        secret = os.environ.get(key, "")
        if secret and len(secret) >= 3:
            out = out.replace(secret, "<redacted>")
    out = re.sub(r"((?:https?|socks5h?)://)([^/\s@]+@)", r"\1<redacted>@", out, flags=re.IGNORECASE)
    out = re.sub(r"eyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{8,}", "<jwt>", out)
    out = re.sub(r"([?&](?:code|state|token|nonce|csrf|login_hint)=)[^&\s]+", r"\1<redacted>", out, flags=re.IGNORECASE)
    return " ".join(out.split())[:360]

def patch_tls_transport(tls_py: Path) -> None:
    if not tls_py.is_file():
        return
    if host_session_py_src and Path(host_session_py_src).is_file():
        shutil.copy2(host_session_py_src, tls_py.parent / "cpr_host_proxy_session.py")
    src = tls_py.read_text(encoding="utf-8")
    if "_cpr_curl_options" in src:
        return
    helper = (
        "from urllib.parse import urljoin, urlparse\n"
        "import os as _cpr_os\n"
        "def _cpr_curl_options(proxy_url=None):\n"
        "    family = str(_cpr_os.environ.get('CURL_CFFI_IP_FAMILY', '')).strip()\n"
        "    if family not in ('4', '6'):\n"
        "        return None\n"
        "    if family == '4' and proxy_url:\n"
        "        try:\n"
        "            host = urlparse(str(proxy_url)).hostname or ''\n"
        "            if ':' in host:\n"
        "                return None\n"
        "        except Exception:\n"
        "            pass\n"
        "    try:\n"
        "        from curl_cffi import CurlOpt as _co\n"
        "        opt = _co.IPRESOLVE\n"
        "    except Exception:\n"
        "        try:\n"
        "            from curl_cffi.const import CurlOpt as _co\n"
        "            opt = _co.IPRESOLVE\n"
        "        except Exception:\n"
        "            opt = 113\n"
        "    return {opt: 1 if family == '4' else 2}\n"
    )
    anchor_imp = "from urllib.parse import urljoin, urlparse"
    if anchor_imp in src:
        src = src.replace(anchor_imp, helper, 1)
    anchor_cfg = "        requested_profile = impersonate or \"chrome146\""
    if anchor_cfg in src:
        bridge_hook = (
            "        requested_profile = impersonate or \"chrome146\"\n"
            "        _b_port = int(_cpr_os.environ.get('CPR_ONBOARD_HOST_BRIDGE_PORT', '0') or '0')\n"
            "        _b_tok = str(_cpr_os.environ.get('CPR_ONBOARD_HOST_BRIDGE_TOKEN', '')).strip()\n"
            "        if _b_port > 0 and _b_tok:\n"
            "            _b_dir = str(Path(__file__).resolve().parent)\n"
            "            if _b_dir not in sys.path:\n"
            "                sys.path.insert(0, _b_dir)\n"
            "            from cpr_host_proxy_session import CprHostProxySession\n"
            "            self.session = CprHostProxySession(_b_port, _b_tok)\n"
            "            self.impersonate = requested_profile\n"
            "            return"
        )
        src = src.replace(anchor_cfg, bridge_hook, 1)
    anchor_sess = "                self.session = requests.Session(**session_options)"
    if anchor_sess in src:
        src = src.replace(
            anchor_sess,
            "                _cpr_opts = _cpr_curl_options(self.proxy)\n"
            "                if _cpr_opts:\n"
            "                    session_options['curl_options'] = _cpr_opts\n"
            "                self.session = requests.Session(**session_options)",
            1,
        )
    anchor_probe = "            session = requests.Session(impersonate=profile, proxy=None)"
    if anchor_probe in src:
        src = src.replace(
            anchor_probe,
            "            _cpr_opts = _cpr_curl_options(None)\n"
            "            session = requests.Session(impersonate=profile, proxy=None, **({'curl_options': _cpr_opts} if _cpr_opts else {}))",
            1,
        )
    tls_py.write_text(src, encoding="utf-8")

def patch_direct_oauth(script_path: Path) -> None:
    src = script_path.read_text(encoding="utf-8")
    # 1) Best-effort non-secret error detail capture before protocolDiagnostic.fail
    err_marker = "run().catch((error) => {\n  protocolDiagnostic.fail(error);"
    if err_marker in src:
        err_hook = (
            "run().catch((error) => {\n"
            "  try {\n"
            "    const p = process.env.CPR_ONBOARD_ERR_DETAIL;\n"
            "    if (p) {\n"
            "      const code = error && error.code ? String(error.code) : '';\n"
            "      const msg = error && error.message ? String(error.message) : String(error || '');\n"
            "      const line = code && !msg.includes(code) ? `${code}: ${msg}` : msg;\n"
            "      process.stderr.write(line.slice(0, 600));\n"
            "    }\n"
            "  } catch {}\n"
            "  protocolDiagnostic.fail(error);"
        )
        src = src.replace(err_marker, err_hook, 1)

    # 1b) In web_legacy mode too: if OpenAI defaults to /email-verification on a password+2FA
    # account, try switching once to /log-in/password before falling back to email_otp_required.
    web_resolve_marker = (
        "  authPage = await resolveCodexLoginPage(client, authPage, {authBase, email, deviceId},\n"
        "    {createSentinelHeaders, authJsonStep, getContinueUrl});"
    )
    if web_resolve_marker in src:
        src = src.replace(
            web_resolve_marker,
            web_resolve_marker + "\n"
            "  if (password && isEmailVerificationPage(authPage.finalUrl)) {\n"
            "    const _cprPwPage = await client.follow(`${authBase}/log-in/password`, { referer: authPage.finalUrl });\n"
            "    if (isPasswordLoginPage(_cprPwPage.finalUrl)) authPage = _cprPwPage;\n"
            "  }",
            1,
        )

    # 2) Direct auth.openai.com/oauth/authorize flow (skips GET https://chatgpt.com/ completely)
    if login_flow == "direct_oauth" and direct_mjs_src and Path(direct_mjs_src).is_file():
        shutil.copy2(direct_mjs_src, script_path.parent / "cpr_direct_oauth.mjs")
        imp_marker = 'import {resolveCodexLoginPage} from "./openai_codex_login.mjs";'
        prep_marker = '    await transport.prepareProxy(proxyTemplate, `${chatgptBase}/`);'
        loop_marker = '      if (!email) throw new Error("Email is required");\n\n      console.log("[1/5] Start ChatGPT web login");'
        if imp_marker in src and prep_marker in src and loop_marker in src:
            src = src.replace(
                imp_marker,
                imp_marker + '\nimport {runDirectCodexOauth} from "./cpr_direct_oauth.mjs";',
                1,
            )
            src = src.replace(
                prep_marker,
                '    await transport.configure(proxyTemplate || null, { force: true });',
                1,
            )
            direct_branch = (
                '      if (!email) throw new Error("Email is required");\n'
                '      if (!args.webOnly) {\n'
                '        codex = await runDirectCodexOauth(client, {\n'
                '          authBase,\n'
                '          email,\n'
                '          rl,\n'
                '          password: process.env.CHATGPT_LOGIN_PASSWORD || "",\n'
                '          totpSecret: process.env.CHATGPT_TOTP_SECRET || "",\n'
                '          codexClientId: codexOptions.codexClientId,\n'
                '          codexRedirectUri: codexOptions.codexRedirectUri,\n'
                '        }, {\n'
                '          protocolDiagnostic,\n'
                '          createSentinelHeaders,\n'
                '          authJsonStep,\n'
                '          getContinueUrl,\n'
                '          verifyPassword,\n'
                '          completeTotpMfaIfNeeded,\n'
                '          completeAccountProfileIfNeeded,\n'
                '          isPasswordLoginPage,\n'
                '          isEmailVerificationPage,\n'
                '          isAuthLoginPage,\n'
                '          isLocalCallback,\n'
                '          isPhoneBindingRequired,\n'
                '          extractFirstSessionId,\n'
                '          observeProtocolResponse,\n'
                '          assertOk,\n'
                '        });\n'
                '        break;\n'
                '      }\n\n'
                '      console.log("[1/5] Start ChatGPT web login");'
            )
            src = src.replace(loop_marker, direct_branch, 1)

    script_path.write_text(src, encoding="utf-8")

script = prepare_codex_runtime(tosub2_root, work_dir)
try:
    patch_direct_oauth(script)
    patch_tls_transport(script.parent / "tls_transport.py")
except Exception:
    pass

cmd = [
    node_bin,
    str(script),
    "--email", email,
    "--output-mode", "sub2api",
    "--sub2api-out", str(out_path),
    "--sub2api-name", account_name,
]
if proxy_url:
    cmd.extend(["--proxy", proxy_url])

proc = subprocess.run(
    cmd,
    cwd=str(work_dir),
    stdin=subprocess.DEVNULL,
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
    check=False,
)
if out_path.is_file():
    sys.exit(0)
raw_err = (proc.stderr or proc.stdout).decode("utf-8", errors="replace").strip()
clean_err = redact(raw_err)
if clean_err:
    try:
        err_detail_path.write_text(clean_err, encoding="utf-8")
    except Exception:
        pass
    sys.stderr.write(clean_err)
sys.exit(proc.returncode or 1)
"#;

const PREFLIGHT_PY: &str = r#"
import base64, hashlib, json, os, re, secrets, sys, time
from urllib.parse import urlencode, urljoin, urlparse
from curl_cffi import requests

try:
    from curl_cffi import CurlOpt as _CurlOpt
except Exception:
    try:
        from curl_cffi.const import CurlOpt as _CurlOpt
    except Exception:
        _CurlOpt = None

payload = json.loads(sys.stdin.read() or "{}")
proxies = payload.get("proxies") or [""]
mode = str(payload.get("loginFlowMode") or "direct_oauth")
force_ipv4 = bool(payload.get("forceIpv4", True))
profiles = ("chrome146", "chrome145", "chrome142", "chrome136", "chrome")

def redact_err(msg: str) -> str:
    out = re.sub(r"((?:https?|socks5h?)://)([^/\s@]+@)", r"\1<redacted>@", str(msg or ""), flags=re.I)
    return " ".join(out.split())[:200]

def build_direct_url() -> str:
    verifier = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii").rstrip("=")
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).decode("ascii").rstrip("=")
    state = secrets.token_hex(16)
    qs = urlencode({
        "response_type": "code",
        "client_id": "app_EMoamEEZ73f0CkXaXp7hrann",
        "redirect_uri": "http://localhost:1455/auth/callback",
        "scope": "openid profile email offline_access",
        "state": state,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "id_token_add_organizations": "true",
        "codex_cli_simplified_flow": "true",
        "originator": "codex_cli_rs",
        "prompt": "login",
    })
    return f"https://auth.openai.com/oauth/authorize?{qs}"

def is_cf_block(resp) -> bool:
    status = int(resp.status_code)
    headers = {str(k).lower(): str(v) for k, v in resp.headers.items()}
    mitigated = headers.get("cf-mitigated") or headers.get("x-cf-mitigated") or ""
    if "challenge" in mitigated.lower():
        return True
    body = bytes(resp.content or b"")[:100000].decode("utf-8", errors="ignore")
    chal = bool(re.search(r"Just a moment|cdn-cgi|challenge-platform|cf-challenge", body, re.I))
    if status == 403 and ("text/html" in headers.get("content-type", "").lower() or chal):
        return True
    return status in (400, 409) and chal

def open_session(proxy_url: str):
    opts = {}
    if force_ipv4 and _CurlOpt is not None:
        skip_v4 = False
        if proxy_url:
            try:
                if ":" in (urlparse(proxy_url).hostname or ""):
                    skip_v4 = True
            except Exception:
                pass
        if not skip_v4:
            opts = {_CurlOpt.IPRESOLVE: 1}
    last_err = None
    for prof in profiles:
        try:
            kwargs = {"impersonate": prof}
            if proxy_url:
                kwargs["proxy"] = proxy_url
            if opts:
                kwargs["curl_options"] = opts
            return requests.Session(**kwargs)
        except Exception as exc:
            last_err = exc
            if "impersonat" not in str(exc).lower():
                raise
    raise last_err

results = []
for raw_proxy in proxies[:10]:
    p = str(raw_proxy or "").strip()
    t0 = time.monotonic()
    sess = None
    try:
        sess = open_session(p)
        url = build_direct_url() if mode == "direct_oauth" else "https://chatgpt.com/"
        resp = None
        landed = url
        hops = 5 if mode == "direct_oauth" else 1
        for _ in range(hops):
            resp = sess.get(
                url,
                timeout=12,
                allow_redirects=False,
                headers={"accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"},
            )
            landed = url
            if is_cf_block(resp):
                break
            if resp.status_code in (301, 302, 303, 307, 308):
                loc = resp.headers.get("location")
                if not loc:
                    break
                nxt = urljoin(url, loc)
                if mode == "direct_oauth" and urlparse(nxt).netloc != "auth.openai.com":
                    landed = nxt
                    break
                url = nxt
                continue
            break
        ms = int((time.monotonic() - t0) * 1000)
        status = int(resp.status_code) if resp is not None else 0
        blocked = is_cf_block(resp) if resp is not None else False
        landed_path = urlparse(landed).path or "/"
        ok = (not blocked) and (200 <= status < 400)
        if blocked:
            msg = f"触发风控校验（HTTP {status}，路径 {landed_path}）"
        elif ok:
            msg = f"连通正常（HTTP {status}，到达 {landed_path}）"
        else:
            msg = f"上游返回异常（HTTP {status}，路径 {landed_path}）"
        results.append({
            "ok": ok,
            "blocked": blocked,
            "status": status,
            "latencyMs": ms,
            "landedPath": landed_path,
            "message": msg,
            "usedCurlCffi": True,
        })
    except Exception as exc:
        ms = int((time.monotonic() - t0) * 1000)
        results.append({
            "ok": False,
            "blocked": False,
            "status": None,
            "latencyMs": ms,
            "landedPath": None,
            "message": f"连接失败：{redact_err(exc)}",
            "usedCurlCffi": True,
        })
    finally:
        if sess is not None:
            try:
                sess.close()
            except Exception:
                pass

sys.stdout.write(json.dumps(results, ensure_ascii=False))
"#;

const SELFCHECK_PY: &str = r#"
import os, subprocess, sys
from pathlib import Path

import curl_cffi  # noqa: F401
rt = Path(os.getcwd())
sys.path.insert(0, str(rt))
from openai_codex_oauth_adapter import prepare_codex_runtime
import tempfile

tosub2_root = Path(os.environ["TOSUB2_ROOT"])
node_bin = os.environ["NODE_EXECUTABLE"]
if not (tosub2_root / "src" / "protocol-login.mjs").is_file():
    sys.stderr.write("missing tosub2/src/protocol-login.mjs")
    sys.exit(3)
with tempfile.TemporaryDirectory(prefix="cpr-onboard-check-") as tmp:
    prepare_codex_runtime(tosub2_root, Path(tmp))
ver = subprocess.run([node_bin, "--version"], capture_output=True, text=True, check=False)
if ver.returncode != 0:
    sys.stderr.write(ver.stderr or "node executable check failed")
    sys.exit(4)
print(f"ok node={ver.stdout.strip()} curl_cffi={getattr(curl_cffi, '__version__', 'ok')}")
"#;

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeStatus {
    pub state: String,
    pub version: String,
    pub message: String,
    pub downloaded_bytes: u64,
    pub total_bytes: u64,
    pub runtime_dir: Option<String>,
    pub supported: bool,
}

pub struct BuiltinRuntimeManager {
    root: PathBuf,
    status: Mutex<RuntimeStatus>,
    last_attempt_proxy: Mutex<Option<String>>,
    preparing: AtomicBool,
    retry_after_ms: AtomicU64,
}

impl BuiltinRuntimeManager {
    pub fn new() -> Arc<Self> {
        Self::with_root(std::env::temp_dir().join("cpr-onboard-reauth-runtime"))
    }

    pub fn with_root(root: PathBuf) -> Arc<Self> {
        let supported = is_supported_platform();
        let ready = Self::ready_dir_for(&root);
        let initial = if !supported {
            RuntimeStatus {
                state: "unavailable".into(),
                version: PINNED_RUNTIME_VERSION.into(),
                message: "内置 2FA 便携引擎当前仅支持 Linux x86_64；当前平台可配置外部 Worker 或使用手工授权".into(),
                downloaded_bytes: 0,
                total_bytes: 0,
                runtime_dir: None,
                supported: false,
            }
        } else if is_ready_dir(&ready) {
            RuntimeStatus {
                state: "ready".into(),
                version: PINNED_RUNTIME_VERSION.into(),
                message: "内置 2FA 无浏览器引擎就绪".into(),
                downloaded_bytes: 0,
                total_bytes: 0,
                runtime_dir: Some(ready.display().to_string()),
                supported: true,
            }
        } else {
            RuntimeStatus {
                state: "idle".into(),
                version: PINNED_RUNTIME_VERSION.into(),
                message: "内置 2FA 引擎待首次自动准备（约 75 MB，仅首次下载）".into(),
                downloaded_bytes: 0,
                total_bytes: 0,
                runtime_dir: None,
                supported: true,
            }
        };
        Arc::new(Self {
            root,
            status: Mutex::new(initial),
            last_attempt_proxy: Mutex::new(None),
            preparing: AtomicBool::new(false),
            retry_after_ms: AtomicU64::new(0),
        })
    }

    fn ready_dir_for(root: &Path) -> PathBuf {
        root.join(format!("{PINNED_RUNTIME_VERSION}-linux-amd64"))
    }

    pub fn ready_dir(&self) -> PathBuf {
        Self::ready_dir_for(&self.root)
    }

    pub fn status(&self) -> RuntimeStatus {
        let ready = self.ready_dir();
        let mut st = self
            .status
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if st.supported
            && st.state != "ready"
            && !self.preparing.load(Ordering::Acquire)
            && is_ready_dir(&ready)
        {
            st.state = "ready".into();
            st.message = "内置 2FA 无浏览器引擎就绪".into();
            st.runtime_dir = Some(ready.display().to_string());
        }
        st
    }

    fn update_status(&self, f: impl FnOnce(&mut RuntimeStatus)) {
        let mut st = self.status.lock().unwrap_or_else(|e| e.into_inner());
        f(&mut st);
    }

    /// 异步触发内置运行包准备（下载 + SHA-256 校验 + 解压 + 自检），不阻塞调用方
    pub fn ensure_background(self: &Arc<Self>, proxy_url: Option<String>, force: bool) {
        if !is_supported_platform() {
            return;
        }
        let ready = self.ready_dir();
        if is_ready_dir(&ready) {
            self.update_status(|st| {
                st.state = "ready".into();
                st.message = "内置 2FA 无浏览器引擎就绪".into();
                st.runtime_dir = Some(ready.display().to_string());
            });
            return;
        }
        let normalized_proxy = proxy_url
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let proxy_changed = {
            let last = self
                .last_attempt_proxy
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            *last != normalized_proxy
        };
        if !force && !proxy_changed && now_ms() < self.retry_after_ms.load(Ordering::Acquire) {
            return;
        }
        if self
            .preparing
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        {
            let mut last = self
                .last_attempt_proxy
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            *last = normalized_proxy.clone();
        }
        self.update_status(|st| {
            st.state = "preparing".into();
            st.message = "正在连接 GitHub 下载内置 2FA 引擎（约 75 MB，仅首次）…".into();
            st.downloaded_bytes = 0;
            st.total_bytes = 0;
        });

        let mgr = Arc::clone(self);
        tokio::spawn(async move {
            let res = mgr.prepare_inner(normalized_proxy.as_deref()).await;
            match res {
                Ok(dir) => {
                    mgr.retry_after_ms.store(0, Ordering::Release);
                    mgr.update_status(|st| {
                        st.state = "ready".into();
                        st.message = "内置 2FA 无浏览器引擎就绪".into();
                        st.runtime_dir = Some(dir.display().to_string());
                    });
                }
                Err(msg) => {
                    mgr.retry_after_ms
                        .store(now_ms().saturating_add(RETRY_BACKOFF_MS), Ordering::Release);
                    mgr.update_status(|st| {
                        st.state = "unavailable".into();
                        st.message = msg;
                    });
                }
            }
            mgr.preparing.store(false, Ordering::Release);
        });
    }

    /// 对已就绪目录执行真实自检（验证 python + curl_cffi + node + tosub2 布局）
    pub async fn verify_ready_dir(&self) -> Result<String, String> {
        let dir = self.ready_dir();
        if !is_ready_dir(&dir) {
            return Err("内置 2FA 引擎尚未准备完成".into());
        }
        run_dir_self_check(&dir).await
    }

    async fn prepare_inner(&self, proxy_url: Option<&str>) -> Result<PathBuf, String> {
        let ready = self.ready_dir();
        if is_ready_dir(&ready) {
            return Ok(ready);
        }
        fs::create_dir_all(&self.root).map_err(|e| format!("创建内置引擎目录失败：{e}"))?;

        let archive_path = self
            .root
            .join(format!(".download-{}.tar.gz", Uuid::new_v4()));
        let _archive_guard = FileRemoveGuard(archive_path.clone());

        let mut builder = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(20))
            .timeout(Duration::from_secs(300))
            .user_agent("cpr-onboard/0.1");
        if let Some(p) = proxy_url.map(str::trim).filter(|s| !s.is_empty()) {
            let proxy = reqwest::Proxy::all(p).map_err(|e| format!("下载代理地址无效：{e}"))?;
            builder = builder.proxy(proxy);
        }
        let client = builder
            .build()
            .map_err(|e| format!("初始化 HTTP 下载客户端失败：{e}"))?;

        let resp = client
            .get(PINNED_LINUX_AMD64_URL)
            .send()
            .await
            .map_err(|e| {
                format!(
                    "下载内置 2FA 引擎失败（若服务器直连 GitHub 受限，可在「设置」填写登录/下载代理后重试）：{e}"
                )
            })?;
        if !resp.status().is_success() {
            return Err(format!(
                "下载内置 2FA 引擎返回 HTTP {}，请稍后重试",
                resp.status()
            ));
        }
        let total = resp.content_length().unwrap_or(0);
        if total > MAX_ARCHIVE_BYTES {
            return Err("内置运行包体积超出安全上限".into());
        }
        self.update_status(|st| {
            st.total_bytes = total;
            st.downloaded_bytes = 0;
        });

        let mut file =
            File::create(&archive_path).map_err(|e| format!("创建临时下载文件失败：{e}"))?;
        let mut hasher = DigestContext::new(&SHA256);
        let mut downloaded: u64 = 0;
        let mut last_report: u64 = 0;
        let mut stream = resp.bytes_stream();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|e| format!("下载内置 2FA 引擎中断：{e}"))?;
            downloaded = downloaded.saturating_add(chunk.len() as u64);
            if downloaded > MAX_ARCHIVE_BYTES {
                return Err("下载体积超出安全上限".into());
            }
            file.write_all(&chunk)
                .map_err(|e| format!("写入运行包文件失败：{e}"))?;
            hasher.update(&chunk);
            if downloaded.saturating_sub(last_report) >= 256 * 1024
                || (total > 0 && downloaded >= total)
            {
                last_report = downloaded;
                self.update_status(|st| {
                    st.downloaded_bytes = downloaded;
                    if total > 0 {
                        let pct = ((downloaded as f64 / total as f64) * 100.0).min(100.0);
                        st.message = format!(
                            "正在下载内置 2FA 引擎：{:.1} / {:.1} MB ({pct:.0}%)",
                            downloaded as f64 / (1024.0 * 1024.0),
                            total as f64 / (1024.0 * 1024.0),
                        );
                    } else {
                        st.message = format!(
                            "正在下载内置 2FA 引擎：{:.1} MB…",
                            downloaded as f64 / (1024.0 * 1024.0),
                        );
                    }
                });
            }
        }
        file.flush().map_err(|e| format!("落盘运行包失败：{e}"))?;
        drop(file);

        let actual_sha = hex_encode(hasher.finish().as_ref());
        if actual_sha != PINNED_LINUX_AMD64_SHA256 {
            return Err(format!(
                "内置 2FA 引擎 SHA-256 校验失败（预期 {}…，实际 {}…）",
                &PINNED_LINUX_AMD64_SHA256[..12],
                &actual_sha[..12]
            ));
        }

        self.update_status(|st| {
            st.message = "校验通过，正在解压并自检内置 2FA 引擎…".into();
        });

        let stage_dir = self.root.join(format!(".prepare-{}", Uuid::new_v4()));
        let stage_guard = DirRemoveGuard(stage_dir.clone());
        fs::create_dir_all(&stage_dir).map_err(|e| format!("创建解压临时目录失败：{e}"))?;

        let archive_clone = archive_path.clone();
        let stage_clone = stage_dir.clone();
        tokio::task::spawn_blocking(move || extract_tar_gz_safe(&archive_clone, &stage_clone))
            .await
            .map_err(|e| format!("解压任务异常：{e}"))??;

        // 执行完整运行包自检（python + curl_cffi + node + tosub2 布局）
        run_dir_self_check(&stage_dir).await?;

        fs::write(
            stage_dir.join("ready"),
            format!("{PINNED_LINUX_AMD64_SHA256}\n"),
        )
        .map_err(|e| format!("写入就绪标记失败：{e}"))?;

        if let Err(err) = fs::rename(&stage_dir, &ready)
            && !is_ready_dir(&ready)
        {
            return Err(format!("激活内置 2FA 引擎目录失败：{err}"));
        }
        stage_guard.disarm();
        Ok(ready)
    }

    /// 使用内置 2FA 便携引擎执行一次无浏览器 OpenAI Codex OAuth 登录
    #[allow(clippy::too_many_arguments)]
    pub async fn run_login(
        self: &Arc<Self>,
        email: &str,
        account_name: &str,
        password: &str,
        totp_secret: &str,
        proxy_url: Option<&str>,
        opts: LoginRunOptions<'_>,
    ) -> Result<WorkerLoginOutcome, PluginFault> {
        if !is_supported_platform() {
            return Err(fault(
                "当前平台不支持内置 Linux x86_64 2FA 引擎，请配置外部 Worker 或点击「手工授权」",
            ));
        }
        let dir = self.ready_dir();
        if !is_ready_dir(&dir) {
            self.ensure_background(proxy_url.map(str::to_owned), false);
            let st = self.status();
            return Err(fault(format!(
                "内置 2FA 引擎尚未就绪（{}），请等待顶部状态变为「就绪」后再点一键上号",
                st.message
            )));
        }
        run_login_in_dir(
            &self.root,
            &dir,
            email,
            account_name,
            password,
            totp_secret,
            proxy_url,
            opts,
        )
        .await
    }

    /// 预检登录代理池连通性：内置引擎就绪时复用真实 curl_cffi 浏览器指纹（支持强制 IPv4）；
    /// 否则回退到基础 HTTP 连通性探测（明确标注未加载 curl_cffi 指纹）。
    pub async fn preflight_proxies(
        &self,
        proxies: &[String],
        login_flow_mode: &str,
        force_ipv4: bool,
    ) -> Result<Vec<ProxyPreflightItem>, PluginFault> {
        let targets: Vec<String> = if proxies.is_empty() {
            vec![String::new()]
        } else {
            proxies.iter().take(10).cloned().collect()
        };
        let mode = if login_flow_mode == LOGIN_FLOW_WEB_LEGACY {
            LOGIN_FLOW_WEB_LEGACY
        } else {
            LOGIN_FLOW_DIRECT_OAUTH
        };
        let dir = self.ready_dir();
        if is_supported_platform() && is_ready_dir(&dir) {
            return preflight_with_curl_cffi(&dir, &targets, mode, force_ipv4).await;
        }
        Ok(preflight_with_reqwest(&targets, mode).await)
    }
}

/// 通过 CPR 官方 `host.http.proxy` 通道预检 CPR 托管代理（自动使用 CPR 内部保存的账密，无需用户填写）
pub async fn preflight_cpr_host_proxies(
    host: &HostClient,
    proxies: &[CprProxy],
    login_flow_mode: &str,
) -> Vec<ProxyPreflightItem> {
    let mode = if login_flow_mode == LOGIN_FLOW_WEB_LEGACY {
        LOGIN_FLOW_WEB_LEGACY
    } else {
        LOGIN_FLOW_DIRECT_OAUTH
    };
    let mut out = Vec::with_capacity(proxies.len().min(6));
    for proxy in proxies.iter().take(6) {
        let display = format!(
            "CPR 代理「{}」({})",
            proxy.name,
            mask_proxy_for_display(&proxy.endpoint)
        );
        let started = Instant::now();
        let probe_url = if mode == LOGIN_FLOW_WEB_LEGACY {
            "https://chatgpt.com/".to_owned()
        } else {
            let state = Uuid::new_v4().simple().to_string();
            let verifier = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
            let mut h = DigestContext::new(&SHA256);
            h.update(verifier.as_bytes());
            let digest = h.finish();
            let challenge = crate::host_proxy_bridge::b64_encode(digest.as_ref())
                .replace('+', "-")
                .replace('/', "_")
                .trim_end_matches('=')
                .to_owned();
            format!(
                "https://auth.openai.com/oauth/authorize?response_type=code&client_id=app_EMoamEEZ73f0CkXaXp7hrann&redirect_uri=http%3A%2F%2Flocalhost%3A1455%2Fauth%2Fcallback&scope=openid+profile+email+offline_access&state={state}&code_challenge={challenge}&code_challenge_method=S256&id_token_add_organizations=true&codex_cli_simplified_flow=true&originator=codex_cli_rs&prompt=login"
            )
        };
        let mut cur_url = probe_url;
        let max_hops = if mode == LOGIN_FLOW_DIRECT_OAUTH {
            5
        } else {
            1
        };
        let mut final_item: Option<ProxyPreflightItem> = None;

        for _ in 0..max_hops {
            let req = ProxyHttpRequest {
                proxy_id: proxy.id.clone(),
                request: HostHttpReq {
                    method: "GET".into(),
                    url: cur_url.clone(),
                    headers: vec![
                        (
                            "user-agent".into(),
                            b"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36".to_vec(),
                        ),
                        (
                            "accept".into(),
                            b"text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8".to_vec(),
                        ),
                        ("accept-encoding".into(), b"identity".to_vec()),
                    ],
                },
            };
            match host.proxy_http(req, Vec::new()).await {
                Ok(resp) => {
                    let status = resp.status;
                    let mut cf_mit = String::new();
                    let mut loc: Option<String> = None;
                    let mut ctype = String::new();
                    for (k, v) in &resp.headers {
                        let kl = k.to_ascii_lowercase();
                        if kl == "cf-mitigated" || kl == "x-cf-mitigated" {
                            cf_mit = String::from_utf8_lossy(v).to_ascii_lowercase();
                        } else if kl == "location" {
                            loc = Some(String::from_utf8_lossy(v).into_owned());
                        } else if kl == "content-type" {
                            ctype = String::from_utf8_lossy(v).to_ascii_lowercase();
                        }
                    }
                    let body_bytes = resp.body.collect(128 * 1024).await.unwrap_or_default();
                    let body_str = String::from_utf8_lossy(&body_bytes);
                    let chal_body = body_str.contains("Just a moment")
                        || body_str.contains("cdn-cgi")
                        || body_str.contains("challenge-platform");
                    let blocked = cf_mit.contains("challenge")
                        || (status == 403 && (ctype.contains("text/html") || chal_body))
                        || ((status == 400 || status == 409) && chal_body);
                    let landed_path = url::Url::parse(&cur_url)
                        .ok()
                        .map(|u| u.path().to_owned())
                        .unwrap_or_else(|| "/".to_owned());

                    if !blocked
                        && matches!(status, 301 | 302 | 303 | 307 | 308)
                        && let Some(next_loc) = loc
                        && let Ok(base) = url::Url::parse(&cur_url)
                        && let Ok(next_u) = base.join(&next_loc)
                        && (mode != LOGIN_FLOW_DIRECT_OAUTH
                            || next_u.host_str() == Some("auth.openai.com"))
                    {
                        cur_url = next_u.to_string();
                        final_item = Some(ProxyPreflightItem {
                            proxy_display: display.clone(),
                            is_direct: false,
                            ok: true,
                            blocked: false,
                            status: Some(status),
                            latency_ms: started.elapsed().as_millis() as u64,
                            landed_path: Some(next_u.path().to_owned()),
                            message: format!(
                                "CPR 宿主通道连通正常（HTTP {status}，跳转 {}）",
                                next_u.path()
                            ),
                            used_curl_cffi: false,
                        });
                        continue;
                    }

                    let ok = !blocked && (200..400).contains(&status);
                    let msg = if blocked {
                        format!(
                            "CPR 宿主通道触发风控（HTTP {status}，路径 {landed_path}）；如需 Chrome TLS 指纹请在上方代理池填完整地址"
                        )
                    } else if ok {
                        format!("CPR 宿主通道连通正常（HTTP {status}，到达 {landed_path}）")
                    } else {
                        format!("CPR 宿主通道返回 HTTP {status}（路径 {landed_path}）")
                    };
                    final_item = Some(ProxyPreflightItem {
                        proxy_display: display.clone(),
                        is_direct: false,
                        ok,
                        blocked,
                        status: Some(status),
                        latency_ms: started.elapsed().as_millis() as u64,
                        landed_path: Some(landed_path),
                        message: msg,
                        used_curl_cffi: false,
                    });
                    break;
                }
                Err(e) => {
                    final_item = Some(ProxyPreflightItem {
                        proxy_display: display.clone(),
                        is_direct: false,
                        ok: false,
                        blocked: false,
                        status: None,
                        latency_ms: started.elapsed().as_millis() as u64,
                        landed_path: None,
                        message: format!("CPR 宿主通道连接失败：{}", e.message),
                        used_curl_cffi: false,
                    });
                    break;
                }
            }
        }

        if let Some(item) = final_item {
            out.push(item);
        }
    }
    out
}

async fn preflight_with_curl_cffi(
    dir: &Path,
    targets: &[String],
    mode: &str,
    force_ipv4: bool,
) -> Result<Vec<ProxyPreflightItem>, PluginFault> {
    let python_bin = dir.join("python");
    let payload = serde_json::to_vec(&json!({
        "proxies": targets,
        "loginFlowMode": mode,
        "forceIpv4": force_ipv4,
    }))
    .unwrap_or_default();

    let mut child = Command::new(&python_bin)
        .arg("-c")
        .arg(PREFLIGHT_PY)
        .current_dir(dir)
        .env_clear()
        .env("PATH", SAFE_PATH_ENV)
        .env("LANG", "C.UTF-8")
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .env("PYTHONUNBUFFERED", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| fault(format!("启动代理预检进程失败：{e}")))?;

    if let Some(mut stdin) = child.stdin.take() {
        use tokio::io::AsyncWriteExt;
        let _ = stdin.write_all(&payload).await;
        let _ = stdin.shutdown().await;
    }

    let output = tokio::time::timeout(
        Duration::from_secs(PREFLIGHT_TIMEOUT_SECS),
        child.wait_with_output(),
    )
    .await
    .map_err(|_| fault(format!("代理池预检超时（>{PREFLIGHT_TIMEOUT_SECS}s）")))?
    .map_err(|e| fault(format!("等待代理预检结果失败：{e}")))?;

    if !output.status.success() {
        let err = String::from_utf8_lossy(&output.stderr);
        return Err(fault(format!(
            "代理池预检异常：{}",
            err.trim().chars().take(200).collect::<String>()
        )));
    }

    let raw_items: Vec<Value> = serde_json::from_slice(&output.stdout)
        .map_err(|e| fault(format!("解析代理预检结果失败：{e}")))?;

    let mut out = Vec::with_capacity(targets.len());
    for (idx, proxy) in targets.iter().enumerate() {
        let item = raw_items.get(idx);
        let is_direct = proxy.trim().is_empty();
        let display = if is_direct {
            "服务器直连".to_owned()
        } else {
            mask_proxy_for_display(proxy)
        };
        out.push(ProxyPreflightItem {
            proxy_display: display,
            is_direct,
            ok: item.and_then(|v| v["ok"].as_bool()).unwrap_or(false),
            blocked: item.and_then(|v| v["blocked"].as_bool()).unwrap_or(false),
            status: item
                .and_then(|v| v["status"].as_u64())
                .and_then(|n| u16::try_from(n).ok()),
            latency_ms: item.and_then(|v| v["latencyMs"].as_u64()).unwrap_or(0),
            landed_path: item
                .and_then(|v| v["landedPath"].as_str())
                .map(str::to_owned),
            message: item
                .and_then(|v| v["message"].as_str())
                .unwrap_or("无预检结果")
                .to_owned(),
            used_curl_cffi: true,
        });
    }
    Ok(out)
}

async fn preflight_with_reqwest(targets: &[String], mode: &str) -> Vec<ProxyPreflightItem> {
    let probe_url = if mode == LOGIN_FLOW_WEB_LEGACY {
        "https://chatgpt.com/"
    } else {
        "https://auth.openai.com/log-in"
    };
    let mut out = Vec::with_capacity(targets.len());
    for proxy in targets {
        let is_direct = proxy.trim().is_empty();
        let display = if is_direct {
            "服务器直连".to_owned()
        } else {
            mask_proxy_for_display(proxy)
        };
        let started = Instant::now();
        let mut builder = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(8))
            .timeout(Duration::from_secs(12))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36");
        if !is_direct {
            match reqwest::Proxy::all(proxy) {
                Ok(p) => builder = builder.proxy(p),
                Err(e) => {
                    out.push(ProxyPreflightItem {
                        proxy_display: display,
                        is_direct,
                        ok: false,
                        blocked: false,
                        status: None,
                        latency_ms: started.elapsed().as_millis() as u64,
                        landed_path: None,
                        message: format!("代理格式无效：{e}"),
                        used_curl_cffi: false,
                    });
                    continue;
                }
            }
        }
        let client = match builder.build() {
            Ok(c) => c,
            Err(e) => {
                out.push(ProxyPreflightItem {
                    proxy_display: display,
                    is_direct,
                    ok: false,
                    blocked: false,
                    status: None,
                    latency_ms: started.elapsed().as_millis() as u64,
                    landed_path: None,
                    message: format!("初始化检测客户端失败：{e}"),
                    used_curl_cffi: false,
                });
                continue;
            }
        };
        match client.get(probe_url).send().await {
            Ok(resp) => {
                let status = resp.status().as_u16();
                let cf_mit = resp
                    .headers()
                    .get("cf-mitigated")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let blocked = cf_mit.contains("challenge") || status == 403;
                let ok = !blocked && (200..400).contains(&status);
                let msg = if blocked {
                    format!(
                        "HTTP {status}（基础探针未含 curl_cffi 浏览器指纹，建议内置引擎就绪后再测）"
                    )
                } else if ok {
                    format!("基础连通正常（HTTP {status}，未含 curl_cffi 指纹）")
                } else {
                    format!("上游返回 HTTP {status}")
                };
                out.push(ProxyPreflightItem {
                    proxy_display: display,
                    is_direct,
                    ok,
                    blocked,
                    status: Some(status),
                    latency_ms: started.elapsed().as_millis() as u64,
                    landed_path: None,
                    message: msg,
                    used_curl_cffi: false,
                });
            }
            Err(e) => {
                out.push(ProxyPreflightItem {
                    proxy_display: display,
                    is_direct,
                    ok: false,
                    blocked: false,
                    status: None,
                    latency_ms: started.elapsed().as_millis() as u64,
                    landed_path: None,
                    message: format!("连接失败：{e}"),
                    used_curl_cffi: false,
                });
            }
        }
    }
    out
}

async fn run_dir_self_check(dir: &Path) -> Result<String, String> {
    let python_bin = dir.join("python");
    let node_bin = dir.join("node");
    let check = tokio::time::timeout(
        Duration::from_secs(30),
        Command::new(&python_bin)
            .arg("-c")
            .arg(SELFCHECK_PY)
            .current_dir(dir)
            .env_clear()
            .env("PATH", SAFE_PATH_ENV)
            .env("LANG", "C.UTF-8")
            .env("PYTHONDONTWRITEBYTECODE", "1")
            .env("PYTHONUNBUFFERED", "1")
            .env("TOSUB2_ROOT", dir.join("tosub2"))
            .env("TOSUB2_PYTHON", &python_bin)
            .env("NODE_EXECUTABLE", &node_bin)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .map_err(|_| "内置 2FA 引擎自检超时".to_owned())?
    .map_err(|e| format!("启动内置 2FA 引擎自检失败：{e}"))?;

    if !check.status.success() {
        let err = String::from_utf8_lossy(&check.stderr);
        return Err(format!(
            "内置 2FA 引擎自检未通过（退出码 {:?}）：{}",
            check.status.code(),
            err.trim().chars().take(240).collect::<String>()
        ));
    }
    Ok(String::from_utf8_lossy(&check.stdout).trim().to_owned())
}

#[allow(clippy::too_many_arguments)]
async fn run_login_in_dir(
    root: &Path,
    dir: &Path,
    email: &str,
    account_name: &str,
    password: &str,
    totp_secret: &str,
    proxy_url: Option<&str>,
    opts: LoginRunOptions<'_>,
) -> Result<WorkerLoginOutcome, PluginFault> {
    let task_dir = root.join(format!(".task-{}", Uuid::new_v4()));
    fs::create_dir_all(&task_dir).map_err(|e| fault(format!("创建登录临时工作目录失败：{e}")))?;
    let _task_guard = DirRemoveGuard(task_dir.clone());

    let out_path = task_dir.join("oauth.json");
    let diag_path = task_dir.join("diagnostic.json");
    let err_detail_path = task_dir.join("error_detail.txt");
    let direct_mjs_path = task_dir.join("cpr_direct_oauth.mjs");
    fs::write(&direct_mjs_path, DIRECT_OAUTH_MJS)
        .map_err(|e| fault(format!("写入直连 OAuth 补丁模块失败：{e}")))?;
    let host_session_py_path = task_dir.join("cpr_host_proxy_session.py");
    if opts.host_bridge.is_some() {
        fs::write(&host_session_py_path, HOST_PROXY_SESSION_PY)
            .map_err(|e| fault(format!("写入 CPR 宿主代理桥接模块失败：{e}")))?;
    }
    let python_bin = dir.join("python");
    let node_bin = dir.join("node");
    let login_flow = if opts.login_flow_mode == LOGIN_FLOW_WEB_LEGACY {
        LOGIN_FLOW_WEB_LEGACY
    } else {
        LOGIN_FLOW_DIRECT_OAUTH
    };

    let mut cmd = Command::new(&python_bin);
    cmd.arg("-c")
        .arg(RUNNER_PY)
        .current_dir(dir)
        .env_clear()
        .env("PATH", SAFE_PATH_ENV)
        .env("LANG", "C.UTF-8")
        .env("HOME", &task_dir)
        .env("TMPDIR", &task_dir)
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .env("PYTHONUNBUFFERED", "1")
        .env("TOSUB2_ROOT", dir.join("tosub2"))
        // Crucial: tls-transport.mjs spawns TOSUB2_PYTHON for curl_cffi TLS fingerprinting;
        // without this, env_clear() leaves system python3 without curl_cffi and aborts at `starting`.
        .env("TOSUB2_PYTHON", &python_bin)
        .env("NODE_EXECUTABLE", &node_bin)
        .env("CPR_ONBOARD_EMAIL", email.trim())
        .env(
            "CPR_ONBOARD_ACCOUNT_NAME",
            if account_name.trim().is_empty() {
                email.trim()
            } else {
                account_name.trim()
            },
        )
        .env("CPR_ONBOARD_OUT", &out_path)
        .env("CPR_ONBOARD_ERR_DETAIL", &err_detail_path)
        .env("CPR_ONBOARD_LOGIN_FLOW", login_flow)
        .env("CPR_ONBOARD_DIRECT_MJS_PATH", &direct_mjs_path)
        // Crucial: poxiao33/toSub2 reads CHATGPT_LOGIN_PASSWORD / CHATGPT_TOTP_SECRET / CHATGPT_PROXY_MAX_ATTEMPTS.
        .env("CHATGPT_LOGIN_PASSWORD", password)
        .env("CHATGPT_PROXY_MAX_ATTEMPTS", "1")
        .env("SUB2API_PROTOCOL_DIAGNOSTIC_PATH", &diag_path)
        .env("SUB2API_PROTOCOL_TASK_ID", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    if opts.force_ipv4 {
        cmd.env("CURL_CFFI_IP_FAMILY", "4");
    }
    if let Some((bridge_port, bridge_token)) = opts.host_bridge {
        cmd.env("CPR_ONBOARD_HOST_BRIDGE_PORT", bridge_port.to_string());
        cmd.env("CPR_ONBOARD_HOST_BRIDGE_TOKEN", bridge_token);
        cmd.env("CPR_ONBOARD_HOST_SESSION_PY_PATH", &host_session_py_path);
    }
    if !totp_secret.trim().is_empty() {
        cmd.env("CHATGPT_TOTP_SECRET", totp_secret.trim());
    }
    if let Some(p) = proxy_url.map(str::trim).filter(|s| !s.is_empty()) {
        cmd.env("CPR_ONBOARD_PROXY", p);
    }

    let output = tokio::time::timeout(Duration::from_secs(LOGIN_TIMEOUT_SECS), cmd.output())
        .await
        .map_err(|_| fault(format!("内置 2FA 引擎登录超时（>{LOGIN_TIMEOUT_SECS}s）")))?
        .map_err(|e| fault(format!("启动内置 2FA 引擎失败：{e}")))?;

    if out_path.is_file() {
        let raw = fs::read_to_string(&out_path)
            .map_err(|e| fault(format!("读取内置引擎输出凭据失败：{e}")))?;
        let doc: Value = serde_json::from_str(&raw)
            .map_err(|e| fault(format!("解析内置引擎输出 JSON 失败：{e}")))?;
        return Ok(WorkerLoginOutcome {
            callback_url: None,
            tokens: Some(doc),
            needs_human: false,
            message: "内置 2FA 引擎登录成功".into(),
        });
    }

    let diag_val = diag_path
        .is_file()
        .then(|| fs::read_to_string(&diag_path).ok())
        .flatten()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok());
    let detail_txt = err_detail_path
        .is_file()
        .then(|| fs::read_to_string(&err_detail_path).ok())
        .flatten()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let stderr_str = String::from_utf8_lossy(&output.stderr).trim().to_owned();
    let stdout_str = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    let fallback_raw = detail_txt
        .or_else(|| (!stderr_str.is_empty()).then_some(stderr_str))
        .or_else(|| (!stdout_str.is_empty()).then_some(stdout_str));

    let (err_msg, needs_human) = format_protocol_failure(
        diag_val.as_ref(),
        fallback_raw.as_deref(),
        output.status.code(),
    );
    Ok(WorkerLoginOutcome {
        callback_url: None,
        tokens: None,
        needs_human,
        message: err_msg,
    })
}

pub fn format_protocol_failure(
    diag: Option<&Value>,
    raw_detail: Option<&str>,
    exit_code: Option<i32>,
) -> (String, bool) {
    let stage = diag.and_then(|d| d["stage"].as_str()).unwrap_or("").trim();
    let reason = diag
        .and_then(|d| d["reason"].as_str().or_else(|| d["error"].as_str()))
        .unwrap_or("")
        .trim();
    let reason_clean = if reason.eq_ignore_ascii_case("none") {
        ""
    } else {
        reason
    };
    let detail_snippet: Option<String> = raw_detail
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(240).collect());
    let detail_looks_transport = detail_snippet.as_deref().is_some_and(|s| {
        let l = s.to_ascii_lowercase();
        l.contains("proxy_connection_retry")
            || l.contains("wrong_version_number")
            || l.contains("econnrefused")
            || l.contains("econnreset")
            || l.contains("could not connect")
            || l.contains("failed to connect")
            || l.contains("timed out")
            || l.contains("socks")
    });
    let effective_reason = if reason_clean == "protocol_error" && detail_looks_transport {
        "transport_error"
    } else {
        reason_clean
    };

    let friendly = match effective_reason {
        "password_rejected" => Some("密码被 OpenAI 拒绝，请核对账号密码"),
        "totp_rejected" => Some("2FA 验证码被拒绝，请核对 2FA 密钥或服务器系统时间"),
        "mfa_required" => Some("需要 2FA 验证但未配置有效密钥或验证码未通过"),
        "email_otp_required" => Some("OpenAI 要求邮箱验证码（需人工介入，请点「手工授权」）"),
        "phone_verification_required" => Some("OpenAI 要求绑定手机号（需人工介入）"),
        "security_check" => Some(
            "触发 OpenAI / Cloudflare 风控校验（建议在「设置」配置干净海外代理池，或点「手工授权」）",
        ),
        "interaction_required" => {
            Some("登录流程触发额外交互校验（请检查密码/2FA 是否完整，或点「手工授权」）")
        }
        "rate_limited" => Some("触发 OpenAI 频率限制，请稍后重试或更换代理"),
        "transport_error" => Some("网络或代理连接失败，请检查代理池连通性或开启强制 IPv4 后重试"),
        "account_deactivated" | "account_deleted" | "account_retired" => {
            Some("该 OpenAI 账号已被封禁、停用或注销")
        }
        "authorization_denied" => Some("OpenAI 拒绝了 OAuth 授权请求"),
        "session_unavailable" => Some("登录会话被拒绝或已失效，请稍后重试"),
        "token_exchange_failed" => Some("OAuth 令牌换取失败，请检查代理连通性后重试"),
        "service_error" => Some("OpenAI 上游服务暂时异常（5xx），请稍后重试"),
        "timeout" => Some("登录请求超时，请检查代理连通性后重试"),
        "runtime_error" => Some("内置 2FA 引擎运行异常"),
        _ => None,
    };

    let msg = if let Some(desc) = friendly {
        let mut s = format!(
            "{desc}（阶段：{stage_label}，原因：{effective_reason}）",
            stage_label = if stage.is_empty() { "unknown" } else { stage }
        );
        if matches!(
            effective_reason,
            "transport_error" | "runtime_error" | "security_check" | "protocol_error"
        ) && let Some(detail) = &detail_snippet
        {
            s.push_str(&format!(" · {detail}"));
        }
        s
    } else if !effective_reason.is_empty() {
        let mut s = if stage.is_empty() {
            format!("登录失败（原因：{effective_reason}）")
        } else {
            format!("登录失败（阶段：{stage}，原因：{effective_reason}）")
        };
        if let Some(detail) = &detail_snippet {
            s.push_str(&format!(" · {detail}"));
        }
        s
    } else if let Some(detail) = &detail_snippet {
        if stage.is_empty() {
            detail.clone()
        } else {
            format!("登录中止于阶段 {stage}：{detail}")
        }
    } else if !stage.is_empty() {
        format!("登录中止于阶段 {stage}（退出码 {:?}）", exit_code)
    } else {
        format!("内置 2FA 引擎异常退出（退出码 {:?}）", exit_code)
    };

    let needs_human = detect_needs_human(effective_reason)
        || detect_needs_human(&msg)
        || detail_snippet.as_deref().is_some_and(detect_needs_human);
    (msg, needs_human)
}

fn is_supported_platform() -> bool {
    cfg!(all(target_os = "linux", target_arch = "x86_64"))
}

fn is_ready_dir(dir: &Path) -> bool {
    dir.join("ready").is_file()
        && dir.join("python").is_file()
        && dir.join("node").is_file()
        && dir.join("openai_codex_oauth_adapter.py").is_file()
}

pub fn detect_needs_human(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    [
        "captcha",
        "turnstile",
        "arkose",
        "challenge",
        "security_check",
        "email_otp_required",
        "email_verification",
        "phone_verification_required",
        "email otp",
        "verification code",
        "human",
        "manual",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

pub fn extract_tar_gz_safe(archive_path: &Path, dest: &Path) -> Result<(), String> {
    let file = File::open(archive_path).map_err(|e| format!("打开归档失败：{e}"))?;
    let gz = GzDecoder::new(file);
    let mut archive = Archive::new(gz);
    let mut total_bytes: u64 = 0;

    let entries = archive
        .entries()
        .map_err(|e| format!("读取归档条目失败：{e}"))?;
    for entry in entries {
        let mut entry = entry.map_err(|e| format!("读取归档头失败：{e}"))?;
        let rel = entry
            .path()
            .map_err(|e| format!("解析归档路径失败：{e}"))?
            .into_owned();
        if rel.is_absolute()
            || rel.components().any(|c| {
                matches!(
                    c,
                    Component::ParentDir | Component::RootDir | Component::Prefix(_)
                )
            })
        {
            return Err(format!("归档包含不安全路径：{}", rel.display()));
        }
        let target = dest.join(&rel);
        let entry_type = entry.header().entry_type();
        match entry_type {
            EntryType::Directory => {
                fs::create_dir_all(&target)
                    .map_err(|e| format!("创建目录失败 ({}): {e}", rel.display()))?;
            }
            EntryType::Regular | EntryType::GNUSparse => {
                let size = entry.header().size().unwrap_or(0);
                total_bytes = total_bytes.saturating_add(size);
                if total_bytes > MAX_EXTRACTED_BYTES {
                    return Err("解压总大小超出安全上限".into());
                }
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent)
                        .map_err(|e| format!("创建父目录失败 ({}): {e}", rel.display()))?;
                }
                let mut out = File::create(&target)
                    .map_err(|e| format!("创建文件失败 ({}): {e}", rel.display()))?;
                std::io::copy(&mut entry, &mut out)
                    .map_err(|e| format!("解压文件失败 ({}): {e}", rel.display()))?;
                #[cfg(unix)]
                if let Ok(mode) = entry.header().mode() {
                    use std::os::unix::fs::PermissionsExt;
                    let perm = fs::Permissions::from_mode(mode & 0o777);
                    let _ = fs::set_permissions(&target, perm);
                }
            }
            EntryType::XGlobalHeader
            | EntryType::XHeader
            | EntryType::GNULongName
            | EntryType::GNULongLink => {}
            other => {
                return Err(format!(
                    "归档包含不支持的条目类型 {other:?}：{}",
                    rel.display()
                ));
            }
        }
    }
    Ok(())
}

struct FileRemoveGuard(PathBuf);
impl Drop for FileRemoveGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

struct DirRemoveGuard(PathBuf);
impl DirRemoveGuard {
    fn disarm(mut self) {
        self.0.clear();
    }
}
impl Drop for DirRemoveGuard {
    fn drop(&mut self) {
        if !self.0.as_os_str().is_empty() {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compression, write::GzEncoder};
    use serde_json::json;
    use tar::{Builder, Header};

    #[test]
    fn safe_extractor_unpacks_regular_files_and_rejects_traversal() {
        let base = std::env::temp_dir().join(format!("cpr-onboard-rt-test-{}", Uuid::new_v4()));
        fs::create_dir_all(&base).unwrap();
        let _guard = DirRemoveGuard(base.clone());

        let good_tgz = base.join("good.tar.gz");
        {
            let f = File::create(&good_tgz).unwrap();
            let enc = GzEncoder::new(f, Compression::fast());
            let mut tar = Builder::new(enc);
            let data = b"#!/bin/sh\necho ok\n";
            let mut hdr = Header::new_gnu();
            hdr.set_size(data.len() as u64);
            hdr.set_mode(0o755);
            hdr.set_cksum();
            tar.append_data(&mut hdr, "bin/run.sh", &data[..]).unwrap();
            tar.into_inner().unwrap().finish().unwrap();
        }
        let out_dir = base.join("out");
        fs::create_dir_all(&out_dir).unwrap();
        extract_tar_gz_safe(&good_tgz, &out_dir).unwrap();
        assert_eq!(
            fs::read_to_string(out_dir.join("bin/run.sh")).unwrap(),
            "#!/bin/sh\necho ok\n"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(out_dir.join("bin/run.sh"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o111, 0o111);
        }

        assert!(detect_needs_human("email_otp_required"));
        assert!(detect_needs_human("security_check"));
        assert!(detect_needs_human("phone_verification_required"));
        assert!(detect_needs_human("Arkose challenge required"));
        assert!(!detect_needs_human("password_rejected"));
        assert!(
            reqwest::Client::builder()
                .user_agent("cpr-onboard-test")
                .build()
                .is_ok()
        );
    }

    #[test]
    fn formats_structured_diagnostic_reason_and_human_flag() {
        let diag = json!({"version": 1, "task_id": 1, "stage": "web_login", "reason": "password_rejected"});
        let (msg, human) = format_protocol_failure(Some(&diag), None, Some(1));
        assert!(msg.contains("密码被 OpenAI 拒绝"), "got: {msg}");
        assert!(msg.contains("web_login"), "got: {msg}");
        assert!(!human);

        let diag2 =
            json!({"version": 1, "task_id": 1, "stage": "starting", "reason": "security_check"});
        let (msg2, human2) =
            format_protocol_failure(Some(&diag2), Some("PROXY_RISK_CONTROL: HTTP 403"), Some(1));
        assert!(msg2.contains("风控校验"), "got: {msg2}");
        assert!(msg2.contains("HTTP 403"), "got: {msg2}");
        assert!(human2);

        let diag3 =
            json!({"version": 1, "task_id": 1, "stage": "starting", "reason": "protocol_error"});
        let (msg3, human3) = format_protocol_failure(
            Some(&diag3),
            Some("connect ECONNREFUSED 127.0.0.1:7890"),
            Some(1),
        );
        assert!(msg3.contains("transport_error"), "got: {msg3}");
        assert!(msg3.contains("ECONNREFUSED"), "got: {msg3}");
        assert!(!human3);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn runner_passes_expected_env_vars_cwd_and_redacts_secrets_on_failure() {
        use std::os::unix::fs::PermissionsExt;

        let base = std::env::temp_dir().join(format!("cpr-onboard-runner-{}", Uuid::new_v4()));
        let rt_dir = base.join("rt");
        fs::create_dir_all(rt_dir.join("tosub2/src")).unwrap();
        let _guard = DirRemoveGuard(base.clone());

        // Find host python3 for the test harness wrapper.
        let host_py = [
            "/usr/bin/python3",
            "/usr/local/bin/python3",
            "/opt/homebrew/bin/python3",
        ]
        .into_iter()
        .find(|p| Path::new(p).is_file())
        .unwrap_or("python3");
        let py_wrapper = rt_dir.join("python");
        fs::write(&py_wrapper, format!("#!/bin/sh\nexec {host_py} \"$@\"\n")).unwrap();
        fs::set_permissions(&py_wrapper, fs::Permissions::from_mode(0o755)).unwrap();

        // Mock openai_codex_oauth_adapter.py that also creates a mock tls_transport.py
        fs::write(
            rt_dir.join("openai_codex_oauth_adapter.py"),
            r##"from pathlib import Path
def prepare_codex_runtime(root: Path, temporary: Path) -> Path:
    src = temporary / "codex-runtime" / "src"
    src.mkdir(parents=True, exist_ok=True)
    (src / "tls_transport.py").write_text(
        "from urllib.parse import urljoin, urlparse\n"
        "                self.session = requests.Session(**session_options)\n",
        encoding="utf-8",
    )
    s = src / "protocol-login.mjs"
    s.write_text("# mock", encoding="utf-8")
    return s
"##,
        )
        .unwrap();

        // Mock `node` executable (actually Python) that verifies every required env var, IPv4 patch, and cwd!
        let node_wrapper = rt_dir.join("node");
        fs::write(
            &node_wrapper,
            format!(
                r##"#!{host_py}
import json, os, sys
from pathlib import Path

assert os.environ.get("TOSUB2_PYTHON", "").endswith("/python"), os.environ.get("TOSUB2_PYTHON")
assert os.environ.get("NODE_EXECUTABLE", "").endswith("/node"), os.environ.get("NODE_EXECUTABLE")
assert os.environ.get("CHATGPT_LOGIN_PASSWORD") == "MySecretPass!99", "missing CHATGPT_LOGIN_PASSWORD"
assert os.environ.get("CHATGPT_TOTP_SECRET") == "JBSWY3DPEHPK3PXP", "missing CHATGPT_TOTP_SECRET"
assert os.environ.get("CHATGPT_PROXY_MAX_ATTEMPTS") == "1"
assert os.environ.get("CPR_ONBOARD_LOGIN_FLOW") == "direct_oauth", os.environ.get("CPR_ONBOARD_LOGIN_FLOW")
assert os.environ.get("CURL_CFFI_IP_FAMILY") == "4", os.environ.get("CURL_CFFI_IP_FAMILY")
assert Path.cwd().resolve() == Path(os.environ["TMPDIR"]).resolve(), "cwd must be work_dir"
script_dir = Path(sys.argv[1]).parent
assert (script_dir / "cpr_direct_oauth.mjs").is_file(), "direct oauth patch should be staged"
tls_src = (script_dir / "tls_transport.py").read_text(encoding="utf-8")
assert "_cpr_curl_options" in tls_src and "curl_options" in tls_src, "tls_transport.py must be IPv4-patched"

args = sys.argv[2:]
def flag(name):
    return args[args.index(name) + 1]

if flag("--email") == "fail@example.com":
    Path(os.environ["SUB2API_PROTOCOL_DIAGNOSTIC_PATH"]).write_text(
        json.dumps({{"version": 1, "task_id": 1, "stage": "oauth_authorize", "reason": "transport_error"}}),
        encoding="utf-8",
    )
    sys.stderr.write("connect failed proxy=http://user:pass@1.2.3.4:8080 pw=MySecretPass!99 email=fail@example.com")
    sys.exit(1)

out = Path(flag("--sub2api-out"))
out.write_text(json.dumps({{
    "accounts": [{{
        "name": flag("--sub2api-name"),
        "platform": "openai",
        "type": "oauth",
        "credentials": {{
            "access_token": "at_mock",
            "refresh_token": "rt_mock",
            "id_token": "id_mock",
            "email": flag("--email"),
        }},
    }}]
}}), encoding="utf-8")
"##
            ),
        )
        .unwrap();
        fs::set_permissions(&node_wrapper, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(rt_dir.join("ready"), "ok\n").unwrap();

        // 1. Success path verifies env vars, direct_oauth, CURL_CFFI_IP_FAMILY=4, tls patch, cwd, and account_name
        let ok = run_login_in_dir(
            &base,
            &rt_dir,
            "team@example.com",
            "0-0-team5x-team@example.com",
            "MySecretPass!99",
            "JBSWY3DPEHPK3PXP",
            Some("http://user:pass@1.2.3.4:8080"),
            LoginRunOptions {
                login_flow_mode: LOGIN_FLOW_DIRECT_OAUTH,
                force_ipv4: true,
                host_bridge: None,
            },
        )
        .await
        .unwrap();
        let tokens = ok.tokens.expect("should return oauth tokens");
        assert_eq!(
            tokens["accounts"][0]["name"].as_str(),
            Some("0-0-team5x-team@example.com")
        );

        // 2. Failure path verifies diag["reason"] parsing AND redaction of password/proxy credentials/email
        let fail = run_login_in_dir(
            &base,
            &rt_dir,
            "fail@example.com",
            "fail@example.com",
            "MySecretPass!99",
            "JBSWY3DPEHPK3PXP",
            Some("http://user:pass@1.2.3.4:8080"),
            LoginRunOptions::default(),
        )
        .await
        .unwrap();
        assert!(fail.tokens.is_none());
        assert!(
            fail.message.contains("网络或代理连接失败"),
            "got: {}",
            fail.message
        );
        assert!(
            fail.message.contains("oauth_authorize"),
            "got: {}",
            fail.message
        );
        assert!(
            !fail.message.contains("MySecretPass!99"),
            "leaked password: {}",
            fail.message
        );
        assert!(
            !fail.message.contains("user:pass"),
            "leaked proxy auth: {}",
            fail.message
        );
        assert!(
            !fail.message.contains("fail@example.com"),
            "leaked email: {}",
            fail.message
        );
    }
}
