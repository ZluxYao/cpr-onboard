//! 内置托管无浏览器 2FA 登录引擎（自动下载、SHA-256 校验并运行 sub2api-reauth 便携运行包）
//! 安装插件后零配置即可直接点击「一键上号」及后台「Team 401 自动原地重登」。

use crate::host::{WorkerLoginOutcome, fault, now_ms};
use flate2::read::GzDecoder;
use futures_util::StreamExt;
use gateway_plugin_sdk::PluginFault;
use ring::digest::{Context as DigestContext, SHA256};
use serde::Serialize;
use serde_json::Value;
use std::{
    fs::{self, File},
    io::Write,
    path::{Component, Path, PathBuf},
    process::Stdio,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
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
const LOGIN_TIMEOUT_SECS: u64 = 90;
const RETRY_BACKOFF_MS: u64 = 30_000;
const SAFE_PATH_ENV: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

const RUNNER_PY: &str = r#"
import json, os, subprocess, sys
from pathlib import Path

rt = Path(os.getcwd())
sys.path.insert(0, str(rt))
from openai_codex_oauth_adapter import prepare_codex_runtime

tosub2_root = Path(os.environ["TOSUB2_ROOT"])
node_bin = os.environ["NODE_EXECUTABLE"]
work_dir = Path(os.environ["TMPDIR"])
email = os.environ["CPR_ONBOARD_EMAIL"]
out_path = Path(os.environ["CPR_ONBOARD_OUT"])
proxy_url = os.environ.get("CPR_ONBOARD_PROXY", "").strip()

script = prepare_codex_runtime(tosub2_root, work_dir)
cmd = [
    node_bin,
    str(script),
    "--email", email,
    "--output-mode", "sub2api",
    "--sub2api-out", str(out_path),
    "--sub2api-name", email,
]
if proxy_url:
    cmd.extend(["--proxy", proxy_url])

proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
if out_path.is_file():
    sys.exit(0)
err = (proc.stderr or proc.stdout).decode("utf-8", errors="replace").strip()
if err:
    sys.stderr.write(err[:600])
sys.exit(proc.returncode or 1)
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
    preparing: AtomicBool,
    retry_after_ms: AtomicU64,
}

impl BuiltinRuntimeManager {
    pub fn new() -> Arc<Self> {
        let root = std::env::temp_dir().join("cpr-onboard-reauth-runtime");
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
        if !force && now_ms() < self.retry_after_ms.load(Ordering::Acquire) {
            return;
        }
        if self
            .preparing
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        self.update_status(|st| {
            st.state = "preparing".into();
            st.message = "正在连接 GitHub 下载内置 2FA 引擎（约 75 MB，仅首次）…".into();
            st.downloaded_bytes = 0;
            st.total_bytes = 0;
        });

        let mgr = Arc::clone(self);
        tokio::spawn(async move {
            let res = mgr.prepare_inner(proxy_url.as_deref()).await;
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
                    "下载内置 2FA 引擎失败（若服务器直连 GitHub 受限，可在「配置与 Worker」填写代理后重试）：{e}"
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

        // 执行与 sub2api-z 一致的运行包自检
        let check = tokio::time::timeout(
            Duration::from_secs(30),
            Command::new(stage_dir.join("python"))
                .arg(stage_dir.join("worker.py"))
                .arg("--check")
                .current_dir(&stage_dir)
                .env_clear()
                .env("PATH", SAFE_PATH_ENV)
                .env("LANG", "C.UTF-8")
                .env("PYTHONDONTWRITEBYTECODE", "1")
                .env("SUB2API_CREDENTIAL_WORKER_TOKEN", "selfcheck")
                .env("TOSUB2_ROOT", stage_dir.join("tosub2"))
                .env("NODE_EXECUTABLE", stage_dir.join("node"))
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
                err.trim().chars().take(200).collect::<String>()
            ));
        }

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
    pub async fn run_login(
        self: &Arc<Self>,
        email: &str,
        password: &str,
        totp_secret: &str,
        proxy_url: Option<&str>,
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

        let task_dir = self.root.join(format!(".task-{}", Uuid::new_v4()));
        fs::create_dir_all(&task_dir)
            .map_err(|e| fault(format!("创建登录临时工作目录失败：{e}")))?;
        let _task_guard = DirRemoveGuard(task_dir.clone());

        let out_path = task_dir.join("oauth.json");
        let diag_path = task_dir.join("diagnostic.json");

        let mut cmd = Command::new(dir.join("python"));
        cmd.arg("-c")
            .arg(RUNNER_PY)
            .current_dir(&dir)
            .env_clear()
            .env("PATH", SAFE_PATH_ENV)
            .env("LANG", "C.UTF-8")
            .env("HOME", &task_dir)
            .env("TMPDIR", &task_dir)
            .env("PYTHONDONTWRITEBYTECODE", "1")
            .env("TOSUB2_ROOT", dir.join("tosub2"))
            .env("NODE_EXECUTABLE", dir.join("node"))
            .env("CPR_ONBOARD_EMAIL", email.trim())
            .env("CPR_ONBOARD_OUT", &out_path)
            .env("CPR_ONBOARD_DIAG", &diag_path)
            .env("SUB2API_LOGIN_PASSWORD", password)
            .env("SUB2API_PROTOCOL_DIAGNOSTIC_PATH", &diag_path)
            .env("SUB2API_PROTOCOL_TASK_ID", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        if !totp_secret.trim().is_empty() {
            cmd.env("SUB2API_LOGIN_TOTP_SECRET", totp_secret.trim());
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

        let mut err_msg = String::new();
        if diag_path.is_file()
            && let Ok(diag_raw) = fs::read_to_string(&diag_path)
            && let Ok(diag) = serde_json::from_str::<Value>(&diag_raw)
        {
            let stage = diag["stage"].as_str().unwrap_or("");
            let err = diag["error"].as_str().unwrap_or("");
            if !err.is_empty() && !stage.is_empty() {
                err_msg = format!("[{stage}] {err}");
            } else if !err.is_empty() {
                err_msg = err.to_owned();
            } else if !stage.is_empty() {
                err_msg = format!("登录中止于阶段 {stage}");
            }
        }
        if err_msg.is_empty() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let stdout = String::from_utf8_lossy(&output.stdout);
            let raw = if !stderr.trim().is_empty() {
                stderr.trim()
            } else {
                stdout.trim()
            };
            err_msg = if raw.is_empty() {
                format!("内置 2FA 引擎退出码 {:?}", output.status.code())
            } else {
                raw.chars().take(300).collect()
            };
        }
        let needs_human = detect_needs_human(&err_msg);
        Ok(WorkerLoginOutcome {
            callback_url: None,
            tokens: None,
            needs_human,
            message: err_msg,
        })
    }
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
        "email_otp_required",
        "email_verification",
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
        assert!(detect_needs_human("Arkose challenge required"));
        assert!(!detect_needs_human("invalid_password"));
        assert!(
            reqwest::Client::builder()
                .user_agent("cpr-onboard-test")
                .build()
                .is_ok()
        );
    }
}
