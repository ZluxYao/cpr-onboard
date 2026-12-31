# CPR Team 上号（`personal.cpr-onboard`）项目说明

- **插件标识**：`personal.cpr-onboard`（独立 CPR `3.70.0` `trustedProcess` 插件，不修改 CPR 源码，与 `cpr-sentinel` / `cpr-siwc` 完全隔离）
- **核心能力**：`management` v2（15 条管理路由，含登录代理池预检 `api/proxies/preflight` 与在线号套用改名/并发 `api/pool/apply-profile`）+ `maintenance`（后台 `RECONCILE` 周期巡检 401 自动重登与可选水位补位）
- **私有状态**：
  - `pool`：`settings`（插件、登录入口模式 `direct_oauth`/`web_legacy`、多行登录代理池、强制 IPv4 与可选外部 Worker 配置）、`entries`（候补池与已绑定凭据条目、近 1 小时补位限速记录）
  - `logs`：`events`（最近 200 条上号/重登/导入日志，不记录密码与 2FA 密钥）
- **内置托管 2FA 引擎**：Linux `x86_64` 默认无需外部 Worker，由 `backend/src/runtime.rs` 自动从 `ZluxYao/sub2api-z` Release 流式下载、SHA-256 校验并解压自检 `sub2api-reauth` 便携运行包至 `/tmp/cpr-onboard-reauth-runtime/`，运行时按需为临时副本注入直连 `auth.openai.com/oauth/authorize`（`direct_oauth_patch.mjs`）与 `CURL_CFFI_IP_FAMILY=4` 补丁，直接提供一键上号与 401 自动重登；同时保留可选外部 HTTP Worker 覆盖能力。
- **目录结构**：
  - `backend/`：Rust（`totp.rs`、`store.rs`、`host.rs`、`host_proxy_bridge.rs`、`host_proxy_session.py`、`runtime.rs`、`direct_oauth_patch.mjs`、`engine.rs`、`main.rs`）+ `tests/host_compatibility.rs`
  - `frontend/`：Vue 3 + `@codex-proxy/ui` 管理页面（CPR v2 iframe Bridge、深浅色同步、防闪动剪贴板）
  - `worker/`：零第三方依赖 Python 标准库轻量 HTTP Worker（`GET /health` + `POST /login`）
  - `scripts/` & `.github/workflows/build.yml`：`x86_64-unknown-linux-gnu` 自动打包与校验流水线
