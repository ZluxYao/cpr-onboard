# CPR Team 上号（`personal.cpr-onboard`）项目说明

- **插件标识**：`personal.cpr-onboard`（独立 CPR `3.70.0` `trustedProcess` 插件，不修改 CPR 源码，与 `cpr-sentinel` / `cpr-siwc` 完全隔离）
- **核心能力**：`management` v2（12 条管理路由）+ `maintenance`（后台 `RECONCILE` 周期巡检 401 自动重登与可选水位补位）
- **私有状态**：
  - `pool`：`settings`（插件与 Worker 配置）、`entries`（候补池与已绑定凭据条目、近 1 小时补位限速记录）
  - `logs`：`events`（最近 200 条上号/重登/导入日志，不记录密码与 2FA 密钥）
- **目录结构**：
  - `backend/`：Rust（`totp.rs`、`store.rs`、`host.rs`、`engine.rs`、`main.rs`）+ `tests/host_compatibility.rs`
  - `frontend/`：Vue 3 + `@codex-proxy/ui` 管理页面（CPR v2 iframe Bridge、深浅色同步、防闪动剪贴板）
  - `worker/`：零第三方依赖 Python 标准库轻量 HTTP Worker（`GET /health` + `POST /login`）
  - `scripts/` & `.github/workflows/build.yml`：`x86_64-unknown-linux-gnu` 自动打包与校验流水线
