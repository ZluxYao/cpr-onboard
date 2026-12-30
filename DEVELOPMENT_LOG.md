# CPR Team 上号（`cpr-onboard`）开发日志

## 2026-12-31 (Asia/Shanghai) — `v0.1.2`：内置托管 2FA 登录引擎（安装即用，免部署外部 Worker）

- **需求**：用户反馈希望像 `sub2api-z` 一样内置 Worker，上传插件启用后即可直接一键上号与 401 自动重登，无需额外手工部署外部 Worker。
- **具体改动与涉及文件**：
  - [runtime.rs](file:///Users/zlux/subPlugin/cpr-onboard/backend/src/runtime.rs)：新增纯 Rust 内置托管引擎管理器 `BuiltinRuntimeManager`（Linux `x86_64` 启动/打开页面时后台自动从 `ZluxYao/sub2api-z` Release 流式下载固定版本 `0.2.32-z.31` 的 `sub2api-reauth` 便携运行包、实时上报进度、`ring` SHA-256 校验、安全解压并保留权限、执行 `--check` 自检并缓存至 `/tmp/cpr-onboard-reauth-runtime/`）；登录时以 `env_clear()` + 最小安全 `PATH` 与子进程环境变量传递密码/2FA（零命令行明文、90s 超时与 `kill_on_drop`）；
  - [engine.rs](file:///Users/zlux/subPlugin/cpr-onboard/backend/src/engine.rs) & [main.rs](file:///Users/zlux/subPlugin/cpr-onboard/backend/src/main.rs)：留空 `workerUrl` 时默认自动走内置 2FA 引擎（输出 OAuth 凭据经 CPR `/api/admin/accounts/import` 落库或原地刷新），新增 `POST api/runtime/prepare` 路由，在 `api/bootstrap` 暴露 `engineMode` 与 `builtinRuntime` 实时状态；
  - [App.vue](file:///Users/zlux/subPlugin/cpr-onboard/frontend/src/App.vue)、[types.ts](file:///Users/zlux/subPlugin/cpr-onboard/frontend/src/types.ts)、[api.ts](file:///Users/zlux/subPlugin/cpr-onboard/frontend/src/api.ts)、[style.css](file:///Users/zlux/subPlugin/cpr-onboard/frontend/src/style.css)：顶部新增内置 2FA 引擎状态胶囊（下载准备期间每 2 秒自动刷新进度、失败展示「重试准备」与代理入口），设置弹窗明确标注默认内置免配置、外部 Worker 为高级可选；
  - 版本递增至 `0.1.2`（[plugin.json](file:///Users/zlux/subPlugin/cpr-onboard/plugin.json)、[package.json](file:///Users/zlux/subPlugin/cpr-onboard/frontend/package.json)、[Cargo.toml](file:///Users/zlux/subPlugin/cpr-onboard/backend/Cargo.toml)），新增发布说明 [v0.1.2.md](file:///Users/zlux/subPlugin/cpr-onboard/docs/releases/v0.1.2.md)。
- **验证**：
  - 后端：`cargo fmt --check`、`cargo test --locked --offline`（6 项单测含安全解压/路径穿越/TLS 客户端初始化 + 1 项 `host_compatibility`，7/7 通过）、`cargo clippy --locked --offline --all-targets -- -D warnings`（0 告警）；
  - 前端：`pnpm --dir frontend build`（`vue-tsc --noEmit && vite build`，328ms）通过；
  - 浏览器模拟实测（`127.0.0.1:18799`）：`1440×900` 桌面与 `768×900` 窄屏均确认 `● 内置 2FA 引擎就绪` 胶囊、4 枚顶栏按钮与「设置 → 2FA 登录引擎（默认内置免配置）→ 检查 / 准备内置引擎」交互正常，0 控制台错误、无溢出裁切；
  - **未验证项**：待 GitHub Actions 构建发布 `v0.1.2` 后，在真实 Linux `x86_64` CPR `3.70.0` 宿主机升级实测首次自动下载解压 `sub2api-reauth`（75 MB）、一键上号与 Team 401 原地重登闭环。

## 2026-12-31 (Asia/Shanghai) — `v0.1.1`：修复 CPR 私有状态二次写入 `state version conflicts`

- **问题**：用户在真实 CPR `3.70.0` 宿主安装 `v0.1.0` 导入首个 Team 账号后，再次写入状态（保存设置、继续导入、编辑/删除、上号或写日志）报 `state version conflicts`。
- **根因**：CPR `host::STATE_PUT` 使用乐观锁，`expected_version: None` 仅允许首次创建，记录已存在时必须携带当前 `record.version`。
- **改动**：
  - [host.rs](file:///Users/zlux/subPlugin/cpr-onboard/backend/src/host.rs)：`state_put` 写入前读取当前 `state_get` 版本号传入 `expected_version`，并增加最多 3 次并发版本冲突自动重试；
  - 递增补丁版本至 `0.1.1`（[plugin.json](file:///Users/zlux/subPlugin/cpr-onboard/plugin.json)、[package.json](file:///Users/zlux/subPlugin/cpr-onboard/frontend/package.json)、[Cargo.toml](file:///Users/zlux/subPlugin/cpr-onboard/backend/Cargo.toml)），新增发布说明 [v0.1.1.md](file:///Users/zlux/subPlugin/cpr-onboard/docs/releases/v0.1.1.md)。
- **验证**：`cargo fmt --check`、`cargo test --offline`（6/6 通过）、`cargo clippy --offline --all-targets -- -D warnings`（0 告警）、`pnpm --dir frontend build`（通过）；已推送 `v0.1.1` 触发 GitHub Actions 自动打包发布，待用户升级实测。

## 2026-12-31 (Asia/Shanghai) — `v0.1.0`：初始化轻量级 Team 一键上号、候补池与 401 自动原地重登插件

- **需求**：用户希望建立独立轻量的 CPR 插件处理 Team 账号一键上号与候补池：SIWC 默认不启用、无需配置加密口令、同时支持 Team 401 自动原地重新登录。
- **具体改动与涉及文件**：
  - [plugin.json](file:///Users/zlux/subPlugin/cpr-onboard/plugin.json)：声明 `personal.cpr-onboard`（`management` v2 + `maintenance`，零 `secretFields` 免加密口令配置，对齐 CPR `3.70.0`）；
  - [totp.rs](file:///Users/zlux/subPlugin/cpr-onboard/backend/src/totp.rs)：纯 Rust RFC 6238 HMAC-SHA1 6 位 TOTP 生成器（支持 Base32 与 `otpauth://` 解析，含 RFC 测试向量单测）；
  - [store.rs](file:///Users/zlux/subPlugin/cpr-onboard/backend/src/store.rs)：`PoolSettings`（`autoRelogin401: true`、`watermarkEnabled: false`、`autoBindSiwc: false`、`defaultWeight: 100`）、`CredentialEntry`、`ActivityEvent` 及批量多分隔符导入解析；
  - [host.rs](file:///Users/zlux/subPlugin/cpr-onboard/backend/src/host.rs)：封装 CPR 官方 `/api/admin/accounts/oauth/{start,complete}`、`list`、`batch-update`、`/api/admin/groups`、`/api/admin/proxies` 及轻量 Worker `POST /login` / `GET /health` 调用；
  - [engine.rs](file:///Users/zlux/subPlugin/cpr-onboard/backend/src/engine.rs)：401/凭据失效精准判定（排除限流/额度暂停）、CPR 邮箱自动关联同步、Worker 一键上号与 401 原地重登（保留原分组/代理/权重并恢复启用）、后台巡检冷却与失败上限护栏及可选水位补位；
  - [main.rs](file:///Users/zlux/subPlugin/cpr-onboard/backend/src/main.rs)：注册 12 条管理路由与 `RECONCILE` 后台巡检；
  - [App.vue](file:///Users/zlux/subPlugin/cpr-onboard/frontend/src/App.vue)、[style.css](file:///Users/zlux/subPlugin/cpr-onboard/frontend/src/style.css)、[api.ts](file:///Users/zlux/subPlugin/cpr-onboard/frontend/src/api.ts)、[types.ts](file:///Users/zlux/subPlugin/cpr-onboard/frontend/src/types.ts)：构建对齐 `cpr-sentinel`/`cpr-siwc` 风格的 Vue 3 管理页（KPI 筛选卡、凭据池与日志双标签、实时 6 位 2FA 倒计时一键复制、批量导入、手工授权兜底与配置弹窗）；
  - [worker/server.py](file:///Users/zlux/subPlugin/cpr-onboard/worker/server.py) & [worker/README.md](file:///Users/zlux/subPlugin/cpr-onboard/worker/README.md)：配套零依赖 Python 轻量 HTTP Worker（支持 `CPR_LOGIN_CMD` 与 `REAUTH_RUNTIME_DIR` 两种执行后端）；
  - 打包与 CI：[scripts/package.sh](file:///Users/zlux/subPlugin/cpr-onboard/scripts/package.sh)、[.github/workflows/build.yml](file:///Users/zlux/subPlugin/cpr-onboard/.github/workflows/build.yml)、[host_compatibility.rs](file:///Users/zlux/subPlugin/cpr-onboard/backend/tests/host_compatibility.rs)。
- **自检复核与即时修复（同日 `v0.1.0` 发包前深度核查）**：
  - 对照 `refs/codex-proxy-rs-zyycn` 逐条核查 CPR `3.70.0` 管理接口，发现并立即修复 2 处路径偏差：`list_openai_accounts` 修正为 `GET /api/admin/accounts?page={page}&pageSize=100`（原误写 `/api/admin/accounts/list`）、`list_groups` 修正为分页 `GET /api/admin/account-groups/options?page={page}&pageSize=200`（原误写 `/api/admin/groups`）；
  - [host.rs](file:///Users/zlux/subPlugin/cpr-onboard/backend/src/host.rs) & [engine.rs](file:///Users/zlux/subPlugin/cpr-onboard/backend/src/engine.rs)：新增 `state_put` 240 KB 体积护栏，新增 `import_oauth_tokens`（对接 CPR `POST /api/admin/accounts/import`）使 Worker 响应同时兼容 `callbackUrl` 与 `sub2api-z/toSub2` 直接输出的 `tokens` JSON；
  - [worker/server.py](file:///Users/zlux/subPlugin/cpr-onboard/worker/server.py)：将 `REAUTH_RUNTIME_DIR` 直接桥接至 `sub2api-z/tools/reauth-runtime-z` 的 `openai_codex_oauth_adapter.prepare_codex_runtime` + `node protocol-login.mjs --output-mode sub2api` 并修正 `tokens` 响应返回 HTTP `200`；
  - [App.vue](file:///Users/zlux/subPlugin/cpr-onboard/frontend/src/App.vue)：移除未接线的 `autoBindSiwc` 假开关（改为明确文字说明默认仅上原生 Codex OAuth），并补充删除凭据确认弹窗防止误点清空；
  - [scripts/verify_artifact.py](file:///Users/zlux/subPlugin/cpr-onboard/scripts/verify_artifact.py) & [host_compatibility.rs](file:///Users/zlux/subPlugin/cpr-onboard/backend/tests/host_compatibility.rs) & [legal/NOTICE.md](file:///Users/zlux/subPlugin/cpr-onboard/legal/NOTICE.md) & [docs/releases/v0.1.0.md](file:///Users/zlux/subPlugin/cpr-onboard/docs/releases/v0.1.0.md)：修正 `verify_artifact.py`（先清除了残留的 `upstream_adapter` 校验，随后修复 `cpr-plugin package` 规范化清单后向 `contributes.management` 自动补全 `id`/`stages`/`inputFormats`/`outputFormats` 导致严格相等断言失败的 CI 报错），并在 `host_compatibility.rs` 增加序列化后清单与 `verify_artifact.py` 一致性单测；同步修正 `NOTICE.md` 与发版说明。
- **验证**：
  - 后端：`cargo test --locked --offline`（5 项单测 + 1 项 `host_compatibility`，6/6 通过）、`cargo clippy --locked --offline --all-targets -- -D warnings`（0 警告）、`cargo fmt --check` 通过；
  - 前端：`pnpm install --frozen-lockfile && pnpm build`（`vue-tsc --noEmit && vite build`，304ms）通过；
  - Worker 实测：本地启动 `worker/server.py` 跑通 5 项真实 HTTP 测试（未鉴权 401、Bearer `/health` 200、`callbackUrl` 模式 200、`tokens` 模式 200、人机校验 `needsHuman` 422）全部通过；
  - 浏览器模拟实测（本地模拟 CPR v2 Bridge `127.0.0.1:18799` 加载真实 `frontend/dist`）：走查 `1440×900` 桌面（表格 1398px 零横向溢出、按钮零裁切、实时 6 位 2FA 倒计时正常）、`768×900` 窄屏（2 列 KPI 自适应、长邮箱不挤压）、批量导入弹窗、手工授权生成链接与快捷复制条、配置与 Worker 连通测试（确认无冗余 SIWC 开关）、删除二次确认弹窗取消留存、日志页切换，0 控制台错误、所有资源 HTTP 200；
  - 脚本：`python3 -m py_compile worker/server.py scripts/verify_artifact.py scripts/install_packager.py` 与 `bash -n scripts/package.sh worker/start.sh` 通过。
- **发布**：已推送 `main` 与标签 `v0.1.0` 至 `https://github.com/ZluxYao/cpr-onboard`，由 GitHub Actions 自动构建并发布 `personal.cpr-onboard-0.1.0-x86_64-unknown-linux-gnu.tar.gz` 及 `.sha256`。
- **未验证项**：① 浏览器沙箱无法直接注入 `CustomEvent` 切换暗色主题，深色视觉待真实 CPR 宿主切换验证；② 待 GitHub Actions 完成发包后，在真实 CPR `3.70.0` 宿主机安装 `v0.1.0` 实测端到端上号与 Team 401 原地重登闭环。
