# CPR Team 上号（`cpr-onboard`）开发日志

## 2026-12-31 (Asia/Shanghai) — `v0.1.8`：自动补位升级双模式（按并发阈值自动加号 / 按在线数量）并重构设置弹窗为三分栏标签页

- **需求**：用户截图设置弹窗，希望自动加号支持「按并发 > 设置的阈值自动加号」与「按设置的数量」两种模式，同时不要把全部设置项挤在一个长页面里。
- **改动**：
  - 后端 [host.rs](file:///Users/zlux/subPlugin/cpr-onboard/backend/src/host.rs)：`CprAccount` 补充解析 CPR `/api/admin/accounts` 的实时 `capacity.usedSlots` 与 `capacity.totalSlots`；
  - 后端 [store.rs](file:///Users/zlux/subPlugin/cpr-onboard/backend/src/store.rs)：`PoolSettings` 新增向后兼容配置 `watermarkMode`（`count` / `concurrency` / `both`，默认 `count`）、`concurrencyThresholdType`（`slots` / `percent`，默认 `slots`）、`concurrencyThreshold`（默认 `15`）、`concurrencyAddCount`（1–5，默认 `1`）与 `concurrencyCooldownMinutes`（默认 `5`）；
  - 后端 [engine.rs](file:///Users/zlux/subPlugin/cpr-onboard/backend/src/engine.rs) & [main.rs](file:///Users/zlux/subPlugin/cpr-onboard/backend/src/main.rs)：
    - 新增 `TeamPoolLiveStats`、`compute_team_live_stats`（自动剔除停用、异常、401、`quota_paused`/`quota_exhausted` 与非目标分组账号）与 `compute_replenish_plan`，在 `run_reconcile_tick` 中完整支持按数量、按并发阈值（在跑并发数 > N 或并发占用率 ≥ X%，含加号冷却与每小时上限）及双条件触发；
    - `GET api/bootstrap` 同步返回 `teamLiveStats` 与 `recentReplenishCount`；
    - 新增单元测试 `computes_team_live_stats_and_count_or_concurrency_replenish_modes`；
  - 前端 [types.ts](file:///Users/zlux/subPlugin/cpr-onboard/frontend/src/types.ts)、[App.vue](file:///Users/zlux/subPlugin/cpr-onboard/frontend/src/App.vue)、[style.css](file:///Users/zlux/subPlugin/cpr-onboard/frontend/src/style.css)：
    - 设置弹窗重构为 **「上号与规则 / 自动维护（401 / 补位）/ 登录与代理池」** 三个清晰标签页，外部 Worker 收纳至可折叠区域；
    - 「自动维护」顶部实时展示目标分组健康 Team 数量、当前并发 `used / total (P%)` 及近 1 小时自动加号次数，补位卡片提供三档模式切换按钮、动态规则预览与按模式展开的专属字段；
  - 版本与文档：递增至 `0.1.8`（[plugin.json](file:///Users/zlux/subPlugin/cpr-onboard/plugin.json)、[Cargo.toml](file:///Users/zlux/subPlugin/cpr-onboard/backend/Cargo.toml)、[Cargo.lock](file:///Users/zlux/subPlugin/cpr-onboard/backend/Cargo.lock)、[package.json](file:///Users/zlux/subPlugin/cpr-onboard/frontend/package.json)），新增 [v0.1.8.md](file:///Users/zlux/subPlugin/cpr-onboard/docs/releases/v0.1.8.md)，更新 [TASKS.md](file:///Users/zlux/subPlugin/cpr-onboard/TASKS.md)。
- **验证**：
  - 前端：`npm run build`（`vue-tsc --noEmit && vite build`，452ms）通过；
  - 后端：`cargo fmt --check` 通过、`cargo clippy --locked --offline --all-targets -- -D warnings`（0 警告）、`cargo test --locked --offline`（12 项单测 + 1 项宿主兼容测试，13/13 全部通过）。
- **未验证项**：未在独立浏览器实机打开 CPR 沙箱设置弹窗，也尚未在真实 CPR 宿主机验证并发超阈值自动加号，待推送发版后实测。

## 2026-12-31 (Asia/Shanghai) — `v0.1.7`：放开 CPR 宿主版本上限至 `>=3.70.0-rc.4`，支持 CPR 升级后自动启动

- **问题**：CPR 升级至 `3.71.0` 时，原清单声明 `>=3.70.0-rc.4, <=3.70.0` 导致重启后保持未启动。
- **改动**：
  - [plugin.json](file:///Users/zlux/subPlugin/cpr-onboard/plugin.json)：`engines.codex-proxy-rs` 改为 `>=3.70.0-rc.4`，版本递增至 `0.1.7`（同步更新 [Cargo.toml](file:///Users/zlux/subPlugin/cpr-onboard/backend/Cargo.toml)、[Cargo.lock](file:///Users/zlux/subPlugin/cpr-onboard/backend/Cargo.lock)、[package.json](file:///Users/zlux/subPlugin/cpr-onboard/frontend/package.json)）；
  - [host_compatibility.rs](file:///Users/zlux/subPlugin/cpr-onboard/backend/tests/host_compatibility.rs)：新增 `!requirement.comparators.is_empty()` 校验并覆盖 `3.70.1 / 3.71.0 / 3.99.0 / 4.0.0`；
  - 新增 [v0.1.7.md](file:///Users/zlux/subPlugin/cpr-onboard/docs/releases/v0.1.7.md)，更新 [TASKS.md](file:///Users/zlux/subPlugin/cpr-onboard/TASKS.md)。
- **验证**：`cargo fmt --check`、`cargo test --locked --offline`（11 项单测 + 1 项宿主兼容测试，12/12 通过）。
- **未验证项**：待 GitHub Actions 发包后在真实 CPR `3.71.0` 宿主机升级并验证重启自动启动。

## 2026-12-31 (Asia/Shanghai) — `v0.1.6`：上号后自动按套餐改名（对齐 CPR 哨兵）与自动设置并发上限

- **需求**：用户实测 `v0.1.5` 成功上号后，要求新号上完自动改名并自动修改并发量。
- **具体改动与涉及文件**：
  - [store.rs](file:///Users/zlux/subPlugin/cpr-onboard/backend/src/store.rs)：`PoolSettings` 新增向后兼容配置 `autoRenameOnOnboard`（默认 `true`）、`nameTemplate`（默认 `{状态码}-{档位码}-{套餐}-{邮箱}`）、`autoConcurrencyByPlan`（默认 `true`）、`planConcurrency`（默认 `team5x=20 / team=5 / pro500=8 / pro200=4 / pro100=2 / plus=1`）；
  - [host.rs](file:///Users/zlux/subPlugin/cpr-onboard/backend/src/host.rs)：`CprAccount` 补充 `concurrencyLimit` 投影；新增 `get_account_detail` 与 `patch_account_name_and_concurrency`（完整读取 `/api/admin/accounts/detail` 后仅修改 `name`/`concurrencyLimit`，安全保留分组/代理/权重/RPM/图标/模型权限，无变化时不发写请求）；
  - [engine.rs](file:///Users/zlux/subPlugin/cpr-onboard/backend/src/engine.rs) & [main.rs](file:///Users/zlux/subPlugin/cpr-onboard/backend/src/main.rs)：
    - 新增与 `cpr-sentinel` 100% 对齐的 `normalize_plan_key`、`render_onboard_name`、`resolve_onboard_concurrency`、`extract_plan_type_from_tokens` 及 `apply_post_onboard_profile`；
    - 新号上号（一键上号、批量上号、水位补位、`POST api/pool/manual/complete` 手工授权）成功后自动触发改名与设并发，日志直观展示结果；401 原地重登严格保留原账号名与并发；
    - 新增 `POST api/pool/apply-profile` 管理路由（15 条管理路由），支持一键将当前改名与并发规则补齐套用到池内已在线账号（自动保留哨兵 `1-`/`2-` 状态前缀）；
  - [App.vue](file:///Users/zlux/subPlugin/cpr-onboard/frontend/src/App.vue)、[api.ts](file:///Users/zlux/subPlugin/cpr-onboard/frontend/src/api.ts)、[types.ts](file:///Users/zlux/subPlugin/cpr-onboard/frontend/src/types.ts)、[style.css](file:///Users/zlux/subPlugin/cpr-onboard/frontend/src/style.css)：设置弹窗新增自动改名开关、模板输入与实时示例预览、6 档套餐并发网格与「套用到已在线号」按钮；主表与移动端卡片展示实际 CPR 账号名与 `并发 X` 胶囊；
  - 版本与文档：递增至 `0.1.6`（[plugin.json](file:///Users/zlux/subPlugin/cpr-onboard/plugin.json)、[Cargo.toml](file:///Users/zlux/subPlugin/cpr-onboard/backend/Cargo.toml)、[package.json](file:///Users/zlux/subPlugin/cpr-onboard/frontend/package.json)），新增 [v0.1.6.md](file:///Users/zlux/subPlugin/cpr-onboard/docs/releases/v0.1.6.md)，更新 [TASKS.md](file:///Users/zlux/subPlugin/cpr-onboard/TASKS.md) 与 [PROJECT.md](file:///Users/zlux/subPlugin/cpr-onboard/PROJECT.md)。
- **验证**：
  - 后端：`cargo fmt --check` 通过、`cargo test --locked --offline`（12/12 通过，新增 `renders_sentinel_compatible_names_and_resolves_plan_concurrency` 覆盖 Team 5x/Team 1x/Pro/Plus 命名、并发映射与 JWT `chatgpt_plan_type` 解析）、`cargo clippy --locked --offline --all-targets -- -D warnings`（0 告警）；
  - 前端：`pnpm --dir frontend build`（`vue-tsc --noEmit && vite build`）通过；CI 版本与发布说明一致性脚本通过。
- **未验证项**：本机无 Chrome 远程调试，未做浏览器自动化截图；待推送 `v0.1.6` 后在真实 CPR 宿主机实测新上号自动改名/改并发及「套用到已在线号」。

## 2026-12-31 (Asia/Shanghai) — `v0.1.5`：自动复用带鉴权 CPR 代理（`host.http.proxy` 免填账密）、直连 `auth.openai.com/oauth/authorize`、多行代理池与强制 IPv4

- **需求**：① 用户实测 `v0.1.4` 提示带鉴权 CPR 代理需重填密码，要求插件直接复用 CPR 代理免手填；② 填入代理后已彻底绕开 403，但 OpenAI 默认将账号路由到 `email_verification`（`email_otp_required`），用户指出可切换为「密码 + 2FA」登录；③ 借鉴 `yaoheqi/gpt-auth-bridge` 中两项合规架构优化（严禁引入任何 CAPTCHA / Turnstile / Cloudflare 打码过盾能力）：直连 `https://auth.openai.com/oauth/authorize` 跳过 `GET https://chatgpt.com/` 首页额外拦截，并支持多行登录代理池轮换、连通性预检与强制 IPv4 出站（`CURL_CFFI_IP_FAMILY=4`）。
- **具体改动与涉及文件**：
  - [host_proxy_bridge.rs](file:///Users/zlux/subPlugin/cpr-onboard/backend/src/host_proxy_bridge.rs) & [host_proxy_session.py](file:///Users/zlux/subPlugin/cpr-onboard/backend/src/host_proxy_session.py)（新增）：使用 CPR 官方受管 RPC `host.http.proxy`（`HostClient::proxy_http`，`gateway-plugin-sdk` 文档化接口，不读取 CPR 密码库）建立单任务临时 `127.0.0.1` 环回 NDJSON 桥接（含随机 64 位十六进制 Token、hop-by-hop 头清洗、`gzip`/`deflate` 解压、Cookie Jar 兼容 `tls_transport.py` 与 `sentinel_dynamic.py`）。当用户选中带账密的 CPR 代理（如「代理-001」）且未手填代理池时，自动走 CPR 宿主通道复用该代理，彻底免去手工填写代理密码；并在宿主通道触发 `security_check` 时如实提示其不含 Chrome TLS 指纹、可按需在代理池填完整地址切换 `curl_cffi`；
  - [direct_oauth_patch.mjs](file:///Users/zlux/subPlugin/cpr-onboard/backend/src/direct_oauth_patch.mjs)（新增）：实现直连 `auth.openai.com/oauth/authorize` 登录与工作区选择模块，直接携带 PKCE + `codex_cli_simplified_flow=true` + `originator=codex_cli_rs` + `prompt=login` + `login_hint` 进入登录，支持 `/log-in` 邮箱提交、密码+2FA（兼容相对/路径提取 `factor_id`）、优先选择 Team/企业工作区（支持 HTML `<script type="application/json">`、React Router `streamController.enqueue`、JSON payload 与分片 `oai-client-auth-session` Cookie）、兼容 `workspace/select` 的 HTTP `302 Location` 与 `200 JSON` 两种响应；遇到 Cloudflare 403 / Turnstile / 邮箱验证码 / 手机验证均严格停止并交由「手工授权」，零绕过逻辑；
  - [runtime.rs](file:///Users/zlux/subPlugin/cpr-onboard/backend/src/runtime.rs)：`RUNNER_PY` 嵌入并按需对任务临时副本中的 `protocol-login.mjs`（`direct_oauth` 模式跳过 `chatgpt.com` 预检与 Web 登录）及 `tls_transport.py`（注入 `CPR_ONBOARD_HOST_BRIDGE_PORT` 宿主通道分支与 `CURL_CFFI_IP_FAMILY=4` → `CurlOpt.IPRESOLVE=1`）打补丁；新增 `preflight_proxies` 与 `preflight_cpr_host_proxies`（手填代理池用 `curl_cffi` 预检，留空时自动通过 `host.http.proxy` 预检已选 CPR 代理）；增强 `format_protocol_failure` 识别代理连接/TLS 握手错误归类为 `transport_error`；
  - [store.rs](file:///Users/zlux/subPlugin/cpr-onboard/backend/src/store.rs)、[engine.rs](file:///Users/zlux/subPlugin/cpr-onboard/backend/src/engine.rs)、[main.rs](file:///Users/zlux/subPlugin/cpr-onboard/backend/src/main.rs)、[worker/server.py](file:///Users/zlux/subPlugin/cpr-onboard/worker/server.py)：
    - `PoolSettings` 新增向后兼容字段 `loginFlowMode`（默认 `"direct_oauth"`，可切回 `"web_legacy"`）与 `forceIpv4`（默认 `true`）；
    - `resolve_login_proxy_candidates` 优先级：单号登录代理 > 设置多行代理池（轮询）> CPR 代理（无鉴权直用 `curl_cffi`；带鉴权自动走 `CprHostProxy` 宿主通道免填账密）> 直连；
    - 故障切换严格限定为纯网络/连接超时/握手失败（最多切换 3 条代理），触发风控（`security_check`/`PROXY_RISK_CONTROL`）或密码/2FA/人机校验立即停止；
    - 新增 `POST api/proxies/preflight` 管理接口；内置运行包下载取代理池首条地址避免多行字符串传给 `reqwest::Proxy::all`；同步 `worker/server.py` 兼容 `loginFlowMode` 与 `forceIpv4`；
  - [App.vue](file:///Users/zlux/subPlugin/cpr-onboard/frontend/src/App.vue)、[api.ts](file:///Users/zlux/subPlugin/cpr-onboard/frontend/src/api.ts)、[types.ts](file:///Users/zlux/subPlugin/cpr-onboard/frontend/src/types.ts)、[style.css](file:///Users/zlux/subPlugin/cpr-onboard/frontend/src/style.css)：顶栏展示当前生效模式胶囊（`直连 OAuth · IPv4` / `Web 流程`）；主表带鉴权 CPR 代理显示「自动走 CPR 宿主通道（免填账密）」；设置弹窗新增「登录入口模式」下拉框、多行「登录 / 下载代理池」文本域 +「检测 CPR 代理 / 检测代理池」实时结果面板 +「强制 IPv4 出站」开关；单号编辑支持多行登录代理覆盖；
  - 版本与文档：递增至 `0.1.5`（[plugin.json](file:///Users/zlux/subPlugin/cpr-onboard/plugin.json)、[Cargo.toml](file:///Users/zlux/subPlugin/cpr-onboard/backend/Cargo.toml)、[package.json](file:///Users/zlux/subPlugin/cpr-onboard/frontend/package.json)），新增 [v0.1.5.md](file:///Users/zlux/subPlugin/cpr-onboard/docs/releases/v0.1.5.md)，同步更新 [PROJECT.md](file:///Users/zlux/subPlugin/cpr-onboard/PROJECT.md) 与 [TASKS.md](file:///Users/zlux/subPlugin/cpr-onboard/TASKS.md)。
- **验证**：
  - 后端：`cargo fmt --check` 通过、`cargo test --locked --offline`（11/11 通过，含 `host_proxy_bridge` base64/头清洗单测、带鉴权 CPR 代理自动选 `CprHostProxy`、多行代理池解析轮询、纯传输错误才故障切换、风控/密码错立即停止、真实子进程 `direct_oauth` + `CURL_CFFI_IP_FAMILY=4` + `tls_transport.py` 补丁与脱敏验证）、`cargo clippy --locked --offline --all-targets -- -D warnings`（0 告警）；
  - `CprHostProxySession` Python 端到端模拟：启动本地模拟 NDJSON 桥接服务验证 Token 鉴权拒绝、`allow_redirects=False` 保留 302、`allow_redirects=True` 自动跟随并携带 Cookie、`gzip` 解压与 `cookies.jar` 遍历全部通过；
  - 真实 `toSub2` 补丁与 Node 端到端模拟：基于固定版本 `poxiao33/toSub2`（`8548397e89bf80e508eda64a87e0d556d43abc84`）+ `openai_codex_oauth_adapter.py` 应用 `RUNNER_PY` 补丁并校验 JS/Python 语法（含 `cpr_host_proxy_session.py` 桥接分支与 IPv4 补丁）均通过；本地模拟 `auth.openai.com` + `chatgpt.com` 陷阱服务器 5 个场景全部通过且 `chatgpt.com` 命中 0 次；
  - 前端与 CI 校验：`pnpm --dir frontend build`（`vue-tsc --noEmit && vite build`）通过；`worker/server.py`、`PREFLIGHT_PY` 与 CI 版本/发布说明一致性脚本通过。
- **未验证项**：① 本机未开启 Chrome 远程调试，本次新增设置控件未做浏览器自动化截图核验；② 真实 Linux `x86_64` CPR `3.70.0` 宿主机下 `host.http.proxy` 宿主通道（Rustls TLS）直连 `auth.openai.com` 是否会被 Cloudflare 放行，待推送发布 `v0.1.5` 后由用户实测验证（若放行则永久免填代理账密；若宿主通道遇风控则可按提示填入代理池切换 `curl_cffi` Chrome 指纹）。

## 2026-12-31 (Asia/Shanghai) — `v0.1.4`：杜绝带鉴权 CPR 代理静默回退直连、透明展示登录出口与自动 `socks5h://` 远端 DNS

- **问题**：用户升级 `v0.1.3` 后，内置 2FA 引擎已成功跑通进入 `web_login` 阶段，并先在直连下返回明确诊断 `HTTP 403 security_check`；随后用户在账号上选择了带账密鉴权的 CPR 代理（`Imported proxy 5fb68cdd`），但因 CPR `/api/admin/proxies` 不暴露代理密码，`resolve_worker_proxy` 静默返回 `None` 回退到了服务器直连，导致仍旧报相同 403 且页面未提示未走代理。
- **改动**：
  - 后端 [engine.rs](file:///Users/zlux/subPlugin/cpr-onboard/backend/src/engine.rs)：
    - 将 `resolve_worker_proxy` 升级为强类型 `ResolvedLoginProxy`（`ExplicitUrl` / `CprPublicEndpoint` / `CprProxyNeedsAuth` / `Direct`）；所选 CPR 代理带鉴权且未配置登录代理 URL 时直接返回清晰引导错误（不静默走直连、不扣失败计数、不标需人工介入）；
    - 新增 `normalize_login_proxy_url` 自动将 `socks5://` 归一为 `socks5h://`（远端 DNS，防国内服务器 DNS 污染）；
    - 新增 `mask_proxy_for_display`（去除账密仅留 `scheme://host:port`），在所有登录成功/失败日志与报错中附带 `[登录出口：...]`；新增单测覆盖；
  - 前端 [App.vue](file:///Users/zlux/subPlugin/cpr-onboard/frontend/src/App.vue) & [style.css](file:///Users/zlux/subPlugin/cpr-onboard/frontend/src/style.css)：下拉代理列表标注 `[带鉴权]`；主表「出口代理」列及移动端卡片实时显示脱敏后的「登录出口」或在带鉴权未配登录代理时显示橙色提醒；
  - 版本与文档：升级至 `0.1.4`（[plugin.json](file:///Users/zlux/subPlugin/cpr-onboard/plugin.json)、[package.json](file:///Users/zlux/subPlugin/cpr-onboard/frontend/package.json)、[Cargo.toml](file:///Users/zlux/subPlugin/cpr-onboard/backend/Cargo.toml)），新增 [v0.1.4.md](file:///Users/zlux/subPlugin/cpr-onboard/docs/releases/v0.1.4.md)，同步更新 `TASKS.md`。
- **验证**：
  - 后端：`cargo fmt --check`、`cargo test --locked --offline`（10/10 通过）、`cargo clippy --locked --offline --all-targets -- -D warnings`（0 告警）；
  - 前端：`pnpm --dir frontend build`（`vue-tsc --noEmit && vite build`）通过；CI 版本一致性校验通过。
- **未验证项**：本机未开启 Chrome 远程调试，UI 变更未做浏览器自动化截图；待用户填入带账密的登录代理 URL 实测（在现有 `v0.1.3` 或推送后的 `v0.1.4` 均可直接验证）。

## 2026-12-31 (Asia/Shanghai) — `v0.1.3`：深度全链路审计与根治「登录中止于阶段 starting」、并发卡顿及手机端裁切

- **问题**：用户在真实 CPR 宿主机安装 `v0.1.2`（顶部已显示 `● 内置 2FA 引擎就绪`）后点击「一键上号」，持续报 **`登录中止于阶段 starting`**；同时手机端表格左右严重裁切，请求全面彻底排查。
- **逐层核查定位的全部问题（共 10 项）**：
  1. **缺少 `TOSUB2_PYTHON`（导致 `starting` 直接中止的主因）**：对照 `sub2api-z/backend/internal/reauthruntime_z/runtime.go:257` 与 `poxiao33/toSub2/src/tls-transport.mjs:452`，`tls-transport.mjs` 启动 Python `curl_cffi` TLS 指纹子进程依赖 `TOSUB2_PYTHON`；`v0.1.2` 在 `env_clear()` 后未设置该变量，导致 `findPythonCommand()` 回退搜索系统 `python3`（无 `curl_cffi`），在进入 `web_login` 前即于 `starting` 阶段中止；
  2. **密码与 2FA 环境变量名写错**：`runtime.rs` 与 `worker/server.py` 均误传 `SUB2API_LOGIN_PASSWORD` / `SUB2API_LOGIN_TOTP_SECRET`，而 `toSub2/src/protocol-login.mjs` 实际读取 **`CHATGPT_LOGIN_PASSWORD`**、**`CHATGPT_TOTP_SECRET`** 与 **`CHATGPT_PROXY_MAX_ATTEMPTS=1`**；
  3. **结构化诊断 JSON 字段名写错**：`openai_codex_diagnostics.mjs` 写入字段是 `diag["reason"]`，而 `runtime.rs` 与 `worker/server.py` 误读不存在的 `diag["error"]`，导致永远吞掉真实原因只打印 `登录中止于阶段 starting`，且 `detect_needs_human` 漏掉 `security_check` / `phone_verification_required`；
  4. **子进程工作目录未隔离**：`RUNNER_PY` 与 `worker/server.py` 运行 `node` 未设置 `cwd=work_dir`，且 `worker/server.py` 对便携包目录名（`toSub2` 误写，实际为 `tosub2`）和 `node` 路径（`node/bin/node`，实际为 `node`）判断有误；
  5. **401 原地重登覆写既有 CPR 账号名与旧代理风险**：对照 CPR `3.70.0` `upsert_provider_account_in_transaction`，冲突更新会执行 `name = excluded.name`，原代码固定传 `--sub2api-name email` 会把重命名后的账号（如 `0-0-team5x-...`）覆盖回裸邮箱；且重登若传入已停用的原代理 ID 会报错；
  6. **粗粒度 `op_lock` 阻塞全站**：登录耗时 15–90s 期间持有全局 `op_lock`，阻塞 `GET api/bootstrap` 刷新与 2FA 倒计时更新；
  7. **批量上号易撞 120s RPC 超时且丢进度**：原 `POST api/pool/onboard` 整批循环结束后才 `save_pool`，且前端把多账号打包在单次 120s 管理请求内；
  8. **`api/bootstrap` 吞掉 CPR 拉取失败导致误清在线状态**：`list_openai_accounts(host).await.unwrap_or_default()` 在 CPR 瞬时失败时传入空数组给 `sync_pool_with_cpr`，会把全部在线号错标回 `standby` 并落盘；
  9. **前端细节缺陷**：30 秒 2FA 静默刷新误清空 `error` 报错条；「编辑凭据」弹窗状态下拉缺少 `online` / `needs_human` 选项；
  10. **移动端表格严重裁切**：窄屏下 6 列宽表横向溢出裁切邮箱与操作按钮，且 5 张 KPI 卡片在 2 列网格末尾留出半行空洞。
- **具体改动与涉及文件**：
  - [runtime.rs](file:///Users/zlux/subPlugin/cpr-onboard/backend/src/runtime.rs)：补传 `TOSUB2_PYTHON`、`CHATGPT_LOGIN_PASSWORD`、`CHATGPT_TOTP_SECRET`、`CHATGPT_PROXY_MAX_ATTEMPTS=1`、`CPR_ONBOARD_ACCOUNT_NAME` 并设 `cwd=work_dir`；升级 `SELFCHECK_PY` 真实校验 `import curl_cffi` + `node --version` + `prepare_codex_runtime`；修复 `format_protocol_failure` 读取 `diag["reason"]` 并输出可读中文诊断 + 脱敏错误详情（自动脱敏密码/2FA/邮箱/代理账密/JWT）；新增真实子进程端到端单测 `runner_passes_expected_env_vars_cwd_and_redacts_secrets_on_failure`；
  - [worker/server.py](file:///Users/zlux/subPlugin/cpr-onboard/worker/server.py)：同步修正 `tosub2`/`node`/`python` 路径、`TOSUB2_PYTHON`/`CHATGPT_LOGIN_PASSWORD`/`CHATGPT_TOTP_SECRET`/`cwd` 及 `diag["reason"]`；
  - [engine.rs](file:///Users/zlux/subPlugin/cpr-onboard/backend/src/engine.rs) & [main.rs](file:///Users/zlux/subPlugin/cpr-onboard/backend/src/main.rs)：拆分 `state_lock` + 账号级 `in_flight` + `reconcile_lock`，登录不锁全站、逐条即时落盘；401 原地重登保留 CPR 原账号名与既有代理；`api/bootstrap` 仅在 CPR 拉取成功时同步并暴露 `runningIds` / `syncWarning`；`api/worker/test` 内置模式执行真实自检；`api/pool/update` 补齐 5 种状态；
  - [App.vue](file:///Users/zlux/subPlugin/cpr-onboard/frontend/src/App.vue)、[types.ts](file:///Users/zlux/subPlugin/cpr-onboard/frontend/src/types.ts)、[style.css](file:///Users/zlux/subPlugin/cpr-onboard/frontend/src/style.css)：`≤ 768px` 切换无裁切移动端卡片列表（含日志卡片）与 `2+2+1` 通栏 KPI 网格；批量上号改为逐条请求并实时展示进度条；静默 2FA 刷新不再清空错误提示；补全编辑状态下拉与登录代理提示；
  - 版本递增至 `0.1.3`（[plugin.json](file:///Users/zlux/subPlugin/cpr-onboard/plugin.json)、[package.json](file:///Users/zlux/subPlugin/cpr-onboard/frontend/package.json)、[Cargo.toml](file:///Users/zlux/subPlugin/cpr-onboard/backend/Cargo.toml)），新增 [v0.1.3.md](file:///Users/zlux/subPlugin/cpr-onboard/docs/releases/v0.1.3.md)。
- **验证**：
  - 后端：`cargo fmt --check` 通过、`cargo test --locked --offline`（8 项单测含真实子进程 env/cwd/脱敏验证 + 1 项 `host_compatibility`，9/9 通过）、`cargo clippy --locked --offline --all-targets -- -D warnings`（0 告警）；
  - 真实二进制与 Worker 集成冒烟：启动编译后的 `cpr-onboard` 真实二进制走完 CPR v9 RPC 握手、导入、CAS 状态写入、503 降级保护（确认不误清在线状态）与状态更新；`worker/server.py` 模拟 `sub2api-reauth` 布局运行通过；`python3 -m py_compile` 通过；
  - 前端：`pnpm --dir frontend build`（`vue-tsc --noEmit && vite build`）通过；CI 版本一致性校验通过。
- **未验证项**：① 本机 Chrome 未开启远程调试端口，移动端 `390×844` 与桌面端实时浏览器截图本次未能自动化核验；② 待推送 `v0.1.3` 后在真实 Linux `x86_64` CPR `3.70.0` 宿主机实测完整一键上号（含无代理/配置代理）与 Team 401 原地重登闭环。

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
