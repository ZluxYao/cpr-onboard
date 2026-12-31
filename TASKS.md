# CPR Team 上号（`cpr-onboard`）任务清单

## 已完成

- [x] `v0.1.0`：建立独立轻量插件仓库 `cpr-onboard`（`personal.cpr-onboard`），免加密口令、SIWC 默认关闭
- [x] 纯 Rust RFC 6238 TOTP 实时 6 位验证码生成器（支持 Base32 与 `otpauth://`）
- [x] 批量导入凭据池（`邮箱----密码----2FA` 多分隔符去重）、实时 2FA 倒计时复制与手工授权兜底弹窗
- [x] 对接 CPR 官方 `oauth/start` + `oauth/complete` 一键上号（自动绑定分组/轮询代理/默认权重 100/并发）与 **Team 401 自动原地重登**（带冷却与连续失败上限护栏）
- [x] 可选水位自动补位（默认关闭）与配套零依赖 Python 轻量 HTTP Worker（`worker/server.py`）
- [x] 配置 `scripts/package.sh` 与 GitHub Actions `x86_64-unknown-linux-gnu` 自动打包发布流水线
- [x] 推送 `main` 与 `v0.1.0` / `v0.1.1` 修复乐观锁 `state version conflicts` 并发布 Linux `x86_64` 归档
- [x] `v0.1.2`：内置托管无浏览器 2FA 登录引擎（自动下载、SHA-256 校验、安全解压并自检 `sub2api-reauth` 便携运行包，安装即用免配外部 Worker）
- [x] `v0.1.3`：全链路深度排查与修复（补传 `TOSUB2_PYTHON`、修正 `CHATGPT_LOGIN_PASSWORD`/`CHATGPT_TOTP_SECRET`/`cwd`、修正 `diag["reason"]` 中文诊断与脱敏、保留 401 重登原账号名与代理、拆分粗锁防止阻塞与批处理超时、修复 503 同步误清与 30s 刷新吞报错、重构 `≤768px` 移动端卡片布局消除裁切）
- [x] `v0.1.4`：杜绝带鉴权 CPR 代理静默回退到服务器直连（改为显式提示填入登录代理 URL）、自动升级 `socks5://` → `socks5h://`、主表与报错/日志透明展示脱敏后的实际登录出口
- [x] `v0.1.5`：自动通过 CPR 官方 `host.http.proxy` 宿主通道复用带鉴权 CPR 代理（免重复填密码）、直连 `auth.openai.com/oauth/authorize` 跳过 `chatgpt.com` 首页、邮箱验证自动切密码+2FA、多行登录代理池轮换 + 一键预检 + 强制 IPv4 出站
- [x] `v0.1.6`：新号上号后自动按套餐改名（对齐 CPR 哨兵三态命名规则）与自动设置并发上限（按套餐表 + 兜底默认并发），支持设置页一键「套用到已在线号」
- [x] `v0.1.7`：移除 `plugin.json` 中 `engines.codex-proxy-rs` 的 `<=3.70.0` 上限并改为 `>=3.70.0-rc.4`（同步更新 `host_compatibility.rs`），支持 CPR `3.71.0` 及后续正式版升级重启后自动启动
- [x] `v0.1.8`：自动补位加号升级为双模式（按在线数量 / 按并发阈值自动加号〔支持在跑并发数 > N 或占用率 ≥ X%，含单次加号数与加号冷却〕/ 双条件），`bootstrap` 返回目标组健康 Team 实时并发统计，并将设置弹窗重构为「上号与规则 / 自动维护 / 登录与代理池」三分栏标签页告别拥挤堆叠

## 待办

- [ ] 推送 `v0.1.8` 并在真实 CPR 宿主机验证分栏设置弹窗与按并发阈值自动加号闭环
- [ ] 后续可选：接入本机 `fingerprint-chromium` 作为 `CPR_LOGIN_CMD` 后端，实现本地可见窗口一键上号（自动接管 `127.0.0.1:1455` 回调）
