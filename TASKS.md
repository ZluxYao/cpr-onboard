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

## 待办

- [ ] 在真实 CPR `3.70.0` Linux 宿主机升级 `v0.1.2` 实测内置 2FA 引擎首次自动准备、一键上号与 Team 401 自动原地重登闭环
- [ ] 后续可选：接入本机 `fingerprint-chromium` 作为 `CPR_LOGIN_CMD` 后端，实现本地可见窗口一键上号（自动接管 `127.0.0.1:1455` 回调）
