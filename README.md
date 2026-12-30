# CPR Team 上号（`cpr-onboard`）

轻量级 Codex Proxy RS（CPR `3.70.0`）独立插件：专注 **Team 账号一键上号、候补池管理与 401 自动原地重新登录**。

## 特性

- **免加密口令、开箱即用**：凭据直接保存在 CPR 插件私有状态库中，无需配置 `encryptionKey`；页面列表默认隐藏明文密码与 2FA 密钥，仅展示实时 6 位 TOTP 验证码与一键复制。
- **Team 401 自动原地重新登录**（默认开启）：后台巡检发现池内账号在 CPR 报 `401` / `credential_expired` / `token_revoked` 时，携带原 `accountId` 调 CPR 官方 `oauth/start` → 轻量 2FA Worker → `oauth/complete` 原地刷新凭据并恢复启用，完整保留原分组、原权重、原代理与生命周期记录（自带冷却时间与连续失败上限防烧号）。
- **一键上号 & 批量导入**：支持 `邮箱----密码----2FA[----备注[----代理URL]]`（兼容 `|`、Tab、逗号与 `otpauth://`），新号上号一次性写入目标分组、轮询分配最少号出口代理、默认权重（推荐 `100`）与并发上限。
- **SIWC 默认不启用**：默认仅上原生 Codex OAuth 账号（设置页留有可选开关，默认关闭）。
- **实时 2FA 手工兜底**：未部署 Worker 或遇到人机校验时，点击「手工授权」一键生成授权链接、复制邮箱/密码/实时 6 位 2FA 码，粘贴回调 URL 即完成上号或原地重登。
- **可选水位自动补位**（默认关闭）：按需开启目标正常组最少在线 Team 数，跌破水位自动从候补池抽号补位。

## 配套轻量 Worker

参见 [worker/README.md](worker/README.md)，支持接自定义无浏览器 2FA 脚本、`sub2api-z` `reauth-runtime` 或任意兼容 `POST /login` 协议的外部服务（含未来本机 `fingerprint-chromium` 辅助脚本）。
