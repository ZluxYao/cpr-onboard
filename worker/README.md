# CPR Onboard 轻量 2FA HTTP Worker

`cpr-onboard` 插件本体只负责在 CPR 内做凭据候补池、实时 6 位 TOTP、Team 401 巡检与官方 OAuth 落库（零浏览器、`< 15 MB` 内存）。
需要自动执行无浏览器 2FA 登录或接外部执行器时，只需在同机启动本轻量 Worker（或在插件「配置与 Worker」中直接填外部兼容地址）。

## 接口约定

- `GET /health` → `200 { "ok": true, "backend": "..." }`
- `POST /login`（`Authorization: Bearer <token>` 可选）
  - 请求体：
    ```json
    {
      "authorizeUrl": "https://auth.openai.com/oauth/authorize?...",
      "email": "team@example.com",
      "password": "...",
      "totpSecret": "BASE32SECRET",
      "totpCode": "123456",
      "proxyUrl": "http://user:pass@host:port",
      "mode": "onboard"
    }
    ```
  - 成功返回 `200`：`{ "ok": true, "callbackUrl": "http://localhost:1455/auth/callback?code=...&state=..." }`
  - 遇到人机校验/邮箱验证码返回 `422`：`{ "ok": false, "needsHuman": true, "error": "触发人机校验，请在插件点「手工授权」完成" }`

## 启动方式

```bash
export CPR_ONBOARD_WORKER_TOKEN="your-random-token"
# 方式 1：接入自定义执行脚本（stdin 读 JSON，stdout 末行输出 JSON）
export CPR_LOGIN_CMD="/path/to/your-login-runner"
# 或方式 2：指向已解压的 sub2api-z reauth-runtime 目录
# export REAUTH_RUNTIME_DIR="/opt/sub2api/reauth-runtime"

python3 server.py --host 127.0.0.1 --port 18790
```

然后在 CPR 插件「配置与 Worker」填入 `http://127.0.0.1:18790/login` 与 Token，点击「测试连通」即可。
