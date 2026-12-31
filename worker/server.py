#!/usr/bin/env python3
"""Lightweight companion HTTP Worker for cpr-onboard.

Exposes:
  - GET  /health
  - POST /login  { authorizeUrl, email, password, totpSecret, totpCode, proxyUrl, mode }
                 -> { ok: true, callbackUrl: "..." }
                 or { ok: false, needsHuman: true/false, error: "..." }

Pluggable execution backends:
  1. CPR_LOGIN_CMD: custom command that receives JSON on stdin and prints JSON on stdout
     (works for browserless 2FA scripts or future local fingerprint-chromium helper).
  2. REAUTH_RUNTIME_DIR: path to an unpacked sub2api-z reauth-runtime directory
     containing openai_codex_oauth_adapter.py / toSub2 pure-HTTP protocol stack.
"""

from __future__ import annotations

import argparse
import hmac
import json
import os
import shlex
import subprocess
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

MAX_BODY_BYTES = 128 * 1024
DEFAULT_TIMEOUT_SECS = 110


def _detect_needs_human(msg: str) -> bool:
    lower = msg.lower()
    return any(
        kw in lower
        for kw in (
            "captcha",
            "turnstile",
            "arkose",
            "security_check",
            "phone_verification_required",
            "email_otp_required",
            "otp",
            "verification code",
            "email code",
            "needs_human",
            "human",
        )
    )


def _run_custom_cmd(cmd: str, payload: dict[str, Any], timeout: int) -> dict[str, Any]:
    proc = subprocess.run(
        shlex.split(cmd),
        input=json.dumps(payload).encode("utf-8"),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout,
        check=False,
    )
    stdout = proc.stdout.decode("utf-8", errors="replace").strip()
    stderr = proc.stderr.decode("utf-8", errors="replace").strip()
    if stdout:
        try:
            data = json.loads(stdout.splitlines()[-1])
            if isinstance(data, dict):
                return data
        except json.JSONDecodeError:
            pass
    err = stderr or stdout or f"Worker 命令退出码 {proc.returncode}"
    return {"ok": False, "needsHuman": _detect_needs_human(err), "error": err[:400]}


def _run_reauth_runtime(runtime_dir: str, payload: dict[str, Any], timeout: int) -> dict[str, Any]:
    """Bridges directly into an unpacked sub2api-z reauth-runtime (poxiao33/toSub2)."""
    import shutil
    import tempfile

    rt = Path(runtime_dir).resolve()
    tosub2_root = rt / "tosub2" if (rt / "tosub2").is_dir() else (rt / "toSub2" if (rt / "toSub2").is_dir() else rt)
    node_bin = (
        str(rt / "node")
        if (rt / "node").is_file()
        else (str(rt / "node" / "bin" / "node") if (rt / "node" / "bin" / "node").is_file() else (shutil.which("node") or "node"))
    )
    python_bin = str(rt / "python") if (rt / "python").is_file() else sys.executable
    adapter_py = rt / "openai_codex_oauth_adapter.py"
    if not adapter_py.is_file():
        return {
            "ok": False,
            "needsHuman": False,
            "error": f"REAUTH_RUNTIME_DIR ({runtime_dir}) 缺少 openai_codex_oauth_adapter.py，请检查运行包或改用 CPR_LOGIN_CMD",
        }
    if str(rt) not in sys.path:
        sys.path.insert(0, str(rt))
    from openai_codex_oauth_adapter import prepare_codex_runtime  # type: ignore

    email = str(payload.get("email") or "").strip()
    account_name = str(payload.get("accountName") or email).strip() or email
    password = str(payload.get("password") or "")
    totp_secret = str(payload.get("totpSecret") or "").strip()
    proxy_url = str(payload.get("proxyUrl") or "").strip()
    login_flow = str(payload.get("loginFlowMode") or "direct_oauth").strip() or "direct_oauth"
    force_ipv4 = bool(payload.get("forceIpv4", True))
    with tempfile.TemporaryDirectory(prefix="cpr-onboard-worker-") as tmp_dir:
        tmp = Path(tmp_dir)
        out_path = tmp / "oauth.json"
        diag_path = tmp / "diagnostic.json"
        try:
            script = prepare_codex_runtime(tosub2_root, tmp)
        except Exception as exc:
            return {"ok": False, "needsHuman": False, "error": f"准备 toSub2 运行环境失败：{exc}"}
        # Patch tls_transport.py for CURL_CFFI_IP_FAMILY=4 when enabled
        tls_py = script.parent / "tls_transport.py"
        if force_ipv4 and tls_py.is_file():
            try:
                tls_src = tls_py.read_text(encoding="utf-8")
                if "_cpr_curl_options" not in tls_src and "from urllib.parse import urljoin, urlparse" in tls_src:
                    tls_src = tls_src.replace(
                        "from urllib.parse import urljoin, urlparse",
                        "from urllib.parse import urljoin, urlparse\n"
                        "import os as _cpr_os\n"
                        "def _cpr_curl_options(proxy_url=None):\n"
                        "    fam = str(_cpr_os.environ.get('CURL_CFFI_IP_FAMILY', '')).strip()\n"
                        "    if fam not in ('4', '6'): return None\n"
                        "    if fam == '4' and proxy_url and ':' in (urlparse(str(proxy_url)).hostname or ''): return None\n"
                        "    try:\n"
                        "        from curl_cffi import CurlOpt as _co\n"
                        "        opt = _co.IPRESOLVE\n"
                        "    except Exception:\n"
                        "        opt = 113\n"
                        "    return {opt: 1 if fam == '4' else 2}\n",
                        1,
                    )
                    tls_src = tls_src.replace(
                        "                self.session = requests.Session(**session_options)",
                        "                _cpr_opts = _cpr_curl_options(self.proxy)\n"
                        "                if _cpr_opts: session_options['curl_options'] = _cpr_opts\n"
                        "                self.session = requests.Session(**session_options)",
                        1,
                    )
                    tls_py.write_text(tls_src, encoding="utf-8")
            except Exception:
                pass
        # Optional direct_oauth patch when companion direct_oauth_patch.mjs is present next to repo
        direct_src = Path(__file__).resolve().parent.parent / "backend" / "src" / "direct_oauth_patch.mjs"
        if login_flow == "direct_oauth" and direct_src.is_file():
            try:
                shutil.copy2(direct_src, script.parent / "cpr_direct_oauth.mjs")
                s_txt = script.read_text(encoding="utf-8")
                imp_m = 'import {resolveCodexLoginPage} from "./openai_codex_login.mjs";'
                prep_m = '    await transport.prepareProxy(proxyTemplate, `${chatgptBase}/`);'
                loop_m = '      if (!email) throw new Error("Email is required");\n\n      console.log("[1/5] Start ChatGPT web login");'
                if imp_m in s_txt and prep_m in s_txt and loop_m in s_txt:
                    s_txt = s_txt.replace(imp_m, imp_m + '\nimport {runDirectCodexOauth} from "./cpr_direct_oauth.mjs";', 1)
                    s_txt = s_txt.replace(prep_m, '    await transport.configure(proxyTemplate || null, { force: true });', 1)
                    s_txt = s_txt.replace(
                        loop_m,
                        '      if (!email) throw new Error("Email is required");\n'
                        '      if (!args.webOnly) {\n'
                        '        codex = await runDirectCodexOauth(client, {\n'
                        '          authBase, email, rl,\n'
                        '          password: process.env.CHATGPT_LOGIN_PASSWORD || "",\n'
                        '          totpSecret: process.env.CHATGPT_TOTP_SECRET || "",\n'
                        '          codexClientId: codexOptions.codexClientId,\n'
                        '          codexRedirectUri: codexOptions.codexRedirectUri,\n'
                        '        }, {\n'
                        '          protocolDiagnostic, createSentinelHeaders, authJsonStep, getContinueUrl,\n'
                        '          verifyPassword, completeTotpMfaIfNeeded, completeAccountProfileIfNeeded,\n'
                        '          isPasswordLoginPage, isEmailVerificationPage, isAuthLoginPage, isLocalCallback,\n'
                        '          isPhoneBindingRequired, extractFirstSessionId, observeProtocolResponse, assertOk,\n'
                        '        });\n'
                        '        break;\n'
                        '      }\n\n'
                        '      console.log("[1/5] Start ChatGPT web login");',
                        1,
                    )
                    script.write_text(s_txt, encoding="utf-8")
            except Exception:
                pass
        cmd = [
            node_bin,
            str(script),
            "--email",
            email,
            "--output-mode",
            "sub2api",
            "--sub2api-out",
            str(out_path),
            "--sub2api-name",
            account_name,
        ]
        if proxy_url:
            cmd.extend(["--proxy", proxy_url])
        env = os.environ.copy()
        env["TOSUB2_ROOT"] = str(tosub2_root)
        env["TOSUB2_PYTHON"] = python_bin
        env["NODE_EXECUTABLE"] = node_bin
        env["CHATGPT_LOGIN_PASSWORD"] = password
        env["CHATGPT_PROXY_MAX_ATTEMPTS"] = "1"
        env["CPR_ONBOARD_LOGIN_FLOW"] = login_flow
        if force_ipv4:
            env["CURL_CFFI_IP_FAMILY"] = "4"
        else:
            env.pop("CURL_CFFI_IP_FAMILY", None)
        if totp_secret:
            env["CHATGPT_TOTP_SECRET"] = totp_secret
        else:
            env.pop("CHATGPT_TOTP_SECRET", None)
        env["SUB2API_PROTOCOL_DIAGNOSTIC_PATH"] = str(diag_path)
        env["SUB2API_PROTOCOL_TASK_ID"] = "1"
        for k in ("CHATGPT_BASE", "AUTH_BASE", "CHATGPT_PROXY_URL", "OPENAI_CODEX_EXPECTED_WORKSPACE"):
            env.pop(k, None)
        proc = subprocess.run(
            cmd,
            cwd=tmp_dir,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            timeout=timeout,
            check=False,
        )
        if out_path.is_file():
            try:
                doc = json.loads(out_path.read_text(encoding="utf-8"))
                return {"ok": True, "tokens": doc}
            except Exception as exc:
                return {"ok": False, "needsHuman": False, "error": f"解析输出凭据失败：{exc}"}
        err = (proc.stderr or proc.stdout).decode("utf-8", errors="replace").strip()
        if diag_path.is_file():
            try:
                diag = json.loads(diag_path.read_text(encoding="utf-8"))
                stage = str(diag.get("stage") or "").strip()
                reason = str(diag.get("reason") or diag.get("error") or "").strip()
                if reason == "none":
                    reason = ""
                if stage and reason:
                    err = f"登录失败（阶段：{stage}，原因：{reason}）" + (f" · {err}" if err else "")
                elif reason:
                    err = reason
                elif stage and not err:
                    err = f"登录中止于阶段 {stage}"
            except Exception:
                pass
        err = err or f"toSub2 退出码 {proc.returncode}"
        return {"ok": False, "needsHuman": _detect_needs_human(err), "error": err[:400]}


class Handler(BaseHTTPRequestHandler):
    token: str = ""
    login_cmd: str = ""
    runtime_dir: str = ""
    timeout_secs: int = DEFAULT_TIMEOUT_SECS

    def log_message(self, fmt: str, *args: Any) -> None:
        # Never log request bodies or credentials.
        sys.stderr.write(f"[cpr-onboard-worker] {self.address_string()} - {fmt % args}\n")

    def _send_json(self, status: int, body: dict[str, Any]) -> None:
        raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _authorized(self) -> bool:
        if not self.token:
            return True
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return False
        got = auth[7:].strip()
        return hmac.compare_digest(got, self.token)

    def do_GET(self) -> None:  # noqa: N802
        if self.path.split("?", 1)[0] != "/health":
            self._send_json(404, {"error": "not found"})
            return
        if not self._authorized():
            self._send_json(401, {"error": "unauthorized"})
            return
        backend = (
            "custom_cmd"
            if self.login_cmd
            else ("reauth_runtime" if self.runtime_dir else "unconfigured")
        )
        self._send_json(200, {"ok": True, "backend": backend})

    def do_POST(self) -> None:  # noqa: N802
        if self.path.split("?", 1)[0] != "/login":
            self._send_json(404, {"error": "not found"})
            return
        if not self._authorized():
            self._send_json(401, {"error": "unauthorized"})
            return
        length = int(self.headers.get("Content-Length") or "0")
        if length <= 0 or length > MAX_BODY_BYTES:
            self._send_json(400, {"ok": False, "error": "invalid request body length"})
            return
        try:
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
        except Exception:
            self._send_json(400, {"ok": False, "error": "invalid JSON body"})
            return
        if not payload.get("authorizeUrl") or not payload.get("email"):
            self._send_json(400, {"ok": False, "error": "missing authorizeUrl or email"})
            return

        try:
            if self.login_cmd:
                result = _run_custom_cmd(self.login_cmd, payload, self.timeout_secs)
            elif self.runtime_dir:
                result = _run_reauth_runtime(self.runtime_dir, payload, self.timeout_secs)
            else:
                result = {
                    "ok": False,
                    "needsHuman": False,
                    "error": "Worker 未配置执行引擎：请设置 CPR_LOGIN_CMD 或 REAUTH_RUNTIME_DIR",
                }
        except subprocess.TimeoutExpired:
            result = {"ok": False, "needsHuman": False, "error": f"Worker 执行超时（>{self.timeout_secs}s）"}
        except Exception as exc:
            result = {"ok": False, "needsHuman": False, "error": str(exc)[:400]}

        status = (
            200
            if result.get("callbackUrl") or result.get("callback_url") or result.get("tokens")
            else 422
        )
        self._send_json(status, result)


def main() -> None:
    parser = argparse.ArgumentParser(description="CPR Onboard lightweight 2FA HTTP Worker")
    parser.add_argument("--host", default=os.getenv("CPR_ONBOARD_WORKER_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.getenv("CPR_ONBOARD_WORKER_PORT", "18790")))
    parser.add_argument("--token", default=os.getenv("CPR_ONBOARD_WORKER_TOKEN", ""))
    parser.add_argument("--login-cmd", default=os.getenv("CPR_LOGIN_CMD", ""))
    parser.add_argument("--runtime-dir", default=os.getenv("REAUTH_RUNTIME_DIR", ""))
    parser.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT_SECS)
    args = parser.parse_args()

    Handler.token = args.token.strip()
    Handler.login_cmd = args.login_cmd.strip()
    Handler.runtime_dir = args.runtime_dir.strip()
    Handler.timeout_secs = max(15, args.timeout)

    server = ThreadingHTTPServer((args.host, args.port), Handler)
    sys.stderr.write(
        f"[cpr-onboard-worker] listening on http://{args.host}:{args.port} "
        f"(auth={'on' if Handler.token else 'off'})\n"
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
