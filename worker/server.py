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

    rt = Path(runtime_dir)
    tosub2_root = rt / "toSub2" if (rt / "toSub2").is_dir() else rt
    node_bin = str(rt / "node" / "bin" / "node") if (rt / "node" / "bin" / "node").is_file() else (shutil.which("node") or "node")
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
    password = str(payload.get("password") or "")
    totp_secret = str(payload.get("totpSecret") or "").strip()
    proxy_url = str(payload.get("proxyUrl") or "").strip()
    with tempfile.TemporaryDirectory(prefix="cpr-onboard-worker-") as tmp_dir:
        tmp = Path(tmp_dir)
        out_path = tmp / "oauth.json"
        diag_path = tmp / "diagnostic.json"
        try:
            script = prepare_codex_runtime(tosub2_root, tmp)
        except Exception as exc:
            return {"ok": False, "needsHuman": False, "error": f"准备 toSub2 运行环境失败：{exc}"}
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
            email,
        ]
        if proxy_url:
            cmd.extend(["--proxy", proxy_url])
        env = os.environ.copy()
        env["SUB2API_LOGIN_PASSWORD"] = password
        if totp_secret:
            env["SUB2API_LOGIN_TOTP_SECRET"] = totp_secret
        env["SUB2API_PROTOCOL_DIAGNOSTIC_PATH"] = str(diag_path)
        env["SUB2API_PROTOCOL_TASK_ID"] = "1"
        proc = subprocess.run(
            cmd,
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
                err = str(diag.get("error") or diag.get("stage") or err)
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
