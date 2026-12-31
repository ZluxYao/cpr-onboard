"""Stdlib HTTP session adapter forwarding requests through cpr-onboard's local
loopback bridge into CPR's official `host.http.proxy` RPC.

This lets `cpr-onboard` reuse authenticated CPR proxies (like `代理-001`) without
requiring the user to re-enter proxy passwords and without accessing CPR secrets.
"""

from __future__ import annotations

import base64
import gzip
from http.cookiejar import Cookie, CookieJar
from http.client import HTTPMessage
import json
import socket
import urllib.parse
import urllib.request
import zlib
from typing import Any


class _BridgeHeaders:
    def __init__(self, pairs: list[tuple[str, str]]) -> None:
        self._pairs = [(str(k), str(v)) for k, v in pairs]

    def multi_items(self) -> list[tuple[str, str]]:
        return list(self._pairs)

    def items(self) -> list[tuple[str, str]]:
        merged: dict[str, str] = {}
        for k, v in self._pairs:
            kl = k.lower()
            if kl in merged and kl == "set-cookie":
                merged[kl] = f"{merged[kl]}, {v}"
            else:
                merged[kl] = v
        return list(merged.items())

    def get(self, key: str, default: Any = None) -> Any:
        target = key.lower()
        for k, v in self._pairs:
            if k.lower() == target:
                return v
        return default

    def get_all(self, key: str) -> list[str]:
        target = key.lower()
        return [v for k, v in self._pairs if k.lower() == target]

    def __contains__(self, key: object) -> bool:
        if not isinstance(key, str):
            return False
        target = key.lower()
        return any(k.lower() == target for k, _ in self._pairs)

    def __getitem__(self, key: str) -> str:
        val = self.get(key)
        if val is None:
            raise KeyError(key)
        return val


class _BridgeCookies:
    def __init__(self) -> None:
        self.jar = CookieJar()

    def get(self, name: str, default: Any = None) -> Any:
        for cookie in self.jar:
            if cookie.name == name:
                return cookie.value
        return default

    def set(self, name: str, value: str, domain: str = "", path: str = "/") -> None:
        dom = domain or ""
        c = Cookie(
            version=0,
            name=name,
            value=value,
            port=None,
            port_specified=False,
            domain=dom,
            domain_specified=bool(dom),
            domain_initial_dot=dom.startswith("."),
            path=path or "/",
            path_specified=True,
            secure=False,
            expires=None,
            discard=True,
            comment=None,
            comment_url=None,
            rest={},
            rfc2109=False,
        )
        self.jar.set_cookie(c)


class _DummyHTTPResponse:
    """Adapter for `CookieJar.extract_cookies`."""

    def __init__(self, pairs: list[tuple[str, str]]) -> None:
        msg = HTTPMessage()
        for k, v in pairs:
            msg.add_header(k, v)
        self._msg = msg

    def info(self) -> HTTPMessage:
        return self._msg


class _BridgeResponse:
    def __init__(
        self,
        status_code: int,
        headers: list[tuple[str, str]],
        content: bytes,
        url: str,
    ) -> None:
        self.status_code = int(status_code)
        self.headers = _BridgeHeaders(headers)
        self.content = content
        self.url = url

    @property
    def ok(self) -> bool:
        return 200 <= self.status_code < 400

    @property
    def text(self) -> str:
        return self.content.decode("utf-8", errors="replace")

    def json(self) -> Any:
        return json.loads(self.text)

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code} for {self.url}")


def _decompress_body(content: bytes, pairs: list[tuple[str, str]]) -> tuple[bytes, list[tuple[str, str]]]:
    encoding = ""
    for k, v in pairs:
        if k.lower() == "content-encoding":
            encoding = v.strip().lower()
            break
    if not content or not encoding or encoding == "identity":
        return content, pairs
    try:
        if "gzip" in encoding:
            content = gzip.decompress(content)
        elif "deflate" in encoding:
            try:
                content = zlib.decompress(content)
            except zlib.error:
                content = zlib.decompress(content, -zlib.MAX_WBITS)
        else:
            return content, pairs
        filtered = [(k, v) for k, v in pairs if k.lower() != "content-encoding"]
        return content, filtered
    except Exception:
        return content, pairs


class CprHostProxySession:
    def __init__(self, port: int, token: str) -> None:
        self._port = int(port)
        self._token = str(token)
        self.cookies = _BridgeCookies()
        self.headers: dict[str, str] = {}

    def close(self) -> None:
        return None

    def get(self, url: str, **kwargs: Any) -> _BridgeResponse:
        return self.request("GET", url, **kwargs)

    def post(self, url: str, **kwargs: Any) -> _BridgeResponse:
        return self.request("POST", url, **kwargs)

    def _merge_cookies(self, url: str, header_pairs: list[tuple[str, str]]) -> list[tuple[str, str]]:
        explicit_cookie = ""
        cleaned: list[tuple[str, str]] = []
        for k, v in header_pairs:
            if k.lower() == "cookie":
                explicit_cookie = f"{explicit_cookie}; {v}" if explicit_cookie else v
            else:
                cleaned.append((k, v))

        req = urllib.request.Request(url)
        self.cookies.jar.add_cookie_header(req)
        jar_cookie = req.get_header("Cookie") or ""

        if explicit_cookie and jar_cookie:
            merged: dict[str, str] = {}
            for source in (jar_cookie, explicit_cookie):
                for part in source.split(";"):
                    item = part.strip()
                    if "=" in item:
                        ck, cv = item.split("=", 1)
                        merged[ck.strip()] = cv.strip()
            combined = "; ".join(f"{ck}={cv}" for ck, cv in merged.items())
            if combined:
                cleaned.append(("cookie", combined))
        elif explicit_cookie:
            cleaned.append(("cookie", explicit_cookie))
        elif jar_cookie:
            cleaned.append(("cookie", jar_cookie))
        return cleaned

    def _send_once(
        self,
        method: str,
        url: str,
        header_pairs: list[tuple[str, str]],
        body_bytes: bytes,
        timeout: float,
    ) -> _BridgeResponse:
        outbound_headers = self._merge_cookies(url, header_pairs)
        req_payload = {
            "token": self._token,
            "method": method.upper(),
            "url": url,
            "headers": [[k, v] for k, v in outbound_headers],
            "bodyBase64": base64.b64encode(body_bytes).decode("ascii") if body_bytes else "",
        }
        line = (json.dumps(req_payload, ensure_ascii=True, separators=(",", ":")) + "\n").encode("utf-8")
        sock_timeout = max(5.0, min(90.0, float(timeout or 30.0)))
        with socket.create_connection(("127.0.0.1", self._port), timeout=sock_timeout) as sock:
            sock.settimeout(sock_timeout)
            sock.sendall(line)
            chunks: list[bytes] = []
            while True:
                buf = sock.recv(65536)
                if not buf:
                    break
                chunks.append(buf)
                if b"\n" in buf:
                    break
        raw = b"".join(chunks).strip()
        if not raw:
            raise RuntimeError("PROXY_CONNECTION_RETRY: empty response from CPR host proxy bridge")
        data = json.loads(raw.decode("utf-8"))
        if not data.get("ok"):
            raise RuntimeError(str(data.get("error") or "PROXY_CONNECTION_RETRY: CPR host proxy request failed"))
        pairs = [(str(p[0]), str(p[1])) for p in (data.get("headers") or []) if isinstance(p, list) and len(p) == 2]
        body = base64.b64decode(data.get("bodyBase64") or "") if data.get("bodyBase64") else b""
        body, pairs = _decompress_body(body, pairs)
        dummy_req = urllib.request.Request(url)
        self.cookies.jar.extract_cookies(_DummyHTTPResponse(pairs), dummy_req)
        return _BridgeResponse(int(data.get("status") or 0), pairs, body, url)

    def request(
        self,
        method: str,
        url: str,
        headers: Any = None,
        data: Any = None,
        json: Any = None,  # noqa: A002
        params: Any = None,
        timeout: Any = 30,
        allow_redirects: bool = True,
        **_kwargs: Any,
    ) -> _BridgeResponse:
        target_url = str(url)
        if params:
            qs = urllib.parse.urlencode(params, doseq=True)
            sep = "&" if "?" in target_url else "?"
            target_url = f"{target_url}{sep}{qs}"

        pairs: list[tuple[str, str]] = [(str(k), str(v)) for k, v in self.headers.items()]
        if isinstance(headers, dict):
            pairs.extend((str(k), str(v)) for k, v in headers.items() if v is not None)
        elif isinstance(headers, (list, tuple)):
            for item in headers:
                if isinstance(item, (list, tuple)) and len(item) == 2:
                    pairs.append((str(item[0]), str(item[1])))

        body_bytes = b""
        if json is not None:
            import json as _json

            body_bytes = _json.dumps(json, ensure_ascii=False).encode("utf-8")
            if not any(k.lower() == "content-type" for k, _ in pairs):
                pairs.append(("content-type", "application/json"))
        elif data is not None:
            if isinstance(data, bytes):
                body_bytes = data
            elif isinstance(data, str):
                body_bytes = data.encode("utf-8")
            elif isinstance(data, dict):
                body_bytes = urllib.parse.urlencode(data, doseq=True).encode("utf-8")
                if not any(k.lower() == "content-type" for k, _ in pairs):
                    pairs.append(("content-type", "application/x-www-form-urlencoded"))

        cur_method = method.upper()
        cur_url = target_url
        cur_body = body_bytes
        cur_headers = pairs
        max_hops = 10 if allow_redirects else 1
        resp = None
        for _ in range(max_hops):
            resp = self._send_once(cur_method, cur_url, cur_headers, cur_body, float(timeout or 30))
            if not allow_redirects or resp.status_code not in (301, 302, 303, 307, 308):
                break
            loc = resp.headers.get("location")
            if not loc:
                break
            cur_url = urllib.parse.urljoin(cur_url, loc)
            if resp.status_code in (301, 302, 303) and cur_method != "GET":
                cur_method = "GET"
                cur_body = b""
                cur_headers = [
                    (k, v)
                    for k, v in cur_headers
                    if k.lower() not in ("content-type", "content-length")
                ]
        assert resp is not None
        return resp
