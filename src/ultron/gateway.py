"""Local display-only gateway for the ULTRON orb UI (DL-055, DL-056; docs/architecture/orb-ui-design-v1.md).

Serves three static assets and one read-only state endpoint on 127.0.0.1 only. It has no broker access, no write route and no file access by
request path: assets are loaded into memory at start and checked against src/ultron/ui/asset-pins.json (a mismatch refuses to start).
Every request is audited; if the audit sink fails, every request is refused (fail closed). Raw ASGI on purpose: every response, including errors,
gets the same security headers.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import socket
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

import uvicorn

UI_DIR = Path(__file__).resolve().parent / "ui"
_ASSETS = {
    "/": ("orb.html", "text/html; charset=utf-8"),
    "/orb.js": ("orb.js", "text/javascript; charset=utf-8"),
    "/orb.css": ("orb.css", "text/css; charset=utf-8"),
}
STATES = ("idle", "listening", "thinking", "speaking", "killed", "unknown")
KILLS = ("active", "clear", "unknown")
_CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; "
        "form-action 'none'; frame-ancestors 'none'; require-trusted-types-for 'script'")
_SEC_HEADERS = [
    (b"content-security-policy", _CSP.encode("ascii")),
    (b"x-content-type-options", b"nosniff"),
    (b"referrer-policy", b"no-referrer"),
    (b"cache-control", b"no-store"),
    (b"cross-origin-opener-policy", b"same-origin"),
    (b"cross-origin-resource-policy", b"same-origin"),
]


def clean_state(raw) -> dict:
    """Only exact enum values survive; anything else is unknown/unknown (never 'clear')."""
    if (isinstance(raw, dict) and set(raw) == {"state", "kill"} and isinstance(raw["state"], str) and isinstance(raw["kill"], str)
            and raw["state"] in STATES and raw["kill"] in KILLS):
        st, kl = raw["state"], raw["kill"]
        if st == "killed":
            kl = "active"
        return {"state": st, "kill": kl}
    return {"state": "unknown", "kill": "unknown"}


class Gateway:
    def __init__(self, state_source, audit, token: str | None = None):
        self.state_source = state_source
        self.audit = audit
        self.token = token or secrets.token_urlsafe(32)
        self.bound_host = "127.0.0.1"
        self.port = 0
        self._server = None
        self._thread = None
        self._assets: dict[str, tuple[bytes, bytes]] = {}

    @property
    def routes(self):
        return [("GET", p) for p in (*_ASSETS, "/state")]

    def _load_assets(self) -> None:
        pins = json.loads((UI_DIR / "asset-pins.json").read_text(encoding="utf-8"))
        names = {v[0] for v in _ASSETS.values()}
        if set(pins) != names:
            raise RuntimeError("asset-pins.json does not list exactly the served assets")
        for path, (name, ctype) in _ASSETS.items():
            data = (UI_DIR / name).read_bytes()
            if hashlib.sha256(data).hexdigest() != pins[name]:
                raise RuntimeError(f"asset {name} does not match its pinned SHA-256")
            self._assets[path] = (data, ctype.encode("ascii"))

    def start(self) -> int:
        self._load_assets()
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.bind((self.bound_host, 0))
        sock.listen(16)
        self.port = sock.getsockname()[1]
        async def app(scope, receive, send):
            await self._app(scope, receive, send)

        cfg = uvicorn.Config(app, log_level="warning", lifespan="off", access_log=False, server_header=False, date_header=False)
        self._server = uvicorn.Server(cfg)
        self._thread = threading.Thread(target=self._server.run, kwargs={"sockets": [sock]}, daemon=True)
        self._thread.start()
        end = time.monotonic() + 10
        while not self._server.started and time.monotonic() < end:
            time.sleep(0.02)
        if not self._server.started:
            raise RuntimeError("gateway did not start")
        return self.port

    def stop(self) -> None:
        if self._server is not None:
            self._server.should_exit = True
        if self._thread is not None:
            self._thread.join(timeout=10)

    # ---- ASGI ----------------------------------------------------------------------------------------------------------------------
    async def _send(self, send, status: int, body: bytes = b"", ctype: bytes | None = None, head: bool = False, allow: bytes | None = None):
        headers = list(_SEC_HEADERS) + [(b"content-length", str(len(body)).encode("ascii"))]
        if ctype:
            headers.append((b"content-type", ctype))
        if allow:
            headers.append((b"allow", allow))
        await send({"type": "http.response.start", "status": status, "headers": headers})
        await send({"type": "http.response.body", "body": b"" if head else body})

    def _decide(self, scope) -> tuple[int, str, bytes]:
        """Returns (status, reason, body-kind): the decision is made before anything is served."""
        names = [k.decode("latin-1").lower() for k, _ in scope["headers"]]
        if any(names.count(n) > 1 for n in ("host", "origin", "sec-fetch-site", "x-ultron-token")):
            return 400, "duplicate security header", b""
        hdr = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope["headers"]}
        ok_hosts = {f"127.0.0.1:{self.port}", f"localhost:{self.port}"}
        if hdr.get("host") not in ok_hosts:
            return 421, "bad host", b""
        origin = hdr.get("origin")
        if origin is not None and origin not in {f"http://{h}" for h in ok_hosts}:
            return 403, "foreign origin", b""
        if hdr.get("sec-fetch-site") not in (None, "same-origin", "none"):
            return 403, "cross-site fetch", b""
        if scope["method"] not in ("GET", "HEAD"):
            return 405, "method not allowed", b""
        raw = scope.get("raw_path") or scope["path"].encode("latin-1", "replace")
        path = raw.split(b"?", 1)[0].decode("latin-1")
        if path in _ASSETS:
            return 200, "asset", path.encode("latin-1")
        if path == "/state":
            sent = hdr.get("x-ultron-token", "")
            if not sent or not hmac.compare_digest(sent.encode("utf-8", "replace"), self.token.encode("utf-8")):
                return 401, "bad or missing token", b""
            return 200, "state", b"/state"
        return 404, "no such route", b""

    async def _app(self, scope, receive, send):
        if scope["type"] != "http":
            if scope["type"] == "websocket":
                try:
                    self.audit({"ts": datetime.now(timezone.utc).isoformat(), "origin": "gateway", "tool": "gateway.ws", "decision": "deny", "reason": "websocket refused", "status": 403})
                except Exception:
                    pass
                await send({"type": "websocket.close", "code": 1008})
            return
        status, reason, what = self._decide(scope)
        rec = {"ts": datetime.now(timezone.utc).isoformat(), "origin": "gateway", "tool": "gateway.http", "method": scope["method"],
               "path": (scope.get("path") or "")[:80], "decision": "allow" if status == 200 else "deny", "reason": reason, "status": status}
        try:
            self.audit(rec)
        except Exception:
            await self._send(send, 503, b"")
            return
        head = scope["method"] == "HEAD"
        if status != 200:
            await self._send(send, status, b"", head=head, allow=b"GET, HEAD" if status == 405 else None)
            return
        if reason == "asset":
            data, ctype = self._assets[what.decode("latin-1")]
            await self._send(send, 200, data, ctype, head)
            return
        try:
            raw = self.state_source()
        except Exception:
            raw = None
        await self._send(send, 200, json.dumps(clean_state(raw), separators=(",", ":")).encode("ascii"), b"application/json", head)
