"""ULTRON v0.1 chat server (standard library only; runs inside the engine process, 127.0.0.1 only; DL-076).

Browser-facing rules are the orb gateway's (DL-055/056): exact Host, foreign Origin and cross-site fetch refused, per-start token
compared with hmac.compare_digest, security headers (CSP etc.) on EVERY response, assets in memory and SHA-256 pinned (a mismatch
refuses to start), no CORS, no WebSocket. Routes: GET / /chat.js /chat.css /stt-worklet.js, GET /state (token), POST /chat (token), POST /stt (token; raw PCM to the local STT service, text back, never a chat turn), POST /memory/extract (token; body {}; the engine's one auto-save for the last reply), POST /stop (token; only when the
engine process gave an on_stop callback: the owner's way to end the engine).
This module never imports the broker or the pipe: the engine object it is given is its only way to anything.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import socketserver
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

UI_DIR = Path(__file__).resolve().parent / "ui"
_ASSETS = {
    "/": ("chat.html", "text/html; charset=utf-8"),
    "/chat.js": ("chat.js", "text/javascript; charset=utf-8"),
    "/chat.css": ("chat.css", "text/css; charset=utf-8"),
    "/stt-worklet.js": ("stt-worklet.js", "text/javascript; charset=utf-8"),
}
STATES = ("idle", "listening", "thinking", "speaking", "killed", "unknown")
KILLS = ("active", "clear", "unknown")
MAX_BODY = 4096
MAX_TEXT = 2000
STT_MAX_BYTES = 16000 * 60 * 2   # 60 s of 16 kHz mono int16 (C2 design)
_CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; "
        "form-action 'none'; frame-ancestors 'none'; require-trusted-types-for 'script'")
_SEC = (("Content-Security-Policy", _CSP), ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "no-referrer"),
        ("Cache-Control", "no-store"), ("Cross-Origin-Opener-Policy", "same-origin"), ("Cross-Origin-Resource-Policy", "same-origin"))


def clean_state(raw) -> dict:
    if (isinstance(raw, dict) and set(raw) in ({"state", "kill"}, {"state", "kill", "slow"}) and raw["state"] in STATES and raw["kill"] in KILLS
            and isinstance(raw["state"], str) and isinstance(raw["kill"], str) and raw.get("slow", True) is True):
        out = {"state": raw["state"], "kill": "active" if raw["state"] == "killed" else raw["kill"]}
        return out | {"slow": True} if "slow" in raw else out
    return {"state": "unknown", "kill": "unknown"}


def _ms(v) -> int:
    return v if type(v) is int and 0 <= v <= 10**9 else 0   # numbers only: bool, float, nan, text, negative, huge -> 0


def _clean_reply(r) -> dict:
    """Only fixed, plain fields leave the server."""
    steps = []
    for s in (r.get("steps") or [])[:20]:
        steps.append({k: str(s.get(k, ""))[:80] for k in ("tool", "decision", "reason_code")})
        a = s.get("args")
        steps[-1]["detail"] = str(a.get("path", "") if isinstance(a, dict) else "")[:200]
    el = r.get("elapsed")
    el = round(float(el), 1) if isinstance(el, (int, float)) and not isinstance(el, bool) and 0 <= el < 1e300 and el == el else 0.0   # nan, bool, negative: 0
    tm = r.get("timing") if isinstance(r.get("timing"), dict) else {}
    timing = {k: _ms(tm.get(k)) for k in ("engine_ms", "llm_ms", "router_ms", "tin", "tout", "retries")}
    return {"reply": str(r.get("reply", ""))[:16000], "steps": steps, "killed": bool(r.get("killed")), "model": str(r.get("model") or "")[:120],
            "elapsed": min(el, 9999.0), "timing": timing, "draft": r.get("draft") is True}


_MEM_ID = re.compile(r"[0-9a-f]{12}\Z")


def _clean_memory(raw) -> dict:
    """The Memory panel list: fixed fields only, at most 40 notes, each 300 characters or less."""
    out: dict = {"saved": [], "error": ""}
    if not isinstance(raw, dict):
        out["error"] = "E_BAD_VIEW"
        return out
    out["saved"] = _clean_notes(raw.get("saved"))
    e = raw.get("error")
    out["error"] = e[:40] if isinstance(e, str) else ""
    return out


def _clean_notes(items) -> list:
    out: list = []
    for i in (items if isinstance(items, list) else [])[:200]:
        if (isinstance(i, dict) and isinstance(i.get("id"), str) and _MEM_ID.match(i["id"]) and isinstance(i.get("text"), str) and 0 < len(i["text"]) <= 300
                and len(out) < 40):
            out.append({"id": i["id"], "text": i["text"]})
    return out


def _clean_due(raw) -> dict:
    """Due reminders for the banner: fixed fields only, at most 50, text 200 characters or less."""
    out: dict = {"items": []}
    if isinstance(raw, dict) and raw.get("killed") is True:
        out["killed"] = True
    for i in (raw.get("items") if isinstance(raw, dict) and isinstance(raw.get("items"), list) else [])[:200]:
        if (isinstance(i, dict) and isinstance(i.get("id"), str) and _MEM_ID.match(i["id"]) and isinstance(i.get("text"), str) and 0 < len(i["text"]) <= 200
                and isinstance(i.get("at"), str) and len(i["at"]) <= 25 and isinstance(i.get("missed"), bool) and len(out["items"]) < 50):
            out["items"].append({"id": i["id"], "text": i["text"], "at": i["at"], "missed": i["missed"]})
    return out


class _Server(ThreadingHTTPServer):
    def server_bind(self) -> None:   # no reverse-DNS lookup (getfqdn): the agent account has no network
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[0], self.server_address[1]


class ChatServer:
    def __init__(self, engine, token: str | None = None, on_stop=None, stt=None) -> None:
        self.engine = engine
        self.stt = stt   # SttClient or None (then /stt answers 503)
        self.on_stop = on_stop
        self.token = token or secrets.token_urlsafe(32)
        self.bound_host = "127.0.0.1"
        self.port = 0
        self._httpd = None
        self._thread = None
        self._assets: dict = {}

    def _load_assets(self) -> None:
        pins = json.loads((UI_DIR / "chat-pins.json").read_text(encoding="utf-8"))
        if set(pins) != {v[0] for v in _ASSETS.values()}:
            raise RuntimeError("chat-pins.json does not list exactly the served assets")
        for path, (name, ctype) in _ASSETS.items():
            data = (UI_DIR / name).read_bytes()
            if hashlib.sha256(data).hexdigest() != pins[name]:
                raise RuntimeError(f"asset {name} does not match its pinned SHA-256")
            self._assets[path] = (data, ctype)

    def start(self) -> int:
        self._load_assets()
        srv = self

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.0"
            timeout = 30   # a client that stalls mid-body frees its thread
            server_version = "ultron"
            sys_version = ""

            def log_message(self, *a):   # no access log on stdout/stderr
                pass

            def _send(self, status: int, body: bytes = b"", ctype: str | None = None, allow: str | None = None) -> None:
                self.send_response(status)
                for k, v in _SEC:
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(body)))
                if ctype:
                    self.send_header("Content-Type", ctype)
                if allow:
                    self.send_header("Allow", allow)
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(body)

            def _json(self, status: int, obj) -> None:
                self._send(status, json.dumps(obj, separators=(",", ":")).encode("ascii"), "application/json")

            def _guard(self) -> int:
                for n in ("host", "origin", "sec-fetch-site", "x-ultron-token", "content-length", "content-type"):
                    if len(self.headers.get_all(n) or []) > 1:
                        return 400
                ok_hosts = {f"127.0.0.1:{srv.port}", f"localhost:{srv.port}"}
                if self.headers.get("Host") not in ok_hosts:
                    return 421
                origin = self.headers.get("Origin")
                if origin is not None and origin not in {f"http://{h}" for h in ok_hosts}:
                    return 403
                if self.headers.get("Sec-Fetch-Site") not in (None, "same-origin", "none"):
                    return 403
                return 0

            def _authed(self) -> bool:
                sent = self.headers.get("X-Ultron-Token", "")
                return bool(sent) and hmac.compare_digest(sent.encode("utf-8", "replace"), srv.token.encode("utf-8"))

            def _handle(self) -> None:
                self._body = None
                bad = self._guard()   # header checks only (Host, Origin, Sec-Fetch-Site): no body is read for a request that fails them, except a small one
                path = self.path.split("?", 1)[0]
                cap = STT_MAX_BYTES if (path == "/stt" and not bad) else MAX_BODY
                try:
                    n = int(self.headers.get("Content-Length", "0"))
                    if 0 < n <= cap:
                        self._body = self.rfile.read(n)   # read first, so every refusal is seen as a status, not a reset
                    elif n > cap and not bad:
                        left = min(n, 2 * cap)
                        while left > 0:
                            chunk = self.rfile.read(min(65536, left))
                            if not chunk:
                                break
                            left -= len(chunk)
                except ValueError:
                    pass
                if bad:
                    return self._send(bad)
                if self.command not in ("GET", "HEAD", "POST"):
                    return self._send(405, allow="GET, HEAD, POST")
                if self.command == "POST":
                    if path == "/stop" and srv.on_stop is not None:
                        if not self._authed():
                            return self._send(401)
                        srv.on_stop()   # only schedules the exit; the answer below is still sent
                        return self._json(200, {"stopping": True})
                    if path == "/stt":
                        return self._stt()
                    if path == "/memory/extract":
                        return self._mem_extract()
                    if path == "/remind/due":
                        return self._remind_due()
                    if path != "/chat":
                        return self._send(405 if path in _ASSETS or path == "/state" else 404, allow="GET, HEAD")
                    return self._chat()
                if path in _ASSETS:
                    data, ctype = srv._assets[path]
                    return self._send(200, data, ctype)
                if path == "/state":
                    if not self._authed():
                        return self._send(401)
                    try:
                        raw = srv.engine.state()
                    except Exception:
                        raw = None
                    return self._json(200, clean_state(raw))
                if path == "/memory":
                    if not self._authed():
                        return self._send(401)
                    try:
                        raw = srv.engine.memory_view()
                    except Exception:
                        raw = {"error": "E_ENGINE"}
                    return self._json(200, _clean_memory(raw))
                if path in ("/chat", "/stt"):
                    return self._send(405, allow="POST")
                return self._send(404)

            def _mem_extract(self) -> None:
                """The page calls this once after a reply is shown. The body is exactly {}: the engine uses its own last turn, never text from the page."""
                if not self._authed():
                    return self._send(401)
                if (self.headers.get("Content-Type") or "").split(";")[0].strip().lower() != "application/json":
                    return self._send(415)
                raw = self._body
                try:
                    obj = json.loads(raw.decode("utf-8")) if raw else None
                except (ValueError, UnicodeDecodeError):
                    return self._send(400)
                if obj != {}:
                    return self._send(400)
                try:
                    saved = _clean_notes(srv.engine.memory_extract())
                except Exception:   # extraction is best effort: no line, never an error page
                    saved = []
                self._json(200, {"saved": saved})

            def _remind_due(self) -> None:
                """The page polls this every 30 s. Body exactly {}; the broker (user origin) returns due reminders and marks them fired. No model is involved."""
                if not self._authed():
                    return self._send(401)
                if (self.headers.get("Content-Type") or "").split(";")[0].strip().lower() != "application/json":
                    return self._send(415)
                try:
                    obj = json.loads(self._body.decode("utf-8")) if self._body else None
                except (ValueError, UnicodeDecodeError):
                    return self._send(400)
                if obj != {}:
                    return self._send(400)
                try:
                    out = _clean_due(srv.engine.remind_due())
                except Exception:   # noqa: BLE001  polling is best effort
                    out = {"items": []}
                self._json(200, out)

            def _stt(self) -> None:
                if not self._authed():
                    return self._send(401)
                if (self.headers.get("Content-Type") or "").split(";")[0].strip().lower() != "application/octet-stream":
                    return self._send(415)
                try:
                    n = int(self.headers.get("Content-Length", ""))
                except ValueError:
                    return self._send(411)
                if n > STT_MAX_BYTES:
                    return self._json(413, {"error": "too_long"})
                if n < 2 or n % 2:
                    return self._json(400, {"error": "bad_audio"})
                pcm = self._body
                if pcm is None or len(pcm) != n:
                    return self._json(400, {"error": "bad_audio"})
                if srv.stt is None:
                    return self._json(503, {"error": "stt_unavailable"})
                t_stt = time.monotonic()
                try:
                    out = srv.stt.transcribe(pcm)
                except Exception as exc:   # noqa: BLE001  no detail to the browser
                    if getattr(exc, "status", 0) == 429:
                        return self._json(429, {"error": "stt_busy"})
                    return self._json(500, {"error": "stt_failed"})
                self._json(200, dict(out, server_ms=int((time.monotonic() - t_stt) * 1000)))   # chat server -> STT service round trip, for the mic timing line

            def _chat(self) -> None:
                if not self._authed():
                    return self._send(401)
                if (self.headers.get("Content-Type") or "").split(";")[0].strip().lower() != "application/json":
                    return self._send(415)
                try:
                    n = int(self.headers.get("Content-Length", ""))
                except ValueError:
                    return self._send(411)
                if n < 1 or n > MAX_BODY:
                    return self._send(413 if n > MAX_BODY else 400)
                raw = self._body
                if raw is None or len(raw) != n:   # n <= MAX_BODY here, so the pre-read body is the whole body
                    return self._send(400)
                try:
                    obj = json.loads(raw.decode("utf-8"))
                except (ValueError, UnicodeDecodeError):
                    return self._send(400)
                if (not isinstance(obj, dict) or set(obj) != {"text"} or not isinstance(obj["text"], str)
                        or not obj["text"].strip() or len(obj["text"]) > MAX_TEXT):
                    return self._send(400)
                try:
                    out = _clean_reply(srv.engine.turn(obj["text"]))
                except Exception:
                    return self._send(500)
                self._json(200, out)

            do_GET = do_HEAD = do_POST = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = _handle

        self._httpd = _Server((self.bound_host, 0), H)
        self._httpd.daemon_threads = True
        self.port = self._httpd.server_address[1]
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()
        return self.port

    def stop(self) -> None:
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
        if self._thread is not None:
            self._thread.join(timeout=10)
