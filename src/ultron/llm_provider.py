"""M2 provider adapter (blueprint B2). One interface: chat(messages, max_tokens, timeout) -> Reply. The only implementation is an
OpenAI-compatible /chat/completions client for FreeLLMAPI (model 'auto:fast', a router profile; the model name the router RETURNS is kept for the audit).
Standard library only. The key is read from an environment variable at call time (the broker account's), never stored, logged or put
in an exception text. Redirects and system proxies are disabled so the key cannot be sent anywhere but the configured base_url."""
from __future__ import annotations

import http.client
import json
import os
import re
import socket
import threading
import time
from dataclasses import dataclass
from urllib.parse import urlsplit

MAX_RESPONSE = 1_048_576
_KEY_OK = re.compile(r"[\x21-\x7e]{1,512}\Z")   # printable ASCII only: no CR/LF header injection, and http.client never sees a bad value


@dataclass
class Reply:
    text: str
    model: str
    tokens_in: int = 0
    tokens_out: int = 0
    ttfb_ms: int = 0      # milliseconds from sending the request to the first response byte (the router's own time; the body follows at once)
    retries: int = 0      # set by the gateway: how many extra attempts this answer took
    reasoning: str = ""   # audit note: reasoning_effort 'sent' or 'rejected_retried' (HTTP 400, repeated without it)


class ProviderError(Exception):
    def __init__(self, msg: str, transient: bool = False) -> None:
        super().__init__(msg)
        self.transient = transient


class _BadRequest(ProviderError):
    """HTTP 400: the router or an upstream provider may not accept the optional reasoning_effort field."""


class RateLimited(ProviderError):
    def __init__(self, retry_after: int | None = None) -> None:
        super().__init__("E_RATE_LIMITED (HTTP 429)", transient=False)   # never retried
        self.retry_after = retry_after


def _int(v, default=0) -> int:
    return v if isinstance(v, int) and not isinstance(v, bool) and 0 <= v < 10**9 else default


class OpenAICompatProvider:
    def __init__(self, base_url: str, model: str = "auto", key_env: str = "ULTRON_LLM_KEY", key_file: str | None = None) -> None:
        u = urlsplit(base_url or "")
        loop = u.hostname in ("127.0.0.1", "localhost", "::1")
        if (u.scheme not in ("http", "https") or not u.hostname or u.username or u.password or u.query or u.fragment
                or (u.scheme == "http" and not loop)):
            raise ProviderError("E_BASE_URL: need https://host/... (http only for loopback), no credentials")
        self.base_url, self.model, self.key_env, self.key_file = base_url.rstrip("/"), model, key_env, key_file

    def chat(self, messages, *, max_tokens: int, timeout: float) -> Reply:
        key = os.environ.get(self.key_env, "")
        if not key and self.key_file:   # owner-filled file readable by the broker account only (scripts\llm-key-set.ps1); the env var wins
            try:
                with open(self.key_file, encoding="ascii") as f:
                    key = f.read(600).strip()
            except OSError:
                key = ""
            except ValueError:   # not ASCII
                raise ProviderError("E_BAD_KEY: the key file is not plain printable ASCII") from None
        if not key:
            raise ProviderError("E_NO_KEY: no model key (environment variable or key file)")
        if not _KEY_OK.match(key):
            raise ProviderError("E_BAD_KEY: the key has characters that are not allowed in a header")
        req = {"model": self.model, "messages": messages, "max_tokens": int(max_tokens), "reasoning_effort": "none"}   # UNVERIFIED that every provider accepts it
        t0 = time.monotonic()
        try:
            (raw, ttfb), mode = self._post(key, req, timeout), "sent"
        except _BadRequest:   # one retry without the field, inside the same total deadline
            del req["reasoning_effort"]
            (raw, ttfb), mode = self._post(key, req, max(0.1, timeout - (time.monotonic() - t0))), "rejected_retried"
        return self._parse(raw, mode, ttfb)

    def _post(self, key: str, req: dict, timeout: float) -> tuple[bytes, int]:
        body = json.dumps(req).encode("utf-8")
        u = urlsplit(self.base_url)
        conn = (http.client.HTTPSConnection if u.scheme == "https" else http.client.HTTPConnection)(u.hostname, u.port, timeout=timeout)
        expired = threading.Event()

        def cut() -> None:   # ONE total deadline over connect + headers + body: urllib/socket timeouts are per read, so a drip never trips them
            expired.set()
            try:
                if conn.sock is not None:
                    conn.sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            conn.close()
        ttfb, t_req = 0, time.monotonic()
        timer = threading.Timer(timeout, cut)
        timer.daemon = True
        timer.start()
        try:
            try:   # http.client: no redirects, no system proxy, so the key goes nowhere but base_url
                conn.request("POST", u.path + "/chat/completions", body=body,
                             headers={"Content-Type": "application/json", "Authorization": "Bearer " + key})
                r = conn.getresponse()
                ttfb = int((time.monotonic() - t_req) * 1000)
                if r.status == 429:
                    ra = r.getheader("Retry-After", "") or ""
                    raise RateLimited(int(ra) if ra.isascii() and ra.isdigit() and len(ra) < 7 else None)
                if r.status in (401, 403):
                    raise ProviderError("E_AUTH: the router rejected the key")
                if r.status == 400:
                    raise _BadRequest("E_HTTP 400")
                if not 200 <= r.status < 300:
                    raise ProviderError(f"E_HTTP {r.status}", transient=r.status >= 500)
                parts, size = [], 0
                while size <= MAX_RESPONSE:
                    c = r.read1(min(8192, MAX_RESPONSE + 1 - size))   # read1: returns what has arrived; read(n) would wait for n bytes
                    if not c:
                        break
                    parts.append(c)
                    size += len(c)
                raw = b"".join(parts)
            except (OSError, ValueError, http.client.HTTPException) as e:
                if expired.is_set() or isinstance(e, TimeoutError):   # transient=False: the gateway retries a timeout only for chat turns when a per-attempt timeout is set
                    raise ProviderError("E_TIMEOUT: total time limit", transient=False) from None
                raise ProviderError(f"E_NETWORK {type(e).__name__}", transient=True) from None
            if expired.is_set():
                raise ProviderError("E_TIMEOUT: total time limit", transient=False)
        finally:
            timer.cancel()
            conn.close()
        if len(raw) > MAX_RESPONSE:
            raise ProviderError("E_RESPONSE_TOO_BIG")
        return raw, ttfb

    @staticmethod
    def _parse(raw: bytes, mode: str, ttfb: int = 0) -> Reply:
        try:
            d = json.loads(raw.decode("utf-8"))
            text = d["choices"][0]["message"]["content"]
            if not isinstance(text, str):
                raise TypeError
        except (ValueError, KeyError, IndexError, TypeError):
            raise ProviderError("E_BAD_RESPONSE") from None
        u = d.get("usage") if isinstance(d.get("usage"), dict) else {}
        m = d.get("model")
        return Reply(text=text, model=m[:120] if isinstance(m, str) else "unknown", tokens_in=_int(u.get("prompt_tokens")), tokens_out=_int(u.get("completion_tokens")), ttfb_ms=_int(ttfb), reasoning=mode)
