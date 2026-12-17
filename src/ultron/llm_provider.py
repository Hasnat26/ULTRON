"""M2 provider adapter (blueprint B2). One interface: chat(messages, max_tokens, timeout) -> Reply. The only implementation is an
OpenAI-compatible /chat/completions client for FreeLLMAPI (model 'auto'; the model name the router RETURNS is kept for the audit).
Standard library only. The key is read from an environment variable at call time (the broker account's), never stored, logged or put
in an exception text. Redirects and system proxies are disabled so the key cannot be sent anywhere but the configured base_url."""
from __future__ import annotations

import http.client
import json
import os
import re
import time
import urllib.error
import urllib.request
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


class ProviderError(Exception):
    def __init__(self, msg: str, transient: bool = False) -> None:
        super().__init__(msg)
        self.transient = transient


class RateLimited(ProviderError):
    def __init__(self, retry_after: int | None = None) -> None:
        super().__init__("E_RATE_LIMITED (HTTP 429)", transient=False)   # never retried
        self.retry_after = retry_after


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def _int(v, default=0) -> int:
    return v if isinstance(v, int) and not isinstance(v, bool) and 0 <= v < 10**9 else default


class OpenAICompatProvider:
    def __init__(self, base_url: str, model: str = "auto", key_env: str = "ULTRON_LLM_KEY") -> None:
        u = urlsplit(base_url or "")
        loop = u.hostname in ("127.0.0.1", "localhost", "::1")
        if (u.scheme not in ("http", "https") or not u.hostname or u.username or u.password or u.query or u.fragment
                or (u.scheme == "http" and not loop)):
            raise ProviderError("E_BASE_URL: need https://host/... (http only for loopback), no credentials")
        self.base_url, self.model, self.key_env = base_url.rstrip("/"), model, key_env
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)

    def chat(self, messages, *, max_tokens: int, timeout: float) -> Reply:
        key = os.environ.get(self.key_env, "")
        if not key:
            raise ProviderError(f"E_NO_KEY: environment variable {self.key_env} is not set for this account")
        if not _KEY_OK.match(key):
            raise ProviderError("E_BAD_KEY: the key has characters that are not allowed in a header")
        body = json.dumps({"model": self.model, "messages": messages, "max_tokens": int(max_tokens)}).encode("utf-8")
        req = urllib.request.Request(self.base_url + "/chat/completions", data=body, method="POST",
                                     headers={"Content-Type": "application/json", "Authorization": "Bearer " + key})
        try:
            end = time.monotonic() + timeout   # TOTAL limit: urllib's timeout is per socket read, so a slow drip would never trip it
            with self._opener.open(req, timeout=timeout) as r:
                parts, size = [], 0
                while size <= MAX_RESPONSE:
                    if time.monotonic() > end:
                        raise ProviderError("E_TIMEOUT: total time limit", transient=False)
                    c = r.read1(min(8192, MAX_RESPONSE + 1 - size))   # read1: returns what has arrived; read(n) would wait for n bytes
                    if not c:
                        break
                    parts.append(c)
                    size += len(c)
                raw = b"".join(parts)
        except urllib.error.HTTPError as e:
            if e.code == 429:
                ra = e.headers.get("Retry-After", "") if e.headers else ""
                raise RateLimited(int(ra) if ra.isascii() and ra.isdigit() and len(ra) < 7 else None) from None
            raise ProviderError(f"E_HTTP {e.code}", transient=e.code >= 500) from None
        except (urllib.error.URLError, OSError, TimeoutError, http.client.HTTPException) as e:
            raise ProviderError(f"E_NETWORK {type(e).__name__}", transient=True) from None
        if len(raw) > MAX_RESPONSE:
            raise ProviderError("E_RESPONSE_TOO_BIG")
        try:
            d = json.loads(raw.decode("utf-8"))
            text = d["choices"][0]["message"]["content"]
            if not isinstance(text, str):
                raise TypeError
        except (ValueError, KeyError, IndexError, TypeError):
            raise ProviderError("E_BAD_RESPONSE") from None
        u = d.get("usage") if isinstance(d.get("usage"), dict) else {}
        m = d.get("model")
        return Reply(text=text, model=m[:120] if isinstance(m, str) else "unknown", tokens_in=_int(u.get("prompt_tokens")), tokens_out=_int(u.get("completion_tokens")))
