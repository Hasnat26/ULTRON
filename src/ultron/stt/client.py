"""Chat-server side of /stt: talks to the STT service on 127.0.0.1 only (the host is not a parameter)."""
from __future__ import annotations

import http.client
import json


class SttError(RuntimeError):
    def __init__(self, msg: str, status: int = 0) -> None:
        super().__init__(msg)
        self.status = status


class SttClient:
    def __init__(self, port: int, token: str, timeout: float = 180.0) -> None:
        self.port, self.token, self.timeout = port, token, timeout

    def transcribe(self, pcm: bytes) -> dict:
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=self.timeout)
        try:
            c.request("POST", "/transcribe", pcm, {"Content-Type": "application/octet-stream", "X-Ultron-Token": self.token})
            r = c.getresponse()
            data = r.read(65536)
            if r.status != 200:
                raise SttError(f"stt service HTTP {r.status}", r.status)
            obj = json.loads(data.decode("utf-8"))
        except (OSError, ValueError) as exc:
            raise SttError(type(exc).__name__) from None
        finally:
            c.close()
        lang = obj.get("language")
        dur = obj.get("duration")
        return {"text": str(obj.get("text", ""))[:2000], "language": lang[:8] if isinstance(lang, str) else None,
                "duration": float(dur) if isinstance(dur, (int, float)) else None}
