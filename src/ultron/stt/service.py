"""ULTRON C2 STT service: a separate local process, 127.0.0.1 only (standard library + the engine).

POST /transcribe: body = raw 16 kHz mono int16 little-endian PCM (application/octet-stream), max 60 s, header X-Ultron-Token.
One request at a time (a second one gets 429). Audio lives only in the request's local variable: nothing is written to disk, nothing is
logged except timing numbers, nothing is sent anywhere (no network client is imported; HF_HUB_OFFLINE=1 is set before the engine loads).
Start: `python -m ultron.stt.service` with the token on stdin; prints `ULTRON-STT READY port=N` (never the token).
"""
from __future__ import annotations

import hmac
import json
import os
import re
import socketserver
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

RATE = 16000
MAX_SECONDS = 60
MAX_BYTES = RATE * MAX_SECONDS * 2


class _Server(ThreadingHTTPServer):
    def server_bind(self) -> None:   # no reverse-DNS lookup
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[0], self.server_address[1]


class SttService:
    def __init__(self, transcribe, token: str) -> None:
        self.transcribe = transcribe   # bytes (PCM) -> str | {"text":..., "language":...}
        self.token = token
        self.bound_host = "127.0.0.1"
        self.port = 0
        self.model_load_s = 0.0   # set by main(); repeated on every timing line
        self._httpd = None
        self._thread = None
        self._busy = threading.Lock()

    def start(self) -> int:
        srv = self

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.0"
            timeout = 30
            server_version = "ultron-stt"
            sys_version = ""

            def log_message(self, *a):
                pass

            def _reply(self, status: int, obj=None) -> None:
                body = json.dumps(obj if obj is not None else {"error": status}, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)

            def _drain(self, n: int) -> None:   # lets the client finish sending, so it reads the status instead of a reset
                left = min(n, 2 * MAX_BYTES)
                while left > 0:
                    chunk = self.rfile.read(min(65536, left))
                    if not chunk:
                        break
                    left -= len(chunk)

            def do_POST(self) -> None:
                try:
                    n = int(self.headers.get("Content-Length", ""))
                except ValueError:
                    return self._reply(411)
                host_ok = self.headers.get("Host") == f"127.0.0.1:{srv.port}"
                pcm = self.rfile.read(n) if 0 <= n <= (MAX_BYTES if host_ok else 4096) else None   # read first: a refusal then arrives as a status
                if pcm is None and host_ok:
                    self._drain(n)
                if not host_ok:
                    return self._reply(421)
                sent = self.headers.get("X-Ultron-Token", "")
                if not sent or not hmac.compare_digest(sent.encode("utf-8", "replace"), srv.token.encode("utf-8")):
                    return self._reply(401)
                if self.path != "/transcribe":
                    return self._reply(404)
                if (self.headers.get("Content-Type") or "").split(";")[0].strip().lower() != "application/octet-stream":
                    return self._reply(415)
                if n > MAX_BYTES:
                    return self._reply(413)
                if n < 2 or n % 2:
                    return self._reply(400)
                if len(pcm) != n:
                    return self._reply(400)
                if not srv._busy.acquire(blocking=False):
                    return self._reply(429)
                try:
                    t0 = time.perf_counter()
                    out = srv.transcribe(pcm)
                    try:   # a broken stderr must not fail the transcription
                        sys.stderr.write("ULTRON-STT audio_s=%.1f transcribe_s=%.2f model_load_s=%s\n" % (n / 2 / RATE, time.perf_counter() - t0, srv.model_load_s))   # numbers only, never text
                        sys.stderr.flush()
                    except OSError:
                        pass
                except Exception:   # noqa: BLE001  no detail leaves the process
                    return self._reply(500, {"error": "stt_failed"})
                finally:
                    srv._busy.release()
                    del pcm
                if isinstance(out, str):
                    out = {"text": out, "language": None}
                self._reply(200, {"text": str(out.get("text", "")), "language": out.get("language"), "duration": round(n / 2 / RATE, 2)})

            def do_GET(self) -> None:
                self._reply(405)

            do_PUT = do_DELETE = do_PATCH = do_OPTIONS = do_HEAD = do_GET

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


def find_model_dir(root: str, size: str = "small") -> str:
    """Newest HF-cache snapshot of Systran/faster-whisper-<size> under root (offline cache, set up by the owner)."""
    snaps = sorted(Path(root).glob(f"hub/models--Systran--faster-whisper-{size}/snapshots/*"), key=lambda p: p.stat().st_mtime)
    if not snaps:
        raise FileNotFoundError(f"no cached faster-whisper-{size} under {root}")
    return str(snaps[-1])


def stt_language(env) -> str | None:
    """Forced language for Whisper: default "bn" (auto-detect mislabelled Bangla as Hindi). ULTRON_STT_LANGUAGE=<2-3 letter code> or "auto" (None)."""
    v = (env.get("ULTRON_STT_LANGUAGE") or "bn").strip().lower()
    if v == "auto":
        return None
    return v if re.fullmatch(r"[a-z]{2,3}", v) else "bn"


def make_transcribe(eng, np, language):
    def transcribe(pcm: bytes):
        audio = np.frombuffer(pcm, dtype="<i2").astype("float32") / 32768.0
        r = eng.transcribe(audio, language=language)
        return {"text": r.text, "language": r.info.language}
    return transcribe


def main(root: str = r"D:\ULTRON\runtime\stt-models", fake: bool = False) -> int:
    os.environ["HF_HUB_OFFLINE"] = "1"
    os.environ["HF_HOME"] = root
    m = re.search(r"[A-Za-z0-9_-]{32,}", sys.stdin.readline())   # tolerant of a BOM or CRLF from the launcher's pipe
    token = m.group(0) if m else ""
    if len(token) < 32:
        sys.stderr.write("ULTRON-STT STARTUP FAIL token: missing or too short\n")
        return 2
    try:
        if fake:   # launcher test mode only: no model, fixed text
            def transcribe(pcm: bytes):
                return {"text": "fake transcript", "language": "en"}
        else:
            import numpy as np
            from .faster_whisper_engine import make_engine
            eng = make_engine(find_model_dir(root))
            transcribe = make_transcribe(eng, np, stt_language(os.environ))
        svc = SttService(transcribe, token)
        svc.model_load_s = 0.0 if fake else eng.load_seconds
        port = svc.start()
    except Exception as exc:   # noqa: BLE001
        sys.stderr.write("ULTRON-STT STARTUP FAIL %s\n" % type(exc).__name__)
        return 2
    sys.stdout.write("ULTRON-STT READY port=%d\n" % port)
    sys.stdout.flush()
    threading.Event().wait()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
