"""ULTRON v0.1 engine process entry (standard library only). Runs as ultron-agent (runtime\\python-agent) in production.

Launched by scripts\\run-ultron.ps1 with a stdin bootstrap: main(token, model_spec). The launcher (not the engine) creates the token.
Prints one line `ULTRON-ENGINE READY pid=N port=P` (never the token) and then serves until the process is stopped
(scripts\\stop-ultron.ps1 or the kill switch). Model spec: `stub` or `ollama:<model>` (local Ollama on 127.0.0.1 only).
"""
from __future__ import annotations

import os
import re
import sys
import threading

from ultron.broker_client import BrokerClient
from ultron.chat_server import ChatServer
from ultron.engine import Engine
from ultron.models import OllamaModel, StubModel

WORKSPACE = r"D:\ULTRON\workspace"
_OLLAMA = re.compile(r"ollama:([A-Za-z0-9][A-Za-z0-9._:-]{0,63})\Z")


def make_model(spec: str):
    if spec == "stub":
        return StubModel()
    m = _OLLAMA.match(spec or "")
    if m and ".." not in m.group(1):
        return OllamaModel(m.group(1))
    raise ValueError("model spec must be 'stub' or 'ollama:<model name>'")


def build(token: str, model_spec: str, broker=None, workspace: str = WORKSPACE):
    engine = Engine(broker or BrokerClient(), make_model(model_spec), workspace)
    return ChatServer(engine, token), engine


def main(token: str, model_spec: str = "stub") -> int:
    if not isinstance(token, str) or len(token) < 32:
        sys.stderr.write("ULTRON-ENGINE STARTUP FAIL token: missing or too short\n")
        return 2
    try:
        srv, _ = build(token, model_spec)
        port = srv.start()
    except Exception as exc:   # noqa: BLE001
        sys.stderr.write("ULTRON-ENGINE STARTUP FAIL %s: %s\n" % (type(exc).__name__, re.sub(r"[^\x20-\x7e]", "?", str(exc))[:200]))
        return 2
    sys.stdout.write("ULTRON-ENGINE READY pid=%d port=%d\n" % (os.getpid(), port))
    sys.stdout.flush()
    threading.Event().wait()
    return 0
