"""ULTRON v0.1 engine process entry (standard library only). Runs as ultron-agent (runtime\\python-agent) in production.

Launched by scripts\\run-ultron.ps1 with a stdin bootstrap: main(token, model_spec). The launcher (not the engine) creates the token.
Prints one line `ULTRON-ENGINE READY pid=N port=P` (never the token) and then serves until the process is stopped
(scripts\\stop-ultron.ps1 or the kill switch). Model spec: `stub`, `llm`/`freellm` (via the broker) or `ollama:<model>` (local Ollama on 127.0.0.1 only).
"""
from __future__ import annotations

import os
import re
import sys
import threading

from ultron.broker_client import BrokerClient
from ultron.chat_server import ChatServer
from ultron.engine import Engine
from ultron.key_tripwire import key_present
from ultron.models import BrokerLlmModel, OllamaModel, StubModel

WORKSPACE = r"D:\ULTRON\workspace"
_TEST_PIPE = re.compile(r"\\\\\.\\pipe\\ultron-test-[0-9a-f]{16}\Z")
_OLLAMA = re.compile(r"ollama:([A-Za-z0-9][A-Za-z0-9._:-]{0,63})\Z")


def make_model(spec: str, broker=None, task=None):
    if spec == "stub":
        return StubModel()
    if spec in ("llm", "freellm") and broker is not None and task is not None:
        return BrokerLlmModel(broker, task)
    m = _OLLAMA.match(spec or "")
    if m and ".." not in m.group(1):
        return OllamaModel(m.group(1))
    raise ValueError("model spec must be 'stub' or 'ollama:<model name>'")


LLM_CLIENT_TIMEOUT = 330.0   # outer ceiling: the broker answers first (model budget <= 300 s, + 10 s); the engine may not read policy\, so it cannot know the setting


def client_for(spec: str) -> BrokerClient:
    return BrokerClient(timeout=LLM_CLIENT_TIMEOUT) if spec in ("llm", "freellm") else BrokerClient()


def build(token: str, model_spec: str, broker=None, workspace: str = WORKSPACE, on_stop=None, stt_port: int = 0, stt_token: str = ""):
    cli, holder = broker or client_for(model_spec), []
    engine = Engine(cli, make_model(model_spec, cli, lambda: holder[0].task_id), workspace)
    holder.append(engine)
    stt = None
    if isinstance(stt_port, int) and 1024 <= stt_port <= 65535 and isinstance(stt_token, str) and len(stt_token) >= 32:   # optional C2 voice input
        from ultron.stt.client import SttClient
        stt = SttClient(stt_port, stt_token)
    return ChatServer(engine, token, on_stop, stt=stt), engine


def _stop_soon() -> None:
    threading.Timer(0.4, lambda: os._exit(0)).start()


def main(token: str, model_spec: str = "stub", test_pipe: str | None = None, test_workspace: str | None = None,
         stt_port: int = 0, stt_token: str = "") -> int:
    if key_present():   # S1 tripwire: the key belongs to ultron-broker only
        sys.stderr.write("ULTRON-ENGINE STARTUP FAIL key: the model key is in the engine environment\n")
        return 2
    if not isinstance(token, str) or len(token) < 32:
        sys.stderr.write("ULTRON-ENGINE STARTUP FAIL token: missing or too short\n")
        return 2
    try:
        if test_pipe is None:
            broker, ws = None, WORKSPACE
        else:   # test mode (offline tests only): a test pipe name and a workspace inside .pytest_tmp
            if not _TEST_PIPE.match(test_pipe) or not test_workspace or ".pytest_tmp" not in test_workspace:
                raise ValueError("test arguments refused")
            broker, ws = BrokerClient(test_pipe), test_workspace
        srv, _ = build(token, model_spec, broker, ws, _stop_soon, stt_port, stt_token)
        port = srv.start()
    except Exception as exc:   # noqa: BLE001
        sys.stderr.write("ULTRON-ENGINE STARTUP FAIL %s: %s\n" % (type(exc).__name__, re.sub(r"[^\x20-\x7e]", "?", str(exc))[:200]))
        return 2
    sys.stdout.write("ULTRON-ENGINE READY pid=%d port=%d\n" % (os.getpid(), port))
    sys.stdout.flush()
    threading.Event().wait()
    return 0
