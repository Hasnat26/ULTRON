"""llm.ask deadline fix (verifier 2nd pass, 2026-12-17). Written BEFORE the code (red): ONE total deadline over connect + headers + body,
no retry after a timeout, retries share the provider budget, and a success that arrives after the caller timed out is audited 'discarded'."""
from __future__ import annotations

import socket
import threading
import time

import pytest
from test_m2_llm import MSG, FakeProvider, mk, reg  # noqa: F401  (reg is a fixture)

from ultron.llm_gateway import GatewayRefused
from ultron.llm_guard import Limits
from ultron.llm_provider import OpenAICompatProvider, ProviderError


def _server(behaviour):
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)

    def run():
        try:
            c, _ = srv.accept()
            c.recv(65536)
            behaviour(c)
        except OSError:
            pass
    threading.Thread(target=run, daemon=True).start()
    return srv


def _provider(srv, monkeypatch):
    monkeypatch.setenv("ULTRON_LLM_KEY", "sk-test-123")
    return OpenAICompatProvider(f"http://127.0.0.1:{srv.getsockname()[1]}/v1")


def test_header_drip_is_cut_by_the_total_deadline(monkeypatch):
    def drip(c):   # a status line that never ends: one byte per 0.2 s, so no single read ever times out
        for b in b"HTTP/1.1 200 OK" + b"x" * 400:
            c.sendall(bytes([b]))
            time.sleep(0.2)
    srv = _server(drip)
    t0 = time.monotonic()
    with pytest.raises(ProviderError) as e:
        _provider(srv, monkeypatch).chat(MSG, max_tokens=5, timeout=1.0)
    assert time.monotonic() - t0 < 3.0 and "E_TIMEOUT" in str(e.value) and e.value.transient is False
    srv.close()


def test_a_silent_server_is_a_timeout_that_is_not_retried(monkeypatch):
    srv = _server(lambda c: time.sleep(5))
    t0 = time.monotonic()
    with pytest.raises(ProviderError) as e:
        _provider(srv, monkeypatch).chat(MSG, max_tokens=5, timeout=0.5)
    assert time.monotonic() - t0 < 2.0 and "E_TIMEOUT" in str(e.value) and e.value.transient is False
    srv.close()


def test_retries_share_one_provider_budget(tmp_path, reg, monkeypatch):  # noqa: F811
    seen = []

    class Slow(FakeProvider):
        def chat(self, messages, *, max_tokens, timeout):
            seen.append(timeout)
            time.sleep(0.6)
            raise ProviderError("E_NETWORK URLError", transient=True)
    gw, _, _ = mk(tmp_path, reg, provider=Slow(), limits=Limits(provider_timeout=1.0, max_retries=2))
    t0 = time.monotonic()
    with pytest.raises(ProviderError):
        gw.ask("t1", MSG)
    assert time.monotonic() - t0 < 1.6 and len(seen) == 2 and seen[1] < seen[0] <= 1.0   # old code: 3 tries of 25 s each, so len == 3


def test_a_success_after_the_caller_gave_up_is_audited_discarded(tmp_path, reg):  # noqa: F811
    gate = threading.Event()

    class Late(FakeProvider):
        def chat(self, messages, *, max_tokens, timeout):
            gate.set()   # the caller gives up while the provider is still answering
            return super().chat(messages, max_tokens=max_tokens, timeout=timeout)
    discard = threading.Event()
    recs: list = []
    gw, guard, _ = mk(tmp_path, reg, provider=Late(), audit=recs)
    discard.set()
    with pytest.raises(GatewayRefused) as e:
        gw.ask("t1", MSG, discard=discard)
    assert e.value.code == "E_DISCARDED"
    done = [r for r in recs if r.get("phase") == "done"]
    assert [r["status"] for r in done] == ["discarded"] and not any(r.get("status") == "ok" for r in recs)


def test_each_launch_gets_its_own_job_and_close_ends_all_children():
    """Found by m4-demo 2026-12-17: after calc.exe (a Store stub) ran in the shared job, AssignProcessToJobObject for the next app failed with
    ACCESS_DENIED (launch_failed). One job per launch isolates a launch from the state a previous one left."""
    import subprocess
    import sys
    from ultron.broker_launch import Launcher
    L = Launcher()
    sleeper = '"' + sys.executable + '" -c "import time; time.sleep(60)"'
    assert L._create(sys.executable, sleeper)
    a = L.last_pid
    assert L._create(sys.executable, sleeper)
    b = L.last_pid

    def alive(pid):
        return f'"{pid}"' in subprocess.run(["tasklist", "/FI", f"PID eq {pid}", "/FO", "CSV", "/NH"], capture_output=True, text=True).stdout
    assert len(L._jobs) == 2 and alive(a) and alive(b)
    L.close()
    end = time.time() + 5
    while time.time() < end and (alive(a) or alive(b)):
        time.sleep(0.1)
    assert not alive(a) and not alive(b) and L._jobs == []
