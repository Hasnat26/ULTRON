"""v0.3 (2026-12-18): per-attempt model timeout. policy/llm.json timeout_seconds = ONE attempt (20 s); free chat retries ONCE on E_TIMEOUT or
router HTTP 502; total wait <= 45 s; tool turns never retry; a timeout or 502 never starts the guard's cooldown. Written BEFORE the code (red)."""
from __future__ import annotations

import json
import time
from pathlib import Path

import pytest
from test_m2_llm import MSG, FakeProvider, mk, reg  # noqa: F401  (reg is a fixture)

from ultron import llm_gateway, models
from ultron.llm_gateway import GatewayRefused
from ultron.llm_guard import GuardRefused, Limits
from ultron.llm_provider import ProviderError

ROOT = Path(__file__).resolve().parents[2]
TIMEOUT = ProviderError("E_TIMEOUT: total time limit", transient=False)
BAD_GW = ProviderError("E_HTTP 502", transient=True)
LIM = dict(attempt_timeout=20, provider_timeout=40, max_retries=1)


class Rec(FakeProvider):
    def __init__(self, script=None):
        super().__init__(script)
        self.timeouts = []

    def chat(self, messages, *, max_tokens, timeout):
        self.timeouts.append(timeout)
        return super().chat(messages, max_tokens=max_tokens, timeout=timeout)


def _cooldown(guard):
    with guard._db() as db:
        return db.execute("SELECT v FROM kv WHERE k='cooldown_until'").fetchone()


def test_timeout_then_success(tmp_path, reg):  # noqa: F811
    p = Rec([TIMEOUT])
    gw, _, recs = mk(tmp_path, reg, provider=p, limits=Limits(**LIM))
    assert gw.ask("t1", MSG, chat=True).text == "ok"
    assert len(p.timeouts) == 2 and all(t <= 20 for t in p.timeouts)
    assert [r["phase"] for r in recs if r["phase"] in ("retry", "done")] == ["done", "retry", "done"]
    retry = next(r for r in recs if r["phase"] == "retry")
    assert retry["status"] == "timeout" and retry["call_id"] == recs[-1]["call_id"] and "hello" not in json.dumps(recs)


def test_timeout_twice_gives_e_timeout_within_45_s(tmp_path, reg):  # noqa: F811
    p = Rec([TIMEOUT, TIMEOUT])
    gw, _, _ = mk(tmp_path, reg, provider=p, limits=Limits(**LIM))
    with pytest.raises(ProviderError) as e:
        gw.ask("t1", MSG, chat=True)
    assert "E_TIMEOUT" in str(e.value) and len(p.timeouts) == 2 and sum(p.timeouts) <= 45


def test_real_clock_two_slow_attempts_end_inside_the_total(tmp_path, reg):  # noqa: F811
    class Slow(FakeProvider):
        def chat(self, messages, *, max_tokens, timeout):
            time.sleep(min(timeout, 0.4))
            raise TIMEOUT
    gw, _, _ = mk(tmp_path, reg, provider=Slow(), limits=Limits(attempt_timeout=0.4, provider_timeout=0.9, max_retries=1))
    t0 = time.monotonic()
    with pytest.raises(ProviderError):
        gw.ask("t1", MSG, chat=True)
    assert time.monotonic() - t0 < 1.5


def test_502_then_success(tmp_path, reg):  # noqa: F811
    p = Rec([BAD_GW])
    gw, _, recs = mk(tmp_path, reg, provider=p, limits=Limits(**LIM))
    assert gw.ask("t1", MSG, chat=True).text == "ok" and len(p.timeouts) == 2
    assert next(r for r in recs if r["phase"] == "retry")["status"] == "error"


@pytest.mark.parametrize("err", [TIMEOUT, BAD_GW])
def test_no_cooldown_after_timeout_or_502(tmp_path, reg, err):  # noqa: F811
    gw, guard, _ = mk(tmp_path, reg, provider=Rec([err, err]), limits=Limits(**LIM))
    with pytest.raises(ProviderError):
        gw.ask("t1", MSG, chat=True)
    assert _cooldown(guard) is None
    assert gw.ask("t2", [{"role": "user", "content": "next"}], chat=True).text == "ok"   # the next turn is not refused E_COOLDOWN


@pytest.mark.parametrize("err", [TIMEOUT, BAD_GW])
def test_tool_turns_never_retry(tmp_path, reg, err):  # noqa: F811
    p = Rec([err])
    gw, _, recs = mk(tmp_path, reg, provider=p, limits=Limits(**LIM))
    with pytest.raises(ProviderError):
        gw.ask("t1", MSG, chat=False)
    assert len(p.timeouts) == 1 and not [r for r in recs if r["phase"] == "retry"]


def test_a_timeout_with_under_5_s_left_is_not_retried(tmp_path, reg):  # noqa: F811
    p = Rec([TIMEOUT])
    gw, _, _ = mk(tmp_path, reg, provider=p, limits=Limits(attempt_timeout=20, provider_timeout=4, max_retries=1))
    with pytest.raises(ProviderError):
        gw.ask("t1", MSG, chat=True)
    assert len(p.timeouts) == 1


def test_a_retry_is_never_refused_as_a_repeat(tmp_path, reg):  # noqa: F811
    p = Rec([TIMEOUT, TIMEOUT, TIMEOUT])   # ask 1: two timeouts (2 identical reserves); ask 2: a 3rd reserve, a timeout, then a 4th (the retry) that succeeds
    gw, _, _ = mk(tmp_path, reg, provider=p, limits=Limits(**LIM, repeat_max=3, per_minute=50))
    with pytest.raises(ProviderError):
        gw.ask("t1", MSG, chat=True)
    assert gw.ask("t1", MSG, chat=True).text == "ok" and len(p.timeouts) == 4   # without the retry exemption the 4th reserve is E_REPEAT


def test_if_the_retry_audit_write_fails_there_is_no_second_call(tmp_path, reg):  # noqa: F811
    p = Rec([TIMEOUT])
    recs: list = []

    def audit(r):
        if r["phase"] == "retry":
            raise OSError("disk")
        recs.append(r)
    gw, guard, _ = mk(tmp_path, reg, provider=p, limits=Limits(**LIM))
    gw.audit = audit
    with pytest.raises(OSError):
        gw.ask("t1", MSG, chat=True)
    assert len(p.timeouts) == 1
    with guard._db() as db:
        assert db.execute("SELECT status FROM calls ORDER BY id DESC LIMIT 1").fetchone()[0] == "audit_fail"


def test_the_caller_giving_up_stops_the_retry(tmp_path, reg):  # noqa: F811
    import threading
    d = threading.Event()
    d.set()
    p = Rec([TIMEOUT])
    gw, _, _ = mk(tmp_path, reg, provider=p, limits=Limits(**LIM))
    with pytest.raises((ProviderError, GatewayRefused)):
        gw.ask("t1", MSG, chat=True, discard=d)
    assert len(p.timeouts) == 1


# ---- config ------------------------------------------------------------------------------------------------------------------
def _cfg(tmp_path, reg_file, **extra):
    cfg = {"base_url": "http://127.0.0.1:31415/v1", "model": "auto", "key_env": "ULTRON_LLM_KEY", "limits": {}} | extra
    c = tmp_path / "llm.json"
    c.write_text(json.dumps(cfg))
    return llm_gateway.from_config(c, reg_file, tmp_path / "g.sqlite", lambda r: None)


@pytest.fixture
def reg_file(tmp_path):
    from test_m2_llm import GOOD_ENTRY
    p = tmp_path / "reg.json"
    p.write_text(json.dumps([dict(GOOD_ENTRY, free_endpoint="http://127.0.0.1:31415/v1")]))
    return p


@pytest.mark.parametrize("ts,attempt,total", [(20, 20, 40), (10, 10, 20), (30, 30, 45), (60, 45, 45), (300, 45, 45)])
def test_timeout_seconds_is_per_attempt_and_the_total_is_capped_at_45(tmp_path, reg_file, ts, attempt, total):
    lim = _cfg(tmp_path, reg_file, timeout_seconds=ts).guard.limits
    assert (lim.attempt_timeout, lim.provider_timeout) == (attempt, total)


def test_attempt_timeout_cannot_be_set_in_limits(tmp_path, reg_file):
    with pytest.raises(ValueError):
        _cfg(tmp_path, reg_file, timeout_seconds=20, limits={"attempt_timeout": 5})


def test_the_policy_file_has_timeout_seconds_20():
    assert json.loads((ROOT / "policy" / "llm.json").read_text())["timeout_seconds"] == 20


def test_broker_wait_is_total_plus_ten_so_55_s_at_most(tmp_path, reg_file):
    assert _cfg(tmp_path, reg_file, timeout_seconds=300).guard.limits.provider_timeout + llm_gateway.BROKER_MARGIN_SECONDS == 55


# ---- broker schema + engine side ---------------------------------------------------------------------------------------------
def test_llm_ask_needs_a_boolean_chat_field():
    from ultron import broker_registry as br
    spec = br.REGISTRY["llm.ask"]
    br.check_schema(spec, {"messages": [], "chat": True})
    for bad in ({"messages": []}, {"messages": [], "chat": "yes"}, {"messages": [], "chat": 1}, {"messages": [], "chat": True, "x": 1}):
        with pytest.raises(br.Rejected):
            br.check_schema(spec, bad)


class _B:
    def __init__(self):
        self.args = []

    def call(self, tool, args, origin, task):
        self.args.append(args)
        return {"decision": "allow", "result": {"ok": True, "text": "hi", "model": "m"}}


def test_chat_true_only_for_plain_chat_turns():
    b = _B()
    m = models.BrokerLlmModel(b, lambda: "t")
    m.next([{"role": "user", "content": "একটা মোটর ট্রিপ করছে, কারণ কী?"}])
    m.next([{"role": "user", "content": "x"}, {"role": "tool", "tool": "fs.list", "args": {"path": "."}, "data": "d"}])
    assert [a["chat"] for a in b.args] == [True, False]


def test_chat_page_shows_the_slow_model_line_after_20_seconds():
    js = (ROOT / "src" / "ultron" / "ui" / "chat.js").read_text(encoding="utf-8")
    assert "Slow model, trying another..." in js and "secs() >= 20" in js
