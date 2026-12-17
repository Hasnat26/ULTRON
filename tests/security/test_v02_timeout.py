"""v0.2 fix 1 (2026-12-18): ONE setting `timeout_seconds` in policy/llm.json (default 60, 1..300, owned by the broker side), used by the
provider budget; the broker waits budget + 10 s; the engine's client has a fixed outer ceiling above the maximum. Written BEFORE the code (red).
Also: per-call elapsed and retry count in the broker's llm audit record (no prompt text, no key), elapsed shown to the owner."""
from __future__ import annotations

import json
from pathlib import Path

import pytest
from test_m2_llm import MSG, FakeProvider, mk, reg  # noqa: F401  (reg is a fixture)

from ultron import engine_main, llm_gateway
from ultron.llm_guard import Limits
from ultron.llm_provider import ProviderError

ROOT = Path(__file__).resolve().parents[2]


def _cfg(tmp_path, **extra):
    cfg = {"base_url": "http://127.0.0.1:31415/v1", "model": "auto", "key_env": "ULTRON_LLM_KEY", "limits": {}} | extra
    p = tmp_path / "llm.json"
    p.write_text(json.dumps(cfg))
    return p


def _gw(tmp_path, reg_file, **extra):
    return llm_gateway.from_config(_cfg(tmp_path, **extra), reg_file, tmp_path / "g.sqlite", lambda r: None)


@pytest.fixture
def reg_file(tmp_path):
    from test_m2_llm import GOOD_ENTRY
    p = tmp_path / "reg.json"
    p.write_text(json.dumps([dict(GOOD_ENTRY, free_endpoint="http://127.0.0.1:31415/v1")]))
    return p


def test_the_policy_file_has_timeout_seconds_60():
    assert json.loads((ROOT / "policy" / "llm.json").read_text())["timeout_seconds"] == 60


def test_default_is_60_and_the_setting_is_used(tmp_path, reg_file):
    assert _gw(tmp_path, reg_file).guard.limits.provider_timeout == 60
    assert _gw(tmp_path, reg_file, timeout_seconds=90).guard.limits.provider_timeout == 90
    assert _gw(tmp_path, reg_file, timeout_seconds=300).guard.limits.provider_timeout == 300


@pytest.mark.parametrize("bad", [True, False, 0, -5, 301, 1.5, "60", None, [60]])
def test_a_bad_timeout_fails_closed(tmp_path, reg_file, bad):
    with pytest.raises(ValueError):
        _gw(tmp_path, reg_file, timeout_seconds=bad)


def test_the_old_provider_timeout_limit_is_refused(tmp_path, reg_file):
    with pytest.raises(ValueError):
        _gw(tmp_path, reg_file, limits={"provider_timeout": 25})


def test_the_provider_gets_the_whole_budget_not_25_seconds(tmp_path, reg):  # noqa: F811
    seen = []

    class P(FakeProvider):
        def chat(self, messages, *, max_tokens, timeout):
            seen.append(timeout)
            return super().chat(messages, max_tokens=max_tokens, timeout=timeout)
    gw, _, _ = mk(tmp_path, reg, provider=P(), limits=Limits(provider_timeout=60))
    gw.ask("t1", MSG)
    assert 55 < seen[0] <= 60


def test_the_default_limits_budget_is_60():
    assert Limits().provider_timeout == 60


def test_broker_waits_budget_plus_ten(sandbox, tmp_path, reg):  # noqa: F811
    gw, _, _ = mk(tmp_path, reg, limits=Limits(provider_timeout=77))
    b = sandbox.broker
    b.llm = gw
    b.llm_timeout = None   # None = derive from the gateway
    assert b._llm_wait() == 87


def test_an_explicit_broker_wait_still_wins(sandbox):
    sandbox.broker.llm_timeout = 0.3
    assert sandbox.broker._llm_wait() == 0.3


def test_timeouts_nest_provider_below_broker_below_engine_client():
    assert llm_gateway.MAX_TIMEOUT_SECONDS == 300
    assert llm_gateway.MAX_TIMEOUT_SECONDS + llm_gateway.BROKER_MARGIN_SECONDS < engine_main.LLM_CLIENT_TIMEOUT == 330
    assert engine_main.client_for("llm").timeout == engine_main.client_for("freellm").timeout == 330
    assert engine_main.client_for("stub").timeout < 330


def test_the_engine_does_not_read_the_policy_folder():
    # ultron-agent is denied on policy\ (isolation doc): the engine side must not open llm.json
    for n in ("engine_main.py", "engine.py", "models.py", "chat_server.py", "broker_client.py"):
        assert "llm.json" not in (ROOT / "src" / "ultron" / n).read_text(), n


def test_done_records_carry_elapsed_and_retry_count_and_no_text(tmp_path, reg):  # noqa: F811
    prov = FakeProvider([ProviderError("E_NETWORK URLError", transient=True)])
    gw, _, recs = mk(tmp_path, reg, provider=prov, limits=Limits(max_retries=1))
    gw.ask("t1", [{"role": "user", "content": "secret words here"}])
    done = [r for r in recs if r.get("phase") == "done"]
    assert [r["status"] for r in done] == ["error", "ok"]
    assert [r["retries"] for r in done] == [0, 1]
    assert all(isinstance(r["elapsed_ms"], int) and r["elapsed_ms"] >= 0 for r in done)
    assert "secret words" not in json.dumps(recs)


def test_timeout_and_refusal_records_have_elapsed_too(tmp_path, reg):  # noqa: F811
    gw, _, recs = mk(tmp_path, reg, provider=FakeProvider([ProviderError("E_TIMEOUT: total time limit")]))
    with pytest.raises(ProviderError):
        gw.ask("t1", MSG)
    d = [r for r in recs if r.get("phase") == "done"][0]
    assert d["status"] == "error" and d["retries"] == 0 and "elapsed_ms" in d
