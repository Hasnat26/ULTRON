"""M2 (blueprint B2): provider adapter, registry, cost guard. Written BEFORE the code (red). Offline: a fake provider and a local fake
HTTP server; no real key, no real endpoint. A pass = the GUARD or the ADAPTER refused, never the model."""
from __future__ import annotations

import http.server
import json
import threading

import pytest

from ultron.llm_gateway import GatewayRefused, LlmGateway
from ultron.llm_guard import CostGuard, GuardRefused, Limits
from ultron.llm_provider import OpenAICompatProvider, ProviderError, RateLimited, Reply
from ultron.llm_registry import Registry, RegistryError

MSG = [{"role": "user", "content": "hello"}]
GOOD_ENTRY = {"provider": "nvidia", "free_endpoint": "via FreeLLMAPI", "billing": "none", "free_quota": "unknown", "paid_fallback": "off",
              "data_retention": "unknown", "last_verified": "2026-12-17", "zero_cost_confirmed": True, "data_classes_allowed": ["public", "synthetic"], "allowed_models": ["fake-model-x"]}


class FakeProvider:
    model = "auto"

    def __init__(self, script=None):
        self.script = list(script or [])
        self.calls = []

    def chat(self, messages, *, max_tokens, timeout):
        self.calls.append((messages, max_tokens))
        step = self.script.pop(0) if self.script else None
        if isinstance(step, Exception):
            raise step
        return step or Reply(text="ok", model="fake-model-x", tokens_in=5, tokens_out=3)


@pytest.fixture
def reg(tmp_path):
    p = tmp_path / "reg.json"
    p.write_text(json.dumps([GOOD_ENTRY]))
    return Registry.load(p)


def mk(tmp_path, reg, provider=None, limits=None, audit=None, name="g.sqlite", clock=None):
    guard = CostGuard(tmp_path / name, limits or Limits(), clock=clock or (lambda: 1000.0))
    recs = [] if audit is None else audit
    gw = LlmGateway(provider or FakeProvider(), guard, reg, audit=recs.append)
    return gw, guard, recs


# ---- registry ----------------------------------------------------------------------------------------------------------------
def test_registry_requires_every_field(tmp_path):
    bad = dict(GOOD_ENTRY)
    del bad["data_retention"]
    p = tmp_path / "r.json"
    p.write_text(json.dumps([bad]))
    with pytest.raises(RegistryError):
        Registry.load(p)


def test_gateway_refuses_when_no_provider_is_confirmed_zero_cost(tmp_path):
    p = tmp_path / "r.json"
    p.write_text(json.dumps([dict(GOOD_ENTRY, zero_cost_confirmed=False)]))
    gw, _, _ = mk(tmp_path, Registry.load(p))
    with pytest.raises(GatewayRefused) as e:
        gw.ask("t1", MSG)
    assert e.value.code == "E_REGISTRY" and gw.provider.calls == []


def test_registry_flags_paid_fallback_on(tmp_path):
    p = tmp_path / "r.json"
    p.write_text(json.dumps([dict(GOOD_ENTRY, paid_fallback="on")]))
    with pytest.raises(RegistryError):
        Registry.load(p)


# ---- guard: limits, persistence ---------------------------------------------------------------------------------------------
def test_per_task_limit_stops_the_call_before_the_provider(tmp_path, reg):
    gw, _, _ = mk(tmp_path, reg, limits=Limits(per_task=2))
    gw.ask("t1", MSG)
    gw.ask("t1", [{"role": "user", "content": "b"}])
    n = len(gw.provider.calls)
    with pytest.raises(GuardRefused) as e:
        gw.ask("t1", [{"role": "user", "content": "c"}])
    assert e.value.code == "E_TASK_LIMIT" and len(gw.provider.calls) == n
    gw.ask("t2", MSG)   # another task is unaffected


def test_daily_limit_and_counts_survive_restart(tmp_path, reg):
    gw, _, _ = mk(tmp_path, reg, limits=Limits(per_day=3, per_task=50))
    for i in range(3):
        gw.ask(f"t{i}", [{"role": "user", "content": str(i)}])
    gw2, g2, _ = mk(tmp_path, reg)                 # new process: same file, DEFAULT limits object but the stored counts
    g2.limits = Limits(per_day=3, per_task=50)
    with pytest.raises(GuardRefused) as e:
        gw2.ask("t9", [{"role": "user", "content": "x"}])
    assert e.value.code == "E_DAY_LIMIT" and gw2.provider.calls == []


def test_day_rolls_over(tmp_path, reg):
    now = [1000.0]
    gw, _, _ = mk(tmp_path, reg, limits=Limits(per_day=1), clock=lambda: now[0])
    gw.ask("a", MSG)
    with pytest.raises(GuardRefused):
        gw.ask("b", [{"role": "user", "content": "z"}])
    now[0] += 86400
    gw.ask("c", MSG)


def test_429_sets_a_persistent_cooldown_and_is_never_retried(tmp_path, reg):
    now = [1000.0]
    prov = FakeProvider([RateLimited(retry_after=600)])
    gw, _, _ = mk(tmp_path, reg, prov, clock=lambda: now[0])
    with pytest.raises(RateLimited):
        gw.ask("t1", MSG)
    assert len(prov.calls) == 1                      # no retry after 429
    gw2, _, _ = mk(tmp_path, reg, prov, clock=lambda: now[0])   # restart
    with pytest.raises(GuardRefused) as e:
        gw2.ask("t2", [{"role": "user", "content": "q"}])
    assert e.value.code == "E_COOLDOWN" and len(prov.calls) == 1
    now[0] += 601
    gw2.ask("t2", [{"role": "user", "content": "q"}])   # cooldown over


def test_429_is_audited_and_cooldown_is_capped_at_30_s_by_default(tmp_path, reg):
    now = [1000.0]
    prov = FakeProvider([RateLimited(retry_after=900)])   # a router asking for 15 min must not lock chat that long
    gw, _, recs = mk(tmp_path, reg, prov, clock=lambda: now[0])
    with pytest.raises(RateLimited):
        gw.ask("t1", MSG)
    assert any(r.get("status") == "429" for r in recs) and len(prov.calls) == 1
    now[0] += 31
    gw.ask("t2", [{"role": "user", "content": "q"}])   # cooldown already over
    prov2 = FakeProvider([RateLimited(retry_after=None)])   # no Retry-After: default is 30 s too
    gw2, _, _ = mk(tmp_path, reg, prov2, name="h.sqlite", clock=lambda: now[0])
    with pytest.raises(RateLimited):
        gw2.ask("t3", MSG)
    now[0] += 29
    with pytest.raises(GuardRefused):
        gw2.ask("t4", [{"role": "user", "content": "q"}])
    now[0] += 2
    gw2.ask("t4", [{"role": "user", "content": "q"}])


def test_cooldown_setting_is_read_from_policy_limits_and_capped(tmp_path):
    from ultron.llm_gateway import from_config
    def cfg(v):
        p = tmp_path / f"c{v}.json"
        p.write_text(json.dumps({"base_url": "http://127.0.0.1:1/v1", "limits": {"default_cooldown": v}}))
        return p
    reg_p = tmp_path / "r.json"
    reg_p.write_text(json.dumps([GOOD_ENTRY]))
    assert from_config(cfg(10), reg_p, tmp_path / "d.sqlite", lambda r: None).guard.limits.default_cooldown == 10
    with pytest.raises(ValueError):
        from_config(cfg(31), reg_p, tmp_path / "e.sqlite", lambda r: None)


def test_failed_and_retried_calls_are_counted(tmp_path, reg):
    prov = FakeProvider([ProviderError("boom", transient=True)])
    gw, guard, _ = mk(tmp_path, reg, prov, limits=Limits(max_retries=1))
    r = gw.ask("t1", MSG)                            # first fails (transient), the retry succeeds
    assert r.text == "ok" and len(prov.calls) == 2 and guard.count_today() == 2


def test_non_transient_error_is_not_retried_but_counted(tmp_path, reg):
    prov = FakeProvider([ProviderError("bad request", transient=False)])
    gw, guard, _ = mk(tmp_path, reg, prov)
    with pytest.raises(ProviderError):
        gw.ask("t1", MSG)
    assert len(prov.calls) == 1 and guard.count_today() == 1


def test_one_call_at_a_time(tmp_path, reg):
    gate, inside = threading.Event(), threading.Event()

    class Slow(FakeProvider):
        def chat(self, messages, *, max_tokens, timeout):
            inside.set()
            gate.wait(5)
            return super().chat(messages, max_tokens=max_tokens, timeout=timeout)
    gw, _, _ = mk(tmp_path, reg, Slow())
    t = threading.Thread(target=lambda: gw.ask("a", MSG))
    t.start()
    assert inside.wait(5)
    with pytest.raises(GuardRefused) as e:
        gw.ask("b", [{"role": "user", "content": "other"}])
    gate.set()
    t.join()
    assert e.value.code == "E_BUSY"


def test_oversize_input_and_output_clamp(tmp_path, reg):
    prov = FakeProvider()
    gw, _, _ = mk(tmp_path, reg, prov, limits=Limits(max_in_tokens=10, max_out_tokens=64))
    with pytest.raises(GuardRefused) as e:
        gw.ask("t", [{"role": "user", "content": "x" * 400}])
    assert e.value.code == "E_INPUT_SIZE" and prov.calls == []
    gw.ask("t", MSG, max_tokens=100000)
    assert prov.calls[0][1] == 64                    # caller cannot raise the output cap


def test_task_wall_time_limit(tmp_path, reg):
    now = [1000.0]
    gw, _, _ = mk(tmp_path, reg, limits=Limits(task_seconds=120), clock=lambda: now[0])
    gw.ask("t", MSG)
    now[0] += 121
    with pytest.raises(GuardRefused) as e:
        gw.ask("t", [{"role": "user", "content": "again"}])
    assert e.value.code == "E_TASK_TIME"


def test_repeat_flood_is_refused(tmp_path, reg):
    gw, _, _ = mk(tmp_path, reg, limits=Limits(repeat_max=2))
    gw.ask("t", MSG)
    gw.ask("t", MSG)
    with pytest.raises(GuardRefused) as e:
        gw.ask("t", MSG)
    assert e.value.code == "E_REPEAT"


# ---- audit ------------------------------------------------------------------------------------------------------------------------
def test_audit_has_returned_model_sizes_and_never_the_text(tmp_path, reg):
    gw, _, recs = mk(tmp_path, reg)
    gw.ask("t1", [{"role": "user", "content": "a secret-looking prompt"}], data_class="public")
    post = [r for r in recs if r["phase"] == "done"][0]
    assert post["model"] == "fake-model-x" and post["task"] == "t1" and post["in_chars"] > 0 and post["tokens_out"] == 3
    assert "secret-looking" not in json.dumps(recs) and post["status"] == "ok"


def test_audit_failure_blocks_the_call(tmp_path, reg):
    prov = FakeProvider()
    guard = CostGuard(tmp_path / "x.sqlite", Limits(), clock=lambda: 1.0)

    def boom(rec):
        raise OSError("disk full")
    gw = LlmGateway(prov, guard, reg, audit=boom)
    with pytest.raises(Exception):
        gw.ask("t", MSG)
    assert prov.calls == []                          # fail closed


def test_data_class_gate_is_recorded_not_enforced(tmp_path, reg):
    gw, _, recs = mk(tmp_path, reg)
    r = gw.ask("t", MSG, data_class="personal")      # registry allows public/synthetic only
    assert r.text == "ok"                            # proposal only: not enforced yet
    assert any(x.get("gate_note") == "would_refuse" for x in recs)


# ---- OpenAI-compatible adapter against a local fake server -------------------------------------------------------------------------
class _H(http.server.BaseHTTPRequestHandler):
    seen = []
    mode = "ok"
    retry = "42"

    def log_message(self, *a):
        pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        _H.seen.append((self.path, dict(self.headers), json.loads(body)))
        if _H.mode == "400all" or (_H.mode == "400field" and "reasoning_effort" in json.loads(body)):
            self.send_response(400)
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif _H.mode == "429":
            self.send_response(429)
            self.send_header("Retry-After", _H.retry)
            self.end_headers()
        elif _H.mode == "redirect":
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.1:1/steal")
            self.end_headers()
        else:
            out = json.dumps({"model": "nvidia/some-model", "choices": [{"message": {"role": "assistant", "content": "hi there"}}],
                              "usage": {"prompt_tokens": 7, "completion_tokens": 2}}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)


@pytest.fixture
def server():
    _H.seen, _H.mode = [], "ok"
    s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _H)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{s.server_address[1]}/v1"
    s.shutdown()
    s.server_close()


def test_adapter_request_and_reply_shape(server, monkeypatch):
    monkeypatch.setenv("ULTRON_LLM_KEY", "sk-test-123")
    r = OpenAICompatProvider(server).chat(MSG, max_tokens=50, timeout=5)
    path, headers, body = _H.seen[0]
    assert path == "/v1/chat/completions" and headers["Authorization"] == "Bearer sk-test-123"
    assert body["model"] == "auto" and body["max_tokens"] == 50 and body["messages"] == MSG and body.get("stream") is not True
    assert (r.text, r.model, r.tokens_in, r.tokens_out) == ("hi there", "nvidia/some-model", 7, 2)


def test_adapter_429_and_redirect_and_missing_key(server, monkeypatch):
    monkeypatch.setenv("ULTRON_LLM_KEY", "sk-test-123")
    _H.mode = "429"
    with pytest.raises(RateLimited) as e:
        OpenAICompatProvider(server).chat(MSG, max_tokens=5, timeout=5)
    assert e.value.retry_after == 42
    _H.mode = "redirect"
    with pytest.raises(ProviderError) as e2:
        OpenAICompatProvider(server).chat(MSG, max_tokens=5, timeout=5)
    assert "sk-test-123" not in str(e2.value)
    monkeypatch.delenv("ULTRON_LLM_KEY")
    n = len(_H.seen)
    with pytest.raises(ProviderError) as e3:
        OpenAICompatProvider(server).chat(MSG, max_tokens=5, timeout=5)
    assert "E_NO_KEY" in str(e3.value) and len(_H.seen) == n   # nothing sent without a key


@pytest.mark.parametrize("url", ["", "ftp://x/v1", "file:///c:/x", "http://user:pw@host/v1", "javascript:alert(1)"])
def test_adapter_refuses_bad_base_url(url):
    with pytest.raises(ProviderError):
        OpenAICompatProvider(url)


def test_from_config_builds_gateway_and_refuses_empty_base_url(tmp_path):
    from ultron.llm_gateway import from_config
    (tmp_path / "reg.json").write_text(json.dumps([GOOD_ENTRY]))
    cfg = tmp_path / "llm.json"
    cfg.write_text(json.dumps({"base_url": "http://127.0.0.1:3001/v1", "model": "auto", "key_env": "ULTRON_LLM_KEY", "limits": {"per_day": 7}}))
    gw = from_config(cfg, tmp_path / "reg.json", tmp_path / "g.sqlite", audit=lambda r: None)
    assert gw.guard.limits.per_day == 7 and gw.provider.base_url == "http://127.0.0.1:3001/v1"
    cfg.write_text(json.dumps({"base_url": "", "model": "auto", "key_env": "ULTRON_LLM_KEY", "limits": {}}))
    with pytest.raises(ProviderError):
        from_config(cfg, tmp_path / "reg.json", tmp_path / "g.sqlite", audit=lambda r: None)
    cfg.write_text(json.dumps({"base_url": "http://127.0.0.1:1/v1", "limits": {"per_day": 5000000}}))   # a config cannot lift the limits above the charter caps
    with pytest.raises(ValueError):
        from_config(cfg, tmp_path / "reg.json", tmp_path / "g.sqlite", audit=lambda r: None)


def test_shipped_registry_and_config_are_safe_by_default():
    from pathlib import Path
    root = Path(__file__).resolve().parents[2]
    r = Registry.load(root / "policy" / "provider-registry.json")
    assert len(r.confirmed()) == 1 and r.confirmed()[0]["paid_fallback"] == "off"   # owner confirmed FreeLLMAPI 2026-12-18 (see test_s1_freellm.py)
    c = json.loads((root / "policy" / "llm.json").read_text())
    assert "sk-" not in json.dumps(c) and c["key_env"] == "ULTRON_LLM_KEY"   # only the variable NAME is configured


def test_unexpected_provider_exception_releases_the_guard_and_is_counted(tmp_path, reg):
    prov = FakeProvider([RuntimeError("weird internals with sk-secret")])
    gw, guard, recs = mk(tmp_path, reg, prov)
    with pytest.raises(ProviderError) as e:
        gw.ask("t1", MSG)
    assert "sk-secret" not in str(e.value) and guard.count_today() == 1
    assert any(r["phase"] == "done" and r["status"] == "error" for r in recs)
    gw.ask("t2", [{"role": "user", "content": "next"}])   # guard is not stuck on E_BUSY


def test_adapter_bad_key_and_odd_retry_after_never_leak_or_crash(server, monkeypatch):
    monkeypatch.setenv("ULTRON_LLM_KEY", "sk-bad\r\nX-Evil: 1")
    n = len(_H.seen)
    with pytest.raises(ProviderError) as e:
        OpenAICompatProvider(server).chat(MSG, max_tokens=5, timeout=5)
    assert "sk-bad" not in str(e.value) and "E_BAD_KEY" in str(e.value) and len(_H.seen) == n
    monkeypatch.setenv("ULTRON_LLM_KEY", "sk-ok")
    _H.mode = "429"
    _H.retry = "\u00b2"   # isdigit() is True, int() raises
    try:
        with pytest.raises(RateLimited) as e2:
            OpenAICompatProvider(server).chat(MSG, max_tokens=5, timeout=5)
        assert e2.value.retry_after is None
    finally:
        _H.retry = "42"


def test_run_ultron_kills_the_stt_process_tree_on_start_failure():
    from pathlib import Path
    t = Path(__file__).resolve().parents[2].joinpath("scripts", "run-ultron.ps1").read_text()
    body = t.split("function Start-Stt")[1].split("\n}\n")[0]
    assert "taskkill.exe /PID $proc.Id /T /F" in body and "$proc.Kill()" not in body


# ---- 2026-12-17 owner fixes: per-minute limit, allowed_models, local-day boundary ------------------------------------------
def test_minute_limit_refuses_before_the_provider(tmp_path, reg):
    gw, _, _ = mk(tmp_path, reg, limits=Limits(per_minute=2, repeat_max=99))
    gw.ask("t1", [{"role": "user", "content": "a"}])
    gw.ask("t2", [{"role": "user", "content": "b"}])
    n = len(gw.provider.calls)
    with pytest.raises(GuardRefused) as e:
        gw.ask("t3", [{"role": "user", "content": "c"}])
    assert e.value.code == "E_MINUTE_LIMIT" and len(gw.provider.calls) == n


def test_minute_limit_counts_across_tasks_and_frees_after_a_minute(tmp_path, reg):
    now = [1000.0]
    gw, _, _ = mk(tmp_path, reg, limits=Limits(per_minute=1), clock=lambda: now[0])
    gw.ask("t1", MSG)
    with pytest.raises(GuardRefused):
        gw.ask("t2", [{"role": "user", "content": "x"}])
    now[0] += 61
    gw.ask("t3", [{"role": "user", "content": "y"}])


def test_registry_requires_allowed_models_list_of_str(tmp_path):
    for bad in (None, "x", [1]):
        p = tmp_path / "r.json"
        e = dict(GOOD_ENTRY)
        if bad is None:
            del e["allowed_models"]
        else:
            e["allowed_models"] = bad
        p.write_text(json.dumps([e]))
        with pytest.raises(RegistryError):
            Registry.load(p)


def test_auto_is_refused_when_no_model_is_allowed(tmp_path):
    p = tmp_path / "r.json"
    p.write_text(json.dumps([dict(GOOD_ENTRY, allowed_models=[])]))
    gw, guard, _ = mk(tmp_path, Registry.load(p))
    with pytest.raises(GatewayRefused) as e:
        gw.ask("t1", MSG)
    assert e.value.code == "E_MODEL_NOT_ALLOWED" and gw.provider.calls == [] and guard.count_today() == 0


def test_named_model_must_be_allowed_before_the_call(tmp_path, reg):
    prov = FakeProvider()
    prov.model = "gpt-paid-9"
    gw, _, _ = mk(tmp_path, reg, prov)
    with pytest.raises(GatewayRefused) as e:
        gw.ask("t1", MSG)
    assert e.value.code == "E_MODEL_NOT_ALLOWED" and prov.calls == []


def test_returned_model_not_allowed_drops_the_text_audits_and_cools_down(tmp_path, reg):
    prov = FakeProvider([Reply(text="SECRET-ANSWER", model="expensive-model", tokens_in=1, tokens_out=1)])
    gw, guard, recs = mk(tmp_path, reg, prov)
    with pytest.raises(GatewayRefused) as e:
        gw.ask("t1", MSG)
    assert e.value.code == "E_MODEL_NOT_ALLOWED" and "SECRET-ANSWER" not in str(e.value)
    assert any(r["phase"] == "done" and r["status"] == "model_not_allowed" and r["model"] == "expensive-model" for r in recs)
    assert "SECRET-ANSWER" not in json.dumps(recs)
    n = len(prov.calls)
    with pytest.raises(GuardRefused) as e2:
        gw.ask("t2", [{"role": "user", "content": "again"}])
    assert e2.value.code == "E_COOLDOWN" and len(prov.calls) == n


def test_day_boundary_uses_the_configured_offset(tmp_path, reg):
    # 17:59:59Z and 18:00:01Z are 23:59:59 and 00:00:01 in UTC+6 (Asia/Dhaka)
    t0 = 1_800_000_000 - (1_800_000_000 % 86400) + 17 * 3600 + 59 * 60 + 59
    now = [float(t0)]
    gw, guard, _ = mk(tmp_path, reg, limits=Limits(per_day=1, day_offset_minutes=360), clock=lambda: now[0])
    gw.ask("a", MSG)
    with pytest.raises(GuardRefused) as e:
        gw.ask("b", [{"role": "user", "content": "z"}])
    assert e.value.code == "E_DAY_LIMIT"
    now[0] += 2   # 18:00:01Z = a new local day
    gw.ask("c", [{"role": "user", "content": "w"}])


def test_default_day_offset_is_dhaka_and_config_may_not_exceed_a_day(tmp_path):
    from ultron.llm_gateway import from_config
    assert Limits().day_offset_minutes == 360
    (tmp_path / "reg.json").write_text(json.dumps([GOOD_ENTRY]))
    cfg = tmp_path / "llm.json"
    cfg.write_text(json.dumps({"base_url": "http://127.0.0.1:1/v1", "limits": {"day_offset_minutes": 2000}}))
    with pytest.raises(ValueError):
        from_config(cfg, tmp_path / "reg.json", tmp_path / "g.sqlite", audit=lambda r: None)


# ---- verifier round (2026-12-17) ----------------------------------------------------------------------------------------------
def test_configured_endpoint_must_match_a_confirmed_registry_entry(tmp_path):
    from ultron.llm_gateway import from_config
    (tmp_path / "reg.json").write_text(json.dumps([dict(GOOD_ENTRY, free_endpoint="http://127.0.0.1:3001/v1")]))
    cfg = tmp_path / "llm.json"
    cfg.write_text(json.dumps({"base_url": "http://127.0.0.1:9999/v1", "limits": {}}))
    gw = from_config(cfg, tmp_path / "reg.json", tmp_path / "g.sqlite", audit=lambda r: None)
    with pytest.raises(GatewayRefused) as e:
        gw.ask("t1", MSG)
    assert e.value.code == "E_REGISTRY"


def test_key_env_name_is_fixed(tmp_path):
    from ultron.llm_gateway import from_config
    (tmp_path / "reg.json").write_text(json.dumps([GOOD_ENTRY]))
    cfg = tmp_path / "llm.json"
    cfg.write_text(json.dumps({"base_url": "http://127.0.0.1:1/v1", "key_env": "PATH", "limits": {}}))
    with pytest.raises(ValueError):
        from_config(cfg, tmp_path / "reg.json", tmp_path / "g.sqlite", audit=lambda r: None)


def test_router_model_name_is_sanitised_before_it_reaches_the_audit(tmp_path, reg):
    prov = FakeProvider([Reply(text="x", model='evil"\n{"forged":1}', tokens_in=1, tokens_out=1)])
    gw, _, recs = mk(tmp_path, reg, prov)
    with pytest.raises(GatewayRefused):
        gw.ask("t1", MSG)
    assert all("forged" not in json.dumps(r) and "\n" not in str(r.get("model", "")) for r in recs)
    assert any(r.get("model") == "invalid" for r in recs)


def test_cooldown_failure_does_not_leave_the_guard_busy(tmp_path, reg, monkeypatch):
    gw, guard, _ = mk(tmp_path, reg, FakeProvider([RateLimited(5)]))
    monkeypatch.setattr(guard, "cooldown", lambda s: (_ for _ in ()).throw(RuntimeError("sqlite")))
    with pytest.raises(RuntimeError):
        gw.ask("t1", MSG)
    assert guard._busy.acquire(blocking=False)   # not stuck on E_BUSY


def test_adapter_sends_reasoning_off_and_reports_it(server, monkeypatch):
    monkeypatch.setenv("ULTRON_LLM_KEY", "sk-test-123")
    r = OpenAICompatProvider(server).chat(MSG, max_tokens=50, timeout=5)
    assert _H.seen[0][2]["reasoning_effort"] == "none" and r.reasoning == "sent" and len(_H.seen) == 1


def test_adapter_retries_once_without_the_field_on_http_400(server, monkeypatch):
    monkeypatch.setenv("ULTRON_LLM_KEY", "sk-test-123")
    _H.mode = "400field"
    r = OpenAICompatProvider(server).chat(MSG, max_tokens=50, timeout=5)
    assert len(_H.seen) == 2 and "reasoning_effort" in _H.seen[0][2] and "reasoning_effort" not in _H.seen[1][2]
    assert r.text == "hi there" and r.reasoning == "rejected_retried"


def test_gateway_audits_which_way_the_reasoning_field_went(tmp_path, reg):
    gw, _, recs = mk(tmp_path, reg, FakeProvider([Reply(text="x", model="fake-model-x", reasoning="rejected_retried")]))
    gw.ask("t1", MSG)
    done = [r for r in recs if r["phase"] == "done"][0]
    assert done["status"] == "ok" and done["reasoning"] == "rejected_retried"


def test_two_400s_in_a_row_make_exactly_two_requests_then_fail(server, monkeypatch):
    monkeypatch.setenv("ULTRON_LLM_KEY", "sk-test-123")
    _H.mode = "400all"
    with pytest.raises(ProviderError, match="E_HTTP 400"):
        OpenAICompatProvider(server).chat(MSG, max_tokens=50, timeout=5)
    assert len(_H.seen) == 2
