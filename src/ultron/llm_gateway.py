"""M2 gateway: registry check -> input size -> cost guard -> audit(start, fail closed) -> provider -> guard/audit(done).
No text of a prompt or reply is ever put in an audit record (sizes, task, the model name the router returned, status only).
Data-class gate (PROPOSAL, not enforced): when data_class is given and no confirmed registry entry allows it, the audit start record
carries gate_note='would_refuse' and the call still proceeds."""
from __future__ import annotations

import hashlib
import json
import re
import time

from .llm_guard import CostGuard, GuardRefused
from .llm_provider import ProviderError, RateLimited, Reply
from .llm_registry import Registry


_MODEL_OK = re.compile(r"[A-Za-z0-9._:/@-]{1,120}\Z")
_ROUTER_ALIAS = re.compile(r"auto(:[a-z0-9_-]{1,32})?\Z")   # FreeLLMAPI: plain auto or a profile such as auto:fast


class GatewayRefused(Exception):
    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code} {detail}".strip())
        self.code = code


class LlmGateway:
    def __init__(self, provider, guard: CostGuard, registry: Registry, audit, clock=None) -> None:
        self.provider, self.guard, self.registry, self.audit = provider, guard, registry, audit

    def _rec(self, phase, task, **kw) -> dict:
        return {"ts": self.guard.clock(), "kind": "llm", "phase": phase, "task": task, **kw}

    def ask(self, task: str, messages: list, *, max_tokens: int | None = None, data_class: str | None = None, discard=None, chat: bool = False) -> Reply:
        """discard: an Event the caller sets when it stopped waiting (the broker's per-call timeout); a reply that arrives after that is audited 'discarded', never 'ok'.
        chat: a plain chat turn (no tools). With a per-attempt timeout set, only a chat turn is retried, once, on E_TIMEOUT or a transient error such as HTTP 502."""
        L = self.guard.limits
        if not self.registry.confirmed():
            raise GatewayRefused("E_REGISTRY", "no provider is confirmed zero-cost in the registry")
        base = getattr(self.provider, "base_url", None)   # the endpoint actually called must be the one the owner confirmed as free
        if base is not None and not any(str(e["free_endpoint"]).rstrip("/") == base for e in self.registry.confirmed()):
            raise GatewayRefused("E_REGISTRY", "the configured base_url is not the free_endpoint of a confirmed registry entry")
        allowed = self.registry.allowed_models()
        want = getattr(self.provider, "model", "auto")
        if not allowed or (not _ROUTER_ALIAS.match(want) and want not in allowed):   # a router alias needs a non-empty allow-list: the router may pick anything
            raise GatewayRefused("E_MODEL_NOT_ALLOWED", "configured model is not in allowed_models")
        chars = sum(len(str(m.get("content", ""))) for m in messages)
        h = hashlib.sha256(json.dumps(messages, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()
        try:
            self.guard.check_input(chars // 4 + 1)
            call_id = self.guard.reserve(task, h)
        except GuardRefused as e:
            self._refused(task, e, chars)
            raise
        out_cap = min(max_tokens or L.max_out_tokens, L.max_out_tokens)
        note = {"gate_note": "would_refuse"} if data_class and not self.registry.allows(data_class) else {}
        try:
            self.audit(self._rec("start", task, status="started", in_chars=chars, data_class=data_class, call_id=call_id, **note))
        except Exception:
            self.guard.finish(call_id, "audit_fail")
            raise   # fail closed: no audit record, no call
        retries = 0
        per_attempt = L.attempt_timeout > 0
        end = time.monotonic() + L.provider_timeout   # ONE budget for the first try and every retry (<= the broker's llm_timeout)
        while True:
            t_try = time.monotonic()
            try:
                reply = self.provider.chat(messages, max_tokens=out_cap, timeout=max(0.1, min(L.attempt_timeout, end - time.monotonic()) if per_attempt else end - time.monotonic()))
            except RateLimited as e:
                try:
                    self.guard.cooldown(e.retry_after)
                finally:
                    self.guard.finish(call_id, "429")
                self._done(task, call_id, "429", chars, "", 0, 0, retries, t_try)
                raise
            except ProviderError as e:
                self.guard.finish(call_id, "error")
                self._done(task, call_id, "error", chars, "", 0, 0, retries, t_try)
                timed_out = str(e).startswith("E_TIMEOUT")
                left = end - time.monotonic()
                if ((e.transient or (per_attempt and timed_out)) and (chat or not per_attempt) and retries < L.max_retries
                        and (left >= 5 if per_attempt else left > 0) and not (discard is not None and discard.is_set())):
                    try:
                        new_id = self.guard.reserve(task, h, retry=True)   # a retry is a counted call and passes every limit again except the repeat check
                    except GuardRefused as g:
                        self._refused(task, g, chars)
                        raise e from None
                    call_id, retries = new_id, retries + 1
                    try:   # fail closed: no audit record of the retry, no second call
                        self.audit(self._rec("retry", task, status="timeout" if timed_out else "error", in_chars=chars, call_id=call_id, attempt=retries + 1))
                    except Exception:
                        self.guard.finish(call_id, "audit_fail")
                        raise
                    continue
                raise
            except Exception:   # noqa: BLE001  anything else: release the guard, count it, give no detail
                self.guard.finish(call_id, "error")
                self._done(task, call_id, "error", chars, "", 0, 0, retries, t_try)
                raise ProviderError("E_INTERNAL: unexpected provider failure") from None
            if discard is not None and discard.is_set():   # nobody is waiting any more: record it, hand nothing back
                self.guard.finish(call_id, "discarded", reply.model if _MODEL_OK.match(reply.model or "") else "invalid", reply.tokens_in, reply.tokens_out)
                self._done(task, call_id, "discarded", chars, "", reply.tokens_in, reply.tokens_out, retries, t_try)
                raise GatewayRefused("E_DISCARDED", "the caller stopped waiting")
            reply.model = reply.model if _MODEL_OK.match(reply.model or "") else "invalid"   # router text never reaches the audit raw
            if reply.model not in allowed and "*" not in allowed:   # the router chose something the owner did not allow ("*" = owner confirmed the whole router, any well-formed name passes): drop the text, cool down
                self.guard.finish(call_id, "model_not_allowed", reply.model, reply.tokens_in, reply.tokens_out)
                self.guard.cooldown(None)
                self._done(task, call_id, "model_not_allowed", chars, reply.model, reply.tokens_in, reply.tokens_out, retries, t_try)
                raise GatewayRefused("E_MODEL_NOT_ALLOWED", "the provider answered with a model that is not allowed")
            self.guard.finish(call_id, "ok", reply.model, reply.tokens_in, reply.tokens_out)
            reply.retries = retries
            self._done(task, call_id, "ok", chars, reply.model, reply.tokens_in, reply.tokens_out, retries, t_try, reasoning=reply.reasoning, ttfb_ms=reply.ttfb_ms)
            return reply

    def _refused(self, task, e, chars) -> None:
        try:
            self.audit(self._rec("refused", task, status=e.code, in_chars=chars))
        except Exception:   # noqa: BLE001  the call is refused anyway
            pass

    def _done(self, task, call_id, status, chars, model, tin, tout, retries=0, t_try=None, **extra) -> None:
        ms = int((time.monotonic() - t_try) * 1000) if t_try is not None else 0   # per-attempt wall time + retries so far: sizes and numbers only, never text
        self.audit(self._rec("done", task, status=status, in_chars=chars, model=model, tokens_in=tin, tokens_out=tout, call_id=call_id, retries=retries, elapsed_ms=ms, **extra))


DEFAULT_TIMEOUT_SECONDS, MAX_TIMEOUT_SECONDS, BROKER_MARGIN_SECONDS, TOTAL_WAIT_CAP = 20, 300, 10, 45   # the ONE model-wait setting (policy/llm.json timeout_seconds) is PER ATTEMPT; total <= 45 s; the broker waits total + margin
_CAPS = {"per_minute": 20, "day_offset_minutes": 840, "per_day": 500, "per_task": 20, "task_seconds": 120, "max_in_tokens": 20000, "max_out_tokens": 4096, "max_retries": 2, "repeat_max": 10, "default_cooldown": 30}


def from_config(config_path, registry_path, db_path, audit, key_file=None) -> LlmGateway:
    """policy/llm.json: {base_url, model, key_env, limits:{...}}. Limits can only be LOWERED below the blueprint caps (day 500, task 20, 120 s)."""
    from pathlib import Path

    from .llm_guard import Limits
    from .llm_provider import OpenAICompatProvider
    cfg = json.loads(Path(config_path).read_text(encoding="utf-8"))
    lim = cfg.get("limits", {})
    for k, v in lim.items():
        if k in ("provider_timeout", "attempt_timeout") or k not in Limits.__dataclass_fields__ or not isinstance(v, int) or v < 0 or (k in _CAPS and v > _CAPS[k]):
            raise ValueError(f"limit {k}={v!r} is unknown or above the cap (the model wait is timeout_seconds)")
    ts = cfg.get("timeout_seconds", DEFAULT_TIMEOUT_SECONDS)
    if type(ts) is not int or not 1 <= ts <= MAX_TIMEOUT_SECONDS:   # type(): a bool is an int in Python; a bad value fails closed, never a silent default
        raise ValueError(f"timeout_seconds={ts!r} must be a whole number from 1 to {MAX_TIMEOUT_SECONDS}")
    lim = {**lim, "attempt_timeout": min(ts, TOTAL_WAIT_CAP), "provider_timeout": min(ts * (1 + lim.get("max_retries", 1)), TOTAL_WAIT_CAP)}
    if cfg.get("key_env", "ULTRON_LLM_KEY") != "ULTRON_LLM_KEY":   # the launcher and the engine tripwire only know this name
        raise ValueError("key_env must be ULTRON_LLM_KEY")
    provider = OpenAICompatProvider(cfg.get("base_url", ""), cfg.get("model", "auto"), "ULTRON_LLM_KEY", key_file)
    return LlmGateway(provider, CostGuard(db_path, Limits(**lim)), Registry.load(registry_path), audit)
