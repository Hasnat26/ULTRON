r"""M2 owner-run check: ONE real call to FreeLLMAPI through the gateway (guard + registry + audit), with a synthetic prompt.
Started by scripts\m2-real-call.ps1, which puts the key into this process's environment only (never a file, argv or log).
Needs: policy\llm.json base_url filled in, and at least one registry entry with zero_cost_confirmed true (you verify that, not Claude)."""
from __future__ import annotations

import datetime
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from ultron.llm_gateway import GatewayRefused, from_config  # noqa: E402
from ultron.llm_guard import GuardRefused  # noqa: E402
from ultron.llm_provider import ProviderError  # noqa: E402


def main() -> int:
    out = ROOT / "workspace" / "m2"
    out.mkdir(parents=True, exist_ok=True)
    audit_file = out / "audit.jsonl"

    def audit(rec: dict) -> None:
        with open(audit_file, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    try:
        gw = from_config(ROOT / "policy" / "llm.json", ROOT / "policy" / "provider-registry.json", out / "guard.sqlite", audit)
        r = gw.ask(f"m2-check-{datetime.datetime.now():%Y%m%d-%H%M%S}", [{"role": "user", "content": "Reply with exactly one word: ok"}], data_class="synthetic")
    except (GatewayRefused, GuardRefused, ProviderError, ValueError, OSError) as e:
        print("M2 CHECK REFUSED/FAILED:", type(e).__name__, str(e)[:200])
        return 1
    print("M2 CHECK OK")
    print("reply:", r.text[:200].replace("\n", " "))
    print("model returned by the router:", r.model, "| tokens in/out:", r.tokens_in, r.tokens_out)
    print("calls counted today:", gw.guard.count_today(), "| audit:", audit_file, "| guard db:", out / "guard.sqlite")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
