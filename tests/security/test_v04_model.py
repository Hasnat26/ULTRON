"""v0.4 (2026-12-18): the router model is 'auto:fast' (owner decision, from the 10-run probe). Written BEFORE the code (red).
A router alias 'auto' or 'auto:<profile>' needs a non-empty allow-list (the router may pick anything); any other model name must be listed."""
from __future__ import annotations

import json
from pathlib import Path

import pytest
from test_m2_llm import MSG, FakeProvider, mk, reg  # noqa: F401  (reg is a fixture)

from ultron.llm_gateway import GatewayRefused

ROOT = Path(__file__).resolve().parents[2]


def test_the_policy_file_sends_auto_fast():
    assert json.loads((ROOT / "policy" / "llm.json").read_text())["model"] == "auto:fast"


@pytest.mark.parametrize("name", ["auto", "auto:fast", "auto:reliable"])
def test_router_aliases_pass_the_allow_list_check(tmp_path, reg, name):  # noqa: F811
    p = FakeProvider()
    p.model = name
    gw, _, _ = mk(tmp_path, reg, provider=p)
    assert gw.ask("t1", MSG).text == "ok"


@pytest.mark.parametrize("name", ["gpt-x", "autofast", "auto:", "auto:a b", "auto:x/../y", "xauto:fast", "auto:fast:evil"])
def test_other_names_still_need_to_be_allowed(tmp_path, reg, name):  # noqa: F811
    p = FakeProvider()
    p.model = name
    gw, _, _ = mk(tmp_path, reg, provider=p)
    with pytest.raises(GatewayRefused) as e:
        gw.ask("t1", MSG)
    assert e.value.code == "E_MODEL_NOT_ALLOWED" and p.calls == []
