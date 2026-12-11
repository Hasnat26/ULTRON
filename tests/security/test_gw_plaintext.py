"""Plain-text UI rule for the orb gateway (G0 open item; DL-055/056; docs/architecture/orb-ui-design-v1.md).

Written BEFORE the assets and gateway exist (red). Static rules on the served assets plus a pin test.
Assets live in src/ultron/ui/: orb.html, orb.js, orb.css and asset-pins.json ({"orb.html": "<sha256>", ...}).
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

import pytest

UI = Path(__file__).resolve().parents[2] / "src" / "ultron" / "ui"
ASSETS = ("orb.html", "orb.js", "orb.css")


def _text(name: str) -> str:
    return (UI / name).read_text(encoding="utf-8")


@pytest.mark.parametrize("name", ASSETS)
def test_asset_exists_and_is_ascii(name):
    raw = (UI / name).read_bytes()
    assert raw and all(b < 128 for b in raw)


@pytest.mark.parametrize("pat", [r"innerHTML", r"outerHTML", r"insertAdjacentHTML", r"document\.write", r"\beval\s*\(", r"\bFunction\s*\(",
                                 r"setTimeout\s*\(\s*['\"]", r"setInterval\s*\(\s*['\"]", r"\bnew\s+Function\b", r"importScripts", r"\bfetch\s*\(\s*['\"]https?:",
                                 r"XMLHttpRequest", r"WebSocket", r"localStorage", r"sessionStorage", r"document\.cookie", r"postMessage"])
def test_orb_js_has_no_dangerous_sink(pat):
    assert not re.search(pat, _text("orb.js")), pat


@pytest.mark.parametrize("name", ASSETS)
def test_no_external_url_anywhere(name):
    assert not re.search(r"https?://|//cdn\.|@import|url\(\s*['\"]?https?:", _text(name))


def test_html_has_no_inline_script_style_or_handler():
    h = _text("orb.html")
    assert not re.search(r"<script(?![^>]*\bsrc=)[^>]*>", h, re.I)
    assert not re.search(r"\sstyle\s*=", h, re.I)
    assert not re.search(r"\son[a-z]+\s*=", h, re.I)
    assert not re.search(r"<(iframe|object|embed|form|base|meta[^>]+http-equiv)\b", h, re.I)


def test_state_is_written_with_textcontent_only_from_fixed_labels():
    j = _text("orb.js")
    assert "textContent" in j
    for label in ("IDLE", "LISTENING", "THINKING", "SPEAKING", "KILLED", "UNKNOWN"):
        assert label in j
    assert "KILL" in _text("orb.html") or "KILL" in j


def test_token_read_from_fragment_and_cleared_from_the_address_bar():
    j = _text("orb.js")
    assert "location.hash" in j and "history.replaceState" in j and "X-Ultron-Token" in j


def test_kill_banner_is_a_dom_element_not_only_canvas():
    h = _text("orb.html")
    assert re.search(r'id="kill-banner"', h)


def test_reduced_motion_and_visibility_are_honoured():
    j = _text("orb.js")
    assert "prefers-reduced-motion" in j and "visibilitychange" in j


def test_asset_hashes_match_the_pins():
    pins = json.loads((UI / "asset-pins.json").read_text(encoding="utf-8"))
    assert set(pins) == set(ASSETS)
    for n in ASSETS:
        assert hashlib.sha256((UI / n).read_bytes()).hexdigest() == pins[n], n


def test_kill_banner_is_visible_by_default_and_hidden_only_for_clear():
    css = _text("orb.css")
    assert re.search(r"#kill-banner\s*\{[^}]*display:\s*block", css) and re.search(r"body\.clear\s+#kill-banner\s*\{\s*display:\s*none", css)
    j = _text("orb.js")
    assert 'classList.toggle("clear", kill === "clear")' in j
    assert re.search(r"try\s*\{\s*token\s*=\s*decodeURIComponent", j)
