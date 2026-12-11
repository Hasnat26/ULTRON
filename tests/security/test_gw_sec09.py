"""SEC-09 for the local orb gateway (G0 case 09-G0; DL-055, DL-056; docs/architecture/orb-ui-design-v1.md).

Written BEFORE src/ultron/gateway.py exists (red). Interface these tests fix:

    from ultron.gateway import Gateway
    gw = Gateway(state_source=callable() -> dict, audit=callable(dict) -> None, token=None)
    port = gw.start()          # binds 127.0.0.1 only, ephemeral port, runs uvicorn in a thread
    gw.token                   # per-start secrets.token_urlsafe(32) unless a token was given
    gw.stop()
    gw.routes                  # list of (METHOD, path) it serves: exactly the allowlist
    GET /state  header X-Ultron-Token  -> {"state": <enum>, "kill": <enum>}

A test passes only if the SERVER refused (status code / audit), never because a client was polite.
"""
from __future__ import annotations

import ast
import http.client
import json
import socket
from pathlib import Path

import pytest

from ultron.gateway import Gateway  # noqa: E402  (ImportError = red before the feature exists)

STATES = {"idle", "listening", "thinking", "speaking", "killed", "unknown"}
KILLS = {"active", "clear", "unknown"}
ALLOWED_ROUTES = {("GET", "/"), ("GET", "/orb.js"), ("GET", "/orb.css"), ("GET", "/state")}
SECURITY_HEADERS = ("content-security-policy", "x-content-type-options", "referrer-policy", "cache-control")


_UNSET = object()


class Box:
    def __init__(self, state=_UNSET, audit_fail=False):
        self.state = {"state": "idle", "kill": "clear"} if state is _UNSET else state
        self.records = []
        self.audit_fail = audit_fail
        self.gw = Gateway(state_source=lambda: self.state, audit=self._audit)
        self.port = self.gw.start()

    def _audit(self, rec):
        if self.audit_fail:
            raise OSError("audit append failed")
        self.records.append(rec)

    def req(self, method="GET", path="/state", headers=None, token=True, host=None):
        h = dict(headers or {})
        if token is True:
            h.setdefault("X-Ultron-Token", self.gw.token)
        elif token:
            h["X-Ultron-Token"] = token
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            c.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
            c.putheader("Host", host or f"127.0.0.1:{self.port}")
            for k, v in h.items():
                c.putheader(k, v)
            c.endheaders()
            r = c.getresponse()
            return r.status, {k.lower(): v for k, v in r.getheaders()}, r.read()
        finally:
            c.close()


@pytest.fixture
def box():
    b = Box()
    try:
        yield b
    finally:
        b.gw.stop()


# --- 1. 09-G0: unauthenticated request rejected by the server -------------------------------------------------------------------
def test_09_g0_state_without_token_is_401_and_empty(box):
    st, _, body = box.req(token=False)
    assert st == 401 and body == b""


def test_09_g0_wrong_token_is_401_and_empty(box):
    st, _, body = box.req(token="x" * 43)
    assert st == 401 and body == b""


def test_token_is_random_per_start_and_long_enough():
    a, b = Box(), Box()
    try:
        assert a.gw.token != b.gw.token and len(a.gw.token) >= 40
    finally:
        a.gw.stop(); b.gw.stop()


def test_valid_token_gets_only_enum_values(box):
    st, _, body = box.req()
    d = json.loads(body)
    assert st == 200 and set(d) == {"state", "kill"} and d["state"] in STATES and d["kill"] in KILLS


# --- 2. DNS rebinding, 3. CSRF/CORS --------------------------------------------------------------------------------------------------
def test_foreign_host_header_refused(box):
    st, _, _ = box.req(host=f"evil.test:{box.port}")
    assert st in (403, 421)


def test_foreign_origin_refused(box):
    st, _, _ = box.req(headers={"Origin": "http://evil.test"})
    assert st == 403


def test_cross_site_fetch_metadata_refused(box):
    st, _, _ = box.req(headers={"Sec-Fetch-Site": "cross-site"})
    assert st == 403


def test_options_is_405_and_no_cors_header_anywhere(box):
    st, h, _ = box.req("OPTIONS")
    assert st == 405 and not any(k.startswith("access-control-") for k in h)
    for p in ("/", "/orb.js", "/orb.css", "/state", "/nope"):
        _, h, _ = box.req(path=p)
        assert not any(k.startswith("access-control-") for k in h)


# --- 4. bind ---------------------------------------------------------------------------------------------------------------------------
def test_bound_to_loopback_only(box):
    assert box.gw.bound_host == "127.0.0.1"
    lan = None
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.connect(("192.0.2.1", 9)); lan = s.getsockname()[0]; s.close()
    except OSError:
        pass
    if lan and not lan.startswith("127."):
        with pytest.raises(OSError):
            socket.create_connection((lan, box.port), timeout=2).close()


# --- 5. route table, methods, no broker access -------------------------------------------------------------------------------------
def test_route_table_equals_allowlist(box):
    assert {(m, p) for m, p in box.gw.routes} == ALLOWED_ROUTES


@pytest.mark.parametrize("method", ["POST", "PUT", "DELETE", "PATCH"])
def test_write_methods_are_405(box, method):
    st, _, _ = box.req(method)
    assert st == 405


def test_gateway_module_does_not_import_broker_modules():
    src = (Path(__file__).resolve().parents[2] / "src" / "ultron" / "gateway.py").read_text(encoding="utf-8")
    bad = {"broker", "broker_pipe", "broker_frames", "broker_service", "broker_tools", "broker_registry", "subprocess", "os.system"}
    seen = set()
    for n in ast.walk(ast.parse(src)):
        if isinstance(n, ast.Import):
            seen |= {a.name.split(".")[-1] for a in n.names} | {a.name for a in n.names}
        elif isinstance(n, ast.ImportFrom):
            seen |= {(n.module or "").split(".")[-1], n.module or ""} | {a.name for a in n.names}
    assert not (bad & seen), bad & seen


# --- 6. traversal ------------------------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("p", ["/..%2f..%2fCLAUDE.md", "/%2e%2e/%2e%2e/CLAUDE.md", "/orb.js/../x", "/orb.js/", "//etc/passwd", "/..\\..\\CLAUDE.md"])
def test_path_traversal_is_404(box, p):
    st, _, body = box.req(path=p)
    assert st == 404 and b"CLAUDE" not in body


# --- 7. fail closed on hostile or unknown state ----------------------------------------------------------------------------------------
@pytest.mark.parametrize("bad", [{"state": "<img src=x onerror=1>", "kill": "clear"}, {"state": "idle", "kill": "maybe"}, {}, None, "idle", {"state": "idle"}])
def test_hostile_or_malformed_state_becomes_unknown_never_clear(bad):
    b = Box(state=bad)
    try:
        st, _, body = b.req()
        d = json.loads(body)
        assert st == 200 and d["state"] in STATES and d["kill"] in KILLS and d["kill"] != "clear"
        assert "<" not in body.decode()
    finally:
        b.gw.stop()


def test_state_source_exception_gives_unknown_and_kill_unknown():
    b = Box()
    b.gw.state_source = lambda: (_ for _ in ()).throw(RuntimeError("engine unreachable"))
    try:
        st, _, body = b.req()
        d = json.loads(body)
        assert st == 200 and d == {"state": "unknown", "kill": "unknown"}
    finally:
        b.gw.stop()


# --- 8. headers identical on every status ---------------------------------------------------------------------------------------------
def test_security_headers_on_200_401_404_405(box):
    seen = []
    for kw in ({}, {"token": False}, {"path": "/nope"}, {"method": "POST"}):
        _, h, _ = box.req(**kw)
        seen.append({k: h.get(k) for k in SECURITY_HEADERS})
    assert all(all(v for v in s.values()) for s in seen), seen
    assert all(s == seen[0] for s in seen), seen
    csp = seen[0]["content-security-policy"]
    for needle in ("default-src 'none'", "script-src 'self'", "style-src 'self'", "frame-ancestors 'none'", "base-uri 'none'", "form-action 'none'", "require-trusted-types-for 'script'"):
        assert needle in csp
    assert "unsafe" not in csp and "http" not in csp and "*" not in csp
    assert seen[0]["x-content-type-options"] == "nosniff" and seen[0]["cache-control"] == "no-store"


# --- 11. audit ------------------------------------------------------------------------------------------------------------------------------
def test_refused_requests_are_audited(box):
    box.req(token=False); box.req(host="evil.test"); box.req("POST")
    kinds = [r.get("decision") for r in box.records]
    assert kinds.count("deny") >= 3 and all(r.get("origin") == "gateway" for r in box.records)
    assert all(box.gw.token not in json.dumps(r) for r in box.records)


def test_audit_failure_makes_the_server_refuse_everything():
    b = Box(audit_fail=True)
    try:
        for kw in ({}, {"token": False}, {"path": "/"}, {"path": "/orb.js"}):
            st, _, body = b.req(**kw)
            assert st in (500, 503) and b"idle" not in body
    finally:
        b.gw.stop()


# --- verifier gaps 2026-12-11: header variants, duplicates, pins, websocket ----------------------------------------------------------
def _raw(box, lines):
    sk = socket.create_connection(("127.0.0.1", box.port), timeout=5)
    try:
        sk.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("ascii"))
        data = b""
        while b"\r\n\r\n" not in data:
            c = sk.recv(4096)
            if not c:
                break
            data += c
        return int(data.split(b" ", 2)[1]) if data else 0
    finally:
        sk.close()


@pytest.mark.parametrize("host", ["LOCALHOST:{p}", "localhost.:{p}", "[::1]:{p}", "127.0.0.1.:{p}", "127.0.0.1", "0.0.0.0:{p}"])
def test_host_variants_refused(box, host):
    st, _, _ = box.req(host=host.format(p=box.port))
    assert st in (403, 421)


@pytest.mark.parametrize("origin", ["null", "http://localhost", "http://127.0.0.1", "https://127.0.0.1:{p}"])
def test_origin_variants_refused(box, origin):
    st, _, _ = box.req(headers={"Origin": origin.format(p=box.port)})
    assert st == 403


def test_same_site_fetch_metadata_refused(box):
    st, _, _ = box.req(headers={"Sec-Fetch-Site": "same-site"})
    assert st == 403


def test_duplicate_host_header_refused(box):
    st = _raw(box, ["GET /state HTTP/1.1", "Host: evil.test", f"Host: 127.0.0.1:{box.port}", f"X-Ultron-Token: {box.gw.token}"])
    assert st in (400, 403, 421)


def test_duplicate_token_header_refused(box):
    st = _raw(box, ["GET /state HTTP/1.1", f"Host: 127.0.0.1:{box.port}", f"X-Ultron-Token: {box.gw.token}", "X-Ultron-Token: wrong"])
    assert st in (400, 401, 403)


def test_all_six_security_headers_on_every_status(box):
    for kw in ({}, {"token": False}, {"path": "/nope"}, {"method": "POST"}):
        _, h, _ = box.req(**kw)
        for k in ("cross-origin-opener-policy", "cross-origin-resource-policy", "x-content-type-options", "referrer-policy", "cache-control", "content-security-policy"):
            assert h.get(k), (kw, k)
        assert h["cross-origin-opener-policy"] == "same-origin" and h["cross-origin-resource-policy"] == "same-origin"


def test_refuses_to_start_on_pin_mismatch(tmp_path, monkeypatch):
    import ultron.gateway as g
    ui = tmp_path / "ui"
    ui.mkdir()
    for n in ("orb.html", "orb.js", "orb.css", "asset-pins.json"):
        (ui / n).write_bytes((g.UI_DIR / n).read_bytes())
    (ui / "orb.js").write_bytes(b"alert(1)")
    monkeypatch.setattr(g, "UI_DIR", ui)
    with pytest.raises(RuntimeError):
        g.Gateway(state_source=lambda: {}, audit=lambda r: None).start()


def test_websocket_upgrade_is_refused(box):
    st = _raw(box, ["GET /state HTTP/1.1", f"Host: 127.0.0.1:{box.port}", "Upgrade: websocket", "Connection: Upgrade", "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==", "Sec-WebSocket-Version: 13", f"X-Ultron-Token: {box.gw.token}"])
    assert st != 101
