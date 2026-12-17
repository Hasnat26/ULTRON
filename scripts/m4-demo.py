"""M4 demo client (called by scripts\\m4-demo.ps1). Every call goes through ultron.broker_client.BrokerClient, the same class the engine uses.
usage: m4-demo.py <pipe> <workspace> <policy\\computer.json> <skip-gui 0|1>   Exit code 0 only if nothing failed."""
from __future__ import annotations

import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
from ultron.broker_client import BrokerClient, BrokerUnavailable  # noqa: E402

pipe, ws, skip_gui = sys.argv[1], sys.argv[2], sys.argv[4] == "1"
with open(sys.argv[3], encoding="utf-8-sig") as f:   # the demo's scratch policy\computer.json: only its app NAMES are used here
    apps = json.load(f)["apps"]
client = BrokerClient(pipe, open_wait=5.0)
passed = failed = 0


def call(tool, args, origin="user"):
    try:
        return client.call(tool, args, origin, "m4-demo")
    except BrokerUnavailable as e:
        return {"decision": "unavailable", "reason_code": str(e), "result": None}


def report(ok, word, tool, detail):
    global passed, failed
    passed, failed = passed + ok, failed + (not ok)
    print(f"{word if ok else 'FAIL':<7} {tool:<14} {detail}")


def expect_allow(tool, args, check, detail_of):
    d = call(tool, args)
    r = d.get("result") or {}
    ok = d.get("decision") == "allow" and r.get("ok") is True and check(r)
    report(ok, "PASS", tool, detail_of(r) if ok else f"decision={d.get('decision')} reason={d.get('reason_code')} result={r}")


def expect_deny(tool, args, code, origin="user"):
    d = call(tool, args, origin)
    ok = d.get("decision") == "deny" and d.get("reason_code") == code
    report(ok, "DENIED", tool, f"{json.dumps(args)} origin={origin} -> {d.get('reason_code')}" + ("" if ok else f" (expected {code}, decision={d.get('decision')})"))


expect_allow("system.status", {}, lambda r: isinstance(r.get("ram_total_mb"), int) and 0 <= r.get("cpu_pct", -1) <= 100,
             lambda r: f"cpu={r['cpu_pct']}% ram_used={r['ram_used_pct']}% of {r['ram_total_mb']} MB, disk_free={r['disk_free_gb']} GB, battery={r['battery_pct']}")
expect_allow("file.search", {"root": ws, "query": "m4-demo"}, lambda r: r.get("matches") == ["m4-demo-note.txt"],
             lambda r: f"matches={r['matches']} truncated={r['truncated']}")
if skip_gui:
    print("SKIP    folder.open    -SkipGui: no window is opened")
else:
    expect_allow("folder.open", {"path": ws}, lambda r: True, lambda r: f"Explorer window for {ws}")
if skip_gui:
    print("SKIP    app.open       -SkipGui: no app is started")
elif not apps:
    print("SKIP    app.open       policy\\computer.json has no apps (the owner has not added any)")
else:
    for name in sorted(apps):
        expect_allow("app.open", {"app": name}, lambda r: True, lambda r, n=name: f"started {n} in the broker's job object")
expect_deny("app.open", {"app": "nosuchapp"}, "E_APP_NOT_ALLOWED")
expect_deny("app.open", {"app": next(iter(apps), "notepad")}, "E_LEVEL_REQUIRES_APPROVAL", origin="model")
expect_deny("folder.open", {"path": ws}, "E_LEVEL_REQUIRES_APPROVAL", origin="model")
expect_deny("folder.open", {"path": r"C:\Windows"}, "E_PATH_OUTSIDE_WORKSPACE")
expect_deny("file.search", {"root": ws, "query": "..\\x"}, "E_SCHEMA_INVALID")
print(f"SUMMARY: {passed} passed, {failed} failed")
sys.exit(0 if failed == 0 else 1)
