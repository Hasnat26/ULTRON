"""M4 P2-lite policy and executors (blueprint 9): app.open, folder.open, system.status, file.search. Standard library only; no process is
started here (broker_launch is the only spawner). The model never supplies a path to an executable or an argument: app.open takes a NAME
that policy/computer.json maps to an absolute .exe; folders and search roots must lie under the policy's allowed roots."""
from __future__ import annotations

import ctypes
import json
import os
import re
import shutil
import time
from ctypes import wintypes as w
from dataclasses import dataclass, field
from pathlib import Path

APP_NAME = re.compile(r"[a-z0-9][a-z0-9_-]{0,31}\Z")
MATCH_MAX, VISIT_MAX, DEPTH_MAX = 50, 20000, 8


@dataclass
class Computer:
    roots: list = field(default_factory=list)
    apps: dict = field(default_factory=dict)
    sites: dict = field(default_factory=dict)   # Stage 1 S5: name -> https URL; the owner's typed name picks one, never a URL


# plain https, lowercase DNS host with a dot (no localhost), path of safe characters only: no userinfo, port, query, fragment or escapes
SITE_URL = re.compile(r"https://(?!\d+(?:\.\d+)*/)[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+/[A-Za-z0-9/_.-]*\Z")


def _abs_drive(p) -> bool:
    return isinstance(p, str) and bool(re.match(r"[A-Za-z]:[\\/]", p)) and "\x00" not in p


def load(path) -> Computer | None:
    """policy/computer.json {"apps": {name: absolute .exe}, "folders": [absolute roots], "sites": {name: https URL} (optional)}. Anything wrong = None (every M4 tool that needs it denies)."""
    try:
        d = json.loads(Path(path).read_text(encoding="utf-8-sig"))   # utf-8-sig: Windows PowerShell 5.1 and Notepad add a BOM
        if not isinstance(d, dict) or set(d) not in ({"apps", "folders"}, {"apps", "folders", "sites"}) or not isinstance(d["apps"], dict) or not isinstance(d["folders"], list):
            return None
        if not all(APP_NAME.match(k) and _abs_drive(v) and v.lower().endswith(".exe") for k, v in d["apps"].items()):
            return None
        if not all(_abs_drive(r) for r in d["folders"]):
            return None
        sites = d.get("sites", {})
        if not isinstance(sites, dict) or not all(APP_NAME.match(k) and k not in d["apps"] and isinstance(v, str) and SITE_URL.match(v) for k, v in sites.items()):
            return None
        return Computer(roots=list(d["folders"]), apps=dict(d["apps"]), sites=dict(sites))
    except Exception:   # noqa: BLE001  unreadable or malformed: fail closed
        return None


class _SYSTEM_POWER(ctypes.Structure):
    _fields_ = [("ac", w.BYTE), ("flag", w.BYTE), ("pct", w.BYTE), ("sv", w.BYTE), ("life", w.DWORD), ("full", w.DWORD)]


class _MEM(ctypes.Structure):
    _fields_ = [("len", w.DWORD), ("load", w.DWORD), ("tot", ctypes.c_uint64), ("avail", ctypes.c_uint64), ("a", ctypes.c_uint64),
                ("b", ctypes.c_uint64), ("c", ctypes.c_uint64), ("d", ctypes.c_uint64), ("e", ctypes.c_uint64)]


def _cpu_times():
    i, k, u = (w.FILETIME(), w.FILETIME(), w.FILETIME())
    ctypes.windll.kernel32.GetSystemTimes(ctypes.byref(i), ctypes.byref(k), ctypes.byref(u))
    f = lambda t: (t.dwHighDateTime << 32) | t.dwLowDateTime   # noqa: E731
    return f(i), f(k) + f(u)   # idle, busy+idle (kernel time includes idle)


def sample(disk_path: str) -> dict:
    """Numbers only. CPU is measured over 0.2 s. Battery is None on a machine without one."""
    m = _MEM()
    m.len = ctypes.sizeof(m)
    ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(m))
    i0, t0 = _cpu_times()
    time.sleep(0.2)
    i1, t1 = _cpu_times()
    cpu = 0 if t1 == t0 else round(100 * (1 - (i1 - i0) / (t1 - t0)))
    sp = _SYSTEM_POWER()
    ctypes.windll.kernel32.GetSystemPowerStatus(ctypes.byref(sp))
    d = shutil.disk_usage(disk_path)
    return {"ram_total_mb": m.tot // 2**20, "ram_used_pct": int(m.load), "cpu_pct": max(0, min(100, cpu)),
            "battery_pct": int(sp.pct) if sp.pct <= 100 and not sp.flag & 128 else None,
            "disk_total_gb": d.total // 2**30, "disk_free_gb": d.free // 2**30}


def search(root: str, query: str, secret_is) -> dict:
    """Case-insensitive name substring under root. Does not follow links or junctions, skips secret folders, bounded in depth, visits and matches."""
    q, out, visited, trunc = query.lower(), [], 0, False
    stack = [(root, 0)]
    while stack and not trunc:
        cur, depth = stack.pop()
        try:
            with os.scandir(cur) as it:
                entries = sorted(it, key=lambda e: e.name)
        except OSError:
            continue
        for e in entries:
            visited += 1
            if visited > VISIT_MAX:
                trunc = True
                break
            try:
                if e.is_symlink() or (getattr(e.stat(follow_symlinks=False), "st_file_attributes", 0) & 0x400):   # symlink or junction/reparse point
                    continue
                is_dir = e.is_dir(follow_symlinks=False)
            except OSError:
                continue
            if secret_is(e.path):
                continue
            if q in e.name.lower():
                if len(out) >= MATCH_MAX:
                    trunc = True
                    break
                out.append(os.path.relpath(e.path, root))
            if is_dir and depth < DEPTH_MAX:
                stack.append((e.path, depth + 1))
    return {"ok": True, "matches": sorted(out), "truncated": trunc}
