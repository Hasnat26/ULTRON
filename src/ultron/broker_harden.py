"""Broker self-protection (slice S5.3, DL-051; order: threads, token default DACL, token object, process; standard library only: ctypes).

At startup, BEFORE the pipe exists, the broker replaces the DACL of its own threads, token object, token default DACL and
process, then reads the process DACL back and compares it (parsed ACE set, not the raw string). Any failure raises
HardenError and the caller exits. Ported from the S5.0b spike (scripts\\s5-harden-spike.ps1), which passed on the real
accounts (`on` run 24 passed, 0 failed; transcript s5b-spike-20261211-062735-on). The production code gets the same proof in S5.5.

Process DACL: broker GA, SYSTEM GA, owner (hasna: kill switch) TERMINATE|QUERY_LIMITED|SYNCHRONIZE (0x101001), agent
QUERY_LIMITED|SYNCHRONIZE (0x101000, keeps the engine's server-process check working), OWNER RIGHTS READ_CONTROL only (removes the
implicit owner WRITE_DAC). Residual (FACT, accepted for G0): a handle the agent opened before hardening keeps its rights.
"""
from __future__ import annotations

import ctypes
import os
import re
from dataclasses import dataclass
from typing import Optional

HANDLE = ctypes.c_void_p
_BAD = ctypes.c_void_p(-1).value
_SID = re.compile(r"S-1-5-21-\d+-\d+-\d+-\d+\Z")
_ACE = re.compile(r"\(([^;()]*);([^;()]*);([^;()]*);([^;()]*);([^;()]*);([^;()]*)\)")
_OWNER_RIGHTS = "(A;;0x00020000;;;OW)"

_k = ctypes.WinDLL("kernel32", use_last_error=True)
_a = ctypes.WinDLL("advapi32", use_last_error=True)


class HardenError(Exception):
    pass


class _THREADENTRY32(ctypes.Structure):
    _fields_ = [("dwSize", ctypes.c_uint32), ("cntUsage", ctypes.c_uint32), ("th32ThreadID", ctypes.c_uint32),
                ("th32OwnerProcessID", ctypes.c_uint32), ("tpBasePri", ctypes.c_int32), ("tpDeltaPri", ctypes.c_int32),
                ("dwFlags", ctypes.c_uint32)]


def _proto(fn, argtypes, restype):
    fn.argtypes = argtypes
    fn.restype = restype


_proto(_a.ConvertStringSecurityDescriptorToSecurityDescriptorW,
       [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p], ctypes.c_int)
_proto(_a.GetSecurityDescriptorDacl, [ctypes.c_void_p, ctypes.POINTER(ctypes.c_int), ctypes.POINTER(ctypes.c_void_p),
                                      ctypes.POINTER(ctypes.c_int)], ctypes.c_int)
_proto(_a.SetSecurityInfo, [HANDLE, ctypes.c_int, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p],
       ctypes.c_uint32)
_proto(_a.GetSecurityInfo, [HANDLE, ctypes.c_int, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
                            ctypes.POINTER(ctypes.c_void_p)], ctypes.c_uint32)
_proto(_a.ConvertSecurityDescriptorToStringSecurityDescriptorW,
       [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.POINTER(ctypes.c_wchar_p), ctypes.c_void_p], ctypes.c_int)
_proto(_a.SetTokenInformation, [HANDLE, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32], ctypes.c_int)
_proto(_a.OpenProcessToken, [HANDLE, ctypes.c_uint32, ctypes.POINTER(HANDLE)], ctypes.c_int)
_proto(_a.GetTokenInformation, [HANDLE, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32)], ctypes.c_int)
_proto(_a.ConvertSidToStringSidW, [ctypes.c_void_p, ctypes.POINTER(ctypes.c_wchar_p)], ctypes.c_int)
_proto(_k.OpenThread, [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32], HANDLE)
_proto(_k.CreateToolhelp32Snapshot, [ctypes.c_uint32, ctypes.c_uint32], HANDLE)
_proto(_k.Thread32First, [HANDLE, ctypes.POINTER(_THREADENTRY32)], ctypes.c_int)
_proto(_k.Thread32Next, [HANDLE, ctypes.POINTER(_THREADENTRY32)], ctypes.c_int)
_proto(_k.GetCurrentProcess, [], HANDLE)
_proto(_k.CloseHandle, [HANDLE], ctypes.c_int)
_proto(_k.LocalFree, [ctypes.c_void_p], ctypes.c_void_p)


def _err(what: str, code: Optional[int] = None) -> OSError:
    return OSError(0, what, None, ctypes.get_last_error() if code is None else code)


def valid_sid(sid: object) -> bool:
    return isinstance(sid, str) and _SID.match(sid) is not None


def own_sid() -> str:
    """TokenUser of this process."""
    tok = HANDLE()
    if not _a.OpenProcessToken(_k.GetCurrentProcess(), 0x0008, ctypes.byref(tok)):
        raise _err("OpenProcessToken")
    try:
        n = ctypes.c_uint32(0)
        _a.GetTokenInformation(tok, 1, None, 0, ctypes.byref(n))
        buf = ctypes.create_string_buffer(max(n.value, 1))
        if not n.value or not _a.GetTokenInformation(tok, 1, buf, n.value, ctypes.byref(n)):
            raise _err("GetTokenInformation")
        s = ctypes.c_wchar_p()
        if not _a.ConvertSidToStringSidW(ctypes.c_void_p.from_buffer(buf).value, ctypes.byref(s)):
            raise _err("ConvertSidToStringSidW")
        try:
            return s.value or ""
        finally:
            _k.LocalFree(ctypes.cast(s, ctypes.c_void_p))
    finally:
        _k.CloseHandle(tok)


def thread_ids(pid: int) -> list[int]:
    snap = _k.CreateToolhelp32Snapshot(4, 0)   # TH32CS_SNAPTHREAD
    if snap is None or snap == _BAD:
        raise _err("CreateToolhelp32Snapshot")
    out: list[int] = []
    try:
        te = _THREADENTRY32()
        te.dwSize = ctypes.sizeof(_THREADENTRY32)
        ok = _k.Thread32First(snap, ctypes.byref(te))
        while ok:
            if te.th32OwnerProcessID == pid:
                out.append(te.th32ThreadID)
            ok = _k.Thread32Next(snap, ctypes.byref(te))
    finally:
        _k.CloseHandle(snap)
    return out


def _dacl_of(sddl: str):
    psd = ctypes.c_void_p()
    if not _a.ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, ctypes.byref(psd), None):
        raise _err("ConvertStringSecurityDescriptorToSecurityDescriptorW")
    present, dflt, dacl = ctypes.c_int(0), ctypes.c_int(0), ctypes.c_void_p()
    if not _a.GetSecurityDescriptorDacl(psd, ctypes.byref(present), ctypes.byref(dacl), ctypes.byref(dflt)) or not present.value:
        _k.LocalFree(psd)
        raise _err("GetSecurityDescriptorDacl")
    return psd, dacl


def _set_dacl(handle, sddl: str, what: str) -> None:
    psd, dacl = _dacl_of(sddl)
    try:
        rc = _a.SetSecurityInfo(handle, 6, 0x4 | 0x80000000, None, None, dacl, None)   # SE_KERNEL_OBJECT; DACL + PROTECTED
        if rc != 0:
            raise _err("SetSecurityInfo " + what, rc)
    finally:
        _k.LocalFree(psd)


def read_dacl(handle) -> str:
    psd = ctypes.c_void_p()
    rc = _a.GetSecurityInfo(handle, 6, 0x4, None, None, None, None, ctypes.byref(psd))
    if rc != 0:
        raise _err("GetSecurityInfo", rc)
    try:
        s = ctypes.c_wchar_p()
        if not _a.ConvertSecurityDescriptorToStringSecurityDescriptorW(psd, 1, 0x4, ctypes.byref(s), None):
            raise _err("ConvertSecurityDescriptorToStringSecurityDescriptorW")
        try:
            return s.value or ""
        finally:
            _k.LocalFree(ctypes.cast(s, ctypes.c_void_p))
    finally:
        _k.LocalFree(psd)


def _own_dacl(broker_sid: str) -> str:
    return f"D:P(A;;GA;;;{broker_sid})(A;;GA;;;SY){_OWNER_RIGHTS}"


def _harden_threads(broker_sid: str) -> int:
    n = 0
    for tid in thread_ids(os.getpid()):
        th = _k.OpenThread(0x00040000 | 0x00020000, False, tid)   # WRITE_DAC | READ_CONTROL
        if not th:
            raise _err("OpenThread")
        try:
            _set_dacl(th, _own_dacl(broker_sid), "thread")
            n += 1
        finally:
            _k.CloseHandle(th)
    if n < 1:
        raise OSError(0, "no thread hardened", None, 0)
    return n


def _open_own_token(mask: int):
    tok = HANDLE()
    if not _a.OpenProcessToken(_k.GetCurrentProcess(), mask, ctypes.byref(tok)):
        raise _err("OpenProcessToken")
    return tok


def _harden_token_object(broker_sid: str, agent_sid: str) -> None:
    tok = _open_own_token(0x00020000 | 0x00040000)   # READ_CONTROL | WRITE_DAC
    try:   # TOKEN_QUERY only for the agent
        _set_dacl(tok, f"D:P(A;;GA;;;{broker_sid})(A;;GA;;;SY)(A;;0x0008;;;{agent_sid}){_OWNER_RIGHTS}", "token")
    finally:
        _k.CloseHandle(tok)


def _harden_token_default(broker_sid: str) -> None:
    tok = _open_own_token(0x0080)   # TOKEN_ADJUST_DEFAULT
    try:
        psd, dacl = _dacl_of(_own_dacl(broker_sid))
        try:
            ptr = ctypes.c_void_p(dacl.value)
            if not _a.SetTokenInformation(tok, 6, ctypes.byref(ptr), ctypes.sizeof(ptr)):   # TokenDefaultDacl
                raise _err("SetTokenInformation")
        finally:
            _k.LocalFree(psd)
    finally:
        _k.CloseHandle(tok)


def _harden_process(broker_sid: str, owner_sid: str, agent_sid: str) -> None:
    sddl = (f"D:P(A;;GA;;;{broker_sid})(A;;GA;;;SY)(A;;0x00101001;;;{owner_sid})(A;;0x00101000;;;{agent_sid}){_OWNER_RIGHTS}")
    _set_dacl(_k.GetCurrentProcess(), sddl, "process")


# -- read-back ------------------------------------------------------------------------------------------------------------

_FULL = {"GA", "0x1fffff", "0x10000000", "0x001fffff"}
_RC = {"RC", "0x20000", "0x00020000"}


def readback_ok(sddl: str, broker_sid: str, owner_sid: str, agent_sid: str) -> bool:
    """Exactly five allow ACEs: broker full, SYSTEM full, owner 0x101001, agent 0x101000, OWNER RIGHTS read-control; protected."""
    if not isinstance(sddl, str) or not sddl.startswith("D:P") or not sddl.startswith("D:P(") :
        return False
    aces = _ACE.findall(sddl)
    if len(aces) != 5 or sddl.count("(") != 5:
        return False
    got: dict[str, str] = {}
    for typ, flags, rights, _o, _oo, sid in aces:
        if typ != "A" or flags or sid in got:
            return False
        got[sid] = rights.lower() if rights.lower().startswith("0x") else rights
    def num(r: str) -> Optional[int]:
        try:
            return int(r, 16) if r.lower().startswith("0x") else None
        except ValueError:
            return None
    want = {broker_sid: "full", "SY": "full", owner_sid: 0x101001, agent_sid: 0x101000, "OW": "rc"}
    if set(got) != set(want):
        return False
    for sid, w in want.items():
        r = got[sid]
        if w == "full":
            ok = r in _FULL or r.upper() == "GA" or num(r) == 0x1fffff
        elif w == "rc":
            ok = r.upper() == "RC" or num(r) == 0x20000
        else:
            ok = num(r) == w
        if not ok:
            return False
    return True


@dataclass(frozen=True)
class HardenResult:
    threads: int
    process_dacl: str


def harden(broker_sid: str, owner_sid: str, agent_sid: str) -> HardenResult:
    """Order: threads, token default DACL, token object, process; then read back. Raises ValueError for bad SIDs,
    HardenError for any failure (the caller must exit before creating the pipe)."""
    sids = (broker_sid, owner_sid, agent_sid)
    if not all(valid_sid(s) for s in sids) or len(set(sids)) != 3:
        raise ValueError("harden needs three distinct local account SIDs")
    stage = "start"
    try:
        stage = "threads"
        n = _harden_threads(broker_sid)
        stage = "token_default"   # before the token object: afterwards this process can no longer open its own token
        _harden_token_default(broker_sid)
        stage = "token_object"
        _harden_token_object(broker_sid, agent_sid)
        stage = "process"
        _harden_process(broker_sid, owner_sid, agent_sid)
        stage = "readback"
        back = read_dacl(_k.GetCurrentProcess())
    except Exception as exc:
        raise HardenError(f"{stage}: {type(exc).__name__} winerror={getattr(exc, 'winerror', None)}") from None
    if not readback_ok(back, broker_sid, owner_sid, agent_sid):
        raise HardenError("process DACL read-back does not match")
    return HardenResult(n, back)
