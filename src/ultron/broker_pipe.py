"""Named-pipe transport for the broker (slice S5.2, standard library only: ctypes).

Design: docs/architecture/broker-s5-design-v1.md v1.2 section 2, DL-049 (pipe, caller SID), architect decision 2026-12-11.
Proven on the real accounts in the S5.0 spike (synchronous mode): DACL D:P(A;;0x00100083;;;client)(A;;GA;;;server)(A;;GA;;;SY),
FILE_FLAG_FIRST_PIPE_INSTANCE, one instance, PIPE_REJECT_REMOTE_CLIENTS, identification-level caller SID. Overlapped mode and the
close linger are NOT yet proven on the real accounts (UNVERIFIED until S5.5). Hardening of the broker process is S5.3 (DL-051).

PipeServer owns ONE pipe handle for its whole life (closing the last instance would free the name for a squatter); a connection
is Connect -> serve one request -> DisconnectNamedPipe. PipeTransport matches the broker_frames transport interface and raises
broker_frames.CallerUnknown from its first read_exact when the caller SID is not the expected one (the body is then never read).
Deadlines: one monotonic deadline per read_exact/write_all call. Overlapped I/O: after CancelIoEx the result is always awaited
(GetOverlappedResult wait=TRUE) before the buffer or OVERLAPPED goes away.
"""
from __future__ import annotations

import ctypes
import os
import re
import threading
import time
from typing import Optional

from ultron import broker_frames as bf
from ultron import broker_harden as bh

PRODUCTION_PIPE_NAME = r"\\.\pipe\ultron-broker"
_TEST_NAME = re.compile(r"\\\\\.\\pipe\\ultron-test-[0-9a-f]{16}\Z")
_SID = re.compile(r"S-1-5-21-\d+-\d+-\d+-\d+\Z")
CLIENT_RIGHTS = 0x00100083        # FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE
PIPE_BUFFER = 65536
ACCEPT_SLICE_MS = 500
LINGER_SECONDS = 1.0

_ERROR_IO_PENDING = 997
_ERROR_PIPE_CONNECTED = 535
_ERROR_NO_DATA = 232
_WAIT_OBJECT_0 = 0
_WAIT_TIMEOUT = 258

HANDLE = ctypes.c_void_p
_BAD = ctypes.c_void_p(-1).value
_k = ctypes.WinDLL("kernel32", use_last_error=True)
_a = ctypes.WinDLL("advapi32", use_last_error=True)


class _SECURITY_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("nLength", ctypes.c_uint32), ("lpSecurityDescriptor", ctypes.c_void_p), ("bInheritHandle", ctypes.c_int)]


class _OVERLAPPED(ctypes.Structure):
    _fields_ = [("Internal", ctypes.c_size_t), ("InternalHigh", ctypes.c_size_t), ("Offset", ctypes.c_uint32),
                ("OffsetHigh", ctypes.c_uint32), ("hEvent", ctypes.c_void_p)]


def _proto(fn, argtypes, restype):
    fn.argtypes = argtypes
    fn.restype = restype


_proto(_a.ConvertStringSecurityDescriptorToSecurityDescriptorW,
       [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p], ctypes.c_int)
_proto(_k.CreateNamedPipeW, [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint32,
                             ctypes.c_uint32, ctypes.c_uint32, ctypes.POINTER(_SECURITY_ATTRIBUTES)], HANDLE)
_proto(_k.ConnectNamedPipe, [HANDLE, ctypes.POINTER(_OVERLAPPED)], ctypes.c_int)
_proto(_k.DisconnectNamedPipe, [HANDLE], ctypes.c_int)
_proto(_k.ReadFile, [HANDLE, ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32), ctypes.POINTER(_OVERLAPPED)], ctypes.c_int)
_proto(_k.WriteFile, [HANDLE, ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32), ctypes.POINTER(_OVERLAPPED)], ctypes.c_int)
_proto(_k.GetOverlappedResult, [HANDLE, ctypes.POINTER(_OVERLAPPED), ctypes.POINTER(ctypes.c_uint32), ctypes.c_int], ctypes.c_int)
_proto(_k.CancelIoEx, [HANDLE, ctypes.POINTER(_OVERLAPPED)], ctypes.c_int)
_proto(_k.CreateEventW, [ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_wchar_p], HANDLE)
_proto(_k.ResetEvent, [HANDLE], ctypes.c_int)
_proto(_k.WaitForSingleObject, [HANDLE, ctypes.c_uint32], ctypes.c_uint32)
_proto(_k.CloseHandle, [HANDLE], ctypes.c_int)
_proto(_k.LocalFree, [ctypes.c_void_p], ctypes.c_void_p)
_proto(_k.GetCurrentThread, [], HANDLE)
_proto(_k.GetCurrentProcess, [], HANDLE)
_proto(_a.ImpersonateNamedPipeClient, [HANDLE], ctypes.c_int)
_proto(_a.RevertToSelf, [], ctypes.c_int)
_proto(_a.OpenThreadToken, [HANDLE, ctypes.c_uint32, ctypes.c_int, ctypes.POINTER(HANDLE)], ctypes.c_int)
_proto(_a.OpenProcessToken, [HANDLE, ctypes.c_uint32, ctypes.POINTER(HANDLE)], ctypes.c_int)
_proto(_a.GetTokenInformation, [HANDLE, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32)], ctypes.c_int)
_proto(_a.ConvertSidToStringSidW, [ctypes.c_void_p, ctypes.POINTER(ctypes.c_wchar_p)], ctypes.c_int)


_proto(_a.GetSecurityInfo, [HANDLE, ctypes.c_int, ctypes.c_uint32, ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p, ctypes.c_void_p,
                            ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)], ctypes.c_uint32)


def _pipe_owner_sid(handle) -> str:   # injectable in tests
    owner, psd = ctypes.c_void_p(), ctypes.c_void_p()
    rc = _a.GetSecurityInfo(handle, 6, 0x1, ctypes.byref(owner), None, None, None, ctypes.byref(psd))   # OWNER_SECURITY_INFORMATION
    if rc != 0:
        raise _err("GetSecurityInfo owner", rc)
    try:
        s = ctypes.c_wchar_p()
        if not _a.ConvertSidToStringSidW(owner, ctypes.byref(s)):
            raise _err("ConvertSidToStringSidW")
        try:
            return s.value or ""
        finally:
            _k.LocalFree(ctypes.cast(s, ctypes.c_void_p))
    finally:
        _k.LocalFree(psd)


def _pipe_dacl_sddl(handle) -> str:   # injectable in tests
    return bh.read_dacl(handle)


_FULL = {"GA", "FA", "0x1f01ff", "0x1fffff", "0x10000000"}
_ACE = re.compile(r"\(([^;()]*);([^;()]*);([^;()]*);([^;()]*);([^;()]*);([^;()]*)\)")


def _dacl_matches(sddl: str, client_sid: str, server_sid: str) -> bool:
    """Protected DACL with exactly: client 0x100083, server full, SYSTEM full (rights spelled however Windows prints them)."""
    if not sddl.startswith("D:P("):
        return False
    aces = _ACE.findall(sddl)
    if len(aces) != 3 and not (client_sid == server_sid and len(aces) == 3):
        return False
    seen = []
    for typ, flags, rights, _o, _oo, sid in aces:
        if typ != "A" or flags:
            return False
        seen.append((rights.lower(), sid))
    full = {r.lower() for r in _FULL}
    has_client = any(r == "0x100083" and sid == client_sid for r, sid in seen)
    has_server = any(r in full and sid == server_sid for r, sid in seen)
    has_system = any(r in full and sid == "SY" for r, sid in seen)
    return has_client and has_server and has_system and len(seen) == 3


def _verify_pipe_security(handle, client_sid: str, server_sid: str) -> None:
    """Item c (design v1.2): the owner of the created pipe must be the server SID and the DACL must read back as built.
    UNVERIFIED until S5.5: the pipe owner may be BUILTIN\\Administrators (default owner of a token) instead of ultron-broker;
    then startup fails closed and the owner must be set explicitly (fix then, not now)."""
    if _pipe_owner_sid(handle) != server_sid:
        raise OSError(0, "pipe owner is not the server SID", None, 0)
    if not _dacl_matches(_pipe_dacl_sddl(handle), client_sid, server_sid):
        raise OSError(0, "pipe DACL read-back does not match", None, 0)


def _exit(code: int) -> None:   # injectable in tests
    os._exit(code)


_WAIT_FAILED = 0xFFFFFFFF


def _wait_event(event, ms: int) -> int:   # injectable in tests
    return _k.WaitForSingleObject(event, ms)


def _overlapped_ok(handle, ov) -> bool:   # injectable in tests: result of a completed overlapped operation
    n = ctypes.c_uint32(0)
    return bool(_k.GetOverlappedResult(handle, ctypes.byref(ov), ctypes.byref(n), False))


def _err(what: str, code: Optional[int] = None) -> OSError:
    return OSError(0, what, None, ctypes.get_last_error() if code is None else code)


# -- pure guards ----------------------------------------------------------------------------------------------------------

def valid_pipe_name(name: str) -> bool:
    return isinstance(name, str) and (name == PRODUCTION_PIPE_NAME or _TEST_NAME.match(name) is not None)


def build_sddl(client_sid: str, server_sid: str) -> str:
    for sid in (client_sid, server_sid):
        if not isinstance(sid, str) or not _SID.match(sid):
            raise ValueError("not a local account SID")
    return f"D:P(A;;0x{CLIENT_RIGHTS:08x};;;{client_sid})(A;;GA;;;{server_sid})(A;;GA;;;SY)"


# -- tokens and SIDs ------------------------------------------------------------------------------------------------------

def _token_sid(token) -> str:
    n = ctypes.c_uint32(0)
    _a.GetTokenInformation(token, 1, None, 0, ctypes.byref(n))   # TokenUser: size query
    if n.value == 0:
        raise _err("GetTokenInformation size")
    buf = ctypes.create_string_buffer(n.value)
    if not _a.GetTokenInformation(token, 1, buf, n.value, ctypes.byref(n)):
        raise _err("GetTokenInformation TokenUser")
    psid = ctypes.c_void_p.from_buffer(buf).value
    s = ctypes.c_wchar_p()
    if not _a.ConvertSidToStringSidW(psid, ctypes.byref(s)):
        raise _err("ConvertSidToStringSidW")
    try:
        return s.value or ""
    finally:
        _k.LocalFree(ctypes.cast(s, ctypes.c_void_p))


def current_user_sid() -> str:
    """TokenUser of this process (also the S5.3 identity check: the broker must run as ultron-broker)."""
    tok = HANDLE()
    if not _a.OpenProcessToken(_k.GetCurrentProcess(), 0x0008, ctypes.byref(tok)):
        raise _err("OpenProcessToken")
    try:
        return _token_sid(tok)
    finally:
        _k.CloseHandle(tok)


def _revert_to_self() -> bool:   # injectable in tests
    return bool(_a.RevertToSelf())


def _impersonate_and_read_sid(handle) -> str:
    """ImpersonateNamedPipeClient -> OpenThreadToken(TOKEN_QUERY, as self) -> TokenUser -> RevertToSelf. Needs data already read.
    If RevertToSelf fails the process exits (never keep running with a client's token)."""
    if not _a.ImpersonateNamedPipeClient(handle):
        raise _err("ImpersonateNamedPipeClient")
    try:
        tok = HANDLE()
        if not _a.OpenThreadToken(_k.GetCurrentThread(), 0x0008, True, ctypes.byref(tok)):
            raise _err("OpenThreadToken")
        try:
            return _token_sid(tok)
        finally:
            _k.CloseHandle(tok)
    finally:
        if not _revert_to_self():
            _exit(3)


# -- overlapped I/O -------------------------------------------------------------------------------------------------------

_OK, _TIMEOUT, _CLOSED = "ok", "timeout", "closed"


def _io(handle, event, write: bool, address: int, size: int, deadline: float) -> tuple[str, int]:
    """One overlapped ReadFile/WriteFile with a deadline. Returns (status, bytes transferred)."""
    ov = _OVERLAPPED()
    ov.hEvent = event
    _k.ResetEvent(event)
    n = ctypes.c_uint32(0)
    fn = _k.WriteFile if write else _k.ReadFile
    if not fn(handle, address, size, ctypes.byref(n), ctypes.byref(ov)):
        e = ctypes.get_last_error()
        if e != _ERROR_IO_PENDING:
            return _CLOSED, 0
        ms = max(0, int((deadline - time.monotonic()) * 1000))
        w = _wait_event(event, ms)
        if w != _WAIT_OBJECT_0:
            _k.CancelIoEx(handle, ctypes.byref(ov))
            _k.GetOverlappedResult(handle, ctypes.byref(ov), ctypes.byref(n), True)   # always await before freeing
            if w == _WAIT_FAILED:   # the event itself is broken: the cancel above may not have been awaited; fail closed
                _exit(4)
                raise OSError(0, "WaitForSingleObject failed", None, 0)
            return _TIMEOUT, n.value
        if not _k.GetOverlappedResult(handle, ctypes.byref(ov), ctypes.byref(n), False):
            return _CLOSED, n.value
    return _OK, n.value


class PipeTransport:
    """One connection. Matches the broker_frames transport interface."""

    def __init__(self, server: "PipeServer") -> None:
        self._s = server
        self._checked = False
        self._wrote = False
        self._closed = False

    def read_exact(self, n: int, timeout: float) -> bytes:
        deadline = time.monotonic() + timeout
        buf = ctypes.create_string_buffer(max(n, 1))
        base = ctypes.addressof(buf)
        got = 0
        while got < n:
            status, k = _io(self._s._h, self._s._event, False, base + got, n - got, deadline)
            got += k
            if status == _TIMEOUT:
                raise bf.TransportTimeout(got)
            if status == _CLOSED or (status == _OK and k == 0):
                raise bf.TransportClosed(got)
        if not self._checked:
            try:
                sid = _impersonate_and_read_sid(self._s._h)
            except Exception:
                raise bf.CallerUnknown() from None
            if sid != self._s._expected:
                raise bf.CallerUnknown()
            self._checked = True
        return buf.raw[:n]

    def write_all(self, data: bytes, timeout: float) -> None:
        if not self._checked:
            raise bf.TransportClosed(0)
        deadline = time.monotonic() + timeout
        buf = ctypes.create_string_buffer(bytes(data), max(len(data), 1))
        base = ctypes.addressof(buf)
        done = 0
        while done < len(data):
            status, k = _io(self._s._h, self._s._event, True, base + done, len(data) - done, deadline)
            done += k
            self._wrote = self._wrote or k > 0
            if status == _TIMEOUT:
                raise bf.TransportTimeout(done)
            if status == _CLOSED or (status == _OK and k == 0):
                raise bf.TransportClosed(done)

    def close(self) -> None:
        """Linger so the client can read what was written (DisconnectNamedPipe discards unread data), then disconnect.
        The handle itself stays open for the server's life."""
        if self._closed:
            return
        self._closed = True
        try:
            if self._wrote:   # nothing to protect when nothing was written (refused or failed connection)
                one = ctypes.create_string_buffer(1)
                _io(self._s._h, self._s._event, False, ctypes.addressof(one), 1, time.monotonic() + LINGER_SECONDS)
        finally:
            _k.DisconnectNamedPipe(self._s._h)
            self._s._release()


class PipeServer:
    """One pipe instance for the server's life. accept() -> PipeTransport, or None after stop()."""

    def __init__(self, name: str, client_sid: str, server_sid: str, expected_caller_sid: str) -> None:
        if not valid_pipe_name(name):
            raise ValueError("pipe name not allowed")
        if not isinstance(expected_caller_sid, str) or not expected_caller_sid:
            raise ValueError("expected caller SID missing")
        sddl = build_sddl(client_sid, server_sid)
        self._name, self._expected = name, expected_caller_sid
        self._stop = threading.Event()
        self._h = None
        self._event = None
        self.handle_closes = 0
        self._live = 0
        self._lock = threading.Lock()
        psd = ctypes.c_void_p()
        if not _a.ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, ctypes.byref(psd), None):
            raise _err("ConvertStringSecurityDescriptorToSecurityDescriptorW")
        try:
            sa = _SECURITY_ATTRIBUTES(ctypes.sizeof(_SECURITY_ATTRIBUTES), psd, 0)
            # PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED; byte mode, wait, REJECT_REMOTE_CLIENTS; 1 instance
            h = _k.CreateNamedPipeW(name, 0x3 | 0x00080000 | 0x40000000, 0x8, 1, PIPE_BUFFER, PIPE_BUFFER, 0, ctypes.byref(sa))
        finally:
            _k.LocalFree(psd)
        if h is None or h == _BAD:
            raise _err("CreateNamedPipeW")
        try:
            _verify_pipe_security(h, client_sid, server_sid)
        except BaseException:
            _k.CloseHandle(h)
            raise
        self._h = h
        ev = _k.CreateEventW(None, True, False, None)
        if not ev:
            code = ctypes.get_last_error()
            _k.CloseHandle(h)
            self._h = None
            raise _err("CreateEventW", code)
        self._event = ev

    def stop(self) -> None:
        self._stop.set()

    def _release(self) -> None:
        with self._lock:
            self._live -= 1

    def accept(self) -> Optional[PipeTransport]:
        """A transport counts as live until its close(); close() of the server refuses while one is live."""
        with self._lock:
            self._live += 1
        try:
            t = self._accept()
        except BaseException:
            self._release()
            raise
        if t is None:
            self._release()
        return t

    def _accept(self) -> Optional[PipeTransport]:
        while True:
            if self._stop.is_set() or self._h is None:
                return None
            ov = _OVERLAPPED()
            ov.hEvent = self._event
            _k.ResetEvent(self._event)
            if _k.ConnectNamedPipe(self._h, ctypes.byref(ov)):
                return PipeTransport(self)
            e = ctypes.get_last_error()
            if e == _ERROR_PIPE_CONNECTED:
                return PipeTransport(self)
            if e == _ERROR_NO_DATA:
                _k.DisconnectNamedPipe(self._h)
                continue
            if e != _ERROR_IO_PENDING:
                raise _err("ConnectNamedPipe", e)
            while True:
                w = _wait_event(self._event, ACCEPT_SLICE_MS)
                if w == _WAIT_OBJECT_0:
                    if _overlapped_ok(self._h, ov):
                        return PipeTransport(self)
                    raise _err("ConnectNamedPipe result")
                if w == _WAIT_FAILED:
                    _k.CancelIoEx(self._h, ctypes.byref(ov))
                    _k.GetOverlappedResult(self._h, ctypes.byref(ov), ctypes.byref(ctypes.c_uint32(0)), True)
                    _exit(4)
                    raise OSError(0, "WaitForSingleObject failed", None, 0)
                if self._stop.is_set():
                    _k.CancelIoEx(self._h, ctypes.byref(ov))
                    _k.GetOverlappedResult(self._h, ctypes.byref(ov), ctypes.byref(ctypes.c_uint32(0)), True)
                    return None

    def close(self) -> None:
        """Shutdown only: the one CloseHandle of the pipe (the name is free afterwards) and of the event. Refuses
        (RuntimeError) while an accept() is pending or a transport is open: stop(), let the loop end, then close()."""
        self._stop.set()
        with self._lock:
            if self._live > 0:
                raise RuntimeError("pipe server in use")
            h, ev, self._h, self._event = self._h, self._event, None, None
        if h is not None:
            self.handle_closes += 1
            _k.CloseHandle(h)
        if ev is not None:
            _k.CloseHandle(ev)
