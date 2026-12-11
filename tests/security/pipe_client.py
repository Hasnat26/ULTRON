"""Test-only named-pipe client (ctypes). Opens exactly like the agent must: CreateFileW with 0x00100083 and SQOS
identification (S5.0 FACT: Python open() asks GENERIC_READ|WRITE and is refused). Not production code."""
from __future__ import annotations

import ctypes
import time

_k = ctypes.WinDLL("kernel32", use_last_error=True)
HANDLE = ctypes.c_void_p
_BAD = ctypes.c_void_p(-1).value
_k.CreateFileW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p]
_k.CreateFileW.restype = HANDLE
_k.WaitNamedPipeW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32]
_k.WaitNamedPipeW.restype = ctypes.c_int
_k.ReadFile.argtypes = [HANDLE, ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32), ctypes.c_void_p]
_k.ReadFile.restype = ctypes.c_int
_k.WriteFile.argtypes = [HANDLE, ctypes.c_char_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32), ctypes.c_void_p]
_k.WriteFile.restype = ctypes.c_int
_k.CloseHandle.argtypes = [HANDLE]
_k.CloseHandle.restype = ctypes.c_int

AGENT_RIGHTS = 0x00100083
SQOS_IDENTIFICATION = 0x00100000 | 0x00010000
SQOS_ANONYMOUS = 0x00100000          # SECURITY_SQOS_PRESENT with SECURITY_ANONYMOUS (0)


def connect(name: str, flags: int = SQOS_IDENTIFICATION, wait: float = 5.0):
    end = time.monotonic() + wait
    while True:
        _k.WaitNamedPipeW(name, 200)
        h = _k.CreateFileW(name, AGENT_RIGHTS, 0, None, 3, flags, None)
        if h is not None and h != _BAD:
            return h
        e = ctypes.get_last_error()
        if e not in (231, 2) or time.monotonic() > end:   # PIPE_BUSY / FILE_NOT_FOUND (server not up yet): retry
            raise OSError(0, "CreateFileW pipe", None, e)
        time.sleep(0.05)


def try_open(name: str, rights: int = AGENT_RIGHTS, flags: int = SQOS_IDENTIFICATION):
    """One attempt; returns (handle or None, winerror)."""
    h = _k.CreateFileW(name, rights, 0, None, 3, flags, None)
    if h is not None and h != _BAD:
        return h, 0
    return None, ctypes.get_last_error()


def send(h, data: bytes) -> None:
    n = ctypes.c_uint32(0)
    if not _k.WriteFile(h, data, len(data), ctypes.byref(n), None) or n.value != len(data):
        raise OSError(0, "WriteFile", None, ctypes.get_last_error())


def recv_all(h, limit: int = 16 * 1024 * 1024) -> bytes:
    """Read until the server closes (broken pipe) or `limit`."""
    out = bytearray()
    buf = ctypes.create_string_buffer(65536)
    while len(out) < limit:
        n = ctypes.c_uint32(0)
        if not _k.ReadFile(h, buf, 65536, ctypes.byref(n), None) or n.value == 0:
            break
        out += buf.raw[:n.value]
    return bytes(out)


def recv_frame(h) -> bytes:
    """Read one length-prefixed frame (header + body) and return it whole; fewer bytes if the server closes early."""
    out = bytearray()
    buf = ctypes.create_string_buffer(65536)
    need = 4
    while len(out) < need:
        n = ctypes.c_uint32(0)
        if not _k.ReadFile(h, buf, min(65536, need - len(out)), ctypes.byref(n), None) or n.value == 0:
            break
        out += buf.raw[:n.value]
        if len(out) >= 4 and need == 4:
            need = 4 + int.from_bytes(out[:4], "big")
    return bytes(out)


def close(h) -> None:
    _k.CloseHandle(h)
