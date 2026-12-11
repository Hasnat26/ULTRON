"""Engine-side client of the Tool Broker pipe (ULTRON v0.1, standard library only).

One request per connection, length-prefixed JSON frames (docs/architecture/broker-s5-design-v1.md section 2). Opens the pipe exactly
like the S5.0 spike showed the agent must: CreateFileW with 0x00100083 and SQOS identification (a plain Python open() asks for
GENERIC_READ|WRITE and is refused by the pipe DACL). The client decides nothing: it sends the envelope and returns the broker's
Decision dict. Every failure to get a Decision becomes BrokerUnavailable (the engine then treats the broker as unreachable).
"""
from __future__ import annotations

import ctypes
import json
import struct
import threading
import time
import uuid
from datetime import datetime, timezone
from typing import Any

PRODUCTION_PIPE = r"\\.\pipe\ultron-broker"
AGENT_RIGHTS = 0x00100083
SQOS_IDENTIFICATION = 0x00100000 | 0x00010000
RESPONSE_MAX = 9 * 1024 * 1024
CALL_TIMEOUT = 30.0


class BrokerUnavailable(Exception):
    """No Decision could be obtained (pipe missing, refused, closed, timed out, garbled)."""


def _win():
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    h = ctypes.c_void_p
    k.CreateFileW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p]
    k.CreateFileW.restype = h
    k.WaitNamedPipeW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32]
    k.WaitNamedPipeW.restype = ctypes.c_int
    k.ReadFile.argtypes = [h, ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32), ctypes.c_void_p]
    k.ReadFile.restype = ctypes.c_int
    k.WriteFile.argtypes = [h, ctypes.c_char_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32), ctypes.c_void_p]
    k.WriteFile.restype = ctypes.c_int
    k.CloseHandle.argtypes = [h]
    k.CloseHandle.restype = ctypes.c_int
    return k


def _roundtrip(pipe: str, payload: bytes, open_wait: float = 5.0) -> bytes:
    k = _win()
    bad = ctypes.c_void_p(-1).value
    end = time.monotonic() + open_wait
    while True:
        k.WaitNamedPipeW(pipe, 200)
        handle = k.CreateFileW(pipe, AGENT_RIGHTS, 0, None, 3, SQOS_IDENTIFICATION, None)
        if handle is not None and handle != bad:
            break
        err = ctypes.get_last_error()
        if err not in (231, 2) or time.monotonic() > end:   # PIPE_BUSY / FILE_NOT_FOUND: retry briefly, else give up
            raise BrokerUnavailable(f"cannot open the broker pipe (winerror {err})")
        time.sleep(0.05)
    try:
        n = ctypes.c_uint32(0)
        if not k.WriteFile(handle, payload, len(payload), ctypes.byref(n), None) or n.value != len(payload):
            raise BrokerUnavailable("cannot write to the broker pipe")
        out = bytearray()
        buf = ctypes.create_string_buffer(65536)
        need = 4
        while len(out) < need:
            got = ctypes.c_uint32(0)
            if not k.ReadFile(handle, buf, min(65536, need - len(out)), ctypes.byref(got), None) or got.value == 0:
                break
            out += buf.raw[:got.value]
            if len(out) >= 4 and need == 4:
                need = 4 + struct.unpack(">I", bytes(out[:4]))[0]
                if need > RESPONSE_MAX:
                    raise BrokerUnavailable("broker response too large")
        return bytes(out)
    finally:
        k.CloseHandle(handle)


class BrokerClient:
    def __init__(self, pipe: str = PRODUCTION_PIPE, timeout: float = CALL_TIMEOUT, open_wait: float = 5.0) -> None:
        self.pipe, self.timeout, self.open_wait = pipe, timeout, open_wait

    def call(self, tool: Any, args: Any, origin: str, task_id: str) -> dict:
        """Send one envelope; return the broker's Decision dict. tool/args are passed through UNCHECKED (the broker validates)."""
        request = {
            "call_id": uuid.uuid4().hex,
            "task_id": task_id,
            "tool": tool,
            "args": args,
            "origin": origin,
            "ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
        try:
            body = json.dumps(request, ensure_ascii=False, allow_nan=False).encode("utf-8")
        except (TypeError, ValueError):
            raise BrokerUnavailable("request is not JSON-serialisable") from None
        box: dict = {}

        def work() -> None:
            try:
                box["data"] = _roundtrip(self.pipe, struct.pack(">I", len(body)) + body, self.open_wait)
            except BaseException as exc:   # noqa: BLE001 - reported to the caller below
                box["err"] = exc

        t = threading.Thread(target=work, daemon=True)
        t.start()
        t.join(self.timeout)
        if t.is_alive():
            raise BrokerUnavailable("broker did not answer in time")
        if "err" in box:
            if isinstance(box["err"], BrokerUnavailable):
                raise box["err"]
            raise BrokerUnavailable(f"pipe error: {type(box['err']).__name__}")
        data = box["data"]
        if len(data) < 4 or struct.unpack(">I", data[:4])[0] != len(data) - 4 or len(data) == 4:
            raise BrokerUnavailable("broker closed the connection without a complete answer")
        try:
            decision = json.loads(data[4:].decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise BrokerUnavailable("broker answer is not JSON") from None
        if not isinstance(decision, dict) or "decision" not in decision:
            raise BrokerUnavailable("broker answer has no decision")
        return decision
