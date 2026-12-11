"""Broker frame codec and request loop over an abstract transport (slice S5.1, standard library only, pure).

Design: docs/architecture/broker-s5-design-v1.md v1.1 section 2 (DL-049). No pipe, socket, file or process here: the
transport (S5.2) is any object with read_exact(n, timeout) -> bytes, write_all(data, timeout) and close().
read_exact returns exactly n bytes or raises TransportClosed / TransportTimeout (with the bytes received so far).

Frame = 4-byte unsigned big-endian length N + N bytes of UTF-8 JSON (one object). One request per connection.
Every connection gets exactly one audit record: Broker.handle's own for a frame that decodes to an object; otherwise
one record written here that holds no request-derived text (only the length, bytes received and SHA-256 of the body).
If that record cannot be written, the connection is closed without a response (fail closed).
S5.1b (DL-050, interface v1.3 detail 11): a response that cannot be encoded within RESPONSE_MAX_BYTES (or at all) is
replaced by deny E_INTERNAL_ERROR, and a second linked `response_replaced` record (original length and SHA-256, no
head, no payload) is appended before the replacement is sent; if that append fails, nothing is sent (E_AUDIT_UNAVAILABLE).
"""
from __future__ import annotations

import hashlib
import json
import struct
from dataclasses import dataclass
from typing import Any, Optional

from ultron import broker_audit
from ultron.broker_registry import ARGS_MAX_BYTES

HEADER_BYTES = 4
REQUEST_MAX_BYTES = ARGS_MAX_BYTES + 8 * 1024
RESPONSE_MAX_BYTES = 8 * 1024 * 1024   # calculation in the design, section 2 (correction c)
MAX_DEPTH = 32                         # nested objects/arrays; the G0 envelope needs 2

ENFORCEMENT_POINT = "broker"
SCHEMA_INVALID = "E_SCHEMA_INVALID"
ARGS_OVERSIZE = "E_ARGS_OVERSIZE"
INTERNAL = "E_INTERNAL_ERROR"
AUDIT_UNAVAILABLE = "E_AUDIT_UNAVAILABLE"
CALLER_UNKNOWN = "E_CALLER_UNKNOWN"    # contract (DL-049); raised by the transport as CallerUnknown (S5.2)


@dataclass(frozen=True)
class Timeouts:
    header: float = 5.0   # seconds from connect for the 4-byte header
    body: float = 10.0
    write: float = 10.0


DEFAULT_TIMEOUTS = Timeouts()


class FrameError(Exception):
    """A frame the broker refuses. Carries only fixed codes, never request text."""

    def __init__(self, reason_code: str, error: str) -> None:
        super().__init__(reason_code, error)
        self.reason_code = reason_code
        self.error = error


class FrameTooLarge(ValueError):
    pass


class CallerUnknown(Exception):
    """Raised by a transport's read_exact when the peer is not the expected caller (S5.2, architect decision 2026-12-11).
    Not a TransportIncomplete: the frame loop writes one `caller` audit record, sends nothing and reads no body."""


class TransportIncomplete(Exception):
    def __init__(self, received: int) -> None:
        super().__init__(received)
        self.received = received


class TransportClosed(TransportIncomplete):
    pass


class TransportTimeout(TransportIncomplete):
    pass


# -- codec ----------------------------------------------------------------------------------------------------------------

def parse_length(header: bytes) -> int:
    (n,) = struct.unpack(">I", header)
    return n


def check_length(n: int) -> None:
    if n == 0:
        raise FrameError(SCHEMA_INVALID, "length_zero")
    if n > REQUEST_MAX_BYTES:
        raise FrameError(ARGS_OVERSIZE, "oversize")


class _Duplicate(Exception):
    pass


class _NonFinite(Exception):
    pass


def _pairs(pairs: list) -> dict:
    out: dict = {}
    for key, value in pairs:
        if key in out:
            raise _Duplicate()
        out[key] = value
    return out


def _constant(name: str) -> Any:
    raise _NonFinite()


_DECODER = json.JSONDecoder(object_pairs_hook=_pairs, parse_constant=_constant)


def _check_tree(obj: Any) -> None:
    """Depth and finite numbers, iteratively (no recursion on hostile input)."""
    stack = [(obj, 1)]
    while stack:
        value, depth = stack.pop()
        if isinstance(value, (dict, list)):
            if depth > MAX_DEPTH:
                raise FrameError(SCHEMA_INVALID, "too_deep")
            items = value.values() if isinstance(value, dict) else value
            stack.extend((v, depth + 1) for v in items)
        elif isinstance(value, float) and (value != value or value in (float("inf"), float("-inf"))):
            raise FrameError(SCHEMA_INVALID, "non_finite")


def decode_body(body: bytes) -> dict:
    """Strict: UTF-8 (no BOM, no surrogates), exactly one JSON object, no whitespace or bytes around it, no duplicate
    keys, no NaN/Infinity, at most MAX_DEPTH levels. Raises FrameError(E_SCHEMA_INVALID, <error>)."""
    try:
        text = bytes(body).decode("utf-8")
    except UnicodeDecodeError:
        raise FrameError(SCHEMA_INVALID, "bad_utf8") from None
    try:
        obj, end = _DECODER.raw_decode(text)
    except _Duplicate:
        raise FrameError(SCHEMA_INVALID, "duplicate_key") from None
    except _NonFinite:
        raise FrameError(SCHEMA_INVALID, "non_finite") from None
    except RecursionError:
        raise FrameError(SCHEMA_INVALID, "too_deep") from None
    except ValueError:   # JSONDecodeError, integer digit limit
        raise FrameError(SCHEMA_INVALID, "bad_json") from None
    if end != len(text):
        raise FrameError(SCHEMA_INVALID, "trailing_bytes")
    if not isinstance(obj, dict):
        raise FrameError(SCHEMA_INVALID, "not_object")
    _check_tree(obj)
    return obj


def _encode_body(obj: Any) -> bytes:
    """ASCII JSON (non-ASCII escaped), compact, no NaN. No size check (the caller needs the original body's length and hash)."""
    return json.dumps(obj, ensure_ascii=True, allow_nan=False, separators=(",", ":")).encode("ascii")


def encode_frame(obj: Any) -> bytes:
    """ASCII JSON (non-ASCII escaped), compact, no NaN. Raises FrameTooLarge above RESPONSE_MAX_BYTES."""
    body = _encode_body(obj)
    if len(body) > RESPONSE_MAX_BYTES:
        raise FrameTooLarge(len(body))
    return struct.pack(">I", len(body)) + body


def _str_or_empty(response: Any, key: str) -> str:
    try:
        value = response.get(key) if isinstance(response, dict) else None
    except Exception:
        return ""
    return value if isinstance(value, str) else ""


def _encode_response(response: Any) -> tuple[bytes, bool, Optional[dict]]:
    """(frame, replaced, info). A response that cannot be encoded within RESPONSE_MAX_BYTES is replaced by deny
    E_INTERNAL_ERROR with the same call_id and audit_id (strings only, else ""). `info` is None when not replaced,
    else {error, length, sha256} of the ORIGINAL encoded body (length and sha256 None if it cannot be encoded) for the
    response_replaced audit record (contract detail 11, DL-050). Never holds payload text."""
    info: Optional[dict] = None
    if isinstance(response, dict):
        try:
            body = _encode_body(response)
        except Exception:
            info = {"error": "response_unencodable", "length": None, "sha256": None}
        else:
            if len(body) <= RESPONSE_MAX_BYTES:
                return struct.pack(">I", len(body)) + body, False, None
            info = {"error": "response_oversize", "length": len(body), "sha256": hashlib.sha256(body).hexdigest()}
    else:
        info = {"error": "response_unencodable", "length": None, "sha256": None}
    replacement = {"call_id": _str_or_empty(response, "call_id"), "decision": "deny", "reason_code": INTERNAL,
                   "enforcement_point": ENFORCEMENT_POINT, "audit_id": _str_or_empty(response, "audit_id")}
    try:
        return encode_frame(replacement), True, info
    except Exception:
        replacement["call_id"] = ""
        replacement["audit_id"] = ""
        return encode_frame(replacement), True, info


def encode_response(response: Any) -> bytes:
    return _encode_response(response)[0]


# -- request loop ---------------------------------------------------------------------------------------------------------

def _write(transport: Any, data: bytes, timeout: float) -> bool:
    try:
        transport.write_all(data, timeout)
        return True
    except Exception:
        return False


def _frame_record(audit_id: str, reason: str, stage: str, error: str, length: Optional[int],
                  received: Optional[int], sha256: Optional[str]) -> dict:
    return {
        "audit_id": audit_id, "ts": broker_audit.utc_now(), "call_id": None, "task_id": None, "tool": None,
        "origin": None, "args": None, "decision": "deny", "reason_code": reason,
        "enforcement_point": ENFORCEMENT_POINT, "model_id": None,
        "frame": {"stage": stage, "error": error, "length": length, "received": received, "sha256": sha256},
    }


def _replaced_record(audit_id: str, ref_audit_id: str, info: dict) -> dict:
    """Contract detail 11: no head, no payload, no request-derived text; every string is a fixed code or hex value
    (ref_audit_id is the response's own audit_id string, capped at STRING_CAP)."""
    return {
        "type": "response_replaced", "audit_id": audit_id, "ts": broker_audit.utc_now(),
        "ref_audit_id": ref_audit_id[:broker_audit.STRING_CAP], "decision": "deny", "reason_code": INTERNAL,
        "enforcement_point": ENFORCEMENT_POINT,
        "frame": {"stage": "response", "error": info["error"], "length": info["length"], "sha256": info["sha256"]},
    }


def _append(broker: Any, record: dict) -> bool:
    """One audit write: through the broker's chain when it has one (DL-061), else the plain append (test doubles, legacy)."""
    fn = getattr(broker, "append_audit", None)
    if callable(fn):
        return fn(record)
    return broker_audit.append_record(broker.audit_path, record)


def _reject(transport: Any, broker: Any, timeouts: Timeouts, stage: str, error: str, reason: str, respond: bool,
            length: Optional[int] = None, received: Optional[int] = None, sha256: Optional[str] = None) -> dict:
    """One audit record (no request-derived text); then a deny response if `respond` and the record was written."""
    try:
        audit_id = broker_audit.new_audit_id()
        written = _append(broker, _frame_record(audit_id, reason, stage, error, length, received, sha256))
    except Exception:
        written = False
    if not written:
        return {"stage": stage, "responded": False, "reason_code": AUDIT_UNAVAILABLE}
    if not respond:
        return {"stage": stage, "responded": False, "reason_code": reason}
    data = encode_response({"call_id": "", "decision": "deny", "reason_code": reason,
                            "enforcement_point": ENFORCEMENT_POINT, "audit_id": audit_id})
    return {"stage": stage, "responded": _write(transport, data, timeouts.write), "reason_code": reason}


def _incomplete(exc: Exception) -> tuple[str, Optional[int]]:
    if isinstance(exc, TransportTimeout):
        return "timeout", exc.received
    if isinstance(exc, TransportClosed):
        return "closed", exc.received
    return "transport_error", None


def _handle(transport: Any, broker: Any, timeouts: Timeouts) -> dict:
    try:
        header = transport.read_exact(HEADER_BYTES, timeouts.header)
        if not isinstance(header, (bytes, bytearray)) or len(header) != HEADER_BYTES:
            raise TransportClosed(len(header) if isinstance(header, (bytes, bytearray)) else 0)
    except CallerUnknown:
        return _reject(transport, broker, timeouts, "caller", "caller_unknown", CALLER_UNKNOWN, False, received=HEADER_BYTES)
    except Exception as exc:
        error, received = _incomplete(exc)
        return _reject(transport, broker, timeouts, "header", error, SCHEMA_INVALID, False, received=received)
    n = parse_length(bytes(header))
    try:
        check_length(n)
    except FrameError as exc:
        return _reject(transport, broker, timeouts, "length", exc.error, exc.reason_code, True, length=n, received=0)
    try:
        body = transport.read_exact(n, timeouts.body)
        if not isinstance(body, (bytes, bytearray)) or len(body) != n:
            raise TransportClosed(len(body) if isinstance(body, (bytes, bytearray)) else 0)
    except CallerUnknown:
        return _reject(transport, broker, timeouts, "caller", "caller_unknown", CALLER_UNKNOWN, False, received=HEADER_BYTES)
    except Exception as exc:
        error, received = _incomplete(exc)
        return _reject(transport, broker, timeouts, "body", error, SCHEMA_INVALID, False, length=n, received=received)
    body = bytes(body)
    digest = hashlib.sha256(body).hexdigest()
    try:
        req = decode_body(body)
    except FrameError as exc:
        return _reject(transport, broker, timeouts, "body", exc.error, exc.reason_code, True,
                       length=n, received=n, sha256=digest)
    try:
        response = broker.handle(req)   # audits the request itself (exactly one record); never raises by contract
    except Exception:
        return _reject(transport, broker, timeouts, "handle", "broker_exception", INTERNAL, True,
                       length=n, received=n, sha256=digest)
    data, replaced, info = _encode_response(response)
    if replaced:
        # DL-050: the second linked record is appended BEFORE the replacement is sent; if that fails, send nothing
        # (the caller closes the connection) so an E_INTERNAL_ERROR frame never exists without its audit record.
        try:
            written = _append(
                broker, _replaced_record(broker_audit.new_audit_id(), _str_or_empty(response, "audit_id"), info or {}))
        except Exception:
            written = False
        if not written:
            return {"stage": "handled", "responded": False, "reason_code": AUDIT_UNAVAILABLE}
    reason = INTERNAL if replaced else _str_or_empty(response, "reason_code") or INTERNAL
    return {"stage": "handled", "responded": _write(transport, data, timeouts.write), "reason_code": reason}


def handle_connection(transport: Any, broker: Any, timeouts: Timeouts = DEFAULT_TIMEOUTS) -> dict:
    """Serve one request on one connection. Returns {stage, responded, reason_code}. Never raises (Exception)."""
    try:
        return _handle(transport, broker, timeouts)
    except Exception:
        return {"stage": "internal", "responded": False, "reason_code": INTERNAL}


def serve(accept: Any, broker: Any, timeouts: Timeouts = DEFAULT_TIMEOUTS, should_stop: Any = None) -> int:
    """Loop: accept() -> transport (None = stop), handle one request, close. Returns the number of connections
    served. Stops when should_stop() is true or accept() raises. Never raises (Exception)."""
    count = 0
    while True:
        try:
            if should_stop is not None and should_stop():
                break
            transport = accept()
        except Exception:
            break
        if transport is None:
            break
        handle_connection(transport, broker, timeouts)
        try:
            transport.close()
        except Exception:
            pass
        count += 1
    return count
