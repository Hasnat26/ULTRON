"""Broker service entry point (slice S5.3, standard library only): python -I -m ultron.broker_service

Design: docs/architecture/broker-s5-design-v1.md v1.2 sections 4 and 8, DL-049, DL-051; architect decision 2026-12-11.
Production (no arguments): pipe \\\\.\\pipe\\ultron-broker, SIDs from the pinned file runtime\\config\\broker-sids.txt (written by an
elevated owner script in S5.5), cross-checked with LookupAccountSidW, token user must be the pinned broker SID, harden() is
mandatory. Test mode (`--test-root <dir> --test-pipe ultron-test-<16 hex>`, as hasna): own SID is client and expected caller,
no harden; refused when the own SID equals the pinned broker SID.
Startup order; the first failure prints ONE stderr line `ULTRON-BROKER STARTUP FAIL <code>: <msg>`, returns 2, and no pipe exists:
python, args, own SID, SIDs, harden, workspace, kill folder, secret paths, broker_start audit record, pipe, READY line, serve.
Not proven on the real accounts until S5.5 (owner-run): the SID file, LookupAccountSidW as ultron-broker, pipe owner as ultron-broker.
"""
from __future__ import annotations

import ctypes
import datetime as dt
import json
import os
import re
import stat
import sys
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional

from ultron import audit_chain, broker_audit, broker_frames, broker_harden, broker_pipe
from ultron.broker import Broker, MIN_PYTHON

REPO_ROOT = r"D:\ULTRON"
_SID = re.compile(r"S-1-5-21-(\d+-\d+-\d+)-\d+\Z")
_TEST_PIPE = re.compile(r"ultron-test-[0-9a-f]{16}\Z")
_KEYS = ("broker", "agent", "owner")
EXIT_FAIL = 2


class StartupError(Exception):
    def __init__(self, code: str, msg: str) -> None:
        super().__init__(code, msg)
        self.code, self.msg = code, msg


def parse_sid_file(text: str) -> dict:
    """Exactly three ASCII lines broker=/agent=/owner= (any order, CRLF ok, one optional final newline), each a local account
    SID, all distinct, all with the same machine prefix. No BOM, no blank lines, no spaces, no other keys."""
    if not isinstance(text, str) or not text.isascii() or text.startswith("\ufeff"):
        raise StartupError("sid_file", "not plain ASCII")
    lines = text.replace("\r\n", "\n").split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    if len(lines) != 3:
        raise StartupError("sid_file", "expected exactly 3 lines")
    out: dict = {}
    for line in lines:
        key, sep, sid = line.partition("=")
        if not sep or key not in _KEYS or key in out or not _SID.match(sid):
            raise StartupError("sid_file", "bad line")
        out[key] = sid
    if len(set(out.values())) != 3 or len({_SID.match(v).group(1) for v in out.values()}) != 1:
        raise StartupError("sid_file", "SIDs not distinct or not from one machine")
    return out


class DailyAuditPath:
    """Path-like that names today's UTC audit file at the time it is used (audit-YYYY-MM-DD.jsonl)."""

    def __init__(self, directory: Any, clock: Optional[Callable[[], dt.datetime]] = None) -> None:
        self._dir = Path(directory)
        self._clock = clock or (lambda: dt.datetime.now(dt.timezone.utc))

    def __fspath__(self) -> str:
        return str(self._dir / f"audit-{self._clock().astimezone(dt.timezone.utc):%Y-%m-%d}.jsonl")

    def __str__(self) -> str:
        return self.__fspath__()


def _read_sid_file(path: str) -> str:
    try:
        with open(path, "rb") as f:
            return f.read(4096).decode("ascii")
    except FileNotFoundError:
        raise StartupError("sid_file_missing", "the SID file does not exist") from None
    except (OSError, UnicodeDecodeError):
        raise StartupError("sid_file", "cannot read the SID file") from None


def _lookup_sid(sid: str) -> tuple[str, int]:
    """(account name, SID_NAME_USE) via LookupAccountSidW. UNVERIFIED as ultron-broker until S5.5."""
    a = ctypes.WinDLL("advapi32", use_last_error=True)
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    a.ConvertStringSidToSidW.argtypes = [ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_void_p)]
    a.ConvertStringSidToSidW.restype = ctypes.c_int
    a.LookupAccountSidW.argtypes = [ctypes.c_wchar_p, ctypes.c_void_p, ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_uint32),
                                    ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_uint32), ctypes.POINTER(ctypes.c_uint32)]
    a.LookupAccountSidW.restype = ctypes.c_int
    k.LocalFree.argtypes = [ctypes.c_void_p]
    k.LocalFree.restype = ctypes.c_void_p
    psid = ctypes.c_void_p()
    if not a.ConvertStringSidToSidW(sid, ctypes.byref(psid)):
        raise OSError("ConvertStringSidToSidW")
    try:
        cn, cd, use = ctypes.c_uint32(256), ctypes.c_uint32(256), ctypes.c_uint32(0)
        name, dom = ctypes.create_unicode_buffer(256), ctypes.create_unicode_buffer(256)
        if not a.LookupAccountSidW(None, psid, name, ctypes.byref(cn), dom, ctypes.byref(cd), ctypes.byref(use)):
            raise OSError("LookupAccountSidW")
        return name.value, use.value
    finally:
        k.LocalFree(psid)


@dataclass
class Deps:
    own_sid: Callable[[], str] = broker_harden.own_sid
    read_sid_file: Callable[[str], str] = _read_sid_file
    lookup_sid: Callable[[str], tuple] = _lookup_sid
    harden: Callable[..., Any] = broker_harden.harden
    append_record: Callable[..., bool] = broker_audit.append_record
    make_chain: Callable[..., Any] = audit_chain.AuditChain
    make_pipe: Callable[..., Any] = broker_pipe.PipeServer
    serve: Callable[..., int] = broker_frames.serve
    version_info: Any = field(default_factory=lambda: sys.version_info)
    stderr: Any = field(default_factory=lambda: sys.stderr)
    stdout: Any = field(default_factory=lambda: sys.stdout)
    repo_root: str = REPO_ROOT
    clock: Callable[[], dt.datetime] = field(default_factory=lambda: (lambda: dt.datetime.now(dt.timezone.utc)))
    stdin: Any = None


def _parse_args(argv: list) -> Optional[tuple]:
    if not argv:
        return None
    if len(argv) == 4 and argv[0] == "--test-root" and argv[2] == "--test-pipe" and _TEST_PIPE.match(argv[3]):
        return argv[1], argv[3]
    raise StartupError("args", "unsupported arguments")


def _inside(path: str, folder: str) -> bool:
    """path is folder itself or below it (resolved, case-insensitive)."""
    p, f = os.path.normcase(os.path.realpath(path)), os.path.normcase(os.path.realpath(folder))
    return p == f or p.startswith(f + os.sep)


def _real_dir(path: str) -> bool:
    """A real folder: not missing, not a file, not a symlink/junction (os.path.isdir follows those)."""
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISDIR(st.st_mode) and not (getattr(st, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400))


def build_llm(policy_dir: Any, state_dir: Any, audit: Callable[[dict], None]) -> Any:
    """S1/M2: the model gateway lives in the broker only. None (llm.ask denied) when policy/llm.json has no base_url or anything is unreadable."""
    from pathlib import Path as _P

    from ultron import llm_gateway
    try:
        cfg, reg = _P(policy_dir) / "llm.json", _P(policy_dir) / "provider-registry.json"
        if not json.loads(cfg.read_text(encoding="utf-8")).get("base_url"):
            return None
        return llm_gateway.from_config(cfg, reg, _P(state_dir) / "llm-guard.sqlite", audit, str(_P(state_dir).parent / "secrets" / "llm.key"))
    except Exception:   # noqa: BLE001  fail closed: no gateway, llm.ask answers E_LLM_NOT_CONFIRMED
        return None


def build_computer(policy_dir: Any) -> Any:
    """M4: policy/computer.json (allowed apps and folders). None = app.open, folder.open and file.search deny. The agent cannot write policy\\."""
    from pathlib import Path as _P

    from ultron import broker_computer
    return broker_computer.load(_P(policy_dir) / "computer.json")


def build_todo(root: str):
    """Stage 1 S2: the FIXED folder runtime\\todo (broker-written). A real folder, else None and todo.*/remind.* stay denied."""
    p = os.path.join(root, "runtime", "todo")
    return Path(p) if _real_dir(p) else None


def build_memory(root: str) -> tuple:
    """M-E: the two FIXED folders (never read from config the agent could write): runtime\\memory (the broker writes it) and
    runtime\\approvals\\memory (the owner writes it). Both must be real folders, else (None, None) and memory.* stays denied."""
    mem, appr = os.path.join(root, "runtime", "memory"), os.path.join(root, "runtime", "approvals", "memory")
    if _real_dir(mem) and _real_dir(appr):
        return Path(mem), Path(appr)
    return None, None


def _run(argv: list, d: Deps) -> int:
    if tuple(d.version_info[:2]) < MIN_PYTHON:
        raise StartupError("python", f"needs Python >= {MIN_PYTHON[0]}.{MIN_PYTHON[1]}")
    test = _parse_args(argv)
    own = d.own_sid()
    if not broker_harden.valid_sid(own):
        raise StartupError("identity", "own SID is not a local account SID")
    root = d.repo_root
    if test is None:
        sids = parse_sid_file(d.read_sid_file(os.path.join(root, "runtime", "config", "broker-sids.txt")))
        if own != sids["broker"]:
            raise StartupError("identity", "token user is not the pinned broker SID")
        try:
            for key, want in (("broker", "ultron-broker"), ("agent", "ultron-agent"), ("owner", None)):
                name, use = d.lookup_sid(sids[key])
                if use != 1 or (want is not None and name.lower() != want):
                    raise StartupError("sid_lookup", f"{key} SID does not resolve to the expected account")
        except StartupError:
            raise
        except Exception:
            raise StartupError("sid_lookup", "account lookup failed") from None
        try:
            d.harden(sids["broker"], sids["owner"], sids["agent"])
        except Exception as exc:
            raise StartupError("harden", f"self-hardening failed: {exc}"[:180]) from None
        pipe_name, client, server, expected = broker_pipe.PRODUCTION_PIPE_NAME, sids["agent"], sids["broker"], sids["agent"]
        mode = "production"
    else:
        test_root, pipe_leaf = test
        if not os.path.isdir(test_root) or _inside(test_root, REPO_ROOT) and not _inside(test_root, os.path.join(REPO_ROOT, ".pytest_tmp")):
            raise StartupError("args", "test root not allowed")
        # Fail closed: only a MISSING SID file (a machine without the pinned production setup) allows test mode; a present but
        # unreadable or garbled file refuses, and so does an own account that is or cannot be shown not to be an ULTRON account.
        try:
            pinned = parse_sid_file(d.read_sid_file(os.path.join(d.repo_root, "runtime", "config", "broker-sids.txt")))
        except StartupError as exc:
            if exc.code != "sid_file_missing":
                raise StartupError("identity", "SID file present but unusable; test mode refused") from None
            pinned = None
        if pinned is not None and own == pinned["broker"]:
            raise StartupError("identity", "test mode refused for the pinned broker account")
        try:
            own_name, _use = d.lookup_sid(own)
        except Exception:
            raise StartupError("identity", "own account cannot be resolved; test mode refused") from None
        if own_name.lower() in ("ultron-broker", "ultron-agent"):
            raise StartupError("identity", "test mode refused for an ULTRON account")
        root = test_root
        pipe_name, client, server, expected = r"\\.\pipe" + "\\" + pipe_leaf, own, own, own
        mode = "test"
    ws, kill_dir = os.path.join(root, "workspace"), os.path.join(root, "runtime", "kill")
    audit_dir = os.path.join(root, "runtime", "audit")
    if not os.path.isdir(ws) or not (os.path.normcase(os.path.realpath(ws)) + os.sep).startswith(
            os.path.normcase(os.path.realpath(root)) + os.sep):
        raise StartupError("workspace", "workspace missing, not a folder, or outside the root")
    if not os.path.isdir(kill_dir):
        raise StartupError("kill", "kill folder missing")
    secrets = [os.path.join(root, "runtime", n) for n in ("secrets", "approvals", "state", "kill", "memory", "todo")]
    if not all(os.path.isabs(p) for p in secrets):
        raise StartupError("secret_paths", "secret path not absolute")
    audit_path = DailyAuditPath(audit_dir, d.clock)
    state_dir = os.path.join(root, "runtime", "state")
    chain = None
    if mode == "production" or os.path.isdir(state_dir):   # DL-068: production REFUSES an unchained start; test mode keeps DL-061/062
        if mode == "production" and not _real_dir(state_dir):
            raise StartupError("audit_chain", "runtime\\state missing, not a folder or a reparse point; production needs the audit chain")
        try:
            chain = d.make_chain(os.path.join(state_dir, "audit-chain.json"), os.path.join(state_dir, "audit-chain.lock"))
        except audit_chain.ChainStateError as exc:
            raise StartupError("audit_chain", str(exc)) from None
        except Exception as exc:
            raise StartupError("audit_chain", f"cannot start the audit chain: {type(exc).__name__}") from None
    if mode == "production" and chain is None:
        raise StartupError("audit_chain", "audit chain not available")
    record = {"type": "broker_start", "audit_id": broker_audit.new_audit_id(), "ts": broker_audit.utc_now(), "decision": "allow",
              "pid": os.getpid(), "sid": own, "mode": mode, "audit_chain": "on" if chain is not None else "off"}
    if (chain.append(audit_path, record) if chain is not None else d.append_record(audit_path, record)) is not True:
        raise StartupError("audit", "cannot append the broker_start record")
    try:
        server_obj = d.make_pipe(pipe_name, client, server, expected)
    except Exception as exc:
        raise StartupError("pipe", f"cannot create the pipe: {type(exc).__name__}") from None
    broker = Broker(Path(ws), audit_path, Path(kill_dir) / "KILL", [Path(p) for p in secrets])
    broker.audit_chain = chain
    broker.computer = build_computer(os.path.join(root, "policy"))
    broker.memory_dir, broker.memory_approvals_dir = build_memory(root)
    if broker.memory_dir is None:
        d.stderr.write("ULTRON-BROKER NOTE memory off: runtime\\memory or runtime\\approvals\\memory is missing or not a real folder\n")
    broker.todo_dir = build_todo(root)
    if broker.todo_dir is None:
        d.stderr.write("ULTRON-BROKER NOTE todo off: runtime\\todo is missing or not a real folder\n")
    if mode == "production":   # the key is read from THIS process's environment at call time (llm_provider); the engine never gets it

        def _llm_audit(rec: dict) -> None:
            if not broker.append_audit(rec):
                raise RuntimeError("audit unavailable")
        broker.llm = build_llm(os.path.join(root, "policy"), state_dir, _llm_audit)
        if broker.llm is None:
            d.stderr.write("ULTRON-BROKER NOTE llm.ask off: policy\\llm.json has no base_url or the gateway could not start\n")
    if chain is None:
        d.stderr.write("ULTRON-BROKER WARNING audit chain OFF: runtime\\state does not exist\n")
    try:
        if test is not None:   # test mode only: stdin EOF stops the service
            stdin = d.stdin if d.stdin is not None else sys.stdin
            threading.Thread(target=lambda: (stdin.read(), server_obj.stop()), daemon=True).start()
        d.stdout.write(f"ULTRON-BROKER READY pid={os.getpid()} mode={mode}\n")
        d.stdout.flush()
        d.serve(server_obj.accept, broker, broker_frames.DEFAULT_TIMEOUTS)
    finally:
        if chain is not None:
            chain.close()
        try:
            server_obj.stop()
            server_obj.close()
        except Exception:
            pass
    return 0


def main(argv: Optional[list] = None, deps: Optional[Deps] = None) -> int:
    d = deps or Deps()
    try:
        return _run(list(sys.argv[1:] if argv is None else argv), d)
    except StartupError as exc:
        code, msg = exc.code, exc.msg
    except Exception as exc:
        code, msg = "internal", type(exc).__name__
    d.stderr.write("ULTRON-BROKER STARTUP FAIL %s: %s\n" % (code, re.sub(r"[^\x20-\x7e]", "?", str(msg))[:200]))
    d.stderr.flush()
    return EXIT_FAIL


if __name__ == "__main__":
    sys.exit(main())
