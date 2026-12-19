"""The ONE module in the broker that starts a process (M4 app.open/folder.open; S1 "STOP leaves no child").
Windows only, standard library (ctypes). Every child is created suspended, put into a job object with KILL_ON_JOB_CLOSE, then resumed,
so there is no window in which a child (or its children) is outside the job. When the broker process dies for any reason (KillSwitch uses
a hard kill), Windows closes the job handle and ends every process in it. argv is a list, never a shell string; no shell mode anywhere."""
from __future__ import annotations

import ctypes
import json
import os
import re
import subprocess
import sys
from ctypes import wintypes as w

CREATE_SUSPENDED = 0x4
CREATE_NEW_PROCESS_GROUP = 0x200
KILL_ON_JOB_CLOSE = 0x2000
JOB_ACTIVE_PROCESS, JOB_PROCESS_MEMORY = 0x8, 0x100
CREATE_NO_WINDOW = 0x08000000
PARSE_SECONDS, PARSE_MEMORY, PARSE_OUT_MAX = 15.0, 512 * 1024 * 1024, 256 * 1024
WORKER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "doc_worker.py")
JobObjectExtendedLimitInformation = 9
_k = ctypes.WinDLL("kernel32", use_last_error=True) if os.name == "nt" else None


class _Basic(ctypes.Structure):
    _fields_ = [("a", ctypes.c_int64), ("b", ctypes.c_int64), ("LimitFlags", w.DWORD), ("c", ctypes.c_size_t), ("d", ctypes.c_size_t),
                ("ActiveProcessLimit", w.DWORD), ("Affinity", ctypes.c_size_t), ("PriorityClass", w.DWORD), ("SchedulingClass", w.DWORD)]


class _Ext(ctypes.Structure):
    _fields_ = [("Basic", _Basic), ("Io", ctypes.c_uint64 * 6), ("e", ctypes.c_size_t), ("f", ctypes.c_size_t), ("g", ctypes.c_size_t), ("h", ctypes.c_size_t)]


class _SI(ctypes.Structure):
    _fields_ = [("cb", w.DWORD), ("r", w.LPWSTR), ("desk", w.LPWSTR), ("title", w.LPWSTR)] + [(n, w.DWORD) for n in
               ("x", "y", "xs", "ys", "xc", "yc", "fill", "flags")] + [("show", w.WORD), ("cbr", w.WORD), ("r2", ctypes.c_void_p),
               ("hin", w.HANDLE), ("hout", w.HANDLE), ("herr", w.HANDLE)]


class _PI(ctypes.Structure):
    _fields_ = [("hProcess", w.HANDLE), ("hThread", w.HANDLE), ("pid", w.DWORD), ("tid", w.DWORD)]


# A launched app gets ONLY these variables from the broker's environment (never ULTRON_LLM_KEY or anything else the broker holds).
ENV_ALLOW = ("SystemRoot", "SystemDrive", "windir", "ComSpec", "PATHEXT", "PATH", "TEMP", "TMP", "USERPROFILE", "APPDATA", "LOCALAPPDATA",
             "ProgramData", "ProgramFiles", "ProgramFiles(x86)", "USERNAME", "COMPUTERNAME")
CREATE_UNICODE_ENVIRONMENT = 0x400


def env_block() -> "ctypes.Array":
    items = [f"{k}={os.environ[k]}" for k in ENV_ALLOW if k in os.environ]
    return ctypes.create_unicode_buffer("\0".join(items) + "\0\0", sum(len(i) + 1 for i in items) + 1)


class Launcher:
    def __init__(self) -> None:
        self.last_pid = 0
        self._jobs: list = []   # one job per launch: after calc.exe (a Store stub) ran in a shared job, the next Assign failed with ACCESS_DENIED

    def _job_handle(self, processes: int = 0, memory: int = 0):
        _k.CreateJobObjectW.restype = w.HANDLE
        job = _k.CreateJobObjectW(None, None)
        info = _Ext()
        info.Basic.LimitFlags = KILL_ON_JOB_CLOSE
        if processes:
            info.Basic.LimitFlags |= JOB_ACTIVE_PROCESS
            info.Basic.ActiveProcessLimit = processes
        if memory:
            info.Basic.LimitFlags |= JOB_PROCESS_MEMORY
            info.e = memory   # ProcessMemoryLimit
        if not job or not _k.SetInformationJobObject(w.HANDLE(job), JobObjectExtendedLimitInformation, ctypes.byref(info), ctypes.sizeof(info)):
            if job:
                _k.CloseHandle.argtypes = [w.HANDLE]
                _k.CloseHandle(job)
            raise OSError("job object")
        self._jobs.append(job)
        return job

    def start(self, argv) -> bool:
        """argv must be exactly [absolute path to an existing .exe]; anything else is refused. False on any failure (fail closed)."""
        if not (isinstance(argv, list) and len(argv) == 1 and isinstance(argv[0], str) and os.path.isabs(argv[0])
                and argv[0].lower().endswith(".exe") and os.path.isfile(argv[0]) and '"' not in argv[0]):
            return False
        return self._create(argv[0], f'"{argv[0]}"')

    def _create(self, app: str, cmdline: str) -> bool:
        """Suspended create + job assignment + resume. Separate from start() only so a test can run a child that needs arguments."""
        pi = _PI()
        si = _SI()
        si.cb = ctypes.sizeof(si)
        try:
            job = self._job_handle()
            _k.CreateProcessW.argtypes = [w.LPCWSTR, w.LPWSTR, ctypes.c_void_p, ctypes.c_void_p, w.BOOL, w.DWORD, ctypes.c_void_p, w.LPCWSTR,
                                          ctypes.POINTER(_SI), ctypes.POINTER(_PI)]
            _k.AssignProcessToJobObject.argtypes = [w.HANDLE, w.HANDLE]
            _k.ResumeThread.argtypes = [w.HANDLE]
            _k.CloseHandle.argtypes = [w.HANDLE]
            _k.TerminateProcess.argtypes = [w.HANDLE, w.UINT]
            if not _k.CreateProcessW(app, ctypes.create_unicode_buffer(cmdline), None, None, False,
                                     CREATE_SUSPENDED | CREATE_NEW_PROCESS_GROUP | CREATE_UNICODE_ENVIRONMENT, env_block(), os.path.dirname(app), ctypes.byref(si), ctypes.byref(pi)):
                return False
        except OSError:
            return False
        if not _k.AssignProcessToJobObject(job, pi.hProcess):
            _k.TerminateProcess(pi.hProcess, 1)   # never run a child that is outside the job
            _k.CloseHandle(pi.hProcess)
            _k.CloseHandle(pi.hThread)
            return False
        _k.ResumeThread(pi.hThread)
        _k.CloseHandle(pi.hProcess)
        _k.CloseHandle(pi.hThread)
        self.last_pid = pi.pid
        return True

    def parse(self, kind: str, data: bytes, timeout: float = PARSE_SECONDS, argv=None):
        """S6: run doc_worker.py on `data` in a child inside its own job (one process, 512 MB, killed on close) with a stripped environment.
        The bytes are written only AFTER the child is in the job. Returns the worker's dict, or None on any failure, timeout or oversize output.
        `argv` is a test hook only (the broker never passes it). Standard library only; the child never opens a file."""
        if not isinstance(data, bytes):
            return None
        sp = os.pathsep.join(p for p in sys.path if p.endswith("site-packages"))
        argv = argv or [getattr(sys, "_base_executable", sys.executable), "-I", WORKER, kind, sp]   # base exe: a venv python.exe is a launcher that starts a 2nd process
        env = {k: os.environ[k] for k in ENV_ALLOW if k in os.environ}
        job = None
        try:
            p = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env, shell=False,
                                 creationflags=CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP, close_fds=True)
        except OSError:
            return None
        try:
            job = self._job_handle(processes=1, memory=PARSE_MEMORY)
            _k.OpenProcess.restype = w.HANDLE
            _k.OpenProcess.argtypes = [w.DWORD, w.BOOL, w.DWORD]
            h = _k.OpenProcess(0x100 | 0x1, False, p.pid)   # SET_QUOTA | TERMINATE
            _k.AssignProcessToJobObject.argtypes = [w.HANDLE, w.HANDLE]
            _k.CloseHandle.argtypes = [w.HANDLE]
            ok = bool(h) and bool(_k.AssignProcessToJobObject(job, h))
            if h:
                _k.CloseHandle(h)
            if not ok:
                p.kill()
                return None
            out, _ = p.communicate(data, timeout=timeout)
            if len(out) > PARSE_OUT_MAX or p.returncode != 0:
                return None
            res = json.loads(out.decode("utf-8"))
            return res if isinstance(res, dict) else None
        except Exception:   # noqa: BLE001  timeout, bad JSON, broken pipe: fail closed
            return None
        finally:
            if p.poll() is None:
                p.kill()
            if job is not None:
                _k.CloseHandle.argtypes = [w.HANDLE]
                _k.CloseHandle(job)   # KILL_ON_JOB_CLOSE ends anything still in the job
                if job in self._jobs:
                    self._jobs.remove(job)

    def open_folder(self, path: str) -> bool:
        """Explorer window for a folder. The broker checked it is an allowed existing folder; startfile on a file would run it, so re-check here."""
        if not os.path.isdir(path):
            return False
        os.startfile(path)   # noqa: S606  ShellExecute 'open' on a directory = Explorer
        return True

    def open_url(self, url) -> bool:
        """Default browser for a plain https URL (the broker took it from policy `sites`; re-checked here, startfile on anything else would run it)."""
        if not (isinstance(url, str) and re.fullmatch(r"https://[a-z0-9.-]+/[A-Za-z0-9/_.-]*", url)):
            return False
        os.startfile(url)   # noqa: S606  ShellExecute 'open' on https = default browser
        return True

    def close(self) -> None:
        """Ends every child now (also what Windows does when this process dies)."""
        _k.CloseHandle.argtypes = [w.HANDLE]
        for job in self._jobs:
            _k.CloseHandle(job)
        self._jobs = []
