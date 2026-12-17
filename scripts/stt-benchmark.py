"""M1 benchmark: scores workspace\\stt-test\\NN.wav against docs\\stt-test-sentences.md. Offline, in-process (no HTTP), small int8 CPU.

Run with the STT venv:  runtime\\python-stt\\Scripts\\python.exe scripts\\stt-benchmark.py [--only 01,02] [--model small] [--lang-hint]
Prints a table (id, lang, detected, WER, CER, real-time factor, text) and writes workspace\\stt-test\\results-<stamp>.csv.
RTF = transcribe seconds / audio seconds (lower is better; the model load time is reported separately). No network, no audio copied.
"""
from __future__ import annotations

import argparse
import csv
import ctypes
import datetime
import os
import re
import sys
import time
import wave
from ctypes import wintypes
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
os.environ["HF_HUB_OFFLINE"] = "1"
os.environ["HF_HOME"] = str(ROOT / "runtime" / "stt-models")
ROW = re.compile(r"^\|\s*(\d\d)\s*\|\s*(bn|en|mix)\s*\|\s*(.+?)\s*\|\s*$")


def peak_mb() -> float:
    class PMC(ctypes.Structure):
        _fields_ = [("cb", wintypes.DWORD), ("faults", wintypes.DWORD), ("peak", ctypes.c_size_t), ("ws", ctypes.c_size_t),
                    ("a", ctypes.c_size_t), ("b", ctypes.c_size_t), ("c", ctypes.c_size_t), ("d", ctypes.c_size_t), ("e", ctypes.c_size_t), ("f", ctypes.c_size_t)]
    pmc = PMC()
    pmc.cb = ctypes.sizeof(pmc)
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.GetCurrentProcess.restype = wintypes.HANDLE
    ps = ctypes.WinDLL("psapi", use_last_error=True)
    ps.GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.POINTER(PMC), wintypes.DWORD]
    ps.GetProcessMemoryInfo(k32.GetCurrentProcess(), ctypes.byref(pmc), pmc.cb)
    return pmc.peak / 1048576


def read_wav(p: Path):
    import numpy as np
    with wave.open(str(p), "rb") as w:
        if (w.getframerate(), w.getnchannels(), w.getsampwidth()) != (16000, 1, 2):
            raise ValueError(f"{p.name}: need 16 kHz mono 16-bit, got {w.getframerate()} Hz {w.getnchannels()} ch {8 * w.getsampwidth()}-bit")
        raw = w.readframes(w.getnframes())
    return np.frombuffer(raw, dtype="<i2").astype("float32") / 32768.0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", default="")
    ap.add_argument("--model", default="small")
    ap.add_argument("--lang-hint", action="store_true", help="pass bn/en as the language (default: auto-detect, like the service)")
    a = ap.parse_args()
    from ultron.stt.faster_whisper_engine import make_engine
    from ultron.stt.metrics import cer, wer
    from ultron.stt.service import find_model_dir

    refs = {m.group(1): (m.group(2), m.group(3)) for m in map(ROW.match, (ROOT / "docs" / "stt-test-sentences.md").read_text(encoding="utf-8").splitlines()) if m}
    wavdir = ROOT / "workspace" / "stt-test"
    only = {x for x in a.only.split(",") if x}
    ids = [i for i in sorted(refs) if (not only or i in only) and (wavdir / f"{i}.wav").is_file()]
    print(f"sentences in doc: {len(refs)}; wav found: {len(ids)}; missing: {sorted(set(refs) - set(ids)) if not only else '-'}")
    if not ids:
        return 1
    t0 = time.perf_counter()
    eng = make_engine(find_model_dir(str(ROOT / "runtime" / "stt-models"), a.model))
    load = time.perf_counter() - t0
    rows = []
    for i in ids:
        lang, ref = refs[i]
        audio = read_wav(wavdir / f"{i}.wav")
        dur = len(audio) / 16000
        t = time.perf_counter()
        r = eng.transcribe(audio, language=(lang if a.lang_hint and lang in ("bn", "en") else None))
        el = time.perf_counter() - t
        rows.append(dict(id=i, lang=lang, detected=r.info.language, wer=wer(ref, r.text), cer=cer(ref, r.text), dur=dur, secs=el, rtf=el / dur if dur else 0, hyp=r.text, ref=ref))
    print(f"\nmodel={a.model} int8 cpu, load {load:.1f} s, language={'hint' if a.lang_hint else 'auto'}")
    print(f"{'id':>2} {'lang':<3} {'det':<3} {'WER':>5} {'CER':>5} {'dur':>5} {'RTF':>5}  hypothesis  |  expected")
    for r in rows:
        print(f"{r['id']:>2} {r['lang']:<3} {str(r['detected']):<3} {r['wer']:5.2f} {r['cer']:5.2f} {r['dur']:5.1f} {r['rtf']:5.2f}  {r['hyp']}  |  {r['ref']}")
    print()
    for g in ("bn", "en", "mix", "all"):
        s = [r for r in rows if g == "all" or r["lang"] == g]
        if s:
            print(f"{g:>3}: n={len(s):2d}  mean WER {sum(r['wer'] for r in s) / len(s):.3f}  mean CER {sum(r['cer'] for r in s) / len(s):.3f}  mean RTF {sum(r['secs'] for r in s) / sum(r['dur'] for r in s):.2f}")
    print(f"peak working set {peak_mb():.0f} MB (whole process, incl. model)")
    out = wavdir / f"results-{datetime.datetime.now():%Y%m%d-%H%M%S}.csv"
    with open(out, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    print("csv:", out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
