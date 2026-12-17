"""WER / CER for the M1 benchmark (pure Python). Text is NFC-normalised, lower-cased, punctuation (incl. the Bangla danda) removed."""
from __future__ import annotations

import unicodedata


def normalize(s: str) -> str:
    s = unicodedata.normalize("NFC", s).lower()
    # drop only punctuation/symbols (categories P*, S*): \w would also strip Bangla vowel signs (Mc/Mn)
    return " ".join("".join(" " if unicodedata.category(c)[0] in "PS" else c for c in s).split())


def _lev(a, b) -> int:
    prev = list(range(len(b) + 1))
    for i, x in enumerate(a, 1):
        cur = [i]
        for j, y in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (x != y)))
        prev = cur
    return prev[-1]


def wer(ref: str, hyp: str) -> float:
    r, h = normalize(ref).split(), normalize(hyp).split()
    return _lev(r, h) / len(r) if r else float(bool(h))


def cer(ref: str, hyp: str) -> float:
    r, h = normalize(ref), normalize(hyp)
    return _lev(r, h) / len(r) if r else float(bool(h))
