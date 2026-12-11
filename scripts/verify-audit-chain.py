r"""ULTRON audit hash-chain verifier (SEC-06; DL-061). Read-only: never writes the audit files or the chain state.

  python -I scripts\verify-audit-chain.py [--audit-dir D:\ULTRON\runtime\audit] [--state D:\ULTRON\runtime\state\audit-chain.json]
                                           [--anchor D:\ULTRON\logs\audit-anchor.json] [--update-anchor]
Output: one line per finding 'LEVEL CODE file:line seq detail', then 'RESULT PASS|FAIL|INCOMPLETE|UNKNOWN'.
Exit codes: 0 PASS, 1 FAIL (tampering or inconsistency), 2 INCOMPLETE (nothing wrong found, but something cannot be ruled out), 3 UNKNOWN (I/O trouble).
--update-anchor writes the anchor file (owner-only location, e.g. logs\) ONLY after a check with no FAIL/UNKNOWN whose only open point is a missing anchor
or which already PASSED; it then re-verifies against the new anchor and reports that result.
"""
import argparse
import datetime as dt
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from ultron.audit_chain import verify  # noqa: E402


def _print(rep) -> None:
    for x in rep.findings:
        print(f"{x['level']} {x['code']} {x['file']}:{x['line']} seq={x['seq']} {x['detail']}")
    print(f"RESULT {rep.result}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--audit-dir", default=r"D:\ULTRON\runtime\audit")
    ap.add_argument("--state", default=r"D:\ULTRON\runtime\state\audit-chain.json")
    ap.add_argument("--anchor", default=r"D:\ULTRON\logs\audit-anchor.json")
    ap.add_argument("--update-anchor", action="store_true")
    a = ap.parse_args()
    d = Path(a.audit_dir)
    files = sorted(d.glob("audit-*.jsonl")) if d.is_dir() else []
    if not files:
        print(f"UNKNOWN NO_AUDIT_FILES {d}:0 seq=None no audit-*.jsonl files found")
        print("RESULT UNKNOWN")
        return 3
    rep = verify(files, a.state, a.anchor)
    if a.update_anchor:
        codes_open = {x["code"] for x in rep.findings if x["level"] in ("INCOMPLETE", "FAIL", "UNKNOWN")}
        if rep.last is not None and (rep.result == "PASS" or codes_open == {"NO_ANCHOR"}):
            seq, h, aid = rep.last
            tmp = Path(a.anchor + ".tmp")
            tmp.write_text(json.dumps({"seq": seq, "hash": h, "audit_id": aid, "file": str(files[-1]),
                                       "verified_at": dt.datetime.now(dt.timezone.utc).isoformat()}), encoding="utf-8")
            os.replace(tmp, a.anchor)
            print(f"INFO ANCHOR_UPDATED {a.anchor}:0 seq={seq} anchor now at seq {seq}")
            rep = verify(files, a.state, a.anchor)
        else:
            print("INFO ANCHOR_NOT_UPDATED :0 seq=None the check did not pass; the anchor was left as it was")
    _print(rep)
    return rep.exit_code


if __name__ == "__main__":
    sys.exit(main())
