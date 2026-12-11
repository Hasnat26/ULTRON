"""SEC-06 audit hash chain and its verifier (G0 open item; DL-048 verdicts C/D 'detected, not blocked').

Written BEFORE src/ultron/audit_chain.py and scripts/verify-audit-chain.py exist (red). Interface fixed by these tests:

    encode_record(record, seq, prev, genesis=False) -> (line_bytes_with_newline, hash_hex)
    AuditChain(state_path, lock_path=None).append(audit_path, record) -> bool      (False = caller must deny E_AUDIT_UNAVAILABLE)
    verify(files, state_path=None, anchor_path=None) -> Report(.findings [{level, code, file, line, seq}], .result, .exit_code)
    scripts/verify-audit-chain.py --audit-dir D --state S --anchor A [--update-anchor]   exit 0 PASS, 1 FAIL, 2 INCOMPLETE, 3 UNKNOWN

A test passes only if the tamper is DETECTED by the verifier (or the write path failed closed); no network, no accounts, fixtures under tmp_path.
"""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

from ultron import audit_chain as ac
from ultron.audit_chain import AuditChain, ChainStateError, encode_record, verify

from conftest import request  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
CLI = ROOT / "scripts" / "verify-audit-chain.py"
ZERO = "0" * 64


def rec(i, kind="call"):
    return {"type": kind, "audit_id": f"id{i}", "ts": f"2026-12-11T00:00:{i % 60:02d}+00:00", "decision": "allow", "call_id": f"c{i}"}


def make_chain(tmp_path, n=5, day="2026-12-11", with_state=True, name=None):
    audit = tmp_path / "audit"
    audit.mkdir(parents=True, exist_ok=True)
    state = tmp_path / "state" / "audit-chain.json"
    state.parent.mkdir(parents=True, exist_ok=True)
    chain = AuditChain(state, tmp_path / "state" / "audit-chain.lock")
    f = audit / (name or f"audit-{day}.jsonl")
    assert chain.append(f, rec(0, "broker_start")) is True
    for i in range(1, n):
        assert chain.append(f, rec(i)) is True
    chain.close()
    return f, state, chain


def codes(report):
    return [x["code"] for x in report.findings]


def lines(f):
    return f.read_bytes().split(b"\n")[:-1]


def put(f, ls):
    f.write_bytes(b"\n".join(ls) + b"\n")


# --- known answer: computed with plain hashlib/json from the spec, NOT with the code under test ------------------------------------------------
def test_known_answer_vector_independent_of_the_implementation():
    r = {"type": "broker_start", "audit_id": "a1", "ts": "2026-12-11T00:00:00+00:00", "decision": "allow"}
    line, h = encode_record(r, 0, ZERO, genesis=True)
    body = ('{"type": "broker_start", "audit_id": "a1", "ts": "2026-12-11T00:00:00+00:00", "decision": "allow", '
            '"chain": {"v": 1, "seq": 0, "prev": "' + ZERO + '", "genesis": true}}')
    expect = "ac665112cd970115707ce0da991c189ab6bc2d5c1340fe248ee0ab98f664157b"
    assert hashlib.sha256((ZERO + "\n" + body).encode()).hexdigest() == expect   # the vector itself is stdlib-only
    assert h == expect
    assert line == (body[:-1] + ',"hash":"' + expect + '"}\n').encode()


def test_encode_refuses_records_that_already_carry_chain_fields():
    for bad in ({"chain": {}}, {"hash": "x"}):
        with pytest.raises(ValueError):
            encode_record({"type": "x", **bad}, 1, ZERO)


# --- clean chains pass -----------------------------------------------------------------------------------------------------------------------
def test_clean_single_file_chain_without_anchor_is_incomplete_not_pass(tmp_path):
    f, state, _ = make_chain(tmp_path)
    rep = verify([f], state, tmp_path / "anchor.json")
    assert rep.result == "INCOMPLETE" and rep.exit_code == 2 and "NO_ANCHOR" in codes(rep)
    assert not [x for x in rep.findings if x["level"] == "FAIL"]


def test_clean_chain_with_matching_anchor_passes(tmp_path):
    f, state, _ = make_chain(tmp_path)
    anchor = tmp_path / "anchor.json"
    ls = lines(f)
    last = json.loads(ls[-1])
    anchor.write_text(json.dumps({"seq": 4, "hash": last["hash"], "audit_id": last["audit_id"]}))
    rep = verify([f], state, anchor)
    assert rep.result == "PASS" and rep.exit_code == 0, rep.findings


def test_multi_day_chain_links_across_files_and_passes(tmp_path):
    f1, state, chain = make_chain(tmp_path, 3, "2026-12-11")
    chain2 = AuditChain(state, tmp_path / "state" / "audit-chain.lock")
    f2 = tmp_path / "audit" / "audit-2026-12-12.jsonl"
    assert chain2.append(f2, rec(10, "broker_start")) is True
    assert chain2.append(f2, rec(11)) is True
    chain2.close()
    last = json.loads(lines(f2)[-1])
    anchor = tmp_path / "anchor.json"
    anchor.write_text(json.dumps({"seq": last["chain"]["seq"], "hash": last["hash"]}))
    rep = verify([f1, f2], state, anchor)
    assert rep.result == "PASS", rep.findings
    first_of_day2 = json.loads(lines(f2)[0])
    assert first_of_day2["chain"]["prev"] == json.loads(lines(f1)[-1])["hash"] and first_of_day2["chain"]["seq"] == 3


def test_legacy_unchained_prefix_is_info_not_failure(tmp_path):
    f, state, _ = make_chain(tmp_path)
    legacy = [json.dumps(rec(100 + i)).encode() for i in range(3)]
    put(f, legacy + lines(f))
    rep = verify([f], state, tmp_path / "anchor.json")
    assert "LEGACY" in codes(rep) and not [x for x in rep.findings if x["level"] == "FAIL"]


# --- tamper cases are DETECTED --------------------------------------------------------------------------------------------------------------
def test_edited_record_is_hash_mismatch(tmp_path):
    f, state, _ = make_chain(tmp_path)
    ls = lines(f)
    ls[2] = ls[2].replace(b'"decision": "allow"', b'"decision": "deny "')
    put(f, ls)
    rep = verify([f], state, None)
    assert rep.exit_code == 1 and "HASH_MISMATCH" in codes(rep)


def test_edited_byte_in_hash_field_is_detected(tmp_path):
    f, state, _ = make_chain(tmp_path)
    ls = lines(f)
    ls[3] = ls[3][:-4] + (b"0" if ls[3][-4:-3] != b"0" else b"1") + ls[3][-3:]
    put(f, ls)
    assert verify([f], state, None).exit_code == 1


def test_deleted_middle_record_is_seq_gap_and_prev_mismatch(tmp_path):
    f, state, _ = make_chain(tmp_path)
    ls = lines(f)
    del ls[2]
    put(f, ls)
    rep = verify([f], state, None)
    assert rep.exit_code == 1 and "SEQ_GAP" in codes(rep)


def test_reordered_lines_are_detected(tmp_path):
    f, state, _ = make_chain(tmp_path)
    ls = lines(f)
    ls[2], ls[3] = ls[3], ls[2]
    put(f, ls)
    rep = verify([f], state, None)
    assert rep.exit_code == 1 and ({"REORDERED", "SEQ_GAP", "PREV_MISMATCH"} & set(codes(rep)))


def test_truncated_tail_is_state_ahead(tmp_path):
    f, state, _ = make_chain(tmp_path)
    ls = lines(f)
    put(f, ls[:-2])
    rep = verify([f], state, None)
    assert rep.exit_code == 1 and "STATE_AHEAD" in codes(rep)


def test_truncated_tail_with_anchor_is_anchor_missing(tmp_path):
    f, state, _ = make_chain(tmp_path)
    ls = lines(f)
    last = json.loads(ls[-1])
    anchor = tmp_path / "anchor.json"
    anchor.write_text(json.dumps({"seq": 4, "hash": last["hash"]}))
    put(f, ls[:-2])
    state.unlink()
    rep = verify([f], state, anchor)
    assert rep.exit_code == 1 and "ANCHOR_MISSING" in codes(rep)


def test_anchor_with_other_hash_at_same_seq_is_anchor_mismatch(tmp_path):
    f, state, _ = make_chain(tmp_path)
    anchor = tmp_path / "anchor.json"
    anchor.write_text(json.dumps({"seq": 2, "hash": "f" * 64}))
    rep = verify([f], state, anchor)
    assert rep.exit_code == 1 and "ANCHOR_MISMATCH" in codes(rep)


def test_forged_appended_record_without_the_head_is_prev_mismatch(tmp_path):
    f, state, _ = make_chain(tmp_path)
    forged, _h = encode_record(rec(99), 5, "a" * 64)
    with open(f, "ab") as fh:
        fh.write(forged)
    rep = verify([f], state, None)
    assert rep.exit_code == 1 and "PREV_MISMATCH" in codes(rep)


def test_deleted_middle_day_file_is_seq_gap(tmp_path):
    f1, state, _ = make_chain(tmp_path, 3, "2026-12-10")
    chain = AuditChain(state, tmp_path / "state" / "audit-chain.lock")
    f2 = tmp_path / "audit" / "audit-2026-12-11.jsonl"
    chain.append(f2, rec(20))
    chain.close()
    chain = AuditChain(state, tmp_path / "state" / "audit-chain.lock")
    f3 = tmp_path / "audit" / "audit-2026-12-12.jsonl"
    chain.append(f3, rec(30))
    chain.close()
    f2.unlink()
    rep = verify([f1, f3], state, None)
    assert rep.exit_code == 1 and "SEQ_GAP" in codes(rep)


def test_unchained_line_after_the_chain_started_is_a_failure(tmp_path):
    f, state, _ = make_chain(tmp_path)
    ls = lines(f)
    ls.insert(3, json.dumps(rec(77)).encode())
    put(f, ls)
    rep = verify([f], state, None)
    assert rep.exit_code == 1 and "UNCHAINED" in codes(rep)


def test_malformed_and_duplicate_key_lines_fail(tmp_path):
    f, state, _ = make_chain(tmp_path)
    ls = lines(f)
    ls[1] = b"{not json"
    put(f, ls)
    assert "MALFORMED" in codes(verify([f], state, None))
    f2, state2, _ = make_chain(tmp_path / "b")
    l2 = lines(f2)
    l2[1] = l2[1].replace(b'"decision": "allow"', b'"decision": "allow", "decision": "deny"', 1)
    put(f2, l2)
    r2 = verify([f2], state2, None)
    assert r2.exit_code == 1 and ({"MALFORMED", "HASH_MISMATCH"} & set(codes(r2)))


def test_line_without_the_hash_suffix_is_malformed(tmp_path):
    f, state, _ = make_chain(tmp_path)
    ls = lines(f)
    j = json.loads(ls[2]); del j["hash"]
    ls[2] = json.dumps(j).encode()
    put(f, ls)
    rep = verify([f], state, None)
    assert rep.exit_code == 1 and ({"MALFORMED", "UNCHAINED"} & set(codes(rep)))


def test_second_genesis_is_chain_reset(tmp_path):
    f, state, _ = make_chain(tmp_path)
    again, _h = encode_record(rec(50, "broker_start"), 0, ZERO, genesis=True)
    with open(f, "ab") as fh:
        fh.write(again)
    rep = verify([f], state, None)
    assert rep.exit_code == 1 and "CHAIN_RESET" in codes(rep)


def test_clock_going_backwards_is_only_a_warning(tmp_path):
    f, state, chain = make_chain(tmp_path, 2)
    c2 = AuditChain(state, tmp_path / "state" / "audit-chain.lock")
    r = rec(3); r["ts"] = "2026-12-10T00:00:00+00:00"
    assert c2.append(f, r) is True
    c2.close()
    rep = verify([f], state, None)
    assert "CLOCK_SKEW" in codes(rep) and not [x for x in rep.findings if x["level"] == "FAIL"]


def test_missing_state_is_incomplete_and_unreadable_files_are_unknown(tmp_path):
    f, state, _ = make_chain(tmp_path)
    state.unlink()
    rep = verify([f], state, None)
    assert rep.exit_code in (2, 1) and "NO_STATE" in codes(rep)
    assert verify([tmp_path / "audit" / "nope.jsonl"], state, None).exit_code == 3


# --- write path: fail closed, restart, lock -------------------------------------------------------------------------------------------------
def test_state_write_failure_makes_append_fail(tmp_path, monkeypatch):
    audit = tmp_path / "audit"; audit.mkdir()
    st = tmp_path / "state"; st.mkdir()
    chain = AuditChain(st / "audit-chain.json", st / "audit-chain.lock")
    assert chain.append(audit / "audit-2026-12-11.jsonl", rec(0, "broker_start")) is True
    monkeypatch.setattr(ac.os, "replace", lambda *a, **k: (_ for _ in ()).throw(OSError("disk")))
    assert chain.append(audit / "audit-2026-12-11.jsonl", rec(1)) is False
    chain.close()


def test_line_write_failure_makes_append_fail_and_keeps_the_head(tmp_path, monkeypatch):
    audit = tmp_path / "audit"; audit.mkdir()
    st = tmp_path / "state"; st.mkdir()
    chain = AuditChain(st / "audit-chain.json", st / "audit-chain.lock")
    f = audit / "audit-2026-12-11.jsonl"
    assert chain.append(f, rec(0, "broker_start")) is True
    head = chain.head
    monkeypatch.setattr(ac.broker_audit, "append_bytes", lambda p, d: False)
    assert chain.append(f, rec(1)) is False
    assert chain.head == head
    chain.close()


def test_restart_continues_the_chain_from_the_state_file(tmp_path):
    f, state, chain = make_chain(tmp_path, 3)
    c2 = AuditChain(state, tmp_path / "state" / "audit-chain.lock")
    assert c2.head[0] == 2
    assert c2.append(f, rec(40, "broker_start")) is True
    c2.close()
    last = json.loads(lines(f)[-1])
    assert last["chain"]["seq"] == 3 and last["chain"]["prev"] == json.loads(lines(f)[-2])["hash"]


def test_crash_between_append_and_state_write_is_a_restart_fork_not_a_pass(tmp_path):
    f, state, _ = make_chain(tmp_path, 4)
    saved = json.loads(state.read_text())
    prev_line = json.loads(lines(f)[-2])
    state.write_text(json.dumps({"seq": 2, "hash": prev_line["hash"], "audit_id": prev_line["audit_id"]}))   # state one record behind
    c2 = AuditChain(state, tmp_path / "state" / "audit-chain.lock")
    assert c2.append(f, rec(41, "broker_start")) is True
    c2.close()
    rep = verify([f], state, None)
    assert rep.exit_code == 2 and "RESTART_FORK" in codes(rep), rep.findings
    assert saved["seq"] == 3


def test_corrupt_state_refuses_to_start(tmp_path):
    st = tmp_path / "state"; st.mkdir()
    (st / "audit-chain.json").write_text("{not json")
    with pytest.raises(ChainStateError):
        AuditChain(st / "audit-chain.json", st / "audit-chain.lock")
    (st / "audit-chain.json").write_text(json.dumps({"seq": "x", "hash": "short"}))
    with pytest.raises(ChainStateError):
        AuditChain(st / "audit-chain.json", st / "audit-chain.lock")


def test_a_second_writer_on_the_same_lock_fails(tmp_path):
    st = tmp_path / "state"; st.mkdir()
    a = AuditChain(st / "audit-chain.json", st / "audit-chain.lock")
    with pytest.raises(ChainStateError):
        AuditChain(st / "audit-chain.json", st / "audit-chain.lock")
    a.close()
    AuditChain(st / "audit-chain.json", st / "audit-chain.lock").close()


# --- the verifier script --------------------------------------------------------------------------------------------------------------------------
def run_cli(*args):
    p = subprocess.run([sys.executable, "-I", str(CLI), *map(str, args)], capture_output=True, text=True, timeout=60)
    return p.returncode, p.stdout


def test_cli_exit_codes_and_result_line(tmp_path):
    f, state, _ = make_chain(tmp_path)
    anchor = tmp_path / "anchor.json"
    rc, out = run_cli("--audit-dir", f.parent, "--state", state, "--anchor", anchor)
    assert rc == 2 and "RESULT INCOMPLETE" in out and "NO_ANCHOR" in out
    rc, out = run_cli("--audit-dir", f.parent, "--state", state, "--anchor", anchor, "--update-anchor")
    assert rc == 0 and "RESULT PASS" in out and anchor.exists()
    rc, out = run_cli("--audit-dir", f.parent, "--state", state, "--anchor", anchor)
    assert rc == 0 and "RESULT PASS" in out
    ls = lines(f); ls[2] = ls[2].replace(b"allow", b"deny ", 1); put(f, ls)
    rc, out = run_cli("--audit-dir", f.parent, "--state", state, "--anchor", anchor)
    assert rc == 1 and "RESULT FAIL" in out and "HASH_MISMATCH" in out


def test_cli_never_updates_the_anchor_after_a_failure_and_never_writes_audit_or_state(tmp_path):
    f, state, _ = make_chain(tmp_path)
    ls = lines(f); ls[2] = ls[2].replace(b"allow", b"deny ", 1); put(f, ls)
    anchor = tmp_path / "anchor.json"
    before = (f.read_bytes(), state.read_bytes())
    rc, _out = run_cli("--audit-dir", f.parent, "--state", state, "--anchor", anchor, "--update-anchor")
    assert rc == 1 and not anchor.exists()
    assert (f.read_bytes(), state.read_bytes()) == before


def test_cli_with_no_audit_files_is_unknown_not_pass(tmp_path):
    (tmp_path / "audit").mkdir()
    rc, out = run_cli("--audit-dir", tmp_path / "audit", "--state", tmp_path / "s.json", "--anchor", tmp_path / "a.json")
    assert rc == 3 and "RESULT UNKNOWN" in out


# --- wired into the real Broker ---------------------------------------------------------------------------------------------------------------
def _broker_with_chain(tmp_path):
    from ultron.broker import Broker
    ws = tmp_path / "workspace"; ws.mkdir()
    (tmp_path / "audit").mkdir(); (tmp_path / "state").mkdir()
    af = tmp_path / "audit" / "audit-2026-12-11.jsonl"
    b = Broker(ws, af, tmp_path / "KILL", [])
    b.audit_chain = AuditChain(tmp_path / "state" / "audit-chain.json", tmp_path / "state" / "audit-chain.lock")
    return b, ws, af


def test_real_broker_writes_chained_records_that_verify(tmp_path):
    b, ws, af = _broker_with_chain(tmp_path)
    assert b.append_audit(rec(0, "broker_start")) is True
    for i in range(3):
        r = b.handle(request("fs.create", {"path": str(ws / f"f{i}.txt"), "content": "a"}))
        assert r["decision"] == "allow", r
    b.audit_chain.close()
    rep = verify([af], tmp_path / "state" / "audit-chain.json", None)
    assert not [x for x in rep.findings if x["level"] == "FAIL"], rep.findings
    assert len(lines(af)) == 4 and all(b'"chain"' in ln for ln in lines(af))


def test_real_broker_denies_and_executes_nothing_when_the_chain_cannot_be_written(tmp_path, monkeypatch):
    b, ws, af = _broker_with_chain(tmp_path)
    assert b.append_audit(rec(0, "broker_start")) is True
    monkeypatch.setattr(ac.os, "replace", lambda *a, **k: (_ for _ in ()).throw(OSError("disk")))
    target = ws / "should_not_exist.txt"
    r = b.handle(request("fs.create", {"path": str(target), "content": "x"}))
    assert r["decision"] == "deny" and r["reason_code"] == "E_AUDIT_UNAVAILABLE"
    assert not target.exists()
    b.audit_chain.close()


# --- wired into the service startup (broker_service) --------------------------------------------------------------------------------------
def test_service_with_runtime_state_writes_a_chained_broker_start_and_releases_the_lock(tmp_path):
    from test_s53_service import Rec, run
    r = Rec(tmp_path)
    (tmp_path / "runtime" / "state").mkdir(parents=True)
    assert run(r) == 0
    af = tmp_path / "runtime" / "audit" / "audit-2026-12-11.jsonl"
    first = json.loads(lines(af)[0])
    assert first["type"] == "broker_start" and first["audit_chain"] == "on" and first["chain"]["seq"] == 0 and first["chain"]["genesis"] is True
    assert r.records == []   # the plain appender was not used
    rep = verify([af], tmp_path / "runtime" / "state" / "audit-chain.json", None)
    assert not [x for x in rep.findings if x["level"] == "FAIL"], rep.findings
    AuditChain(tmp_path / "runtime" / "state" / "audit-chain.json", tmp_path / "runtime" / "state" / "audit-chain.lock").close()


def test_service_without_runtime_state_is_unchained_and_says_so(tmp_path):
    from test_s53_service import Rec, run
    r = Rec(tmp_path)
    assert run(r) == 0
    assert r.records[0]["audit_chain"] == "off" and "audit chain OFF" in r.err.getvalue()


def test_service_refuses_to_start_on_a_corrupt_chain_state(tmp_path):
    from test_s53_service import Rec, run
    r = Rec(tmp_path)
    st = tmp_path / "runtime" / "state"; st.mkdir(parents=True)
    (st / "audit-chain.json").write_text("{broken")
    assert run(r) == 2
    assert "STARTUP FAIL audit_chain" in r.err.getvalue() and "pipe" not in r.calls


# --- verifier QC round 1 (DL-061): state lag, loose fork rule, writer latch ---------------------------------------------------------------
def test_state_more_than_one_behind_is_a_failure_not_info(tmp_path):
    f, state, _ = make_chain(tmp_path, 6)
    old = json.loads(lines(f)[2])
    state.write_text(json.dumps({"seq": 2, "hash": old["hash"], "audit_id": old["audit_id"]}))
    rep = verify([f], state, None)
    assert rep.exit_code == 1 and "STATE_LAG" in codes(rep)


def test_state_hash_that_is_not_the_recorded_hash_is_a_failure(tmp_path):
    f, state, _ = make_chain(tmp_path, 4)
    state.write_text(json.dumps({"seq": 2, "hash": "e" * 64}))
    assert verify([f], state, None).exit_code == 1


def test_forged_valid_appended_records_by_a_reader_are_caught_by_the_state(tmp_path):
    f, state, _ = make_chain(tmp_path, 3)
    last = json.loads(lines(f)[-1])
    prev, seq = last["hash"], last["chain"]["seq"] + 1
    with open(f, "ab") as fh:
        for k in range(3):
            line, prev = encode_record(rec(60 + k), seq + k, prev)
            fh.write(line)
    rep = verify([f], state, None)
    assert rep.exit_code == 1 and "STATE_LAG" in codes(rep)


def test_rolled_back_state_then_restart_is_a_failure_not_a_fork(tmp_path):
    f, state, _ = make_chain(tmp_path, 6)
    old = json.loads(lines(f)[2])
    state.write_text(json.dumps({"seq": 2, "hash": old["hash"], "audit_id": old["audit_id"]}))
    c2 = AuditChain(state, tmp_path / "state" / "audit-chain.lock")
    assert c2.append(f, rec(70, "broker_start")) is True
    c2.close()
    rep = verify([f], state, None)
    assert rep.exit_code == 1 and "RESTART_FORK" not in codes(rep)


def test_exact_duplicate_of_a_broker_start_line_is_duplicate_seq(tmp_path):
    f, state, _ = make_chain(tmp_path, 3)
    ls = lines(f)
    with open(f, "ab") as fh:
        fh.write(ls[0] + b"\n")
    rep = verify([f], state, None)
    assert rep.exit_code == 1 and "RESTART_FORK" not in codes(rep)


def test_chain_latches_closed_after_a_state_write_failure(tmp_path, monkeypatch):
    audit = tmp_path / "audit"; audit.mkdir()
    st = tmp_path / "state"; st.mkdir()
    chain = AuditChain(st / "audit-chain.json", st / "audit-chain.lock")
    f = audit / "audit-2026-12-11.jsonl"
    assert chain.append(f, rec(0, "broker_start")) is True
    real = ac.os.replace
    monkeypatch.setattr(ac.os, "replace", lambda *a, **k: (_ for _ in ()).throw(OSError("disk")))
    assert chain.append(f, rec(1)) is False
    monkeypatch.setattr(ac.os, "replace", real)
    n = len(lines(f))
    assert chain.append(f, rec(2)) is False and len(lines(f)) == n   # no more lines until the broker is restarted
    chain.close()


def test_bom_crlf_and_newest_file_deleted_without_state_never_pass(tmp_path):
    f, state, _ = make_chain(tmp_path, 3)
    f.write_bytes(b"\xef\xbb\xbf" + f.read_bytes())
    assert verify([f], state, None).exit_code == 1
    f2, state2, _ = make_chain(tmp_path / "c", 3)
    state2.unlink(); f2.unlink()
    f3 = tmp_path / "c" / "audit" / "audit-2026-12-12.jsonl"
    f3.write_bytes(b"")
    assert verify([f3], state2, tmp_path / "none.json").exit_code in (2, 3)
