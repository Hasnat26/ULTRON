"""M-E slice 5: scripts\\memory-console.ps1 (the owner's Approve / Delete). Its pure functions are dot-sourced; the approval file it writes is
then fed to the real broker, so the console and the broker are proven to agree on the format. Written before the script."""
import hashlib
import json
import re
import subprocess
from pathlib import Path

import pytest
from conftest import request  # noqa: F401
from test_me_memory_broker import call, mb, propose, saved  # noqa: F401

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "memory-console.ps1"
BN = "র\u200d্যাংকিং ভালো"


def ps(body: str) -> list[str]:
    code = "[Console]::OutputEncoding=[Text.Encoding]::UTF8; . '" + str(SCRIPT) + "'; " + body
    r = subprocess.run(["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", code], capture_output=True, timeout=60)
    out = r.stdout.decode("utf-8", "replace")
    assert r.returncode == 0, r.stderr.decode("utf-8", "replace")
    return [x for x in out.splitlines() if x.strip()]


def test_script_parses():
    assert ps("$e=$null; [void][Management.Automation.Language.Parser]::ParseFile('%s',[ref]$null,[ref]$e); $e.Count" % SCRIPT)[-1] == "0"


@pytest.mark.parametrize("text", ["likes green tea", BN, "emoji \U0001F600 ok"])
def test_sha256_matches_python(text, tmp_path):
    f = tmp_path / "t.txt"
    f.write_text(text, encoding="utf-8")
    out = ps(f"$t=[IO.File]::ReadAllText('{f}',[Text.Encoding]::UTF8); Get-TextSha256 $t")
    assert out[-1] == hashlib.sha256(text.encode("utf-8")).hexdigest()


def test_console_approval_is_applied_by_the_real_broker(mb):
    propose(mb, BN)
    d, a = mb.broker.memory_dir, mb.broker.memory_approvals_dir
    out = ps(f"$p=Get-PendingNotes '{d}'; $p.Count; $p[0].Id; $p[0].Sha256; $p[0].Ok; New-ApprovalFile '{a}' $p[0].Id 'approve' $p[0].Sha256")
    assert out[0] == "1" and out[3] == "True"
    f = a / f"{out[1]}.approve"
    assert f.exists() and re.fullmatch(r"[0-9a-f]{64} [0-9a-f]{32}", f.read_text(encoding="ascii"))
    assert saved(mb) == []                                           # a file alone changes nothing until the broker sweeps
    call(mb, "memory.list", {})
    assert saved(mb) == [BN]


def test_console_delete_is_applied_by_the_real_broker(mb):
    from ultron.memory import store
    store.add(mb.broker.memory_dir, "forget this one")
    store.add(mb.broker.memory_dir, "keep this one")
    a = mb.broker.memory_approvals_dir
    out = ps(f"$s=Get-SavedNotes '{mb.broker.memory_dir}'; $s.Count; $x=$s | Where-Object {{ $_.Text -eq 'forget this one' }}; New-ApprovalFile '{a}' $x.Id 'delete' $x.Sha256")
    assert out[0] == "2"
    call(mb, "memory.list", {})
    assert saved(mb) == ["keep this one"]


def test_console_flags_a_tampered_pending_record(mb):
    propose(mb, "original")
    d = mb.broker.memory_dir
    f = next((d / "pending").glob("*.json"))
    rec = json.loads(f.read_text(encoding="utf-8"))
    rec["text"] = "changed"
    f.write_text(json.dumps(rec), encoding="utf-8")
    out = ps(f"$p=Get-PendingNotes '{d}'; $p[0].Ok")
    assert out[-1] == "False"                                        # the console recomputes the hash and refuses to offer Approve


def test_tidy_moves_only_consumed_files(mb):
    propose(mb, "to be applied")
    d, a = mb.broker.memory_dir, mb.broker.memory_approvals_dir
    ps(f"$p=Get-PendingNotes '{d}'; [void](New-ApprovalFile '{a}' $p[0].Id 'approve' $p[0].Sha256)")
    stray = a / ("a" * 12 + ".approve")
    stray.write_text("f" * 64 + " " + "e" * 32, encoding="ascii")        # never consumed: must stay
    call(mb, "memory.list", {})
    out = ps(f"Move-ConsumedApprovals '{a}' '{d}'")
    assert out[-1] == "1" and stray.exists() and len(list((a / "done").glob("*.approve"))) == 1


def test_emoji_note_survives_pending_json_and_the_console_hash(mb):
    text = "emoji \U0001F600 ok"
    propose(mb, text)
    d = mb.broker.memory_dir
    out = ps(f"$p=Get-PendingNotes '{d}'; $p[0].Ok; $p[0].Sha256")
    assert out == ["True", hashlib.sha256(text.encode("utf-8")).hexdigest()]
