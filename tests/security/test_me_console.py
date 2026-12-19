"""M-E (charter v1.4): scripts\\memory-console.ps1 (the owner's delete / restore / purge). Its pure functions are dot-sourced; the approval file it
writes is then fed to the real broker, so the console and the broker are proven to agree on the format. Written before the script."""
import hashlib
import re
import subprocess
from pathlib import Path

import pytest
from conftest import request  # noqa: F401
from test_me_memory_broker import call, mb, saved  # noqa: F401

from ultron.memory import store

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


def test_console_delete_is_applied_by_the_real_broker(mb):
    store.add(mb.broker.memory_dir, "forget this one")
    store.add(mb.broker.memory_dir, "keep this one")
    a = mb.broker.memory_approvals_dir
    out = ps(f"$s=Get-SavedNotes '{mb.broker.memory_dir}'; $s.Count; $x=$s | Where-Object {{ $_.Text -eq 'forget this one' }}; New-ApprovalFile '{a}' $x.Id 'delete' $x.Sha256")
    assert out[0] == "2"
    f = next(a.glob("*.delete"))
    assert re.fullmatch(r"[0-9a-f]{64} [0-9a-f]{32}", f.read_text(encoding="ascii"))
    assert saved(mb) == ["forget this one", "keep this one"]         # a file alone changes nothing until the broker sweeps
    call(mb, "memory.list", {})
    assert saved(mb) == ["keep this one"]


@pytest.mark.parametrize("kind", ["restore", "purge"])
def test_console_restore_and_purge_are_applied_by_the_real_broker(mb, kind):
    d, a = mb.broker.memory_dir, mb.broker.memory_approvals_dir
    e = store.add(d, BN)
    call(mb, "memory.forget", {"id": e["id"]})
    out = ps(f"$t=Get-TrashNotes '{d}'; $t.Count; $t[0].Text; $t[0].Ok; New-ApprovalFile '{a}' $t[0].Id '{kind}' $t[0].Sha256")
    assert out[0] == "1" and out[1] == BN and out[2] == "True"
    call(mb, "memory.list", {})
    assert (saved(mb) == [BN]) if kind == "restore" else (saved(mb) == [])
    assert store.trash_entries(d) == []


def test_the_console_cannot_write_an_approve_kind_any_more():
    with pytest.raises(AssertionError):
        ps("New-ApprovalFile 'C:\\nowhere' ('a'*12) 'approve' ('a'*64)")


def test_tidy_moves_only_consumed_files(mb):
    d, a = mb.broker.memory_dir, mb.broker.memory_approvals_dir
    store.add(d, "to be deleted")
    ps(f"$s=Get-SavedNotes '{d}'; [void](New-ApprovalFile '{a}' $s[0].Id 'delete' $s[0].Sha256)")
    stray = a / ("a" * 12 + ".purge")
    stray.write_text("f" * 64 + " " + "e" * 32, encoding="ascii")        # never consumed: must stay
    call(mb, "memory.list", {})
    out = ps(f"Move-ConsumedApprovals '{a}' '{d}'")
    assert out[-1] == "1" and stray.exists() and len(list((a / "done").glob("*.delete"))) == 1
