"""Stage 1 S2: deterministic time parser (no model, no OS calls, injected clock). Written BEFORE the code (red)."""
from __future__ import annotations

import ast
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from ultron.todo import when as W

TZ = timezone(timedelta(hours=6))
NOW = datetime(2026, 12, 19, 10, 0, tzinfo=TZ)   # Saturday


def aware(n):
    return n.replace(tzinfo=TZ)


def p(s):
    return W.parse(s, NOW, aware)


def iso(w):
    return w.dt.strftime("%Y-%m-%d %H:%M")


@pytest.mark.parametrize("text,want,has", [
    ("at 9 tomorrow", "2026-12-20 09:00", True), ("tomorrow 9am", "2026-12-20 09:00", True), ("9:30pm", "2026-12-19 21:30", True),
    ("friday", "2026-12-25 00:00", False), ("in 2 hours", "2026-12-19 12:00", True), ("today 17:00", "2026-12-19 17:00", True),
    ("2026-12-31 08:15", "2026-12-31 08:15", True), ("tomorrow 3", "2026-12-20 15:00", True), ("tomorrow 12", "2026-12-20 12:00", True),
    ("13:00", "2026-12-19 13:00", True), ("  AT   9  Tomorrow ", "2026-12-20 09:00", True), ("tomorrow at 9 am", "2026-12-20 09:00", True),
    ("in 30 minutes", "2026-12-19 10:30", True), ("saturday 11", "2026-12-19 11:00", True), ("mon 8", "2026-12-21 08:00", True),
    ("2026-12-24", "2026-12-24 00:00", False), ("tomorrow", "2026-12-20 00:00", False), ("on friday at 5", "2026-12-25 17:00", True),
])
def test_parse(text, want, has):
    w = p(text)
    assert iso(w) == want and w.has_time is has and w.dt.tzinfo is not None


@pytest.mark.parametrize("text", ["later", "soon", "tonight", "", "   ", "৯", "at nine", "whenever you like"])
def test_vague_needs_a_time(text):
    with pytest.raises(W.WhenError) as e:
        p(text)
    assert e.value.code == "NEED_TIME"


def test_bare_time_that_already_passed_is_refused_not_moved():
    with pytest.raises(W.WhenError) as e:
        p("9")
    assert e.value.code == "PAST"
    with pytest.raises(W.WhenError) as e:
        p("2026-12-18")
    assert e.value.code == "PAST"


@pytest.mark.parametrize("text", ["13pm", "25:00", "9:60", "2026-02-30", "in 0 hours", "in 400 days", "0pm", "tomorrow 24:00"])
def test_impossible_is_invalid(text):
    with pytest.raises(W.WhenError) as e:
        p(text)
    assert e.value.code == "INVALID"


def test_dst_gap_is_refused():
    def gap(n):   # the wall time does not exist: the clock jumps an hour
        return (n + timedelta(hours=1)).replace(tzinfo=TZ)
    with pytest.raises(W.WhenError) as e:
        W.parse("tomorrow 9am", NOW, gap)
    assert e.value.code == "GAP"


def test_split_tail_takes_the_longest_time_suffix():
    assert W.split_tail("call mum at 9 tomorrow", NOW, aware)[0] == "call mum"
    text, w = W.split_tail("call mum at 9 tomorrow", NOW, aware)
    assert iso(w) == "2026-12-20 09:00"
    assert W.split_tail("stretch 5pm", NOW, aware)[0] == "stretch"


def test_split_tail_without_a_time_needs_one():
    with pytest.raises(W.WhenError) as e:
        W.split_tail("buy 3 apples", NOW, aware)
    assert e.value.code == "NEED_TIME"
    with pytest.raises(W.WhenError) as e:
        W.split_tail("at 9 tomorrow", NOW, aware)   # nothing left for the text
    assert e.value.code == "NEED_TIME"


def test_fmt_uses_fixed_names_not_the_locale():
    assert W.fmt(p("at 9 tomorrow").dt) == "Sun 20 Dec 2026 09:00"
    assert W.fmt_date(p("friday").dt) == "Fri 25 Dec 2026"


def test_module_has_no_os_network_or_model_imports():
    tree = ast.parse((Path(__file__).resolve().parents[2] / "src" / "ultron" / "todo" / "when.py").read_text(encoding="utf-8"))
    names = {a.name.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
    names |= {n.module.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module}
    assert not names & {"os", "socket", "subprocess", "urllib", "http", "requests", "ultron"}, names


@pytest.mark.parametrize("rest", ["buy 5", "read chapter 12", "take 3 pills", "call mum"])
def test_split_tail_does_not_read_a_bare_number_as_a_time(rest):
    with pytest.raises(W.WhenError) as e:
        W.split_tail(rest, NOW, aware)
    assert e.value.code == "NEED_TIME"


def test_split_tail_day_only_tail_has_no_time_so_the_caller_asks():
    text, w = W.split_tail("buy 2 tomorrow", NOW, aware)
    assert text == "buy 2" and w.has_time is False


def test_split_tail_bare_number_is_a_time_only_after_at():
    text, w = W.split_tail("call mum at 5", NOW, aware)
    assert text == "call mum" and iso(w) == "2026-12-19 17:00"


@pytest.mark.parametrize("rest,code", [("pay x 2028-01-01 at 5pm", "INVALID"), ("pay x at 8am today", "PAST"), ("call at 9:60", "INVALID")])
def test_split_tail_reports_a_wrong_time_instead_of_dropping_it(rest, code):
    with pytest.raises(W.WhenError) as e:
        W.split_tail(rest, NOW, aware)
    assert e.value.code == code


@pytest.mark.parametrize("rest,want", [("stretch in 2 hours", "2026-12-19 12:00"), ("stretch in 30 minutes", "2026-12-19 10:30"), ("stretch in 3 days", "2026-12-22 10:00")])
def test_split_tail_in_n_units(rest, want):
    text, w = W.split_tail(rest, NOW, aware)
    assert text == "stretch" and iso(w) == want


def test_split_tail_bare_number_check_comes_before_the_past_check():
    late = datetime(2026, 12, 19, 18, 0, tzinfo=TZ)
    text, w = W.split_tail("buy 5 today", late, aware)   # not "5 today" as 05:00 (PAST): only the day is read, so the caller asks for a time
    assert text == "buy 5" and w.has_time is False
