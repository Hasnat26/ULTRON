"""Stage 1 S2: deterministic time parser for tasks and reminders (charter v1.5). Pure: no model, no OS, no clock of its own. The caller passes `now`
(an aware datetime) and `to_aware` (naive local wall time -> aware); both are injected so tests are exact. English only, ASCII digits only.
A vague or missing time raises NEED_TIME and nothing is stored; a past time is refused, never moved to tomorrow."""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import date, datetime, time, timedelta

DAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
_DAY_NAMES = {"monday": 0, "tuesday": 1, "wednesday": 2, "thursday": 3, "friday": 4, "saturday": 5, "sunday": 6}
_DAY_NAMES |= {n: i for i, n in enumerate(DAYS)}
MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
HORIZON = timedelta(days=366)
_IN = re.compile(r"in ([0-9]{1,4}) (min|mins|minute|minutes|hour|hours|day|days)\Z")
_ISO = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})\Z")
_TIME = re.compile(r"([0-9]{1,2})(?::([0-9]{2}))?(am|pm)?\Z")


class WhenError(Exception):
    """code: NEED_TIME (vague or no time), PAST, INVALID (impossible time or date), GAP (the wall time does not exist)."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class When:
    dt: datetime        # aware
    has_time: bool      # False = a date only (a task due date)


def _aware(n: datetime) -> datetime:
    return n.astimezone()   # the machine's local zone; Windows has no tz database without a new install


def _day(tok: str, now: datetime) -> date | None:
    d0 = now.date()
    if tok == "today":
        return d0
    if tok == "tomorrow":
        return d0 + timedelta(days=1)
    if tok in _DAY_NAMES:
        return d0 + timedelta(days=(_DAY_NAMES[tok] - d0.weekday()) % 7)   # today counts
    m = _ISO.match(tok)
    if m:
        try:
            return date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
        except ValueError:
            raise WhenError("INVALID") from None
    return None


def _clock(tok: str) -> time | None:
    m = _TIME.match(tok)
    if not m:
        return None
    h, mi, ap = int(m.group(1)), m.group(2), m.group(3)
    if mi is not None and int(mi) > 59:
        raise WhenError("INVALID")
    if ap:
        if not 1 <= h <= 12:
            raise WhenError("INVALID")
        h = h % 12 + (12 if ap == "pm" else 0)
    elif h > 23:
        if mi is None:
            return None            # a bare number like "25" is not a time
        raise WhenError("INVALID")
    elif 1 <= h <= 5:
        h += 12                    # bare 1-5 means afternoon; 6-11 morning; 12 noon; 0 and 13-23 as written
    return time(h, int(mi or 0))


def _finish(naive: datetime, has_time: bool, now: datetime, to_aware) -> When:
    aware = to_aware(naive)
    if has_time and aware.replace(tzinfo=None) != naive:
        raise WhenError("GAP")
    if (aware <= now) if has_time else (naive.date() < now.date()):
        raise WhenError("PAST")
    if aware - now > HORIZON:
        raise WhenError("INVALID")
    return When(aware, has_time)


def parse(s: str, now: datetime, to_aware=_aware) -> When:
    t = " ".join(s.lower().split())
    t = re.sub(r"^([0-9]{4}-[0-9]{2}-[0-9]{2})t", r"\1 ", t)
    t = re.sub(r"(?<=[0-9]) (?=(am|pm)\b)", "", t)
    t = re.sub(r"^(at|on) ", "", t)
    m = _IN.match(t)
    if m:
        n, unit = int(m.group(1)), m.group(2)
        if n == 0:
            raise WhenError("INVALID")
        step = timedelta(minutes=n) if unit.startswith("min") else timedelta(hours=n) if unit.startswith("hour") else timedelta(days=n)
        if step > HORIZON:
            raise WhenError("INVALID")
        return _finish(now.replace(second=0, microsecond=0, tzinfo=None) + step, True, now, to_aware)
    toks = t.split()
    if not toks:
        raise WhenError("NEED_TIME")
    day, rest = None, toks
    if _day(toks[0], now) is not None:
        day, rest = _day(toks[0], now), toks[1:]
        if rest and rest[0] == "at":
            rest = rest[1:]
    elif len(toks) > 1 and _day(toks[-1], now) is not None:
        day, rest = _day(toks[-1], now), toks[:-1]
    if day is None:
        day = now.date()
        if len(rest) != 1:
            raise WhenError("NEED_TIME")
    if not rest:
        return _finish(datetime.combine(day, time(0, 0)), False, now, to_aware)
    c = _clock(rest[0]) if len(rest) == 1 else None
    if c is None:
        raise WhenError("NEED_TIME")
    return _finish(datetime.combine(day, c), True, now, to_aware)


def _bare_number_without_at(tail: list[str]) -> bool:
    low = [t.lower() for t in tail]
    return any(re.fullmatch(r"[0-9]{1,2}", t) and (i == 0 or low[i - 1] not in ("at", "in")) for i, t in enumerate(low))


def split_tail(rest: str, now: datetime, to_aware=_aware) -> tuple[str, When]:
    """'call mum at 9 tomorrow' -> ('call mum', When). The longest time-looking suffix of up to 6 words wins. No time, or nothing left as text: NEED_TIME."""
    words = rest.split()
    for k in range(min(6, len(words)), 0, -1):
        tail = words[-k:]
        if _bare_number_without_at(tail):
            continue                # "buy 5", "read chapter 12": a bare number is a time only after "at" (or "in 2 hours")
        try:
            w = parse(" ".join(tail), now, to_aware)
        except WhenError as e:
            if e.code != "NEED_TIME":
                raise               # a time-looking tail that is wrong (past, impossible, gap) is reported, never silently dropped
            continue
        head = words[:-k]
        while head and head[-1].lower() in ("at", "on"):
            head.pop()
        if not head:
            raise WhenError("NEED_TIME")   # only a time was given, no text
        return " ".join(head), w
    raise WhenError("NEED_TIME")


def fmt_date(dt: datetime) -> str:
    return f"{DAYS[dt.weekday()].capitalize()} {dt.day} {MONTHS[dt.month - 1]} {dt.year}"


def fmt(dt: datetime) -> str:
    return f"{fmt_date(dt)} {dt.hour:02d}:{dt.minute:02d}"
