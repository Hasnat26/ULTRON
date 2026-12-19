# Stage 1 S2 design: todo and reminders (architect, Opus, 2026-12-19; charter v1.5)

Tools (all level 1, user origin only; model/document -> E_LEVEL_REQUIRES_APPROVAL; never reach a model): `todo.add{content,due}`, `todo.list{}`, `todo.done{id}`, `remind.add{content,at}`, `remind.cancel{id}`. Field is named `content` so the audit logs only length + sha256.

Storage: `runtime\todo\todo.db` (SQLite, `isolation_level=None`, one connection per call, `BEGIN IMMEDIATE`: caps, then `todo.apply` audit gate, then write, COMMIT; gate failure rolls back). `b.todo_dir is None` -> E_TODO_NOT_CONFIGURED. Created only if missing; `user_version` != 1 or any sqlite3.Error -> E_TODO_UNREADABLE, never recreated. Parameters only. Id = `secrets.token_hex(6)`.
Schema: `items(id TEXT PRIMARY KEY CHECK(length(id)=12), kind IN('task','remind'), text 1..200, when_local, when_utc, created_utc, state IN('open','done','cancelled','fired'), closed_utc)`.

Rules: id `[0-9a-f]{12}\Z` else E_SCHEMA_INVALID (before the db opens); text through `memory.threat.check` (E_TODO_FORMAT / E_TODO_THREAT), <= 200 chars; `at` = `YYYY-MM-DDTHH:MM+hh:mm`, after `b.todo_clock()`, <= 366 days ahead (E_TODO_TIME_INVALID / E_TODO_PAST); `due` = '' or same form or `YYYY-MM-DD` not before local date; duplicate open kind+text+when -> E_TODO_DUPLICATE; 200 open -> E_TODO_FULL; 50 created per UTC day (any state) -> E_TODO_DAILY_CAP; `todo.done` only an open task, `remind.cancel` only an open reminder, else E_TODO_NOT_FOUND; `todo.list` returns open rows. `fired` state and `remind.due` belong to S3.
Time: OS local time (`astimezone()`), no zoneinfo (no tz database on Windows without a new install).

Parser `todo/when.py`: `parse(s, now, to_aware)` -> `When(dt, has_time)` or `WhenError(NEED_TIME|PAST|INVALID|GAP)`; lowercase, ASCII digits only; forms: TIME [DAY], DAY [at] TIME, DAY, `in N min|hour|day`, `YYYY-MM-DD[ T]HH:MM`; DAY = today, tomorrow, weekday (today counts), ISO date; TIME = `H[:MM](am|pm)`, `HH:MM`, bare H 6-11 AM, 12 noon, 1-5 PM, 0/13-23 24 h; no day = today, past refused; DST gap refused; `split_tail`; `fmt` -> "Sun 20 Dec 2026 09:00" from fixed name tables. Note: 2026-12-20 is a Sunday.

Engine commands (English, `re.I`): `add task <text> [due <when>]`, `remind me <when> to <text>`, `remind me to <text> <when>`, `what's due today`, `list tasks`, `done <id>`, `cancel <id>`. NEED_TIME reply: "At what time? Nothing was saved. Example: remind me at 9 tomorrow to stretch." (zero broker calls).

ACL scripts (owner runs; show first): `scripts\todo-acl-apply.ps1` / `todo-acl-rollback.ps1`, folder `runtime\todo`, SDDL `D:PAI(D;OICI;0x1f01ff;;;Agent)(A;OICI;0x1f01ff;;;hasna)(A;OICI;0x1f01ff;;;S-1-5-32-544)(A;OICI;0x1f01ff;;;S-1-5-18)(A;OICI;0x1301bf;;;Broker)(A;OICIIO;0x1301bf;;;S-1-3-4)`.

Open risks from the design: threat.check may flag ordinary task text; rollback journal under the broker's Modify ACE needs a live check after the ACL script; `todo` must be added to the broker's secret-path list.
