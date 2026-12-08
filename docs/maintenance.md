# Maintenance: dependency updates (v1, 2026-12-08)

Manual only. Nothing updates itself: no auto-update, no Dependabot-style bot, no unpinned installs.

## Files
- `requirements.txt`: runtime pins (exact `==` versions).
- `requirements-dev.txt`: dev pins (pytest, pip-audit and their dependencies).
- `.venv`: Python 3.14.10 venv, ignored by git. Install is always binary-only: `--only-binary=:all:`. Never compile from source; never install a compiler or Build Tools.

All commands run from `D:\ULTRON` with the venv's Python: `.\.venv\Scripts\python.exe -m ...`.

## Monthly check (first week of each month)
1. `python -m pip list --outdated`
2. `python -m pip_audit` (audits the installed venv; do not use `-r`, which resolves in a temporary environment outside the repo)
3. Write down in `docs/hours-log.md`: date, outdated packages, audit findings. No changes yet.

Update a package only when there is a reason: a security finding, a needed fix, or a needed feature.

## Updating one package
One package per change.
1. Copy the venv: `Copy-Item .venv .venv-candidate -Recurse` (`.venv-*/` is ignored by git).
2. In the copy: `.\.venv-candidate\Scripts\python.exe -m pip install --only-binary=:all: <package>==<new version>`. If pip needs to build from source, stop.
3. In the copy: `python -m pip check` must report no broken requirements.
4. Run the full suite with the copy: `.\.venv-candidate\Scripts\python.exe -m pytest`. Results must match the current baseline exactly (same pass/fail/skip per test). Any difference is investigated before going on.
5. Run `python -m pip_audit` in the copy.
6. Update the pin in the requirements file, plus any dependency pins that changed (compare `pip freeze` of both venvs).
7. Swap: rename `.venv` to `.venv-previous`, rename `.venv-candidate` to `.venv`.
8. Commit the requirements change alone, dated: `YYYY-MM-DD: update <package> <old> -> <new> (<reason>)`. Include the pytest summary line in the commit body.

## Roll back
1. `git restore --source=<previous commit> requirements.txt requirements-dev.txt` (or `git revert` the update commit).
2. If `.venv-previous` still exists, rename it back to `.venv`. Otherwise recreate: `py -3.14 -m venv .venv`, then `pip install --only-binary=:all: -r requirements.txt -r requirements-dev.txt`.
3. Re-run pytest and confirm the baseline.

Old venv copies (`.venv-previous`, `.venv-3.14-old`, ...) are deleted by Hasnat by hand when no longer needed.

## Not allowed
- Installing anything not in the requirements files without Hasnat's approval.
- Updating several packages in one change.
- Changing the Python version without the compatibility check (dry-run with `--only-binary=:all:`).
