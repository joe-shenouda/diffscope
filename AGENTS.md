# AGENTS.md

Guidance for coding agents working in this repository.

## Commands

- Install editable: `python3 -m pip install --no-deps -e .`
- Run tests: `python3 -m unittest discover -s tests -v`
- Version check: `diffscope --version`

## Rules

- Keep `dependencies = []` in `pyproject.toml`. The runtime must stay stdlib-only and support Python 3.10+.
- HTML-escape all diff content (paths, hunk headers, diff lines, bucket names, findings, noise reasons) in `src/diffscope/web_ui.py`.
- Every new DS0xx rule must add both a detection test and a clean non-regression check in `tests/test_diffscope.py`.
- DS005 must never echo matched credential values: evidence stays `[REDACTED]` in every output format.
- The web UI must keep binding to `127.0.0.1` only.
