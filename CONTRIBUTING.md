# Contributing to diffscope

Thanks for helping improve diffscope. The project is a 100% local, stdlib-only Python CLI that reviews diffs without ever sending code anywhere; contributions must keep it that way.

## Development setup

```bash
python -m pip install --no-deps -e .
python -m unittest discover -s tests -v
diffscope --version
```

Requires Python 3.10 or newer and, for git-backed modes, the `git` CLI on PATH (`gh` only for `--pr`).

## Ground rules

- Keep `dependencies = []` in pyproject.toml and stay compatible with Python 3.10+.
- Do not add outbound network calls or telemetry; CI runs a zero-network gate over `src/diffscope/`.
- HTML-escape all diff content (paths, hunk headers, diff lines, bucket names, findings, noise reasons) in `src/diffscope/web_ui.py`.
- Every new DS0xx risk rule must add both a detection test and a clean non-regression check in `tests/test_diffscope.py`.
- DS005 must never echo matched credential values: evidence stays `[REDACTED]` in every output format.
- The web UI must keep binding to `127.0.0.1` only.
- New behaviour needs tests; run the full suite before opening a PR.

## Pull requests

- Keep PRs focused and describe what changed and how you tested it.
- CI must pass on Ubuntu and Windows across Python 3.10, 3.12 and 3.13, the zero-network gate and the PR dogfood review (the initial matrix also passed on macOS).
- Report security issues privately as described in SECURITY.md rather than opening a public issue.
