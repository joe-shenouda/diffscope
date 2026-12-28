<div align="center">

# diffscope

**Stop reading 40-file AI-generated PRs alphabetically.**

A zero-dependency, 100% local **risk-first PR and Git diff reviewer**. Automatically collapses lockfiles, renames, and AST-equivalent formatting noise—then floats removed auth guards, deleted test assertions, swallowed `except: pass` blocks, and table-locking SQL migrations to the top in terminal, Markdown, SARIF 2.1.0, or a local `127.0.0.1` HTML viewer. Zero LLM API keys required.

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![CI](https://github.com/joe-shenouda/diffscope/actions/workflows/ci.yml/badge.svg)](https://github.com/joe-shenouda/diffscope/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://raw.githubusercontent.com/joe-shenouda/joe-shenouda/main/assets/badges/scorecard-diffscope.svg)](https://securityscorecards.dev/viewer/?uri=github.com/joe-shenouda/diffscope)
[![PyPI](https://badgen.net/pypi/v/diffscope-cli?color=007ec6)](https://pypi.org/project/diffscope-cli/)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![Zero dependencies](https://img.shields.io/badge/runtime%20dependencies-0-brightgreen.svg)](#development)

![diffscope HTML review dashboard with blast radius 71/100, merge verdict BLOCK and targeted reviewer checklist](docs/assets/screenshot.png)

![diffscope terminal demo: blast-radius review, HTML dashboard export, Markdown checklist and SARIF 2.1.0 gate](docs/assets/demo.gif)

</div>

---

Coding agents routinely produce 30-to-50-file pull requests in minutes. Standard alphabetical file-by-file diffs bury the changes that really matter, such as a removed `@login_required` decorator, a deleted unit-test assertion, a swallowed `except Exception: pass`, or a table-locking PostgreSQL migration, under hundreds of lines of lockfile churn, renames, generated artifacts and formatting noise.

`diffscope` replaces alphabetical triage with a deterministic four-stage pipeline that runs **100% locally**:

1. **Noise collapse.** Lockfiles, generated artifacts, binaries, pure renames, whitespace or comment-only diffs and AST-equivalent Python reformats are folded into a collapsed NOISE bucket.
2. **Semantic bucketing.** Every meaningful file is placed in an architectural layer ordered by blast radius: SECURITY_AUTH, DATABASE_MIGRATION, API_ENTRYPOINT, BUSINESS_LOGIC, CONFIG_INFRA, TESTS, DOCS.
3. **Deterministic risk detection (DS001-DS010).** Python `ast` structural diffing, JavaScript/TypeScript checks (signature diffing `DS007`, empty `catch {}` `DS002`), cross-language diff-hunk rules, and an optional drop-in bridge to the [pg-migration-skill](../pg-migration-skill) analyzer for full PG001-PG015 PostgreSQL DDL inspection.
4. **Multi-surface output.** Risk-sorted CLI text, Markdown PR comments, JSON, SARIF 2.1.0 for GitHub Code Scanning, CI exit gates (`--fail-on`), and a self-contained local `127.0.0.1` HTML reviewer (`--web`). A composite GitHub Action (`action.yml`) wraps the engine with SARIF upload, baseline support and an optional sticky PR comment.

Zero third-party runtime dependencies (Python standard library only), no telemetry, no LLM or API keys, no network calls.

## Install

Requires **Python 3.10+** and, for the git-backed modes, the **git** CLI on `PATH` (`gh` is only needed for `--pr`).

~~~
git clone https://github.com/joe-shenouda/diffscope.git
cd diffscope
python -m pip install --no-deps -e .
diffscope --version
~~~

Install from PyPI: `pipx install diffscope-cli` or `uvx diffscope-cli`.

diffscope can also be run without installing: `PYTHONPATH=src python -m diffscope --diff-file pr.diff`.

## Quick start

~~~
diffscope                                    # review working-tree changes (git diff)
diffscope --staged                           # review staged changes (git diff --cached)
diffscope main...HEAD                        # review a branch range
diffscope main...HEAD --format markdown      # Markdown for a PR comment
diffscope main...HEAD --format sarif > diffscope.sarif
diffscope main...HEAD --format json
diffscope --diff-file pr.diff                # review a saved unified diff
cat pr.diff | diffscope --diff-file -        # read a unified diff from stdin
diffscope --pr 142                           # fetch a GitHub PR diff via the local gh CLI
diffscope --pr 142 --web                     # open the local 127.0.0.1 HTML reviewer
diffscope --fail-on high                     # gate CI: exit 1 on HIGH or CRITICAL findings
diffscope --show-noise                       # expand collapsed noise files in the text report
~~~

Example text output:

~~~
diffscope v0.1.0 | Source: sample.diff
Summary: 3 meaningful, 2 noise hidden | +7/-7 | Risk: 100/100 (CRITICAL)
------------------------------------------------------------------------------------------------
TOP RISK FINDINGS:
  [CRITICAL] DS004  migrations/004_idx.sql:1 — Blocking CREATE INDEX without CONCURRENTLY
  [CRITICAL] DS004  migrations/004_idx.sql:2 — Destructive DROP TABLE statement
  [CRITICAL] DS003  src/auth/middleware.py:10 — Authentication or permission guard removed
  [CRITICAL] DS002  src/auth/middleware.py:13 — Swallowed exception / empty catch block introduced
  [CRITICAL] DS001  tests/test_auth.py:1 — Net assertion loss (-1 removed vs +0 added)
------------------------------------------------------------------------------------------------
RISK-FIRST READING ORDER:
   1. [score: 70] [SECURITY_AUTH     ] M src/auth/middleware.py (+1/-3)
   2. [score: 70] [DATABASE_MIGRATION] A migrations/004_idx.sql (+2/-0)
   3. [score: 35] [SECURITY_AUTH     ] M tests/test_auth.py (+1/-1)
  ... (2 mechanical noise file(s) collapsed; pass --show-noise to expand)
~~~

## CLI reference

| Option | Description |
| :--- | :--- |
| `ref_range` (positional) | Git diff range, for example `main...HEAD` or `HEAD~3`. |
| `--pr N` | Fetch the diff of GitHub PR `#N` through the local `gh` CLI. |
| `--diff-file PATH` | Read a unified diff from a file. Use `-` to read from stdin. |
| `--staged` | Review staged changes (`git diff --cached`). |
| `--format text\|json\|markdown\|review-comments\|sarif\|html` | Output format (default: `text`). Use `html` to export a standalone interactive PR Review Dashboard. |
| `--fail-on critical\|high\|medium\|never` | CI gate threshold. Overrides `[review].fail_on` from `.diffscope.toml` (default: `critical`). |
| `--show-noise` | Expand collapsed noise files in the text report. |
| `--web` | Serve the self-contained HTML reviewer on `127.0.0.1` only. |
| `--port N` | Port for `--web`. Overrides `[review].web_port` (default: `8765`). |
| `--root DIR` | Workspace root for git commands, config lookup, AST base contents and the pg bridge (default: current directory). |
| `--version` | Print `diffscope 0.1.0` and exit. |

Exit codes: `0` review completed and the gate passed, `1` the gate failed (a finding is at or above the `--fail-on` threshold), `2` input error (git or gh failure, unreadable diff file, invalid config).

## Risk rules (DS001-DS014)

| Rule | Severity | What it detects |
| :--- | :--- | :--- |
| **DS001** | CRITICAL | **Test weakening.** Added skip directives (`@pytest.mark.skip`, `@unittest.skip`, `it.skip(`, `test.skip(`, `describe.skip(`, `pytest.skip(`), a Python `assert` count drop between the base and current revision, or a net loss of assertions in changed hunks. |
| **DS002** | CRITICAL | **Swallowed exceptions.** New empty Python `except` handlers (`pass` or `...`), inline `except ...: pass` / `except ...: ...`, empty JavaScript `catch (...) {}` blocks, and Go `_ = err`. |
| **DS003** | CRITICAL | **Auth removal or bypass.** Removed guard markers (`@login_required`, `@require_auth`, `@authenticated`, `@permission_required`, `@roles_allowed`, `requireAuth`, `verifyToken`, `checkPermission`, `isAuthorized`, `authorize(`, `csrfProtect`) that are not restored in the same hunk, plus added bypasses (`verify=False`, `NODE_TLS_REJECT_UNAUTHORIZED=0`, `AllowAny`, wildcard `Access-Control-Allow-Origin`, `skip_auth=True`). |
| **DS004** | CRITICAL | **PostgreSQL DDL lock hazards.** Added `CREATE [UNIQUE] INDEX` without `CONCURRENTLY`, `ALTER TABLE ... ADD CONSTRAINT` without `NOT VALID`, `DROP TABLE`, `TRUNCATE`, `ALTER TABLE ... ALTER COLUMN ... TYPE`, plus every finding from the optional pg-migration-skill bridge (PG001-PG015, mapped to DS004 with severity preserved). |
| **DS005** | CRITICAL | **Hardcoded secrets.** AWS key IDs (`AKIA`/`ASIA`), GitHub tokens (`ghp_`/`gho_`/`ghs_`), OpenAI/Anthropic `sk-` keys, Stripe `sk_live_` keys and PEM private key headers added in the diff. Evidence is always redacted to `[REDACTED]`. |
| **DS006** | HIGH | **Dangerous execution or XSS sinks.** `eval(`, `exec(`, `subprocess.*(... shell=True`, `dangerouslySetInnerHTML`, `innerHTML =`, `pickle.loads(`, and `yaml.load(...)` without `Loader=yaml.SafeLoader`. |
| **DS007** | HIGH | **Public function signature change.** Parameter names of a non-underscore Python function or exported JS/TS function present in both revisions changed. |
| **DS008** | HIGH | **Supply chain / CI change.** Modified files under `.github/workflows/`, or dependency manifests `package.json`, `pyproject.toml`, `Cargo.toml`. |
| **DS009** | MEDIUM | **Debug or TLS bypass flags.** Added `DEBUG = True`, `sslmode=disable`, or `--no-verify`. |
| **DS010** | MEDIUM | **High-churn rewrite.** Files with 350 or more changed lines (additions plus deletions), excluding NOISE and DOCS, flagged for AI-sprawl inspection. |
| **DS011** | HIGH | **SQL injection sink.** String-interpolated or concatenated SQL passed directly to `.execute()`, `.executemany()`, or `.query()` (Python f-strings / `%` / `.format()`, JS template literals). |
| **DS012** | HIGH | **Cloud / IaC public exposure.** Wildcard `0.0.0.0/0` CIDR/source ranges, Kubernetes `privileged: true` / `hostNetwork: true`, `allow_public_access = true`, or `public-read` ACLs. |
| **DS013** | MEDIUM | **Unfinished AI placeholder.** Omitted-code markers (`// ... existing code ...`, `# ... rest of`), `raise NotImplementedError`, or `TODO: implement|security|auth` added outside docs. |
| **DS014** | HIGH | **Weak cryptography.** Introduced `hashlib.md5`, `hashlib.sha1`, `crypto.createHash('md5'|'sha1')`, `MODE_ECB`, or legacy `SSLv2`/`SSLv3`/`TLSv1`. |

Severity weights used for scoring: CRITICAL 35, HIGH 20, MEDIUM 10, LOW 2.

## Review buckets and risk-first reading order

| Bucket | Path signals |
| :--- | :--- |
| `SECURITY_AUTH` | `auth`, `security`, `rbac`, `oauth`, `jwt`, `session`, `perm`, `crypto`, `policy` |
| `DATABASE_MIGRATION` | `.sql`, `migration`, `alembic`, `prisma/migrations` |
| `API_ENTRYPOINT` | `route`, `router`, `controller`, `handler`, `endpoint`, `api/`, `views.py`, `main.py`, `cli.py`, `server.` |
| `BUSINESS_LOGIC` | everything else that is not noise |
| `CONFIG_INFRA` | `.github/workflows/`, `dockerfile`, `docker-compose`, `terraform`, `.toml`, `.yaml`, `.yml`, `package.json` |
| `TESTS` | `test_`, `_test.`, `.test.`, `.spec.`, `/tests/`, `/__tests__/` |
| `DOCS` | `.md`, `.rst`, `.txt`, `/docs/` |
| `NOISE` | noise globs, binaries, pure renames, comment/whitespace-only diffs, AST-identical Python reformats |

- **Per-file score.** Sum of the weights of the file's findings, capped at 100. SECURITY_AUTH and DATABASE_MIGRATION files have a minimum score of 15, so touching them always surfaces above ordinary code.
- **Overall risk score.** Sum of the meaningful file scores, capped at 100.
- **Reading order.** Meaningful files first, highest score first, then bucket order, then path. Collapsed noise files are listed last.
- **Findings order.** CRITICAL first, then file path and line.

## Noise collapse

A file is collapsed into the NOISE bucket when it matches a noise glob, is binary, is a pure rename without hunks, has no textual hunks (metadata-only), only touches comments or blank lines, only changes whitespace, or is Python whose AST is identical to the base revision. Default noise globs: `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `poetry.lock`, `Cargo.lock`, `Gemfile.lock`, `go.sum`, `composer.lock`, `*.min.js`, `*.min.css`, `*.map`, `*.snap`, `*.pb.go`, `*_pb2.py`.

AST comparison and public-signature detection need both revisions of a file. diffscope loads them automatically for local git reviews (working tree, `--staged`, and `ref_range`: the base side comes from `git show` at the range base or `HEAD`). Diffs read through `--diff-file` or `--pr` fall back to the mechanical diff-hunk rules.

## Configuration

Put a `.diffscope.toml` in the workspace root (see the [project config](.diffscope.toml)):

~~~toml
[review]
fail_on = "critical"     # "critical" | "high" | "medium" | "never"
collapse_noise = true
noise_globs = ["generated/**", "*.generated.ts"]
disabled_rules = []
# Optional integration with pg-migration-skill for full PG001-PG015 SQL analysis:
# pg_analyzer_script = "../pg-migration-skill/skills/pg-migration-skill/scripts/analyze_migration.py"
web_port = 8765
~~~

| Key | Default | Meaning |
| :--- | :--- | :--- |
| `fail_on` | `critical` | Exit-1 threshold. `never` disables the gate. |
| `collapse_noise` | `true` | Set to `false` to stop collapsing noise; every file is then classified and scored normally. |
| `noise_globs` | `[]` | Extra globs (matched against the basename and the full path) added to the built-in defaults. |
| `disabled_rules` | `[]` | Rule IDs to suppress, for example `["DS004", "DS010"]`. |
| `pg_analyzer_script` | empty | Path to pg-migration-skill's `analyze_migration.py`. Relative paths resolve against the workspace root. |
| `web_port` | `8765` | Default port for `--web`. |

Python 3.11+ reads config with `tomllib`. On Python 3.10 diffscope uses a built-in fallback parser that understands `[section]` headers, strings, integers, booleans, single-line and multi-line arrays, and `#` comments.

### Optional pg-migration-skill bridge

When `pg_analyzer_script` points at pg-migration-skill's `analyze_migration.py`, every changed `.sql` file present in the workspace is analyzed with `python <script> <file> --format json`. Each entry of the JSON `findings` array becomes a DS004 finding: rule and remediation or lock level in the message, the SQL statement as evidence, and the PG001-PG015 severity preserved.

## Output formats

- **text** (default): summary line, top risk findings (up to 20), and the risk-first reading order. Noise files stay collapsed unless `--show-noise` is passed.
- **markdown**: a PR-comment-ready report with a Flagged Risks table and a Recommended Reading Order table.
- **json**: the complete plan (`source_label`, counts, `overall_risk_score`, `highest_severity`, `findings`, and per-file reviews with bucket, noise reason, score, AST summary and findings).
- **sarif**: SARIF 2.1.0 with one result per finding (`CRITICAL`/`HIGH` map to `error`, `MEDIUM` to `warning`, `LOW` to `note`).
- **`--web`**: a single self-contained HTML page served on `127.0.0.1` only. Meaningful files open expanded, highest risk first, with findings and syntax-coloured diff lines; noise files are collapsed. The page is generated once per launch, so restart diffscope after the diff changes.

### Use as a CI gate

~~~yaml
- name: diffscope risk gate
  run: |
    python -m pip install --no-deps -e .
    diffscope origin/main...HEAD --format sarif > diffscope.sarif
    diffscope origin/main...HEAD --format markdown >> "$GITHUB_STEP_SUMMARY"
~~~

The first `diffscope` command exits 1 when a finding meets the `--fail-on` threshold (default `critical`), failing the job; the SARIF file can then be uploaded with `github/codeql-action/upload-sarif`.

## Security and privacy

- **100% local.** No cloud LLM calls, no external APIs, no telemetry. Analyses run in-process with the standard library.
- **Loopback only.** `diffscope --web` binds exclusively to `127.0.0.1` and HTML-escapes every path, hunk header, diff line and finding.
- **Secret redaction.** DS005 never echoes the matched credential; evidence is always `[REDACTED]` in every output format. Note that the HTML diff view still renders the added diff line itself, exactly as a diff does.

See [SECURITY.md](SECURITY.md) for the vulnerability reporting process.

## Development

~~~
python -m pip install --no-deps -e .
python -m unittest discover -s tests -v
~~~

The suite covers the parser (renames, binaries, deletions), noise collapse, Python AST equivalence and signature changes, every DS001-DS010 rule with a detection test and a clean non-regression check, secret redaction, HTML escaping, the TOML fallback parser, the external pg analyzer bridge, the CLI formats and exit codes, the loopback web server, and an end-to-end git repository review.

CI runs the unit tests on Ubuntu and Windows across Python 3.10, 3.12 and 3.13, enforces an empty `dependencies` list, runs a zero-network gate over `src/diffscope/`, and dogfoods diffscope on every pull request (the initial matrix also passed on macOS).

## Project layout

~~~
src/diffscope/
  __init__.py      version
  __main__.py      python -m diffscope
  models.py        immutable data models (DiffLine, Hunk, FileDiff, RiskFinding, FileReview, ReviewPlan)
  config.py        .diffscope.toml loader with Python 3.10 fallback parser
  diff_parser.py   unified Git diff parser with exact old/new line numbers
  git_source.py    git diff, git show, and gh pr diff acquisition
  analyzers.py     noise classifier, Python AST diff, DS001-DS010 risk detectors, pg bridge
  planner.py       scoring, risk-first ordering, text/markdown/SARIF formatters
  web_ui.py        127.0.0.1 HTML reviewer (stdlib http.server)
  cli.py           argparse CLI and exit-code gate
tests/
  test_diffscope.py
~~~

## New since v0.1.1 (unreleased)

- **Composite GitHub Action (`action.yml`)** with SARIF 2.1.0 output, configurable `--fail-on`, baseline support and an optional sticky PR comment.
- **Baseline suppression** via `--baseline <ref>`, `--write-baseline` and `--show-baseline` (#3).
- **`.diffscopeignore` globs** collapsing matching paths as noise alongside `.diffscope.toml` (#4).
- **Grouped, line-anchored `--format review-comments`** Markdown with per-rule remediation hints (#5).
- **JavaScript / TypeScript checks:** exported function signature diffing (`DS007`) and ES2019 empty `catch {}` detection (`DS002`).
- **Blast-Radius & Hotspot Risk Engine (`blast_radius.py`):** computes PR-wide blast-radius score/tier, merge readiness verdict (`BLOCK` / `CHANGES_REQUESTED` / `REVIEW_CAREFULLY` / `SAFE_TO_MERGE`), architectural bucket heatmap, estimated review time saved by noise collapse, and an auto-generated Reviewer Checklist.
- **Interactive Offline HTML PR Review Dashboard (`--format html` & `--web`):** exportable single-file HTML report with executive KPI bar, clickable bucket heatmap, severity/search filter pills, per-file Reviewed progress tracker, and checkable Reviewer Checklist.
- **Expanded Rules (`DS011`–`DS014`) & Full SARIF 2.1.0 Rule Catalog:** detects string-interpolated SQLi (`DS011`), public cloud/IaC exposure (`DS012`), unfinished AI placeholder stubs (`DS013`), and weak crypto (`DS014`); embeds `tool.driver.rules` metadata in SARIF output.
- **MCP Blast-Radius Tool (`diffscope_blast_radius`):** lets AI agents query merge verdict, hotspots, and targeted checklists directly over stdio MCP.
- **Read-only stdio MCP server** (`diffscope --mcp` / `python -m diffscope.mcp_server`) and a root `SKILL.md`.

## Roadmap

- **Broader AST coverage:** extend structural diffing beyond Python (deeper TypeScript/JavaScript, Go) while keeping the zero-dependency, offline core.

## Contributing

Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) for development setup, ground rules and the pull-request checklist. Release history lives in [CHANGELOG.md](CHANGELOG.md), and questions or ideas are welcome in [Discussions](https://github.com/joe-shenouda/diffscope/discussions).

Project page: [www.shenouda.nl/diffscope](https://www.shenouda.nl/diffscope/).

## License

[MIT](LICENSE) (c) Joe Shenouda
