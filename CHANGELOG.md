# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] - 2026-12-28

### Added

- Reusable composite GitHub Action (`action.yml`) with SARIF 2.1.0 output, configurable `--fail-on`, baseline support, and optional sticky PR comments.
- `.diffscopeignore` glob support (`#4`) collapsing matching paths as noise alongside `.diffscope.toml`.
- Line-shift-resilient baseline suppression (`#3`) via `--baseline`, `--write-baseline`, and `--show-baseline`.
- Grouped, line-anchored `--format review-comments` Markdown output with per-rule remediation hints (`#5`).
- Zero-dependency JS/TS exported function signature diffing (`DS007`) and ES2019 empty `catch {}` detection (`DS002`).
- Zero-dependency read-only stdio MCP server (`diffscope --mcp` / `python -m diffscope.mcp_server`) and root `SKILL.md`.

### Changed

- README: added the PyPI badge and a live `pipx`/`uvx` install line now that the package is published on PyPI.
- Project Homepage now points to the independent project page at https://www.shenouda.nl/diffscope/ while Repository stays on GitHub; the page source lives in `docs/shenouda-page/index.html` and the README links the page from the Contributing section.

## [0.1.1] - 2026-12-20

### Changed

- First PyPI release: 0.1.1 is the first tag that contains the OIDC trusted-publishing `.github/workflows/release.yml` workflow, so publishing to PyPI works.

### Fixed

- Hardened the aggregate `ci-ok` job: it now always runs (`if: always()`) and fails unless every required job succeeded, so skipped or failed jobs can no longer satisfy branch protection or Dependabot auto-merge.

## [0.1.0] - 2026-12-18

### Added

- Deterministic four-stage local review pipeline: noise collapse, semantic bucketing, risk detection (DS001-DS010) and multi-surface output.
- Python `ast` structural diffing, signature change detection, AST-equivalent reformat noise collapse and optional pg-migration-skill bridge.
- DS001-DS010 risk detectors covering test weakening, swallowed exceptions, auth removal, PostgreSQL DDL lock hazards, hardcoded secrets (redacted), dangerous execution sinks, supply-chain/CI changes, debug flags and high-churn rewrites.
- Output formats: risk-first text, Markdown PR comments, JSON, SARIF 2.1.0, CI gates via `--fail-on`, and a self-contained loopback `127.0.0.1` HTML reviewer.
- CLI commands/options: `--pr`, `--diff-file`, `--staged`, `--format`, `--fail-on`, `--show-noise`, `--web`, `--port`, `--root`, `--version`.
- Cross-platform CI (Ubuntu and Windows on Python 3.10, 3.12 and 3.13), zero-dependency gate, zero-network gate, PR dogfood review and 23 unit/integration tests.
