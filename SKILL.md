---
name: diffscope
description: Run semantic, risk-first local PR and Git diff review with DS001-DS010 security, migration, and test-weakening checks, baseline suppression, review-comment export, and read-only MCP tools.
---

# diffscope

Use `diffscope` to triage pull requests and local Git diffs before merging, collapsing mechanical noise (lockfiles, formatting, `.diffscopeignore`) and ranking security/migration/test risks first.

## CLI Workflow

```bash
# Review current working tree or branch diff
diffscope main...HEAD --format markdown

# Emit grouped line-anchored review comments with remediation hints
diffscope main...HEAD --format review-comments

# Generate or apply a line-shift-resilient baseline
diffscope main...HEAD --write-baseline .diffscope-baseline.json
diffscope main...HEAD --baseline .diffscope-baseline.json --fail-on high

# Output SARIF 2.1.0 for GitHub Code Scanning
diffscope main...HEAD --format sarif --fail-on never > diffscope.sarif
```

## Read-Only MCP Server

Launch over stdio with `diffscope --mcp` (or `python -m diffscope.mcp_server`). Exposed tools:

- `diffscope_review_diff` — analyze unified diff text in `json`, `text`, `markdown`, `review-comments`, or `sarif` format.
- `diffscope_list_rules` — inspect the DS001–DS010 rule catalog and remediation guidance.
