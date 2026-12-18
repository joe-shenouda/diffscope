"""Command-line interface for diffscope."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from diffscope import __version__
from diffscope.config import load_config
from diffscope.diff_parser import parse_unified_diff
from diffscope.git_source import DiffSourceError, load_file_contents_at_ref, load_git_diff, load_github_pr_diff
from diffscope.models import FileDiff
from diffscope.planner import build_review_plan, render_markdown_report, render_sarif, render_text_report, should_fail_ci
from diffscope.web_ui import serve_local_web_ui


def _load_python_ast_pairs(root: Path, file_diffs: list[FileDiff], base_ref: str) -> dict[str, tuple[str | None, str | None]]:
    pairs: dict[str, tuple[str | None, str | None]] = {}
    for fd in file_diffs:
        rel = fd.display_path
        if not rel.endswith(".py") or fd.is_binary:
            continue
        old_s = load_file_contents_at_ref(root, base_ref, fd.old_path) if fd.status != "A" else ""
        new_p = root / rel
        new_s = new_p.read_text(encoding="utf-8", errors="replace") if new_p.is_file() else ""
        pairs[rel] = (old_s, new_s)
    return pairs


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="diffscope", description="Semantic, risk-first local PR & Git diff reviewer.")
    p.add_argument("--version", action="version", version=f"diffscope {__version__}")
    p.add_argument("ref_range", nargs="?", default=None, help="Git diff range (e.g. main...HEAD)")
    p.add_argument("--pr", type=int, default=None, help="Fetch GitHub PR #<N> diff via local \x60gh\x60 CLI")
    p.add_argument("--diff-file", default=None, help="Read unified diff from file or '-' for stdin")
    p.add_argument("--staged", action="store_true", help="Review staged changes (\x60git diff --cached\x60)")
    p.add_argument("--format", choices=["text", "json", "markdown", "sarif"], default="text")
    p.add_argument("--fail-on", choices=["critical", "high", "medium", "never"], default=None)
    p.add_argument("--show-noise", action="store_true")
    p.add_argument("--web", action="store_true", help="Serve local 127.0.0.1 HTML reviewer")
    p.add_argument("--port", type=int, default=None)
    p.add_argument("--root", default=".")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    root = Path(args.root).resolve()
    try:
        cfg = load_config(root)
        if args.diff_file == "-":
            label, diff_text = "stdin", sys.stdin.read()
        elif args.diff_file:
            p = Path(args.diff_file)
            label, diff_text = p.name, p.read_text(encoding="utf-8")
        elif args.pr is not None:
            label, diff_text = load_github_pr_diff(root, args.pr)
        else:
            label, diff_text = load_git_diff(root, ref_range=args.ref_range, staged=args.staged)
    except (OSError, DiffSourceError, ValueError) as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 2

    fds = parse_unified_diff(diff_text)
    base_ref = args.ref_range.split("...")[0] if (args.ref_range and "..." in args.ref_range) else "HEAD"
    ast_pairs = _load_python_ast_pairs(root, fds, base_ref) if (not args.diff_file and args.pr is None) else {}
    plan = build_review_plan(fds, cfg, source_label=label, file_contents=ast_pairs)

    if args.web:
        serve_local_web_ui(plan, port=args.port or cfg.web_port)
        return 0
    if args.format == "json":
        print(json.dumps(plan.to_dict(), indent=2))
    elif args.format == "markdown":
        print(render_markdown_report(plan))
    elif args.format == "sarif":
        print(render_sarif(plan))
    else:
        print(render_text_report(plan, show_noise=args.show_noise))
    return 1 if should_fail_ci(plan, args.fail_on or cfg.fail_on) else 0
