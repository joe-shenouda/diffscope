"""Zero-dependency read-only stdio MCP server for diffscope."""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from diffscope import __version__
from diffscope.blast_radius import compute_blast_radius
from diffscope.config import DiffscopeConfig, load_config
from diffscope.diff_parser import parse_unified_diff
from diffscope.planner import (
    RULE_CATALOG,
    build_review_plan,
    render_markdown_report,
    render_review_comments,
    render_sarif,
    render_text_report,
    should_fail_ci,
)
from diffscope.web_ui import render_html_page

MCP_PROTOCOL_VERSION = "2024-11-05"

READ_ONLY_ANNOTATIONS = {
    "readOnlyHint": True,
    "destructiveHint": False,
    "idempotentHint": True,
    "openWorldHint": False,
}

TOOLS: list[dict[str, Any]] = [
    {
        "name": "diffscope_review_diff",
        "description": "Analyze a unified git diff and return a semantic, risk-first review plan with DS001-DS014 findings and blast-radius analytics.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "diff_text": {"type": "string", "description": "Unified diff text to analyze."},
                "format": {
                    "type": "string",
                    "enum": ["json", "text", "markdown", "review-comments", "sarif", "html"],
                    "default": "json",
                    "description": "Output rendering format.",
                },
                "fail_on": {
                    "type": "string",
                    "enum": ["critical", "high", "medium", "never"],
                    "default": "critical",
                },
                "disabled_rules": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional list of rule IDs (e.g. ['DS010']) to suppress.",
                },
                "source_label": {"type": "string", "default": "mcp-diff"},
            },
            "required": ["diff_text"],
        },
        "annotations": READ_ONLY_ANNOTATIONS,
    },
    {
        "name": "diffscope_blast_radius",
        "description": "Compute PR blast-radius score, merge verdict, hotspot ranking, bucket heatmap, review time saved, and a targeted reviewer checklist.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "diff_text": {"type": "string", "description": "Unified diff text to analyze."},
                "source_label": {"type": "string", "default": "mcp-diff"},
            },
            "required": ["diff_text"],
        },
        "annotations": READ_ONLY_ANNOTATIONS,
    },
    {
        "name": "diffscope_list_rules",
        "description": "List all diffscope risk rules (DS001-DS014) with default severity, category, and remediation guidance.",
        "inputSchema": {"type": "object", "properties": {}},
        "annotations": READ_ONLY_ANNOTATIONS,
    },
]


def _call_tool(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    if name == "diffscope_list_rules":
        payload = {"version": __version__, "rules": list(RULE_CATALOG)}
        return {"content": [{"type": "text", "text": json.dumps(payload, indent=2)}]}

    if name == "diffscope_blast_radius":
        diff_text = arguments.get("diff_text")
        if not isinstance(diff_text, str):
            return {"isError": True, "content": [{"type": "text", "text": "diff_text must be a string"}]}
        label = str(arguments.get("source_label") or "mcp-diff")
        cfg = load_config(Path.cwd())
        plan = build_review_plan(parse_unified_diff(diff_text), cfg, source_label=label)
        payload = compute_blast_radius(plan)
        payload["source_label"] = label
        payload["overall_risk_score"] = plan.overall_risk_score
        payload["highest_severity"] = plan.highest_severity
        return {"content": [{"type": "text", "text": json.dumps(payload, indent=2)}]}

    if name == "diffscope_review_diff":
        diff_text = arguments.get("diff_text")
        if not isinstance(diff_text, str):
            return {"isError": True, "content": [{"type": "text", "text": "diff_text must be a string"}]}
        fmt = str(arguments.get("format", "json"))
        fail_on = str(arguments.get("fail_on", "critical")).lower()
        disabled = tuple(str(r).upper() for r in (arguments.get("disabled_rules") or ()))
        label = str(arguments.get("source_label") or "mcp-diff")

        base_cfg = load_config(Path.cwd())
        cfg = DiffscopeConfig(
            workspace_root=base_cfg.workspace_root,
            fail_on=fail_on,
            collapse_noise=base_cfg.collapse_noise,
            noise_globs=base_cfg.noise_globs,
            ignore_globs=base_cfg.ignore_globs,
            disabled_rules=tuple(dict.fromkeys((*base_cfg.disabled_rules, *disabled))),
        )
        plan = build_review_plan(parse_unified_diff(diff_text), cfg, source_label=label)
        if fmt == "text":
            rendered = render_text_report(plan)
        elif fmt == "markdown":
            rendered = render_markdown_report(plan)
        elif fmt == "review-comments":
            rendered = render_review_comments(plan)
        elif fmt == "sarif":
            rendered = render_sarif(plan)
        elif fmt == "html":
            rendered = render_html_page(plan)
        else:
            data = plan.to_dict()
            data["ci_failed"] = should_fail_ci(plan, fail_on)
            data["blast_radius"] = compute_blast_radius(plan)
            rendered = json.dumps(data, indent=2)
        return {"content": [{"type": "text", "text": rendered}]}

    return {"isError": True, "content": [{"type": "text", "text": f"Unknown tool: {name}"}]}


def handle_request(msg: dict[str, Any]) -> dict[str, Any] | None:
    """Process a single JSON-RPC 2.0 MCP message."""
    method = msg.get("method")
    req_id = msg.get("id")
    params = msg.get("params") or {}

    if method == "notifications/initialized":
        return None
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "diffscope", "version": __version__},
            },
        }
    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        res = _call_tool(str(params.get("name", "")), params.get("arguments") or {})
        return {"jsonrpc": "2.0", "id": req_id, "result": res}
    if req_id is None:
        return None
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def _read_message() -> tuple[dict[str, Any] | None, bool]:
    """Read either Content-Length framed or newline-delimited JSON-RPC from stdin."""
    first = sys.stdin.buffer.readline()
    if not first:
        return None, False
    stripped = first.strip()
    if not stripped:
        return None, False
    if stripped.lower().startswith(b"content-length:"):
        length = int(stripped.split(b":", 1)[1].strip())
        while True:
            hdr = sys.stdin.buffer.readline()
            if not hdr or hdr in (b"\r\n", b"\n"):
                break
        body = sys.stdin.buffer.read(length)
        return json.loads(body.decode("utf-8")), True
    return json.loads(stripped.decode("utf-8")), False


def _write_message(payload: dict[str, Any], framed: bool) -> None:
    raw = json.dumps(payload).encode("utf-8")
    if framed:
        sys.stdout.buffer.write(f"Content-Length: {len(raw)}\r\n\r\n".encode("ascii") + raw)
    else:
        sys.stdout.buffer.write(raw + b"\n")
    sys.stdout.buffer.flush()


def serve_mcp() -> int:
    while True:
        try:
            msg, framed = _read_message()
        except Exception as exc:
            _write_message(
                {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}},
                framed=False,
            )
            continue
        if msg is None:
            return 0
        resp = handle_request(msg)
        if resp is not None:
            _write_message(resp, framed=framed)


if __name__ == "__main__":
    raise SystemExit(serve_mcp())
