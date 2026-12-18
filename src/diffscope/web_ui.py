"""Zero-dependency local 127.0.0.1 HTML risk-first diff reviewer (stdlib http.server)."""
from __future__ import annotations

import html
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import TCPServer

from diffscope import __version__
from diffscope.models import ReviewPlan

_STYLE = (
    "body{font-family:system-ui,sans-serif;background:#0d1117;color:#e6edf3;margin:0;padding:20px}"
    ".hdr{display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid #30363d;padding-bottom:12px;margin-bottom:16px}"
    ".file-card{background:#161b22;border:1px solid #30363d;border-radius:8px;margin-bottom:12px;padding:10px}.file-card.noise{opacity:.65}"
    "summary{cursor:pointer;font-size:14px}.badge{padding:2px 8px;border-radius:4px;font-size:12px;font-weight:bold;margin-right:6px}"
    ".badge.crit{background:#da3633;color:#fff}.badge.high{background:#d29922;color:#000}.badge.ok{background:#238636;color:#fff}"
    ".bucket{color:#79c0ff;font-family:monospace;margin-right:8px}.muted{color:#8b949e;font-size:12px}"
    ".finding{margin:6px 0;padding:6px 10px;border-radius:4px;font-size:13px;background:#21262d;border-left:4px solid #d29922}"
    ".finding.critical{border-left-color:#f85149}pre.diff{background:#0d1117;padding:8px;overflow-x:auto;font-family:monospace;font-size:12px;border-radius:6px}"
    ".hunk-hdr{color:#79c0ff;padding:3px 0}.dl.add{background:#12261e;color:#3fb950}.dl.del{background:#2d1618;color:#f85149}"
    ".ln{display:inline-block;width:44px;color:#6e7681;user-select:none}"
)


class _LoopbackHTTPServer(HTTPServer):
    """HTTPServer that skips the reverse-DNS getfqdn() lookup in server_bind().

    http.server.HTTPServer.server_bind() resolves socket.getfqdn(host), which can
    stall for tens of seconds on hosts with slow reverse DNS (for example macOS CI
    runners) before the socket starts listening. The reviewer only serves
    127.0.0.1, so no FQDN is needed.
    """

    def server_bind(self) -> None:
        TCPServer.server_bind(self)
        host, port = self.server_address[:2]
        self.server_name = str(host)
        self.server_port = port


def render_html_page(plan: ReviewPlan) -> str:
    cards: list[str] = []
    for r in plan.reviews:
        fd = r.file_diff
        badge_cls = "crit" if r.risk_score >= 35 else ("high" if r.risk_score >= 20 else "ok")
        findings_html = "".join(
            f"<div class='finding {f.severity.lower()}'><b>[{html.escape(f.severity)}] {html.escape(f.rule_id)}</b> "
            f"(line {f.line}): {html.escape(f.message)}</div>" for f in r.findings
        )
        hunks_html: list[str] = []
        for h in fd.hunks:
            hunks_html.append(f"<div class='hunk-hdr'>@@ -{h.old_start},{h.old_count} +{h.new_start},{h.new_count} @@ {html.escape(h.header)}</div>")
            for dl in h.lines:
                cls = "add" if dl.kind == "+" else ("del" if dl.kind == "-" else "ctx")
                ln = dl.new_lineno if dl.kind != "-" else dl.old_lineno
                hunks_html.append(f"<div class='dl {cls}'><span class='ln'>{ln or ''}</span>{html.escape(dl.kind + dl.text)}</div>")
        open_attr = "" if r.is_noise else " open"
        noise_tag = f" <span class='muted'>({html.escape(r.noise_reason)})</span>" if r.is_noise else ""
        cards.append(
            f"<details class='file-card{' noise' if r.is_noise else ''}'{open_attr}>"
            f"<summary><span class='badge {badge_cls}'>Risk {r.risk_score}</span> "
            f"<span class='bucket'>{html.escape(r.bucket)}</span> <b>{html.escape(fd.display_path)}</b> "
            f"<span class='stat'>+{fd.additions}/-{fd.deletions}</span>{noise_tag}</summary>"
            f"{findings_html}<pre class='diff'>{''.join(hunks_html)}</pre></details>"
        )
    return (
        f"<!doctype html><html><head><meta charset='utf-8'><title>diffscope — {html.escape(plan.source_label)}</title>"
        f"<style>{_STYLE}</style></head><body>"
        f"<div class='hdr'><div><h2 style='margin:0'>diffscope v{__version__} — {html.escape(plan.source_label)}</h2>"
        f"<div class='muted'>{plan.meaningful_files} meaningful · {plan.noise_files} noise collapsed · +{plan.total_additions}/-{plan.total_deletions}</div></div>"
        f"<div class='badge {'crit' if plan.overall_risk_score >= 35 else 'ok'}'>Overall Risk: {plan.overall_risk_score}/100 ({html.escape(plan.highest_severity)})</div></div>"
        f"{''.join(cards)}</body></html>"
    )


def serve_local_web_ui(plan: ReviewPlan, *, port: int = 8765) -> None:
    body = render_html_page(plan).encode("utf-8")

    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, fmt: str, *args: object) -> None:
            pass

    server = _LoopbackHTTPServer(("127.0.0.1", port), _Handler)
    print(f"diffscope local UI running at http://127.0.0.1:{port} (Ctrl+C to stop)", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
