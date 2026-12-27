"""Zero-dependency interactive HTML PR review dashboard and 127.0.0.1 local server."""
from __future__ import annotations

import html
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import TCPServer

from diffscope import __version__
from diffscope.blast_radius import compute_blast_radius
from diffscope.models import ReviewPlan

_STYLE = (
    ":root{--bg:#0b1017;--panel:#131a24;--card:#161f2c;--border:#263244;--text:#e6edf3;--muted:#8b9bb0;"
    "--crit:#f85149;--high:#e3b341;--med:#58a6ff;--ok:#3fb950;--accent:#79c0ff}"
    "*{box-sizing:border-box}body{font-family:system-ui,-apple-system,Segoe UI,sans-serif;background:var(--bg);color:var(--text);margin:0;padding:24px;line-height:1.45}"
    ".wrap{max-width:1280px;margin:0 auto}"
    ".hdr{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:12px;border-bottom:1px solid var(--border);padding-bottom:16px;margin-bottom:18px}"
    ".kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:12px;margin-bottom:18px}"
    ".kpi{background:var(--panel);border:1px solid var(--border);border-radius:10px;padding:14px}"
    ".kpi-lbl{font-size:11px;text-transform:uppercase;letter-spacing:.06em;color:var(--muted)}"
    ".kpi-val{font-size:22px;font-weight:700;margin-top:4px}.kpi-sub{font-size:12px;color:var(--muted);margin-top:2px}"
    ".grid2{display:grid;grid-template-columns:1.2fr 1fr;gap:14px;margin-bottom:18px}"
    "@media(max-width:900px){.grid2{grid-template-columns:1fr}}"
    ".panel{background:var(--panel);border:1px solid var(--border);border-radius:10px;padding:14px}"
    ".panel h3{margin:0 0 10px;font-size:14px;color:var(--accent)}"
    ".hm-row{display:flex;align-items:center;gap:8px;margin-bottom:8px;font-size:12px;cursor:pointer;padding:4px 6px;border-radius:6px}"
    ".hm-row:hover{background:#1b2534}.hm-name{width:155px;font-family:monospace;color:var(--text)}"
    ".hm-bar-bg{flex:1;height:10px;background:#0d141d;border-radius:999px;overflow:hidden}"
    ".hm-bar{height:100%;border-radius:999px}.hm-meta{width:120px;text-align:right;color:var(--muted)}"
    ".chk-item{display:flex;gap:8px;align-items:flex-start;margin-bottom:8px;font-size:13px}"
    ".chk-item input{margin-top:3px}.chk-item.done{opacity:.55;text-decoration:line-through}"
    ".toolbar{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:14px;background:var(--panel);padding:10px 12px;border:1px solid var(--border);border-radius:10px}"
    ".pill{background:#1d2838;color:var(--text);border:1px solid var(--border);border-radius:999px;padding:5px 12px;font-size:12px;cursor:pointer}"
    ".pill.active{background:var(--accent);color:#0b1017;border-color:var(--accent);font-weight:700}"
    ".search{flex:1;min-width:200px;background:#0b1017;color:var(--text);border:1px solid var(--border);border-radius:8px;padding:6px 10px;font-size:13px}"
    ".prog-wrap{display:flex;align-items:center;gap:8px;font-size:12px;color:var(--muted)}"
    ".file-card{background:var(--card);border:1px solid var(--border);border-radius:10px;margin-bottom:12px;padding:10px 12px}"
    ".file-card.noise{opacity:.68}.file-card.hidden{display:none}.file-card.reviewed{border-color:#238636}"
    "summary{cursor:pointer;font-size:14px;display:flex;flex-wrap:wrap;align-items:center;gap:8px}"
    ".badge{padding:3px 9px;border-radius:6px;font-size:12px;font-weight:700;display:inline-block}"
    ".badge.crit{background:#da3633;color:#fff}.badge.high{background:#d29922;color:#0b1017}.badge.med{background:#1f6feb;color:#fff}.badge.ok{background:#238636;color:#fff}"
    ".bucket{color:var(--accent);font-family:monospace;font-size:12px}.muted{color:var(--muted);font-size:12px}.stat{font-family:monospace;font-size:12px;color:var(--muted)}"
    ".finding{margin:8px 0;padding:8px 10px;border-radius:6px;font-size:13px;background:#1e2633;border-left:4px solid var(--high)}"
    ".finding.critical{border-left-color:var(--crit)}.finding.medium{border-left-color:var(--med)}.finding.low{border-left-color:var(--ok)}"
    "pre.diff{background:#0b1017;padding:10px;overflow-x:auto;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;border-radius:8px;border:1px solid var(--border)}"
    ".hunk-hdr{color:var(--accent);padding:3px 0}.dl.add{background:#11291e;color:#3fb950}.dl.del{background:#2e1619;color:#f85149}"
    ".ln{display:inline-block;width:44px;color:#6e7681;user-select:none}.rev-lbl{margin-left:auto;font-size:12px;color:var(--muted);display:flex;align-items:center;gap:4px}"
)

_SCRIPT = """
(function(){
  const cards = Array.from(document.querySelectorAll('.file-card'));
  const pills = Array.from(document.querySelectorAll('.pill[data-filter]'));
  const search = document.getElementById('ds-search');
  const noiseToggle = document.getElementById('ds-show-noise');
  const progEl = document.getElementById('ds-progress');
  let activeFilter = 'ALL';
  let activeBucket = '';

  function updateProgress(){
    const boxes = Array.from(document.querySelectorAll('.rev-box'));
    const done = boxes.filter(b => b.checked).length;
    if (progEl) progEl.textContent = done + '/' + boxes.length + ' reviewed';
  }

  function applyFilters(){
    const q = (search && search.value || '').trim().toLowerCase();
    const showNoise = !!(noiseToggle && noiseToggle.checked);
    cards.forEach(card => {
      const isNoise = card.dataset.noise === '1';
      const sev = card.dataset.sev || 'NONE';
      const bucket = card.dataset.bucket || '';
      const path = (card.dataset.path || '').toLowerCase();
      let visible = true;
      if (isNoise && !showNoise && activeFilter !== 'NOISE') visible = false;
      if (activeFilter === 'NOISE') visible = isNoise;
      else if (activeFilter !== 'ALL') visible = !isNoise && sev === activeFilter;
      if (activeBucket && bucket !== activeBucket) visible = false;
      if (q && !path.includes(q) && !bucket.toLowerCase().includes(q)) visible = false;
      card.classList.toggle('hidden', !visible);
    });
  }

  pills.forEach(p => p.addEventListener('click', () => {
    activeFilter = p.dataset.filter;
    activeBucket = '';
    pills.forEach(x => x.classList.toggle('active', x === p));
    applyFilters();
  }));
  document.querySelectorAll('.hm-row[data-bucket]').forEach(row => row.addEventListener('click', () => {
    activeBucket = activeBucket === row.dataset.bucket ? '' : row.dataset.bucket;
    applyFilters();
  }));
  if (search) search.addEventListener('input', applyFilters);
  if (noiseToggle) noiseToggle.addEventListener('change', applyFilters);
  document.querySelectorAll('.rev-box').forEach(cb => cb.addEventListener('change', (e) => {
    const card = cb.closest('.file-card');
    if (card) card.classList.toggle('reviewed', cb.checked);
    updateProgress();
  }));
  document.querySelectorAll('.chk-item input').forEach(cb => cb.addEventListener('change', () => {
    cb.closest('.chk-item').classList.toggle('done', cb.checked);
  }));
  updateProgress();
  applyFilters();
})();
"""


class _LoopbackHTTPServer(HTTPServer):
    """HTTPServer that skips the reverse-DNS getfqdn() lookup in server_bind()."""

    def server_bind(self) -> None:
        TCPServer.server_bind(self)
        host, port = self.server_address[:2]
        self.server_name = str(host)
        self.server_port = port


def _verdict_badge_cls(verdict: str) -> str:
    if verdict == "BLOCK":
        return "crit"
    if verdict == "CHANGES_REQUESTED":
        return "high"
    if verdict == "REVIEW_CAREFULLY":
        return "med"
    return "ok"


def render_html_page(plan: ReviewPlan) -> str:
    blast = compute_blast_radius(plan)
    cards: list[str] = []
    for idx, r in enumerate(plan.reviews):
        fd = r.file_diff
        badge_cls = "crit" if r.risk_score >= 35 else ("high" if r.risk_score >= 20 else ("med" if r.risk_score >= 10 else "ok"))
        top_sev = r.findings[0].severity if r.findings else "NONE"
        findings_html = "".join(
            f"<div class='finding {f.severity.lower()}'><b>[{html.escape(f.severity)}] {html.escape(f.rule_id)}</b> "
            f"(line {f.line}): {html.escape(f.message)}</div>"
            for f in r.findings
        )
        hunks_html: list[str] = []
        for h in fd.hunks:
            hunks_html.append(
                f"<div class='hunk-hdr'>@@ -{h.old_start},{h.old_count} +{h.new_start},{h.new_count} @@ {html.escape(h.header)}</div>"
            )
            for dl in h.lines:
                cls = "add" if dl.kind == "+" else ("del" if dl.kind == "-" else "ctx")
                ln = dl.new_lineno if dl.kind != "-" else dl.old_lineno
                hunks_html.append(f"<div class='dl {cls}'><span class='ln'>{ln or ''}</span>{html.escape(dl.kind + dl.text)}</div>")
        open_attr = "" if r.is_noise else " open"
        noise_tag = f" <span class='muted'>({html.escape(r.noise_reason)})</span>" if r.is_noise else ""
        ast_tag = f" <span class='muted'>[{html.escape(r.ast_summary)}]</span>" if r.ast_summary else ""
        rev_chk = (
            "" if r.is_noise else
            f"<label class='rev-lbl' onclick='event.stopPropagation()'><input type='checkbox' class='rev-box' data-idx='{idx}'> Reviewed</label>"
        )
        cards.append(
            f"<details class='file-card{' noise' if r.is_noise else ''}' data-noise='{'1' if r.is_noise else '0'}' "
            f"data-sev='{html.escape(top_sev)}' data-bucket='{html.escape(r.bucket)}' "
            f"data-path='{html.escape(fd.display_path)}'{open_attr}>"
            f"<summary><span class='badge {badge_cls}'>Risk {r.risk_score}</span>"
            f"<span class='bucket'>{html.escape(r.bucket)}</span>"
            f"<b>{html.escape(fd.display_path)}</b>"
            f"<span class='stat'>+{fd.additions}/-{fd.deletions}</span>{ast_tag}{noise_tag}{rev_chk}</summary>"
            f"{findings_html}<pre class='diff'>{''.join(hunks_html)}</pre></details>"
        )

    max_lines = max((b["additions"] + b["deletions"] for b in blast["bucket_heatmap"]), default=1) or 1
    heatmap_rows = []
    for b in blast["bucket_heatmap"]:
        lines_cnt = b["additions"] + b["deletions"]
        pct = max(6, int(round((lines_cnt / max_lines) * 100)))
        bar_col = "#f85149" if b["max_risk"] >= 35 else ("#e3b341" if b["max_risk"] >= 20 else ("#58a6ff" if b["bucket"] != "NOISE" else "#484f58"))
        heatmap_rows.append(
            f"<div class='hm-row' data-bucket='{html.escape(b['bucket'])}' title='Click to filter by bucket'>"
            f"<span class='hm-name'>{html.escape(b['bucket'])}</span>"
            f"<div class='hm-bar-bg'><div class='hm-bar' style='width:{pct}%;background:{bar_col}'></div></div>"
            f"<span class='hm-meta'>{b['file_count']}f · {b['finding_count']} risk</span></div>"
        )

    checklist_html = "".join(
        f"<label class='chk-item'><input type='checkbox'><span><b>[{html.escape(c['area'])}]</b> {html.escape(c['item'])}</span></label>"
        for c in blast["reviewer_checklist"]
    )
    v_cls = _verdict_badge_cls(blast["merge_verdict"])
    overall_cls = "crit" if plan.overall_risk_score >= 35 else ("high" if plan.overall_risk_score >= 20 else "ok")

    return (
        f"<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        f"<meta name='viewport' content='width=device-width,initial-scale=1'>"
        f"<title>diffscope — {html.escape(plan.source_label)}</title>"
        f"<style>{_STYLE}</style></head><body><div class='wrap'>"
        f"<div class='hdr'><div><h2 style='margin:0'>diffscope v{__version__} — {html.escape(plan.source_label)}</h2>"
        f"<div class='muted'>{plan.meaningful_files} meaningful · {plan.noise_files} noise collapsed · +{plan.total_additions}/-{plan.total_deletions}</div></div>"
        f"<div style='display:flex;gap:8px;align-items:center'>"
        f"<span class='badge {v_cls}'>{html.escape(blast['merge_verdict'])}</span>"
        f"<span class='badge {overall_cls}'>Overall Risk: {plan.overall_risk_score}/100 ({html.escape(plan.highest_severity)})</span></div></div>"
        f"<div class='kpis'>"
        f"<div class='kpi'><div class='kpi-lbl'>Blast Radius</div><div class='kpi-val'>{blast['blast_radius_score']}/100</div><div class='kpi-sub'>Tier: {html.escape(blast['blast_radius_tier'])}</div></div>"
        f"<div class='kpi'><div class='kpi-lbl'>Active Findings</div><div class='kpi-val'>{len(plan.findings)}</div><div class='kpi-sub'>{len(plan.suppressed_findings)} baseline-suppressed</div></div>"
        f"<div class='kpi'><div class='kpi-lbl'>Focused Review Time</div><div class='kpi-val'>~{blast['estimated_review_minutes']} min</div><div class='kpi-sub'>Saved ~{blast['minutes_saved']} min ({blast['noise_reduction_pct']}% noise collapsed)</div></div>"
        f"<div class='kpi'><div class='kpi-lbl'>Merge Guidance</div><div class='kpi-val' style='font-size:15px'>{html.escape(blast['merge_verdict'])}</div><div class='kpi-sub'>{html.escape(blast['verdict_reason'])}</div></div>"
        f"</div>"
        f"<div class='grid2'>"
        f"<div class='panel'><h3>Architectural Blast Heatmap (click to filter)</h3>{''.join(heatmap_rows) or '<div class=muted>No files in diff.</div>'}</div>"
        f"<div class='panel'><h3>Targeted Reviewer Checklist</h3>{checklist_html or '<div class=muted>No action items.</div>'}</div>"
        f"</div>"
        f"<div class='toolbar'>"
        f"<button class='pill active' data-filter='ALL'>All Meaningful</button>"
        f"<button class='pill' data-filter='CRITICAL'>Critical</button>"
        f"<button class='pill' data-filter='HIGH'>High</button>"
        f"<button class='pill' data-filter='MEDIUM'>Medium</button>"
        f"<button class='pill' data-filter='NOISE'>Collapsed Noise ({plan.noise_files})</button>"
        f"<input id='ds-search' class='search' placeholder='Filter files or buckets...'>"
        f"<label class='muted'><input id='ds-show-noise' type='checkbox'> Show noise inline</label>"
        f"<span id='ds-progress' class='prog-wrap'></span>"
        f"</div>"
        f"{''.join(cards)}"
        f"</div><script>{_SCRIPT}</script></body></html>"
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
