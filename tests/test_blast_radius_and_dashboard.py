"""Unit tests for DS011-DS014, blast-radius analytics, HTML dashboard export, SARIF rules, and MCP tools."""
from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from diffscope.blast_radius import compute_blast_radius
from diffscope.cli import main as cli_main
from diffscope.config import DiffscopeConfig
from diffscope.diff_parser import parse_unified_diff
from diffscope.mcp_server import handle_request
from diffscope.planner import RULE_CATALOG, build_review_plan, render_markdown_report, render_sarif, render_text_report
from diffscope.web_ui import render_html_page


def _diff(path: str, added: list[str], removed: list[str] | None = None) -> str:
    rem = removed or []
    lines = [
        f"diff --git a/{path} b/{path}",
        f"--- a/{path}",
        f"+++ b/{path}",
        f"@@ -1,{len(rem)} +1,{len(added)} @@",
    ]
    lines.extend(f"-{x}" for x in rem)
    lines.extend(f"+{x}" for x in added)
    return "\n".join(lines) + "\n"


def _plan(diff_text: str):
    return build_review_plan(parse_unified_diff(diff_text), DiffscopeConfig(workspace_root=Path(".")), source_label="test.diff")


class TestBlastRadiusAndDashboard(unittest.TestCase):
    def test_ds011_sql_injection_detection_and_clean_parameterized(self) -> None:
        bad = _diff("src/repo.py", ['cursor.execute(f"SELECT * FROM users WHERE id = {uid}")'])
        good = _diff("src/repo.py", ['cursor.execute("SELECT * FROM users WHERE id = %s", (uid,))'])
        self.assertIn("DS011", {f.rule_id for f in _plan(bad).findings})
        self.assertNotIn("DS011", {f.rule_id for f in _plan(good).findings})

    def test_ds012_iac_exposure_detection_and_clean_cidr(self) -> None:
        bad = _diff("infra/main.tf", ['cidr_blocks = ["0.0.0.0/0"]', 'acl = "public-read"'])
        good = _diff("infra/main.tf", ['cidr_blocks = ["10.0.0.0/16"]', 'acl = "private"'])
        ds012 = [f for f in _plan(bad).findings if f.rule_id == "DS012"]
        self.assertEqual(len(ds012), 2)
        self.assertNotIn("DS012", {f.rule_id for f in _plan(good).findings})

    def test_ds013_ai_placeholder_and_docs_exempt(self) -> None:
        bad = _diff("src/service.py", ["# ... existing code ...", "raise NotImplementedError('todo')"])
        docs = _diff("docs/notes.md", ["# ... existing code ...", "TODO: implement"])
        self.assertGreaterEqual(sum(1 for f in _plan(bad).findings if f.rule_id == "DS013"), 2)
        self.assertNotIn("DS013", {f.rule_id for f in _plan(docs).findings})

    def test_ds014_weak_crypto_detection_and_sha256_clean(self) -> None:
        bad = _diff("src/auth/hash.py", ["digest = hashlib.md5(pw).hexdigest()"])
        good = _diff("src/auth/hash.py", ["digest = hashlib.sha256(pw).hexdigest()"])
        self.assertIn("DS014", {f.rule_id for f in _plan(bad).findings})
        self.assertNotIn("DS014", {f.rule_id for f in _plan(good).findings})

    def test_blast_radius_verdicts_hotspots_and_time_saved(self) -> None:
        big_noise = _diff("package-lock.json", [f'  "dep_{i}": "1.0.0",' for i in range(180)])
        auth_hit = _diff("src/auth/login.py", ["skip_auth = True"])
        plan = _plan(big_noise + auth_hit)
        blast = compute_blast_radius(plan)
        self.assertEqual(blast["merge_verdict"], "BLOCK")
        self.assertIn(blast["blast_radius_tier"], ("HIGH", "CRITICAL"))
        self.assertGreater(blast["minutes_saved"], 0)
        self.assertGreater(blast["noise_reduction_pct"], 80.0)
        self.assertTrue(any(c["rule_id"] == "DS003" for c in blast["reviewer_checklist"]))
        self.assertEqual(blast["hotspots"][0]["path"], "src/auth/login.py")

        clean_plan = _plan(_diff("src/math_utils.py", ["def add(a, b): return a + b"]))
        clean_blast = compute_blast_radius(clean_plan)
        self.assertEqual(clean_blast["merge_verdict"], "SAFE_TO_MERGE")
        self.assertEqual(clean_blast["blast_radius_tier"], "LOW")

    def test_sarif_includes_full_rule_catalog(self) -> None:
        plan = _plan(_diff("src/repo.py", ['cursor.execute(f"SELECT * FROM t WHERE x = {v}")']))
        sarif = json.loads(render_sarif(plan))
        driver = sarif["runs"][0]["tool"]["driver"]
        rule_ids = {r["id"] for r in driver["rules"]}
        self.assertEqual(len(driver["rules"]), len(RULE_CATALOG))
        self.assertTrue({"DS001", "DS011", "DS012", "DS013", "DS014"}.issubset(rule_ids))

    def test_cli_html_and_json_blast_radius(self) -> None:
        diff_text = _diff("src/auth/token.py", ["digest = hashlib.sha1(b'x').hexdigest()"])
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "pr.diff"
            p.write_text(diff_text, encoding="utf-8")

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main(["--root", td, "--diff-file", str(p), "--format", "html", "--fail-on", "never"])
            self.assertEqual(rc, 0)
            html_out = buf.getvalue()
            self.assertIn("Architectural Blast Heatmap", html_out)
            self.assertIn("Targeted Reviewer Checklist", html_out)
            self.assertIn("DS014", html_out)
            self.assertIn("Overall Risk:", html_out)

            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                rc2 = cli_main(["--root", td, "--diff-file", str(p), "--format", "json", "--fail-on", "never"])
            self.assertEqual(rc2, 0)
            data = json.loads(buf2.getvalue())
            self.assertIn("blast_radius", data)
            self.assertEqual(data["blast_radius"]["merge_verdict"], "CHANGES_REQUESTED")

    def test_markdown_and_text_include_blast_summary(self) -> None:
        plan = _plan(_diff("infra/k8s.yaml", ["privileged: true"]))
        self.assertIn("Blast Radius:", render_text_report(plan))
        md = render_markdown_report(plan)
        self.assertIn("### Reviewer Checklist", md)
        self.assertIn("CHANGES_REQUESTED", md)

    def test_mcp_blast_radius_and_html_format(self) -> None:
        diff_text = _diff("src/api/users.py", ['db.execute(f"DELETE FROM users WHERE id={uid}")'])
        tools_resp = handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        tool_names = {t["name"] for t in tools_resp["result"]["tools"]}
        self.assertIn("diffscope_blast_radius", tool_names)

        br_resp = handle_request({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "diffscope_blast_radius", "arguments": {"diff_text": diff_text}},
        })
        br_data = json.loads(br_resp["result"]["content"][0]["text"])
        self.assertEqual(br_data["merge_verdict"], "CHANGES_REQUESTED")
        self.assertTrue(br_data["reviewer_checklist"])

        html_resp = handle_request({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "diffscope_review_diff", "arguments": {"diff_text": diff_text, "format": "html"}},
        })
        self.assertIn("<!doctype html>", html_resp["result"]["content"][0]["text"])


if __name__ == "__main__":
    unittest.main()
