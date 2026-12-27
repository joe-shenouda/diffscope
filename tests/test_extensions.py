"""Unit tests for .diffscopeignore, baseline suppression, review-comments, JS/TS checks, MCP, and action.yml."""
from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from diffscope.baseline import finding_fingerprint, load_baseline, write_baseline
from diffscope.cli import main
from diffscope.config import load_config
from diffscope.diff_parser import parse_unified_diff
from diffscope.mcp_server import handle_request
from diffscope.models import RiskFinding
from diffscope.planner import build_review_plan, render_review_comments


def _make_diff(path: str, added: list[str], removed: list[str] | None = None, *, new_start: int = 1) -> str:
    removed = removed or []
    lines = [
        f"diff --git a/{path} b/{path}",
        f"--- a/{path}",
        f"+++ b/{path}",
        f"@@ -{new_start},{len(removed) + 1} +{new_start},{len(added) + 1} @@",
    ]
    lines += [f"-{r}" for r in removed]
    lines += [f"+{a}" for a in added]
    lines.append(" anchor = 1")
    return "\n".join(lines) + "\n"


def _run_cli(argv: list[str]) -> tuple[int, str, str]:
    out_buf, err_buf = io.StringIO(), io.StringIO()
    with redirect_stdout(out_buf), redirect_stderr(err_buf):
        rc = main(argv)
    return rc, out_buf.getvalue(), err_buf.getvalue()


class TestDiffscopeExtensions(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name).resolve()

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_diffscopeignore_collapses_matching_files_as_noise(self) -> None:
        (self.root / ".diffscopeignore").write_text(
            "# Ignore generated and vendor paths\n\ngenerated/**\n*.pb.ts\nvendor/\n",
            encoding="utf-8",
        )
        cfg = load_config(self.root)
        self.assertEqual(cfg.ignore_globs, ("generated/**", "*.pb.ts", "vendor/"))

        diff = (
            _make_diff("generated/client.py", ["eval(user_input)"])
            + _make_diff("src/proto/api.pb.ts", ["export function x() { eval('1') }"])
            + _make_diff("vendor/lib/auth.py", ["verify=False"])
            + _make_diff("src/app.py", ["DEBUG = True"])
        )
        plan = build_review_plan(parse_unified_diff(diff), cfg, source_label="ignore-test")
        by_path = {r.file_diff.display_path: r for r in plan.reviews}
        self.assertTrue(by_path["generated/client.py"].is_noise)
        self.assertIn("diffscopeignore", by_path["generated/client.py"].noise_reason)
        self.assertTrue(by_path["src/proto/api.pb.ts"].is_noise)
        self.assertTrue(by_path["vendor/lib/auth.py"].is_noise)
        self.assertFalse(by_path["src/app.py"].is_noise)
        self.assertEqual([f.rule_id for f in plan.findings], ["DS009"])

    def test_baseline_write_load_line_shift_resilience_and_ci_gate(self) -> None:
        diff_v1 = _make_diff("src/api.py", ["resp = requests.get(url, verify=False)"], new_start=10)
        diff_p = self.root / "v1.diff"
        diff_p.write_text(diff_v1, encoding="utf-8")
        baseline_p = self.root / ".diffscope-baseline.json"

        rc, out, _ = _run_cli(["--root", str(self.root), "--diff-file", str(diff_p), "--write-baseline", str(baseline_p)])
        self.assertEqual(rc, 0)
        self.assertIn("Wrote 1 baseline finding(s)", out)
        self.assertEqual(len(load_baseline(baseline_p)), 1)

        # Shift finding to line 42: fingerprint remains identical and CI gate passes
        diff_v2 = _make_diff("src/api.py", ["resp = requests.get(url, verify=False)"], new_start=42)
        diff_p2 = self.root / "v2.diff"
        diff_p2.write_text(diff_v2, encoding="utf-8")
        rc2, out2, _ = _run_cli(
            ["--root", str(self.root), "--diff-file", str(diff_p2), "--baseline", str(baseline_p), "--format", "json"]
        )
        self.assertEqual(rc2, 0)
        data = json.loads(out2)
        self.assertEqual(data["findings"], [])
        self.assertEqual(data["suppressed_count"], 1)
        self.assertEqual(data["highest_severity"], "NONE")

        # --show-baseline surfaces suppressed items in text output
        rc3, out3, _ = _run_cli(
            ["--root", str(self.root), "--diff-file", str(diff_p2), "--baseline", str(baseline_p), "--show-baseline"]
        )
        self.assertEqual(rc3, 0)
        self.assertIn("BASELINE-SUPPRESSED FINDINGS:", out3)
        self.assertIn("DS003", out3)

        # Invalid baseline exits with code 2
        bad = self.root / "bad.json"
        bad.write_text('{"version": 99}', encoding="utf-8")
        rc_bad, _, err_bad = _run_cli(["--root", str(self.root), "--diff-file", str(diff_p2), "--baseline", str(bad)])
        self.assertEqual(rc_bad, 2)
        self.assertIn("error:", err_bad)

        # Fingerprints ignore line numbers in evidence
        f1 = RiskFinding("DS002", "CRITICAL", "swallowed-error", "a.py", 10, "msg", "line 10")
        f2 = RiskFinding("DS002", "CRITICAL", "swallowed-error", "a.py", 88, "msg", "line 88")
        self.assertEqual(finding_fingerprint(f1), finding_fingerprint(f2))

    def test_review_comments_format_and_secret_redaction(self) -> None:
        secret = "AKIAIOSFODNN7EXAMPLE"
        diff = (
            _make_diff("src/auth.py", [f'AWS_KEY = "{secret}"'], new_start=12)
            + _make_diff("src/ui.tsx", ["el.innerHTML = userHtml", "try { work() } catch {}"], new_start=20)
        )
        diff_p = self.root / "pr.diff"
        diff_p.write_text(diff, encoding="utf-8")
        rc, out, _ = _run_cli(
            ["--root", str(self.root), "--diff-file", str(diff_p), "--format", "review-comments", "--fail-on", "never"]
        )
        self.assertEqual(rc, 0)
        self.assertIn("### `src/auth.py`", out)
        self.assertIn("### `src/ui.tsx`", out)
        self.assertIn("Suggested fix:", out)
        self.assertIn("[REDACTED]", out)
        self.assertNotIn(secret, out)

        clean_plan = build_review_plan([], load_config(self.root), source_label="empty")
        self.assertIn("No active risk findings", render_review_comments(clean_plan))

    def test_js_ts_exported_signature_and_empty_catch(self) -> None:
        diff = _make_diff(
            "src/api/client.ts",
            [
                "export async function fetchOrder(id: string, tenantId: string) {",
                "  try { return await run(id, tenantId); } catch {}",
                "  return dangerouslySetInnerHTML;",
                "}",
            ],
            [
                "export async function fetchOrder(id: string) {",
            ],
            new_start=5,
        )
        plan = build_review_plan(parse_unified_diff(diff), load_config(self.root), source_label="ts")
        rules = {f.rule_id for f in plan.findings}
        self.assertTrue({"DS007", "DS002", "DS006"}.issubset(rules))
        self.assertIn("~sig:1", plan.reviews[0].ast_summary)

    def test_mcp_server_initialize_list_and_call(self) -> None:
        init_resp = handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        self.assertIsNotNone(init_resp)
        assert init_resp is not None
        self.assertEqual(init_resp["result"]["serverInfo"]["name"], "diffscope")

        list_resp = handle_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        assert list_resp is not None
        tool_names = {t["name"] for t in list_resp["result"]["tools"]}
        self.assertEqual(tool_names, {"diffscope_review_diff", "diffscope_blast_radius", "diffscope_list_rules"})
        for t in list_resp["result"]["tools"]:
            self.assertTrue(t["annotations"]["readOnlyHint"])

        rules_resp = handle_request(
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "diffscope_list_rules", "arguments": {}}}
        )
        assert rules_resp is not None
        rules_data = json.loads(rules_resp["result"]["content"][0]["text"])
        self.assertEqual(len(rules_data["rules"]), 14)

        diff = _make_diff("src/app.py", ["DEBUG = True"])
        rev_resp = handle_request(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "diffscope_review_diff",
                    "arguments": {"diff_text": diff, "format": "json", "fail_on": "medium"},
                },
            }
        )
        assert rev_resp is not None
        rev_data = json.loads(rev_resp["result"]["content"][0]["text"])
        self.assertTrue(rev_data["ci_failed"])
        self.assertEqual(rev_data["findings"][0]["rule_id"], "DS009")

    def test_action_yml_exists_and_valid(self) -> None:
        action_path = Path(__file__).resolve().parents[1] / "action.yml"
        text = action_path.read_text(encoding="utf-8")
        self.assertIn("using: composite", text)
        self.assertIn("sarif-output:", text)
        self.assertIn("post-comment:", text)


if __name__ == "__main__":
    unittest.main()
