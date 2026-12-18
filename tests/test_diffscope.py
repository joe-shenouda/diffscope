"""Complete unit & end-to-end tests for diffscope parser, AST diff, risk rules, and formatters."""
import http.client
import io
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from diffscope.analyzers import analyze_python_ast_diff
from diffscope.cli import main
from diffscope.config import DiffscopeConfig, _parse_toml_fallback, load_config
from diffscope.diff_parser import parse_unified_diff
from diffscope.models import ReviewPlan
from diffscope.planner import build_review_plan, render_markdown_report, render_sarif, render_text_report, should_fail_ci
from diffscope.web_ui import render_html_page

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    tomllib = None

SRC_DIR = Path(__file__).resolve().parents[1] / "src"

SAMPLE_AI_PR_DIFF = """diff --git a/package-lock.json b/package-lock.json
--- a/package-lock.json
+++ b/package-lock.json
@@ -1,3 +1,3 @@
 {
-  "version": "1.0.0"
+  "version": "1.0.1"
 }
diff --git a/src/utils.py b/src/utils.py
--- a/src/utils.py
+++ b/src/utils.py
@@ -1,2 +1,2 @@
-def add(a,b):
-    return a+b
+def add(a, b):
+    return a + b
diff --git a/src/auth/middleware.py b/src/auth/middleware.py
--- a/src/auth/middleware.py
+++ b/src/auth/middleware.py
@@ -10,6 +10,4 @@ def delete_account(req):
-@login_required
 def delete_account(req):
     try:
         perform_delete(req.user)
-    except DBError:
-        raise
+    except Exception: pass
diff --git a/migrations/004_idx.sql b/migrations/004_idx.sql
new file mode 100644
--- /dev/null
+++ b/migrations/004_idx.sql
@@ -0,0 +1,2 @@
+CREATE INDEX idx_orders_uid ON orders (user_id);
+DROP TABLE legacy_audit;
diff --git a/tests/test_auth.py b/tests/test_auth.py
--- a/tests/test_auth.py
+++ b/tests/test_auth.py
@@ -5,2 +5,2 @@ def test_delete():
     res = delete_account(req)
-    assert res.status == 403
+    pass
"""


def _single_file_diff(path: str, added: list[str], removed: list[str] | None = None, *, status: str = "M") -> str:
    removed = removed or []
    lines = [f"diff --git a/{path} b/{path}"]
    if status == "A":
        lines += ["new file mode 100644", "--- /dev/null", f"+++ b/{path}", f"@@ -0,0 +1,{len(added)} @@"]
        lines += [f"+{a}" for a in added]
        return "\n".join(lines) + "\n"
    lines += [f"--- a/{path}", f"+++ b/{path}", f"@@ -1,{len(removed) + 1} +1,{len(added) + 1} @@"]
    lines += [f"-{r}" for r in removed]
    lines += [f"+{a}" for a in added]
    lines.append(" context_anchor = True")
    return "\n".join(lines) + "\n"


def _plan(diff_text: str, *, config: DiffscopeConfig | None = None) -> ReviewPlan:
    cfg = config or DiffscopeConfig(workspace_root=Path(tempfile.gettempdir()))
    return build_review_plan(parse_unified_diff(diff_text), cfg, source_label="test")


def _run_cli(argv: list[str]) -> tuple[int, str]:
    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = main(argv)
    return rc, buf.getvalue()


class TestDiffscope(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name).resolve()
        self.cfg = DiffscopeConfig(workspace_root=self.root)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    # ------------------------------------------------------------------ handbook acceptance tests

    def test_parses_diff_collapses_noise_and_ranks_risks_first(self) -> None:
        fds = parse_unified_diff(SAMPLE_AI_PR_DIFF)
        self.assertEqual(len(fds), 5)
        plan = build_review_plan(fds, self.cfg, source_label="PR #42")
        self.assertEqual((plan.noise_files, plan.meaningful_files), (2, 3))
        rule_ids = {f.rule_id for f in plan.findings}
        self.assertTrue({"DS001", "DS002", "DS003", "DS004"}.issubset(rule_ids))
        self.assertFalse(plan.reviews[0].is_noise)
        self.assertTrue(plan.reviews[-1].is_noise)
        self.assertTrue(should_fail_ci(plan, "critical"))
        self.assertIn("DS003", render_markdown_report(plan))
        self.assertEqual(json.loads(render_sarif(plan))["version"], "2.1.0")
        self.assertIn("Overall Risk:", render_html_page(plan))

    def test_python_ast_equivalence_and_signature_detection(self) -> None:
        _, _, is_fmt = analyze_python_ast_diff("def f(x):\n    return x+1\n", "# c\ndef f(x):\n    return x + 1\n", "a.py")
        self.assertTrue(is_fmt)
        summary, findings, is_fmt2 = analyze_python_ast_diff(
            "def charge(user_id, amount):\n    assert amount > 0\n    return True\n",
            "def charge(user_id, amount, currency):\n    try:\n        return True\n    except Exception:\n        pass\n",
            "pay.py",
        )
        self.assertFalse(is_fmt2)
        self.assertTrue({"DS001", "DS002", "DS007"}.issubset({f.rule_id for f in findings}))
        self.assertIn("~sig:1", summary)

    def test_cli_diff_file_and_toml_config(self) -> None:
        diff_p = self.root / "pr.diff"
        diff_p.write_text(SAMPLE_AI_PR_DIFF, encoding="utf-8")
        (self.root / ".diffscope.toml").write_text('[review]\nfail_on = "never"\ndisabled_rules = ["DS004"]\n', encoding="utf-8")
        self.assertIn("DS004", load_config(self.root).disabled_rules)
        rc, out = _run_cli(["--root", str(self.root), "--diff-file", str(diff_p), "--format", "json"])
        self.assertEqual(rc, 0)
        self.assertNotIn("DS004", {f["rule_id"] for f in json.loads(out)["findings"]})

    # ------------------------------------------------------------------ noise collapse & parser

    def test_ast_equivalent_python_reformat_collapses_to_noise(self) -> None:
        diff = _single_file_diff("src/calc.py", ["# reformatted", "def add(a, b):", "    return a + b"], ["def add(a,b):", "    return a+b"])
        fds = parse_unified_diff(diff)
        # the added comment defeats the mechanical whitespace check, so without contents the file stays meaningful
        self.assertFalse(build_review_plan(fds, self.cfg).reviews[0].is_noise)
        # with contents the AST comparison certifies it as AST-identical
        plan = build_review_plan(fds, self.cfg, file_contents={"src/calc.py": ("def add(a,b):\n    return a+b\n", "# reformatted\ndef add(a, b):\n    return a + b\n")})
        self.assertTrue(plan.reviews[0].is_noise)
        self.assertEqual(plan.reviews[0].noise_reason, "AST-equivalent Python formatting change")
        self.assertEqual(plan.findings, ())

    def test_parser_handles_rename_binary_and_deleted_files(self) -> None:
        diff = (
            "diff --git a/old_name.py b/new_name.py\n"
            "similarity index 100%\n"
            "rename from old_name.py\n"
            "rename to new_name.py\n"
            "diff --git a/assets/logo.png b/assets/logo.png\n"
            "index 1234567..89abcde 100644\n"
            "Binary files a/assets/logo.png and b/assets/logo.png differ\n"
            "diff --git a/legacy/old.sql b/legacy/old.sql\n"
            "deleted file mode 100644\n"
            "--- a/legacy/old.sql\n"
            "+++ /dev/null\n"
            "@@ -1,2 +0,0 @@\n"
            "-DROP TABLE users;\n"
            "-SELECT 1;\n"
        )
        fds = parse_unified_diff(diff)
        self.assertEqual([fd.status for fd in fds], ["R", "M", "D"])
        self.assertTrue(fds[1].is_binary)
        plan = build_review_plan(fds, self.cfg, source_label="test")
        by_path = {r.file_diff.display_path: r for r in plan.reviews}
        self.assertTrue(by_path["new_name.py"].is_noise)
        self.assertIn("pure rename", by_path["new_name.py"].noise_reason)
        self.assertTrue(by_path["assets/logo.png"].is_noise)
        self.assertEqual(by_path["assets/logo.png"].noise_reason, "binary asset")
        self.assertFalse(by_path["legacy/old.sql"].is_noise)
        self.assertEqual(by_path["legacy/old.sql"].file_diff.deletions, 2)
        self.assertEqual(by_path["legacy/old.sql"].bucket, "DATABASE_MIGRATION")
        self.assertEqual(by_path["legacy/old.sql"].risk_score, 15)

    def test_text_report_collapses_noise_and_show_noise_expands(self) -> None:
        plan = build_review_plan(parse_unified_diff(SAMPLE_AI_PR_DIFF), self.cfg, source_label="PR #42")
        hidden = render_text_report(plan)
        self.assertIn("2 mechanical noise file(s) collapsed", hidden)
        self.assertNotIn("package-lock.json", hidden)
        expanded = render_text_report(plan, show_noise=True)
        self.assertIn("package-lock.json", expanded)
        self.assertIn("src/utils.py", expanded)
        self.assertIn("RISK-FIRST READING ORDER:", expanded)

    # ------------------------------------------------------------------ DS001-DS010 detection + clean checks

    def test_secret_redaction_ds005(self) -> None:
        secret = "AKIAIOSFODNN7EXAMPLE"
        plan = _plan(_single_file_diff("src/settings.py", [f'AWS_KEY = "{secret}"']))
        ds005 = [f for f in plan.findings if f.rule_id == "DS005"]
        self.assertEqual(len(ds005), 1)
        self.assertEqual(ds005[0].severity, "CRITICAL")
        self.assertEqual(ds005[0].evidence, "[REDACTED]")
        for rendered in (json.dumps(plan.to_dict()), render_markdown_report(plan), render_sarif(plan)):
            self.assertNotIn(secret, rendered)
            self.assertIn("DS005", rendered)
        page = render_html_page(plan)
        finding_block = page.split("<div class='finding critical'>", 1)[1].split("</div>", 1)[0]
        self.assertNotIn(secret, finding_block)
        self.assertIn("DS005", finding_block)
        self.assertIn("High-confidence credential or private key added", finding_block)
        for line in ('token = "ghp_' + "a" * 36 + '"', 'key = "sk_live_' + "A" * 24 + '"', 'PRIVATE_KEY = "-----BEGIN RSA PRIVATE KEY-----"'):
            flagged = _plan(_single_file_diff("src/cfg.py", [line]))
            self.assertTrue(any(f.rule_id == "DS005" and f.evidence == "[REDACTED]" for f in flagged.findings), line)
        clean = _plan(_single_file_diff("src/cfg.py", ['AWS_ACCESS_KEY_ENV = "AWS_ACCESS_KEY_ID"']))
        self.assertNotIn("DS005", {f.rule_id for f in clean.findings})

    def test_ds006_ds009_detection_and_safe_alternatives(self) -> None:
        sink_diff = _single_file_diff("src/handler.py", [
            "    subprocess.run(cmd, shell=True)",
            "    yaml.load(blob)",
            "    pickle.loads(data)",
        ])
        self.assertIn("DS006", {f.rule_id for f in _plan(sink_diff).findings})
        clean_diff = _single_file_diff("src/handler.py", [
            "    yaml.load(blob, Loader=yaml.SafeLoader)",
            "    subprocess.run(cmd, shell=False)",
            '    subprocess.run(["ls", "-la"])',
        ])
        self.assertNotIn("DS006", {f.rule_id for f in _plan(clean_diff).findings})

        dbg_diff = _single_file_diff("src/app.py", ["DEBUG = True", "conn = connect(sslmode=disable)"])
        self.assertEqual(sum(1 for f in _plan(dbg_diff).findings if f.rule_id == "DS009"), 2)
        clean_dbg = _single_file_diff("src/app.py", ["DEBUG = False", "conn = connect(sslmode=require)"])
        self.assertNotIn("DS009", {f.rule_id for f in _plan(clean_dbg).findings})

    def test_ds003_auth_bypass_and_non_regression(self) -> None:
        diff = _single_file_diff("src/client.py", [
            "resp = requests.get(url, verify=False)",
            'headers = {"Access-Control-Allow-Origin": "*"}',
        ])
        ds003 = [f for f in _plan(diff).findings if f.rule_id == "DS003"]
        self.assertEqual(len(ds003), 2)
        self.assertEqual({f.category for f in ds003}, {"auth-bypass"})
        self.assertTrue(all(f.severity == "CRITICAL" for f in ds003))
        clean = _single_file_diff("src/client.py", [
            "resp = requests.get(url, verify=True)",
            'headers = {"Access-Control-Allow-Origin": "https://app.example.com"}',
        ])
        self.assertNotIn("DS003", {f.rule_id for f in _plan(clean).findings})

    def test_ds003_guard_removal_and_restoration(self) -> None:
        removed_guard = _single_file_diff("src/auth/views.py", ["def profile(request):"], ["@login_required", "def profile(request):"])
        self.assertIn("DS003", {f.rule_id for f in _plan(removed_guard).findings})
        kept_guard = _single_file_diff("src/auth/views.py", ["@login_required", "def profile(request):", "    return render(request)"], ["@login_required", "def profile(request):"])
        self.assertNotIn("DS003", {f.rule_id for f in _plan(kept_guard).findings})

    def test_ds008_ci_and_manifest_detection_with_clean_docs(self) -> None:
        wf = _single_file_diff(".github/workflows/ci.yml", ["      - run: echo hi"], ["      - run: echo bye"])
        plan = _plan(wf)
        self.assertEqual([f.category for f in plan.findings], ["supply-chain-ci"])
        self.assertEqual(plan.findings[0].rule_id, "DS008")
        self.assertEqual(plan.findings[0].severity, "HIGH")
        self.assertEqual(plan.reviews[0].bucket, "CONFIG_INFRA")
        manifest = _single_file_diff("pyproject.toml", ['dependencies = ["requests"]'], ["dependencies = []"])
        self.assertIn("DS008", {f.rule_id for f in _plan(manifest).findings})
        docs = _single_file_diff("README.md", ["Updated the install section."], ["Old install section."])
        self.assertNotIn("DS008", {f.rule_id for f in _plan(docs).findings})

    def test_ds010_high_churn_detection_and_docs_exemption(self) -> None:
        added = [f"x_{i} = {i}" for i in range(360)]
        code_plan = _plan(_single_file_diff("src/big_module.py", added, []))
        ds010 = [f for f in code_plan.findings if f.rule_id == "DS010"]
        self.assertEqual(len(ds010), 1)
        self.assertEqual(ds010[0].severity, "MEDIUM")
        self.assertEqual(ds010[0].category, "high-churn")
        doc_plan = _plan(_single_file_diff("docs/guide.md", added, []))
        self.assertEqual(doc_plan.reviews[0].bucket, "DOCS")
        self.assertNotIn("DS010", {f.rule_id for f in doc_plan.findings})

    def test_ds001_skip_and_ds002_safe_handler_non_regression(self) -> None:
        skip_diff = _single_file_diff("tests/test_billing.py", ["@pytest.mark.skip", "def test_refund():", "    assert refund() == 1"])
        self.assertIn("DS001", {f.rule_id for f in _plan(skip_diff).findings})
        ok_diff = _single_file_diff(
            "tests/test_billing.py",
            ["def test_refund():", "    assert refund() == 1"],
            ["def test_refund():", "    result = refund()"],
        )
        self.assertNotIn("DS001", {f.rule_id for f in _plan(ok_diff).findings})
        safe_handler = _single_file_diff(
            "src/worker.py",
            ["    except Exception:", '        logger.exception("job failed")'],
            ["    except Exception:", "        pass"],
        )
        self.assertNotIn("DS002", {f.rule_id for f in _plan(safe_handler).findings})

    def test_clean_diff_scores_zero_and_gate_thresholds(self) -> None:
        clean = _plan(_single_file_diff("src/pricing.py", ["def total(items):", "    return sum(i.price for i in items)"]))
        self.assertEqual(clean.findings, ())
        self.assertEqual(clean.overall_risk_score, 0)
        self.assertEqual(clean.highest_severity, "NONE")
        self.assertFalse(should_fail_ci(clean, "critical"))
        self.assertFalse(should_fail_ci(clean, "never"))
        medium = _plan(_single_file_diff("src/app.py", ["DEBUG = True"]))
        self.assertEqual(medium.highest_severity, "MEDIUM")
        self.assertFalse(should_fail_ci(medium, "critical"))
        self.assertFalse(should_fail_ci(medium, "high"))
        self.assertTrue(should_fail_ci(medium, "medium"))
        self.assertFalse(should_fail_ci(medium, "never"))

    # ------------------------------------------------------------------ config, bridge, CLI & web

    def test_toml_fallback_parser_matches_reference(self) -> None:
        sample = (
            "# diffscope test config\n"
            "[review]\n"
            'fail_on = "high"   # critical | high | medium | never\n'
            "collapse_noise = false\n"
            "noise_globs = [\n"
            '  "generated/**",\n'
            '  "*.generated.ts",  # generated TypeScript\n'
            "]\n"
            'disabled_rules = ["DS004", "DS010"]\n'
            "web_port = 9000\n"
        )
        parsed = _parse_toml_fallback(sample)
        self.assertEqual(parsed["review"]["fail_on"], "high")
        self.assertIs(parsed["review"]["collapse_noise"], False)
        self.assertEqual(parsed["review"]["noise_globs"], ["generated/**", "*.generated.ts"])
        self.assertEqual(parsed["review"]["disabled_rules"], ["DS004", "DS010"])
        self.assertEqual(parsed["review"]["web_port"], 9000)
        if tomllib is not None:
            self.assertEqual(parsed, tomllib.loads(sample))

    def test_config_collapse_noise_false_disables_noise_collapse(self) -> None:
        (self.root / ".diffscope.toml").write_text("[review]\ncollapse_noise = false\n", encoding="utf-8")
        cfg = load_config(self.root)
        self.assertFalse(cfg.collapse_noise)
        plan = build_review_plan(parse_unified_diff(SAMPLE_AI_PR_DIFF), cfg, source_label="PR #42")
        self.assertEqual(plan.noise_files, 0)
        self.assertEqual(plan.meaningful_files, 5)

    def test_external_pg_analyzer_bridge_relative_to_workspace_root(self) -> None:
        tools_dir = self.root / "tools"
        tools_dir.mkdir()
        fake = tools_dir / "fake_pg_analyzer.py"
        fake.write_text(
            "import json, sys\n"
            "payload = {'file': sys.argv[1], 'count': 1, 'findings': [{'rule_id': 'PG001', 'severity': 'CRITICAL', "
            "'lock_level': 'ACCESS EXCLUSIVE', 'line': 1, 'statement': 'CREATE INDEX ...', "
            "'remediation': 'Use CREATE INDEX CONCURRENTLY.'}]}\n"
            "print(json.dumps(payload))\n"
            "sys.exit(1)\n",
            encoding="utf-8",
        )
        mig = self.root / "migrations"
        mig.mkdir()
        (mig / "001_add_idx.sql").write_text("CREATE INDEX CONCURRENTLY idx_a ON a (b);\n", encoding="utf-8")
        (self.root / ".diffscope.toml").write_text('[review]\npg_analyzer_script = "tools/fake_pg_analyzer.py"\n', encoding="utf-8")
        cfg = load_config(self.root)
        diff = _single_file_diff("migrations/001_add_idx.sql", ["CREATE INDEX CONCURRENTLY idx_a ON a (b);"], status="A")
        plan = build_review_plan(parse_unified_diff(diff), cfg, source_label="test")
        bridge = [f for f in plan.findings if f.message.startswith("[PG001]")]
        self.assertEqual(len(bridge), 1)
        self.assertEqual(bridge[0].rule_id, "DS004")
        self.assertEqual(bridge[0].severity, "CRITICAL")
        self.assertEqual(bridge[0].evidence, "CREATE INDEX ...")
        self.assertIn("Use CREATE INDEX CONCURRENTLY.", bridge[0].message)
        self.assertEqual(plan.reviews[0].bucket, "DATABASE_MIGRATION")

    def test_cli_reads_stdin_and_sarif_output(self) -> None:
        old_stdin = sys.stdin
        sys.stdin = io.StringIO(SAMPLE_AI_PR_DIFF)
        try:
            rc, out = _run_cli(["--root", str(self.root), "--diff-file", "-", "--format", "sarif"])
        finally:
            sys.stdin = old_stdin
        self.assertEqual(rc, 1)
        sarif = json.loads(out)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(sarif["runs"][0]["tool"]["driver"]["name"], "diffscope")
        rule_ids = {r["ruleId"] for r in sarif["runs"][0]["results"]}
        self.assertTrue({"DS001", "DS002", "DS003", "DS004"}.issubset(rule_ids))

    def test_cli_fail_on_overrides_and_show_noise(self) -> None:
        diff_p = self.root / "pr.diff"
        diff_p.write_text(SAMPLE_AI_PR_DIFF, encoding="utf-8")
        rc, out = _run_cli(["--root", str(self.root), "--diff-file", str(diff_p), "--fail-on", "never", "--show-noise"])
        self.assertEqual(rc, 0)
        self.assertIn("package-lock.json", out)
        self.assertIn("TOP RISK FINDINGS:", out)

    def test_version_flag(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf), self.assertRaises(SystemExit) as ctx:
            main(["--version"])
        self.assertEqual(ctx.exception.code, 0)
        self.assertIn("diffscope 0.1.0", buf.getvalue())

    def test_web_ui_escapes_hostile_diff_content(self) -> None:
        hostile = "<script>alert('xss')</script>"
        diff = _single_file_diff("docs/<img src=x onerror=alert(1)>.md", [f"payload {hostile}"], [])
        plan = _plan(diff)
        page = render_html_page(plan)
        self.assertNotIn("<script>alert('xss')</script>", page)
        self.assertIn("&lt;script&gt;alert(&#x27;xss&#x27;)&lt;/script&gt;", page)
        self.assertNotIn("<img src=x", page)
        self.assertIn("&lt;img src=x onerror=alert(1)&gt;", page)

    def test_web_server_serves_loopback_html(self) -> None:
        diff_p = self.root / "pr.diff"
        diff_p.write_text(SAMPLE_AI_PR_DIFF, encoding="utf-8")
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            port = int(s.getsockname()[1])
        env = dict(os.environ)
        env["PYTHONPATH"] = str(SRC_DIR) + os.pathsep + env.get("PYTHONPATH", "")
        proc = subprocess.Popen(
            [sys.executable, "-m", "diffscope", "--root", str(self.root), "--diff-file", str(diff_p), "--web", "--port", str(port)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env, cwd=str(self.root),
        )
        body = None
        last_err: Exception | None = None
        try:
            deadline = time.time() + 25
            while time.time() < deadline:
                if proc.poll() is not None:
                    break
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
                try:
                    conn.request("GET", "/")
                    resp = conn.getresponse()
                    self.assertEqual(resp.status, 200)
                    self.assertIn("text/html", resp.getheader("Content-Type", ""))
                    body = resp.read().decode("utf-8")
                    break
                except (OSError, http.client.HTTPException) as exc:
                    last_err = exc
                    time.sleep(0.15)
                finally:
                    conn.close()
            if body is None:
                self.fail(f"diffscope --web did not answer on 127.0.0.1:{port}: {last_err}")
            self.assertIn("<!doctype html>", body)
            self.assertIn("Overall Risk:", body)
            self.assertIn("DS003", body)
            self.assertIn("diffscope local UI running at http://127.0.0.1:", proc.stdout.readline())
        finally:
            if proc.poll() is None:
                proc.terminate()
            try:
                proc.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.communicate(timeout=5)

    @unittest.skipUnless(shutil.which("git"), "git binary is required")
    def test_git_source_end_to_end_working_tree_and_staged(self) -> None:
        repo = self.root / "repo"
        repo.mkdir()

        def git(*args: str) -> None:
            subprocess.run(["git", *args], cwd=str(repo), check=True, capture_output=True, text=True)

        git("init", "-q")
        git("config", "user.email", "test@example.com")
        git("config", "user.name", "diffscope test")
        git("config", "commit.gpgsign", "false")
        src = repo / "src"
        src.mkdir()
        app = src / "service.py"
        app.write_text("def paint(color):\n    return color\n", encoding="utf-8")
        git("add", ".")
        git("commit", "-q", "-m", "initial")

        app.write_text("def paint(color):\n    return color.upper()\n", encoding="utf-8")
        rc, out = _run_cli(["--root", str(repo), "--format", "json"])
        data = json.loads(out)
        self.assertEqual(rc, 0)
        self.assertEqual(data["source_label"], "git diff (working tree)")
        self.assertEqual(data["findings"], [])
        self.assertEqual(data["total_additions"], 1)

        app.write_text("def paint(color):\n    try:\n        return color.upper()\n    except Exception:\n        pass\n", encoding="utf-8")
        git("add", "src/service.py")
        rc, out = _run_cli(["--root", str(repo), "--staged", "--format", "json"])
        data = json.loads(out)
        self.assertEqual(rc, 1)
        self.assertEqual(data["source_label"], "git diff --cached")
        self.assertIn("DS002", {f["rule_id"] for f in data["findings"]})


if __name__ == "__main__":
    unittest.main()
